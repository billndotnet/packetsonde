#!/usr/bin/env bash
# A --via traceroute runs on the remote agent's trace engine: the listener
# points its `packetsonde probe traceroute` subprocess at the agent's own
# socket. Here the "remote agent" is the listener test driver plus a stand-in
# trace service replaying recorded frames. No privileges or network needed.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${PS_BUILD_DIR:-$(cd "$HERE/../../.." && pwd)/build}"
CLI="$BUILD_DIR/src/cli/packetsonde"
DRIVER="$BUILD_DIR/src/agent/test_network_listener_driver"
FAKE="$BUILD_DIR/src/cli/fake_trace_agent"
[ -x "$CLI" ] && [ -x "$DRIVER" ] && [ -x "$FAKE" ] || { echo "skip: binaries missing"; exit 77; }
command -v nc >/dev/null 2>&1 || { echo "skip: no nc"; exit 77; }

TMP="$(mktemp -d /tmp/ps_via_tr.XXXXXX)"
KDIR="$TMP/keys"; ADIR="$KDIR/authorized"; mkdir -p "$ADIR"
S="$TMP/agent.sock"; ELSE="$TMP/else.sock"
PIDS=""
cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    sleep 0.2
    for p in $PIDS; do kill -9 "$p" 2>/dev/null; done
    rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; [ -f "$TMP/o" ] && { echo "OUTPUT:"; cat "$TMP/o"; }; exit 1; }
count() { grep -c -- "$1" "$2" || true; }

PS_KEY_DIR="$KDIR" "$CLI" key generate --name default >/dev/null
PS_KEY_DIR="$KDIR" "$CLI" key generate --name agent   >/dev/null
cp "$KDIR/default.pub" "$ADIR/cli.pub"
AGENT_FPR=$(PS_KEY_DIR="$KDIR" "$CLI" key fingerprint agent | sed 's/^sha256://')

start_fake() {  # start_fake <socket> <fixture>
    rm -f "$1" "$1.request"
    "$FAKE" "$1" "$HERE/fixtures/$2" >/dev/null 2>&1 & PIDS="$PIDS $!"
    for _ in $(seq 1 50); do [ -S "$1" ] && return 0; sleep 0.05; done
    fail "stand-in agent did not start on $1"
}
DRIVER_PID=""
HANDOFF=""        # when set: the driver hands its subprocess a connected socket to this path
start_driver() {  # start_driver <PS_AGENT_SOCKET value>
    [ -n "$DRIVER_PID" ] && { kill "$DRIVER_PID" 2>/dev/null; sleep 0.3; kill -9 "$DRIVER_PID" 2>/dev/null; }
    PORT=$((30000 + RANDOM % 20000))
    PS_KEY_DIR="$KDIR" PS_AGENT_LISTEN_ENABLED=1 PS_AGENT_LISTEN_PORT="$PORT" PS_AGENT_LISTEN_KEY="agent" \
    PS_AGENT_AUTHORIZED_DIR="$ADIR" PS_PACKETSONDE_BIN="$CLI" PS_AGENT_SOCKET="$1" \
        env ${HANDOFF:+PS_TEST_AGENT_CONNECT="$HANDOFF"} "$DRIVER" >"$TMP/driver.log" 2>&1 &
    DRIVER_PID=$!; PIDS="$PIDS $DRIVER_PID"
    for _ in $(seq 1 50); do nc -z 127.0.0.1 "$PORT" 2>/dev/null && break; sleep 0.1; done
    cat > "$TMP/agents.toml" <<CFG
[agents.testagent]
address = "127.0.0.1:$PORT"
key_fingerprint = "sha256:$AGENT_FPR"
CFG
}
# The local side must never find an agent of its own: everything below goes through --via.
VIA() {
    XDG_CONFIG_HOME="$TMP/cfg" PS_AGENTS_TOML="$TMP/agents.toml" PS_KEY_DIR="$KDIR" \
    PS_AGENT_SOCKET=/nonexistent/local.sock "$CLI" --jsonl --via testagent probe traceroute "$@" > "$TMP/o" 2> "$TMP/e"
}

# ---- TCP method through via, MPLS fixture ---------------------------------
start_fake "$S" trace_frames_mpls.jsonl
start_driver "$S"
VIA --proto tcp --port 443 192.0.2.50 || fail "via tcp: exit $?: $(cat "$TMP/e")"
[ "$(count '"kind":"probe.traceroute.hop"' "$TMP/o")" = 7 ] || fail "via tcp: want 7 hop findings"
grep '"kind":"probe.traceroute.hop"' "$TMP/o" | grep -v -q '"via_agent":"testagent"' && fail "via tcp: a hop lacks via_agent"
grep '"kind":"probe.traceroute.hop"' "$TMP/o" | grep -v -q '"engine":"agent"' && fail "via tcp: a hop did not come from the agent engine"
grep -q '"mpls":\[{"label":24015' "$TMP/o" || fail "via tcp: no mpls evidence"
[ "$(count '"kind":"probe.traceroute.analysis"' "$TMP/o")" = 1 ] || fail "via tcp: want one analysis finding"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '"via_agent":"testagent"' || fail "via tcp: analysis lacks via_agent"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '"hidden_hops":4' || fail "via tcp: analysis lacks the hidden hops"
grep -q '"method":"tcp"' "$S.request" && grep -q '"tcp_port":443' "$S.request" || fail "via tcp: agent request was $(cat "$S.request")"

# ---- every other method reaches the remote agent ---------------------------
for spec in "--proto icmp|icmp" "--proto icmp --mode paris|paris" "--proto udp|udp"; do
    args="${spec%%|*}"; want="${spec##*|}"
    VIA $args 192.0.2.50 || fail "via $want: exit $?"
    grep -q "\"method\":\"$want\"" "$S.request" || fail "via $want: agent request was $(cat "$S.request")"
done
VIA --no-hop-ping --hop-wait 2000 192.0.2.50 || fail "via flags: exit $?"
grep -q '"hop_ping":false' "$S.request" && grep -q '"hop_wait_ms":2000' "$S.request" || fail "via flags: agent request was $(cat "$S.request")"

# ---- a via client cannot point the subprocess at another socket -------------
start_fake "$ELSE" trace_frames_mpls.jsonl
for form in "--agent-socket $ELSE" "--agent-socket=$ELSE" "--agent-sock $ELSE" "--a=$ELSE"; do
    rm -f "$S.request" "$ELSE.request"
    VIA $form 192.0.2.50
    [ -f "$ELSE.request" ] && fail "redirect [$form]: the request went to the client's socket"
    [ -f "$S.request" ] || fail "redirect [$form]: the request did not reach the listener's own agent"
done

# ---- Dublin ---------------------------------------------------------------
start_fake "$S" trace_frames_dublin.jsonl
VIA --mode dublin 192.0.2.50 || fail "via dublin: exit $?"
grep -q '"method":"dublin"' "$S.request" || fail "via dublin: agent request was $(cat "$S.request")"
[ "$(count '"flow_id":1' "$TMP/o")" -ge 2 ] || fail "via dublin: findings lack flow_id"
[ "$(count '"kind":"probe.traceroute.paths"' "$TMP/o")" = 1 ] || fail "via dublin: want one paths finding"
grep -v -q '"via_agent":"testagent"' "$TMP/o" && fail "via dublin: a finding lacks via_agent"

# ---- agent without a Unix socket: in-process tracer, never another agent ----
start_driver none
rm -f "$S.request"
VIA --proto icmp --max-gap 2 127.0.0.1
grep -q '"engine":"agent"' "$TMP/o" && fail "socket none: the subprocess still reached an agent"
[ -f "$S.request" ] && fail "socket none: a request reached the stand-in agent"
if grep -q '"kind":"probe.traceroute.hop"' "$TMP/o"; then
    grep -q '"engine":"local"' "$TMP/o" || fail "socket none: hops lack engine local"
else
    echo "note: in-process tracer produced no hop here (needs raw-socket privilege); fallback path not asserted"
fi

# ---- an agent whose subprocess cannot open the socket node: handed a socket --
# (a root-started agent that gave its socket to a client user and dropped privileges)
start_fake "$S" trace_frames_mpls.jsonl
HANDOFF="$S"; start_driver none; HANDOFF=""
VIA --proto tcp --port 443 192.0.2.50 || fail "hand-off: exit $?: $(cat "$TMP/e")"
[ "$(count '"engine":"agent"' "$TMP/o")" = 8 ] || fail "hand-off: want 7 hops and the analysis from the agent engine"
grep -q '"method":"tcp"' "$S.request" || fail "hand-off: agent request was $(cat "$S.request" 2>/dev/null)"
rm -f "$S.request" "$ELSE.request"
VIA --agent-socket "$ELSE" 192.0.2.50
[ -f "$ELSE.request" ] && fail "hand-off: a via client redirected the subprocess"
[ -f "$S.request" ] || fail "hand-off: the request did not reach the agent"

echo "test_via_traceroute_agent: OK"
