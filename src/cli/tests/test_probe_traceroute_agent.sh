#!/usr/bin/env bash
# `probe traceroute` on the agent engine, against a stand-in agent that
# replays recorded frames. No network and no privileges needed.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${PS_BUILD_DIR:-$(cd "$HERE/../../.." && pwd)/build}"
CLI="$BUILD_DIR/src/cli/packetsonde"
FAKE="$BUILD_DIR/src/cli/fake_trace_agent"
[ -x "$CLI" ] && [ -x "$FAKE" ] || { echo "skip: binaries missing"; exit 77; }

TMP="$(mktemp -d /tmp/ps_tr_agent.XXXXXX)"
S="$TMP/a.sock"
FAKE_PID=""
stop_fake() { [ -n "$FAKE_PID" ] && kill "$FAKE_PID" 2>/dev/null && wait "$FAKE_PID" 2>/dev/null; FAKE_PID=""; }
trap 'stop_fake; rm -rf "$TMP"' EXIT
start_fake() {   # start_fake <fixture>
    stop_fake
    rm -f "$S" "$S.request"
    "$FAKE" "$S" "$HERE/fixtures/$1" & FAKE_PID=$!
    for _ in $(seq 1 50); do [ -S "$S" ] && return 0; sleep 0.05; done
    echo "FAIL: stand-in agent did not start"; exit 1
}
fail() { echo "FAIL: $*"; exit 1; }
count() { grep -c -- "$1" "$2" || true; }
TR() { "$CLI" "$@"; }
hopline() { grep -- "\"mode\":\"[a-z]*\",\"ttl\":$1," "$TMP/o"; }   # the finding for one TTL

# ---- MPLS fixture, JSON lines ------------------------------------------
start_fake trace_frames_mpls.jsonl
TR --jsonl probe traceroute --engine agent --agent-socket "$S" 192.0.2.50 > "$TMP/o" 2> "$TMP/e"; rc=$?
[ $rc -eq 0 ] || fail "mpls: exit $rc: $(cat "$TMP/e")"
[ "$(count '"kind":"probe.traceroute.hop"' "$TMP/o")" = 7 ] || fail "mpls: want 7 hop findings, got $(count '"kind":"probe.traceroute.hop"' "$TMP/o")"
order=$(grep '"kind":"probe.traceroute.hop"' "$TMP/o" | sed -E 's/.*"mode":"[a-z]*","ttl":([0-9]+).*/\1/' | tr '\n' ' ')
[ "$order" = "1 2 3 4 5 6 7 " ] || fail "mpls: hop order [$order]"
hopline 3 | grep -q '"mpls":\[{"label":24015' || fail "mpls: labelled hop lacks mpls evidence"
hopline 3 | grep -q '"engine":"agent"' || fail "mpls: engine not agent"
hopline 3 | grep -q '"reply":{"ttl":247,"init_ttl":255,"return_hops":8' || fail "mpls: reply object not copied"
hopline 3 | grep -q 'MPLS 24015' || fail "mpls: title lacks the label"
hopline 1 | grep -q 'gw.example.net (10.0.0.1)' || fail "mpls: hop 1 title lacks name and address"
hopline 1 | grep -q '"rtt_us":1204' || fail "mpls: rtt_us"
hopline 1 | grep -q '"ptr":"gw.example.net"' || fail "mpls: ptr"
[ "$(hopline 4 | wc -l | tr -d ' ')" = 1 ] || fail "mpls: corrected hop 4 must appear once"
hopline 4 | grep -q 'late.example.net' || fail "mpls: hop 4 must be the corrected one"
hopline 7 | grep -q '"reached_dst":true' || fail "mpls: last hop reached_dst"
hopline 6 | grep -q '"reached_dst":false' || fail "mpls: hop 6 not reached_dst"
grep -q '203.0.113.99' "$TMP/o" && fail "mpls: another job's hop leaked in"
[ "$(count '"kind":"probe.traceroute.analysis"' "$TMP/o")" = 1 ] || fail "mpls: want one analysis finding"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '"hidden_hops":4' || fail "mpls: analysis lacks hidden_hops 4"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '"pings":\[{"address":"10.0.0.6"' || fail "mpls: analysis lacks pings"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q 'MPLS: 2 tunnel segments, 4 hidden hops' || fail "mpls: analysis title"
# A low-confidence guess stays in the evidence but out of the headline.
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '"hidden_hops":3' || fail "mpls: low-confidence segment missing from evidence"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q '(1 low-confidence guess not counted)' || fail "mpls: title does not say a guess was left out"
grep '"kind":"probe.traceroute.analysis"' "$TMP/o" | grep -q 'after hop 4' && fail "mpls: low-confidence guess in the headline"
if command -v python3 >/dev/null; then
    python3 -c 'import sys,json; [json.loads(l) for l in open(sys.argv[1])]' "$TMP/o" || fail "mpls: output is not valid JSON lines"
fi
grep -q '"method":"udp"' "$S.request" || fail "default request: want method udp, got $(cat "$S.request")"

# ---- text output -----------------------------------------------------------
TR --text probe traceroute --engine agent --agent-socket "$S" 192.0.2.50 > "$TMP/o" 2> "$TMP/e" || fail "text: exit $?"
grep -q '\[MPLS 24015' "$TMP/o" || fail "text: no MPLS tag"
grep -q '~4 hidden hops (MPLS tunnel, invisible, medium confidence)' "$TMP/o" || fail "text: no hidden-hop line: $(cat "$TMP/o")"
grep -q 'low confidence' "$TMP/o" && fail "text: low-confidence guess shown as a hidden-hop line"

# ---- request mapping -------------------------------------------------------
req() {  # req "<args>" "<expected substring>"
    TR --jsonl probe traceroute --engine agent --agent-socket "$S" 192.0.2.50 $1 > /dev/null 2>&1
    grep -q -- "$2" "$S.request" || fail "request [$1]: want [$2], got $(cat "$S.request")"
}
req "--proto tcp --port 443"        '"method":"tcp"'
req "--proto tcp --port 443"        '"tcp_port":443'
req "--proto tcp"                   '"tcp_port":80'
req "--proto icmp --mode paris"     '"method":"paris"'
req "--proto icmp"                  '"method":"icmp"'
req "--proto udp"                   '"method":"udp"'
req "--proto udp --mode paris"      '"method":"udp"'
req "--mode dublin"                 '"method":"dublin"'
req "--no-hop-ping"                 '"hop_ping":false'
req "--hop-wait 2000"               '"hop_wait_ms":2000'
TR --jsonl probe traceroute --engine agent --agent-socket "$S" 192.0.2.50 > /dev/null 2>&1
grep -q 'hop_ping\|hop_wait_ms' "$S.request" && fail "default request carries hop_ping / hop_wait_ms: $(cat "$S.request")"
PS_AGENT_SOCKET="$S" TR --jsonl probe traceroute --engine agent 192.0.2.50 > "$TMP/o" 2>/dev/null || fail "PS_AGENT_SOCKET: exit $?"
[ "$(count '"kind":"probe.traceroute.hop"' "$TMP/o")" = 7 ] || fail "PS_AGENT_SOCKET not honoured"
PS_AGENT_SOCKET="$S" TR --jsonl probe traceroute 192.0.2.50 > "$TMP/o" 2>/dev/null || fail "auto with agent: exit $?"
grep -q '"engine":"agent"' "$TMP/o" || fail "auto with an agent present must use the agent"

PS_AGENT_SOCKET_LOCKED=1 PS_AGENT_SOCKET="$S" TR --jsonl probe traceroute --engine agent --agent-socket /nonexistent/x.sock 192.0.2.50 > "$TMP/o" 2>/dev/null \
    || fail "locked: exit $?"
grep -q '"engine":"agent"' "$TMP/o" || fail "locked: --agent-socket must be ignored in favour of PS_AGENT_SOCKET"
PS_AGENT_SOCKET_LOCKED=1 PS_AGENT_SOCKET="$S" TR --jsonl --socket /nonexistent/x.sock probe traceroute --engine agent 192.0.2.50 > "$TMP/o" 2>/dev/null \
    || fail "locked (--socket): exit $?"

# ---- an agent that hangs up without a frame did not run the trace ----------
: > "$TMP/empty.jsonl"
"$FAKE" "$TMP/hup.sock" "$TMP/empty.jsonl" >/dev/null 2>&1 & HUP_PID=$!
for _ in $(seq 1 50); do [ -S "$TMP/hup.sock" ] && break; sleep 0.05; done
TR --jsonl probe traceroute --engine agent --agent-socket "$TMP/hup.sock" 192.0.2.50 > "$TMP/o" 2> "$TMP/e"
rc=$?; kill "$HUP_PID" 2>/dev/null
[ "$rc" = 1 ] && grep -q 'could not run a trace' "$TMP/e" || fail "hang-up: rc=$rc, stderr: $(cat "$TMP/e")"

# ---- no analysis frame -----------------------------------------------------
start_fake trace_frames_noanalysis.jsonl
t0=$(date +%s)
TR --jsonl probe traceroute --engine agent --agent-socket "$S" 192.0.2.50 > "$TMP/o" 2> "$TMP/e"; rc=$?
t1=$(date +%s)
[ $rc -eq 0 ] || fail "no-analysis: exit $rc"
[ "$(count '"kind":"probe.traceroute.hop"' "$TMP/o")" = 7 ] || fail "no-analysis: want 7 hops"
[ "$(count 'probe.traceroute.analysis' "$TMP/o")" = 0 ] || fail "no-analysis: unexpected analysis finding"
[ $((t1 - t0)) -lt 6 ] || fail "no-analysis: took $((t1 - t0)) s"

# ---- Dublin ----------------------------------------------------------------
start_fake trace_frames_dublin.jsonl
TR --jsonl probe traceroute --engine agent --agent-socket "$S" --mode dublin 192.0.2.50 > "$TMP/o" 2> "$TMP/e" || fail "dublin: exit $?"
[ "$(count '"kind":"probe.traceroute.hop"' "$TMP/o")" = 4 ] || fail "dublin: want 4 hop findings"
[ "$(count '"flow_id":1' "$TMP/o")" -ge 2 ] || fail "dublin: hop findings lack flow_id"
[ "$(count '"kind":"probe.traceroute.paths"' "$TMP/o")" = 1 ] || fail "dublin: want one paths finding"
grep '"kind":"probe.traceroute.paths"' "$TMP/o" | grep -q '"unique_paths":2' || fail "dublin: paths evidence"
[ "$(count 'probe.traceroute.analysis' "$TMP/o")" = 0 ] || fail "dublin: unexpected analysis finding"

# ---- no agent --------------------------------------------------------------
stop_fake
TR --jsonl probe traceroute --engine agent --agent-socket /nonexistent/a.sock 192.0.2.50 > "$TMP/o" 2> "$TMP/e"; rc=$?
[ $rc -eq 1 ] || fail "no agent: want exit 1, got $rc"
grep -q 'no agent at /nonexistent/a.sock' "$TMP/e" || fail "no agent: stderr: $(cat "$TMP/e")"
# auto falls back to the library tracer: it either runs (engine local) or reports its usual privilege error
TR --jsonl probe traceroute --engine auto --agent-socket /nonexistent/a.sock --proto icmp --max-gap 2 127.0.0.1 > "$TMP/o" 2> "$TMP/e"; rc=$?
if [ $rc -eq 0 ]; then
    grep -q '"engine":"local"' "$TMP/o" || fail "auto fallback: evidence lacks engine local"
else
    grep -q 'cannot run' "$TMP/e" || fail "auto fallback: unexpected error: $(cat "$TMP/e")"
fi
TR probe traceroute --engine bogus 192.0.2.50 > /dev/null 2>&1; [ $? -eq 2 ] || fail "bad --engine must be a usage error"

echo "test_probe_traceroute_agent: OK"
