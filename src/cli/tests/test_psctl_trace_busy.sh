#!/usr/bin/env bash
# `agent trace` on a busy agent: frames of other clients' jobs arrive between
# this trace's traceroute.complete and its traceroute.analysis. The wait for
# the analysis is measured in time, not in frames received.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${PS_BUILD_DIR:-$(cd "$HERE/../../.." && pwd)/build}"
CLI="$BUILD_DIR/src/cli/packetsonde"
FAKE="$BUILD_DIR/src/cli/fake_trace_agent"
[ -x "$CLI" ] && [ -x "$FAKE" ] || { echo "skip: binaries missing"; exit 77; }
TMP="$(mktemp -d /tmp/ps_ctl_busy.XXXXXX)"
S="$TMP/a.sock"
"$FAKE" "$S" "$HERE/fixtures/trace_frames_busy.jsonl" >/dev/null 2>&1 & PID=$!
trap 'kill $PID 2>/dev/null; rm -rf "$TMP"' EXIT
for _ in $(seq 1 50); do [ -S "$S" ] && break; sleep 0.05; done
fail() { echo "FAIL: $*"; echo "OUTPUT:"; cat "$TMP/o"; exit 1; }

"$CLI" --text --socket "$S" agent trace 192.0.2.50 > "$TMP/o" 2> "$TMP/e" || fail "exit $?: $(cat "$TMP/e")"
grep -q 'hidden hops (MPLS tunnel' "$TMP/o" || fail "the analysis that came after 60 foreign frames was not shown"
grep -q '172\.16\.0\.' "$TMP/o" && fail "another job's hops were printed"
echo "test_psctl_trace_busy: OK"
