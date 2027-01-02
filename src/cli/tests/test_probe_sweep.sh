#!/usr/bin/env bash
# `packetsonde probe sweep` counts only replies to its own pings. On macOS an
# ICMP datagram socket receives the replies to everybody's pings, so a ping
# another program sends at the same time must not make a dead target look
# alive. Loopback only. Linux filters per socket (and answers for all of
# 127/8), so the foreign-reply half runs on macOS only.
set -e

BUILD_DIR="${PS_BUILD_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/build}"
CLI="$BUILD_DIR/src/cli/packetsonde"
if [ ! -x "$CLI" ]; then echo "skip: $CLI not built"; exit 77; fi
fail() { echo "FAIL: $1"; echo "OUTPUT:"; echo "$OUT"; exit 1; }

OUT="$("$CLI" --jsonl probe sweep 127.0.0.1 ::1 -t 500 2>&1 || true)"
if echo "$OUT" | grep -q "cannot open ICMP socket"; then
    echo "skip: no unprivileged ICMP socket"; exit 77
fi
[ "$(echo "$OUT" | grep -c '"kind":"probe.sweep.up"')" = 2 ] || fail "loopback not up (IPv4 and IPv6)"

if [ "$(uname)" = Darwin ] && command -v python3 >/dev/null; then
    # 127.0.0.2 (index 1) is not configured, so it is dead. Somebody else
    # pings 127.0.0.1 with sequence number 1 while the sweep waits.
    python3 - <<'PY' &
import socket, struct, time
def checksum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s & 0xffff) + (s >> 16)
    return ~((s & 0xffff) + (s >> 16)) & 0xffff
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
p = struct.pack('!BBHHH', 8, 0, 0, 0x5350, 1) + b'somebody'
p = p[:2] + struct.pack('!H', checksum(p)) + p[4:]
for _ in range(30):
    s.sendto(p, ('127.0.0.1', 0)); time.sleep(0.05)
PY
    OTHER=$!
    sleep 0.3
    OUT="$("$CLI" --jsonl probe sweep 127.0.0.1 127.0.0.2 -t 700 2>&1 || true)"
    wait $OTHER
    [ "$(echo "$OUT" | grep -c '"kind":"probe.sweep.up"')" = 1 ]   || fail "a reply to somebody else's ping was counted"
    [ "$(echo "$OUT" | grep -c '"kind":"probe.sweep.down"')" = 1 ] || fail "the dead target is not down"
fi
echo "test_probe_sweep: OK"
