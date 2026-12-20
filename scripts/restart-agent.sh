#!/usr/bin/env bash
# Stop any running packetsonde agent and start a fresh one from this checkout.
#   scripts/restart-agent.sh            restart with the existing build
#   scripts/restart-agent.sh --build    rebuild agent + cli first
#
# Environment (all optional):
#   PS_CAPTURE_INTERFACE   capture interface (default: en16)
#   PS_TRACEROUTE_RDNS     reverse-DNS on hops (default: off)
#   PS_AGENT_SOCKET        IPC socket path (default: /tmp/packetsonde-agent.sock)
#
# Needs sudo: the agent opens raw sockets and pcap. run-agent.sh passes
# SUDO_UID to the agent so you stay the one non-root user allowed on the socket.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

if [[ "${1:-}" == "--build" ]]; then
    ./build.sh agent cli
fi

if [[ ! -x build/src/agent/packetsonded ]]; then
    echo "restart-agent: build/src/agent/packetsonded missing; run with --build" >&2
    exit 1
fi

echo "restart-agent: stopping any running agent"
sudo pkill -x packetsonded 2>/dev/null || true
sudo pkill -x packetsonde-priv 2>/dev/null || true

# Wait for the old process to exit (up to ~5 s) so the socket can be rebound.
for _ in $(seq 1 25); do
    pgrep -x packetsonded >/dev/null 2>&1 || break
    sleep 0.2
done
if pgrep -x packetsonded >/dev/null 2>&1; then
    echo "restart-agent: old agent still running; giving up" >&2
    exit 1
fi

echo "restart-agent: binary built $(stat -f '%Sm' build/src/agent/packetsonded 2>/dev/null || stat -c '%y' build/src/agent/packetsonded)"
exec sudo env \
    PS_TRACEROUTE_RDNS="${PS_TRACEROUTE_RDNS:-off}" \
    PS_CAPTURE_INTERFACE="${PS_CAPTURE_INTERFACE:-en16}" \
    ${PS_AGENT_SOCKET:+PS_AGENT_SOCKET="$PS_AGENT_SOCKET"} \
    ./run-agent.sh
