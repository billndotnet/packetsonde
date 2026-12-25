#!/usr/bin/env bash
# Build packetsonde -- agent + CLI.
#   ./build.sh           build agent + cli (default)
#   ./build.sh agent     agent only
#   ./build.sh cli       cli only
#   ./build.sh native    agent + cli (alias)
#
# Portable across macOS, Linux, FreeBSD / OPNsense / pfSense.
# Requires bash (uses BASH_SOURCE) -- on FreeBSD: pkg install bash.
# Honors PS_BUILD_DIR for out-of-tree builds; PS_CMAKE_ARGS for extras.

set -e
set -o pipefail   # a failed cmake must fail the script, not hide behind tail's exit status
trap 'echo ""; echo "=== BUILD FAILED ==="' ERR

# Resolve the repo root from the script's own location so the build
# works no matter what directory the user invokes us from.
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BUILD_DIR="${PS_BUILD_DIR:-$PROJECT_DIR/build}"

# Portable CPU count: GNU nproc on Linux, sysctl on macOS, getconf
# everywhere else, fall back to 1.
ncpu() {
    if   command -v nproc   >/dev/null 2>&1; then nproc
    elif command -v sysctl  >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
        sysctl -n hw.ncpu
    elif command -v getconf >/dev/null 2>&1; then
        getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1
    else
        echo 1
    fi
}

TARGET="${1:-native}"

echo "=== packetsonde build ($TARGET) ==="
echo "    Project: $PROJECT_DIR"
echo "    Build:   $BUILD_DIR"
echo "    Branch:  $(cd "$PROJECT_DIR" && git branch --show-current 2>/dev/null || echo none)"
echo "    HEAD:    $(cd "$PROJECT_DIR" && git log --oneline -1 2>/dev/null || echo none)"
echo "    Jobs:    $(ncpu)"
echo ""

build_native() {
    local goal="$1"   # all|agent|cli
    mkdir -p "$BUILD_DIR"
    cd "$BUILD_DIR"
    # shellcheck disable=SC2086
    cmake "$PROJECT_DIR" ${PS_CMAKE_ARGS:-} 2>&1 | tail -8
    local targets=()
    case "$goal" in
        agent) targets=(--target packetsonde-agent --target packetsonde-priv) ;;
        cli)   targets=(--target packetsonde) ;;
    esac
    # The full log stays on disk; on failure show the compiler and linker
    # errors, which a plain tail would scroll away.
    local log="$BUILD_DIR/build.log"
    if ! cmake --build . -j "$(ncpu)" "${targets[@]}" >"$log" 2>&1; then
        grep -E "error:|Error [0-9]+|undefined reference|ld: |fatal" "$log" | head -40 || tail -40 "$log"
        echo "    Full log: $log"
        return 1
    fi
    tail -20 "$log"
}

case "$TARGET" in
    agent)         echo "--- Agent ---";   build_native agent ;;
    cli)           echo "--- CLI ---";     build_native cli ;;
    native|all)    echo "--- Native ---";  build_native all ;;
    *)
        echo "Unknown target: $TARGET"
        echo "Usage: $0 [agent|cli|native]"
        exit 2
        ;;
esac

echo ""
echo "=== Build complete ==="
echo "    Binaries in: $BUILD_DIR/src/{cli,agent}/"
