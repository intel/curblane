#!/usr/bin/env bash
set -e

# Build Semantic Guardrails.
#   scripts/build.sh                 -> curblane lib + curblane-server + tests
#   scripts/build.sh Debug           -> pick a build type (default: Release)
#   scripts/build.sh --clean         -> erase the build directory and exit
#
# The core build needs only a C++17 compiler + CMake.

export PATH="$HOME/.local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BUILD_DIR="$REPO_ROOT/build"

BUILD_TYPE="Release"
for arg in "$@"; do
    case "$arg" in
        --clean)
            echo "Removing $BUILD_DIR"
            rm -rf "$BUILD_DIR"
            exit 0
            ;;
        Debug|Release|RelWithDebInfo|MinSizeRel) BUILD_TYPE="$arg" ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done

echo "=========================================================="
echo " Semantic Guardrails build"
echo "   build dir : $BUILD_DIR"
echo "   build type: $BUILD_TYPE"
echo "=========================================================="

# Ignore any inherited generator choice (e.g. a broken depot_tools ninja
# picked up via CMAKE_GENERATOR) so our own probe below is authoritative.
unset CMAKE_GENERATOR

CMAKE_ARGS=(
    -S "$REPO_ROOT"
    -B "$BUILD_DIR"
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
)

if command -v ninja >/dev/null 2>&1 && ninja --version >/dev/null 2>&1; then
    CMAKE_ARGS+=(-G Ninja)
else
    CMAKE_ARGS+=(-G "Unix Makefiles")
fi

cmake "${CMAKE_ARGS[@]}"
cmake --build "$BUILD_DIR" -j "$(nproc)"

echo ""
echo " Build OK."
echo "   library : $BUILD_DIR/src/curblane/libcurblane.a"
echo "   server  : $BUILD_DIR/src/server/curblane-server"
echo "   tests   : ctest --test-dir $BUILD_DIR --output-on-failure"
echo "=========================================================="
