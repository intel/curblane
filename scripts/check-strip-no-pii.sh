#!/usr/bin/env bash
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Verifies scripts/make-stripped-branch.sh against scripts/strip/no-pii.txt in a
# disposable clone (never mutates the caller's checkout):
#   1. Runs make-stripped-branch.sh on HEAD with a temporary git identity.
#   2. Asserts every manifest path was removed and core files remain.
#   3. Configures with CURBLANE_WITH_PII=OFF, builds, and runs CTest (including
#      embedding-contract).
#
# Usage: scripts/check-strip-no-pii.sh [build-type]
set -euo pipefail

BUILD_TYPE="${1:-Release}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
MANIFEST="scripts/strip/no-pii.txt"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/curblane-strip-check.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

git clone --quiet --no-hardlinks "$REPO_ROOT" "$WORK_DIR/repo"
cd "$WORK_DIR/repo"
git config user.name "curblane-strip-check"
git config user.email "curblane-strip-check@example.invalid"

# Run the real stripping script on the disposable clone.
bash scripts/make-stripped-branch.sh "$MANIFEST" check/no-pii HEAD

# Assert every manifest entry is actually gone from the working tree.
while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    if [ -e "$line" ]; then
        echo "[FAIL] stripped path still exists: $line" >&2
        exit 1
    fi
done < "$REPO_ROOT/$MANIFEST"

# Assert core library files remain intact.
for keep in CMakeLists.txt include/curblane/guardrail_engine.h src/curblane/guardrail_engine.cpp src/curblane/policy.cpp; do
    if [ ! -f "$keep" ]; then
        echo "[FAIL] expected core file missing after strip: $keep" >&2
        exit 1
    fi
done

# Git Bash on Windows rewrites TEMP/TMP to POSIX /tmp, which breaks MSBuild.
if command -v cygpath >/dev/null 2>&1; then
    export TEMP="$(cygpath -w "${TEMP:-/tmp}")"
    export TMP="$(cygpath -w "${TMP:-/tmp}")"
fi

# Configure, build, and test the stripped tree with CURBLANE_WITH_PII=OFF.
cmake -S . -B build \
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -DCURBLANE_WITH_PII=OFF \
    -DCURBLANE_BUILD_ADAPTER_TESTS=OFF
cmake --build build --config "$BUILD_TYPE" --parallel
ctest --test-dir build -C "$BUILD_TYPE" --output-on-failure --parallel 4

echo "[OK] stripped no-pii tree built and passed all tests"
