#!/usr/bin/env bash
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Enables the opt-in git hooks (staged clang-format + 80-column commit-msg).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
chmod +x scripts/hooks/pre-commit scripts/hooks/commit-msg
git config core.hooksPath scripts/hooks
echo "Configured core.hooksPath = scripts/hooks:"
echo "  pre-commit  staged-only clang-format check"
echo "  commit-msg  <=80-column commit message check"
