# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Enables the opt-in git hooks (staged clang-format + 80-column commit-msg).
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $repoRoot
try {
    git config core.hooksPath scripts/hooks
    if ($LASTEXITCODE -ne 0) { throw "git config failed ($LASTEXITCODE)" }
    Write-Host 'Configured core.hooksPath = scripts/hooks:'
    Write-Host '  pre-commit  staged-only clang-format check'
    Write-Host '  commit-msg  <=80-column commit message check'
} finally {
    Pop-Location
}
