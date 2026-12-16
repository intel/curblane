# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Verifies that shipped Release Windows executables carry every linker/compiler
# hardening property configured by cmake/IntelHardening.cmake.
param(
    [string]$RepoRoot = (Resolve-Path "$PSScriptRoot/..").Path,
    [string[]]$Paths = @(
        'build/src/server/Release/curblane-server.exe'
    )
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# dumpbin prints each of these DLL/load-config characteristics on its own line.
$required = [ordered]@{
    'Dynamic base'                   = '/DYNAMICBASE'
    'High Entropy Virtual Addresses' = '/HIGHENTROPYVA'
    'NX compatible'                  = '/NXCOMPAT'
    'Control Flow Guard'             = '/guard:cf (link)'
    'CF Instrumented'                = '/guard:cf (compile)'
    'CET compatible'                 = '/CETCOMPAT'
}

$dumpbin = $null
$cmd = Get-Command dumpbin.exe -CommandType Application -ErrorAction SilentlyContinue
if ($cmd) {
    $dumpbin = $cmd.Source
} else {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $dumpbin = & $vswhere -latest -products '*' `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Select-Object -First 1
    }
}
if (-not $dumpbin) {
    throw 'dumpbin.exe not found (install Visual Studio C++ x64 build tools or run from a Developer Prompt).'
}

$failures = [System.Collections.Generic.List[string]]::new()
foreach ($path in $Paths) {
    $full = if ([System.IO.Path]::IsPathRooted($path)) { $path } else { Join-Path $RepoRoot $path }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        $failures.Add("${path}: not found")
        continue
    }
    $lines = @(& $dumpbin /nologo /headers /loadconfig $full | ForEach-Object { $_.Trim() })
    if ($LASTEXITCODE -ne 0) {
        $failures.Add("${path}: dumpbin failed ($LASTEXITCODE)")
        continue
    }

    $isPe64 = ($lines -match 'PE32\+').Count -gt 0
    $missing = @()
    foreach ($key in $required.Keys) {
        if ($key -eq 'High Entropy Virtual Addresses' -and -not $isPe64) {
            continue
        }
        if ($lines -notcontains $key) {
            $missing += "$key ($($required[$key]))"
        }
    }
    if (-not ($lines | Where-Object { $_ -match '^(?!0+\s+Security Cookie$)[0-9A-Fa-f]+\s+Security Cookie$' })) {
        $missing += 'Security Cookie (/GS)'
    }

    if ($missing.Count -gt 0) {
        $failures.Add("${path}: missing " + ($missing -join ', '))
    } else {
        Write-Host "[OK] $path"
    }
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "[FAIL] $_" }
    exit 1
}
