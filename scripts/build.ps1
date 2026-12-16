<#
.SYNOPSIS
    Build Semantic Guardrails (curblane) natively on Windows.
.DESCRIPTION
    scripts/build.ps1                 -> curblane lib + curblane-server + tests
    scripts/build.ps1 Debug           -> pick a build type (default: Release)
    scripts/build.ps1 --clean         -> erase the build directory and exit

    The core build needs only a C++17 compiler + CMake. Uses the Visual Studio
    generator (MSVC) — a `ninja` found on PATH is often a depot_tools wrapper
    that runs fine interactively but fails when CMake spawns it as a child
    process, so it is deliberately not auto-detected here.

    Flags are parsed manually (not via a typed param() block) so that both
    the bash-style `--clean` and the PowerShell-style `-Clean` work —
    PowerShell's parameter binder does not treat `--name` as an alias for
    `-Name`, so `--clean` would otherwise silently fall through to the
    positional BuildType argument and fail its ValidateSet.
#>

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$BuildDir  = Join-Path $RepoRoot "build"

$BuildType = "Release"
$Clean     = $false

foreach ($arg in $args) {
    switch -Regex ($arg) {
        '^(--clean|-Clean)$'      { $Clean = $true }
        '^(Debug|Release|RelWithDebInfo|MinSizeRel)$' { $BuildType = $arg }
        default { Write-Error "unknown argument: $arg"; exit 2 }
    }
}

if ($Clean) {
    Write-Host "Removing $BuildDir"
    if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
    exit 0
}

Write-Host "=========================================================="
Write-Host " Semantic Guardrails build"
Write-Host "   build dir : $BuildDir"
Write-Host "   build type: $BuildType"
Write-Host "=========================================================="

# Ignore any inherited generator choice so the Visual Studio generator below
# is authoritative (e.g. a stray CMAKE_GENERATOR=Ninja from a WSL session).
Remove-Item Env:\CMAKE_GENERATOR -ErrorAction SilentlyContinue

$cmakeArgs = @(
    "-S", $RepoRoot,
    "-B", $BuildDir,
    "-G", "Visual Studio 17 2022",
    "-A", "x64"
)

& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& cmake --build $BuildDir --config $BuildType --parallel
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host " Build OK."
Write-Host "   server : $BuildDir\src\server\$BuildType\curblane-server.exe"
Write-Host "   tests  : ctest --test-dir $BuildDir -C $BuildType --output-on-failure"
Write-Host "=========================================================="
