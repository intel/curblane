# Changed-line clang checks

A pull request is checked with clang-format and clang-tidy, on the lines it changes only. Code the pull
request does not touch is never judged, so old code does not have to be reformatted or cleaned first.

## Where it runs

| | |
|---|---|
| Workflow | [.github/workflows/ci-quality.yml](../.github/workflows/ci-quality.yml), job `quality` ("Code quality gate") |
| Runner | `ubuntu-latest`, GitHub-hosted |
| Trigger | `pull_request` (opened, synchronize, reopened). `workflow_dispatch` runs the repository hygiene step only: the clang steps need the base and head of a pull request |
| Condition | The clang steps run only when the pull request changes a `.c .cc .cpp .cxx .h .hh .hpp .hxx` file |
| LLVM | 22, `LLVM_MAJOR` in the workflow and in [scripts/llvm_tools.py](../scripts/llvm_tools.py) |

Steps of the job that belong to the clang checks:

1. **Install**: `build-essential`, `ninja-build`, then `clang-format-22` and `clang-tidy-22` from apt.llvm.org.
2. **Install CMake** 3.31.6, checked against a SHA-256.
3. **clang-format**: `scripts/check-clang-format.py --base <PR base> --head <PR head> --strict`.
4. **Acceptance tests**: `scripts/test-clang-format-hook.py --strict`, the two checks, the commit message
   check and the git hooks against a throwaway repository.
5. **Compile database**: a Release configure with Ninja into `build-analysis`, with the server and the
   core and server tests on, then a build of the `curblane` target so that generated sources exist.
6. **clang-tidy**: `scripts/check-clang-tidy.py --build-dir build-analysis --base <PR base> --head <PR head> --strict`.

## Why a Linux runner

The reference workflow (`OV_chrome_extension`, `.github/workflows/CI_testing.yml`) runs its clang checks
on a self-hosted Windows runner that has LLVM 22 installed. This repository has no self-hosted runner, so
the choice was between `ubuntu-latest` and `windows-2022`. Linux was chosen:

- `ci-quality` already ran on `ubuntu-latest`. The checks stay in that one job; no new workflow, no second runner.
- The LLVM version can be chosen. apt.llvm.org has a package for every major, so the job installs exactly
  `LLVM_MAJOR`. A hosted Windows image has one LLVM version, which changes when the image does.
- clang-tidy needs `compile_commands.json`. CMake writes it with the Ninja and Makefile generators only,
  not with the Visual Studio generator. On Linux that is one configure; on Windows it needs Ninja and a
  developer command prompt set up first.
- The result of clang-format does not depend on the operating system.

What Linux costs: clang-tidy does not analyse code that is only compiled on Windows (`#ifdef _WIN32`
blocks, Windows-only source files). clang-format still checks those lines. A changed file that no
translation unit in the compile database builds is listed in a warning annotation on the run, so it is
visible that it was skipped. The Windows build with `/W4 /WX` (`ci-testing-windows`) still covers that code.

## What was changed

| File | Change |
|---|---|
| [scripts/llvm_tools.py](../scripts/llvm_tools.py) | New. One lookup of clang-format, git-clang-format and clang-tidy for both checks, pinned to `LLVM_MAJOR = 22`. Before, each script had its own lookup, with a fallback to the `-18` names |
| [scripts/check-clang-format.py](../scripts/check-clang-format.py) | Uses `llvm_tools`. Under `--strict` an LLVM of another major is a failure |
| [scripts/check-clang-tidy.py](../scripts/check-clang-tidy.py) | Uses `llvm_tools`. `bugprone-exception-escape` now counts when the changed line is inside the function body (see below). A hunk that only removes lines is a change. Files that could not be analysed are reported |
| [scripts/test-clang-format-hook.py](../scripts/test-clang-format-hook.py) | New. Acceptance tests of the two checks, the commit message check and the git hooks, in a throwaway repository |
| [.github/workflows/ci-quality.yml](../.github/workflows/ci-quality.yml) | `LLVM_MAJOR: "22"` on the job. The install step takes `clang-format-22` and `clang-tidy-22` from apt.llvm.org instead of the distribution's default version. A new step runs the acceptance tests |

### LLVM lookup

Search order: `CURBLANE_LLVM_BIN_DIR`, then the Visual Studio LLVM component and `Program Files\LLVM`
(Windows) or `/usr/lib/llvm-*/bin` (Linux), then `PATH`. The first install of LLVM 22 wins. If there is
none, the first install of any version is used with a warning, because another major formats a few
constructs differently. `--strict` does not accept another major.

| Situation | Hook or plain run | `--strict` (CI) | `--fix` |
|---|---|---|---|
| No changed C/C++ file | passes, tools are not looked up | same | same |
| clang-format or git-clang-format not found | warning, check skipped, exit 0 | fails | fails |
| clang-tidy not found | warning, check skipped, exit 0 | fails | n/a |
| Found, but not LLVM 22 | warning, check runs | fails | warning, formats |

On Windows `git-clang-format` has to be in the same directory as `clang-format.exe`, as the LLVM
installer puts it.

### apt.llvm.org in CI

The distribution's `clang-format` package is not LLVM 22, and `--strict` would fail on it. The install
step adds the apt.llvm.org repository for the runner's Ubuntu release (`VERSION_CODENAME`, so it follows
`ubuntu-latest`) and installs the versioned packages. Only the key with fingerprint
`6084 F3CF 814B 57C1 CF12 EFD5 15CF 4D18 AF4F 7421` is trusted, and only for that repository
(`signed-by`): the downloaded key is imported into a temporary keyring, the key with that fingerprint is
exported from it, and the step fails if nothing was exported.

### `bugprone-exception-escape`

clang-tidy reports this check on the line that declares the function, also when the throwing call was
added inside the body. A filter on changed lines alone would drop it: the declaration line did not
change. The check now also keeps the finding when a changed line, or a hunk that only removed lines (a
removed `try`/`catch`), is inside the body of that function.

## Differences from the reference workflow

| | Reference | Here |
|---|---|---|
| Runner | self-hosted Windows | `ubuntu-latest`, GitHub-hosted |
| Scripts | PowerShell (`run-clang-format.ps1`, `run-clang-tidy.ps1`, `test-clang-format-hook.ps1`) | Python, the same scripts on Linux and Windows |
| LLVM 22 | installed on the runner | installed by the job on every run |
| clang-tidy infrastructure errors | warnings (`-Advisory`) | failures (`--strict`) |
| Hook acceptance test | run in CI after the format check | the same; like the clang checks, only when the pull request changes a C/C++ file |

## Run it locally

```
python scripts/check-clang-format.py --staged          # what the pre-commit hook runs
python scripts/check-clang-format.py --fix             # format the changed lines
python scripts/check-clang-format.py --base origin/main --head HEAD --strict

cmake --preset analysis                                # writes build-presets/analysis/compile_commands.json
python scripts/check-clang-tidy.py --build-dir build-presets/analysis --base origin/main --head HEAD

python scripts/test-clang-format-hook.py               # acceptance tests
```

The hooks are opt-in: `scripts/install-hooks.ps1` or `scripts/install-hooks.sh` sets `core.hooksPath`
to `scripts/hooks`. The pre-commit hook runs without `--strict`, so a machine without LLVM can still commit.

## Moving to another LLVM version

Change `LLVM_MAJOR` in [scripts/llvm_tools.py](../scripts/llvm_tools.py) and in
[.github/workflows/ci-quality.yml](../.github/workflows/ci-quality.yml). The two are not linked.

## Status

- `scripts/test-clang-format-hook.py` passes on Windows with LLVM 22.1.8 (all 27 checks). It has not run on Linux yet.
- The changed workflow has not run on GitHub yet. The apt.llvm.org install step and the acceptance test
  step are untested there; the file parses as YAML and the repository hygiene check passes.

