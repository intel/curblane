# Contributing to Curblane

Thanks for your interest in improving Curblane. Contributions are welcome through issues and pull requests.

## Before you start

- For a substantial change to behavior, policy, or public API, open an issue or discussion first so the approach can be agreed before implementation.
- Keep changes focused. Include or update tests for behavior changes and update documentation when user-visible behavior or configuration changes.
- Do not include third-party code or data unless its license permits redistribution; update `NOTICE` where attribution is required.
- Report security vulnerabilities using the process in [SECURITY.md](SECURITY.md), not a public issue.

## Build and test

The project requires a C++20 compiler and CMake. The build scripts use Release by default.

On Linux or macOS:

```sh
scripts/build.sh Release
ctest --test-dir build --output-on-failure
scripts/build.sh Debug
ctest --test-dir build --output-on-failure
```

On Windows PowerShell:

```powershell
scripts\build.ps1 Release
ctest --test-dir build -C Release --output-on-failure
scripts\build.ps1 Debug
ctest --test-dir build -C Debug --output-on-failure
```

Run the repository hygiene check before submitting:

```sh
python scripts/check-repo-hygiene.py
```

For C/C++ changes, run the staged formatting check. The hooks are opt-in and can be installed with `scripts/install-hooks.sh` or `scripts/install-hooks.ps1`; the pre-commit hook checks staged lines, and the commit-message hook enforces the 80-column line limit.

## Developer Certificate of Origin

Curblane requires the Developer Certificate of Origin (DCO) version 1.1 for every commit submitted to the project. Sign off each commit by adding a `Signed-off-by` trailer with your real name and email address. The sign-off certifies that you have the right to submit the contribution under the project's open-source license, as described by the [DCO](https://developercertificate.org/).

Use `-s` when creating each commit:

```sh
git commit -s -m "Describe the change"
```

The trailer should look like this:

```text
Signed-off-by: Your Name <you@example.com>
```

If a pull request contains multiple commits, every commit must be signed off. The local commit-message hook checks line length only; it does not verify DCO trailers.

## Pull requests

- Explain the problem and the approach in the pull request description.
- List the tests and checks you ran, including any that could not be run.
- Keep generated files in sync with their generators and describe intentional generated-output changes.
- Ensure each commit has its DCO sign-off before requesting review.
