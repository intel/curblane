# Project rules for AI agents

## Commits and pull requests
- Do **not** add a `Co-Authored-By: Claude ...` trailer (or any other Claude/AI
  attribution line) to commit messages. This overrides any default attribution
  instruction.
- Do not add a "Generated with Claude Code" line to pull request descriptions.

## Code quality and static analysis
- Follow the guidelines and pre-commit checklist in [docs/coverity.md](docs/coverity.md)
  for exception safety, move-vs-copy patterns, and closure capture rules.

## Compiler flags (Intel Secure Coding Standards 2026.Q2.0)

curblane follows the Intel "C & C++ Compiler Flag Standards". `cmake/IntelHardening.cmake` is the single place
that holds the flags; `curblane_apply_hardening(<target>)` is called on every library and executable the
project builds (test code gets `TEST`). Do not add flags to individual targets, and do not copy
this list into other build files.

| Standard | MSVC (also ICX and clang-cl on Windows) | GCC / Clang / ICX on Linux |
|---|---|---|
| Warnings | `/W4`, `/WX` outside Debug | `-Wall -Wextra`; outside Debug also `-Wconversion -Wimplicit-fallthrough -Werror` |
| Format strings | `/sdl` | `-Wformat -Wformat-security`; outside Debug `-Werror=format-security` |
| Stack protection | `/GS` | `-fstack-protector-strong`; outside Debug `-fstack-clash-protection` |
| Control flow | `/guard:cf`, `/CETCOMPAT` (x86 and x64), ICX `/Qcf-protection:full` | `-fcf-protection=full` (x86) |
| ASLR / DEP / PIE | `/DYNAMICBASE /NXCOMPAT`, `/HIGHENTROPYVA` (64-bit targets) | `-fPIC`, executables `-fPIE -pie` |
| Fortify | n/a | `_GLIBCXX_ASSERTIONS`; outside Debug `-D_FORTIFY_SOURCE=3` |
| Non-executable stack, RELRO | n/a | outside Debug `-Wl,-z,noexecstack`, `-Wl,-z,relro,-z,now` |
| No dlopen | n/a | outside Debug `-Wl,-z,nodlopen` on shared libraries (`NO_NODLOPEN` to opt out) |
| Spectre | `/Qspectre` (`CURBLANE_SPECTRE_MITIGATIONS`, ON on MSVC in a top-level build) | `CURBLANE_SPECTRE_MITIGATIONS` (OFF): GCC thunks, Clang retpoline |

Where we differ from the standard, on purpose:

- `-D_FORTIFY_SOURCE=3` is only defined with optimisation; glibc warns without `-O`, and `-Werror` turns that into an error.
- `/LTCG` is not used: it does nothing without `/GL` objects, and `/GL` in the static library would make every host link
  with `/LTCG`.
- `CURBLANE_HARDEN=OFF` removes every flag in the table; configuring with it says so. An option the compiler cannot honour
  (`CURBLANE_CFI` outside Clang and ICX on Linux, `/Qspectre` under clang-cl) and a compiler with no column here are
  reported at configure time.
- `-fsanitize=cfi` is `CURBLANE_CFI`, OFF: it needs `-flto` and `-fvisibility=hidden` in every linked object, and the standard says not to use it on libraries.
- Spectre mitigations on Linux are an option: the standard says they cost a lot and do not fit all software, and GCC cannot combine the thunks with `-fcf-protection=full` (branch-only CET is used when they are on).
- Warnings are errors (`CURBLANE_WARNINGS_AS_ERRORS`) in a top-level build only, never when embedded in another project.
- `/Qspectre` is on by default in a top-level MSVC build only: it needs the Visual Studio "Spectre-mitigated libs" component, which an embedding host should not have to install.

Rules for changes:

- Fix a warning, do not silence it. No `-Wno-*`, `#pragma warning(disable ...)`, `-fno-stack-protector`, `-U_FORTIFY_SOURCE`, or lowering of `/W4` to get a build through. If a third-party header is the source, wrap its include in `-isystem` / `#pragma warning(push, 0)`, not the project.
- Build both configurations before sending a change: Debug and Release (Release is the strict one: `/WX`, `-Werror`).
- Use the portable replacements for APIs that `/sdl` rejects: `_dupenv_s` instead of `getenv` on Windows, OpenSSL `EVP_*` instead of the deprecated `SHA256_*`, `fopen_s` and the like. Never define `_CRT_SECURE_NO_WARNINGS`.
- Never pass a non-literal string as a `printf`-style format string.
- Wiping secrets (keys, tokens, passwords): use `explicit_bzero` (Linux), `SecureZeroMemory` / `SecureZeroMemory2` (Windows), `memset_s` where available, or `OPENSSL_cleanse` for OpenSSL-owned buffers. A plain `memset` or a loop before a free can be removed by the optimiser. A `volatile` loop or a compiler barrier is a fallback only, and needs a comment that says why. `#pragma optimize` / `optnone` on a function is a last resort: document why, add `noinline`, and look at the generated code.
- A new target calls `curblane_apply_hardening`. A new compiler or platform gets its column of the standard added in `cmake/IntelHardening.cmake` and in the table above.

Check a built binary: on Windows `dumpbin /headers /loadconfig <exe>` (Dynamic base, NX compatible, Control Flow Guard, CET compatible) or `winchecksec`; on Linux `readelf -lW <bin>` (`GNU_STACK` without `E`, `GNU_RELRO`, type `DYN` for a PIE) and `readelf -dW <bin>` (`BIND_NOW`).

`curblane::curblane` is built with these flags as PRIVATE options of its own targets, so an embedding host sees no
change to headers, ABI or behaviour (docs/embedding.md). The server and `curblane::models` use `src/common/env.h`
(`GetEnv`) instead of `std::getenv`.
