# Shell command safety: prior art

*2026-10-15. Research for [plan-shell-command-safety.md](plan-shell-command-safety.md): what exists, what it teaches, what
may be reused under which licence. Primary sources were read where marked; the rest is from search results and is marked
as not verified.*

## Coding agents that auto-approve shell commands

### OpenAI Codex CLI (Apache-2.0): the closest prior art (read)

[`codex-rs/shell-command`](https://github.com/openai/codex/tree/main/codex-rs/shell-command) and
[`codex-rs/execpolicy`](https://github.com/openai/codex/tree/main/codex-rs/execpolicy):

- **Parsing with tree-sitter.** Codex moved from `shell-quote` (its TypeScript CLI) to tree-sitter-bash so that a line
  joined with `&& || ; |` is checked as a set of individually checked commands (openai/codex PR #1668, from search; the
  module structure is read). PowerShell is parsed with tree-sitter too (`powershell_tree_sitter.rs`), and a subprocess
  running PowerShell's own parser (`powershell_parser.ps1`) is kept **as a test oracle only**, not in production.
- **Wrappers, bounded.** A command nested in a wrapper or in `sh -c` is classified recursively, to a depth of 8; deeper is
  dangerous (`MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH`).
- **Executable names normalised per platform.** `/usr/bin/rm` is `rm`; on Windows the drive prefix and `.exe .cmd .bat
  .com` are dropped and the name lowercased.
- **Windows rules** (`windows_dangerous_commands.rs`): `Start-Process` / `saps` / `Invoke-Item` / `ii` (especially with a
  URL), `Set-Alias` / `New-Alias` / `Set-Item` / `New-Item` (aliases can redirect later commands), `cmd /c` and `/r`,
  `del` / `erase` / `rd` / `rmdir` with force, recursive or quiet flags, `Remove-Item` with `-Force`, `mshta` and
  `explorer` with a URL, browser launches with a URL, `ShellExecute` / `Shell.Application`, and **operators glued to a
  word** (`echo hi&del` is split into `echo hi`, `&`, `del`).
- **Git hardened** (PR #10258, from search): branch deletion, force and delete pushes, output-file flags and `-c` config
  overrides no longer auto-approve.
- **A policy language** (`execpolicy`): `prefix_rule(pattern=[...], decision=allow|prompt|forbidden, justification=...,
  match=[...], not_match=[...])`. The `match` / `not_match` examples are **checked when the policy loads**, so a rule
  carries its own unit tests; `justification` is shown in the approval prompt. `host_executable(name, paths)` limits which
  absolute paths a basename rule covers.

### Roo Code (Apache-2.0): what goes wrong (advisories, from search; not verified against the code)

- CVE-2026-30307: regex parsing of the command missed `$(...)` and backticks: `git log --grep="$(cmd)"` was approved as
  `git log`.
- CVE-2026-63108: a substitution nested in a parameter-expansion default (`${x:-$(cmd)}`) slipped past, because expansions
  were replaced before substitutions were looked for.
- CVE-2026-82536: the pipe was missing from the disallowed operators, so `allowed | denied` was approved as a whole.

All three are test cases for this work.

### Gemini CLI (Apache-2.0) (docs, from search)

Restriction by `tools.core: ["run_shell_command(git)"]`, a match on the command's first word; an advisory fixed in 0.39.1
where `--yolo` ignored the allowlist. The lesson the other projects also teach: **every** segment of a line must be
checked, not the first word.

### Others (from search, not verified)

- **aegish**: a shell that screens commands with static analysis and then an LLM (allow / warn / block); evaluated on
  676 harmful commands drawn from GTFOBins and 496 harmless ones.
- **sh-guard**: a "semantic shell command safety classifier for AI coding agents" using tree-sitter-bash, intent and scope
  analysis and pipeline taint tracking.
- **A command-line risk classification paper**: a transformer classifier for Bash and PowerShell commands trained on
  production commands (no date confirmed).
- LangChain `deepagents-cli` `is_shell_command_allowed`: executable-name allowlist, rejects substitutions and redirects.

## Catalogues of what an ordinary command can do

- **[GTFOBins](https://github.com/GTFOBins/GTFOBins.github.io)** (GPL-3.0): Unix programs that can run a shell, read or
  write files, or move data when allowed to run: `find -exec`, `awk 'BEGIN {system(...)}'`, `less` then `!`, `tar
  --checkpoint-action`, `git -c core.pager=...`, `vim -c ':!...'`, `env`, `xargs`. **The lesson: a "read-only" command is
  read-only only with its arguments checked.**
- **[LOLBAS](https://github.com/LOLBAS-Project/LOLBAS)** (GPL-3.0): the Windows counterpart (`certutil -urlcache`,
  `mshta`, `rundll32`, `regsvr32`, `bitsadmin`, ...).
- **[Revoke-Obfuscation](https://github.com/danielbohannon/Revoke-Obfuscation)** (Apache-2.0): detecting obfuscated
  PowerShell from its syntax tree (character and token statistics); a source of features for "this is obfuscated:
  unknown".
- **[SigmaHQ](https://github.com/SigmaHQ/sigma)** detection rules (Detection Rule License): patterns for encoded
  PowerShell, download cradles (`iwr ... | iex`), `-EncodedCommand`.

## Parsers

- **[tree-sitter-bash](https://github.com/tree-sitter/tree-sitter-bash)** (MIT): what Codex and sh-guard use.
- **[mvdan/sh](https://github.com/mvdan/sh)** (BSD-3-Clause): a full POSIX/Bash parser in Go (`shfmt`).
- PowerShell's own parser (`System.Management.Automation.Language.Parser`), available wherever `pwsh` is.

## What this changes in the plan

1. **Known-safe plus known-dangerous, everything else asks.** Codex's shape: an allowlist with argument checks, a
   denylist, unknown prompts. The classes in the plan stay; "unknown" is the default.
2. **Policy rules carry their own tests**, as `execpolicy` does: each command-table entry can list `match` / `notMatch`
   examples, checked at load (curblane's policy lint already refuses bad policies), and a `justification` for the
   approval prompt.
3. **Parsers as test oracles, not dependencies.** curblane keeps one dependency: a hand-written, bounded tokenizer in the
   library, checked in the test suite against tree-sitter-bash and against PowerShell's own parser on the labelled set
   (the way Codex keeps PowerShell's parser for tests only).
4. **Bounded recursion** for wrappers and nested shells (8, as Codex), deeper is unknown.
5. **The advisories above become regression tests**: substitutions inside double quotes and inside `${x:-...}`, pipes
   into denied commands, operators glued to words, first-word-only matching.
6. **Harmful commands for the evaluation from GTFOBins and LOLBAS**, fetched pinned at evaluation time and not committed
   (GPL-3.0), as aegish did; harmless ones from tldr-pages (CC BY 4.0).
7. **Reuse with attribution.** Codex is Apache-2.0, like curblane: its rule lists (Windows dangerous commands, git
   hardening) and test cases may be ported with a NOTICE entry; GTFOBins and LOLBAS (GPL-3.0) are used as data at
   evaluation time and as a reference for what to check, not copied into the library.
