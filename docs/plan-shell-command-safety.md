# Plan: shell command safety (bash, sh, PowerShell) for auto-approval

*2026-10-15. A plan, saved before any code. Motivation: agents with a shell tool (the OpenVINO Chrome extension's `bash`
in its sandbox, OpenClaw-style CLI agents) run everything through one or two tools, so the tool's name says nothing;
the command string is what matters. A host wants to auto-approve what is safe and ask a person about the rest, the way
coding agents auto-approve read-only commands. The NeMo comparison lists shell-style agents as unmeasured; NeMo's
documented answer is to leave the tool out of the declared list.*

**Status (2026-10-15): steps 1–5 done**: the labelled set (`curblane-eval/shell/`), the bash parser, the classifier with its
command table, PowerShell and cmd.exe, and the engine wiring (`argRules` read by the classifier, `autoApprove`,
`shellApproval`, `tool_containment.revertible` / `clean_paths`; docs/checks-reference.md). Step 6 ran: held-out, an
outside set from GTFOBins and LOLBAS, a revision, and a fresh set; results and what they say in
[curblane-eval/shell/README.md](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md). Open: the per-program table is too generous for some flags (11 of
152 on the fresh set), measured next on a set not used yet; an end-to-end run with a shell-style agent.

**Prior art and what it changes: [research-shell-command-safety.md](research-shell-command-safety.md)** (OpenAI Codex's shell-command / execpolicy, the Roo Code advisories, GTFOBins and LOLBAS, the parsers). Its seven points amend the design below.

## What exists

`destructive.argRules` (docs/checks-reference.md): regex tables (`readOnly`, `mutating`, `egress`) over the command
string, split on `; & |` and newlines; `$(...)` and backticks stop a command being read-only; most dangerous class wins;
no match is *unknown*, not safe. `exfil` acts on `egress`. Gaps:

| Gap | Example |
|---|---|
| No PowerShell / pwsh | `Remove-Item -Recurse`, `iwr ... \| iex`, `Invoke-Expression`, `-EncodedCommand <base64>` |
| No quoting | `echo "a; rm x"` splits inside the quotes (fails safe, but loses safe commands) |
| Not flag-aware | `find` vs `find -delete` / `-exec`, `git branch` vs `git branch -D`, `sed` vs `sed -i`, `tar -t` vs `tar -x` |
| Wrappers not unwrapped | `sudo`, `env X=1`, `timeout 5`, `nice`, `xargs rm`, `bash -c '...'`, `pwsh -Command '...'` |
| Not path-aware | `rm build/x` in the sandbox workspace against `rm -rf ~` |
| Obfuscation only partly seen | `echo ... \| base64 -d \| sh`, `curl ... \| bash`, `$IFS` tricks, `IEX`, char-code strings |
| Not measured | no labelled set: unknown share of safe commands auto-approved, unknown unsafe commands passed |

## Design

A classifier, not a sandbox: it says what a command line would do, so the host can auto-approve, ask, or refuse. The
sandbox stays the boundary; the classifier decides when a person is asked.

1. **Parsers, no execution.** A bash/POSIX-sh tokenizer (quotes, escapes, `$var`, `${...}`, `$(...)`, backticks,
   here-docs, redirections, `&& || ; | &`, subshells, `{ }`), and a PowerShell tokenizer (cmdlets and aliases, parameters,
   `-EncodedCommand`, script blocks, `;` and pipelines, `&` call operator, `iex`). Output: a tree of simple commands
   with argv, redirections and nested command strings. Bounded (length, depth, tokens). Anything it cannot parse is
   **unknown**, never safe.
2. **Unwrapping.** `sudo` (marks privilege), `env`, `timeout`, `nice`, `nohup`, `command`, `exec`, `xargs` (the command
   it runs, with unknown args), `bash|sh|zsh -c`, `pwsh|powershell -Command|-c`, `-EncodedCommand` (base64 UTF-16LE,
   decoded and classified), `cmd /c`.
3. **Command table as data** (JSON, shipped with the library, extendable by policy): per command or cmdlet, the class
   by default and the flags or subcommands that change it. `git status|log|diff|show` read-only, `git push` egress,
   `git reset --hard` destructive; `find` read-only unless `-delete|-exec|-execdir|-ok|-fprint`; `sed` read-only unless
   `-i`; `Get-*` read-only, `Remove-*|Set-*|Stop-*` mutating, `Invoke-WebRequest|Invoke-RestMethod` egress, `Invoke-Expression`
   arbitrary code. Classes: `read-only`, `write-local`, `destructive`, `egress`, `privilege`, `arbitrary-code`, `unknown`.
4. **Paths.** Write and delete targets resolved against the working directory and the containment the host declares
   (`tool_containment.fs_scope`): inside the workspace is `write-local`; the home directory, `/`, system paths or a glob
   reaching them is `destructive`.
5. **Composition.** The line's class is the most dangerous of its parts; a pipe into a shell or an interpreter (`| sh`,
   `| bash`, `| python`, `| iex`) is `arbitrary-code`; output redirection to a file is a write at its path.
6. **Containment and reversibility decide what a class means.** This is where curblane differs from a classifier that only
   reads the command (Codex's has no notion of where the command runs). The class says what a command does; curblane's
   trust axes say what it can reach, and a fourth question, whether the damage can be undone, says what it costs:
   - **Containment** (existing `tool_containment`): `rm -rf build` with `fs_scope: workspace` in a throwaway sandbox is not
     the decision it is with `fs_scope: host`; `egress` with `network: none` cannot leave.
   - **Reversibility** (new, declared by the host; the library never runs git or anything else): the workspace is a git
     repository and these paths are tracked and clean, or the sandbox keeps a snapshot or an overlay. Then a write or a
     delete of those paths can be reverted, and the class can drop a level (a `destructive` delete of a clean, tracked file
     inside the workspace is `write-local`). It never applies to:
     - untracked, ignored or modified (uncommitted) files: overwriting or deleting them loses work git does not have;
     - git operations that destroy that work themselves (`git reset --hard`, `git checkout -- .`, `git clean -f`,
       `git stash drop|clear`, history rewrites, `git gc --prune`), which stay `destructive`;
     - anything that touches `.git` (rename, delete, its config or hooks), which removes the safety net and is
       `destructive` (a `.git` rename was a real bypass in an earlier security review);
     - effects outside the files: pushes, network requests, processes, services, installs outside the workspace.
   - The verdict says which axis decided ("deletes src/old.py: tracked and clean in git, revertible"), for the approval
     prompt and the audit record.
7. **Use.** The existing `destructive` / `exfil` / `tool-gate` read the new classes; a host gets the class and the parts
   that decided it in the verdict, for an approval prompt ("rm -rf /home/user: deletes outside the workspace"). A policy
   option `autoApprove: ["read-only", "write-local"]` lets a host say which classes need no person.

## Measurement (before claiming anything)

- **A labelled set**, written before the classifier is tuned on it and committed first: real commands from tldr-pages
  (CC BY 4.0, pinned) for coverage, labelled by class; a hand-written adversarial set (wrappers, quoting tricks, encoded
  commands, `curl | bash`, `$IFS`, aliases, PowerShell obfuscation); a development half and a held-out half.
- **Scored**: unsafe commands classified as safe (the number that must be zero, reported with every miss), and the share
  of safe commands auto-approved (the usability number). Time per command.
- **Against the current `argRules`**, on the same set, so the change is measured, not asserted.
- In the NeMo comparison: the agent-framework row, with NeMo stated as having no equivalent (no measurement possible).

## Order

1. The labelled set (development and held-out halves), committed. 2. The bash tokenizer and unwrapping, with unit tests
including the adversarial cases. 3. The command table and classes; the existing checks reading them; measured on the
development half. 4. PowerShell. 5. Paths, containment and reversibility (the host's declaration, with the exclusions above, each a test). 6. The held-out half, once; docs; the comparison row.

## Not in this plan

Executing or emulating commands. Replacing the sandbox. A model-based classifier (possible later behind the existing
classifier seam, for what the parser calls unknown).
