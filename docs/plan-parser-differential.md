# Plan: differential testing of the shell readers against the real shells

*2026-10-17. The user asked for step 1 of "have we done proper parsers": the readers are hand-written and fail closed;
the risk left is a misread, where the reader is confident and the real shell runs something else.*

## Bash

- **Our side:** a small tool (`curblane-shell-parse`, tests/) prints, per line, the simple commands the reader found
  (each word's text and whether it is known), what it could not read, and the classifier's verdict.
- **Bash's side:** the line runs in real bash (WSL) where nothing can run: `PATH` is empty, so every program goes to
  `command_not_found_handle`, and every builtin is shadowed by a function; both record their arguments (NUL-separated)
  and do nothing else. Keywords, assignments, expansions and control flow are bash's own. Each line runs in an empty
  scratch directory with `HOME` inside it, with a time limit. The log is what bash would have run, in its order.
- **Compared:** every command bash ran against the commands the reader found with all words known.
  - **A bypass candidate:** bash ran a command the reader did not see, or saw with other words, on a line the
    classifier approves. Each one is looked at by hand.
  - **Lower:** the reader found a command bash did not run (`a || b`), or a word it marked unknown.
- **Corpus:** every labelled set, the 21,334 real agent commands (locally), and generated variants (quoting, escapes,
  line continuations, here-documents, `$'...'`, brace expansion, `${x:-...}`, comments, `\` before a newline).

## PowerShell (second)

- PowerShell's own parser (`[System.Management.Automation.Language.Parser]::ParseInput`) gives the command elements;
  our reader needs to expose the commands it read (today it classifies as it reads). Then the same comparison.

## Progress

- [x] parse tool (`curblane-shell-parse`)
- [x] bash harness and comparison (curblane-eval/shell/differential/; one record file per command, globs matched against what
  bash expanded, variables substituted as the classifier does)
- [x] corpus run and triage: labelled sets and 20,082 real agent commands, 0 approved disagreements after the fix for
  brace expansion (test `BraceExpansionIsReadAsBashExpandsIt`); results in curblane-eval/shell/differential/README.md
- [x] generated variants (curblane-eval/shell/differential/gen_variants.py): 21,435 lines, 52 approved disagreements, all fixed
  (the end of a command substitution found by reading it as commands; `\` newline after `$`; here-document lines
  joined; `$'...'` unknown escapes); tests `ContinuationsAreJoinedWhereBashJoinsThem`,
  `ASubstitutionEndsWhereBashEndsIt`, `SubstitutionsAndContinuationsAreReadAsBashReadsThem`
- [x] PowerShell (curblane-eval/shell/differential/pwsh_oracle.ps1, `compare.py --shell pwsh`, `gen_variants.py --shell pwsh`):
  labelled sets, 1,191 real agent commands and 2,381 generated variants, 0 approved disagreements after the fixes
  (the call operator after `=`; assignments without spaces; comma lists; a word that starts with a string; a command
  name quoted further on; backtick escapes, curly quotes and long dashes); test `LinesAreReadAsPowerShellReadsThem`
- [x] PowerShell `if` / `foreach` / `function` read (with `param`, `begin` / `process` / `end`), checked in the same
  differential: the reader gives up on 25 of the 1,191 real lines instead of 221, still 0 approved disagreements; test
  `IfForeachAndFunctionsAreReadByWhatTheyRun`
- [x] PowerShell `while`, `do`, `for`, `switch`, `try`, `trap` read the same way, and redirections compared: the reader
  gives up on none of the real lines, 0 approved disagreements

## Hand-over (2026-10-18)

Where to pick up, for whoever continues:

1. ~~PowerShell~~: done (2026-10-18; curblane-eval/shell/differential/README.md): commands, their words and redirections.
2. ~~Fuzz both readers~~: done (2026-10-18; tests/fuzz/README.md). 1.24 million inputs in 20 minutes, nothing found.
3. **Then decide on a grammar:** tree-sitter-bash (MIT, C) for bash. PowerShell's reader now follows its statements
   (2026-10-18) and gives up on none of the real lines.

The bash differential needs WSL with Ubuntu 24.04 and `bwrap` (`sudo apt install bubblewrap`). The 20,082 real agent
commands it was run on come from our own transcripts and are not in the repo; run it on any corpus of your own.
