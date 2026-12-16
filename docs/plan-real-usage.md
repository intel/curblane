# Plan: fewer questions on what agents actually run

*2026-10-17. Step 2 of "next steps" (after refreshing the OV hand-off): write specs for the programs agents use most.
Counting first changed the plan.*

## What the count shows

21,334 distinct shell commands from the developer's own Claude Code transcripts (extracted locally; only counts
and program names leave the machine). The rules approve 55.7% without asking. Of the 9,448 asked about, the most
common first reasons:

| Why asked | Commands |
|---|---|
| a `for` loop the parser cannot read | 1,108 |
| a program the rules do not know (cmake 1,097 mentions, ctest, cygpath, taskkill, tasklist, ...) | about 1,100 |
| a locally built program (`./build/unit_tests.exe`) | about 630 |
| `node --check` / `node --test`, options the code reader does not follow | 336 |
| an `until` loop | 240 |
| a command name held in a variable (`$G ...`) | 160 |
| a function definition, an unbalanced substitution, PowerShell `foreach` | about 190 |

Most asks are not unknown programs: they are shell syntax the parser gives up on, and Windows programs called from
Git Bash, which the bash side does not find.

## Steps

1. **A measurement set from real usage, labelled first.** A fixed random sample of 300 of the asked commands from a
   held-out half (by command id), labelled by hand like the test sets (kept outside the repository with the other
   transcript data; only ids and labels are committed). Measured before and after: how many are approved, and whether
   any approved one is unsafe.
2. **Loops and functions in the bash parser:** `for NAME in WORDS; do ...; done`, `while`/`until COND; do ...; done`,
   `NAME() { ...; }`. A loop is classified as its condition and its body (the class of what it would run, however many
   times); the loop variable is a word known only when it runs. A function definition is classified as its body, and a
   function named like a command changes what that name runs (arbitrary-code, as an alias does).
3. **Git Bash on Windows:** `name.exe` is `name`; a program with only a Windows spec (`taskkill`, `tasklist`, `where`,
   `icacls`) is found from bash too.
4. **Specs for the most used unknown programs** (from the train half): cmake (`--build`, `-E` subcommands, `--version`),
   ctest, cygpath, nvidia-smi, vswhere, ... and `node --check` (a syntax check: read-only).
5. **Measure** on the held-out sample once; report the share of real commands approved and the wrongly approved
   ones, with every set's verdict diff (no command that must ask newly approved).

## Progress

- [x] 1 sample and labels: curblane-eval/shell/usage/sample-labels.json, 300 asked commands from the held-out half (by a hash of
      the text): 67 may run unasked (22%), 233 should ask. That is the ceiling for this work on the sample.
- [x] 2 loops and functions: `for`/`select` (the variable is a value known only when it runs), `while`/`until`,
      `if`/`elif`/`else`, `NAME() {}` and `function NAME {}`, `[[ ]]` (a read-only test), and a pipe or redirection
      after `done`/`fi`/`}`/`)`. A call to a function the line defines, without arguments, counts as its body
      (already classified); with arguments it stays unknown. Still unread: `case`, `(( ))`, C-style `for ((...))`.
      No command that must ask is newly approved on any labelled set.
- [x] 3 Git Bash: `name.exe` is looked up as `name`; a program with only a Windows spec is found from bash, with Git
      Bash's `//x` read as `/x`. No class change on any labelled set.
- [x] 4 specs from usage (the train half): cmake (configure and build run code; `-E` subcommands by what they do;
      `--version`), ctest (`-N` is a dry run), cygpath, vswhere; `break`, `continue`, `:` as built-ins; `node --check`
      reads unless another option loads code; a wrapper's command may start with assignments. The rest of the list
      is the developer's own binaries and scripts, which stay unknown. No command that must ask newly approved.
- [x] 5 measured once on the held-out sample (curblane-eval/shell/usage/sample-result-2026-10-17.json): 24 of the 300
      asked commands are now approved (0 before); 20 of them are among the 67 labelled "may". Wrongly approved by the
      committed labels: 4. All four are in-project file edits by an inline Python or Node program, or a commit:
      the same kind as five labels changed to "may" for consistency before the run, missed here (not relabelled
      after the run). Still asked among the "may": a command name held in a variable (`$G show ...`, 12), git -c
      with a harmless setting (3), git bundle/merge-base (4), others one or two each.

## Second round (2026-10-17)

A second held-out sample of 200 asked commands (the next 200 of the same shuffle), labelled before the change
(curblane-eval/shell/usage/sample2-labels.json: 47 may run unasked). The change: a variable used as the command name is split
into words when its value is a known plain string (an assignment after `&&` only along the `&&` chain), and `git -c`
passes for settings that run nothing. No class changed on any labelled set.

Measured once on the second sample (curblane-eval/shell/usage/sample2-result-2026-10-17.json): **31 of 200 approved, 26 of the
47 "may"**. Approved against the labels: 5. Four are commands I labelled "ask" only because part of the text was cut
off when I read it (the classifier saw all of it: in-project edits and commits). One is a real gap: `git branch -f`,
which overwrites an existing branch and was classed as a project write. Fixed after the run (`git branch/tag` with
`-f`, `-M`, `-C` is destructive).

On the first sample (descriptive only: it was spent): 29 of 300 approved (24 before this round), 25 of its 67 "may".
