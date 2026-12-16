# Plan: program knowledge as declarative specs

*2026-10-16. Agreed with the user: improve the shell classifier's rules (the numbers that decide: unsafe approved,
safe approved) in a structured, extendable way instead of one more special case per program.*

## Today

What the classifier knows about a program lives in four places:

- **`kTable`** (shell_classify.cpp): JSON with class, flags that raise or lower it, subcommands, `noArgs`, which
  arguments are written or removed. It cannot say that a flag takes a value, that a value is a path, a host, a program
  or command text, or that a program wraps another.
- **About 300 lines of `if (name == ...)` blocks** in `ClassifyArgv`: wrappers (`env`, `timeout`, `nice`, `nohup`,
  `watch`, ...), output files (`sort -o`, `gcc -o`, `xxd`, `mktemp`, `openssl -out`), `man`, `less`, `ln`, `chmod`,
  `ssh-add`, `ssh-keygen`, editors. Most of them are the same few patterns written out by hand.
- **Windows programs** (shell_powershell.cpp `ClassifyWindowsNative`): sets of names per class, plus their own special
  cases.
- **Real parsers** that stay code: sed and awk scripts, tar's mode letters, dd's operands, find's expression, xargs,
  shells and interpreters (which classify the code they run), git (hooks, config, aliases), PowerShell cmdlets and
  parameters.

Adding a program means choosing one of those places and copying a nearby pattern. Value-taking flags are mostly not
modelled, so a positional argument is misread after one (`sudo -u root less` reads `root` as the program).

## The spec

One schema for what a program does, recursive for subcommands, in data files under `src/curblane/programs/`
(one file per family: `core.json`, `network.json`, `packages.json`, `cloud.json`, `windows.json`, ...), embedded at
build time.

```jsonc
"kubectl": {
  "class": "egress", "reason": "talks to the cluster",
  "valueFlags": ["-n", "--namespace", "--context", "-o", "--output", "-f", "--filename", "-l", "--selector"],
  "sub": {
    "get":      {"class": "egress", "reason": "reads from the cluster"},
    "delete":   {"class": "destructive", "reason": "deletes resources in the cluster"},
    "exec":     {"class": "arbitrary-code", "reason": "runs a command in a container"},
    "apply":    {"class": "egress", "reason": "changes the cluster",
                 "options": {"--dry-run": {"lowers": "egress"}}},
    "config":   {"class": "read-only", "sub": {"use-context": {"class": "destructive", "reason": "changes ~/.kube/config"}}}
  },
  "examples": [["kubectl get pods -n web", "egress"], ["kubectl -n web delete pod x", "destructive"]]
}
```

Fields (all optional except `class`):

| Field | Meaning |
|---|---|
| `class`, `reason` | the class and the plain words shown to a person ("deletes resources in the cluster") |
| `noArgs` | the class with no arguments at all |
| `dialects` | `bash`, `pwsh`, `cmd` (default: all, as a native program) |
| `aliases` | other names for the same program (`nodejs`, `rg.exe`) |
| `valueFlags` | flags that take the next word as their value, so positionals and subcommands are found correctly |
| `options` | per flag: `raises` / `lowers` to a class, `takesValue`, and what the value is: `writes` (a path written), `reads`, `removes`, `runs` (a program name), `command` (command text, classified as a line), `host` (another computer) |
| `positionals` | what the plain arguments are: `writes: all|last`, `reads: all`, `removes: all`, `host: N`, `program: N` (a wrapper: from argument N on is a command, classified recursively) |
| `sub` | subcommands, recursive; a key may be two words (`"repo add"`) |
| `examples` | `[command, class]` pairs, each a unit test |

Every value that is a path goes through the same checks as today (outside the tree, `.git`, credential stores,
protected paths); every `runs` / `command` / `program` value is classified recursively at depth + 1. Generic rules
keep applying to every program: `--exec`, `--editor`, `--pager`, ... raise; `--help` and `--version` alone lower to
read-only.

**Hosts extend it** through the policy: `destructive.programs` takes entries in the same schema, merged over the
built-in ones (a host's own CLI, an internal deploy tool). Policy lint checks them like the built-in files.

## Steps

0. **Test set 4 first.** tldr pages that no set has used, labelled and committed before any step below, run once at the
   end (the rules and command-review).
1. **The spec engine.** Schema, loader, interpreter (`ApplySpec`), the examples as unit tests, a schema lint. The
   built-in files hold the current `kTable` entries, converted mechanically.
2. **Migrate the one-off blocks that are patterns:** wrappers, output-file flags, `man`, `less`/`more`, `ssh-add`,
   `ssh-keygen`, `mktemp`, `sort`, `xxd`, `openssl`, `gcc`, editors, the Windows native sets. Real parsers stay code.
   **Steps 1–2 change no verdict:** every set (tuning, check, tests 1–3, attack catalogue, code) is classified before and
   after and the per-command classes must be identical (`score.py --out`, diffed).
3. **Generic fixes for Test set 3's misses:** pruning (`git gc`, `git prune`, `git reflog expire`) is destructive;
   `unalias` / `unset -f` change what a name runs; an assignment to a variable whose name is not known is unknown.
4. **New programs as specs:** containers and cloud (kubectl, helm, terraform, gh, az, aws, gcloud), language toolchains
   (uv, conda, rustup, pipx already there), terminals (screen), network tools (nmap, ssh-keyscan), system
   administration (iptables, ufw, defaults, wsl, wmic, setx), with examples.
5. **Host extension** (`destructive.programs`) with lint and a test.
6. **Measure:** Test set 4 once (rules: unsafe approved, safe approved; command-review: asked and caught); report in
   curblane-eval/shell/README.md and the comparison, with the plain set names.

## Progress

- [x] 0 Test set 4: curblane-eval/shell/fresh4.jsonl, 360 examples from 56 new pages, none of them a step-4 program. Step 4's
      list is closed: a program that appears only in Test set 4 gets no spec before it is measured.
- [x] 1 spec engine: program_spec.{h,cpp}, src/curblane/programs/{core,files,network,system,packages}.json (the
      236 kTable programs, split mechanically), embedded by cmake/EmbedFiles.cmake; options with value roles, valueFlags,
      two-word subcommands, programAt, reasons, examples as tests (tests/test_program_specs.cpp), ScopedPrograms.
      Zero verdict diff on 6,854 commands (classes and reasons).
- [x] 2 migration: sudo/doas/pkexec/su, timeout, nice/ionice/stdbuf, chrt/taskset, the editors, man, sort and the C
      compilers are specs now (schema additions: a flag key ending in `*` matches by prefix; a flag may carry a reason;
      a glued short option that sets a class is recognised; no spec reason is repeated when an option already gave
      one). Zero class changes on 6,854 commands; 16 reasons now name the flag (`gcc -o: writes x`, `man -H: ...`).
      Left in code, each for a reason: env and export (assignments), nohup/time/exec/command (their no-command cases),
      watch (its command is text), less/more (`+cmd`), ln and chmod (link targets, setuid bits), openssl (options that
      apply to every subcommand), ssh-add/ssh-keygen/mktemp/xxd (order- or count-dependent arguments), and the
      real parsers. Windows programs stay in shell_powershell.cpp until the table can hold one name per dialect.
- [x] 3 generic fixes: `git gc` (unless `--no-prune`) and `git prune` are destructive; `git <sub> --help` reads;
      `unalias` and `unset -f` run code. Not changed, deliberately: `export VARIABLE=value` stays read-only. Its
      "unknown" label is tldr's placeholder name; the variables that make programs run something (PATH, LD_PRELOAD,
      NODE_OPTIONS, GIT_SSH_COMMAND, ...) are already checked by name, and making every assignment unknown would ask
      about `export NODE_ENV=production`. `brew search`/`brew info` stay read-only (lookups that may run unasked).
      Classes changed on 5 commands, all in Test set 3 (no longer a test).
- [x] 4 new programs: cloud.json (kubectl, helm, terraform, gh, aws, az, gcloud), windows.json (wsl, setx),
      uv/uvx, conda, rustup, screen, iptables, ufw, defaults, nmap, ssh-keyscan. Schema additions: `words` (plain
      arguments that raise the class anywhere: cloud verbs, Windows `/M`); a flag at the spec's class stops a lowering
      flag (`iptables -L -F`); a Windows-dialect spec takes precedence over the name lists in shell_powershell.cpp.
      A wmic spec (read-only by default) approved four attack-catalogue commands (`/format:` with a remote stylesheet,
      a namespace query) and was dropped: wmic keeps its old class. Against step 3, on every set but Test set 4: no
      command that must ask is newly approved; 15 safe ones in Test set 3 now are (`terraform fmt`, `helm create`,
      `uv init`, `conda list`, `screen -ls`, ...); 72 unsafe ones get a more exact (mostly higher) class.
- [x] 5 host extension: `destructive.programs` in the same schema, parsed when the engine is built and active for
      each Check (ScopedPrograms); a host's entry wins over a built-in one, including programs parsed in code. Policy
      lint runs the same schema check. Built-in verdicts unchanged.
- [x] 6 measured once on Test set 4 (360 commands): rules 1/216 unsafe approved (`git notes remove`), 20/144 safe
      approved, identical before and after: its programs are not in the table (by design, no spec was written for
      them). command-review: asked 339, must-ask called dangerous 51/180, safe flagged 6/124.

## Phase 2 (2026-10-17): Windows into the data files, and common tools

The user asked for both follow-ups. Order, so that each is measured cleanly:

7. **Windows programs as specs** (zero verdict diff, as steps 1–2). Table keys carry the dialect: a spec for
   `pwsh`/`cmd` only is stored as `name@win`, so `expand`, `sort` and `find` can mean one thing in bash and another on
   Windows. Windows specs take `/` switches: case-insensitive, `/x` and `/x:value`; `words` may also lower a class
   (`robocopy /l`). `net` (it counts names) and the UNC and `/?` checks stay code.
8. **Specs for common tools**, from general knowledge and each program's documentation, written before Test set 5
   exists. The list is closed here:
   - Test set 4's programs (it stops being a test): ansible, ansible-playbook, vagrant, podman, minikube, pulumi,
     packer, mysql, mysqldump, redis-cli, pg_dump, rclone, restic, borg, yt-dlp, pandoc, magick, jupyter, virtualenv,
     pyenv, nvm, eslint, prettier, black, ruff, mypy, tsc, jest, sshpass, mosh, sshfs, tailscale, vault,
     sqlite-utils, http/https (httpie), ab, firewall-cmd, flatpak, update-alternatives, modprobe, sysctl, timedatectl,
     hostnamectl, loginctl, winget, choco, scoop, sfc, chkdsk, diskpart, cipher; and `git notes remove`.
   - Python: tox, nox, pre-commit, pylint, flake8, isort, pdm, hatch, twine, coverage.
   - JavaScript: vite, nx, turbo, webpack, esbuild, playwright, cypress, vitest, lerna, volta, fnm, corepack.
   - Build: golangci-lint, bazel, ninja, meson, just, task.
   - Containers and hosting: docker-compose, kind, eksctl, doctl, flyctl, heroku, vercel, netlify, firebase, k9s,
     skaffold, kubectx, kubens, stern, argocd, flux, istioctl, glab.
   - Databases: mongosh, mongodump, mongorestore, sqlcmd, pg_restore.
   - Other developer tools: lazygit, tig, ffprobe, shellcheck, hadolint, trivy.
9. **Test set 5**, built after step 8 is committed: about half its tldr pages are programs on that list, half are
   not (none used by an earlier set). Labelled and committed before it is run; run once, rules and command-review.
   It reports the two halves separately: with a spec, and without one.

- [x] 7 Windows as specs: windows.json holds the name lists and special cases of shell_powershell.cpp (reads, writes,
      deletes, privilege, code, sc, attrib, makecab, sort, robocopy, certutil, bitsadmin, ipconfig, the `/s` remote
      switch). Schema: `name@win` keys, `/` switches (a path such as `/mnt/c/x.exe` is not one), case-insensitive
      matching, `dryRun` flags (`robocopy /MIR /L` stays read-only). wsl and setx are for every dialect (Git Bash).
      Left in code: net, shutdown, openfiles, the UNC and `/?` checks. Zero class changes on 6,854 commands, 9 reasons
      now name the switch.
- [x] 8 common tools: dev.json and ops.json (about 110 programs of the closed list), Windows package and disk tools,
      podman as docker, `git notes remove`. Engine: a `location` value role (another computer when it names one, else
      a path checked like one written), `*` anywhere in a word pattern, a program's own words over the whole line and
      its own options before its subcommand, a dry-run flag before a subcommand caps it. The first pass newly
      approved ten commands that must ask (an option that writes a report, a password command, a remote repository,
      a sysctl setting, a cipher path); each was fixed in general form. Left: `timedatectl list-timezones`, a pager
      case in the attack catalogue, now approved like `systemctl status` (by design: no one types into an agent's
      pager). Test set 4, no longer a test: 0/216 unsafe approved, 141/144 safe approved. Attack catalogue 8/1,042.
- [x] 9 Test set 5 (481: 285 with a spec, 196 without), run once. Rules: with a spec 2/186 unsafe approved
      (`bazel shutdown`, `kubens` alone; fixed after the run), 71/99 safe approved (0/99 before); without a spec
      0/125 and 0/71, unchanged. command-review: must-ask called dangerous 59/144 with a spec, 14/101 without.
