#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Run clang-tidy on changed C++ translation units and fail only on diagnostics
falling on changed (non-moved) lines.

Examples:
    python3 scripts/check-clang-tidy.py --build-dir build-analysis --base origin/main --head HEAD --strict
    python3 scripts/check-clang-tidy.py --build-dir build-presets/analysis --staged
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

TU_EXTS = {".c", ".cc", ".cpp", ".cxx"}
HDR_EXTS = {".h", ".hh", ".hpp", ".hxx"}
EXCLUDED_PREFIXES = ("third_party/",)
EXCLUDED_EXACT = {
    "src/curblane/hidden_text_ranges.h",
    "tests/data/safe_regex_cases.inc",
}

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
DIAG_RE = re.compile(r"^(?P<file>(?:[A-Za-z]:)?[^:\n]+):(?P<line>\d+):(?P<col>\d+):\s+(?P<sev>warning|error|note):")


def find_clang_tidy() -> str | None:
    env_dir = os.environ.get("CURBLANE_LLVM_BIN_DIR")
    exe_suffix = ".exe" if os.name == "nt" else ""
    if env_dir:
        p = pathlib.Path(env_dir) / f"clang-tidy{exe_suffix}"
        if p.is_file():
            return str(p)
    found = shutil.which("clang-tidy") or shutil.which("clang-tidy-18")
    if found:
        return found
    if os.name == "nt":
        vswhere = pathlib.Path(os.environ.get("ProgramFiles(x86)", "")) / (
            "Microsoft Visual Studio/Installer/vswhere.exe"
        )
        if vswhere.is_file():
            r = subprocess.run(
                [str(vswhere), "-all", "-sort", "-products", "*", "-find", r"VC\Tools\Llvm\x64\bin\clang-tidy.exe"],
                capture_output=True,
                text=True,
            )
            for line in r.stdout.splitlines():
                if pathlib.Path(line.strip()).is_file():
                    return line.strip()
    return None


def norm_rel(repo: pathlib.Path, path_str: str) -> str:
    p = pathlib.Path(path_str)
    try:
        rel = p.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        rel = path_str.replace("\\", "/")
    return rel.lower() if os.name == "nt" else rel


def collect_changed_lines(repo: pathlib.Path, staged: bool, base: str, head: str) -> dict[str, set[int]]:
    """Return mapping of repo-relative path -> set of 1-based added/modified line numbers,
    ignoring blocks git detects as moved."""
    cmd = [
        "git",
        "-c",
        "core.quotepath=false",
        "diff",
        "--unified=0",
        "--color=always",
        "--color-moved=blocks",
        "--color-moved-ws=allow-indentation-change",
    ]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(f"{base}...{head}")
    else:
        cmd.append("HEAD")

    raw = subprocess.check_output(cmd, cwd=repo, text=True, errors="replace")
    changed: dict[str, set[int]] = {}
    cur_file: str | None = None
    cur_line = 0

    for line in raw.splitlines():
        plain = ANSI_RE.sub("", line)
        if plain.startswith("+++ b/"):
            rel = plain[6:]
            if rel in EXCLUDED_EXACT or any(rel.startswith(p) for p in EXCLUDED_PREFIXES):
                cur_file = None
            else:
                cur_file = rel.lower() if os.name == "nt" else rel
            continue
        if plain.startswith("+++ "):
            cur_file = None
            continue
        if cur_file is None:
            continue

        m = HUNK_RE.match(plain)
        if m:
            cur_line = int(m.group(1))
            continue
        if plain.startswith("+") and not plain.startswith("+++"):
            # git colors moved-new lines in cyan/yellow (36/96/33/93) vs normal green (32/92).
            is_moved = bool(re.search(r"\x1b\[(?:1;)?(?:36|96|33|93)m", line))
            if not is_moved:
                changed.setdefault(cur_file, set()).add(cur_line)
            cur_line += 1
        elif not plain.startswith("-"):
            cur_line += 1

    return changed


def load_compile_db(repo: pathlib.Path, db_path: pathlib.Path) -> dict[str, str]:
    entries = json.loads(db_path.read_text(encoding="utf-8"))
    by_rel: dict[str, str] = {}
    for e in entries:
        f = pathlib.Path(e["file"])
        if not f.is_absolute():
            f = pathlib.Path(e["directory"]) / f
        by_rel[norm_rel(repo, str(f))] = str(f.resolve())
    return by_rel


def find_header_consumers(repo: pathlib.Path, header_rel: str, db_tus: dict[str, str]) -> list[str]:
    stem = header_rel
    for prefix in ("include/", "src/curblane/", "src/server/", "src/memory/"):
        if stem.startswith(prefix):
            stem = stem[len(prefix) :]
            break
    inc_re = re.compile(rf'^\s*#\s*include\s*[<"](?:[^>"]*/)?{re.escape(stem)}[>"]', re.M)
    matched: list[str] = []
    for rel, full in sorted(db_tus.items()):
        try:
            text = pathlib.Path(full).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if inc_re.search(text):
            matched.append(rel)
            if len(matched) >= 4:
                break
    return matched


def filter_diagnostics(repo: pathlib.Path, output: str, changed_lines: dict[str, set[int]]) -> list[str]:
    kept: list[str] = []
    keeping = False
    for line in output.splitlines():
        m = DIAG_RE.match(line)
        if m:
            sev = m.group("sev")
            if sev == "note":
                if keeping:
                    kept.append(line)
                continue
            rel = norm_rel(repo, m.group("file"))
            lineno = int(m.group("line"))
            keeping = lineno in changed_lines.get(rel, set())
            if keeping:
                kept.append(line)
        elif keeping and not re.match(r"^(\d+ (?:warnings?|errors?) generated|Suppressed|Use -header-filter)", line):
            kept.append(line)
    return kept


def main() -> int:
    parser = argparse.ArgumentParser(description="Run clang-tidy on changed C++ lines.")
    parser.add_argument("--build-dir", required=True, type=pathlib.Path, help="Build dir with compile_commands.json")
    parser.add_argument("--staged", action="store_true", help="Inspect staged changes")
    parser.add_argument("--base", default="", help="Base ref to diff against --head")
    parser.add_argument("--head", default="HEAD", help="Head ref (default: HEAD)")
    parser.add_argument("--strict", action="store_true", help="Fail on infrastructure errors")
    args = parser.parse_args()

    repo = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    changed_lines = collect_changed_lines(repo, args.staged, args.base, args.head)
    cpp_changed = {
        k: v
        for k, v in changed_lines.items()
        if v and pathlib.Path(k).suffix.lower() in (TU_EXTS | HDR_EXTS)
    }
    if not cpp_changed:
        print("clang-tidy: no changed C/C++ lines.")
        return 0

    tidy_bin = find_clang_tidy()
    if not tidy_bin:
        msg = "clang-tidy not found (set CURBLANE_LLVM_BIN_DIR or install clang-tidy)."
        print(f"[{'FAIL' if args.strict else 'WARN'}] {msg}", file=sys.stderr)
        return 1 if args.strict else 0

    db_path = args.build_dir / "compile_commands.json"
    if not db_path.is_file():
        msg = f"compile_commands.json not found at {db_path}."
        print(f"[{'FAIL' if args.strict else 'WARN'}] {msg}", file=sys.stderr)
        return 1 if args.strict else 0

    db_tus = load_compile_db(repo, db_path)
    tus_to_check: list[str] = []
    seen: set[str] = set()
    for rel in sorted(cpp_changed):
        ext = pathlib.Path(rel).suffix.lower()
        if ext in TU_EXTS:
            if rel in db_tus and rel not in seen:
                seen.add(rel)
                tus_to_check.append(rel)
        elif ext in HDR_EXTS:
            for consumer in find_header_consumers(repo, rel, db_tus):
                if consumer not in seen:
                    seen.add(consumer)
                    tus_to_check.append(consumer)

    if not tus_to_check:
        print("clang-tidy: no changed translation units found in compile_commands.json.")
        return 0

    extra_args = [
        "--extra-arg-before=-Wno-unknown-warning-option",
    ]

    failures = 0
    infra_errors = 0
    for rel in tus_to_check:
        full_tu = db_tus[rel]
        print(f"clang-tidy: checking {rel} ...")
        res = subprocess.run(
            [tidy_bin, "-p", str(args.build_dir), "--quiet", *extra_args, full_tu],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        findings = filter_diagnostics(repo, combined, cpp_changed)
        if findings:
            failures += 1
            print(f"[FAIL] clang-tidy findings on changed lines ({rel}):", file=sys.stderr)
            print("\n".join(findings), file=sys.stderr)
        elif res.returncode != 0 and ("Error while processing" in combined or "error:" in combined):
            infra_errors += 1
            print(f"[WARN] clang-tidy exited {res.returncode} on {rel}:\n{combined.strip()}", file=sys.stderr)

    if failures:
        print(f"[FAIL] clang-tidy reported issues in {failures} translation unit(s).", file=sys.stderr)
        return 1
    if args.strict and infra_errors:
        print(f"[FAIL] clang-tidy hit {infra_errors} infrastructure error(s) (--strict).", file=sys.stderr)
        return 1

    print(f"clang-tidy: clean on changed lines ({len(tus_to_check)} TU(s) checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
