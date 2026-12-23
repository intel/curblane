#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Check or fix clang-format compliance on changed C/C++ lines only.

Examples:
    python3 scripts/check-clang-format.py --staged
    python3 scripts/check-clang-format.py --base origin/main --head HEAD
    python3 scripts/check-clang-format.py --fix
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys

import llvm_tools

CPP_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
EXCLUDED_PREFIXES = ("third_party/",)
EXCLUDED_EXACT = {
    "src/curblane/hidden_text_ranges.h",
    "tests/data/safe_regex_cases.inc",
}


def changed_cpp_files(repo: pathlib.Path, staged: bool, base: str, head: str) -> list[str]:
    if staged:
        cmd = ["git", "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]
    elif base:
        cmd = ["git", "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=ACMR", "-z", f"{base}...{head}"]
    else:
        cmd = ["git", "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=ACMR", "-z", "HEAD"]

    raw = subprocess.check_output(cmd, cwd=repo)
    files = [f.decode("utf-8", errors="surrogateescape") for f in raw.split(b"\0") if f]
    out: list[str] = []
    for rel in files:
        norm = rel.replace("\\", "/")
        if norm in EXCLUDED_EXACT or any(norm.startswith(p) for p in EXCLUDED_PREFIXES):
            continue
        if pathlib.Path(norm).suffix.lower() not in CPP_EXTS:
            continue
        if not staged and not (repo / norm).is_file():
            continue
        out.append(norm)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Check clang-format on changed C/C++ lines.")
    parser.add_argument("--staged", action="store_true", help="Inspect staged index changes only")
    parser.add_argument("--base", default="", help="Base ref to compare against --head")
    parser.add_argument("--head", default="HEAD", help="Head ref (default: HEAD)")
    parser.add_argument("--fix", action="store_true", help="Format changed lines in the working tree")
    parser.add_argument("--strict", action="store_true", help="Fail if clang-format is unavailable")
    args = parser.parse_args()

    repo = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    files = changed_cpp_files(repo, args.staged, args.base, args.head)
    if not files:
        print("clang-format: no changed C/C++ files.")
        return 0

    tools = llvm_tools.find_llvm()
    if not tools or not tools.git_clang_format:
        msg = "clang-format / git-clang-format not found (set CURBLANE_LLVM_BIN_DIR or install clang-format)."
        if args.strict or args.fix:
            print(f"[FAIL] {msg}", file=sys.stderr)
            return 1
        print(f"[WARN] {msg} Skipping format check.", file=sys.stderr)
        return 0
    if not llvm_tools.pinned_or_warn(tools, args.strict):
        return 1
    cf_bin, gcf_script = tools.clang_format, tools.git_clang_format

    if args.fix:
        base_ref = args.base or "HEAD"
        cmd = [sys.executable, gcf_script, "--binary", cf_bin, base_ref, "--", *files]
        res = subprocess.run(cmd, cwd=repo, capture_output=True, text=True)
        if res.returncode > 1:
            print(res.stdout + res.stderr, file=sys.stderr)
            return res.returncode
        print("clang-format: formatted changed lines. Review with `git diff`.")
        return 0

    cmd = [sys.executable, gcf_script, "--binary", cf_bin, "--diff"]
    if args.staged:
        cmd.append("--staged")
    elif args.base:
        merge_base = subprocess.check_output(["git", "merge-base", args.base, args.head], cwd=repo, text=True).strip()
        cmd.extend([merge_base, args.head])
    else:
        cmd.append("HEAD")
    cmd.extend(["--", *files])

    res = subprocess.run(cmd, cwd=repo, capture_output=True, text=True)
    if res.returncode > 1:
        print(f"[FAIL] git-clang-format exited with {res.returncode}:\n{res.stdout}{res.stderr}", file=sys.stderr)
        return res.returncode

    diff_lines = [l for l in res.stdout.splitlines() if not l.startswith("warning: in the working copy of")]
    diff_text = "\n".join(diff_lines).strip()
    if not diff_text or diff_text in (
        "no modified files to format",
        "clang-format did not modify any files",
    ):
        print(f"clang-format: clean ({len(files)} file(s) checked).")
        return 0

    print("[FAIL] clang-format violations in changed C/C++ lines:", file=sys.stderr)
    print(diff_text, file=sys.stderr)
    print("\nFix with: python3 scripts/check-clang-format.py --fix", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
