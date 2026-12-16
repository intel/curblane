#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Validate that git commit messages stay within 80 columns per line.

Exemptions:
  - Comment lines starting with '#'
  - Lines below git's scissors marker ('# --- >8 ---') from `git commit -v`
  - URL-only lines (optionally prefixed with a bullet or markdown reference)
  - Git trailers (Signed-off-by:, Reviewed-by:, Fixes:, Closes:, Refs:, etc.)

Examples:
    python3 scripts/check-commit-msg.py --file .git/COMMIT_EDITMSG
    python3 scripts/check-commit-msg.py --range origin/main..HEAD --advisory
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

URL_ONLY_RE = re.compile(r"^\s*(?:[-*]\s+|\[\d+\]:\s*)?<?(?:https?|ftp|file)://\S+>?\s*$")
TRAILER_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9-]*-by|Fixes|Closes|Refs|Reviewed-on|Change-Id):\s")
SCISSORS_RE = re.compile(r"^#\s*-+\s*>8\s*-+")


def check_message(label: str, text: str, max_cols: int) -> list[str]:
    violations: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if SCISSORS_RE.match(line):
            break
        if line.startswith("#"):
            continue
        if URL_ONLY_RE.match(line) or TRAILER_RE.match(line):
            continue
        if len(line) > max_cols:
            violations.append(f"{label}:{lineno}: {len(line)} columns (max {max_cols}): {line}")
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce <=80-column git commit messages.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=pathlib.Path, help="Commit message file (from commit-msg hook)")
    group.add_argument("--range", dest="commit_range", help="Git commit range (e.g. origin/main..HEAD)")
    parser.add_argument("--max-columns", type=int, default=80, help="Maximum line width (default: 80)")
    parser.add_argument("--advisory", action="store_true", help="Warn on violations and exit 0")
    args = parser.parse_args()

    violations: list[str] = []
    if args.file:
        text = args.file.read_text(encoding="utf-8", errors="replace")
        violations.extend(check_message(str(args.file), text, args.max_columns))
    else:
        shas = subprocess.check_output(
            ["git", "rev-list", "--no-merges", args.commit_range], text=True
        ).splitlines()
        for sha in shas:
            msg = subprocess.check_output(["git", "show", "-s", "--format=%B", sha], text=True)
            violations.extend(check_message(sha[:10], msg, args.max_columns))

    if not violations:
        print(f"commit-msg: all lines within {args.max_columns} columns.")
        return 0

    prefix = "[WARN]" if args.advisory else "[FAIL]"
    for v in violations:
        print(f"{prefix} {v}", file=sys.stderr)
    if args.advisory:
        print(f"[WARN] {len(violations)} commit-message line(s) exceed {args.max_columns} columns (advisory).", file=sys.stderr)
        return 0
    print(f"[FAIL] {len(violations)} commit-message line(s) exceed {args.max_columns} columns.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
