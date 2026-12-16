#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Deterministic repository hygiene checks plus syntax compilation of
first-party Python files.

Only unambiguous, zero-false-positive rules block CI here; human-judgment
sweeps (such as target-without-hardening for interface libraries) stay in
code review.
"""

from __future__ import annotations

import pathlib
import py_compile
import re
import sys

SKIP_DIRS = {".git", "third_party", "node_modules", "__pycache__"}

# (rule_name, scope_prefixes, extensions_or_names, regex, exempt_paths, explanation)
RULES: list[tuple[str, tuple[str, ...] | None, set[str], re.Pattern[str], set[str], str]] = [
    (
        "flag-turned-off",
        None,
        {".cpp", ".h", ".cmake", "CMakeLists.txt"},
        re.compile(
            r"-Wno-[a-z]|#pragma\s+warning\s*\(disable|/wd[0-9]+|-fno-stack-protector|"
            r"-fno-stack-clash|-D_FORTIFY_SOURCE=[012](?:[^0-9]|$)|_CRT_SECURE_NO_WARNINGS|"
            r"-fcf-protection=none|-Wno-error"
        ),
        set(),
        "Warning or hardening flag disabled; fix the cause instead (AGENTS.md).",
    ),
    (
        "crt-rejected-by-sdl",
        ("include/", "src/"),
        {".cpp", ".h"},
        re.compile(
            r"(?:std::)?getenv\(|[^_a-zA-Z]fopen\(|[^_a-zA-Z]strcpy\(|"
            r"[^_a-zA-Z]strcat\(|[^_a-zA-Z]sprintf\(|[^_a-zA-Z]strncpy\("
        ),
        {"src/common/env.h"},
        "API rejected by MSVC /sdl; use GetEnv (_dupenv_s), fopen_s, std::string, or snprintf.",
    ),
    (
        "deprecated-openssl",
        ("include/", "src/"),
        {".cpp", ".h"},
        re.compile(r"(?:SHA1|SHA256|SHA512|MD5)_(?:Init|Update|Final)\(|SHA256\(|AES_(?:en|de)crypt\("),
        set(),
        "Deprecated OpenSSL API; use EVP_* equivalents.",
    ),
    (
        "secret-wiped-with-memset",
        ("include/", "src/"),
        {".cpp", ".h"},
        re.compile(
            r"memset\(.*(?:key|secret|token|passw|pin|seed)|"
            r"(?:key|secret|token|passw|seed)[A-Za-z_]*\.(?:clear|resize)\(0?\)"
        ),
        set(),
        "Plain memset/clear on secrets can be optimized away; use explicit_bzero/SecureZeroMemory/OPENSSL_cleanse.",
    ),
    (
        "httplib-included-directly",
        ("include/", "src/"),
        {".cpp", ".h"},
        re.compile(r"#include\s*<httplib\.h>"),
        {"src/common/httplib_include.h"},
        "Include \"common/httplib_include.h\" instead of <httplib.h> so MSVC /sdl stays active.",
    ),
]


def iter_first_party_files(repo: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo).parts
        if any(part in SKIP_DIRS or part.startswith("build") for part in rel_parts):
            continue
        files.append(p)
    return files


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    files = iter_first_party_files(repo)
    failures: list[str] = []

    for p in files:
        rel = p.relative_to(repo).as_posix()
        for name, scopes, exts, rx, exempt, why in RULES:
            if rel in exempt:
                continue
            if scopes and not any(rel.startswith(s) for s in scopes):
                continue
            if p.suffix not in exts and p.name not in exts:
                continue

            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith(("//", "*")):
                    continue
                if stripped.startswith("#") and not stripped.startswith(("#pragma", "#include")):
                    continue
                if rx.search(line):
                    failures.append(f"[{name}] {rel}:{lineno}: {line.strip()}\n  -> {why}")

        if p.suffix == ".py":
            try:
                py_compile.compile(str(p), doraise=True)
            except py_compile.PyCompileError as exc:
                failures.append(f"[py-compile] {rel}: {exc.msg}")

    if failures:
        for f in failures:
            print(f"[FAIL] {f}", file=sys.stderr)
        return 1

    print(f"[OK] repo hygiene passed ({len(files)} first-party files checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
