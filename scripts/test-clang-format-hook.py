#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Acceptance tests for the changed-line checks and the git hooks, run in a throwaway repository.

  1. Staged against unstaged: a clean staged change passes over a badly formatted working tree, which is
     left as it is; a badly formatted staged change fails over a clean working tree.
  2. A header-only change is checked.
  3. A staged deletion passes.
  4. Paths with spaces.
  5. Commit message: a line over 80 columns fails; the `git commit -v` diff, URL-only lines and trailers
     are exempt; --advisory never fails.
  6. --fix formats the changed lines, and the staged check then passes.
  7. A commit range (what CI runs): only the lines the range changed are judged.
  8. The hooks themselves stop a commit: pre-commit on formatting, commit-msg on a long line.
  9. clang-tidy: a finding on an untouched line does not fail; bugprone-exception-escape counts when a
     line inside the function body changed, or when a hunk only removed lines from it.

Examples:
    python3 scripts/test-clang-format-hook.py
    python3 scripts/test-clang-format-hook.py --strict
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
import tempfile

import llvm_tools

SCRIPTS = pathlib.Path(__file__).resolve().parent
REPO = SCRIPTS.parent
# Run from a hook, GIT_DIR and GIT_INDEX_FILE would point the sandbox's git at the real repository.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

CLEAN = "int Main() {\n    int x = 1;\n    return x;\n}\n"
UNFORMATTED = "int Main(){int x=1;int y=2;return x+y;}\n"


class Failure(Exception):
    pass


class Sandbox:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root

    def run(self, *cmd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd, cwd=self.root, env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )

    def git(self, *args: str) -> str:
        r = self.run("git", *args)
        if r.returncode != 0:
            raise Failure(f"git {' '.join(args)} failed:\n{r.stdout}{r.stderr}")
        return r.stdout.strip()

    def script(self, name: str, *args: str) -> subprocess.CompletedProcess[str]:
        return self.run(sys.executable, str(SCRIPTS / name), *args)

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))

    def commit(self, rel: str, text: str, subject: str) -> str:
        self.write(rel, text)
        self.git("add", "--", rel)
        self.git("commit", "-q", "--no-verify", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def reset(self) -> None:
        self.git("reset", "-q", "--hard", "HEAD")
        self.git("clean", "-qfd")


def expect(ok: bool, what: str, r: subprocess.CompletedProcess[str] | None = None) -> None:
    if not ok:
        raise Failure(what + (f"\n--- exit {r.returncode} ---\n{r.stdout}{r.stderr}" if r else ""))
    print(f"ok   {what}")


def format_cases(sb: Sandbox) -> None:
    dirty = "int Main() {\n    int x = 1;\n    int   bad_unstaged=2;return x+bad_unstaged;\n}\n"
    sb.write("sample.cpp", CLEAN)
    sb.git("add", "sample.cpp")
    sb.write("sample.cpp", dirty)
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode == 0, "1a: a clean staged change passes over an unformatted working tree", r)
    expect((sb.root / "sample.cpp").read_text(encoding="utf-8") == dirty, "1a: the working tree is not rewritten")

    sb.reset()
    sb.write("sample.cpp", UNFORMATTED)
    sb.git("add", "sample.cpp")
    sb.write("sample.cpp", CLEAN)
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode != 0, "1b: an unformatted staged change fails over a clean working tree", r)

    sb.reset()
    sb.write("only_header.h", "#pragma once\nclass Foo{public:void Bar(int   a,int b);};\n")
    sb.git("add", "only_header.h")
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode != 0, "2a: an unformatted header-only change fails", r)
    sb.write("only_header.h", "#pragma once\n\nclass Foo {\npublic:\n    void Bar(int a, int b);\n};\n")
    sb.git("add", "only_header.h")
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode == 0, "2b: a formatted header-only change passes", r)

    sb.git("rm", "-q", "to_delete.cpp")
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode == 0, "3: a staged deletion next to a clean change passes", r)

    sb.reset()
    spaced = "dir with spaces/file with spaces.cpp"
    sb.write(spaced, "int SpaceFunc(int   a,int b){return a+b;}\n")
    sb.git("add", "--", spaced)
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode != 0, "4a: an unformatted file in a path with spaces fails", r)
    sb.write(spaced, "int SpaceFunc(int a, int b) {\n    return a + b;\n}\n")
    sb.git("add", "--", spaced)
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode == 0, "4b: a formatted file in a path with spaces passes", r)

    sb.reset()
    sb.write("fix_me.cpp", "int FixMe(){int a=1;return a;}\n")
    sb.git("add", "fix_me.cpp")
    r = sb.script("check-clang-format.py", "--fix")
    fixed = (sb.root / "fix_me.cpp").read_text(encoding="utf-8")
    expect(r.returncode == 0 and "int FixMe() {" in fixed and "    int a = 1;" in fixed, "6a: --fix formats the file", r)
    sb.git("add", "fix_me.cpp")
    r = sb.script("check-clang-format.py", "--staged")
    expect(r.returncode == 0, "6b: the staged check passes after --fix", r)

    sb.reset()
    legacy = "int Legacy(){return 1;}\n"
    base = sb.commit("legacy.cpp", legacy, "test: unformatted legacy code")
    legacy += "\nint Added() {\n    return 2;\n}\n"
    sb.commit("legacy.cpp", legacy, "test: formatted addition")
    r = sb.script("check-clang-format.py", "--base", base, "--head", "HEAD")
    expect(r.returncode == 0, "7a: unformatted lines the range did not change are not judged", r)
    sb.commit("legacy.cpp", legacy + "\nint Worse(){return 3;}\n", "test: unformatted addition")
    r = sb.script("check-clang-format.py", "--base", base, "--head", "HEAD")
    expect(r.returncode != 0 and "Worse" in r.stderr, "7b: an unformatted line the range added fails", r)


def commit_msg_cases(sb: Sandbox) -> None:
    def check(text: str, *args: str) -> subprocess.CompletedProcess[str]:
        sb.write("COMMIT_EDITMSG", text)
        return sb.script("check-commit-msg.py", "--file", "COMMIT_EDITMSG", *args)

    long_line = "docs: " + "a" * 80
    r = check(long_line + "\n")
    expect(r.returncode != 0, "5a: a line over 80 columns fails", r)
    r = check("docs: a subject within 80 columns\n\nA body line that fits.\n")
    expect(r.returncode == 0, "5b: lines within 80 columns pass", r)
    scissors = "# ------------------------ >8 ------------------------\n"
    r = check("docs: short subject\n\n" + scissors + "diff --git a/x b/x\n+" + "x" * 120 + "\n")
    expect(r.returncode == 0, "5c: the diff below the scissors line is ignored", r)
    url = "https://example.com/" + "a" * 100
    r = check(f"docs: short subject\n\nSee:\n{url}\n- {url}\n\nSigned-off-by: {'N' * 70} <someone@example.com>\n")
    expect(r.returncode == 0, "5d: URL-only lines and trailers are exempt", r)
    r = check(long_line + "\n", "--advisory")
    expect(r.returncode == 0, "5e: --advisory never fails", r)
    (sb.root / "COMMIT_EDITMSG").unlink()


def hook_cases(sb: Sandbox) -> None:
    hooks = f"core.hooksPath={(SCRIPTS / 'hooks').as_posix()}"
    head = sb.git("rev-parse", "HEAD")
    sb.write("hooked.cpp", UNFORMATTED)
    sb.git("add", "hooked.cpp")
    r = sb.run("git", "-c", hooks, "commit", "-q", "-m", "test: unformatted")
    expect(r.returncode != 0 and sb.git("rev-parse", "HEAD") == head, "8a: pre-commit stops an unformatted commit", r)
    sb.write("hooked.cpp", CLEAN)
    sb.git("add", "hooked.cpp")
    r = sb.run("git", "-c", hooks, "commit", "-q", "-m", "test: " + "a" * 80)
    expect(r.returncode != 0 and sb.git("rev-parse", "HEAD") == head, "8b: commit-msg stops a long subject", r)
    r = sb.run("git", "-c", hooks, "commit", "-q", "-m", "test: formatted, short subject")
    expect(r.returncode == 0 and sb.git("rev-parse", "HEAD") != head, "8c: a clean commit goes through the hooks", r)


def tidy_cases(sb: Sandbox) -> None:
    src = "src/escape_body.cpp"
    untouched = '#include <stdexcept>\nvoid Untouched() noexcept {\n    throw std::runtime_error("legacy");\n}\n'
    shutil.copy(REPO / ".clang-tidy", sb.root / ".clang-tidy")
    base = sb.commit(src, untouched + "void Edited() noexcept {\n    int x = 1;\n    (void)x;\n}\n", "test: baseline")
    db = [{"directory": str(sb.root), "arguments": ["c++", "-std=c++20", "-c", src], "file": str(sb.root / src)}]
    sb.write("build-analysis/compile_commands.json", json.dumps(db))

    def tidy(since: str) -> subprocess.CompletedProcess[str]:
        return sb.script("check-clang-tidy.py", "--build-dir", "build-analysis", "--base", since, "--head", "HEAD")

    def reported(r: subprocess.CompletedProcess[str], line: int) -> bool:
        return re.search(rf"escape_body\.cpp:{line}:\d+: .*\[bugprone-exception-escape\]", r.stderr) is not None

    thrown = 'void Edited() noexcept {\n    throw std::runtime_error("new");\n}\n'
    edited = sb.commit(src, untouched + thrown, "test: throw inside the body of Edited")
    r = tidy(base)
    expect(r.returncode != 0 and reported(r, 5), "9a: a throw added inside a noexcept body fails on its declaration", r)
    expect(not reported(r, 2), "9b: the same finding on an untouched function is not reported", r)

    guarded = "void Guarded() noexcept {\n    try {\n        throw 1;\n    } catch (...) {\n    }\n}\n"
    guard = sb.commit(src, untouched + thrown + guarded, "test: a guarded throw")
    r = tidy(edited)
    expect(r.returncode == 0, "9c: a change with findings on untouched lines only passes", r)
    sb.commit(src, untouched + thrown + "void Guarded() noexcept {\n        throw 1;\n}\n", "test: remove the guard")
    r = tidy(guard)
    expect(r.returncode != 0 and reported(r, 8), "9d: removing a try/catch, a hunk that only removes lines, fails", r)
    expect(not reported(r, 2) and not reported(r, 5), "9e: the functions the hunk did not touch are not reported", r)

    raw = 'void Raw() noexcept {\n    const char* text = R"json({\n}\n)json";\n    (void)text;\n%s}\n'
    literal = sb.commit(src, untouched + raw % "", "test: a raw string holding a brace")
    sb.commit(src, untouched + raw % "    throw 1;\n", "test: throw after the raw string")
    r = tidy(literal)
    expect(r.returncode != 0 and reported(r, 5), "9f: a `}` inside a multiline raw string does not end the body", r)

    ctor = "struct S {\n    S() noexcept : n(int{0}) {\n%s    }\n    int n;\n};\n"
    plain = sb.commit(src, untouched + ctor % "", "test: a braced initializer inside parentheses")
    sb.commit(src, untouched + ctor % "        throw 1;\n", "test: throw in the constructor body")
    r = tidy(plain)
    expect(r.returncode != 0 and reported(r, 6), "9g: a brace inside a parenthesized initializer is not the body", r)


def main() -> int:
    parser = argparse.ArgumentParser(description="Acceptance tests for the clang checks and the git hooks.")
    parser.add_argument("--strict", action="store_true", help="Fail instead of skipping when clang-tidy is missing")
    args = parser.parse_args()

    tools = llvm_tools.find_llvm()
    if not tools or not tools.git_clang_format:
        print("[FAIL] clang-format / git-clang-format not found (set CURBLANE_LLVM_BIN_DIR).", file=sys.stderr)
        return 1
    have_tidy = llvm_tools.find_llvm(require_tidy=True) is not None
    if not have_tidy and args.strict:
        print("[FAIL] clang-tidy not found (set CURBLANE_LLVM_BIN_DIR).", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="curblane-hook-test-", ignore_cleanup_errors=True) as tmp:
        sb = Sandbox(pathlib.Path(tmp).resolve())
        sb.git("init", "-q")
        for key, value in (
            ("user.name", "Hook Test"),
            ("user.email", "hook-test@example.com"),
            ("core.autocrlf", "false"),
            ("commit.gpgsign", "false"),
        ):
            sb.git("config", key, value)
        shutil.copy(REPO / ".clang-format", sb.root / ".clang-format")
        sb.write("sample.cpp", "int Main() {\n    return 0;\n}\n")
        sb.write("to_delete.cpp", "int Old() {\n    return 1;\n}\n")
        sb.git("add", ".")
        sb.git("commit", "-q", "--no-verify", "-m", "test: baseline")
        try:
            format_cases(sb)
            commit_msg_cases(sb)
            hook_cases(sb)
            if have_tidy:
                tidy_cases(sb)
            else:
                print("skip 9: clang-tidy not found")
        except Failure as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 1

    print("All clang-format, commit-msg and clang-tidy acceptance tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
