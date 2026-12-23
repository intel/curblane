#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Locate the LLVM tools behind the changed-line checks (clang-format, git-clang-format, clang-tidy).

CI checks with LLVM_MAJOR. Another major formats a few constructs differently, so it is used only
when LLVM_MAJOR is not installed, with a warning, and never under --strict.

Search order: CURBLANE_LLVM_BIN_DIR, then the Visual Studio LLVM component and Program Files\\LLVM
(Windows) or /usr/lib/llvm-*/bin (Linux), then PATH.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re
import shutil
import subprocess
import sys

LLVM_MAJOR = 22  # also LLVM_MAJOR in .github/workflows/ci-quality.yml

_EXE = ".exe" if os.name == "nt" else ""
_VERSION_RE = re.compile(r"version\s+((\d+)\.\d+\.\d+)")


@dataclasses.dataclass(frozen=True)
class LlvmTools:
    version: str
    major: int
    clang_format: str | None
    git_clang_format: str | None
    clang_tidy: str | None


def _candidate_dirs() -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    env_dir = os.environ.get("CURBLANE_LLVM_BIN_DIR")
    if env_dir:
        dirs.append(pathlib.Path(env_dir))

    if os.name == "nt":
        vswhere = pathlib.Path(os.environ.get("ProgramFiles(x86)", "")) / (
            "Microsoft Visual Studio/Installer/vswhere.exe"
        )
        if vswhere.is_file():
            r = subprocess.run(
                [str(vswhere), "-all", "-sort", "-products", "*", "-find", r"VC\Tools\Llvm\x64\bin\clang-format.exe"],
                capture_output=True,
                text=True,
            )
            dirs.extend(pathlib.Path(line.strip()).parent for line in r.stdout.splitlines() if line.strip())
        dirs.append(pathlib.Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "LLVM/bin")
    else:
        dirs.append(pathlib.Path(f"/usr/lib/llvm-{LLVM_MAJOR}/bin"))
        dirs.extend(sorted(pathlib.Path("/usr/lib").glob("llvm-*/bin"), reverse=True))

    for name in ("clang-format", f"clang-format-{LLVM_MAJOR}", "clang-tidy", f"clang-tidy-{LLVM_MAJOR}"):
        found = shutil.which(name)
        if found:
            dirs.append(pathlib.Path(found).resolve().parent)
    if os.name != "nt":
        dirs.extend([pathlib.Path("/usr/bin"), pathlib.Path("/usr/local/bin")])
    return list(dict.fromkeys(dirs))


def _version(tool: pathlib.Path) -> tuple[str, int] | None:
    try:
        out = subprocess.run([str(tool), "--version"], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = _VERSION_RE.search(out)
    return (m.group(1), int(m.group(2))) if m else None


def find_llvm(require_tidy: bool = False) -> LlvmTools | None:
    """The first install of LLVM_MAJOR, else the first install of any version, else None."""
    fallback: LlvmTools | None = None
    for d in _candidate_dirs():
        clang_format = d / f"clang-format{_EXE}"
        clang_tidy = d / f"clang-tidy{_EXE}"
        probe = clang_tidy if require_tidy else clang_format
        if not probe.is_file():
            continue
        ver = _version(probe)
        if not ver:
            continue
        git_clang_format: str | None = str(d / "git-clang-format")
        if not (d / "git-clang-format").is_file():
            git_clang_format = None
            if os.name != "nt":
                git_clang_format = shutil.which(f"git-clang-format-{ver[1]}") or shutil.which("git-clang-format")
        tools = LlvmTools(
            version=ver[0],
            major=ver[1],
            clang_format=str(clang_format) if clang_format.is_file() else None,
            git_clang_format=git_clang_format,
            clang_tidy=str(clang_tidy) if clang_tidy.is_file() else None,
        )
        if not require_tidy and tools.git_clang_format is None:
            continue
        if tools.major == LLVM_MAJOR:
            return tools
        fallback = fallback or tools
    return fallback


def pinned_or_warn(tools: LlvmTools, strict: bool) -> bool:
    """False when --strict has to stop because the tools are not LLVM_MAJOR; otherwise warn and go on."""
    if tools.major == LLVM_MAJOR:
        return True
    print(
        f"[{'FAIL' if strict else 'WARN'}] LLVM {tools.version} found, CI checks with LLVM {LLVM_MAJOR}: "
        f"results can differ. Install LLVM {LLVM_MAJOR} or set CURBLANE_LLVM_BIN_DIR to its bin directory.",
        file=sys.stderr,
    )
    return not strict
