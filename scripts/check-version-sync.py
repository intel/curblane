#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Verify version consistency across CMake and Python client metadata, and
optionally validate a stable release tag (annotated, signed header, SemVer)."""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

SEMVER_TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")


def read_versions(repo_root: pathlib.Path) -> dict[str, str]:
    cmake_text = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8")
    m_cmake = re.search(r"project\s*\(\s*curblane\b[^)]*\bVERSION\s+([0-9]+\.[0-9]+\.[0-9]+)", cmake_text)
    if not m_cmake:
        raise RuntimeError("Could not find project(curblane ... VERSION X.Y.Z) in CMakeLists.txt")

    pyproject_text = (repo_root / "clients/python/pyproject.toml").read_text(encoding="utf-8")
    m_py = re.search(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', pyproject_text, re.M)
    if not m_py:
        raise RuntimeError("Could not find version in clients/python/pyproject.toml")

    init_text = (repo_root / "clients/python/src/curblane_client/__init__.py").read_text(encoding="utf-8")
    m_init = re.search(r'^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', init_text, re.M)
    if not m_init:
        raise RuntimeError("Could not find __version__ in clients/python/src/curblane_client/__init__.py")

    return {
        "CMakeLists.txt": m_cmake.group(1),
        "clients/python/pyproject.toml": m_py.group(1),
        "clients/python/src/curblane_client/__init__.py": m_init.group(1),
    }


def check_tag(repo_root: pathlib.Path, tag: str, expected_version: str, require_signed: bool) -> list[str]:
    errors: list[str] = []
    m = SEMVER_TAG_RE.match(tag)
    if not m:
        return [f"Tag '{tag}' does not match stable SemVer format vX.Y.Z"]
    if m.group(1) != expected_version:
        errors.append(f"Tag version {m.group(1)} does not match source version {expected_version}")

    obj_type = subprocess.check_output(
        ["git", "cat-file", "-t", f"refs/tags/{tag}"], cwd=repo_root, text=True
    ).strip()
    if obj_type != "tag":
        errors.append(f"Tag '{tag}' is a {obj_type} (lightweight), not an annotated tag object")
        return errors

    tag_body = subprocess.check_output(
        ["git", "cat-file", "tag", f"refs/tags/{tag}"], cwd=repo_root, text=True
    )
    has_sig = (
        "-----BEGIN PGP SIGNATURE-----" in tag_body
        or "-----BEGIN SSH SIGNATURE-----" in tag_body
        or "-----BEGIN SIGNED MESSAGE-----" in tag_body
    )
    if require_signed and not has_sig:
        errors.append(f"Annotated tag '{tag}' carries no PGP/SSH signature")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate curblane version sync and release tag.")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    parser.add_argument("--tag", default="", help="Optional stable tag name (vX.Y.Z) to validate")
    parser.add_argument("--require-signed", action="store_true", help="Fail if --tag is not signed")
    args = parser.parse_args()

    versions = read_versions(args.repo_root)
    unique = set(versions.values())
    errors: list[str] = []
    if len(unique) != 1:
        details = ", ".join(f"{k}={v}" for k, v in versions.items())
        errors.append(f"Version mismatch across files: {details}")
    else:
        version = next(iter(unique))
        print(f"[OK] Source versions match: {version}")
        if args.tag:
            errors.extend(check_tag(args.repo_root, args.tag, version, args.require_signed))
            if not errors:
                print(f"[OK] Release tag {args.tag} is valid")

    if errors:
        for e in errors:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
