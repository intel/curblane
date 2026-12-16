# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A seed corpus for curblane-fuzz-shell (README.md): every line of the given sets, one file each, its first byte the
dialect (0 bash, 1 PowerShell, 2 cmd) as the target reads it.

  python tests/fuzz/make_corpus.py curblane-eval/shell/cases.jsonl curblane-eval/shell/fresh*.jsonl --out build-fuzz/corpus
"""
import argparse
import hashlib
import json
from pathlib import Path

DIALECT = {"bash": 0, "pwsh": 1, "cmd": 2}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="+")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in args.cases:
        for l in open(f, encoding="utf-8"):
            if not l.strip():
                continue
            c = json.loads(l)
            data = bytes([DIALECT.get(c.get("shell", "bash"), 0)]) + c["cmd"].encode("utf-8")
            (out / hashlib.sha1(data).hexdigest()).write_bytes(data)
            n += 1
    print(n, "seeds in", out)


if __name__ == "__main__":
    main()
