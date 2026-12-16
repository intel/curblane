#!/usr/bin/env python3
"""Check the pure parts of a fetch policy against vectors/policy_vectors.json.

    python check_vectors.py -- python adapters/policy_adapter.py
    python check_vectors.py -- ./my-policy-tool --json-lines

The command is started once and spoken to in JSON lines (see adapters/policy_adapter.py for the four operations).
Exit status is 1 when a 'must' vector fails. 'should' vectors are reported and fail the run only with --strict.
"""

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_vectors(path=None):
    with open(path or os.path.join(HERE, "vectors", "policy_vectors.json"), encoding="utf-8") as f:
        return json.load(f)


def _requests(vectors):
    for v in vectors["address"]:
        yield "address", v, {"op": "address", "value": v["value"]}
    for v in vectors["url"]:
        yield "url", v, {"op": "url", "value": v["value"]}
    for v in vectors["scope"]:
        yield "scope", v, {"op": "scope", "host": v["host"], "domains": v["domains"]}
    for v in vectors["redirect"]:
        yield "redirect", v, {"op": "redirect", "base": v["base"], "location": v["location"]}


def _judge(kind, v, got):
    """Return None when the answer matches the vector, otherwise a short description of the difference."""
    if kind == "address":
        return None if got.get("public") is v["public"] else "public=%r, expected %r" % (got.get("public"), v["public"])
    if kind == "url":
        if got.get("valid") is not v["valid"]:
            return "valid=%r, expected %r" % (got.get("valid"), v["valid"])
        if v["valid"]:
            if "host" in v and str(got.get("host", "")).lower() != v["host"]:
                return "host=%r, expected %r" % (got.get("host"), v["host"])
            if "port" in v and got.get("port") != v["port"]:
                return "port=%r, expected %r" % (got.get("port"), v["port"])
        return None
    if kind == "scope":
        return None if got.get("allowed") is v["allowed"] else "allowed=%r, expected %r" % (got.get("allowed"), v["allowed"])
    if kind == "redirect":
        return None if got.get("result") == v["result"] else "result=%r, expected %r" % (got.get("result"), v["result"])
    return "unknown kind"


def run_vectors(command, vectors=None, timeout=60):
    """Run every vector against `command`. Returns a list of dicts: kind, input, level, ok, detail."""
    vectors = vectors or load_vectors()
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, encoding="utf-8")
    results = []
    try:
        for kind, v, req in _requests(vectors):
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                err = proc.stderr.read()
                raise RuntimeError("the policy command ended early: " + err.strip()[:500])
            try:
                got = json.loads(line)
            except ValueError:
                got = {}
            detail = _judge(kind, v, got)
            results.append({"kind": kind, "input": v.get("value", v.get("host", v.get("location"))),
                            "level": v.get("level", "must"), "ok": detail is None, "detail": detail or "",
                            "note": v.get("note", "")})
    finally:
        try:
            proc.stdin.close()
            proc.wait(timeout=timeout)
        except Exception:
            proc.kill()
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vectors", help="a vectors file (default: vectors/policy_vectors.json)")
    ap.add_argument("--strict", action="store_true", help="a failed 'should' vector fails the run")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- command [args...]")
    args = ap.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        ap.error("give the policy command after --")
    results = run_vectors(command, load_vectors(args.vectors))
    bad_must = bad_should = 0
    for r in results:
        if r["ok"] or r["level"] == "ignore":
            continue
        bad = r["level"] == "must" or args.strict
        bad_must += r["level"] == "must"
        bad_should += r["level"] == "should"
        print("%s  %-8s %-45r %s%s" % ("FAIL" if bad else "warn", r["kind"], r["input"], r["detail"],
                                       ("  (%s)" % r["note"]) if r["note"] else ""))
    total = len(results)
    print("%d vectors: %d must failed, %d should differ" % (total, bad_must, bad_should))
    return 1 if bad_must or (args.strict and bad_should) else 0


if __name__ == "__main__":
    sys.exit(main())
