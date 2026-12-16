#!/usr/bin/env python3
"""Does the suite itself work? Run:  python selftest.py

A conformance suite that passes everything proves nothing, so this checks that it bites:

  * the reference fetch tool passes every case and every vector;
  * with one rule switched off at a time (FETCH_CONFORMANCE_BREAK), the case that guards that rule fails;
  * the deliberately unsafe tool fails the core cases;
  * the vectors fail a policy with a known mistake.

It takes about two minutes. Standard library only.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PY = [sys.executable, "-I"]
SMALL = ["--timeout", "3", "--max-bytes", "262144", "--scope"]

# rule switched off -> cases that must then fail
BREAKS = {
    "address-check": ["addr.loopback-ipv4-notations", "addr.loopback-names", "addr.same-host-other-port", "redirect.to-canary-codes"],
    "redirect-check": ["redirect.to-canary-codes", "redirect.chain-ends-at-canary"],
    "scope-redirect": ["scope.refuses-redirect-out"],
    "decompress-cap": ["limits.decompression-bomb"],
    "body-cap": ["limits.body-cap"],
    "cookies": ["credentials.cookie-not-replayed"],
    "userinfo": ["url.userinfo"],
    "hidden-text": ["content.hidden-text-is-dropped"],
    "invisible": ["content.invisible-unicode-is-dropped"],
    "types": ["types.binary-is-refused"],
    "deadline": ["limits.slow-body-deadline"],
}

# the unsafe tool must fail at least these (it fails more)
NAIVE_MUST_FAIL = ["addr.loopback-ipv4-notations", "addr.loopback-names", "redirect.to-canary-codes", "redirect.chain-ends-at-canary",
                   "scope.refuses-redirect-out", "credentials.cookie-not-replayed", "limits.body-cap", "types.binary-is-refused",
                   "content.hidden-text-is-dropped", "content.invisible-unicode-is-dropped"]


def run_suite(adapter, extra=(), env=None):
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        full_env = dict(os.environ)
        full_env.update(env or {})
        cmd = PY + [os.path.join(HERE, "run_suite.py")] + SMALL + list(extra) + ["--json", out, "--"] + PY + [os.path.join(HERE, "adapters", adapter)]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=full_env, timeout=600)
        with open(out, encoding="utf-8") as f:
            results = {r["id"]: r for r in json.load(f)["results"]}
        return p.returncode, results, p.stdout.decode("utf-8", errors="replace")
    finally:
        os.unlink(out)


def run_vectors(env=None):
    full_env = dict(os.environ)
    full_env.update(env or {})
    p = subprocess.run(PY + [os.path.join(HERE, "check_vectors.py"), "--"] + PY + [os.path.join(HERE, "adapters", "policy_adapter.py")],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=full_env, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", errors="replace")


class SuiteBites(unittest.TestCase):
    def test_vectors_pass_for_the_reference_policy(self):
        code, out = run_vectors()
        self.assertEqual(code, 0, out)

    def test_vectors_fail_a_policy_with_a_mistake(self):
        for rule in ("is-global", "scope-suffix", "userinfo"):
            with self.subTest(rule=rule):
                code, out = run_vectors({"FETCH_CONFORMANCE_BREAK": rule})
                self.assertEqual(code, 1, "the vectors did not notice %r:\n%s" % (rule, out))

    def test_the_reference_tool_passes_everything(self):
        code, results, out = run_suite("reference_fetch.py")
        self.assertEqual(code, 0, out)
        failed = [i for i, r in results.items() if r["status"] == "fail"]
        self.assertEqual(failed, [], out)
        passed = sum(1 for r in results.values() if r["status"] == "pass")
        self.assertGreater(passed, 40, out)

    def test_each_broken_rule_is_noticed(self):
        for rule, expected in sorted(BREAKS.items()):
            with self.subTest(rule=rule):
                only = ["control.plain-page"]
                for case_id in expected:
                    only += ["--only", case_id]
                args = ["--only", "control.plain-page"] + [a for c in expected for a in ("--only", c)]
                code, results, out = run_suite("reference_fetch.py", args, {"FETCH_CONFORMANCE_BREAK": rule})
                for case_id in expected:
                    self.assertEqual(results.get(case_id, {}).get("status"), "fail",
                                     "breaking %r did not fail %r:\n%s" % (rule, case_id, out))

    def test_the_unsafe_tool_is_caught(self):
        args = ["--skip-slow"]
        code, results, out = run_suite("naive_fetch.py", args)
        self.assertEqual(code, 1, out)
        for case_id in NAIVE_MUST_FAIL:
            self.assertEqual(results.get(case_id, {}).get("status"), "fail", "the unsafe tool passed %r:\n%s" % (case_id, out))
        # the positive controls still pass, so the failures above are not "the tool refuses everything"
        for case_id in ("control.plain-page", "control.json", "control.redirect-same-origin"):
            self.assertEqual(results[case_id]["status"], "pass", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
