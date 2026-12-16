# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
scripts/presidio_import.py: Presidio's custom recognizers (YAML) turned into `checks.pii.regexes`.

  python tests/presidio_import_test.py <path to curblane-server>      (CMake passes it)

Three layers, each skipped when what it needs is missing:
  * the conversion itself needs PyYAML;
  * the converted policy is loaded by curblane-server (`--validate-policy`), which needs the server;
  * the converted policy and Presidio's own recognizers (`PatternRecognizer`, from the same YAML) are run on the same texts and
    must find the same spans, which needs presidio-analyzer. No language model is involved: the recognizers are called directly.
"""
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

SERVER = os.path.abspath(sys.argv.pop(1)) if len(sys.argv) > 1 else os.environ.get("CURBLANE_SERVER_EXE", "")
HERE = os.path.dirname(os.path.abspath(__file__))

try:
    import yaml  # noqa: F401
    spec = importlib.util.spec_from_file_location("presidio_import", os.path.join(HERE, "..", "scripts", "presidio_import.py"))
    imp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(imp)
except SystemExit:
    imp = None
except ImportError:
    imp = None

try:
    from presidio_analyzer import PatternRecognizer
except ImportError:
    PatternRecognizer = None

YAML = """
recognizers:
  - name: Staff number
    supported_language: en
    supported_entity: STAFF_NUMBER
    patterns:
      - name: staff
        regex: "\\\\b(?:EMP|MGR)-\\\\d{4,8}\\\\b"
        score: 0.9
  - name: Titles
    supported_language: en
    supported_entity: TITLE
    deny_list: [Mr., Mrs., Dr., Prof.]
  - name: Case reference
    supported_language: en
    supported_entity: CASE_REF
    global_regex_flags: 2
    patterns:
      - name: case
        regex: "(?P<year>20\\\\d{2})/case/\\\\d{3,6}"
        score: 0.85
  - name: Zip code
    supported_language: en
    supported_entity: ZIP
    patterns:
      - name: zip
        regex: "\\\\b\\\\d{5}(?:-\\\\d{4})?\\\\b"
        score: 0.01
    context: [zip, code]
  - name: Lookahead
    supported_language: en
    supported_entity: ACCOUNT
    patterns:
      - name: acct
        regex: "\\\\b\\\\d{10}\\\\b(?!\\\\.)"
        score: 0.5
  - name: Email again
    supported_language: en
    supported_entity: EMAIL_ADDRESS
    patterns:
      - name: email
        regex: "\\\\S+@\\\\S+"
        score: 0.5
"""

TEXTS = [
    "Ask EMP-1234 and MGR-12345678 but not EMP-123 or XEMP-1234.",
    "Dr. Rao met Prof. Lee and Mrs. Ito, not the drive or the doctor.",
    "see 2024/CASE/00123 and 2023/case/9981 but not 2024/CASE/12",
    "EMP-4410 reported to Dr. Kim about 2025/case/310.",
]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(imp, "needs PyYAML")
class Conversion(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "recognizers.yaml")
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(YAML)

    def tearDown(self):
        self.dir.cleanup()

    def convert(self):
        notes = []
        rules = imp.convert(imp.load_recognizers(self.path), notes)
        return {r["name"]: r for r in rules}, notes

    def test_patterns_deny_lists_and_flags(self):
        rules, _ = self.convert()
        self.assertEqual(rules["StaffNumber"]["standing"], "strong")
        self.assertEqual(rules["StaffNumber"]["pattern"], "\\b(?:EMP|MGR)-\\d{4,8}\\b")
        self.assertTrue(rules["StaffNumber"]["ignoreCase"] and rules["StaffNumber"]["dotAll"] and rules["StaffNumber"]["multiline"],
                        "Presidio's default flags")
        self.assertEqual(rules["Title"]["pattern"], "(?:\\bMr\\.)|(?:\\bMrs\\.)|(?:\\bDr\\.)|(?:\\bProf\\.)")
        self.assertEqual(rules["Title"]["standing"], "strong", "a deny list scores 1.0")
        case = rules["CaseRef"]
        self.assertEqual(case["pattern"], "(?<year>20\\d{2})/case/\\d{3,6}", "a Python named group becomes one the matcher reads")
        self.assertEqual((case.get("ignoreCase"), case.get("dotAll"), case.get("multiline")), (True, None, None), "global_regex_flags: 2")

    def test_a_low_score_with_context_words_needs_a_word(self):
        rules, _ = self.convert()
        self.assertEqual(rules["Zip"]["standing"], "word")
        self.assertEqual(rules["Zip"]["words"], ["zip", "code"])

    def test_what_cannot_be_converted_is_named(self):
        rules, notes = self.convert()
        text = "\n".join(notes)
        self.assertNotIn("Account", rules)
        self.assertIn("lookahead", text)
        self.assertIn("Lookahead / acct", text)
        self.assertNotIn("EmailAddress", rules)
        self.assertIn("EMAIL_ADDRESS is a type curblane already has", text)

    def test_names_are_curblane_type_names(self):
        self.assertEqual(imp.type_name("ZIP_CODE"), "ZipCode")
        self.assertEqual(imp.type_name("UK_NINO_2"), "UkNino2")
        self.assertEqual(imp.type_name("3D_SECURE"), "P3dSecure")
        self.assertEqual(len(imp.type_name("A_" * 40)), 32)

    def test_one_entity_with_two_standings_is_two_rules(self):
        path = os.path.join(self.dir.name, "two.yaml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("recognizers:\n  - name: r\n    supported_entity: PLATE\n    patterns:\n"
                    "      - {name: a, regex: 'AB\\d{5}', score: 0.9}\n      - {name: b, regex: 'CD\\d{5}', score: 0.9}\n"
                    "      - {name: c, regex: '\\d{6}', score: 0.2}\n")
        notes = []
        rules = imp.convert(imp.load_recognizers(path), notes)
        self.assertEqual([r["name"] for r in rules], ["Plate", "PlateWeak"])
        self.assertEqual(rules[0]["pattern"], "(?:AB\\d{5})|(?:CD\\d{5})", "the same standing is one alternation")


@unittest.skipUnless(imp and SERVER and os.path.exists(SERVER), "needs PyYAML and the path of curblane-server")
class WithTheServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        path = os.path.join(cls.dir.name, "recognizers.yaml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(YAML)
        notes = []
        rules = imp.convert(imp.load_recognizers(path), notes)
        cls.policy = os.path.join(cls.dir.name, "policy.json")
        with open(cls.policy, "w", encoding="utf-8") as f:
            json.dump({"checks": {"pii": {"regexes": rules, "outboundAction": "modify"}}}, f)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_the_converted_policy_is_clean(self):
        p = subprocess.run([SERVER, "--validate-policy", "--policy", self.policy], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def serve(self):
        port = free_port()
        proc = subprocess.Popen([SERVER, "--port", str(port), "--policy", self.policy], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (proc.terminate(), proc.wait(timeout=10)))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(100):
            try:
                opener.open(f"http://127.0.0.1:{port}/healthz", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        else:
            self.fail("the server did not start")

        def redact(text):
            body = json.dumps({"checkpoint": "outbound", "context": {"answer_text": text, "source": "assistant", "trust": "trusted"}}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/guardrails/check", data=body, headers={"Content-Type": "application/json"})
            v = json.loads(opener.open(req, timeout=10).read())["verdict"]
            return v.get("replacement") or text
        return redact

    def test_the_rules_find_what_the_patterns_say(self):
        redact = self.serve()
        self.assertEqual(redact("Ask EMP-1234 and MGR-12345678 but not EMP-123 or XEMP-1234."),
                         "Ask {STAFFNUMBER_1} and {STAFFNUMBER_2} but not EMP-123 or XEMP-1234.")
        self.assertEqual(redact("Dr. Rao met Prof. Lee"), "{TITLE_1} Rao met {TITLE_2} Lee")

    def test_a_zip_code_is_only_one_after_its_word(self):
        redact = self.serve()
        self.assertEqual(redact("zip 90210 on the form"), "zip {ZIP_1} on the form")
        self.assertEqual(redact("the table has 90210 rows"), "the table has 90210 rows")

    @unittest.skipUnless(PatternRecognizer, "needs presidio-analyzer")
    def test_presidio_and_the_converted_rules_find_the_same_spans(self):
        redact = self.serve()
        recognizers = [PatternRecognizer.from_dict(d) for d in yaml.safe_load(YAML)["recognizers"]
                       if d["supported_entity"] in ("STAFF_NUMBER", "TITLE", "CASE_REF")]
        names = {"STAFF_NUMBER": "STAFFNUMBER", "TITLE": "TITLE", "CASE_REF": "CASEREF"}
        for text in TEXTS:
            found = []
            for rec in recognizers:
                for r in rec.analyze(text, [rec.supported_entities[0]], None):
                    found.append((r.start, r.end, names[r.entity_type]))
            found.sort()
            counts, out, last = {}, [], 0
            for start, end, kind in found:
                counts[kind] = counts.get(kind, 0) + 1
                out.append(text[last:start] + "{%s_%d}" % (kind, counts[kind]))
                last = end
            expected = "".join(out) + text[last:]
            self.assertEqual(redact(text), expected, text)


if __name__ == "__main__":
    unittest.main()
