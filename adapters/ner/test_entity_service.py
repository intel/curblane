# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""The reference entity service honours the protocol curblane-server speaks (docs/entity-recognition.md)."""
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import entity_service as S

NAMES = "Person:Alex Morgan\nPerson:Søren Jensen\nLocation:Aarhus\nAddress:221B Baker Street, London\n# comment\n"


def call(url, body=None, token=None, method=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class EntityServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf8")
        f.write(NAMES)
        f.close()
        cls.names_path = f.name
        cls.srv = S.serve(S.NamesBackend(f.name), "127.0.0.1", 0, token="")
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        os.unlink(cls.names_path)

    def analyze(self, text, **extra):
        return call(self.base + "/v1/entities/analyze", {"text": text, **extra})

    def test_supported_lists_the_entities_and_languages(self):
        status, body = call(self.base + "/v1/entities/supported")
        self.assertEqual(status, 200)
        self.assertEqual(body["entities"], list(S.TYPES))
        self.assertIn("en", body["languages"])

    def test_findings_carry_type_positions_score_and_recogniser(self):
        status, body = self.analyze("Ask Alex Morgan in Aarhus.")
        self.assertEqual(status, 200)
        found = {(e["type"], e["start"], e["end"]) for e in body["entities"]}
        self.assertEqual(found, {("Person", 4, 15), ("Location", 19, 25)})
        for e in body["entities"]:
            self.assertGreater(e["score"], 0)
            self.assertIn("recogniser", e)
        self.assertEqual(body["model"], "names")

    def test_positions_are_code_points_not_bytes_or_utf16_units(self):
        # "ø" is two bytes in UTF-8; the emoji is two UTF-16 units and four bytes: a code point is one of each
        text = "\U0001F600 Hej Søren Jensen!"
        _, body = self.analyze(text)
        (e,) = body["entities"]
        self.assertEqual(text[e["start"]:e["end"]], "Søren Jensen")
        self.assertEqual((e["start"], e["end"]), (6, 18))

    def test_the_entities_filter_and_the_threshold_are_honoured(self):
        _, body = self.analyze("Alex Morgan, Aarhus", entities=["Location"])
        self.assertEqual([e["type"] for e in body["entities"]], ["Location"])
        _, body = self.analyze("Alex Morgan", score_threshold=0.95)
        self.assertEqual(body["entities"], [])

    def test_every_occurrence_is_reported(self):
        _, body = self.analyze("Alex Morgan met Alex Morgan")
        self.assertEqual(len(body["entities"]), 2)

    def test_bad_requests_are_400_not_a_crash(self):
        self.assertEqual(self.analyze(None)[0], 400)
        self.assertEqual(call(self.base + "/v1/entities/analyze", {"nope": 1})[0], 400)
        self.assertEqual(call(self.base + "/v1/entities/nothing")[0], 404)

    def test_a_body_over_the_limit_or_a_bad_length_is_refused_before_it_is_read(self):
        for length, status in ((S.MAX_BODY_BYTES + 1, 413), (-5, 400), ("abc", 400)):
            req = urllib.request.Request(self.base + "/v1/entities/analyze", data=b"{}", method="POST",
                                         headers={"Content-Type": "application/json", "Content-Length": str(length)})
            with self.assertRaises((urllib.error.HTTPError, urllib.error.URLError, ConnectionError)) as cm:
                urllib.request.urlopen(req, timeout=10)
            if isinstance(cm.exception, urllib.error.HTTPError):
                self.assertEqual(cm.exception.code, status)

    def test_a_bearer_token_is_enforced_when_set(self):
        srv = S.serve(S.NamesBackend(self.names_path), "127.0.0.1", 0, token="s3cret")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            self.assertEqual(call(base + "/v1/entities/analyze", {"text": "Alex Morgan"})[0], 401)
            self.assertEqual(call(base + "/v1/entities/analyze", {"text": "Alex Morgan"}, token="s3cret")[0], 200)
            self.assertEqual(call(base + "/healthz")[0], 200)
        finally:
            srv.shutdown()


class WindowsTest(unittest.TestCase):
    def test_a_short_text_is_one_window(self):
        self.assertEqual(list(S.windows("short text", 100, 10)), [(0, "short text")])

    def test_windows_cover_the_text_overlap_and_cut_at_whitespace(self):
        text = " ".join(f"word{i}" for i in range(400))
        pieces = list(S.windows(text, 300, 40))
        self.assertGreater(len(pieces), 5)
        self.assertEqual(pieces[0][0], 0)
        for offset, piece in pieces:
            self.assertEqual(text[offset:offset + len(piece)], piece)
            self.assertLessEqual(len(piece), 300)
            self.assertTrue(piece[-1:] in " " or offset + len(piece) == len(text) or text[offset + len(piece)] == " ")
        for (o1, p1), (o2, _) in zip(pieces, pieces[1:]):
            self.assertLess(o2, o1 + len(p1))        # overlap: the next starts before the last ended
        self.assertEqual(pieces[-1][0] + len(pieces[-1][1]), len(text))

    def test_a_finding_repeated_by_two_windows_is_kept_once_and_a_longer_one_wins(self):
        found = [{"type": "Person", "start": 10, "end": 21, "score": 0.9}, {"type": "Person", "start": 10, "end": 21, "score": 0.8},
                 {"type": "Person", "start": 50, "end": 55, "score": 0.7}, {"type": "Person", "start": 50, "end": 60, "score": 0.9},
                 {"type": "Location", "start": 12, "end": 15, "score": 0.9}]
        merged = S.merge_windowed(found)
        self.assertEqual([(e["type"], e["start"], e["end"]) for e in merged],
                         [("Person", 10, 21), ("Location", 12, 15), ("Person", 50, 60)])


# --- the Presidio backend ----------------------------------------------------------------------------------------------------

class FakeResult:
    def __init__(self, entity_type, start, end, score, recognizer="FakeRecognizer"):
        self.entity_type, self.start, self.end, self.score = entity_type, start, end, score
        self.recognition_metadata = {"recognizer_name": recognizer}


class FakeEngine:
    """What the backend uses of presidio_analyzer.AnalyzerEngine: the entities it supports, and analyze()."""

    def __init__(self, supported, results=()):
        self.supported, self.results, self.calls = list(supported), list(results), []

    def get_supported_entities(self, language=None):
        return list(self.supported)

    def analyze(self, text, language, entities=None, score_threshold=None, **_):
        self.calls.append({"text": text, "language": language, "entities": entities, "score_threshold": score_threshold})
        return [r for r in self.results if entities is None or r.entity_type in entities]


# what the real default engine of presidio-analyzer lists (checked against an install)
PRESIDIO_DEFAULT = ["CREDIT_CARD", "CRYPTO", "DATE_TIME", "EMAIL_ADDRESS", "IBAN_CODE", "IP_ADDRESS", "LOCATION", "MAC_ADDRESS",
                    "MEDICAL_LICENSE", "NRP", "PERSON", "PHONE_NUMBER", "UK_NHS", "URL", "US_BANK_NUMBER", "US_DRIVER_LICENSE",
                    "US_ITIN", "US_PASSPORT", "US_SSN", "UUID"]


def cpp_type_names():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "..", "src", "curblane", "entity_types.cpp"), encoding="utf8") as f:
        cpp = f.read()
    i = cpp.index("kTypeNames[kBuiltinCount]")
    return re.findall(r'"([A-Za-z0-9]+)"', cpp[i:cpp.index("};", i)])


class PresidioBackendTest(unittest.TestCase):
    def backend(self, supported=PRESIDIO_DEFAULT, results=(), **kw):
        engine = FakeEngine(supported, results)
        return S.PresidioBackend(engine=engine, **kw), engine

    def test_the_table_of_names_and_the_list_of_built_in_types_match_the_c_plus_plus(self):
        built_in = cpp_type_names()
        self.assertEqual(list(S.CURBLANE_BUILTIN), built_in, "regenerate CURBLANE_BUILTIN from kTypeNames in entity_types.cpp")
        for presidio, ours in S.PRESIDIO_TO_CURBLANE.items():
            self.assertTrue(ours in built_in or ours in S.TYPES, f"{presidio} maps to {ours}, which curblane does not have")

    def test_presidios_names_become_curblanes_and_the_rest_are_named_in_camel_case(self):
        b, _ = self.backend()
        self.assertEqual(S.curblane_name("EMAIL_ADDRESS", {}), "Email")
        self.assertEqual(S.curblane_name("IBAN_CODE", {}), "IBAN")
        self.assertEqual(S.curblane_name("US_DRIVER_LICENSE", {}), "UsDriverLicense")
        self.assertEqual(S.curblane_name("UUID", {}), "Uuid")
        self.assertEqual(S.curblane_name("EMPLOYEE_ID", {"EMPLOYEE_ID": "StaffNo"}), "StaffNo")
        self.assertEqual(S.curblane_name("3D_THING", {}), "P3dThing")   # a name must start with a letter
        self.assertLessEqual(len(S.curblane_name("A_" * 40, {})), 32)
        self.assertIn("Person", b.entities)
        self.assertIn("Passport", b.entities)
        self.assertEqual(b.custom_entities(), ("UsBankNumber", "UsDriverLicense", "Uuid"),
                         "the Presidio entities curblane has no type for are the custom ones")

    def test_findings_come_back_in_curblanes_names_with_presidios_score_and_recogniser(self):
        text = "Alex Morgan, alex@example.com"
        results = [FakeResult("PERSON", 0, 11, 0.85, "SpacyRecognizer"), FakeResult("EMAIL_ADDRESS", 13, 29, 1.0, "EmailRecognizer"),
                   FakeResult("US_DRIVER_LICENSE", 0, 4, 0.3)]
        b, engine = self.backend(results=results)
        found = b.analyze(text, "en", {"Person", "Email", "UsDriverLicense"}, 0.0)
        self.assertEqual({(f["type"], f["start"], f["end"], f["score"]) for f in found},
                         {("Person", 0, 11, 0.85), ("Email", 13, 29, 1.0), ("UsDriverLicense", 0, 4, 0.3)})
        self.assertIn("presidio:SpacyRecognizer", {f["recogniser"] for f in found})
        self.assertEqual(set(engine.calls[0]["entities"]), {"PERSON", "EMAIL_ADDRESS", "US_DRIVER_LICENSE"},
                         "Presidio is asked in its own names")

    def test_only_what_was_asked_for_is_asked_of_presidio_and_nothing_is_asked_when_nothing_is_supported(self):
        b, engine = self.backend(results=[FakeResult("PERSON", 0, 4, 0.9), FakeResult("URL", 5, 9, 0.5)])
        found = b.analyze("Alex site", "en", {"Person"}, 0.0)
        self.assertEqual([f["type"] for f in found], ["Person"])
        self.assertEqual(engine.calls[0]["entities"], ["PERSON"])
        self.assertEqual(b.analyze("x", "en", {"NotSomethingPresidioHas"}, 0.0), [])
        self.assertEqual(len(engine.calls), 1, "no entity, no call")

    def test_the_score_threshold_is_passed_on_and_zero_means_none(self):
        b, engine = self.backend()
        b.analyze("x", "en", {"Person"}, 0.0)
        b.analyze("x", "en", {"Person"}, 0.7)
        self.assertIsNone(engine.calls[0]["score_threshold"])
        self.assertEqual(engine.calls[1]["score_threshold"], 0.7)

    def test_several_presidio_entities_can_be_one_curblane_type(self):
        b, engine = self.backend(supported=["US_PASSPORT", "UK_PASSPORT", "PERSON"], results=[FakeResult("UK_PASSPORT", 0, 9, 0.6)])
        found = b.analyze("123456789", "en", {"Passport"}, 0.0)
        self.assertEqual([f["type"] for f in found], ["Passport"])
        self.assertEqual(sorted(engine.calls[0]["entities"]), ["UK_PASSPORT", "US_PASSPORT"])

    def test_a_mapping_of_your_own_names_a_custom_recognizer(self):
        b, _ = self.backend(supported=["PERSON", "EMPLOYEE_ID"], results=[FakeResult("EMPLOYEE_ID", 3, 13, 0.9)],
                            overrides={"EMPLOYEE_ID": "StaffNo"})
        self.assertEqual(b.custom_entities(), ("StaffNo",))
        self.assertEqual(b.analyze("id EMP-000412", "en", {"StaffNo"}, 0.0)[0]["type"], "StaffNo")

    def test_through_the_service_the_protocol_is_the_same_as_for_any_backend(self):
        results = [FakeResult("PERSON", 0, 11, 0.85, "SpacyRecognizer")]
        b, _ = self.backend(results=results)
        srv = S.serve(b, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        status, sup = call(base + "/v1/entities/supported")
        self.assertEqual(status, 200)
        self.assertIn("Email", sup["entities"])
        self.assertIn("UsDriverLicense", sup["entities"])
        status, body = call(base + "/v1/entities/analyze", {"text": "Alex Morgan", "entities": ["Person", "Email"]})
        self.assertEqual(status, 200)
        self.assertEqual(body["entities"][0]["type"], "Person")
        self.assertTrue(body["model"].startswith("presidio"))

    def test_a_language_presidio_cannot_serve_is_an_error_not_an_empty_answer(self):
        class Refuses(FakeEngine):
            def analyze(self, text, language, **_):
                raise ValueError(f"No matching recognizers were found to serve the request (language {language}).")

        srv = S.serve(S.PresidioBackend(engine=Refuses(PRESIDIO_DEFAULT)), "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        status, body = call(f"http://127.0.0.1:{srv.server_address[1]}/v1/entities/analyze", {"text": "x", "language": "xx"})
        self.assertEqual(status, 400, "the server treats a failed call as unchecked, never as 'found nothing'")


try:
    import presidio_analyzer  # noqa: F401
    HAVE_PRESIDIO = True
except ImportError:
    HAVE_PRESIDIO = False


@unittest.skipUnless(HAVE_PRESIDIO, "presidio-analyzer is not installed")
class RealPresidioTest(unittest.TestCase):
    """Against the real analyzer (pip install presidio-analyzer spacy; python -m spacy download en_core_web_lg)."""

    @classmethod
    def setUpClass(cls):
        cls.backend = S.PresidioBackend()

    def test_the_real_engines_entities_all_have_a_name_curblane_can_take(self):
        for name in self.backend.entities:
            self.assertRegex(name, r"^[A-Za-z][A-Za-z0-9]{0,31}$", name)
            self.assertFalse(name in self.backend.custom_entities() and name in S.CURBLANE_BUILTIN)

    def test_a_real_analysis_finds_names_and_structured_values_at_the_right_positions(self):
        text = "Alex Morgan (alex@example.com) lives in Aarhus, card 4111 1111 1111 1111."
        found = self.backend.analyze(text, "en", set(self.backend.entities), 0.0)
        by_type = {f["type"]: text[f["start"]:f["end"]] for f in found}
        self.assertEqual(by_type.get("Person"), "Alex Morgan")
        self.assertEqual(by_type.get("Email"), "alex@example.com")
        self.assertEqual(by_type.get("CreditCard"), "4111 1111 1111 1111")
        self.assertEqual(by_type.get("Location"), "Aarhus")


if __name__ == "__main__":
    unittest.main()
