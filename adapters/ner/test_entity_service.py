# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""The reference entity service honours the protocol curblane-server speaks (docs/entity-recognition.md)."""
import json
import os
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


if __name__ == "__main__":
    unittest.main()
