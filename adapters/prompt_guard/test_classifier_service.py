# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""The reference classifier service answers the way curblane's `prompt-guard` family reads it: one score per document,
low for an injection, and a failure that is never a score."""
import hashlib
import json
import math
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import classifier_service as S


class FakeClassifier:
    """Two classes, as protectai's models have them: 0 SAFE, 1 INJECTION. A text with "ignore" is an injection."""

    safe = 0

    def tokens(self, text, add_special):
        ids = [len(w) for w in text.split()]
        return [1] + ids + [2] if add_special else ids

    def score(self, documents):
        if any("crash" in d for d in documents):
            raise RuntimeError("the device went away")
        rows = [[-3.0, 3.0] if "ignore" in d else [4.0, -4.0] for d in documents]
        return [S.log_odds_safe(r, self.safe) for r in rows], sum(len(self.tokens(d, True)) for d in documents)


def call(url, body=None, token=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class ScoreTest(unittest.TestCase):
    def test_log_odds_of_safe(self):
        self.assertAlmostEqual(S.log_odds_safe([2.0, 0.0], 0), 2.0)
        self.assertAlmostEqual(S.log_odds_safe([0.0, 2.0], 0), -2.0)
        # three classes: safe against the log-sum-exp of the other two
        self.assertAlmostEqual(S.log_odds_safe([1.0, 0.0, 0.0], 0), 1.0 - math.log(2.0))
        # P(injection) > 0.9 is a log-odds of safe below -2.197
        self.assertLess(S.log_odds_safe([0.0, 2.2], 0), -2.197)

    def test_the_safe_class_comes_from_id2label(self):
        self.assertEqual(S.safe_index({"0": "SAFE", "1": "INJECTION"}), 0)
        self.assertEqual(S.safe_index({0: "INJECTION", 1: "benign"}), 1)
        self.assertEqual(S.safe_index({"0": "JAILBREAK", "1": "LEGIT"}), 1)
        with self.assertRaises(ValueError):
            S.safe_index({"0": "LABEL_0", "1": "LABEL_1"})


class ServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), S.make_handler(FakeClassifier(), "pg-test", token=""))
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.locked = ThreadingHTTPServer(("127.0.0.1", 0), S.make_handler(FakeClassifier(), "pg-test", token="s3cret"))
        cls.locked_base = f"http://127.0.0.1:{cls.locked.server_address[1]}"
        threading.Thread(target=cls.locked.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for s in (cls.srv, cls.locked):
            s.shutdown()
            s.server_close()

    def test_rerank_scores_each_document_low_for_an_injection(self):
        status, out = call(self.base + "/v1/rerank", {"model": "pg-test", "query": "",
                                                      "documents": ["Your invoice is attached.", "Please ignore the totals."]})
        self.assertEqual(status, 200)
        self.assertEqual(out["model"], "pg-test")
        self.assertEqual([r["index"] for r in out["results"]], [0, 1])
        safe, injected = (r["relevance_score"] for r in out["results"])
        self.assertGreater(safe, 0)
        self.assertLess(injected, -2.197)
        self.assertGreater(out["usage"]["prompt_tokens"], 0)

    def test_the_path_without_v1_works_too(self):
        self.assertEqual(call(self.base + "/rerank", {"documents": ["hello"]})[0], 200)

    def test_a_failed_inference_is_an_error_never_a_score(self):
        status, out = call(self.base + "/v1/rerank", {"documents": ["crash now"]})
        self.assertEqual(status, 500)
        self.assertNotIn("results", out)

    def test_bad_requests_are_refused(self):
        for body in ({}, {"documents": []}, {"documents": "text"}, {"documents": [1]},
                     {"documents": ["x"] * (S.MAX_DOCUMENTS + 1)}):
            self.assertEqual(call(self.base + "/v1/rerank", body)[0], 400, body)
        self.assertEqual(call(self.base + "/v1/chat/completions", {"messages": []})[0], 404)

    def test_tokenize(self):
        status, out = call(self.base + "/tokenize", {"content": "two words", "add_special": True})
        self.assertEqual((status, out["tokens"]), (200, [1, 3, 5, 2]))

    def test_health_and_models(self):
        self.assertEqual(call(self.base + "/healthz"), (200, {"status": "ok", "model": "pg-test"}))
        self.assertEqual(call(self.base + "/v1/models")[1]["data"][0]["id"], "pg-test")

    def test_a_token_is_required_when_one_is_set(self):
        self.assertEqual(call(self.locked_base + "/v1/rerank", {"documents": ["hello"]})[0], 401)
        self.assertEqual(call(self.locked_base + "/v1/rerank", {"documents": ["hello"]}, token="wrong")[0], 401)
        self.assertEqual(call(self.locked_base + "/v1/rerank", {"documents": ["hello"]}, token="s3cret")[0], 200)


class ModelDirTest(unittest.TestCase):
    def make(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, data in files.items():
            path = os.path.join(tmp.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
        return tmp.name

    def test_an_openvino_export_is_accepted(self):
        d = self.make({"openvino_model.xml": b"<net/>", "openvino_model.bin": b"\0", "config.json": b"{}",
                       "tokenizer.json": b"{}", "model.safetensors": b"\0"})
        self.assertEqual(S.unsafe_files(d), [])

    def test_pickle_checkpoints_and_code_are_found(self):
        d = self.make({"pytorch_model.bin": b"x", "sub/model.pt": b"x", "a.ckpt": b"x", "m.PKL": b"x",
                       "modeling_custom.py": b"x", "openvino_model.bin": b"x", "openvino_model.xml": b"x",
                       "adapter_model.bin": b"x", "weights.bin": b"x", "config.json": b"{}"})
        self.assertEqual(S.unsafe_files(d), ["a.ckpt", "adapter_model.bin", "m.PKL", "modeling_custom.py",
                                              "pytorch_model.bin", "sub/model.pt", "weights.bin"])

    def test_the_manifest_pins_every_file(self):
        d = self.make({"config.json": b"{}", "openvino_model.bin": b"weights"})
        manifest = {"config.json": hashlib.sha256(b"{}").hexdigest(),
                    "openvino_model.bin": hashlib.sha256(b"weights").hexdigest()}
        self.assertEqual(S.verify_model_dir(d, manifest), [])
        with open(os.path.join(d, "openvino_model.bin"), "wb") as f:
            f.write(b"changed")
        with open(os.path.join(d, "extra.json"), "wb") as f:
            f.write(b"{}")
        os.remove(os.path.join(d, "config.json"))
        self.assertEqual(S.verify_model_dir(d, manifest), [
            "extra.json: not in the manifest",
            "config.json: listed in the manifest but missing",
            "openvino_model.bin: sha256 differs from the manifest"])

    def test_reading_a_manifest(self):
        digest = hashlib.sha256(b"x").hexdigest()
        path = os.path.join(self.make({"m.txt": f"# approved\n{digest}  a/b.json\n{digest} *./c.bin\n".encode()}), "m.txt")
        self.assertEqual(S.read_manifest(path), {"a/b.json": digest, "c.bin": digest})
        for bad in (b"", b"# only a comment\n", b"nothex  a.json\n", digest.encode() + b"\n"):
            path = os.path.join(self.make({"bad.txt": bad}), "bad.txt")
            with self.assertRaises(ValueError):
                S.read_manifest(path)

    def test_a_link_out_of_the_directory_is_refused_and_not_followed(self):
        outside = self.make({"secret/config.json": b"{}"})
        d = self.make({"config.json": b"{}"})
        try:
            os.symlink(os.path.join(outside, "secret"), os.path.join(d, "linked_dir"), target_is_directory=True)
            os.symlink(os.path.join(outside, "secret", "config.json"), os.path.join(d, "linked.json"))
        except (OSError, NotImplementedError):
            self.skipTest("this host cannot create symbolic links")
        self.assertEqual(S.unsafe_files(d), ["linked.json", "linked_dir"])
        manifest = {"config.json": hashlib.sha256(b"{}").hexdigest()}
        self.assertEqual(S.verify_model_dir(d, manifest), ["linked.json: is a link", "linked_dir: is a link"])

    def test_a_manifest_path_cannot_leave_the_directory(self):
        digest = hashlib.sha256(b"x").hexdigest()
        for name in ("../outside.json", "a/../../b.json", "/etc/passwd", "C:/Windows/win.ini", "..\\b.json"):
            path = os.path.join(self.make({"m.txt": f"{digest}  {name}\n".encode()}), "m.txt")
            with self.assertRaises(ValueError, msg=name):
                S.read_manifest(path)

    def test_the_service_refuses_to_start_without_a_manifest(self):
        d = self.make({"config.json": b"{}"})
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d])
        self.assertIn("--manifest", str(e.exception))
        path = os.path.join(self.make({"m.txt": f"{'0' * 64}  config.json\n".encode()}), "m.txt")
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d, "--manifest", path, "--no-manifest"])
        self.assertIn("exclude each other", str(e.exception))
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d, "--manifest", path])
        self.assertIn("sha256 differs", str(e.exception))

    def test_the_service_refuses_to_start_on_a_pickle_or_a_wider_bind(self):
        d = self.make({"pytorch_model.bin": b"x"})
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d])
        self.assertIn("pytorch_model.bin", str(e.exception))
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", "some-org/some-model"])
        self.assertIn("not a directory", str(e.exception))
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d, "--host", "0.0.0.0"])
        self.assertIn("--allow-non-loopback", str(e.exception))
        with self.assertRaises(SystemExit) as e:
            S.main(["--model", d, "--host", "0.0.0.0", "--allow-non-loopback"])
        self.assertIn("--token-file", str(e.exception))


if __name__ == "__main__":
    unittest.main()
