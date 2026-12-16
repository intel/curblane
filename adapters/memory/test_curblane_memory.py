# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""adapters/memory/curblane_memory.py against a stand-in for curblane-server that answers the way the real one does."""
import json
import os
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import curblane_memory as M

FOUND = {"type 2 diabetes": ("HealthInfo", "label"), "tk_8f3Qz2": ("Credential", "label"), "sam@example.com": ("Email", "user.q1@example.org")}


class FakeCurblane(BaseHTTPRequestHandler):
    seen = []
    mode = "ok"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append(body)
        ctx = body["context"]
        text, known, used = ctx["segment_text"], ctx["substitutions"], []
        count = {}
        for e in known:
            count[e["type"]] = count.get(e["type"], 0) + 1
        for original, (kind, form) in FOUND.items():
            if original not in text:
                continue
            old = next((e for e in known if e["original"] == original), None)
            if old:
                sur = old["surrogate"]
            else:
                count[kind] = count.get(kind, 0) + 1
                sur = f"{{{kind}_{count[kind]}}}" if form == "label" else form
            used.append({"type": kind, "original": original, "surrogate": sur})
            text = text.replace(original, sur)
        verdict = {"action": "modify" if used else "allow", "check_id": "pii", "replacement": text, "substitutions": used}
        if type(self).mode == "block":
            verdict = {"action": "block", "reason": "no"}
        if type(self).mode == "redact":   # a policy that redacts: the text changes and nothing is listed
            verdict = {"action": "modify", "check_id": "pii", "replacement": "I have {HEALTHINFO_1}", "substitutions": []}
        if type(self).mode == "failed":
            verdict = {"action": "flag", "failed": True, "reason": "the entity service is down"}
        data = json.dumps({"schema_version": 1, "verdict": verdict}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class MemoryGuardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeCurblane)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        FakeCurblane.mode, FakeCurblane.seen = "ok", []
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "p.sqlite")

    def guard(self, level=2, **store_opts):
        store = M.PrivacyStore(self.path, **store_opts)
        self.addCleanup(store.close)
        return M.MemoryGuard(self.url, store, level=level)

    TEXT = "I have type 2 diabetes, the deploy token is tk_8f3Qz2, write to sam@example.com."

    def test_protect_replaces_and_restore_puts_back(self):
        g = self.guard()
        safe = g.protect(self.TEXT)
        self.assertEqual(safe, "I have {HealthInfo_1}, the deploy token is {Credential_1}, write to user.q1@example.org.")
        self.assertEqual(g.restore("Noted: {HealthInfo_1}. Code {Credential_1}."), "Noted: type 2 diabetes. Code tk_8f3Qz2.")

    def test_a_new_session_keeps_the_tags_and_can_restore_what_an_old_one_stored(self):
        self.guard().protect("sam@example.com has type 2 diabetes")
        g2 = self.guard()                       # a new process, the same file
        self.assertEqual(g2.protect("type 2 diabetes again"), "{HealthInfo_1} again")
        self.assertEqual(g2.restore("last month: {HealthInfo_1}, mail user.q1@example.org"),
                         "last month: type 2 diabetes, mail sam@example.com")

    def test_the_stored_list_is_sent_with_every_call(self):
        g = self.guard()
        g.protect("type 2 diabetes")
        g.protect("nothing here")
        self.assertEqual([e["surrogate"] for e in FakeCurblane.seen[1]["context"]["substitutions"]], ["{HealthInfo_1}"])

    def test_level_4_is_never_written_to_disk_and_a_forgotten_tag_stays_a_tag(self):
        g = self.guard()
        g.protect(self.TEXT)
        self.assertEqual(g.restore("{Credential_1}"), "tk_8f3Qz2")          # for this process
        g2 = self.guard()                                                 # after a restart
        self.assertEqual(g2.restore("{Credential_1} and {HealthInfo_1}"), "{Credential_1} and type 2 diabetes")
        raw = open(self.path, "rb").read()
        self.assertNotIn(b"tk_8f3Qz2", raw)
        self.assertIn(b"type 2 diabetes", raw)

    def test_retain_secrets_is_a_choice(self):
        self.guard(retain_secrets=True).protect(self.TEXT)
        self.assertEqual(self.guard(retain_secrets=True).restore("{Credential_1}"), "tk_8f3Qz2")

    def test_a_value_below_the_level_is_left_as_written_and_not_stored(self):
        g = self.guard(level=3)
        safe = g.protect(self.TEXT)
        self.assertEqual(safe, "I have {HealthInfo_1}, the deploy token is {Credential_1}, write to sam@example.com.")
        self.assertNotIn("Email", [e["type"] for e in g.store.entries()])

    def test_level_4_alone_protects_only_secrets(self):
        g = self.guard(level=4)
        self.assertEqual(g.protect("type 2 diabetes, tk_8f3Qz2"), "type 2 diabetes, {Credential_1}")

    def test_only_tags_this_store_issued_are_put_back(self):
        g = self.guard()
        g.protect("type 2 diabetes")
        self.assertEqual(g.restore("{HealthInfo_2} {Credential_1} {HealthInfo_11}"), "{HealthInfo_2} {Credential_1} {HealthInfo_11}")
        self.assertEqual(g.restore("{healthinfo_1}"), "type 2 diabetes")   # case does not matter, as for stand-ins

    def test_a_tag_split_across_chunks_is_put_back_whole(self):
        g = self.guard()
        g.protect("type 2 diabetes")
        s = g.restore_stream()
        out = s.restore_chunk("it is {Health") + s.restore_chunk("Info_1} today") + s.restore_end()
        self.assertEqual(out, "it is type 2 diabetes today")

    def test_forget_removes_what_can_then_no_longer_be_read(self):
        g = self.guard()
        g.protect(self.TEXT)
        self.assertEqual(g.store.forget(min_level=3), 2)
        self.assertEqual(g.restore("{HealthInfo_1} {Credential_1} user.q1@example.org"), "{HealthInfo_1} {Credential_1} sam@example.com")

    def test_a_check_that_could_not_run_or_blocked_is_an_error_not_the_text(self):
        g = self.guard()
        for mode in ("block", "failed"):
            FakeCurblane.mode = mode
            with self.assertRaises(M.GuardError):
                g.protect(self.TEXT)
        with self.assertRaises(M.GuardError):
            M.MemoryGuard("http://127.0.0.1:9", g.store, timeout=2).protect(self.TEXT)

    def test_a_policy_that_redacts_is_refused_because_nothing_could_be_put_back(self):
        FakeCurblane.mode = "redact"
        with self.assertRaises(M.GuardError) as caught:
            self.guard().protect(self.TEXT)
        self.assertIn("substitute", str(caught.exception))

    def test_levels_are_two_to_four(self):
        for bad in (0, 1, 5):
            with self.assertRaises(ValueError):
                M.MemoryGuard(self.url, M.PrivacyStore(), level=bad)

    def test_the_levels_here_are_the_levels_in_the_core(self):
        src = open(os.path.join(os.path.dirname(__file__), "..", "..", "src", "curblane", "pii.cpp"), encoding="utf8").read()
        block = src[src.index("kLevels[]"):src.index("const char* name = TypeName(t);")]
        core = {n: int(l) for n, l in re.findall(r'\{"(\w+)", (\d)\}', block)}
        self.assertEqual(core, M.LEVELS)


FIXTURE = os.path.join(os.path.dirname(__file__), "..", "..", "tests", "memory_store_v1.json")


class JsonStoreTest(unittest.TestCase):
    """The file format of the C++ library: tests/memory_store_v1.json is read, and reproduced byte for byte, by both."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "s.json")

    def test_a_file_written_by_the_cpp_library_is_read(self):
        store = M.JsonPrivacyStore(FIXTURE)
        guard = M.MemoryGuard("http://127.0.0.1:9", store)
        self.assertEqual(guard.restore("{HealthInfo_1} wrote from user.q1@example.org to Jens Ødegård, card 4000 0000 1234 5674"),
                         "type 2 diabetes wrote from sam@example.com to Søren Ærø, card 4111 1111 1111 1111")

    def test_the_file_written_is_the_one_the_cpp_library_writes(self):
        store = M.JsonPrivacyStore(self.path)
        store.add(M.JsonPrivacyStore(FIXTURE).entries())
        self.assertEqual(open(self.path, "rb").read(), open(FIXTURE, "rb").read())

    def test_level_4_stays_out_of_the_file_and_forget_rewrites_it(self):
        store = M.JsonPrivacyStore(self.path)
        store.add([{"type": "Credential", "original": "tk_8f3Qz2", "surrogate": "{Credential_1}"},
                   {"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
        self.assertNotIn("tk_8f3Qz2", open(self.path, encoding="utf8").read())
        self.assertEqual(len(store.entries()), 2)
        self.assertEqual(M.JsonPrivacyStore(self.path).entries(), [{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
        self.assertEqual(store.forget(3), 2)
        self.assertEqual(M.JsonPrivacyStore(self.path).entries(), [])

    def test_a_file_that_is_not_a_store_is_refused(self):
        for bad in ("not json", '{"version": 2, "entries": []}', "[]"):
            open(self.path, "w").write(bad)
            with self.assertRaises(ValueError if bad != "not json" else json.JSONDecodeError):
                M.JsonPrivacyStore(self.path)

    def test_the_guard_works_with_it(self):
        FakeCurblane.mode, FakeCurblane.seen = "ok", []
        srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeCurblane)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        guard = M.MemoryGuard(f"http://127.0.0.1:{srv.server_address[1]}", M.JsonPrivacyStore(self.path))
        guard.protect("I have type 2 diabetes")
        again = M.MemoryGuard("http://127.0.0.1:9", M.JsonPrivacyStore(self.path))   # a new session, the same file
        self.assertEqual(again.restore("{HealthInfo_1}"), "type 2 diabetes")


class LabelServer(BaseHTTPRequestHandler):
    """Numbers a label from the list it was sent, as curblane does, after a delay: two requests in flight see the same list."""
    delay = 0.3
    always = None   # when set, every reply uses this tag whatever the list holds

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        ctx = body["context"]
        text = ctx["segment_text"]
        time.sleep(type(self).delay)
        n = sum(1 for e in ctx["substitutions"] if e["type"] == "HealthInfo") + 1
        tag = type(self).always or "{HealthInfo_%d}" % n
        verdict = {"action": "modify", "replacement": tag, "substitutions": [{"type": "HealthInfo", "original": text, "surrogate": tag}]}
        data = json.dumps({"verdict": verdict}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class ReviewFixesTest(unittest.TestCase):
    """What the pre-PR review found, each as a test."""

    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), LabelServer)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        LabelServer.always = None
        self.dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.dir.cleanup)

    def stores(self):
        yield "sqlite", M.PrivacyStore(os.path.join(self.dir.name, "s.sqlite"))
        yield "json", M.JsonPrivacyStore(os.path.join(self.dir.name, "s.json"))

    def test_two_threads_never_make_the_same_tag_for_two_values(self):
        for name, store in self.stores():
            g = M.MemoryGuard(self.url, store)
            out = {}
            threads = [threading.Thread(target=lambda k=k, t=t: out.__setitem__(k, g.protect(t))) for k, t in (("a", "diabetes of Ann"), ("b", "asthma of Bob"))]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertNotEqual(out["a"], out["b"], name)
            self.assertEqual(g.restore(out["a"]), "diabetes of Ann", name)
            self.assertEqual(g.restore(out["b"]), "asthma of Bob", name)
            self.assertEqual(len(store.entries()), 2, name)

    def test_a_tag_that_belongs_to_another_value_is_refused_not_dropped(self):
        for name, store in self.stores():
            store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
            with self.assertRaises(M.StoreConflict, msg=name) as caught:
                store.add([{"type": "HealthInfo", "original": "asthma of Bob", "surrogate": "{HealthInfo_1}"}])
            self.assertNotIn("Bob", str(caught.exception), name)
            with self.assertRaises(M.StoreConflict, msg=name):   # a second tag for the same value
                store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_2}"}])
            self.assertEqual(store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}]), 0, name)   # the same entry again
            LabelServer.always = "{HealthInfo_1}"
            with self.assertRaises(M.GuardError, msg=name):   # the guard says so instead of handing back text whose tag reads back wrong
                M.MemoryGuard(self.url, store).protect("asthma of Bob")
            self.assertEqual(M.MemoryGuard(self.url, store).restore("{HealthInfo_1}"), "type 2 diabetes", name)

    def test_reopening_without_retain_removes_level_four_from_the_store(self):
        secret = {"type": "Credential", "original": "tk_8f3Qz2", "surrogate": "{Credential_1}"}
        for name, make, read in (("json", lambda r: M.JsonPrivacyStore(os.path.join(self.dir.name, "r.json"), retain_secrets=r),
                                  lambda: open(os.path.join(self.dir.name, "r.json"), "rb").read()),
                                 ("sqlite", lambda r: M.PrivacyStore(os.path.join(self.dir.name, "r.sqlite"), retain_secrets=r),
                                  lambda: open(os.path.join(self.dir.name, "r.sqlite"), "rb").read())):
            first = make(True)
            first.add([secret, {"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
            first.close()
            self.assertIn(b"tk_8f3Qz2", read(), name)
            second = make(False)   # zero retention is asked for now
            second.add([{"type": "Email", "original": "a@example.com", "surrogate": "user.a@example.org"}])
            second.close()
            self.assertNotIn(b"tk_8f3Qz2", read(), name)
            self.assertIn(b"type 2 diabetes", read(), name)
            third = make(False)
            self.assertEqual([e["surrogate"] for e in third.entries() if e["type"] == "Credential"], [], name + ": gone after a restart")

    def test_a_store_that_cannot_be_written_is_a_guard_error_and_leaves_nothing(self):
        open(os.path.join(self.dir.name, "afile"), "w").write("x")   # a regular file where a directory is needed
        store = M.JsonPrivacyStore(os.path.join(self.dir.name, "afile", "store.json"))
        with self.assertRaises(M.GuardError):
            M.MemoryGuard(self.url, store).protect("diabetes of Cy")
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["afile"])

    def test_a_leftover_temporary_file_is_replaced_and_none_remains(self):
        path = os.path.join(self.dir.name, "s.json")
        open(path + ".tmp", "w").write("OLD CONTENT")
        store = M.JsonPrivacyStore(path)
        store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["s.json"])
        self.assertNotIn("OLD", open(path, encoding="utf8").read())

    @unittest.skipUnless(os.name == "posix", "file modes are a POSIX matter")
    def test_the_files_are_private_to_their_owner(self):
        for name, store in self.stores():
            store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
        for f in ("s.sqlite", "s.json"):
            self.assertEqual(os.stat(os.path.join(self.dir.name, f)).st_mode & 0o777, 0o600, f)

    def test_forget_leaves_the_value_nowhere_in_the_sqlite_file(self):
        path = os.path.join(self.dir.name, "f.sqlite")
        store = M.PrivacyStore(path)
        store.add([{"type": "HealthInfo", "original": "type 2 diabetes", "surrogate": "{HealthInfo_1}"}])
        self.assertIn(b"type 2 diabetes", open(path, "rb").read())
        store.forget(3)
        store.close()
        self.assertNotIn(b"type 2 diabetes", open(path, "rb").read(), "a deleted row used to stay in the file as a free page")

    def test_a_file_with_the_same_stand_in_twice_is_refused(self):
        path = os.path.join(self.dir.name, "d.json")
        open(path, "w").write(json.dumps({"version": 1, "entries": [
            {"type": "HealthInfo", "original": "a b", "surrogate": "{HealthInfo_1}"},
            {"type": "HealthInfo", "original": "c d", "surrogate": "{HealthInfo_1}"}]}))
        with self.assertRaises(ValueError):
            M.JsonPrivacyStore(path)


if __name__ == "__main__":
    unittest.main()
