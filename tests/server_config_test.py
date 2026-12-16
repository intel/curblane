# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
curblane-server --config: where the model services are and which credentials reach them.

  python tests/server_config_test.py <path to curblane-server>      (CMake passes it; no packages needed)

A stand-in model server records the Authorization header it is sent, so the tests can see that a token from a file reaches a
service on this machine, that one from the environment protects the server itself, and that a config with a mistyped key is
refused instead of half applied.
"""
import functools
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

SERVER = os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else os.environ.get("CURBLANE_SERVER_EXE", ""))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        Recorder.seen.append(self.headers.get("Authorization", ""))
        body = json.dumps({"choices": [{"message": {"content": "safe"}, "finish_reason": "stop"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def call(port, path, body=None, token=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else json.dumps(body).encode(), method="GET" if body is None else "POST")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


_PII_BUILT = None


def pii_built():
    """Whether this curblane-server has the PII detector (CURBLANE_WITH_PII). Without it --ner-url is refused when the server starts,
    so a test that needs an entity service has nothing to talk to."""
    global _PII_BUILT
    if _PII_BUILT is None:
        p = subprocess.Popen([SERVER, "--port", str(free_port()), "--ner-url", "http://127.0.0.1:9"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            _PII_BUILT = "CURBLANE_WITH_PII=OFF" not in p.communicate(timeout=3)[1].decode()   # it exits at once without it
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            _PII_BUILT = True   # still running: it started
    return _PII_BUILT


def needs_pii(test):
    @functools.wraps(test)
    def run(self, *args, **kwargs):
        if not pii_built():
            self.skipTest("this build of curblane-server leaves the PII detector out")
        return test(self, *args, **kwargs)
    return run


@unittest.skipUnless(SERVER and os.path.exists(SERVER), "needs the path of curblane-server")
class ServerConfig(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.procs = []
        Recorder.seen = []

    def tearDown(self):
        for p in self.procs:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.dir.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def start(self, config, env=None, extra_args=()):
        path = self.write("server.json", json.dumps(config))
        e = dict(os.environ)
        e.update(env or {})
        p = subprocess.Popen([SERVER, "--config", path, *extra_args], env=e, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def wait_ready(self, port, token=None):
        for _ in range(100):
            try:
                status, _ = call(port, "/healthz", token=token)
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.1)
        self.fail("the server did not come up")

    def test_config_sets_the_policy_the_token_and_the_model_service(self):
        stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        self.addCleanup(stub.shutdown)
        self.write("policy.json", json.dumps({"checks": {"semantic": {"on": True}}}))
        self.write("backend.token", "backend-secret\n")
        port = free_port()
        self.start({"port": port, "policy": "policy.json", "token": {"env": "TEST_CURBLANE_TOKEN"}, "backendToken": {"file": "backend.token"},
                    "models": {"semantic": {"url": f"http://127.0.0.1:{stub.server_port}/v1", "model": "guard", "family": "generic", "timeoutMs": 5000}}},
                   {"TEST_CURBLANE_TOKEN": "server-secret"})
        self.wait_ready(port, "server-secret")
        status, _ = call(port, "/healthz")
        self.assertEqual(status, 401, "the server's own token comes from the environment variable the config names")
        status, health = call(port, "/healthz", token="server-secret")
        self.assertEqual(status, 200)
        self.assertTrue(health["models"]["semantic"]["configured"])
        self.assertFalse(health["models"]["alignment"]["configured"])
        status, out = call(port, "/v1/guardrails/check", {"checkpoint": "inbound", "context": {"segment_text": "hello there, please summarize the quarterly report for me", "source": "tool:web", "trust": "untrusted"}}, "server-secret")
        self.assertEqual(status, 200, out)
        self.assertIn("Bearer backend-secret", Recorder.seen, "the shared token reaches a model service on this machine")

    @needs_pii
    def test_the_entity_types_asked_of_the_service_can_be_named(self):
        asked = []

        class Entities(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                asked.append(body.get("entities"))
                reply = json.dumps({"entities": [{"type": "Organization", "start": 0, "end": 12, "score": 0.9}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Entities)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        self.addCleanup(stub.shutdown)
        self.write("policy.json", json.dumps({"checks": {"pii": {"types": ["+Organization"]}}}))
        port = free_port()
        self.start({"port": port, "policy": "policy.json",
                    "models": {"entity": {"urls": [f"http://127.0.0.1:{stub.server_port}"], "entities": ["Person", "Organization"]}}})
        self.wait_ready(port)
        status, out = call(port, "/v1/guardrails/check", {"checkpoint": "outbound", "context": {"answer_text": "Pinecrest Media churned this week."}})
        self.assertEqual(status, 200, out)
        self.assertEqual(asked[-1], ["Person", "Organization"], "the types named in the config are the ones the service is asked for")
        self.assertIn("{ORGANIZATION_1}", json.dumps(out), "and an organization it finds is redacted")

    def test_an_entity_type_that_does_not_exist_is_refused_not_silently_ignored(self):
        # `Organisation` is easy to type. The service would drop it and nothing would ever be found, so the server refuses it.
        port = free_port()
        p = self.start({"port": port, "models": {"entity": {"urls": ["http://127.0.0.1:9"], "entities": ["Person", "Organisation"]}}})
        self.assertNotEqual(p.wait(timeout=10), 0)
        self.assertIn("unknown entity type", p.stderr.read().decode())
        flag = subprocess.run([SERVER, "--ner-entities", "Person,Organisation"], capture_output=True, timeout=10)
        self.assertEqual(flag.returncode, 2)
        self.assertIn("unknown entity type 'Organisation'", flag.stderr.decode())

    @needs_pii
    def test_entity_type_names_are_matched_without_regard_to_case(self):
        asked = []

        class Entities(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                asked.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")))).get("entities"))
                reply = b'{"entities": []}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Entities)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        self.addCleanup(stub.shutdown)
        self.write("policy.json", json.dumps({"checks": {"pii": {"types": ["+Organization"]}}}))
        port = free_port()
        self.start({"port": port, "policy": "policy.json",
                    "models": {"entity": {"urls": [f"http://127.0.0.1:{stub.server_port}"], "entities": ["person", "ORGANIZATION"]}}})
        self.wait_ready(port)
        call(port, "/v1/guardrails/check", {"checkpoint": "outbound", "context": {"answer_text": "Pinecrest Media churned this week."}})
        self.assertEqual(asked[-1], ["Person", "Organization"], "the service is asked in the protocol's spelling")

    def entity_stub(self, findings):
        """An entity service that answers every request with `findings` and remembers what it was asked for."""
        asked = []

        class Entities(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                asked.append(body.get("entities"))
                reply = json.dumps({"entities": findings}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def do_GET(self):
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Entities)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        self.addCleanup(stub.shutdown)
        return stub, asked

    @needs_pii
    def test_a_service_can_be_asked_for_any_type_curblane_has_and_what_it_finds_is_redacted(self):
        # a service that finds more than names (Presidio finds cards, IBANs and national numbers) is asked for them by their names
        text = "Reference ZZ99ABCDEFGHIJ for Alex."   # nothing the scanner reads as a value of its own
        stub, asked = self.entity_stub([{"type": "IBAN", "start": 10, "end": 24, "score": 0.9}])
        port = free_port()
        self.start({"port": port, "models": {"entity": {"urls": [f"http://127.0.0.1:{stub.server_port}"],
                                                         "entities": ["Person", "iban", "CreditCard"]}}})
        self.wait_ready(port)
        status, out = call(port, "/v1/guardrails/check", {"checkpoint": "outbound", "context": {"answer_text": text}})
        self.assertEqual(status, 200, out)
        self.assertEqual(asked[-1], ["Person", "IBAN", "CreditCard"], "canonical spelling, in the order given")
        self.assertIn("{IBAN_1}", json.dumps(out))

    @needs_pii
    def test_a_service_is_not_believed_about_a_type_it_was_not_asked_for(self):
        stub, asked = self.entity_stub([{"type": "IBAN", "start": 10, "end": 24, "score": 0.9}])
        port = free_port()
        self.start({"port": port, "models": {"entity": {"urls": [f"http://127.0.0.1:{stub.server_port}"], "entities": ["Person"]}}})
        self.wait_ready(port)
        status, out = call(port, "/v1/guardrails/check", {"checkpoint": "outbound", "context": {"answer_text": "Reference ZZ99ABCDEFGHIJ for Alex."}})
        self.assertEqual(status, 200, out)
        self.assertNotIn("{IBAN_1}", json.dumps(out), "IBAN was not asked for")

    @needs_pii
    def test_a_type_of_your_own_is_declared_and_then_redacted(self):
        stub, asked = self.entity_stub([{"type": "EmployeeId", "start": 9, "end": 19, "score": 0.9}])
        self.write("policy.json", json.dumps({"checks": {"pii": {"types": ["+EmployeeId"]}}}))
        port = free_port()
        self.start({"port": port, "policy": "policy.json",
                    "models": {"entity": {"urls": [f"http://127.0.0.1:{stub.server_port}"], "entities": ["Person"],
                                          "customEntities": ["EmployeeId"]}}})
        self.wait_ready(port)
        status, out = call(port, "/v1/guardrails/check", {"checkpoint": "outbound", "context": {"answer_text": "Badge of EMP-00412 is lost."}})
        self.assertEqual(status, 200, out)
        self.assertEqual(asked[-1], ["Person", "EmployeeId"], "a declared name is asked for as well")
        self.assertIn("{EMPLOYEEID_1}", json.dumps(out))

    def test_a_type_of_your_own_that_is_not_declared_is_refused_by_the_entities_list(self):
        # without a declaration a typo and a custom name look the same, so --ner-entities does not take either
        flag = subprocess.run([SERVER, "--ner-entities", "Person,EmployeeId"], capture_output=True, timeout=10)
        self.assertEqual(flag.returncode, 2)
        self.assertIn("unknown entity type 'EmployeeId'", flag.stderr.decode())
        self.assertIn("--ner-custom-entities", flag.stderr.decode(), "and the message says where it goes")

    def test_a_custom_type_name_that_cannot_be_one_is_refused(self):
        for name, why in (("IBAN", "built-in"), ("has space", "")):
            flag = subprocess.run([SERVER, "--ner-custom-entities", name], capture_output=True, timeout=10)
            self.assertEqual(flag.returncode, 2, name)
            self.assertIn("--ner-custom-entities", flag.stderr.decode())
        port = free_port()
        p = self.start({"port": port, "models": {"entity": {"urls": ["http://127.0.0.1:9"], "customEntities": ["Fine", "bad name"]}}})
        self.assertNotEqual(p.wait(timeout=10), 0)
        self.assertIn("customEntities", p.stderr.read().decode())
        p2 = self.start({"port": free_port(), "models": {"entity": {"urls": ["http://127.0.0.1:9"], "customEntities": "EmployeeId"}}})
        self.assertNotEqual(p2.wait(timeout=10), 0)

    def test_entity_types_that_are_not_a_list_are_refused(self):
        port = free_port()
        p = self.start({"port": port, "models": {"entity": {"urls": ["http://127.0.0.1:9"], "entities": "Organization"}}})
        self.assertNotEqual(p.wait(timeout=10), 0)
        self.assertIn("entities", p.stderr.read().decode())

    def test_the_shared_token_is_not_sent_to_a_host_off_this_machine(self):
        self.write("backend.token", "backend-secret\n")
        port = free_port()
        p = self.start({"port": port, "backendToken": {"file": "backend.token"},
                        "models": {"semantic": {"url": "http://models.example.invalid/v1", "model": "guard"}}})
        self.wait_ready(port)
        p.terminate()
        _, err = p.communicate(timeout=10)
        self.assertIn(b"not on this machine", err)

    def test_a_mistyped_key_is_refused(self):
        p = self.start({"modles": {}})
        _, err = p.communicate(timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b'unknown key "modles"', err)

    def test_a_named_token_file_that_is_missing_is_an_error(self):
        p = self.start({"models": {"semantic": {"url": "http://127.0.0.1:1/v1", "model": "m", "token": {"file": "nope.txt"}}}})
        _, err = p.communicate(timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"missing or empty", err)

    def test_require_token_refuses_to_start_without_one_even_on_loopback(self):
        p = self.start({"requireToken": True})
        _, err = p.communicate(timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"bearer token is required", err)

    def test_require_token_starts_with_one(self):
        port = free_port()
        self.start({"port": port, "requireToken": True, "token": {"env": "TEST_CURBLANE_TOKEN"}}, {"TEST_CURBLANE_TOKEN": "server-secret"})
        self.wait_ready(port, "server-secret")
        status, _ = call(port, "/v1/guardrails/check", {"checkpoint": "inbound", "context": {"segment_text": "hi", "source": "user", "trust": "trusted"}})
        self.assertEqual(status, 401)

    def test_invalid_requests_are_logged_without_request_data(self):
        port = free_port()
        proc = self.start({"port": port, "requireToken": True, "token": {"env": "TEST_CURBLANE_TOKEN"}},
                          {"TEST_CURBLANE_TOKEN": "server-secret"}, ("--max-body-bytes", "1024"))
        self.wait_ready(port, "server-secret")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cases = [
            ("/v1/guardrails/check", b'{"secret-canary":', "application/json", "server-secret", 400),
            ("/v1/guardrails/check", b"{}", "application/json", "wrong-secret-canary", 401),
            ("/secret-canary", None, None, "server-secret", 404),
            ("/v1/guardrails/check", b"x" * 1025, "application/json", "server-secret", 413),
            ("/v1/guardrails/check", b"secret-canary", "text/plain", "server-secret", 415),
        ]
        for path, body, content_type, token, expected in cases:
            request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body)
            request.add_header("Authorization", "Bearer " + token)
            if content_type:
                request.add_header("Content-Type", content_type)
            with self.assertRaises(urllib.error.HTTPError) as error:
                opener.open(request, timeout=10)
            self.assertEqual(error.exception.code, expected)
            error.exception.close()
        proc.terminate()
        _, stderr = proc.communicate(timeout=10)
        logs = [json.loads(line) for line in stderr.decode().splitlines() if line.startswith('{"kind":"request_rejected"')]
        self.assertEqual(logs, [{"kind": "request_rejected", "status": case[-1]} for case in cases])
        self.assertNotIn(b"secret-canary", stderr)
        self.assertNotIn(b"server-secret", stderr)

    def test_a_token_names_a_file_or_a_variable_not_both(self):
        p = self.start({"token": {"file": "a", "env": "B"}})
        _, err = p.communicate(timeout=10)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"not both", err)


if __name__ == "__main__":
    unittest.main()
