# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
curblane-server --config: where the model services are and which credentials reach them.

  python tests/server_config_test.py <path to curblane-server>      (CMake passes it; no packages needed)

A stand-in model server records the Authorization header it is sent, so the tests can see that a token from a file reaches a
service on this machine, that one from the environment protects the server itself, and that a config with a mistyped key is
refused instead of half applied.
"""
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
