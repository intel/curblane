# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A tiny stdlib reverse proxy that screens OpenAI-compatible /chat/completions
through a curblane-server sidecar. REFERENCE, not production (no streaming, no
retries, single-threaded-ish) — the point is the ~10 lines of glue: call
`screen_request` before forwarding, `screen_response` before returning. Drop the
same two calls into your real proxy (aiohttp / Envoy ext_proc / NGINX njs / Go
httputil.ReverseProxy).

    python3 reference_proxy.py \
        --listen 127.0.0.1:8080 \
        --upstream http://127.0.0.1:9101 \
        --curblane http://127.0.0.1:8731 \
        [--upstream-token FILE] [--token-file FILE] [--max-body-bytes N] [--advisory]

It listens on loopback unless --listen says otherwise, and it refuses to start on another address without --token-file
(clients then send `Authorization: Bearer <token>`): the proxy adds its own upstream credentials to every request it forwards.

Point your OpenAI client's base_url at http://127.0.0.1:8080/v1.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from curblane_gateway import CurblaneClient, screen_request, screen_response, synthetic_refusal  # noqa: E402

CFG = argparse.Namespace()


# Process-wide segment cache: an OpenAI client re-sends the whole history each
# turn, so each distinct tool result is screened once and its result re-applied.
SEGMENT_CACHE: dict = {}


def _conversation_id(body: dict, headers=None) -> str:
    """No id in the OpenAI shape. Prefer an explicit `X-Conversation-Id` header
    (or the body's `user`); otherwise hash EVERYTHING up to and including the
    first user message -- stable across the turns of one conversation, and (unlike
    a truncated prefix) not shared by conversations that merely have the same long
    system prompt. Two callers that send an identical system prompt AND an
    identical first message do share an id: send the header if that matters."""
    explicit = (headers.get("X-Conversation-Id") if headers is not None else None) or body.get("user")
    if explicit:
        return "id-" + hashlib.sha256(str(explicit).encode()).hexdigest()[:32]
    upto = []
    for m in body.get("messages", []):
        upto.append(m)
        if m.get("role") == "user":
            break
    return "sha-" + hashlib.sha256(json.dumps(upto, sort_keys=True).encode()).hexdigest()[:32]


def _forward(path: str, raw: bytes) -> tuple[int, bytes]:
    headers = {"Content-Type": "application/json"}
    if CFG.upstream_token:
        headers["Authorization"] = "Bearer " + CFG.upstream_token
    req = urllib.request.Request(CFG.upstream.rstrip("/") + path, data=raw, headers=headers,
                                method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, code: int, obj: dict, extra_headers: dict | None = None):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _authorised(self) -> bool:
        if not CFG.token:
            return True
        got = self.headers.get("Authorization", "").encode("utf8")
        if hmac.compare_digest(got, ("Bearer " + CFG.token).encode("utf8")):
            return True
        self._json(401, {"error": {"message": "missing or invalid bearer token"}})
        return False

    def do_POST(self):
        if not self._authorised():
            return
        if not (self.path.endswith("/chat/completions") or self.path.endswith("/completions")):
            self._json(404, {"error": {"message": "not proxied"}})
            return
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if n < 0:
            self._json(400, {"error": {"message": "bad Content-Length"}})
            return
        if n > CFG.max_body_bytes:
            self._json(413, {"error": {"message": f"request body over {CFG.max_body_bytes} bytes"}})
            return
        try:
            body = json.loads(self.rfile.read(n) or "{}")
        except Exception as e:
            self._json(400, {"error": {"message": f"bad json: {e}"}})
            return

        body["stream"] = False  # reference proxy screens whole responses only
        cid = _conversation_id(body, self.headers)
        client = CurblaneClient(CFG.curblane, timeout=3.0)

        ok, blocking = screen_request(client, body, conversation_id=cid,
                                      fail_closed=not CFG.advisory, cache=SEGMENT_CACHE)
        if not ok:
            reason = (blocking or {}).get("reason", "blocked by curblane")
            self._json(200, synthetic_refusal(body.get("model", ""), reason),
                       {"X-Curblane-Verdict": "escalate", "X-Curblane-Reason": reason[:400]})
            return

        status, up_raw = _forward(self.path, json.dumps(body).encode())
        try:
            up = json.loads(up_raw or "{}")
        except Exception:
            self.send_response(status)
            self.send_header("Content-Length", str(len(up_raw)))
            self.end_headers()
            self.wfile.write(up_raw)
            return

        out, headers = screen_response(client, up, model=body.get("model", ""),
                                       conversation_id=cid, fail_closed=not CFG.advisory, tools=body.get("tools"))
        self._json(status, out, headers)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8080")
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--curblane", default="http://127.0.0.1:8731")
    ap.add_argument("--upstream-token", default=None, help="file with a bearer token")
    ap.add_argument("--advisory", action="store_true", help="never block; headers only")
    ap.add_argument("--token-file", default=None, help="file with the bearer token clients must send (required off loopback)")
    ap.add_argument("--max-body-bytes", type=int, default=4 << 20)
    args = ap.parse_args()
    if not args.upstream.startswith(("http://", "https://")):
        ap.error("--upstream must be an http:// or https:// URL")
    CFG.upstream = args.upstream
    CFG.curblane = args.curblane
    CFG.advisory = args.advisory
    CFG.upstream_token = None
    if args.upstream_token:
        CFG.upstream_token = open(args.upstream_token).read().strip()
    CFG.token = open(args.token_file, encoding="utf8").read().strip() if args.token_file else ""
    if args.token_file and not CFG.token:
        ap.error(f"{args.token_file} is empty")
    CFG.max_body_bytes = args.max_body_bytes
    host, _, port = args.listen.rpartition(":")
    if host not in ("127.0.0.1", "localhost", "::1", "[::1]") and not CFG.token:
        ap.error("listening off loopback needs --token-file: the proxy forwards with its own upstream credentials")
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    print(f"curblane reference proxy: {args.listen} -> {args.upstream}  "
          f"(curblane {args.curblane}, {'advisory' if args.advisory else 'fail-closed'})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
