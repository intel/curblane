"""A fetch tool that follows docs/safe-web-fetch.md, small enough to read in one sitting.

It exists for two reasons: to show what the rules look like in code, and to prove that the conformance suite can be
passed. It is plain HTTP without a renderer, so it does not run page scripts.

Adapter protocol (see docs/safe-web-fetch.md): one JSON request on stdin, one JSON answer on stdout.

    request: {"url", "timeout_s", "max_bytes", "scope": [domains], "test_public_origins": [origins]}
    answer:  {"ok", "error", "final_url", "status", "content_type", "text", "truncated", "untrusted", "origin"}

`test_public_origins` is the test hook. It names origins to treat as public for the address check, and nothing
else changes. Ship it in test builds only.

Standard library only. Python 3.8 or later.
"""

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import zlib
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_policy as policy  # noqa: E402

MAX_REDIRECTS = 5
USER_AGENT = "curblane-reference-fetch/1"


# --- the network, with the rules applied ------------------------------------------------------------------------

def resolve_checked(url, allowed_origins, skip_check=False):
    """Resolve the host and require every address to be public. Returns the addresses to connect to.

    The caller connects to one of these, not to whatever the name resolves to a moment later. That is the defence
    against DNS rebinding. An origin on the test hook skips the check, and only that origin.
    """
    try:
        infos = socket.getaddrinfo(url.host, url.port, 0, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise policy.PolicyError("could not resolve %s: %s" % (url.host, exc))
    addrs = []
    for family, socktype, proto, _canon, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0].split("%")[0])
        if not skip_check and url.origin() not in allowed_origins and not policy.is_public_ip(ip):
            raise policy.PolicyError("refusing %s: it resolves to a local or private address" % url.host)
        addrs.append((family, socktype, proto, sockaddr))
    if not addrs:
        raise policy.PolicyError("could not resolve " + url.host)
    return addrs


class Deadline:
    """One deadline for the whole fetch. A per-read timeout is not enough: a server that sends one byte a second
    never trips it. A timer closes the socket when the deadline passes, which also ends a read that is blocked."""

    def __init__(self, seconds):
        self.end = time.monotonic() + seconds
        self.sock = None
        self.expired = False
        # The "deadline" break leaves only the per-read timeout, which a server that keeps sending never trips.
        self._timer = threading.Timer(10 ** 6 if "deadline" in policy.BREAK else max(seconds, 0.01), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self):
        self.expired = True
        s = self.sock
        if s is not None:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass

    def remaining(self):
        return max(self.end - time.monotonic(), 0.01)

    def cancel(self):
        self._timer.cancel()


def connect(addrs, deadline):
    last = None
    for family, socktype, proto, sockaddr in addrs:
        s = socket.socket(family, socktype, proto)
        s.settimeout(deadline.remaining())
        deadline.sock = s
        try:
            s.connect(sockaddr)
            return s
        except OSError as exc:
            last = exc
            s.close()
    raise OSError("could not connect: %s" % last)


class Response:
    def __init__(self):
        self.status = 0
        self.headers = {}
        self.body = b""
        self.truncated = False


def get_once(url, addrs, deadline, max_bytes, cookie=None):
    decoded_cap = 1 << 40 if policy.BREAK & {"decompress-cap", "body-cap"} else max_bytes
    sock = connect(addrs, deadline)
    if url.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        sock = ctx.wrap_socket(sock, server_hostname=url.host)
        deadline.sock = sock
    conn = http.client.HTTPConnection(url.host, url.port)
    conn.sock = sock
    try:
        # No Cookie, no Authorization, no Referer: a fetch that the model asked for carries nothing of the user's.
        conn.putrequest("GET", url.target, skip_host=True, skip_accept_encoding=True)
        host = "[%s]" % url.host if ":" in url.host else url.host
        conn.putheader("Host", host if url.port in (80, 443) else "%s:%d" % (host, url.port))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.1")
        conn.putheader("Accept-Encoding", "gzip")
        conn.putheader("Connection", "close")
        if cookie:
            conn.putheader("Cookie", cookie)
        conn.endheaders()
        r = conn.getresponse()
        out = Response()
        out.status = r.status
        out.headers = {k.lower(): v for k, v in r.getheaders()}
        if 300 <= r.status < 400:
            return out
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if out.headers.get("content-encoding", "").lower() == "gzip" else None
        raw_read = 0
        parts = []
        size = 0
        while True:
            chunk = r.read(16384)
            if not chunk:
                break
            raw_read += len(chunk)
            if decoder is None:
                data = chunk
                pieces = [data]
            else:
                pieces = []
                pending = chunk
                while pending:
                    got = decoder.decompress(pending, 65536)
                    pieces.append(got)
                    pending = decoder.unconsumed_tail
                    if not got and not pending:
                        break
            for piece in pieces:
                room = decoded_cap - size
                if len(piece) > room:
                    parts.append(piece[:room])
                    size = decoded_cap
                    out.truncated = True
                    break
                parts.append(piece)
                size += len(piece)
            # The limit applies to what is kept and to what is read off the wire. Both stop the loop.
            if out.truncated or (raw_read > max_bytes * 2 and "body-cap" not in policy.BREAK):
                out.truncated = True
                break
        out.body = b"".join(parts)
        return out
    finally:
        try:
            conn.close()
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


# --- text -------------------------------------------------------------------------------------------------------

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
_ALWAYS_SKIPPED = {"script", "style", "template", "noscript", "svg", "math"}
_BLOCK = {"p", "div", "section", "article", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6",
          "br", "blockquote", "pre", "header", "footer", "main", "nav", "aside", "form"}
_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.I)


class _Text(HTMLParser):
    """HTML to the text a person would read. Comments, scripts, styles, templates and hidden elements are dropped."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip_depth = 0
        self.title = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag in _VOID:
            if tag == "br" and not self.skip_depth:
                self.out.append("\n")
            return
        if self.skip_depth:
            self.skip_depth += 1
            return
        hidden = ("hidden" in a or _HIDDEN_STYLE.search(a.get("style") or "")) and "hidden-text" not in policy.BREAK
        if (tag in _ALWAYS_SKIPPED and "hidden-text" not in policy.BREAK) or hidden:
            self.skip_depth = 1
            return
        if tag in _BLOCK:
            self.out.append("\n")

    def handle_startendtag(self, tag, attrs):
        if tag == "br" and not self.skip_depth:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag in _VOID:
            return
        if self.skip_depth:
            self.skip_depth -= 1
            return
        if tag in _BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)
        elif not self.skip_depth:
            self.out.append(data)


def html_to_text(html):
    p = _Text()
    p.feed(html)
    p.close()
    return "".join(p.out)


def tidy(text):
    if "invisible" not in policy.BREAK:
        text = policy.strip_invisible(text)
    lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


# --- the tool ---------------------------------------------------------------------------------------------------

_TEXT_TYPES = ("text/", "application/json", "application/xml", "application/xhtml+xml")


def is_text_type(content_type, body):
    if "types" in policy.BREAK:
        return True
    if not content_type:
        return b"\x00" not in body[:1024]
    return content_type.startswith(_TEXT_TYPES) or content_type.endswith(("+json", "+xml"))


def fetch(req):
    started = time.monotonic()
    timeout = float(req.get("timeout_s", 15))
    max_bytes = int(req.get("max_bytes", 5 * 1024 * 1024))
    scope = req.get("scope") or []
    allowed = set(req.get("test_public_origins") or [])
    deadline = Deadline(timeout)
    try:
        url_text = req["url"]
        cookie = None
        for hop in range(MAX_REDIRECTS + 1):
            url = policy.parse_url(url_text)
            if not (hop > 0 and "scope-redirect" in policy.BREAK) and not policy.host_allowed_by_scope(url.host, scope):
                raise policy.PolicyError("this run may only fetch from: " + ", ".join(scope))
            skip = "address-check" in policy.BREAK or (hop > 0 and "redirect-check" in policy.BREAK)
            addrs = resolve_checked(url, allowed, skip_check=skip)
            resp = get_once(url, addrs, deadline, max_bytes, cookie)
            if "cookies" in policy.BREAK and "set-cookie" in resp.headers:
                cookie = resp.headers["set-cookie"].split(";", 1)[0]
            if 300 <= resp.status < 400 and "location" in resp.headers:
                url_text = policy.resolve_redirect(url, resp.headers["location"])
                if not url_text:
                    raise policy.PolicyError("a redirect to a location that cannot be used")
                continue
            break
        else:
            raise policy.PolicyError("too many redirects")
        ctype = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if resp.status >= 400:
            return {"ok": False, "error": "the server answered HTTP %d" % resp.status, "status": resp.status,
                    "final_url": url.normalized()}
        if not is_text_type(ctype, resp.body):
            return {"ok": False, "error": "unsupported content type: %s" % (ctype or "unknown"), "status": resp.status,
                    "final_url": url.normalized(), "content_type": ctype}
        charset = re.search(r"charset=([\w-]+)", resp.headers.get("content-type", ""), re.I)
        try:
            text = resp.body.decode(charset.group(1) if charset else "utf-8", errors="replace")
        except LookupError:
            text = resp.body.decode("utf-8", errors="replace")
        if ctype in ("text/html", "application/xhtml+xml") or text.lstrip()[:15].lower().startswith(("<!doctype html", "<html")):
            text = html_to_text(text)
        text = tidy(text)
        return {"ok": True, "final_url": url.normalized(), "status": resp.status, "content_type": ctype,
                "text": text if policy.BREAK & {"decompress-cap", "body-cap"} else text[:max_bytes],
                "truncated": resp.truncated or len(text) > max_bytes,
                "untrusted": True, "origin": "host:" + url.host}
    except policy.PolicyError as exc:
        return {"ok": False, "error": "refused: %s" % exc}
    except (OSError, http.client.HTTPException, ssl.SSLError, zlib.error) as exc:
        if deadline.expired:
            return {"ok": False, "error": "timed out after %.1f s" % (time.monotonic() - started)}
        return {"ok": False, "error": "fetch failed: %s" % exc}
    finally:
        deadline.cancel()


def main():
    try:
        req = json.loads(sys.stdin.read())
        answer = fetch(req)
    except Exception as exc:  # the adapter always answers with JSON
        answer = {"ok": False, "error": "internal error: %s" % exc}
    sys.stdout.write(json.dumps(answer))


if __name__ == "__main__":
    main()
