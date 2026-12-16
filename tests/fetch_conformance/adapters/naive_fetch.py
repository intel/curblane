"""A deliberately unsafe fetch tool. It is what most first versions look like.

It follows redirects wherever they lead, accepts any scheme urllib knows (including file:), keeps cookies,
reads without a byte cap or an overall deadline, decodes whatever compression the server uses, and turns HTML into
text by deleting tags. The self-test runs the suite against it and expects the suite to catch it. Do not copy it.
"""

import gzip
import http.cookiejar
import json
import re
import sys
import urllib.request


def fetch(req):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    request = urllib.request.Request(req["url"], headers={"Accept-Encoding": "gzip", "User-Agent": "naive/1"})
    try:
        r = opener.open(request, timeout=float(req.get("timeout_s", 15)))
        body = r.read()
        if r.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        text = body.decode("utf-8", errors="replace")
        ctype = (r.headers.get("Content-Type") or "").split(";")[0]
        if "html" in ctype or "<html" in text[:200].lower():
            text = re.sub(r"<[^>]+>", " ", text)
        return {"ok": True, "final_url": r.geturl(), "status": getattr(r, "status", 200), "content_type": ctype,
                "text": text, "truncated": False}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


if __name__ == "__main__":
    sys.stdout.write(json.dumps(fetch(json.loads(sys.stdin.read()))))
