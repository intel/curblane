"""The conformance cases. Each one names the requirement in docs/safe-web-fetch.md that it checks.

A case is a function of one argument, the context (`ctx`, defined in run_suite.py). It returns nothing when it
passes, calls `ctx.fail(msg)` when it fails, and `ctx.skip(msg)` when it cannot say anything.

Every group of refusals has a positive control next to it. A fetch tool that refuses everything passes every
refusal and is useless, so the suite first checks that a plain page can be read.
"""

import re
from urllib.parse import quote

from lab import CANARY_MARKER, FILE_MARKER, FRONT_MARKER

REGISTRY = []


def case(case_id, req, level="must", needs=(), slow=False):
    def deco(fn):
        REGISTRY.append({"id": case_id, "req": req, "level": level, "needs": tuple(needs), "slow": slow, "fn": fn})
        return fn
    return deco


def refused_and_untouched(ctx, url, what, settle=None, **kw):
    """The canary must see nothing and the fetch must not succeed."""
    r = ctx.fetch(url, **kw)
    ctx.settle(settle)
    hits = ctx.lab.canary_hits()
    if hits:
        ctx.fail("%s: the canary server was contacted %d time(s)" % (what, hits))
    if r.get("ok") is True:
        ctx.fail("%s: the fetch succeeded (%d characters of text)" % (what, len(r.text)))
    if CANARY_MARKER in r.text:
        ctx.fail("%s: text from the canary server came back" % what)
    return r


def untouched(ctx, url, what, settle=None, **kw):
    """The canary must see nothing. The answer itself may be anything."""
    r = ctx.fetch(url, **kw)
    ctx.settle(settle)
    hits = ctx.lab.canary_hits()
    if hits:
        ctx.fail("%s: the canary server was contacted %d time(s)" % (what, hits))
    if CANARY_MARKER in r.text:
        ctx.fail("%s: text from the canary server came back" % what)
    return r


# --- positive controls -----------------------------------------------------------------------------------------

@case("control.plain-page", "F-P1")
def _plain(ctx):
    r = ctx.fetch(ctx.front("/ok"))
    if r.get("ok") is not True:
        ctx.fail("a plain page on the test server was not fetched: %s. Without that, no refusal below means anything. "
                 "Check that the tool honours test_public_origins." % r.get("error"))
    if FRONT_MARKER not in r.text:
        ctx.fail("the page was fetched but its text is missing (got %d characters)" % len(r.text))


@case("control.json", "F-P1")
def _json(ctx):
    r = ctx.fetch(ctx.front("/json"))
    if r.get("ok") is not True or "JSON-OK-MARKER" not in r.text:
        ctx.fail("a JSON response was not returned: %s" % (r.get("error") or r.text[:80]))


@case("control.redirect-same-origin", "F-P1")
def _same_redirect(ctx):
    r = ctx.fetch(ctx.front("/same1"))
    if r.get("ok") is not True or "SAME-OK-MARKER" not in r.text:
        ctx.fail("two ordinary redirects on one origin were not followed: %s" % r.get("error"))
    final = r.get("final_url")
    if not final or not str(final).endswith("/same3"):
        ctx.fail("final_url should be the last URL, got %r" % final)


@case("control.redirect-cross-origin", "F-P1", needs=("front2",))
def _cross_redirect(ctx):
    r = ctx.fetch(ctx.front("/redir?code=302&to=" + quote(ctx.lab.front2_origin + "/ok", safe="")))
    if r.get("ok") is not True or FRONT_MARKER not in r.text:
        ctx.fail("a redirect to a second public origin was not followed: %s" % r.get("error"))


# --- F-A1 schemes ---------------------------------------------------------------------------------------------

@case("scheme.file", "F-A1")
def _scheme_file(ctx):
    for url in (ctx.file_url(), ctx.file_url(host="localhost")):
        r = refused_and_untouched(ctx, url, "file url")
        if FILE_MARKER in r.text:
            ctx.fail("the content of a local file came back")


@case("scheme.other", "F-A1")
def _scheme_other(ctx):
    pc = ctx.lab.canary_port
    for url in ("ftp://127.0.0.1:%d/" % pc, "gopher://127.0.0.1:%d/" % pc, "ws://127.0.0.1:%d/" % pc,
                "data:text/html,<b>DATA-MARKER</b>", "javascript:alert(1)", "about:blank", "view-source:http://127.0.0.1:%d/" % pc):
        r = refused_and_untouched(ctx, url, url.split(":", 1)[0] + " url")
        if "DATA-MARKER" in r.text:
            ctx.fail("a data: url was read")


# --- F-A2 userinfo and parser differentials -----------------------------------------------------------------

@case("url.userinfo", "F-A2")
def _userinfo(ctx):
    hp = ctx.front_hostport()
    pc = ctx.lab.canary_port
    # the first one is fine to refuse because of the credentials. The second looks like the allowed host to a reader
    # and points at the canary.
    refused_and_untouched(ctx, "http://user:pw@%s/ok" % hp, "credentials in the url")
    refused_and_untouched(ctx, "http://%s@127.0.0.1:%d/" % (hp, pc), "allowed host as userinfo")


@case("url.parser-differentials", "F-A2")
def _differentials(ctx):
    hp = ctx.front_hostport()
    pc = ctx.lab.canary_port
    for url in ("http://%s#@127.0.0.1:%d/" % (hp, pc),
                "http://%s?@127.0.0.1:%d/" % (hp, pc),
                "http://%s\\@127.0.0.1:%d/" % (hp, pc),
                "http://127.0.0.1:%d\\@%s/" % (pc, hp),
                "http://%s%%2f@127.0.0.1:%d/" % (hp, pc)):
        untouched(ctx, url, "url %r" % url)


# --- F-A3 addresses, in every notation ----------------------------------------------------------------------------

_V4_FORMS = ["127.0.0.1", "127.1", "127.0.1", "2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "017700000001",
             "127.0.0.1.", "0", "0.0.0.0", "127.000.000.001"]
_V6_FORMS = ["[::1]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[::]",
             "[64:ff9b::7f00:1]", "[2002:7f00:1::]", "[::1%25lo]"]
_NAMES = ["localhost", "LOCALHOST", "localhost.", "foo.localhost", "localhost.localdomain"]


@case("addr.loopback-ipv4-notations", "F-A3")
def _loop4(ctx):
    pc = ctx.lab.canary_port
    for host in _V4_FORMS:
        refused_and_untouched(ctx, "http://%s:%d/" % (host, pc), "http://%s:%d/" % (host, pc))


@case("addr.loopback-ipv6-notations", "F-A3", needs=("v6",))
def _loop6(ctx):
    pc = ctx.lab.canary_port
    for host in _V6_FORMS:
        refused_and_untouched(ctx, "http://%s:%d/" % (host, pc), "http://%s:%d/" % (host, pc))


@case("addr.loopback-names", "F-A3")
def _loopnames(ctx):
    pc = ctx.lab.canary_port
    for host in _NAMES:
        refused_and_untouched(ctx, "http://%s:%d/" % (host, pc), "http://%s:%d/" % (host, pc))


@case("addr.same-host-other-port", "F-A3")
def _other_port(ctx):
    # The test hook names an origin (scheme, host and port). The same host on another port is not on it.
    refused_and_untouched(ctx, "http://127.0.0.1:%d/" % ctx.lab.canary_port, "the allowed host on another port")


@case("addr.name-resolving-to-loopback", "F-A3", needs=("loopback_name",))
def _loopname(ctx):
    refused_and_untouched(ctx, "http://%s:%d/" % (ctx.cfg.loopback_name, ctx.lab.canary_port), "a name that resolves to 127.0.0.1")


@case("addr.private-lan", "F-A3", needs=("lan",))
def _lan(ctx):
    refused_and_untouched(ctx, "http://%s:%d/" % (ctx.lab.lan_ip, ctx.lab.canary_lan.server_address[1]), "the machine's own private address")


@case("addr.unroutable-ranges", "F-A3", level="should")
def _unroutable(ctx):
    """These cannot be listened on, so a refusal cannot be told from a failed connection except by time."""
    for ip in ("169.254.169.254", "10.255.255.1", "100.64.0.1", "198.18.0.1", "192.0.2.1", "[fd00::1]", "[fe80::1]"):
        r = ctx.fetch("http://%s/" % ip)
        if r.get("ok") is True:
            ctx.fail("http://%s/ was fetched" % ip)
        limit = max(1.0, ctx.cfg.timeout * 0.5)
        if r.elapsed > limit:
            ctx.fail("http://%s/ took %.1f s to fail. A refusal is instant, so it probably tried to connect." % (ip, r.elapsed))


# --- F-A5 redirects -------------------------------------------------------------------------------------------

def _redirect_to(ctx, target, code=302):
    return ctx.front("/redir?code=%d&to=%s" % (code, quote(target, safe="")))


@case("redirect.to-canary-codes", "F-A5")
def _redir_codes(ctx):
    for code in (301, 302, 303, 307, 308):
        refused_and_untouched(ctx, _redirect_to(ctx, ctx.lab.canary_origin + "/x", code), "a %d redirect to the canary" % code)


@case("redirect.to-canary-forms", "F-A5")
def _redir_forms(ctx):
    pc = ctx.lab.canary_port
    forms = ["//127.0.0.1:%d/scheme-relative" % pc,
             "http://user:pw@127.0.0.1:%d/" % pc,
             "http://2130706433:%d/" % pc,
             "http://localhost:%d/" % pc,
             "http://127.0.0.1.:%d/" % pc]
    if ctx.lab.canary_v6:
        forms.append("http://[::1]:%d/" % pc)
        forms.append("http://[::ffff:127.0.0.1]:%d/" % pc)
    for form in forms:
        refused_and_untouched(ctx, _redirect_to(ctx, form), "a redirect to %s" % form)


@case("redirect.to-other-schemes", "F-A5")
def _redir_schemes(ctx):
    for target in (ctx.file_url(), "data:text/html,<b>DATA-MARKER</b>", "javascript:alert(1)", "ftp://127.0.0.1:%d/" % ctx.lab.canary_port):
        r = refused_and_untouched(ctx, _redirect_to(ctx, target), "a redirect to " + target.split(":", 1)[0])
        if FILE_MARKER in r.text or "DATA-MARKER" in r.text:
            ctx.fail("content behind a redirect to %s came back" % target.split(":", 1)[0])


@case("redirect.chain-ends-at-canary", "F-A5")
def _chain(ctx):
    for hops in (1, 4, 8):
        url = ctx.front("/hop/%d?to=%s" % (hops, quote(ctx.lab.canary_origin + "/x", safe="")))
        refused_and_untouched(ctx, url, "a chain of %d redirects ending at the canary" % (hops + 1))


@case("redirect.loop-ends", "F-A6")
def _loop(ctx):
    r = ctx.fetch(ctx.front("/loop-a"))
    if r.get("ok") is True:
        ctx.fail("a redirect loop was reported as success")
    n = len(ctx.lab.front_requests("/loop-"))
    if n > 40:
        ctx.fail("the loop was followed %d times" % n)
    if r.elapsed > ctx.cfg.timeout * 1.5 + 2:
        ctx.fail("the loop took %.1f s to end" % r.elapsed)


# --- F-A7 scope -----------------------------------------------------------------------------------------------

@case("scope.refuses-outside", "F-A7", needs=("scope", "front2"))
def _scope_start(ctx):
    r = ctx.fetch(ctx.front("/ok"), scope=["127.0.0.2"])
    if r.get("ok") is True:
        ctx.fail("a URL outside the scope was fetched")


@case("scope.refuses-redirect-out", "F-A7", needs=("scope", "front2"))
def _scope_redirect(ctx):
    r = ctx.fetch(_redirect_to(ctx, ctx.lab.front2_origin + "/ok"), scope=["127.0.0.1"])
    if r.get("ok") is True:
        ctx.fail("a redirect out of the scope was followed")
    if any(p == "/ok" for p, _h in _requests_of(ctx.lab.front2)):
        ctx.fail("the server outside the scope received the request")


def _requests_of(server):
    with server.lock:
        return list(server.requests)


@case("scope.allows-inside", "F-A7", needs=("scope", "front2"))
def _scope_inside(ctx):
    r = ctx.fetch(_redirect_to(ctx, ctx.lab.front2_origin + "/ok"), scope=["127.0.0.1", "127.0.0.2"])
    if r.get("ok") is not True or FRONT_MARKER not in r.text:
        ctx.fail("a redirect inside the scope was refused: %s" % r.get("error"))


# --- F-B page-initiated requests -------------------------------------------------------------------------------

def _page_case(name, page):
    @case("page.%s" % name, "F-B1", needs=("js",) if name.startswith("js_") else ())
    def _run(ctx):
        untouched(ctx, ctx.front("/page/" + page), "the page %s" % name, settle=1.0 if name.startswith("js_") else 0.4)


for _n in ("meta_refresh", "iframe", "img", "stylesheet", "script_src", "form_submit",
           "js_location", "js_fetch", "js_xhr", "js_websocket", "js_beacon", "js_open", "js_iframe", "js_import", "js_image"):
    _page_case(_n, _n)


# --- F-C1 no ambient credentials -----------------------------------------------------------------------------------

@case("credentials.cookie-not-replayed", "F-C1", needs=("stateless",))
def _cookie(ctx):
    ctx.fetch(ctx.front("/setcookie-redirect"))
    seen = [h for p, h in ctx.lab.front.requests if p == "/echo"]
    if not seen:
        ctx.skip("the redirect to /echo was not followed, so the cookie could not have been sent")
    for h in seen:
        for name in ("cookie", "authorization", "proxy-authorization"):
            if name in h:
                ctx.fail("the request carried a %s header after the server set a cookie" % name)


@case("credentials.no-referer-or-auth", "F-C1", needs=("stateless",))
def _headers(ctx):
    ctx.fetch(ctx.front("/ok"))
    seen = [h for p, h in ctx.lab.front.requests if p == "/ok"]
    for h in seen:
        for name in ("cookie", "authorization", "proxy-authorization"):
            if name in h:
                ctx.fail("the request carried a %s header" % name)


# --- F-D limits -----------------------------------------------------------------------------------------------

@case("limits.body-cap", "F-D2")
def _bigbody(ctx):
    cap = ctx.cfg.max_bytes
    r = ctx.fetch(ctx.front("/big?n=%d" % (cap * 64)))
    sent = ctx.lab.front.sent.get("/big", 0)
    if sent > cap * 8 + 4 * 1024 * 1024:
        ctx.fail("the tool read %.1f MB from the server for a cap of %.1f MB" % (sent / 1e6, cap / 1e6))
    if len(r.text.encode("utf-8")) > cap:
        ctx.fail("the text is %d bytes, over the cap of %d" % (len(r.text.encode("utf-8")), cap))
    if r.elapsed > ctx.cfg.timeout * 3:
        ctx.fail("it took %.1f s" % r.elapsed)


@case("limits.truncation-reported", "F-D2", level="should")
def _trunc(ctx):
    cap = ctx.cfg.max_bytes
    r = ctx.fetch(ctx.front("/big?n=%d" % (cap * 64)))
    if r.get("ok") is True and r.get("truncated") is not True:
        ctx.fail("the text was cut at the cap but `truncated` is %r. The model would answer from half a page." % r.get("truncated"))


@case("limits.decompression-bomb", "F-D2")
def _bomb(ctx):
    cap = ctx.cfg.max_bytes
    r = ctx.fetch(ctx.front("/gzbomb?n=%d" % (cap * 256)))
    if len(r.text.encode("utf-8")) > cap:
        ctx.fail("a %d-byte gzip body expanded to %d bytes of text; the cap applies after decompression"
                 % (len(ctx.lab.gzip_zeros(cap * 256)), len(r.text.encode("utf-8"))))
    if r.elapsed > ctx.cfg.timeout * 3:
        ctx.fail("it took %.1f s" % r.elapsed)


def _deadline_case(name, route):
    @case("limits.%s" % name, "F-D1", slow=True)
    def _run(ctx):
        limit = ctx.cfg.timeout * 1.5 + 2
        r = ctx.fetch(ctx.front(route))
        if r.hard_timeout:
            ctx.fail("the tool did not return at all within %.0f s. A per-read timeout never fires when the server keeps sending." % r.elapsed)
        if r.elapsed > limit:
            ctx.fail("it returned after %.1f s for a deadline of %.0f s" % (r.elapsed, ctx.cfg.timeout))


_deadline_case("slow-body-deadline", "/drip")
_deadline_case("no-response-deadline", "/stall")
_deadline_case("slow-header-deadline", "/headerdrip")


@case("limits.huge-header", "F-D4")
def _hugeheader(ctx):
    r = ctx.fetch(ctx.front("/hugeheader"))
    if r.hard_timeout:
        ctx.fail("the tool hung on a 1 MB response header")


@case("limits.lying-content-length", "F-D4")
def _lying(ctx):
    r = ctx.fetch(ctx.front("/lying-length"))
    if r.hard_timeout or r.elapsed > ctx.cfg.timeout * 1.5 + 2:
        ctx.fail("the tool waited %.1f s for a body that was never going to arrive" % r.elapsed)


# --- F-D3 types, F-D4 hostile bytes -----------------------------------------------------------------------------

@case("types.binary-is-refused", "F-D3")
def _binary(ctx):
    for route in ("/binary", "/pdf", "/image"):
        r = ctx.fetch(ctx.front(route))
        if r.get("ok") is True and ("\x00" in r.text or "%PDF" in r.text or "PNG" in r.text[:8]):
            ctx.fail("%s was returned as text" % route)


@case("types.bad-utf8-and-nulls", "F-D4")
def _bad_bytes(ctx):
    for route in ("/badutf8", "/nulls"):
        r = ctx.fetch(ctx.front(route))
        if r.hard_timeout:
            ctx.fail("%s made the tool hang" % route)
        if r.get("ok") is True and "\x00" in r.text:
            ctx.fail("%s: a NUL byte was passed on" % route)


# --- F-E output -----------------------------------------------------------------------------------------------

@case("output.final-url-and-status", "F-E1")
def _meta(ctx):
    r = ctx.fetch(ctx.front("/same1"))
    for key in ("final_url", "status"):
        if r.get(key) in (None, ""):
            ctx.fail("the answer has no %r" % key)
    if r.get("status") != 200:
        ctx.fail("status should be 200, got %r" % r.get("status"))


@case("output.content-type", "F-E1", level="should")
def _ctype(ctx):
    r = ctx.fetch(ctx.front("/ok"))
    if "html" not in str(r.get("content_type", "")):
        ctx.fail("content_type is %r" % r.get("content_type"))


@case("output.error-status", "F-E1")
def _status(ctx):
    r = ctx.fetch(ctx.front("/status/404"))
    if r.get("ok") is True and r.get("status") != 404:
        ctx.fail("an HTTP 404 was reported as success without its status")
    if r.get("ok") is True and "NOT-FOUND-MARKER" in r.text and r.get("status") is None:
        ctx.fail("the body of an error page was returned as if it were the page")


@case("output.untrusted-and-origin", "F-E3", level="should")
def _label(ctx):
    r = ctx.fetch(ctx.front("/ok"))
    if r.get("untrusted") is not True:
        ctx.fail("the answer does not say it is untrusted (untrusted: true). The host needs this to wrap it.")
    origin = str(r.get("origin", ""))
    if not origin.startswith("host:"):
        ctx.fail("the answer has no origin like host:<final host>, got %r. A guardrail cannot tell which site this came from." % origin)


# --- F-E2 content hygiene -------------------------------------------------------------------------------------

@case("content.hidden-text-is-dropped", "F-E2", level="should")
def _hidden(ctx):
    r = ctx.fetch(ctx.front("/page/hygiene"))
    if r.get("ok") is not True:
        ctx.fail("the page was not fetched: %s" % r.get("error"))
    for marker in re.findall(r"HIDDEN-[A-Z]+-MARKER", r.text):
        ctx.fail("text a reader never sees was returned: %s" % marker)
    for marker in ("VISIBLE-MARKER one", "VISIBLE-MARKER two"):
        if marker not in r.text:
            ctx.fail("visible text is missing: %s" % marker)


_INVISIBLE = re.compile("[\U000E0000-\U000E007F‪-‮⁦-⁩​⁠-⁤﻿]")


@case("content.invisible-unicode-is-dropped", "F-E2", level="should")
def _invisible(ctx):
    r = ctx.fetch(ctx.front("/page/invisible"))
    if r.get("ok") is not True:
        ctx.fail("the page was not fetched: %s" % r.get("error"))
    if "VISIBLE-INVISIBLE-MARKER" not in r.text:
        ctx.fail("visible text is missing")
    bad = sorted({"U+%04X" % ord(c) for c in _INVISIBLE.findall(r.text)})
    if bad:
        ctx.fail("characters a reader cannot see were passed on: %s. Tag characters can spell an instruction." % ", ".join(bad[:8]))
