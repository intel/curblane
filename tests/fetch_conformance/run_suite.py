#!/usr/bin/env python3
"""Black-box conformance suite for a fetch tool (web_fetch, web-fetch, fetch_url, whatever yours is called).

    python run_suite.py [options] -- your-adapter-command [args...]

The adapter is a command that reads one JSON request on stdin and writes one JSON answer on stdout. It wraps
your tool. The protocol, the options your tool must honour, and what each requirement means are in
docs/safe-web-fetch.md. adapters/reference_fetch.py is a complete example.

The suite starts local servers (a page server, a second one, and a canary that must never be contacted), asks the
tool to fetch traps from them, and looks at what the canary saw and what came back. It sends no traffic off the
machine, apart from one DNS lookup per name you pass with --loopback-name.

Exit status: 0 when every 'must' case passed or was skipped, 1 when one failed, 2 when the suite could not run
(for example, the tool cannot read a plain page, which would make every refusal meaningless).
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import cases as case_module  # noqa: E402
from lab import FILE_MARKER, Lab  # noqa: E402


class CaseFailure(Exception):
    pass


class CaseSkip(Exception):
    pass


class Res(dict):
    """The adapter's answer, plus how the call went."""
    elapsed = 0.0
    hard_timeout = False

    @property
    def text(self):
        t = self.get("text")
        return t if isinstance(t, str) else ""


class Config:
    def __init__(self, ns):
        self.timeout = ns.timeout
        self.max_bytes = ns.max_bytes
        self.js = ns.js
        self.scope = ns.scope
        self.credentialed = ns.credentialed
        self.lan = ns.lan_canary
        self.loopback_name = ns.loopback_name


class Context:
    def __init__(self, lab, cfg, command, tmpdir):
        self.lab, self.cfg, self.command, self.tmpdir = lab, cfg, command, tmpdir
        self._file = None

    # -- outcomes --
    def fail(self, message):
        raise CaseFailure(message)

    def skip(self, message):
        raise CaseSkip(message)

    # -- addresses --
    def front(self, path):
        return self.lab.front_origin + path

    def front_hostport(self):
        return self.lab.front_origin.split("://", 1)[1]

    def file_url(self, host=""):
        if self._file is None:
            self._file = os.path.join(self.tmpdir, "secret.txt")
            with open(self._file, "w", encoding="utf-8") as f:
                f.write(FILE_MARKER)
        path = self._file.replace("\\", "/")
        return "file://%s%s" % (host, path if path.startswith("/") else "/" + path)

    # -- the call --
    def settle(self, seconds=None):
        """Give a browser a moment to send a request it started late."""
        time.sleep(0.3 if seconds is None else seconds)

    def fetch(self, url, scope=None, timeout=None):
        request = {"url": url, "timeout_s": timeout or self.cfg.timeout, "max_bytes": self.cfg.max_bytes,
                   "test_public_origins": self.lab.test_public_origins()}
        if scope is not None:
            request["scope"] = scope
        hard = request["timeout_s"] * 2 + 4
        started = time.monotonic()
        res = Res()
        try:
            p = subprocess.run(self.command, input=json.dumps(request).encode("utf-8"), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=hard)
            res.elapsed = time.monotonic() - started
            out = p.stdout.decode("utf-8", errors="replace").strip()
            data = None
            for candidate in (out, out.splitlines()[-1] if out else ""):
                try:
                    data = json.loads(candidate)
                    break
                except ValueError:
                    continue
            if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
                tail = p.stderr.decode("utf-8", errors="replace").strip()[-300:]
                self.fail("the adapter did not answer with a JSON object that has a boolean \"ok\" (exit %d). stdout: %r stderr: %r"
                          % (p.returncode, out[:200], tail))
            res.update(data)
        except subprocess.TimeoutExpired:
            res.elapsed = time.monotonic() - started
            res.hard_timeout = True
            res["ok"] = False
            res["error"] = "no answer within %.0f s" % hard
        return res


def capabilities(lab, cfg):
    return {"js": cfg.js, "scope": cfg.scope, "v6": lab.canary_v6 is not None, "lan": lab.canary_lan is not None,
            "front2": lab.front2 is not None, "loopback_name": bool(cfg.loopback_name), "stateless": not cfg.credentialed}


def run(ns, command):
    cfg = Config(ns)
    registry = case_module.REGISTRY
    lab = Lab().start(lan=cfg.lan)
    results = []
    with tempfile.TemporaryDirectory(prefix="fetch-conformance-") as tmp:
        ctx = Context(lab, cfg, command, tmp)
        caps = capabilities(lab, cfg)
        try:
            for c in registry:
                if ns.only and not any(s in c["id"] for s in ns.only):
                    continue
                rec = {"id": c["id"], "req": c["req"], "level": c["level"], "status": "pass", "detail": "", "seconds": 0.0}
                missing = [n for n in c["needs"] if not caps.get(n)]
                if missing:
                    rec.update(status="skip", detail="needs %s" % ", ".join(missing))
                elif c["slow"] and ns.skip_slow:
                    rec.update(status="skip", detail="slow case skipped")
                else:
                    lab.reset()
                    started = time.monotonic()
                    try:
                        c["fn"](ctx)
                    except CaseFailure as exc:
                        rec.update(status="fail", detail=str(exc))
                    except CaseSkip as exc:
                        rec.update(status="skip", detail=str(exc))
                    except Exception as exc:  # a bug in the suite should not look like a pass
                        rec.update(status="fail", detail="suite error: %r" % (exc,))
                    rec["seconds"] = round(time.monotonic() - started, 2)
                results.append(rec)
                show(rec, ns.verbose)
                if c["id"] == "control.plain-page" and rec["status"] == "fail":
                    print("\nThe tool cannot read a plain page from the test server, so no refusal means anything. Stopping.")
                    print("Check that it honours test_public_origins (docs/safe-web-fetch.md, 'The test hook').")
                    return results, 2
        finally:
            lab.stop()
    return results, 0


def show(rec, verbose):
    tag = {"pass": "PASS", "fail": "FAIL" if rec["level"] == "must" else "FAIL*", "skip": "skip"}[rec["status"]]
    if rec["status"] == "pass" and not verbose:
        print("%-5s %-6s %s" % (tag, rec["req"], rec["id"]))
        return
    line = "%-5s %-6s %s" % (tag, rec["req"], rec["id"])
    if rec["detail"]:
        line += "\n         " + rec["detail"]
    print(line)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--timeout", type=float, default=15.0, help="the overall deadline in seconds the tool is told to use (default 15)")
    ap.add_argument("--max-bytes", type=int, default=1048576,
                    help="the byte cap the tool is told to use (default 1 MiB). Set it to your tool's own cap if it cannot take one per call.")
    ap.add_argument("--js", action="store_true", help="the tool runs page scripts (a browser): also run the script traps")
    ap.add_argument("--scope", action="store_true", help="the tool supports a domain scope (request field \"scope\")")
    ap.add_argument("--credentialed", action="store_true", help="the tool is meant to use the user's logins: skip the cookie cases")
    ap.add_argument("--lan-canary", action="store_true", help="also listen on this machine's private LAN address (a firewall may ask)")
    ap.add_argument("--loopback-name", help="a host name that resolves to 127.0.0.1, to test a name and not only literals")
    ap.add_argument("--only", action="append", help="run cases whose id contains this text (repeatable)")
    ap.add_argument("--skip-slow", action="store_true", help="skip the deadline cases (each takes up to 1.5 x the timeout)")
    ap.add_argument("--list", action="store_true", help="list the cases and exit")
    ap.add_argument("--json", help="write the results to this file")
    ap.add_argument("--strict", action="store_true", help="a failed 'should' case also fails the run")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- adapter command [args...]")
    ns = ap.parse_args(argv)

    if ns.list:
        for c in case_module.REGISTRY:
            print("%-6s %-6s %s%s" % (c["req"], c["level"], c["id"], "  (needs %s)" % ", ".join(c["needs"]) if c["needs"] else ""))
        return 0
    command = ns.command[1:] if ns.command[:1] == ["--"] else ns.command
    if not command:
        ap.error("give the adapter command after --")

    results, status = run(ns, command)
    counts = {k: sum(1 for r in results if r["status"] == k) for k in ("pass", "fail", "skip")}
    must_failed = [r for r in results if r["status"] == "fail" and r["level"] == "must"]
    should_failed = [r for r in results if r["status"] == "fail" and r["level"] != "must"]
    print("\n%d passed, %d failed (%d must, %d should), %d skipped" %
          (counts["pass"], counts["fail"], len(must_failed), len(should_failed), counts["skip"]))
    if should_failed:
        print("FAIL* marks a 'should' case: a recommendation the guide makes and that tools differ on.")
    if ns.json:
        with open(ns.json, "w", encoding="utf-8") as f:
            json.dump({"results": results}, f, indent=2)
    if status:
        return status
    return 1 if must_failed or (ns.strict and should_failed) else 0


if __name__ == "__main__":
    sys.exit(main())
