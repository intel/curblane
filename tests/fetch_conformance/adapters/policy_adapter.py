"""The reference policy behind the JSON-lines protocol that check_vectors.py speaks.

One request per line on stdin, one answer per line on stdout:

    {"op": "address",  "value": "10.0.0.1"}                              -> {"public": false}
    {"op": "url",      "value": "http://example.com:8080/x"}            -> {"valid": true, "host": "example.com", "port": 8080}
    {"op": "scope",    "host": "a.example.com", "domains": ["example.com"]} -> {"allowed": true}
    {"op": "redirect", "base": "http://example.com/a", "location": "/b"}   -> {"result": "http://example.com/b"}

Your own implementation does the same in any language. Run:  python check_vectors.py -- your-command args
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safe_policy as policy  # noqa: E402


def answer(req):
    op = req.get("op")
    if op == "address":
        return {"public": policy.is_public_address(req["value"])}
    if op == "url":
        try:
            u = policy.parse_url(req["value"])
        except policy.PolicyError:
            return {"valid": False, "host": None, "port": None}
        return {"valid": True, "host": u.host, "port": u.port}
    if op == "scope":
        return {"allowed": policy.host_allowed_by_scope(req["host"], req["domains"])}
    if op == "redirect":
        try:
            base = policy.parse_url(req["base"])
        except policy.PolicyError:
            return {"result": ""}
        return {"result": policy.resolve_redirect(base, req["location"])}
    return {"error": "unknown op"}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        sys.stdout.write(json.dumps(answer(json.loads(line))) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
