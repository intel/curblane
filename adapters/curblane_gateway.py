# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
Reusable gateway-adapter logic for curblane (docs/integrations/gateway-adapter.md).

Stdlib only. Two entry points wrap an OpenAI-compatible /chat/completions call:

    screen_request(client, request_body,  conversation_id=..., fail_closed=True, cache=...)
    screen_response(client, response_body, model=..., conversation_id=..., fail_closed=True)

Both mutate their body dict in place. `client` is a CurblaneClient (or any object
with `.check(checkpoint, context, policy=None, conversation_id=None) -> verdict`
and `.wrap(text, source, trust=None) -> {"text": ...}`).

A chat client re-sends the whole history on every request, so old tool results
arrive again (unmodified). Pass a `cache` dict (kept per process) to
`screen_request`: each distinct (conversation, source, text) segment is screened
by curblane once and the resulting text (redacted / wrapped) is re-applied on
later requests without another server call -- so an old tool result keeps its
wrapper and redaction, and its size is not counted against the turn budget twice.

Substitution (docs/substitution.md): pass a `SubstitutionSession` (one per conversation, which the adapter keeps, because curblane stores nothing
between calls) to both functions. The model then sees stand-ins; the session collects what was replaced; the answer is restored for the client,
and each tool call goes through curblane's `restore` check, so a real value reaches a tool only where the policy says so. Whole bodies only:
for a streamed answer use curblane_standin.StandInStream with the session's list.

The LiteLLM `CustomGuardrail` (adapters/litellm/) and the stdlib reference proxy
(adapters/proxy/) are thin wrappers over these.
"""

from __future__ import annotations

import hashlib
import json
import urllib.request

try:   # the adapters directory is flat; works as a module or from a path
    from curblane_standin import restore as _restore_text
except ImportError:   # pragma: no cover
    from .curblane_standin import restore as _restore_text

__all__ = [
    "SubstitutionSession",
    "CurblaneClient",
    "new_untrusted_segments",
    "apply_verdict_to_text",
    "verdict_headers",
    "synthetic_refusal",
    "screen_request",
    "screen_response",
    "tool_schemas",
]

_UNTRUSTED_ROLES = ("tool", "function")


class CurblaneClient:
    """Minimal sync client for curblane-server."""

    def __init__(self, base_url: str, token: str | None = None, timeout: float = 2.0):
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _post(self, path: str, body: dict) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(
            self.base + path, data=json.dumps(body).encode(), headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (localhost)
            return json.loads(r.read().decode() or "{}")

    def check(self, checkpoint, context, policy=None, conversation_id=None) -> dict:
        body = {"checkpoint": checkpoint, "context": context}
        if policy is not None:
            body["policy"] = policy
        if conversation_id:
            body["conversation_id"] = conversation_id
        return self._post("/v1/guardrails/check", body).get("verdict", {"action": "pass"})

    def wrap(self, text, source, trust=None) -> dict:
        body = {"text": text, "source": source}
        if trust:
            body["trust"] = trust
        return self._post("/v1/guardrails/wrap", body)


def _content_text(msg: dict) -> str:
    c = msg.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):  # OpenAI content-parts
        return "".join(
            p.get("text", "") for p in c if isinstance(p, dict) and p.get("type") == "text"
        )
    return "" if c is None else str(c)


def _set_content_text(msg: dict, text: str) -> None:
    # Reference behaviour: flatten to a string. A multimodal message loses its
    # non-text parts here — a production adapter should splice into the text part.
    msg["content"] = text


def new_untrusted_segments(messages: list, already_seen: int = 0):
    """(index, text, source, trust) for the segments to screen on `inbound`:
    the last `user` message (trusted) and every tool/function message at
    index >= already_seen (untrusted)."""
    out = []
    for i in range(len(messages) - 1, -1, -1):
        if messages[i].get("role") == "user":
            out.append((i, _content_text(messages[i]), "user", "trusted"))
            break
    for i, m in enumerate(messages):
        if i >= already_seen and m.get("role") in _UNTRUSTED_ROLES:
            out.append((i, _content_text(m), "tool:" + (m.get("name") or "unknown"), "untrusted"))
    return out


def apply_verdict_to_text(verdict: dict, original: str, *, fail_closed: bool = True):
    """(new_text, disposition) — disposition in {pass, modified, blocked, review}."""
    a = verdict.get("action", "pass")
    if a == "modify":
        return verdict.get("replacement", original), "modified"
    if a == "block":
        return verdict.get("replacement", original), "blocked"
    if a == "escalate":
        if fail_closed:
            return (
                verdict.get("replacement") or "[blocked by curblane: needs human approval]",
                "blocked",
            )
        # Advisory: the content goes on while a person reviews, but with what the checks redacted (the injected
        # passage, personal data) still redacted -- the raw text is not what "review" means.
        return verdict.get("replacement") or original, "review"
    if a == "flag":
        # A flag may still carry a redaction of just the offending span
        # (prompt-injection does): apply it -- "review" means a human should
        # look, not that the raw payload goes upstream untouched.
        return verdict.get("replacement") or original, "review"
    return original, "pass"


def verdict_headers(verdict: dict) -> dict:
    h = {"X-Curblane-Verdict": verdict.get("action", "pass")}
    if verdict.get("reason"):
        h["X-Curblane-Reason"] = str(verdict["reason"]).replace("\r", " ").replace("\n", " ")[:400]
    if verdict.get("check_id"):
        h["X-Curblane-Check"] = str(verdict["check_id"])
    return h


def synthetic_refusal(model: str, reason: str) -> dict:
    return {
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "finish_reason": "content_filter",
                "message": {
                    "role": "assistant",
                    "content": "[response withheld by curblane: " + reason + "]",
                },
            }
        ],
    }


_CACHE_MAX = 4096


class SubstitutionSession:
    """The list of stand-ins for one conversation. Curblane stores nothing between calls, so the adapter keeps this and sends it with every call.

    It holds the real values: treat it as personal data. Keep one per conversation, never share one across people, and drop it when the
    conversation ends. `model` is where the model runs, `"cloud"` or `"local"`: the host's word, and anything else counts as cloud."""

    def __init__(self, model: str = "cloud"):
        self.model = model
        self.entries: list[dict] = []

    def absorb(self, verdict) -> None:
        """Add the stand-ins a verdict used (new and reused) to the list."""
        have = {(e["surrogate"].lower(), e["original"]) for e in self.entries}
        for e in (verdict or {}).get("substitutions") or []:
            if isinstance(e, dict) and e.get("surrogate") and "original" in e:
                key = (e["surrogate"].lower(), e["original"])
                if key not in have:
                    have.add(key)
                    self.entries.append({"type": e.get("type"), "original": e["original"], "surrogate": e["surrogate"]})

    def context(self) -> dict:
        """The fields to add to a check's context."""
        return {"model": self.model, "substitutions": [dict(e) for e in self.entries]}

    def restore(self, text: str) -> str:
        """The text with the real values put back, for the person or client."""
        return _restore_text(text, self.entries)


def _segment_key(conversation_id, source, text) -> str:
    h = hashlib.sha256()
    for part in (conversation_id or "", source, text):
        h.update(part.encode("utf-8", "surrogatepass"))
        h.update(b"\0")
    return h.hexdigest()


def screen_request(
    client,
    request_body: dict,
    *,
    conversation_id: str | None = None,
    already_seen: int = 0,
    fail_closed: bool = True,
    policy=None,
    cache: dict | None = None,
    session: "SubstitutionSession | None" = None,
):
    """Screen inbound segments of an OpenAI request. Mutates request_body in place.
    Returns (ok, blocking_verdict). ok=False means: do not forward upstream —
    respond with synthetic_refusal(model, blocking_verdict['reason']).

    `cache` (optional dict, keep one per process): screen each distinct
    (conversation, source, text) segment once; later requests that re-send it
    get the same resulting text (or the same block) without a server call.

    `session` (optional SubstitutionSession): with `checks.pii.substitute` on in the policy, each segment's personal data is replaced by
    stand-ins, and the session collects them for the response."""
    msgs = request_body.get("messages", [])
    for idx, text, source, trust in new_untrusted_segments(msgs, already_seen):
        if not text:
            continue
        key = _segment_key(conversation_id, source, text) if cache is not None else None
        if key is not None and key in cache:
            blocking, final_text, *rest = cache[key]
            if session is not None and rest:
                session.absorb({"substitutions": rest[0]})
            if blocking is not None:
                return False, blocking
            if final_text != text:
                _set_content_text(msgs[idx], final_text)
            continue
        ctx = {"segment_text": text, "source": source, "trust": trust}
        if session is not None:
            ctx.update(session.context())
        v = client.check("inbound", ctx, policy=policy, conversation_id=conversation_id)
        if session is not None:
            session.absorb(v)
        used = v.get("substitutions") or []
        new_text, disp = apply_verdict_to_text(v, text, fail_closed=fail_closed)
        if disp == "blocked" and v.get("action") == "escalate" and fail_closed:
            if key is not None:
                _cache_put(cache, key, (v, None, used))
            return False, v
        cur = new_text
        if cur != text:
            _set_content_text(msgs[idx], cur)
        if trust == "untrusted":
            cur = client.wrap(cur, source).get("text", cur)
            _set_content_text(msgs[idx], cur)
        if key is not None:
            _cache_put(cache, key, (None, cur, used))
    return True, None


def _cache_put(cache: dict, key: str, value) -> None:
    if len(cache) >= _CACHE_MAX:
        cache.clear()  # crude bound; a cleared entry just costs one more server call
    cache[key] = value


def tool_schemas(tools) -> dict:
    """{name: JSON Schema of its arguments} from an OpenAI request's `tools` (`function.parameters`), so each tool
    call is checked against the schema the application declared (curblane's `tool-schema` check)."""
    out = {}
    for t in tools or []:
        fn = t.get("function") if isinstance(t, dict) else None
        if isinstance(fn, dict) and fn.get("name") and isinstance(fn.get("parameters"), dict):
            out[fn["name"]] = fn["parameters"]
    return out


def _call_args(verdict):
    """The arguments to run a tool call with after a `modify`: the `restored_args` of the `restore` check, else the JSON in `replacement`."""
    ra = verdict.get("restored_args")
    if isinstance(ra, dict):
        return ra
    rep_ = verdict.get("replacement")
    if isinstance(rep_, str):
        try:
            v = json.loads(rep_)
        except ValueError:
            return None
        return v if isinstance(v, dict) else None
    return None


def screen_response(
    client,
    response_body: dict,
    *,
    model: str = "",
    conversation_id: str | None = None,
    fail_closed: bool = True,
    policy=None,
    tools=None,
    session: "SubstitutionSession | None" = None,
    restore_content: bool = True,
    origin: str | None = None,
):
    """Screen the completion's content + tool_calls. Mutates response_body in place.
    `tools`: the request's `tools`; each call is then checked against its declared schema.

    `session` (optional SubstitutionSession): the list of stand-ins for this conversation. Each tool call carries it, so curblane's `restore` check
    decides per tool and per type whether a stand-in in the arguments becomes the real value (run with `modify`, dropped with `escalate` because a
    gateway cannot ask a person, refused with `block`); the content is screened for new personal data and then, if `restore_content`, the stand-ins in it
    are replaced by the real values for the client. `origin` is where the calls go (a host, an MCP server) for rules that name one.
    Returns (response_body, headers-to-add)."""
    headers: dict = {}
    schemas = tool_schemas(tools)
    for choice in response_body.get("choices", []):
        msg = choice.get("message", {}) or {}

        tcs = msg.get("tool_calls")
        if tcs:
            kept = []
            for tc in tcs:
                fn = tc.get("function", {}) or {}
                raw_args = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw_args)
                except Exception:
                    # Arguments that are not valid JSON cannot be inspected --
                    # never treat them as "no arguments". Drop the call
                    # (fail-closed), or in advisory mode screen the raw string.
                    if fail_closed:
                        headers.update({
                            "X-Curblane-Verdict": "block",
                            "X-Curblane-Reason": "tool call arguments are not valid JSON",
                        })
                        continue
                    args = {"arguments": raw_args}
                if not isinstance(args, dict):
                    args = {"arguments": args}
                call_ctx = {"tool_name": fn.get("name", ""), "args": args, "tool_kind": "execute"}
                if fn.get("name") in schemas:
                    call_ctx["tool_schema"] = schemas[fn.get("name")]
                if session is not None:
                    call_ctx.update(session.context())
                if origin:
                    call_ctx["origin"] = origin
                v = client.check(
                    "tool_call",
                    call_ctx,
                    policy=policy,
                    conversation_id=conversation_id,
                )
                if session is not None:
                    session.absorb(v)
                if v.get("action") in ("block", "escalate"):
                    headers.update(verdict_headers(v))
                    continue
                if v.get("action") == "modify":
                    new_args = _call_args(v)
                    if new_args is None:
                        # curblane changed the call but its new arguments cannot be read: never run the original
                        if fail_closed:
                            headers.update(verdict_headers(v))
                            continue
                    else:
                        fn["arguments"] = json.dumps(new_args)
                kept.append(tc)
            msg["tool_calls"] = kept
            if not kept and not msg.get("content"):
                msg["content"] = "[curblane removed a tool call that needs approval]"
                choice["finish_reason"] = "content_filter"

        content = msg.get("content")
        if isinstance(content, str) and content:
            octx = {"answer_text": content}
            if session is not None:
                octx.update(session.context())
            v = client.check("outbound", octx, policy=policy, conversation_id=conversation_id)
            if session is not None:
                session.absorb(v)
            new, disp = apply_verdict_to_text(v, content, fail_closed=fail_closed)
            if disp in ("modified", "blocked"):
                msg["content"] = new
            if session is not None and restore_content and isinstance(msg.get("content"), str):
                msg["content"] = session.restore(msg["content"])
            if v.get("action") != "pass":
                headers.update(verdict_headers(v))
                if disp == "blocked":
                    choice["finish_reason"] = "content_filter"

    return response_body, headers
