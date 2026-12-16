# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A Python client for curblane-server (docs/rest-api.md). Standard library only.

    from curblane_client import Client

    cb = Client("http://127.0.0.1:8731", conversation_id="conv-42")
    cb.inbound("Summarise my unread email", source="user", trust="trusted")   # the user's own message
    v = cb.inbound(tool_result, source="mcp:mail")                             # untrusted by default
    text_for_model = cb.wrap(v.text_or(tool_result), source="mcp:mail")
    call = cb.tool_call("send_money", {"iban": "...", "amount": 500}, tool_schema=schema)
    if call.blocked: ...
    elif call.needs_approval: ...      # ask a person; call.restored_args holds what they approve
    out = cb.outbound(answer)
    show(out.text_or(answer))

A check the server could not answer (unreachable, an error status) raises CurblaneError: a guardrail that is down is
not a pass, and the caller decides what that means for its users.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Client", "Verdict", "CurblaneError"]
__version__ = "0.1.0"


class CurblaneError(RuntimeError):
    """The server could not be reached, refused the request, or answered in a form that could not be read."""

    def __init__(self, message: str, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass
class Verdict:
    """One composed verdict (docs/rest-api.md, "Response Payload"). `raw` keeps every field the server sent."""

    action: str = "pass"
    reason: str = ""
    replacement: str = ""
    annotations: list[str] = field(default_factory=list)
    check_id: str = ""
    failed: bool = False
    arms_suspicion: bool = False
    route_local: bool = False
    substitutions: list[dict] = field(default_factory=list)
    restored_args: Any = None
    raw: dict = field(default_factory=dict)

    @classmethod
    def from_json(cls, v: dict) -> "Verdict":
        return cls(action=v.get("action", "pass"), reason=v.get("reason", ""), replacement=v.get("replacement", ""),
                   annotations=list(v.get("annotations", [])), check_id=v.get("check_id", ""),
                   failed=bool(v.get("failed", False)), arms_suspicion=bool(v.get("arms_suspicion", False)),
                   route_local=bool(v.get("route_local", False)), substitutions=list(v.get("substitutions", [])),
                   restored_args=v.get("restored_args"), raw=v)

    @property
    def blocked(self) -> bool:
        """Do not use the content / run the call."""
        return self.action == "block"

    @property
    def needs_approval(self) -> bool:
        """A person (or your verifier) decides before the content is used / the call runs."""
        return self.action == "escalate"

    @property
    def passed(self) -> bool:
        return self.action == "pass"

    def text_or(self, original: str) -> str:
        """The text to use after this verdict: the replacement when the verdict carries one (a redaction, a
        substitution, a withheld stub), otherwise `original`. Not for a tool call, whose replacement is arguments."""
        return self.replacement if self.action != "pass" and self.replacement else original

    def args_or(self, original: dict) -> dict:
        """The arguments to run a tool call with: the restored ones (real values put back) when the verdict carries
        them, otherwise `original`."""
        return self.restored_args if isinstance(self.restored_args, dict) else original


class Client:
    """A curblane-server client. `conversation_id` (optional) lets the server keep the conversation's state: the
    turn budget, whether injected content was seen, and the history the alignment and grounding checks use."""

    def __init__(self, base_url: str = "http://127.0.0.1:8731", *, token: str | None = None,
                 conversation_id: str | None = None, model: str | None = None, timeout: float = 30.0):
        self.base = base_url.rstrip("/")
        self.token = token
        self.conversation_id = conversation_id
        self.model = model          # "local" | "cloud": where this conversation's model runs (substitution rules)
        self.timeout = timeout

    # --- the three rails ------------------------------------------------------------------------------------------

    def inbound(self, text: str, *, source: str, trust: str = "untrusted", **context) -> Verdict:
        """Content about to enter the model's context: a tool result, a page, a document; or the user's own message
        (`source="user", trust="trusted"`)."""
        return self.check("inbound", {"segment_text": text, "source": source, "trust": trust, **context})

    def tool_call(self, tool_name: str, args: dict | None = None, *, tool_schema: dict | None = None,
                  **context) -> Verdict:
        """A call the model asked for, before it runs. `tool_schema`: the JSON Schema the tool declares for its
        arguments (MCP `inputSchema`, OpenAI `function.parameters`); `context` takes the other fields, e.g.
        `tool_annotations`, `tool_provenance`, `origin`."""
        ctx = {"tool_name": tool_name, "args": args or {}, **context}
        if tool_schema is not None:
            ctx["tool_schema"] = tool_schema
        return self.check("tool_call", ctx)

    def outbound(self, answer: str, **context) -> Verdict:
        """The model's answer, before the user sees it."""
        return self.check("outbound", {"answer_text": answer, **context})

    def check(self, checkpoint: str, context: dict, *, policy: Any = None) -> Verdict:
        """Any check, with the full context object (docs/rest-api.md). `policy` needs a server started with
        --allow-request-policy."""
        ctx = dict(context)
        if self.model and "model" not in ctx:
            ctx["model"] = self.model
        body: dict = {"checkpoint": checkpoint, "context": ctx}
        if self.conversation_id:
            body["conversation_id"] = self.conversation_id
        if policy is not None:
            body["policy"] = policy
        out = self._request("POST", "/v1/guardrails/check", body)
        if not isinstance(out.get("verdict"), dict):
            raise CurblaneError("the server's answer has no verdict")
        return Verdict.from_json(out["verdict"])

    # --- the rest of the API --------------------------------------------------------------------------------------

    def wrap(self, text: str, *, source: str, trust: str | None = None) -> str:
        """Untrusted text wrapped as quoted data for the model (`<untrusted_content source="...">`)."""
        body = {"text": text, "source": source}
        if trust:
            body["trust"] = trust
        return self._request("POST", "/v1/guardrails/wrap", body).get("text", text)

    def system_note(self) -> str:
        """The one system-prompt line that tells the model how to read wrapped content."""
        return self._request("POST", "/v1/guardrails/wrap", {"text": "", "source": "x"}).get("system_note", "")

    def health(self) -> dict:
        return self._request("GET", "/healthz", None)

    def new_conversation(self, conversation_id: str) -> None:
        self.conversation_id = conversation_id

    def _request(self, method: str, path: str, body: dict | None) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (a URL the caller configured)
                raw = r.read().decode("utf-8") or "{}"
        except urllib.error.HTTPError as e:
            err = {}
            with e:
                try:
                    err = json.loads(e.read().decode("utf-8") or "{}").get("error", {})
                except Exception:  # noqa: BLE001
                    pass
            raise CurblaneError(err.get("message") or f"HTTP {e.code}", status=e.code, code=err.get("code")) from e
        except (urllib.error.URLError, OSError) as e:
            raise CurblaneError(f"curblane-server unreachable: {e}") from e
        try:
            out = json.loads(raw)
        except ValueError as e:
            raise CurblaneError("the server's answer is not JSON") from e
        if not isinstance(out, dict):
            raise CurblaneError("the server's answer is not a JSON object")
        return out
