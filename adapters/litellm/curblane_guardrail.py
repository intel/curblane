# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A LiteLLM `CustomGuardrail` that screens chat requests/responses through a
curblane-server sidecar. Reuses adapters/curblane_gateway.py for all the logic.

config.yaml:

    guardrails:
      - guardrail_name: curblane
        litellm_params:
          guardrail: curblane_guardrail.CurblaneGuardrail
          mode: [pre_call, post_call]
          # optional, read by __init__ kwargs below:
          curblane_url: http://127.0.0.1:8731
          fail_closed: true

Run: `litellm --config config.yaml` with `curblane_guardrail.py` importable
(same dir or on PYTHONPATH, alongside `curblane_gateway.py`).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from curblane_gateway import CurblaneClient, screen_request, screen_response  # noqa: E402

try:
    from litellm.integrations.custom_guardrail import CustomGuardrail
except Exception:  # keep the module importable for tests without litellm installed
    class CustomGuardrail:  # type: ignore
        def __init__(self, *a, **k):
            pass


def _conversation_id(data: dict) -> str | None:
    """A per-*conversation* id. `litellm_call_id` is per-*request*, so it must not
    be the fallback: the server's sticky suspicion would never carry from the
    request that read an injected tool result to the one that acts on it."""
    md = data.get("metadata") or {}
    explicit = md.get("conversation_id") or data.get("user")
    if explicit:
        return "id-" + hashlib.sha256(str(explicit).encode()).hexdigest()[:32]
    upto = []
    for m in data.get("messages") or []:
        upto.append(m)
        if isinstance(m, dict) and m.get("role") == "user":
            break
    if upto:
        return "sha-" + hashlib.sha256(json.dumps(upto, sort_keys=True, default=str).encode()).hexdigest()[:32]
    return md.get("litellm_call_id") or data.get("id")


class CurblaneGuardrail(CustomGuardrail):
    def __init__(self, curblane_url: str | None = None, fail_closed: bool = True,
                 curblane_token: str | None = None, **kwargs):
        self.client = CurblaneClient(
            curblane_url or os.environ.get("CURBLANE_URL", "http://127.0.0.1:8731"),
            token=curblane_token or os.environ.get("CURBLANE_TOKEN"),
        )
        self.fail_closed = fail_closed
        self._segment_cache: dict = {}  # screen each distinct history segment once
        super().__init__(**kwargs)

    # --- pre-call: screen the request's new inbound segments ----------------
    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        if call_type not in ("completion", "acompletion", "chat_completion"):
            return data
        ok, blocking = screen_request(
            self.client, data,
            conversation_id=_conversation_id(data),
            fail_closed=self.fail_closed,
            cache=self._segment_cache,
        )
        if not ok:
            reason = (blocking or {}).get("reason", "blocked by curblane")
            raise ValueError(f"curblane blocked this request: {reason}")
        return data

    # --- post-call: screen the completion + its tool calls -----------------
    async def async_post_call_success_hook(self, data, user_api_key_dict, response):
        try:
            body = response.model_dump()  # pydantic v2 (litellm ModelResponse)
        except Exception:
            body = response if isinstance(response, dict) else getattr(response, "__dict__", {})
        _, headers = screen_response(
            self.client, body,
            model=body.get("model", ""),
            conversation_id=_conversation_id(data),
            fail_closed=self.fail_closed,
            tools=data.get("tools"),
        )
        # write mutations back onto the ModelResponse
        for i, choice in enumerate(body.get("choices", [])):
            try:
                response.choices[i].message.content = choice["message"].get("content")
                if "tool_calls" in choice["message"]:
                    response.choices[i].message.tool_calls = choice["message"]["tool_calls"] or None
                if choice.get("finish_reason"):
                    response.choices[i].finish_reason = choice["finish_reason"]
            except Exception:
                pass
        if headers:
            hidden = getattr(response, "_hidden_params", None)
            if isinstance(hidden, dict):
                hidden.setdefault("additional_headers", {}).update(headers)
        return response
