# Pattern C: gateway adapter (OpenAI-compatible inference)

**For a PII or safety service behind a proxy** and anything else where the agent loop talks to an
OpenAI-compatible `/v1/chat/completions` endpoint and you add safety by putting a
**gateway / proxy** in front of it: LiteLLM, Envoy `ext_proc`, Portkey, an API
gateway, NeMo Guardrails, a custom reverse proxy.

`curblane` does **not** ship its own proxy (see
[README.md](README.md#not-building-a-first-party-proxy)). Instead you add a small
adapter to the gateway you already run, and that adapter calls
`POST /v1/guardrails/check` on a `curblane-server` sidecar. ~30 lines of glue,
sitting where the routing already lives.

```
agent loop ──▶ your gateway ──▶ OpenAI-compatible inference server
                      │  ▲
             adapter  ▼  │  POST /v1/guardrails/check   (+ /wrap)
                   curblane-server (sidecar, loopback)
```

## Mapping Chat Completions onto the checkpoints

A gateway sees a request and a response, not an agent loop. Map them:

| Gateway sees | curblane checkpoint | What the adapter screens |
|---|---|---|
| **request**: the last `role:"user"` message, and any `role:"tool"` / `role:"function"` messages new since the previous call | `inbound` (one `check` per new segment) | prompt injection, PII, flooding, size; then `wrap` untrusted segments and splice the wrapped text back into the message |
| **request**: the *system* message | *(optional)* prepend `system_note` from `/wrap` once | — |
| **response**: `choices[].message.content` | `outbound` | PII redaction, refusal-review |
| **response**: `choices[].message.tool_calls[]` | `tool_call` (one `check` per call, `args` = the parsed `arguments` JSON) | destructive / exfil |

Trust: a `role:"user"` message is `trusted` unless your app knows otherwise; a
`role:"tool"` message is **always `untrusted`**: it carries whatever a tool (and
whatever the tool read) produced.

## What an interceptor can and cannot do

An in-line gateway is a request/response rewriter. That bounds fidelity:

- **`modify`**: fully supported. Rewrite the message content (inbound) or the
  completion content / tool-call arguments (outbound / tool_call) with
  `replacement` before forwarding.
- **`block`**: supported. Replace the segment with the safe stub (inbound), or
  replace the completion with a synthetic refusal / return an error (outbound,
  tool_call).
- **`flag`**: supported as metadata only. Attach `X-Curblane-Verdict: flag` and
  the annotations (header or an added `x_curblane` field on the response); the
  loop decides.
- **`escalate`**: **cannot** be interactive. A proxy can't pause a turn and
  resume it after a human clicks approve. It degrades to `block` (fail-closed) or
  `flag` (advisory), per config below.
- **`tool_call` approvals**: same limitation. The proxy never executes the tool,
  so `escalate` on a tool call becomes "strip the tool call + tell the model it
  needs approval" or "reject the completion", not a held approval.

If you need real hold-and-resume tool approvals, you own enough of the loop to
use **Pattern B** ([http-sidecar.md](http-sidecar.md)) instead.

## Verdict rendering: fail-closed, configurable

Recommended default (**fail-closed**), overridable per policy / per adapter
config:

| Verdict | Default adapter behaviour | Advisory-mode behaviour |
|---|---|---|
| `pass` | forward unchanged | forward unchanged |
| `modify` | forward with `replacement` spliced in | forward with `replacement` spliced in |
| `flag` | forward; add `X-Curblane-Verdict: flag` + annotations | same |
| `block` | inbound: forward with the stub. outbound: return a synthetic refusal completion (`finish_reason: "content_filter"`) + `X-Curblane-Verdict: block`. | forward unchanged; add headers |
| `escalate` | treat as `block` (above), `X-Curblane-Verdict: escalate`, `X-Curblane-Reason: <reason>` | forward unchanged; add headers |
| `tool_call` block/escalate | drop that entry from `tool_calls`; if it empties, synthesise an assistant message asking the user to approve `<tool>` | forward unchanged; add headers |

`curblane-server` already sets these on every check response: forward them
through the gateway so the loop can react even in advisory mode:
`X-Curblane-Verdict` (the action), `X-Curblane-Reason` (single-line, ≤400
chars), `X-Curblane-Check` (the `check_id` that produced the verdict, when one
did), `X-Curblane-Engine` (version). Add your own `X-Curblane-Mode:
fail-closed|advisory` if useful.

## Turn-level state: opt-in `conversation_id`

`refusal-review` (outbound) and `tool-gate` (tool_call) both need to know
whether *this turn* had suspicious untrusted content in scope. The Chat
Completions API carries no conversation id, so a stateless adapter can't supply
`turn_had_suspicious` itself.

**Shipped:** `POST /v1/guardrails/check` accepts an optional `conversation_id`
(top-level, or inside `context`). When present, `curblane-server` keeps a
**bounded, in-memory, TTL'd** per-conversation tally (default 4096 entries, 1 h
TTL, LRU-by-last-seen eviction: entries carrying suspicion are evicted last):

- every **`inbound`** check OR-accumulates whether the segment was untrusted and
  whether an **injection-family** check (`prompt-injection` / `semantic` /
  `external`) returned `flag`/`block`/`escalate`. A `pii` / `exfil` / flood
  finding does **not** arm `turn_had_suspicious`: that is a different axis and
  arming it would gate every consequential call on any turn that merely read an
  email address;
- every **`tool_call`** check **reads** the tally (without clearing) and ORs it
  into `turn_had_suspicious` / `turn_had_untrusted`, so `tool-gate` sees a
  consequential call made right after injected content was in scope;
- the **`outbound`** check reads the tally and **ends the turn**: the
  untrusted flag and the char count reset, but **suspicion is sticky**: the
  injected text is still in the history the model reads next turn, so a
  consequential call then is still gated. It clears only on
  `"reset_conversation": true` in a `check` body (the caller started a fresh
  context), TTL expiry, or eviction. The reset is accepted only when the server
  requires a bearer token (`--token-file` / `CURBLANE_TOKEN`); otherwise it is
  refused with 403 `reset_requires_token`, since the agent being screened could
  reach the server too and clear its own record.

So signals build up across a turn's inbound calls, are read by each tool call,
and the outbound call ends the turn: the adapter threads no state, just the id.

Adapter: generate a stable id per logical conversation and pass it on every
`check` for that conversation. It must be **per conversation, not per request**
(a per-request id such as LiteLLM's `litellm_call_id` never carries suspicion
from the request that read the payload to the one that acts on it). An
app-supplied header (`X-Conversation-Id`) is best; failing that, hash *all* of
the history up to and including the first user message (`adapters/` does).

Because a chat client re-sends the whole history each turn, pass a `cache`
dict to `screen_request` so each distinct tool result is screened (and counted
against `context-budget`) once and its redacted/wrapped text is re-applied on
later requests.

**Without a `conversation_id`** the adapter runs `refusal-review` per response
with `turn_had_suspicious` set from *this request's* inbound results only.
That is weaker, but still catches a refusal baited by content in the same call. State is
in-memory: a server restart forgets it, which is fine for an advisory signal.

## Recipes

Working, tested code is in [`adapters/`](../../adapters/): the shared logic
(`adapters/curblane_gateway.py`: `screen_request()` / `screen_response()`, stdlib
only) plus two wrappers. `python3 -m unittest` covers it (also a `ctest` case).

### LiteLLM: `CustomGuardrail`

[`adapters/litellm/curblane_guardrail.py`](../../adapters/litellm/curblane_guardrail.py).
`pre_call` runs `screen_request`, `post_call` runs `screen_response`, both over
the same `curblane_gateway` logic. Register in `config.yaml`:

```yaml
guardrails:
  - guardrail_name: curblane
    litellm_params:
      guardrail: curblane_guardrail.CurblaneGuardrail
      mode: [pre_call, post_call]
      curblane_url: http://127.0.0.1:8731
      fail_closed: true
```

### Reference reverse proxy

[`adapters/proxy/reference_proxy.py`](../../adapters/proxy/reference_proxy.py):
a stdlib `http.server` proxy (non-streaming) that screens `/chat/completions`
around any OpenAI-compatible upstream:

```bash
python3 adapters/proxy/reference_proxy.py \
  --listen 127.0.0.1:8080 --upstream http://127.0.0.1:9101 --curblane http://127.0.0.1:8731
```

### Envoy `ext_proc` / NGINX `njs` / Go `httputil.ReverseProxy` / Cloudflare Worker

Same two calls, different transport. On the request body run `screen_request`
(mutate + possibly reject); on the response body run `screen_response` (mutate +
add `X-Curblane-*`). Port `adapters/curblane_gateway.py` (~200 lines, stdlib) or
re-implement its `new_untrusted_segments` → `check` → `apply_verdict_to_text`
loop. Keep `curblane-server` on the same pod.

## Substitution (redact and restore)

With `checks.pii.substitute` on in the policy, pass a `SubstitutionSession` (one per conversation, kept by the adapter) to `screen_request` and `screen_response` in [`adapters/curblane_gateway.py`](../../adapters/curblane_gateway.py): the model sees stand-ins, the session collects them, each tool call is checked with the list (the `restore` check decides per tool and type whether the real value is used; a gateway cannot ask a person, so an `ask` drops the call), and the answer is restored for the client. For a streamed answer use [`adapters/curblane_standin.py`](../../adapters/curblane_standin.py) with the session's list. See [substitution.md](../substitution.md) and [http-supervisor.md](http-supervisor.md).

## Streaming

Screened calls are simplest **non-streaming** (`stream: false`): the adapter has
the whole completion to run `outbound` / `tool_call` on before returning.

For `stream: true`, the practical approach is **buffer-and-rescreen**: the
adapter consumes the upstream SSE stream, assembles the full message, runs the
`outbound` / `tool_call` checks, then emits the (possibly modified) result to the
client as a single chunk or a re-chunked stream. This adds latency equal to the
generation time. True incremental screening of deltas is not supported: a
`modify` that rewrites text already sent to the client is impossible. If your UX
needs token streaming *and* outbound screening, do the screening in the loop
(Pattern B) after the stream completes, not in the proxy.

## Checklist

1. Deploy `curblane-server` as a sidecar to the gateway (loopback, `--policy`
   pointing at your `guardrail-policy.json`).
2. Add the adapter to the gateway (recipe above for your gateway).
3. Decide fail-closed vs advisory (start fail-closed).
4. Emit a stable `conversation_id` on every `check` for a conversation so
   `refusal-review` sees the whole turn (or accept per-response review without
   one).
5. Confirm `X-Curblane-Engine` (+ your `X-Curblane-Verdict`/`-Reason`) headers
   and the `schema_version` field reach the agent loop and are logged.
6. Load a classifier into `curblane-server` (custom build) when you want the
   `semantic` rail: it then applies to every call through the gateway with no
   adapter change.
