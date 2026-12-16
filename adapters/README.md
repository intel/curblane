# Gateway adapters

Runnable references for **Pattern C**: screening an OpenAI-compatible
`/chat/completions` flow through a `curblane-server` sidecar without owning the
agent loop. See [../docs/integrations/gateway-adapter.md](../docs/integrations/gateway-adapter.md)
for the design (checkpoint mapping, fail-closed vs advisory, `conversation_id`).

| File | What it is |
|---|---|
| [`curblane_gateway.py`](curblane_gateway.py) | The reusable logic, **stdlib only**: `CurblaneClient` + `screen_request()` / `screen_response()` (mutate an OpenAI request/response body in place) + pure helpers (`new_untrusted_segments`, `apply_verdict_to_text`, `verdict_headers`, `synthetic_refusal`). |
| [`curblane_standin.py`](curblane_standin.py) | Put the real values back for stand-ins ([docs/substitution.md](../docs/substitution.md)), in one piece (`restore`, `split`) or streamed (`StandInStream`, safe across chunk boundaries). The Python twin of `js/standin_stream.mjs`; `test_curblane_standin.py` cuts a text every possible way. |
| [`litellm/curblane_guardrail.py`](litellm/curblane_guardrail.py) | A LiteLLM `CustomGuardrail` wrapper: `pre_call` screens new inbound segments, `post_call` screens the completion + tool calls. |
| [`proxy/reference_proxy.py`](proxy/reference_proxy.py) | A tiny stdlib reverse proxy (reference, non-streaming): drop the same two calls into your real proxy (aiohttp / Envoy `ext_proc` / NGINX `njs` / Go `httputil.ReverseProxy`). |
| [`memory/curblane_memory.py`](memory/curblane_memory.py) | **For an assistant with long-term memory** ([docs/contextual-privacy.md](../docs/contextual-privacy.md)): `MemoryGuard.protect()` before anything is stored or sent, `restore()` / `restore_stream()` for the person, and a SQLite `PrivacyStore` that keeps the list between sessions (or `JsonPrivacyStore`, the file format of the C++ library `curblane::memory`, shared byte for byte with it). Level 4 (secrets) is never written to disk. Stdlib only; `memory/test_curblane_memory.py`. |
| [`ner/entity_service.py`](ner/entity_service.py) `--backend llm` | Reads for what a text means with any local OpenAI-compatible model, and only believes a fragment that is in the text word for word. `ner/test_llm_backend.py`. The C++ twin is `contextual::MakeRecogniser` (`include/curblane/contextual.h`); `tests/contextual_vectors.json` is run by both. |
| [`../tests/standin_vectors.json`](../tests/standin_vectors.json) | The cases the restore code is tested against, shared by `curblane_standin.py`, `js/standin_stream.mjs` and the C++ `entity::StandInStream`. Add a case once and all three run it. See [docs/integrations/adapters-and-the-library.md](../docs/integrations/adapters-and-the-library.md). |
| [`js/standin_stream.mjs`](js/standin_stream.mjs) | **For a UI that shows substitutions** ([docs/substitution.md](../docs/substitution.md)): swaps the stand-ins in a streamed answer for UI segments, safe across chunk boundaries (a stand-in cut in half by a chunk, or glued to more letters). Dependency-free; `node --test js/standin_stream.test.mjs` (8 tests, including every cut point and 300 random chunkings). Also run by `ctest` when `node` is found. |
| [`prompt_guard/classifier_service.py`](prompt_guard/classifier_service.py) | **A prompt-injection classifier that llama.cpp cannot load** (DeBERTa: Meta's Prompt Guard 2, ProtectAI's models), exported to OpenVINO IR and served behind the rerank endpoint curblane's `prompt-guard` family calls ([docs/integrations/semantic-http.md](../docs/integrations/semantic-http.md)). `prompt_guard/test_classifier_service.py` runs without a model. |
| [`openclaw/`](openclaw/) | **An OpenClaw plugin** ([docs/integrations/openclaw-plugin.md](../docs/integrations/openclaw-plugin.md)): `before_tool_call` with the host's approval, `message_sending`, an optional `tool_result_persist`; tested with `node --test`, and a policy for OpenClaw's `exec`. |
| [`test_curblane_gateway.py`](test_curblane_gateway.py) | `python3 -m unittest`: 12 tests, no third-party deps (fake client + a stdlib `http.server` for `CurblaneClient`). Also run by `ctest` when `python3` is found. |

## Quick use

```bash
# 1. run a curblane-server (see repo README)
./build/src/server/curblane-server --port 8731 --policy config

# 2a. LiteLLM: add to config.yaml
#   guardrails:
#     - guardrail_name: curblane
#       litellm_params: { guardrail: curblane_guardrail.CurblaneGuardrail,
#                         mode: [pre_call, post_call], curblane_url: http://127.0.0.1:8731 }
#   (put adapters/ and adapters/litellm/ on PYTHONPATH)

# 2b. or the reference proxy in front of any OpenAI-compatible upstream
python3 adapters/proxy/reference_proxy.py \
  --listen 127.0.0.1:8080 --upstream http://127.0.0.1:9101 --curblane http://127.0.0.1:8731
#   then point your client's base_url at http://127.0.0.1:8080/v1
#   off loopback it needs --token-file (clients send `Authorization: Bearer <token>`); bodies over --max-body-bytes (4 MiB) get 413
```

## Behaviour

- **substitution**: pass a `SubstitutionSession` to `screen_request` / `screen_response`: the model sees stand-ins, each tool call carries the list (the `restore` check decides), and the answer is restored for the client. Whole bodies only; for a stream use `curblane_standin.StandInStream`.
- **inbound**: the last `user` message (trusted) and every `role:"tool"` /
  `"function"` message (untrusted) are `check`ed; `modify`/`block` rewrite the
  message, untrusted ones are then `wrap`ped; `escalate` (fail-closed) blocks the
  request → a synthetic `finish_reason: "content_filter"` completion.
- **outbound**: the completion `content` is `check`ed (`modify` rewrites,
  `block`/`escalate` fail-closed → `content_filter`).
- **tool_call**: each `tool_calls[]` entry is `check`ed; `block`/`escalate`
  drops it (an interceptor can't hold an interactive approval).
- Every screened response carries `X-Curblane-Verdict` / `-Reason` / `-Check`.
- Pass `--advisory` (proxy) / `fail_closed: false` (LiteLLM) to never alter
  content: headers only.
- A stable `conversation_id` is threaded on every `check` so `refusal-review`
  and `context-budget` see the whole turn (the proxy derives one from the
  leading message history).

### Reference-quality caveats
No streaming (the proxy forces `stream: false`; screen after the stream ends if
you need tokens). A multimodal message is flattened to its text when rewritten.
Not hardened for hostile clients.
