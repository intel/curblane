# Integrating `curblane`

## The invariant (why this stays stable as consumers change)

`libcurblane` knows nothing about transport, inference backends, or any agent
framework, and that is a hard rule, not an accident. Every integration is a
**thin caller** that does three things:

1. **Maps its lifecycle onto the three checkpoints.**
   - `inbound`: each new segment (a tool result, a retrieved page, the user
     message) *before* it enters the model prompt.
   - `tool_call`: a tool call the model requested, *before* it executes.
   - `outbound`: the model's final answer for the turn.
2. **Renders the five verdicts** in its own environment:
   `pass` · `modify` (apply `replacement`) · `flag` (needs review) · `block`
   (use the safe stub) · `escalate` (stop, ask a human).
3. **Resolves policy the same way everywhere:** shipped default ←
   `guardrail-policy.json` ← per-request `policy` override (`Policy::ForAgent`).

The HTTP API is the **network projection of the library API**:
`POST /v1/guardrails/check` ≡ `engine.Check()`, `POST /v1/guardrails/wrap` ≡
`GuardrailEngine::WrapUntrusted()`. The `GuardrailEndpoint` tests pin that
equivalence. Any new engine capability gets a matching endpoint and a matching
parity test; `CheckContext` / `Verdict` only ever grow additively within a major
version, and every response carries a `schema_version` field + an
`X-Curblane-Engine: <version>` header so a caller can detect a skew.

Consequence: a new consumer never needs a new engine: only a new thin caller.

Which adapters have a C++ counterpart, and which logic exists in more than one language: [adapters-and-the-library.md](adapters-and-the-library.md).

## The three patterns

| | **A. In-process library** | **B. HTTP sidecar (explicit)** | **C. Gateway adapter** |
|---|---|---|---|
| You have | a C++ agent loop you compile | an agent loop in any language | an OpenAI-compatible inference server + a proxy/gateway in front of it |
| You do | link `curblane::curblane`, call `engine.Check()` at the 3 checkpoints | call `POST /v1/guardrails/check` at the 3 checkpoints | add a filter/callback to your gateway that calls `POST /v1/guardrails/check` |
| Consumer code change | build wiring + 3 call sites | HTTP client + 3 calls/turn | one gateway plugin |
| Language | C++ | any | any (gateway's) |
| Verdict fidelity | **full**: `modify` in place, interactive `escalate`, per-turn `suspicious` state | **full**: your loop decides | **partial**: an interceptor can't hold an approval; see [gateway-adapter.md](gateway-adapter.md) |
| `semantic` / `AuditSink` seams | wired to *your* model + ledger | server-side, shared | server-side, shared |
| Doc | [soma.md](soma.md): in-process native C++ integration with tool-source to policy mapping | [http-sidecar.md](http-sidecar.md), and [typescript.md](typescript.md) for a JavaScript or TypeScript harness | [gateway-adapter.md](gateway-adapter.md) + tested code in [`../../adapters/`](../../adapters/) |
| Worked example | Native C++ runtime | Custom agent loop (Python/Go/TS) | A PII or safety service behind a proxy / LiteLLM Proxy |
| Status | Shipped | Shipped | Shipped (adapter code in `adapters/`) |

A gateway whose hooks see whole HTTP bodies (a supervisor such as OpenShell calling a PII service) is Pattern C with more to get right:
[http-supervisor.md](http-supervisor.md) covers which call at which hook, redact and restore, and restoring by destination. A host with event hooks that today asks a decision daemon over loopback HTTP is in [event-hook-sidecar.md](event-hook-sidecar.md): the process, the call for each event, the verdicts, state, approvals, models and tokens, time and failure, and a contract test. An OpenClaw plugin, which has decision hooks and a host approval, is in [openclaw-plugin.md](openclaw-plugin.md). The OpenWorker Harness SDK, which has blocking hooks, built-in redaction guards and an approval loop in the app, is in [openworker-harness.md](openworker-harness.md) (a plan, nothing built yet). [openworker-decisions.md](openworker-decisions.md) explains how it was built and why each choice was made.

### Architecture Selection Guide

- **C++ Native Runtimes** → **Pattern A (In-Process Library)**. Provides maximum throughput, zero network latency, and direct binding to local model inference runtimes.
- **Python, TypeScript, or Go Agent Loops** → **Pattern B (HTTP Sidecar)**. Full verdict fidelity matching the native library, decoupled across separate service boundaries.
- **Inference Gateways & API Proxies** → **Pattern C (Gateway Adapter)**. Integrates safety screening in front of upstream OpenAI-compatible model endpoints (LiteLLM, Envoy, reverse proxy).

**Answering an `escalate`:** [action-verifier.md](action-verifier.md) covers `SetActionVerifier`: the in-process callback (pattern A) that turns an `escalate` into allow / deny / route-local.

**Neural Model Wiring:** [semantic-http.md](semantic-http.md) covers connecting the `semantic` classifier to an OpenAI-compatible endpoint (`curblane-server --semantic-url …`). Applies to patterns B and C (server-side); pattern A binds classifiers directly in-process.

## Not building: a first-party proxy

We deliberately do **not** ship a `curblane` HTTP proxy that terminates
`/v1/chat/completions` and forwards to an upstream model. Reasons: it duplicates
mature infrastructure (LiteLLM, Envoy, Portkey, cloud AI gateways) that
consumers already run; streaming, auth passthrough, retries, and load balancing
are that layer's job; and it would couple `curblane` to the OpenAI wire format.
Pattern C keeps `curblane` a pure check service and puts the ~30 lines of glue
where the routing already lives. If a first-party passthrough is ever wanted it
is just a fourth thin caller; there is none today.

## Versioning & compatibility

- `Policy` documents carry `version` (currently `2`); `Policy::FromJson` merges a
  partial onto the shipped default, so a forward-compatible policy file keeps
  working.
- `CheckContext` and `Verdict` evolve **additively** within a major version:
  new optional fields only, existing fields keep their meaning.
- Every response includes `schema_version` (currently `1`); the server sends
  `X-Curblane-Engine: <version>` (from `CURBLANE_VERSION`, single-sourced from
  the CMake `project()` version via `curblane/version.h`). A caller that pins a
  schema warns on skew.
- **Moving a pinned release:** [upgrading.md](upgrading.md) lists what is source-compatible, every behaviour difference with
  how to keep the old one, and how to run your own tests against the new engine before the pin moves.
- The three checkpoint names and the five verdict names are the stable contract.
  Do not build logic that depends on a specific `check_id` set: those can grow.
