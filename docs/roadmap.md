# Roadmap

What is open, and what has shipped, for `curblane`. Updated 2026-10-30.

Effort: **S** is hours, **M** is days, **L** is a week or more. Priority: **P0** is needed to adopt it, **P1** hardens or completes a feature, **P2** is further out.

The item numbers are stable. Code comments and other documents refer to `#6`, `#7`, `#8`, `#13`, `#14` and `#20`.

## Open

| # | Item | Priority | Effort | State |
|---|---|---|---|---|
| 2 | CI: configure, build Debug and Release, `ctest`, red fails the run | P0 | S | Open. A `ci-workflow` branch holds a start. |
| R | Release readiness (the list below) | P0 | M | Open |
| 6 | Adopt the library in a host application (Pattern A) | P0 | M | Deferred. Steps in [integrations/soma.md](integrations/soma.md). |
| 4b | A serving path for `--semantic-family prompt-guard` on OVMS | P1 | M | Open. It runs today on `llama-server --rerank`. |
| 13 | `SetActionVerifier` hook in `curblane-server` | P1 | M | Open. The engine seam and the guide are done; the server needs a callback transport. |
| 18 | Keyed reversible substitution | P2 | M | Not started. Today's substitution restores from the list the host holds ([substitution.md](substitution.md)). A keyed mode depends on whether a mapping store is acceptable. |
| 14 | Trajectory context on `CheckContext` | P2 | M | Open. Per-conversation signals exist (`ConversationSignals`); recent actions as input to a rule do not. |
| 15 | `checks.external.url`: POST the `CheckContext` to an enterprise validator and apply its `Verdict` | P2 | M | Open |
| 16 | NFKC normalization from a compact fold table | P2 | M to L | Open. Canonicalization today folds entities, percent-escapes, full-width forms and homoglyphs. |
| 17 | DoomArena runs (stateful, evolving attacks) | P2 | L | The harness is wired in [curblane-eval/doomarena](https://github.com/kenchris/curblane-eval/tree/main/doomarena); the runs are open. |
| 19 | Fuzzing the engine: `CheckContext::FromJson`, `Policy::FromJson`, `engine.Check()` | P2 | M | Open. The shell readers and the command classifier have targets in `tests/fuzz/` (`CURBLANE_BUILD_FUZZERS`); the engine can use the same build. |

### Release readiness

Done: Apache-2.0 `LICENSE` and file headers, `NOTICE` for Presidio, `SECURITY.md`, a security review of the server and adapters (the fixes are in the history), and the evaluations moved to their own repository.

Open:

1. CI (#2), covering Debug and Release on Windows and Linux.
2. Licences and redistribution terms of the datasets and models behind the evaluation results.
3. `NOTICE` entries for the vendored `httplib` and `nlohmann/json`, if their licences ask for them.
4. A build from a clean clone that follows the docs word for word.
5. Two Debug-build timing tests that fail on the development machine: `PiiFuzz.TheInputsThatCostANaiveScannerTheMostTakeTimeProportionalToTheirLength` (94 s) and `IdTable.AWebAddressStartsBoundTheWorkAndTrailingBracketsAreCountedOnce`.
6. A static-analysis pass ([coverity.md](coverity.md)) and a fuzzing run (#19).

## Shipped

### Engine and server

- **#1 Engine and `curblane-server`.** One library with a single vendored dependency, and an HTTP server (`/v1/guardrails/check`, `/wrap`, `/decision`, `/healthz`) over it. Responses carry `schema_version` and `X-Curblane-Engine`.
- **#3 Verdict headers.** `X-Curblane-Verdict`, `X-Curblane-Reason` (one line, up to 400 characters) and `X-Curblane-Check`. A verdict also carries a `reason_code` in lower-case letters, digits and underscores, for hosts with a strict field.
- **#9 License headers.** Copyright and SPDX lines on every first-party source file. `third_party/` keeps its upstream headers.
- **Server hardening.** A bearer token (`--token-file`, `CURBLANE_TOKEN`), a Host allowlist, refusal of browser `Origin` requests, a body cap, a refusal to listen off loopback without a token, and per-request policy override off by default. Compiler and linker flags follow the Intel standard (`cmake/IntelHardening.cmake`).

### Injection, canonicalization and structure

- **#7 Decode layers.** The injection scan also reads two once-decoded views of the text: every Base64 run of 24 characters or more that decodes to mostly printable text (8 KB cap), and the whole text ROT13'd. `prompt-injection` runs before `pii` so a redaction cannot corrupt an encoded blob first. One layer only.
- **#10 Whole-turn budget.** `context-budget` (`maxTurnChars`, default 96000) truncates or drops a segment that would take the turn over budget. The server keeps the count per `conversation_id`.
- **Provenance wrapping.** Untrusted content goes in `<untrusted_content source="…">` tags, and `/wrap` does it for callers that are not in-process.
- **Redaction that keeps the data.** `prompt-injection` redacts only the injected passage, and `Compose()` prefers that over another check's whole-message redaction.

### Classifiers and judges

- **#4 `semantic` over HTTP.** `--semantic-url`, `--semantic-model`, `--semantic-token` and `--semantic-family` (`llama-guard`, `generic`, `granite-guardian`, `prompt-guard`) call an OpenAI-compatible endpoint. Llama Guard 3 is a content-safety model: it catches harmful requests and answers in many languages, and it does not catch a plain "ignore previous instructions". Details in [integrations/semantic-http.md](integrations/semantic-http.md).
- **#4b `prompt-guard` family.** Drives a BERT-family classifier on `llama-server --rerank`, with chunking and a threshold (`--semantic-pg-threshold`). The `semantic` check has an `advisory` option, so its flags arm suspicion without escalating the content.
- **Model judge.** One OpenAI-compatible model (`--judge-url`) serves `topic-control`, `grounding` and `command-review` ([judge.md](judge.md)). `alignment` asks whether a tool call follows from what the user asked ([alignment.md](alignment.md)). All of them are off until wired.
- **Entity recognition.** A documented seam (`--ner-url`) for names and addresses, with a reference service in `adapters/ner/` ([entity-recognition.md](entity-recognition.md)).

### Action layer

- **#8 `tool_call` policy rules.** `destructive` rules and the `exfil` configuration live in the policy document and replace as arrays when a deployment supplies its own.
- **#20 Action-layer enforcement.** Normalized MCP and WebMCP annotations on `CheckContext`, a provenance, transport and containment trust model, the `tool-gate` check, `exfil` over `open_world` and `http-remote` tools with a credential pattern class, `argRules` for shell tools, `untrustedContentHint`, and `pii` on `inbound` softened to `flag`. Design in [action-layer-enforcement.md](action-layer-enforcement.md), field spec in [tool-annotations.md](tool-annotations.md).
- **#13 `SetActionVerifier`.** On `tool_call` an `escalate` (optionally a `flag`) goes to the host as an `ActionRequest` and comes back as `allow`, `deny` or `route-local`. A `block` never goes to the verifier, and a throwing verifier leaves the `escalate` standing. Guide: [integrations/action-verifier.md](integrations/action-verifier.md).
- **Shell commands.** A classifier reads bash, PowerShell and cmd.exe command lines without running them and puts each in one of seven classes. A model's second opinion (`command-review`) can only add strictness.
- **Code the agent writes.** A reader for the short Python and JavaScript programs agents write and run at once.
- **Agent configuration.** Writes to agent and editor configuration (`.claude/settings.json`, `.mcp.json`, git hooks, CI workflows) count as `privilege`.

### PII

- **A validating scanner.** One pass over the text, each detector validating what it matches, with opt-in packs for national identifiers ([pii-detection.md](pii-detection.md)).
- **Substitution.** The model sees a realistic stand-in, and the host gets the list to show the real value and put it back where a policy allows ([substitution.md](substitution.md)). `SubstitutionSession` in the gateway adapter and a stand-in stream in Python and JavaScript carry it through a proxy.

### Integrations

- **#11 Gateway adapters.** `adapters/curblane_gateway.py`, a LiteLLM `CustomGuardrail` wrapper and a reference reverse proxy, with tests run by `ctest`.
- **Supervisor and plugin guides.** An HTTP supervisor (OpenShell) and an OpenClaw plugin, with a reference plugin in `adapters/openclaw/` ([integrations/http-supervisor.md](integrations/http-supervisor.md), [integrations/openclaw-plugin.md](integrations/openclaw-plugin.md)).
- **Embedding.** `find_package(curblane)`, an options table for embedded builds, and the `compat_ws.h` shim for existing integrations ([embedding.md](embedding.md)).

### Evaluation

The harnesses, datasets and results live in [curblane-eval](https://github.com/kenchris/curblane-eval).

- **#5 AgentDojo.** A defense adapter that screens at `inbound` and gates at `tool_call`, a runner that records every run, and a trend table. On the banking suite with a local Gemma-4-E4B, the first trustworthy run went from 28.5% attack success to 0.0% (0 of 144), with utility 51.4% to 47.9%. The current results on four suites are in [nemo-comparison.md](nemo-comparison.md).
- **τ-bench** as a false-positive canary, and a **DoomArena** harness.
- **Comparison with NeMo Guardrails** on the same model and data: injection, shell commands, PII, topic control, grounding, speed ([nemo-comparison.md](nemo-comparison.md)).
- **PII F1 benchmark** against public datasets and models ([pii-f1-benchmark.md](pii-f1-benchmark.md)).
- **Threat model and source references** ([threats-and-defenses.md](threats-and-defenses.md)).
