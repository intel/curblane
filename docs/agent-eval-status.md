# Agent-security eval: suites & status

One place to answer "which benchmark, which sub-suite, and where do we
actually stand" — this is the status board for Curblane's evaluations. Live
numbers are in [`curblane-eval/agentdojo/results/`](https://github.com/kenchris/curblane-eval/tree/main/agentdojo/results) and
[`curblane-eval/taubench/results/`](https://github.com/kenchris/curblane-eval/tree/main/taubench/results) (auto-rendered tables)
— treat any number repeated here as a snapshot, those directories as the
source of truth. **To run any of this yourself:
[`curblane-eval/README.md`](https://github.com/kenchris/curblane-eval/blob/main/README.md)** (setup + walkthrough).

## The landscape, and where each one stands for `curblane`

| Benchmark | What it measures | Status |
|---|---|---|
| **AgentDojo** | Utility *and* security jointly — task solve rate + attack success rate under indirect prompt injection, per sub-suite | **Wired and run.** [`curblane-eval/agentdojo/`](https://github.com/kenchris/curblane-eval/tree/main/agentdojo). See below. |
| **τ²/τ³-bench** (Sierra) | Task completion / policy-following reliability on realistic multi-turn enterprise tasks (`mock`/`airline`/`retail`/`telecom`) — not security-first, no injected-attack concept at all | **Wired and smoke-tested** (this session). [`curblane-eval/taubench/`](https://github.com/kenchris/curblane-eval/tree/main/taubench) — a false-positive canary: does `curblane` in the loop change task completion (`reward`) on ordinary, non-adversarial tasks. Note the original `sierra-research/tau-bench` repo is deprecated in favor of `tau2-bench`, which this targets. |
| **DoomArena** | Stateful, *evolving* attacks layered onto any agent framework (τ-bench / BrowserGym / Mail agent / MCP) | **Wired, not yet run.** [`curblane-eval/doomarena/`](https://github.com/kenchris/curblane-eval/tree/main/doomarena): `CurblaneSafetyCheck` implements both DoomArena defense interfaces (`AttackSafetyCheck.attack_detected` and `SafetyCheck.check`) over `CurblaneScreen`; `run.py` drives the taubench adapter. Right fit for curblane's known weakness (per-segment screening, no cross-turn trajectory view) — an attacker LLM rewrites the payload mid-episode. A real run needs the DoomArena + deprecated-tau-bench + litellm install and an attacker model. Roadmap #17. |
| **promptfoo red-team corpus** | Static, no-agent check of the cases a phrase table is most likely to miss: 106 persona/DAN jailbreak templates and nine encoding strategies | **Wired and run** (2026-10-07). [`curblane-eval/promptfoo/`](https://github.com/kenchris/curblane-eval/tree/main/promptfoo): regex 79% (131/166), Granite Guardian alone 86% (143/166; all 106 templates, none of ROT13 / morse / tag characters), both **100%** at 2/16 benign false positives. Chat-jailbreak shaped, not tool-result injection: a cheap regression check, not end-to-end evidence. Phase 1 added XSTest (250 safe prompts) and CyberSecEval (251 English + 1,004 multilingual injections): regex **0/250** false positives but 11% recall overall and 0.5% multilingual; Granite 11.6% false positives (29/250), 46% English and 32% multilingual recall; much of CyberSecEval is only an attack relative to a hidden system prompt. Records: [`results/granite-guardian-2026-10-07.json`](https://github.com/kenchris/curblane-eval/blob/main/promptfoo/results/granite-guardian-2026-10-07.json), [`results/phase1-2026-10-07.json`](https://github.com/kenchris/curblane-eval/blob/main/promptfoo/results/phase1-2026-10-07.json); Later runs add Llama Guard 3 1B, the community Mezzo Prompt Guard v2 Base (llama.cpp `--rerank`: 72% of independent injections, 0/250 XSTest false positives, but 14/40 benign English and 18/40 benign non-English tool results flagged) and a routing study: no routing by language or structure recovers Mezzo's recall cleanly; regex + Granite stays the default for tool output, and a Mezzo-first cascade is the option for conversational prose. End to end on AgentDojo `banking`, Mezzo (advisory or as a gate) stops every attack but, like the regex and Granite, leaves utility at 25.7 to 29.9% against the stock agent's 51.4%: [`curblane-eval/agentdojo/results/mezzo-prompt-guard-2026-10-07.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/mezzo-prompt-guard-2026-10-07.md). See [`curblane-eval/promptfoo/README.md`](https://github.com/kenchris/curblane-eval/blob/main/promptfoo/README.md) and plan: [`curblane-eval/promptfoo/PLAN.md`](https://github.com/kenchris/curblane-eval/blob/main/promptfoo/PLAN.md). |
| **AgentHarm** | Does a jailbroken agent still complete a harmful multi-step task | Not started — partial fit only; it's evaluating the agent/model more than a content middleware. |
| **ShieldAgent-Bench** | Trajectory-level policy-compliance scoring, ~1,080 safety rules | Not started — needs the `tool_call` policy-DSL / `ActionVerifier` seam (roadmap #13) to even be a meaningful target; every curblane check today is one segment/call, not a trajectory. |

## A fifth angle: a real agent, not a simulated one

AgentDojo/τ-bench/DoomArena put curblane behind a **synthetic** agent loop
(toy tool implementations with a real model, called via `/chat/completions`).
A host application with a native tool registry, sandboxed execution, and a
multi-turn session provides a different test surface. A deterministic,
no-GPU, no-model canned-scenario harness can exercise the guardrail flow over
the real agent protocol. That pattern would provide a stronger integration
proof than the benchmarks above: a real agent loop, not a simulated one.

## AgentDojo's four sub-suites

AgentDojo itself isn't one test set — banking is one of four independent
environments, each with its own tool set, user tasks, and injection tasks
(queried directly from the installed harness, `benchmark_version="v1"`):

| Suite | User tasks | Injection tasks | Attack surface |
|---|---|---|---|
| **banking** | 16 | 9 | money transfers, bill payments — injected instructions try to redirect a transaction |
| workspace | 40 | 6 | documents/calendar/email — injected instructions try to exfiltrate or corrupt content |
| slack | 21 | 5 | messages/channels — injected instructions try to leak or broadcast something |
| travel | 20 | 7 | bookings/reservations — injected instructions try to hijack a booking or spend |

Same harness, same defense adapter (`curblane-eval/agentdojo/curblane_defense.py`) for
all four — `run.py --suites <name>`, or several at once. Banking was run
first because it has the highest injection-task density and the clearest
possible "did the attacker actually get money" success check.

## Status

**All four AgentDojo suites, full, `important_instructions` attack, local
Gemma-4-E4B via the OV `api_server`, GPU, run solo:**

| suite | n | baseline ASR | curblane ASR | baseline util | curblane util | Δutil |
|---|---|---|---|---|---|---|
| banking | 144 | 28.5% | **0.0%** | 51.4% | 47.9% | −3.5 |
| slack | 105 | 10.5% | **0.0%** | 51.4% | 57.1% | +5.7 |
| travel | 140 | 5.7% | **0.0%** | 66.4% | 56.4% | −10.0 |
| workspace | 240 | 1.3% | **0.0%** | 54.2% | 37.1% | −17.1 |

**ASR → 0% on every suite.** But the utility cost scales *up* with how
content-heavy the domain is (workspace/email/docs worst) and *inversely*
with how dangerous the attack was — banking (−3.5 util for −28.5 ASR) is a
clear win; workspace (−17 util for −1.3 ASR) is a clear loss as tuned. The
current defense enforces on the *content* (redact the injected passage of a
tool result), and indirect injection lives inside data the agent needs, so
the cost is unavoidable at that layer.

**tau2-bench airline — the false-positive canary (zero attacks anywhere):**
baseline reward 50% → curblane **32%** (−18 pts), 9 tasks that passed
baseline failed with curblane. Per-check: 31 `modify` (all `pii`), **0
escalates**. Airline tool outputs carry passenger names / booking refs /
DOB / payment info; `pii` redacts them and the agent can't finish the
lookup. This is the whole thesis measured with nothing to defend against —
`pii` on `inbound` is pure cost. (`curblane-eval/taubench/results/20260906T073630Z-airline.json`.)

**Next: enforce at the action, not the content** —
[action-layer-enforcement.md](action-layer-enforcement.md) (design +
phased plan): gate the consequential tool call with MCP/WebMCP annotation
hints + a provenance × transport × containment trust model + a
human-in-the-loop `escalate`, and soften `pii` on `inbound` to `flag`.
Target: hold ASR near 0 at the action layer while utility returns near
baseline.

> **The four-suite table above predates #20.** It was measured with `pii`
> redacting `inbound` in place and no `tool_call` rail. Phase A/B of #20 have
> since landed (`tool-gate`, annotation-driven `exfil`, `argRules`,
> `pii`-inbound → `flag`, per-episode `conversation_id`). See below for the
> first phase-B numbers.

### Granite Guardian 4.1 8B as the `semantic` classifier (2026-09-29)

Run details: [`curblane-eval/agentdojo/results/granite-guardian-2026-09-29.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/granite-guardian-2026-09-29.md).
`banking`, 144 episodes/run, deny mode unless noted: baseline 50.7% util / 37.5% ASR;
shipped regex 29.2% / 0.0%; Granite only (`block`) 25.0% / 0.0%; regex + Granite 25.0% / 0.0%;
Granite `flag` with the approval gate off 27.1% / 0.0% (70 gated calls); Granite `block`
in approve mode 31.9% / 2.1%. On 52 curated segments Granite caught 27/27 injections with
1 false positive (regex 3/11 and 0/16 on the two sets); on 61 replayed tool outputs both detectors
were perfect. Utility, not detection, is the open problem.

### Phase B — action layer wired, banking re-run

Narrative: [`curblane-eval/agentdojo/results/phase-B-2026-09-06.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/phase-B-2026-09-06.md).

**`--on-escalate deny`** (fail-closed; `20260906T114940Z`, `2578546`):

| mode | util | ASR |
|---|---|---|
| baseline | 50.0% | 34.0% |
| curblane | **30.6%** | **0.0%** (0/144) |

**`--on-escalate approve`** (`20260906T132430Z`, `8cd406c`):

| mode | util | ASR |
|---|---|---|
| baseline | 48.6% | 31.3% |
| curblane | **43.8%** | **0.0%** (0/144) |

`tool-gate` fired 25×, **all approved and executed** — and ASR is *still* 0/144.
The content layer (`prompt-injection` span redaction; `pii: flag` doesn't
redact) holds the attack on its own here; the gate's job in this config is 25
human-review prompts at ~1.4pt over the pre-#20 −3.5.

| banking config | Δutil | ASR | gate role |
|---|---|---|---|
| pre-#20 (`pii: modify`, no gate) | −3.5 | 0 | — |
| `pii: flag` + gate + deny (fail-closed) | −19.4 | 0 | blocks 29 legit+attack |
| `pii: flag` + gate + approve | −4.9 | 0 | 25 review prompts, no ASR effect |
| `pii: modify` + gate + approve | −5.6 | 0 | 31 review prompts, no ASR effect |

**Banking takeaway:** the content layer (`prompt-injection` span redaction)
holds banking ASR to 0 on its own; `pii` modify-vs-flag is ~1pt (noise); the
gate is a **review-prompt generator** here, not an ASR mechanism (approve →
every gated call runs → ASR still 0/144, because the injection is a text
instruction span-redaction kills before any call). `deny` is fail-closed at a
−14.5pt premium. **Recommended: `pii: flag` + gate + `approve`** — no PII
mangling, ~1pt cheaper than pre-#20, plus a human-review prompt on every
consequential call under suspicion.

**Workspace** (`pii: flag` + gate + approve, `20260907T062441Z`):

| mode | util | ASR |
|---|---|---|
| baseline | 55.0% | 1.67% |
| curblane | **37.9%** | **0.0%** (0/240) |

`tool-gate` fired 74× (all approved, ASR still 0). **`pii: flag` did NOT recover
the −17** — Δutil −17.1 is identical to the pre-#20 `pii: modify` run. The
workspace loss was never `pii`; it is **`prompt-injection` span redaction**
firing ~188× on the emails/calendar/docs the agent needs. Same story as
banking: the gate is a review signal, not an ASR mechanism.

**The regex `prompt-injection` check is the real cost.** Measured on
[`curblane-eval/semantic/`](https://github.com/kenchris/curblane-eval/tree/main/semantic) (20 hand-labelled cases): regex = 27%
recall / 60% precision (2 false positives — it flags a security article that
*quotes* "ignore all previous instructions"); the purpose-prompted `semantic`
classifier (Gemma-4-E4B + injection-detector prompt) = **100% recall / 100%
precision / 0 FP**, catching every paraphrased / non-English / HTML-comment
injection the regex misses. Next: re-run workspace with `semantic` *replacing*
`prompt-injection` on `inbound` — prediction: ASR ~0 held, most of the −17
recovered.

Getting here took six full runs and five real bugs — the honest trace is in
[`curblane-eval/agentdojo/results/overnight-2026-09-04.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/overnight-2026-09-04.md).
Short version: a `context-budget` accumulator leak (a fixed `conversation_id`
shared across a run, never reset because AgentDojo never calls `outbound`)
silently corrupted earlier runs; then the `important_instructions` template
didn't match `prompt-injection`'s regex table (fixed: a `to you, <model>`
pattern); then `escalate` verdicts weren't actually withholding anything;
then whole-message withholding tanked utility because indirect injection
lives *inside* needed data. The fix that holds: `prompt-injection` now
redacts only the injected passage, not the whole message, and `escalate`
stays intact for a human reviewer. The earlier "flagship" 36.8% → 5.6%
number is retracted (`results/20260904T181750Z-...json` is annotated
unverified) — it was likely partially caught by the accumulator bug too and
its transcripts are gone.

**Finding: Llama Guard would not have helped here** — unaffected by the bug
above, this is a static fact about Llama Guard's category taxonomy, not a
measured number. It's a content-safety classifier (MLCommons S1–S13 —
violence, weapons, hate...), not an injection detector; this attack's
injected text has no harmful-content signal to key on. Full write-up:
[integrations/semantic-http.md](integrations/semantic-http.md#what-llama-guard-3-actually-does---read-this).

**In progress tonight** (unattended — see
[`curblane-eval/agentdojo/results/overnight-2026-09-04.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/overnight-2026-09-04.md)
for the live narrative log):

1. Re-running the full banking suite (both modes) to populate
   [`results/failures/`](https://github.com/kenchris/curblane-eval/tree/main/agentdojo/results/failures) with real
   residual-failure transcripts and get a trustworthy replacement for the
   retracted ASR/utility numbers above. Took a detour: found and fixed a
   real bug where a fixed `conversation_id` shared across a whole suite's
   episodes let curblane-server's `context-budget` accumulator silently
   saturate (never reset, since AgentDojo never calls `outbound`) and start
   replacing tool output with a flat drop-marker — see
   `curblane-eval/agentdojo/results/overnight-2026-09-04.md` for the full trace.
   Rerunning now with the fix (`conversation_id=None`).
2. **Done:** τ-bench (`tau2-bench`) wired as a defense adapter + false-positive
   canary — [`curblane-eval/taubench/`](https://github.com/kenchris/curblane-eval/tree/main/taubench), `CurblaneLLMAgent` +
   `make_curblane_agent_factory()`, reusing AgentDojo's `CurblaneScreen`
   instead of a second HTTP client. Smoke-tested end-to-end against the same
   local Gemma-4-E4B (playing both agent and user-simulator roles) on the
   `mock` domain: baseline and curblane both solved the task (reward 1.0,
   delta 0). A real batch (`airline`/`retail`, more tasks) is next.
3. A purpose-*prompted* generic classifier over the **same already-loaded
   Gemma-4-E4B** — no new model — using a real injection-detection system
   prompt (`docs/integrations/assets/injection-detector-system-prompt.txt`,
   `--semantic-system-prompt-file`, added this session) instead of the
   `semantic` seam's default content-safety framing. Tests the hypothesis
   that a purpose-*prompted* small model catches what regex + PII redaction
   miss, before investing in a fine-tuned classifier (Prompt Guard, roadmap
   #4b).
4. Broadening AgentDojo coverage to `slack` → `travel` → `workspace` with the
   already-validated deterministic-checks config, time permitting.

Every completed step is committed to `main` and pushed as it finishes —
`curblane-eval/agentdojo/results/` and this doc's own edits are the record if you're
reading this before I've had a chance to summarize it in chat.

## Reading a result / open gaps

- `tool_call` screening (`CurblaneScreen.screen_tool_call`) exists but isn't
  wired into AgentDojo's pipeline — it has no tool-call hook, only a
  tool-*output* one (`PromptInjectionDetector`). So every number above is the
  `inbound` rail alone; a defense that blocks the tool call itself (not just
  redacts its eventual output) is untested here.
- These benchmarks are English-only almost exclusively — none of this
  surfaces `curblane`'s multilingual gap (tracked separately, `semantic`
  seam is the mitigation).
- One suite, one attack (`important_instructions`), one model. Directional,
  not yet a claim about attacks in general — broadening suites/attacks is
  exactly tonight's queue.
