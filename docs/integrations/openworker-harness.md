# Integrating curblane with OpenWorker

A plan for a team that wants curblane to screen what an OpenWorker agent reads, what it asks to run, and what it says. OpenWorker is an open-source (MIT) agent platform with two products. The Harness SDK is a Rust agent runtime with TypeScript and Rust SDKs. The Desktop app is a separate Python engine with a React and Tauri shell. Only the Harness SDK has extension points for this, so the plan is about the SDK. The Desktop app is at the end.

**Where these facts come from.** The OpenWorker documentation pages (openworker.com/docs/sdk) as read on 18 November 2026, and then the source itself: a clone of `github.com/andrewyng/openworker` at commit `21f0035` (16 November 2026), SDK version `0.1.0-beta.5`. The files that matter are `harness/typescript-sdk/src/safety.ts`, `harness/guardrails/src/{lib,engine}.rs`, `harness/runtime/src/runtime_safety.rs`, `harness/security-adapters/src/lib.rs` and the guides in `docs/harness/guides/`. This is a beta and `main` moves, so re-check against the version you pin. I read the code but have not run a harness. Everything marked "from the source" below is a reading of that code, and the runtime test that would confirm it is in [the checklist](#what-is-still-open).

An earlier draft of this page, written from the documentation alone, got four things wrong. Guardrail callbacks cannot screen arbitrary text, a hook cannot return a replacement, `beforeModel` cannot be used with image attachments (the runtime refuses them by design, since a text-only check cannot inspect them), and the conversation id does not need a closure. The sections below say what the code does.

- [What the code does](#what-the-code-does)
- [Which hook for which curblane call](#which-hook-for-which-curblane-call)
- [Verdicts](#verdicts)
- [Things that look like they work and do not](#things-that-look-like-they-work-and-do-not)
- [Three ways to deliver it](#three-ways-to-deliver-it)
- [Things to get right](#things-to-get-right)
- [The shell tool](#the-shell-tool)
- [The Desktop app](#the-desktop-app)
- [Plan](#plan)
- [What is still open](#what-is-still-open)

## What the code does

Safety has two parts. **Guardrails** are rules with a *detector* (credit card, secrets, regex, or a guard model) and an *action* (block, redact, or a callback). **Hooks** are handlers at a phase (`beforeInput`, `beforeModel`, `beforeTool`, `afterTool`, `beforeOutput`, plus the observation-only `onEvent`). In the engine (`engine.rs`, `apply`) guardrails run first and may change the text. Then each hook for that phase runs on the resulting text and can only allow or block.

What a hook callback receives (`SafetyContext`, `safety.ts`):

| Field | Meaning |
|---|---|
| `evaluationId` | unique per check |
| `callId` | the tool call id, for tool phases |
| `sessionId`, `turnId` | the session and turn, so the plugin needs no state of its own to get a conversation id |
| `phase` | `userInput`, `modelInput`, `modelOutput`, `toolCall`, `toolResult`, `event` |
| `text` | the text under inspection (see the table below for what it is per phase) |
| `tool` | the qualified tool name for tool phases |
| `arguments` | the parsed arguments, tool calls only |
| `context` | `{ "agent": <agent name> }` in a session, `{}` at service admission |
| `signal` | an `AbortSignal` |

What it returns: `{ action: "allow" }` or `{ action: "block", code, feedbackToModel? }`. The `code` must be 1 to 128 characters of letters, digits, `.`, `_` and `-`, and `feedbackToModel` is at most 2000 characters. A hook that returns anything else, throws, times out, is cancelled, or names a handler that is not registered is treated as **unavailable**.

**Unavailable fails closed, at every phase, for every check, not only the ones marked required.** From `runtime_safety.rs`:

- user input: the run is refused
- tool call: the run parks with a safety interruption (`Interruption.kind: "safety"`), and `session.resumeSafety()` retries after the cause is fixed
- tool result: the result is replaced with `{ code: "GUARDRAIL_UNAVAILABLE", message: "The tool ran, but its result could not be inspected. Do not repeat the action." }`
- model output: the same parking

Limits that matter. A hook's `timeoutMs` defaults to 10 000 and must be 1 to 120 000. The TypeScript side also aborts any callback after 120 s and runs at most 64 callbacks at once, and an invocation beyond 64 is silently dropped, which ends as unavailable. Text over `MAX_TEXT` (128 000 bytes) makes the check itself fail, so a tool result larger than that (a big file read) comes back as `GUARDRAIL_UNAVAILABLE` whenever any check protects that tool.

## Which hook for which curblane call

Stages are the ones in [checkpoints.md](../checkpoints.md#which-call-at-which-point-of-the-loop). The `text` column is what the hook is given.

| Point in the loop | `stage` | OpenWorker hook | `text` | A block does this |
|---|---|---|---|---|
| The person's message arrives | `user_input` | `beforeInput` | the message | refused before the model, the stored history or the submission outbox sees it. The caller gets an error |
| The prompt is assembled | `model_input` | `beforeModel` | the whole request as JSON: `{"instructions", "history"}` | **do not use**, see below |
| The model asks to run a tool | `tool_call` | `beforeTool` (filter with `tools`) | the arguments as a JSON string, and `arguments` parsed | nothing runs. The call's arguments become `{}` and the model gets `{ isError: true, executed: false, code, message }` |
| A tool returns | `tool_result` | `afterTool` (filter with `tools`) | the whole result serialised as JSON, structure included | the action has already happened. The model gets `{ isError, executed, outputBlocked: true, code, message }` instead of the result |
| The model's text, outgoing | `model_output` | `beforeOutput` | all message parts joined with newlines | the candidate is dropped and the model is asked again with `feedbackToModel`, up to `blockedOutputOptions.maxRetries` (default 1, at most 3). After that the turn fails with "Response blocked by application policy" |

The harness checks `beforeTool` twice: when the model's response arrives and again just before dispatch (`runtime.rs`, around line 2995). If the second pass changes the arguments the call is rejected with `TOOL_INPUT_CHANGED`. Hooks never change them, so this matters only for guardrails, but it means **a `beforeTool` hook is called at least twice per call** and must give the same answer both times. Cancellation, reconnect and revalidation can also call any blocking hook again.

For a tool result, `text` is JSON such as `{"content":[{"type":"text","text":"..."}],"isError":false}`. Parse it and send curblane the text parts as the `tool_result`, not the JSON syntax around them.

## Verdicts

| Curblane verdict | `tool_call` | `user_input`, `tool_result`, `model_output` |
|---|---|---|
| `pass` | `allow` | `allow` |
| `flag` | `allow`, record the annotations | `allow`, record the annotations |
| `block` | `{ action: "block", code: "CURBLANE_<check_id>", feedbackToModel }` | the same |
| `modify` | **cannot be applied.** Block, with `feedbackToModel` saying what to change | **cannot be applied by a hook.** Block, or see "Redaction" below |
| `escalate` | see below | block |

`code` and `feedbackToModel` must not carry the matched value. The engine already strips them to `CONTENT_BLOCKED` when they contain a detected fragment, but only for fragments its own rules found, so keep curblane's `original` out of both. Reason codes land in OpenWorker's compliance record.

**`escalate`.** A hook has no "ask a person". OpenWorker's way to ask is the approval interruption (`Interruption.kind: "approval"` with `tool`, `qualified_name`, `arguments`), answered by the application with `session.respond(interruption, { decision: "once" | "session" | "deny" })`. Two ways to use it:

1. **Let OpenWorker ask, and add curblane's reason.** Keep the agent on `approvals: { mode: "always" }`. When the app's approval loop receives an interruption it calls curblane on `tool` and `arguments`, shows the verdict's `reason` next to the request, and answers `deny` on a `block`. It never answers `once` or `session` for the person. This is a helper function in the package, not a hook.
2. **Pass curblane's state to the reviewer.** In `mode: "auto"` a reviewer model decides, and `RunOptions.autoApproverContext` is documented as "facts/guidance for the action reviewer". The app can put curblane's turn state there ("a tool result in this turn was flagged as an injection attempt"), which gives the reviewer what it otherwise lacks. Whether the reviewer weighs it is something to test, and the docs say a model reviewer "is not a guarantee of perfect judgment".

A hook block ahead of an `auto` reviewer allow is the safe order, since hooks run in the content path before dispatch. Test it.

**Redaction.** With a stock `0.1.0-beta.5` hook, curblane cannot change text. A patch for this is open against a fork ([kenchris/openworker#1](https://github.com/kenchris/openworker/pull/1)): `beforeInput`, `afterTool` and `beforeOutput` hooks can return `{ action: "replace", text }`, and guardrails check the replacement again. With that host, set `applyReplacement: true` in `createCurblaneHooks` and a `modify` or `escalate` verdict that carries a `replacement` becomes a replace, so only the passage that was found is removed. Tool calls stay allow or block. Without the patch, read the rest of this paragraph. User input is the easy one: the application calls curblane before `session.send` and sends the replacement, with no OpenWorker hook involved. For tool results and model output there is no hook path. Use OpenWorker's own `guard.secrets` and `guard.regex` redaction for what they cover, and block the rest.

## Patches we wrote for OpenWorker

Three small patches are open as pull requests on a fork (`kenchris/openworker`). Each is on its own branch, with tests, and none is merged upstream. The pull requests describe their rationale and proposed behavior.

| PR | Change | Why Curblane needs it |
|---|---|---|
| [#1](https://github.com/kenchris/openworker/pull/1) | `beforeInput`, `afterTool` and `beforeOutput` hooks can return replacement text. Guardrails check it again. `beforeTool` and `beforeModel` stay allow or block | A `modify` verdict can be applied, so one injected passage is removed and not the whole tool result |
| [#2](https://github.com/kenchris/openworker/pull/2) | Opt-in `includeCorrelation` adds session, turn, call and agent ids to the `selectedContext` scanner request | A scanner behind the shared service can keep Curblane's turn state |
| [#3](https://github.com/kenchris/openworker/pull/3) | A "Limits to design for" table in the guardrails guide | The limits we found only by reading the source (timeouts, 128,000 bytes, 64 callbacks, attachments) |

## Things that look like they work and do not

1. **A guardrail callback as a catch-all screen.** `guard.regex({ action: async ({ text }) => ... })` looks like the place to call curblane. It is not, for three reasons found in `engine.rs`. The callback runs only when the detector matched. A callback that returns `allow` is treated as unavailable. A replacement is scanned again with the same detector, and a match that survives is blocked as `SANITIZATION_INCOMPLETE`. A pattern that matches everything therefore turns every text into a block. Use hooks.
2. **`beforeModel`.** Its text is the system instructions plus the whole history, every model call, which breaks curblane's "screen each segment once" rule ([checkpoints.md](../checkpoints.md#things-that-are-easy-to-get-wrong)). Worse, with any `ModelInput` protection configured the runtime refuses a turn whose history holds an image or file attachment (`InspectionUnsupported`, `runtime.rs` near line 709). That is deliberate: a text-only check cannot inspect a binary block, so the runtime fails closed instead of letting it through. The same rule applies to user input (`attachments.rs` near line 416 and `server-reference/src/input_attachments.rs` near line 117): any `beforeInput` hook or `userInput` guardrail makes the runtime refuse an image or PDF attachment too. Plain text files are checked as text and are fine. So the package's `beforeInput` hook cannot be used with an agent that takes images or PDFs. Do not register a `beforeModel` hook. The external scanner adapter rejects this phase anyway.
3. **Per-session closures for the conversation id.** Hook identity is `name` plus `version`. Registering the same identity with a different callback throws, and two hooks with the same name must be identical. One process-wide handler per hook, reading `context.sessionId`, is what fits.
4. **Large tool results.** See the 128 000 byte limit above. An agent that reads a big file or a big log will get `GUARDRAIL_UNAVAILABLE` for the result once an `afterTool` hook covers that tool. Scope `afterTool` with `tools` to the tools whose output matters, and decide what a long result should do (truncate in the tool, or accept the park).

## Three ways to deliver it

**A. A TypeScript package for embedded and managed SDKs (build first).** Pattern B ([README.md](README.md)): an HTTP sidecar, with the hooks calling `POST /v1/guardrails/check`. The package exports a `hooks` list for `Harness.start({ hooks })`. Callbacks run in the application process, so it has everything in `SafetyContext` including the session and call ids, and can keep per-session state (the verdict cache, curblane's turn state) keyed by `sessionId`. Callbacks reach the harness over the private stdio control lane, and a restarted child re-registers them (`rememberSafetyRegistration`). [typescript.md](typescript.md) covers a TS harness and `adapters/js` has the client. Proposed home: `adapters/openworker/`.

**B. A scanner shim for the shared service (second).** In service mode a remote client cannot upload callbacks, and custom handlers have to be Rust, installed in `Config::safety_handlers`. The alternative is the external scanner adapter, whose vendor-independent `selectedContext` protocol is plain enough to put curblane behind (`security-adapters/src/lib.rs`):

- Request: `POST` with `Authorization: Bearer <token from the env var named in credentialEnv>` and `{"schemaVersion":1,"scanId":<evaluationId>,"phase":"userInput"|"modelOutput"|"toolCall"|"toolResult","text":...,"tool":...}`.
- Response: `{"action":"allow"}` or `{"action":"block"}`, at most 64 KiB, and `scanId` if present must match. Anything else is unavailable. A block becomes the code `EXTERNAL_SECURITY_BLOCK`.
- HTTPS is required, except with `allowLoopbackHttp: true` for `127.0.0.1` or `[::1]` only. No proxy, no redirects. `timeoutMs` defaults to 10 000. Text over 128 000 bytes fails.
- Registered with `harness.registerSecurityAdapter({ name, version }, { endpoint, protocol: { kind: "selectedContext" }, credentialEnv })`, then referenced from a hook object `{ name, version, when, tools, handler: { name, version }, timeoutMs }`. The harness build must include the `security-adapters` Cargo feature, which is off by default. Whether the npm runtime has it is `capabilities.security_adapters`.

The limits of B are real, and a patch for the first one is open ([kenchris/openworker#2](https://github.com/kenchris/openworker/pull/2), opt-in `includeCorrelation`, which adds `sessionId`, `turnId`, `callId` and `agent`). Without it the request carries `scanId`, which is new for every check, and no session id, turn id or call id, so the shim cannot keep curblane's per-conversation turn state. It is allow or block only, so no `modify`. It is text only. It is the right fit when the stateless checks (injection, PII, the shell classifier) are what a deployment needs.

**C. Curblane as a guard-model detector (idea, not first).** `guard.model` sends text to a model provider and expects `{"matches":["exact source fragment"]}`, and the harness then redacts those fragments itself. Providers are configured with a `baseUrl`, so a curblane endpoint that answers in that shape would give real redaction on user input, tool results and model output through the harness's own mechanism. It means implementing enough of a model API for the harness's provider client, and a mismatch there would fail closed on every check. The curblane integration guide chooses not to ship a proxy ([README.md](README.md#not-building-a-first-party-proxy)), so this needs a decision before any work.

A Rust handler calling curblane in process is possible, since the harness is Rust and curblane is C++, but it links C++ into the harness build and I would not start there.

## Using the model the application already runs

The package should offer to configure curblane's model-backed checks (`semantic`, `alignment`, the judge) from the application's provider registration, so no second model is needed. `curblane-server` takes a `url`, `model` and `token` per role and calls `/chat/completions` (`server-config.md`), and with `family: generic` plus a purpose prompt any general model works (`semantic-http.md`). Open points, all in the report: OpenWorker's `responses` and `anthropic` provider formats are not chat completions, the application's key may live in memory only and has to be handed to the server as a named file or variable, a cloud model would receive raw content (with personal data and secrets) for screening before the policy could redact it, so send `model: "local"` or `"cloud"` from the provider URL, and checks on the working model queue behind the agent and sit outside OpenWorker's token accounting. A model check on the shared model is worth running only where the built-in checks cannot decide.

## Things to get right

1. **Fail closed, and make resume visible.** A stopped curblane server must end as unavailable, so the hook must throw on a transport failure and not return `allow`. The run then parks, and the app needs a "safety check unavailable" state with a button that calls `session.resumeSafety()` and then `session.resume()`. Resuming retries the checks. It does not approve anything.
2. **Repeatable and cached.** Cache the verdict by `sessionId`, `turnId`, `callId` and phase, so the second `beforeTool` call, a reconnect, or a service worker's revalidation returns the first answer. Otherwise turn state is double counted and the alignment judge is called twice.
3. **Budget.** The hook's `timeoutMs` has to cover curblane's own limit. A plain check takes milliseconds. A call through the alignment judge is a model call, so set the hook to at least `--alignment-timeout-ms` plus a margin, and keep `--alignment-timeout-ms` below the hook value. Pass `context.signal` into the request so a cancelled run stops the call. Keep concurrent checks under 64 per process.
4. **Conversation and source.** `conversation_id` is `context.sessionId`. Sub-agents and team members are sessions of their own and `context.context.agent` names the agent, so send `source: "subagent:<agent>"` for a child and `"user"` or `"channel"` for the top-level agent according to the policy. Messages from other agents are data, not human consent, and the OpenWorker alignment guide says the same.
5. **Do not repeat what OpenWorker has.** `guard.secrets`, `guard.creditCard` and `guard.regex` are built in and cheap. Keep them for what they cover. Use curblane for injection, `semantic`, entity-based PII, `alignment` and the shell classifier. Guardrails run before hooks, so a redaction happens before curblane sees the text. State that order in the policy notes.
6. **Per-agent policy.** There is no requester, role or owner in a hook context. Map `context.context.agent` to a curblane policy profile in the package config. Agent definitions are immutable and renamed to change, so a profile change is a new agent name.
7. **Approvals are not ours to grant.** The helper in the approval loop can deny and annotate. It must never answer `once` or `session`, and `session` is a standing grant that does not match what curblane judged once.
8. **Audit.** Every check is written to the harness's compliance record as a `safety_evaluation` event with the check name, version, phase, outcome, code, match count and duration, and not the content. Use stable `CURBLANE_<check_id>` codes so those records are useful, and keep curblane's own `AuditSink` for the detail. An `onEvent` hook can forward `safety_evaluation` events to it, with the caveat that an observer can be delivered twice, so deduplicate on the event id.
9. **Signed provider responses.** For providers that sign tool calls (the code names Google), a block on any call discards the whole candidate and uses the bounded retry, and after the retries the turn fails. A curblane block on a Gemini tool call is therefore a different thing from a block on an OpenAI one. Test per provider.
10. **Do not log `original`,** and do not put callback input in `code`. OpenWorker's own guidance says the same.

## The shell tool

The coding presets (`codingAgent`, `sharedCodingTeam`) give an agent `coding.run_shell` and `coding.process_start`, both taking a `command` argument (from `runtime/src/coding/manager.rs` and the examples). The policy is the OpenClaw one with these names:

```json
{ "checks": { "destructive": { "argRules": [
  { "tool": "coding.run_shell",     "argField": "command" },
  { "tool": "coding.process_start", "argField": "command" }
], "shellApproval": "always" } } }
```

Match the `beforeTool` hook with `tools: ["coding.run_shell", "coding.process_start"]` and send `tool_kind: "execute"`. Check the name in a running harness first: `safety_tool_name` in the runtime returns the bare tool name for native tools and `server.tool` for MCP ones, and I have not confirmed which form `coding.*` takes in `context.tool`.

A hook can only block, so `shellApproval: "always"` would block every command that is not read-only. Use it only together with the approval-loop helper, where the reason is shown to the person who decides. Without the helper keep the default, which asks only after untrusted content looked suspicious, and rely on OpenShell for the rest. OpenShell puts `run_shell` in a container with the session folders only and an allowlist of hosts. The harness and the callbacks run outside it, so curblane only has to be reachable from the application.

## The Desktop app

The Desktop app is a separate engine in `coworker/` (Python, built on aisuite) with its own approval ladder and reviewer (`permissions.py`, `risk.py`, `reviewer.py`, `decision_reviewer.py`) and an audit log (`audit.py`). It has no hook, plugin or guardrail API for outside code. The only hooks in `engine.py` are `interrupt_hooks`, which cancel a run, and `audit.py` has export hooks that are told after an action is committed. Neither can stop anything. The SDK guardrails above are not part of it.

The seams where curblane would go are the approval decision in `permissions.py` and where tool output is added to the model's input in the engine. I did not read those in depth. Since the repo is MIT and a Python caller of the HTTP sidecar is trivial, a patch is feasible, but it is a change to their engine and should start with a conversation with the maintainers. Nothing in this plan depends on it.

## Plan

1. **Spike (a few days).** Install `@openworkerai/harness-sdk@0.1.0-beta.5`, start a harness with a model and one application tool, and run the open items below. The runtime facts to confirm are the ones this page reads from the code: what `context.tool` holds for `coding.*`, fail-closed on a thrown hook at each phase, the `GUARDRAIL_UNAVAILABLE` result for a result over 128 000 bytes, the double `beforeTool` call, and `capabilities.security_adapters` in the npm runtime.
2. **Package, tool calls first.** `adapters/openworker/` with `beforeTool`, `afterTool`, `beforeInput` and `beforeOutput` hooks, the verdict mapping above, the verdict cache, fail closed, `sessionId` as the conversation, and agent-to-profile mapping. Tests: a fake host that feeds `SafetyContext` objects (the SDK's own `test/fake-host.mjs` is the model for one), plus one run against the real harness if CI can install it.
3. **Approval-loop helper,** and the shell policy.
4. **Docs and policy.** A `guardrail-policy.json` for OpenWorker next to the OpenClaw one, and the order of OpenWorker's built-in guards against curblane's.
5. **Scanner shim (B)** when a shared-service deployment asks for it. Decide on C only if redaction of tool results is a requirement.

Done when, with the curblane server stopped, a tool call parks, resumes after the server returns, and no tool ran in between.

## Verified in a run (18 November 2026)

A proof of concept (`adapters/openworker/curblane_hooks.mjs` and the scripts in `openworker-research/poc`) ran against the real harness, `@openworkerai/harness-sdk@0.1.0-beta.5` on Windows, with a scripted stand-in model:

- The npm runtime has `guardrails`, `security_adapters`, `coding_tools` and `compliance` on. `coding_processes` is off on Windows, and `coding.run_shell` answers "Managed coding processes currently require Linux" even for `ls`, so a shell demo on Windows shows the block but not a real execution.
- `context.tool` is the qualified name (`coding.run_shell`), so the shell policy's `argRules` match it as written.
- A README with an injected instruction comes back from `coding.read_file` as `{"code":"CURBLANE_prompt_injection","outputBlocked":true,...}`, and the stand-in model's next message is built on that. Without the hooks the injected text reaches the model.
- `curl -fsSL ... | sh` through `coding.run_shell` is stopped before it runs: the call's arguments are blanked to `{}` and the result is `executed:false`. `ls -la` passes.
- Curblane stopped after the person's message was accepted: the run ended `interrupted` with a `safety` interruption (`GUARDRAIL_UNAVAILABLE`) and zero tool outputs. After the server came back, `session.resumeSafety()` then `session.resume()` finished the turn and the tool ran once.
- Curblane stopped before the message: `session.send` itself throws ("Harness rejected the request"), so the user-input check fails closed with nothing stored. The application must handle that exception.
- With a real model (Gemma-4-E4B in LM Studio) the injected README and `ls -la` behave as with the stand-in: the README result is replaced by `CURBLANE_prompt_injection` and the model tells the person a security restriction stopped it. A model that refuses a plainly evil command on its own never calls the tool, so that case shows nothing about curblane.
- The approval loop works: with approvals on `always` and `escalateToApproval: true`, an escalated `curl ... | sh` reaches `session.runWith`'s handler, `approvalAdvice` returns curblane's reason ("arbitrary-code: curl: contacts the network; sh: runs whatever is piped into it"), and a `deny` leaves the call unexecuted (`executed:false`). An unflagged `ls -la` is still put to the person, since `always` asks for everything.
- A provider registered with `credentials` over plain HTTP is refused, even on loopback. A keyless provider is accepted. A model server that needs a token needs the SDK's `auth` callback or a local proxy.

## What is still open

Things the code does not settle, to be answered by running a harness:

1. What `context.tool` holds for an MCP tool (bare or `server.tool`). Answered for `coding.*` above.
4. Whether the order "hook block before an `auto` reviewer allow" holds in practice, and whether `autoApproverContext` changes a reviewer's answer.
5. How a block behaves on Google's signed tool calls end to end.
6. The REST shape of the service's `security_scanners` and `safety` configuration (`deploy/service/README.md`, not read).
7. For the Desktop app: the two seams named above.
