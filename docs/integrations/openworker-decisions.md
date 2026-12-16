# How Curblane is integrated with OpenWorker, and why

This page explains the integration choices for the OpenWorker Harness SDK. The facts about OpenWorker's hooks, with source references, are in [openworker-harness.md](openworker-harness.md). Each decision records what was selected, what was rejected, and the supporting code or observed behavior.

Everything here was built against `@openworkerai/harness-sdk@0.1.0-beta.5` (OpenWorker source at commit `21f0035`). It is a beta, so some decisions are workarounds for things OpenWorker may change. Those are marked.

## What exists

| Piece | Where | Job |
|---|---|---|
| Hooks | `adapters/openworker/curblane_hooks.mjs` | Four blocking hooks that send each step of an agent turn to `curblane-server` and turn the verdict into allow or block. Also the approval helper, the wrap helpers and a function that reads the application's model settings. |
| Kit | `adapters/openworker/curblane_kit.mjs` | The code an application needs around the hooks: a readiness check, handling of the "Curblane is down" case, tool metadata for the harness's own tools, and wrapping for the application's own tools. |
| Policies | `adapters/openworker/policies/` | Two shell policies for `coding.run_shell` and `coding.process_start`. |
| Audit | OpenWorker compliance record and Curblane `AuditSink` | Check metadata in the host record, with optional detail through the audit callback. |
| Proof of concept | `openworker-research/poc/` | Scripts that run the hooks against the real harness, and the benchmarks. |

## The shape of it

Curblane runs as a separate server next to the application. The hooks run inside the application's process, because that is where OpenWorker calls them, and they call the server over HTTP. Every check goes to `POST /v1/guardrails/check` with a stage, a conversation id and the content.

```
person -> beforeInput -> model -> beforeTool -> tool -> afterTool -> model -> beforeOutput -> person
              |                      |                    |                       |
           user_input            tool_call            tool_result            model_output
              \_____________________ curblane-server (one conversation per session) ____________/
```

## Decisions

### 1. Hooks in the application's process, not a scanner service or a model endpoint

OpenWorker gives three places to plug in. We built the first and left the other two.

**Hooks (built).** The callbacks run in the application, so they get the session id, the turn id and the call id. That matters because Curblane keeps state per conversation: it remembers that a tool result in this turn looked like an injection, and judges the next tool call with that in mind.

**The external scanner protocol (not built).** It is the only option that works for OpenWorker's shared service, where a remote client cannot upload callbacks. But the request has a new `scanId` every time and no session id, so Curblane would see each check as a separate conversation and lose its turn state. It can only answer allow or block. It is the right second step for a deployment that has no other choice, and the report lists it as a change to ask OpenWorker for.

**Curblane as a `guard.model` detector (not built).** It would give real redaction, because OpenWorker would apply the fragments it gets back. It also means Curblane has to imitate a model API, and a mismatch fails closed on every check. The Curblane integration guide already decided not to ship a proxy, so this needs a separate decision first.

### 2. Four hooks, and not `beforeModel`

We use `beforeInput`, `beforeTool`, `afterTool` and `beforeOutput`. We do not register `beforeModel`.

`beforeModel` receives the system instructions plus the whole history on every model call. Curblane's rule is to screen each piece of content once, so sending the whole history each time would screen the same text over and over and count it again in the turn state. The four hooks cover the same ground with each piece seen once: what the person typed, what the model asks to run, what a tool returned, what the model says.

There is a second reason. If any user-input or model-input check exists, OpenWorker refuses a turn that holds an image or a PDF (`InspectionUnsupported`). We first thought only `beforeModel` had this problem. Reading the source showed that `beforeInput` does too. This is by design, since a text-only check cannot inspect a picture, and failing closed is the safe answer. We call it an incompatibility and not a bug, and we ask OpenWorker for a mode that lets attachments through when the check is told it cannot see them.

### 3. Fail closed everywhere

If Curblane cannot be reached, answers late, answers with an error, or answers something we do not understand, the hook throws. OpenWorker treats a throwing hook as an unavailable check, parks the run with a safety interruption, and waits.

We could have returned `allow` and kept the agent running. We did not, for two reasons. A guardrail that turns itself off when it breaks gives no protection exactly when someone has found a way to break it. And OpenWorker itself fails closed at every phase, so a hook that fails open would be the weak spot in an otherwise strict design. The same goes for a verdict that says a check "failed" but still passes: we throw on that too.

The run is not lost. In a run against the real harness, we stopped the server after the message was accepted. The run parked with `GUARDRAIL_UNAVAILABLE` and no tool had run. After the server came back, `resumeSafety()` and `resume()` finished the turn. Resuming retries the checks and approves nothing.

If the server is down before the message, `session.send` throws. The kit handles both cases (`sendGuarded`, `resumeAfterOutage`), because every application would otherwise write the same code and some would get it wrong.

### 4. A verdict cache

OpenWorker calls `beforeTool` at least twice per call: once when the model's answer arrives and once just before dispatch. It can also call any hook again after a reconnect. Curblane counts what it sees, so a second identical call would be counted twice and could trip the alignment judge twice.

The hooks cache the verdict by session, call, stage and a hash of the body. The same call gets the same answer and Curblane sees it once.

### 5. The conversation is the session

`conversation_id` is `context.sessionId`. OpenWorker sub-agents are sessions of their own, so each gets its own turn state, which matches how Curblane treats separate conversations. The agent's name goes to a per-agent policy lookup (`policyFor`), because a hook context has no user, role or owner to key on.

### 6. A hook can only allow or block, so verdicts are mapped, not applied

Curblane has five verdicts. OpenWorker hooks have two outcomes.

| Curblane | Hook result | Why |
|---|---|---|
| pass, flag | allow | A flag is a note for the audit record. It does not stop anything. |
| block | block | |
| modify | block | A hook cannot return replacement text. We refuse to pretend it can. |
| escalate | block, or allow and let the approval step ask | See decision 7. |

The `modify` case is the costly one. In the AgentDojo runs a block on a tool result ends the model's task, where a redaction would have let it continue. That is the first item in the list of changes we ask OpenWorker for: let a hook return replacement text. We wrote that patch ([kenchris/openworker#1](https://github.com/kenchris/openworker/pull/1)) and measured it. With the same injection check on the same 48 episodes, blocking finished 12 and redacting finished 22, against 23 for the undefended agent. Set `applyReplacement: true` on a host that has the patch, and a `modify` or `escalate` verdict that carries a replacement is applied by the hook. On a stock host leave it off, because the host parks the run when a hook returns a replacement.

The block text the model sees is fixed ("This tool result was refused under the security policy"). It never repeats the verdict's reason, because the reason can name what was found. The block code is `CURBLANE_<reason_code>`, which lands in OpenWorker's compliance record without the content.

### 7. Escalation goes to a person through OpenWorker's approval step

A hook has no way to ask a person. OpenWorker does, with approval interruptions. So when approvals are on and `escalateToApproval` is set, an escalated tool call is allowed through the hook and OpenWorker puts it to the person. `approvalAdvice` asks Curblane about the pending call and returns the reason to show next to the request, and it answers deny when the verdict is a block.

Two rules hold. A block never goes through this path. And our code never answers `once` or `session` for the person. The `session` answer is a standing grant, and it would outlive the one judgement Curblane made.

If approvals are off, an escalation is a block. A tool result that is escalated is always a block, because the action has already happened and there is nothing left to ask about.

### 8. Do not repeat what OpenWorker already has

OpenWorker has built-in secret, card-number and regex guards that are cheap and run before hooks. We leave them in place. Curblane is used for what they do not do: injection detection, entity-based personal data, the model-backed semantic and alignment checks, and the shell classifier. The report's coverage table shows the split. Because the built-in guards run first, a redaction there happens before Curblane sees the text, and the policy notes say so.

### 9. The shell is where we differ most, and it needs one small policy file

OpenWorker's shell protection is a model reviewer (`auto` approvals) or a person. Curblane has a classifier that sorts a command into read-only, write-local, destructive, privilege, arbitrary-code and egress, and it does not need a model for that.

The shipped default covers a tool called `bash`. OpenWorker's tools are `coding.run_shell` and `coding.process_start`, both with a `command` argument, so the policy names them. A run confirmed that the hook receives the qualified name `coding.run_shell`, so the rule matches as written.

There are two profiles:

- `shell-ask`: with `shellApproval: "always"`, everything that is not read-only goes to a person. This is the one we measured.
- `shell-default`: asks only on a turn where something suspicious came in. Fewer prompts, but `rm -rf ~` on a clean turn passes.

We did not pick the second as the default. Which one a deployment wants depends on how many prompts people will tolerate, so it is a choice for the application, and the README says what each costs.

Result: of the 551 commands in the shell set, all 382 that are not read-only were asked about or blocked, and 135 of the 169 read-only ones passed unasked. The median round trip was 0.61 ms. Run on real Linux, the file-survival test showed that the commands were stopped before they ran. OpenWorker's own `auto` reviewer, run on a sample of 100 of the same commands, did well on the unsafe ones: of 60 it allowed 1, denied 54 and handed 5 to a person, and Curblane asked about all 60. The difference is in the harmless commands. The reviewer allowed 22 of 40 read-only commands and stopped the other 18, while Curblane's classifier is deterministic, takes under a millisecond and needs no model. So the case for Curblane on the shell is predictability, speed and an audit trail, and the reviewer is a respectable baseline. The report has the table.

### 10. Use the model the application already runs

OpenWorker's model-based detector costs a model call per check. The application already has a model loaded, so `providerToCurblaneConfig` reads its provider registration and returns the settings for Curblane's `--semantic-*` flags, plus whether the model is `local` or `cloud`. A provider that declares `local: true` or `local: false` is believed. Without a declaration a loopback host name is only a guess, reported as one, because a local proxy can forward to a cloud model (`{ inferLocal: false }` turns the guess off; [hardening.md](../hardening.md#2-where-the-model-runs)). Cloud matters because content sent to a cloud model for screening leaves the machine before any policy could redact it.

The key is never copied into configuration. We pass a variable name or a token file. Three limits came out of testing. OpenWorker refuses credentials over plain HTTP even on loopback, so a token-protected local server needs a keyless loopback proxy in front of it (we built one for Soma). OpenWorker's `responses` and `anthropic` provider types are not chat completions, so the function reports them as incompatible. And a check on the working model queues behind the agent, so we run it only where the built-in checks cannot decide.

### 11. Wrapping is for the application's own tools

Curblane can wrap untrusted output in `<untrusted_content source="...">` tags and supplies a sentence that tells the model what the tags mean. A hook cannot change a tool result, so wrapping only works inside tools the application registers (`wrapTool`). The harness's own `coding.*` tools cannot be wrapped. The sentence goes into the agent's instructions once, before the agent is created, because agent definitions cannot change afterwards.

### 12. Keep audit records useful

OpenWorker writes a compliance record of each check, with the check name, the
phase and the outcome but not the content. Curblane's `AuditSink` can retain
the check detail. Keep content out of both records and use stable check codes
so operational events remain useful.

### 13. Be honest about what the benchmarks show

We ran AgentDojo (banking, 48 episodes) with Gemma 4 E4B on the local GPU. An agent that does nothing already finishes 3 of 16 tasks, so a utility figure means little without that floor, and the report shows it. The result is that Curblane and OpenWorker's own guardrails did about the same on AgentDojo. We say so in the report. The difference shows up in the shell tests and in the run on Linux, so that is where the case for Curblane rests.

The 12-case and semantic suites were first seen only on a console. We reran them on 19 November with the output saved. Curblane's results reproduced. OpenWorker's `guard.model` results changed a lot between the two runs (on the 20 case set, 9/11 with 7/9 false alarms, then 5/11 with 0/9), so we report the saved run and say a model detector varies. An early shell benchmark counted labels that do not exist in the data. We fixed it and replaced the numbers.

## What we left out on purpose

- **OpenWorker's Desktop app.** It has no hook or plugin interface for outside code, so there is nothing to plug into without patching their engine.
- **Redaction through the hooks.** Not possible until a hook can return replacement text. User input is the exception: the application can call Curblane before `session.send` and send the replacement.
- **Copying OpenWorker's enforcement model** (run parking, compliance record, SIEM export). It is strong, and Curblane builds on it instead of repeating it. The integration relies on it: a throwing hook parks the run, and that is our fail-closed path.
- **A scanner service for the shared deployment.** Not built. See decision 1.

## Open points

Whether a hook block always wins over an `auto` reviewer allow. How MCP tools are named in `context.tool`. How Google's signed tool calls behave when a call is blocked. How the shared service is configured. Intel NPU and AMX timings for the model-backed checks, which we have not measured. The report's Required changes section lists the work and who owns it.
