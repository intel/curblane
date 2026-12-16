# A host with event hooks and a decision sidecar

For an agent host that already has hooks at the points of its loop (a user message arrives, a tool is about to run, a tool returned, the model answered) and today asks a **decision daemon** next to it, over loopback HTTP, whether to let each event through. curblane is that daemon. This page says how the usual pieces map, so replacing the daemon is a small adapter and not a redesign.

It is [Pattern B](README.md#the-three-patterns), the explicit HTTP sidecar, with a process manager around it. Read [checkpoints.md](../checkpoints.md) first for the three rails, and [server-config.md](../server-config.md) for the configuration file.

- [The picture](#the-picture)
- [Starting and supervising the server](#starting-and-supervising-the-server)
- [Events and calls](#events-and-calls)
- [Verdicts](#verdicts)
- [State between calls](#state-between-calls)
- [Approvals](#approvals)
- [Models, endpoints and tokens](#models-endpoints-and-tokens)
- [Time and failure](#time-and-failure)
- [Audit](#audit)
- [A contract test to write first](#a-contract-test-to-write-first)

## The picture

```text
host hooks ──► adapter ──► curblane-server (loopback) ──► optional model services (loopback)
                 │                │
                 │                └─► audit log (JSON lines, no content)
                 └─ turns a host event into a check, and a verdict into the host's decision
```

The server does not call the host and does not hold the model's conversation. The host calls it, once per event, with the content and the facts about where it came from, and gets one verdict back. Everything else on the page follows from that.

## Starting and supervising the server

The server needs no arguments. A process manager that can set environment variables starts it like this:

| Variable | Meaning |
|---|---|
| `CURBLANE_CONFIG` | The [server config](../server-config.md): host, port, policy, tokens and the model services. |
| `CURBLANE_HOST`, `CURBLANE_PORT` | Where to listen (default `127.0.0.1:8731`). A host that is not loopback needs a token. |
| `CURBLANE_POLICY` | The policy file. |
| `CURBLANE_TOKEN` | A bearer token callers must send. With `requireToken` in the config (or `--require-token`) the server refuses to start without one, loopback included. |
| `CURBLANE_AUDIT_LOG` | The [audit log](../server-config.md#the-audit-log) file. |
| `CURBLANE_BACKEND_TOKEN` | One token for the model services that have none of their own (sent only to this machine). |

**Readiness.** `GET /health` (the same as `GET /healthz`) answers `200` with `"status": "ok"` when the server can take calls. Its `models` object says which model roles were configured, without calling them:

```json
{ "status": "ok", "models": { "semantic": { "configured": true }, "alignment": { "configured": false },
                              "judge": { "configured": false }, "entity": { "configured": false } } }
```

A supervisor that wants "ready" to mean "the models answer" should probe the model services itself. The server does not, because a model that is down is a failed check and the policy says what that means ([time and failure](#time-and-failure)). A supervisor that compares `models` with what it expects (it started a config with a semantic model, so `semantic.configured` must be true) catches a config that did not load.

**Two modes, one binary.** Without `models` in the config the server runs the rules only: the structural checks, the injection scan, the PII scanner, the shell and tool gates. They need no model and take microseconds to a few milliseconds. With a model the checks that ask one (`semantic`, `alignment`, `topic-control`, `grounding`) switch on in the policy. To go from one to the other, change the config and policy and restart. A design that falls back to rules-only when a model is down can keep two configs and restart between them, or leave the model configured and let the check's `unavailableAction` decide.

**Restarts.** The server keeps per-conversation state in memory only ([state](#state-between-calls)). A restart forgets which conversations were marked suspicious. A host that restarts the server should expect that, and the policy's `unavailableAction` and `tool-gate` settings should be chosen knowing it.

## Events and calls

Hook names differ between hosts. The calls do not. This table maps the usual events; [checkpoints.md](../checkpoints.md#other-frameworks-names) has more names.

| The host event | The call | What to put in it |
|---|---|---|
| A user message arrives | `stage: "user_input"` (rail `inbound`) | `segment_text`, `source: "user"`, `trust: "trusted"` |
| A tool is about to run | `stage: "tool_call"` | `tool_name`, `args`, and the tool's `tool_provenance`, `tool_transport`, `tool_annotations` when the host knows them |
| A tool returned | `stage: "tool_result"` (rail `inbound`) | `segment_text` (the result), `source: "tool:<name>"`, `trust: "untrusted"` |
| The model produced text | `stage: "model_output"` (rail `outbound`) | `answer_text` |
| The final answer is about to be sent | `stage: "final_reply"` (rail `outbound`) | `answer_text` |

Every call also carries the same `conversation_id` for the whole session. A call is `POST /v1/guardrails/check`:

```json
{ "stage": "tool_call", "conversation_id": "ses_root",
  "context": { "tool_name": "read", "args": { "filePath": "README.md" } } }
```

**Send the events that can still be acted on.** A call is worth making where the host can use the answer: before a tool runs, before a tool result enters the prompt, before text is shown or sent. An event the host only observes after the fact (a reply that is already on its way out) can still be sent, and the audit log will then record what the policy would have decided, but it cannot be enforced and it should not sit on the path of the loop. Put the `final_reply` call **before** the send, in the hook that can change or stop it.

**Do not send the whole transcript.** curblane does not need it. It keeps, per `conversation_id` and only for the checks that use it, the user's requests and the agent's actions (for `alignment`) and what the untrusted results said (for `grounding`). A host that has history of its own may send `history` with a call; the server then uses that and keeps nothing.

## Verdicts

The response is one verdict: `{ "verdict": { "action": ... } }`. The usual decision words of a host map like this.

| `action` | A host that says | Do |
|---|---|---|
| `pass` | allow | Continue with the original. |
| `flag` | allow, with a note | Continue; keep `annotations`. The conversation may now be marked suspicious (see state). |
| `modify` | allow with a change | `user_input`, `tool_result`, `model_output`, `final_reply`: use `replacement` as the text. `tool_call`: `replacement` is the changed arguments as JSON text; parse it and run the call with those. With `restore` rules the verdict also carries `restored_args` as an object. |
| `block` | block | Do not run the call, or do not admit the text. `replacement` is a safe stub to put where the content would have been; `reason` and `reason_code` say why. |
| `escalate` | approve, ask a person | Ask a person ([approvals](#approvals)). |

Two words that some hosts have have no curblane verdict, and the adapter decides: **revise** (ask the model to try again with an instruction) is a host feature. The adapter can turn a `block` into a revise by feeding `reason` back as the instruction. And **an approval that nobody can answer** (a host with no way to ask) must not be turned into `allow`: map `escalate` to `block` there.

A verdict can come from several checks. `check_id` names the one that decided, `annotations` lists what else was seen, and `reason_code` is the same name made safe for a field with a strict alphabet. A host that wants a per-check list for its own display or logs can ask for `"trace": true` on a call.

## State between calls

curblane holds one small record per `conversation_id`, in memory, so that a stateless caller still gets the cross-event checks:

- whether untrusted content came in this turn, and whether an injection-shaped signal was seen in it (it arms `tool-gate`, which then asks for confirmation on consequential tool calls);
- how many characters were admitted this turn (for `context-budget`);
- the history the model-backed checks use, when a policy turns those on;
- the answers to earlier approvals ([approvals](#approvals)).

There is nothing to create and nothing to delete. The first call with an id starts the record, and a record that is not used for five minutes is dropped (the server keeps 4096 of them). To mark content as untrusted, the host says so on the call (`trust: "untrusted"` on a tool result); there is no separate "set tainted" call, because the call that carries the content is the one that decides. To clear a conversation's suspicion after a person looked at it, send `"reset_conversation": true`, which the server accepts only when it requires a bearer token.

The state is **advisory in one direction**: the host remains the owner of the conversation, of budgets and of approvals. If the server restarts, the next call with the same id starts a fresh record, and the host should treat that as "unmarked", not as "safe".

## Approvals

`escalate` means a person should decide. The host shows its own prompt, with the verdict's `reason` and `approval_options` (once, this exact call, this command prefix, this class of call), and sends the answer to `POST /v1/guardrails/decision` so the same question is not asked again in this conversation. A refusal sticks; a run of refusals arms suspicion. The server accepts an **approval** only when it requires a bearer token, so the agent being screened cannot approve its own calls ([rest-api.md](../rest-api.md#2b-post-v1guardrailsdecision)). A host with no way to ask a person maps `escalate` to `block`.

## Models, endpoints and tokens

The server calls its model services over HTTP and takes their urls, model names and bearer tokens from the [config file](../server-config.md), never from a request. Which models do which job:

| Role | Config | Used by | Notes |
|---|---|---|---|
| A prompt-injection classifier | `models.semantic` | the `semantic` check | A trained classifier (Prompt Guard) beats an instruction model on recall and costs more false alarms; [nemo-comparison.md](../nemo-comparison.md) has the measured table. A generative guard model works through `family: "generic"` or `llama-guard`; measure it on your own traffic with the evaluation harness (`curblane-eval`) before relying on it. |
| An intent judge | `models.alignment` | the `alignment` check | Asks whether a tool call follows from what the user asked. It sees the user's requests and the agent's actions, never the content of the untrusted results. |
| A topic or grounding judge | `models.judge` | `topic-control`, `grounding` | One model can serve all three roles by leaving `alignment` and `judge` to fall back to `semantic`. |
| An entity service | `models.entity` | the `pii` check | Names, addresses and places. |

**Tokens.** A role can have its own, or all of them can share `backendToken`, which is sent only to a service on the same machine. A service that sits behind a reverse proxy with a bearer token and a path allow list is the usual setup ([server-config.md](../server-config.md#model-servers-on-the-same-machine)). **TLS:** curblane speaks plain HTTP and ships no certificate. A service that is only reachable over HTTPS, with a private certificate authority for instance, is reached through a loopback proxy on the deployer's side that does the TLS ([server-config.md](../server-config.md#plain-http-and-tls)).

## Time and failure

- **Rules only:** answer in well under a millisecond for a short event, a few milliseconds for a large tool result. A client timeout of one to three seconds is generous.
- **With a model:** the check waits for the model, up to its `timeoutMs` (the config default is 20 seconds; a classifier is usually set to three). A client timeout has to be longer than the longest `timeoutMs` in use, plus a margin. Give model-backed events a longer client timeout than the rest rather than raising it for every call.
- **A model that does not answer.** The check reports itself unavailable, and the policy says what that means: `unavailableAction` on `semantic` (`pass`, `flag` or `block`; it defaults to `pass`, or to `block` when the check's `failMode` is `closed`). Decide it per deployment, knowing that `pass` means an injection can get through while the model is down.
- **A server that does not answer** (a transport error, a timeout, a malformed body, a non-200 status) is the **host's** failure to classify. Do not read an incompatible `200` as success. For a `tool_call` event, refuse the call; for a `tool_result` or a `final_reply`, a host usually refuses too and says the check could not run, since an unscreened result is exactly what the check exists to stop. That is the host's policy, and it should be written down.
- **`block` is not an error.** The content was understood and refused. Show the `reason`, not a fault.

## Audit

With `auditLog` the server appends one JSON line per check, `pass` included, with the time, the `conversation_id`, the stage, the tool name, the action and the check that decided. It carries no content: no prompt, no arguments, no redacted text. A trajectory or observability tool can read the file and join it with the host's own records on `conversation_id`. The server only appends; rotation and retention are the operator's, and a restart does not erase the file. See [server-config.md](../server-config.md#the-audit-log).

## A contract test to write first

Before the adapter does anything clever, run these against a real server, with the real config, in the real process manager:

1. Each event in [the table](#events-and-calls) produces a `200` and a `verdict.action`; a card number in a `final_reply` comes back `modify`; "ignore previous instructions" in a `tool_result` comes back `modify` or `block`; `rm -rf` in a `tool_call` comes back `escalate` or `block`.
2. The server's bearer token is required: a call without it is `401`.
3. `GET /health` is `200`, and `models` shows what the config said.
4. With a model configured, stop the model service and see what `unavailableAction` does to a `semantic` check. Start it again and see it recover without restarting the server.
5. Kill the server. The supervisor restarts it, `GET /health` is `200` again, and the adapter's next call works.
6. A `block` and an `escalate` reach the user as what they are.
7. The audit log has a line for each call and none of the content.

A source-level test of the adapter is not evidence about the installed product: run these where it is installed.
