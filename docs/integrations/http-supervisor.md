# Behind an HTTP supervisor (OpenShell)

For a team that puts curblane in a PII service between an agent sandbox and the outside (a PII service behind the OpenShell supervisor is the example here). It is [Pattern C](gateway-adapter.md) with the parts that go wrong when the hook sees whole HTTP bodies and not an agent loop: what to call at each
hook, what to keep between calls, and where restoring real values is and is not allowed.

**Where these facts come from.** OpenShell's own documentation: the [supervisor middleware operations](https://docs.nvidia.com/openshell/extensibility/supervisor-middleware/operations) and the design
notes for the response phase in [issue 2691](https://github.com/NVIDIA/OpenShell/issues/2691), as read in October 2026. They change between releases, so check the version you run. The operations are:

| Operation | Phase | RPC | When |
|---|---|---|---|
| `HTTP_REQUEST` | `PRE_CREDENTIALS` | `EvaluateHttpRequest` | after the network policy admits a request, before provider credentials are added |
| `HTTP_RESPONSE` | `PRE_RETURN` | `HttpResponsePreReturn.Evaluate` | after the destination answers, before the sandbox receives it |
| `WEBSOCKET_MESSAGE` | `PRE_CREDENTIALS` | `EvaluateWebSocketSession` | on open, and for each text message the sandbox sends |

The curblane side is this repository.

- [The picture](#the-picture)
- [Which curblane call at which hook](#which-curblane-call-at-which-hook)
- [The rules](#the-rules)
- [What goes wrong, and the fix](#what-goes-wrong-and-the-fix)
- [One model call, end to end](#one-model-call-end-to-end)
- [Questions to settle in your design](#questions-to-settle-in-your-design)

## The picture

```
sandbox client ──► supervisor ──PRE_CREDENTIALS──► adapter ──► curblane (check, per segment) ──► adapter rewrites the body
                       │                                                                                   │
                       ◄───────────────────────────── protected body ──────────────────────────────────────┘
                       ├──► destination (an LLM, or an HTTP tool API)
                       ◄── response
                       ──PRE_RETURN──► adapter ──► curblane (check on the answer / tool calls) ──► adapter restores stand-ins for the client
```

Curblane takes text and returns a judgment and, where asked, a rewrite. It does not parse HTTP bodies, find JSON strings, hold a list between calls, or rewrite a body atomically. **That
is the adapter's job**, and most of the "right way" below is about doing it well.

**Code to start from** (stdlib Python, tested): [`adapters/curblane_gateway.py`](../../adapters/curblane_gateway.py) screens an OpenAI-style request and response and, given a `SubstitutionSession`, does the redact-and-restore part of the rules below: the model gets stand-ins, the session keeps the list, each tool call goes through the `restore` check with the destination as `origin`, and the answer is restored for the client. [`adapters/curblane_standin.py`](../../adapters/curblane_standin.py) restores stand-ins in a text, or in a stream cut into pieces (its twin for a browser or Node is [`adapters/js/standin_stream.mjs`](../../adapters/js/standin_stream.mjs)). They do not parse OpenShell's messages or hold state between a request and its response: that glue is yours (rules 13 and 15).

## Which curblane call at which hook

A body is not one piece of text. Split it into the segments of an agent loop and make one call per segment, with a `stage` that says which point it is. `stage` is recorded in the audit record
and gives the rail if you leave `checkpoint` out ([checkpoints.md](../checkpoints.md#which-call-at-which-point-of-the-loop)).

| The adapter sees | Segment | `stage` | `source`, `trust` |
|---|---|---|---|
| request to an LLM: the person's new message | that message | `user_input` | `user`, trusted unless you know otherwise |
| request to an LLM: tool results new since the last call | one segment per tool message | `tool_result` | `tool:<name>` or `mcp:<tool>`, **untrusted** |
| request to an LLM: history, memory, retrieved items re-entering | only what did not come from this loop | `model_input` | what each came from |
| response from an LLM: the text | the completion | `model_output` (the last one of the turn: `final_reply`) | |
| response from an LLM: requested tool calls | one call each, `args` parsed | `tool_call` | |
| request to a tool's own HTTP API | the arguments being sent | `tool_call`, with `origin` set to the destination host | |

Parsing a body into these is yours: OpenAI-style chat bodies are mapped in [gateway-adapter.md](gateway-adapter.md#mapping-chat-completions-onto-the-checkpoints); for other JSON, decide which keys hold
text and which hold the person's words, a tool's output, or a call.

## The rules

1. **Screen each new segment once, where it enters, and keep the screened copy.** A request to a model repeats the whole conversation every time. If the adapter screens the full body on every call,
   the history is changed twice, the cost grows with the length of the conversation, and an old tool result is judged again as if it were new. Track which messages were already screened (by position or hash, per `conversation_id`) and screen only the rest.
2. **A tool message is always untrusted.** It carries whatever the tool read. Do not give it `trust: trusted` because the call came from inside the sandbox.
3. **Do not screen the system prompt as input.** It is the operator's. If you want the untrusted-content note, add `system_note` from `/wrap` once ([http-sidecar.md](http-sidecar.md)).
4. **Pass a stable `conversation_id` on every call for a conversation.** It lets the turn's earlier findings (an injection flagged in a tool result) reach the check on the answer, and the character budget accumulate.
5. **Redact and restore with substitution, and keep the list in the adapter.** Set `checks.pii.substitute: true` ([substitution.md](../substitution.md)). Curblane stores nothing between calls: the adapter keeps
   the list of `{type, original, surrogate}` per conversation, sends it as `context.substitutions` with every call, and appends what comes back. That is what makes the same value get the same stand-in on every turn.
   If your design cannot keep a list (no mapping store), see [the questions below](#questions-to-settle-in-your-design): the choice is yours to make before building.
6. **Restore by destination, not everywhere.** For an LLM destination, the model sees stand-ins and the adapter puts the real values back in the response for the client (`PRE_RETURN`): the model never saw the real value. For
   a tool's own API the real value is often what the tool needs, and sending a stand-in breaks the call. Do not apply one rule to every destination, and **never restore a whole response body in one pass**: that puts the real value into every tool call the model made, whatever the `restore` rule for that tool says. Parse the response, restore the text the person reads, and run each tool call's arguments through the `restore` check. Use curblane's `restore` check, which decides per tool and per type whether a stand-in in a call's arguments
   becomes the real value (`allow`), needs a person (`ask`, the default) or is refused (`deny`), and pass `origin` (the destination host or MCP server) so a rule can name where a value may go.
7. **Say where the model runs.** Pass `context.model` as `local` or `cloud`. Anything else counts as cloud. A rule that allows a real value only for a local model is then met only when you say so, and you must not say it for an external LLM.
8. **Treat encoded content as a finding, not a rewrite.** Curblane looks one layer deep, up to 8 KiB per decoder, through Base64, hex, Morse and invisible tag characters. A finding is flagged by default (`encodedAction`); use `block` or `escalate` for calls that can send data out.
   Nothing is rewritten inside an encoded run, because that would break it. Encrypted or opaque payloads cannot be read: decide what the policy is for them, and say so.
9. **Be careful what "unsupported payload, allow" means.** Skipping a body you cannot parse (a file upload, a binary, an unknown JSON shape) lets it through unscreened. For an LLM destination, deny it or at least log it as a gap; for a destination that never receives personal data, skipping is fine.
   Failing closed on a parse error or an execution failure is right.
10. **A proxy cannot hold an approval.** `escalate` becomes `block` (or `flag`, if you configured it advisory). If a tool call needs a person to approve it, the loop that executes the call must do it
    ([gateway-adapter.md](gateway-adapter.md#what-an-interceptor-can-and-cannot-do)). Tell the model a tool call was refused and why; do not retry silently.
11. **Streaming** is rule 15 below: OpenShell does stream responses in pieces, so do not assume whole-body.
12. **Do not log `original`.** Verdicts carry the real value so the adapter can build its list. Treat the list and the verdicts as personal data.
13. **Tie the response to its request with `RequestContext.request_id`.** The request evaluation is not kept open while the destination answers; the response gets its own stream. Whatever the response needs (the `conversation_id`, the substitution list, which
    destination class it was) must be stored by the adapter under the request id at request time and read back at response time. Remove it when the exchange ends, so the list of real values does not outlive the call.
14. **Ask for an uncompressed response where you restore.** In OpenShell's first version, body inspection accepts only an absent or `identity` `Content-Encoding`; compressed responses, partial (`206`) responses and `Cache-Control: no-transform` responses can only be seen as headers, and asking
    for the body there is a failure. For a destination whose answers you restore, have the request-phase middleware ask for an identity encoding (a header change; check that your OpenShell version lets you change `Accept-Encoding`), and decide what to do with a response that arrives compressed anyway: for an LLM
    destination, block it rather than let stand-ins reach the client.
15. **A streamed answer arrives in pieces, each judged on its own.** A server-sent-events response comes as `STREAM_BYTES` pieces of at most 64 KiB, evaluated without the earlier pieces, and all middleware must finish a piece within 30 seconds. A stand-in can be cut across two pieces, so the adapter
    keeps its own state for the response (under the request id) and holds back just enough of the end of each piece to decide ([`adapters/js/standin_stream.mjs`](../../adapters/js/standin_stream.mjs) has the matching rules and a test that cuts a text every possible way; port it, do not rewrite the rules). A non-streamed
    answer is `WHOLE_BODY_BYTES`, in one piece.
16. **Block on the request, not the response.** A response-side block before delivery gives the sandbox a `403`, and after delivery began it aborts the stream, but **it does not undo the request's side effects**: the destination already got whatever was sent. Redact and refuse personal data and secrets in the request phase.
17. **Reason codes are strict.** A deny or a block carries an optional reason code of 1 to 64 bytes, starting with a lowercase letter, then lowercase letters, digits and underscores; an invalid one counts as a middleware failure. Curblane's `reason` is free text, and its `check_id` has hyphens (`prompt-injection`), so use the verdict's `reason_code` (`prompt_injection`: lower-case letters, digits and underscores, starting with a letter, at most 64 bytes), and put the free text in your own log, not in the code. The same goes for header changes: an invalid one discards the whole set and counts as a failure.
18. **A replaced request body must stay valid for the next policy.** OpenShell re-checks a replacement against its body-aware policy (GraphQL, JSON-RPC, MCP) before the next middleware or the destination sees it, and applies the same size limit (at most 4 MiB, the registration's `max_payload_bytes`). Substitute inside string values only, keep the structure, and check that stand-ins, which can be longer than what they replace, do not push the body over the limit. Match
    curblane's `--max-body-bytes` to it.
19. **Do not rely on OpenShell's logs for the audit.** Findings are logged as a count only, and metadata is not logged. Keep the decision record yourself (curblane's audit sink, or your own log), without the real values.
20. **Timeouts and capacity.** The evaluation time is the smaller of the registration's and the binding's timeout; keep curblane's `--alignment-timeout-ms` below it. When the shared evaluation capacity is full, HTTP requests get a `503` before the body is read. A failed middleware gives the sandbox `middleware_failed` (request) or a `502` (response);
    treat these as the fail-closed behaviour, and test them.
21. **WebSocket carries only text messages to the middleware.** Binary messages, control frames and the destination's messages are not sent to it, so they pass uninspected, and `fail_open` (documented for WebSocket) stops using the middleware for the rest of a connection after a failure. Do not enable it for personal data. Decide whether a destination that speaks WebSocket (a realtime model API) is in scope.
22. **Check the engine version.** Log `X-Curblane-Engine` and `schema_version` with each decision, so a skew between the adapter and the server shows.

## What goes wrong, and the fix

| What happens | Why | Fix |
|---|---|---|
| A tool API gets a stand-in instead of the real email and fails | one anonymise rule applied to every destination | restore by destination (rule 6) |
| Every turn changes old messages again, and answers drift | the full body is screened each call | screen only new segments (rule 1) |
| The same person gets a different stand-in each turn | no list passed, or a new `conversation_id` each call | one list and one id per conversation (rules 4 and 5) |
| The answer to the client still shows stand-ins | restore was skipped on the response, or the stream was split mid-token | restore at `PRE_RETURN` from the list, buffering a stream (rule 11) |
| An injected instruction in a tool result is never seen | the tool result is a request body field nobody parses | split the body into segments (table above) |
| A real value reaches an external model | `model` reported as `local`, or substitution off for that destination | say `cloud`; check the policy per destination (rule 7) |
| An attachment with personal data passes | unsupported payloads are allowed | deny or log for LLM destinations (rule 9) |
| Every tool call gets real values, ignoring the `restore` rules | the whole response body was restored in one pass | parse the response; `restore` per call (rule 6) |
| Stand-ins appear in the answer, sometimes | a stand-in was cut across two streamed pieces | hold back the tail of each piece (rule 15) |
| Restore silently does nothing for some answers | the response was compressed, so only headers were available | ask for an identity encoding; block otherwise (rule 14) |
| The adapter returns a reason and OpenShell reports a middleware failure | the reason code had a hyphen, a capital or was too long | map to lowercase, digits and underscores (rule 17) |
| Personal data was blocked on the way back, but had already left | the block was on the response | block on the request (rule 16) |
| PII hidden in Base64 in a tool argument is not caught | encoded content not looked at, or `pass` configured | leave `encodedAction` at `flag` or stricter (rule 8) |
| Everything stalls on a tool call that needs approval | the proxy cannot hold one | the loop approves; the proxy refuses (rule 10) |

## One model call, end to end

The request body carries a new tool result containing an email and a date of birth. The adapter makes this call (the first of the conversation, so the list is empty):

```json
POST /v1/guardrails/check
{ "stage": "tool_result",
  "conversation_id": "c-7f3a",
  "context": { "segment_text": "Employee alex.morgan@example.com, born 14 March 1987.",
               "source": "tool:hr.getEmployee", "trust": "untrusted",
               "model": "cloud", "substitutions": [] } }
```

The verdict is `modify` with a `replacement` (the text with stand-ins) and `substitutions` (the entries used). The adapter writes `replacement` into that field of the body, appends the entries to its list for `c-7f3a`, and forwards the
body. When the response comes back, the adapter checks the completion (`stage: model_output`, same list), then puts the real values back in the text it returns to the client, using its list. If the model asked to call a tool with a stand-in in
its arguments, that call is a `tool_call` check, and the `restore` rule for that tool and type decides what runs.

## Questions to settle in your design

- **Is "no mapping store" a hard requirement?** Curblane's substitution needs the adapter to hold the list for a conversation (in memory, or encrypted and stored where you choose). A design that must keep nothing
  needs a keyed, reversible mode, which curblane does not have today; settle this early, because it changes what the adapter looks like.
- **How are tokens scoped: per user, per session, or one shared domain?** Substitution lists are per conversation. Sharing one across users would let one user's value be restored in another's answer.
- **Where does the list live between a request and its response, and for how long?** (Rule 13.)
- **Which layer redacts?** If the agent runs in an OpenShell sandbox and also has its own plugin layer (for example an OpenClaw plugin, [openclaw-plugin.md](openclaw-plugin.md)), do substitution in one of them. Two layers that both substitute will substitute each other's stand-ins and restore the wrong thing. The egress layer sees every byte that leaves; the agent's layer sees the meaning of a tool call and can ask a person. Use both, with one owning the list.
- **Which destinations get which rule?** Write the table (LLM, each tool API, anything else) before you write the adapter.
- **What is the policy for payloads that cannot be read?** (Rule 9: unsupported, encrypted, binary.)
- **Which models run locally, and who says so?** The `model` field is the host's word; curblane cannot see where a model runs.
- **What does a person see when something is refused?** Curblane gives a reason and a safe stub; the wording is yours.

For an OpenClaw plugin see [openclaw-plugin.md](openclaw-plugin.md); for agents that run everything through a shell tool the risk is the command, not the body, and it is covered in [action-layer-enforcement.md](../action-layer-enforcement.md).
