# Checkpoints: rails, sources and the points of an agent loop

Curblane is called at three **rails**: `inbound`, `tool_call` and `outbound`. A host loop has more than three points where it could call, and other
frameworks name them differently. This page says what a rail is, what a point in the loop is, and which call to make at each point.

- [Two separate things](#two-separate-things)
- [The three rails](#the-three-rails)
- [Where the content came from: `source` and `trust`](#where-the-content-came-from-source-and-trust)
- [Which call at which point of the loop](#which-call-at-which-point-of-the-loop)
- [Other frameworks' names](#other-frameworks-names)
- [Things that are easy to get wrong](#things-that-are-easy-to-get-wrong)

## Two separate things

A name such as `user-input` or `before-tool-call` mixes two questions:

1. **What judgment is wanted?** Is this text about to be read by the model, is this a request to act, or is this about to be shown to a person?
   That decides which checks run. It is the **rail**.
2. **Where did the content come from?** The person, a web page, a tool, a sub-agent, the model itself? That decides how far to trust it, and which
   checks matter most. It is `source` and `trust`.

Two points in the loop with the same answer to (1) and different answers to (2) use the same rail with a different `source`. Keeping them apart is why the
rails stay three while the loop has many points.

## The three rails

| Rail | The question | Content | Typical checks |
|---|---|---|---|
| `inbound` | May this text enter the model's context, and in what form? | a segment: what the person typed, a tool's result, a retrieved page, history re-entering the prompt | `prompt-injection`, `pii`, `context-budget`, `semantic`, `topic-control` |
| `tool_call` | May the model's request to act run, with these arguments? | a tool name and its arguments, with what is known about the tool | `tool-gate`, `exfil`, `destructive`, `restore`, `alignment`, `command-review` |
| `outbound` | May this text be shown or sent on, and in what form? | the model's answer | `pii`, `grounding`, `output-injection` |

The checks and their options: [checks-reference.md](checks-reference.md). A check is bound to rails with `"at": [...]`.

## Where the content came from: `source` and `trust`

`source` names where a segment came from: `user`, `web`, `tool:<name>`, `mcp:<tool>`, `subagent:<id>`. `trust` is `trusted` or `untrusted`, and absent
means untrusted. `origin` names the server, host or page behind it. Field reference: [api-reference.md](api-reference.md#checkcontext).

## Which call at which point of the loop

A call may also say which point of the loop it is made at, with `stage`. It is recorded in the audit record and nothing else: **the rail decides which
checks run**. Give `stage` alone and the rail follows from it; give both and they must agree, or the call is refused (HTTP 400).

| Point in the loop | `stage` | Rail | `source` | Notes |
|---|---|---|---|---|
| The person submits a message | `user_input` | `inbound` | `user` (the default for this stage) | PII handling here is off by default (redacting what someone typed can change what they meant); on in substitution mode |
| The prompt is assembled: history, memory, retrieved items re-entering | `model_input` | `inbound` | what each came from | screen only what did not come from this loop, and store the screened copy ([host guide, surface B](host-integration-guide.md#the-surfaces-of-an-agent-host)) |
| The model asks to run a tool | `tool_call` | `tool_call` | | arguments, plus the tool's provenance, transport and containment |
| **A tool returns** (a file's content, a page, an MCP result) | `tool_result` | `inbound` | `tool:<name>` or `mcp:<tool>` | where injected instructions and unredacted data enter. Do not skip this point |
| The model has produced text | `model_output` | `outbound` | | text that may be shown, before it is |
| The final answer | `final_reply` | `outbound` | | the answer, before the person sees it |

On the wire: `{"stage": "tool_result", "context": {...}}`, with or without `checkpoint`. In C++, `CheckContext::stage` and `CheckpointOfStage()`.

## Other frameworks' names

For orientation; these are the other frameworks' names, taken from their documentation, not Curblane's.

| Point | Claude Code hooks | LangChain agent middleware | NeMo Guardrails |
|---|---|---|---|
| Person's message | `UserPromptSubmit` | `before_agent` | input rail |
| Before a model call | | `before_model` | |
| Before a tool runs | `PreToolUse` | `wrap_tool_call` | execution rail |
| After a tool returns | `PostToolUse` | `wrap_tool_call` | execution rail, retrieval rail |
| After a model call | | `after_model` | output rail |
| Final answer | `Stop` | `after_agent` | output rail |

Rows where a framework has no entry mean its documentation names no hook for that point, not that it cannot be done.

## Things that are easy to get wrong

- **Skipping the tool result.** A loop that calls `inbound` for the person's message and `tool_call` for requests, and nothing in between, never screens the
  content that carries most injections.
- **Screening twice.** Text screened on its way in and again as part of the assembled prompt may be changed twice. Screen each segment once, where it enters,
  and keep the screened copy.
- **Expecting a stage to change the checks.** It does not. Two stages on the same rail run the same checks; what differs is `source` and `trust`. A host with
  a point none of the six names fits picks the rail by the question it is asking.
