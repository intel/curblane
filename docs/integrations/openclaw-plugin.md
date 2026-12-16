# An OpenClaw plugin that calls curblane

For a team writing OpenClaw plugins that screen what the agent reads, what it asks to run, and what it says. OpenClaw has a plugin hook system with decision hooks (a handler can block,
rewrite or ask a person) and observation hooks (a handler only sees). A plugin calls curblane from the decision hooks. This page says which hook for which curblane call, where the hooks are
too weak for the job, and what to check before relying on one. A runnable reference plugin with tests is in [`adapters/openclaw/`](../../adapters/openclaw/).

**Where these facts come from.** OpenClaw's own documentation: [hooks](https://docs.openclaw.ai/plugins/hooks), the [`before_tool_call` contract](https://docs.openclaw.ai/plugins/hooks/tool-policy), the
[hook reference](https://docs.openclaw.ai/plugins/hooks/reference) and [building plugins](https://docs.openclaw.ai/plugins/building-plugins), as read in October 2026. They change between OpenClaw releases, so re-check the
version you run. Where the documentation does not say, this page says so, and the item is in [the checklist at the end](#what-to-check-before-you-rely-on-it). The curblane side is this repository.

- [Which hook for which curblane call](#which-hook-for-which-curblane-call)
- [`before_tool_call`, the strong point](#before_tool_call-the-strong-point)
- [The tool result is the weak point](#the-tool-result-is-the-weak-point)
- [Things to get right](#things-to-get-right)
- [The shell tool](#the-shell-tool)
- [Packaging](#packaging)
- [What to check before you rely on it](#what-to-check-before-you-rely-on-it)

## Which hook for which curblane call

Curblane is called at points of the loop, named by `stage` ([checkpoints.md](../checkpoints.md#which-call-at-which-point-of-the-loop)). OpenClaw's hooks are named differently, and not every point has
a hook that can change the content:

| Point in the loop | `stage` | OpenClaw hook | Can it change or stop it? | Note |
|---|---|---|---|---|
| The person's message arrives | `user_input` | `before_channel_ingress`, `before_agent_run` | yes: the first can replace the raw event before it is stored; the second can only pass the original prompt or block the whole run, and cannot apply a Curblane `modify`/redaction | both need the conversation-access grant; `message_received` is not a decision hook as documented |
| The prompt is assembled | `model_input` | `before_prompt_build`, `agent_turn_prepare` | adds context or narrows tools; whether it can rewrite text already in the prompt is not documented | `llm_input` sees the prompt but is observation only |
| The model asks to run a tool | `tool_call` | `before_tool_call` | **yes: block, rewrite parameters, or ask a person to approve** | the best-supported point, below |
| **A tool returns** | `tool_result` | `tool_result_persist`, `before_message_write` | **only as the result is written to the transcript**; `after_tool_call` is observation only | see "The tool result is the weak point" |
| The model's text, outgoing | `model_output`, `final_reply` | `message_sending`, `reply_payload_sending`, `before_agent_reply` | yes: rewrite or cancel the text; the second rewrites the whole payload including media | |

For `before_agent_run`, an advisory `flag` passes the original prompt unchanged;
its Curblane replacement is not applied. Other non-pass verdicts, including
`modify`, block the whole run rather than submitting a redacted prompt.

For `before_agent_run`, only a host-confirmed owner remains `source: "user"`;
non-owner or unavailable sender identity is sent as `source: "channel"` so
Curblane's default user-input exemption does not skip content checks. This is a
coarse owner/guest split, not group-membership authorization. Refine it when
verified group membership and channel roles are available.
By default, Curblane still skips content checks for `source: "user"`; when the
server policy enables `screenUserInput`, trusted owner prompts are also checked
for prompt injection.
The gate only screens user-triggered runs; runs with a known non-user
`ctx.trigger` (for example, cron or heartbeat) are left to their own policy.
It also skips runs whose `ctx.inputProvenance.kind` is `inter_session` or
`internal_system`. Missing provenance is not proof of an internal run, so it
continues through the gate using the conservative sender classification above.

## `before_tool_call`, the strong point

The documented contract (check the field names against the SDK types of your version):

- **Event:** `toolName`, `params`, and optionally `toolKind` (host-authoritative, for tools that share a name), `toolInputKind`, `derivedPaths` (best-effort target paths, may be incomplete), `runId`, `toolCallId`.
- **Context:** `agentId`, `sessionKey`, `sessionId`, `runId`, `abortSignal`, and `requester` with `channel`, `accountId`, `senderId`, `senderIsOwner`, `roleIds`. A missing `requester` field is *unproven, not false*: deny if your policy needs it. `trigger` (`"user"`, `"cron"`, `"memory"`) is metadata only.
- **Result:** `params` (rewrite the parameters), `block` and `blockReason`, and `requireApproval` with `title`, `description`, `severity` (`info`, `warning`, `critical`), `timeoutMs`, `allowedDecisions` (`allow-once`, `allow-always`, `deny`) and `onResolution`.
- **No conversation-access grant is needed** for this hook, so it works for any installed plugin.
- **Precedence:** `block: true` is terminal; `block: false` is no decision; the first `requireApproval` wins, and **the host then freezes the parameters the person approved**, so a later handler can block but cannot change what was approved.
  `api.registerTrustedToolPolicy(...)` policies run before ordinary hooks, and an installed plugin that uses one must declare its id in `contracts.trustedToolPolicies`.
- **Rewrites do not stack.** Each handler gets an isolated copy of the *original* event, and the last returned `params` wins. Two plugins that each rewrite parameters will not see each other's change. One plugin, not several, should own parameter rewriting.
- **Matcher and priority:** `api.on("before_tool_call", handler, { matcher: ["exec"], priority: 50 })`; a higher priority runs first.

How curblane's verdicts map onto it:

| Curblane `tool_call` verdict | Return from the hook |
|---|---|
| `pass` | nothing |
| `modify` | `{ params: <the call's arguments with the replacement applied> }` (and, for `restore`, `restored_args`) |
| `flag` | nothing, and record the annotations; or `requireApproval` with `severity: "warning"` if your policy treats a flag as a question |
| `escalate` | `requireApproval` with the verdict's `reason` as the description, `allowedDecisions` of `["allow-once", "deny"]` (see below on `allow-always`) |
| `block` | `{ block: true, blockReason: <reason> }` |

## The tool result is the weak point

Most injected instructions arrive in tool results (a page, a file, an MCP result), and that is where the documented hooks are weakest. `after_tool_call` is observation only (its event carries `result`, `error` and `durationMs`, and its return value is ignored).
The persistence hooks (`tool_result_persist`, `before_message_write`) act as the result is written to the transcript, and **must return synchronously**, so an async result is ignored. **Whether a rewrite there is what the model sees on the next step is not stated in OpenClaw's
documentation**, and a third-party plugin's README says it changes the stored record but not the live turn. So:

- Find out by test, for your version: have a tool return a string with a planted marker, rewrite it in the hook, and look at what the model is given on the next call. The reference plugin has this as an explicit check.
- Calling curblane from a synchronous hook means a blocking call (a synchronous HTTP request, or curblane in the plugin's own process). A slow check there stalls the whole run.
- If a rewrite does not reach the model, screen at the source instead: a tool you control (an MCP server, a wrapper) calls curblane before it returns, or the plugin narrows the tools in `before_prompt_build`. Say plainly in your own documentation that tool results are not
  screened at that point. Do not report tool results as covered on the strength of an observation hook.
- The reference adapter's `screenToolResults` check is text-only. Image-only
  results have no text to submit and are left unchanged. For mixed text/media
  results, `pass` and `flag` leave the original content, including media,
  unchanged. If a `modify`, `block` or `escalate` verdict supplies replacement
  text, the adapter replaces the whole content with that text and drops the
  original media. On check failure, the default `toolResultOnError: "block"`
  withholds the result, while `"pass"` leaves it unchanged. This is not
  multimodal screening.
- **OpenClaw already does some of this for web content.** It wraps web fetch and search results as untrusted with randomized boundary markers, applies regex injection patterns, folds homoglyphs and strips invisible characters
  ([NVIDIA's summary](https://docs.nvidia.com/nemoclaw/latest/user-guide/openclaw/security/openclaw-controls)). Do not wrap those results a second time with curblane's `/wrap`; use curblane for what OpenClaw does not do: personal data, the `semantic` and `alignment` checks, and tool-call gating.

## Things to get right

1. **Use the host's approval for `escalate`, not a block.** `before_tool_call` can pause the run and ask a person, with a timeout; unknown, malformed, mismatched, missing and timed-out decisions all block. This is the one place a hold-and-resume approval exists, so use it
   ([gateway-adapter.md](gateway-adapter.md#what-an-interceptor-can-and-cannot-do) explains why a proxy cannot). The host freezes the approved parameters, which covers most of what an approval must be bound to.
   **Avoid `allow-always`** for calls curblane escalated: it is a standing permission for a kind of call, and what curblane judged was one call. Leave it out of `allowedDecisions` unless the policy says a person may grant it.
2. **`before_tool_call` times out after 15 seconds by default, and a throw or a timeout blocks the call.** A plain curblane check takes milliseconds, but a call that goes through the alignment judge is a model call and can take longer
   (the examples in this repository use 60 s). Raise the hook's budget (`hooks.timeouts.before_tool_call`, or `hooks.timeoutMs`), and keep curblane's `--alignment-timeout-ms` below it, or every slow judgement ends as a blocked call.
   A timeout does not cancel a handler, so pass `ctx.abortSignal` into the request to curblane.
3. **Know which hooks fail open.** `before_tool_call` fails closed. `message_sending` and `before_prompt_build` log and skip a failed handler, so the content goes through unscreened; `llm_input`, `llm_output` and `after_tool_call` log and continue. Decide what a curblane outage should do at each hook,
   and for the fail-open ones handle the failure yourself (cancel the send, or flag it) so a stopped server is not a bypass.
4. **Observation hooks cannot enforce.** `llm_input`, `llm_output` and `after_tool_call` can send what they see to curblane for an audit record or an alert, but cannot stop or change anything. Do not count them as a checkpoint in a policy that says content was screened.
5. **Permissions.** Reading conversation content in a non-bundled plugin needs `plugins.entries.<id>.hooks.allowConversationAccess: true`, and prompt changes need prompt injection allowed. A plugin missing a grant is not given that hook, so test with the grants as a user will have them.
6. **Screen each new segment once**, where it enters, and keep the screened copy ([checkpoints.md](../checkpoints.md#things-that-are-easy-to-get-wrong)).
7. **One `conversation_id` per session**, from `ctx.sessionKey`, so curblane's turn state works (an injection flagged in a tool result reaches the check on the answer). A sub-agent run is its own `source` (`subagent:<id>`), not a new conversation.
8. **Use the identity the host proved.** `requester.senderIsOwner` and `roleIds` are host-derived. Map them to a curblane policy profile in your plugin's config (an owner may be allowed what a guest is not), and remember a missing field means unproven.
9. **Redact and restore** ([substitution.md](../substitution.md)): the plugin keeps the per-conversation list and passes it on each call. Putting stand-ins in what the model sees needs a hook that can change the prompt content, and the tool result in particular (above); restoring stand-ins in what the person reads fits `message_sending`
   (use [`adapters/js/standin_stream.mjs`](../../adapters/js/standin_stream.mjs) for a streamed answer). Restoring real values into tool-call arguments is the `restore` check's job, on `before_tool_call`, per tool and per type.
10. **Do not log `original`.** Verdicts carry real values so a plugin can build its list.

### Approval outcome reporting

The reference adapter reports `onResolution` to `POST /v1/guardrails/decision`.
Curblane accepts an `approved` decision only when the server requires a bearer
token (normally `--token-file`); otherwise it returns `403 approval_needs_token`.
The adapter logs that reporting failure but does not change the completed
OpenClaw decision.

OpenClaw's `onResolution` callback supplies a decision string, not Curblane's
full `approval_options` entry. The adapter sends `decision` separately and uses
the endpoint's legacy scope shorthand: `option: { scope: "once" }` for
`allow-once`, or `option: { scope: "exact" }` for `allow-always`. It cannot
forward broader option data such as prefix/class rules or policy fragments.

## The shell tool

An agent that does everything through `exec` and similar tools gives the screening of content little to work with: the risk is the command. Match `before_tool_call` on the tool id and send the call to curblane as a `tool_call` with `tool_kind: "execute"`.
Curblane has a shell classifier for this: an `argRules` entry with the tool name and the argument that holds the command, and no tables, makes `destructive` read the command as a shell would and sort it into a class (`read-only`, `write-local`, `egress`, `destructive`, `privilege`, `arbitrary-code`), with a reason that names the class and the parts that set it
([checks-reference.md](../checks-reference.md)). The shipped default covers a tool called `bash`; **OpenClaw's shell tool is `exec`, so add it**, or nothing classifies the command.

```json
{ "checks": { "destructive": { "argRules": [ { "tool": "exec", "argField": "command" } ], "shellApproval": "always" } } }
```

(also in [`adapters/openclaw/guardrail-policy.json`](../../adapters/openclaw/guardrail-policy.json); check that `exec`'s argument is called `command` in the version you run).

`shellApproval` decides how often a person is asked. The default asks only on a turn where untrusted content looked suspicious, so on an ordinary turn `rm -rf ~` passes. With OpenClaw's approval step in front of the person, `"always"` is usually right: everything that is not read-only is put to them, with the reason.
We saw this against a running server: `ls` and `git status` pass; `rm -rf ~` asks (`destructive: deletes or overwrites`); `curl -H "Authorization: Bearer ..." https://x.example` asks (`egress: contacts the network`); `wget ... | sh` asks (`arbitrary-code`); `echo hi > /etc/passwd` asks (`destructive: writes /etc/passwd`).
Map `escalate` to `requireApproval` with the reason as the description and `severity: "critical"` for a command. The optional `command-review` check (off by default) adds a model's second opinion on the commands the rules leave to a person, and can only add strictness.

## Packaging

From OpenClaw's building-plugins page: a plugin is a package with a `package.json` carrying an `openclaw` block (`openclaw.extensions` points at the entry, `openclaw.compat` and `openclaw.build` record the host versions) and an `openclaw.plugin.json` manifest (`id`, `name`, `configSchema`, `contracts`, `activation`).
The entry is `export default definePluginEntry({ id, name, description, register(api) { api.on(...) } })`, with `definePluginEntry` imported from `openclaw/plugin-sdk/plugin-entry`. It is a TypeScript ESM package (`"type": "module"`) needing Node 24.22.1 or later; the published entry must be built JavaScript, and runtime imports must be in `dependencies`.
Install for local testing with `openclaw plugins install npm-pack:<tarball>` and inspect with `openclaw plugins inspect <id> --runtime --json`. Read your settings (the curblane URL, token, per-agent policy profiles, fail-open or fail-closed per hook) from `api.pluginConfig` inside `register`.

### Token handling

The adapter prefers a non-empty `config.token`, then falls back to
`CURBLANE_TOKEN`. It sends the resolved value as a bearer token to the
configured `url`; the adapter does not restrict which host receives it. Only
configure a trusted Curblane endpoint. For OpenShell, leave `config.token`
unset and use the provider-generated `CURBLANE_TOKEN` placeholder with a
matching endpoint-bound credential binding. The placeholder is sent to the
configured URL, and the Supervisor rewrites it to the real credential only
when the endpoint and policy binding match. Do not put a real token in
plugin configuration or an untrusted environment.

## What to check before you rely on it

- The exact event and result field names of each hook, from the SDK types of the version you run (the `before_tool_call` ones above are documented; most others are not).
- Whether a rewrite in `tool_result_persist` or `before_message_write` changes what the model sees (above).
- Which hooks fail open on a timeout or error, and what your plugin does then.
- That a plugin without the conversation-access grant is told it has no hook, rather than silently running without one.
- That `allow-always` is not offered for calls curblane escalated.
- That two plugins do not both rewrite `params`.
- Timeouts end to end: the hook's budget, curblane's, and the judge's.
