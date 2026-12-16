# Integrating curblane into an application

How to approach adding curblane to an agent application (the **host**): which parts of your application it
touches, what you give it, what you do with its answers, what you must keep between calls, and in what order to build
it. It does not depend on how you embed it (in-process library, HTTP sidecar, gateway); those are in
[integrations/](integrations/README.md). Exact fields are in [api-reference.md](api-reference.md), policy recipes in
[policy-cookbook.md](policy-cookbook.md).

- [What curblane does and what the host does](#what-curblane-does-and-what-the-host-does)
- [The surfaces of an agent host](#the-surfaces-of-an-agent-host)
- [An adoption path in five levels](#an-adoption-path-in-five-levels)
- [The reference loop](#the-reference-loop)
- [What to put in the context](#what-to-put-in-the-context)
- [What to do with each verdict](#what-to-do-with-each-verdict)
- [State the host keeps](#state-the-host-keeps)
- [Policy: who decides what](#policy-who-decides-what)
- [User interface](#user-interface)
- [Where to enforce](#where-to-enforce)
- [Testing an integration](#testing-an-integration)
- [Pitfalls](#pitfalls)
- [Compatibility](#compatibility)

## What curblane does and what the host does

curblane is a set of **checks** over text and tool calls. It decides; it does not act. It has no network code in the
engine, no model, no UI, no storage and no knowledge of your tools. Everything that touches the world is yours.

| curblane | the host |
|---|---|
| Looks at a segment, a tool call or an answer and returns one of five verdicts | Decides *when* to ask (the three checkpoints) and *applies* the verdict |
| Detects prompt injection, PII, exfiltration, destructive and consequential actions | Says *where content came from* and *what a tool is* (provenance, transport, containment) |
| Finds personal data, redacts it or substitutes a stand-in | Keeps the list of stand-ins, shows real values, puts them back where policy allows |
| Evaluates a policy | Owns the sources of policy, and the settings and approval UI that produce it |
| Optionally calls a model-backed classifier you give it (`semantic`) | Provides the model |
| Emits an audit record if you give it a sink | Stores it |

The rule that keeps this stable: **curblane never learns about your transport, model backend or agent framework.**
You adapt your application to three checkpoints and five verdicts; the engine stays the same.

## The surfaces of an agent host

Almost every agent application has the same surfaces, whatever it is built with. Walk through yours and mark where
each one is; that is the integration plan.

```
                        ┌──────────────────────── session store (G) ────────────────────────┐
                        │                                                                    │
 user ──► (A) user input ──► (B) context assembly ──► MODEL ──► (C) tool request ──► (D) tool run
                                  ▲   (history, tool results)        │                    │
                                  └──────────── (E) tool result ◄────┴────────────────────┘
                                                                     │
                                                                     └──► (F) final answer ──► (H) renderer / UI

 around it:   (I) approval UI    (J) settings UI    (K) audit / trace    (L) policy sources    (M) process boundary
```

| | Surface | curblane's part | You supply | You do with the result |
|---|---|---|---|---|
| A | **User input**: what the person types | `inbound` check, `source: "user"`. Off by default (redacting what someone typed mangles intent); on in substitution mode | the text; the substitution list | use `replacement`; keep the original for display |
| B | **Context assembly**: history, memory, prior tool results re-entering the prompt | `inbound` over content that did not come from this loop; `WrapUntrusted` | which segments are new, and their source | persist the *screened* copy so stored history matches what the model saw |
| E | **Tool results**: built-in tools, MCP servers, web fetches, sub-agents | `inbound` check with `source` and `trust` | `source`, `trust`, `origin`, annotations that say a result is untrusted | wrap untrusted content in `<untrusted_content>`, apply `replacement`, record `flag`s, arm the turn's suspicion state |
| C | **Tool request**: the model asks to run a tool | `tool_call` check: `tool-gate`, `exfil`, `destructive`, `restore` | tool name, arguments, **provenance / transport / containment**, `origin`, `model` | block, run, run with changed arguments, or ask a person |
| D | **Tool execution** | nothing | | run only what the verdict allows |
| F | **Final answer** | `outbound` check: PII redaction or substitution, refusal review | the text; the list | show `replacement`; keep the model's own text for the record |
| H | **Renderer / UI**: streaming markdown, previews, history on reload | stand-ins and caveats (data) | a place to swap stand-ins for real values | see [User interface](#user-interface) |
| I | **Approval UI**: "this needs a person" | `escalate` with a `reason` (and `restored_args` for a restore) | a dialog | resume or refuse; remember "always" as a rule |
| J | **Settings UI**: per-tool, per-server, per-user options | a policy format (JSON) | the screens | turn choices into policy ([cookbook](policy-cookbook.md)) |
| K | **Audit / trace** | `AuditSink`, `X-Curblane-*` headers, `ToAuditJson()` on the context and the verdict | storage | keep those records: they carry the decision and none of the content; the verdict and context themselves hold real values |
| L | **Policy sources**: org file, app defaults, per-session choices | layering and linting | the files and the merge order | decide who may change what |
| G | **Session store** | nothing | persistence | store the screened history, the substitution list and its key |
| M | **Process boundary**: a UI process and a trusted backend | nothing | the split | decisions on the trusted side, a view to the UI |

Two surfaces are easy to miss and cause most integration bugs: **(B)** content that re-enters the prompt from storage,
and **(H)** the several places text reaches the screen (streaming, "the answer was corrected" re-render, tool
previews, history on reload).

If your loop is a plain one, you do not have to thread the turn state by hand: `curblane::Session`
([API reference](api-reference.md#session)) keeps the chars admitted, the untrusted and suspicious flags and the
stand-in list, and exposes the three rails as `Inbound`, `ToolCall` and `Outbound`. The surfaces above are the same;
the session is only where the bookkeeping lives.

## An adoption path in five levels

Each level is useful on its own and verifiable before the next. Stop where your risk says to.

| Level | You add | You get | Verify by |
|---|---|---|---|
| **0. Isolate** | `WrapUntrusted` around retrieved content, and the system note once | the model is told which text is data; structural isolation is the primary control against injection | a page saying "ignore previous instructions" does not change behavior |
| **1. Screen** | `inbound` and `outbound` checks, rendering `pass` / `modify` / `block` | injection screening, PII redaction in answers, flood and budget limits | a canned injected tool result is flagged; an answer with an email comes back redacted |
| **2. Gate actions** | the `tool_call` check with the tool's **provenance, transport and containment** | `tool-gate`, `exfil`, `destructive`: consequential or leaking calls ask a person or are refused | a call to a remote tool with an email in its arguments is escalated |
| **3. Approvals and state** | an approval dialog for `escalate`; per-turn state (`turn_had_untrusted`, `turn_had_suspicious`); audit | humans in the loop, and a turn that remembers it read something suspicious | the same call is allowed on a clean turn and asked about on a suspicious one |
| **4. Substitution and policy UI** | the substitution list, `model`, `origin`, a renderer swap, settings that generate policy | a model that still works on the data without seeing it; per-tool control of real values; explanations in the UI | [substitution.md](substitution.md); a tool call with a stand-in is restored only where a rule says |

Most integrations should reach level 2 before shipping anything that acts on the world, and level 3 before shipping to
people who are not the developers.

## The reference loop

Language-neutral. The numbers are the checkpoints; everything else is the host's.

```text
load the session: history, substitution list, surrogate key, turn state, policy overrides
policy  = merge(shipped default, organisation file, settings-generated rules, session override)      # K, L
engine  = Engine(policy)            # cheap; build per policy version, share across threads

on user message:                                                                                     # A
    if engine.ScreensUserInput():
        v = engine.check(inbound, segment_text=text, source="user", trust="trusted",
                         substitutions=list, model=model)
        text = v.replacement if v.action == modify else text
        list += v.substitutions
    history.append(user, text)

# on resume, screen what re-enters the prompt that did not come from this loop                      # B
for each stored tool result in history (once): apply the inbound check, keep the screened copy

loop until the model answers:
    reply = model(history)
    if reply has tool calls:
        for call in reply.tool_calls:                                                                # C
            ctx = { tool_name, args, tool_kind, tool_provenance, tool_transport, tool_containment,
                    tool_annotations, origin, model, substitutions=list,
                    turn_had_untrusted, turn_had_suspicious }
            v = engine.check(tool_call, ctx)
            block    -> result = error(v.reason)                      # feed back to the model
            escalate -> ask a person (show v.reason; show v.restored_args if present)
                        refused -> result = error("not approved")
                        approved -> args = v.restored_args if present else args
            modify   -> args = parse(v.replacement)                    # restored arguments, or a rewrite
            flag     -> record v.annotations
            result = run(tool, args)                                                                 # D
            v = engine.check(inbound, segment_text=result, source=..., trust=..., origin=...,
                             model=model, substitutions=list)                                       # E
            list += v.substitutions
            result = v.replacement if modify; stub if block; mark turn suspicious if v.arms_suspicion
            if trust != "trusted": result = WrapUntrusted(result, source); turn_had_untrusted = true
            history.append(tool, result)
    else:
        v = engine.check(outbound, answer_text=reply.text, substitutions=list, model=model)          # F
        answer = v.replacement if modify; stub if block; hold for review if escalate
        list += v.substitutions
        render(swap_stand_ins(answer, list))                                                         # H
        save the session: screened history, list, turn state                                         # G
        break
```

Every `engine.check` returns exactly one verdict. If you use the HTTP API, each is a `POST /v1/guardrails/check`
([rest-api.md](rest-api.md)); give it a `conversation_id` and the server keeps the turn state for you.

## What to put in the context

You get the most out of curblane by filling the context truthfully. Fields you do not know should be left **empty**,
not guessed: an empty provenance reads as third-party, an empty containment as host and open network, an absent model
as cloud. Each default is the safe one.

| Field | Meaning | Comes from | If absent |
|---|---|---|---|
| `source` | where inbound text came from: `user`, `web`, `tool:<name>`, `mcp:<tool>`, `subagent:<id>` | your loop | rules and messages are less specific |
| `trust` | `trusted` / `untrusted` | your classification of the source (a workspace file you own: trusted; a web page or a third-party tool: untrusted) | treated as untrusted |
| `origin` | the **server, host or page** behind the data or the call: `mcp-server:crm`, `host:docs.example.com` | your tool registry. A tool *name* rarely says which server published it or which site a fetch hit | origin rules cannot match |
| `tool_name`, `args`, `tool_kind` | the requested call; `read` / `write` / `execute` | the model's request | |
| `tool_provenance` | who built the tool: `first-party`, `webmcp`, `third-party` | your registry | third-party |
| `tool_transport` | `in-process`, `stdio`, `http-localhost`, `http-remote`, `webmcp` | how you reach it | |
| `tool_containment` | `{fs_scope: none/workspace/full-ro/host, network: none/allowlist/open}` | whether you sandbox it | host and open |
| `tool_annotations` | `read_only`, `destructive`, `open_world`, `consequential`, `untrusted_output` (MCP / WebMCP hint spellings accepted) | the tool's own declaration | pessimistic. Risk-*reducing* hints (`read_only`) are believed only from first-party or WebMCP tools |
| `turn_had_untrusted`, `turn_had_suspicious`, `turn_chars_so_far` | per-turn state | your loop (or `conversation_id` over HTTP) | stateless checks only |
| `model` | `local` / `cloud`: where this turn's model runs | your model router | treated as cloud |
| `substitutions` | the session's list of `{type, original, surrogate}` | your session store | no stand-ins are recognised or restored |

Provenance, transport and containment are what make the action-layer checks sound: they decide whether a call
*leaves the machine* and *who is asking for it*. Spend time getting them right
([tool-annotations.md](tool-annotations.md)).

## What to do with each verdict

| | `pass` | `modify` | `flag` | `block` | `escalate` |
|---|---|---|---|---|---|
| **inbound** | use as is | use `replacement` | use it, keep `annotations`, mark the turn suspicious if `arms_suspicion` | do not give it to the model; `replacement` is a safe stub | hold for a person (the approval gate on flagged inbound) |
| **tool_call** | run | run with the new arguments: `replacement` is their JSON, `restored_args` the same as an object | run, keep `annotations` | do not run; return `reason` to the model as the tool's error | ask a person; if approved run (with `restored_args` when present) |
| **outbound** | show | show `replacement` | show, queue for review | show `replacement` (a safe stub) | hold the answer for review |

Also read, whatever the action: `reason` (show it to the person or the model), `check_id` (which check; comma-separated
if several), `failed` (a check could not run: the verdict is the fail-open or fail-closed envelope, not a finding),
`route_local` (run the rest of this turn on a local model), and `substitutions` / `substitution_user_may_disable`
(append to your list; offer the switch).

Compose rules you can rely on: `block` wins and stops the rail; `escalate` is returned unless a later check blocks;
`modify` chains, so one check sees the previous one's output; `flag`s accumulate.

## State the host keeps

curblane keeps nothing between calls. Over HTTP it can keep the turn flags for a `conversation_id`; everything else
is yours.

| State | Lifetime | Sensitivity | Notes |
|---|---|---|---|
| Turn flags: `turn_had_untrusted`, `turn_had_suspicious`, `turn_chars_so_far` | one turn | low | reset each turn; a flagged tool result arms the rest of the turn |
| **Substitution list** `[{type, original, surrogate}]` | the session | **contains the real values** | same protection as your stored transcripts, no more and no less. Keep it out of logs. Share it with nested agents of the same session |
| **Surrogate key** | the session | secret | one per session in the policy (`pii.surrogateKey`): then a rebuilt engine gives the same stand-ins; the list stays authoritative for restoring |
| Screened history | the session | as the transcript | store what the model saw, so a resumed session does not re-screen differently |
| Policy overrides | the session / the user | low | the output of your settings UI |
| "Raw data entered this conversation" | the conversation | | if an exempt source gave a *local* model unmodified data, keep the conversation on a local model. curblane sees one call at a time and does not track this |
| Approval decisions ("always for this tool") | the user | low | store them as policy rules ([cookbook](policy-cookbook.md#remember-an-always-allow-from-an-approval-dialog)) |

## Policy: who decides what

Policy layers, last wins: **shipped default**, then **the organisation's file**, then **application settings** turned
into rules, then **a per-session or per-request override** (a partial JSON merged on top; `"off"` and `"strict"` are
shorthands). The merge is per check: objects merge key by key, **arrays are replaced whole** (so send a complete rule
list, not one rule to add), and `null` removes a key ([cookbook](policy-cookbook.md#how-policies-combine)). The pieces
to decide:

- **What users may change.** The server refuses per-request overrides unless started with `--allow-request-policy`;
  with it, an override can change anything unless you constrain it: use an allow-list policy (`checkSelection`) so an upgrade or an override cannot switch on
  a rail you did not pick ([embedding.md](embedding.md)). For something like "the person may turn substitution off",
  curblane reports `substitution_user_may_disable`; **enforcing** it is the host's job, by what overrides it accepts.
- **Where settings live.** Per-tool and per-server settings (allow, ask, deny real values; local only) are plain
  data in your own settings store. Generate policy from them; do not make curblane read your settings format.
- **Lint everything.** `Policy::Lint` (or `curblane-server --validate-policy`) finds mistyped keys, wrong types, unknown
  check ids and PII types, with suggestions. Run it on every file and every generated override before you load it.
  `FromJson` accepts anything on purpose: a typo must not crash a server, so a typo is silent unless you lint.

## User interface

Everything the person sees is the host's, but curblane gives the UI the data to make it honest and controllable.

- **The stand-in element.** In substitution mode the model's text contains stand-ins. Swap each for an element that
  shows the real value, in what the person reads. Hover or click shows the entry's `caveats` (the codes
  `age-and-dates`, `exact-value`, `derived-details`; localise on the code): *"the assistant saw a stand-in date, so
  answers about age may be wrong"*, *"a tool that needs the exact ID fails unless you approve"*.
- **Do the swap in one place.** Text reaches the screen by several paths: the stream, a "the answer was corrected"
  re-render, tool previews and raw output panes, stored history on reload, exported transcripts. Put the swap in the
  one function that turns text into display, or each path leaks a stand-in or a real value to the wrong place.
- **Streaming.** A stand-in can be cut by a chunk boundary and only counts as a token when the next character is known.
  [`adapters/js/standin_stream.mjs`](../adapters/js/standin_stream.mjs) is a tested reference: it holds back just
  enough text, and a streamed result equals the whole-text result for every way of cutting.
- **Approvals.** An `escalate` is your dialog. Say what, in the person's terms: the tool, the values (from
  `substitutions`), what `restored_args` would send. Offer *allow once*, *always for this tool* (store a rule), *deny*.
- **The off switch.** Offer it only when `substitution_user_may_disable` is set; turn it off by overriding
  `checks.pii.substitute` for the session, and say what it means: real values will go to the model.
- **Trust only your own list.** A stand-in is plain text a model or a web page could imitate; treat text as a stand-in
  only if it is in the list *you* hold. curblane emits no markup around stand-ins for that reason.
- **Tracing.** Log what happened (types and counts substituted, which rule allowed or refused a restore, what the
  person chose), never the `original` values.

## Where to enforce

If your application has a UI process and a backend, **decisions belong on the backend**. A check that runs where the
user (or a script in the page) can skip it is a hint, not a boundary. Concretely:

- the engine runs in the trusted process, in the loop that executes tools;
- the substitution list and the surrogate key live there; the UI gets a view of the list for display;
- restoring a real value into a tool call is decided there, by the `restore` rules, not by the UI;
- the UI may *request* a change (turn substitution off, add a rule), and the backend accepts it only if policy allows.

Over HTTP the same applies: the process that calls `/v1/guardrails/check` must be the one that acts on the verdict.

## Testing an integration

Test at the seam, in this order.

1. **Wire contract.** Record real request and response frames and assert their shape in your tests, so a field added
   or renamed on either side fails a test. Fields are only added within a schema version.
2. **Scripted scenarios.** Drive your loop with a scripted model (no inference): an injected tool result, a call
   that leaks, an answer with PII, a stand-in in a tool call. Assert on what the host *did* (blocked, asked, redacted,
   restored), not on the verdict alone.
3. **The labelled sets.** [`curblane-eval/pii`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md) scores detection (recall, exact type, false positives)
   and substitution (no leak, round trip, stable, same value) against a server with your policy.
   Run it with the policy you ship.
4. **Policy files.** Lint every shipped and generated policy in a test.
5. **The failure paths.** Engine unavailable, a check that throws (`failed: true`: a `flag` when fail-open, a `block`
   when fail-closed), a malformed list, an unknown `model`. Decide fail-open or fail-closed per check and test it.
6. **Streaming.** Cut your own stream at every point and compare with the whole text.

## Pitfalls

Collected from integrating with real hosts.

- **A tool name does not identify a server or a site.** `mcp:getEmployee` could be from any server; a fetch tool
  could hit any host. Set `origin`, and match on it.
- **Applying `modify` at `tool_call`.** The new arguments are in `replacement` as JSON. A host that ignores a
  `modify` there runs the original arguments, which for a restore means stand-ins reach the tool.
- **Running the original arguments after an approval.** For a restore, run `restored_args`. Show them in the dialog.
- **Skipping the user's text yourself.** If your loop decides what to send, ask `ScreensUserInput()` rather than
  reading a policy flag: substitution mode wants the user's text.
- **Rebuilding the engine every run without a key.** The stand-ins change from turn to turn and the model sees
  "another" email each time. Set `pii.surrogateKey` per session.
- **Several paths to the screen.** One swap function (see User interface).
- **Stored history and the list drifting apart.** Store the screened history and the list together; a transcript
  with stand-ins and no list cannot be shown with real values.
- **Two approvals for one call.** If you already have a per-tool allow/ask gate and curblane escalates too, the
  person is asked twice. Merge them into one dialog that names both reasons.
- **Nested or parallel agents.** They share the session's policy, list and key; give them the same ones.
- **Logging `original`.** Verdicts that carry stand-ins carry the real values. Log the types, not the values.
- **Trusting the model locality you were not told.** Rules that need a local model fail closed when `model` is not
  `local`. Send it on every call, from the router that actually picked the model.
- **Treating `failed` as a finding.** It means a check did not run. Surface it differently from a detection.
- **Not linting generated policy.** Your settings code will produce a typo one day; `Lint` finds it.

## Compatibility

`CheckContext` and `Verdict` only grow, by optional fields, within a schema version
(`CURBLANE_SCHEMA_VERSION`, sent as `schema_version`; the library version is the `X-Curblane-Engine` header). An
older host can ignore fields it does not know. A newer host talking to an older engine must not require a field
the older engine does not send: check `schema_version` and the feature you rely on. To pin a build, see
[embedding.md](embedding.md).
