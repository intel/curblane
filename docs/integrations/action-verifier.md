# Answering an `escalate`: the action verifier (pattern A)

`escalate` means "a human must decide". `GuardrailEngine::SetActionVerifier` is how an in-process consumer
([pattern A](README.md)) answers it without re-deriving the situation from a verdict. curblane hands over the
action and what the checks found; the consumer owns the dialog and the routing.

HTTP callers (patterns B and C) do not need it: they already receive the `escalate` verdict, ask their human in
their own loop and decide what to run. The verifier is the same decision, expressed as a callback.

## The contract

```cpp
engine.SetActionVerifier(
    [&](const curblane::ActionRequest& r) -> curblane::ActionDecision {
        // r.context  : the CheckContext the checks saw (tool_name, args, annotations, provenance,
        //              transport, containment, turn_had_suspicious, ...)
        // r.findings : the composed verdict (action, reason, annotations, check_id)
        return AskTheUser(r) ? curblane::ActionDecision::Allow("user approved")
                             : curblane::ActionDecision::Deny("user declined");
    });                                   // second argument: VerifyWhen::kEscalate (default)
```

| You return | The engine's verdict | What you do with it |
| --- | --- | --- |
| `Allow(reason)` | `pass` | run the tool call |
| `Deny(reason)` | `block`, `replacement` is a stub | do not run it; tell the model the call was refused |
| `RouteLocal(reason)` | `pass` with `route_local: true` | run the call, but run this turn against a local model so the data it touches never reaches a remote one |

Every answer carries `check_id: "action-verifier"` and the original annotations, so the audit record shows both what was found and
what was decided.

## Rules to rely on

- **Only the `tool_call` rail.** Inbound and outbound `escalate`s are not put to the verifier.
- **Only `escalate` by default.** `VerifyWhen::kFlagOrEscalate` also puts `flag`s to it; a `flag` means "proceed, record it", so most
  consumers should not prompt on those.
- **A `block` is never put to the verifier.** It can resolve a question, not override a refusal. Neither is a `pass`.
- **A throw is not an allow.** If the callback throws, the `escalate` stands and gets an annotation. Do not catch your own errors and
  return `Allow`.
- **It is synchronous**, so it may block on a dialog. Install it before the engine is shared between threads, and expect the calling
  thread to wait. `SetActionVerifier(nullptr)` removes it.
- **No human present** (an eval harness, a headless run): do not leave the default of "ask". Install a verifier that returns `Deny`
  (fail closed) or, deliberately, `Allow`; the `--on-escalate {deny,approve}` flag in `curblane-eval/agentdojo/` is the same choice.

## Honouring `route_local`

`route_local` is a hint curblane cannot enforce: the consumer owns inference routing. A consumer that returns `RouteLocal` must act on
it, and must not call the remote model for that turn afterwards. A consumer that never returns `RouteLocal` never sees the flag.

## Wiring it in a host application

Route an `escalate` `tool_call` verdict through the host's approval callback
and permission flow. With the verifier, the callback should:

1. Show `r.findings.reason` and the call (`r.context.tool_name`, `r.context.args`) in the permission prompt.
2. Offer allow / deny, and "use a local model" when a local model is configured.
3. Map the answer to `Allow` / `Deny` / `RouteLocal`; map a dismissed or timed-out dialog to `Deny`.

Not done yet: the change in OV itself, and a hook in `curblane-server` (it would need a callback transport such as a webhook or a
paused request).

## Testing a verifier

`tests/test_action_verifier.cpp` shows the pattern: register a stub check that returns `escalate`, install the verifier, and assert on
the verdict. Test the three decisions, a throwing verifier, and that your dialog's cancel path returns `Deny`.
