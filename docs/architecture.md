# Architecture: what curblane is, what it holds, and what the host does

One page for someone who has seen a proxy-style PII service or a guardrail toolkit and wants to place curblane next to it.

- [What it is](#what-it-is)
- [Where it runs](#where-it-runs)
- [What it holds, and what it does not](#what-it-holds-and-what-it-does-not)
- [PII: detect, replace, restore](#pii-detect-replace-restore)
- [Next to a network-level PII service](#next-to-a-network-level-pii-service)
- [Who owns what](#who-owns-what)

## What it is

A library with one call: `Check(context)` returns one verdict (`pass`, `modify`, `flag`, `block` or `escalate`). The context says which of three
[rails](checkpoints.md) is asked about and carries the content and what is known about it: where it came from, which tool, which model. The policy, a JSON file,
decides which checks run at which rail and what each does. The library knows nothing of transport, a model runtime or an agent framework; every integration is a
thin caller ([integrations](integrations/README.md)).

## Where it runs

| Pattern | What it is | Guide |
|---|---|---|
| In-process library | linked into the host, called inline in its loop; no network hop; full verdict | [embedding.md](embedding.md) |
| HTTP sidecar | `curblane-server` beside the host; `POST /v1/guardrails/check` is the library call over HTTP | [http-sidecar.md](integrations/http-sidecar.md), [rest-api.md](rest-api.md) |
| Gateway adapter | a gateway calls the server at its own hooks | [gateway-adapter.md](integrations/gateway-adapter.md) |

The three give the same verdicts for the same context.

## What it holds, and what it does not

- **The engine holds no conversation.** A call is judged from its context and the policy.
- **State that matters across calls is the host's**: what was read this turn (`turn_had_untrusted`, `turn_had_suspicious`), the characters admitted, the
  substitution list. In-process, `curblane::Session` keeps that bookkeeping for a plain loop. The server can keep it per `conversation_id` when asked
  ([rest-api.md](rest-api.md#turn-level-state--conversation-tracking)).
- **No plaintext mapping is stored by curblane.** The substitution list belongs to the application, which passes it with each call.
- Records for audit carry the decision and sizes, not content (`ToAuditJson()`).

## PII: detect, replace, restore

1. **Detect.** Structured identifiers (check digits, fixed formats) by the built-in scanner; names, addresses and places by a named-entity model behind the
   `--ner-url` seam ([entity-recognition.md](entity-recognition.md)). What is found, and what is deliberately not: [pii-detection.md](pii-detection.md).
2. **Replace.** Placeholder, mask, hash, or a **stand-in** of the same kind that passes the same checks ([substitution.md](substitution.md)).
3. **Restore.** For the person reading, by the application using the list. Into a tool call's arguments only where the policy says (`restore` check:
   allow, ask or deny, per tool and type, optionally only with a local model).

The decision to restore is a policy decision because it depends on things a network position cannot see: which tool is asking, whether the model is local or
in the cloud, whether the tool is one the organisation has approved.

## Next to a network-level PII service

A service that sits on the network path between an agent and its destinations sees bytes of requests and responses. That makes it a good backstop: it
covers whatever the agent does, with no cooperation from the agent. It cannot see which tool asked, which user, which model, or why.

Curblane sits inside the agent's loop, where those facts are known, and decides on them. The two are not alternatives: a deployment can run both, with
curblane as the detection and replacement core a proxy calls, or beside it, and the proxy as the egress backstop.

## Who owns what

| Job | Owner |
|---|---|
| Judgments over content, tool calls and answers | curblane |
| Turn and tool-call budgets, run limits, the approval dialog, memory promotion | the host (agent harness) |
| Parsing HTTP bodies, queues, workers, forwarding | whoever runs the proxy or gateway |
| Which model runs, and whether it is local | the host; curblane is told (`model`) |
| The substitution list and its key | the application |
