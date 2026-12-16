# Substitution: stand-ins for personal data

Substitution replaces personal data with a realistic **stand-in of the same kind** before the text reaches a
model, hands the app a list of what was replaced, and puts the real values back where it is safe to: in what
the person reads, and in the arguments of tool calls the policy allows.

```
real text                        what the model sees                 what the person reads
"Mail alex.morgan@example.com    "Mail user.x4dncl@example.org       "I wrote to alex.morgan@example.com"
 about the 14 March 1987          about the 1976-04-07 review"        (shown as a UI element that can be
 review"                                                              inspected or turned off)
```

**In short.**

- The model keeps working: it sees a plain value of the right kind, the same one every time, so it can compare, refer back and draft a reply. A placeholder
  such as `{EMAIL_1}` cannot do that, and a model working from placeholders is the one that invents.
- The real data stays out of the model, its logs and its provider; the application keeps the list and puts the real values back for the person, and into a
  tool call only where the policy allows (a person is asked by default).
- A stand-in passes the same checks as the real value (a card passes Luhn, a CPF its check digits) and is written the way the original was; documentation ranges
  are used where there is one (`example.org`, `555-01xx`, `192.0.2.x`, SSNs in area 9xx).
- It costs the same scan time as redaction. It costs the application a session list to keep (sensitive state), and answers that depend on the real value
  (an age from a date of birth) can be wrong; each stand-in carries caveats the UI can show.
- Measured on the evaluation set: nothing original reaches the model, restoring gives back the exact text, the same value gets the same stand-in, and
  substituted text is not substituted again ([curblane-eval/pii](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md), round 5 and 6).

- [Why it exists](#why-it-exists)
- [How it works](#how-it-works)
- [Turning it on](#turning-it-on)
- [The contract: what goes in, what comes out](#the-contract)
- [What a stand-in looks like](#what-a-stand-in-looks-like)
- [Policy: approved sources and tools](#policy-approved-sources-and-tools)
- [Building the UI](#building-the-ui)
- [Labels, for what has no shape](#labels-for-what-has-no-shape)
- [Streaming](#streaming)
- [Pros and cons](#pros-and-cons)
- [Limits and security notes](#limits-and-security-notes)
- [Reference](#reference)

## Why it exists

An assistant that reads an HR record, an invoice or a support ticket sees personal data. Sending that to a
cloud model is often not acceptable, and the first fix, **redaction**, has a cost that shows up as soon as
someone uses it:

| Approach | What the model sees | What goes wrong |
|---|---|---|
| Nothing | `alex.morgan@example.com` | The real data leaves. |
| Redact | `Mail {EMAIL_1} about the {DATEOFBIRTH_1} review` | The model cannot tell one redacted thing from another across turns, cannot reason about "that card", and **often invents**: asked "who did we write to?" it may answer with a made-up address, or echo the placeholder as if it were data. |
| Wrap in markup | `<redacted type="email"/>` | The same, and the model now has markup to imitate, strip or hallucinate around. A prompt-injected page can include fake markup too. |
| **Substitute** | `Mail user.x4dncl@example.org about the 1976-04-07 review` | Plain, ordinary text. The model reasons about it like any other value and keeps referring to the same one. The real value never left. |

So substitution exists to keep the privacy of redaction without taking away what the model needs in order to
be useful. The real values stay in the app; the model works with stand-ins; the app swaps them back for the
person, and, if the policy allows, into the tool calls that need a real value.

It is a second tool, not a replacement: redaction is still the right choice when nothing needs to be
restored, or for data that must never be reproduced even for the person.

## How it works

Four crossings, and an app that holds one list:

```
                       ┌──────────────────── the app keeps: [ {type, real value, stand-in} ... ] ───────────────────┐
                       │                                                                                                │
 tool result / web ──► │ ① inbound check: real ──► stand-in                                                            │
 user's own message ─► │ ① (same)                                                       ┌─────────────┐                │
                       │                                                                 │   model     │                │
                       │ ④ tool_call check:  stand-in in the arguments ──► real,        │ (sees only  │                │
                       │   only if the policy allows this tool (and this model)          │  stand-ins) │                │
                       │                                                                 └──────┬──────┘                │
 person reads ◄─────── │ ③ the app:          stand-in ──► real  (UI element)  ◄── ② outbound check: new PII in the     │
                       │                                                            answer is substituted too          │
                       └────────────────────────────────────────────────────────────────────────────────────────────────┘
```

1. **Inbound.** The `pii` check finds personal data in a tool result, a web page or the person's own message and
   replaces each value with a stand-in. The same value always gets the same stand-in; the verdict lists them.
2. **Outbound.** The model's answer is checked too: a stand-in it repeats is left alone (it is ours), and new
   personal data it produced is substituted.
3. **Display.** The **app** puts the real values back in what the person reads, using its list, and shows each as
   a UI element (see [Building the UI](#building-the-ui)).
4. **Tool calls.** The model calls a tool with a stand-in as an argument. The `restore` check decides, per tool
   and per type, whether to put the real value in (`allow`), ask a person (`ask`, the default) or refuse
   (`deny`), and returns the arguments to use.

curblane stores nothing between calls. The list is the app's: it comes back in `context.substitutions` with every
call, which is also how the same value keeps its stand-in and how a stand-in is told apart from new PII.

## Turning it on

In the policy (`guardrail-policy.json`, or a per-request `policy` override):

```json
"checks": {
  "pii": {
    "on": true, "at": ["inbound", "outbound"],
    "inboundAction": "modify", "outboundAction": "modify",
    "substitute": true,
    "userMayDisable": true
  }
}
```

That is all for the common case. `restore` is already on by default and asks a person before any tool is given a
real value, so nothing leaks until you add rules. Then, per call, the app sends its list and says where the
model runs:

```json
POST /v1/guardrails/check
{ "checkpoint": "inbound",
  "context": { "segment_text": "Employee alex.morgan@example.com, born 14 March 1987.",
               "source": "tool:hr.getEmployee", "trust": "untrusted",
               "model": "cloud",
               "substitutions": [] } }
```

```json
{ "verdict": {
    "action": "modify",
    "replacement": "Employee user.x4dncl@example.org, born 1976-04-07.",
    "substitutions": [
      { "type": "Email", "original": "alex.morgan@example.com", "surrogate": "user.x4dncl@example.org",
        "caveats": [ { "code": "exact-value", "text": "..." }, { "code": "derived-details", "text": "..." } ] },
      { "type": "DateOfBirth", "original": "14 March 1987", "surrogate": "1976-04-07",
        "caveats": [ { "code": "age-and-dates", "text": "..." }, { "code": "exact-value", "text": "..." } ] } ],
    "substitution_user_may_disable": true } }
```

The app appends those entries to its session list and passes the whole list on the next call.

## The contract

**In**, inside `context` (all optional):

| Field | Meaning |
|---|---|
| `substitutions` | The session's list: `[{type, original, surrogate}]`. Malformed entries are ignored. |
| `origin` | Where the data came from (inbound) or where the call goes (`tool_call`), as the host knows it: `mcp-server:workday`, `host:intel.workday.com`, `webmcp:https://...`. A tool name alone cannot say which MCP server published a tool or which site a fetch hit; rules match this with `originMatches`. |
| `model` | `"local"` or `"cloud"`: where this turn's model runs. Anything else, or absent, counts as **cloud**: a rule that needs a local model is then not met. curblane cannot see where a model runs; this is the host's word. |

**Out**, on the verdict:

| Field | When | Meaning |
|---|---|---|
| `replacement` | `modify` | The text to give the model (or the person, for outbound). |
| `substitutions` | the verdict used stand-ins | The entries it used, new and reused: `type`, `original`, `surrogate`, and `caveats` (below). |
| `substitution_user_may_disable` | with `substitutions` | Whether the policy lets the person turn substitution off. Show the switch only when it is true. |
| `restored_args` | `tool_call`, `restore` check | The call's arguments with real values put back. With `modify`: run the call with them. With `escalate`: what the person is asked to approve. |

**Caveats** are what a stand-in costs, as stable codes with English text, for the UI to show on hover or click
and to localise:

| Code | Meaning | Types |
|---|---|---|
| `age-and-dates` | The assistant sees a stand-in date, so answers about age, birthdays or time since may be wrong. | DateOfBirth, CPR, Personnummer, HETU, FNR |
| `exact-value` | A tool that needs the real value (an id, a number, an address) fails unless the app puts the real one back. | all |
| `derived-details` | What can be read from the real value (country, bank, network, domain, sex) is not available to the assistant. | all but DateOfBirth and Passport |

## What a stand-in looks like

Each stand-in has the type and shape of the value it replaces and **passes the same validator** (a card passes
Luhn, a CPR has a real date), so it reads as the real thing to the model and curblane itself recognises it as that
type. They are drawn from reserved or unissued ranges so that none belongs to a real person:

| Type | Stand-in |
|---|---|
| Email | `user.x4dncl@example.org` (`example.org` cannot receive mail) |
| PhoneNumber | `+1 212 555 0142` (555-01xx is reserved for fiction) |
| SSN | `987-34-4821` (area 9xx is never issued) |
| IBAN | `GB82 ZZZZ 0000 0012 3456 78` (a bank code no bank has; valid checksum) |
| CreditCard | `4000 0000 1234 5674` (a test range; valid Luhn; `keep` can retain the last digits) |
| CPR, Personnummer, HETU, FNR | a real date in 1940-1999 and a valid check digit |
| DateOfBirth | an ISO date, `1976-04-07` |
| Passport | `ZZ` and digits, the same length |
| CryptoWallet | a valid Bitcoin or Ethereum address of the same kind |
| NHS, NINO, ABA | valid by their checksums and prefixes |

For cards, and in principle for any checksummed number, a stand-in could by coincidence equal an issued number;
the ranges make that very unlikely, and a stand-in only ever travels to the model and back, or to a tool the
policy approved, never to a real system without the app swapping the real value in first.

A stand-in is **not a secret** and not an encryption. The secret is the list.

## Policy: approved sources and tools

Two rules answer "which tools and data are acceptable in which circumstances". Both are about **where the model
runs**, because that is what decides whether a real value may enter its context.

### `pii.exempt`: a source whose data may reach a local model as it is

An approved HR tool returns real data. For a **local** model there is nothing to protect it from, and raw values
work best. For a **cloud** model the same data is substituted like anything else.

```json
"pii": { "substitute": true, "inboundAction": "modify",
         "exempt": [ { "sourceMatches": "^tool:workday\\." } ] }
```

| `exempt` field | Meaning |
|---|---|
| `sourceMatches` | Regular expression (case-insensitive) over the inbound `source`: `tool:<name>`, `mcp:<tool>`, or whatever the app sets. |
| `originMatches` | Regular expression over the context's `origin`: the MCP server (`^mcp-server:workday$`) or the web host (`^host:([a-z]+\\.)*workday\\.com$`). A rule needs `sourceMatches` or `originMatches` (or both: both must match). |
| `requireModel` | Default: the model must be `local`. `"any"` exempts for every model. |
| `onViolation` | What happens when a rule requires a local model and the model is not: default `"protect"` (the content is substituted as normal); `"block"` refuses it with a reason. |

### `restore`: which tool may be given a real value

```json
"restore": {
  "default": "ask",
  "rules": [
    { "originMatches": "^mcp-server:workday$", "action": "allow", "requireModel": "local" },
    { "toolNameMatches": "^calendar\\.", "action": "allow", "types": ["Email"] },
    { "toolNameMatches": "^web-",        "action": "deny" }
  ]
}
```

The first rule whose `toolNameMatches` and/or `originMatches` (regular expressions, case-insensitive; a rule needs at
least one, and all it has must match) match the call, and whose `types` include the type, decides. No rule: `default` (`ask`).

| `action` | Verdict | Meaning |
|---|---|---|
| `allow` | `modify`, with `restored_args` | Run the call with the real values. |
| `ask` | `escalate`, with `restored_args` | A person approves first; `restored_args` is what they are approving. |
| `deny` | `block` | The tool never gets the real value. |

With `requireModel: "local"` the rule applies only when `context.model` is `local`; otherwise `onViolation` (default
`deny`; may be `ask`) applies. A call with several stand-ins takes the strictest decision among them.

### The Workday example, end to end

> The HR person uses an approved Workday tool, with a local model or a cloud one.

| Step | Local model | Cloud model |
|---|---|---|
| Workday result enters the context | passes as it is | substituted; the list grows |
| The model calls `workday.getEmployee` with a stand-in | real value restored, call runs | **blocked** (the rule requires a local model) |
| The model calls some other tool with a stand-in | asks the person | asks the person |

With a cloud model the HR person still gets an answer from stand-ins; the Workday call is refused rather than
silently fed garbage. If you would rather it ask, set `"onViolation": "ask"` on the rule.

Embedders such as a browser extension can send `"model": "local"` once for every call and register their own
`restore` rules in the per-request `policy` (or in their own policy file), without editing the shipped one.

## Building the UI

The stand-in is plain text in the model's world and **an element in the person's**. The app finds each stand-in
in what it displays (from its own list, case-insensitively, as whole tokens), shows the real value, and wraps it
in a component. That component is where the person stays in control:

- **Show the real value**, formatted as you like: an interactive chip, a masked field with a reveal button.
- **Hover or click shows the caveats** from the list entry, so the person knows what to expect:
  *"The assistant saw a stand-in date, so answers about age may be wrong."*
  *"Tools that need the exact ID will fail unless you approve putting the real value in."*
  Use the `code` to localise or to choose an icon; the `text` is a ready English default.
- **A switch to turn substitution off for this session**, shown only when `substitution_user_may_disable` is
  true. Turning it off means the app sends `{"checks": {"pii": {"substitute": false}}}` (or switches to redaction)
  in its per-request `policy` for the rest of the session. `userMayDisable` is the policy telling the UI whether
  to offer the switch; the server refuses per-request overrides by default; an enterprise that enables them
  (`--allow-request-policy`) and must still forbid this uses `--strict-policy` and an allow-list policy. A
  warning dialog is a good place to say what it means: *"Real values will be sent to the model."*
- **Approvals.** An `escalate` from `restore` is your approval dialog: say which tool, which values (from
  `substitutions`) and, if you like, show `restored_args`. Remember the decision per session ("always for this
  tool") by adding a rule to the per-request policy.
- **Tracing.** Every decision is on the verdict: what was substituted (types and counts, not the values), which
  rule allowed or refused a restore, and what the person chose. Log those; do not log `original`.

**Trust only your own list.** The model cannot forge a stand-in: they are ordinary text, and the app only treats
text as one if it is in the list *it* holds. That is also why curblane does not emit markup around stand-ins: markup
a model or a web page can imitate is markup a person can be tricked by.

## Labels, for what has no shape

A card number has a shape, so a stand-in can have it too. A diagnosis, a debt or a trip has none, and a made-up stand-in for it is noise the model cannot read.
For those types the `label` operator writes a readable tag instead, `{HealthInfo_1}`, and lists it on the verdict like any stand-in, so it is put back the same way.

```
My doctor says it is {HealthInfo_1}. The deploy token is {Credential_1}. Write to user.x4dncl@example.org.
```

With `substitute` on, the meaning-based types use it by default and the structured types keep their stand-ins. The number counts up from how many labels of that type the list already holds, to one nobody has taken,
so a host that keeps its list keeps its numbers. Any type can use it: `"operators": { "Person": { "type": "label" } }`. More in [contextual-privacy.md](contextual-privacy.md#hiding-it-labels).

## Streaming

A stand-in can be cut in half by a chunk of a streamed answer. `entity::StandInStream` (C++), `curblane_standin.StandInStream` (Python) and `adapters/js/standin_stream.mjs`
hold back what might still become a stand-in, never more than the longest one, and follow the same rules as `SubstitutionMap::Restore`. One set of cases,
`tests/standin_vectors.json`, is run against all three, with each text cut at every point.

## Pros and cons

| | |
|---|---|
| **Pros** | |
| The model can still answer | It reasons about "that card", compares two addresses, drafts a reply to a person, and keeps referring to the same value. Redaction cannot do this. |
| The real data stays out of the model | A cloud model, its logs and its provider see only stand-ins. |
| No markup to hallucinate or forge | Plain text of the right type; nothing for a model to echo, strip or imitate, and nothing for a web page to fake. |
| Tools can still work | With a rule, the real value goes into exactly the calls that need it, and nowhere else. |
| The person stays in control | A visible element, caveats on hover, an approval dialog, an optional off switch. |
| Fast and stateless | About 175 MB/s on prose and 80 MB/s on PII-dense text, the same as redaction; curblane keeps nothing. |
| Measured | On the 511 in-scope cases of [`curblane-eval/pii`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md): no original left in the model's text, restoring gives back the exact original, the same value always gets the same stand-in, and substituted text is not substituted again, 511 of 511 each; none of 179 benign lookalikes touched. (A stand-in directly against a letter or digit is not restored; every other one is.) |
| **Cons** | |
| The app holds sensitive state | The list contains the real values. Keep it per session, in memory or encrypted, and out of logs. Losing it means stand-ins can no longer be restored. |
| Answers that depend on the real value can be wrong | Age, birthdays and "how long ago" from a stand-in date; anything read from a country, bank, network, domain or sex. The caveats say so. |
| Tools needing an exact id fail without a rule | The default is to ask; a rule can allow it. A cloud model blocked by `requireModel` fails the call by design. |
| Only structured PII | Names, street addresses and free text are not detected, so they pass through unsubstituted. Substitution is as complete as detection. |
| The model may reformat a stand-in | A card with its spaces removed, an email in capitals (that one is handled) or a date in prose is not matched when restoring. Instruct the model to copy values exactly; the UI should treat an unmatched value as plain text. |
| Needs the app to do its part | The list in and out, the display swap, the `model` field. A text-only integration with no UI cannot restore anything. |
| Slightly more to reason about than redaction | Four crossings instead of one. This document is the price of the benefit. |

**When not to use it:** when nothing downstream needs the model to reason about the value (redact instead), when
no app code sits between the model and the person to swap values back, or when the data must never be reproduced
for the person either.

## Limits and security notes

- **The stand-in reveals what the value was, not what it was.** A model sees that there is an email, a card, a
  date of birth. It does not see which. If even the existence of a card must be hidden, redact it.
- **Do not log `original`.** Verdicts carry it so the app can build its list. Treat verdicts like the list.
- **`surrogateKey`.** Stand-ins are derived from a secret, so they are not guessable from the value. Without
  `checks.pii.surrogateKey` the key is random per process (shared by every engine in it): the list keeps old values
  consistent, but the same new value gets a different stand-in after a restart. Set one if you need the same stand-in across restarts.
- **Collisions** between stand-ins are avoided within a list; a stand-in is never equal to the value it replaces.
- **Prompt injection** cannot make curblane restore something the policy has not approved: a model that emits a
  stand-in in a tool call gets the real value only through `restore`, rule by rule.
- **The `model` field is trusted.** curblane enforces "only a local model" against what the host says. A host
  that misreports defeats it; a host that omits it is treated as cloud, which is the safe side.
- **Taint is the app's to keep.** If raw values entered the context through an exempt source with a local model,
  and a later turn switches to a cloud model, that context must not go along. curblane sees one call at a time and
  does not track this across calls: the app should remember that a conversation took in exempt data and keep it
  on a local model (or start a new one). Tracking it in the engine, per `conversation_id`, is a natural next step.

## Reference

| Where | Option | Meaning |
|---|---|---|
| `checks.pii` | `substitute` | Use stand-ins for every type that has no operator of its own. Needs `inboundAction` / `outboundAction` `modify`. |
| | `userMayDisable` | Tell the UI whether the person may turn substitution off. Default `false`. |
| | `surrogateKey` | Secret the stand-ins are derived from. |
| | `exempt` | Sources that reach a local model as they are (above). |
| | `operators` | Per type; `{"type": "surrogate"}` to substitute that type only, `{"type": "surrogate", "keep": 4}` for a card that keeps its last four digits. |
| `checks.restore` | `default`, `rules` | Which tool may be given a real value (above). On by default, asking. |
| request `context` | `substitutions`, `model`, `origin` | The app's list; where the model runs; where the data or call is from. |
| verdict | `substitutions`, `substitution_user_may_disable`, `restored_args` | See [the contract](#the-contract). |

See also: [`pii-detection.md`](pii-detection.md) (what is detected and how), [`checks-reference.md`](checks-reference.md)
(all options), [`rest-api.md`](rest-api.md) (the HTTP fields).
