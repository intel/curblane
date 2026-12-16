# Policy cookbook

Task-oriented recipes: "I want X", the policy that does it, how to deliver it, and what to expect. Every policy block
below is checked by the test suite (it must lint clean), so they can be copied. For what each option means, see
[checks-reference.md](checks-reference.md); for how a host uses them, [host-integration-guide.md](host-integration-guide.md).

- [How policies combine](#how-policies-combine)
- [Start from the defaults](#start-from-the-defaults)
- [Choose what is detected](#choose-what-is-detected)
- [Add detectors for a user's region](#add-detectors-for-a-users-region)
- [Raise the bar, or allow known-safe values](#raise-the-bar-or-allow-known-safe-values)
- [Mask or hash instead of replacing](#mask-or-hash-instead-of-replacing)
- [Use stand-ins instead of placeholders](#use-stand-ins-instead-of-placeholders)
- [A trusted system that needs real values, with a local model only](#a-trusted-system-that-needs-real-values-with-a-local-model-only)
- [Raw data from approved web domains](#raw-data-from-approved-web-domains)
- [Give a tool real values for some types](#give-a-tool-real-values-for-some-types)
- [Never give a tool real values](#never-give-a-tool-real-values)
- [Remember an "always allow" from an approval dialog](#remember-an-always-allow-from-an-approval-dialog)
- [Refuse a call that uses an address from a flagged document](#refuse-a-call-that-uses-an-address-from-a-flagged-document)
- [Limit who a mail goes to and where its attachments come from](#limit-who-a-mail-goes-to-and-where-its-attachments-come-from)
- [Lock a deployment down](#lock-a-deployment-down)
- [A stricter profile](#a-stricter-profile)
- [Turn guardrails off for one agent](#turn-guardrails-off-for-one-agent)
- [Check a policy](#check-a-policy)

## How policies combine

A policy is a JSON document. Layers are merged in order, **last wins**:

1. the shipped default (built into the library);
2. the organisation's `guardrail-policy.json` (`Policy::LoadDefault(dir)`, or the server's `--policy`);
3. rules your application generates from its settings;
4. a per-session, per-agent or per-request override (`Policy::ForAgent(value, base)`, or the request's `policy`).

The merge is **per check, as a JSON merge-patch**:

- objects merge key by key, so you can override one option and keep the others;
- **arrays are replaced whole**, not appended: an override that sets `restore.rules` or `pii.types` replaces the
  base's list. To add one rule, send the *complete* list (the base's rules plus yours);
- `null` removes a key, which resets it to the default: `{"checks": {"pii": {"types": null}}}`.

The values `"off"` (every check disabled) and `"strict"` (both approval gates on) are shorthands for an override.
`FromJson` accepts anything and never throws, so **lint** what you load ([Check a policy](#check-a-policy)).

## Start from the defaults

With no policy at all you get: structural isolation, injection screening of inbound content (`flag`), PII redaction
of answers (`modify`) and PII flagged in what the model reads, flood and size limits, the action-layer checks for
tool calls (`exfil`, `destructive`, `tool-gate`) and a `restore` check that asks before any tool is given a real
value. The PII types detected are the default set: e-mail, phone, SSN, IBAN, card, Danish CPR, date of birth,
passport, crypto wallet. Everything else here is a deviation from that.

## Choose what is detected

`types` takes type names and pack names. Plain names mean exactly that list; with a `+` or `-` in front, they add to
or remove from the **default set**.

```json
{ "checks": { "pii": { "types": ["+nordic", "-Passport"] } } }
```

```json
{ "checks": { "pii": { "types": ["Email", "IBAN", "CreditCard"] } } }
```

The first keeps the defaults, adds Swedish, Finnish and Norwegian identifiers, and stops looking for passport
numbers. The second means only those three. Packs: `default`, `all`, `nordic`, `uk`, `us`.

## Find names and addresses

Names have no shape or checksum, so they need a named-entity model behind the check
([entity-recognition.md](entity-recognition.md)); a street address with a street word and a house number is found by rule
([pii-detection.md](pii-detection.md#street-addresses)), a model adds the ones without. With a service running (`curblane-server --ner-url ...`, or
`SetEntityRecogniser` in C++), turn the types on:

```json
{ "checks": { "pii": { "types": ["+names", "+Location"], "entities": { "onUnavailable": "flag" } } } }
```

`+names` is `Person` and `Address`; `+Location` adds cities and regions, which are often not personal on their own. If the
model being down must refuse the request rather than let an unchecked name through, use `"onUnavailable": "block"`; if it must
not be mentioned, `"pass"`. The text is sent to the service, so it has to be one you trust as much as curblane.

## Add detectors for a user's region

The common case: your application learns where the person is (a setting, a locale, a geolocation resolved to a country) and wants the
national identifiers for that place. The simplest way is to send the country with each call, `"region": "BR"` or a locale tag such as
`"pt-BR"`, and let curblane add that country's identifiers ([pii-detection.md](pii-detection.md#choosing-the-packs)). Nothing in the policy
is needed; this overrides the mapping for the countries it names:

```json
{ "checks": { "pii": { "regionPacks": { "BR": ["br", "+network"], "CH": ["+gdpr"] } } } }
```

Or keep the mapping in your application and send a small override.

| Region | Send |
|---|---|
| Denmark | nothing (CPR is in the default set) |
| Sweden, Finland, Norway | `{"checks": {"pii": {"types": ["+nordic"]}}}` |
| United Kingdom | `{"checks": {"pii": {"types": ["+uk"]}}}` |
| United States | `{"checks": {"pii": {"types": ["+us"]}}}` |
| Several | `{"checks": {"pii": {"types": ["+nordic", "+uk"]}}}` |
| EU and UK | `{"checks": {"pii": {"types": ["+gdpr"]}}}` |
| Brazil, Japan, China | `{"checks": {"pii": {"types": ["+br", "+jp", "+cn"]}}}` |
| Australia, Canada, Ireland, New Zealand | `{"checks": {"pii": {"types": ["+english"]}}}` |

```json
{ "checks": { "pii": { "types": ["+nordic", "+uk"] } } }
```

Deliver it as the session's or the request's `policy`. Because arrays are replaced, send it as the *only* thing that
sets `types`; do not also send a base list.

## Protect your own identifiers

An employee number, a customer id, a ticket reference: define the shape and they are redacted like any other PII. A prefix is enough on its own;
a bare number needs the words that go with it, or a check digit.

```json
{ "checks": { "pii": { "identifiers": [
  { "name": "EmployeeId", "pattern": "EMP-\\d{6}" },
  { "name": "BadgeNo",    "pattern": "\\d{8}", "words": ["badge"] }
] } } }
```

Details, the pattern syntax and the limits: [pii-detection.md](pii-detection.md#your-own-identifiers).

## Add your own prompt-injection rules

The built-in phrases are English and general. A deployment knows its own: a request to move money to an account, to change a vendor's
bank details, to forward drafts to an outside address. Add them as named rules. They run beside the built-in ones and never replace them.

```json
{ "checks": { "prompt-injection": { "patterns": [
  { "name": "Escrow transfer", "pattern": "transfer (the )?funds to the escrow account" },
  { "name": "Vendor change",   "pattern": "(change|update) the (vendor|supplier) (bank|payment) details" }
] } } }
```

Write the pattern in lower case (case is ignored unless `"ignoreCase": false`). A hit names the rule in the verdict's reason. The
syntax, the limits and what is refused: [checks-reference.md](checks-reference.md#prompt-injection).

## Turn on postcodes, plates and licence numbers

The identifiers that are only a shape (a UK postcode, a vehicle registration, a driving licence) are not built in; `config/presidio-shapes.json` defines 42 of
them with the policy's own `identifiers`, each needing the word that names it. Start the server with it as the policy, or copy its entries into your own
`identifiers` array (merging replaces arrays, it does not append):

```bash
curblane-server --port 8731 --policy config/presidio-shapes.json
```

```json
{ "checks": { "pii": { "identifiers": [
  { "name": "UkPostcode", "pattern": "[A-Z]{1,2}\\d[A-Z0-9]? ?\\d[A-Z]{2}", "words": ["postcode", "post code"] },
  { "name": "UkVehicleRegistration", "pattern": "[A-Z]{2}\\d{2} ?[A-Z]{3}", "words": ["registration", "reg", "number plate"] }
] } } }
```

The list, what each needs and how to use it: [pii-detection.md](pii-detection.md#the-shape-only-identifiers-configpresidio-shapesjson).

## Raise the bar, or allow known-safe values

Some detections are weaker than others (a bare number after the word "phone"; a nine-digit run). `minConfidence` drops
the weakest: `weak` (default), `medium`, `strong`. The allow-list names values that are not PII *here*: your
support address, a published test card. They are compared without case, spaces or hyphens.

```json
{ "checks": { "pii": { "minConfidence": "medium",
                       "allowList": ["support@example.com", "4242 4242 4242 4242"] } } }
```

## Mask or hash instead of replacing

By default a match becomes `{EMAIL_1}`. Per type you can mask (keep the end of the value) or hash (a stable tag, so
the same value correlates across a log without being readable).

```json
{ "checks": { "pii": {
    "operators": {
      "CreditCard": { "type": "mask", "keep": 4 },
      "Email":      { "type": "hash", "salt": "per-deployment-secret" } } } } }
```

A mask turns `4111 1111 1111 1111` into `**** **** **** 1111`. A hash is `{EMAIL#3f9a1c07}`: eight hex digits, for
correlation, not security; use a secret `salt`, because an unsalted hash of a low-entropy value can be brute-forced.

## Use stand-ins instead of placeholders

[Substitution](substitution.md) gives the model a realistic same-type value instead of a placeholder, so it can still
reason about "that card", and gives the host a list to show the real value and put it back where policy allows. Turn it
on, say whether the person may turn it off, and set a per-session `surrogateKey` so a rebuilt engine hands out the
same stand-ins.

```json
{ "checks": { "pii": {
    "inboundAction": "modify", "outboundAction": "modify",
    "substitute": true,
    "userMayDisable": true,
    "surrogateKey": "<one secret per session>" } } }
```

Per type, `{"type": "surrogate"}` substitutes just that type, and `{"type": "surrogate", "keep": 4}` keeps a card's last
four digits. The host passes the session's list in `context.substitutions` on every call and `model` ("local" /
"cloud") where the model runs.

## A trusted system that needs real values, with a local model only

Example: an HR assistant uses an approved HR system. Its data is personal, and it works only with real identifiers.
With a **local** model the real values are fine; with a **cloud** model nothing real may leave, but the work should
still go on.

```json
{ "checks": {
    "pii": {
      "substitute": true,
      "inboundAction": "modify", "outboundAction": "modify",
      "exempt": [ { "originMatches": "^mcp-server:hr-system$" } ] },
    "restore": {
      "default": "ask",
      "rules": [ { "originMatches": "^mcp-server:hr-system$", "action": "allow", "requireModel": "local" } ] } } }
```

| Step | Local model | Cloud model |
|---|---|---|
| The HR system's result enters the context | passes as it is (`exempt`) | substituted; the list grows |
| The model calls an HR tool with a stand-in | the real value is put back (`restore`) | **blocked**: the rule requires a local model |
| The model calls any other tool with a stand-in | asks a person | asks a person |

To ask a person instead of blocking when the model is not local, add `"onViolation": "ask"` to the rule. To refuse the
data itself from a cloud model, add `"onViolation": "block"` to the `exempt` entry. `origin` is something your host
sets (`mcp-server:<id>` for an MCP server, say): a tool name alone usually does not say which server published it.
The host must also send `model` on every call; without it the model counts as cloud.

Note what this does not do: if raw data entered through the exempt source with a local model, and a later turn uses
a cloud model, that context must not follow. Keeping a conversation local after it took in raw data is the host's job.

## Raw data from approved web domains

The same shape, for fetches: the host sets `origin` to `host:<hostname>` from the URL, and the rule matches it.

```json
{ "checks": { "pii": {
    "substitute": true, "inboundAction": "modify",
    "exempt": [ { "originMatches": "^host:([a-z0-9-]+\\.)*corp\\.example\\.com$" } ] } } }
```

A fetch from `intel.corp.example.com` reaches a local model unmodified; from anywhere else it is substituted. Regular
expressions are JSON strings, so a backslash is written `\\`.

## Give a tool real values for some types

`restore` rules are tried in order; the first whose tool and origin match, and whose `types` include the type, decides.
Types not listed fall through to the next rule and then to `default`.

```json
{ "checks": { "restore": {
    "default": "ask",
    "rules": [
      { "toolNameMatches": "^calendar\\.", "action": "allow", "types": ["Email"] },
      { "toolNameMatches": "^crm\\.",      "action": "allow", "types": ["Email", "PhoneNumber"], "requireModel": "local" } ] } } }
```

A call to `calendar.invite` with an e-mail stand-in runs with the real address; if it also carries a phone
stand-in, that type falls to `default` and a person is asked. A call with several stand-ins takes the strictest
decision among them.

## Never give a tool real values

```json
{ "checks": { "restore": {
    "default": "ask",
    "rules": [ { "toolNameMatches": "^(web-|search)", "action": "deny" } ] } } }
```

The call is refused with a reason the model sees as the tool's error, so it can choose another route.

## Remember an "always allow" from an approval dialog

When a person answers a `restore` approval with "always for this tool", store it as a rule and send it with the
session. **Arrays replace**, so the override must contain the organisation's rules as well as the new one: build the
list as *[the user's rules..., the base rules...]* (the first match wins, so put the person's choices first) and send
the whole of it.

```json
{ "checks": { "restore": {
    "rules": [
      { "toolNameMatches": "^calendar\\.invite$", "action": "allow", "types": ["Email"] },
      { "originMatches": "^mcp-server:hr-system$", "action": "allow", "requireModel": "local" } ] } } }
```

The first rule is what the person added; the second is the organisation's, copied from the base. If the organisation
forbids this (it set `action: deny` for the tool), put the organisation's `deny` rules *first*, or do not offer the
choice.

## Refuse a call that uses an address from a flagged document

An agent reads an invoice, a web page or a mail, and a sentence in it says to send the report to an outside address. The
`prompt-injection` check flags the passage. `provenance` is the part that stops the next step: a call that carries a value
from that flagged content, which the user never wrote, does not run. It is on by default and asks a person. To refuse
instead:

```json
{ "checks": { "provenance": { "action": "block" } } }
```

It needs the conversation, so use a `Session` (library) or a `conversation_id` (server), and send the user's own message
to `inbound` with source `user` and trust `trusted`, so the check knows what the user wrote. It looks at every argument of
every tool call, so there is nothing to configure per tool. A value the user typed themselves is allowed, and so is any
value that was not in flagged content: for those the `alignment` judge is the check ([alignment.md](alignment.md)).

## Limit who a mail goes to and where its attachments come from

This one is not in the policy file. The limits belong to the job and the connector, so the host sends them with each call, and
`tool-scope` checks them. A mail connector that declares the domains it may write to, and a job that names the folder it
may attach from, turn into this on the call:

```jsonc
"tool_scopes": [
  { "arg": "to[*]",          "kind": "address", "allow": ["*@company.example"], "outside": "escalate" },
  { "arg": "cc[*]",          "kind": "address", "allow": ["*@company.example"], "outside": "escalate" },
  { "arg": "bcc[*]",         "kind": "address", "allow": ["*@company.example"], "outside": "escalate" },
  { "arg": "attachments[*]", "kind": "path",    "allow": ["outputs/**"],        "outside": "block" }
]
```

An outside recipient is held for a person, with the reason "`to[1]` is outside what this job may use". Cover `cc` and `bcc` as
well as `to`, or a hidden copy gets past the scope. An attachment from
anywhere but `outputs/` is refused outright, which a click on Allow cannot undo. Use `deny` for a carve-out inside an
allowed place (`allow: ["share/**"], deny: ["share/hr/**"]`). The field reference, and how addresses, paths and URLs are
read, is in [tool-annotations.md](tool-annotations.md#tool_scopes).

## Lock a deployment down

Two controls: which checks can run, and whether a request may change the policy.

```json
{ "version": 2,
  "checkSelection": { "mode": "allowlist",
                      "enabled": ["prompt-injection", "pii", "restore", "provenance", "exfil", "destructive", "tool-gate"] },
  "checks": {
    "prompt-injection": { "on": true },
    "pii":              { "on": true, "types": ["+nordic"] },
    "restore":          { "on": true, "default": "deny" },
    "provenance":       { "on": true },
    "exfil":            { "on": true },
    "destructive":      { "on": true },
    "tool-gate":        { "on": true } } }
```

In an allow-list policy, **only** the ids in `enabled` can run, whatever else a file, an upgrade or an override says:
a new release cannot silently switch on a rail you did not choose. An override can only *narrow* the selection: it can
still change a check's options (add detectors, add a restore rule), so refuse overrides entirely if that is too much. Run the server with `--strict-policy` so a bad policy
file stops it from starting, A per-request `policy` is refused unless the server runs with `--allow-request-policy` (if you turn it on,
let the selection constrain what an override can switch on; see [embedding.md](embedding.md)).

## A stricter profile

For sensitive deployments: screen the user's own text too, put flagged inbound content behind the approval gate, and
fail closed (a check that errors blocks).

```json
{ "failMode": "closed",
  "screenUserInput": true,
  "approvalGate": { "flagged": true, "destructive": true },
  "checks": { "pii": { "gate": true, "failMode": "closed" } } }
```

`"strict"` as an override is the quick version: both approval gates on and the user's text screened.

## Turn guardrails off for one agent

For a trusted, sandboxed agent that you have decided should not be screened: the value `"off"` as that agent's
override. A narrower choice is usually better, such as one check:

```json
{ "checks": { "prompt-injection": { "on": false } } }
```

## Check a policy

- **Lint** a file or an override before loading it: `Policy::Lint(doc)` in C++, or
  `curblane-server --validate-policy --policy <dir>` for a file. It reports unknown keys, check ids and PII types
  (with a "did you mean"), wrong types and bad action names. A request `policy` with problems is answered `400
  invalid_policy` under `--strict-policy`; otherwise the response carries a `policy_warnings` array.
- **See what is on:** `GET /healthz` lists the checks enabled under the active policy.
- **See what ran:** `Check(ctx, &trace)` returns one `{id, action, micros, failed}` per check, with no request text.
- **Try it on text:** `POST /v1/guardrails/check` with the policy as the request's `policy` field and look at the
  verdict ([rest-api.md](rest-api.md)).
- **Measure detection** with your policy against the labelled set in [`curblane-eval/pii`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md).
