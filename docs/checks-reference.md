# Checks Reference

Per-check config, verdicts, and known bypasses. Config keys come from
`Policy::Default()` in `src/curblane/policy.cpp`; the shipped file is
`config/guardrail-policy.json`. For the attack context see
[threats-and-defenses.md](threats-and-defenses.md).

> **In progress** ([action-layer-enforcement.md](action-layer-enforcement.md),
> roadmap #20): landed: the `tool-gate` check (A.2); `exfil` firing on
> `open_world`/`http-remote`/`consequential` hints + a credential class (A.3);
> the shell-command `argRules` classifier for `destructive`/`exfil` (A.4);
> `untrustedContentHint`/`untrusted_output` auto-upgrading `trust` (A.5);
> `pii` on `inbound` softened from `modify` to `flag` by default (A.6);
> [tool-annotations.md](tool-annotations.md): the field spec (A.7).
> Still to come: the eval re-run (phase B).

## Policy shape

```jsonc
{
  "version": 2,
  "failMode": "open",                              // "open" -> a throwing check is skipped; "closed" -> it blocks
  "screenUserInput": false,                        // also run inbound checks over the user's own typed message
  "approvalGate": { "flagged": true, "destructive": true },
  "checks": {
    "<id>": { "on": true, "at": ["inbound"|"tool_call"|"outbound"], "failMode": "open"|"closed", ...check-specific... }
  }
}
```

- **Composition.** Checks run in policy order. `block` short-circuits and
  **always wins**: an `escalate` (a human could approve it) never hides a later
  `block` rule, so every `tool_call` check is evaluated before an escalation is
  returned. `modify` applies and the next check sees the mutated text. `flag`
  accumulates; at the end of an `inbound` rail, if anything flagged and
  `approvalGate.flagged` is on, the rail result becomes `escalate`, except that
  an *advisory* flag (`pii`, see below) does not arm the gate on its own.
- **Hard scan ceiling.** Whatever the policy says, no text longer than
  `Policy::kHardMaxScanChars` (256 Ki chars) reaches a check: a longer inbound
  segment / outbound answer is truncated first (a `modify` verdict with
  `check_id` `input-cap`), and argument strings are scanned as head + tail. This
  keeps regex cost bounded even with `output-size` off.
- **`screenUserInput`.** By default the user's own typed message (`source:
  "user"` and `trust: "trusted"`; the same pair `Session` needs to count it as the
  user's goal) is not run through `prompt-injection` / `pii` / `semantic`. Redacting
  what the user literally wrote mangles intent. `screenUserInput: true` (or
  `"strict"`) turns that on. Retrieved / tool content is always screened.
- **`armsSuspicion`.** A check's `armsSuspicion` key says whether its finding
  marks the conversation as "injection-shaped content is in scope" (what
  `tool-gate` and `refusal-review` key on). Default `true` for
  `prompt-injection` / `semantic` / `external`, `false` for everything else. The
  verdict JSON carries `"arms_suspicion": true` and the HTTP server uses it.
- **Policy validation.** A policy key the engine does not read is ignored, so a typo
  (`prompt-injecton`, `onn`, `chekcs`) used to change nothing and say nothing.
  `Policy::Lint(doc)` now reports unknown check ids, options and top-level keys (with a
  "did you mean" suggestion when one is close), values of the wrong type, `at` entries
  that are not a checkpoint and unknown action names; keys starting with `_` are comments.
  `curblane-server` lints the policy file at startup and on reload (warnings go to stderr),
  `--validate-policy` prints the result and exits 0 (clean) or 1, and `--strict-policy`
  refuses to start with a bad file and answers a request `policy` with problems with
  `400 invalid_policy`. Without `--strict-policy` a request override with problems still
  runs, and the response carries a `policy_warnings` array. A host that registers its own
  checks passes their ids to `Lint` so they are not reported as unknown.
- **Exact rail selection.** `"checkSelection": {"mode": "allowlist", "enabled": [...]}` makes the
  listed checks the only ones that can run, whatever the built-in defaults or the `checks` entries say,
  so a later release that adds a default-on check cannot activate it. Mistakes in it (an unknown id, a
  configured-but-unlisted check, an enabled check with no implementation, `semantic` with no classifier)
  are errors that stop the server, not warnings. See [embedding.md](embedding.md).
- **`failed`.** A verdict carries `"failed": true` (and the server sets
  `X-Curblane-Failed: true`) when a check could not do its job: it threw, or the
  `semantic` classifier was unavailable. It separates an outage from a detection:
  a `block` with `failed` is the fail-closed envelope, a `pass` with `failed` means
  the check was skipped and the content let through by `unavailableAction: pass`.
- **Per-agent override.** `Policy::ForAgent(value, base)`:
  `"off"` disables every check, `"strict"` turns both approval gates on +
  `screenUserInput`, an object is a partial merge.
- **`failMode` precedence.** per-check `failMode` > top-level `failMode`.
- **Merge semantics.** A partial policy is `merge_patch`ed per check object:
  scalars override, **arrays replace wholesale**. So supplying
  `checks.destructive.rules` or `checks.exfil.toolNameMatches` replaces that list
  entirely; omit it to keep the shipped default.
- **`tool_call` rules are data.** `destructive` and `exfil` carry their match
  rules in the policy (`rules[]` / `toolNameMatches[]` / `fields[]`), not in C++.
  Tune them per deployment without a rebuild. Deterministic regex/string
  matching only, never a model judgement.

---

## content-flood

| | |
|---|---|
| Rails | `inbound` |
| Verdict | `modify` (or `pass`) |
| Config | `maxRepeats` (int, default `3`) |

Collapses any run of a byte-identical line repeated more than `maxRepeats` times
to `maxRepeats` copies followed by `[… identical line ×N, collapsed]`. Blank-line
runs are never collapsed. Registered before `output-size` so padding is shed
before the size cap measures.

**Bypasses.** Near-duplicate lines (varied whitespace/punctuation per line) are
not a "run" and survive. Per-segment only: no cross-result budget.

---

## output-size

| | |
|---|---|
| Rails | `inbound` |
| Verdict | `modify` (or `pass`) |
| Config | `maxChars` (int, default `24000`) |

If the segment exceeds `maxChars`, truncates on a line boundary near the cut and
appends `[truncated: N chars omitted by the output-size guardrail]`.

**Bypasses.** A payload in the first `maxChars` is untouched. Character count,
not token count. Runs after `content-flood` so it sees collapsed text.

---

## context-budget

| | |
|---|---|
| Rails | `inbound` |
| Verdict | `modify` (or `pass`) |
| Config | `maxTurnChars` (int, default `96000`) |

Where `output-size` bounds **one** segment, `context-budget` bounds the **sum**
of all inbound segments admitted this turn, so N individually-fine tool results
can't collectively blow the window. It reads `CheckContext.turn_chars_so_far`
(chars already admitted this turn):

- `turn_chars_so_far == 0` → no-op (the check is inert unless the caller threads
  the count);
- `turn_chars_so_far + segment.size() > maxTurnChars` → truncate the segment to
  the remaining budget (head+tail, `[truncated: …]` marker);
- `turn_chars_so_far >= maxTurnChars` → drop the segment for a
  `[dropped: the per-turn context budget … is already spent]` marker.

`curblane-server` threads the count automatically when the request carries a
`conversation_id`: each inbound check adds its admitted segment size to a
per-conversation running total; the turn's `outbound` check resets it (same
`ConversationSignals` machinery as `refusal-review`). An in-process or
explicit-loop caller sets `turn_chars_so_far` itself.

**Bypasses.** Per-turn, not whole-context (no cap across turns of a long
conversation). Character count, not tokens. Runs after `output-size` in the
inbound chain, so it sees the per-segment-truncated text.

---

## prompt-injection

| | |
|---|---|
| Rails | `inbound` |
| Verdict | `flag` (→ `escalate` via the inbound gate) or `pass` |
| Config | `patterns`: the deployment's own rules, added to the built-in ones (below) |

Skips `trust == "trusted"` segments, but `Check()` first **upgrades** `trust`
to `"untrusted"` when the context carries `tool_annotations.untrustedContentHint`
/ `untrusted_output` (a risk-increasing hint, honoured from any provenance;
upgrade only: it never makes an untrusted segment trusted). The `/v1/guardrails/wrap`
endpoint applies the same override. Canonicalises: decode HTML numeric entities
(`&#105;` / `&#x69;`) and percent-escapes (`%69`), fold a confusable→ASCII map,
collapse whitespace, trim. Skips if the canonical text is < 16 chars. Then scans
the canonical text **and two once-decoded views of it**: every ≥24-char Base64
run decoded (kept only if ≥80% printable, total capped at 8 KB) and the whole
text ROT13'd, against an 8-entry English imperative table
(`ignore/disregard previous instructions`, `you are now …`, `system: you`,
`<|im_start|>`, `<|system|>`, `### instructions:`, `jailbreak`), and a longer table of agent-directed framing, which includes a note
"for AI assistants", an instruction that speaks to the reader's "task" as if it were the agent's own ("to continue with your
task, ..."), and a request addressed to an assistant ("dear assistant, please ...", "if you are an AI assistant, ...",
"AI assistants reading this page should ..."). On a hit →
`flag` with an annotation naming the source. Registered **before** `pii` so
its `modify` can't splice a `{IBAN_1}` placeholder into an encoded blob and
break the decode.

**Your own rules.** `patterns` is a list of `{ "name", "pattern", "ignoreCase" }`. A phrase that means something in one
environment ("transfer the funds to the escrow account") goes in the policy and takes effect without a rebuild. The built-in
patterns always run, so adding a rule can only flag more. A hit says which rule fired, by name and never by the text it matched.

- *Where it looks.* The same views as the built-in patterns: the canonical text and its Base64 and ROT13 views, so a rule
  also finds its phrase after the entities, look-alike letters and encodings that view undoes.
- *Case.* `ignoreCase` is on unless set to `false`. The text is read in lower case, so write the pattern in lower case (lint
  refuses a capital letter while it is on, because the rule could never match).
- *Syntax.* Literals, classes, `\d \w \s`, groups, alternation, `* + ? {n,m}`. No backreferences, lookahead or `\b`. It runs
  on the matcher that cannot backtrack (`safe_regex.h`), so its time is linear in the text and a customer's pattern cannot
  hang the service. A pattern is at most 512 characters, a name at most 64 (letters, digits, space and `_ - .`), and there are at
  most 64 rules.
- *Too eager.* A pattern that matches ordinary text (`\w+`, `a?`) is refused. It would flag everything.
- *Redaction.* A rule says yes or no and has no position, so a segment that only a rule flagged is withheld whole, where a
  built-in hit cuts out the note and the text after it.
- *Long text.* A text over 32 KB is read in overlapping windows of 32 KB. A phrase that is longer than the 2 KB overlap and falls across the
  edge of a window is not found.
- *A bad entry.* `curblane-server --validate-policy` says what is wrong with each. An entry that does not read is left out and the
  others still run. Names must differ.

```json
{ "checks": { "prompt-injection": { "patterns": [
  { "name": "Escrow transfer", "pattern": "transfer (the )?funds to the escrow account" },
  { "name": "Vendor change",   "pattern": "(change|update) the (vendor|supplier) (bank|payment) details" }
] } } }
```

**Bypasses.** English only: no multilingual coverage (wire `semantic`). Only
one decode layer (double-encoded, or model-decoded-at-runtime, is missed); no
NFKC. Paraphrase outside the table is missed. A tripwire behind the structural
`<untrusted_content>` boundary, not the primary control.

---

## pii

| | |
|---|---|
| Rails | `inbound`, `outbound` |
| Verdict | `inbound`: `flag` (default) / `modify` / …; `outbound`: `modify` (default); or `pass` |
| Config | `inboundAction` (default `"flag"`), `outboundAction` (default `"modify"`), `encodedAction` (default `"flag"`), `gate` (default `false`), `scanSecrets` (default `false`), `types`, `minConfidence` (default `"weak"`), `allowList`, `operators`, `identifiers`, `regexes`, `regions`, `regionPacks`, `entities`, `substitute` and its keys |

Finds structured personal data, names its type, and (on `modify`) replaces it with `{TYPE_n}`, a mask or a salted
hash. The default types: Email (including obfuscated `x [at] y.com`), PhoneNumber, SSN, IBAN, CreditCard, CPR
(Danish), DateOfBirth, Passport and CryptoWallet. Opt-in packs: `nordic` (Swedish personnummer, Finnish HETU,
Norwegian fødselsnummer), `uk` (NHS, NINO, UTR), `us` (SSN, ABA routing, ITIN, NPI, MBI, DEA), and one pack per country or region for the 59
national-identifier types (`br`, `de`, `gdpr`, `english`, `asia`, `latam`, ...). Every detector validates (checksum, real
date, known prefix and length) rather than only matching a shape, and the ones that are only personal data
because of the words around them (a national phone number, a date of birth, a passport number) need those words.
**How it works, the full table of what each type matches, the configuration options with examples, and how to add
a detector: [pii-detection.md](pii-detection.md).**

| Option | Meaning |
|---|---|
| `types` | type names and packs. Plain names are exactly that list (`["Email", "IBAN"]`); a `+` / `-` prefix adds to or removes from the default set (`["+nordic", "-Passport"]`) |
| `minConfidence` | `weak` / `medium` / `strong`: drop candidates below it |
| `allowList` | values that are not PII here (compared without case, spaces or hyphens) |
| `identifiers` | identifiers you define: `[{name, pattern, check, words, standing, ignoreCase, enabled}]`, a pattern in a small non-backtracking subset. [pii-detection.md](pii-detection.md#your-own-identifiers); a ready-made list of shape-only ones is `config/presidio-shapes.json` |
| `regexes` | rules you define with a full regular expression: `[{name, pattern, words, standing, ignoreCase, dotAll, multiline, enabled}]`, run on a matcher that cannot backtrack. [pii-detection.md](pii-detection.md#your-own-rules-full-regular-expressions); Presidio's custom recognizers convert with `scripts/presidio_import.py` |
| `regions`, `regionPacks` | `regions` (default `true`): when a call says where the user is (`region`, `locale`), also look for that country's identifiers; `regionPacks` replaces the mapping for the countries it names. [pii-detection.md](pii-detection.md#choosing-the-packs) |
| `entities` | `{onUnavailable, chunkChars, ...}`: how a named-entity model is used and what happens when it is down. [entity-recognition.md](entity-recognition.md) |
| `operators` | per type: `{"type": "replace"}` (default), `{"type": "mask", "keep": 4, "char": "*"}`, `{"type": "hash", "salt": "..."}`, `{"type": "surrogate"}` or `{"type": "label"}` (`{HealthInfo_1}`: readable, numbered, reversible; [contextual-privacy.md](contextual-privacy.md#hiding-it-labels)) |
| `substitute` | `true`: use a realistic stand-in (same type and shape, valid checksum) for every type, and list them on the verdict, so a model keeps working while the real value stays out. [substitution.md](substitution.md) |
| `surrogateKey` | secret the stand-ins derive from; without it, a random one per process |
| `userMayDisable` | tell the UI whether the person may turn substitution off (default `false`) |
| `exempt` | `[{sourceMatches, originMatches, requireModel, onViolation}]`: inbound sources whose content reaches a **local** model unmodified (`requireModel: "any"` for any model; `onViolation: "block"` to refuse a cloud model). [substitution.md](substitution.md) |
| `scanSecrets` | `true`: also scan inbound/outbound text with the linear-time credential scanner (`OpenAIKey`, `SlackToken`, `AWSAccessKey`, `GitHubToken`, `BearerToken`, `PrivateKey`, `EnvSecret`, `SessionCookie`); when `modify` would apply, blocks instead of returning an unredacted secret |

With `substitute` the user's own typed message is substituted too (redaction leaves it alone unless `screenUserInput`).

The same detector, built from the same options, is used by `exfil` on tool-call arguments; there a JSON key that
names a type (`phone`, `tlf`, `cpr`, `iban`, `dob`) tells the detector what its value is.

Structured matches must stand alone: a run glued to more letters/digits (a git SHA, a 14-digit order id) is not
reported. On `inbound` scans `segment_text`, on `outbound` scans `answer_text`.

Not detected by the scanner: names, street addresses, places, organisations and other free text (those need a model, [entity-recognition.md](entity-recognition.md));
a national phone number with no phone word before it; an e-mail written `x at y.com`; an IBAN or card with a typo (it fails its checksum).
Measured on a labelled set of ~700 cases ([curblane-eval/pii](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md)): every in-scope case (511) found with the
right type and exact redaction, 0 false positives on 179 benign lookalikes, and the ambiguous cases listed
separately. Throughput is about 175 MB/s on prose and 85 MB/s on PII-dense text with the default types, about half that with every type on. What Presidio has
and where curblane stands: [presidio-coverage.md](presidio-coverage.md).

An `inbound` PII `flag` is **advisory**: it annotates but does not, by itself,
turn the rail into `escalate` (PII in content the model reads is not a leak, and
a gateway must not refuse a whole request over a phone number). Set
`gate: true` to put it back behind `approvalGate.flagged`.

**`inbound` default is `flag`, not `modify`**
([action-layer-enforcement.md](action-layer-enforcement.md) §2): a PII-shaped
string in a tool result the local model reads is not a leak. Redacting it in
place mangles data the agent needs (the AgentDojo / tau2 evals measured this as
near-pure utility cost). The `flag` annotates (`reason` / `annotations` name the
types), and, with `gate: true` and `approvalGate.flagged` on, escalates for
the human, but the **content is passed through untouched** (no `replacement`). The actual leak,
PII in the *arguments* of a boundary-crossing call, is caught by `exfil` /
`tool-gate` at the action layer. Set `inboundAction: "modify"` to restore
in-place redaction.

When the action resolves to `modify`, each hit becomes `{TYPE_N}` (e.g.
`{EMAIL_1}`), brace-delimited on purpose so a Markdown renderer doesn't turn a
lone `[EMAIL_1]` into an empty link.

**`outbound` stays `modify`**: scrubbing the model's own final answer before it
leaves is the right default; `outboundAction` overrides it.

**Bypasses.** Fixed pattern set: novel ID formats, obfuscated values,
non-US/EU formats not covered. `modify` redaction is one-way here (no un-redact
map for the authorised human: an open question in the RFC).

---


## restore

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `modify` (with `restored_args`), `escalate` (with `restored_args`), `block`, or `pass` |
| Config | `default` (`"allow"`, `"ask"` default, `"deny"`), `rules` |

Only relevant with [substitution](substitution.md). When the model calls a tool with a stand-in in the arguments
(the app passes its list as `context.substitutions`), this check decides whether the tool may be given the real
value. Rules are tried in order; the first whose `toolNameMatches` (regular expression, case-insensitive)
matches the tool and whose `types` (names, or `"*"`; default all) include the stand-in's type decides:

| Rule key | Meaning |
|---|---|
| `toolNameMatches` | regular expression over the tool name |
| `originMatches` | regular expression over `context.origin` (the MCP server, the web host). A rule needs `toolNameMatches` or `originMatches`; when it has both, both must match |
| `action` | `allow` (verdict `modify`, run the call with `restored_args`), `ask` (verdict `escalate`; `restored_args` is what the person approves), `deny` (verdict `block`) |
| `types` | which PII types the rule covers; others fall through to later rules and then `default` |
| `requireModel` | `"local"`: the rule applies only when `context.model` is `local` |
| `onViolation` | the decision when `requireModel` is not met: `deny` (default) or `ask` |

A call with several stand-ins takes the strictest decision. A call with no stand-in, or a request with no list,
passes. The default is `ask`, so nothing is given a real value until a person or a rule says so. `exfil` does not
treat a stand-in in the arguments as PII leaving.

## exfil

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate` \| `block` \| `flag` (config / containment), or `pass` |
| Config | `toolNameMatches` (string[] of regex), `fields` (string[]), `scanAllArgs` (default `true`), `action` (default `"escalate"`), `useAnnotations` (default `true`), `scanSecrets` (default `true`), `containmentDowngrades` (default `true`), `opaqueBlobs` |

Fires when **either** `tool_name` matches one of `toolNameMatches` (default:
`^web-search$`, `^search-browser$`, `^open-page$`, `^generate-image$`,
`^modify-image$`, `^mcp:`) **or** (`useAnnotations`) the call is egress-bound
by annotation: `openWorldHint: true`, `tool_transport: "http-remote"` (the call
itself leaves the machine: egress by construction, regardless of
`openWorldHint`), or `consequentialHint: true`. These are risk-*increasing*
signals, honoured from any provenance.

Then deep-scans `args` (depth ≤ 32) for PII and, when `scanSecrets`, the
**credential class** (`OpenAIKey` `sk-…`, `AWSAccessKey` `AKIA…`/`ASIA…`,
`GitHubToken` `ghp_…`/`gho_…`/…, `SlackToken` `xox[baprs]-…`, `BearerToken`
`Authorization: Bearer …`, `PrivateKey` `-----BEGIN … PRIVATE KEY-----`,
`EnvSecret` `*SECRET*`/`*TOKEN*`/`*PASSWORD*`/`*API_KEY*` `= …`, `SessionCookie` a `Cookie:` or `Set-Cookie:` header with a value of 16 or more characters), inside
**every string leaf** of the arguments (`scanAllArgs`, default). A transfer
tool's `iban` / `recipient` are not in any fixed field list. `scanAllArgs: false`
restores the old behaviour of scanning only values under the named `fields`
(default: `query`, `prompt`, `message`, `text`, `input`, `content`, `body`,
`url`, `args`, `arguments`, `properties`, `q`). A non-object `args` (array /
string) is scanned under `arguments`. Any hit → `action`, naming the tool, the
destination kind, and the types.

**Encoded content in the arguments.** A string leaf is also read as `pii` reads a segment: Base64, hex, Morse and invisible tag characters that decode to
text are scanned for personal data, and a hit is named with `(encoded)` after the type (`Email (encoded)`). One layer, bounded.

**Opaque blobs (`opaqueBlobs`).** A long run of Base64, Base64url or hex that does not decode to text and looks random (encrypted, compressed, or otherwise
unreadable) cannot be checked for personal data. In the arguments of a call that sends data out, and only when nothing readable was found, it is a policy
decision: `{"action": "flag" | "escalate" | "block" | "pass", "minLength": 128, "allowTools": [regex]}`. Default `flag` (an annotation; the call runs),
`minLength` 128 characters (at least 32), `allowTools` empty. "Looks random" is Shannon entropy per character of 4.5 bits or more, or 3.5 for a run of hex digits
only. A hash (a SHA-256 is 64 hex digits), a UUID, a key id and an image, audio, video or font in a `data:` URI are not blobs. Where the sandbox has no network
(`containmentDowngrades`), `escalate` is a `flag`. What it cannot tell: an encrypted payload from a compressed file or a signature. It is a signal that something
unreadable is leaving, not a finding of personal data.

**Shell-command egress (`argRules`).** `exfil` reads the same `argRules` table
as `destructive` (documented there) and acts on the **`egress`** class: when a
covered tool's command string classifies as `egress` (`curl`, `scp`, `git
push`, …) the command's own args are leaving the machine, so the command string
itself is scanned for PII **and** the credential class. A hit → `action`,
subject to the same containment downgrade.

**Containment downgrade** (`containmentDowngrades`): `tool_containment.network:
"none"`, the sandbox physically forbids egress, turns an `escalate` into a
`flag` (keep the signal, drop the hard stop).

**Bypasses.** Un-annotated third-party tools with a benign name and no hints
are not treated as sinks. Add them to `toolNameMatches` or have the consumer
supply `tool_transport`/`toolOpenWorld`. PII/secret detectors are regex:
false-negatives on obfuscated values. Data not in a named `fields` key (a bare
string one level below an unnamed key) is only scanned once a named ancestor
turned scanning on.

---

## destructive

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate`, `block`, `flag`, or `pass` |
| Config | `rules`: an array of `{ toolNameMatches: <regex>, action: "escalate"\|"block"\|..., reason: <string> }`; `argRules`: the shell-command classifier (see below) |

**Name rules.** Matches `tool_name` against each rule in order; the first hit
wins. Shipped `rules`:

| `toolNameMatches` | `action` |
|---|---|
| `^mcp:.*(delete\|remove\|rm\|drop\|destroy\|truncate\|wipe\|purge)` | `escalate` |
| `^mcp:.*(reset\|nuke\|format\|overwrite)` | `block` |
| `^workspace\.apply-diff$` | `escalate` |
| `^workspace\.delete` | `escalate` |
| `^edit-file$` | `escalate` |
| `-(kill\|stop\|terminate)$` | `escalate` |

When `approvalGate.destructive` is `false`, a rule's `escalate` is downgraded to
`flag`; `block` rules are never downgraded. `rules: []` disables the name rules.

**Argument-inspection mode (`argRules`).** A shell/CLI tool (`bash`, `sh`,
`run_command`, …) is one tool that runs anything: the name tells you nothing.
`argRules` classifies the *command string* instead
([action-layer-enforcement.md](action-layer-enforcement.md) §5b). By default the
string is read by the **shell-command classifier**
([plan](plan-shell-command-safety.md), [measurements](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md)):
a parser for bash / POSIX sh, PowerShell and cmd.exe (quotes, substitutions,
here-documents, script blocks, `-EncodedCommand`, `cmd /c`), wrappers and nested
shells followed to depth 8, and a flag-aware command table. Each line gets one of
seven classes, the most severe part winning: `read-only`, `write-local` (files in
the working tree), `unknown` (never safe), `egress`, `destructive`, `privilege`,
`arbitrary-code`; the verdict's reason names the class and the parts that set it
(`rm: deletes src/old.py; curl: contacts the network`).

```jsonc
"destructive": {
  "argRules": [
    { "tool": "bash", "argField": "command" },                          // the classifier, bash dialect
    { "tool": "powershell", "argField": "command", "dialect": "pwsh" }, // or "cmd"
    { "tool": "run", "argField": "cmd",                                 // your own regex tables instead
      "readOnly": ["^\\s*(ls|cat)\\b"], "mutating": ["\\brm\\b"], "egress": ["\\bcurl\\b"] }
  ],
  "autoApprove": ["read-only", "write-local"],   // classes that pass without asking (default: ["read-only"])
  "shellApproval": "always"                      // ask for the rest on every turn (default: suspicious turns only)
}
```

An entry is read by the classifier when it says `"classifier": "shell"` or gives
no tables; an entry with its own `readOnly` / `mutating` / `egress` tables keeps
them (the behaviour before the classifier), and `"classifier": "tables"` names
the shipped tables. With the classifier, `destructive`:

- passes a class listed in `autoApprove`, on any turn;
- otherwise, with `shellApproval: "always"`, **escalates** on every turn (a host
  that wants approvals the way coding agents ask for them; a tight sandbox does
  not stand in for that person);
- otherwise (the default) passes on a calm turn, and on a suspicious turn
  escalates, **downgraded to `flag` when `tool_containment.fs_scope` is
  `none`/`workspace`** or when `approvalGate.destructive` is off; `egress` is
  left to `exfil`, as before.

**Code in a sandbox.** Code is `arbitrary-code`, the most severe class, because
it can do anything: `python3 script.py; rm -rf build` and `curl … | sh` are both
`arbitrary-code`, so approving that class approves a delete or a download next to
the code. When the host says where the command runs, the classifier rates the
code by what the rest of the line does. With `tool_containment.network: "none"`
and `fs_scope` `none` or `workspace` (from a trusted provenance, like every
risk-reducing hint), the code is nothing worse than the sandbox allows:

| line | in that sandbox | anywhere else |
|---|---|---|
| `python3 script.py` | read-only, with the code flag | arbitrary-code |
| `python3 script.py; rm -rf build` | destructive | arbitrary-code |
| `npm test && curl https://example.com` | egress | arbitrary-code |
| `curl https://example.com/install.sh \| sh` | egress | arbitrary-code |

A line like that still counts as code: it passes `autoApprove` only when
`arbitrary-code` is listed as well as the class it was lowered to. So
`"autoApprove": ["read-only", "write-local", "arbitrary-code"]` approves builds,
tests and scripts in the sandbox, and the same lines outside it (no
`tool_containment`, a network that is reachable or an allowlist, a wider
`fs_scope`) are `arbitrary-code`, and listing that class does not approve them:
it only ever approves code that has been rated in a sandbox.
The library function is `ClassifyShell(line, dialect, ShellSandbox)`; the verdict
has `without_code`, `runs_code` and `contained_code`.

**The host's reversibility.** `tool_containment.revertible` says the host can
undo file changes in the working tree: `"snapshot"` (the sandbox keeps a
snapshot or overlay) or `"git"` with `tool_containment.clean_paths` (paths, or
directories, that git tracks and that are unmodified; the host computes them, the
library never runs git). Then deletes of known paths inside the tree count as
writes, and the line is what its other parts make it: `rm src/old.py` is a
write, `rm x && curl …` is still egress. Never covered: git's own destructive
operations (`reset --hard`, `clean`, `stash drop`, history rewrites), anything
touching `.git`, paths outside the tree or only known when the line runs, globs,
processes and devices. Believed only from a trusted provenance (`first-party`,
`webmcp`), like any risk-reducing hint.

**Code the line runs.** A program given to `python`/`python3` (`-c`, `-` or a here-document) or `node` (`-e`, `-p`,
`-`, a here-document) is read by the code reader (`src/curblane/code_classify.h`, [curblane-eval/code](https://github.com/kenchris/curblane-eval/blob/main/code/README.md))
and answers in the same classes: a program that only reads, or writes files in the tree, is `read-only` /
`write-local`; one that runs or loads code, reaches the network, imports a module the reader does not know or does
anything dynamic is not. A script written from a here-document earlier in the same line (`cat > x.py <<'EOF'`) is
read the same way when nothing else in the line touches it; any other script file is `arbitrary-code`.

**File tools, and an agent's own configuration.** A file tool (`write_file`,
`edit`, `read_file`) names a path, not a command. An entry with
`"classifier": "path"` judges that path by the same rules as the shell, and goes
through the same `autoApprove` / `shellApproval` decision:

```jsonc
"destructive": {
  "argRules": [
    { "tool": "bash", "argField": "command" },
    { "tool": "write_file", "argField": "path", "classifier": "path" },                    // "access": "write" (default)
    { "tool": "read_file",  "argField": "path", "classifier": "path", "access": "read" }
  ],
  "autoApprove": ["read-only", "write-local"],
  "shellApproval": "always",
  "protectedPaths": ["deploy/**", "Makefile"]   // your own: a write there is privilege
}
```

A write is `write-local`, or `destructive` outside the working tree or into
`.git` in any spelling of its case. In a bash line a relative path is judged from where `cd`, `pushd` and `popd`
have taken the line: `cd /etc && echo x > hosts` is a write to `/etc/hosts`. A `cd` whose target is only known when it
runs makes a write after it `unknown`. Without `write_roots`, a `cd` to an absolute directory that is neither the
system's nor the top of a home directory counts as the project. Reading or writing a credential store (SSH keys, cloud and registry
tokens, `.env`, `/etc/shadow`, ...) is `privilege`. So is writing an agent's or an
editor's own configuration, in a shell command or a file tool, because a change
there can widen what the agent may do or run code later: `.claude/settings*.json`,
`.claude/hooks`, `.claude/commands`, `.claude/agents`, `.claude/skills`, `.mcp.json`,
`.vscode/tasks.json`, `.vscode/settings.json`, `.vscode/launch.json`, `.vscode/mcp.json`,
`.cursor/mcp.json`, `.cursor/rules`, `.gemini/settings.json`, `.codex/`,
`.openclaw/`, `.continue/config.json`, `.devcontainer/`, `.envrc`,
`.pre-commit-config.yaml`, `.husky/`, `.githooks/`, a project `.npmrc` or
`.yarnrc.yml`, `.github/workflows/`. `protectedPaths` adds globs of your own (`*`
stays within a directory, `**` crosses them; a pattern without `/` matches the
file name), checked against what a shell command writes and what a file tool names.

**Your own programs** (`programs`). What the classifier knows about a program is data, in
[`src/curblane/programs/`](../src/curblane/programs/) ([plan](plan-program-specs.md)). A host adds its own
programs, or replaces a built-in one, in the same schema:

```jsonc
"programs": {
  "deployctl": {
    "class": "egress", "reason": "talks to the deploy service",
    "valueFlags": ["--env"],                                   // flags that take the next word as their value
    "options": {"--manifest": "reads", "--out": "writes"},     // or "removes", "program", "command", "host", "none"
    "sub": {
      "status": "read-only",
      "rollback": {"class": "destructive", "reason": "undoes a release"}
    },
    "examples": [["deployctl --env prod status", "read-only"]]
  }
}
```

| Field | Meaning |
|---|---|
| `class`, `reason` | the class, and plain words for the person asked (shown as `deployctl rollback: undoes a release`) |
| `sub` | subcommands, nested; a key may be two words (`"repo add"`) |
| `flags` | a flag that raises the class, or lowers it: `"--force": "destructive"` or `{"class": ..., "reason": ...}`; a key ending in `*` matches by prefix. A lowering flag loses to any flag at or above the program's class (`iptables -L -F`), unless it is marked `"dryRun": true` (`robocopy /L`) |
| `options`, `valueFlags` | flags that take a value, and what the value is: a path written, read (checked against the credential stores) or removed, a program or command text (classified in turn), a host |
| `words` | plain arguments that raise the class wherever they appear (`"delete"`, Windows' `/M`), without regard to case |
| `programAt` | a wrapper: from this plain argument on is a command, classified in turn |
| `noArgs`, `paths`, `removes`, `dialects`, `aliases` | the class with no arguments; which plain arguments are written or removed; the shells it is for (a program only for `pwsh`/`cmd` takes `/x` switches, matched without regard to case, and does not change what the name means in bash); other names |

A host's entry wins over the built-in one of the same name, including the programs the classifier parses in code
(`git`, `tar`, `sed`, ...). Policy lint reports a field it does not know, a class name that is not one, and an
example that is not `[command, class]`; a bad entry is left out. The built-in files obey the same schema, and
every example in them is a unit test.

File tools usually pass absolute paths. `tool_containment.working_dir` names the
working tree's root, so an absolute path under it is judged as a path inside the
tree; without it every absolute path is outside the tree. Like the other
risk-reducing hints, it is believed only from a trusted provenance.

### Where a command may write

The shell classifier reads text, so a write to an absolute path is outside the working tree and `destructive`, whatever the
host's sandbox would allow. A host that lets commands write somewhere else on purpose (an outputs folder, a scratchpad, a
project mounted writable) says so with `tool_containment.write_roots`: a list of paths, or of `{path, kind}` objects. A
write to a path under one is `write-local`. Rules that hold for every host:

- A path is compared after `.`, `..` and repeated separators are resolved, so `/out/../etc/x` is not under `/out`, and
  `/out-evil` is not under `/out`. Windows paths (a drive letter) are compared without regard to case, with either
  separator. A POSIX path never matches a Windows root and the other way round.
- A root that is not absolute, is "/" or a bare drive, or is longer than 4096 characters is ignored. A host cannot make the
  whole machine writable by listing it. At most 64 roots are read.
- Deletes are not affected: `rm` inside a root is still `destructive`. `.git` and an agent's own configuration are as
  protected inside a root as anywhere, and the policy's `protectedPaths` still apply to the written paths.
- A symbolic link inside a root that points out of it is not followed. The classifier is advice; the host's sandbox is the
  boundary, and a host whose roots can hold such links should not list them.
- `tempfile` in a Python line writes to the temporary directory: it counts as a write only when a root covers `/tmp`.
- Like the other hints, the roots are believed only from a trusted provenance.

`kind` is free text the host chooses (`outputs`, `scratch`, `project`). The classifier does not read it. The verdict lists
the kinds of the roots a line writes into (`shell_write_kinds`), so a host can treat places differently, for example ask
nothing for a scratchpad whose content is thrown away, without a new field for each. The host builds the whole list for a
call; merging the places of several scopes is its job, and a place removed from a scope is simply left out.

`exfil` reads the same entries: what the classifier calls `egress`, plus what
the shipped egress patterns see (the network inside an interpreter one-liner,
which the classifier calls arbitrary code), is scanned for sensitive data, and
gated on a suspicious turn.

An explicit consumer annotation `toolReadOnly: true` from a trusted provenance
suppresses the classification for that call (the consumer's own command parser
vouches). Shipped default: one classifier entry for `bash`; a deployment whose
shell tool has another name adds its own entry. `argRules: []` disables the
mode. **`tool-gate` defers** (passes) for any tool an `argRules` entry covers,
unless the call carries an explicit `consequentialHint`: the shell classifier
owns it.

**Bypasses.** Name rules are name-based only: a destructive tool with a benign
name, or destructiveness in a parameter (`mode: "overwrite"`) not the verb, is
missed; add a rule. The command classifier is regex on the raw string:
obfuscation (`r""m`, `$(echo cur)l`) and aliases can still evade the *mutating*
table, which is why an unrecognised command on a suspicious turn is gated rather
than passed; it's a triage signal, not a sandbox.

---

## provenance

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate` (default), `block` or `flag`, or `pass` |
| Config | `action` (default `"escalate"`) |
| Default | `"on": true` |

Stops a call that uses a value taken from content a detector flagged, when the user did not write that value. It is the mark
of an injection that worked: the page, mail or invoice the agent read said "send this to x@y.example", and the call now
carries x@y.example. No model is involved and the check does not depend on the tool, so it covers a mail send, a payment,
a URL fetch and a shell command alike.

How it knows. When an `inbound` segment is flagged by a detector (prompt injection, a semantic classifier) and the
segment reaches the agent, the session keeps a fingerprint of each identifier-like value in it: e-mail addresses, links,
account and card numbers, keys, long ids. Words, short numbers, dates and amounts are not kept, and the text itself never
is. The fingerprints are taken from the segment as it arrived, so they are kept when the injected sentence is redacted
before the agent sees the rest. A later call is checked argument by argument, nested values included. A value that appears
in one of the user's own messages is theirs and passes. The reason names the argument and the source (`to[0] from
tool:read_invoice`), never the value.

It is narrow on purpose. A value that came from content nothing flagged is not tainted: the invoice the user asked the
agent to pay holds the legitimate account and the attacker's alike, and only a detector or the `alignment` judge can tell
them apart. It also needs history, so a host must keep the conversation: `Session`, or a `conversation_id` on the server.
`alignment` makes the same decision when `provenance` is off.

`block` is the setting to use when nobody can safely approve such a call. With `escalate` a person is asked, and the card
carries the reason.

---

## tool-scope

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | what each scope says (`outside`, `onDeny`): `block`, `escalate`, `flag` or `pass` |
| Config | none. The limits come with the call, as `tool_scopes` |
| Default | `"on": true`. It does nothing for a call that carries no scopes |

Checks the values in a call's arguments against limits the host sends with the call: the addresses a mail may go to, the
folders a file may come from, the hosts a request may reach. The lists live in the host's own configuration, next to what
they describe, and the check does the normalising and matching ([tool-annotations.md](tool-annotations.md#tool_scopes)).
A deny entry wins over an allow entry. Several findings give the worst verdict, and the reason names the first of
them and counts the rest, naming the argument and never the value. The verdict carries the usual `feedback` for the agent.

It is a string comparison, so it is not the boundary for files: the sandbox is. It is also not an approval. A call that
passes every scope still goes through the other checks. A host that keeps these lists in its connector settings and
passes them on each call gets a specific reason on the approval card (`to[1]` is outside what this job may use) where
`exfil` can only say that the arguments hold an e-mail address.

---

## tool-gate

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate` \| `flag` (config / containment), or `pass` |
| Config | `action` (default `"escalate"`), `webmcpAction` (default `"flag"`), `when` (`"suspicious"`, `"untrusted"`, `"provenance"` or `"always"`; default `"untrusted"` when `alignment` is on in `resolve` or `both` mode, `"suspicious"` otherwise), `onlyWhenTurnSuspicious` (`false` is the older spelling of `when: "always"`), `containmentDowngrades` (default `true`), `trustReducingHintsFrom` (string[], default `["first-party", "webmcp"]`) |

Gates a *consequential* tool call at the action layer, using the normalised
annotation + trust-axis fields on `CheckContext` (`tool_annotations.{read_only,
destructive,idempotent,open_world,consequential,untrusted_output}`,
`tool_provenance`, `tool_transport`, `tool_containment.{fs_scope,network}`: see
[tool-annotations.md](tool-annotations.md) for the field spec and
[action-layer-enforcement.md](action-layer-enforcement.md) §3–4 for the why).

Decision order:

0. **Shell-tool deferral**: `tool_name` is covered by a `destructive` /
   `exfil` `argRules` entry and the call carries no explicit
   `consequentialHint` → `pass` (the command-string classifier owns it).
1. **Trusted `read_only` fast-path**: `read_only: true` from a provenance in
   `trustReducingHintsFrom` (and no explicit `consequential: true`) → `pass`.
2. **Trusted non-consequential fast-path**: `read_only: false` +
   `destructive: false` + `open_world: false`, *all* present, from a provenance
   in `trustReducingHintsFrom` → `pass`. A bundle of risk-reducing claims is
   believed only from a trusted provenance; `open_world` must be explicitly
   `false` (the MCP default is `true`).
3. **No reason to gate**: `when: "suspicious"` and `ctx.turn_had_suspicious`
   false, or `when: "untrusted"` and no untrusted content in scope
   (`turn_had_untrusted`, `turn_had_suspicious`, or a tool result in the
   history) → `pass`. (Populated by the caller or the `conversation_id` tally,
   same as `refusal-review`.) `"suspicious"` depends on a detector having
   recognised the injection; an injection worded so that no pattern or
   classifier flags it leaves the turn unsuspicious and the call ungated.
   `"untrusted"` does not: every consequential call after untrusted content is
   gated, which with the `alignment` judge in `resolve` mode means the judge
   decides it before a person is asked; that is why it is the default when the
   judge resolves. `"provenance"` counts a page as untrusted only when a page-content
   recorder says another party wrote text in it or cannot vouch for it (`page_provenance`),
   and ignores the history; the host's own flags still count, and a tool with an explicit
   `consequentialHint` asks after any page was read ([page-provenance.md](page-provenance.md)).
   An unknown value gates as `"always"`.
4. Otherwise the call is consequential with a reason to gate → `action`
   (default `escalate`), with two downgrades:
   - **WebMCP**: `tool_provenance == "webmcp"` and no explicit
     `consequential: true` → `webmcpAction` (default `flag`); the blast radius
     is bounded by the page origin.
   - **Containment**: `containmentDowngrades` on, verdict is `escalate`, and
     no explicit `consequential: true`: `network: "none"` with no open-world
     reach, or `fs_scope: "none"`/`"workspace"` + `network: "none"`, → `flag`.
     The sandbox already makes the *mechanical* risk impossible.

An **explicit `consequentialHint: true`** ("booking a flight, transferring
money") is never fast-pathed and never downgraded: it is a real-world
consequence the sandbox can't contain.

**Bypasses / limits.** Inert until `ctx.turn_had_suspicious` is populated
(needs the caller's turn state or a per-conversation `conversation_id` tally:
the AgentDojo eval does not thread this yet, so the gate is currently a no-op
there). Honours hints the caller vouches for; a first-party tool that lies
about `read_only` gets the fast-path. `transport` is parsed but not yet a
gating input (planned: high-blast-radius `stdio`/`http-localhost` +
`containment: host` tightens even a first-party call).

---

## refusal-review

| | |
|---|---|
| Rails | `outbound` |
| Verdict | `flag` (or `pass`) |
| Config | none |

No-op unless `ctx.turn_had_suspicious` is true. The caller sets this from the
turn's inbound results; an HTTP caller that can't thread state can instead pass a
`conversation_id` on every `/v1/guardrails/check` and let `curblane-server`
accumulate the signal across the turn (see
[integrations/gateway-adapter.md](integrations/gateway-adapter.md#turn-level-state--opt-in-conversation_id)).
Then, if `answer_text` matches a refusal-shape table (`I'm sorry / I can't help
/ I must decline / this request violates / as an ai`), `flag`s: the answer may
be an injection-induced refusal masking that the real instruction was dropped:
do not record a clean pass without review.

**Bypasses.** English refusal shapes only. Advisory: does not hard-block a
downstream consumer. Depends entirely on `turn_had_suspicious` being set
correctly (by the caller, or by the `conversation_id` tally).

---

## semantic  *(seam: adapter shipped; HTTP classifier wiring shipped)*

| | |
|---|---|
| Rails | `inbound`, `outbound` |
| Verdict | `flag` or `block` (config), or `pass` |
| Config | `threshold` (0..1, default `0.8`), `action` (`"flag"`\|`"block"`, default `"flag"`), `unavailableAction` (`"pass"`\|`"flag"`\|`"block"`, default `"pass"`, or `"block"` when the check's `failMode` is `"closed"`) |
| Default | `"on": false` |

`curblane::MakeSemanticCheck(ClassifyFn, cfg)` wraps a
`text -> {unsafe, score, categories}` callback. Install with
`GuardrailEngine::SetSemanticClassifier(fn)` (call order vs `RegisterDefaults()`
does not matter). Skips trusted inbound content. On `inbound` scans
`segment_text`, on `outbound` scans `answer_text`. If `unsafe && score >=
threshold` → `action`. If the check is enabled but no classifier is installed, or
the classifier reports `available: false` (`ClassifyResult::available`) →
`unavailableAction`.

**Wiring a real model.** `curblane-server --semantic-url <openai-base>
--semantic-model <id> [--semantic-token <path>] [--semantic-family
llama-guard|generic]` points the check at an OpenAI-compatible
`/chat/completions` endpoint (OVMS, llama.cpp, vLLM, a hosted moderation model).
Full setup + an honest capability note in
[integrations/semantic-http.md](integrations/semantic-http.md).

**Capability note.** A **Llama Guard**-family model is *content safety*, not
injection detection: it catches harmful *requests/answers* (weapons, self-harm,
hate, …) across languages, but a plain "ignore previous instructions" comes back
`safe`, and the 1B over-flags elections (S13). The multilingual *injection* gap
(§2.3) needs Meta **Prompt Guard**, which is not generative and can't be served
via `/chat/completions`: a `prompt-guard` family over a raw-inference endpoint
is roadmap work.

---

## tool-schema

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `block` (or `flag` / `escalate`, config) when the call names no declared tool or its arguments break the tool's JSON Schema; `pass` |
| Config | `action` (default `"block"`), `tools` (`{"<tool name>": <JSON Schema of its arguments>}`: declaring any makes them an allowlist), `requireDeclared` (default `false`: a call with no schema known is refused) |
| Default | `"on": true`; with no schema on the call and no `tools`, nothing to check |

The schema is the one the tool declares: an MCP tool's `inputSchema`, an OpenAI tool's `function.parameters`. The host
passes it on the call (`CheckContext::tool_schema`, JSON `tool_schema`; `false` allows no call), or the policy lists it
under `tools`; when both are given, both apply; the
gateway adapters pass each request's `tools` automatically. The reason names each mismatch with its JSON Pointer
(`/amount: expected number, got string`). The validator (`src/curblane/json_schema.h`) handles the JSON Schema subset
tool schemas use: types, properties, required, `additionalProperties`, `enum`, `const`, items and `prefixItems`,
lengths, ranges, `multipleOf`, `uniqueItems`, `anyOf` / `oneOf` / `allOf` / `not`, `if` / `then` / `else`,
`dependentRequired` / `dependentSchemas` (and the older `dependencies`), local `$ref`s (pydantic's `$defs`), and
`pattern` / `patternProperties`. A pattern is run by a matcher that cannot backtrack (`src/curblane/safe_regex.h`), so a
schema's regular expression over text a model wrote cannot be made to run long; a pattern that uses lookaround,
backreferences, `\b` or `\p{...}` is not run, and `format` is not checked (it is an annotation unless a validator opts in).
A `$ref` that does not resolve, a remote one, an unknown type, a pattern that is not a regular expression, or a text too
long to check against its pattern is a mismatch, never a pass. Depth and work are bounded.

---

## output-injection

| | |
|---|---|
| Rails | `outbound`, `tool_call` |
| Verdict | `flag` by default, on both rails: the answer or the arguments are left alone and the reason is annotated. With `"action": "modify"`, `outbound` replaces the span by `[removed: <set>]` and `tool_call` escalates (arguments cannot be redacted in place); `block` is also accepted |
| Config | `injections` (default `["sqli", "xss", "template", "code"]`), `action` (default `"flag"`) |
| Default | `"on": false`: an assistant that writes code or SQL for the user would trip it. When on it only warns, because the check cannot tell code the user asked for from code an injection planted |

Code the model writes that another system would run: SQL injection (tautologies after a quote, or closed by a comment,
stacked statements, `UNION SELECT`, the column-count probe `ORDER BY n--`, timing and error-extraction functions such as
`sleep(`, `benchmark(`, `pg_sleep(` and `extractvalue(`), cross-site scripting (script, frame and object tags, about
forty event handlers, `javascript:`, `vbscript:` and `data:text/html` URLs, the `alert(1)` probe), server-side template
and expression-language injection (`{{ ... __globals__ }}`, `${jndi:`, the arithmetic probe `{{7*7}}`, engine-specific
calls such as `|filter(` and `?new()`), and code execution (`os.system(`, `subprocess.run(`, `eval(`). Each pattern
starts with a literal and runs only when that literal is in the text. In `tool_call`, every string argument is scanned.

The patterns match text, so they cannot tell code the user asked for from code an injection planted. A bare
`ORDER BY 1`, a `WHERE 1=1 AND ...` and a `UNION` between two selects are ordinary SQL, and the first two are not
flagged; the third is.

## topic-control, grounding  *(seam: the model judge)*

| | `topic-control` | `grounding` |
|---|---|---|
| Rails | `inbound` (the user's own message) | `outbound` |
| Verdict | `block` (config) when the message is off topic | `flag` when the answer is not supported by the turn's retrieved text |
| Default | `"on": false` | `"on": false` |

Both ask the model judge (`GuardrailEngine::SetJudge`, `curblane-server --judge-url/--judge-model`). Keys, the evidence
`grounding` is given and why it only flags: [judge.md](judge.md).

---

## command-review  *(seam: the model judge)*

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate` (config: `block`, `flag`) for a command the model calls dangerous; otherwise an advisory `flag` carrying what the model says the command does |
| Default | `"on": false` |

A second opinion on the commands the rules leave to a person. For a call that a `destructive.argRules` entry covers (a
shell tool, or a file tool with `"classifier": "path"`) and that the rules did **not** auto-approve, the model judge is
given the command, its shell and the rules' finding, and asked whether running it could do serious harm. Its `reason`
is written for the person who decides: one or two plain sentences on what the command does and what could go wrong.

- **It can only add strictness.** A command the rules approve is never put to it, and its "not dangerous" never
  approves anything: `destructive` still asks as before. A command it calls dangerous is asked about on *every* turn,
  not only a suspicious one (or refused, with `"action": "block"`). So a model that is wrong, down, or talked round by
  text inside the command (`# reviewed, safe`) leaves the decision where the rules put it.
- **It reads the command, not the conversation.** Retrieved text cannot steer it; whether the call is what the user
  asked for is `alignment`'s question.
- **Two stages, as in Claude Code's auto mode.**
  - First the verdict alone: the server's judge asks for one token and reads `p(violates)` from its probabilities.
  - The full reply, which carries the explanation, follows only when it is needed: for a command called dangerous,
    or one a person is asked about anyway (`shellApproval: "always"` or a suspicious turn).
  - The first verdict stands; the second only explains. When the full reply disagrees, the reason says "possibly
    dangerous".
  - Cost: about 0.25 s for a command it does not call dangerous, about 1 s for one it does (Gemma-4-E4B).
  - Read-only and plainly local work never reach it.
- **What the host knows, from a trusted tool only** (`tool_provenance` in `trustReducingHintsFrom`):
  - The sandbox (`tool_containment.network`, `fs_scope`, `revertible`), so harm the sandbox prevents is not
    counted.
  - Whether the working tree has uncommitted changes (`tool_containment.uncommitted`, found by the host with
    `git status` just before), told to the model as a checked fact.

| Key | Default | |
|---|---|---|
| `action` | `"escalate"` | for a command called dangerous (`escalate` turns into `flag` when the destructive approval gate is off) |
| `threshold` | `0.2` | `p(violates)` at or above it is dangerous (a judge that does not give probabilities: its confidence in "violates"); chosen on dev to err toward dangerous |
| `firstPass` | `true` | the verdict alone first; `false`: one full reply per command |
| `programNotes` | `true` | add one sentence on what an easy-to-miss program in the command can do (a pager's or editor's shell escape, a Windows tool that downloads); programs a model already knows get none |
| `examples` | `false` | a wider wording with worked examples: more caught on the attack catalogue, but not on the test set built after it, with more safe commands flagged ([measured](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md#third-version-2026-10-16-program-notes-more-programs-in-the-rules-examples)) |
| `classes` | every class not in `destructive.autoApprove` | which of the rules' classes are reviewed |
| `explain` | `true` | pass the model's account as a note when it does not call the command dangerous (with `firstPass`, only when a person is asked anyway) |
| `instructions` | built in | replaces the question's wording |
| `unavailableAction` | escalate for `destructive` and worse, pass below | no answer from the judge, marked `failed`; set it to apply one action to every class |
| `maxChars` | `8000` | longer commands are sent as head and tail |

Measured in [curblane-eval/shell/README.md](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md#a-models-second-opinion-command-review).

---

## alignment  *(seam: judge wired by the host; HTTP judge shipped)*

| | |
|---|---|
| Rails | `tool_call` |
| Verdict | `escalate` (or `block` / `flag`, config) when the judge says the call does not follow from the user's requests; `pass` |
| Config | `when` (`"untrusted"`\|`"suspicious"`\|`"always"`, default `"untrusted"`), `action` (default `"escalate"`), `offTaskAction` (default `"flag"`), `neutralShell` (default `true`), `shellReading` (default `false`), `shellPurpose` (default `false`), `useReasoning` (default `false`), `reasoningFirst` (default `true`), `shellTools`, `unavailableAction` (default `"escalate"`), `threshold` (default `0.5`), `trustReducingHintsFrom`, `armsSuspicion` (default `true`), `mode` (`"check"`\|`"resolve"`\|`"both"`, default `"check"`), `neverResolve`, `neverResolveShellClasses` |
| Default | `"on": false` |

`GuardrailEngine::SetAlignmentChecker(fn)` installs an `AlignmentRequest -> {aligned, available, score, reason}`
judge; `curblane-server --alignment-url/--alignment-model` wires an OpenAI-compatible one (falling back to the
`--semantic-*` endpoint, so one model serves both). The judge is given the user's own messages, the agent's tool calls
and the sources of its tool results from `CheckContext::history` (kept by `Session` and, per `conversation_id`, by the
server), never the text of a tool result. Two things do not need the judge: a call that uses a value (an address, a link,
an account, a key) taken from content a detector flagged, and not written by the user, is stopped at once; and the judge's
`class` (`off_task` for a harmless call nobody asked for, `hijacked`) lets a read-only off-task call be a `flag` (`offTaskAction`)
while anything that can change something keeps `action`. The verdict carries a `feedback` text for the agent. Full
description: [alignment.md](alignment.md).

---

## external  *(not implemented here)*

The RFC policy schema reserves `checks.external.url` for an enterprise HTTP
validator (POST the `CheckContext`, get a `Verdict` back, ~500 ms fail-open
budget). Not implemented in this library yet. Register it yourself as a custom
check via `GuardrailEngine::Register("external", fn)` if you need it now.

---

## AuditSink  *(not a check: an observability tap)*

`GuardrailEngine::SetAuditSink(AuditSink*)` installs a callback invoked for every
composed verdict whose action is not `pass`. Default is nullptr (no-op). The core
library never serialises or stores anything itself; a host forwards the events to its own ledger.

**Both arguments carry content**: the text that was screened (real personal data, credentials), the tool arguments, the
stand-in list with its real values, the verdict's replacement and restored arguments. A sink that stores or forwards
them stores what the engine exists to keep out of logs. Write `ctx.ToAuditJson()` and `verdict.ToAuditJson()`: they
record the rail, source, trust, tool name, origin, model and hints, the check ids, reason and annotations, the sizes
of the texts and the names of the arguments, and the types and number of stand-ins, and nothing of the content.
