# API reference

The public surface of curblane in its two projections: the C++ library (`#include "curblane/..."`) and the JSON wire
format that the HTTP server speaks. They are the same contract: `POST /v1/guardrails/check` is `engine.Check()`, and
the JSON below is `CheckContext::FromJson` and `Verdict::ToJson`. For how to use them see
[host-integration-guide.md](host-integration-guide.md); for HTTP endpoints, headers and errors,
[rest-api.md](rest-api.md); for every check's options, [checks-reference.md](checks-reference.md).

- [Headers](#headers)
- [`GuardrailEngine`](#guardrailengine)
- [`CheckContext` and `Verdict`](#checkcontext-and-verdict)
- [`Policy`](#policy)
- [`Session`: the per-conversation helper](#session)
- [Seams: `AuditSink`, the semantic classifier, the action verifier](#seams)
- [`curblane::pii`](#curblanepii)
- [`entity::StandInStream`](#entitystandinstream)
- [`curblane::contextual`](#curblanecontextual)
- [`curblane::memory`](#curblanememory)
- [`curblane::models`](#curblanemodels)
- [The checks](#the-checks)
- [Guarantees](#guarantees)
- [Versioning](#versioning)

## Headers

| Header | Contents |
|---|---|
| `curblane/guardrail_engine.h` | `GuardrailEngine`, `Policy`, `CheckContext`, `Verdict`, `Checkpoint`, `Action`, the seam types, `detail::` helpers |
| `curblane/pii.h` | `curblane::pii`: `Detector`, `Config`, `Operator`, `Type`, `Match`, `Recogniser`, `Substitution`, `SubstitutionMap`, `Caveat` |
| `curblane/entity.h` | `entity::SubstitutionMap`, `entity::StandInStream`, `entity::Substitution`, `entity::Type`, custom type registration |
| `curblane/contextual.h` | `contextual::MakeRecogniser`, `contextual::RegisterTypes`, `contextual::Categories`, `contextual::Prompt` |
| `curblane/memory.h` | `memory::PrivacyStore`, `memory::MemoryGuard`, `memory::LevelOf` (target `curblane::memory`) |
| `curblane/models/models.h` | `models::Load`, `models::Models`, `models::Config`, `models::ConfigError`, `models::Providers`: the models from a config file (target `curblane::models`) |
| `curblane/models/semantic_http.h`, `alignment_http.h`, `judge_http.h`, `entity_http.h` | the HTTP clients for the model checks, one at a time (target `curblane::models`) |
| `curblane/session.h` | `Session`: carries a conversation's state between calls |
| `curblane/audit_sink.h` | `AuditSink` |
| `curblane/semantic_check.h` | `MakeSemanticCheck` |
| `curblane/version.h` | `CURBLANE_VERSION*`, `CURBLANE_SCHEMA_VERSION`, `kSchemaVersion` |
| `curblane/compat_ws.h` | `ws::guardrails` as an alias of `curblane`, for code that still uses that spelling |

One dependency: `nlohmann/json` (vendored). Namespace `curblane`. C++20. `curblane::models` adds cpp-httplib inside its own
target.

## `GuardrailEngine`

```cpp
GuardrailEngine engine(Policy::LoadDefault("/etc/myapp"));   // or Policy::Default(), Policy::FromJson(...)
engine.RegisterDefaults();                                   // register the built-in checks the policy enables
Verdict v = engine.Check(ctx);
```

| Member | Meaning |
|---|---|
| `explicit GuardrailEngine(Policy)` | Takes the policy by value. An engine is immutable once registered; build one per policy version. |
| `void RegisterDefaults()` | Registers the built-in deterministic checks the policy enables (and `semantic` when a classifier is set). Call once, before sharing the engine. |
| `void Register(id, CheckFn)` | Add or replace one check (a host's own check, or `external`). `CheckFn` is `std::function<Verdict(const CheckContext&)>`; it must be a pure function. |
| `std::vector<std::string> SelectionErrors() const` | For allow-list policies: ids in `enabled` with no registered implementation. Call after registration; refuse to run if non-empty. |
| `void SetSemanticClassifier(ClassifyFn)` | Wire a local classifier for the `semantic` check. Order against `RegisterDefaults()` does not matter. |
| `void SetActionVerifier(ActionVerifierFn, VerifyWhen)` | On the `tool_call` rail, put `escalate` (or `flag` too) to a function that can allow, deny or `route-local` it, for example by asking a person. Set before sharing the engine. |
| `void SetEntityRecogniser(pii::Recogniser)` | Plug in a named-entity model so the `pii` check can find `Person`, `Address` and `Location` ([entity-recognition.md](entity-recognition.md)). Before or after `RegisterDefaults()`; empty removes it |
| `void SetAuditSink(AuditSink*)` | Not owned; must outlive the engine. Called for every composed non-`pass` verdict. |
| `Verdict Check(const CheckContext&) const` | Runs every check enabled for `ctx.checkpoint`, in policy order, and composes. Returns exactly one verdict. |
| `Verdict Check(ctx, std::vector<CheckStep>* trace) const` | The same; appends one `{id, action, micros, failed}` per check that ran. No text from the request. |
| `bool ScreensUserInput() const` | Whether the user's own typed message should be sent to `Check`: `policy.screen_user_input`, or substitution mode. Ask this instead of reading the policy. |
| `static std::string WrapUntrusted(text, source)` | `<untrusted_content source="...">...</untrusted_content>`. A no-op for trusted or already-wrapped text. |
| `static const std::string& UntrustedContentSystemNote()` | The one system-prompt line that tells the model such blocks are data. Include it once. |
| `const Policy& policy() const` | The policy the engine was built with. |

`Check` is `const` and holds no per-call state: safe to call from many threads, provided registration and the
setters finished first.

### Composition

`modify` mutates and **chains** (the next check sees the changed text). `flag`s accumulate. `block` short-circuits the
rail and always wins. `escalate` is returned unless a later check blocks. On `inbound`, a non-advisory `flag` becomes
`escalate` when `approvalGate.flagged` is on.

## `CheckContext` and `Verdict`

Only the fields relevant to `checkpoint` are used. JSON keys are the wire names. `CheckContext::FromJson` reads the
object under `context` in a request; `Verdict::ToJson` produces the object under `verdict`.

### Naming

On the wire, a key curblane defines is `snake_case` (`segment_text`, `tool_annotations`, `restored_args`). A name that
MCP or WebMCP defines keeps its spelling, so the annotation hints are also accepted as `readOnlyHint`,
`destructiveHint`, `openWorldHint`, `consequentialHint` and `untrustedContentHint`. Policy files are configuration and
use `camelCase` (`inboundAction`, `userMayDisable`, `toolNameMatches`). C++ members are `snake_case`.

### `CheckContext`

| C++ field | JSON key | Type | Checkpoint | Meaning |
|---|---|---|---|---|
| `checkpoint` | `checkpoint` | `inbound` \| `tool_call` \| `outbound` | all | which rail |
| `stage` | `stage` | `user_input` \| `model_input` \| `tool_result` \| `tool_call` \| `model_output` \| `final_reply` | all | optional: the point of the loop; recorded in the audit record, never changes the checks. Alone, it gives the rail; with `checkpoint`, the two must agree ([checkpoints.md](checkpoints.md)) |
| `segment_text` | `segment_text` | string | inbound | the new segment |
| `source` | `source` | string | inbound | `user`, `web`, `tool:<name>`, `mcp:<tool>`, `subagent:<id>` |
| `trust` | `trust` | `trusted` \| `untrusted` | inbound | provenance trust; absent means untrusted |
| `turn_chars_so_far` | `turn_chars_so_far` | int | inbound | chars already admitted this turn (`context-budget`) |
| `tool_name` | `tool_name` | string | tool_call | the requested tool |
| `args` | `args` | object | tool_call | its arguments (a non-object is kept under `arguments`) |
| `tool_kind` | `tool_kind` | `read` \| `write` \| `execute` | tool_call | |
| `tool_read_only`, `tool_destructive`, `tool_idempotent`, `tool_open_world`, `tool_consequential`, `tool_untrusted_output` | `tool_annotations: {read_only, destructive, idempotent, open_world, consequential, untrusted_output}` (MCP `*Hint` spellings accepted) | optional bool | tool_call (and inbound) | tool hints; unset means pessimistic, not false |
| `tool_provenance` | `tool_provenance` | `first-party` \| `webmcp` \| `third-party` | tool_call | empty is third-party |
| `tool_transport` | `tool_transport` | `in-process` \| `stdio` \| `http-localhost` \| `http-remote` \| `webmcp` | tool_call | |
| `tool_write_roots` | `tool_containment: {write_roots: [...]}` | up to 64 places a shell command may write to besides the working tree: each a path string, or `{path, kind}` (`kind` is free text, 64 characters at most, handed back in the verdict). See *Where a command may write* in the checks reference | tool_call | empty: no place. Believed only from a trusted provenance |
| `tool_fs_scope`, `tool_network` | `tool_containment: {fs_scope, network}` | `none`/`workspace`/`full-ro`/`host`; `none`/`allowlist`/`open` | tool_call | empty is host / open |
| `answer_text` | `answer_text` | string | outbound | the final answer |
| `reasoning` | `reasoning` | string | tool_call | the agent's own words before the call; the `alignment` check shows them to its judge when its policy says `useReasoning` |
| `turn_had_untrusted`, `turn_had_suspicious` | same | bool | tool_call, outbound | per-turn state |
| `page_provenance` | `page_provenance: {status, integrity, third_party_blocks, unattributed_blocks}` | object | tool_call | what a page-content recorder says about the page the turn read; used by `tool-gate` with `when: "provenance"` ([page-provenance.md](page-provenance.md)) |
| `origin` | `origin` | string | inbound, tool_call | the server, host or page behind the data or call: `mcp-server:<id>`, `host:<host>`, `webmcp:<origin>` |
| `region` | `region` | string | all | where the user is, as the host knows it: a country code (`BR`) or a locale tag (`pt-BR`). The `pii` check also looks for that country's identifiers. Not guessed: a bare language (`pt`) is ignored |
| `locale` | `locale` | string | all | the language setting the user uses (`pt-BR`, `de-DE`). Its country, when it has one, is looked for as well as `region`'s: a Brazilian living in Denmark has both |
| `model` | `model` | `local` \| `cloud` | all | where this turn's model runs; anything else counts as cloud |
| `substitutions` | `substitutions` | `[{type, original, surrogate}]` | all | the session's list; malformed entries are dropped |
| `substitution_map` | (not sent) | `shared_ptr<const pii::SubstitutionMap>` | all | the same list, already indexed; used instead of `substitutions` when set. In-process only. `Session` sets it, so a long list is indexed once, not per call |

### `Verdict`

| C++ field | JSON key | Meaning |
|---|---|---|
| `action` | `action` | `pass` \| `modify` \| `flag` \| `block` \| `escalate` |
| `reason` | `reason` | human-readable; omitted on `pass` |
| `replacement` | `replacement` | `modify`: the new text, or at `tool_call` the new arguments as JSON. `block`: a safe stub |
| `annotations` | `annotations` | `flag`: diagnostic strings |
| `check_id` | `check_id` | the producing check(s), comma-separated |
| `reason_code` (wire form only) | `ReasonCodeFor(check_id)` | `check_id` made safe for a field with a strict alphabet (an HTTP supervisor's deny reason, a metric label): lower-case letters, digits and underscores, starting with a letter, at most 64 bytes (`prompt-injection` becomes `prompt_injection`). Omitted when `check_id` is empty. Not in the audit form |
| `arms_suspicion` | `arms_suspicion` | treat the rest of the conversation as `turn_had_suspicious` |
| `failed` | `failed` | a check could not do its job: this is the engine's fail-open or fail-closed envelope, not a finding |
| `route_local` | `route_local` | run this turn on a local model; the action is `pass` |
| `feedback` | `feedback` | A short text a host may give the agent in place of the call's result so that it corrects itself without a person: what was wrong, what the user asked, and that content it read is not from the user. Set by `alignment`. It quotes the user's request, so it is not in the audit record |
| `rewrite` | `rewrite` | `escalate` on a shell call that no reader could read, with nothing worse found in it: probably harmless, and the model can write it again in a plainer form. A host with an automatic approver should deny it with `reason` and let the model retry; ask a person only if the retry is escalated too. Cleared when another check also asked for a person |
| `shell_class`, `shell_writes`, `shell_removes`, `shell_write_kinds`, `shell_runs_code` | `shell: {class, writes, removes, write_kinds, runs_code}` | a shell call the `destructive` check classified (an `escalate` or `flag`; absent when the call passed): the class (`read-only`, `write-local`, `egress`, `destructive`, `privilege`, `arbitrary-code`, `unknown`), the known paths the line writes, and the deletes inside the working tree (the ones a host that can undo them cares about), the kinds of the write roots it writes into (each once; "" for a root without a kind), and whether it runs code the line does not show. For a host that asks its own question ("this changes /mnt/user-data/outputs/a.pdf") and does not parse `reason`. After a `cd` in the line a relative path is there twice: as written, and as seen from where the line went. |
| `substitutions` | `substitutions` | the stand-ins used: `[{type, original, surrogate, caveats: [{code, text}]}]` |
| `substitution_user_may_disable` | `substitution_user_may_disable` | whether the policy lets the person turn substitution off; with `substitutions` |
| `restored_args` | `restored_args` | `tool_call`, `restore` check: the arguments with real values put back |
| `advisory` | (not sent) | an inbound `flag` that does not arm the approval gate |

`Verdict::Pass()` is the empty pass. `ToAuditJson()` on both `Verdict` and `CheckContext` gives a record with no content
(sizes and names instead of text and values) that is safe to log; `ToJson()` is the wire form and carries content. Helpers: `TextOr(original)` (the verdict's `replacement` when it has one, also for a `flag` or `escalate`
that redacted part of the content; otherwise `original`), `Blocked()`, `NeedsApproval()`.

### Building a `CheckContext`

`CheckContext::ForInbound(text, source, trust = "untrusted")`, `ForToolCall(tool_name, args = {})` and
`ForOutbound(answer)` set the fields of their rail; `.WithModel("cloud")`, `.WithOrigin("host:x.example")` and
`.WithSubstitutions(list)` chain onto the result. Everything else is a public field to set directly.

## `Policy`

A parsed `guardrail-policy.json`.

| Member | Meaning |
|---|---|
| `fail_open`, `approval_gate_flagged`, `approval_gate_destructive`, `screen_user_input` | the top-level booleans (`failMode`, `approvalGate.*`, `screenUserInput`) |
| `nlohmann::json checks` | `{"<id>": {"on", "at", "failMode", ...options}}` |
| `allowlist`, `enabled`, `IsSelected(id)` | exact rail selection (`checkSelection`) |
| `static Policy Default()` | the shipped default |
| `static Policy FromJson(json)` | merges a document onto `Default()`, last wins. **Never throws**; accepts anything |
| `static std::optional<Policy> LoadStrict(dir, &problems, require_file = false)` | the file in `dir`, strictly: `nullopt` when it cannot be read or parsed or its rail selection is invalid, with the reason in `problems`. Use it (or `Parse`) wherever running on the defaults instead of the policy you were given would be a failure |
| `static std::optional<Policy> Parse(text, &problems, extra_check_ids = {})` | parse + lint + selection check in one call, for a policy that arrives as text. `nullopt` when it is not a JSON object or its rail selection is invalid; lint findings are appended to `problems` and the policy is still returned |
| `static Policy LoadDefault(dir, &source, &warnings, &selection_errors)` | `<dir>/guardrail-policy.json` merged onto `Default()`; `Default()` if absent or unparseable (fail-open, so a broken file cannot disable the defaults) |
| `static Policy ForAgent(value, base)` | per-agent or per-request: `null` -> `base`; `"off"` -> every check off; `"strict"` -> both approval gates on; object -> merged onto `base` |
| `static std::vector<std::string> Lint(doc, extra_check_ids = {})` | one message per problem: unknown key, check id, option or PII type (with a "did you mean"), wrong type, bad action name. Empty is clean. Keys starting with `_` are comments |
| `static std::vector<std::string> SelectionErrors(doc, extra_ids, base)` | what is wrong with a rail selection |
| `nlohmann::json ToJson() const` | round-trips through `FromJson` |
| `bool CheckEnabledAt(id, cp)`, `HasCheck`, `CheckIsOn`, `CheckConfig(id)`, `CheckFailsClosed(id)` | queries |
| `kHardMaxScanChars` (262144) | the longest text any check scans; longer text is scanned as head and tail |

Policy layering, selection and linting in practice: [host-integration-guide.md](host-integration-guide.md#policy-who-decides-what),
[embedding.md](embedding.md), [policy-cookbook.md](policy-cookbook.md).

## `Session`

`#include "curblane/session.h"`. `GuardrailEngine::Check` is stateless: the caller threads the turn's tallies and the
substitution list through every call. A `Session` keeps them, one per conversation:

```cpp
curblane::Session session(engine, "cloud");              // where the model runs: "local" | "cloud"
auto in   = session.Inbound(tool_result, "mcp:github");  // untrusted unless you pass "trusted"
auto call = session.ToolCall("fetch", args);             // stand-ins are restored per the policy
auto out  = session.Outbound(answer);
```

| Member | Meaning |
|---|---|
| `Session(const GuardrailEngine&, model = "")` | the engine must outlive the session |
| `Check(CheckContext)` | the general form; fields you set on the context win over the session's |
| `Inbound(text, source, trust)`, `ToolCall(name, args)`, `Outbound(answer)` | the three rails |
| `substitutions()` / `SetSubstitutions(list)` | the stand-ins produced so far (oldest first, no duplicates), or a list restored from storage |
| `NewTurn()` | resets the per-turn tallies (chars admitted, untrusted seen); keeps the substitution list and the suspicion (the content is still in the history) |
| `ResetSuspicion()` | clears the suspicion, for a conversation that starts over |
| `SetModel`, `model()`, `turn_chars()`, `turn_had_untrusted()`, `turn_had_suspicious()` | |

After each call it records what the verdict implies: characters admitted (a `block`ed segment is not counted),
untrusted content seen, `arms_suspicion`, and new stand-ins. Not thread-safe: one session, one thread at a time; the
engine is shareable.

## Seams

| Seam | Type | Purpose |
|---|---|---|
| **`AuditSink`** | `struct AuditSink { virtual void OnVerdict(Checkpoint, const CheckContext&, const Verdict&) = 0; }` | an audit tap, called synchronously for every composed non-`pass` verdict. Must be thread-safe, must not throw, should be cheap. The core never stores anything itself. **Both arguments carry content** (the screened text, the arguments, real values): log `ctx.ToAuditJson()` and `verdict.ToAuditJson()`, which describe the decision and carry none of it |
| **Semantic classifier** | `using ClassifyFn = std::function<ClassifyResult(const std::string&)>`; `engine.SetSemanticClassifier(fn)`; `MakeSemanticCheck(fn, cfg)` | a local model-backed check (`semantic`) for what regexes cannot catch. `ClassifyResult{unsafe, available, score, categories}`. Off by default |
| **Action verifier** | `using ActionVerifierFn = std::function<ActionDecision(const ActionRequest&)>`; `engine.SetActionVerifier(fn, VerifyWhen)` | resolves a `tool_call` `escalate` synchronously: `Allow` -> `pass`, `Deny` -> `block`, `RouteLocal` -> `pass` + `route_local`. May block on a person. A throw leaves the original verdict. `ActionRequest{context, findings}` |
| **`CheckFn`** | `std::function<Verdict(const CheckContext&)>`; `engine.Register(id, fn)` | your own check |

## `curblane::pii`

The PII detector and substitution, usable without the engine. How it works:
[pii-detection.md](pii-detection.md); why and how to use stand-ins: [substitution.md](substitution.md).

```cpp
#include "curblane/pii.h"
using namespace curblane::pii;

Config cfg;                                   // default types
std::bitset<kTypeCount> nordic;
PackTypes("nordic", &nordic);
cfg.enabled |= nordic;                        // add a pack
cfg.min_confidence = Confidence::kMedium;
cfg.allow_list = {"support@example.com"};
cfg.operators[size_t(Type::kCreditCard)] = {Operator::Kind::kMask, /*keep*/ 4};
Detector detector(cfg);                       // immutable and cheap; share between threads

for (const Match& m : detector.Find(text)) { /* m.pos, m.len, m.type, m.confidence */ }
std::string safe = detector.Redact(text);

SubstitutionMap map;                          // the session's list
std::string for_model = detector.Substitute(text, map);   // new entries are added to `map`
std::string for_user  = map.Restore(model_answer);        // stand-ins back to real values
```

| Name | Meaning |
|---|---|
| `enum class Type` | `kEmail`, `kPhoneNumber`, `kSsn`, `kIban`, `kCreditCard`, `kCpr`, `kDateOfBirth`, `kPassport`, `kCryptoWallet`, `kPersonnummer`, `kHetu`, `kFnr`, `kNhs`, `kNino`, `kAbaRouting`, then `kPerson`, `kAddress`, `kLocation`, `kIpAddress`, `kMacAddress`, 59 national-identifier types (`kBrCpf` ... `kUsDea`), `kUrl`, `kOrganization`, `kNrp`, the later additions (`kDate`, `kIdentifier`, `kAge`, `kImei`, `kVin`, `kGpsCoordinate`, and more national identifiers) and the slots for identifiers you define. Later is more specific: it wins a tie. The list grows at the end: switch with a `default:` |
| `TypeName(Type)`, `ParseType(name, &t)` | the names used in JSON and in `{TYPE_n}` placeholders (case-insensitive parse) |
| `enum class Confidence` | `kWeak`, `kMedium`, `kStrong` |
| `struct Match { pos, len, type, confidence }` | |
| `struct Config` | `enabled` (bitset, default `DefaultTypes()`), `min_confidence`, `allow_list`, `operators[Type]`, `surrogate_key` |
| `DefaultTypes()`, `PackTypes(name, &bits)` | the default set; packs `default`, `all`, `pl2`, `pl3`, `pl4`, `nordic`, `uk`, `us`, `names`, `network`, `eu`, `gdpr`, `english`, `asia`, `latam` and one per country (`br`, `de`, `mx`, ...) |
| `PrivacyLevel(Type)` | 2 to 4, or 0 for a type with no level ([privacy-levels.md](privacy-levels.md)). The packs `pl2`, `pl3`, `pl4` are the types at that level and above |
| `NormalizeRegion(tag)`, `PacksForRegion(tag)` | the country in a country code or a locale tag (`"pt-BR"` is `BR`; a bare language is none), and the packs worth turning on for it |
| `struct CustomIdentifier`, `AddIdentifier(config, id, &error)`, `ValidateIdentifier(id, &error)`, `CustomSlotsFree()` | an identifier you define (name, pattern, check, words, standing): added to a `Config`, checked without adding, and how many of the 32 process-wide names are left. [pii-detection.md](pii-detection.md#your-own-identifiers) |
| `struct CustomRegex`, `AddRegex(config, rule, &error)`, `ValidateRegex(rule, &error)` | a rule you define with a full regular expression (name, pattern, words, standing, flags): added to a `Config` or checked without adding. [pii-detection.md](pii-detection.md#your-own-rules-full-regular-expressions) |
| `IsCustomType(type)`, `kCustomFirst`, `kCustomSlots` | the types that identifiers you define use; `TypeName` gives their name |
| `struct Operator { kind, keep, mask_char, salt }` | `kReplace` (default `{TYPE_n}`), `kMask`, `kHash`, `kSurrogate`, `kLabel` (`{HealthInfo_1}`, readable and reversible) |
| `Detector::Find(text, hint = nullopt, known = nullptr)` | sorted, non-overlapping matches. `hint`: the text came from a field named for that type. `known`: stand-ins already handed out are skipped, as is any match that runs into one |
| `Detector::Redact(text, &matches)` | text with each match replaced per its operator |
| `Detector::Substitute(text, map, &matches)` | like `Redact`, but `kSurrogate` types get a same-type stand-in that passes the same validator. The same value always gets the same stand-in (looked up in `map`, new ones added) |
| `TypeForFieldName(key)` | `phone`, `tlf`, `cpr`, `iban`, `dob`, `passport`... -> the type; case and punctuation ignored |
| `struct Substitution { type, original, surrogate }` | one entry of the list |
| `SubstitutionMap` | `Add`, `FindOriginal(type, value)`, `FindSurrogate(text)`, `Spans(text)`, `Restore(text, &used)`, `entries()`. Case-insensitive, whole-token matching |
| `CaveatsFor(Type)` | `[{code, text}]`: `age-and-dates`, `exact-value`, `derived-details` |

## `entity::StandInStream`

Puts the real values back in an answer that arrives in pieces. How and why: [substitution.md](substitution.md#streaming).

```cpp
#include "curblane/entity.h"

entity::StandInStream stream(session_map);         // the map is read on every call
for (const std::string& chunk : model_chunks) out += stream.RestoreChunk(chunk);
out += stream.RestoreEnd();                        // what was held back, decided now
```

`Write(chunk)` and `End()` return segments instead, each plain text or a stand-in with its entry (`Segment::standin`), for a UI that renders the stand-in.
One stream is for one answer and one thread. A chunk may end inside a UTF-8 character.

## `curblane::contextual`

Finds what a text means, with a model the host calls. How it works: [contextual-privacy.md](contextual-privacy.md).

```cpp
#include "curblane/contextual.h"

contextual::RegisterTypes();                       // before the policy is parsed
engine.SetEntityRecogniser(contextual::MakeRecogniser(
    [&](const std::string& system, const std::string& user) { return my_runtime.Chat(system, user); }));
```

| Name | Meaning |
|---|---|
| `Complete` | `std::string(const std::string& system, const std::string& user)`: the model's reply. Throw when it cannot answer |
| `MakeRecogniser(Complete, Options)` | a `pii::Recogniser`. Throws `std::runtime_error` when a reply is no list. A fragment counts only if it is in the text word for word |
| `Options` | `window`, `overlap`, `min_span`, `max_span`, `max_per_span`, `max_reply_bytes`, `max_items`, `confidence`. `MakeRecogniser` throws `std::invalid_argument` for values that make no sense (a window under 256 bytes, an overlap over half of it, a zero limit) |
| `RegisterTypes(&error)` | claims the seven custom type names once. False when no slot is left |
| `Categories()`, `Prompt()` | the twelve categories and the instructions the model is given |

## `curblane::memory`

The host side of a privacy-preserving long-term memory. Needs `CURBLANE_BUILD_MEMORY`. A worked, tested example: `examples/memory.cpp`.

| Name | Meaning |
|---|---|
| `PrivacyStore` | the substitution list, kept between sessions in a JSON file. `Open(path, options, &store, &error)` (fails for an unknown type, a duplicate entry, or a level 4 entry it cannot remove from the file), `Add(entries, &error)` (refuses an entry whose tag belongs to another value), `Forget(min_level, type)`, `entries()`, `map()`. Level 4 stays out of the file unless `Options::retain_secrets` |
| `MemoryGuard(engine, store, level, model, source)` | `Protect(text)` returns `{ok, text, error}`, `Restore(text)`, `RestoreStream()`. Throws `std::invalid_argument` for a level outside 2 to 4 |
| `LevelOf(Type)` | the level of a type, 3 when it has none |

[integrations/adapters-and-the-library.md](integrations/adapters-and-the-library.md) says what to know before using it.

## `curblane::models`

Clients that ask a model service over HTTP and return what the engine's seams take. They are the ones `curblane-server`
uses, so a host that embeds the library gets the same behaviour: the same request shapes, the same parsing, and a call
that gets no answer comes back unavailable, never as "safe" or "aligned". Needs `CURBLANE_BUILD_MODELS` (on in a
top-level build, off when embedded). Namespace `curblane::models`. Each client is built when its check is
(`CURBLANE_WITH_SEMANTIC`, `_ALIGNMENT`, `_JUDGE`, `_PII`).

Most hosts use `curblane/models/models.h`: `Load(path)` reads a config file
([models-config.md](models-config.md)) and builds every client it names, and `Attach(engine)` gives them to an engine.
`ReadConfig`, `ApplyConfig` and `Models::Build` do the same in steps, for a host that changes the config in code.
A mistake in the file throws `ConfigError`, whose `where()` names the key. `Status()` says which roles have a model.
[models-quickstart.md](models-quickstart.md) is a worked example. A client of the host's own, a model it runs
in-process, is a provider: add its factory to `BuildOptions::providers` and name it in the file
([models-providers.md](models-providers.md)).

The clients can also be built one at a time:

| Header | Build one with | Give it to |
|---|---|---|
| `semantic_http.h` | `MakeHttpClassifier(SemanticHttpConfig)`, wrapped in `MakeCachingClassifier` | `SetSemanticClassifier` |
| `alignment_http.h` | `MakeHttpAlignmentChecker(AlignmentHttpConfig)` | `SetAlignmentChecker` |
| `judge_http.h` | `MakeHttpJudge(JudgeHttpConfig)` | `SetJudge` |
| `entity_http.h` | `MakeHttpRecogniser(EntityHttpConfig)`, wrapped in `MakeCachingRecogniser`. `QuerySupportedEntities` asks a service what it finds | `SetEntityRecogniser` |

```cpp
curblane::models::SemanticHttpConfig cfg;
cfg.base_url = "http://127.0.0.1:9101/v1";
cfg.model = "prompt-guard-2-86m";
cfg.family = "prompt-guard";
engine.SetSemanticClassifier(curblane::models::MakeCachingClassifier(curblane::models::MakeHttpClassifier(cfg)));
```

The config fields, the model families and the protocol each client speaks are in
[integrations/semantic-http.md](integrations/semantic-http.md), [alignment.md](alignment.md), [judge.md](judge.md) and
[entity-recognition.md](entity-recognition.md). The clients are safe to call from several threads, with one
keep-alive connection per thread and service.

## The checks

Built-in check ids, the rails they run on by default, and where each is documented in detail
([checks-reference.md](checks-reference.md)).

| Id | Rails (default) | What it decides |
|---|---|---|
| `content-flood` | inbound | collapses repeated lines before length checks (`modify`) |
| `output-size` | inbound | caps a segment's size (`modify`) |
| `context-budget` | inbound | caps the whole turn's intake (`modify`) |
| `prompt-injection` | inbound | injection phrasing, after decoding entities, homoglyphs, base64, ROT13 (`flag`; arms the turn) |
| `pii` | inbound, outbound | redact or substitute personal data (`modify` out, `flag` in), `exempt` approved sources |
| `restore` | tool_call | put real values back into a call's arguments, per tool and type (`modify` / `escalate` / `block`) |
| `exfil` | tool_call | PII or secrets in the arguments of a call that leaves the machine (`escalate`) |
| `destructive` | tool_call | delete / overwrite / terminate tools and shell commands (`escalate` / `block`) |
| `tool-gate` | tool_call | consequential calls after untrusted input, by provenance, transport and containment (`escalate` / `flag`) |
| `refusal-review` | outbound | model refusals correlated with suspicious input (`flag`) |
| `semantic` | inbound, outbound | your classifier; **off** until wired |
| `external` | (yours) | declared in the policy but implemented by the host |

## Guarantees

- `GuardrailEngine::Check` returns exactly one verdict. A check that throws a `std::exception` is handled by the
  policy's `failMode` (per-check override): fail-open yields a `flag` whose annotation says the check was skipped,
  fail-closed a `block` with a safe stub; either way the verdict carries `failed: true`. An action verifier that
  throws leaves the original verdict. There is no per-check timeout in the engine: a check that can hang
  (a model call) must bound itself. An `AuditSink` must not throw.
- `Policy::FromJson` never throws. `CheckContext::FromJson` ignores unknown keys and drops malformed
  `substitutions` entries; a mistyped scalar field (for example a number where `segment_text` is a string) throws
  an `nlohmann::json::exception`, so a host that builds contexts from untrusted JSON should catch it (the server
  reports a request it cannot read as an HTTP error). A host that sets the C++ fields directly cannot hit this.
- The PII detector and the credential scanner are **linear** single-pass scanners with constant stack and no regular
  expressions. The remaining checks (injection, refusal, `destructive`, `argRules`) use `std::regex` with bounded
  patterns on text capped at `kHardMaxScanChars`; they are measured in [performance.md](performance.md).
- `Check`, `Detector` and `SubstitutionMap` (const methods) hold no hidden state. `Detector::Substitute` mutates only
  the map you pass.
- The library does no I/O.

## Versioning

`CURBLANE_VERSION` is the library version (also the `X-Curblane-Engine` header). `CURBLANE_SCHEMA_VERSION` (also
`kSchemaVersion`, and the `schema_version` field of every response) changes only on a breaking change to
`CheckContext`, `Verdict` or the response envelopes; adding an optional field does not change it. A host that
depends on a field checks the schema version and treats an absent optional field as "not provided".
