# Source layout

Where things live in `src/curblane/`, for someone adding a check, a pattern or a policy key. Everything in `src/` is
internal; the public surface is `include/curblane/` ([api-reference.md](api-reference.md)).

| File | Contents |
|---|---|
| `guardrail_engine.cpp` | `GuardrailEngine` (registration, `Check`, the verifier and audit seams, `WrapUntrusted`), `Compose` (how verdicts combine), enum and JSON conversion, the `CheckContext` builders |
| `policy.cpp` | `Policy`: the shipped default, merging a document onto it, **the lint tables** (every key a policy may use), rail selection, loading, `Parse`, per-agent resolution |
| `checks_internal.h` | What the check files share (`Get<>`, regex helpers) and the factories the engine calls. Not installed |
| `checks_content.cpp` | `content-flood`, `output-size`, `context-budget`, `refusal-review` |
| `checks_injection.cpp` | `prompt-injection`: the 70 patterns **and their required literals**, the views only it scans (leetspeak, ROT13, camel case), span redaction, and the deployment's own `patterns` (read, linted, matched with `safe_regex.cpp`) |
| `safe_regex.cpp` | a regular expression matcher that cannot backtrack, for JSON Schema `pattern` (`tool-schema`), the `patterns` of `prompt-injection` and the `regexes` of `pii` (which also ask where it matched). Always built |
| `hidden_text.cpp` | the canonical form (entities, homoglyphs, whitespace), the base64, hex and Morse decoders, and `HiddenText()`; shared by `prompt-injection`, `pii`, `exfil` and `semantic` |
| `checks_pii.cpp` | `pii` (built from `checks.pii`) |
| `checks_restore.cpp` | `restore`: putting the real values back into a tool call that carries stand-ins |
| `checks_action.cpp` | `destructive` (rules and shell-command classification), `exfil`, `tool-gate`, `provenance`, `decisions`, the approval options |
| `checks_scope.cpp` | `tool-scope`: the values of a call against the limits the host sent with it (`tool_scopes`): reading an address, a path or a URL, matching, the verdict |
| `checks_action_internal.h` | what `destructive` and `command-review` share: `argRules` entries, the shell-approval settings |
| `checks_command_review.cpp` | `command-review`: the model judge's second opinion on a shell or file-tool call |
| `checks_tool_schema.cpp` | `tool-schema` |
| `checks_alignment.cpp` | `alignment`: asks the host's judge whether a tool call follows from what the user asked |
| `alignment.cpp` | the trajectory (`Trajectory`, `ApprovalRule`, `CallDigest`) that `Session`, `decisions` and the judges use, and `TaintedValueVerdict`, the one place a value from flagged content is recognised (`provenance` and `alignment` both call it) |
| `pii.cpp`, `pii_scan.cpp`, `pii_checks.cpp`, `pii_surrogate.cpp` | the PII detector: types, packs and regions, the scanner for the types with their own shape, the validators (IBAN, Luhn, CPR, ...), stand-ins ([pii-detection.md](pii-detection.md)) |
| `pii_devices.cpp`, `pii_address.cpp` | IMEI, VIN and GPS coordinate pairs; street addresses by their street word, name and house number, with the postcode and place after them |
| `entity_types.cpp`, `entity_substitution.cpp` | what the rest of curblane names entities with (`curblane/entity.h`, namespace `curblane::entity`; `curblane/pii.h` re-exports the names as `curblane::pii::...`): type names, the names of the identifiers a policy defines, `SubstitutionMap`, the caveats of a stand-in |
| `pii_ids.cpp`, `pii_id_tables.h`, `pii_words_utf8.h`, `pii_cjk_words.h` | the table of national identifiers: shapes, validators, context words in the languages they are written in, and the generated reference tables (place codes, unissued prefixes). `tests/ids_oracle.py` checks each validator against python-stdnum |
| `pii_custom.cpp` | identifiers a policy defines: the pattern subset, the checks, the process-wide names |
| `pii_regex.cpp` | rules a policy defines with a full regular expression (`checks.pii.regexes`): compiling, the lint against ordinary text, the search in overlapping 32 KB pieces |
| `pii_network.cpp` | IPv4, IPv6, MAC addresses and web addresses |
| `secret_scan.cpp` | the credential scanner |
| `semantic_check.cpp` | the model-backed check seam |
| `session.cpp` | `Session` |

`checks_content.cpp`, `checks_injection.cpp`, `checks_tool_schema.cpp` (with `json_schema.cpp`),
`checks_output_injection.cpp`, `semantic_check.cpp` and `checks_alignment.cpp` are built only when their
`CURBLANE_WITH_<MODULE>` option is ON (`src/curblane/CMakeLists.txt`), and so are the PII detector (`checks_pii.cpp` and
the `pii_*.cpp` files; `pii_ids.cpp`, `pii_custom.cpp` and
`pii_surrogate.cpp` have options of their own), `secret_scan.cpp`, `checks_judge.cpp`, `checks_action.cpp`, and the shell classifier
(`shell_parse.cpp`, `shell_classify.cpp` with the class names in `shell_class_names.h`, which every build has, `program_spec.cpp`, `command_notes.cpp`, the embedded program specs and
`checks_command_review.cpp`, which also needs the judge and the action checks; `shell_powershell.cpp` and `code_classify.cpp` have options of their own); code outside them reaches them under
`#if CURBLANE_HAS_<MODULE>` (`curblane/features.h`).

## Adding a check

1. Write the check as a function `Verdict(const CheckContext&)` in the file that fits, or a new `checks_<name>.cpp`
   (add it to `src/curblane/CMakeLists.txt`).
2. Expose a factory in `checks_internal.h` that reads its section of the policy and returns a `CheckFn`.
3. Call it from `GuardrailEngine::RegisterDefaults`, in the position the check should run (registration order is run
   order), guarded by the policy.
4. Give it a default entry in `Policy::Default()` and its keys in the lint tables, both in `policy.cpp`. The lint test
   fails if the shipped policy uses a key the tables do not know.
5. Document it in [checks-reference.md](checks-reference.md).

## Adding an injection pattern

Add the pattern to `kInjectionPatterns` and its required lower-case literal(s) at the same position in
`kInjectionLiterals` (both in `checks_injection.cpp`; the array sizes must agree). Add an exemplar to
`GuardrailPromptInjection.EveryPatternStillFlagsItsExemplar`. Start the pattern with a literal, not a `(?:a|b)` group,
and test it against a long run of each letter (see the comment above the table and [performance.md](performance.md)).
