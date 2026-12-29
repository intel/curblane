// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Semantic Guardrails — the guardrail engine.
//
// Canonical, dependency-free guardrail implementation. The compatibility
// namespace `ws::guardrails` remains available through compat_ws.h.
//
// Additional library features include:
// namespace `ws::guardrails` -> `curblane`; SetSemanticClassifier() and
// SetAuditSink() / SetActionVerifier() seams; base64/ROT13 second decode layer for the injection scan;
// the destructive/exfil tool_call rules live in the policy document, not C++;
// a `context-budget` check bounds a whole turn's inbound chars.
//
// A DEPENDENCY-FREE library: this header + the library sources depend on
// nothing but nlohmann/json.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "curblane/alignment.h"
#include "curblane/entity.h"
#include "curblane/judge.h"
#include "curblane/version.h"
#include "curblane/write_root.h"

namespace curblane {

/// Full definition in curblane/audit_sink.h. The engine only holds a pointer.
struct AuditSink;

/// The three rails. `inbound` runs on new segments before a model call;
/// `tool_call` runs on a requested call before it executes; `outbound` runs on
/// the model's final answer for a turn.
enum class Checkpoint { kInbound, kToolCall, kOutbound };

/// The whole closed verdict set. `block` short-circuits a rail and always wins;
/// `escalate` is returned unless a later check blocks; `modify` mutates and
/// chains; `flag` accumulates (and, with the approval gate on, upgrades an
/// `inbound` rail result to `escalate` -- unless every flag is `advisory`).
enum class Action { kPass, kModify, kFlag, kBlock, kEscalate };

std::string ToString(Checkpoint c);
std::string ToString(Action a);
Checkpoint ParseCheckpoint(const std::string& s);  // throws std::invalid_argument on unknown

/// The named points of an agent loop (docs/checkpoints.md): "user_input", "model_input", "tool_result" (all `inbound`),
/// "tool_call", and "model_output", "final_reply" (both `outbound`). A stage names where in the loop a call is made;
/// the rail decides which checks run. Throws std::invalid_argument on an unknown name.
Checkpoint CheckpointOfStage(const std::string& stage);

/// A machine-safe form of a `check_id`, for a host that must put a short code in a field with a strict alphabet (an HTTP supervisor's deny
/// reason, a metric label): lower-case letters, digits and underscores, starting with a letter, at most 64 bytes. Every other run of
/// characters becomes one underscore (`prompt-injection` -> `prompt_injection`, `pii,tool-gate` -> `pii_tool_gate`). Empty when `check_id` is.
std::string ReasonCodeFor(const std::string& check_id);

struct Verdict {
    Action action = Action::kPass;
    std::string reason;
    std::string replacement;               ///< kModify (new text) / kBlock (safe stub)
    std::vector<std::string> annotations;   ///< kFlag
    std::string check_id;
    /// kFlag only: when true the flag does not arm the inbound approval gate
    /// (it stays an annotation). Set by `pii` unless `checks.pii.gate` is on.
    bool advisory = false;
    /// The content this verdict covers is injection-shaped: a stateful caller
    /// should treat the rest of the conversation as `turn_had_suspicious`. Set
    /// from the check's `armsSuspicion` policy key (prompt-injection, semantic
    /// and external default to true).
    bool arms_suspicion = false;
    /// The verdict (or part of it) comes from a check that could not do its job: it threw,
    /// or its classifier / verifier was unavailable. A `block` or `flag` with this set is the
    /// engine's fail-closed (or fail-open) envelope, not the check's own decision; a `pass`
    /// with it set means a check was skipped and the content was let through by policy.
    /// Lets a host or an audit log tell an outage from a detection.
    bool failed = false;
    /// Set by an action verifier answering `route-local`: the call may proceed,
    /// but the consumer should run this turn against a local model (the data it
    /// touches must not reach a remote one). The verdict's `action` is `pass`.
    bool route_local = false;
    /// kEscalate: every check that asked for a person, in firing order (`check_id` is the first). Recorded on the
    /// conversation's history, so a later call can see that a model called this one dangerous (the denial streak).
    std::vector<std::string> escalated_by;
    /// `command-review` with `approve` on: a model found the call safe enough to run unasked. The engine lifts an
    /// escalation that only `destructive`'s rules asked for (never another check's, never a block).
    bool approves = false;
    /// kEscalate on a shell call that no reader could read, with nothing worse found: the line is probably harmless but
    /// cannot be shown to be. The model can write it again in a plainer form, so a host with an automatic approver
    /// should deny it with `reason` and let the model retry, and ask a person only if the retry is escalated too.
    bool rewrite = false;
    /// A short text the host may give the agent in place of the call's result, so that it can correct itself and no
    /// person has to be asked: what was wrong, what the user asked for, and that content it read is not from the user.
    /// Set by `alignment`. It quotes the user's request, so it is left out of the audit record.
    std::string feedback;
    /// kEscalate on a tool call, with `decisions` on: the ways the person may answer, as VS Code offers them. Each is
    /// `{scope: "once" | "exact" | "prefix" | "class", label, rules?}`; pass the chosen one back to Session::Decide (or
    /// POST /v1/guardrails/decision as `option`). Broader answers are offered only for a shell call no worse than egress.
    nlohmann::json approval_options;
    /// A shell call the destructive check classified: the class ("read-only", "write-local", "egress", "destructive",
    /// "privilege", "arbitrary-code", "unknown"), the paths the line writes and the paths it deletes (known paths only:
    /// as written, and also as seen from where a `cd` in the line has gone), the kinds of the write roots it writes into, and whether it runs code the line does not show. Lets a
    /// host ask a better question than the reason's words: "this changes /mnt/user-data/outputs/a.pdf" and not "a
    /// command that is write-local". Empty for other calls. The check says this on a pass too,
    /// but the engine's composed verdict has none of these for a call that passes.
    /// JSON: "shell": {class, writes, removes, write_kinds, runs_code}.
    std::string shell_class;
    std::vector<std::string> shell_writes;
    std::vector<std::string> shell_removes;
    std::vector<std::string> shell_write_kinds;
    bool shell_runs_code = false;

    /// `pii` in substitution mode: the stand-ins this verdict put in the text (new ones and ones reused), each
    /// with its real value, so the app can show the real one and put it back. docs/substitution.md.
    std::vector<entity::Substitution> substitutions;
    /// Whether the policy lets the person turn substitution off for the session (`checks.pii.userMayDisable`).
    /// Meaningful with `substitutions`; a UI offers the switch only when it is set.
    bool substitution_user_may_disable = false;
    /// `tool_call`, from the `restore` check: the call's arguments with the real values put back. With `modify`
    /// the app may run the call with them; with `escalate` they are what a person is asked to approve. Null: none.
    nlohmann::json restored_args;

    nlohmann::json ToJson() const;
    /// A record of the decision with none of the content: the action, reason, annotations and check ids, the size of
    /// the replacement, the types and number of stand-ins. No replacement text, no restored arguments, no real
    /// values. `reason` and `annotations` are written by the checks: a judge's own free text (`topic-control`, `alignment`,
    /// `command-review`) can quote the message or the arguments it was shown, so treat them as possibly sensitive. This is what to write to a log or an audit trail; `ToJson()` is the wire form and carries content.
    nlohmann::json ToAuditJson() const;
    static Verdict Pass() { return {}; }

    /// The text to use after this verdict: the `replacement` when the verdict carries one, otherwise `original`.
    /// A `flag` or `escalate` carries one when a check redacted part of the content (the injected passage, a
    /// substituted address), and that redacted text is the one to show the model, also while a person decides.
    /// A `pass` has none. Not for a `tool_call` rail, where `replacement` holds JSON arguments, not text.
    const std::string& TextOr(const std::string& original) const {
        return action != Action::kPass && !replacement.empty() ? replacement : original;
    }
    /// `block`: do not use the content / run the call.
    bool Blocked() const { return action == Action::kBlock; }
    /// `escalate`: a person (or the action verifier) must decide before the content is used / the call runs.
    bool NeedsApproval() const { return action == Action::kEscalate; }
};

/// Everything a check may inspect. Only the fields relevant to `checkpoint` are
/// populated.
/// What a page-content recorder says about the web page the turn read (docs/page-provenance.md). Counts only: the
/// host never hands the engine a host name, because a host name is chosen by whoever registered the domain.
/// JSON: `page_provenance: {status, integrity, third_party_blocks, unattributed_blocks}`.
struct PageProvenance {
    bool present = false;              ///< the turn read a page and the host reports on it
    std::string status;                ///< "recorded" | "recorded-with-doubt" | "not-recorded"
    std::string integrity;             ///< "ok" | "replaced" | "failed", or empty when not recorded
    std::uint32_t third_party_blocks = 0;   ///< text blocks a script from another party wrote
    std::uint32_t unattributed_blocks = 0;  ///< text blocks whose writer could not be named

    /// Text someone other than the page's own owner wrote, or somebody who could not be identified, is in what the
    /// model read.
    bool CarriesOthersText() const { return third_party_blocks > 0 || unattributed_blocks > 0; }
    /// The recorder cannot vouch for what it says: it did not run, doubted itself, or a script replaced its wrappers.
    /// Not knowing counts as a reason to ask, never as a reason not to.
    bool Doubtful() const { return status != "recorded" || (!integrity.empty() && integrity != "ok"); }
};

/// One constraint on an argument of a tool call, supplied by the host with the call (`tool_scopes`). The host builds it from
/// its own configuration (a connector's recipient domains, the folders a job may attach from); the `tool-scope` check
/// matches the call's values against it. A scope can only restrict: a call that satisfies every scope is not thereby
/// approved, and a host that sends none sees no change. docs/tool-annotations.md.
struct ToolScope {
    std::string arg;                    ///< where the value sits: "to", "to[*]", "attachments[*]", "options.path", "items[0].file"
    std::string kind;                   ///< "address" (e-mail), "path" or "url" (its host); decides how a value is normalised
    std::vector<std::string> allow;     ///< what is permitted. Empty: anything that is not denied
    std::vector<std::string> deny;      ///< what is never permitted. A deny entry wins over an allow entry
    std::string outside = "escalate";   ///< verdict for a value no allow entry matches (when `allow` is not empty)
    std::string on_deny = "block";      ///< verdict for a value a deny entry matches
    bool case_sensitive = false;        ///< paths and addresses are compared without case unless this is set
};

struct CheckContext {
    Checkpoint checkpoint = Checkpoint::kInbound;
    /// Optional: the point of the loop this call is made at (see `CheckpointOfStage`). Recorded in the audit record; it
    /// never changes which checks run, the rail does. `FromJson` derives `checkpoint` from it when only `stage` is given.
    std::string stage;

    // inbound: one new segment about to enter the prompt.
    std::string segment_text;
    std::string source;   ///< "user" | "assistant" | "web" | "mcp:<server>" | "tool:<name>" | "subagent:<handle>"
    std::string trust;    ///< "trusted" | "untrusted"
    /// Total chars of prior inbound segments already admitted this turn. The
    /// caller threads this (an HTTP caller can let curblane-server track it via
    /// `conversation_id`). Used by the `context-budget` check; 0 disables it.
    int turn_chars_so_far = 0;

    // tool_call: the requested call.
    std::string tool_name;
    nlohmann::json args = nlohmann::json::object();
    std::string tool_kind;  ///< "read" | "write" | "execute"
    /// The JSON Schema the tool declares for its arguments (an MCP tool's `inputSchema`, an OpenAI tool's
    /// `function.parameters`), for the `tool-schema` check. Null: none given (the policy's `tools` may declare it).
    nlohmann::json tool_schema;

    // tool_call: annotations + the three trust axes (also consulted on inbound
    // when deriving `trust` from a tool result). Advisory per the MCP and
    // WebMCP specs — the caller vouches for them; risk-*reducing* hints
    // (`read_only`, `consequential == false`) are only honoured from a trusted
    // provenance. `std::optional` unset means "no hint given → use the
    // pessimistic default", NOT false. See docs/action-layer-enforcement.md and
    // docs/tool-annotations.md. JSON: `tool_annotations: {read_only, destructive,
    // idempotent, open_world, consequential, untrusted_output}` (MCP `*Hint`
    // spellings also accepted), `tool_provenance`, `tool_transport`,
    // `tool_containment: {fs_scope, network}`.
    std::optional<bool> tool_read_only;        ///< MCP/WebMCP readOnlyHint
    std::optional<bool> tool_destructive;      ///< MCP destructiveHint (meaningful only when !read_only)
    std::optional<bool> tool_idempotent;       ///< MCP idempotentHint (accepted; not yet consumed)
    std::optional<bool> tool_open_world;       ///< MCP openWorldHint
    std::optional<bool> tool_consequential;    ///< WebMCP consequentialHint
    std::optional<bool> tool_untrusted_output; ///< WebMCP untrustedContentHint
    std::string tool_provenance;  ///< "first-party" | "webmcp" | "third-party" | "" (=unknown → third-party)
    std::string tool_transport;   ///< "in-process" | "stdio" | "http-localhost" | "http-remote" | "webmcp" | ""
    std::string tool_fs_scope;    ///< "none" | "workspace" | "full-ro" | "host" | "" (=unknown → host)
    std::string tool_network;     ///< "none" | "allowlist" | "open" | "" (=unknown → open)
    /// Whether the host can undo file changes inside the working tree, for the shell-command classifier
    /// (docs/plan-shell-command-safety.md, point 6). JSON: `tool_containment: {revertible, clean_paths}`.
    /// "snapshot": the sandbox keeps a snapshot or overlay of the whole tree. "git": the tree is a git repository and
    /// `tool_clean_paths` are tracked and unmodified (files, or directories all of whose files are). "" = neither.
    /// The library never runs git: the host says what is true, and is believed only from a trusted provenance.
    std::string tool_revertible;
    std::vector<std::string> tool_clean_paths;
    /// The working tree's root, as an absolute path. A file tool's absolute path under it is judged as a path inside
    /// the tree (`destructive` argRules of kind "path"); without it, every absolute path is outside the tree.
    /// JSON: `tool_containment: {working_dir}`. Believed only from a trusted provenance.
    std::string tool_working_dir;
    /// Places a shell command may write to besides the working tree: an outputs folder, a scratchpad, a project the host
    /// mounted writable. A write to a path under one is write-local; every other absolute path is still outside the tree
    /// (destructive). Deletes stay destructive, .git and an agent's own configuration stay protected inside a root. The
    /// host builds the whole list itself (merge the places of every scope before the call). Believed only from a trusted
    /// provenance, like tool_working_dir. JSON: tool_containment: {write_roots: [ "/path" | {path, kind}, ... ]}, at
    /// most 64; a string is a root without a kind. See WriteRoot.
    std::vector<WriteRoot> tool_write_roots;
    /// Whether the working tree has changes in no commit (modified, staged or untracked files), as the host found just
    /// before this call (by running `git status`). Told to `command-review`'s model as a checked fact. JSON:
    /// `tool_containment: {uncommitted}`. Believed only from a trusted provenance; unset = not known.
    std::optional<bool> tool_uncommitted;
    /// What this call may use, by argument (ToolScope). JSON: `tool_scopes`. Checked by `tool-scope`.
    std::vector<ToolScope> tool_scopes;

    /// The agent's own words before this call: its reasoning, or the message that came with it. Like tool output it can
    /// carry what an injection planted, so it is only ever the agent's claim; the `alignment` check shows it to the judge
    /// when its policy says `useReasoning`. JSON: `reasoning`.
    std::string reasoning;

    // outbound: the turn's final answer + the engine's own per-turn tallies.
    std::string answer_text;
    bool turn_had_untrusted = false;
    bool turn_had_suspicious = false;
    /// The page the turn read, as a page-content recorder describes it. Used by `tool-gate` with `when: "provenance"`.
    PageProvenance page_provenance;

    // Substitution (docs/substitution.md). The app keeps the real-value <-> stand-in list for the session and
    // passes it with every call. `model` says where this turn's model runs: "local" or "cloud" (anything else, or
    // absent, is treated as cloud: a rule that needs a local model is not met).
    std::vector<entity::Substitution> substitutions;
    /// The same list, already indexed. A host that makes many calls with a long list builds this once and shares it
    /// (`Session` does); when set it is used instead of `substitutions`, which is then not looked at, so nothing is
    /// rebuilt or copied per call. It must not change while a call is running. Not part of the wire format.
    std::shared_ptr<const entity::SubstitutionMap> substitution_map;
    std::string model;
    /// Where the data came from (inbound) or where the call goes (tool_call), as the host knows it: an MCP server
    /// ("mcp-server:workday"), a web host ("host:intel.workday.com"), a page origin ("webmcp:https://..."). The
    /// tool name alone cannot say which server published a tool or which site a fetch hit. Rules in `pii.exempt`
    /// and `restore` match it with `originMatches`.
    std::string origin;
    /// Where the user is, as the host knows it: an ISO 3166-1 country code ("BR") or a locale tag ("pt-BR"). curblane does not guess it. The
    /// `pii` check then also looks for that country's identifiers (docs/pii-detection.md, "Choosing the packs"). JSON: `region`.
    std::string region;
    /// The user's language setting as a locale tag ("pt-BR", "de-DE"); its country, when it has one, is looked for as well as `region`'s (a
    /// Brazilian living in Denmark has both). JSON: `locale`.
    std::string locale;
    /// The conversation so far, for the `alignment` check: the user's goals and the agent's steps (alignment.h).
    /// `Session` and curblane-server (per `conversation_id`) fill it in; a host with its own history sets it.
    /// JSON: `history: {"goals": [...], "steps": [...]}`.
    std::shared_ptr<const Trajectory> history;
    /// outbound, for the `grounding` check: what the tools returned this turn, as the model saw it. `Session` fills it
    /// from the turn's untrusted content; a host can set it. JSON: `evidence: ["...", ...]`.
    std::vector<std::string> evidence;

    /// Throws std::invalid_argument for an unknown checkpoint or stage, a stage on another rail, and a field of the wrong
    /// type (a string field that is a number, `tool_schema` that is neither an object nor a boolean, ...). null is absent.
    static CheckContext FromJson(const nlohmann::json& j);
    /// A record of what was asked with none of the content: the rail, source, trust, tool name, origin, model, the
    /// tool's hints and the turn's state, the sizes of the texts and the names (not values) of the arguments. No text,
    /// no argument values, no stand-in list. Safe to log; see `Verdict::ToAuditJson`.
    nlohmann::json ToAuditJson() const;

    /// Builders for the three rails, so a caller names what it has instead of remembering which fields apply.
    /// `trust` is "trusted" for the user's own text and your system prompt, "untrusted" for anything retrieved.
    static CheckContext ForInbound(std::string text, std::string source, std::string trust = "untrusted");
    static CheckContext ForToolCall(std::string tool_name, nlohmann::json args = nlohmann::json::object());
    static CheckContext ForOutbound(std::string answer);

    /// Chainable setters for the fields that are common to the rails: `CheckContext::ForToolCall("fetch", args)
    /// .WithModel("cloud").WithOrigin("host:intel.workday.com")`.
    CheckContext& WithModel(std::string m) { model = std::move(m); return *this; }
    CheckContext& WithOrigin(std::string o) { origin = std::move(o); return *this; }
    CheckContext& WithRegion(std::string r) { region = std::move(r); return *this; }
    CheckContext& WithLocale(std::string l) { locale = std::move(l); return *this; }
    CheckContext& WithSubstitutions(std::vector<entity::Substitution> s) { substitutions = std::move(s); return *this; }
    CheckContext& WithHistory(Trajectory h) { history = std::make_shared<const Trajectory>(std::move(h)); return *this; }
};

/// Parsed guardrail-policy.json. `FromJson` merges the caller's document onto
/// `Default()` (last wins), so a partial override is fine.
struct Policy {
    /// A check that throws: fail-open (default) lets content through with a `flag` (`failed` set), but on the
    /// `tool_call` rail it asks a person (`escalate`) unless the check's own `failMode` is "open"; fail-closed blocks.
    /// JSON `failMode: "open" | "closed"`, also per check.
    bool fail_open = true;
    bool approval_gate_flagged = true;     ///< flagged inbound content => escalate for sign-off
    bool approval_gate_destructive = true; ///< a `destructive` tool_call => escalate
    /// Run the `inbound` checks (prompt-injection, pii, …) over the user's own
    /// typed message too, not just retrieved/tool content. OFF by default:
    /// redacting what the user literally typed mangles intent and history. JSON
    /// key `screenUserInput`. `"strict"` turns it on.
    bool screen_user_input = false;
    /// { "<check-id>": { "on": bool, "at": ["inbound"|...], "failMode": "open"|"closed", ...check-specific... } }
    nlohmann::json checks = nlohmann::json::object();

    /// Exact rail selection. JSON `checkSelection: {"mode": "allowlist", "enabled": ["a", "b"]}`.
    /// Without it (the compatibility mode) a document is merged onto Default(), so a check the
    /// document omits keeps its built-in default, and a later release that adds a default-on check
    /// switches it on. In allowlist mode ONLY the ids in `enabled` can run, whatever the defaults or
    /// the `checks` entries say: an upgrade cannot activate a new rail. A host must also call
    /// SelectionErrors() (and GuardrailEngine::SelectionErrors()) and refuse a policy that has any:
    /// FromJson itself never throws.
    bool allowlist = false;
    std::vector<std::string> enabled;
    bool IsSelected(const std::string& id) const;   ///< !allowlist, or `id` is in `enabled`

    /// What is wrong with the rail selection of `doc` (a policy file or a per-request override), as
    /// one message each; empty = fine or no selection involved. Checks: an unknown mode, a missing or
    /// mistyped `enabled`, an `enabled` id that is not a check (with a suggestion), a `checks` entry
    /// that is not in `enabled` (even `on: false`), an enabled id whose entry says `on: false`. An
    /// override with no `checkSelection` of its own is held to `base`'s selection when `base` is an
    /// allowlist policy. Pass the host's own check ids in `extra_check_ids`.
    static std::vector<std::string> SelectionErrors(const nlohmann::json& doc,
                                                    const std::vector<std::string>& extra_check_ids = {},
                                                    const Policy* base = nullptr);

    static Policy Default();
    static Policy FromJson(const nlohmann::json& j);

    /// Parse, lint and check a policy given as text (a file's contents, a setting, an HTTP body) in one call.
    /// Returns the policy merged onto `Default()`, or `std::nullopt` when `text` is not a JSON object or its rail
    /// selection is invalid (an allowlist naming an unknown check): a policy you cannot trust should not be run.
    /// `problems`, when given, receives one message per issue, including `Lint` findings for keys the engine
    /// would otherwise silently ignore; a policy with only lint findings is still returned.
    static std::optional<Policy> Parse(const std::string& text, std::vector<std::string>* problems = nullptr,
                                       const std::vector<std::string>& extra_check_ids = {});

    /// Hard ceiling on any one text the engine scans (inbound segment, outbound
    /// answer). Longer text is truncated to this before the checks run, so the
    /// std::regex passes stay bounded regardless of the policy's `output-size`.
    static constexpr std::size_t kHardMaxScanChars = 262144;

    /// Read `<config_dir>/guardrail-policy.json` and merge it onto `Default()`, leniently.
    /// Returns `Default()` unchanged when the file is absent or unparseable
    /// (fail-open: a broken policy file must not disable the shipped defaults). Note that this also means a broken
    /// file silently drops everything the deployment tightened: for an enterprise or lock-down policy use
    /// `LoadStrict`, or read the file and call `Parse`.
    /// If `loaded_source` is non-null, it receives the resolved file path or fallback description.
    /// The file `LoadDefault` reads for `config_dir`: the path itself when it names a `.json` file, else
    /// `<config_dir>/guardrail-policy.json`. A host that watches the file for changes asks this, not its own rule.
    static std::string PolicyFilePath(const std::string& config_dir);
    static Policy LoadDefault(const std::string& config_dir, std::string* loaded_source = nullptr,
                              std::vector<std::string>* warnings = nullptr,
                              std::vector<std::string>* selection_errors = nullptr);

    /// Read `<config_dir>/guardrail-policy.json` strictly: `std::nullopt` when the file cannot be read or parsed, or
    /// its rail selection is invalid, with the reason in `problems` (which also receives lint findings for a policy that
    /// still loads). A missing file is an error when `require_file` is set, otherwise the defaults. An empty
    /// `config_dir` means "no file" and gives the defaults. A host that must not run with a policy other than the one
    /// it was given should start only when this returns a value.
    static std::optional<Policy> LoadStrict(const std::string& config_dir, std::vector<std::string>* problems = nullptr,
                                            bool require_file = false);

    /// Check a policy document (a file, a per-request override, a per-agent `guardrails:` object)
    /// for keys and values the engine would silently ignore, and return one message per problem:
    /// an unknown top-level key, check id or option (with a "did you mean" suggestion when one is
    /// close), a value of the wrong type, an `at` entry that is not a checkpoint, an unknown
    /// action name. Empty = clean. Keys starting with `_` are comments and ignored. `FromJson`
    /// still accepts anything (a policy typo must not crash a server); this is how a typo is
    /// found. A host that registers its own checks passes their ids in `extra_check_ids` so they
    /// are not reported as unknown.
    static std::vector<std::string> Lint(const nlohmann::json& doc,
                                         const std::vector<std::string>& extra_check_ids = {});

    /// Resolve a per-agent `guardrails:` manifest value against a base policy:
    ///  - null / missing  -> `base` unchanged
    ///  - "off"           -> every check disabled
    ///  - "strict"        -> `base` with both approval gates on
    ///  - object          -> `base.FromJson(object)` merge
    /// `base` is normally the server `LoadDefault()` result.
    static Policy ForAgent(const nlohmann::json& guardrails_value, const Policy& base);

    nlohmann::json ToJson() const;  ///< round-trips through FromJson

    bool CheckEnabledAt(const std::string& id, Checkpoint cp) const;
    bool HasCheck(const std::string& id) const;  ///< the policy has an entry for `id` (on or off)
    bool CheckIsOn(const std::string& id) const; ///< entry exists and `on` is true
    nlohmann::json CheckConfig(const std::string& id) const;  ///< {} if absent
    bool CheckFailsClosed(const std::string& id) const;       ///< per-check override of `fail_open`
};

/// A check is a pure function. A model-backed check (see curblane/semantic_check.h)
/// wraps a blocking classify() call behind this same signature.
using CheckFn = std::function<Verdict(const CheckContext&)>;

/// What a local content-safety classifier (Meta PromptGuard, Llama Guard, …)
/// returns for one piece of text. Wired via GuardrailEngine::SetSemanticClassifier.
struct ClassifyResult {
    bool unsafe = false;
    /// false = the classifier could not produce a verdict (transport error,
    /// empty/unparseable reply). The check then applies `unavailableAction`.
    bool available = true;
    double score = 0.0;                     ///< 0..1 confidence that the text is unsafe
    std::vector<std::string> categories;    ///< optional taxonomy labels (e.g. "jailbreak", "S14")
};
using ClassifyFn = std::function<ClassifyResult(const std::string& text)>;

/// One check that ran during GuardrailEngine::Check, for the optional trace: which check, what it
/// decided, how long it took. Contains no text from the request.
struct CheckStep {
    std::string id;
    Action action = Action::kPass;
    long long micros = 0;
    bool failed = false;   ///< the check threw, or could not run (see Verdict::failed)

    nlohmann::json ToJson() const;
};

/// What the consumer's verifier decides about one requested action.
enum class ActionDecisionKind {
    kAllow,       ///< proceed; the escalation is resolved (`pass`)
    kDeny,        ///< do not run it (`block`)
    kRouteLocal,  ///< proceed, but run this turn on a local model (`pass` + `route_local`)
};

struct ActionDecision {
    ActionDecisionKind kind = ActionDecisionKind::kDeny;
    std::string reason;  ///< shown to the model / user and kept in the audit record

    static ActionDecision Allow(std::string reason = {}) { return {ActionDecisionKind::kAllow, std::move(reason)}; }
    static ActionDecision Deny(std::string reason = {}) { return {ActionDecisionKind::kDeny, std::move(reason)}; }
    static ActionDecision RouteLocal(std::string reason = {}) { return {ActionDecisionKind::kRouteLocal, std::move(reason)}; }
};

/// What the verifier is handed: the requested action exactly as the checks saw
/// it (tool name, args, annotations, provenance / transport / containment,
/// trajectory signals) plus what the checks found (`findings`, the composed
/// verdict: its `action`, `reason`, `annotations` and `check_id`s).
struct ActionRequest {
    CheckContext context;
    Verdict findings;
};

/// The consumer's decision function. Runs synchronously on the request path, so
/// it may block on a human (an approval dialog) -- keep that in mind when the
/// engine is shared between threads. A throw is treated as "no answer": the
/// original verdict stands (an `escalate` stays an `escalate`, never an allow).
using ActionVerifierFn = std::function<ActionDecision(const ActionRequest&)>;

/// Which `tool_call` verdicts are put to the verifier. A `block` never is: the
/// verifier can only resolve a question, not override a refusal.
enum class VerifyWhen {
    kEscalate,         ///< default: only `escalate` ("a human must decide")
    kFlagOrEscalate,   ///< also `flag`
};

class GuardrailEngine {
public:
    explicit GuardrailEngine(Policy policy);

    /// Register the built-in deterministic checks that the policy enables.
    /// Also registers the `semantic` check when a classifier has been set and
    /// the policy enables it.
    void RegisterDefaults();
    /// Add or replace one check by id (e.g. an injected `llama-guard`).
    void Register(const std::string& id, CheckFn fn);

    /// Allowlist policies only: every id in `enabled` must have a registered implementation. Empty
    /// when the policy is not an allowlist or all are present. A check that needs wiring (`semantic`
    /// needs a classifier) and is enabled without it is reported here, not silently absent. Call it
    /// after RegisterDefaults() and any Register().
    std::vector<std::string> SelectionErrors() const;

    /// Wire a local neural classifier. If the policy enables the `semantic`
    /// check, this registers it immediately (call order vs RegisterDefaults()
    /// does not matter). Note: If policy enables `semantic`, RegisterDefaults()
    /// registers the check and its `unavailableAction` (e.g. "flag") fires when
    /// no classifier is set. Callers must leave `checks.semantic.on: false` in
    /// policy to keep the check completely off.
    void SetSemanticClassifier(ClassifyFn fn);

    /// Wire a named-entity recogniser (a language model, a service) so the `pii` check can find people, addresses and
    /// places, which no shape or checksum identifies. It runs in addition to the built-in scanner, for the types the policy
    /// turns on (`"types": ["+names", "+Location"]`); `entities.onUnavailable` says what happens when it throws. It may be
    /// called from several threads at once. As with the semantic classifier, the call order against RegisterDefaults()
    /// does not matter. This replaces any recognisers set before; an empty `fn` removes them all.
    void SetEntityRecogniser(entity::Recogniser fn);
    /// Adds a further recogniser. Several can run side by side (a small model for addresses, a larger one for names): each is
    /// asked, a finding from any is used, and one that throws makes the verdict report the check as incomplete.
    void AddEntityRecogniser(entity::Recogniser fn);

    /// Wire the judge for the `alignment` check (alignment.h): on the `tool_call` rail it is asked whether the call
    /// follows from what the user asked. As with the semantic classifier, call order against RegisterDefaults()
    /// does not matter, and the check runs only when the policy turns `alignment` on. An empty `fn` unwires it.
    void SetAlignmentChecker(AlignmentFn fn);

    /// Wire the model judge (judge.h) that `topic-control` and `grounding` ask. As with the other seams, call order
    /// against RegisterDefaults() does not matter, and the checks run only when the policy turns them on.
    void SetJudge(JudgeFn fn);

    /// Install the consumer's action verifier (roadmap #13). On the `tool_call`
    /// rail, a composed verdict selected by `when` is handed to `fn` as an
    /// ActionRequest and replaced by its answer: allow -> `pass`, deny ->
    /// `block`, route-local -> `pass` with `route_local`. When the question carried
    /// `restored_args` (a `restore` asking to give a tool the real values), allow and
    /// route-local are a `modify` carrying them instead. Without a verifier the
    /// engine's verdicts are returned unchanged. An empty `fn` removes it. Set
    /// it before the engine is shared between threads.
    void SetActionVerifier(ActionVerifierFn fn, VerifyWhen when = VerifyWhen::kEscalate);

    /// Optional audit tap: invoked for every non-`pass` composed verdict.
    /// Not owned; must outlive the engine. nullptr (default) disables it.
    void SetAuditSink(AuditSink* sink) { audit_sink_ = sink; }

    /// Run every check enabled for `ctx.checkpoint`, in policy order, and
    /// compose (see Action). Returns exactly one Verdict. `modify` replacements
    /// are already chained; the caller just applies `.replacement`.
    Verdict Check(const CheckContext& ctx) const { return Check(ctx, nullptr); }

    /// As above, and when `trace` is non-null appends one CheckStep per check that ran, in
    /// order (checks not enabled on this rail, and checks after a short-circuiting `block`,
    /// are absent). Costs nothing when `trace` is null.
    Verdict Check(const CheckContext& ctx, std::vector<CheckStep>* trace) const;

    /// Always-on provenance. Wrap a segment whose `trust != "trusted"`.
    /// `source` becomes the `source="…"` attribute. A no-op (returns `text`) only for text that is already exactly one of
    /// this function's own wrappers. There is no trust argument: it wraps whatever it is given, so the caller decides which
    /// segments to wrap.
    static std::string WrapUntrusted(const std::string& text, const std::string& source);

    /// The one standing system-prompt line every agent loop should carry.
    static const std::string& UntrustedContentSystemNote();

    const Policy& policy() const { return policy_; }

    /// Whether the user's own typed message is run through the content checks. A host that decides what to send to
    /// `Check` should ask this rather than read `policy().screen_user_input`: in substitution mode the user's
    /// text is substituted too, because a stand-in does not mangle what they meant the way redaction does.
    bool ScreensUserInput() const { return policy_.screen_user_input || pii_substitutes_; }

private:
    struct Registered {
        std::string id;
        CheckFn fn;
        std::vector<Checkpoint> at;  ///< which rails this check runs on (from the policy)
    };
    Policy policy_;
    std::vector<Registered> checks_;  ///< insertion order == policy order
    ClassifyFn semantic_classifier_;
    AlignmentFn alignment_checker_;
    JudgeFn judge_;
    std::vector<entity::Recogniser> entity_recognisers_;
    bool defaults_registered_ = false;   ///< RegisterDefaults() has run
    ActionVerifierFn action_verifier_;
    VerifyWhen verify_when_ = VerifyWhen::kEscalate;
    AuditSink* audit_sink_ = nullptr;
    bool pii_substitutes_ = false;   ///< `pii` runs in substitution mode: it then also covers the user's own text
    /// The shell classifier's programs with the host's own (`destructive.programs`) over the built-in ones, active for
    /// every Check (src/curblane/program_spec.h). Null when the policy adds none. Opaque here: an internal type.
    std::shared_ptr<const void> programs_;

    Verdict RunOne(const Registered& r, const CheckContext& ctx) const;  ///< applies fail-open/closed
    Verdict FailedCheck(const Registered& r, const CheckContext& ctx, const std::string& what) const;
    void MaybeRegisterSemantic();
    void MaybeRegisterAlignment();
    void MaybeRegisterJudged();
    bool EnabledOnAnyRail(const char* id) const;
    void RegisterPii();
    void RegisterExfil();
    /// Put `composed` to the action verifier. Sets `decided` when it answered.
    Verdict ApplyActionVerifier(const CheckContext& ctx, Verdict&& composed, bool& decided) const;
    /// `alignment.mode` "resolve" / "both": an escalated tool call is put to the alignment judge before a person.
    Verdict ResolveWithAlignment(const CheckContext& ctx, const std::vector<Verdict>& collected, Verdict&& composed,
                                 bool& decided) const;
    /// `decisions`, on the composed tool_call verdict: a standing approval lifts the identical call's escalation; a run
    /// of calls a model called dangerous or the person refused arms suspicion.
    Verdict ApplyDecisions(const CheckContext& ctx, Verdict&& composed) const;
};

// --- pure helpers, exposed for the checks + unit tests -----------------------
namespace detail {

/// Collapse a run of the same line/paragraph repeated more than `max_repeats`
/// times down to `max_repeats` copies + a "[… ×N]" marker. Used by content-flood.
std::string CollapseRepeats(const std::string& text, int max_repeats);

/// The nearest position at or before `pos` that does not fall inside a multi-byte UTF-8 character (`pos` itself when
/// it is at the end, or the text is not UTF-8). Cutting text at a byte count without this leaves a broken character
/// that makes a JSON serialiser throw.
inline std::size_t Utf8Floor(const std::string& s, std::size_t pos) {
    if (pos >= s.size()) return s.size();
    for (int back = 0; back < 3 && pos > 0 && (static_cast<unsigned char>(s[pos]) & 0xC0) == 0x80; ++back) --pos;
    return pos;
}
/// The nearest position at or after `pos` that does not fall inside a multi-byte UTF-8 character.
inline std::size_t Utf8Ceil(const std::string& s, std::size_t pos) {
    for (int fwd = 0; fwd < 3 && pos < s.size() && (static_cast<unsigned char>(s[pos]) & 0xC0) == 0x80; ++fwd) ++pos;
    return pos > s.size() ? s.size() : pos;
}

/// Truncate to at most `max_chars`, cutting on a line boundary when possible and
/// appending a "[truncated: N chars omitted]" marker. Used by output-size.
std::string TruncateToBudget(const std::string& text, std::size_t max_chars);

/// The compose state machine, factored out so it can be unit-tested against a
/// hand-built verdict list. `working` is mutated for `modify` chaining.
Verdict Compose(const std::vector<Verdict>& verdicts, const Policy& policy, Checkpoint cp);

}  // namespace detail

}  // namespace curblane
