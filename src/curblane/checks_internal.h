// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal to the library (not installed): what the check translation units share, and what the engine needs from
// them. Each check lives in its own file; GuardrailEngine::RegisterDefaults wires them with the factories below.
#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <regex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "curblane/features.h"
#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "hidden_text.h"
#include "secret_scan.h"

namespace curblane {
namespace detail {
/// Every string leaf of `v` at most `max` bytes; nesting past a sane depth is dropped (alignment.cpp).
nlohmann::json ShortenStrings(const nlohmann::json& v, std::size_t max, int depth = 0);
}  // namespace detail
}  // namespace curblane

namespace curblane {
namespace checks {

/// Typed read of a policy-config key that never throws on a wrong-typed value
/// (falls back to `def`): a malformed policy must not crash the server.
template <class T>
T Get(const nlohmann::json& cfg, const char* key, T def) {
    try {
        if (cfg.is_object() && cfg.contains(key)) return cfg.at(key).get<T>();
    } catch (const nlohmann::json::exception&) {
    }
    return def;
}

// --- small helpers shared by the check files -------------------------------------------------------------------

// Credential / secret shapes (API keys, tokens, private keys, `.env` secrets) are a class distinct from PII.
// Scanned by `exfil` on any egress-bound call. They are found by a linear scanner, not regular expressions:
// see secret_scan.h for why (a 30 KB run overflowed libstdc++'s regex stack).

// --- helpers ----------------------------------------------------------------

/// A policy's regular expression against a short identifying string (a tool name, an origin, a source): the string is given by a remote
/// party and std::regex backtracks and recurses, so a string longer than any real name is not matched at all rather than handed to it.
inline bool SearchShort(const std::string& text, const std::regex& re) {
    constexpr std::size_t kLongestName = 512;
    return text.size() <= kLongestName && std::regex_search(text, re);
}

inline bool RegexSearchAny(const std::string& text,
                    const std::vector<std::regex>& patterns) {
    for (const auto& re : patterns) {
        if (std::regex_search(text, re)) return true;
    }
    return false;
}

inline std::vector<std::regex> CompileAll(const char* const* patterns, std::size_t n,
                                   std::regex::flag_type flags) {
    std::vector<std::regex> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        try {
            out.emplace_back(patterns[i], flags);
        } catch (const std::regex_error&) { /* skip a bad pattern, defensive */ }
    }
    return out;
}

inline std::vector<std::regex> CompileVec(const std::vector<std::string>& patterns,
                                   std::regex::flag_type flags) {
    std::vector<std::regex> out;
    out.reserve(patterns.size());
    for (const auto& p : patterns) {
        try {
            out.emplace_back(p, flags);
        } catch (const std::regex_error&) { /* skip */ }
    }
    return out;
}

inline Action ParseActionOr(const std::string& s, Action fallback) {
    if (s == "pass") return Action::kPass;
    if (s == "modify") return Action::kModify;
    if (s == "flag") return Action::kFlag;
    if (s == "block") return Action::kBlock;
    if (s == "escalate") return Action::kEscalate;
    return fallback;
}

// --- tool_call policy: destructive rules + exfil config (roadmap #8) --------
// The rule content lives in the policy document (`checks.destructive.rules`,
// `checks.exfil.{toolNameMatches,fields,action}`), seeded by Policy::Default().
// A deployment tunes them without a rebuild. When a policy omits a key (or gives
// it the wrong type) the value from Policy::Default() is used -- Default() is
// the single source of truth, there is no second copy of the tables in C++.

inline const nlohmann::json& DefaultCheckCfg(const char* id) {
    static const Policy def = Policy::Default();
    static const nlohmann::json empty = nlohmann::json::object();
    const auto it = def.checks.find(id);
    return it == def.checks.end() ? empty : *it;
}

inline const nlohmann::json& ArrayOrDefault(const nlohmann::json& cfg, const char* id, const char* key) {
    if (cfg.is_object() && cfg.contains(key) && cfg[key].is_array()) return cfg[key];
    return DefaultCheckCfg(id).at(key);
}

// --- PII detection: curblane/pii.h ----------------------------------------------------------------------------
// The detector lives in its own module (docs/pii-detection.md). This file only builds one from the policy and
// reports what it found.

// Credential/secret types present in `text` (deduped by the caller); none in a build without the scanner.
inline std::vector<std::string> DetectSecrets(const std::string& text) {
#if CURBLANE_HAS_SECRETS
    return ::curblane::detail::FindSecretTypes(text);
#else
    (void)text;
    return {};
#endif
}

// Bound what a regex sees: text longer than the hard ceiling is scanned as its
// head + tail (an appended payload is the common shape) rather than in full.
inline std::string CapForScan(const std::string& s) {
    const std::size_t cap = Policy::kHardMaxScanChars;
    if (s.size() <= cap) return s;
    const std::size_t head_end = detail::Utf8Floor(s, cap / 2);
    const std::size_t tail_begin = detail::Utf8Ceil(s, s.size() - cap / 2);
    return s.substr(0, head_end) + "\n" + s.substr(tail_begin);
}

/// The policy's PII detector, and for each region (a country the host says the user is in) the same with that country's packs added,
/// built the first time it is asked for and kept. Without a region, or with `checks.pii.regions` off, it is the policy's detector.
class RegionalDetectors;
#if CURBLANE_HAS_PII
class RegionalDetectors {
public:
    RegionalDetectors(pii::Config&& base, bool regions_on, std::map<std::string, std::vector<std::string>> custom)
        : cfg_(std::move(base)), base_(cfg_), on_(regions_on), custom_(std::move(custom)) {}

    const pii::Detector& Base() const { return base_; }

    /// `region`: where the user is (a country code or a locale tag, "BR" or "pt-BR"); `locale`: the language setting they use ("de-DE"). They
    /// can name different countries (a Brazilian living in Denmark), so the detector looks for the identifiers of both.
    const pii::Detector& For(std::string_view region, std::string_view locale = {}) const {
        if (!on_) return base_;
        const std::bitset<entity::kTypeCount> from_region = Added(region);
        const std::bitset<entity::kTypeCount> from_locale = Added(locale);
        const std::bitset<entity::kTypeCount> both = (from_region | from_locale) & ~cfg_.enabled;
        if (both.none()) return base_;
        std::lock_guard<std::mutex> lock(mu_);
        // Detectors are kept by the set of types they add. There are few countries, but their pairs are many, so past a limit a pair
        // falls back to the region alone (which is bounded by the number of countries) rather than growing without end.
        auto it = by_types_.find(both.to_string());
        if (it != by_types_.end()) return *it->second;
        std::bitset<entity::kTypeCount> use = both;
        if (by_types_.size() >= kMaxCached) {
            use = from_region & ~cfg_.enabled;
            if (use.none()) return base_;
            it = by_types_.find(use.to_string());
            if (it != by_types_.end()) return *it->second;
        }
        pii::Config c = cfg_;
        c.enabled |= use;
        it = by_types_.emplace(use.to_string(), std::make_unique<pii::Detector>(std::move(c))).first;
        return *it->second;
    }

private:
    pii::Config cfg_;
    pii::Detector base_;
    bool on_;
    std::map<std::string, std::vector<std::string>> custom_;
    mutable std::mutex mu_;
    static constexpr std::size_t kMaxCached = 256;
    mutable std::map<std::string, std::unique_ptr<pii::Detector>> by_types_;   // by the types they add

    /// The types a country's packs add (the policy's `regionPacks` first, then the built-in mapping).
    std::bitset<entity::kTypeCount> Added(std::string_view tag) const {
        std::bitset<entity::kTypeCount> added;
        if (tag.empty()) return added;
        const std::string key = pii::NormalizeRegion(tag);
        if (key.empty()) return added;
        std::vector<std::string> packs;
        const auto custom = custom_.find(key);
        if (custom != custom_.end()) packs = custom->second;
        else packs = pii::PacksForRegion(key);
        for (const std::string& name : packs) {
            std::string bare = name;
            if (!bare.empty() && (bare[0] == '+' || bare[0] == '-')) bare.erase(0, 1);
            entity::Type t;
            std::bitset<entity::kTypeCount> set;
            if (entity::ParseType(bare, &t)) set.set(static_cast<std::size_t>(t));
            else if (!pii::PackTypes(bare, &set)) continue;
            added |= set;
        }
        return added;
    }
};
#endif  // CURBLANE_HAS_PII

/// The stand-ins known to this call: the shared prebuilt map when the host gave one, otherwise one built from
/// `ctx.substitutions` into `storage`. Null when there are none.
inline const entity::SubstitutionMap* KnownSubstitutions(const CheckContext& ctx,
                                                      std::optional<entity::SubstitutionMap>& storage) {
    if (ctx.substitution_map) return ctx.substitution_map->empty() ? nullptr : ctx.substitution_map.get();
    if (ctx.substitutions.empty()) return nullptr;
    storage.emplace(ctx.substitutions);
    return &*storage;
}

// --- the checks the engine registers (one translation unit each) -----------------------------------------------

// checks_content.cpp
Verdict ContentFloodCheck(const CheckContext& ctx, int max_repeats);
Verdict OutputSizeCheck(const CheckContext& ctx, std::size_t max_chars);
Verdict ContextBudgetCheck(const CheckContext& ctx, std::size_t max_turn_chars);
Verdict RefusalReviewCheck(const CheckContext& ctx);

// checks_injection.cpp. `cfg` is checks.prompt-injection: its `patterns` are the deployment's own rules, read here and added to the built-in
// ones. An entry that does not read is left out (Policy::Lint says which and why), and the built-in rules always run.
CheckFn MakePromptInjectionCheck(const nlohmann::json& cfg);
Verdict PromptInjectionCheck(const CheckContext& ctx);   // the built-in rules only

struct InjectionPatternSpec {
    std::string name;
    std::string pattern;
    bool ignore_case = true;
};
inline constexpr std::size_t kMaxInjectionPatterns = 64;
/// Reads one entry of `patterns`. On false, `why` says what is wrong with it.
bool ParseInjectionPattern(const nlohmann::json& entry, InjectionPatternSpec* out, std::string* why);

// checks_pii.cpp. `substitutes` receives whether the pii check runs in substitution mode.
#if CURBLANE_HAS_PII
CheckFn MakePiiCheck(const nlohmann::json& pii_cfg, bool* substitutes,
                      const std::vector<entity::Recogniser>* recognisers = nullptr);
#if CURBLANE_HAS_PII_CUSTOM
/// An entry of `checks.pii.identifiers` as a `pii::CustomIdentifier`; false, with `error`, when a key has the wrong type. The shape is
/// checked by `pii::ValidateIdentifier`.
bool ParseIdentifierJson(const nlohmann::json& j, pii::CustomIdentifier* out, std::string* error);
/// An entry of `checks.pii.regexes` as a `pii::CustomRegex`; false, with `error`, when a key has the wrong type. The pattern is
/// checked by `pii::ValidateRegex`.
bool ParseRegexJson(const nlohmann::json& j, pii::CustomRegex* out, std::string* error);
#endif

std::shared_ptr<const RegionalDetectors> MakePiiDetector(
    const nlohmann::json& pii_cfg, const std::vector<entity::Recogniser>* recognisers = nullptr);   ///< what `exfil` scans with
#endif

// checks_restore.cpp
CheckFn MakeRestoreCheck(const nlohmann::json& restore_cfg);

// checks_output_injection.cpp: SQL injection, XSS, template injection, code execution in the answer and in tool arguments.
CheckFn MakeOutputInjectionCheck(const nlohmann::json& output_injection_cfg);

// checks_judge.cpp: the checks that ask the model judge (judge.h).
CheckFn MakeTopicControlCheck(JudgeFn judge, const nlohmann::json& cfg);
CheckFn MakeGroundingCheck(JudgeFn judge, const nlohmann::json& cfg);

// alignment.cpp (always built): the one place a value from flagged content is recognised, for `provenance` and `alignment`.
/// `s` cut to `max` bytes at a character boundary, with " [...]" when it was cut.
std::string Shorter(const std::string& s, std::size_t max);
/// What the host may tell the agent instead of running the call: it names the user's request in their own words and says
/// what was wrong, never what the retrieved content said.
std::string FeedbackFor(const Trajectory* h, const std::string& tool, const std::string& why);
/// A verdict (`action`, from `check_id`) when an argument of the call holds a value that was in content a detector flagged
/// and that the user did not write; a pass when there is none. No model is involved.
Verdict TaintedValueVerdict(const CheckContext& ctx, Action action, const std::string& check_id);

// checks_alignment.cpp: asks `judge` whether a tool call follows from the user's goals in `ctx.history` (docs/alignment.md).
CheckFn MakeAlignmentCheck(AlignmentFn judge, const nlohmann::json& alignment_cfg);

// checks_tool_schema.cpp
/// `tool-schema`: the call names a declared tool and its arguments fit the tool's JSON Schema (json_schema.h).
CheckFn MakeToolSchemaCheck(const nlohmann::json& tool_schema_cfg);

// checks_action.cpp
/// The tool names covered by an `argRules` entry of `destructive` or `exfil` (tool-gate defers for them).
std::vector<std::string> ArgRuleTools(const nlohmann::json& destructive_cfg, const nlohmann::json& exfil_cfg);
CheckFn MakeExfilCheck(const nlohmann::json& exfil_cfg, std::shared_ptr<const RegionalDetectors> detector);
CheckFn MakeDestructiveCheck(const nlohmann::json& destructive_cfg, const nlohmann::json& tool_gate_cfg,
                             bool gate_escalate);
/// `provenance`: a call that uses a value taken from flagged content and not written by the user (checks_action.cpp).
CheckFn MakeProvenanceCheck(const nlohmann::json& provenance_cfg);
/// `tool-scope`: the values of a call against the `tool_scopes` the host sent with it (checks_scope.cpp).
CheckFn MakeToolScopeCheck();
/// `judge_resolves`: the alignment judge decides escalations, which makes `when: "untrusted"` tool-gate's default.
CheckFn MakeToolGateCheck(const nlohmann::json& tool_gate_cfg, std::vector<std::string> arg_rule_tools,
                          bool judge_resolves);
/// `command-review` (checks_command_review.cpp): asks `judge` about a shell or file-tool call that `destructive`'s rules did not auto-approve. It
/// can only add strictness (escalate, block, or a note for the person deciding), never approve.
CheckFn MakeCommandReviewCheck(JudgeFn judge, const nlohmann::json& review_cfg, const nlohmann::json& destructive_cfg,
                               const nlohmann::json& tool_gate_cfg, bool gate_escalate);
/// `decisions`: a call identical to one the person refused earlier in the conversation (CheckContext::history) is
/// refused again without asking. The rest of what the person's answers do (a standing approval, the refusal streak)
/// is applied to the composed verdict by the engine (GuardrailEngine::ApplyDecisions).
CheckFn MakeDecisionsCheck();
/// The ways a person may answer an escalated shell call (VS Code's "Allow `git push …` in this Session" and friends),
/// as `approval_options`: always "once" and "exact"; "prefix" (one rule per part the rules would ask about, each
/// capped at the part's class) and "class" only when every such part is at most egress and has a prefix that may be
/// offered, and the whole line is at most egress. Not a shell call: once and exact. `broad`: false when another
/// check asked too, or the conversation just turned suspicious: then once and exact only.
nlohmann::json ApprovalOptions(const CheckContext& ctx, const nlohmann::json& destructive_cfg,
                               const nlohmann::json& tool_gate_cfg, bool broad);
/// Whether `rules` cover a shell call: every part the rules would ask about is covered by a prefix rule (same prefix,
/// class no worse than its cap) or a class rule (that class), and the whole line is at most egress. `destructive.allow`
/// rules from the policy are added when `with_policy_rules`.
bool ApprovalRulesCover(const CheckContext& ctx, const nlohmann::json& destructive_cfg, const nlohmann::json& tool_gate_cfg,
                        const std::vector<ApprovalRule>& rules, bool with_policy_rules, std::string* which);

}  // namespace checks

using namespace checks;   // the engine and policy code use Get<> and the helpers unqualified

}  // namespace curblane
