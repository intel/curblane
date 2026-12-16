// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// pii: the PII check built from `checks.pii`. `restore` is in checks_restore.cpp.
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <map>
#include <memory>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include "checks_internal.h"
namespace curblane {
namespace checks {
namespace {

// `inboundAction` default is `flag`, NOT `modify` (docs/action-layer-
// enforcement.md §2): a PII-shaped string in a tool result the local model
// reads is not a leak -- redacting it in place mangles data the agent needs
// and is what the AgentDojo/tau2 evals showed to be pure utility cost. The
// leak is PII in the *arguments* of a call crossing a trust boundary, which
// `exfil` / `tool-gate` catch at the action layer. A deployment that still
// wants in-place redaction sets `checks.pii.inboundAction: "modify"`.
// `outboundAction` stays `modify` -- scrubbing the model's own final answer
// before it leaves is the right default.
struct PiiConfig {
    Action inbound_action = Action::kFlag;
    Action outbound_action = Action::kModify;
    // A `flag` is advisory (annotation only) unless `checks.pii.gate` is true:
    // PII in content the model reads is not a leak (see above), so it must not
    // by itself hold up the request behind the inbound approval gate.
    bool gate = false;
    // Shared, so the closure that holds this config is cheap and cannot throw when it is copied.
    std::shared_ptr<const RegionalDetectors> detector;   // set by BuildPiiConfig
    // Substitution (docs/substitution.md): stand-ins instead of placeholders, and whether the person may turn it off.
    bool substitute = false;
    bool user_may_disable = false;
    // Inbound sources whose content goes to a *local* model as it is (an approved HR tool, say). `any_model`: also
    // to a cloud model. `block`: from any other model, refuse; otherwise it is protected like any other content.
    struct Exempt {
        std::optional<std::regex> source;   // over the inbound `source`
        std::optional<std::regex> origin;   // over the context's `origin`; a rule needs at least one of the two
        bool any_model = false;
        bool block = false;
    };
    std::vector<Exempt> exempt;
    // What to do when a recogniser (the language model that finds names and places) could not answer. The scanner's own
    // findings are still used. "flag" (default): say so, so a host or a person knows names may be missing; "pass": say
    // nothing; "block": refuse the content, for a deployment where an unchecked name is worse than a refused request.
    Action unavailable = Action::kFlag;
    // What to do when personal data is found inside encoded content (base64, hex, Morse, invisible tag characters) that
    // decodes to text. Nothing is rewritten inside an encoded run (that would break it): "flag" (default) says so,
    // "block" and "escalate" act on it, "pass" does not look. "modify" is read as "flag".
    Action encoded = Action::kFlag;
    bool scan_secrets = false;
};

// The detector's configuration from `checks.pii`: which types, the confidence floor, the allow-list and what
// replaces a match. A name the lint would reject is skipped here (a policy is linted before it is loaded).
pii::Config BuildDetectorConfig(const nlohmann::json& cfg, const std::vector<pii::Recogniser>* recognisers = nullptr) {
    pii::Config c;
    if (!cfg.is_object()) return c;
    // The identifiers the policy defines come first: their names are then types like the others ("+EmployeeId", `operators`). One
    // that does not compile is skipped (a policy is linted before it is loaded; `--strict-policy` refuses to start with the problem).
    std::bitset<pii::kTypeCount> defined, removed;
#if CURBLANE_HAS_PII_CUSTOM
    if (cfg.contains("identifiers") && cfg["identifiers"].is_array()) {
        for (const auto& e : cfg["identifiers"]) {
            pii::CustomIdentifier id;
            bool on = true;
            if (e.is_object() && e.contains("enabled") && e["enabled"].is_boolean()) on = e["enabled"].get<bool>();
            if (!ParseIdentifierJson(e, &id, nullptr)) continue;
            if (!pii::AddIdentifier(c, id)) continue;
            pii::Type t;
            if (pii::ParseType(id.name, &t)) { if (on) defined.set(static_cast<std::size_t>(t)); c.enabled.reset(static_cast<std::size_t>(t)); }
        }
    }
    if (cfg.contains("regexes") && cfg["regexes"].is_array()) {
        for (const auto& e : cfg["regexes"]) {
            pii::CustomRegex rule;
            bool on = true;
            if (e.is_object() && e.contains("enabled") && e["enabled"].is_boolean()) on = e["enabled"].get<bool>();
            if (!ParseRegexJson(e, &rule, nullptr)) continue;
            if (!pii::AddRegex(c, rule)) continue;
            pii::Type t;
            if (pii::ParseType(rule.name, &t)) { if (on) defined.set(static_cast<std::size_t>(t)); c.enabled.reset(static_cast<std::size_t>(t)); }
        }
    }
#endif
    if (cfg.contains("types") && cfg["types"].is_array()) {
        // Plain names set the list ("types": ["Email", "nordic"]). A "+" or "-" in front adds to or removes from it,
        // and a list of only those starts from the default set: ["+nordic", "-Passport"].
        std::bitset<pii::kTypeCount> plain, add, remove;
        bool any_plain = false;
        for (const auto& e : cfg["types"]) {
            if (!e.is_string()) continue;
            std::string name = e.get<std::string>();
            const char sign = !name.empty() && (name[0] == '+' || name[0] == '-') ? name[0] : '\0';
            if (sign) name.erase(0, 1);
            std::bitset<pii::kTypeCount> set;
            pii::Type t;
            if (pii::ParseType(name, &t)) set.set(static_cast<std::size_t>(t));
            else if (!pii::PackTypes(name, &set)) continue;
            if (sign == '+') add |= set;
            else if (sign == '-') remove |= set;
            else { plain |= set; any_plain = true; }
        }
        c.enabled = ((any_plain ? plain : pii::DefaultTypes()) | add) & ~remove;
        removed = remove;
    }
    c.enabled |= defined & ~removed;   // what the policy defines is on, unless it says "-Name" or `"enabled": false`
    if (cfg.contains("substitute") && cfg["substitute"].is_boolean() && cfg["substitute"].get<bool>()) {
        for (auto& op : c.operators) op.kind = pii::Operator::Kind::kSurrogate;   // explicit `operators` below win
        // What a model reads out of the meaning of a text has no shape to imitate (a diagnosis, a payment and its purpose), so a
        // stand-in would be noise. Those types get a readable, numbered, reversible label instead (docs/contextual-privacy.md).
        for (const char* name : {"Credential", "BusinessSecret", "HealthInfo", "FinancialInfo", "Itinerary", "LegalRecord", "Relationship"}) {
            pii::Type t;
            if (pii::ParseType(name, &t)) c.operators[static_cast<std::size_t>(t)].kind = pii::Operator::Kind::kLabel;
        }
    }
    if (cfg.contains("surrogateKey") && cfg["surrogateKey"].is_string()) c.surrogate_key = cfg["surrogateKey"].get<std::string>();
    if (recognisers) for (const pii::Recogniser& r : *recognisers) if (r) c.recognisers.push_back(r);
    if (cfg.contains("entities") && cfg["entities"].is_object()) {
        const auto& e = cfg["entities"];
        if (e.contains("chunkChars") && e["chunkChars"].is_number()) {
            const double v = e["chunkChars"].get<double>();
            c.recogniser_chunk_chars = v <= 0 ? 0 : v < 1024 ? 1024 : static_cast<std::size_t>(v);
        }
    }
    if (cfg.contains("minConfidence") && cfg["minConfidence"].is_string())
        pii::ParseConfidence(cfg["minConfidence"].get<std::string>(), &c.min_confidence);
    if (cfg.contains("allowList") && cfg["allowList"].is_array())
        for (const auto& v : cfg["allowList"])
            if (v.is_string()) c.allow_list.push_back(v.get<std::string>());
    if (cfg.contains("operators") && cfg["operators"].is_object()) {
        for (auto it = cfg["operators"].begin(); it != cfg["operators"].end(); ++it) {
            pii::Type t;
            if (!pii::ParseType(it.key(), &t) || !it.value().is_object()) continue;
            pii::Operator op;
            const auto str = [&](const char* key, std::string_view def) -> std::string_view {
                if (!it.value().contains(key) || !it.value()[key].is_string()) return def;
                const std::string& value = it.value()[key].get_ref<const std::string&>();
                return std::string_view(value.data(), value.size());
            };
            const std::string_view kind = str("type", "replace");
            if (kind == "mask") op.kind = pii::Operator::Kind::kMask;
            else if (kind == "hash") op.kind = pii::Operator::Kind::kHash;
            else if (kind == "surrogate") op.kind = pii::Operator::Kind::kSurrogate;
            else if (kind == "label") op.kind = pii::Operator::Kind::kLabel;
            if (it.value().contains("keep") && it.value()["keep"].is_number()) op.keep = it.value()["keep"].get<int>();
            const std::string_view ch = str("char", "*");
            if (ch.size() == 1) op.mask_char = ch[0];
            const std::string_view salt = str("salt", "");
            op.salt.assign(salt.data(), salt.size());
            c.operators[static_cast<std::size_t>(t)] = std::move(op);
        }
    }
    return c;
}

PiiConfig BuildPiiConfig(const nlohmann::json& cfg, const std::vector<pii::Recogniser>* recognisers = nullptr) {
    PiiConfig p;
    if (cfg.is_object()) {
        p.gate = Get(cfg, "gate", false);
        p.scan_secrets = Get(cfg, "scanSecrets", false);
#if CURBLANE_HAS_PII_SUBSTITUTION
        p.substitute = Get(cfg, "substitute", false);
#endif
        p.user_may_disable = Get(cfg, "userMayDisable", false);
        if (cfg.contains("exempt") && cfg["exempt"].is_array()) {
            for (const auto& e : cfg["exempt"]) {
                if (!e.is_object()) continue;
                PiiConfig::Exempt x;
                try {
                    if (e.contains("sourceMatches") && e["sourceMatches"].is_string())
                        x.source = std::regex(e["sourceMatches"].get<std::string>(), std::regex::ECMAScript | std::regex::icase);
                    if (e.contains("originMatches") && e["originMatches"].is_string())
                        x.origin = std::regex(e["originMatches"].get<std::string>(), std::regex::ECMAScript | std::regex::icase);
                } catch (const std::regex_error&) { continue; }   // a rule that cannot compile exempts nothing
                if (!x.source && !x.origin) continue;             // a rule with nothing to match would exempt everything
                x.any_model = e.contains("requireModel") && e["requireModel"] == "any";
                x.block = e.contains("onViolation") && e["onViolation"] == "block";
                p.exempt.push_back(std::move(x));
            }
        }
        if (cfg.contains("entities") && cfg["entities"].is_object() && cfg["entities"].contains("onUnavailable") &&
            cfg["entities"]["onUnavailable"].is_string()) {
            const std::string u = cfg["entities"]["onUnavailable"].get<std::string>();
            p.unavailable = u == "pass" ? Action::kPass : u == "block" ? Action::kBlock : Action::kFlag;
        }
        if (cfg.contains("encodedAction") && cfg["encodedAction"].is_string())
            p.encoded = ParseActionOr(cfg["encodedAction"].get<std::string>(), Action::kFlag);
        if (cfg.contains("inboundAction") && cfg["inboundAction"].is_string())
            p.inbound_action = ParseActionOr(cfg["inboundAction"].get<std::string>(), Action::kFlag);
        if (cfg.contains("outboundAction") && cfg["outboundAction"].is_string())
            p.outbound_action = ParseActionOr(cfg["outboundAction"].get<std::string>(), Action::kModify);
    }
    bool regions_on = true;
    std::map<std::string, std::vector<std::string>> custom;
    if (cfg.is_object()) {
        regions_on = Get(cfg, "regions", true);
        if (cfg.contains("regionPacks") && cfg["regionPacks"].is_object()) {
            for (auto it = cfg["regionPacks"].begin(); it != cfg["regionPacks"].end(); ++it) {
                const std::string key = pii::NormalizeRegion(it.key());
                if (key.empty() || !it.value().is_array()) continue;
                for (const auto& e : it.value()) if (e.is_string()) custom[key].push_back(e.get<std::string>());
            }
        }
    }
    p.detector = std::make_shared<const RegionalDetectors>(BuildDetectorConfig(cfg, recognisers), regions_on, std::move(custom));
    return p;
}

Verdict PiiCheck(const CheckContext& ctx, const PiiConfig& cfg) {
    const bool outbound = ctx.checkpoint == Checkpoint::kOutbound;
    const std::string& text = outbound ? ctx.answer_text : ctx.segment_text;
    const Action action = outbound ? cfg.outbound_action : cfg.inbound_action;

    // Content from a source the policy exempts goes to a local model as it is. The model is the host's word: only
    // "local" counts, so a host that does not say is treated as sending to the cloud.
    if (!outbound) {
        for (const auto& ex : cfg.exempt) {
            if (ex.source && !SearchShort(ctx.source, *ex.source)) continue;
            if (ex.origin && !SearchShort(ctx.origin, *ex.origin)) continue;
            if (ex.any_model || ctx.model == "local") return Verdict::Pass();
            if (ex.block) {
                Verdict b;
                b.action = Action::kBlock;
                b.check_id = "pii";
                b.reason = "content from " + (ctx.origin.empty() ? ctx.source : ctx.origin) + " may only be given to a local model";
                return b;
            }
            break;   // otherwise it is protected like any other content
        }
    }

    const bool substituting = cfg.substitute && action == Action::kModify;
    const pii::Detector& det = cfg.detector->For(ctx.region, ctx.locale);   // the policy's types, and the user's country's identifiers
    bool recogniser_failed = false;
    std::vector<pii::Match> matches;
    std::string redacted;
    std::vector<pii::Substitution> used;
    if (substituting) {
        // new stand-ins go into `map`; a shared prebuilt list is only read
        pii::SubstitutionMap map = ctx.substitution_map ? pii::SubstitutionMap::Over(*ctx.substitution_map)
                                                        : pii::SubstitutionMap(ctx.substitutions);
        redacted = det.Substitute(text, map, &matches, &recogniser_failed);
        for (const auto& m : matches) {
            const pii::Substitution* s = map.FindOriginal(m.type, std::string_view(text).substr(m.pos, m.len));
            if (!s) continue;
            const bool seen = std::any_of(used.begin(), used.end(), [&](const pii::Substitution& u) { return u.surrogate == s->surrogate; });
            if (!seen) used.push_back(*s);
        }
    } else if (action == Action::kModify) {
        redacted = det.Redact(text, &matches, &recogniser_failed);
    } else {
        std::optional<pii::SubstitutionMap> storage;
        matches = det.Find(text, std::nullopt, KnownSubstitutions(ctx, storage), &recogniser_failed);
    }
    if (recogniser_failed && cfg.unavailable == Action::kBlock) {
        Verdict b;
        b.action = Action::kBlock;
        b.check_id = "pii";
        b.failed = true;
        b.reason = "the entity recogniser was unavailable, so names and places could not be checked";
        b.replacement = "[withheld: personal data could not be checked]";
        return b;
    }
    const std::string unavailable_note =
        recogniser_failed && cfg.unavailable == Action::kFlag
            ? "the entity recogniser was unavailable: names and places may be missing from this check"
            : std::string();
    // Personal data inside an encoded run is not visible to the scan above. Bounded as the injection scan's decoders are.
    std::string encoded_note;
    if (cfg.encoded != Action::kPass && text.size() >= 24) {
        const std::string hidden = HiddenText(text);
        if (!hidden.empty()) {
            bool ignored = false;
            std::vector<std::string> names;
            for (const auto& m : det.Find(hidden, std::nullopt, nullptr, &ignored)) names.emplace_back(pii::TypeName(m.type));
            std::sort(names.begin(), names.end());
            names.erase(std::unique(names.begin(), names.end()), names.end());
            if (!names.empty()) {
                encoded_note = "personal data inside encoded content (";
                for (std::size_t i = 0; i < names.size(); ++i) { if (i) encoded_note += ", "; encoded_note += names[i]; }
                encoded_note += ")";
            }
        }
    }
    // An escalation for encoded personal data stands beside visible personal data too (it was dropped for the inbound
    // default whenever the visible text held some): a person is asked, and sees the visible text redacted.
    if (!encoded_note.empty() && (cfg.encoded == Action::kBlock || cfg.encoded == Action::kEscalate || matches.empty())) {
        Verdict e;
        e.check_id = "pii";
        e.reason = encoded_note;
        if (cfg.encoded == Action::kBlock) {
            e.action = Action::kBlock;
            e.replacement = "[withheld: encoded content holds personal data]";
        } else if (cfg.encoded == Action::kEscalate) {
            e.action = Action::kEscalate;
            if (!matches.empty() && !redacted.empty()) e.replacement = std::move(redacted);
        } else {
            e.action = Action::kFlag;
            e.annotations = {std::move(encoded_note)};
            e.advisory = !cfg.gate;
        }
        if (!unavailable_note.empty()) { e.failed = true; e.reason += "; " + unavailable_note; }
        return e;
    }
    const std::vector<std::string> secret_types =
        cfg.scan_secrets ? DetectSecrets(text) : std::vector<std::string>{};   // none in a build without the scanner
    if (matches.empty() && secret_types.empty()) {
        if (unavailable_note.empty()) return Verdict::Pass();
        Verdict f;
        f.action = Action::kFlag;
        f.check_id = "pii";
        f.failed = true;
        f.advisory = true;   // it must not arm the inbound approval gate: nothing was found, a check could not run
        f.reason = unavailable_note;
        f.annotations = {unavailable_note};
        return f;
    }
    std::vector<std::string> types;
    for (const auto& m : matches) types.emplace_back(pii::TypeName(m.type));
    for (const auto& s : secret_types) types.push_back(s);
    std::sort(types.begin(), types.end());
    types.erase(std::unique(types.begin(), types.end()), types.end());
    std::string joined;
    for (std::size_t i = 0; i < types.size(); ++i) { if (i) joined += ", "; joined += types[i]; }

    Verdict v;
    v.action = action;
    v.check_id = "pii";
    if (!unavailable_note.empty()) { v.failed = true; v.annotations.push_back(unavailable_note); }
    if (v.action == Action::kModify && !secret_types.empty()) {
        // The scanner names credential types without span offsets, so a secret cannot be redacted in place:
        // withhold the segment instead of returning it with the secret in it.
        v.action = Action::kBlock;
        v.replacement = "[withheld: secrets/credentials present]";
        v.reason = "PII/secrets present (" + joined + ")";
    } else if (v.action == Action::kModify) {
        v.replacement = std::move(redacted);  // in-place redaction or substitution
        v.reason = std::string(substituting ? "substituted" : "redacted") + " PII (" + joined + ")";
        v.substitutions = std::move(used);
        v.substitution_user_may_disable = substituting && cfg.user_may_disable;
    } else if (v.action == Action::kFlag) {
        // deliberately no `replacement` -- Compose would otherwise apply it and
        // we'd be back to mangling the content.
        v.reason = "PII present (" + joined + "), left intact for the consumer "
                   "to handle at the action layer";
        v.annotations = {v.reason};
        v.advisory = !cfg.gate;
    } else {
        v.reason = "PII present (" + joined + ")";
    }
    // a verdict that composes with others keeps its reason (a modify's annotations are dropped), so say it there too
    if (!unavailable_note.empty()) v.reason += "; " + unavailable_note;
    if (!encoded_note.empty()) {
        v.reason += "; " + encoded_note;
        v.annotations.push_back(std::move(encoded_note));
    }
    return v;
}

}  // namespace

#if CURBLANE_HAS_PII_CUSTOM
bool ParseIdentifierJson(const nlohmann::json& j, pii::CustomIdentifier* out, std::string* error) {
    const auto fail = [&](const std::string& why) {
        if (error) *error = why;
        return false;
    };
    if (!j.is_object()) return fail("expected an object");
    const auto str = [&](const char* key, std::string* into) {
        if (!j.contains(key)) return true;
        if (!j[key].is_string()) return false;
        *into = j[key].get<std::string>();
        return true;
    };
    if (!str("name", &out->name)) return fail("name: expected a string");
    if (!str("pattern", &out->pattern)) return fail("pattern: expected a string");
    if (!str("standing", &out->standing)) return fail("standing: expected a string");
    if (j.contains("ignoreCase")) {
        if (!j["ignoreCase"].is_boolean()) return fail("ignoreCase: expected a boolean");
        out->ignore_case = j["ignoreCase"].get<bool>();
    }
    if (j.contains("words")) {
        if (!j["words"].is_array()) return fail("words: expected an array of strings");
        for (const auto& w : j["words"]) {
            if (!w.is_string()) return fail("words: expected an array of strings");
            out->words.push_back(w.get<std::string>());
        }
    }
    if (j.contains("check")) {
        const auto& c = j["check"];
        if (c.is_string()) out->check = c.get<std::string>();
        else if (c.is_object()) {
            out->check = c.contains("algorithm") && c["algorithm"].is_string() ? c["algorithm"].get<std::string>() : "weighted";
            if (c.contains("weights")) {
                if (!c["weights"].is_array()) return fail("check.weights: expected an array of numbers");
                for (const auto& w : c["weights"]) {
                    if (!w.is_number_integer()) return fail("check.weights: expected an array of whole numbers");
                    out->weights.push_back(w.get<int>());
                }
            }
            if (c.contains("modulus")) {
                if (!c["modulus"].is_number_integer()) return fail("check.modulus: expected a whole number");
                out->modulus = c["modulus"].get<int>();
            }
        } else return fail("check: expected \"luhn\" or an object {algorithm, weights, modulus}");
    }
    return true;
}

bool ParseRegexJson(const nlohmann::json& j, pii::CustomRegex* out, std::string* error) {
    const auto fail = [&](const char* why) {
        if (error) *error = why;
        return false;
    };
    if (!j.is_object()) return fail("expected an object");
    const auto str = [&](const char* key, std::string* into) {
        if (!j.contains(key)) return true;
        if (!j[key].is_string()) return false;
        *into = j[key].get<std::string>();
        return true;
    };
    const auto flag = [&](const char* key, bool* into) {
        if (!j.contains(key)) return true;
        if (!j[key].is_boolean()) return false;
        *into = j[key].get<bool>();
        return true;
    };
    if (!str("name", &out->name)) return fail("name: expected a string");
    if (!str("pattern", &out->pattern)) return fail("pattern: expected a string");
    if (!str("standing", &out->standing)) return fail("standing: expected a string");
    if (!flag("ignoreCase", &out->ignore_case)) return fail("ignoreCase: expected a boolean");
    if (!flag("dotAll", &out->dot_all)) return fail("dotAll: expected a boolean");
    if (!flag("multiline", &out->multiline)) return fail("multiline: expected a boolean");
    if (j.contains("words")) {
        if (!j["words"].is_array()) return fail("words: expected an array of strings");
        for (const auto& w : j["words"]) {
            if (!w.is_string()) return fail("words: expected an array of strings");
            out->words.push_back(w.get<std::string>());
        }
    }
    return true;
}
#endif

std::shared_ptr<const RegionalDetectors> MakePiiDetector(const nlohmann::json& pii_cfg,
                                                           const std::vector<pii::Recogniser>* recognisers) {
    return BuildPiiConfig(pii_cfg, recognisers).detector;
}

CheckFn MakePiiCheck(const nlohmann::json& pii_cfg, bool* substitutes, const std::vector<pii::Recogniser>* recognisers) {
    auto cfg = std::make_shared<const PiiConfig>(BuildPiiConfig(pii_cfg, recognisers));
    if (substitutes) *substitutes = cfg->substitute;
    return [cfg = std::move(cfg)](const CheckContext& c) { return PiiCheck(c, *cfg); };
}

}  // namespace checks
}  // namespace curblane
