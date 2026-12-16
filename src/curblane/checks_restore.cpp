// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// restore: putting real values back into a tool call whose arguments carry stand-ins (docs/substitution.md).
#include "checks_internal.h"
#include <algorithm>
#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <utility>
#include <vector>
namespace curblane {
namespace checks {
namespace {

// With substitution the model sees stand-ins, so the arguments of its tool calls carry stand-ins. Whether a tool
// may be given the real value is the policy's question, per tool and per type. docs/substitution.md.

enum class RestoreDecision { kAllow, kAsk, kDeny };

RestoreDecision ParseDecision(const nlohmann::json& v, RestoreDecision fallback) {
    if (!v.is_string()) return fallback;
    const std::string s = v.get<std::string>();
    if (s == "allow") return RestoreDecision::kAllow;
    if (s == "deny") return RestoreDecision::kDeny;
    if (s == "ask") return RestoreDecision::kAsk;
    return fallback;
}

struct RestoreRule {
    std::optional<std::regex> tool;     // over the tool name
    std::optional<std::regex> origin;   // over the context's `origin`; a rule needs at least one of the two
    RestoreDecision decision = RestoreDecision::kAsk;
    std::vector<entity::Type> types;   // empty: every type
    bool require_local = false;
    RestoreDecision on_violation = RestoreDecision::kDeny;
};

struct RestoreConfig {
    RestoreDecision fallback = RestoreDecision::kAsk;
    std::vector<RestoreRule> rules;
};

RestoreConfig BuildRestoreConfig(const nlohmann::json& cfg) {
    RestoreConfig c;
    if (!cfg.is_object()) return c;
    if (cfg.contains("default")) c.fallback = ParseDecision(cfg["default"], c.fallback);
    if (!cfg.contains("rules") || !cfg["rules"].is_array()) return c;
    for (const auto& r : cfg["rules"]) {
        if (!r.is_object()) continue;
        RestoreRule rule;
        try {
            if (r.contains("toolNameMatches") && r["toolNameMatches"].is_string())
                rule.tool = std::regex(r["toolNameMatches"].get<std::string>(), std::regex::ECMAScript | std::regex::icase);
            if (r.contains("originMatches") && r["originMatches"].is_string())
                rule.origin = std::regex(r["originMatches"].get<std::string>(), std::regex::ECMAScript | std::regex::icase);
        } catch (const std::regex_error&) { continue; }   // a rule that cannot compile matches nothing
        if (!rule.tool && !rule.origin) continue;         // a rule with nothing to match would match every call
        rule.decision = ParseDecision(r.contains("action") ? r["action"] : nlohmann::json(), c.fallback);
        rule.require_local = r.contains("requireModel") && r["requireModel"] == "local";
        rule.on_violation = ParseDecision(r.contains("onViolation") ? r["onViolation"] : nlohmann::json(), RestoreDecision::kDeny);
        if (r.contains("types") && r["types"].is_array()) {
            for (const auto& t : r["types"]) {
                entity::Type ty;
                if (t.is_string() && t != "*" && entity::ParseType(t.get<std::string>(), &ty)) rule.types.push_back(ty);
                else if (t.is_string() && t == "*") { rule.types.clear(); break; }
            }
        }
        c.rules.push_back(std::move(rule));
    }
    return c;
}

// `v` with every known stand-in in its strings replaced by the real value; `used` collects the entries, once each.
nlohmann::json RestoreJson(const nlohmann::json& v, const entity::SubstitutionMap& map,
                           std::vector<entity::Substitution>& used, int depth = 0) {
    if (depth > 32) return v;
    if (v.is_string()) {
        std::vector<entity::Substitution> here;
        std::string out = map.RestoreArgument(v.get<std::string>(), &here);
        for (auto& h : here) {
            const bool seen = std::any_of(used.begin(), used.end(), [&](const entity::Substitution& u) { return u.surrogate == h.surrogate; });
            if (!seen) used.push_back(std::move(h));
        }
        return out;
    }
    if (v.is_array()) {
        nlohmann::json out = nlohmann::json::array();
        for (const auto& e : v) out.push_back(RestoreJson(e, map, used, depth + 1));
        return out;
    }
    if (v.is_object()) {
        nlohmann::json out = nlohmann::json::object();
        for (auto it = v.begin(); it != v.end(); ++it) out[it.key()] = RestoreJson(it.value(), map, used, depth + 1);
        return out;
    }
    return v;
}

RestoreDecision DecideRestore(const CheckContext& ctx, const RestoreConfig& cfg, entity::Type type) {
    for (const auto& r : cfg.rules) {
        if (r.tool && !SearchShort(ctx.tool_name, *r.tool)) continue;
        if (r.origin && !SearchShort(ctx.origin, *r.origin)) continue;
        if (!r.types.empty() && std::find(r.types.begin(), r.types.end(), type) == r.types.end()) continue;
        if (r.require_local && ctx.model != "local") return r.on_violation;
        return r.decision;
    }
    return cfg.fallback;
}

Verdict RestoreCheck(const CheckContext& ctx, const RestoreConfig& cfg) {
    std::optional<entity::SubstitutionMap> storage;
    const entity::SubstitutionMap* known = KnownSubstitutions(ctx, storage);
    if (!known) return Verdict::Pass();
    const entity::SubstitutionMap& map = *known;
    std::vector<entity::Substitution> used;
    nlohmann::json restored = RestoreJson(ctx.args, map, used);
    if (used.empty()) return Verdict::Pass();   // the call carries no stand-in

    bool deny = false, ask = false;
    std::vector<std::string> deny_types, ask_types, all_types;
    const auto add = [](std::vector<std::string>& v, const char* n) {
        if (std::find(v.begin(), v.end(), n) == v.end()) v.emplace_back(n);
    };
    for (const auto& u : used) {
        add(all_types, entity::TypeName(u.type));
        switch (DecideRestore(ctx, cfg, u.type)) {
            case RestoreDecision::kDeny: deny = true; add(deny_types, entity::TypeName(u.type)); break;
            case RestoreDecision::kAsk: ask = true; add(ask_types, entity::TypeName(u.type)); break;
            case RestoreDecision::kAllow: break;
        }
    }
    const auto join = [](const std::vector<std::string>& v) {
        std::string s;
        for (std::size_t i = 0; i < v.size(); ++i) { if (i) s += ", "; s += v[i]; }
        return s;
    };
    Verdict v;
    v.check_id = "restore";
    v.substitutions = std::move(used);
    if (deny) {
        v.action = Action::kBlock;
        v.reason = ctx.tool_name + " may not be given the real " + join(deny_types);
    } else if (ask) {
        v.action = Action::kEscalate;
        v.reason = ctx.tool_name + " needs approval to receive the real " + join(ask_types);
        v.restored_args = std::move(restored);   // what the person is asked to approve
    } else {
        v.action = Action::kModify;
        v.reason = "put the real " + join(all_types) + " back for " + ctx.tool_name;
        // A tool_call `modify` has always carried the new arguments, as JSON, in `replacement` (hosts apply it
        // that way); `restored_args` is the same thing as an object.
        v.replacement = restored.dump();
        v.restored_args = std::move(restored);
    }
    return v;
}

}  // namespace

CheckFn MakeRestoreCheck(const nlohmann::json& restore_cfg) {
    auto cfg = std::make_shared<const RestoreConfig>(BuildRestoreConfig(restore_cfg));
    return [cfg = std::move(cfg)](const CheckContext& c) { return RestoreCheck(c, *cfg); };
}

}  // namespace checks
}  // namespace curblane
