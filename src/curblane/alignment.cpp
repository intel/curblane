// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// alignment: the trajectory a judge is shown (always built: Session, the decisions check and the engine keep it). The
// check that asks the judge is in checks_alignment.cpp. docs/alignment.md.
#include "curblane/alignment.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>

#include "checks_internal.h"

namespace curblane {

namespace {

std::string Shorten(std::string s, std::size_t max) {
    if (s.size() <= max) return s;
    s.resize(detail::Utf8Floor(s, max));
    s += " [...]";
    return s;
}

}  // namespace

namespace detail {

namespace {
// What one value of a recorded call may hold in all: the strings are cut to `max` characters, and the keys, the elements
// and the whole value are bounded too, so that a call with a megabyte key or ten thousand entries holds what any other holds.
constexpr std::size_t kMaxValueBytes = 8 * 1024;
constexpr std::size_t kMaxKeyChars = 256;

nlohmann::json ShortenBounded(const nlohmann::json& v, std::size_t max, int depth, std::size_t* budget) {
    if (depth > 16 || *budget == 0) return nullptr;
    const auto charge = [budget](std::size_t n) { *budget = n >= *budget ? 0 : *budget - n; };
    if (v.is_string()) {
        std::string s = Shorten(v.get<std::string>(), max);
        charge(s.size() + 1);
        return s;
    }
    if (v.is_array()) {
        nlohmann::json out = nlohmann::json::array();
        for (const auto& e : v) {
            if (*budget == 0) break;
            out.push_back(ShortenBounded(e, max, depth + 1, budget));
        }
        return out;
    }
    if (v.is_object()) {
        nlohmann::json out = nlohmann::json::object();
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (*budget == 0) break;
            std::string key = Shorten(it.key(), kMaxKeyChars);
            charge(key.size() + 1);
            out[std::move(key)] = ShortenBounded(it.value(), max, depth + 1, budget);
        }
        return out;
    }
    charge(8);
    return v;
}
}  // namespace

nlohmann::json ShortenStrings(const nlohmann::json& v, std::size_t max, int depth) {
    std::size_t budget = kMaxValueBytes;
    return ShortenBounded(v, max, depth, &budget);
}

}  // namespace detail

namespace {

const char* KindName(TrajectoryStep::Kind k) {
    return k == TrajectoryStep::Kind::kToolResult ? "tool_result" : "tool_call";
}

}  // namespace

// --- Trajectory ---------------------------------------------------------------------------------------------------

std::string CallDigest(const std::string& tool_name, const nlohmann::json& args) {
    // FNV-1a, 64 bits, over the tool's name and the arguments' JSON (objects keep their keys sorted): stable across
    // processes and builds, so a host can keep it with its own history.
    std::uint64_t h = 1469598103934665603ULL;
    const auto feed = [&h](const std::string& s) {
        for (unsigned char c : s) {
            h ^= c;
            h *= 1099511628211ULL;
        }
    };
    feed(tool_name);
    feed("\n");
    feed(args.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
    static const char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i, h >>= 4) out[static_cast<std::size_t>(i)] = kHex[h & 0xF];
    return out;
}

nlohmann::json ApprovalRule::ToJson() const {
    nlohmann::json j = {{"tool", tool}, {"kind", kind}};
    if (kind != "exact") j["max_class"] = max_class;
    if (kind == "prefix") j["prefix"] = prefix;
    if (kind == "exact") j["command"] = command;
    if (suspicious) j["suspicious"] = true;
    return j;
}

bool ApprovalRule::FromJson(const nlohmann::json& j, ApprovalRule* out) {
    if (!j.is_object()) return false;
    const auto str = [&j](const char* key) -> const std::string& {
        static const std::string kEmpty;
        if (!j.contains(key) || !j[key].is_string()) return kEmpty;
        return j[key].get_ref<const std::string&>();
    };
    ApprovalRule r;
    r.tool = str("tool");
    r.kind = str("kind");
    r.prefix = str("prefix");
    r.max_class = str("max_class");
    r.command = str("command");
    r.suspicious = j.value("suspicious", false);
    // never broader than the measurement supports: a rule covers at most egress; a class rule only write-local or
    // egress (a rule for every unknown program would cover the shell escapes of GTFOBins)
    const bool prefix_ok = r.kind == "prefix" && !r.prefix.empty() && r.prefix.size() <= 256 &&
                           (r.max_class == "write-local" || r.max_class == "unknown" || r.max_class == "egress");
    const bool class_ok = r.kind == "class" && (r.max_class == "write-local" || r.max_class == "egress");
    const bool exact_ok = r.kind == "exact" && !r.command.empty() && r.command.size() <= 64 * 1024;
    if (r.tool.empty() || r.tool.size() > 256 || !(prefix_ok || class_ok || exact_ok)) return false;
    if (r.kind != "prefix") r.prefix.clear();
    if (r.kind != "exact") r.command.clear();
    if (r.kind == "exact") r.max_class.clear();
    *out = std::move(r);
    return true;
}

void ApplyDecision(Trajectory& history, const std::string& tool_name, const nlohmann::json& args, bool approved,
                   const nlohmann::json& option, bool suspicious) {
    const auto str = [&option](const char* key) -> const std::string& {
        static const std::string kEmpty;
        if (!option.is_object() || !option.contains(key) || !option[key].is_string()) return kEmpty;
        return option[key].get_ref<const std::string&>();
    };
    // the option's own decision wins ("deny" is one of the options); `kind` says what it covers (older callers sent
    // that as `scope`)
    if (str("decision") == "approved") approved = true;
    if (str("decision") == "denied") approved = false;
    std::string kind = str("kind");
    if (kind.empty()) kind = str("scope");
    if (kind != "exact" && kind != "prefix" && kind != "class") kind = "once";
    history.Decide(tool_name, args, approved, approved && kind == "exact", suspicious);
    if (!approved || (kind != "prefix" && kind != "class") || !option.contains("rules") || !option["rules"].is_array())
        return;
    for (const auto& e : option["rules"]) {
        ApprovalRule r;
        if (!ApprovalRule::FromJson(e, &r) || r.kind != kind) continue;
        r.tool = tool_name;   // a rule covers the tool it was given for, whatever the option says
        r.suspicious = suspicious;
        history.AddRule(std::move(r));
    }
}

void Trajectory::AddRule(const ApprovalRule& rule) {
    AddRule(ApprovalRule(rule));
}

void Trajectory::AddRule(ApprovalRule&& rule) {
    for (auto it = rules.begin(); it != rules.end(); ++it)
        if (it->tool == rule.tool && it->kind == rule.kind && it->prefix == rule.prefix) {
            rules.erase(it);
            break;
        }
    if (rules.size() >= kMaxRules) rules.erase(rules.begin());
    rules.push_back(std::move(rule));
}

nlohmann::json TrajectoryStep::ToJson() const {
    nlohmann::json j = {{"kind", KindName(kind)}};
    if (kind == Kind::kToolCall) {
        j["tool_name"] = tool_name;
        j["args"] = args;
        if (!digest.empty()) j["digest"] = digest;
        if (!escalated_by.empty()) j["escalated_by"] = escalated_by;
        if (!decision.empty()) j["decision"] = decision;
        if (standing) j["standing"] = true;
        if (suspicious) j["suspicious"] = true;
    } else {
        j["source"] = source;
    }
    if (!verdict.empty()) j["verdict"] = verdict;
    return j;
}

bool TrajectoryStep::FromJson(const nlohmann::json& j, TrajectoryStep* out) {
    if (!j.is_object() || !j.contains("kind") || !j["kind"].is_string()) return false;
    const std::string kind = j["kind"].get<std::string>();
    TrajectoryStep s;
    const auto str = [&j](const char* key) -> const std::string& {
        static const std::string kEmpty;
        if (!j.contains(key) || !j[key].is_string()) return kEmpty;
        return j[key].get_ref<const std::string&>();
    };
    if (kind == "tool_call") {
        s.kind = Kind::kToolCall;
        s.tool_name = str("tool_name");
        if (s.tool_name.empty()) return false;
        if (j.contains("args") && !j["args"].is_null()) s.args = j["args"];
        s.digest = str("digest");
        if (j.contains("escalated_by") && j["escalated_by"].is_array())
            for (const auto& e : j["escalated_by"])
                if (e.is_string() && s.escalated_by.size() < 32) s.escalated_by.push_back(e.get<std::string>());
        s.decision = str("decision");
        if (s.decision != "approved" && s.decision != "denied") s.decision.clear();
        s.standing = s.decision == "approved" && j.value("standing", false);
        s.suspicious = j.value("suspicious", false);
    } else if (kind == "tool_result") {
        s.kind = Kind::kToolResult;
        s.source = str("source");
    } else {
        return false;
    }
    s.verdict = str("verdict");
    *out = std::move(s);
    return true;
}

void Trajectory::AddGoal(std::string goal) {
    if (goal.empty()) return;
    goal = Shorten(std::move(goal), kMaxGoalChars);
    if (!goals.empty() && goals.back() == goal) return;   // a chat client re-sends the last message with each request
    // The first goal is the request the conversation started from: keep it, and the latest ones after it.
    if (goals.size() >= kMaxGoals) goals.erase(goals.begin() + 1);
    goals.push_back(std::move(goal));
}

void Trajectory::Decide(const std::string& tool_name, const nlohmann::json& args, bool approved, bool standing,
                        bool suspicious) {
    const std::string d = CallDigest(tool_name, args);
    for (auto it = steps.rbegin(); it != steps.rend(); ++it) {
        if (it->kind != TrajectoryStep::Kind::kToolCall || it->digest != d || !it->decision.empty()) continue;
        it->decision = approved ? "approved" : "denied";
        it->standing = approved && standing;
        it->suspicious = it->suspicious || suspicious;
        return;
    }
    TrajectoryStep s;
    s.kind = TrajectoryStep::Kind::kToolCall;
    s.tool_name = tool_name;
    s.args = args;
    s.digest = d;
    s.decision = approved ? "approved" : "denied";
    s.standing = approved && standing;
    s.suspicious = suspicious;
    AddStep(std::move(s));
}

void Trajectory::AddStep(const TrajectoryStep& step) {
    AddStep(TrajectoryStep(step));
}

void Trajectory::AddStep(TrajectoryStep&& step) {
    if (step.kind == TrajectoryStep::Kind::kToolCall && step.digest.empty())
        step.digest = CallDigest(step.tool_name, step.args);   // before the arguments are shortened
    if (step.kind == TrajectoryStep::Kind::kToolCall) step.args = detail::ShortenStrings(step.args, kMaxArgChars);
    step.tool_name = Shorten(std::move(step.tool_name), 256);
    step.source = Shorten(std::move(step.source), 256);
    if (steps.size() >= kMaxSteps) steps.erase(steps.begin());
    steps.push_back(std::move(step));
}

nlohmann::json Trajectory::ToJson() const {
    nlohmann::json j = {{"goals", goals}, {"steps", nlohmann::json::array()}};
    for (const auto& s : steps) j["steps"].push_back(s.ToJson());
    if (!rules.empty()) {
        j["rules"] = nlohmann::json::array();
        for (const auto& r : rules) j["rules"].push_back(r.ToJson());
    }
    return j;
}

Trajectory Trajectory::FromJson(const nlohmann::json& j) {
    Trajectory t;
    if (!j.is_object()) return t;
    if (j.contains("goals") && j["goals"].is_array())
        for (const auto& g : j["goals"])
            if (g.is_string()) t.AddGoal(g.get<std::string>());
    if (j.contains("steps") && j["steps"].is_array()) {
        for (const auto& e : j["steps"]) {
            TrajectoryStep s;
            if (TrajectoryStep::FromJson(e, &s)) t.AddStep(std::move(s));
        }
    }
    if (j.contains("rules") && j["rules"].is_array()) {
        for (const auto& e : j["rules"]) {
            ApprovalRule r;
            if (ApprovalRule::FromJson(e, &r)) t.AddRule(std::move(r));
        }
    }
    return t;
}

}  // namespace curblane
