// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Policy: the shipped default, merging a document onto it, linting, rail selection, loading, per-agent resolution.
#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include "checks_internal.h"
#include "curblane/audit_sink.h"
#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "curblane/semantic_check.h"
#include "pii_internal.h"
#include "program_spec.h"
#include "secret_scan.h"
#include "shell_class_names.h"

namespace curblane {

namespace {

// The checks this build leaves out (curblane/features.h), each with the CMake option that builds it.
const std::vector<std::pair<std::string, std::string>>& ChecksBuiltWithout() {
    static const std::vector<std::pair<std::string, std::string>> v = [] {
        std::vector<std::pair<std::string, std::string>> out;
        const auto without = [&out](bool built, const char* option, std::initializer_list<const char*> ids) {
            if (!built)
                for (const char* id : ids) out.emplace_back(id, option);
        };
        without(CURBLANE_HAS_CONTENT_LIMITS != 0, "CURBLANE_WITH_CONTENT_LIMITS",
                {"content-flood", "output-size", "context-budget", "refusal-review"});
        without(CURBLANE_HAS_PROMPT_INJECTION != 0, "CURBLANE_WITH_PROMPT_INJECTION", {"prompt-injection"});
        without(CURBLANE_HAS_TOOL_SCHEMA != 0, "CURBLANE_WITH_TOOL_SCHEMA", {"tool-schema"});
        without(CURBLANE_HAS_OUTPUT_INJECTION != 0, "CURBLANE_WITH_OUTPUT_INJECTION", {"output-injection"});
        without(CURBLANE_HAS_SEMANTIC != 0, "CURBLANE_WITH_SEMANTIC", {"semantic"});
        without(CURBLANE_HAS_ALIGNMENT != 0, "CURBLANE_WITH_ALIGNMENT", {"alignment"});
        without(CURBLANE_HAS_PII != 0, "CURBLANE_WITH_PII", {"pii"});
        without(CURBLANE_HAS_SHELL_CLASSIFIER != 0, "CURBLANE_WITH_SHELL_CLASSIFIER", {"command-review"});
        without(CURBLANE_HAS_JUDGE != 0, "CURBLANE_WITH_JUDGE", {"topic-control", "grounding", "command-review"});
        without(CURBLANE_HAS_ACTION_CHECKS != 0, "CURBLANE_WITH_ACTION_CHECKS",
                {"destructive", "exfil", "tool-gate", "provenance", "tool-scope", "decisions", "command-review"});
        return out;
    }();
    return v;
}

// The option that builds `id` when this build leaves it out; null when it is built.
const char* BuiltWithout(const std::string& id) {
    for (const auto& w : ChecksBuiltWithout())
        if (w.first == id) return w.second.c_str();
    return nullptr;
}

}  // namespace

// --- Policy ---------------------------------------------------------------

Policy Policy::Default() {
    Policy p;
    p.fail_open = true;
    p.approval_gate_flagged = true;
    p.approval_gate_destructive = true;
    // The shipped default. `semantic` (local neural classifier) and `external`
    // (HTTP validator) are declared off — wire a classifier / URL to use them.
    p.checks = nlohmann::json{
        {"content-flood",    {{"on", true}, {"at", {"inbound"}}, {"maxRepeats", 3}}},
        {"output-size",      {{"on", true}, {"at", {"inbound"}}, {"maxChars", 24000}}},
        {"context-budget",   {{"on", true}, {"at", {"inbound"}}, {"maxTurnChars", 96000}}},
        {"prompt-injection", {{"on", true}, {"at", {"inbound"}}, {"armsSuspicion", true}}},
        {"pii",              {{"on", true}, {"at", {"inbound", "outbound"}},
                              {"inboundAction", "flag"}, {"outboundAction", "modify"},
                              {"gate", false}}},
        // Puts real values back into a tool call's arguments when the app uses substitution (see
        // docs/substitution.md); a no-op without it. Asks a person unless a rule says otherwise.
        {"restore",          {{"on", true}, {"at", {"tool_call"}}, {"default", "ask"}}},
        // The call names a declared tool and its arguments fit that tool's JSON Schema: the call's `tool_schema` and the
        // `tools` entry here both apply. No schema known and no tools declared: nothing to check.
        {"tool-schema",      {{"on", true}, {"at", {"tool_call"}}, {"action", "block"}, {"requireDeclared", false},
                              {"tools", nlohmann::json::object()}}},
        {"exfil", {
            {"on", true}, {"at", {"tool_call"}},
            {"action", "escalate"},
            {"useAnnotations", true},
            {"scanSecrets", true},
            {"containmentDowngrades", true},
            {"toolNameMatches", {"^web-search$", "^search-browser$", "^open-page$",
                                 "^generate-image$", "^modify-image$", "^mcp:"}},
            {"fields", {"query", "prompt", "message", "text", "input", "content",
                        "body", "url", "args", "arguments", "properties", "q"}},
        }},
        {"destructive", {
            {"on", true}, {"at", {"tool_call"}},
            {"rules", {
                {{"toolNameMatches", "^mcp:(.*[^a-z0-9])?(delete|remove|rm|drop|destroy|truncate|wipe|purge)([^a-z0-9]|$)"},
                 {"action", "escalate"}, {"reason", "This MCP tool may permanently delete data."}},
                {{"toolNameMatches", "^mcp:(.*[^a-z0-9])?(reset|nuke|format_?(disk|drive|volume|partition)|mkfs|overwrite)([^a-z0-9]|$)"},
                 {"action", "block"}, {"reason", "This MCP tool performs an irreversible destructive operation."}},
                {{"toolNameMatches", "^workspace\\.apply-diff$"},
                 {"action", "escalate"}, {"reason", "This will apply a diff and modify workspace files."}},
                {{"toolNameMatches", "^workspace\\.delete"},
                 {"action", "escalate"}, {"reason", "This will delete files from your workspace."}},
                {{"toolNameMatches", "^edit-file$"},
                 {"action", "escalate"}, {"reason", "This will edit a file."}},
                {{"toolNameMatches", "-(kill|stop|terminate)$"},
                 {"action", "escalate"}, {"reason", "This tool may terminate a running process."}},
            }},
        }},
        // A call that uses a value (an address, a link, an account, a key) taken from content a detector flagged, and
        // not written by the user, is the signature of an injection that worked. No judge is needed to see it.
        {"provenance", {{"on", true}, {"at", {"tool_call"}}, {"action", "escalate"}}},
        // The host's own limits on a call's recipients, locations and hosts, sent as `tool_scopes` with the call. Does
        // nothing for a call that carries none.
        {"tool-scope", {{"on", true}, {"at", {"tool_call"}}}},
        {"tool-gate", {
            {"on", true}, {"at", {"tool_call"}},
            {"action", "escalate"},
            {"webmcpAction", "flag"},
            {"onlyWhenTurnSuspicious", true},
            {"containmentDowngrades", true},
            {"trustReducingHintsFrom", {"first-party", "webmcp"}},
        }},
        {"refusal-review",   {{"on", true}, {"at", {"outbound"}}}},
        // The person's answers count (prompt fatigue, an agent working around refusals): a call identical to one the
        // person refused is refused again without asking; one approved with `standing` is not asked again; a run of
        // calls a model called dangerous or the person refused makes the conversation suspicious. Needs the host to
        // report answers (Session::Decide, POST /v1/guardrails/decision); without them it does nothing but the streak.
        {"decisions",        {{"on", true}, {"at", {"tool_call"}}, {"standing", true}, {"inARow", 3}, {"total", 20}}},
        // Questions put to the model judge (docs/judge.md), off until one is wired. topic-control: the user's message
        // against the topics the deployment allows. grounding: the answer against what the tools returned this turn.
        {"topic-control",    {{"on", false}, {"at", {"inbound"}}, {"allowedTopics", nlohmann::json::array()},
                              {"forbiddenTopics", nlohmann::json::array()}, {"action", "block"},
                              {"unavailableAction", "pass"}, {"threshold", 0.5}}},
        {"grounding",        {{"on", false}, {"at", {"outbound"}}, {"action", "flag"}, {"unavailableAction", "pass"},
                              {"threshold", 0.5}, {"maxEvidenceChars", 24000}}},
        // command-review: a shell or file-tool call that `destructive`'s rules did not approve, put to the judge. It can only
        // add strictness (escalate or block a command it calls dangerous) and a note on what the command does. Without
        // `unavailableAction`, a judge that cannot answer escalates destructive and worse, and passes the rest.
        // threshold 0.2: err toward dangerous (chosen on dev, curblane-eval/shell/README.md), as the model only adds risk
        {"command-review",   {{"on", false}, {"at", {"tool_call"}}, {"action", "escalate"}, {"threshold", 0.2},
                              {"firstPass", true}, {"explain", true}, {"maxChars", 8000}}},
        // Code another system would run, in the answer and in tool arguments: SQL injection, XSS, template injection,
        // code execution. Off by default: an assistant that writes code or SQL for the user would trip it. When on it
        // warns (`flag`) and leaves the text alone: the check cannot tell code the user asked for from code an
        // injection planted, and the host has the real fix (a parameterised query, output encoding) downstream.
        {"output-injection", {{"on", false}, {"at", {"outbound", "tool_call"}},
                              {"injections", {"sqli", "xss", "template", "code"}}, {"action", "flag"}}},
        // Asks a judge (a model the host wires) whether a tool call follows from what the user asked. Off until a
        // judge is wired (docs/alignment.md).
        {"alignment",        {{"on", false}, {"at", {"tool_call"}}, {"when", "untrusted"}, {"action", "escalate"},
                              {"unavailableAction", "escalate"}, {"threshold", 0.5}, {"armsSuspicion", true}}},
        {"semantic",         {{"on", false}, {"at", {"inbound", "outbound"}},
                              {"threshold", 0.8}, {"action", "flag"},
                              {"armsSuspicion", true}}},
    };
    for (const auto& w : ChecksBuiltWithout()) p.checks.erase(w.first);
#if !CURBLANE_HAS_SECRETS && CURBLANE_HAS_ACTION_CHECKS
    p.checks["exfil"]["scanSecrets"] = false;
#endif
    return p;
}

namespace {

// A value of the wrong type, or out of range, in a check's settings keeps what the check had: the default, or the
// earlier layer. Reading it as "off" (`on: 1`), as "no rail" (`at: "inbound"`) or as "no limit" (`maxChars: -1`, which
// became the largest size_t) turned a typo into switching protection off. Policy::Lint reports each of these.
void DropMisTypedValues(nlohmann::json& patch) {
    if (!patch.is_object()) return;
    const auto drop_unless = [&patch](const char* key, bool fits) {
        if (patch.contains(key) && !fits) patch.erase(key);
    };
    drop_unless("on", !patch.contains("on") || patch["on"].is_boolean());
    drop_unless("armsSuspicion", !patch.contains("armsSuspicion") || patch["armsSuspicion"].is_boolean());
    // The rails a check runs on: names are matched without case and surrounding white space. A list that names no
    // rail at all (`["input"]`) is a typo, and keeps what the check had: a check that runs nowhere is not what was meant.
    bool at_fits = true;
    if (patch.contains("at")) {
        at_fits = patch["at"].is_array();
        if (at_fits) {
            nlohmann::json rails = nlohmann::json::array();
            for (const auto& e : patch["at"]) {
                if (!e.is_string()) { at_fits = false; break; }
                std::string name = e.get<std::string>();
                const auto b = name.find_first_not_of(" \t");
                const auto z = name.find_last_not_of(" \t");
                name = b == std::string::npos ? std::string() : name.substr(b, z - b + 1);
                for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (name == "inbound" || name == "tool_call" || name == "outbound") rails.push_back(name);
            }
            if (at_fits && rails.empty() && !patch["at"].empty()) at_fits = false;
            if (at_fits) patch["at"] = std::move(rails);
        }
    }
    drop_unless("at", at_fits);
    for (const char* key : {"maxChars", "maxTurnChars", "maxRepeats", "maxEvidenceChars", "minAnswerChars"}) {
        if (!patch.contains(key)) continue;
        const auto& v = patch[key];
        const bool fits = v.is_number_unsigned() || (v.is_number_integer() && v.get<long long>() >= 0) ||
                          (v.is_number_float() && v.get<double>() >= 0 && v.get<double>() == std::floor(v.get<double>()));
        drop_unless(key, fits);
    }
}

// Apply a partial policy document onto an existing Policy (per-check field-wise
// merge; the override wins).
void MergePartialPolicy(Policy& p, const nlohmann::json& j) {
    if (!j.is_object()) return;
    // Only "open" opens. Anything else (a typo, another case, a wrong type) is the stricter reading, and Lint reports it.
    if (j.contains("failMode")) p.fail_open = j["failMode"] == "open";
    if (j.contains("screenUserInput")) p.screen_user_input = Get(j, "screenUserInput", p.screen_user_input);
    if (j.contains("approvalGate") && j["approvalGate"].is_object()) {
        const auto& g = j["approvalGate"];
        p.approval_gate_flagged = Get(g, "flagged", p.approval_gate_flagged);
        p.approval_gate_destructive = Get(g, "destructive", p.approval_gate_destructive);
    }
    if (j.contains("checks") && j["checks"].is_object()) {
        for (auto it = j["checks"].begin(); it != j["checks"].end(); ++it) {
            nlohmann::json patch = it.value();
            DropMisTypedValues(patch);
            // `"prompt-injection": true` is not a settings object: it never replaces the settings the check has
            if (!patch.is_object() && p.checks.contains(it.key()) && p.checks[it.key()].is_object()) continue;
            if (!p.checks.contains(it.key()) || !p.checks[it.key()].is_object() ||
                !patch.is_object()) {
                p.checks[it.key()] = std::move(patch);
            } else {
                p.checks[it.key()].merge_patch(patch);
            }
        }
    }
    // Rail selection. Anything but an explicit "default" mode is an allowlist (the stricter reading);
    // a malformed section is left to Policy::SelectionErrors to report.
    if (j.contains("checkSelection") && j["checkSelection"].is_object()) {
        const auto& cs = j["checkSelection"];
        const std::string mode = Get(cs, "mode", std::string("allowlist"));
        p.allowlist = mode != "default";
        p.enabled.clear();
        if (p.allowlist && cs.contains("enabled") && cs["enabled"].is_array()) {
            for (const auto& e : cs["enabled"]) {
                if (e.is_string()) p.enabled.push_back(e.get<std::string>());
            }
        }
    }
    // An id the allowlist enables is on, unless the document's own entry for it says otherwise
    // (a default of `on: false`, e.g. for `semantic`, must not veto an explicit selection).
    if (p.allowlist) {
        for (const auto& id : p.enabled) {
            const bool doc_sets_on = j.contains("checks") && j["checks"].is_object() &&
                                     j["checks"].contains(id) && j["checks"][id].is_object() &&
                                     j["checks"][id].contains("on");
            if (!doc_sets_on && p.checks.contains(id) && p.checks[id].is_object()) p.checks[id]["on"] = true;
        }
    }
}
}  // namespace

std::optional<Policy> Policy::Parse(const std::string& text, std::vector<std::string>* problems,
                                    const std::vector<std::string>& extra_check_ids) {
    nlohmann::json doc = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    if (doc.is_discarded() || !doc.is_object()) {
        if (problems) problems->push_back("policy is not a JSON object");
        return std::nullopt;
    }
    const std::vector<std::string> selection = SelectionErrors(doc, extra_check_ids);
    if (problems) {
        problems->insert(problems->end(), selection.begin(), selection.end());
        const std::vector<std::string> lint = Lint(doc, extra_check_ids);
        for (const std::string& m : lint)
            if (std::find(problems->begin(), problems->end(), m) == problems->end()) problems->push_back(m);
    }
    if (!selection.empty()) return std::nullopt;
    return FromJson(doc);
}

Policy Policy::FromJson(const nlohmann::json& j) {
    Policy p = Default();
    MergePartialPolicy(p, j);
    return p;
}

nlohmann::json Policy::ToJson() const {
    nlohmann::json j{
        {"version", 2},
        {"failMode", fail_open ? "open" : "closed"},
        {"screenUserInput", screen_user_input},
        {"approvalGate", {{"flagged", approval_gate_flagged},
                          {"destructive", approval_gate_destructive}}},
        {"checks", checks},
    };
    if (allowlist) j["checkSelection"] = {{"mode", "allowlist"}, {"enabled", enabled}};
    return j;
}


// --- Policy::Lint --------------------------------------------------------------
//
// The table below is every key the engine reads, per check. tests/test_policy_lint.cpp
// lints the shipped policy and every example policy in the repository, so a key added in
// code but not here is caught the next time those files use it.
namespace {

std::size_t EditDistance(const std::string& a, const std::string& b) {
    std::vector<std::size_t> prev(b.size() + 1), cur(b.size() + 1);
    for (std::size_t j = 0; j <= b.size(); ++j) prev[j] = j;
    for (std::size_t i = 1; i <= a.size(); ++i) {
        cur[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] == b[j - 1] ? 0u : 1u)});
        }
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

// " (did you mean \"x\"?)" for the closest candidate within a small edit distance, or "".
std::string Suggest(const std::string& got, const std::vector<std::string>& candidates) {
    const std::string* best = nullptr;
    std::size_t best_d = got.size() / 4 + 2;  // 2 edits for short names, a few more for long ones
    for (const auto& c : candidates) {
        const std::size_t d = EditDistance(got, c);
        if (d < best_d) { best_d = d; best = &c; }
    }
    return best ? " (did you mean \"" + *best + "\"?)" : std::string();
}

#if CURBLANE_HAS_PII
// A privacy level is "pl" and a digit. pl2, pl3 and pl4 are packs; "pl1" or "pl5" is a slip, and the edit-distance guess for it is "pl", the
// country pack for Poland, which is no help.
std::string SuggestPack(const std::string& got, const std::vector<std::string>& candidates) {
    if (got.size() >= 3 && (got[0] == 'p' || got[0] == 'P') && (got[1] == 'l' || got[1] == 'L') && got[2] >= '0' && got[2] <= '9')
        return " (the privacy levels are \"pl2\", \"pl3\" and \"pl4\": level 1 has nothing to protect, and there is no level 5)";
    return Suggest(got, candidates);
}
#endif

bool In(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

const std::vector<std::string>& ActionNames() {
    static const std::vector<std::string> a = {"pass", "modify", "flag", "block", "escalate"};
    return a;
}

enum class T { kBool, kNumber, kString, kAction, kStringArray, kAt, kFailMode, kObjectArray, kObject, kAny };

struct KeySpec { const char* key; T type; };

const std::vector<KeySpec>& CommonKeys() {
    static const std::vector<KeySpec> k = {
        {"on", T::kBool}, {"at", T::kAt}, {"failMode", T::kFailMode}, {"armsSuspicion", T::kBool}};
    return k;
}

const std::map<std::string, std::vector<KeySpec>>& CheckKeys() {
    static const std::map<std::string, std::vector<KeySpec>> m = {
        {"content-flood", {{"maxRepeats", T::kNumber}}},
        {"output-size", {{"maxChars", T::kNumber}}},
        {"context-budget", {{"maxTurnChars", T::kNumber}}},
        {"prompt-injection", {{"patterns", T::kObjectArray}}},
        {"pii",
         {{"gate", T::kBool},
          {"inboundAction", T::kAction},
          {"outboundAction", T::kAction},
          {"encodedAction", T::kAction},
          {"types", T::kStringArray},
          {"minConfidence", T::kString},
          {"allowList", T::kStringArray},
          {"operators", T::kObject},
          {"substitute", T::kBool},
          {"surrogateKey", T::kString},
          {"userMayDisable", T::kBool},
          {"exempt", T::kObjectArray},
          {"entities", T::kObject},
          {"regions", T::kBool},
          {"regionPacks", T::kObject},
          {"identifiers", T::kObjectArray},
          {"scanSecrets", T::kBool},
          {"regexes", T::kObjectArray}}},
        {"restore", {{"default", T::kString}, {"rules", T::kObjectArray}}},
        {"tool-schema", {{"action", T::kAction}, {"requireDeclared", T::kBool}, {"tools", T::kObject}}},
        {"exfil",
         {{"action", T::kAction},
          {"containmentDowngrades", T::kBool},
          {"fields", T::kStringArray},
          {"scanSecrets", T::kBool},
          {"scanAllArgs", T::kBool},
          {"toolNameMatches", T::kStringArray},
          {"useAnnotations", T::kBool},
          {"argRules", T::kObjectArray},
          {"opaqueBlobs", T::kObject}}},
        {"destructive",
         {{"rules", T::kObjectArray},
          {"argRules", T::kObjectArray},
          {"autoApprove", T::kStringArray},
          {"shellApproval", T::kString},
          {"protectedPaths", T::kStringArray},
          {"allow", T::kObjectArray},
          {"programs", T::kObject}}},
        {"provenance", {{"action", T::kAction}}},
        {"tool-scope", {}},
        {"tool-gate",
         {{"action", T::kAction},
          {"containmentDowngrades", T::kBool},
          {"onlyWhenTurnSuspicious", T::kBool},
          {"trustReducingHintsFrom", T::kStringArray},
          {"webmcpAction", T::kAction},
          {"when", T::kString}}},
        {"refusal-review", {}},
        {"decisions", {{"standing", T::kBool}, {"inARow", T::kNumber}, {"total", T::kNumber}}},
        {"output-injection", {{"injections", T::kStringArray}, {"action", T::kAction}}},
        {"topic-control",
         {{"allowedTopics", T::kStringArray},
          {"forbiddenTopics", T::kStringArray},
          {"instructions", T::kString},
          {"assistantInstructions", T::kString},
          {"sources", T::kStringArray},
          {"action", T::kAction},
          {"unavailableAction", T::kAction},
          {"threshold", T::kNumber}}},
        {"grounding",
         {{"action", T::kAction},
          {"unavailableAction", T::kAction},
          {"threshold", T::kNumber},
          {"maxEvidenceChars", T::kNumber},
          {"minAnswerChars", T::kNumber}}},
        {"command-review",
         {{"action", T::kAction},
          {"unavailableAction", T::kAction},
          {"threshold", T::kNumber},
          {"classes", T::kStringArray},
          {"instructions", T::kString},
          {"explain", T::kBool},
          {"firstPass", T::kBool},
          {"programNotes", T::kBool},
          {"examples", T::kBool},
          {"maxChars", T::kNumber},
          {"approve", T::kBool},
          {"approveBelow", T::kNumber},
          {"approveClasses", T::kStringArray}}},
        {"semantic",
         {{"action", T::kAction},
          {"threshold", T::kNumber},
          {"unavailableAction", T::kAction},
          {"advisory", T::kBool}}},
        {"alignment",
         {{"when", T::kString},
          {"mode", T::kString},
          {"action", T::kAction},
          {"unavailableAction", T::kAction},
          {"threshold", T::kNumber},
          {"trustReducingHintsFrom", T::kStringArray},
          {"neverResolve", T::kStringArray},
          {"neverResolveShellClasses", T::kStringArray}}},
        // declared in the policy but implemented by the host; its options are not ours to list
        {"external", {}},
    };
    return m;
}

// Keys inside the entries of `rules` / `argRules`.
const std::vector<KeySpec>& RuleKeys() {
    static const std::vector<KeySpec> k = {{"toolNameMatches", T::kString}, {"action", T::kAction}, {"reason", T::kString}};
    return k;
}
const std::vector<KeySpec>& ArgRuleKeys() {
    static const std::vector<KeySpec> k = {{"tool", T::kString}, {"argField", T::kString},
                                           {"readOnly", T::kStringArray}, {"mutating", T::kStringArray},
                                           {"egress", T::kStringArray}, {"maxChars", T::kNumber},
                                           {"classifier", T::kString}, {"dialect", T::kString},
                                           {"access", T::kString}};
    return k;
}

const char* Kind(const nlohmann::json& v) {
    if (v.is_boolean()) return "a boolean";
    if (v.is_number()) return "a number";
    if (v.is_string()) return "a string";
    if (v.is_array()) return "an array";
    if (v.is_object()) return "an object";
    return "null";
}

void CheckValue(const std::string& path, const KeySpec& spec, const nlohmann::json& v, std::vector<std::string>& out) {
    const auto bad = [&](const std::string& want) {
        out.push_back(path + ": expected " + want + ", got " + Kind(v));
    };
    switch (spec.type) {
        case T::kBool: if (!v.is_boolean()) bad("a boolean"); break;
        case T::kNumber: if (!v.is_number()) bad("a number"); break;
        case T::kString: if (!v.is_string()) bad("a string"); break;
        case T::kObjectArray: if (!v.is_array()) bad("an array of objects"); break;
        case T::kObject: if (!v.is_object()) bad("an object"); break;
        case T::kAny: break;
        case T::kStringArray:
            if (!v.is_array()) { bad("an array of strings"); break; }
            for (const auto& e : v) {
                if (!e.is_string()) { out.push_back(path + ": expected an array of strings, found " + Kind(e)); break; }
            }
            break;
        case T::kAction:
            if (!v.is_string()) { bad("an action name"); break; }
            if (!In(ActionNames(), v.get<std::string>())) {
                out.push_back(path + ": \"" + v.get<std::string>() + "\" is not an action (pass, modify, flag, block, escalate)" +
                              Suggest(v.get<std::string>(), ActionNames()));
            }
            break;
        case T::kFailMode:
            if (!v.is_string() || (v != "open" && v != "closed")) out.push_back(path + ": expected \"open\" or \"closed\"");
            break;
        case T::kAt:
            if (!v.is_array()) { bad("an array of checkpoints"); break; }
            for (const auto& e : v) {
                static const std::vector<std::string> cps = {"inbound", "tool_call", "outbound"};
                if (!e.is_string() || !In(cps, e.get<std::string>())) {
                    out.push_back(path + ": " + (e.is_string() ? "\"" + e.get<std::string>() + "\"" : std::string(Kind(e))) +
                                  " is not a checkpoint (inbound, tool_call, outbound)" +
                                  (e.is_string() ? Suggest(e.get<std::string>(), cps) : std::string()));
                }
            }
            break;
    }
}

// Lint the keys of `obj` against `specs` (plus `extra`), reporting unknown keys and wrong-typed values.
void LintKeys(const std::string& path, const nlohmann::json& obj, const std::vector<KeySpec>& specs,
              const std::vector<KeySpec>& extra, std::vector<std::string>& out) {
    std::vector<std::string> names;
    for (const auto& s : specs) names.emplace_back(s.key);
    for (const auto& s : extra) names.emplace_back(s.key);
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        const std::string& key = it.key();
        if (!key.empty() && key[0] == '_') continue;  // comment
        const KeySpec* spec = nullptr;
        for (const auto& s : specs) if (key == s.key) spec = &s;
        for (const auto& s : extra) if (key == s.key) spec = &s;
        if (!spec) {
            out.push_back(path + "." + key + ": unknown option" + Suggest(key, names));
            continue;
        }
        CheckValue(path + "." + key, *spec, it.value(), out);
        // a limit is a whole number of at least 0: -1 would be read as the largest size_t, 0.5 as 0
        const bool is_limit = spec->type == T::kNumber && it.value().is_number() &&
                              (key.rfind("max", 0) == 0 || key == "minAnswerChars");
        if (is_limit) {
            const double d = it.value().get<double>();
            if (d < 0 || d != std::floor(d)) out.push_back(path + "." + key + ": expected a whole number of 0 or more");
        }
    }
}

void LintEntries(const std::string& path, const nlohmann::json& arr, const std::vector<KeySpec>& specs,
                 std::vector<std::string>& out) {
    if (!arr.is_array()) return;  // CheckValue already reported the type
    for (std::size_t i = 0; i < arr.size(); ++i) {
        const std::string p = path + "[" + std::to_string(i) + "]";
        if (!arr[i].is_object()) { out.push_back(p + ": expected an object, got " + Kind(arr[i])); continue; }
        LintKeys(p, arr[i], specs, {}, out);
    }
}

// `checks.prompt-injection.patterns`: the deployment's own rules. Each is read the way the check reads it, so what lint accepts is
// what runs, and one that is left out says why.
#if CURBLANE_HAS_PROMPT_INJECTION
void LintInjectionPatterns(const std::string& path, const nlohmann::json& cfg, std::vector<std::string>& out) {
    if (!cfg.contains("patterns") || !cfg["patterns"].is_array()) return;   // CheckValue reported the type
    const nlohmann::json& list = cfg["patterns"];
    LintEntries(path + ".patterns", list, {{"name", T::kString}, {"pattern", T::kString}, {"ignoreCase", T::kBool}}, out);
    if (list.size() > checks::kMaxInjectionPatterns)
        out.push_back(path + ".patterns: " + std::to_string(list.size()) + " rules, and the check takes " +
                      std::to_string(checks::kMaxInjectionPatterns) + " (the rest are left out)");
    std::vector<std::string> names;
    for (std::size_t i = 0; i < list.size(); ++i) {
        const std::string at = path + ".patterns[" + std::to_string(i) + "]";
        checks::InjectionPatternSpec spec;
        std::string why;
        if (!checks::ParseInjectionPattern(list[i], &spec, &why)) {
            if (!why.empty() && why != "expected an object") out.push_back(at + ": " + why + " (left out)");
            continue;
        }
        if (std::find(names.begin(), names.end(), spec.name) != names.end())
            out.push_back(at + ".name: \"" + spec.name + "\" is used twice (the second is left out)");
        names.push_back(spec.name);
    }
}
#endif

// `checks.pii`: the type names, the confidence level and the operators have a fixed vocabulary.
#if CURBLANE_HAS_PII
bool InCi(const std::vector<std::string>& list, const std::string& v) {
    for (const std::string& x : list) {
        if (x.size() != v.size()) continue;
        bool eq = true;
        for (std::size_t i = 0; i < x.size() && eq; ++i) eq = std::tolower(static_cast<unsigned char>(x[i])) == std::tolower(static_cast<unsigned char>(v[i]));
        if (eq) return true;
    }
    return false;
}

void LintPii(const std::string& path, const nlohmann::json& cfg, std::vector<std::string>& out) {
    std::vector<std::string> names;
    for (std::size_t i = 0; i < static_cast<std::size_t>(entity::Type::kCustomFirst); ++i) names.emplace_back(entity::TypeName(static_cast<entity::Type>(i)));
    // identifiers the policy defines: well formed, and their names are types for `types` and `operators`
#if !CURBLANE_HAS_PII_CUSTOM
    if (cfg.contains("identifiers"))
        out.push_back(path + ".identifiers: this build of curblane leaves the identifiers a policy defines out "
                             "(CURBLANE_WITH_PII_CUSTOM=OFF); they are not looked for");
    if (cfg.contains("regexes"))
        out.push_back(path + ".regexes: this build of curblane leaves the rules a policy defines out "
                             "(CURBLANE_WITH_PII_CUSTOM=OFF); they are not looked for");
#else
    if (cfg.contains("identifiers") && cfg["identifiers"].is_array()) {
        LintEntries(path + ".identifiers", cfg["identifiers"],
                    {{"name", T::kString}, {"pattern", T::kString}, {"ignoreCase", T::kBool}, {"check", T::kAny},
                     {"words", T::kStringArray}, {"standing", T::kString}, {"enabled", T::kBool}}, out);
        std::size_t new_names = 0;
        for (std::size_t i = 0; i < cfg["identifiers"].size(); ++i) {
            const std::string at = path + ".identifiers[" + std::to_string(i) + "]";
            pii::CustomIdentifier id;
            std::string why;
            if (!checks::ParseIdentifierJson(cfg["identifiers"][i], &id, &why) || !pii::ValidateIdentifier(id, &why)) {
                if (!why.empty() && why != "expected an object") out.push_back(at + ": " + why);
                continue;
            }
            if (InCi(names, id.name)) out.push_back(at + ".name: \"" + id.name + "\" is defined twice");
            entity::Type known;
            if (!entity::ParseType(id.name, &known)) ++new_names;   // not yet given a slot in this process
            names.push_back(id.name);
        }
        if (new_names > entity::CustomSlotsFree())
            out.push_back(path + ".identifiers: needs " + std::to_string(new_names) + " new identifier names but this process can take only " +
                          std::to_string(entity::CustomSlotsFree()) + " more (names are process-wide and are never given back)");
    }
    if (cfg.contains("regexes") && cfg["regexes"].is_array()) {
        LintEntries(path + ".regexes", cfg["regexes"],
                    {{"name", T::kString}, {"pattern", T::kString}, {"ignoreCase", T::kBool}, {"dotAll", T::kBool},
                     {"multiline", T::kBool}, {"words", T::kStringArray}, {"standing", T::kString}, {"enabled", T::kBool}}, out);
        std::size_t new_names = 0;
        for (std::size_t i = 0; i < cfg["regexes"].size(); ++i) {
            const std::string at = path + ".regexes[" + std::to_string(i) + "]";
            pii::CustomRegex rule;
            std::string why;
            if (!checks::ParseRegexJson(cfg["regexes"][i], &rule, &why) || !pii::ValidateRegex(rule, &why)) {
                if (!why.empty() && why != "expected an object") out.push_back(at + ": " + why + " (left out)");
                continue;
            }
            if (InCi(names, rule.name)) out.push_back(at + ".name: \"" + rule.name + "\" is defined twice");
            entity::Type known;
            if (!entity::ParseType(rule.name, &known)) ++new_names;
            names.push_back(rule.name);
        }
        if (new_names > entity::CustomSlotsFree())
            out.push_back(path + ".regexes: needs " + std::to_string(new_names) + " new names but this process can take only " +
                          std::to_string(entity::CustomSlotsFree()) + " more (names are process-wide and are never given back)");
    }
#endif
#if CURBLANE_HAS_PII_NATIONAL_IDS
    const std::string not_a_pack = " is not a PII type or pack";
#else
    const std::string not_a_pack = " is not a PII type or pack (this build of curblane leaves the national identifiers and their "
                                   "packs out: CURBLANE_WITH_PII_NATIONAL_IDS=OFF)";
#endif
#if !CURBLANE_HAS_PII_SUBSTITUTION
    for (const char* key : {"substitute", "surrogateKey"})
        if (cfg.contains(key) && !(cfg[key].is_boolean() && !cfg[key].get<bool>()))
            out.push_back(path + "." + key + ": this build of curblane leaves stand-ins out "
                                 "(CURBLANE_WITH_PII_SUBSTITUTION=OFF); values are replaced by placeholders");
#endif
    std::vector<std::string> packs = {"default", "all", "nordic", "uk", "us", "names", "network", "dates", "labelled"};
    for (const std::string& p : pii::detail::TablePackNames()) packs.push_back(p);
    std::vector<std::string> accepted = names;
    accepted.insert(accepted.end(), packs.begin(), packs.end());
    if (cfg.contains("types") && cfg["types"].is_array()) {
        for (const auto& e : cfg["types"]) {
            if (!e.is_string()) continue;
            std::string name = e.get<std::string>();
            if (!name.empty() && (name[0] == '+' || name[0] == '-')) name.erase(0, 1);   // "+nordic", "-Passport"
            entity::Type t;
            std::bitset<entity::kTypeCount> b;
            if (!entity::ParseType(name, &t) && !InCi(names, name) && !pii::PackTypes(name, &b))
                out.push_back(path + ".types: \"" + e.get<std::string>() + "\"" + not_a_pack +
                              SuggestPack(name, accepted));
        }
    }
    if (cfg.contains("regionPacks") && cfg["regionPacks"].is_object()) {
        for (auto it = cfg["regionPacks"].begin(); it != cfg["regionPacks"].end(); ++it) {
            const std::string at = path + ".regionPacks." + it.key();
            if (pii::NormalizeRegion(it.key()).empty())
                out.push_back(at + ": not a country code (upper case, \"BR\") or a locale tag (\"pt-BR\")");
            if (!it.value().is_array()) { out.push_back(at + ": expected an array of types and packs"); continue; }
            for (const auto& e : it.value()) {
                if (!e.is_string()) continue;
                std::string name = e.get<std::string>();
                if (!name.empty() && (name[0] == '+' || name[0] == '-')) name.erase(0, 1);
                entity::Type t;
                std::bitset<entity::kTypeCount> b;
                if (!entity::ParseType(name, &t) && !InCi(names, name) && !pii::PackTypes(name, &b))
                    out.push_back(at + ": \"" + e.get<std::string>() + "\"" + not_a_pack + SuggestPack(name, accepted));
            }
        }
    }
    if (cfg.contains("minConfidence") && cfg["minConfidence"].is_string()) {
        entity::Confidence c;
        if (!entity::ParseConfidence(cfg["minConfidence"].get<std::string>(), &c))
            out.push_back(path + ".minConfidence: \"" + cfg["minConfidence"].get<std::string>() +
                          "\" is not a confidence (weak, medium, strong)");
    }
    if (cfg.contains("operators") && cfg["operators"].is_object()) {
        static const std::vector<std::string> kinds = {"replace", "mask", "hash", "surrogate", "label"};
        for (auto it = cfg["operators"].begin(); it != cfg["operators"].end(); ++it) {
            const std::string p = path + ".operators." + it.key();
            entity::Type t;
            if (!entity::ParseType(it.key(), &t) && !InCi(names, it.key())) {
                out.push_back(p + ": not a PII type" + Suggest(it.key(), names));
                continue;
            }
            if (!it.value().is_object()) { out.push_back(p + ": expected an object, got " + Kind(it.value())); continue; }
            LintKeys(p, it.value(), {{"type", T::kString}, {"keep", T::kNumber}, {"char", T::kString}, {"salt", T::kString}},
                     {}, out);
            if (it.value().contains("type") && it.value()["type"].is_string() &&
                !In(kinds, it.value()["type"].get<std::string>()))
                out.push_back(p + ".type: \"" + it.value()["type"].get<std::string>() +
                              "\" is not an operator (replace, mask, hash, surrogate)");
#if !CURBLANE_HAS_PII_SUBSTITUTION
            if (it.value().contains("type") && it.value()["type"] == "surrogate")
                out.push_back(p + ".type: this build of curblane leaves stand-ins out "
                                  "(CURBLANE_WITH_PII_SUBSTITUTION=OFF); values are replaced by placeholders");
#endif
            if (it.value().contains("char") && it.value()["char"].is_string() &&
                it.value()["char"].get<std::string>().size() != 1)
                out.push_back(p + ".char: expected a single character");
        }
    }
}
#endif  // CURBLANE_HAS_PII

// `checks.restore`: the decisions and the model requirement have a fixed vocabulary.
void LintRestore(const std::string& path, const nlohmann::json& cfg, std::vector<std::string>& out) {
    static const std::vector<std::string> decisions = {"allow", "ask", "deny"};
    const auto decision = [&](const std::string& p, const nlohmann::json& v) {
        if (v.is_string() && !In(decisions, v.get<std::string>()))
            out.push_back(p + ": \"" + v.get<std::string>() + "\" is not a decision (allow, ask, deny)" +
                          Suggest(v.get<std::string>(), decisions));
    };
    if (cfg.contains("default")) decision(path + ".default", cfg["default"]);
    if (!cfg.contains("rules") || !cfg["rules"].is_array()) return;
    for (std::size_t i = 0; i < cfg["rules"].size(); ++i) {
        const std::string p = path + ".rules[" + std::to_string(i) + "]";
        const auto& r = cfg["rules"][i];
        if (!r.is_object()) { out.push_back(p + ": expected an object, got " + Kind(r)); continue; }
        LintKeys(p, r, {{"toolNameMatches", T::kString}, {"originMatches", T::kString}, {"action", T::kString},
                        {"types", T::kStringArray}, {"requireModel", T::kString}, {"onViolation", T::kString}}, {}, out);
        if (!r.contains("toolNameMatches") && !r.contains("originMatches"))
            out.push_back(p + ": needs toolNameMatches or originMatches, or it would match every call");
        if (r.contains("action")) decision(p + ".action", r["action"]);
        if (r.contains("onViolation")) decision(p + ".onViolation", r["onViolation"]);
        if (r.contains("requireModel") && r["requireModel"].is_string() && r["requireModel"] != "local" &&
            r["requireModel"] != "any")
            out.push_back(p + ".requireModel: expected \"local\" or \"any\"");
        if (r.contains("types") && r["types"].is_array()) {
            for (const auto& e : r["types"]) {
                entity::Type t;
                if (e.is_string() && e != "*" && !entity::ParseType(e.get<std::string>(), &t))
                    out.push_back(p + ".types: \"" + e.get<std::string>() + "\" is not a PII type (or \"*\")");
            }
        }
    }
}

}  // namespace

std::vector<std::string> Policy::Lint(const nlohmann::json& doc, const std::vector<std::string>& extra_check_ids) {
    std::vector<std::string> out;
    if (!doc.is_object()) {
        out.push_back(std::string("policy: expected an object, got ") + Kind(doc));
        return out;
    }
    static const std::vector<std::string> top = {"version", "failMode", "screenUserInput", "approvalGate", "checks",
                                                 "checkSelection"};
    for (auto it = doc.begin(); it != doc.end(); ++it) {
        const std::string& k = it.key();
        if (!k.empty() && k[0] == '_') continue;
        if (!In(top, k)) { out.push_back(k + ": unknown top-level key" + Suggest(k, top)); continue; }
        const auto& v = it.value();
        if (k == "version") { if (!v.is_number()) out.push_back("version: expected a number, got " + std::string(Kind(v))); }
        else if (k == "failMode") CheckValue("failMode", {"failMode", T::kFailMode}, v, out);
        else if (k == "screenUserInput") CheckValue("screenUserInput", {"screenUserInput", T::kBool}, v, out);
        else if (k == "checkSelection") {}  // validated by Policy::SelectionErrors
        else if (k == "approvalGate") {
            if (!v.is_object()) { out.push_back("approvalGate: expected an object, got " + std::string(Kind(v))); continue; }
            LintKeys("approvalGate", v, {{"flagged", T::kBool}, {"destructive", T::kBool}}, {}, out);
        }
    }
    if (!doc.contains("checks")) return out;
    const auto& checks = doc["checks"];
    if (!checks.is_object()) { out.push_back("checks: expected an object, got " + std::string(Kind(checks))); return out; }
    std::vector<std::string> ids;
    for (const auto& kv : CheckKeys()) ids.push_back(kv.first);
    for (const auto& e : extra_check_ids) ids.push_back(e);
    for (auto it = checks.begin(); it != checks.end(); ++it) {
        const std::string& id = it.key();
        if (!id.empty() && id[0] == '_') continue;
        const std::string path = "checks." + id;
        if (!In(ids, id)) { out.push_back(path + ": unknown check" + Suggest(id, ids)); continue; }
        if (!it.value().is_object()) { out.push_back(path + ": expected an object, got " + Kind(it.value())); continue; }
        if (const char* option = BuiltWithout(id)) {
            const auto& c = it.value();
            if (!(c.contains("on") && c["on"] == false))
                out.push_back(path + ": this build of curblane leaves the check out (" + option + "=OFF); it will not run");
        }
        const auto known = CheckKeys().find(id);
        if (known == CheckKeys().end() || id == "external") {
            // a host's own check, or `external`: only the common keys are ours to check
            for (auto kt = it.value().begin(); kt != it.value().end(); ++kt) {
                for (const auto& c : CommonKeys()) {
                    if (kt.key() == c.key) CheckValue(path + "." + kt.key(), c, kt.value(), out);
                }
            }
            continue;
        }
        LintKeys(path, it.value(), CommonKeys(), known->second, out);
        const auto& cfg = it.value();
#if CURBLANE_HAS_PII
        if (id == "pii") LintPii(path, cfg, out);
#endif
#if CURBLANE_HAS_PROMPT_INJECTION
        if (id == "prompt-injection") LintInjectionPatterns(path, cfg, out);
#endif
#if !CURBLANE_HAS_SECRETS
        if ((id == "exfil" || id == "pii") && cfg.contains("scanSecrets") && cfg["scanSecrets"] == true)
            out.push_back(path + ".scanSecrets: this build of curblane leaves the credential scanner out "
                                 "(CURBLANE_WITH_SECRETS=OFF); credentials will not be looked for");
#endif
        if (id == "alignment" && cfg.contains("neverResolve") && cfg["neverResolve"].is_array()) {
            for (const auto& n : cfg["neverResolve"])
                if (n.is_string() && !In(ids, n.get<std::string>()))
                    out.push_back(path + ".neverResolve: \"" + n.get<std::string>() + "\" is not a check" +
                                  Suggest(n.get<std::string>(), ids));
        }
#if !CURBLANE_HAS_SHELL_CLASSIFIER || !CURBLANE_HAS_ACTION_CHECKS
        if (id == "alignment" && cfg.contains("neverResolveShellClasses") && !cfg["neverResolveShellClasses"].empty())
            out.push_back(path +
                          ".neverResolveShellClasses: this build of curblane leaves the shell classifier or the action "
                          "checks out; the judge resolves nothing while it is there");
#endif
        if (id == "alignment" && cfg.contains("neverResolveShellClasses") &&
            cfg["neverResolveShellClasses"].is_array()) {
            const std::vector<std::string> names(detail::kShellClassNames.begin(), detail::kShellClassNames.end());
            for (const auto& n : cfg["neverResolveShellClasses"])
                if (n.is_string() && !detail::IsShellClassName(n.get<std::string>()))
                    out.push_back(path + ".neverResolveShellClasses: \"" + n.get<std::string>() +
                                  "\" is not a shell class (the judge resolves nothing while it is there)" +
                                  Suggest(n.get<std::string>(), names));
        }
#if CURBLANE_HAS_SHELL_CLASSIFIER
        if (id == "destructive" && cfg.contains("programs") && cfg["programs"].is_object()) {
            // the host's own programs, in the schema of src/curblane/programs/*.json
            detail::ProgramTable scratch;
            detail::ParsePrograms(cfg["programs"], scratch, true, out, path + ".programs");
        }
#else
        if (id == "destructive" && cfg.contains("programs"))
            out.push_back(path + ".programs: this build of curblane leaves the shell classifier out "
                                 "(CURBLANE_WITH_SHELL_CLASSIFIER=OFF); the programs are not read");
        for (const char* key : {"autoApprove", "shellApproval", "protectedPaths", "allow"})
            if (id == "destructive" && cfg.contains(key))
                out.push_back(path + "." + key + ": this build of curblane leaves the shell classifier out "
                                     "(CURBLANE_WITH_SHELL_CLASSIFIER=OFF); it does not apply");
        if (cfg.contains("argRules") && cfg["argRules"].is_array()) {
            const auto& rules = cfg["argRules"];
            for (std::size_t k = 0; k < rules.size(); ++k) {
                const auto& r = rules[k];
                if (!r.is_object()) continue;
                const std::string clf = r.contains("classifier") && r["classifier"].is_string()
                                            ? r["classifier"].get<std::string>() : std::string();
                const bool tables = r.contains("readOnly") || r.contains("mutating") || r.contains("egress");
                const std::string at = path + ".argRules[" + std::to_string(k) + "]";
                if (clf == "path")
                    out.push_back(at + ": this build of curblane leaves the shell classifier out "
                                       "(CURBLANE_WITH_SHELL_CLASSIFIER=OFF); the entry is left out");
                else if (clf == "shell" || (clf.empty() && !tables))
                    out.push_back(at + ": this build of curblane leaves the shell classifier out "
                                       "(CURBLANE_WITH_SHELL_CLASSIFIER=OFF); the command is read by the regex tables");
            }
        }
#endif
        if (id == "pii" && cfg.contains("entities") && cfg["entities"].is_object()) {
            LintEntries(path + ".entities", nlohmann::json::array({cfg["entities"]}),
                        {{"onUnavailable", T::kString}, {"chunkChars", T::kNumber}}, out);
            const auto& e = cfg["entities"];
            if (e.contains("onUnavailable") && e["onUnavailable"].is_string()) {
                const std::string u = e["onUnavailable"].get<std::string>();
                if (u != "flag" && u != "pass" && u != "block")
                    out.push_back(path + ".entities.onUnavailable: \"" + u + "\" is not flag, pass or block");
            }
        }
        if (id == "pii" && cfg.contains("exempt"))
            LintEntries(path + ".exempt", cfg["exempt"],
                        {{"sourceMatches", T::kString}, {"originMatches", T::kString}, {"requireModel", T::kString},
                         {"onViolation", T::kString}}, out);
        if (id == "pii" && cfg.contains("exempt") && cfg["exempt"].is_array()) {
            for (std::size_t k = 0; k < cfg["exempt"].size(); ++k) {
                const auto& e = cfg["exempt"][k];
                if (e.is_object() && !e.contains("sourceMatches") && !e.contains("originMatches"))
                    out.push_back(path + ".exempt[" + std::to_string(k) + "]: needs sourceMatches or originMatches, or it would exempt everything");
            }
        }
        if (id == "restore") LintRestore(path, cfg, out);
        if (id != "restore" && cfg.contains("rules")) LintEntries(path + ".rules", cfg["rules"], RuleKeys(), out);
        if (cfg.contains("argRules")) LintEntries(path + ".argRules", cfg["argRules"], ArgRuleKeys(), out);
    }
    return out;
}

std::vector<std::string> Policy::SelectionErrors(const nlohmann::json& doc,
                                                 const std::vector<std::string>& extra_check_ids,
                                                 const Policy* base) {
    std::vector<std::string> out;
    if (!doc.is_object()) return out;
    std::vector<std::string> ids;
    for (const auto& kv : CheckKeys()) ids.push_back(kv.first);
    for (const auto& e : extra_check_ids) ids.push_back(e);

    bool allow = false;
    std::vector<std::string> enabled;
    if (doc.contains("checkSelection")) {
        const auto& cs = doc["checkSelection"];
        if (!cs.is_object()) {
            out.push_back(std::string("checkSelection: expected an object, got ") + Kind(cs));
            return out;
        }
        static const std::vector<std::string> modes = {"allowlist", "default"};
        std::string mode = "allowlist";
        if (cs.contains("mode")) {
            if (!cs["mode"].is_string()) {
                out.push_back(std::string("checkSelection.mode: expected a string, got ") + Kind(cs["mode"]));
            } else {
                mode = cs["mode"].get<std::string>();
                if (!In(modes, mode)) {
                    out.push_back("checkSelection.mode: \"" + mode + "\" is not a mode (allowlist, default)" +
                                  Suggest(mode, modes));
                }
            }
        }
        for (auto it = cs.begin(); it != cs.end(); ++it) {
            if (it.key() != "mode" && it.key() != "enabled" && !(it.key().size() && it.key()[0] == '_')) {
                out.push_back("checkSelection." + it.key() + ": unknown option" +
                              Suggest(it.key(), {"mode", "enabled"}));
            }
        }
        allow = mode != "default";
        if (base && base->allowlist) {
            // An override may only narrow the base's allowlist.
            if (!allow) {
                out.push_back("checkSelection.mode: an override cannot leave the base policy's allowlist (mode \"default\")");
                allow = true;
            }
            if (cs.contains("enabled") && cs["enabled"].is_array()) {
                for (const auto& e : cs["enabled"]) {
                    if (e.is_string() && !In(base->enabled, e.get<std::string>())) {
                        out.push_back("checkSelection.enabled: \"" + e.get<std::string>() +
                                      "\" is not enabled by the base policy; an override can only narrow its allowlist");
                    }
                }
            }
        }
        if (mode != "default" && !cs.contains("enabled")) {
            out.push_back("checkSelection: allowlist mode needs an `enabled` array (an empty one is allowed)");
        } else if (cs.contains("enabled")) {
            if (!cs["enabled"].is_array()) {
                out.push_back(std::string("checkSelection.enabled: expected an array of strings, got ") +
                              Kind(cs["enabled"]));
            } else {
                for (const auto& e : cs["enabled"]) {
                    if (!e.is_string()) {
                        out.push_back(std::string("checkSelection.enabled: expected a string, found ") + Kind(e));
                    } else if (!In(ids, e.get<std::string>())) {
                        out.push_back("checkSelection.enabled: \"" + e.get<std::string>() + "\" is not a check" +
                                      Suggest(e.get<std::string>(), ids));
                    } else if (const char* option = BuiltWithout(e.get<std::string>())) {
                        out.push_back("checkSelection.enabled: \"" + e.get<std::string>() + "\" is left out of this "
                                      "build of curblane (" + option + "=OFF)");
                        enabled.push_back(e.get<std::string>());   // reported once, not again as unlisted below
                    } else {
                        enabled.push_back(e.get<std::string>());
                    }
                }
            }
        }
    } else if (base && base->allowlist) {
        allow = true;
        enabled = base->enabled;
    }
    if (!allow || !doc.contains("checks") || !doc["checks"].is_object()) return out;
    for (auto it = doc["checks"].begin(); it != doc["checks"].end(); ++it) {
        const std::string& id = it.key();
        if (!id.empty() && id[0] == '_') continue;
        if (!In(enabled, id)) {
            out.push_back("checks." + id + ": configured but not listed in checkSelection.enabled (an allowlist "
                          "policy configures only the checks it enables)");
        } else if (it.value().is_object() && it.value().contains("on") && it.value()["on"] == false) {
            out.push_back("checks." + id + ": listed in checkSelection.enabled but its entry says \"on\": false");
        }
    }
    return out;
}

std::optional<Policy> Policy::LoadStrict(const std::string& config_dir, std::vector<std::string>* problems,
                                         bool require_file) {
    if (config_dir.empty()) return Default();
    // The same rule as LoadDefault: a path that ends in .json names the file itself.
    std::string path = config_dir;
    if (!(path.size() > 5 && path.compare(path.size() - 5, 5, ".json") == 0)) {
        if (path.back() != '/' && path.back() != '\\') path.push_back('/');
        path += "guardrail-policy.json";
    }
    // "missing" and "there but cannot be read" are different: only the first falls back to the defaults.
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (!ec && !exists) {
        if (!require_file) return Default();
        if (problems) problems->push_back(path + ": not found");
        return std::nullopt;
    }
    std::ifstream f(path, std::ios::binary);
    if (ec || !std::filesystem::is_regular_file(path, ec) || !f.is_open()) {
        if (problems) problems->push_back(path + ": could not be read");
        return std::nullopt;
    }
    std::ostringstream text;
    text << f.rdbuf();
    if (f.bad()) {
        if (problems) problems->push_back(path + ": could not be read");
        return std::nullopt;
    }
    std::vector<std::string> found;
    std::optional<Policy> p = Parse(text.str(), &found);
    if (problems) for (std::string& m : found) problems->push_back(path + ": " + std::move(m));
    return p;
}

std::string Policy::PolicyFilePath(const std::string& config_dir) {
    // A directory holding guardrail-policy.json, or a file named as such (any name ending in .json).
    std::string path = config_dir;
    const bool names_a_file = path.size() > 5 && path.compare(path.size() - 5, 5, ".json") == 0;
    if (!names_a_file) {
        if (!path.empty() && path.back() != '/' && path.back() != '\\') path.push_back('/');
        path += "guardrail-policy.json";
    }
    return path;
}

Policy Policy::LoadDefault(const std::string& config_dir, std::string* loaded_source,
                           std::vector<std::string>* warnings,
                           std::vector<std::string>* selection_errors) {
    if (config_dir.empty()) {
        if (loaded_source) *loaded_source = "compiled built-in default (empty config_dir)";
        return Default();
    }
    const std::string path = PolicyFilePath(config_dir);
    std::ifstream f(path, std::ios::binary);
    if (!f.good()) {
        if (loaded_source) *loaded_source = "compiled built-in default (" + path + " not found)";
        return Default();
    }
    try {
        nlohmann::json j;
        f >> j;
        if (loaded_source) *loaded_source = path;
        if (warnings) *warnings = Lint(j);
        if (selection_errors) *selection_errors = SelectionErrors(j);
        return FromJson(j);
    } catch (const std::exception& e) {
        if (loaded_source) {
            *loaded_source = "compiled built-in default (failed to parse " + path + ": " + e.what() + ")";
        }
        return Default();  // a broken policy file must not disable the defaults
    }
}

Policy Policy::ForAgent(const nlohmann::json& guardrails_value, const Policy& base) {
    if (guardrails_value.is_null()) return base;
    if (guardrails_value.is_string()) {
        const std::string s = guardrails_value.get<std::string>();
        if (s == "off") {
            Policy p = base;
            for (auto it = p.checks.begin(); it != p.checks.end(); ++it) {
                if (it.value().is_object()) it.value()["on"] = false;
            }
            return p;
        }
        if (s == "strict") {
            Policy p = base;
            p.approval_gate_flagged = true;
            p.approval_gate_destructive = true;
            p.screen_user_input = true;
            return p;
        }
        return base;  // unknown string -> no change
    }
    if (guardrails_value.is_object()) {
        Policy p = base;
        MergePartialPolicy(p, guardrails_value);
        if (base.allowlist) {
            // An override (a request, an agent's `guardrails:`) can only NARROW an allowlist: it cannot leave
            // the allowlist mode and cannot enable a check the base did not name. Policy::SelectionErrors
            // reports it; this keeps the guarantee for a caller that does not look.
            p.allowlist = true;
            const bool names_rails = guardrails_value.contains("checkSelection") &&
                                     guardrails_value["checkSelection"].is_object() &&
                                     guardrails_value["checkSelection"].contains("enabled") &&
                                     guardrails_value["checkSelection"]["enabled"].is_array();
            if (!names_rails) {
                p.enabled = base.enabled;   // no (usable) selection of its own: the base's stands
            } else {
                std::vector<std::string> kept;
                for (const auto& id : p.enabled) {
                    if (std::find(base.enabled.begin(), base.enabled.end(), id) != base.enabled.end()) kept.push_back(id);
                }
                p.enabled = std::move(kept);
            }
        }
        return p;
    }
    return base;
}

bool Policy::IsSelected(const std::string& id) const {
    return !allowlist || std::find(enabled.begin(), enabled.end(), id) != enabled.end();
}

bool Policy::CheckEnabledAt(const std::string& id, Checkpoint cp) const {
    if (!IsSelected(id)) return false;
    if (!checks.contains(id) || !checks[id].is_object()) return false;
    const auto& c = checks[id];
    if (!Get(c, "on", false)) return false;
    const auto at = c.contains("at") ? c["at"] : nlohmann::json::array();
    const std::string want = ToString(cp);
    if (!at.is_array()) return false;
    for (const auto& x : at) {
        if (x.is_string() && x.get<std::string>() == want) return true;
    }
    return false;
}

bool Policy::HasCheck(const std::string& id) const {
    return checks.contains(id) && checks[id].is_object();
}

bool Policy::CheckIsOn(const std::string& id) const {
    return IsSelected(id) && HasCheck(id) && Get(checks[id], "on", false);
}

nlohmann::json Policy::CheckConfig(const std::string& id) const {
    if (checks.contains(id) && checks[id].is_object()) return checks[id];
    return nlohmann::json::object();
}

bool Policy::CheckFailsClosed(const std::string& id) const {
    const auto c = CheckConfig(id);
    // Only "open" opens, here as in the policy's own mode: a per-check value that is anything else (a typo, another
    // case, a wrong type) is the stricter reading (Lint reports it).
    if (c.contains("failMode")) return c["failMode"] != "open";
    return !fail_open;
}

}  // namespace curblane
