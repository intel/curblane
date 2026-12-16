// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "handlers.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#include "common/json_limits.h"
#include "curblane/guardrail_engine.h"
#include "curblane/version.h"

using nlohmann::json;

namespace curblane::server {

namespace {

/// The current time as "2026-10-30T14:03:22.418Z".
std::string Iso8601Now() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%S", &tm);
    char out[48];
    std::snprintf(out, sizeof out, "%s.%03lldZ", buf, ms);
    return out;
}

}  // namespace

std::vector<std::pair<std::string, std::string>> VerdictHeaders(const json& body) {
    std::vector<std::pair<std::string, std::string>> out;
    if (!body.is_object() || !body.contains("verdict") || !body["verdict"].is_object()) {
        return out;
    }
    const auto& v = body["verdict"];
    const auto safe = [](std::string s) {
        for (char& c : s) {
            if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        }
        if (s.size() > 400) s.resize(detail::Utf8Floor(s, 400));
        return s;
    };
    out.emplace_back("X-Curblane-Verdict", v.value("action", std::string("pass")));
    if (v.contains("reason") && v["reason"].is_string()) {
        out.emplace_back("X-Curblane-Reason", safe(v["reason"].get<std::string>()));
    }
    if (v.contains("check_id") && v["check_id"].is_string() &&
        !v["check_id"].get<std::string>().empty()) {
        out.emplace_back("X-Curblane-Check", safe(v["check_id"].get<std::string>()));
    }
    if (v.value("failed", false)) out.emplace_back("X-Curblane-Failed", "true");
    return out;
}

// --- request guard ---------------------------------------------------------

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// "Host: LocalHost:8731" -> "localhost"; "[::1]:8731" -> "::1".
std::string HostName(std::string h) {
    h = Lower(std::move(h));
    if (!h.empty() && h.front() == '[') {
        const auto close = h.find(']');
        if (close == std::string::npos) return h;
        return h.substr(1, close - 1);
    }
    const auto colon = h.rfind(':');
    if (colon != std::string::npos && h.find(':') == colon) h.resize(colon);
    return h;
}

// Length-independent-of-content comparison for the bearer token.
bool ConstantTimeEquals(const std::string& a, const std::string& b) {
    unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
    const std::size_t n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

GuardResult Deny(int status, const char* code, const char* message) {
    return GuardResult{status, code, message};
}

}  // namespace

GuardResult CheckRequestGuard(const GuardConfig& cfg, const std::string& method,
                              const std::string& content_type, const std::string& origin,
                              const std::string& host, const std::string& authorization) {
    if (!host.empty()) {
        const std::string name = HostName(host);
        if (std::find(cfg.allowed_hosts.begin(), cfg.allowed_hosts.end(), name) ==
            cfg.allowed_hosts.end()) {
            return Deny(403, "host_not_allowed",
                        "Host header is not an allowed host (see --allowed-host)");
        }
    }
    if (!origin.empty()) {
        return Deny(403, "origin_not_allowed",
                    "browser-originated requests are not accepted");
    }
    if (!cfg.token.empty()) {
        static const std::string kBearer = "Bearer ";
        const bool has = authorization.compare(0, kBearer.size(), kBearer) == 0;
        if (!has || !ConstantTimeEquals(authorization.substr(kBearer.size()), cfg.token)) {
            return Deny(401, "unauthorized", "missing or invalid bearer token");
        }
    }
    if (method == "POST") {
        const std::string ct = Lower(content_type);
        if (ct.rfind("application/json", 0) != 0) {
            return Deny(415, "unsupported_media_type",
                        "Content-Type must be application/json");
        }
    }
    return {};
}

namespace {

json ParseObject(const std::string& raw) {
    json j = raw.empty() ? json::object() : common::ParseBounded(raw);
    if (!j.is_object()) throw std::runtime_error("request body must be a JSON object");
    return j;
}

// Stamp the response envelope with the schema version so a caller can detect skew.
json WithSchema(json body) {
    body["schema_version"] = kSchemaVersion;
    return body;
}

constexpr std::size_t kMaxCachedEngines = 64;
// A conversation id names an entry in a table every caller shares: a megabyte of it is a megabyte held per request.
constexpr std::size_t kMaxConversationIdBytes = 256;

}  // namespace

// Mutable, lock-protected caches. Building an engine compiles ~40 std::regex
// objects and reading the policy hits the disk; neither belongs on the
// per-request path.
struct Handlers::State {
    std::mutex mu;
    bool have_base = false;
    Policy base;
    std::filesystem::file_time_type base_mtime{};
    bool base_mtime_valid = false;
    std::vector<std::string> base_warnings;   // Policy::Lint of the loaded file
    std::vector<std::string> base_errors;     // Policy::SelectionErrors of the loaded file
    std::unordered_map<std::string, std::shared_ptr<const GuardrailEngine>> engines;
};

Handlers::Handlers(std::string policy_dir, ClassifyFn semantic_classifier, HandlersOptions options)
    : policy_dir_(std::move(policy_dir))
    , signals_(std::make_shared<ConversationSignals>())
    , semantic_classifier_(std::move(semantic_classifier))
    , options_(std::move(options))
    , state_(std::make_shared<State>()) {
    (void)BasePolicy();  // load (and log where the policy came from) at startup
}

Policy Handlers::BasePolicy() const {
    if (policy_dir_.empty()) return Policy::Default();
    namespace fs = std::filesystem;
    const std::string path = Policy::PolicyFilePath(policy_dir_);   // the file LoadDefault reads, a named .json file too

    std::error_code ec;
    const auto mtime = fs::last_write_time(path, ec);
    const bool exists = !ec;

    std::lock_guard<std::mutex> lock(state_->mu);
    if (state_->have_base && exists && state_->base_mtime_valid && mtime == state_->base_mtime) {
        return state_->base;  // unchanged since the last load
    }
    if (state_->have_base && !exists) return state_->base;  // vanished: keep last good

    std::string source;
    std::vector<std::string> warnings, errors;
    Policy loaded = Policy::LoadDefault(policy_dir_, &source, &warnings, &errors);
    const bool fell_back = source.rfind("compiled built-in default", 0) == 0;
    if (fell_back && state_->have_base) {
        // A half-written or broken file must not silently drop a running server
        // back to the shipped defaults: keep the last good policy and say so.
        std::cerr << "curblane-server: policy reload failed, keeping the previous policy ("
                  << source << ")\n";
        if (exists) { state_->base_mtime = mtime; state_->base_mtime_valid = true; }
        return state_->base;
    }
    if (!errors.empty() && state_->have_base) {
        // A reload that breaks the rail selection must not replace a working policy.
        std::cerr << "curblane-server: policy reload refused, keeping the previous policy (" << source << ")\n";
        for (const auto& e : errors) std::cerr << "curblane-server: policy error: " << e << "\n";
        if (exists) { state_->base_mtime = mtime; state_->base_mtime_valid = true; }
        return state_->base;
    }
    // A file that is there but cannot be read as a policy is not "no policy": starting on the defaults would drop
    // everything the operator tightened. First load only (a reload that fails keeps the previous policy, above);
    // main() refuses to start when there are errors.
    if (fell_back && exists && source.find("failed to parse") != std::string::npos) errors.push_back(source);
    // A policy file named outright (`--policy strict.json`) that is not there is a mistake, not "no policy": a directory
    // may hold no file yet, a file the operator names may not be missing.
    if (fell_back && !exists && !state_->have_base && policy_dir_.size() > 5 &&
        policy_dir_.compare(policy_dir_.size() - 5, 5, ".json") == 0)
        errors.push_back("the policy file " + path + " was not found");
    if (!state_->have_base || fell_back) {
        std::cerr << "curblane-server: policy: " << source << "\n";
    } else {
        std::cerr << "curblane-server: policy reloaded from " << source << "\n";
    }
    for (const auto& w : warnings) std::cerr << "curblane-server: policy warning: " << w << "\n";
    for (const auto& e : errors) std::cerr << "curblane-server: policy error: " << e << "\n";
    state_->base_warnings = std::move(warnings);
    state_->base_errors = std::move(errors);
    state_->base = loaded;
    state_->have_base = true;
    state_->base_mtime = mtime;
    state_->base_mtime_valid = exists;
    return loaded;
}

std::vector<std::string> Handlers::PolicyWarnings() const {
    (void)BasePolicy();
    std::lock_guard<std::mutex> lock(state_->mu);
    return state_->base_warnings;
}

std::vector<std::string> Handlers::PolicyErrors() const {
    const Policy base = BasePolicy();
    std::vector<std::string> out;
    {
        std::lock_guard<std::mutex> lock(state_->mu);
        out = state_->base_errors;
    }
    for (const auto& e : EngineFor(base)->SelectionErrors()) out.push_back(e);
    return out;
}

std::shared_ptr<const GuardrailEngine> Handlers::EngineFor(const Policy& policy) const {
    const std::string key = policy.ToJson().dump();  // objects are key-sorted: deterministic
    {
        std::lock_guard<std::mutex> lock(state_->mu);
        const auto it = state_->engines.find(key);
        if (it != state_->engines.end()) return it->second;
    }
    auto engine = std::make_shared<GuardrailEngine>(policy);
    if (semantic_classifier_) engine->SetSemanticClassifier(semantic_classifier_);
    for (const entity::Recogniser& r : options_.entity_recognisers) engine->AddEntityRecogniser(r);
    if (options_.alignment_checker) engine->SetAlignmentChecker(options_.alignment_checker);
    if (options_.judge) engine->SetJudge(options_.judge);
    engine->RegisterDefaults();
    std::lock_guard<std::mutex> lock(state_->mu);
    if (state_->engines.size() >= kMaxCachedEngines) state_->engines.clear();
    return state_->engines.emplace(key, std::move(engine)).first->second;
}

json Handlers::MakeError(const std::string& type, const std::string& code,
                         const std::string& message) {
    return json{{"error", {{"type", type}, {"code", code}, {"message", message}}}};
}

Result Handlers::Check(const std::string& raw_body) const {
    json body;
    try {
        body = ParseObject(raw_body);
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_json", "invalid JSON object")};
    }
    try {
        // A `context` that is not an object (a gateway that encodes it twice sends a string) is refused: checking it as
        // an empty one answered "pass" with no sign that nothing was checked.
        if (body.contains("context") && !body["context"].is_null() && !body["context"].is_object())
            return {400, MakeError("invalid_request_error", "invalid_context",
                                   "`context` must be a JSON object, not " + std::string(body["context"].type_name()))};
        json ctx_json = body.contains("context") && body["context"].is_object()
                            ? body["context"]
                            : json::object();
        if (body.contains("checkpoint")) ctx_json["checkpoint"] = body["checkpoint"];
        if (body.contains("stage")) ctx_json["stage"] = body["stage"];

        // conversation_id: top-level wins, else inside context.
        std::string conversation_id = body.value("conversation_id", std::string());
        if (conversation_id.empty()) {
            conversation_id = ctx_json.value("conversation_id", std::string());
        }
        if (conversation_id.size() > kMaxConversationIdBytes)
            return {400, MakeError("invalid_request_error", "invalid_conversation_id",
                                   "conversation_id is longer than 256 bytes")};
        // A reset clears the conversation's suspicion, which loosens the checks: like an approval, only from a caller
        // with the server's token (the agent the server screens may reach it too, and must not clear its own record).
        const bool reset_conversation = body.value("reset_conversation", false);
        if (reset_conversation) {
            if (!options_.callers_authenticated) {
                return {403, MakeError("permission_error", "reset_requires_token",
                                       "`reset_conversation` is accepted only when the server requires a bearer token "
                                       "(start it with --token-file or CURBLANE_TOKEN)")};
            }
        }
        const bool want_trace = body.value("trace", false);

        const bool has_override = body.contains("policy") && !body["policy"].is_null();
        if (has_override && !options_.allow_request_policy) {
            return {403, MakeError("permission_error", "policy_override_disabled",
                                   "this server does not accept a per-request `policy` "
                                   "(start it with --allow-request-policy to accept one)")};
        }
        // A per-request override with keys the engine would ignore: say so (or refuse, when strict).
        std::vector<std::string> policy_warnings;
        if (has_override && body["policy"].is_object()) policy_warnings = Policy::Lint(body["policy"]);
        if (!policy_warnings.empty() && options_.strict_policy) {
            std::string msg = "the request `policy` has problems:";
            for (const auto& w : policy_warnings) msg += "\n  " + w;
            return {400, MakeError("invalid_request_error", "invalid_policy", msg)};
        }
        const Policy base = BasePolicy();
        if (has_override && body["policy"].is_object()) {
            // The rail selection is never advisory: an override that breaks it is refused.
            const auto sel = Policy::SelectionErrors(body["policy"], {}, &base);
            if (!sel.empty()) {
                std::string msg = "the request `policy` has a bad rail selection:";
                for (const auto& w : sel) msg += "\n  " + w;
                return {400, MakeError("invalid_request_error", "invalid_policy", msg)};
            }
        }
        const Policy pol = has_override ? Policy::ForAgent(body["policy"], base) : base;
        const std::shared_ptr<const GuardrailEngine> engine = EngineFor(pol);

        CheckContext ctx = CheckContext::FromJson(ctx_json);
        if (reset_conversation) signals_->Reset(conversation_id);

        // Inbound turn accounting. The segment's size is RESERVED up front in one
        // atomic step (so concurrent segments of a turn cannot all read the same
        // starting count and jointly overspend `context-budget`) and corrected to
        // the size actually admitted once the verdict is known.
        long long reserved = 0;
        const bool track_inbound = !conversation_id.empty() && ctx.checkpoint == Checkpoint::kInbound;
        if (track_inbound) {
            reserved = static_cast<long long>(ctx.segment_text.size());
            const long long before = signals_->AddTurnChars(conversation_id, reserved);
            // The larger of the caller's count and the server's: a caller cannot lower what the server holds for the
            // conversation (a count of 1 reopened a spent budget).
            ctx.turn_chars_so_far = static_cast<int>(std::min<long long>(std::max<long long>(ctx.turn_chars_so_far, before), INT_MAX));
        }

        const bool track_evidence = !conversation_id.empty() && pol.CheckIsOn("grounding");
        if (!conversation_id.empty() && ctx.checkpoint == Checkpoint::kOutbound) {
            // Outbound ends the turn: fold in the tally, reset per-turn state
            // (suspicion is sticky -- see ConversationSignals).
            ConversationSignals::Turn t = signals_->ConsumeTurn(conversation_id);
            if (track_evidence && ctx.evidence.empty()) ctx.evidence = std::move(t.evidence);
            ctx.turn_had_untrusted = ctx.turn_had_untrusted || t.had_untrusted;
            ctx.turn_had_suspicious = ctx.turn_had_suspicious || t.had_suspicious;
        } else if (!conversation_id.empty() && ctx.checkpoint == Checkpoint::kToolCall) {
            // A requested call is judged against whether this conversation has
            // suspicious untrusted content in scope -- read, don't reset.
            const ConversationSignals::Turn t = signals_->Peek(conversation_id);
            ctx.turn_had_untrusted = ctx.turn_had_untrusted || t.had_untrusted;
            ctx.turn_had_suspicious = ctx.turn_had_suspicious || t.had_suspicious;
        }

        // The conversation's history for the `alignment` check, kept only where a policy turns that check on (it is
        // the one consumer, and it costs memory per conversation). A caller that sends its own `history` keeps it.
        // `decisions` needs the tool calls and the person's answers too (not the user's messages).
        const bool track_goals = !conversation_id.empty() && pol.CheckIsOn("alignment");
        const bool track_history = track_goals || (!conversation_id.empty() && pol.CheckIsOn("decisions"));
        if (track_history && !ctx.history) ctx.history = signals_->History(conversation_id);

        // Optional: which checks ran, in order, with their action and time (no request text).
        std::vector<CheckStep> trace;
        const Verdict v = engine->Check(ctx, want_trace ? &trace : nullptr);
        if (options_.audit) {
            json record = {{"kind", "evaluation"}, {"ts", Iso8601Now()}, {"context", ctx.ToAuditJson()}, {"verdict", v.ToAuditJson()}};
            // What a model wrote about the content (a judge's reason, a reviewer's account) can quote it, and the record
            // carries none of the content: for a verdict that a model took part in, only the action and the check ids stay.
            for (const char* model_check : {"topic-control", "grounding", "command-review", "semantic", "alignment"}) {
                if (v.check_id.find(model_check) != std::string::npos ||
                    std::find(v.escalated_by.begin(), v.escalated_by.end(), model_check) != v.escalated_by.end()) {
                    record["verdict"].erase("reason");
                    record["verdict"].erase("annotations");
                    break;
                }
            }
            if (!conversation_id.empty()) record["conversation_id"] = conversation_id;
            try { options_.audit(record); } catch (...) {}   // a failing log never changes a verdict
        }

        // Inbound: record what this segment contributed to the turn.
        if (track_inbound) {
            const bool untrusted = ctx.trust != "trusted";
            // `turn_had_suspicious` means "injection-shaped untrusted content was
            // in scope" -- what `tool-gate` / `refusal-review` key on. A `pii` /
            // `exfil` / flood finding is a different axis and must NOT arm it
            // (that would gate every consequential call on any turn that merely
            // read an email address). The engine says so per verdict:
            // `arms_suspicion` comes from the contributing checks' `armsSuspicion`
            // policy key. An empty `check_id` is legacy -> arm, conservatively.
            const bool non_pass = v.action == Action::kFlag ||
                                  v.action == Action::kBlock ||
                                  v.action == Action::kEscalate;
            const bool suspicious = non_pass && (v.arms_suspicion || v.check_id.empty());
            signals_->NoteInbound(conversation_id, untrusted, suspicious);
            const long long admitted =
                (v.action == Action::kModify || v.action == Action::kBlock)
                    ? static_cast<long long>(v.replacement.size())
                    : reserved;
            signals_->AdjustTurnChars(conversation_id, admitted - reserved);
        }

        if (track_history) {
            if (ctx.checkpoint == Checkpoint::kInbound && ctx.source == "user" && ctx.trust == "trusted") {
                if (v.action != Action::kBlock && track_goals)
                    signals_->RecordGoal(conversation_id, v.TextOr(ctx.segment_text));
            } else if (ctx.checkpoint == Checkpoint::kInbound) {   // (evidence is recorded below)
                TrajectoryStep s;
                s.kind = TrajectoryStep::Kind::kToolResult;
                s.source = ctx.source.empty() ? "unknown" : ctx.source;
                s.verdict = ToString(v.action);
                if ((v.action == Action::kFlag || v.action == Action::kEscalate) && v.arms_suspicion)
                    s.tainted = ValueFingerprints(ctx.segment_text);
                signals_->RecordStep(conversation_id, std::move(s));
            } else if (ctx.checkpoint == Checkpoint::kToolCall) {
                TrajectoryStep s;
                s.kind = TrajectoryStep::Kind::kToolCall;
                s.tool_name = ctx.tool_name;
                s.args = ctx.args;
                s.verdict = ToString(v.action);
                s.escalated_by = v.escalated_by;
                s.suspicious = ctx.turn_had_suspicious;
                s.reasoning = ctx.reasoning;
                signals_->RecordStep(conversation_id, std::move(s));
            }
        }
        // a tool_call verdict can make the conversation suspicious too (the `decisions` streak)
        if (!conversation_id.empty() && ctx.checkpoint == Checkpoint::kToolCall && v.arms_suspicion)
            signals_->NoteInbound(conversation_id, false, true);

        if (track_evidence && ctx.checkpoint == Checkpoint::kInbound && ctx.trust != "trusted" && v.action != Action::kBlock)
            signals_->RecordEvidence(conversation_id, v.TextOr(ctx.segment_text));   // what the model will read of it

        json out = {{"verdict", v.ToJson()}};
        if (!policy_warnings.empty()) out["policy_warnings"] = policy_warnings;
        if (want_trace) {
            out["trace"] = json::array();
            for (const auto& step : trace) out["trace"].push_back(step.ToJson());
        }
        return {200, WithSchema(std::move(out))};
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_request", "invalid request")};
    }
}

Result Handlers::Decision(const std::string& raw_body) const {
    json body;
    try {
        body = ParseObject(raw_body);
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_json", "invalid JSON object")};
    }
    const auto invalid = [](const std::string& why) {
        return Result{400, MakeError("invalid_request_error", "invalid_decision", why)};
    };
    // A field of the wrong type is a bad request (400), as at /v1/guardrails/check, not an exception out of the handler.
    const auto text = [&body](const json& o, const char* key, bool* ok) {
        if (!o.contains(key) || o[key].is_null()) return std::string();
        if (!o[key].is_string()) { *ok = false; return std::string(); }
        return o[key].get<std::string>();
    };
    bool ok = true;
    const std::string id = text(body, "conversation_id", &ok);
    const std::string tool = text(body, "tool_name", &ok);
    if (body.contains("option") && !body["option"].is_null() && !body["option"].is_object()) ok = false;
    if (body.contains("standing") && !body["standing"].is_null() && !body["standing"].is_boolean()) ok = false;
    if (!ok) return invalid("conversation_id, tool_name and decision are strings, option is an object, standing a boolean");
    // The decision is one value. The top level and the option each may carry it, and when both do they must agree: the
    // option's own `decision` is what the engine applies, so the token check below has to be made on that same value
    // (a "denied" that carries an option saying "approved" was recorded as an approval without the token).
    json option = body.contains("option") && body["option"].is_object() ? body["option"] : json::object();
    const std::string top = text(body, "decision", &ok);
    const std::string inner = text(option, "decision", &ok);
    if (!ok) return invalid("decision must be a string");
    if (!top.empty() && !inner.empty() && top != inner)
        return invalid("decision and option.decision disagree; send one of them");
    const std::string decision = !top.empty() ? top : inner;
    if (id.size() > kMaxConversationIdBytes) return invalid("conversation_id is longer than 256 bytes");
    if (id.empty() || tool.empty() || (decision != "approved" && decision != "denied"))
        return invalid("needs conversation_id, tool_name and decision (\"approved\" or \"denied\")");
    if (decision == "approved" && !options_.callers_authenticated)
        return {403, MakeError("permission_error", "approval_needs_token",
                               "an approval is accepted only when the server requires a bearer token "
                               "(--token-file): otherwise the agent it screens could approve its own calls")};
    const json args = body.contains("args") && !body["args"].is_null() ? body["args"] : json::object();
    option["decision"] = decision;   // the effective one, whichever field carried it
    // the answer the person chose from the verdict's `approval_options`; `standing: true` alone means "exact"
    if (!option.contains("scope") && body.contains("standing") && body["standing"].is_boolean() && body["standing"].get<bool>())
        option["scope"] = "exact";
    try {
        signals_->Decide(id, tool, args, decision == "approved", option);
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_decision", "invalid decision")};
    }
    return {200, WithSchema(json{{"recorded", true}})};
}

Result Handlers::Wrap(const std::string& raw_body) const {
    json body;
    try {
        body = ParseObject(raw_body);
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_json", "invalid JSON object")};
    }
    try {
        const std::string text = body.value("text", std::string());
        const std::string source = body.value("source", std::string());
        bool is_trusted = (body.value("trust", std::string()) == "trusted");
        // A.5: `untrustedContentHint` / `untrusted_output` overrides a "trusted"
        // claim (upgrade only) — a tool that declares its own output untrusted
        // gets wrapped regardless of what the caller passed.
        if (is_trusted && body.contains("tool_annotations") &&
            body["tool_annotations"].is_object()) {
            const auto& a = body["tool_annotations"];
            const auto flag = [&a](const char* k) {
                return a.contains(k) && a[k].is_boolean() && a[k].get<bool>();
            };
            if (flag("untrustedContentHint") || flag("untrusted_output")) is_trusted = false;
        }
        const std::string wrapped =
            is_trusted ? text : GuardrailEngine::WrapUntrusted(text, source);
        return {200, WithSchema(json{
            {"text", wrapped},
            {"wrapped", !is_trusted && wrapped != text},   // false when nothing was added (trusted, or already wrapped)
            {"system_note", GuardrailEngine::UntrustedContentSystemNote()},
        })};
    } catch (const std::exception&) {
        return {400, MakeError("invalid_request_error", "invalid_request", "invalid request")};
    }
}

Result Handlers::Health() const {
    json checks = json::array();
    const Policy p = BasePolicy();
    for (auto it = p.checks.begin(); it != p.checks.end(); ++it) {
        if (it.value().is_object() && it.value().value("on", false)) checks.push_back(it.key());
    }
    return {200, WithSchema(json{
        {"status", "ok"},
        {"engine", CURBLANE_VERSION},
        {"checks", checks},
        {"semantic_classifier", static_cast<bool>(semantic_classifier_)},
        {"alignment_judge", static_cast<bool>(options_.alignment_checker)},
        {"judge", static_cast<bool>(options_.judge)},
        // which model-backed roles this server has been given, by the name of the flag family: whether it is reachable is
        // not probed here (a failed call is a failed check, and the policy says what that means)
        {"models", json{{"semantic", json{{"configured", static_cast<bool>(semantic_classifier_)}}},
                        {"alignment", json{{"configured", static_cast<bool>(options_.alignment_checker)}}},
                        {"judge", json{{"configured", static_cast<bool>(options_.judge)}}},
                        {"entity", json{{"configured", !options_.entity_recognisers.empty()}}}}},
        {"entity_recognisers", options_.entity_recognisers.size()},
        {"tracked_conversations", signals_->size()},
    })};
}

}  // namespace curblane::server
