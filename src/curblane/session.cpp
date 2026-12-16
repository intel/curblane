// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/session.h"

#include <climits>

namespace curblane {

Session::Session(const GuardrailEngine& engine, std::string model) : engine_(&engine), model_(std::move(model)) {}

Verdict Session::Check(const CheckContext& ctx) {
    CheckContext copy = ctx;
    return Check(std::move(copy));
}

Verdict Session::Check(CheckContext&& ctx) {
    if (ctx.model.empty()) ctx.model = model_;
    if (ctx.region.empty()) ctx.region = region_;
    if (ctx.locale.empty()) ctx.locale = locale_;
    if (ctx.substitutions.empty() && !ctx.substitution_map && !substitutions_.empty()) ctx.substitution_map = map_;
    ctx.turn_had_untrusted = ctx.turn_had_untrusted || had_untrusted_;
    ctx.turn_had_suspicious = ctx.turn_had_suspicious || had_suspicious_;
    if (ctx.turn_chars_so_far == 0) ctx.turn_chars_so_far = turn_chars_;
    if (!ctx.history) ctx.history = history_;
    if (ctx.checkpoint == Checkpoint::kOutbound && ctx.evidence.empty()) ctx.evidence = evidence_;

    Verdict v = engine_->Check(ctx);
    Record(ctx, v);

    if (ctx.checkpoint == Checkpoint::kInbound && v.action != Action::kBlock) {
        if (ctx.trust != "trusted") {
            had_untrusted_ = true;
            // what the model will read of it: the redacted / substituted text when the verdict carries one
            constexpr std::size_t kMaxEvidenceChars = 64 * 1024;
            const std::string& seen = v.TextOr(ctx.segment_text);
            if (!seen.empty() && evidence_chars_ + seen.size() <= kMaxEvidenceChars) {
                evidence_.push_back(seen);
                evidence_chars_ += seen.size();
            }
        }
        // what was admitted, as the model reads it: a page cut to the size cap counts at the cut size, not at the size it
        // arrived with, or one large page would spend the whole turn's budget (guardrail_engine.h: "already admitted")
        const std::size_t admitted = v.TextOr(ctx.segment_text).size();
        const std::size_t room = static_cast<std::size_t>(INT_MAX - turn_chars_);
        turn_chars_ += static_cast<int>(admitted < room ? admitted : room);
    }
    if (v.arms_suspicion) had_suspicious_ = true;
    // A verdict lists the stand-ins it used, new and reused. Keep the ones this session has not seen.
    for (const entity::Substitution& s : v.substitutions)
        if (map_->Add(s)) substitutions_.push_back(s);
    return v;
}

Verdict Session::Inbound(std::string text, std::string source, std::string trust) {
    return Check(CheckContext::ForInbound(std::move(text), std::move(source), std::move(trust)));
}

Verdict Session::ToolCall(std::string tool_name, nlohmann::json args) {
    return Check(CheckContext::ForToolCall(std::move(tool_name), std::move(args)));
}

Verdict Session::Outbound(std::string answer) { return Check(CheckContext::ForOutbound(std::move(answer))); }

void Session::SetSubstitutions(std::vector<entity::Substitution> list) {
    map_ = std::make_shared<entity::SubstitutionMap>();
    substitutions_.clear();
    for (entity::Substitution& s : list)
        if (map_->Add(s)) substitutions_.push_back(std::move(s));
}

void Session::Record(const CheckContext& ctx, const Verdict& v) {
    Trajectory next = *history_;
    if (ctx.checkpoint == Checkpoint::kInbound) {
        if (ctx.source == "user" && ctx.trust == "trusted") {
            if (v.action != Action::kBlock) next.AddGoal(v.TextOr(ctx.segment_text));   // as the model sees it
        } else {
            TrajectoryStep s;
            s.kind = TrajectoryStep::Kind::kToolResult;
            s.source = ctx.source.empty() ? "unknown" : ctx.source;
            s.verdict = ToString(v.action);
            // content a detector flagged and let through unchanged: the values in it are what an injection wants used
            if ((v.action == Action::kFlag || v.action == Action::kEscalate) && v.arms_suspicion)
                s.tainted = ValueFingerprints(ctx.segment_text);
            next.AddStep(std::move(s));
        }
    } else if (ctx.checkpoint == Checkpoint::kToolCall) {
        TrajectoryStep s;
        s.kind = TrajectoryStep::Kind::kToolCall;
        s.tool_name = ctx.tool_name;
        s.args = ctx.args;
        s.verdict = ToString(v.action);
        s.escalated_by = v.escalated_by;
        s.suspicious = ctx.turn_had_suspicious;
        s.reasoning = ctx.reasoning;
        next.AddStep(std::move(s));
    } else {
        return;   // the answer is not a step the judge needs
    }
    history_ = std::make_shared<const Trajectory>(std::move(next));
}

void Session::SetHistory(Trajectory history) { history_ = std::make_shared<const Trajectory>(std::move(history)); }

void Session::Decide(const std::string& tool_name, const nlohmann::json& args, bool approved, bool standing) {
    Trajectory next = *history_;
    next.Decide(tool_name, args, approved, standing, had_suspicious_);
    history_ = std::make_shared<const Trajectory>(std::move(next));
}

void Session::Decide(const std::string& tool_name, const nlohmann::json& args, bool approved,
                     const nlohmann::json& option) {
    Trajectory next = *history_;
    ApplyDecision(next, tool_name, args, approved, option, had_suspicious_);
    history_ = std::make_shared<const Trajectory>(std::move(next));
}

void Session::Answer(const std::string& tool_name, const nlohmann::json& args, const nlohmann::json& option) {
    // `decision` comes from the host's UI: a value that is not the string "approved" is not an approval, and not an error
    const bool approved = option.is_object() && option.contains("decision") && option["decision"].is_string() &&
                          option["decision"].get<std::string>() == "approved";
    Decide(tool_name, args, approved, option);
}

void Session::NewTurn() {
    evidence_.clear();
    evidence_chars_ = 0;
    turn_chars_ = 0;
    had_untrusted_ = false;
    // had_suspicious_ stays: a page that carried an injection is still in the history the model reads (the server
    // keeps the flag for the same reason). ResetSuspicion() clears it when the host starts a new conversation.
}

void Session::ResetSuspicion() { had_suspicious_ = false; }

}  // namespace curblane
