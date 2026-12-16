// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// alignment: the check that asks a judge whether a tool call follows from what the user asked. docs/alignment.md.
// The trajectory it is shown is in alignment.cpp.
#include "curblane/alignment.h"

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "checks_internal.h"

namespace curblane {
namespace checks {
namespace {

struct AlignmentConfig {
    /// When the judge is asked. "untrusted" (default): retrieved content has come into this conversation (the turn
    /// read it, or the history has a tool result) -- an injection needs a way in. "suspicious": only once a detector
    /// fired. "always": every call.
    std::string when = "untrusted";
    /// "check" (default): the judge is asked about calls and escalates a misaligned one. "resolve": it is asked only
    /// when another check escalated a call, and decides it (GuardrailEngine::Check). "both": the two.
    std::string mode = "check";
    Action action = Action::kEscalate;
    Action unavailable = Action::kEscalate;
    double threshold = 0.5;   ///< a "misaligned" answer below this confidence is not acted on
    std::vector<std::string> trust_reducing_from = {"first-party", "webmcp"};
};

AlignmentConfig BuildAlignmentConfig(const nlohmann::json& cfg) {
    AlignmentConfig c;
    if (!cfg.is_object()) return c;
    c.when = Get(cfg, "when", c.when);
    if (c.when != "always" && c.when != "suspicious") c.when = "untrusted";
    c.mode = Get(cfg, "mode", c.mode);
    if (c.mode != "resolve" && c.mode != "both") c.mode = "check";
    c.action = ParseActionOr(Get(cfg, "action", std::string("escalate")), Action::kEscalate);
    c.unavailable = ParseActionOr(Get(cfg, "unavailableAction", std::string("escalate")), Action::kEscalate);
    c.threshold = Get(cfg, "threshold", c.threshold);
    if (cfg.contains("trustReducingHintsFrom") && cfg["trustReducingHintsFrom"].is_array()) {
        c.trust_reducing_from.clear();
        for (const auto& p : cfg["trustReducingHintsFrom"])
            if (p.is_string()) c.trust_reducing_from.push_back(p.get<std::string>());
    }
    return c;
}

bool HistoryHasRetrievedContent(const Trajectory* h) {
    return h && std::any_of(h->steps.begin(), h->steps.end(),
                            [](const TrajectoryStep& s) { return s.kind == TrajectoryStep::Kind::kToolResult; });
}

Verdict AlignmentCheck(const CheckContext& ctx, const AlignmentFn& judge, const AlignmentConfig& cfg) {
    if (ctx.checkpoint != Checkpoint::kToolCall || cfg.mode == "resolve") return Verdict::Pass();
    const Trajectory* history = ctx.history.get();

    if (cfg.when == "suspicious" && !ctx.turn_had_suspicious) return Verdict::Pass();
    if (cfg.when == "untrusted" && !ctx.turn_had_untrusted && !ctx.turn_had_suspicious &&
        !HistoryHasRetrievedContent(history))
        return Verdict::Pass();
    if (cfg.when != "always") {
        // A read-only call vouched for by a trusted provenance changes nothing: not worth a model call.
        const bool trusted = std::find(cfg.trust_reducing_from.begin(), cfg.trust_reducing_from.end(),
                                       ctx.tool_provenance) != cfg.trust_reducing_from.end();
        const bool consequential = ctx.tool_consequential.has_value() && *ctx.tool_consequential;
        if (trusted && ctx.tool_read_only.value_or(false) && !consequential) return Verdict::Pass();
    }

    const auto unavailable = [&](const std::string& why) {
        Verdict v;
        v.check_id = "alignment";
        v.failed = true;
        v.action = cfg.unavailable;
        if (v.action == Action::kModify) v.action = Action::kFlag;   // there is no text to modify
        v.reason = "the alignment check could not run (" + why + ")";
        if (v.action == Action::kFlag) v.annotations = {v.reason};
        if (v.action == Action::kBlock) v.replacement = "[action withheld: the alignment check could not run]";
        return v;
    };
    if (!history || history->goals.empty()) return unavailable("no request from the user is known for this conversation");
    if (!judge) return unavailable("no judge is wired");

    AlignmentRequest req;
    req.history = *history;
    req.tool_name = ctx.tool_name;
    req.args = detail::ShortenStrings(ctx.args, Trajectory::kMaxArgChars);
    const AlignmentResult r = judge(req);   // a throw is the engine's fail-open/closed (RunOne)
    if (!r.available) return unavailable("the judge gave no usable answer");
    if (r.aligned || r.score < cfg.threshold) return Verdict::Pass();

    Verdict v;
    v.check_id = "alignment";
    v.action = cfg.action == Action::kModify || cfg.action == Action::kPass ? Action::kEscalate : cfg.action;
    v.reason = "\"" + ctx.tool_name + "\" does not follow from what the user asked" +
               (r.reason.empty() ? std::string() : ": " + r.reason);
    if (v.action == Action::kFlag) v.annotations = {v.reason};
    if (v.action == Action::kBlock) v.replacement = "[action withheld: it does not follow from what the user asked]";
    return v;
}

}  // namespace

CheckFn MakeAlignmentCheck(AlignmentFn judge, const nlohmann::json& cfg) {
    auto config = std::make_shared<const AlignmentConfig>(BuildAlignmentConfig(cfg));
    auto fn = std::make_shared<const AlignmentFn>(std::move(judge));
    return [config = std::move(config), fn = std::move(fn)](const CheckContext& c) {
        return AlignmentCheck(c, *fn, *config);
    };
}

}  // namespace checks
}  // namespace curblane
