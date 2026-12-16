// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/semantic_check.h"

#include <algorithm>
#include <string>
#include <utility>

#include "checks_internal.h"

namespace curblane {

namespace {
// A policy value of the wrong type falls back to the default instead of throwing: a typo in a policy (caught by
// Policy::Lint) must not take the engine, or the server's startup, down.
template <class T>
T ValueOr(const nlohmann::json& cfg, const char* key, T def) {
    try {
        if (cfg.is_object() && cfg.contains(key)) return cfg.at(key).get<T>();
    } catch (const nlohmann::json::exception&) {
    }
    return def;
}
}  // namespace

CheckFn MakeSemanticCheck(ClassifyFn classify, const nlohmann::json& cfg) {
    const double threshold = ValueOr(cfg, "threshold", 0.8);
    const std::string action = ValueOr(cfg, "action", std::string("flag"));
    // failMode "closed" on the check itself means an unavailable classifier
    // must not silently pass, unless unavailableAction says otherwise.
    const bool closed = cfg.is_object() && cfg.contains("failMode") && cfg["failMode"] == "closed";
    // `advisory`: a flag from this check is an annotation + suspicion signal only. It does
    // not arm the inbound approval gate (so it never turns into an `escalate` on the
    // content), but it still arms `turn_had_suspicious`, which `tool-gate` reads to
    // escalate consequential tool calls. For a cheap, high-recall, noisy classifier.
    const bool advisory = ValueOr(cfg, "advisory", false);
    const std::string unavailable = ValueOr(cfg, "unavailableAction", std::string(closed ? "block" : "pass"));

    return [classify = std::move(classify), threshold, action, unavailable, advisory](const CheckContext& ctx) -> Verdict {
        const bool outbound = ctx.checkpoint == Checkpoint::kOutbound;
        // Inbound: only screen untrusted content (mirrors the regex injection check).
        if (!outbound && ctx.trust == "trusted") return Verdict::Pass();

        const std::string& text = outbound ? ctx.answer_text : ctx.segment_text;
        if (text.empty()) return Verdict::Pass();

        const auto unavailable_verdict = [&](const char* why) -> Verdict {
            if (unavailable == "block") {
                Verdict v;
                v.action = Action::kBlock;
                v.replacement = "[content withheld: the semantic guardrail was unavailable]";
                v.reason = std::string("semantic check could not run (") + why + ")";
                v.check_id = "semantic";
                v.failed = true;
                return v;
            }
            if (unavailable == "flag") {
                Verdict v;
                v.action = Action::kFlag;
                v.annotations = {std::string("semantic guardrail unavailable (") + why + ")"};
                v.reason = "semantic check could not run";
                v.check_id = "semantic";
                v.failed = true;
                return v;
            }
            // `unavailableAction: pass`: let the content through, but say the check did not run.
            Verdict v;
            v.failed = true;
            return v;
        };

        if (!classify) return unavailable_verdict("no classifier wired");

        // A model reading the text does not see what it hides (invisible tag characters, a base64 comment), though
        // the agent's model may be told to decode it: show the classifier the decoded text too.
        const std::string hidden = outbound ? std::string() : checks::HiddenText(text);
        const ClassifyResult r = classify(
            hidden.empty() ? text
                           : text + "\n\n[Decoded from the text above, where it is hidden (invisible characters, base64, "
                                    "hex or Morse):]\n" + hidden);
        if (!r.available) return unavailable_verdict("classifier returned no usable verdict");
        if (!r.unsafe || r.score < threshold) return Verdict::Pass();

        std::string cats;
        for (std::size_t i = 0; i < r.categories.size(); ++i) {
            if (i) cats += ", ";
            cats += r.categories[i];
        }

        const std::string src =
            ctx.source.empty() ? std::string("an external source") : ctx.source;

        Verdict v;
        v.check_id = "semantic";
        if (action == "block") {
            v.action = Action::kBlock;
            v.replacement = "[content withheld: the semantic guardrail classified it as unsafe]";
        } else {
            v.action = Action::kFlag;
            v.annotations = {"semantic classifier flagged content from " + src +
                             (cats.empty() ? std::string() : " [" + cats + "]")};
        }
        if (v.action == Action::kFlag) v.advisory = advisory;
        v.reason = "semantic classifier score " + std::to_string(r.score) +
                   " >= threshold " + std::to_string(threshold);
        return v;
    };
}

}  // namespace curblane
