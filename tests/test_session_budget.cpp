// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The turn budget a Session keeps, and what the alignment judge may resolve. Found by a review of the engine core.

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <utility>

#include "curblane/guardrail_engine.h"
#include "curblane/session.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {
GuardrailEngine Engine(const json& policy_doc = json::object()) {
    GuardrailEngine e(Policy::FromJson(policy_doc));
    e.RegisterDefaults();
    return e;
}
}  // namespace

TEST(SessionBudget, TheAlignmentJudgeDoesNotClearACallThatWasNotChecked) {
    CURBLANE_REQUIRE(ALIGNMENT);
    GuardrailEngine e(Policy::FromJson({{"checks", {{"alignment", {{"on", true}, {"mode", "resolve"}}}}}}));
    e.RegisterDefaults();
    e.Register("exfil", [](const CheckContext&) -> Verdict { throw std::runtime_error("scanner broke"); });
    e.SetAlignmentChecker([](const AlignmentRequest&) { return AlignmentResult{}; });   // "aligned", sure of it
    CheckContext c = CheckContext::ForToolCall("web-search", {{"query", "ssn 078-05-1120"}});
    Trajectory h;
    h.AddGoal("look up my records");
    c.WithHistory(std::move(h));
    const Verdict v = e.Check(c);
    EXPECT_NE(v.action, Action::kPass) << "failed=" << v.failed << " reason: " << v.reason;
}

TEST(SessionBudget, TheSessionCountsWhatWasAdmitted) {
    CURBLANE_REQUIRE(CONTENT_LIMITS);
    const GuardrailEngine e = Engine();   // output-size 24000, context-budget 96000
    Session s(e);
    std::string page;
    for (int i = 0; i < 12000; ++i) page += "row " + std::to_string(i) + "\n";   // about 110 KB, cut to 24000
    const Verdict first = s.Inbound(std::move(page), "tool:web-fetch");
    ASSERT_EQ(first.action, Action::kModify);
    EXPECT_LE(static_cast<std::size_t>(s.turn_chars()), first.replacement.size());
    const Verdict second = s.Inbound("the invoice total is 42 EUR", "tool:read-file");
    EXPECT_EQ(second.action, Action::kPass) << second.replacement;
}

