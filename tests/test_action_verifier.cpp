// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// GuardrailEngine::SetActionVerifier (roadmap #13).

#include <gtest/gtest.h>

#include "test_features.h"

#include <stdexcept>
#include <vector>

#include "curblane/audit_sink.h"
#include "curblane/guardrail_engine.h"

using namespace curblane;

namespace {

CheckContext ToolCall(const std::string& name = "bash") {
    CheckContext c;
    c.checkpoint = Checkpoint::kToolCall;
    c.tool_name = name;
    c.args = nlohmann::json{{"command", "rm -rf build"}};
    return c;
}

// An engine whose one check returns `action` for every call.
GuardrailEngine EngineReturning(Action action) {
    GuardrailEngine e(Policy::Default());
    e.Register("stub", [action](const CheckContext&) {
        Verdict v;
        v.action = action;
        v.reason = "stub finding";
        v.annotations = {"stub annotation"};
        return v;
    });
    return e;
}

struct RecordingSink : AuditSink {
    std::vector<Verdict> seen;
    void OnVerdict(Checkpoint, const CheckContext&, const Verdict& v) override { seen.push_back(v); }
};

}  // namespace

TEST(ActionVerifier, AbsentLeavesVerdictsUnchanged) {
    EXPECT_EQ(EngineReturning(Action::kEscalate).Check(ToolCall()).action, Action::kEscalate);
}

TEST(ActionVerifier, AllowResolvesAnEscalation) {
    auto e = EngineReturning(Action::kEscalate);
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::Allow("user approved"); });
    const Verdict v = e.Check(ToolCall());
    EXPECT_EQ(v.action, Action::kPass);
    EXPECT_FALSE(v.route_local);
    EXPECT_EQ(v.check_id, "action-verifier");
    EXPECT_NE(v.reason.find("user approved"), std::string::npos);
    ASSERT_EQ(v.annotations.size(), 1u);  // the findings are kept for the record
}

TEST(ActionVerifier, DenyBlocks) {
    auto e = EngineReturning(Action::kEscalate);
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::Deny("not now"); });
    const Verdict v = e.Check(ToolCall());
    EXPECT_EQ(v.action, Action::kBlock);
    EXPECT_FALSE(v.replacement.empty());
    EXPECT_NE(v.reason.find("not now"), std::string::npos);
}

TEST(ActionVerifier, RouteLocalPassesWithTheFlagSet) {
    auto e = EngineReturning(Action::kEscalate);
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::RouteLocal(); });
    const Verdict v = e.Check(ToolCall());
    EXPECT_EQ(v.action, Action::kPass);
    EXPECT_TRUE(v.route_local);
    EXPECT_TRUE(v.ToJson().value("route_local", false));
}

TEST(ActionVerifier, ReceivesTheActionAndTheFindings) {
    auto e = EngineReturning(Action::kEscalate);
    ActionRequest got;
    e.SetActionVerifier([&got](const ActionRequest& r) {
        got = r;
        return ActionDecision::Allow();
    });
    CheckContext c = ToolCall("shell");
    c.tool_provenance = "third-party";
    c.turn_had_suspicious = true;
    e.Check(c);
    EXPECT_EQ(got.context.tool_name, "shell");
    EXPECT_EQ(got.context.args["command"], "rm -rf build");
    EXPECT_EQ(got.context.tool_provenance, "third-party");
    EXPECT_TRUE(got.context.turn_had_suspicious);
    EXPECT_EQ(got.findings.action, Action::kEscalate);
    EXPECT_EQ(got.findings.reason, "stub finding");
    EXPECT_EQ(got.findings.check_id, "stub");
}

TEST(ActionVerifier, ABlockIsNeverPutToTheVerifier) {
    auto e = EngineReturning(Action::kBlock);
    bool called = false;
    e.SetActionVerifier([&called](const ActionRequest&) {
        called = true;
        return ActionDecision::Allow();
    });
    EXPECT_EQ(e.Check(ToolCall()).action, Action::kBlock);
    EXPECT_FALSE(called);
}

TEST(ActionVerifier, OnlyEscalationsByDefault_FlagsToo_WhenAsked) {
    int calls = 0;
    const auto count = [&calls](const ActionRequest&) {
        ++calls;
        return ActionDecision::Allow();
    };
    auto flagged = EngineReturning(Action::kFlag);
    flagged.SetActionVerifier(count);
    EXPECT_EQ(flagged.Check(ToolCall()).action, Action::kFlag);
    EXPECT_EQ(calls, 0);

    flagged.SetActionVerifier(count, VerifyWhen::kFlagOrEscalate);
    EXPECT_EQ(flagged.Check(ToolCall()).action, Action::kPass);
    EXPECT_EQ(calls, 1);

    auto passing = EngineReturning(Action::kPass);
    passing.SetActionVerifier(count, VerifyWhen::kFlagOrEscalate);
    passing.Check(ToolCall());
    EXPECT_EQ(calls, 1);  // a pass is never put to the verifier
}

TEST(ActionVerifier, OnlyRunsOnTheToolCallRail) {
    auto e = EngineReturning(Action::kEscalate);
    bool called = false;
    e.SetActionVerifier([&called](const ActionRequest&) {
        called = true;
        return ActionDecision::Allow();
    });
    CheckContext in;
    in.checkpoint = Checkpoint::kInbound;
    in.segment_text = "hello";
    in.source = "web";
    in.trust = "untrusted";
    EXPECT_EQ(e.Check(in).action, Action::kEscalate);
    EXPECT_FALSE(called);
}

TEST(ActionVerifier, AThrowIsNotAnAllow) {
    auto e = EngineReturning(Action::kEscalate);
    e.SetActionVerifier([](const ActionRequest&) -> ActionDecision { throw std::runtime_error("dialog crashed"); });
    const Verdict v = e.Check(ToolCall());
    EXPECT_EQ(v.action, Action::kEscalate);
    ASSERT_EQ(v.annotations.size(), 2u);
    EXPECT_NE(v.annotations.back().find("dialog crashed"), std::string::npos);
}

TEST(ActionVerifier, AnEmptyFunctionRemovesIt) {
    auto e = EngineReturning(Action::kEscalate);
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::Allow(); });
    e.SetActionVerifier(nullptr);
    EXPECT_EQ(e.Check(ToolCall()).action, Action::kEscalate);
}

TEST(ActionVerifier, AuditSinkSeesTheDecisionEvenWhenItIsAnAllow) {
    auto e = EngineReturning(Action::kEscalate);
    RecordingSink sink;
    e.SetAuditSink(&sink);
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::Allow("ok"); });
    e.Check(ToolCall());
    ASSERT_EQ(sink.seen.size(), 1u);
    EXPECT_EQ(sink.seen[0].check_id, "action-verifier");
    EXPECT_EQ(sink.seen[0].action, Action::kPass);
}

// A `restore` that asks before giving a tool the real value: approving it must run the call with the real value the
// verifier was shown, not the stand-in.
TEST(ActionVerifier, AllowingARestoreRunsTheCallWithTheRealValues) {
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    e.SetActionVerifier([](const ActionRequest& r) {
        EXPECT_EQ(r.findings.restored_args.value("to", ""), "real.person@corp.example");
        return ActionDecision::Allow("the person approved");
    });
    CheckContext c = CheckContext::ForToolCall("send_mail", {{"to", "user.a1b2@example.org"}});
    c.substitutions = {{entity::Type::kEmail, "real.person@corp.example", "user.a1b2@example.org"}};
    const Verdict v = e.Check(c);
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.restored_args.value("to", ""), "real.person@corp.example");
    EXPECT_EQ(nlohmann::json::parse(v.replacement).value("to", ""), "real.person@corp.example");
}

// `restore` puts the real values back (a modify) and `exfil` asks about the call: the question carries the real values.
TEST(ActionVerifier, AnEscalationAfterARestoreKeepsTheRestoredArguments) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    CURBLANE_REQUIRE(PII);
    const Policy p = Policy::FromJson(nlohmann::json{{"checks", {{"restore", {{"default", "allow"}}}}}});
    GuardrailEngine e(p);
    e.RegisterDefaults();
    CheckContext c = CheckContext::ForToolCall("web-search", {{"q", "user.a1b2@example.org"},
                                                              {"note", "card 4111 1111 1111 1111"}});
    c.substitutions = {{entity::Type::kEmail, "real.person@corp.example", "user.a1b2@example.org"}};
    const Verdict v = e.Check(c);
    ASSERT_EQ(v.action, Action::kEscalate);
    EXPECT_NE(v.check_id.find("exfil"), std::string::npos);
    EXPECT_EQ(v.restored_args.value("q", ""), "real.person@corp.example");
}
