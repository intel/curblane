// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Inputs an attacker controls that are shaped to hurt the engine rather than to be believed: very long commands for the
// shell-command classifier, whose regex tables run on model-controlled text.
#include <gtest/gtest.h>

#include "test_features.h"

#include "curblane/guardrail_engine.h"

using namespace curblane;
using nlohmann::json;

namespace {

GuardrailEngine ShellEngine(const json& extra = json::object()) {
    json arg_rule = {{"tool", "bash"}, {"argField", "command"},
                     {"readOnly", json::array({"^\\s*(ls|cat|grep|git (status|diff|log))\\b"})},
                     {"mutating", json::array({"\\b(rm|mv|dd|chmod|chown)\\b", ">>?\\s*\\S"})},
                     {"egress", json::array({"\\b(curl|wget|scp|rsync|ssh)\\b"})}};
    arg_rule.update(extra);
    GuardrailEngine e(Policy::FromJson(json{{"checks", {{"destructive", {{"argRules", json::array({arg_rule})}}},
                                                        {"exfil", {{"argRules", json::array({arg_rule})}}}}}}));
    e.RegisterDefaults();
    return e;
}

Verdict RunBash(const GuardrailEngine& e, const std::string& command, bool suspicious) {
    CheckContext c = CheckContext::ForToolCall("bash", {{"command", command}});
    c.turn_had_suspicious = suspicious;
    return e.Check(c);
}

}  // namespace

TEST(LongCommands, AreNotRunThroughTheRegexTablesAndAreTreatedAsTheMostDangerousClass) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    const GuardrailEngine e = ShellEngine();
    // Shapes that overflowed libstdc++'s regex stack at ~40 KB in tables as ordinary as these (g++ 13, segfault).
    for (const std::string& command : {">" + std::string(250000, ' '), std::string(250000, ' ') + "ls",
                                       std::string(250000, 'a'), std::string(100000, ';')}) {
        const Verdict calm = RunBash(e, command, /*suspicious=*/false);   // not gated unless the turn is suspicious
        EXPECT_EQ(calm.action, Action::kPass);
        const Verdict hot = RunBash(e, command, /*suspicious=*/true);
        EXPECT_TRUE(hot.action == Action::kEscalate || hot.action == Action::kFlag)
            << "a command too long to classify is state-changing on a suspicious turn, not read-only";
        // treated as the most dangerous class: a possible egress (`exfil`, which runs first) and a state change
        EXPECT_TRUE(hot.check_id == "exfil" || hot.check_id == "destructive") << hot.check_id;
    }
}

TEST(LongCommands, AreScannedForCredentialsAsAnEgress) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    CURBLANE_REQUIRE(SECRETS);
    const GuardrailEngine e = ShellEngine();
    const std::string padding(20000, ' ');
    const Verdict v = RunBash(e, padding + "echo ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD" + padding, false);
    EXPECT_NE(v.action, Action::kPass) << "a credential inside an unclassifiable command must still be found";
    EXPECT_NE(v.check_id.find("exfil"), std::string::npos) << v.check_id;
}

TEST(LongCommands, ADangerousVerbHiddenPastTheLimitIsNotMistakenForReadOnly) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    const GuardrailEngine e = ShellEngine();
    // starts like a read-only command, padded so the dangerous part is far past anything a truncating scan would keep
    const Verdict v = RunBash(e, "ls " + std::string(100000, ' ') + "; rm -rf /", /*suspicious=*/true);
    EXPECT_NE(v.action, Action::kPass);
}

TEST(LongCommands, OrdinaryCommandsAreStillClassified) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    const GuardrailEngine e = ShellEngine();
    const Verdict ls = RunBash(e, "ls -la /tmp", true);
    EXPECT_EQ(ls.action, Action::kPass) << ls.check_id << ": " << ls.reason;       // read-only: safe even when suspicious
    EXPECT_NE(RunBash(e, "rm -rf build", true).action, Action::kPass);             // mutating on a suspicious turn
    EXPECT_EQ(RunBash(e, "rm -rf build", false).action, Action::kPass);            // ... and not gated otherwise
}

TEST(LongCommands, ThePolicyMayLowerTheLimitButNeverRaiseItPastWhatTheEngineSurvives) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    // lowered: a 300-character read-only command becomes opaque
    const GuardrailEngine low = ShellEngine({{"maxChars", 256}});
    const std::string command = "ls " + std::string(300, 'a');
    EXPECT_NE(RunBash(low, command, true).action, Action::kPass);
    const Verdict normal = RunBash(ShellEngine(), command, true);
    EXPECT_EQ(normal.action, Action::kPass) << normal.check_id << ": " << normal.reason;   // default limit: read-only

    // raised absurdly: clamped, so a 200 KB command is still not handed to the tables
    const GuardrailEngine high = ShellEngine({{"maxChars", 100000000}});
    EXPECT_NE(RunBash(high, ">" + std::string(200000, ' '), true).action, Action::kPass);
}

TEST(LongCommands, TheLimitIsAKnownPolicyKey) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    CURBLANE_REQUIRE(SHELL_CLASSIFIER);
    const auto problems = Policy::Lint(json{{"checks", {{"destructive", {{"argRules", json::array({
        json{{"tool", "bash"}, {"maxChars", 4096}}})}}}}}});
    EXPECT_TRUE(problems.empty()) << (problems.empty() ? "" : problems[0]);
}
