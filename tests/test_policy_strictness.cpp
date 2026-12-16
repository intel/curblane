// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// A policy that is mistyped or cannot be read must not read as "less protection". Found by a review of the engine core.

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "curblane/guardrail_engine.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {
GuardrailEngine Engine(const json& policy_doc) {
    GuardrailEngine e(Policy::FromJson(policy_doc));
    e.RegisterDefaults();
    return e;
}
}  // namespace

// Only "open" opens. "Closed" or "CLOSED" is not a way to ask for fail-open.
TEST(PolicyStrictness, AMistypedFailModeDoesNotOpenAClosedPolicy) {
    const Policy p = Policy::FromJson({{"failMode", "closed"}, {"checks", {{"pii", {{"failMode", "Closed"}}}}}});
    EXPECT_TRUE(p.CheckFailsClosed("pii"));
    EXPECT_FALSE(Policy::FromJson({{"failMode", "CLOSED"}}).fail_open);
    EXPECT_TRUE(Policy::FromJson({{"failMode", "open"}}).fail_open);
    // a per-check value that is not "open" is the stricter reading, under any mode
    EXPECT_TRUE(Policy::FromJson({{"failMode", "open"}, {"checks", {{"pii", {{"failMode", "x"}}}}}}).CheckFailsClosed("pii"));
    EXPECT_FALSE(Policy::FromJson({{"checks", {{"pii", {{"failMode", "open"}}}}}}).CheckFailsClosed("pii"));
}

// A value of the wrong type keeps the default. It used to switch the check off on every rail, or remove its limit.
TEST(PolicyStrictness, AWrongTypedValueDoesNotSwitchACheckOff) {
    CURBLANE_REQUIRE(PROMPT_INJECTION);
    EXPECT_TRUE(Policy::FromJson({{"checks", {{"prompt-injection", {{"at", "inbound"}}}}}})
                    .CheckEnabledAt("prompt-injection", Checkpoint::kInbound));
    EXPECT_TRUE(Policy::FromJson({{"checks", {{"prompt-injection", {{"on", 1}}}}}})
                    .CheckEnabledAt("prompt-injection", Checkpoint::kInbound));
    EXPECT_TRUE(Policy::FromJson({{"checks", {{"prompt-injection", {{"at", {"inbound", 3}}}}}}})
                    .CheckEnabledAt("prompt-injection", Checkpoint::kInbound));
}

TEST(PolicyStrictness, AWrongTypedLimitKeepsTheDefault) {
    CURBLANE_REQUIRE(CONTENT_LIMITS);
    std::string text;
    for (int i = 0; i < 20000; ++i) text += "line " + std::to_string(i) + "\n";   // about 190 KB
    for (const json& bad : {json(-1), json(0.5), json("big")}) {
        const json doc = {{"checks", {{"output-size", {{"maxChars", bad}}}}}};
        EXPECT_FALSE(Policy::Lint(doc).empty()) << "Lint reports maxChars: " << bad.dump();
        EXPECT_EQ(Engine(doc).Check(CheckContext::ForInbound(text, "web")).action, Action::kModify)
            << "the default 24000-character cap holds with maxChars: " << bad.dump();
    }
    // a valid value still works
    EXPECT_TRUE(Policy::Lint({{"checks", {{"output-size", {{"maxChars", 5000}}}}}}).empty());
}

// "Missing" falls back to the defaults. "There but cannot be read" does not.
TEST(PolicyStrictness, LoadStrictDoesNotRunTheDefaultsWhenThePolicyCannotBeRead) {
    CURBLANE_REQUIRE(PII)
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() /
                         ("curblane-strict-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directories(dir / "guardrail-policy.json");   // the name exists and is not a file
    std::vector<std::string> problems;
    EXPECT_FALSE(Policy::LoadStrict(dir.string(), &problems).has_value());
    EXPECT_FALSE(problems.empty());

    // a missing file is the defaults, or an error when one is required
    const fs::path empty = dir / "empty";
    fs::create_directories(empty);
    EXPECT_TRUE(Policy::LoadStrict(empty.string()).has_value());
    EXPECT_FALSE(Policy::LoadStrict(empty.string(), nullptr, true).has_value());

    // a path that names a .json file is that file, as LoadDefault reads it
    const fs::path file = dir / "strict.json";
    std::ofstream(file) << R"({"checkSelection": {"mode": "allowlist", "enabled": ["pii"]}})";
    ASSERT_TRUE(Policy::LoadDefault(file.string()).allowlist);
    const auto q = Policy::LoadStrict(file.string());
    ASSERT_TRUE(q.has_value());
    EXPECT_TRUE(q->allowlist);
    fs::remove_all(dir);
}
