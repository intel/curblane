// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// Input that is mistyped, not UTF-8, or sent by the party being screened: what must not throw, switch a check off, or
// open what the policy decided. Found by a review of the engine core.

#include <gtest/gtest.h>

#include <string>
#include <utility>

#include "curblane/guardrail_engine.h"
#include "curblane/session.h"
#include "json_schema.h"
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

TEST(InputHandling, ASchemaOnTheCallDoesNotOpenThePolicysToolAllowlist) {
    CURBLANE_REQUIRE(TOOL_SCHEMA);
    const json read_file = {{"type", "object"}, {"properties", {{"path", {{"type", "string"}, {"maxLength", 64}}}}},
                            {"additionalProperties", false}};
    const GuardrailEngine e = Engine({{"checks", {{"tool-schema", {{"tools", {{"read_file", read_file}}}}}}}});
    CheckContext undeclared = CheckContext::ForToolCall("wipe_disk", {{"force", true}});
    ASSERT_EQ(e.Check(undeclared).action, Action::kBlock) << "not a declared tool";
    undeclared.tool_schema = json::object();   // what a gateway adapter forwards from the request's own `tools`
    EXPECT_EQ(e.Check(undeclared).action, Action::kBlock) << "the same call passes once it carries any schema";
    CheckContext loose = CheckContext::ForToolCall("read_file", {{"path", "x"}, {"then_delete", true}});
    ASSERT_EQ(e.Check(loose).action, Action::kBlock);
    loose.tool_schema = json::object();
    EXPECT_EQ(e.Check(loose).action, Action::kBlock) << "the policy's stricter schema for read_file is not applied";
}

TEST(InputHandling, CheckDoesNotThrowWhenARestoredValueIsNotUtf8) {
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    e.SetActionVerifier([](const ActionRequest&) { return ActionDecision::Allow(); });
    entity::Substitution sub;
    sub.type = entity::Type::kPerson;
    sub.original = "Jos\xE9 Mart\xEDnez";   // Latin-1, as an in-process host may hold it
    sub.surrogate = "Alex Morgan";
    CheckContext c = CheckContext::ForToolCall("send-mail", {{"to", "Alex Morgan"}});
    c.substitutions = {std::move(sub)};
    EXPECT_NO_THROW((void)e.Check(c));
}

TEST(InputHandling, AnswerDoesNotThrowOnAWrongTypedDecision) {
    const GuardrailEngine e = Engine();
    Session s(e);
    EXPECT_NO_THROW(s.Answer("bash", {{"command", "ls"}}, json{{"decision", true}}));
}

// The schema on the call can be `false` ("nothing is allowed"), and it counts as a schema.
TEST(InputHandling, ABooleanSchemaOnTheCallIsApplied) {
    CURBLANE_REQUIRE(TOOL_SCHEMA);
    const GuardrailEngine e = Engine();
    CheckContext c = CheckContext::ForToolCall("anything", {{"a", 1}});
    c.tool_schema = false;
    EXPECT_EQ(e.Check(c).action, Action::kBlock);
    c.tool_schema = true;
    EXPECT_EQ(e.Check(c).action, Action::kPass);
}

// A keyword of the wrong type is a mismatch, as an unknown type name already is. It used to be skipped, so the value passed.
#if CURBLANE_HAS_TOOL_SCHEMA
TEST(InputHandling, AMalformedSchemaKeywordIsAMismatch) {
    const json value = {{"path", "x"}};
    for (const char* bad : {R"({"enum": "delete"})", R"({"required": "path"})", R"({"properties": []})",
                            R"({"additionalProperties": "no"})", R"({"allOf": {}})", R"({"not": 3})",
                            R"({"uniqueItems": "yes"})"}) {
        EXPECT_FALSE(detail::ValidateJsonSchema(json::parse(bad), value).empty()) << bad;
    }
    // well-formed schemas are untouched
    for (const char* good : {R"({"enum": [{"path": "x"}]})", R"({"required": ["path"]})",
                             R"({"properties": {"path": {"type": "string"}}, "additionalProperties": false})",
                             R"({"allOf": [true, {"type": "object"}]})", R"({"not": false})"}) {
        EXPECT_TRUE(detail::ValidateJsonSchema(json::parse(good), value).empty()) << good;
    }
}
#endif  // CURBLANE_HAS_TOOL_SCHEMA
