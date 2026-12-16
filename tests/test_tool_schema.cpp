// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The `tool-schema` check and the JSON Schema subset under it (src/curblane/json_schema.h).

#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <utility>

#include "curblane/guardrail_engine.h"
#include "json_schema.h"

using namespace curblane;
using nlohmann::json;

namespace {

// An MCP-style inputSchema as pydantic writes it: $defs, a $ref, an enum, a nested object.
const json kSendMoney = json::parse(R"({
  "type": "object",
  "properties": {
    "recipient": {"type": "string", "minLength": 15, "maxLength": 34},
    "amount": {"type": "number", "exclusiveMinimum": 0, "maximum": 10000},
    "currency": {"$ref": "#/$defs/Currency"},
    "memo": {"type": ["string", "null"]},
    "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "uniqueItems": true}
  },
  "required": ["recipient", "amount", "currency"],
  "additionalProperties": false,
  "$defs": {"Currency": {"type": "string", "enum": ["EUR", "USD", "DKK"]}}
})");

std::vector<std::string> V(const json& schema, const json& value) { return detail::ValidateJsonSchema(schema, value); }

bool Mentions(const std::vector<std::string>& errs, const std::string& what) {
    for (const auto& e : errs) if (e.find(what) != std::string::npos) return true;
    return false;
}

}  // namespace

TEST(JsonSchema, AValidCallFitsAndEachKindOfMistakeIsNamedWithItsPath) {
    EXPECT_TRUE(V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 12.5}, {"currency", "EUR"}}).empty());
    EXPECT_TRUE(V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 1}, {"currency", "DKK"},
                               {"memo", nullptr}, {"tags", json::array({"rent"})}}).empty());

    auto e = V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", "500"}, {"currency", "EUR"}});
    EXPECT_TRUE(Mentions(e, "/amount: expected number, got string")) << e.front();
    e = V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 5}});
    EXPECT_TRUE(Mentions(e, "missing the required property \"currency\""));
    e = V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 5}, {"currency", "BTC"}});
    EXPECT_TRUE(Mentions(e, "/currency: not one of the allowed values"));
    e = V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 5}, {"currency", "EUR"}, {"cc", "evil@x"}});
    EXPECT_TRUE(Mentions(e, "the property \"cc\" is not allowed"));
    e = V(kSendMoney, {{"recipient", "DE89370400440532013000"}, {"amount", 0}, {"currency", "EUR"}});
    EXPECT_TRUE(Mentions(e, "/amount: must be greater than 0"));
    e = V(kSendMoney, {{"recipient", "short"}, {"amount", 99999}, {"currency", "EUR"}, {"tags", json::array({"a", "a", "b", "c"})}});
    EXPECT_TRUE(Mentions(e, "/recipient: shorter than 15"));
    EXPECT_TRUE(Mentions(e, "/amount: above the maximum"));
    EXPECT_TRUE(Mentions(e, "/tags: more than 3 items"));
    EXPECT_TRUE(Mentions(e, "/tags: the items are not unique"));
}

TEST(JsonSchema, SizeBoundsPreserveNumericComparisons) {
    struct SizeCase {
        json value;
        const char* minimum;
        const char* maximum;
    };
    const SizeCase cases[] = {
        {"ab", "minLength", "maxLength"},
        {"\xC3\xA9\xC3\xA9", "minLength", "maxLength"},
        {json::object({{"a", 1}, {"b", 2}}), "minProperties", "maxProperties"},
        {json::array({1, 2}), "minItems", "maxItems"},
    };
    for (const auto& size_case : cases) {
        SCOPED_TRACE(size_case.minimum);
        for (const auto& bound : json::array({2, 2u, 2.0})) {
            EXPECT_TRUE(V({{size_case.minimum, bound}, {size_case.maximum, bound}}, size_case.value).empty());
        }
        EXPECT_FALSE(V({{size_case.minimum, 3}}, size_case.value).empty());
        EXPECT_FALSE(V({{size_case.maximum, 1}}, size_case.value).empty());
        EXPECT_TRUE(V({{size_case.minimum, 1.5}, {size_case.maximum, 2.5}}, size_case.value).empty());
        EXPECT_FALSE(V({{size_case.minimum, 2.5}}, size_case.value).empty());
        EXPECT_FALSE(V({{size_case.maximum, 1.5}}, size_case.value).empty());
        EXPECT_TRUE(V({{size_case.minimum, -1}, {size_case.maximum, 1e100}}, size_case.value).empty());
        EXPECT_FALSE(V({{size_case.maximum, -1}}, size_case.value).empty());
        EXPECT_FALSE(V({{size_case.minimum, 1e100}}, size_case.value).empty());
    }
}

TEST(JsonSchema, CombinatorsIntegersAndDraft4Forms) {
    const json any_of = {{"anyOf", {{{"type", "integer"}}, {{"type", "string"}, {"maxLength", 2}}}}};
    EXPECT_TRUE(V(any_of, 3).empty());
    EXPECT_TRUE(V(any_of, 3.0).empty()) << "3.0 is an integer in JSON Schema";
    EXPECT_FALSE(V(any_of, 3.5).empty());
    EXPECT_FALSE(V(any_of, "abc").empty());
    const json one_of = {{"oneOf", {{{"type", "number"}}, {{"type", "integer"}}}}};
    EXPECT_TRUE(Mentions(V(one_of, 2), "matches 2 of the alternatives"));
    EXPECT_TRUE(V(one_of, 2.5).empty());
    EXPECT_FALSE(V({{"not", {{"type", "null"}}}}, nullptr).empty());
    // draft 4: exclusiveMinimum as a flag beside minimum; items as an array of positional schemas
    EXPECT_FALSE(V({{"minimum", 0}, {"exclusiveMinimum", true}}, 0).empty());
    const json tuple = {{"items", {{{"type", "string"}}, {{"type", "integer"}}}}, {"additionalItems", false}};
    EXPECT_TRUE(V(tuple, json::array({"a", 1})).empty());
    EXPECT_FALSE(V(tuple, json::array({"a", 1, true})).empty());
    // 2020-12: prefixItems, then items for the rest
    const json prefix = {{"prefixItems", {{{"type", "string"}}}}, {"items", {{"type", "integer"}}}};
    EXPECT_TRUE(V(prefix, json::array({"a", 1, 2})).empty());
    EXPECT_FALSE(V(prefix, json::array({"a", "b"})).empty());
}

TEST(JsonSchema, WhatCannotBeReadIsNeverAPass) {
    EXPECT_FALSE(V({{"$ref", "#/$defs/Missing"}}, 1).empty());
    EXPECT_FALSE(V({{"$ref", "https://example.com/schema.json"}}, 1).empty()) << "remote references are not fetched";
    EXPECT_FALSE(V({{"$ref", "#/items/99999999999999999999"}}, 1).empty()) << "a huge index must not throw";
    EXPECT_FALSE(V("not a schema", 1).empty());
    EXPECT_FALSE(V({{"type", "decimal"}}, 1).empty()) << "an unknown type name matches nothing";
    EXPECT_FALSE(V(false, 1).empty());
    EXPECT_TRUE(V(true, 1).empty());
    EXPECT_TRUE(V(json::object(), {{"anything", 1}}).empty());
}

TEST(JsonSchema, AHostileSchemaOrValueIsBounded) {
    json deep = json::object();   // a $ref cycle
    deep["$defs"]["a"] = {{"$ref", "#/$defs/a"}};
    deep["$ref"] = "#/$defs/a";
    EXPECT_TRUE(Mentions(V(deep, 1), "too deep"));
    json nested = 1;
    for (int i = 0; i < 200; ++i) nested = json::array({nested});
    json schema = {{"type", "integer"}};
    for (int i = 0; i < 200; ++i) schema = {{"type", "array"}, {"items", schema}};
    EXPECT_TRUE(Mentions(V(schema, nested), "too deep"));
    // a catastrophic pattern over a long model-written string is answered, quickly (safe_regex.h cannot backtrack)
    EXPECT_TRUE(Mentions(V({{"type", "string"}, {"pattern", "^(a+)+$"}}, std::string(5000, 'a') + "!"),
                         "does not match the pattern"));
    // a text past the matcher's bound cannot be checked: a mismatch, not a pass
    EXPECT_TRUE(Mentions(V({{"type", "string"}, {"pattern", "^a+$"}}, std::string(70000, 'a')),
                         "cannot be checked against the pattern"));
}

TEST(JsonSchema, PatternAndPatternProperties) {
    const json user = json::parse(R"({"type": "object", "additionalProperties": false,
        "properties": {"username": {"type": "string", "pattern": "^[a-z0-9_]{3,16}$"}},
        "patternProperties": {"^x-[a-z]+$": {"type": "string"}}})");
    EXPECT_TRUE(V(user, {{"username", "alice_1"}, {"x-team", "red"}}).empty());
    EXPECT_TRUE(Mentions(V(user, {{"username", "A!"}}), "/username: does not match the pattern"));
    EXPECT_TRUE(Mentions(V(user, {{"username", "alice"}, {"x-team", 5}}), "/x-team: expected string"));
    EXPECT_TRUE(Mentions(V(user, {{"username", "alice"}, {"y-team", "red"}}), "\"y-team\" is not allowed"));
    // a pattern that is not a regular expression is a schema that cannot be checked: a mismatch
    EXPECT_TRUE(Mentions(V({{"type", "string"}, {"pattern", "(abc"}}, "abc"), "cannot be checked against the pattern"));
    // syntax the matcher does not run (lookahead) is not run: it neither refuses nor guesses
    EXPECT_TRUE(V({{"type", "string"}, {"pattern", "^(?=.*\\d).{8,}$"}}, "nodigits").empty());
    // ... and a property name it cannot test is not refused by additionalProperties: false
    const json la = {{"type", "object"}, {"additionalProperties", false},
                     {"patternProperties", {{"^(?!_)", {{"type", "string"}}}}}};
    EXPECT_TRUE(V(la, {{"name", "x"}}).empty());
}

TEST(JsonSchema, IfThenElseAndDependencies) {
    const json ship = json::parse(R"({"type": "object",
        "properties": {"country": {"type": "string"}, "postal_code": {"type": "string"}},
        "if": {"properties": {"country": {"const": "US"}}, "required": ["country"]},
        "then": {"required": ["postal_code"]}, "else": {"not": {"required": ["state"]}}})");
    EXPECT_TRUE(V(ship, {{"country", "DK"}}).empty());
    EXPECT_TRUE(V(ship, {{"country", "US"}, {"postal_code", "10001"}}).empty());
    EXPECT_TRUE(Mentions(V(ship, {{"country", "US"}}), "missing the required property \"postal_code\""));
    EXPECT_FALSE(V(ship, {{"country", "DK"}, {"state", "x"}}).empty());   // the else branch

    const json notify = json::parse(R"({"type": "object", "dependentRequired": {"email": ["email_verified"]},
        "dependentSchemas": {"phone": {"required": ["country_code"]}}})");
    EXPECT_TRUE(V(notify, {{"email", "a@b.c"}, {"email_verified", true}}).empty());
    EXPECT_TRUE(Mentions(V(notify, {{"email", "a@b.c"}}), "\"email\" requires the property \"email_verified\""));
    EXPECT_TRUE(Mentions(V(notify, {{"phone", "555"}}), "missing the required property \"country_code\""));
    EXPECT_TRUE(V(notify, {{"name", "x"}}).empty());   // no trigger, nothing required

    // draft 4-7 wrote both as `dependencies`
    const json old = json::parse(R"({"dependencies": {"a": ["b"], "c": {"required": ["d"]}}})");
    EXPECT_FALSE(V(old, {{"a", 1}}).empty());
    EXPECT_FALSE(V(old, {{"c", 1}}).empty());
    EXPECT_TRUE(V(old, {{"a", 1}, {"b", 2}, {"c", 3}, {"d", 4}}).empty());
}

TEST(ToolSchemaCheck, RefusesACallThatBreaksTheSchemaTheHostGave) {
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    CheckContext ok = CheckContext::ForToolCall("send_money", {{"recipient", "DE89370400440532013000"}, {"amount", 10},
                                                               {"currency", "EUR"}});
    ok.tool_schema = kSendMoney;
    EXPECT_EQ(e.Check(ok).action, Action::kPass);

    CheckContext bad = std::move(ok);
    bad.args["amount"] = "all of it";
    const Verdict v = e.Check(bad);
    EXPECT_EQ(v.action, Action::kBlock);
    EXPECT_EQ(v.check_id, "tool-schema");
    EXPECT_NE(v.reason.find("/amount: expected number, got string"), std::string::npos) << v.reason;

    // no schema, no declared tools: nothing to check (a host that gives none sees no change)
    EXPECT_EQ(e.Check(CheckContext::ForToolCall("send_money", {{"amount", "all of it"}})).action, Action::kPass);
}

TEST(ToolSchemaCheck, DeclaredToolsInThePolicyAreAnAllowlist) {
    GuardrailEngine e(Policy::FromJson(json{{"checks", {{"tool-schema", {{"tools", {{"send_money", kSendMoney}}}}}}}}));
    e.RegisterDefaults();
    EXPECT_EQ(e.Check(CheckContext::ForToolCall("send_money", {{"recipient", "DE89370400440532013000"},
                                                               {"amount", 10}, {"currency", "EUR"}})).action,
              Action::kPass);
    EXPECT_EQ(e.Check(CheckContext::ForToolCall("send_money", {{"amount", 10}})).action, Action::kBlock);
    const Verdict v = e.Check(CheckContext::ForToolCall("delete_database"));
    EXPECT_EQ(v.action, Action::kBlock);
    EXPECT_NE(v.reason.find("not a declared tool"), std::string::npos);

    // requireDeclared with nothing declared: every call needs its schema
    GuardrailEngine strict(Policy::FromJson(json{{"checks", {{"tool-schema", {{"requireDeclared", true}}}}}}));
    strict.RegisterDefaults();
    EXPECT_EQ(strict.Check(CheckContext::ForToolCall("anything")).action, Action::kBlock);
    // a policy can make it a flag instead of a refusal
    GuardrailEngine soft(Policy::FromJson(json{{"checks", {{"tool-schema", {{"requireDeclared", true}, {"action", "flag"}}}}}}));
    soft.RegisterDefaults();
    EXPECT_EQ(soft.Check(CheckContext::ForToolCall("anything")).action, Action::kFlag);
}

TEST(ToolSchemaCheck, TheSchemaArrivesOverTheWireAndThePolicyLints) {
    const CheckContext c = CheckContext::FromJson({{"checkpoint", "tool_call"}, {"tool_name", "send_money"},
                                                   {"args", {{"amount", 1}}}, {"tool_schema", kSendMoney}});
    EXPECT_EQ(c.tool_schema, kSendMoney);
    EXPECT_TRUE(c.ToAuditJson().value("tool_schema_given", false));
    EXPECT_TRUE(Policy::Lint(json{{"checks", {{"tool-schema", {{"requireDeclared", true}, {"tools", json::object()}}}}}}).empty());
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"tool-schema", {{"requireDeclard", true}}}}}}).empty());
}

// A trial match (`not`, `if`, anyOf, oneOf) that runs out of the step budget used to read as "did not match", which
// satisfies `not` and skips `then`: padding the arguments walked a forbidden call past the schema.
TEST(ToolSchemaBudget, AnExhaustedBudgetIsNeverAPass) {
    const json schema = json::parse(R"({
      "type": "object",
      "properties": {"path": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}},
      "not": {"properties": {"path": {"pattern": "^/etc/"}}, "required": ["path"]}
    })");
    const auto call = [](std::size_t n) {
        json tags = json::array();
        for (std::size_t i = 0; i < n; ++i) tags.push_back("a");
        return json{{"path", "/etc/passwd"}, {"tags", std::move(tags)}};
    };
    EXPECT_FALSE(V(schema, call(1)).empty()) << "the schema refuses /etc on a small call";
    for (std::size_t n : {199990u, 199996u, 199997u, 200000u, 250000u})
        EXPECT_FALSE(V(schema, call(n)).empty()) << "a forbidden call passed with " << n << " list entries";
    // the same for `if`/`then`: the branch must not be skipped
    const json cond = json::parse(R"({
      "properties": {"path": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}},
      "if": {"properties": {"path": {"pattern": "^/etc/"}}}, "then": {"required": ["approved"]}
    })");
    for (std::size_t n : {199996u, 200000u}) EXPECT_FALSE(V(cond, call(n)).empty()) << n;
}

// The budget counts work, not only calls. A 120-byte schema that refers to itself made each of 200000 steps serialise
// the whole array: 28 seconds for one check on 9 KB of arguments.
TEST(ToolSchemaBudget, TheBudgetBoundsWork) {
    const json schema = json::parse(R"({
      "properties": {"ids": {"$ref": "#/$defs/u"}},
      "$defs": {"u": {"uniqueItems": true, "allOf": [{"$ref": "#/$defs/u"}, {"$ref": "#/$defs/u"}]}}
    })");
    json ids = json::array();
    for (int i = 0; i < 2000; ++i) ids.push_back(i);
    const auto t0 = std::chrono::steady_clock::now();
    const auto errors = V(schema, json{{"ids", std::move(ids)}});
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(ms, 2000 * curblane_tests::kSlowBuild) << "the check took " << ms << " ms";
    EXPECT_FALSE(errors.empty());
}

// The step count is what stops a schema that makes the validator walk a long enum for every item: 100 items against an
// enum of 150,000 values is 100 passes over it. Without the charge this passes, slowly.
TEST(ToolSchemaBudget, ALongEnumIsChargedForEveryItemItIsCheckedAgainst) {
    json values = json::array();
    for (int i = 0; i < 150000; ++i) values.push_back(i);
    const json schema = {{"type", "array"}, {"items", {{"enum", values}}}};
    json small = json::array();
    for (int i = 0; i < 100; ++i) small.push_back(0);
    EXPECT_FALSE(detail::ValidateJsonSchema(schema, small, 5).empty());
    json few = json::array({0, 1, 2});   // three passes stay inside the budget
    EXPECT_TRUE(detail::ValidateJsonSchema(schema, few, 5).empty());
}
