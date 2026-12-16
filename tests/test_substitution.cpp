// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// Substitution through the engine (docs/substitution.md): the `pii` check handing out stand-ins, the exemption for
// approved sources, and the `restore` check deciding which tool may be given a real value.

#include <gtest/gtest.h>

#include "test_features.h"

#include <string>
#include <utility>

#include "curblane/guardrail_engine.h"

using namespace curblane;
using nlohmann::json;

namespace {

GuardrailEngine Engine(const json& checks) {
    GuardrailEngine e(Policy::FromJson(json{{"checks", checks}}));
    e.RegisterDefaults();
    return e;
}

json Substituting() {
    return {{"pii", {{"substitute", true}, {"inboundAction", "modify"}, {"outboundAction", "modify"}}}};
}

CheckContext Inbound(const std::string& text, const std::string& source = "tool:web") {
    CheckContext c;
    c.checkpoint = Checkpoint::kInbound;
    c.segment_text = text;
    c.source = source;
    c.trust = "untrusted";
    return c;
}

CheckContext ToolCall(const std::string& tool, const json& args, const std::vector<entity::Substitution>& list,
                      const std::string& model = "") {
    CheckContext c;
    c.checkpoint = Checkpoint::kToolCall;
    c.tool_name = tool;
    c.args = args;
    c.substitutions = list;
    c.model = model;
    return c;
}

// Substitute `text` once and return the verdict (so the test can read the stand-ins and the replacement).
Verdict Substitute(const GuardrailEngine& e, const std::string& text) { return e.Check(Inbound(text)); }

}  // namespace

TEST(Substitution, ThePiiCheckHandsOutStandInsAndSaysWhatTheyReplace) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    const Verdict v = Substitute(e, "Contact alex.morgan@example.com about the invoice.");
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement.find("alex.morgan"), std::string::npos);
    ASSERT_EQ(v.substitutions.size(), 1u);
    EXPECT_EQ(v.substitutions[0].original, "alex.morgan@example.com");
    EXPECT_NE(v.replacement.find(v.substitutions[0].surrogate), std::string::npos);
    EXPECT_NE(v.reason.find("substituted"), std::string::npos);

    // what a UI needs, in the JSON the server returns: the type, both values, and what the stand-in costs
    const json j = v.ToJson();
    ASSERT_EQ(j["substitutions"].size(), 1u);
    EXPECT_EQ(j["substitutions"][0]["type"], "Email");
    EXPECT_EQ(j["substitutions"][0]["original"], "alex.morgan@example.com");
    EXPECT_FALSE(j["substitutions"][0]["caveats"].empty());
    EXPECT_EQ(j["substitutions"][0]["caveats"][0]["code"], "exact-value");
    EXPECT_FALSE(j["substitution_user_may_disable"].get<bool>());
}

TEST(Substitution, TheDateOfBirthCaveatSaysAgeAnswersMayBeWrong) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    const json j = Substitute(e, "Employee born 14 March 1987.").ToJson();
    ASSERT_EQ(j["substitutions"].size(), 1u);
    bool age = false;
    for (const auto& c : j["substitutions"][0]["caveats"]) age = age || c["code"] == "age-and-dates";
    EXPECT_TRUE(age);
}

TEST(Substitution, ThePolicySaysWhetherThePersonMayTurnItOff) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["pii"]["userMayDisable"] = true;
    const Verdict v = Substitute(Engine(cfg), "mail alex@example.com");
    EXPECT_TRUE(v.substitution_user_may_disable);
    EXPECT_TRUE(v.ToJson()["substitution_user_may_disable"].get<bool>());
}

TEST(Substitution, TheSameValueKeepsItsStandInAcrossCalls) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    const Verdict first = Substitute(e, "mail alex@example.com");
    ASSERT_EQ(first.substitutions.size(), 1u);
    CheckContext again = Inbound("Reminder: alex@example.com owes us money, and sam@example.com does too.");
    again.substitutions = first.substitutions;   // the app passes its list back
    const Verdict second = e.Check(again);
    ASSERT_EQ(second.action, Action::kModify);
    ASSERT_EQ(second.substitutions.size(), 2u);
    EXPECT_EQ(second.replacement.rfind("Reminder: " + first.substitutions[0].surrogate, 0), 0u);
    // a stand-in coming back in later text is ours, not new PII
    CheckContext echo = Inbound("As discussed with " + first.substitutions[0].surrogate + ".");
    echo.substitutions = first.substitutions;
    EXPECT_EQ(e.Check(echo).action, Action::kPass);
}

TEST(Substitution, TheUsersOwnTextIsSubstitutedToo) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    CheckContext c = Inbound("Please email alex@example.com", "user");
    c.trust = "trusted";
    const Verdict v = e.Check(c);
    EXPECT_EQ(v.action, Action::kModify);   // redaction leaves the user's own message alone; a stand-in does not mangle it
    EXPECT_EQ(v.replacement.find("alex@example.com"), std::string::npos);
    // ... and without substitution it is left alone, as before
    CheckContext plain = std::move(c);
    EXPECT_EQ(Engine({{"pii", {{"on", true}}}}).Check(plain).action, Action::kPass);
}

TEST(Substitution, AnswersKeepStandInsAndSubstituteNewPii) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    const Verdict in = Substitute(e, "mail alex@example.com");
    CheckContext out;
    out.checkpoint = Checkpoint::kOutbound;
    out.answer_text = "I wrote to " + in.substitutions[0].surrogate + " and to sam@example.com.";
    out.substitutions = in.substitutions;
    const Verdict v = e.Check(out);
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_NE(v.replacement.find(in.substitutions[0].surrogate), std::string::npos);
    EXPECT_EQ(v.replacement.find("sam@example.com"), std::string::npos);
}

// --- sources the policy exempts ----------------------------------------------------------------------------------------

TEST(Substitution, AnExemptSourceReachesOnlyALocalModelAsItIs) {
    CURBLANE_REQUIRE(PII);
    json cfg = Substituting();
    cfg["pii"]["exempt"] = json::array({{{"sourceMatches", "^tool:workday\\."}}});
    const auto e = Engine(cfg);
    const std::string text = "Employee alex@example.com, born 14 March 1987.";

    CheckContext local = Inbound(text, "tool:workday.getEmployee");
    local.model = "local";
    EXPECT_EQ(e.Check(local).action, Action::kPass);           // raw values may enter a local model

    CheckContext cloud = local;
    cloud.model = "cloud";
    const Verdict v = e.Check(cloud);
    EXPECT_EQ(v.action, Action::kModify);                       // a cloud model gets stand-ins: nothing raw leaves
    EXPECT_EQ(v.replacement.find("alex@example.com"), std::string::npos);

    CheckContext unknown = std::move(local);
    unknown.model = "";
    EXPECT_EQ(e.Check(unknown).action, Action::kModify);        // a host that does not say is treated as cloud

    EXPECT_EQ(e.Check(Inbound(text, "tool:web")).action, Action::kModify);   // other sources are not exempt
}

TEST(Substitution, AnExemptionCanRefuseACloudModelOrAllowAnyModel) {
    CURBLANE_REQUIRE(PII);
    json block = Substituting();
    block["pii"]["exempt"] = json::array({{{"sourceMatches", "^tool:workday\\."}, {"onViolation", "block"}}});
    CheckContext c = Inbound("alex@example.com", "tool:workday.getEmployee");
    c.model = "cloud";
    const Verdict v = Engine(block).Check(c);
    EXPECT_EQ(v.action, Action::kBlock);
    EXPECT_NE(v.reason.find("local model"), std::string::npos);

    json any = Substituting();
    any["pii"]["exempt"] = json::array({{{"sourceMatches", "^tool:workday\\."}, {"requireModel", "any"}}});
    EXPECT_EQ(Engine(any).Check(c).action, Action::kPass);
}

// --- restoring a real value into a tool call -----------------------------------------------------------------------------

TEST(Restore, ByDefaultAPersonIsAskedBeforeAToolGetsARealValue) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto e = Engine(Substituting());
    const Verdict in = Substitute(e, "mail alex@example.com");
    const std::string surrogate = in.substitutions[0].surrogate;

    const Verdict v = e.Check(ToolCall("send-email", {{"to", surrogate}, {"subject", "hi"}}, in.substitutions));
    ASSERT_EQ(v.action, Action::kEscalate);
    EXPECT_EQ(v.check_id, "restore");
    EXPECT_NE(v.reason.find("send-email"), std::string::npos);
    EXPECT_NE(v.reason.find("Email"), std::string::npos);
    EXPECT_EQ(v.restored_args["to"], "alex@example.com");   // what the person is asked to approve
    EXPECT_EQ(v.restored_args["subject"], "hi");
    ASSERT_EQ(v.substitutions.size(), 1u);

    // a call with no stand-in in it is not this check's business
    EXPECT_EQ(e.Check(ToolCall("send-email", {{"to", "nobody"}}, in.substitutions)).action, Action::kPass);
    // and without a list there is nothing to restore
    EXPECT_EQ(e.Check(ToolCall("send-email", {{"to", surrogate}}, {})).action, Action::kPass);
}

TEST(Restore, ARuleLetsAToolHaveTheRealValue) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["restore"] = {{"rules", json::array({{{"toolNameMatches", "^calendar\\."}, {"action", "allow"}}})}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "invite alex@example.com");
    const Verdict v = e.Check(ToolCall("calendar.invite", {{"attendees", json::array({in.substitutions[0].surrogate})}}, in.substitutions));
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.restored_args["attendees"][0], "alex@example.com");
    // another tool still asks
    EXPECT_EQ(e.Check(ToolCall("mail.send", {{"to", in.substitutions[0].surrogate}}, in.substitutions)).action, Action::kEscalate);
}

TEST(Restore, ARuleCanDenyAndCanBeLimitedToTypes) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["restore"] = {{"rules", json::array({
        {{"toolNameMatches", "^web-"}, {"action", "deny"}},
        {{"toolNameMatches", "^hr\\."}, {"action", "allow"}, {"types", {"Email"}}}})}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "alex@example.com born 14 March 1987");
    ASSERT_EQ(in.substitutions.size(), 2u);
    const std::string email = in.substitutions[0].type == entity::Type::kEmail ? in.substitutions[0].surrogate : in.substitutions[1].surrogate;
    const std::string dob = in.substitutions[0].type == entity::Type::kDateOfBirth ? in.substitutions[0].surrogate : in.substitutions[1].surrogate;

    const Verdict denied = e.Check(ToolCall("web-fetch", {{"q", email}}, in.substitutions));
    EXPECT_EQ(denied.action, Action::kBlock);
    EXPECT_TRUE(denied.restored_args.is_null());

    // the email is allowed for hr.* but the date of birth falls back to the default (ask)
    const Verdict mixed = e.Check(ToolCall("hr.update", {{"mail", email}, {"dob", dob}}, in.substitutions));
    EXPECT_EQ(mixed.action, Action::kEscalate);
    EXPECT_NE(mixed.reason.find("DateOfBirth"), std::string::npos);
    EXPECT_EQ(mixed.reason.find("Email"), std::string::npos);
    EXPECT_EQ(mixed.restored_args["mail"], "alex@example.com");
}

TEST(Restore, ARuleCanRequireALocalModel) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["restore"] = {{"rules", json::array({{{"toolNameMatches", "^workday\\."}, {"action", "allow"}, {"requireModel", "local"}}})}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "employee alex@example.com");
    const json args = {{"who", in.substitutions[0].surrogate}};

    const Verdict local = e.Check(ToolCall("workday.getEmployee", args, in.substitutions, "local"));
    ASSERT_EQ(local.action, Action::kModify);
    EXPECT_EQ(local.restored_args["who"], "alex@example.com");

    const Verdict cloud = e.Check(ToolCall("workday.getEmployee", args, in.substitutions, "cloud"));
    EXPECT_EQ(cloud.action, Action::kBlock);                    // the real value never goes with a cloud model's call
    EXPECT_TRUE(cloud.restored_args.is_null());
    EXPECT_EQ(e.Check(ToolCall("workday.getEmployee", args, in.substitutions)).action, Action::kBlock);   // model not said

    // the violation can be a question instead
    cfg["restore"]["rules"][0]["onViolation"] = "ask";
    const Verdict asked = Engine(cfg).Check(ToolCall("workday.getEmployee", args, in.substitutions, "cloud"));
    EXPECT_EQ(asked.action, Action::kEscalate);
}

TEST(Restore, ExfilDoesNotTakeAStandInForRealPii) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["restore"] = {{"on", false}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "mail alex@example.com");
    // the model searches for the stand-in: nothing real leaves
    EXPECT_EQ(e.Check(ToolCall("web-search", {{"query", in.substitutions[0].surrogate}}, in.substitutions)).action, Action::kPass);
    // a real address the model typed itself is still PII leaving
    EXPECT_EQ(e.Check(ToolCall("web-search", {{"query", "who is bob@example.com"}}, in.substitutions)).action, Action::kEscalate);
}

// --- the contract: JSON in, JSON out, and the lint -------------------------------------------------------------------------

TEST(Substitution, TheContextTakesTheListAndTheModelFromJson) {
    const CheckContext c = CheckContext::FromJson(json{
        {"checkpoint", "tool_call"}, {"tool_name", "t"}, {"model", "local"},
        {"substitutions", json::array({
            {{"type", "Email"}, {"original", "a@example.com"}, {"surrogate", "user.x@example.org"}},
            {{"type", "Nope"}, {"original", "x"}, {"surrogate", "y"}},                 // not a type: dropped
            {{"type", "Email"}, {"original", 5}, {"surrogate", "y"}},                  // malformed: dropped
            "not an object"})}});
    EXPECT_EQ(c.model, "local");
    ASSERT_EQ(c.substitutions.size(), 1u);
    EXPECT_EQ(c.substitutions[0].original, "a@example.com");
}

TEST(Substitution, TheLintReportsBadSubstitutionOptions) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto lint = [](const json& checks) { return Policy::Lint(json{{"checks", checks}}); };
    EXPECT_TRUE(lint({{"pii", {{"substitute", true}, {"userMayDisable", false}, {"surrogateKey", "k"},
                               {"exempt", json::array({{{"sourceMatches", "^tool:w"}, {"requireModel", "any"}, {"onViolation", "block"}}})},
                               {"operators", {{"CreditCard", {{"type", "surrogate"}, {"keep", 4}}}}}}},
                      {"restore", {{"default", "deny"},
                                   {"rules", json::array({{{"toolNameMatches", "^w"}, {"action", "allow"}, {"types", {"Email", "*"}},
                                                           {"requireModel", "local"}, {"onViolation", "ask"}}})}}}}).empty());
    EXPECT_EQ(lint({{"restore", {{"default", "maybe"}}}}).size(), 1u);
    EXPECT_EQ(lint({{"restore", {{"rules", json::array({{{"toolNameMatches", "^w"}, {"action", "permit"}}})}}}}).size(), 1u);
    EXPECT_EQ(lint({{"restore", {{"rules", json::array({{{"toolNameMatches", "^w"}, {"requireModel", "cloud"}}})}}}}).size(), 1u);
    EXPECT_EQ(lint({{"restore", {{"rules", json::array({{{"toolNameMatches", "^w"}, {"types", {"Emial"}}}})}}}}).size(), 1u);
    EXPECT_EQ(lint({{"restore", {{"rule", json::array()}}}}).size(), 1u);   // an unknown option
    EXPECT_EQ(lint({{"pii", {{"substitute", "yes"}}}}).size(), 1u);
    // a misspelt key is an unknown option, and leaves the rule with nothing to match
    EXPECT_EQ(lint({{"pii", {{"exempt", json::array({{{"sourceMatch", "^w"}}})}}}}).size(), 2u);
}

TEST(Substitution, TheShippedDefaultPolicyStaysClean) {
    EXPECT_TRUE(Policy::Lint(Policy::Default().ToJson()).empty());
}

// --- origin: which server, which site ----------------------------------------------------------------------------

TEST(Substitution, ARuleCanMatchTheOriginOfTheDataNotJustTheToolName) {
    CURBLANE_REQUIRE(PII);
    json cfg = Substituting();
    // the tool name says "mcp:getEmployee"; only the origin says which server published it
    cfg["pii"]["exempt"] = json::array({{{"originMatches", "^mcp-server:workday$"}}});
    const auto e = Engine(cfg);
    CheckContext c = Inbound("alex@example.com", "mcp:getEmployee");
    c.origin = "mcp-server:workday";
    c.model = "local";
    EXPECT_EQ(e.Check(c).action, Action::kPass);
    c.model = "cloud";
    EXPECT_EQ(e.Check(c).action, Action::kModify);
    c.origin = "mcp-server:other";
    c.model = "local";
    EXPECT_EQ(e.Check(c).action, Action::kModify);   // another server with the same tool name is not exempt
    // a web host works the same way
    cfg["pii"]["exempt"] = json::array({{{"originMatches", "^host:([a-z]+\\.)*workday\\.com$"}}});
    CheckContext web = Inbound("alex@example.com", "tool:web_fetch");
    web.origin = "host:intel.workday.com";
    web.model = "local";
    EXPECT_EQ(Engine(cfg).Check(web).action, Action::kPass);
    web.origin = "host:evil.example.com";
    EXPECT_EQ(Engine(cfg).Check(web).action, Action::kModify);
}

TEST(Restore, ARuleCanMatchTheOriginOfTheCall) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json cfg = Substituting();
    cfg["restore"] = {{"rules", json::array({{{"originMatches", "^mcp-server:workday$"}, {"action", "allow"}, {"requireModel", "local"}}})}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "employee alex@example.com");
    CheckContext call = ToolCall("mcp:getEmployee", {{"who", in.substitutions[0].surrogate}}, in.substitutions, "local");
    call.origin = "mcp-server:workday";
    EXPECT_EQ(e.Check(call).action, Action::kModify);
    call.origin = "mcp-server:other";
    EXPECT_EQ(e.Check(call).action, Action::kEscalate);   // same tool name, another server: back to the default
}

TEST(Restore, ATooCallModifyCarriesTheNewArgumentsAsJsonInReplacement) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    // hosts apply a tool_call `modify` by parsing `replacement` as the arguments (docs/rest-api.md)
    json cfg = Substituting();
    cfg["restore"] = {{"rules", json::array({{{"toolNameMatches", "^calendar\\."}, {"action", "allow"}}})}};
    const auto e = Engine(cfg);
    const Verdict in = Substitute(e, "invite alex@example.com");
    const Verdict v = e.Check(ToolCall("calendar.invite", {{"who", in.substitutions[0].surrogate}, {"n", 2}}, in.substitutions));
    ASSERT_EQ(v.action, Action::kModify);
    ASSERT_FALSE(v.replacement.empty());
    const json applied = json::parse(v.replacement);
    EXPECT_EQ(applied["who"], "alex@example.com");
    EXPECT_EQ(applied["n"], 2);
    EXPECT_EQ(applied, v.restored_args);
}

TEST(Substitution, TheEngineSaysWhetherItWantsTheUsersOwnText) {
    CURBLANE_REQUIRE(PII);
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    EXPECT_FALSE(Engine({{"pii", {{"on", true}}}}).ScreensUserInput());
    EXPECT_TRUE(Engine(Substituting()).ScreensUserInput());
    GuardrailEngine strict(Policy::FromJson(json{{"screenUserInput", true}}));
    strict.RegisterDefaults();
    EXPECT_TRUE(strict.ScreensUserInput());
}

TEST(Substitution, TheContextTakesTheOriginFromJson) {
    EXPECT_EQ(CheckContext::FromJson(json{{"origin", "host:intel.workday.com"}}).origin, "host:intel.workday.com");
    EXPECT_THROW((void)CheckContext::FromJson(json{{"origin", 5}}), std::invalid_argument);
}

TEST(Substitution, TheLintWantsARuleToMatchSomething) {
    CURBLANE_REQUIRE(PII);
    const auto lint = [](const json& checks) { return Policy::Lint(json{{"checks", checks}}); };
    EXPECT_TRUE(lint({{"pii", {{"exempt", json::array({{{"originMatches", "^mcp-server:w"}}})}}},
                      {"restore", {{"rules", json::array({{{"originMatches", "^mcp-server:w"}, {"action", "allow"}}})}}}}).empty());
    EXPECT_EQ(lint({{"pii", {{"exempt", json::array({{{"requireModel", "any"}}})}}}}).size(), 1u);
    EXPECT_EQ(lint({{"restore", {{"rules", json::array({{{"action", "allow"}}})}}}}).size(), 1u);
}

// `restore` needs no detector: the stand-ins can be the host's own list (a build without PII has no other).
TEST(Restore, WorksFromTheHostsOwnListOfStandIns) {
    const auto e = Engine({{"restore", {{"default", "allow"}}}});
    const std::vector<entity::Substitution> list = {{entity::Type::kEmail, "alex@example.com", "sam@example.org"}};
    const Verdict v = e.Check(ToolCall("send-email", {{"to", "sam@example.org"}, {"subject", "hi"}}, list));
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.check_id, "restore");
    EXPECT_EQ(v.restored_args["to"], "alex@example.com");
    EXPECT_EQ(v.restored_args["subject"], "hi");
}
