// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The entity recogniser through the engine: the `pii` check finding people and places, in both call orders, what happens
// when the recogniser is down, and the policy that turns it on.
#include <gtest/gtest.h>

#include "curblane/guardrail_engine.h"
#include "curblane/session.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {

entity::Recogniser Finds(std::vector<std::pair<std::string, entity::Type>> needles) {
    return [needles = std::move(needles)](std::string_view text) {
        std::vector<entity::Match> out;
        for (const auto& [needle, type] : needles)
            for (std::size_t at = text.find(needle); at != std::string_view::npos; at = text.find(needle, at + 1))
                out.push_back({at, needle.size(), type, entity::Confidence::kStrong});
        return out;
    };
}

const entity::Recogniser kDown = [](std::string_view) -> std::vector<entity::Match> { throw std::runtime_error("down"); };

Policy NamesPolicy(const json& pii_extra = json::object()) {
    json pii = {{"types", json::array({"+names", "+Location"})}, {"outboundAction", "modify"}};
    pii.update(pii_extra);
    return Policy::FromJson(json{{"checks", {{"pii", pii}}}});
}

}  // namespace

TEST(EntityCheck, FindsAPersonInAnAnswerInEitherCallOrder) {
    for (const bool before : {true, false}) {
        GuardrailEngine e(NamesPolicy());
        if (before) e.SetEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));
        e.RegisterDefaults();
        if (!before) e.SetEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));
        const Verdict v = e.Check(CheckContext::ForOutbound("I will ask Alex Morgan to call you."));
        EXPECT_EQ(v.action, Action::kModify) << (before ? "set before" : "set after") << " RegisterDefaults";
        EXPECT_EQ(v.replacement, "I will ask {PERSON_1} to call you.");
        EXPECT_NE(v.reason.find("Person"), std::string::npos) << v.reason;
    }
}

TEST(EntityCheck, WithoutThePolicyTypesTheRecogniserIsNotConsultedForThem) {
    GuardrailEngine e(Policy::Default());   // names are opt-in
    e.SetEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));
    e.RegisterDefaults();
    EXPECT_EQ(e.Check(CheckContext::ForOutbound("Ask Alex Morgan.")).action, Action::kPass);
}

TEST(EntityCheck, RemovingTheRecogniserTurnsItOff) {
    GuardrailEngine e(NamesPolicy());
    e.SetEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));
    e.RegisterDefaults();
    ASSERT_EQ(e.Check(CheckContext::ForOutbound("Ask Alex Morgan.")).action, Action::kModify);
    e.SetEntityRecogniser({});
    EXPECT_EQ(e.Check(CheckContext::ForOutbound("Ask Alex Morgan.")).action, Action::kPass);
}

TEST(EntityCheck, ADownRecogniserIsFlaggedByDefaultAndTheScannerStillWorks) {
    GuardrailEngine e(NamesPolicy());
    e.SetEntityRecogniser(kDown);
    e.RegisterDefaults();
    // nothing the scanner knows: a flag that says names may be missing, marked failed, and advisory so it does not hold up a request
    const Verdict quiet = e.Check(CheckContext::ForInbound("Meeting notes from the Tuesday call.", "tool:notes"));
    EXPECT_EQ(quiet.action, Action::kFlag);
    EXPECT_TRUE(quiet.failed);
    EXPECT_TRUE(quiet.advisory);
    EXPECT_NE(quiet.reason.find("recogniser was unavailable"), std::string::npos) << quiet.reason;
    // something the scanner does know: it is still redacted, and the verdict says the check was incomplete
    const Verdict v = e.Check(CheckContext::ForOutbound("Mail alex@example.com about Alex Morgan."));
    EXPECT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement, "Mail {EMAIL_1} about Alex Morgan.");
    EXPECT_TRUE(v.failed);
    EXPECT_NE(v.reason.find("recogniser was unavailable"), std::string::npos) << v.reason;
}

TEST(EntityCheck, TheUnavailablePolicyCanPassOrRefuse) {
    {
        GuardrailEngine e(NamesPolicy({{"entities", {{"onUnavailable", "pass"}}}}));
        e.SetEntityRecogniser(kDown);
        e.RegisterDefaults();
        EXPECT_EQ(e.Check(CheckContext::ForOutbound("Ask Alex Morgan.")).action, Action::kPass);
    }
    {
        GuardrailEngine e(NamesPolicy({{"entities", {{"onUnavailable", "block"}}}}));
        e.SetEntityRecogniser(kDown);
        e.RegisterDefaults();
        const Verdict v = e.Check(CheckContext::ForOutbound("Ask Alex Morgan."));
        EXPECT_EQ(v.action, Action::kBlock);
        EXPECT_TRUE(v.failed);
        EXPECT_EQ(v.replacement.find("Alex"), std::string::npos) << "a refusal must not repeat the content";
    }
}

TEST(EntityCheck, NamesAreSubstitutedAndRestoredThroughASession) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    GuardrailEngine e(NamesPolicy({{"substitute", true}, {"inboundAction", "modify"}}));
    e.SetEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}, {"Aarhus", entity::Type::kLocation}}));
    e.RegisterDefaults();
    Session s(e, "cloud");
    const std::string text = "Alex Morgan moved to Aarhus last spring.";
    const Verdict v = s.Inbound(text, "tool:crm");
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement.find("Alex"), std::string::npos) << v.replacement;
    EXPECT_EQ(v.replacement.find("Aarhus"), std::string::npos) << v.replacement;
    ASSERT_EQ(s.substitutions().size(), 2u);
    EXPECT_EQ(entity::SubstitutionMap(s.substitutions()).Restore(v.replacement), text);
}

TEST(EntityCheck, ExfilKeepsToTheScannerAndDoesNotCallTheRecogniserPerArgument) {
    int calls = 0;
    GuardrailEngine e(NamesPolicy());
    e.SetEntityRecogniser([&calls](std::string_view) { ++calls; return std::vector<entity::Match>{}; });
    e.RegisterDefaults();
    CheckContext call = CheckContext::ForToolCall("http-post", {{"url", "https://x.example"}, {"a", "one"}, {"b", "two"}});
    call.tool_open_world = true;
    (void)e.Check(call);
    EXPECT_EQ(calls, 0);
}

TEST(EntityCheck, SeveralRecognisersRunSideBySideAndOneDownIsStillReported) {
    GuardrailEngine e(NamesPolicy());
    e.AddEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));        // a model for names
    e.RegisterDefaults();
    e.AddEntityRecogniser(Finds({{"Nørregade 14", entity::Type::kAddress}}));      // another for addresses, added later
    const std::string text = "Alex Morgan lives at Nørregade 14.";
    const Verdict v = e.Check(CheckContext::ForOutbound(text));
    EXPECT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement, "{PERSON_1} lives at {ADDRESS_1}.");

    // one of them goes down: the other's findings are still applied, and the verdict says the check was incomplete
    GuardrailEngine d(NamesPolicy());
    d.AddEntityRecogniser(Finds({{"Alex Morgan", entity::Type::kPerson}}));
    d.AddEntityRecogniser(kDown);
    d.RegisterDefaults();
    const Verdict w = d.Check(CheckContext::ForOutbound(text));
    EXPECT_EQ(w.action, Action::kModify);
    EXPECT_TRUE(w.failed);
    EXPECT_NE(w.replacement.find("{PERSON_1}"), std::string::npos) << w.replacement;

    // Set replaces them all; an empty one clears them. The built-in rule for a street address is still there.
    d.SetEntityRecogniser(Finds({{"Nørregade 14", entity::Type::kAddress}}));
    const Verdict x = d.Check(CheckContext::ForOutbound(text));
    EXPECT_FALSE(x.failed);
    EXPECT_EQ(x.replacement, "Alex Morgan lives at {ADDRESS_1}.");
    d.SetEntityRecogniser({});
    const Verdict y = d.Check(CheckContext::ForOutbound(text));
    EXPECT_EQ(y.replacement, "Alex Morgan lives at {ADDRESS_1}.");
}

TEST(EntityCheck, ThePolicyOptionsAreLinted) {
    EXPECT_TRUE(Policy::Lint(json{{"checks", {{"pii", {{"entities", {{"onUnavailable", "block"}, {"chunkChars", 4000}}}}}}}}).empty());
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"pii", {{"entities", {{"onUnavailble", "block"}}}}}}}}).empty());   // typo
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"pii", {{"entities", {{"onUnavailable", "explode"}}}}}}}}).empty());
    EXPECT_TRUE(Policy::Lint(json{{"checks", {{"pii", {{"types", json::array({"+names", "+Location"})}}}}}}).empty());
}

// A model that labels a bare number a name, an address or a place (NVIDIA's GLiNER-PII calls a nine-digit phone or SSN
// a postcode) must not displace the scanner's keyword-gated finding of the same digits: those types need letters.
TEST(EntityCheck, AModelFindingWithNoLetterIsNotAnEntityAndDoesNotDisplaceTheScanner) {
    GuardrailEngine e(NamesPolicy({{"types", json::array({"all"})}}));
    e.SetEntityRecogniser(Finds({{"612345678", entity::Type::kAddress}, {"536904399", entity::Type::kLocation},
                                 {"Alex Morgan", entity::Type::kPerson}}));
    e.RegisterDefaults();
    const Verdict phone = e.Check(CheckContext::ForOutbound("Tel\xC3\xA9" "fono: 612345678 (m\xC3\xB3vil)"));
    EXPECT_NE(phone.reason.find("PhoneNumber"), std::string::npos) << phone.reason;
    EXPECT_EQ(phone.reason.find("Address"), std::string::npos) << phone.reason;
    const Verdict both = e.Check(CheckContext::ForOutbound("Alex Morgan, contact: 536904399"));
    EXPECT_NE(both.reason.find("Person"), std::string::npos) << both.reason;   // a real name is still found
    EXPECT_EQ(both.reason.find("Location"), std::string::npos) << both.reason;
}
