// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Identifiers a deployment defines for itself (`checks.pii.identifiers`): a shape in a small subset of regular expressions, an optional
// check, the words that say what the number is. The names are types for the whole process (64 slots), so the tests reuse a few.
#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>

#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "pii_internal.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {

GuardrailEngine Engine(const json& identifiers, json extra = json::object()) {
    json cfg = {{"outboundAction", "modify"}, {"identifiers", identifiers}};
    cfg.update(extra);
    GuardrailEngine e(Policy::FromJson(json{{"checks", {{"pii", cfg}}}}));
    e.RegisterDefaults();
    return e;
}

std::string Redacted(GuardrailEngine& e, const std::string& text) {
    const Verdict v = e.Check(CheckContext::ForOutbound(text));
    return v.action == Action::kPass ? text : v.replacement;
}

std::string Redacted(GuardrailEngine&& e, const std::string& text) { return Redacted(e, text); }

pii::CustomIdentifier Id(const char* name, const char* pattern, const char* standing = "") {
    pii::CustomIdentifier id;
    id.name = name;
    id.pattern = pattern;
    id.standing = standing;
    return id;
}

std::string Why(const pii::CustomIdentifier& id) {
    std::string why;
    if (pii::ValidateIdentifier(id, &why)) return {};
    return why;
}

}  // namespace

TEST(CustomIdentifiers, AFixedPrefixIsEnoughOnItsOwn) {
    GuardrailEngine e = Engine(json::array({{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}}}));
    EXPECT_EQ(Redacted(e, "Ask EMP-123456 about it, not EMP-12345 or XEMP-123456."), "Ask {EMPLOYEEID_1} about it, not EMP-12345 or XEMP-123456.");
    EXPECT_EQ(Redacted(e, "EMP-123456 and EMP-654321"), "{EMPLOYEEID_1} and {EMPLOYEEID_2}");
    EXPECT_EQ(Redacted(e, "EMP-1234567"), "EMP-1234567") << "glued to a longer run of digits";
}

TEST(CustomIdentifiers, AShapeOfOnlyDigitsNeedsAWordOrACheck) {
    EXPECT_NE(Why(Id("BadgeNo", "\\d{8}")), "") << "no prefix, no check, no words: it would be every eight-digit number";
    pii::CustomIdentifier id = Id("BadgeNo", "\\d{8}");
    id.words = {"badge", "employee badge"};
    EXPECT_EQ(Why(id), "");
    GuardrailEngine e = Engine(json::array({{{"name", "BadgeNo"}, {"pattern", "\\d{8}"}, {"words", {"badge", "employee badge"}}}}));
    EXPECT_EQ(Redacted(e, "Badge number 20481735 was issued."), "Badge number {BADGENO_1} was issued.");
    EXPECT_EQ(Redacted(e, "The order total was 20481735 yen."), "The order total was 20481735 yen.");
    EXPECT_EQ(Redacted(e, "Employee badge: 20481735"), "Employee badge: {BADGENO_1}");
}

TEST(CustomIdentifiers, ABroadShapeCannotBeCalledStrong) {
    EXPECT_NE(Why(Id("ShortCode", "[A-Z0-9]{8}", "strong")), "");
    EXPECT_NE(Why(Id("ShortCode", "[A-Z0-9]{8}", "medium")), "");
    pii::CustomIdentifier id = Id("ShortCode", "[A-Z0-9]{8}", "word");
    EXPECT_NE(Why(id), "") << "\"word\" without words";
    id.words = {"code"};
    EXPECT_EQ(Why(id), "");
}

TEST(CustomIdentifiers, ACheckMakesAShapeWorthReporting) {
    json def = {{"name", "AcctNo"}, {"pattern", "ACC\\d{10}"}, {"check", "luhn"}};
    GuardrailEngine e = Engine(json::array({def}));
    EXPECT_EQ(Redacted(e, "Ref ACC7992739867 is valid, ACC7992739868 is not."), "Ref {ACCTNO_1} is valid, ACC7992739868 is not.");
}

TEST(CustomIdentifiers, AWeightedCheckCharacterIsCheckedLikeAnIsbn10) {
    // ISBN-10 style: weights 10..2 over the first nine, modulus 11, X for 10 -- here written as the sum of position * digit
    json def = {{"name", "AcctNo"}, {"pattern", "REF-\\d{8}[0-9X]"},
                {"check", {{"algorithm", "weighted"}, {"weights", {9, 8, 7, 6, 5, 4, 3, 2}}, {"modulus", 11}}}};
    GuardrailEngine e = Engine(json::array({def}));
    // digits 1..8: sum = 9*1+8*2+7*3+6*4+5*5+4*6+3*7+2*8 = 9+16+21+24+25+24+21+16 = 156; 156 % 11 = 2; check = 11-2 = 9
    EXPECT_EQ(Redacted(e, "see REF-123456789 now"), "see {ACCTNO_1} now");
    EXPECT_EQ(Redacted(e, "see REF-123456780 now").find("{ACCTNO"), std::string::npos) << "a wrong check character";
}

TEST(CustomIdentifiers, OptionalCharactersAndBoundedRepeatsMatchTheLongest) {
    GuardrailEngine e = Engine(json::array({{{"name", "TicketRef"}, {"pattern", "TKT-\\d{4,6}"}}}));
    EXPECT_EQ(Redacted(e, "TKT-1234 TKT-123456 TKT-123"), "{TICKETREF_1} {TICKETREF_2} TKT-123");
    EXPECT_EQ(Redacted(e, "TKT-1234567"), "TKT-1234567");
    GuardrailEngine opt = Engine(json::array({{{"name", "TicketRef"}, {"pattern", "TKT-?\\d{5}"}}}));
    EXPECT_EQ(Redacted(opt, "TKT-12345 TKT12345"), "{TICKETREF_1} {TICKETREF_2}");
}

TEST(CustomIdentifiers, SetsAndEscapesAndCaseInsensitivity) {
    EXPECT_NE(Why(Id("TicketRef", "[A-Z]{2}\\.[0-9a-f]{6}")), "") << "one fixed character and no check: ask for a word, or say how sure";
    GuardrailEngine e = Engine(json::array({{{"name", "TicketRef"}, {"pattern", "[A-Z]{2}\\.[0-9a-f]{6}"}, {"standing", "medium"}}}));
    EXPECT_EQ(Redacted(e, "id AB.0f3a9c ok"), "id {TICKETREF_1} ok");
    EXPECT_EQ(Redacted(e, "id ab.0f3a9c ok"), "id ab.0f3a9c ok");
    GuardrailEngine ci = Engine(json::array({{{"name", "TicketRef"}, {"pattern", "inc-\\d{6}"}, {"ignoreCase", true}}}));
    EXPECT_EQ(Redacted(ci, "INC-123456 inc-123456 Inc-123456"), "{TICKETREF_1} {TICKETREF_2} {TICKETREF_3}");
}

TEST(CustomIdentifiers, ShapesTheSubsetDoesNotAllowAreRefusedWithAReason) {
    CURBLANE_REQUIRE(PII_NATIONAL_IDS);   // "gdpr" is a pack name
    EXPECT_NE(Why(Id("EmployeeId", "EMP-.*")).find("'.'"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "EMP-\\d+")).find("'+'"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "(EMP|MGR)-\\d{6}")).find("alternation"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "EMP-[^0-9]{6}")).find("negated"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "EMP-\\d{3")).find("not closed"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "EMP-\\w{6}")).find("escape"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "-EMP-\\d{6}")).find("start with a letter or a digit"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "E\\d{2}")).find("5 characters"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "")).find("empty"), std::string::npos);
    EXPECT_NE(Why(Id("EmployeeId", "EMP-\\d{40}-\\d{20}")).find("longer than"), std::string::npos);
    EXPECT_NE(Why(Id("Employee Id", "EMP-\\d{6}")).find("letters and digits"), std::string::npos);
    EXPECT_NE(Why(Id("1Employee", "EMP-\\d{6}")).find("starting with a letter"), std::string::npos);
    EXPECT_NE(Why(Id("Email", "EMP-\\d{6}")).find("built-in"), std::string::npos);
    EXPECT_NE(Why(Id("gdpr", "EMP-\\d{6}")).find("pack"), std::string::npos);
    pii::CustomIdentifier bad = Id("EmployeeId", "EMP-\\d{6}");
    bad.check = "crc32";
    EXPECT_NE(Why(bad).find("luhn"), std::string::npos);
    bad.check = "weighted";
    EXPECT_NE(Why(bad).find("weights"), std::string::npos);
}

TEST(CustomIdentifiers, ANameIsATypeLikeTheOthers) {
    json ids = json::array({{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}}});
    // `-Name` turns it off, "enabled": false leaves it for `+Name`
    EXPECT_EQ(Redacted(Engine(ids, {{"types", {"+Email", "-EmployeeId"}}}), "EMP-123456"), "EMP-123456");
    json off = json::array({{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}, {"enabled", false}}});
    EXPECT_EQ(Redacted(Engine(off), "EMP-123456"), "EMP-123456");
    EXPECT_EQ(Redacted(Engine(off, {{"types", {"+EmployeeId"}}}), "EMP-123456"), "{EMPLOYEEID_1}");
    // an operator by name
    GuardrailEngine masked = Engine(ids, {{"operators", {{"EmployeeId", {{"type", "mask"}, {"keep", 2}}}}}});
    EXPECT_EQ(Redacted(masked, "who is EMP-123456?"), "who is ***-****56?");
    // other types still work next to it
    GuardrailEngine both = Engine(ids);
    EXPECT_EQ(Redacted(both, "EMP-123456 wrote to a@example.com"), "{EMPLOYEEID_1} wrote to {EMAIL_1}");
}

TEST(CustomIdentifiers, WithSubstitutionTheStandInHasTheShapeAndPassesTheCheck) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    json def = {{"name", "AcctNo"}, {"pattern", "AC-\\d{9}"}, {"check", "luhn"}};
    GuardrailEngine e = Engine(json::array({def}), {{"substitute", true}});
    const Verdict v = e.Check(CheckContext::ForOutbound("Pay AC-000000018 now."));
    ASSERT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement.rfind("Pay AC-", 0), 0u) << v.replacement;
    EXPECT_NE(v.replacement, "Pay AC-000000018 now.");
    const std::string standin = v.replacement.substr(4, 12);
    EXPECT_EQ(standin.size(), 12u);
    EXPECT_EQ(standin.substr(0, 3), "AC-");
    std::string digits;
    for (char c : standin) if (c >= '0' && c <= '9') digits.push_back(c);
    ASSERT_EQ(digits.size(), 9u);
    EXPECT_TRUE(pii::detail::LuhnValid(digits)) << standin;
}

TEST(CustomIdentifiers, ThePolicyIsLinted) {
    const auto lint = [](const json& pii) { return Policy::Lint(json{{"checks", {{"pii", pii}}}}); };
    EXPECT_TRUE(lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}, {"words", {"employee"}}}}}, {"types", {"+EmployeeId"}}}).empty());
    const auto bad = lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", "EMP-.*"}}}}});
    ASSERT_EQ(bad.size(), 1u);
    EXPECT_NE(bad[0].find("identifiers[0]"), std::string::npos) << bad[0];
    EXPECT_FALSE(lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}, {"patern", "x"}}}}}).empty()) << "an unknown key";
    EXPECT_FALSE(lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", 5}}}}}).empty());
    EXPECT_FALSE(lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}},
                                        {{"name", "employeeid"}, {"pattern", "EMP-\\d{7}"}}}}}).empty()) << "defined twice";
    EXPECT_FALSE(lint({{"types", {"+NoSuchThing"}}}).empty()) << "a name nothing defines";
    EXPECT_TRUE(lint({{"identifiers", {{{"name", "EmployeeId"}, {"pattern", "EMP-\\d{6}"}}}}, {"operators", {{"EmployeeId", {{"type", "hash"}}}}}}).empty());
}

TEST(CustomIdentifiers, MatchingStaysLinearOnAdversarialText) {
    // many optional steps and long runs that almost match: the position set never grows past the pattern, so this is a scan, not a search
    pii::Config cfg;
    pii::CustomIdentifier id = Id("TicketRef", "[a-z]{1,10}-[a-z]{1,10}-\\d{1,10}", "word");
    id.words = {"ticket"};
    std::string error;
    ASSERT_TRUE(pii::AddIdentifier(cfg, id, &error)) << error;
    pii::Detector d(cfg);
    std::string text;
    for (int i = 0; i < 20000; ++i) text += "abcdefghijklmnopqrst-abcdefghijklmnopqrst-";
    const auto t0 = std::chrono::steady_clock::now();
    const auto found = d.Find(text);
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_TRUE(found.empty());
    EXPECT_LT(ms, 2000.0 * curblane_tests::kSlowBuild) << "a megabyte and a half of near-matches took " << ms << " ms";
    EXPECT_EQ(d.Find("ticket abc-def-123").size(), 1u);
}
