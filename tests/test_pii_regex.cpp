// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Rules a deployment defines with a full regular expression (`checks.pii.regexes`). The names are types for the whole process (64
// slots, shared with the identifiers), so the tests reuse a few.
#include "timing.h"
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <vector>

#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {

GuardrailEngine Engine(const json& regexes, json extra = json::object()) {
    json cfg = {{"outboundAction", "modify"}, {"regexes", regexes}};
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

pii::CustomRegex Rule(const char* name, const char* pattern, const char* standing = "") {
    pii::CustomRegex r;
    r.name = name;
    r.pattern = pattern;
    r.standing = standing;
    return r;
}

std::string Why(const pii::CustomRegex& r) {
    std::string why;
    if (pii::ValidateRegex(r, &why)) return {};
    return why;
}

}  // namespace

TEST(PiiRegex, AnAlternationAndARepeatThatAnIdentifierCannotSay) {
    // an identifier takes no `|` and no `+`
    GuardrailEngine e = Engine(json::array({{{"name", "StaffNo"}, {"pattern", "\\b(?:EMP|MGR)-\\d{4,8}\\b"}}}));
    EXPECT_EQ(Redacted(e, "Ask EMP-1234 and MGR-12345678 but not EMP-123 or XEMP-1234."),
              "Ask {STAFFNO_1} and {STAFFNO_2} but not EMP-123 or XEMP-1234.");
    GuardrailEngine plus = Engine(json::array({{{"name", "Handle"}, {"pattern", "@[a-z]+_[a-z0-9]+"}}}));
    EXPECT_EQ(Redacted(plus, "ping @anna_k2 and @bo_7"), "ping {HANDLE_1} and {HANDLE_2}");
}

TEST(PiiRegex, TheSpanIsWhatThePatternMatchesAndPositionsAreBytes) {
    pii::Config cfg;
    ASSERT_TRUE(pii::AddRegex(cfg, Rule("StaffNo", "EMP-\\d{4,8}")));
    pii::Detector det(cfg);
    const std::string text = "caf\xC3\xA9 EMP-12345 ok";
    const auto found = det.Find(text);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(text.substr(found[0].pos, found[0].len), "EMP-12345");
}

TEST(PiiRegex, StandingDecidesWhatAMatchIsWithoutAWord) {
    json strong = json::array({{{"name", "CaseNo"}, {"pattern", "CASE-\\d{5}"}, {"standing", "strong"}}});
    json weak = json::array({{{"name", "CaseNo"}, {"pattern", "CASE-\\d{5}"}, {"standing", "weak"}}});
    EXPECT_EQ(Redacted(Engine(strong), "see CASE-12345"), "see {CASENO_1}");
    // a weak match is below a policy that asks for medium
    EXPECT_EQ(Redacted(Engine(weak, {{"minConfidence", "medium"}}), "see CASE-12345"), "see CASE-12345");
}

TEST(PiiRegex, StandingWordNeedsAWordBeforeIt) {
    json rule = json::array({{{"name", "TaxRef"}, {"pattern", "\\b\\d{8}\\b"}, {"words", {"tax ref", "utr"}}, {"standing", "word"}}});
    GuardrailEngine e = Engine(rule);
    EXPECT_EQ(Redacted(e, "UTR 20481735 on file"), "UTR {TAXREF_1} on file");
    EXPECT_EQ(Redacted(e, "Tax ref: 20481735"), "Tax ref: {TAXREF_1}");
    EXPECT_EQ(Redacted(e, "The order total was 20481735 yen."), "The order total was 20481735 yen.");
    // a four digit number is in ordinary text (a year, a room), so without "word" the rule is refused
    EXPECT_NE(Why(Rule("TaxRef", "\\b\\d{4}\\b")).find("ordinary text"), std::string::npos);
}

TEST(PiiRegex, FlagsAreExplicit) {
    GuardrailEngine plain = Engine(json::array({{{"name", "StaffNo"}, {"pattern", "emp-\\d{4,8}"}}}));
    EXPECT_EQ(Redacted(plain, "EMP-12345 emp-12345"), "EMP-12345 {STAFFNO_1}");
    GuardrailEngine ci = Engine(json::array({{{"name", "StaffNo"}, {"pattern", "emp-\\d{4,8}"}, {"ignoreCase", true}}}));
    EXPECT_EQ(Redacted(ci, "EMP-12345 emp-12345"), "{STAFFNO_1} {STAFFNO_2}");
    GuardrailEngine ml = Engine(json::array({{{"name", "Whole"}, {"pattern", "^PIN:\\d{6}$"}, {"multiline", true}}}));
    EXPECT_EQ(Redacted(ml, "x\nPIN:123456\ny"), "x\n{WHOLE_1}\ny");
    GuardrailEngine one = Engine(json::array({{{"name", "Whole"}, {"pattern", "^PIN:\\d{6}$"}}}));
    EXPECT_EQ(Redacted(one, "x\nPIN:123456\ny"), "x\nPIN:123456\ny");
}

TEST(PiiRegex, ANameIsATypeLikeTheOthers) {
    json rule = json::array({{{"name", "StaffNo"}, {"pattern", "EMP-\\d{4,8}"}}});
    EXPECT_EQ(Redacted(Engine(rule, {{"types", {"+Email", "-StaffNo"}}}), "EMP-123456"), "EMP-123456");
    json off = json::array({{{"name", "StaffNo"}, {"pattern", "EMP-\\d{4,8}"}, {"enabled", false}}});
    EXPECT_EQ(Redacted(Engine(off), "EMP-123456"), "EMP-123456");
    EXPECT_EQ(Redacted(Engine(off, {{"types", {"+StaffNo"}}}), "EMP-123456"), "{STAFFNO_1}");
}

TEST(PiiRegex, ItRunsAlongsideTheBuiltInTypesAndTheIdentifiers) {
    GuardrailEngine e = Engine(json::array({{{"name", "StaffNo"}, {"pattern", "\\b(?:EMP|MGR)-\\d{4,8}\\b"}}}));
    EXPECT_EQ(Redacted(e, "mail bob@example.com about EMP-1234"), "mail {EMAIL_1} about {STAFFNO_1}");
}

TEST(PiiRegex, MatchesInTheMiddleOfALongTextAndAtThePieceBoundariesAreEachFoundOnce) {
    pii::Config cfg;
    ASSERT_TRUE(pii::AddRegex(cfg, Rule("StaffNo", "EMP-\\d{6}")));
    pii::Detector det(cfg);
    // the text is searched in pieces of 32 KB that overlap by 2 KB, so a piece ends at 32768 and the next one's matches start at
    // 30720 (then 61424, 92128): put a match on, before and after each of those, and across the end of a piece
    std::string text(100 * 1024, '.');
    std::vector<std::size_t> at = {0, text.size() - 10};
    for (const std::size_t base : {std::size_t{30720}, std::size_t{61424}, std::size_t{92128}, std::size_t{32768}}) {
        for (const int d : {-14, -9, -5, -1, 0, 1, 5}) at.push_back(base + static_cast<std::size_t>(d + 20));
    }
    std::sort(at.begin(), at.end());
    std::vector<std::size_t> placed;   // kept apart
    for (const std::size_t p : at) if (placed.empty() || p >= placed.back() + 12) placed.push_back(p);
    for (const std::size_t p : placed) text.replace(p, 10, "EMP-123456");
    const auto found = det.Find(text);
    ASSERT_EQ(found.size(), placed.size());
    for (std::size_t i = 0; i < found.size(); ++i) {
        EXPECT_EQ(found[i].pos, placed[i]);
        EXPECT_EQ(found[i].len, 10u);
    }
}

TEST(PiiRegex, AWordBoundaryAtThePieceStartLooksAtTheCharacterBeforeIt) {
    pii::Config cfg;
    ASSERT_TRUE(pii::AddRegex(cfg, Rule("StaffNo", "\\bEMP-\\d{6}\\b")));
    pii::Detector det(cfg);
    // "XEMP-123456" is not a match, wherever it falls
    std::string text(70000, '.');
    for (const std::size_t p : {std::size_t{30700}, std::size_t{30720}, std::size_t{32768 - 2048}, std::size_t{32768 - 2047}}) text.replace(p, 11, "XEMP-123456");
    EXPECT_TRUE(det.Find(text).empty());
}

TEST(PiiRegex, AnEveryDayPatternCannotRunLong) {
    pii::Config cfg;
    ASSERT_TRUE(pii::AddRegex(cfg, Rule("Nested", "(?:a+)+b!", "strong")));
    pii::Detector det(cfg);
    const std::string text(50000, 'a');
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(det.Find(text).empty());
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(ms, 3000.0 * curblane_tests::kSlowBuild) << "took " << ms << " ms";
}

TEST(PiiRegex, ARuleThatCannotFinishSaysSo) {
    pii::Config cfg;
    ASSERT_TRUE(pii::AddRegex(cfg, Rule("Rescans", "x.*y|x", "strong")));
    pii::Detector det(cfg);
    bool failed = false;
    det.Find(std::string(30000, 'x'), std::nullopt, nullptr, &failed);
    EXPECT_TRUE(failed);
}

TEST(PiiRegex, ARuleIsRefusedWithAReason) {
    CURBLANE_REQUIRE(PII_NATIONAL_IDS);   // "gdpr" is a pack name
    EXPECT_NE(Why(Rule("StaffNo", "(?=EMP)EMP-\\d{4}")).find("lookahead"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "(EMP)-\\d{4}\\1")).find("backreference"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "\\d+")).find("ordinary text"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "(EMP")).find("pattern"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "")).find("empty"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "x*")).find("empty text"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", std::string(5000, 'a').c_str())).find("longer than"), std::string::npos);
    EXPECT_NE(Why(Rule("Staff No", "EMP-\\d{4}")).find("letters and digits"), std::string::npos);
    EXPECT_NE(Why(Rule("Email", "EMP-\\d{4}")).find("built-in"), std::string::npos);
    EXPECT_NE(Why(Rule("gdpr", "EMP-\\d{4}")).find("pack"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "EMP-\\d{4}", "word")).find("words"), std::string::npos);
    EXPECT_NE(Why(Rule("StaffNo", "EMP-\\d{4}", "sure")).find("strong, medium"), std::string::npos);
    EXPECT_EQ(Why(Rule("StaffNo", "EMP-\\d{4}")), "");
}

TEST(PiiRegex, ThePolicyIsLinted) {
    const auto lint = [](const json& pii) { return Policy::Lint(json{{"checks", {{"pii", pii}}}}); };
    EXPECT_TRUE(lint({{"regexes", {{{"name", "StaffNo"}, {"pattern", "\\b(?:EMP|MGR)-\\d{4,8}\\b"}}}}, {"types", {"+StaffNo"}}}).empty());
    const auto bad = lint({{"regexes", {{{"name", "StaffNo"}, {"pattern", "(?=a)b{3}"}}}}});
    ASSERT_FALSE(bad.empty());
    EXPECT_NE(bad[0].find("regexes[0]"), std::string::npos);
    EXPECT_NE(bad[0].find("left out"), std::string::npos);
    EXPECT_FALSE(lint({{"regexes", {{{"name", "StaffNo"}, {"pattern", "EMP-\\d{4}"}, {"patern", "x"}}}}}).empty()) << "an unknown key";
    EXPECT_FALSE(lint({{"regexes", {{{"name", "StaffNo"}, {"pattern", "EMP-\\d{4}"}, {"ignoreCase", "yes"}}}}}).empty()) << "a wrong type";
    EXPECT_FALSE(lint({{"regexes", {{{"name", "StaffNo"}, {"pattern", "EMP-\\d{4}"}}, {{"name", "StaffNo"}, {"pattern", "MGR-\\d{4}"}}}}}).empty())
        << "a name used twice";
}
