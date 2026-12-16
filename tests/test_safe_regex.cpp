// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The matcher behind JSON Schema's `pattern` (src/curblane/safe_regex.h): ECMAScript `test` semantics for the syntax
// schemas use, unsupported syntax reported, and no input that makes it run long.

#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include "safe_regex.h"

using curblane::detail::SafeRegex;

namespace {

bool Matches(const std::string& pattern, const std::string& text) {
    SafeRegex re(pattern);
    EXPECT_EQ(re.status(), SafeRegex::Status::kOk) << pattern << ": " << re.error();
    return re.Search(text) == SafeRegex::Result::kMatch;
}

SafeRegex::Status StatusOf(const std::string& pattern) { return SafeRegex(pattern).status(); }

}  // namespace

TEST(SafeRegex, MatchesAnywhereUnlessAnchored) {
    EXPECT_TRUE(Matches("abc", "xxabcxx"));
    EXPECT_FALSE(Matches("^abc", "xxabc"));
    EXPECT_TRUE(Matches("^abc$", "abc"));
    EXPECT_FALSE(Matches("^abc$", "abcd"));
    EXPECT_TRUE(Matches("", "anything"));
    EXPECT_TRUE(Matches("^$", ""));
}

TEST(SafeRegex, ClassesEscapesAndRanges) {
    EXPECT_TRUE(Matches("^[a-z0-9_]{3,16}$", "alice_1"));
    EXPECT_FALSE(Matches("^[a-z0-9_]{3,16}$", "A!"));
    EXPECT_FALSE(Matches("^[a-z0-9_]{3,16}$", "ab"));
    EXPECT_FALSE(Matches("^[a-z0-9_]{3,16}$", "abcdefghijklmnopq"));
    EXPECT_TRUE(Matches("^[^@]+@[^@]+$", "a@b.c"));
    EXPECT_FALSE(Matches("^[^@]+@[^@]+$", "not-an-email"));
    EXPECT_TRUE(Matches("^\\d{4}-\\d{2}-\\d{2}$", "2026-10-14"));
    EXPECT_FALSE(Matches("^\\d{4}-\\d{2}-\\d{2}$", "2026-1-14"));
    EXPECT_TRUE(Matches("^\\w+\\s\\w+$", "hello world"));
    EXPECT_TRUE(Matches("^[\\D]+$", "abc"));
    EXPECT_FALSE(Matches("^[\\D]+$", "a1c"));
    EXPECT_TRUE(Matches("^\\$\\d+\\.\\d\\d$", "$12.50"));
    EXPECT_TRUE(Matches("^[a-\\d]+$", "a-5"));             // Annex B: '-' before a class escape is literal
    EXPECT_TRUE(Matches("^\\u00e9t\\u00e9$", "\xC3\xA9t\xC3\xA9"));   // code points, not bytes
    EXPECT_TRUE(Matches("^.$", "\xE2\x82\xAC"));            // one code point, three bytes
    EXPECT_FALSE(Matches("^.$", "\n"));
}

TEST(SafeRegex, GroupsAlternationAndQuantifiers) {
    EXPECT_TRUE(Matches("^(?:cat|dog)s?$", "dogs"));
    EXPECT_FALSE(Matches("^(?:cat|dog)s?$", "cow"));
    EXPECT_TRUE(Matches("^(?<year>\\d{4})$", "2026"));
    EXPECT_TRUE(Matches("^(ab)+$", "ababab"));
    EXPECT_FALSE(Matches("^(ab)+$", "aba"));
    EXPECT_TRUE(Matches("^a{2,}$", "aaaa"));
    EXPECT_TRUE(Matches("^a*?b$", "aaab"));                 // lazy: the same yes/no answer
    EXPECT_TRUE(Matches("^x{a}$", "x{a}"));                 // a brace that is not a quantifier is a literal
    EXPECT_TRUE(Matches("^(|a)$", ""));
}

TEST(SafeRegex, UnsupportedSyntaxIsReportedNotGuessed) {
    EXPECT_EQ(StatusOf("(?=a)a"), SafeRegex::Status::kUnsupported);
    EXPECT_EQ(StatusOf("(?<!a)b"), SafeRegex::Status::kUnsupported);
    EXPECT_EQ(StatusOf("(a)\\1"), SafeRegex::Status::kUnsupported);
    EXPECT_EQ(StatusOf("\\p{L}"), SafeRegex::Status::kUnsupported);
    EXPECT_EQ(StatusOf("(abc"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("abc)"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("*a"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("a**"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("[z-a]"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("a{5,2}"), SafeRegex::Status::kInvalid);
    EXPECT_EQ(StatusOf("a{1001}"), SafeRegex::Status::kTooLarge);
    EXPECT_EQ(StatusOf("(a{1000}){1000}"), SafeRegex::Status::kTooLarge);   // expands past the instruction bound
    SafeRegex bad("(?=x)");
    EXPECT_EQ(bad.Search("x"), SafeRegex::Result::kNoMatch);   // a pattern that is not kOk never matches
}

// The patterns that make a backtracking engine run for seconds or forever finish here in time linear in the text.
TEST(SafeRegex, CatastrophicPatternsRunInLinearTime) {
    const std::string as(60000, 'a');
    const auto start = std::chrono::steady_clock::now();
    for (const char* p : {"^(a+)+$", "^(a|a)*$", "^(a|aa)+$", "(a*)*b", "^(\\w+\\s?)*$", "^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@)"}) {
        SafeRegex re(p);
        ASSERT_EQ(re.status(), SafeRegex::Status::kOk) << p << ": " << re.error();
        EXPECT_NE(re.Search(as + "!"), SafeRegex::Result::kMatch) << p;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    EXPECT_LT(ms, 5000 * curblane_tests::kSlowBuild) << "took " << ms << " ms";
}

TEST(SafeRegex, TextBeyondTheBoundIsTooLongNotAPass) {
    SafeRegex re("^a+$");
    EXPECT_EQ(re.Search(std::string(SafeRegex::kMaxTextCodePoints + 1, 'a')), SafeRegex::Result::kTooLong);
    EXPECT_EQ(re.Search(std::string(SafeRegex::kMaxTextCodePoints, 'a')), SafeRegex::Result::kMatch);
}

// --- spans (FindAll), the part the custom PII rules use -------------------------------------------------------------------------

namespace {

using Span = std::pair<std::size_t, std::size_t>;

std::vector<Span> Spans(const std::string& pattern, const std::string& text, SafeRegex::Options o = {}) {
    SafeRegex re(pattern, o);
    EXPECT_EQ(re.status(), SafeRegex::Status::kOk) << pattern << ": " << re.error();
    std::vector<SafeRegex::Match> found;
    re.FindAll(text, &found);
    std::vector<Span> out;
    for (const auto& m : found) out.emplace_back(m.begin, m.end);
    return out;
}

}  // namespace

TEST(SafeRegex, WordBoundaries) {
    EXPECT_TRUE(Matches("\\bcat\\b", "a cat."));
    EXPECT_FALSE(Matches("\\bcat\\b", "concat"));
    EXPECT_FALSE(Matches("\\bcat\\b", "cat_1"));
    EXPECT_TRUE(Matches("\\Bcat", "concat"));
    EXPECT_FALSE(Matches("\\Bcat", "cat"));
    EXPECT_EQ(StatusOf("\\b+"), SafeRegex::Status::kInvalid) << "a quantifier on a boundary";
}

TEST(SafeRegex, SpansAreLeftmostThenPreferred) {
    EXPECT_EQ(Spans("\\d+", "a1 22 333"), (std::vector<Span>{{1, 2}, {3, 5}, {6, 9}}));
    EXPECT_EQ(Spans("<.+>", "<a><b>"), (std::vector<Span>{{0, 6}})) << "greedy";
    EXPECT_EQ(Spans("<.+?>", "<a><b>"), (std::vector<Span>{{0, 3}, {3, 6}})) << "lazy";
    EXPECT_EQ(Spans("a|ab", "ab"), (std::vector<Span>{{0, 1}})) << "the first alternative, as in Perl, Python and ECMAScript";
    EXPECT_EQ(Spans("ab|a", "ab"), (std::vector<Span>{{0, 2}}));
    EXPECT_TRUE(Spans("x*", "abc").empty()) << "empty matches are not findings";
}

TEST(SafeRegex, SpansAreByteOffsetsOfTheText) {
    // "é" is two bytes: the number starts at byte 2 and the match is four bytes long
    EXPECT_EQ(Spans("\\d+", "\xC3\xA9" "1234"), (std::vector<Span>{{2, 6}}));
    EXPECT_EQ(Spans("\\d", "\xE2\x82\xAC" "5"), (std::vector<Span>{{3, 4}}));
}

TEST(SafeRegex, Options) {
    SafeRegex::Options i, s, m;
    i.ignore_case = true;
    s.dot_all = true;
    m.multiline = true;
    EXPECT_TRUE(Spans("abc", "ABC").empty());
    EXPECT_EQ(Spans("abc", "ABC", i), (std::vector<Span>{{0, 3}}));
    EXPECT_EQ(Spans("[^a]+", "aAbB", i), (std::vector<Span>{{2, 4}})) << "a negated class leaves out both cases";
    EXPECT_EQ(Spans("\xC3\xA9", "\xC3\x89", i), (std::vector<Span>{{0, 2}})) << "Latin-1";
    EXPECT_EQ(Spans("\xD0\xB6", "\xD0\x96", i), (std::vector<Span>{{0, 2}})) << "Cyrillic";
    EXPECT_EQ(Spans("a.c", "a\nc").size(), 0u);
    EXPECT_EQ(Spans("a.c", "a\nc", s), (std::vector<Span>{{0, 3}}));
    EXPECT_TRUE(Spans("^\\d+$", "12\n34").empty());
    EXPECT_EQ(Spans("^\\d+$", "12\n34", m), (std::vector<Span>{{0, 2}, {3, 5}}));
}

TEST(SafeRegex, SpansOfACatastrophicPatternAreLinear) {
    const std::string text(30000, 'a');
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(Spans("(a+)+b", text).empty());
    EXPECT_TRUE(Spans("(a|aa)+$b", text).empty());
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(ms, 2000.0 * curblane_tests::kSlowBuild) << "took " << ms << " ms";
}

TEST(SafeRegex, APatternThatRescansHitsTheWorkLimitInsteadOfRunningLong) {
    SafeRegex re("a.*b|a");   // every match re-reads the rest of the text
    ASSERT_EQ(re.status(), SafeRegex::Status::kOk);
    std::vector<SafeRegex::Match> found;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = re.FindAll(std::string(40000, 'a'), &found);
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_EQ(r, SafeRegex::Result::kTooLong);
    EXPECT_LT(ms, 5000.0 * curblane_tests::kSlowBuild) << "took " << ms << " ms";
}

TEST(SafeRegex, MatchLimit) {
    SafeRegex re("a");
    std::vector<SafeRegex::Match> found;
    EXPECT_EQ(re.FindAll(std::string(100, 'a'), &found, 7), SafeRegex::Result::kMatch);
    EXPECT_EQ(found.size(), 7u);
}

// Python's re.finditer is the reference: scripts/gen_regex_cases.py wrote the expected spans.
TEST(SafeRegex, SpansAgreeWithPython) {
    struct Case {
        const char* pattern;
        const char* flags;
        const char* text;
        std::vector<Span> spans;
    };
    static const std::vector<Case> cases = {
#include "data/safe_regex_cases.inc"
    };
    std::size_t checked = 0, skipped = 0;
    for (const Case& c : cases) {
        SafeRegex::Options o;
        for (const char* f = c.flags; *f; ++f) {
            if (*f == 'i') o.ignore_case = true;
            if (*f == 's') o.dot_all = true;
            if (*f == 'm') o.multiline = true;
        }
        SafeRegex re(c.pattern, o);
        if (re.status() != SafeRegex::Status::kOk) {   // e.g. a quantifier on a boundary, which Python allows and this reports
            ++skipped;
            continue;
        }
        std::vector<SafeRegex::Match> found;
        re.FindAll(c.text, &found);
        std::vector<Span> got;
        for (const auto& m : found) got.emplace_back(m.begin, m.end);
        EXPECT_EQ(got, c.spans) << "pattern " << c.pattern << " flags '" << c.flags << "' text '" << c.text << "'";
        ++checked;
    }
    std::cout << "[  cases   ] " << checked << " agree with Python, " << skipped << " refused by design\n";
    EXPECT_GT(checked, 700u);
    EXPECT_LT(skipped, 100u);
}
