// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The matcher behind JSON Schema's `pattern` (src/curblane/safe_regex.h): ECMAScript `test` semantics for the syntax
// schemas use, unsupported syntax reported, and no input that makes it run long.

#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>
#include <string>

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
    EXPECT_EQ(StatusOf("\\bword\\b"), SafeRegex::Status::kUnsupported);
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
