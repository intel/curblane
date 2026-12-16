// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The scanner with every type on, defined identifiers included, against generated text: what comes back is always well formed (inside the
// text, in order, not overlapping), redaction and stand-ins put back exactly, and the time is linear on the inputs that cost a naive
// scanner the most (long runs of digits, separators, dots, brackets, UTF-8, repeated prefixes).
#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>

#include "curblane/pii.h"
#include "test_features.h"

using namespace curblane::pii;

namespace {

struct Rng {
    std::uint64_t x;
    std::uint64_t Next() { x ^= x >> 12; x ^= x << 25; x ^= x >> 27; return x * 0x2545F4914F6CDD1DULL; }
    std::size_t Below(std::size_t n) { return static_cast<std::size_t>(Next() >> 11) % n; }
};

Config Everything() {
    Config c;
    c.enabled.set();
    for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
    c.surrogate_key = "fuzz";
    CustomIdentifier id;
    id.name = "FuzzId";
    id.pattern = "FZ-[0-9A-F]{3,8}-\\d{2}";
    AddIdentifier(c, id);
    CustomIdentifier word;
    word.name = "FuzzWord";
    word.pattern = "[a-z]{1,10}-[a-z]{1,10}-\\d{1,10}";
    word.standing = "word";
    word.words = {"ticket"};
    AddIdentifier(c, word);
    return c;
}

const char* const kPieces[] = {
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "00", "11", "123", "4111 1111 1111 1111", "111.444.777-35", "756.1234.5678.97", "A", "B", "Z", "X", "k",
    "DE", "IT", "GODE561231GR8", "\xC3\x91", "\xC3\xB1", "&", "-", "-", ".", ".", ",", ":", "/", "(", ")", "[", "]", " ", " ", " ", "\n", "@", "#",
    "http://", "https://", "www.", "example.com", "ftp://", "tel", "phone", "born", "CPF", "RUT", "IBAN", "DE89 3704 0044 0532 0130 00", "ticket", "FZ-", "FZ-AB12-34",
    "1 Jan 1990", "14 de marzo de 1987", "passport", "N\xC2\xBA", "\xE2\x82\xAC", "\xE4\xB8\xAD", "\xD0\x95\xD0\x93\xD0\x9D", "::", "2001:db8::1", "192.168.0.1", "00:1A:2B:3C:4D:5E",
};

std::string Text(Rng& r, std::size_t pieces) {
    std::string s;
    for (std::size_t i = 0; i < pieces; ++i) s += kPieces[r.Below(sizeof(kPieces) / sizeof(kPieces[0]))];
    return s;
}

}  // namespace

TEST(PiiFuzz, MatchesAreInsideTheTextInOrderAndDoNotOverlapAndEverythingRoundTrips) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const Detector d(Everything());
    Rng r{0x9E3779B97F4A7C15ULL};
    for (int round = 0; round < 3000; ++round) {
        const std::string text = Text(r, 1 + r.Below(120));
        const auto matches = d.Find(text);
        std::size_t end = 0;
        for (const Match& m : matches) {
            ASSERT_GT(m.len, 0u) << text;
            ASSERT_GE(m.pos, end) << "overlap or out of order in: " << text;
            ASSERT_LE(m.pos + m.len, text.size()) << text;
            end = m.pos + m.len;
        }
        SubstitutionMap map;
        const std::string out = d.Substitute(text, map, nullptr);
        // A stand-in directly against a letter or digit ("...comDE7": the address ends where its top-level domain does) is not put back, so
        // that a stand-in that happens to appear inside a longer word is never replaced; every other one is.
        bool glued = false;
        const auto alnum = [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'); };
        for (const Match& m : matches) glued = glued || (m.pos > 0 && alnum(text[m.pos - 1])) || (m.pos + m.len < text.size() && alnum(text[m.pos + m.len]));
        if (!glued) { ASSERT_EQ(map.Restore(out), text) << "round trip failed for: " << text << "\n -> " << out; }
        std::vector<Match> redacted;
        (void)d.Redact(text, &redacted);
        ASSERT_EQ(redacted.size(), matches.size());
    }
}

TEST(PiiFuzz, TheInputsThatCostAnaiveScannerTheMostTakeTimeProportionalToTheirLength) {
    const Detector d(Everything());
    // A Debug build is 30 times slower here (checked iterators, no inlining): a quarter of the input, and the wider limit.
    const std::size_t size = (1u << 20) / (curblane_tests::kSlowBuild > 1 ? 4u : 1u);
    const struct { const char* name; std::string unit; } cases[] = {
        {"digits", "1234567890"}, {"digit groups", "123-45-6789 "}, {"dots", "a.b.c."}, {"hex pairs", "3C:22:FB:"}, {"ampersands", "&"},
        {"n-tildes", "\xC3\x91"}, {"scheme starts", "http://-/"}, {"www starts", "www.a."}, {"closing brackets", ")"}, {"prefixes", "FZ-"},
        {"words", "ticket abc-def-"}, {"spaces and digits", "1 "}, {"letters then digits", "AB12"}, {"dashes", "-"}, {"IPv6 colons", "1:2:3:4:"},
        {"slashes", "1/2/"}, {"colons", ":"}, {"hex and colon", "ab:"}, {"mac dashes", "00-1A-2B-"}, {"cisco dots", "ab12.cd34."}, {"dotted quads", "1.2.3."},
        {"at signs", "a@"}, {"email dots", "a.b@c."}, {"slashes and dots", "/./"}, {"parentheses", "(1)"}, {"base58", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"}, {"0x", "0x"},
        {"plus digits", "+1 "}, {"email at", "x@x"}, {"card spaces", "4111 1111 1111 111"}, {"phone groups", "12 34 56 "}, {"dates", "1/2/3 "}, {"iban", "DE89 3704 "},
        {"short words", "a b "}, {"underscores", "_a_"}, {"percent", "%41"}, {"born words", "born 1 "}, {"obfuscated at", " at "}, {"obfuscated dot", " dot "}, {"multibyte", "\xE4\xB8\xAD"}, {"months", "14 mar "},
    };
    for (const auto& c : cases) {
        std::string text;
        while (text.size() < size) text += c.unit;
        const auto t0 = std::chrono::steady_clock::now();
        (void)d.Find(text);
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        EXPECT_LT(ms, 4000.0 * curblane_tests::kSlowBuild) << c.name << ": " << ms << " ms for " << size / 1024 << " KB";
    }
}
