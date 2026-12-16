// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The credential scanner (secret_scan.h): what it finds, that it agrees with the regular expressions it replaced, and
// that no input can overflow the stack.

#include <gtest/gtest.h>

#include <chrono>
#include <regex>
#include <string>

#include "curblane/guardrail_engine.h"
#include "secret_scan.h"
#include "test_features.h"

using namespace curblane;
using curblane::detail::FindSecretTypes;

namespace {

bool Has(const std::vector<std::string>& v, const char* type) {
    return std::find(v.begin(), v.end(), type) != v.end();
}

// The seven regular expressions the scanner replaced, kept here as the oracle for the differential test below.
// They are only ever run on short strings: on a long run libstdc++'s executor recurses once per character.
struct Rule { const char* type; const char* pattern; };
const Rule kOracle[] = {
    {"OpenAIKey",    R"(sk-(?:proj-)?[A-Za-z0-9_-]{20,})"},
    {"AWSAccessKey", R"((?:AKIA|ASIA)[A-Z0-9]{16})"},
    {"GitHubToken",  R"(gh[pousr]_[A-Za-z0-9]{36,})"},
    {"SlackToken",   R"(xox[baprs]-[A-Za-z0-9-]{10,})"},
    {"BearerToken",  R"([Aa]uthorization\s*:\s*[Bb]earer\s+[A-Za-z0-9._~+/-]{12,}=*)"},
    {"PrivateKey",   R"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"},
    {"EnvSecret",    R"([A-Z0-9_]{0,64}(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY)[A-Z0-9_]{0,64}\s*[=:]\s*\S{6,})"},
};

std::vector<std::string> Oracle(const std::string& text) {
    static const std::vector<std::pair<std::string, std::regex>> compiled = [] {
        std::vector<std::pair<std::string, std::regex>> out;
        for (const auto& r : kOracle) out.emplace_back(r.type, std::regex(r.pattern, std::regex::ECMAScript));
        return out;
    }();
    std::vector<std::string> hits;
    for (const auto& [type, re] : compiled) if (std::regex_search(text, re)) hits.push_back(type);
    return hits;
}

}  // namespace

TEST(Secrets, EachShapeIsFound) {
    EXPECT_TRUE(Has(FindSecretTypes("key sk-abcdefghijklmnopqrstuvwx here"), "OpenAIKey"));
    EXPECT_TRUE(Has(FindSecretTypes("key sk-proj-abcdefghijklmnopqrstuvwx here"), "OpenAIKey"));
    EXPECT_TRUE(Has(FindSecretTypes("AKIAIOSFODNN7EXAMPLE"), "AWSAccessKey"));
    EXPECT_TRUE(Has(FindSecretTypes("ASIAIOSFODNN7EXAMPLE"), "AWSAccessKey"));
    EXPECT_TRUE(Has(FindSecretTypes("ghp_0123456789abcdefghijklmnopqrstuvwxyz"), "GitHubToken"));
    EXPECT_TRUE(Has(FindSecretTypes("xoxb-1234567890-abcdef"), "SlackToken"));
    EXPECT_TRUE(Has(FindSecretTypes("Authorization: Bearer abcdef0123456789xyz"), "BearerToken"));
    EXPECT_TRUE(Has(FindSecretTypes("authorization :\n  bearer   abcdef0123456789xyz=="), "BearerToken"));
    EXPECT_TRUE(Has(FindSecretTypes("-----BEGIN RSA PRIVATE KEY-----"), "PrivateKey"));
    EXPECT_TRUE(Has(FindSecretTypes("-----BEGIN PRIVATE KEY-----"), "PrivateKey"));
    EXPECT_TRUE(Has(FindSecretTypes("MY_SERVICE_API_KEY = abcdef123456"), "EnvSecret"));
    EXPECT_TRUE(Has(FindSecretTypes("DB_PASSWORD: hunter2hunter2"), "EnvSecret"));
    EXPECT_TRUE(Has(FindSecretTypes("AWS_ACCESS_KEY=abcdefgh"), "EnvSecret"));
}

TEST(Secrets, NearMissesAreLeftAlone) {
    for (const char* s : {"sk-short", "AKIA123", "ghp_tooshort", "xoxb-short", "Authorization: Bearer short",
                          "-----BEGIN CERTIFICATE-----", "API_KEY=abc", "token = abcdefghi", "SECRET", "just a normal sentence"})
        EXPECT_TRUE(FindSecretTypes(s).empty()) << s;
}

TEST(Secrets, ASessionCookieIsAHeaderWithALongValue) {
    EXPECT_TRUE(Has(FindSecretTypes("Cookie: sessionid=9f8e7d6c5b4a39281706f5e4d3c2b1a0"), "SessionCookie"));
    EXPECT_TRUE(Has(FindSecretTypes("Set-Cookie: user_session=zx9w2y7k8q4m1n3p5r; Path=/; HttpOnly; Secure"), "SessionCookie"));
    EXPECT_TRUE(Has(FindSecretTypes("cookie : theme=dark; lang=en; sid=0123456789abcdef0123"), "SessionCookie"));
    EXPECT_TRUE(Has(FindSecretTypes("GET / HTTP/1.1\r\nCookie:  a=1;b=2; token=abcdefghijklmnop\r\n"), "SessionCookie"));
    for (const char* s : {"Cookie: theme=dark", "Set-Cookie: lang=en; Path=/", "Cookie: sid=short123456789", "mycookie: sid=0123456789abcdef0123",
                          "Cookie: chocolate chip", "Cookie: =0123456789abcdef0123", "document.cookie = 'sid=0123456789abcdef0123'"})
        EXPECT_FALSE(Has(FindSecretTypes(s), "SessionCookie")) << s;
}

TEST(Secrets, TypesComeOutOnceAndInAFixedOrder) {
    const auto v = FindSecretTypes("TOKEN=abcdefgh AKIAIOSFODNN7EXAMPLE sk-abcdefghijklmnopqrstuvwx AKIAIOSFODNN7EXAMPLE");
    ASSERT_EQ(v.size(), 3u);
    EXPECT_EQ(v[0], "OpenAIKey");
    EXPECT_EQ(v[1], "AWSAccessKey");
    EXPECT_EQ(v[2], "EnvSecret");
}

// Differential test: random strings built from the fragments that matter must give the same answer as the regexes.
TEST(Secrets, AgreesWithTheRegularExpressionsItReplaced) {
    static const char* const kFragments[] = {
        "sk-", "sk-proj-", "AKIA", "ASIA", "gh", "ghp_", "ghx_", "xox", "xoxb-", "xoxz-", "Authorization", "authorization",
        "Bearer", "bearer", ":", "=", " ", "  ", "\n", "\t", "-----BEGIN ", "RSA ", "EC ", "PRIVATE KEY-----", "PGP ",
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "API_KEY_X", "ACCESS_KEY", "_", "MY_", "A", "Z",
        "0", "9", "abcdefghijklmnopqrst", "ABCDEFGHIJKLMNOP", "0123456789", "abcdef", "x", "~", ".", "/", "+", "-",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOP"};
    const std::size_t n = sizeof(kFragments) / sizeof(kFragments[0]);
    unsigned long long seed = 88172645463325252ULL;
    const auto next = [&](std::size_t bound) {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        return static_cast<std::size_t>(seed % bound);
    };
    int positives = 0;
    for (int round = 0; round < 40000; ++round) {
        std::string text;
        for (int k = static_cast<int>(next(10)) + 1; k > 0; --k) text += kFragments[next(n)];
        const auto expected = Oracle(text);
        const auto got = FindSecretTypes(text);
        ASSERT_EQ(got, expected) << "text: " << ::testing::PrintToString(text);
        positives += !expected.empty();
    }
    EXPECT_GT(positives, 500) << "the fuzz found too few secrets to mean anything";
}

// The reason it exists: a long run must not be able to overflow the stack, on any platform.
TEST(Secrets, ALongRunIsLinearAndCannotOverflowTheStack) {
    const auto timed = [](const std::string& text) {
        const auto t0 = std::chrono::steady_clock::now();
        const auto found = FindSecretTypes(text);
        return std::make_pair(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(), found);
    };
    const std::size_t N = 2000000;
    for (const char* prefix : {"API_KEY=", "sk-", "ghp_", "xoxb-", "Authorization: Bearer ", "AKIA", "TOKEN : ", "SECRET"}) {
        const auto [secs, found] = timed(std::string(prefix) + std::string(N, 'a'));
        EXPECT_LT(secs, 1.0) << prefix;
    }
    // many keywords sharing one very long run of spaces
    std::string spaces;
    for (int i = 0; i < 20000; ++i) spaces += "SECRETTOKEN" + std::string(60, ' ');
    EXPECT_LT(timed(spaces).first, 1.0);
}

TEST(Secrets, ALongRunThroughExfilEscalates) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    // and through the engine, on the tool_call rail where exfil reads them
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    CheckContext c;
    c.checkpoint = Checkpoint::kToolCall;
    c.tool_name = "web-search";
    c.args = nlohmann::json{{"query", "API_KEY=" + std::string(Policy::kHardMaxScanChars, 'a')}};
    EXPECT_EQ(e.Check(c).action, Action::kEscalate);   // found, and the process is still alive
}
