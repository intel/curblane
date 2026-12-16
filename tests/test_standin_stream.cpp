// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// entity::StandInStream: a text fed in any pieces restores to what SubstitutionMap::Restore gives for the whole, and to what the
// Python and JS restore code gives (tests/standin_vectors.json is the one set of cases all three run).
#include <gtest/gtest.h>

#include <algorithm>
#include <fstream>
#include <random>
#include <sstream>

#include <nlohmann/json.hpp>

#include "curblane/entity.h"

namespace {

using curblane::entity::StandInStream;
using curblane::entity::Substitution;
using curblane::entity::SubstitutionMap;
using curblane::entity::Type;

struct Vectors {
    std::vector<Substitution> entries;
    struct Case { std::string name, text, restored; };
    std::vector<Case> cases;
};

const Vectors& Load() {
    static const Vectors v = [] {
        std::ifstream in(std::string(CURBLANE_SOURCE_DIR) + "/tests/standin_vectors.json", std::ios::binary);
        EXPECT_TRUE(in.good()) << "tests/standin_vectors.json";
        const auto j = nlohmann::json::parse(in);
        Vectors out;
        for (const auto& e : j.at("entries")) {
            Type t = Type::kEmail;
            curblane::entity::ParseType(e.at("type").get<std::string>(), &t);
            out.entries.push_back({t, e.at("original").get<std::string>(), e.at("surrogate").get<std::string>()});
        }
        for (const auto& c : j.at("cases"))
            out.cases.push_back({c.at("name").get<std::string>(), c.at("text").get<std::string>(), c.at("restored").get<std::string>()});
        return out;
    }();
    return v;
}

// feed `text` in the pieces `cuts` marks (byte offsets, ascending) and return what comes out
std::string Stream(const SubstitutionMap& map, const std::string& text, const std::vector<std::size_t>& cuts, std::size_t* max_held = nullptr) {
    StandInStream s(map);
    std::string out;
    std::size_t from = 0, fed = 0, passed = 0;
    const auto take = [&](const std::vector<StandInStream::Segment>& segments) {
        for (const auto& seg : segments) {
            out += seg.standin ? seg.standin->original : seg.text;
            passed += seg.text.size();
        }
        if (max_held) *max_held = std::max(*max_held, fed - passed);
    };
    for (std::size_t cut : cuts) {
        fed = cut;
        take(s.Write(std::string_view(text).substr(from, cut - from)));
        from = cut;
    }
    fed = text.size();
    take(s.Write(std::string_view(text).substr(from)));
    take(s.End());
    return out;
}

std::size_t LongestStandIn(const Vectors& v) {
    std::size_t n = 0;
    for (const auto& e : v.entries) n = std::max(n, e.surrogate.size());
    return n;
}

}  // namespace

TEST(StandInStream, EveryCaseRestoresAsTheWholeTextDoes) {
    const Vectors& v = Load();
    const SubstitutionMap map(v.entries);
    ASSERT_FALSE(v.cases.empty());
    for (const auto& c : v.cases) {
        EXPECT_EQ(map.Restore(c.text), c.restored) << c.name;
        EXPECT_EQ(Stream(map, c.text, {}), c.restored) << c.name;
    }
}

TEST(StandInStream, AnyTwoPiecesGiveTheSameAnswerEvenInsideACharacter) {
    const Vectors& v = Load();
    const SubstitutionMap map(v.entries);
    for (const auto& c : v.cases)
        for (std::size_t cut = 0; cut <= c.text.size(); ++cut)
            ASSERT_EQ(Stream(map, c.text, {cut}), c.restored) << c.name << " cut at " << cut;
}

TEST(StandInStream, AnyThreePiecesAndOneByteAtATime) {
    const Vectors& v = Load();
    const SubstitutionMap map(v.entries);
    for (const auto& c : v.cases) {
        for (std::size_t a = 0; a <= c.text.size(); ++a)
            for (std::size_t b = a; b <= c.text.size(); ++b)
                ASSERT_EQ(Stream(map, c.text, {a, b}), c.restored) << c.name << " cuts at " << a << "," << b;
        std::vector<std::size_t> every;
        for (std::size_t i = 1; i < c.text.size(); ++i) every.push_back(i);
        EXPECT_EQ(Stream(map, c.text, every), c.restored) << c.name << " byte by byte";
    }
}

TEST(StandInStream, RandomChunkingsOfOneLongTextAndNeverMoreHeldBackThanTheLongestStandIn) {
    const Vectors& v = Load();
    const SubstitutionMap map(v.entries);
    std::string text, expected;
    for (int round = 0; round < 3; ++round)
        for (const auto& c : v.cases) { text += c.text + " "; expected += c.restored + " "; }
    std::mt19937 rng(12345);
    for (int trial = 0; trial < 300; ++trial) {
        std::vector<std::size_t> cuts;
        for (std::size_t at = 1 + rng() % 9; at < text.size(); at += 1 + rng() % 25) cuts.push_back(at);
        std::size_t held = 0;
        ASSERT_EQ(Stream(map, text, cuts, &held), expected) << "trial " << trial;
        EXPECT_LE(held, LongestStandIn(v)) << "trial " << trial;
    }
}

TEST(StandInStream, ASegmentSaysWhichStandInItWas) {
    const Vectors& v = Load();
    const SubstitutionMap map(v.entries);
    StandInStream s(map);
    auto segments = s.Write("Mail user.x4dncl@example.org now.");
    for (auto& seg : s.End()) segments.push_back(seg);
    bool found = false;
    for (const auto& seg : segments)
        if (seg.standin) {
            found = true;
            EXPECT_EQ(seg.text, "user.x4dncl@example.org");
            EXPECT_EQ(seg.standin->original, "alex.morgan@example.com");
        }
    EXPECT_TRUE(found);
}

TEST(StandInStream, EntriesAddedBetweenChunksAndInABaseMapAreUsed) {
    SubstitutionMap base;
    base.Add({Type::kEmail, "a@example.com", "{Email_1}"});
    SubstitutionMap map = SubstitutionMap::Over(base);
    StandInStream s(map);
    std::string out = s.RestoreChunk("first {Email_1} and {Em");
    map.Add({Type::kPhoneNumber, "+45 1234 5678", "{PhoneNumber_1}"});   // a new stand-in arrives while the answer streams
    out += s.RestoreChunk("ail_1} then {PhoneNumber_1}");
    out += s.RestoreEnd();
    EXPECT_EQ(out, "first a@example.com and a@example.com then +45 1234 5678");
}

TEST(StandInStream, ATextWithNoStandInsPassesStraightThrough) {
    const SubstitutionMap empty;
    StandInStream s(empty);
    EXPECT_EQ(s.RestoreChunk("no stand-ins, "), "no stand-ins, ");
    EXPECT_EQ(s.RestoreChunk("so nothing is held"), "so nothing is held");
    EXPECT_EQ(s.RestoreEnd(), "");
}

TEST(StandInStream, ASegmentStaysValidWhenTheMapGrowsAfterIt) {
    SubstitutionMap map;
    map.Add({Type::kEmail, "a@example.com", "{Email_1}"});
    StandInStream s(map);
    auto segments = s.Write("hello {Email_1} ");
    for (auto& seg : s.End()) segments.push_back(seg);
    for (int i = 2; i < 2000; ++i)   // reallocates the map's entries many times over
        map.Add({Type::kEmail, "u" + std::to_string(i) + "@example.com", "{Email_" + std::to_string(i) + "}"});
    bool found = false;
    for (const auto& seg : segments)
        if (seg.standin) {
            found = true;
            EXPECT_EQ(seg.standin->original, "a@example.com");
            EXPECT_EQ(seg.standin->surrogate, "{Email_1}");
        }
    EXPECT_TRUE(found);
}
