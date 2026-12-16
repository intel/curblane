// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Entities no shape or checksum identifies (people, addresses, places): the new types, the recogniser seam a language model
// plugs into, and the stand-ins for them.
#include <gtest/gtest.h>

#include <atomic>

#include "curblane/pii.h"
#include "test_features.h"

using namespace curblane::pii;

namespace {

std::bitset<kTypeCount> PackTypes_(const char* name) {
    std::bitset<kTypeCount> b;
    PackTypes(name, &b);
    return b;
}

// A stand-in for a model: finds the given needles as `type`.
Recogniser Finds(std::vector<std::pair<std::string, Type>> needles, Confidence c = Confidence::kStrong) {
    return [needles = std::move(needles), c](std::string_view text) {
        std::vector<Match> out;
        for (const auto& [needle, type] : needles)
            for (std::size_t at = text.find(needle); at != std::string_view::npos; at = text.find(needle, at + 1))
                out.push_back({at, needle.size(), type, c});
        return out;
    };
}

}  // namespace

TEST(EntityTypes, HaveNamesAFieldHintAndAPack) {
    for (Type t : {Type::kPerson, Type::kAddress, Type::kLocation}) {
        Type back;
        ASSERT_TRUE(ParseType(TypeName(t), &back));
        EXPECT_EQ(back, t);
    }
    EXPECT_STREQ(TypeName(Type::kPerson), "Person");
    EXPECT_EQ(TypeForFieldName("customer_name"), Type::kPerson);
    EXPECT_EQ(TypeForFieldName("firstName"), Type::kPerson);
    EXPECT_EQ(TypeForFieldName("homeAddress"), Type::kAddress);
    EXPECT_EQ(TypeForFieldName("city"), Type::kLocation);

    std::bitset<kTypeCount> names;
    ASSERT_TRUE(PackTypes("names", &names));
    EXPECT_TRUE(names[static_cast<std::size_t>(Type::kPerson)]);
    EXPECT_TRUE(names[static_cast<std::size_t>(Type::kAddress)]);
    EXPECT_FALSE(names[static_cast<std::size_t>(Type::kLocation)]);   // only a recogniser finds those
    EXPECT_FALSE(DefaultTypes()[static_cast<std::size_t>(Type::kPerson)]) << "names are opt-in";
    std::bitset<kTypeCount> all;
    PackTypes("all", &all);
    EXPECT_TRUE(all[static_cast<std::size_t>(Type::kLocation)]);
}

TEST(Recogniser, ItsMatchesJoinTheScannersAndGoThroughTheSameOperators) {
    Config c;
    c.enabled |= PackTypes_("names");
    c.recognisers.push_back(Finds({{"Alex Morgan", Type::kPerson}}));
    const Detector d(c);
    const std::string text = "Mail alex@example.com for Alex Morgan, please.";
    const auto found = d.Find(text);
    ASSERT_EQ(found.size(), 2u);
    EXPECT_EQ(found[0].type, Type::kEmail);
    EXPECT_EQ(found[1].type, Type::kPerson);
    EXPECT_EQ(text.substr(found[1].pos, found[1].len), "Alex Morgan");
    EXPECT_EQ(d.Redact(text), "Mail {EMAIL_1} for {PERSON_1}, please.");
}

TEST(Recogniser, MaskKeepsWholeUtf8Characters) {
    const std::string text = "A\xC3\xA9-\xE4\xB8\xAD";
    Config c;
    c.enabled.set(static_cast<std::size_t>(Type::kPerson));
    c.recognisers.push_back(Finds({{text, Type::kPerson}}));
    auto& op = c.operators[static_cast<std::size_t>(Type::kPerson)];
    op.kind = Operator::Kind::kMask;
    op.keep = 1;
    const Detector one(c);
    EXPECT_EQ(one.Redact(text), "**-\xE4\xB8\xAD");
    SubstitutionMap map;
    EXPECT_EQ(one.Substitute(text, map), "**-\xE4\xB8\xAD");
    op.keep = 2;
    EXPECT_EQ(Detector(c).Redact(text), "*\xC3\xA9-\xE4\xB8\xAD");
    op.keep = 0;
    EXPECT_EQ(Detector(c).Redact(text), "**-*");
}

TEST(Recogniser, OnlyTheEnabledTypesAreKeptFromWhatItReturns) {
    Config c;   // default types: no Person
    c.recognisers.push_back(Finds({{"Alex Morgan", Type::kPerson}, {"Aarhus", Type::kLocation}}));
    EXPECT_TRUE(Detector(c).Find("Alex Morgan lives in Aarhus.").empty());
    c.enabled.set(static_cast<std::size_t>(Type::kLocation));
    const auto found = Detector(c).Find("Alex Morgan lives in Aarhus.");
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].type, Type::kLocation);
}

TEST(Recogniser, AMoreCertainStructuredMatchBeatsAModelsGuessAtTheSameText) {
    Config c;
    c.enabled |= PackTypes_("names");
    // the model calls an e-mail address a person; the scanner knows better and is more certain
    c.recognisers.push_back(Finds({{"alex.morgan@example.com", Type::kPerson}}, Confidence::kWeak));
    const auto found = Detector(c).Find("Write to alex.morgan@example.com today.");
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].type, Type::kEmail);
}

TEST(Recogniser, ADeceptivelySureModelDoesNotDisplaceAValidatedIdentifier) {
    // What happened with a real model: it read an IBAN as a person, and its 'strong' tied with the IBAN's and won on type rank.
    Config c;
    c.enabled |= PackTypes_("names");
    c.recognisers.push_back(Finds({{"DE89 3704 0044 0532 0130 00", Type::kPerson}, {"4111 1111 1111 1111", Type::kLocation}},
                                  Confidence::kStrong));
    c.enabled.set(static_cast<std::size_t>(Type::kLocation));
    const auto found = Detector(c).Find("IBAN DE89 3704 0044 0532 0130 00 and card 4111 1111 1111 1111.");
    ASSERT_EQ(found.size(), 2u);
    EXPECT_EQ(found[0].type, Type::kIban);
    EXPECT_EQ(found[1].type, Type::kCreditCard);

    // ... and whatever wins, one piece of text is never reported twice
    Config weak;
    weak.enabled |= PackTypes_("names");
    weak.recognisers.push_back(Finds({{"12345678", Type::kPerson}}, Confidence::kStrong));
    EXPECT_LE(Detector(weak).Find("tlf 12345678").size(), 1u);
}

TEST(Recogniser, MinConfidenceAppliesToItToo) {
    Config c;
    c.enabled |= PackTypes_("names");
    c.min_confidence = Confidence::kMedium;
    c.recognisers.push_back(Finds({{"Alex Morgan", Type::kPerson}}, Confidence::kWeak));
    EXPECT_TRUE(Detector(c).Find("Dear Alex Morgan,").empty());
}

TEST(Recogniser, MalformedMatchesAreIgnoredRatherThanTrusted) {
    Config c;
    c.enabled |= PackTypes_("names");
    c.recognisers.push_back([](std::string_view text) {
        std::vector<Match> out;
        out.push_back({0, 0, Type::kPerson, Confidence::kStrong});                                   // empty
        out.push_back({text.size(), 3, Type::kPerson, Confidence::kStrong});                         // starts past the end
        out.push_back({2, text.size(), Type::kPerson, Confidence::kStrong});                         // runs past the end
        out.push_back({0, 4, static_cast<Type>(200), Confidence::kStrong});                          // not a type
        out.push_back({6, 5, Type::kPerson, Confidence::kStrong});                                   // the one good one
        return out;
    });
    const auto found = Detector(c).Find("Dear Alex, hello");
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].pos, 6u);
}

TEST(Recogniser, AThrowingOneIsReportedAndTheScannerStillAnswers) {
    Config c;
    c.enabled |= PackTypes_("names");
    c.recognisers.push_back([](std::string_view) -> std::vector<Match> { throw std::runtime_error("model down"); });
    c.recognisers.push_back(Finds({{"Alex Morgan", Type::kPerson}}));   // a later one still runs
    const Detector d(c);
    bool failed = false;
    const auto found = d.Find("alex@example.com and Alex Morgan", std::nullopt, nullptr, &failed);
    EXPECT_TRUE(failed);
    EXPECT_EQ(found.size(), 2u);
    bool ok = true;
    d.Find("nothing to see", std::nullopt, nullptr, &ok);
    EXPECT_TRUE(ok) << "the flag is only ever set, never cleared, by Find";
    EXPECT_NO_THROW(d.Redact("alex@example.com"));
}

TEST(Recogniser, ALongTextIsGivenInPiecesCutAtWhitespaceAndThePositionsPutBack) {
    std::string text;
    for (int i = 0; text.size() < 30000; ++i) text += "word" + std::to_string(i) + " Alex Morgan ";
    std::atomic<std::size_t> longest{0};
    std::atomic<int> calls{0};
    Config c;
    c.enabled |= PackTypes_("names");
    c.recogniser_chunk_chars = 1000;
    const Recogniser inner = Finds({{"Alex Morgan", Type::kPerson}});
    c.recognisers.push_back([&](std::string_view piece) {
        ++calls;
        std::size_t prev = longest.load();
        while (piece.size() > prev && !longest.compare_exchange_weak(prev, piece.size())) {}
        return inner(piece);
    });
    const auto found = Detector(c).Find(text);
    EXPECT_GT(calls.load(), 25);
    EXPECT_LE(longest.load(), 1000u + 16u) << "a piece is cut at whitespace within the limit";
    std::size_t expected = 0;
    for (std::size_t at = text.find("Alex Morgan"); at != std::string::npos; at = text.find("Alex Morgan", at + 1)) ++expected;
    EXPECT_EQ(found.size(), expected);
    for (const Match& m : found) EXPECT_EQ(text.substr(m.pos, m.len), "Alex Morgan");
}

TEST(EntityStandIns, AreOfTheirTypeStableAndRestorable) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    Config c;
    c.enabled |= PackTypes_("names");
    c.enabled.set(static_cast<std::size_t>(Type::kLocation));
    for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
    c.surrogate_key = "test-key";
    c.recognisers.push_back(Finds({{"Alex Morgan", Type::kPerson},
                                   {"221B Baker Street, London NW1 6XE", Type::kAddress},
                                   {"Aarhus", Type::kLocation}}));
    const Detector d(c);
    SubstitutionMap map;
    const std::string text = "Alex Morgan, 221B Baker Street, London NW1 6XE, moved to Aarhus. Alex Morgan agreed.";
    const std::string out = d.Substitute(text, map);
    EXPECT_EQ(out.find("Alex Morgan"), std::string::npos) << out;
    EXPECT_EQ(out.find("Baker Street"), std::string::npos) << out;
    EXPECT_EQ(out.find("Aarhus"), std::string::npos) << out;
    ASSERT_EQ(map.entries().size(), 3u);   // the same name twice is one stand-in
    for (const Substitution& s : map.entries()) {
        EXPECT_NE(s.surrogate, s.original);
        EXPECT_FALSE(s.surrogate.empty());
    }
    EXPECT_EQ(map.Restore(out), text);

    // stable: the same text gives the same stand-ins, another key gives others
    SubstitutionMap again;
    EXPECT_EQ(d.Substitute(text, again), out);
    c.surrogate_key = "another-key";
    SubstitutionMap other;
    EXPECT_NE(Detector(c).Substitute(text, other), out);
}

TEST(EntityStandIns, CarryCaveatsForTheUi) {
    for (Type t : {Type::kPerson, Type::kAddress, Type::kLocation}) {
        const auto caveats = CaveatsFor(t);
        ASSERT_FALSE(caveats.empty());
        EXPECT_STREQ(caveats[0].code, "exact-value");
    }
}
