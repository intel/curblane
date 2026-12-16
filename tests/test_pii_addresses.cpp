// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// Street addresses found by their words (pii_address.cpp): the head (street and number), the units, the postcode and place; what is left alone.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "curblane/pii.h"
#include "test_features.h"

using namespace curblane;

namespace {

pii::Detector Addresses() {
    pii::Config c;
    EXPECT_TRUE(pii::PackTypes("names", &c.enabled));
    return pii::Detector(c);
}

struct Hit { std::string text; pii::Confidence confidence; };

std::vector<Hit> Find(const std::string& text) {
    static const pii::Detector det = Addresses();
    std::vector<Hit> out;
    for (const auto& m : det.Find(text)) {
        EXPECT_EQ(m.type, pii::Type::kAddress);
        out.push_back({text.substr(m.pos, m.len), m.confidence});
    }
    return out;
}

// The one address in `text` is exactly `want`.
void Expect(const std::string& text, const std::string& want, pii::Confidence confidence = pii::Confidence::kMedium) {
    const auto hits = Find(text);
    ASSERT_EQ(hits.size(), 1u) << text;
    EXPECT_EQ(hits[0].text, want) << text;
    EXPECT_EQ(hits[0].confidence, confidence) << text;
}

constexpr pii::Confidence kStrong = pii::Confidence::kStrong;

}  // namespace

TEST(PiiAddress, Brazil) {
    Expect("Moro na Rua das Flores, 123 desde 2010.", "Rua das Flores, 123");
    Expect("Av. Paulista, 1578 - Bela Vista, S\xC3\xA3o Paulo - SP, 01310-200", "Av. Paulista, 1578 - Bela Vista, S\xC3\xA3o Paulo - SP, 01310-200", kStrong);
    Expect("Rua XV de Novembro, 100, apto 12, Curitiba - PR, 80020-310", "Rua XV de Novembro, 100, apto 12, Curitiba - PR, 80020-310", kStrong);
    Expect("Envie para Travessa Santa Luzia 45 hoje", "Travessa Santa Luzia 45");
    Expect("Estrada do Coco, s/n", "Estrada do Coco, s/n");
    Expect("Rua 25 de Mar\xC3\xA7o, 300", "Rua 25 de Mar\xC3\xA7o, 300");
    Expect("Alameda Santos 1000\nCEP: 01418-100 S\xC3\xA3o Paulo", "Alameda Santos 1000\nCEP: 01418-100 S\xC3\xA3o Paulo", kStrong);
}

TEST(PiiAddress, SpanishSpeakingSouthAmerica) {
    Expect("Av. Corrientes 1234, C1043AAZ Buenos Aires", "Av. Corrientes 1234, C1043AAZ Buenos Aires", kStrong);
    Expect("Calle 45 # 12-34", "Calle 45 # 12-34");
    Expect("Carrera 7 No 71-21, Bogot\xC3\xA1", "Carrera 7 No 71-21");
    Expect("Jir\xC3\xB3n de la Uni\xC3\xB3n 450, Lima", "Jir\xC3\xB3n de la Uni\xC3\xB3n 450");
    Expect("Avenida Libertador Bernardo O'Higgins 1234, Santiago", "Avenida Libertador Bernardo O'Higgins 1234");
    Expect("Av. 18 de Julio 1234, Montevideo", "Av. 18 de Julio 1234");
    Expect("Calle Los Olivos 120, Piso 3, Lima", "Calle Los Olivos 120, Piso 3");
    Expect("Casilla 123", "Casilla 123");
}

TEST(PiiAddress, IberiaAndItaly) {
    Expect("C/ Mayor, 12, 28013 Madrid", "C/ Mayor, 12, 28013 Madrid", kStrong);
    Expect("Calle de Alcal\xC3\xA1 25, 28014 Madrid", "Calle de Alcal\xC3\xA1 25, 28014 Madrid", kStrong);
    Expect("Passeig de Gr\xC3\xA0""cia, 92", "Passeig de Gr\xC3\xA0""cia, 92");
    Expect("Rua Augusta 100, 1100-053 Lisboa", "Rua Augusta 100, 1100-053 Lisboa", kStrong);
    Expect("Via Roma 12, 00184 Roma", "Via Roma 12, 00184 Roma", kStrong);
    Expect("Piazza Garibaldi 3", "Piazza Garibaldi 3");
    Expect("Corso Vittorio Emanuele II 25", "Corso Vittorio Emanuele II 25");
}

TEST(PiiAddress, FranceBelgiumNetherlandsLuxembourg) {
    Expect("12 rue de la Paix, 75002 Paris", "12 rue de la Paix, 75002 Paris", kStrong);
    Expect("221 Boulevard Saint-Germain, 75007 Paris", "221 Boulevard Saint-Germain, 75007 Paris", kStrong);
    Expect("12, avenue des Champs-\xC3\x89lys\xC3\xA9""es", "12, avenue des Champs-\xC3\x89lys\xC3\xA9""es");
    Expect("Rue de la Loi 16, 1000 Bruxelles", "Rue de la Loi 16, 1000 Bruxelles", kStrong);
    Expect("Kalverstraat 92, 1012 PH Amsterdam", "Kalverstraat 92, 1012 PH Amsterdam", kStrong);
    Expect("Prins Hendrikkade 21", "Prins Hendrikkade 21");
}

TEST(PiiAddress, GermanSpeakingCountries) {
    Expect("Hauptstra\xC3\x9F""e 12, 10115 Berlin", "Hauptstra\xC3\x9F""e 12, 10115 Berlin", kStrong);
    Expect("Berliner Str. 10", "Berliner Str. 10");
    Expect("Platz der Republik 1", "Platz der Republik 1");
    Expect("Karl-Marx-Stra\xC3\x9F""e 5a", "Karl-Marx-Stra\xC3\x9F""e 5a");
    Expect("Mariahilfer Stra\xC3\x9F""e 45/12, 1060 Wien", "Mariahilfer Stra\xC3\x9F""e 45/12, 1060 Wien", kStrong);
    Expect("Bahnhofstrasse 1, 8001 Z\xC3\xBCrich", "Bahnhofstrasse 1, 8001 Z\xC3\xBCrich", kStrong);
    Expect("Postfach 1234", "Postfach 1234");
}

TEST(PiiAddress, TheNordics) {
    Expect("Vestergade 12, 2. th, 2100 K\xC3\xB8""benhavn \xC3\x98", "Vestergade 12, 2. th, 2100 K\xC3\xB8""benhavn \xC3\x98", kStrong);
    Expect("Drottninggatan 5, 3 tr, 111 51 Stockholm", "Drottninggatan 5, 3 tr, 111 51 Stockholm", kStrong);
    Expect("\xC3\x96stra Hamngatan 11", "\xC3\x96stra Hamngatan 11");
    Expect("Karl Johans gate 12, 0154 Oslo", "Karl Johans gate 12, 0154 Oslo", kStrong);
    Expect("Storgata 5", "Storgata 5");
    Expect("Mannerheimintie 5, 00100 Helsinki", "Mannerheimintie 5, 00100 Helsinki", kStrong);
    Expect("Aleksanterinkatu 12", "Aleksanterinkatu 12");
    Expect("Laugavegur 12", "Laugavegur 12");
}

TEST(PiiAddress, CentralAndEasternEuropeAndIreland) {
    Expect("ul. Marsza\xC5\x82kowska 12/4, 00-001 Warszawa", "ul. Marsza\xC5\x82kowska 12/4, 00-001 Warszawa", kStrong);
    Expect("V\xC3\xA1""ci utca 12, 1052 Budapest", "V\xC3\xA1""ci utca 12, 1052 Budapest", kStrong);
    Expect("Strada Victoriei 12, 010063 Bucuresti", "Strada Victoriei 12, 010063 Bucuresti", kStrong);
    Expect("12 Main Street, Dublin", "12 Main Street");
    Expect("10 Downing Street", "10 Downing Street");
}

TEST(PiiAddress, LatinExtendedCapitalsRequireUtf8ContinuationBytes) {
    Expect(
        "Rua \xC4\x80"
        "bele 12",
        "Rua \xC4\x80"
        "bele 12");
    Expect(
        "Rua \xC5\x81"
        "odz 12",
        "Rua \xC5\x81"
        "odz 12");
    EXPECT_TRUE(Find("Rua \xC4\x81"
                     "bele 12")
                    .empty());
    EXPECT_TRUE(Find("Rua \xC5\x82"
                     "odz 12")
                    .empty());
    EXPECT_TRUE(Find("Rua \xC4"
                     "Branco 12")
                    .empty());
    EXPECT_TRUE(Find("Rua \xC5"
                     "Jardim 12")
                    .empty());
}

TEST(PiiAddress, ASeparateLineAndALabelDoNotMatterToTheHead) {
    Expect("Address: Rua das Flores, 123", "Rua das Flores, 123");
    Expect("Hauptstra\xC3\x9F""e 12\n10115 Berlin", "Hauptstra\xC3\x9F""e 12\n10115 Berlin", kStrong);
    EXPECT_EQ(Find("Rua das Flores, 123 e Rua Augusta 100").size(), 2u);
}

TEST(PiiAddress, WhatIsNotAnAddress) {
    for (const char* s : {
             "Rua 7", "Calle 5", "Via 2024", "Avenue", "Hauptstra\xC3\x9F""e", "Navigate 3 steps", "Engineering 101", "Spring 2024",
             "Marketing 5 times", "Delegate 2 tasks", "Brigade", "10115 Berlin", "75002 Paris", "01310-100 S\xC3\xA3o Paulo",
             "rua das flores, 123", "calle mayor 12", "Table 5, Figure 12", "12 March 2024", "Georgia 12", "iPhone 12 Pro Max, 2024",
             "Version 2.0.1 of the Road map", "Chapter 3", "Plaza 3", "We moved 5 Big Boxes", "Alter 5", "see page 12"})
        EXPECT_TRUE(Find(s).empty()) << s;
}

TEST(PiiAddress, IsOffUnlessTheNamesPackIsOn) {
    pii::Config c;
    EXPECT_TRUE(pii::Detector(c).Find("Rua das Flores, 123").empty());
    pii::Config all;
    ASSERT_TRUE(pii::PackTypes("all", &all.enabled));
    EXPECT_EQ(pii::Detector(all).Find("Rua das Flores, 123").size(), 1u);
}

TEST(PiiAddress, AStandInIsAnotherAddressThatTheModelSeesInstead) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config c;
    ASSERT_TRUE(pii::PackTypes("names", &c.enabled));
    for (auto& op : c.operators) op.kind = pii::Operator::Kind::kSurrogate;
    c.surrogate_key = "address-test";
    const pii::Detector det(c);
    pii::SubstitutionMap map;
    const std::string text = "Ship to Rua das Flores, 123, 01310-100 S\xC3\xA3o Paulo today";
    const std::string out = det.Substitute(text, map, nullptr);
    ASSERT_EQ(map.entries().size(), 1u) << out;
    EXPECT_EQ(map.entries()[0].original, "Rua das Flores, 123, 01310-100 S\xC3\xA3o Paulo");
    EXPECT_EQ(out.find("Flores"), std::string::npos);
    EXPECT_EQ(map.Restore(out), text);
}
