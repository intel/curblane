// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// IMEI, VIN and GPS coordinates (pii_devices.cpp), the one-time codes and Chinese labels of the labelled pack, and their stand-ins.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "curblane/pii.h"
#include "pii_cjk_words.h"
#include "pii_internal.h"
#include "test_features.h"

using namespace curblane;
namespace d = curblane::pii::detail;

namespace {

pii::Detector WithPack(const char* pack) {
    pii::Config c;
    EXPECT_TRUE(pii::PackTypes(pack, &c.enabled));
    return pii::Detector(c);
}

std::vector<std::string> Found(const pii::Detector& det, const std::string& text, std::vector<pii::Confidence>* how = nullptr) {
    std::vector<std::string> out;
    for (const auto& m : det.Find(text)) {
        out.push_back(text.substr(m.pos, m.len));
        if (how) how->push_back(m.confidence);
    }
    return out;
}

using V = std::vector<std::string>;

}  // namespace

TEST(PiiImei, GroupedItIsFoundAloneAndBareOnlyAfterTheWord) {
    const auto det = WithPack("devices");
    std::vector<pii::Confidence> how;
    EXPECT_EQ(Found(det, "phone 35-209900-176148-1 lost", &how), (V{"35-209900-176148-1"}));
    EXPECT_EQ(how[0], pii::Confidence::kMedium);
    EXPECT_EQ(Found(det, "35 209900 176148 1"), (V{"35 209900 176148 1"}));
    how.clear();
    EXPECT_EQ(Found(det, "IMEI: 352099001761481", &how), (V{"352099001761481"}));
    EXPECT_EQ(how[0], pii::Confidence::kStrong);
    EXPECT_EQ(Found(det, "IMEI 1: 352099001761481 and IMEI2 490154203237518"), (V{"352099001761481", "490154203237518"}));
    EXPECT_EQ(Found(det, "device id 352099001761481"), (V{"352099001761481"}));
    // not without the word, not when the check fails, not when it is part of something longer
    EXPECT_TRUE(Found(det, "ref 352099001761481").empty());
    EXPECT_TRUE(Found(det, "35-209900-176148-2").empty());
    EXPECT_TRUE(Found(det, "IMEI: 352099001761482").empty());
    EXPECT_TRUE(Found(det, "IMEI: 3520990017614812").empty());
    EXPECT_TRUE(Found(det, "35-209900-176148-1-4").empty());
    EXPECT_TRUE(Found(det, "IMEI: 35209900176148x").empty());
    // a field named for it is enough
    EXPECT_EQ(det.Find("352099001761481", pii::Type::kImei).size(), 1u);
    EXPECT_EQ(pii::TypeForFieldName("imei"), pii::Type::kImei);
}

TEST(PiiVin, NeedsTheWordAndTheCheckDigitDecidesHowSure) {
    EXPECT_EQ(d::VinCheckChar("1M8GDM9AXKP042788"), 'X');   // the example in the Wikipedia article on VINs
    EXPECT_EQ(d::VinCheckChar("11111111111111111"), '1');
    EXPECT_EQ(d::VinCheckChar("1M8GDM9AXKP04278"), 0);      // sixteen characters
    const auto det = WithPack("devices");
    std::vector<pii::Confidence> how;
    EXPECT_EQ(Found(det, "VIN: 1M8GDM9AXKP042788", &how), (V{"1M8GDM9AXKP042788"}));
    EXPECT_EQ(how[0], pii::Confidence::kStrong);
    how.clear();
    EXPECT_EQ(Found(det, "Vehicle identification number (VIN): WVWZZZ1JZXW000001", &how), (V{"WVWZZZ1JZXW000001"}));
    EXPECT_EQ(how[0], pii::Confidence::kMedium);   // a European VIN need not carry a check digit
    EXPECT_EQ(Found(det, "chassis no 5UXJF47K58D212345"), (V{"5UXJF47K58D212345"}));
    // not without the word; not with I, O or Q; not another length; not lower case; not part of a path
    EXPECT_TRUE(Found(det, "1M8GDM9AXKP042788").empty());
    EXPECT_TRUE(Found(det, "VIN 1M8GDM9AXKP04278O").empty());
    EXPECT_TRUE(Found(det, "VIN 1M8GDM9AXKP04278").empty());
    EXPECT_TRUE(Found(det, "VIN 1M8GDM9AXKP0427888").empty());
    EXPECT_TRUE(Found(det, "VIN 1m8gdm9axkp042788").empty());
    EXPECT_TRUE(Found(det, "vin /srv/1M8GDM9AXKP042788").empty());
    EXPECT_TRUE(Found(det, "VIN ABCDEFGHJKLMNPRST").empty());   // no digit
    EXPECT_EQ(det.Find("1M8GDM9AXKP042788", pii::Type::kVin).size(), 1u);
}

TEST(PiiGps, APairNeedsAWordADegreeSignOrAHemisphereLetter) {
    const auto det = WithPack("geo");
    EXPECT_EQ(Found(det, "coordinates 34.0399, -118.2524"), (V{"34.0399, -118.2524"}));
    EXPECT_EQ(Found(det, "GPS: -33.868820,151.209296 (Sydney)"), (V{"-33.868820,151.209296"}));
    EXPECT_EQ(Found(det, "last seen at location 51.5074, -0.1278."), (V{"51.5074, -0.1278"}));
    EXPECT_EQ(Found(det, "44.9567 N, 85.6681 W"), (V{"44.9567 N, 85.6681 W"}));
    EXPECT_EQ(Found(det, "34.05 N 118.24 W"), (V{}));   // two decimals are too coarse to be a point
    EXPECT_EQ(Found(det, "34.0522 N 118.2437 W"), (V{"34.0522 N 118.2437 W"}));
    EXPECT_EQ(Found(det, "34.0522\xC2\xB0 N, 118.2437\xC2\xB0 W"), (V{"34.0522\xC2\xB0 N, 118.2437\xC2\xB0 W"}));
    EXPECT_EQ(Found(det, "Latitude: 40.6845, Longitude: 46.3702"), (V{"40.6845, Longitude: 46.3702"}));
    EXPECT_EQ(Found(det, R"({"lat": 34.0399, "lon": -118.2524})"), (V{R"(34.0399, "lon": -118.2524)"}));
    // two floats are not a place: prices, ratios, the values of an embedding
    EXPECT_TRUE(Found(det, "rate 1.2123, 1.2345").empty());
    EXPECT_TRUE(Found(det, "0.0345, 0.0378").empty());
    EXPECT_TRUE(Found(det, "[0.1234, -0.5678]").empty());
    EXPECT_TRUE(Found(det, "34.0399 118.2524").empty());
    EXPECT_TRUE(Found(det, "coordinates 34.0399").empty());
    EXPECT_TRUE(Found(det, "coordinates 91.0000, 10.0000").empty());      // latitude out of range
    EXPECT_TRUE(Found(det, "coordinates 10.0000, 181.0000").empty());     // longitude out of range
    EXPECT_TRUE(Found(det, "coordinates 1.234.567, 2.345.678").empty());
    EXPECT_TRUE(Found(det, "coordinates 34.0399, 118.2524km").empty());
    EXPECT_EQ(det.Find("34.0399, -118.2524", pii::Type::kGpsCoordinate).size(), 1u);
}

TEST(PiiDevices, TheNewTypesAreInAllAndNamedByTheirPacks) {
    pii::Config all;
    ASSERT_TRUE(pii::PackTypes("all", &all.enabled));
    for (const pii::Type t : {pii::Type::kImei, pii::Type::kVin, pii::Type::kGpsCoordinate}) EXPECT_TRUE(all.enabled[static_cast<std::size_t>(t)]);
    pii::Config none;
    EXPECT_TRUE(none.enabled[static_cast<std::size_t>(pii::Type::kImei)] == false);
    pii::Type parsed;
    ASSERT_TRUE(pii::ParseType("GpsCoordinate", &parsed));
    EXPECT_EQ(parsed, pii::Type::kGpsCoordinate);
}

TEST(PiiDevices, EveryStandInIsFoundAgainAndKeepsTheWayTheOriginalWasWritten) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    struct Case { pii::Type type; const char* text; };
    const Case cases[] = {
        {pii::Type::kImei, "lost: 35-209900-176148-1 ok"},
        {pii::Type::kImei, "IMEI 352099001761481 ok"},
        {pii::Type::kVin, "VIN 1M8GDM9AXKP042788 ok"},
        {pii::Type::kGpsCoordinate, "coordinates 34.0399, -118.2524 ok"},
        {pii::Type::kGpsCoordinate, "at 4.5000 N, 118.2437 W ok"},
    };
    for (const Case& c : cases) {
        pii::Config cfg;
        cfg.enabled.reset();
        cfg.enabled.set(static_cast<std::size_t>(c.type));
        for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
        cfg.surrogate_key = "devices-test";
        const pii::Detector det(cfg);
        pii::SubstitutionMap map;
        const std::string out = det.Substitute(c.text, map, nullptr);
        ASSERT_EQ(map.entries().size(), 1u) << c.text << " -> " << out;
        const std::string stand = map.entries()[0].surrogate;
        EXPECT_NE(stand, map.entries()[0].original);
        EXPECT_EQ(stand.size(), map.entries()[0].original.size()) << stand;
        EXPECT_EQ(det.Find(stand, c.type).size(), 1u) << "the stand-in " << stand << " must itself be found";
        EXPECT_EQ(map.Restore(out), c.text);
        if (c.type == pii::Type::kVin) {
            EXPECT_EQ(d::VinCheckChar(stand), stand[8]);
        }
    }
}

TEST(PiiCodes, ACardSecurityCodeAndAOneTimeCodeAreFoundAfterTheirWords) {
    const auto det = WithPack("labelled");
    EXPECT_EQ(Found(det, "Your verification code is 482913."), (V{"482913"}));
    EXPECT_EQ(Found(det, "OTP 654321 expires in 5 minutes"), (V{"654321"}));
    EXPECT_EQ(Found(det, "login code: 90817263"), (V{"90817263"}));
    EXPECT_EQ(Found(det, "2FA code 123456"), (V{"123456"}));
    EXPECT_EQ(Found(det, "CVV: 123"), (V{"123"}));
    EXPECT_EQ(Found(det, "card verification value 4417"), (V{"4417"}));
    EXPECT_EQ(Found(det, "security code 4417"), (V{"4417"}));
    EXPECT_EQ(Found(det, "482913 is your Google verification code"), (V{"482913"}));
    EXPECT_EQ(Found(det, "1234 is your code"), (V{"1234"}));
    EXPECT_EQ(Found(det, "7788 as your one-time password"), (V{"7788"}));
    // the word alone, a value that does not fit, a number that is about something else
    EXPECT_TRUE(Found(det, "The verification code is required.").empty());
    EXPECT_TRUE(Found(det, "cvv 12").empty());
    EXPECT_TRUE(Found(det, "cvv 123456").empty());
    EXPECT_TRUE(Found(det, "OTP 123456789").empty());
    EXPECT_TRUE(Found(det, "123456 is your order number").empty());
    EXPECT_TRUE(Found(det, "1234 is your age").empty());
    EXPECT_TRUE(Found(det, "providing 2024 results").empty());
}

TEST(PiiCodes, ChineseLabelsEndRightBeforeTheirValue) {
    const auto det = WithPack("labelled");
    const std::string colon = "\xEF\xBC\x9A";   // the full-width colon
    const std::string comma = "\xEF\xBC\x8C";   // the full-width comma
    EXPECT_EQ(Found(det, std::string(CJK_ZH_YANZHENGMA) + colon + "482913" + comma + "ok"), (V{"482913"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_YANZHENGMA) + "482913"), (V{"482913"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_ANQUANMA) + colon + "123"), (V{"123"}));
    EXPECT_EQ(Found(det, "482913" + std::string(CJK_ZH_SHININ) + CJK_ZH_YANZHENGMA), (V{"482913"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_MIMA) + colon + "Sup3rS3cret!" + comma + "ok"), (V{"Sup3rS3cret!"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_ZHANGHAO) + colon + "6222021234567890"), (V{"6222021234567890"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_YUANGONGBIANHAO) + " E793846"), (V{"E793846"}));
    EXPECT_EQ(Found(det, std::string(CJK_ZH_YOUBIAN) + colon + "100000"), (V{"100000"}));
    // words between the label and the number mean it is not the label's value
    const std::string changed = std::string(CJK_ZH_MIMA) + "\xE4\xBF\xAE\xE6\x94\xB9\xE4\xBA\x8E" + "2024\xE5\xB9\xB4";   // password changed in 2024
    EXPECT_TRUE(Found(det, changed).empty());
    const std::string length = std::string(CJK_ZH_MIMA) + "\xE9\x95\xBF\xE5\xBA\xA6" + colon + "8\xE4\xBD\x8D";   // password length: 8
    EXPECT_TRUE(Found(det, length).empty());
}

TEST(PiiCodes, APasswordEndsWhereTheChineseTextStarts) {
    const auto det = WithPack("labelled");
    EXPECT_EQ(Found(det, "password: Sup3rS3cret!\xEF\xBC\x8C\xE8\xAF\xB7"), (V{"Sup3rS3cret!"}));
    EXPECT_EQ(Found(det, "password: p\xC3\xA4ssw0rd-9"), (V{"p\xC3\xA4ssw0rd-9"}));   // a Latin accent is part of a password
}
