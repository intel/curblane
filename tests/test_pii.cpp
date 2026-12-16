// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The PII detector (curblane/pii.h): validators, overlap resolution, operators, configuration, and its use by the
// `pii` and `exfil` checks. Detector behaviour on real-looking text is also covered by GuardrailPii.* and by the
// labelled set in curblane-eval/pii.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <set>
#include <string>
#include <utility>

#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "pii_internal.h"
#include "test_features.h"

using namespace curblane;
namespace d = curblane::pii::detail;

namespace {

std::string Hex(const std::array<std::uint8_t, 32>& h) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (auto b : h) { s.push_back(digits[b >> 4]); s.push_back(digits[b & 15]); }
    return s;
}

pii::Detector All() {
    pii::Config c;
    c.enabled.set();
    return pii::Detector(c);
}

std::string Types(const pii::Detector& det, const std::string& text, std::optional<pii::Type> hint = std::nullopt) {
    std::string out;
    for (const auto& m : det.Find(text, hint)) {
        if (!out.empty()) out += ",";
        out += pii::TypeName(m.type);
    }
    return out;
}

std::string RedactWith(const nlohmann::json& pii_cfg, const std::string& text) {
    GuardrailEngine e(Policy::FromJson(nlohmann::json{{"checks", {{"pii", pii_cfg}}}}));
    e.RegisterDefaults();
    CheckContext c;
    c.checkpoint = Checkpoint::kOutbound;
    c.answer_text = text;
    const Verdict v = e.Check(c);
    return v.action == Action::kModify ? v.replacement : text;
}

}  // namespace

TEST(PiiConfig, DetectorCopiesLvaluesAndMovesRvalues) {
    pii::Config config;
    config.allow_list.push_back("alex@example.com");
    const pii::Detector copied(config);
    config.allow_list.clear();
    EXPECT_EQ(copied.config().allow_list.size(), 1u);
    EXPECT_TRUE(copied.Find("alex@example.com").empty());

    config.allow_list.push_back("sam@example.com");
    const auto* entries = config.allow_list.data();
    const pii::Detector moved(std::move(config));
    EXPECT_EQ(moved.config().allow_list.data(), entries);
    EXPECT_TRUE(moved.Find("sam@example.com").empty());
}

// --- validators, against published vectors -------------------------------------------------------------------------

TEST(PiiDates, AnyWrittenDateIsFoundOnlyWhenThePackIsOn) {
    const std::string text = "Seen on 2015-11-25 and 15/07/2024, August 5, 1962; born 14 March 1987; version 1.2.3 on 2015-13-45";
    pii::Config on;
    ASSERT_TRUE(pii::PackTypes("dates", &on.enabled));
    int dates = 0, births = 0;
    for (const auto& m : pii::Detector(on).Find(text)) { dates += m.type == pii::Type::kDate; births += m.type == pii::Type::kDateOfBirth; }
    EXPECT_EQ(dates, 4);   // the impossible 2015-13-45 is not one
    EXPECT_EQ(births, 0);   // the date of birth pack is off here
    pii::Config all;
    ASSERT_TRUE(pii::PackTypes("all", &all.enabled));
    EXPECT_FALSE(all.enabled[static_cast<std::size_t>(pii::Type::kDate)]);
    for (const auto& m : pii::Detector(all).Find(text)) EXPECT_NE(m.type, pii::Type::kDate);
    all.enabled |= on.enabled;
    int dob = 0;
    for (const auto& m : pii::Detector(all).Find(text)) dob += m.type == pii::Type::kDateOfBirth;
    EXPECT_EQ(dob, 1);   // "born 14 March 1987" keeps its stronger type
}

TEST(PiiLabelled, AValueAfterAWordThatSaysWhatItIsIsFoundAndNothingElse) {
    pii::Config c;
    ASSERT_TRUE(pii::PackTypes("labelled", &c.enabled));
    const pii::Detector d(c);
    const auto found = [&](const std::string& text) {
        std::vector<std::string> out;
        for (const auto& m : d.Find(text)) out.push_back(text.substr(m.pos, m.len));
        return out;
    };
    EXPECT_EQ(found("My customer id is C-48213, thanks."), (std::vector<std::string>{"C-48213"}));
    EXPECT_EQ(found("Account number 000123456."), (std::vector<std::string>{"000123456"}));
    EXPECT_EQ(found("MRN 00123456, admitted."), (std::vector<std::string>{"00123456"}));
    EXPECT_EQ(found("Username: mary.sadaka and password: hunter2x9! today"), (std::vector<std::string>{"mary.sadaka", "hunter2x9!"}));
    EXPECT_EQ(found("zip code 90210"), (std::vector<std::string>{"90210"}));
    // a word that is not a person's: order, ticket, tracking; a label with nothing after it; a value too short
    EXPECT_TRUE(found("Order number 12345678 shipped.").empty());
    EXPECT_TRUE(found("Ticket 99812345 closed. Tracking number 1Z999AA10123456784.").empty());
    EXPECT_TRUE(found("The password must be changed. Username is required. Enter your zip code.").empty());
    EXPECT_TRUE(found("Customer id 12 is a test row.").empty());
    pii::Config all;
    ASSERT_TRUE(pii::PackTypes("all", &all.enabled));
    EXPECT_TRUE(all.enabled[static_cast<std::size_t>(pii::Type::kIdentifier)]);
}

TEST(PiiValidators, Sha256MatchesTheFipsVectors) {
    EXPECT_EQ(Hex(d::Sha256("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(Hex(d::Sha256("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(Hex(d::Sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST(PiiValidators, BitcoinAddressesFromTheBips) {
    EXPECT_TRUE(d::BitcoinBase58Valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));     // the genesis block
    EXPECT_TRUE(d::BitcoinBase58Valid("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));     // P2SH
    EXPECT_FALSE(d::BitcoinBase58Valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));    // one character off
    EXPECT_FALSE(d::BitcoinBase58Valid("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf0a"));    // '0' is not base58
    EXPECT_TRUE(d::BitcoinBech32Valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));                      // BIP 173
    EXPECT_TRUE(d::BitcoinBech32Valid("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ"));                      // upper case
    EXPECT_TRUE(d::BitcoinBech32Valid("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));  // BIP 350
    EXPECT_FALSE(d::BitcoinBech32Valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr"));
    EXPECT_FALSE(d::BitcoinBech32Valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdQ"));   // mixed case
}

TEST(PiiValidators, NationalIdentifiers) {
    EXPECT_TRUE(d::HetuValid("131052-308T"));          // the example in the Finnish specification
    EXPECT_FALSE(d::HetuValid("131052-308U"));
    EXPECT_FALSE(d::HetuValid("311352-308T"));         // no 13th month
    EXPECT_TRUE(d::PersonnummerValid("8112289874"));   // Skatteverket's example style: date + Luhn
    EXPECT_TRUE(d::PersonnummerValid("198112289874"));
    EXPECT_FALSE(d::PersonnummerValid("8112289875"));
    EXPECT_TRUE(d::NhsValid("9434765919"));            // the example in the NHS number documentation
    EXPECT_FALSE(d::NhsValid("9434765918"));
    EXPECT_TRUE(d::AbaValid("021000021"));
    EXPECT_TRUE(d::AbaValid("011401533"));
    EXPECT_FALSE(d::AbaValid("021000022"));
    EXPECT_FALSE(d::AbaValid("991000021"));            // not a Federal Reserve prefix
    EXPECT_TRUE(d::FnrValid("01019010046"));
    EXPECT_FALSE(d::FnrValid("01019010099"));
}

TEST(PiiValidators, CprDatesAndCenturies) {
    EXPECT_TRUE(d::CprValid("0101901234"));
    EXPECT_TRUE(d::CprValid("2902004001"));    // 29 Feb 2000: the seventh digit 4 selects the 2000s
    EXPECT_FALSE(d::CprValid("2902000001"));   // ... and 0 selects 1900, which was not a leap year
    EXPECT_FALSE(d::CprValid("3204901234"));
    EXPECT_FALSE(d::CprValid("010190123"));    // nine digits
}

TEST(PiiValidators, IbanLengthsAndCase) {
    EXPECT_TRUE(d::IbanValid("DE89370400440532013000"));
    EXPECT_TRUE(d::IbanValid("DE89 3704 0044 0532 0130 00"));
    EXPECT_TRUE(d::IbanValid("DE89-3704-0044-0532-0130-00"));
    EXPECT_TRUE(d::IbanValid("de89370400440532013000"));
    EXPECT_FALSE(d::IbanValid("De89370400440532013000"));              // mixed case
    EXPECT_FALSE(d::IbanValid("DE863704004405320130007"));             // valid mod 97, wrong length for DE
    EXPECT_TRUE(d::IbanValid("RU0304452522540817810538091310419"));    // a country outside the table: generic range
    EXPECT_FALSE(d::IbanValid("ru0304452522540817810538091310419"));   // ... but not in lower case
}

// --- the detector -------------------------------------------------------------------------------------------------

TEST(PiiDetector, MatchesAreInOrderAndDoNotOverlap) {
    const auto det = All();
    const std::string text = "a@example.com, +44 20 7946 0958, DE89 3704 0044 0532 0130 00, 4111 1111 1111 1111";
    const auto found = det.Find(text);
    ASSERT_EQ(found.size(), 4u);
    for (std::size_t i = 1; i < found.size(); ++i) EXPECT_GE(found[i].pos, found[i - 1].pos + found[i - 1].len);
    EXPECT_EQ(Types(det, text), "Email,PhoneNumber,IBAN,CreditCard");
}

TEST(PiiDetector, AnAgeIsFoundAfterTheWordForItOrBeforeYearsOld) {
    const auto det = All();
    EXPECT_EQ(Types(det, "age 42"), "Age");
    EXPECT_EQ(Types(det, "Age: 7, height 120"), "Age");
    EXPECT_EQ(Types(det, "a patient aged 67 was seen"), "Age");
    EXPECT_EQ(Types(det, "a 34 years old woman"), "Age");
    EXPECT_EQ(Types(det, "a 5-year-old boy"), "Age");
    EXPECT_EQ(Types(det, "she is 29 y/o"), "Age");
    EXPECT_EQ(Types(det, "Alter: 54"), "Age");
    EXPECT_EQ(Types(det, "edad 33"), "Age");
    // a number that is not an age stays alone
    EXPECT_EQ(Types(det, "42 apples"), "");
    EXPECT_EQ(Types(det, "age 121"), "");
    EXPECT_EQ(Types(det, "age 042"), "");
    EXPECT_EQ(Types(det, "page 42"), "");
    EXPECT_EQ(Types(det, "for 3 years"), "");
    EXPECT_EQ(Types(det, "age 1234"), "");
    // a field named for it is enough
    EXPECT_EQ(Types(det, "37", pii::Type::kAge), "Age");
    EXPECT_EQ(pii::TypeForFieldName("age"), pii::Type::kAge);
}

TEST(PiiDetector, AnAgeIsOptInLikeADate) {
    pii::Config all;
    ASSERT_TRUE(pii::PackTypes("all", &all.enabled));
    EXPECT_FALSE(all.enabled[static_cast<std::size_t>(pii::Type::kAge)]);
    pii::Config ages;
    ASSERT_TRUE(pii::PackTypes("ages", &ages.enabled));
    EXPECT_EQ(Types(pii::Detector(ages), "aged 67"), "Age");
    EXPECT_EQ(Types(pii::Detector(all), "aged 67"), "");
}

TEST(PiiDetector, SouthAfricanMobileAndLandlineNumbersArePhoneNumbers) {
    const auto det = All();
    EXPECT_EQ(Types(det, "call +27 82 123 4567"), "PhoneNumber");
    EXPECT_EQ(Types(det, "call 082 123 4567"), "PhoneNumber");
    EXPECT_EQ(Types(det, "call +27 11 123 4567"), "PhoneNumber");
    EXPECT_EQ(Types(det, "call 021 123 4567"), "PhoneNumber");
}

TEST(PiiDetector, TheMoreCertainThenTheMoreSpecificTypeWinsAnOverlap) {
    const auto det = All();
    // 3-3-4 digits is a phone number's shape; the NHS number checksum and the word before it make it an NHS number
    EXPECT_EQ(Types(det, "NHS number 943 476 5919"), "NHS");
    EXPECT_EQ(Types(det, "call 943 476 5919"), "PhoneNumber");
    // a Swedish personnummer is also a date-valid CPR; its Luhn digit decides
    EXPECT_EQ(Types(det, "050615-4566"), "Personnummer");
    EXPECT_EQ(Types(det, "010190-1234"), "CPR");
    // the digits of a CPR are a ten-digit phone number too
    EXPECT_EQ(Types(det, "CPR 0101901234"), "CPR");
    EXPECT_EQ(Types(det, "ref 0101901234"), "PhoneNumber");
    // an IBAN is not a phone number, even in hyphenated groups
    EXPECT_EQ(Types(det, "BE68-5390-0754-7034"), "IBAN");
}

TEST(PiiDetector, OnlyTheEnabledTypesAreFound) {
    pii::Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(pii::Type::kEmail));
    const pii::Detector det(c);
    EXPECT_EQ(Types(det, "a@example.com and 4111 1111 1111 1111 and 078-05-1120"), "Email");
    // the default set leaves the national packs off; the NHS number and the personnummer are then only phone-shaped
    const pii::Detector def;
    EXPECT_EQ(Types(def, "NHS number 943 476 5919, routing number 021000021, 811228-9874"), "PhoneNumber,PhoneNumber");
}

TEST(PiiDetector, MinConfidenceDropsTheWeakestMatches) {
    pii::Config c;
    const std::string text = "Phone: 020 7946 0958, mail a@example.com, ssn 536904399, ssn 536-90-4399";
    EXPECT_EQ(Types(pii::Detector(c), text), "PhoneNumber,Email,SSN,SSN");
    c.min_confidence = pii::Confidence::kMedium;   // drops the number that is only a phone number because of a word
    EXPECT_EQ(Types(pii::Detector(c), text), "Email,SSN");
    c.min_confidence = pii::Confidence::kStrong;
    EXPECT_EQ(Types(pii::Detector(c), text), "Email");
}

TEST(PiiDetector, AllowListedValuesAreNotPii) {
    pii::Config c;
    c.allow_list = {"Support@Example.com", "4242 4242 4242 4242"};
    const pii::Detector det(c);
    EXPECT_EQ(det.Redact("write to support@example.com or alex@example.com"), "write to support@example.com or {EMAIL_1}");
    EXPECT_EQ(det.Redact("test card 4242-4242-4242-4242 and 4111 1111 1111 1111"), "test card 4242-4242-4242-4242 and {CREDITCARD_1}");
}

TEST(PiiDetector, AFieldNameTellsWhatAnOtherwiseBareValueIs) {
    const pii::Detector det;
    EXPECT_EQ(Types(det, "12345678"), "");
    EXPECT_EQ(Types(det, "12345678", pii::Type::kPhoneNumber), "PhoneNumber");
    EXPECT_EQ(Types(det, "0101901234", pii::Type::kCpr), "CPR");
    EXPECT_EQ(Types(det, "1987-03-14", pii::Type::kDateOfBirth), "DateOfBirth");
    EXPECT_EQ(Types(det, "X1234567", pii::Type::kPassport), "Passport");
    // a hint is about one type: it does not turn other digits into a phone number
    EXPECT_EQ(Types(det, "12345678", pii::Type::kCpr), "");
    EXPECT_EQ(pii::TypeForFieldName("Mobile_Phone"), pii::Type::kPhoneNumber);   // case and punctuation do not matter
    EXPECT_EQ(pii::TypeForFieldName("mobile-phone"), pii::Type::kPhoneNumber);
    EXPECT_EQ(pii::TypeForFieldName("TLF"), pii::Type::kPhoneNumber);
    EXPECT_EQ(pii::TypeForFieldName("cpr_nr"), pii::Type::kCpr);
    EXPECT_EQ(pii::TypeForFieldName("query"), std::nullopt);
}

TEST(PiiDetector, NamesAndPacksParse) {
    pii::Type t;
    EXPECT_TRUE(pii::ParseType("creditcard", &t));
    EXPECT_EQ(t, pii::Type::kCreditCard);
    EXPECT_FALSE(pii::ParseType("creditcards", &t));
    std::bitset<pii::kTypeCount> b;
    EXPECT_TRUE(pii::PackTypes("nordic", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(pii::Type::kHetu)]);
    EXPECT_FALSE(b[static_cast<std::size_t>(pii::Type::kEmail)]);
    EXPECT_FALSE(pii::PackTypes("klingon", &b));
    pii::Confidence c;
    EXPECT_TRUE(pii::ParseConfidence("Medium", &c));
    EXPECT_EQ(c, pii::Confidence::kMedium);
}

// --- what replaces a match ---------------------------------------------------------------------------------------

TEST(PiiOperators, MaskKeepsTheEndAndTheSeparators) {
    pii::Config c;
    auto& op = c.operators[static_cast<std::size_t>(pii::Type::kCreditCard)];
    op.kind = pii::Operator::Kind::kMask;
    op.keep = 4;
    const pii::Detector det(c);
    EXPECT_EQ(det.Redact("card 4111 1111 1111 1111 ok"), "card **** **** **** 1111 ok");
    EXPECT_EQ(det.Redact("a@example.com"), "{EMAIL_1}");   // other types keep the default operator
}

TEST(PiiOperators, HashIsStableSaltedAndHidesTheValue) {
    pii::Config c;
    auto& op = c.operators[static_cast<std::size_t>(pii::Type::kEmail)];
    op.kind = pii::Operator::Kind::kHash;
    op.salt = "s1";
    const pii::Detector one(c);
    const std::string a = one.Redact("mail alex@example.com now");
    EXPECT_EQ(a, one.Redact("mail ALEX@example.com now"));       // the same value, however it is cased
    EXPECT_EQ(a.find("alex"), std::string::npos);
    EXPECT_EQ(a.rfind("mail {EMAIL#", 0), 0u);
    EXPECT_NE(a, one.Redact("mail sam@example.com now"));
    op.salt = "s2";
    EXPECT_NE(a, pii::Detector(c).Redact("mail alex@example.com now"));
}

TEST(PiiOperators, PlaceholdersAreNumberedPerType) {
    const pii::Detector det;
    EXPECT_EQ(det.Redact("a@x.io b@x.io 078-05-1120 c@x.io"), "{EMAIL_1} {EMAIL_2} {SSN_1} {EMAIL_3}");
}

// --- new detectors ---------------------------------------------------------------------------------------------

TEST(PiiDetector, DatesOfBirthNeedTheWordBorn) {
    const pii::Detector det;
    for (const char* s : {"Date of birth: 14 March 1987", "DOB 1987-03-14", "born on 14/03/1987", "Born March 14, 1987",
                          "F\xC3\xB8""dt 14. marts 1987", "F\xC3\xB8""dselsdato: 14.03.1987", "Geburtsdatum: 14.03.1987"})
        EXPECT_EQ(Types(det, s), "DateOfBirth") << s;
    for (const char* s : {"Due 2026-10-12", "14 March 1987 was a Saturday", "born in 1987", "Born 31 February 1987",
                          "DOB 1987-13-45"})
        EXPECT_EQ(Types(det, s), "") << s;
}

TEST(PiiDetector, PassportNeedsTheWordPassport) {
    const pii::Detector det;
    EXPECT_EQ(det.Redact("Passport number X1234567, issued 2021"), "Passport number {PASSPORT_1}, issued 2021");
    EXPECT_EQ(det.Redact("passport: 123456789"), "passport: {PASSPORT_1}");
    for (const char* s : {"The passport office opens at 9", "passport 2024 renewals", "Passport control: 12 gates"})
        EXPECT_EQ(det.Redact(s), s) << s;
}

TEST(PiiDetector, CryptoWallets) {
    const pii::Detector det;
    EXPECT_EQ(det.Redact("send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa now"), "send to {CRYPTOWALLET_1} now");
    EXPECT_EQ(det.Redact("send to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq now"), "send to {CRYPTOWALLET_1} now");
    EXPECT_EQ(det.Redact("send to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e now"), "send to {CRYPTOWALLET_1} now");
    for (const char* s : {"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", "0x742d35Cc6634C0532925a3b844Bc454e4438f44",
                          "742d35Cc6634C0532925a3b844Bc454e4438f44e"})
        EXPECT_EQ(det.Redact(s), s) << s;
}

TEST(PiiDetector, NationalPacks) {
    const auto det = All();
    EXPECT_EQ(Types(det, "personnummer 811228-9874"), "Personnummer");
    EXPECT_EQ(Types(det, "henkilotunnus 131052-308T"), "HETU");
    EXPECT_EQ(Types(det, "fnr 01019010046"), "FNR");
    EXPECT_EQ(Types(det, "NI number AB 12 34 56 C"), "NINO");
    EXPECT_EQ(Types(det, "BG 12 34 56 C"), "");
    EXPECT_EQ(Types(det, "routing number 021000021"), "ABA");
    EXPECT_EQ(Types(det, "invoice 021000021"), "");
}

// --- robustness ------------------------------------------------------------------------------------------------

TEST(PiiDetector, EmptyAndTinyInputs) {
    const auto det = All();
    EXPECT_TRUE(det.Find("").empty());
    for (const char* s : {"@", "+", "(", "[at]", " at ", "0", "1", "00", "DE", "DE89", "bc1", "0x", "passport", "-"})
        EXPECT_NO_THROW(det.Find(s)) << s;
}

// Linear means that an input four times as long takes about four times as long to scan, and a quadratic scan takes sixteen times as long. The test
// measures that and does not assume how fast the machine is. It used to hold each scan to a fixed two seconds, and failed whenever something else was
// using the CPU (a parallel build, another test run) although the scan was fine. Each input is timed three times at each size and the fastest run
// counts, so a burst of other work in one run does not decide it. The two sizes are timed one after the other on the same machine.
TEST(PiiDetector, ScanTimeIsLinearOnHostileInput) {
    const auto det = All();
    const auto best_of_three = [&](const std::string& text) {
        double best = 1e9;
        for (int run = 0; run < 3; ++run) {
            const auto t0 = std::chrono::steady_clock::now();
            det.Find(text);
            best = std::min(best, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        }
        return best;
    };
    const auto repeated = [](const char* unit, int times) {
        std::string s;
        for (int i = 0; i < times; ++i) s += unit;
        return s;
    };
    struct Shape {
        const char* name;
        std::function<std::string(int)> make;   // an input of `n` units
    };
    const Shape shapes[] = {
        {"digits", [&](int n) { return repeated("1", n); }},
        {"digit groups", [&](int n) { return repeated("12 34 ", n); }},
        {"at-words", [&](int n) { return repeated("a at b ", n); }},
        {"parentheses", [&](int n) { return repeated("(1) ", n); }},
        {"label words", [&](int n) { return repeated("passport born tel ", n); }},
        {"dotted e-mail starts", [&](int n) { return repeated("a.b.c.d.e.f@", n); }},
        {"open brackets", [](int n) { return std::string(static_cast<std::size_t>(n) * 12, '(') + std::string(static_cast<std::size_t>(n) * 12, '['); }},
        {"at signs", [](int n) { return std::string(static_cast<std::size_t>(n) * 12, '@'); }},
    };
    for (const Shape& shape : shapes) {
        // Some shapes are scanned in microseconds, and a ratio of two microsecond runs says nothing. Grow the small input until its run takes at
        // least five milliseconds (or a few million units), and compare it with an input four times as large.
        int n = 10000;
        double small = best_of_three(shape.make(n));
        while (small < 0.005 && n < 5000000) {
            n *= 4;
            small = best_of_three(shape.make(n));
        }
        const double large = best_of_three(shape.make(n * 4));
        EXPECT_LT(large, 9 * std::max(small, 0.001)) << shape.name << ": " << n << " units took " << small << " s and four times as many took " << large
                                                      << " s (linear is about 4 times as long, quadratic 16)";
    }
}

// --- in the checks ---------------------------------------------------------------------------------------------

TEST(PiiPolicy, TheTypesOptionTurnsTypesAndPacksOn) {
    const std::string text = "NHS number 943 476 5919 and 811228-9874 and a@example.com";
    // off by default: the two numbers are only phone-shaped
    EXPECT_EQ(RedactWith({{"on", true}}, text), "NHS number {PHONENUMBER_1} and {PHONENUMBER_2} and {EMAIL_1}");
    EXPECT_EQ(RedactWith({{"types", {"default", "nordic", "uk"}}}, text),
              "NHS number {NHS_1} and {PERSONNUMMER_1} and {EMAIL_1}");
    EXPECT_EQ(RedactWith({{"types", nlohmann::json::array({"Email"})}}, "a@example.com 078-05-1120"), "{EMAIL_1} 078-05-1120");
}

TEST(PiiPolicy, APlusOrMinusAddsToOrRemovesFromTheDefaultSet) {
    const std::string text = "811228-9874 and a@example.com, passport X1234567, card 4111 1111 1111 1111";
    // "+nordic" keeps everything on by default and adds the Nordic identifiers
    const std::string nordic = RedactWith({{"types", nlohmann::json::array({"+nordic"})}}, text);
    EXPECT_NE(nordic.find("{PERSONNUMMER_1}"), std::string::npos);
    EXPECT_NE(nordic.find("{EMAIL_1}"), std::string::npos);
    EXPECT_NE(nordic.find("{CREDITCARD_1}"), std::string::npos);
    // "-Passport" removes one type and keeps the rest
    const std::string no_passport = RedactWith({{"types", nlohmann::json::array({"-Passport"})}}, text);
    EXPECT_NE(no_passport.find("X1234567"), std::string::npos);
    EXPECT_NE(no_passport.find("{EMAIL_1}"), std::string::npos);
    // they combine, in any order, and "default" can be written out
    const std::string both = RedactWith({{"types", nlohmann::json::array({"default", "+uk", "-Email", "+nordic"})}}, text);
    EXPECT_NE(both.find("a@example.com"), std::string::npos);
    EXPECT_NE(both.find("{PERSONNUMMER_1}"), std::string::npos);
    // a list with no sign still means exactly that list
    EXPECT_EQ(RedactWith({{"types", nlohmann::json::array({"Email"})}}, "a@example.com 078-05-1120"), "{EMAIL_1} 078-05-1120");
    // a pack can be removed too
    EXPECT_NE(RedactWith({{"types", nlohmann::json::array({"-nordic"})}}, "010190-1234").find("{PHONENUMBER_1}"), std::string::npos);
}

TEST(PiiPolicy, TheLintAcceptsASignedTypeAndFindsATypoBehindIt) {
    const auto lint = [](const nlohmann::json& types) {
        return Policy::Lint(nlohmann::json{{"checks", {{"pii", {{"types", types}}}}}});
    };
    EXPECT_TRUE(lint(nlohmann::json::array({"+nordic", "-Passport", "+NHS"})).empty());
    const auto bad = lint(nlohmann::json::array({"+Emial"}));
    ASSERT_EQ(bad.size(), 1u);
    EXPECT_NE(bad[0].find("did you mean \"Email\""), std::string::npos);
}

TEST(PiiPolicy, OperatorsAndTheAllowListComeFromThePolicy) {
    const nlohmann::json cfg = {{"operators", {{"CreditCard", {{"type", "mask"}, {"keep", 4}}}}},
                                {"allowList", nlohmann::json::array({"support@example.com"})}};
    EXPECT_EQ(RedactWith(cfg, "card 4111 1111 1111 1111, mail support@example.com, mail alex@example.com"),
              "card **** **** **** 1111, mail support@example.com, mail {EMAIL_1}");
}

TEST(PiiPolicy, MinConfidenceComesFromThePolicy) {
    EXPECT_EQ(RedactWith({{"minConfidence", "strong"}}, "ssn 536-90-4399 mail a@example.com"), "ssn 536-90-4399 mail {EMAIL_1}");
}

TEST(PiiPolicy, TheLintSaysWhatTheLevelsAreWhenALevelIsMistyped) {
    const auto lint = [](const nlohmann::json& types) {
        return Policy::Lint(nlohmann::json{{"checks", {{"pii", {{"types", types}}}}}});
    };
    EXPECT_TRUE(lint({"+pl2", "+pl3", "+pl4", "pl3"}).empty());
    for (const char* slip : {"+pl1", "+pl5", "+PL0"}) {
        const auto bad = lint({slip});
        ASSERT_EQ(bad.size(), 1u) << slip;
        EXPECT_NE(bad[0].find("privacy levels"), std::string::npos) << bad[0];
        EXPECT_EQ(bad[0].find("did you mean \"pl\""), std::string::npos) << "pl is the country pack for Poland: " << bad[0];
    }
    EXPECT_TRUE(lint({"+pl"}).empty()) << "pl is a country pack";
}

TEST(PiiPolicy, TheLintReportsBadPiiOptions) {
    const auto lint = [](const nlohmann::json& pii_cfg) {
        return Policy::Lint(nlohmann::json{{"checks", {{"pii", pii_cfg}}}});
    };
    EXPECT_TRUE(lint({{"types", {"default", "nordic", "NHS"}}, {"minConfidence", "weak"},
                      {"operators", {{"IBAN", {{"type", "mask"}, {"keep", 4}, {"char", "#"}}}}}}).empty());
    const auto bad_type = lint({{"types", nlohmann::json::array({"Emial"})}});
    ASSERT_EQ(bad_type.size(), 1u);
    EXPECT_NE(bad_type[0].find("not a PII type or pack"), std::string::npos);
    EXPECT_NE(bad_type[0].find("did you mean \"Email\""), std::string::npos);
    EXPECT_EQ(lint({{"minConfidence", "certain"}}).size(), 1u);
    EXPECT_EQ(lint({{"operators", {{"Emial", {{"type", "mask"}}}}}}).size(), 1u);
    EXPECT_EQ(lint({{"operators", {{"Email", {{"type", "shred"}}}}}}).size(), 1u);
    EXPECT_EQ(lint({{"operators", {{"Email", {{"type", "mask"}, {"char", "ab"}}}}}}).size(), 1u);
    EXPECT_EQ(lint({{"operators", "mask"}}).size(), 1u);
}

TEST(PiiPolicy, ExfilUsesTheFieldNameAsAHint) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    CheckContext c;
    c.checkpoint = Checkpoint::kToolCall;
    c.tool_name = "web-search";
    c.tool_kind = "read";
    c.args = nlohmann::json{{"query", "12345678"}};
    EXPECT_EQ(e.Check(c).action, Action::kPass);   // eight digits are only digits
    c.args = nlohmann::json{{"tlf", "12345678"}};
    const Verdict v = e.Check(c);                  // under "tlf" they are a phone number
    EXPECT_EQ(v.action, Action::kEscalate);
    EXPECT_NE(v.reason.find("PhoneNumber"), std::string::npos);
    c.args = nlohmann::json{{"contact", {{"cpr", "0101901234"}}}};
    EXPECT_NE(e.Check(c).reason.find("CPR"), std::string::npos);
}

// --- substitution: stand-ins for PII ---------------------------------------------------------------------------

namespace {

struct Sample {
    pii::Type type;
    const char* original;
    const char* before;   // the words a gated type needs in front of it
    bool detectable;      // a stand-in that is itself recognised as PII (SSN stand-ins are 9xx, never issued)
};

const Sample kSamples[] = {
    {pii::Type::kEmail, "alex@example.com", "mail ", true},
    {pii::Type::kPhoneNumber, "+44 20 7946 0958", "call ", true},
    {pii::Type::kSsn, "078-05-1120", "ssn ", false},
    {pii::Type::kIban, "DE89 3704 0044 0532 0130 00", "iban ", true},
    {pii::Type::kCreditCard, "4111 1111 1111 1111", "card ", true},
    {pii::Type::kCpr, "010190-1234", "id ", true},
    {pii::Type::kDateOfBirth, "14 March 1987", "born ", true},
    {pii::Type::kPassport, "X1234567", "passport ", true},
    {pii::Type::kCryptoWallet, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "send to ", true},
    {pii::Type::kCryptoWallet, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "send to ", true},
    {pii::Type::kCryptoWallet, "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "send to ", true},
    {pii::Type::kPersonnummer, "811228-9874", "id ", true},
    {pii::Type::kHetu, "131052-308T", "id ", true},
    {pii::Type::kFnr, "01019010046", "id ", true},
    {pii::Type::kNhs, "943 476 5919", "NHS number ", true},
    {pii::Type::kNino, "AB 12 34 56 C", "NI ", true},
    {pii::Type::kAbaRouting, "021000021", "routing number ", true},
};

}  // namespace

TEST(PiiSubstitution, EveryStandInIsOfItsTypeAndPassesItsValidator) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto det = All();
    for (const Sample& s : kSamples) {
        std::set<std::string> seen;
        for (unsigned attempt = 0; attempt < 120; ++attempt) {
            const std::string stand_in = d::MakeSurrogate(s.type, "test-key", s.original, pii::Operator{}, attempt);
            ASSERT_FALSE(stand_in.empty()) << pii::TypeName(s.type);
            seen.insert(stand_in);
            EXPECT_EQ(stand_in.find(s.original), std::string::npos);
            if (s.detectable) {
                EXPECT_EQ(Types(det, std::string(s.before) + stand_in + " ."), pii::TypeName(s.type))
                    << pii::TypeName(s.type) << ": " << stand_in;
            }
        }
        EXPECT_GT(seen.size(), 60u) << pii::TypeName(s.type) << " has too few stand-ins to avoid collisions";
    }
}

TEST(PiiSubstitution, StandInsComeFromReservedOrUnissuedRanges) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto make = [](pii::Type t, const char* original) {
        return d::MakeSurrogate(t, "k", original, pii::Operator{}, 0);
    };
    EXPECT_NE(make(pii::Type::kEmail, "a@b.io").find("@example.org"), std::string::npos);
    EXPECT_NE(make(pii::Type::kPhoneNumber, "+44 20 7946 0958").find(" 555 01"), std::string::npos);
    EXPECT_EQ(make(pii::Type::kSsn, "078-05-1120")[0], '9');
    EXPECT_NE(make(pii::Type::kIban, "DE89370400440532013000").find("ZZZZ"), std::string::npos);
    EXPECT_EQ(make(pii::Type::kCreditCard, "4111111111111111").rfind("4000 0000", 0), 0u);
}

TEST(PiiSubstitution, ACardCanKeepItsLastDigits) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Operator op;
    op.keep = 4;
    for (unsigned attempt = 0; attempt < 50; ++attempt) {
        const std::string card = d::MakeSurrogate(pii::Type::kCreditCard, "k", "4111 1111 1111 1234", op, attempt);
        EXPECT_EQ(card.substr(card.size() - 4), "1234") << card;
        std::string digits;
        for (char c : card) if (d::IsDigit(c)) digits.push_back(c);
        EXPECT_TRUE(d::LuhnValid(digits)) << card;
    }
}

TEST(PiiSubstitution, TheSameValueGetsTheSameStandInAndDifferentValuesDifferentOnes) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    cfg.surrogate_key = "session-secret";
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    const std::string a = det.Substitute("write to alex@example.com and sam@example.com, then alex@example.com again", map);
    ASSERT_EQ(map.entries().size(), 2u);
    const std::string alex = map.FindOriginal(pii::Type::kEmail, "alex@example.com")->surrogate;
    const std::string sam = map.FindOriginal(pii::Type::kEmail, "sam@example.com")->surrogate;
    EXPECT_NE(alex, sam);
    EXPECT_EQ(a, "write to " + alex + " and " + sam + ", then " + alex + " again");
    // a second call with the map: nothing new, the same stand-ins; a different casing is the same value
    EXPECT_EQ(det.Substitute("ALEX@example.com", map), alex);
    EXPECT_EQ(map.entries().size(), 2u);
    // the same key gives the same stand-in in a fresh map (a restarted app, a second process)
    pii::SubstitutionMap fresh;
    det.Substitute("alex@example.com", fresh);
    EXPECT_EQ(fresh.FindOriginal(pii::Type::kEmail, "alex@example.com")->surrogate, alex);
    // and another key a different one
    pii::Config other = std::move(cfg);
    other.surrogate_key = "another";
    pii::SubstitutionMap map2;
    pii::Detector(other).Substitute("alex@example.com", map2);
    EXPECT_NE(map2.FindOriginal(pii::Type::kEmail, "alex@example.com")->surrogate, alex);
}

TEST(PiiLevels, EveryTypeHasAtMostOneLevelAndThePacksAreLevelsFromTheirFloorUp) {
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kEmail), 2);
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kPerson), 2);
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kCreditCard), 3);
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kNrp), 3);
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kGpsCoordinate), 3);
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kDate), 0);       // a date alone is nobody's secret
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kLocation), 0);   // nor is a city
    std::bitset<pii::kTypeCount> pl2, pl3, pl4;
    ASSERT_TRUE(pii::PackTypes("pl2", &pl2));
    ASSERT_TRUE(pii::PackTypes("PL3", &pl3));
    ASSERT_TRUE(pii::PackTypes("pl4", &pl4));
    EXPECT_FALSE(pii::PackTypes("pl5", &pl4));
    EXPECT_FALSE(pii::PackTypes("pl1", &pl4));   // level 1 is what is kept: there is nothing to protect
    EXPECT_TRUE(pl2.test(static_cast<std::size_t>(pii::Type::kEmail)));
    EXPECT_FALSE(pl3.test(static_cast<std::size_t>(pii::Type::kEmail)));
    EXPECT_TRUE(pl3.test(static_cast<std::size_t>(pii::Type::kCreditCard)));
    EXPECT_TRUE(pl2.test(static_cast<std::size_t>(pii::Type::kCreditCard)));   // pl2 means 2, 3 and 4
    EXPECT_FALSE(pl4.test(static_cast<std::size_t>(pii::Type::kCreditCard)));
    EXPECT_TRUE((pl3 & ~pl2).none());   // each pack is inside the one below
    EXPECT_TRUE((pl4 & ~pl3).none());
    // a national identifier from the table is level 3
    EXPECT_EQ(pii::PrivacyLevel(pii::Type::kBrCpf), 3);
}

TEST(PiiSubstitution, ALabelIsReadableNumberedPerTypeAndPutBack) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    cfg.surrogate_key = "session-secret";
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kLabel;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    const std::string safe = det.Substitute("write to alex@example.com and sam@example.com, then alex@example.com again", map);
    EXPECT_EQ(safe, "write to {Email_1} and {Email_2}, then {Email_1} again");
    ASSERT_EQ(map.entries().size(), 2u);
    EXPECT_EQ(map.Restore(safe), "write to alex@example.com and sam@example.com, then alex@example.com again");
    // a list the host kept from an earlier session keeps its numbers, and a new value takes the next one
    pii::SubstitutionMap later(map.entries());
    EXPECT_EQ(det.Substitute("sam@example.com, kim@example.com", later), "{Email_2}, {Email_3}");
    // {Email_1} is not read as personal data again, and {Email_10} is not {Email_1} followed by a zero
    EXPECT_TRUE(det.Find(safe, std::nullopt, &map).empty());
    pii::SubstitutionMap ten;
    for (int i = 1; i <= 10; ++i) ten.Add({pii::Type::kEmail, "u" + std::to_string(i) + "@example.com", "{Email_" + std::to_string(i) + "}"});
    EXPECT_EQ(ten.Restore("{Email_10} and {Email_1}"), "u10@example.com and u1@example.com");
}

TEST(PiiSubstitution, AStandInAlreadyHandedOutIsNotPiiAgain) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    const std::string safe = det.Substitute("mail alex@example.com or call 4155550132", map);
    EXPECT_EQ(det.Find(safe).size(), 2u);                      // on its own, the stand-ins look like PII ...
    EXPECT_TRUE(det.Find(safe, std::nullopt, &map).empty());   // ... but the map says they are ours
    EXPECT_EQ(det.Substitute(safe, map), safe);
    EXPECT_EQ(map.entries().size(), 2u);
}

TEST(PiiSubstitution, RestoreTurnsStandInsBackInAnyCaseAndOnlyWholeTokens) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    const std::string text = "Refund 4111 1111 1111 1111 to alex@example.com, born 14 March 1987, iban DE89 3704 0044 0532 0130 00.";
    std::vector<pii::Match> matches;
    const std::string safe = det.Substitute(text, map, &matches);
    EXPECT_EQ(matches.size(), 4u);
    for (const char* real : {"4111 1111 1111 1111", "alex@example.com", "14 March 1987", "DE89 3704 0044 0532 0130 00"})
        EXPECT_EQ(safe.find(real), std::string::npos) << real;
    std::vector<pii::Substitution> used;
    EXPECT_EQ(map.Restore(safe, &used), text);
    EXPECT_EQ(used.size(), 4u);
    // the model changed the case of an address: still restored
    const std::string alex = map.FindOriginal(pii::Type::kEmail, "alex@example.com")->surrogate;
    std::string upper = alex;
    for (char& c : upper) c = d::ToUpper(c);
    EXPECT_EQ(map.Restore("cc " + upper), "cc alex@example.com");
    // glued to more letters or digits it is another token
    EXPECT_EQ(map.Restore("x" + alex), "x" + alex);
    EXPECT_EQ(map.Restore("nothing to restore here"), "nothing to restore here");
}

TEST(PiiSubstitution, ATypeWithAnotherOperatorKeepsIt) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    cfg.operators[static_cast<std::size_t>(pii::Type::kEmail)].kind = pii::Operator::Kind::kSurrogate;
    auto& card = cfg.operators[static_cast<std::size_t>(pii::Type::kCreditCard)];
    card.kind = pii::Operator::Kind::kMask;
    card.keep = 4;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    const std::string out = det.Substitute("alex@example.com, 4111 1111 1111 1111, 078-05-1120", map);
    EXPECT_EQ(map.entries().size(), 1u);
    EXPECT_NE(out.find("**** **** **** 1111"), std::string::npos);
    EXPECT_NE(out.find("{SSN_1}"), std::string::npos);
}

TEST(PiiSubstitution, EveryTypeCarriesCaveatsForTheUi) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    CURBLANE_REQUIRE(PII_NATIONAL_IDS);   // their caveats come from the table
    for (std::size_t i = 0; i < pii::kTypeCount; ++i) {
        const auto caveats = pii::CaveatsFor(static_cast<pii::Type>(i));
        EXPECT_FALSE(caveats.empty()) << pii::TypeName(static_cast<pii::Type>(i));
        for (const auto& c : caveats) { EXPECT_GT(std::strlen(c.code), 0u); EXPECT_GT(std::strlen(c.text), 20u); }
    }
    bool dob_age = false;
    for (const auto& c : pii::CaveatsFor(pii::Type::kDateOfBirth)) dob_age = dob_age || std::string(c.code) == "age-and-dates";
    EXPECT_TRUE(dob_age);
}

TEST(PiiSubstitution, GeneratedBitcoinAddressesPassTheChecksum) {
    std::uint8_t hash[20];
    for (int i = 0; i < 40; ++i) {
        for (int k = 0; k < 20; ++k) hash[k] = static_cast<std::uint8_t>(i * 7 + k * 13);
        EXPECT_TRUE(d::BitcoinBase58Valid(d::BitcoinLegacyAddress(0x00, hash)));
        EXPECT_TRUE(d::BitcoinBech32Valid(d::BitcoinSegwitAddress(hash)));
    }
    hash[0] = 0;   // a leading zero byte is written as '1'
    EXPECT_TRUE(d::BitcoinBase58Valid(d::BitcoinLegacyAddress(0x00, hash)));
}

TEST(PiiDetector, ALineBreakEndsAPhoneNumber) {
    const pii::Detector det;
    // the next row's id is not part of the number
    EXPECT_EQ(det.Redact("17,Alex,+44 20 7946 0958\n18,Sam,n/a"), "17,Alex,{PHONENUMBER_1}\n18,Sam,n/a");
    EXPECT_EQ(det.Redact("17,Alex,(415) 555-0132\n18,Sam"), "17,Alex,{PHONENUMBER_1}\n18,Sam");
}

TEST(PiiSubstitution, ANumberNextToAStandInDoesNotSwallowIt) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    const pii::Detector det(cfg);
    pii::SubstitutionMap map;
    // the stand-in has fewer digits than the number it replaced, so "2026" would fit into one number with it
    const std::string safe = det.Substitute("Call +44 20 7946 0958 2026 for the details.", map);
    ASSERT_EQ(map.entries().size(), 1u);
    EXPECT_TRUE(det.Find(safe, std::nullopt, &map).empty());
    EXPECT_EQ(det.Substitute(safe, map), safe);
    EXPECT_EQ(map.Restore(safe), "Call +44 20 7946 0958 2026 for the details.");
}

TEST(PiiSubstitution, ARebuiltDetectorHandsOutTheSameStandInsWithoutAKey) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    // an engine cache that is cleared, a policy that is reloaded: the default key must not change with the Detector
    pii::Config cfg;
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    pii::SubstitutionMap a, b;
    pii::Detector(cfg).Substitute("mail alex@example.com", a);
    pii::Detector(cfg).Substitute("mail alex@example.com", b);
    ASSERT_EQ(a.entries().size(), 1u);
    EXPECT_EQ(a.entries()[0].surrogate, b.entries()[0].surrogate);
}
TEST(PiiSubstitution, LabelsStayUniqueWhateverTheMapAlreadyHoldsAndNumberingDoesNotWalkThem) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    pii::Config cfg;
    for (auto& op : cfg.operators) op.kind = pii::Operator::Kind::kLabel;
    const pii::Detector det(cfg);
    {   // a list with a gap, and one whose only label is a high number: the new one must not collide
        pii::SubstitutionMap map;
        map.Add({pii::Type::kEmail, "old@example.com", "{Email_5}"});
        EXPECT_EQ(det.Substitute("kim@example.com", map), "{Email_2}");
        map.Add({pii::Type::kEmail, "x@example.com", "{Email_3}"});
        EXPECT_EQ(det.Substitute("lee@example.com", map), "{Email_4}");
        EXPECT_EQ(det.Substitute("ann@example.com", map), "{Email_6}") << "5 is taken, so it goes past it";
    }
    {   // 20000 values: every one used to walk all the labels before it (16 s); a count makes it one lookup each
        pii::SubstitutionMap map;
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 20000; ++i) det.Substitute("mail u" + std::to_string(i) + "@example.com", map);
        const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        EXPECT_EQ(map.entries().size(), 20000u);
        EXPECT_LT(seconds, 5.0) << "20000 labels took " << seconds << " s";
    }
}

