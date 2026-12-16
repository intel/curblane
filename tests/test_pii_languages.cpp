// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The words that say what a number is, in the languages of the country packs: phone, date of birth (the word and the month names),
// passport. Each example is a sentence a person might write; the numbers are synthetic.
#include <gtest/gtest.h>

#include "curblane/pii.h"

using namespace curblane::pii;

namespace {

std::vector<Match> Find(const std::string& text) { return Detector().Find(text); }

// The text of the first match of `type`, or "" when there is none.
std::string Matched(const std::string& text, Type type) {
    for (const Match& m : Find(text)) if (m.type == type) return text.substr(m.pos, m.len);
    return {};
}

}  // namespace

TEST(Languages, APhoneNumberAfterTheWordForItInEachLanguage) {
    EXPECT_EQ(Matched("Handy: 017612345678 bitte", Type::kPhoneNumber), "017612345678");
    EXPECT_EQ(Matched("Rufnummer 03012345678", Type::kPhoneNumber), "03012345678");
    EXPECT_EQ(Matched("T\xC3\xA9l\xC3\xA9phone : 0612345678", Type::kPhoneNumber), "0612345678");
    EXPECT_EQ(Matched("Portable 0612345678", Type::kPhoneNumber), "0612345678");
    EXPECT_EQ(Matched("Tel\xC3\xA9""fono: 612345678", Type::kPhoneNumber), "612345678");
    EXPECT_EQ(Matched("M\xC3\xB3vil 612345678", Type::kPhoneNumber), "612345678");
    EXPECT_EQ(Matched("Cellulare: 3331234567890", Type::kPhoneNumber), "");   // 13 digits: too long to be a national number
    EXPECT_EQ(Matched("Cellulare: 33312345678", Type::kPhoneNumber), "33312345678");
    EXPECT_EQ(Matched("Telefoonnummer 0612345678", Type::kPhoneNumber), "0612345678");
    EXPECT_EQ(Matched("Mobiel: 061234567", Type::kPhoneNumber), "061234567");
    EXPECT_EQ(Matched("Kom\xC3\xB3rka: 501234567", Type::kPhoneNumber), "501234567");
    EXPECT_EQ(Matched("Telefon kom\xC3\xB3rkowy 501234567", Type::kPhoneNumber), "501234567");
    EXPECT_EQ(Matched("Telem\xC3\xB3vel: 912345678", Type::kPhoneNumber), "912345678");
    EXPECT_EQ(Matched("Celular 912345678", Type::kPhoneNumber), "912345678");
    EXPECT_EQ(Matched("Puhelinnumero 0401234567", Type::kPhoneNumber), "0401234567");
    EXPECT_EQ(Matched("N\xC3\xBAmero de tel\xC3\xA9""fono: 612345678", Type::kPhoneNumber), "612345678");
    // the same digits without the word are a number, not a phone number
    EXPECT_EQ(Matched("Bestellung 017612345678 bitte", Type::kPhoneNumber), "");
    EXPECT_EQ(Matched("pedido 612345678", Type::kPhoneNumber), "");
}

TEST(Languages, ADateOfBirthWithItsWordAndItsMonthInEachLanguage) {
    const struct { const char* text; const char* date; } cases[] = {
        {"n\xC3\xA9 le 14 mars 1987 \xC3\xA0 Lyon", "14 mars 1987"},
        {"n\xC3\xA9""e le 14 f\xC3\xA9vrier 1987", "14 f\xC3\xA9vrier 1987"},
        {"Date de naissance : 14/03/1987", "14/03/1987"},
        {"nacido el 14 de marzo de 1987", "14 de marzo de 1987"},
        {"Fecha de nacimiento: 14 de septiembre del 1987", "14 de septiembre del 1987"},
        {"nato il 14 marzo 1987", "14 marzo 1987"},
        {"data di nascita: 14 gennaio 1987", "14 gennaio 1987"},
        {"nascido em 14 de mar\xC3\xA7o de 1987", "14 de mar\xC3\xA7o de 1987"},
        {"Data de nascimento 14/03/1987", "14/03/1987"},
        {"geboren op 14 maart 1987", "14 maart 1987"},
        {"geboortedatum: 14-03-1987", "14-03-1987"},
        {"geboren am 14. M\xC3\xA4rz 1987", "14. M\xC3\xA4rz 1987"},
        {"Geburtsdatum: 14. Dezember 1987", "14. Dezember 1987"},
        {"urodzony dnia 14 marca 1987", "14 marca 1987"},
        {"urodzona 14 wrze\xC5\x9Bnia 1987", "14 wrze\xC5\x9Bnia 1987"},
        {"Data urodzenia: 14.03.1987", "14.03.1987"},
        {"f\xC3\xB6""dd 14 mars 1987", "14 mars 1987"},
        {"f\xC3\xB8""dt 14. oktober 1987", "14. oktober 1987"},
        {"born on 14th of March 1987", "14th of March 1987"},
    };
    for (const auto& c : cases) EXPECT_EQ(Matched(c.text, Type::kDateOfBirth), c.date) << c.text;
}

TEST(Languages, ADateWithoutABirthWordIsJustADate) {
    for (const char* text : {"le 14 mars 1987 \xC3\xA0 Paris", "el 14 de marzo de 1987 en Madrid", "il 14 marzo 1987 a Roma", "op 14 maart 1987 in Utrecht",
                             "dnia 14 marca 1987 w Warszawie", "em 14 de mar\xC3\xA7o de 1987 em Lisboa", "am 14. M\xC3\xA4rz 1987 in Berlin"})
        EXPECT_EQ(Matched(text, Type::kDateOfBirth), "") << text;
}

TEST(Languages, AMonthNameThatIsAnotherWordInTheLanguageNextToItIsNotTaken) {
    // "mar" is the sea in Spanish and a month in English; with a birth word and a day before it, it is a month
    EXPECT_EQ(Matched("nacido 14 mar 1987", Type::kDateOfBirth), "14 mar 1987");
    EXPECT_EQ(Matched("nacido 14 marcha 1987", Type::kDateOfBirth), "");
    EXPECT_EQ(Matched("born 14 maybe 1987", Type::kDateOfBirth), "");
    EXPECT_EQ(Matched("born 14 janv. 1987", Type::kDateOfBirth), "14 janv. 1987");
    EXPECT_EQ(Matched("born 14 sept 1987", Type::kDateOfBirth), "14 sept 1987");
    EXPECT_EQ(Matched("born 31 f\xC3\xA9vr 1987", Type::kDateOfBirth), "") << "no 31st of February";
}

TEST(Languages, APassportNumberAfterTheWordForItInEachLanguage) {
    EXPECT_EQ(Matched("Passeport n\xC2\xB0 12AB34567", Type::kPassport), "12AB34567");
    EXPECT_EQ(Matched("num\xC3\xA9ro de passeport 12AB34567", Type::kPassport), "12AB34567");
    EXPECT_EQ(Matched("Pasaporte n\xC3\xBAmero AAB123456", Type::kPassport), "AAB123456");
    EXPECT_EQ(Matched("Passaporto n. YA1234567", Type::kPassport), "YA1234567");
    EXPECT_EQ(Matched("Paspoortnummer: AB1234567", Type::kPassport), "AB1234567");
    EXPECT_EQ(Matched("Paspoort NP1234567", Type::kPassport), "NP1234567");
    EXPECT_EQ(Matched("Paszport nr EA1234567", Type::kPassport), "EA1234567");
    EXPECT_EQ(Matched("Passaporte: P123456", Type::kPassport), "P123456");
    EXPECT_EQ(Matched("Reisepass C01X00T47", Type::kPassport), "C01X00T47");
    EXPECT_EQ(Matched("passport number 123456789", Type::kPassport), "123456789");
    EXPECT_EQ(Matched("Pasaporte ESPAÑOL", Type::kPassport), "") << "a word, not a number";
}
