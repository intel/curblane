// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The identifier table (src/curblane/pii_ids.cpp) and the network identifiers (pii_network.cpp): that each example is found, that a
// corrupted one is not, what needs a word before it, how they are written, the packs, and the stand-ins.
//
// The example values are synthetic. Where a published specimen exists it is used (CPF 111.444.777-35, the Chinese 11010519491231002X,
// the Spanish 12345678Z); the rest are values that pass the issuing authority's check digits, found by program and confirmed by an
// independent implementation (tests/ids_oracle.py, python-stdnum). They are not meant to belong to anyone.
#include "timing.h"
#include <gtest/gtest.h>

#include <chrono>

#include "curblane/pii.h"
#include "test_features.h"

using namespace curblane::pii;

namespace {

// `word`: what is written before it in a sentence, for the types that need one; `check`: the position of a check character
struct Example { Type type; const char* value; const char* word; int check; };

const Example kExamples[] = {
    {Type::kBrCpf, "11144477735", "CPF", -1}, {Type::kBrCnpj, "11222333000181", "CNPJ", -1}, {Type::kCnResidentId, "11010519491231002X", "", -1},
    {Type::kJpMyNumber, "931685016188", "My Number", -1}, {Type::kJpCorporateNumber, "6064555550627", "corporate number", -1},
    {Type::kUsItin, "912701234", "ITIN", -1}, {Type::kEsNif, "12345678Z", "DNI", -1}, {Type::kEsNie, "X1234567L", "NIE", -1},
    {Type::kFrNir, "159103589183936", "NIR", -1}, {Type::kDeTaxId, "29101314588", "Steuer-ID", -1}, {Type::kItFiscalCode, "RSSMRA85T10A562S", "", -1},
    {Type::kNlBsn, "111222333", "BSN", -1}, {Type::kIePps, "1234567TW", "PPS", 7}, {Type::kPlPesel, "44051401359", "PESEL", -1},
    {Type::kBeNationalNumber, "85070965536", "rijksregisternummer", -1}, {Type::kPtNif, "301283346", "NIF", -1},
    {Type::kUkUtr, "1281023822", "UTR", -1}, {Type::kAuTfn, "123456782", "TFN", -1}, {Type::kAuAbn, "51824753556", "ABN", -1},
    {Type::kAuMedicare, "2123456701", "Medicare", 8}, {Type::kCaSin, "742699960", "SIN", -1}, {Type::kNzIrd, "123008574", "IRD", -1},
    {Type::kInAadhaar, "753659142267", "Aadhaar", -1}, {Type::kInPan, "ABCPE1234F", "PAN", -1}, {Type::kSgNric, "S1234567D", "NRIC", -1},
    {Type::kZaId, "8001015009087", "ID number", -1}, {Type::kKrRrn, "9001011234568", "RRN", -1}, {Type::kTwId, "A123456789", "national ID", -1},
    {Type::kHkId, "A1234563", "HKID", -1}, {Type::kThTnin, "3901850815182", "national ID", -1},
    {Type::kMxCurp, "ANYI530102HCHHAJ31", "", -1}, {Type::kClRut, "92566636K", "RUT", -1}, {Type::kArCuit, "30484526309", "CUIT", -1},
    {Type::kIlId, "765828025", "teudat zehut", -1}, {Type::kMyNric, "690306031805", "NRIC", -1}, {Type::kTrTckn, "21532771862", "TCKN", -1},
    {Type::kChAhv, "7566439725844", "AHV", -1}, {Type::kIdNik, "6282556010615679", "NIK", -1}, {Type::kBgEgn, "4130120565", "EGN", -1},
    {Type::kCzRc, "6151147090", "rodne cislo", -1}, {Type::kEeIk, "33911276175", "isikukood", -1}, {Type::kLtAsmens, "69502044108", "asmens kodas", -1},
    {Type::kGrAmka, "02019105200", "AMKA", -1}, {Type::kHrOib, "79299239813", "OIB", -1}, {Type::kRoCnp, "1370830026755", "CNP", -1},
    {Type::kSiEmso, "1307040471393", "EMSO", -1}, {Type::kMxRfc, "GODE561231GR8", "RFC", -1},
    {Type::kAuAcn, "004085616", "ACN", -1}, {Type::kItVat, "00743110157", "partita IVA", -1}, {Type::kDeVatId, "136695976", "USt-IdNr", -1},
    {Type::kSeOrgNr, "5560160680", "organisationsnummer", -1}, {Type::kSgUen, "11793764M", "UEN", -1}, {Type::kInGstin, "27AAPFU0939F1ZV", "", -1},
    {Type::kKrBrn, "8841489119", "BRN", -1}, {Type::kUsNpi, "1234567893", "NPI", -1}, {Type::kDeRvnr, "15070649C103", "", -1},
    {Type::kDeKvnr, "A123456780", "KVNR", -1}, {Type::kUsMbi, "1EG4TE5MK73", "MBI", -1}, {Type::kUsDea, "AB1234563", "DEA", -1},
    // the EU and the EEA, completed
    {Type::kAtSvnr, "3518190295", "SVNR", 3}, {Type::kIsKennitala, "1506999759", "kennitala", 8}, {Type::kGrAfm, "786563551", "AFM", -1},
    {Type::kPlNip, "9684335326", "NIP", -1}, {Type::kSiDavcna, "62056174", "davcna stevilka", -1}, {Type::kDkCvr, "90083740", "CVR", -1},
    {Type::kNoOrgNr, "918746331", "organisasjonsnummer", -1}, {Type::kFiYtunnus, "02077642", "Y-tunnus", -1},
    {Type::kFrSiren, "691564041", "SIREN", -1}, {Type::kFrSiret, "34786122166683", "SIRET", -1},
    {Type::kPtCc, "735873557B03", "cartao de cidadao", -1}, {Type::kLvPersonasKods, "25110126060", "personas kods", -1},
    {Type::kLuMatricule, "1993122412358", "matricule", 12}, {Type::kMtIdCard, "1234567M", "ID card", -1}, {Type::kHuTaj, "123456788", "TAJ", 8}, {Type::kHuTaxId, "8300001239", "adoazonosito jel", 9},
};

// no check digit: a changed last character is not caught (they are told apart by their shape)
bool HasCheckDigit(Type t) {
    return t != Type::kUsItin && t != Type::kInPan && t != Type::kMyNric && t != Type::kIdNik && t != Type::kKrBrn && t != Type::kUsMbi;
}

Detector Only(Type t) {
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(t));
    return Detector(c);
}

std::vector<Match> Find(Type t, const std::string& text, bool hint) {
    return Only(t).Find(text, hint ? std::optional<Type>(t) : std::nullopt);
}

}  // namespace

TEST(IdTable, EveryExampleIsFoundAndMostCorruptedOnesAreNot) {
    for (const Example& e : kExamples) {
        const std::string v = e.value;
        const auto found = Find(e.type, v, /*hint=*/true);
        ASSERT_EQ(found.size(), 1u) << TypeName(e.type) << " " << v;
        EXPECT_EQ(found[0].type, e.type);
        EXPECT_EQ(found[0].len, v.size()) << TypeName(e.type);
        // a Korean number issued since October 2020 has no check digit, so a changed digit is still a number (with its word)
        if (!HasCheckDigit(e.type) || e.type == Type::kKrRrn) continue;
        // change the last character to each other of its kind: a check digit lets through at most a few of them
        int rejected = 0, tried = 0;
        const std::size_t at = e.check >= 0 ? static_cast<std::size_t>(e.check) : v.size() - 1;
        const bool letter = std::isalpha(static_cast<unsigned char>(v[at]));
        for (char c = letter ? 'A' : '0'; c <= (letter ? 'Z' : '9'); ++c) {
            if (c == v[at]) continue;
            std::string w = v;
            w[at] = c;
            ++tried;
            rejected += Find(e.type, w, true).empty();
        }
        EXPECT_GE(rejected * 10, tried * 7) << TypeName(e.type) << ": a changed last character passed too often";
    }
}

TEST(IdTable, NothingHintedAndNothingWordedIsFoundOnlyWhenTheShapeAndCheckAreSelectiveEnough) {
    // a number a validator alone cannot vouch for (nine digits, a one-in-eleven check) needs a word or its written form
    EXPECT_TRUE(Find(Type::kBrCpf, "Order 11144477735 shipped", false).empty());
    EXPECT_EQ(Find(Type::kBrCpf, "CPF: 11144477735", false).size(), 1u);
    EXPECT_EQ(Find(Type::kBrCpf, "CPF 111.444.777-35 do titular", false).size(), 1u);
    const auto formatted = Find(Type::kBrCpf, "ref 111.444.777-35 ok", false);   // written as a CPF is written: no word needed
    ASSERT_EQ(formatted.size(), 1u);
    EXPECT_EQ(formatted[0].confidence, Confidence::kMedium);
    EXPECT_EQ(Find(Type::kBrCpf, "CPF 111.444.777-35", false)[0].confidence, Confidence::kStrong);
    // a number with structure inside it (a date, a letter) stands on its own
    const auto ric = Find(Type::kCnResidentId, "contact 11010519491231002X today", false);
    ASSERT_EQ(ric.size(), 1u);
    EXPECT_EQ(ric[0].confidence, Confidence::kStrong);
    const auto cf = Find(Type::kItFiscalCode, "il codice RSSMRA85T10A562S del cliente", false);
    ASSERT_EQ(cf.size(), 1u);
    EXPECT_EQ(cf[0].confidence, Confidence::kStrong);
    // medium alone, strong with a word
    const auto nif_alone = Find(Type::kEsNif, "numero 12345678Z", false);
    ASSERT_EQ(nif_alone.size(), 1u);
    EXPECT_EQ(Find(Type::kEsNif, "DNI 12345678Z", false)[0].confidence, Confidence::kStrong);
    // the Dutch BSN is nine digits and an 11 test: only with a word
    EXPECT_TRUE(Find(Type::kNlBsn, "id 111222333", false).empty());
    EXPECT_EQ(Find(Type::kNlBsn, "BSN: 111222333", false).size(), 1u);
}

TEST(IdTable, TheWayANumberIsWrittenIsAccepted) {
    EXPECT_EQ(Find(Type::kAtSvnr, "SVNR 3518 190295", false).size(), 1u);
    EXPECT_EQ(Find(Type::kIsKennitala, "kennitala 150699-9759", false).size(), 1u);
    EXPECT_EQ(Find(Type::kPlNip, "NIP 968-433-53-26", false).size(), 1u);
    EXPECT_EQ(Find(Type::kFiYtunnus, "Y-tunnus 0207764-2", false).size(), 1u);
    EXPECT_EQ(Find(Type::kFrSiren, "SIREN 691 564 041", false).size(), 1u);
    EXPECT_EQ(Find(Type::kFrSiren, "SIREN 691.564.041", false).size(), 1u);
    EXPECT_EQ(Find(Type::kFrSiret, "SIRET 347 861 221 66683", false).size(), 1u);
    EXPECT_EQ(Find(Type::kPtCc, "cartao de cidadao 73587355 7 B03", false).size(), 1u);
    EXPECT_EQ(Find(Type::kLvPersonasKods, "personas kods 251101-26060", false).size(), 1u);
    EXPECT_EQ(Find(Type::kLvPersonasKods, "personas kods 32167723267", false).size(), 1u) << "the codes issued since 2017 start with 32 and carry no date";
    EXPECT_EQ(Find(Type::kNoOrgNr, "organisasjonsnummer 918 746 331", false).size(), 1u);
    EXPECT_EQ(Find(Type::kDkCvr, "CVR 90 08 37 40", false).size(), 1u);
    // eight to ten digits with a check pass often enough that none of these is a match without its word
    // European Union VAT numbers: the prefix in capitals and the check of the country
    EXPECT_EQ(Find(Type::kEuVat, "VAT DK90083740 ok", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "VAT DK 90083740 ok", false).size(), 1u) << "one space after the prefix";
    EXPECT_EQ(Find(Type::kEuVat, "BTW NL004495445B01", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "TVA FR40303265045", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "UID ATU13585627", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "NIP PL9684335326", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "PL 968-433-53-26", false).size(), 1u) << "hyphens inside the number";
    EXPECT_EQ(Find(Type::kEuVat, "BE 0017.185.133", false).size(), 1u) << "dots inside the number";
    EXPECT_EQ(Find(Type::kEuVat, "VAT DK90083740 5 pcs", false).size(), 1u) << "a number next to it is not part of it";
    EXPECT_EQ(Find(Type::kEuVat, "fr40303265045", false).size(), 0u);
    EXPECT_EQ(Find(Type::kEuVat, "FR40303265045", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "LV11098816263", false).size(), 1u) << "the personal code of a person";
    EXPECT_EQ(Find(Type::kEuVat, "CZ8611029471", false).size(), 1u) << "a sole trader: the birth number";
    EXPECT_EQ(Find(Type::kEuVat, "CZ530525698", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "SK0804027170", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "LT025758716910", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEuVat, "IE7+16898S", false).size(), 1u) << "the old Irish form";
    EXPECT_TRUE(Find(Type::kEuVat, "VAT DK90083741", false).empty()) << "wrong check digit";
    EXPECT_TRUE(Find(Type::kEuVat, "VAT dk90083740", false).empty()) << "the prefix is in capitals";
    EXPECT_TRUE(Find(Type::kEuVat, "VAT XX90083740", false).empty()) << "not a country";
    EXPECT_TRUE(Find(Type::kEuVat, "VAT DK900837401", false).empty()) << "glued to another digit";
    EXPECT_TRUE(Find(Type::kEuVat, "VATDK90083740", false).empty()) << "glued to letters";
    EXPECT_EQ(Find(Type::kLuMatricule, "matricule 1993 12 24 123 58", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kLuMatricule, "matricule 1993122412359", false).empty()) << "wrong check digit";
    EXPECT_TRUE(Find(Type::kLuMatricule, "matricule 1993023012358", false).empty()) << "30 February";
    EXPECT_EQ(Find(Type::kMtIdCard, "ID card 1234567M", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kMtIdCard, "ID card 1234567X", false).empty()) << "not a register letter";
    EXPECT_EQ(Find(Type::kHuTaj, "TAJ 123 456 788", false).size(), 1u);
    EXPECT_EQ(Find(Type::kHuTaj, "TAJ 123-456-788", false).size(), 1u);
    EXPECT_EQ(Find(Type::kHuTaxId, "ad\xC3\xB3" "azonos\xC3\xAD" "t\xC3\xB3 jel 8300001239", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kHuTaxId, "adoazonosito jel 8300001230", false).empty()) << "wrong check digit";
    EXPECT_TRUE(Find(Type::kHuTaxId, "adoazonosito jel 8990000009", false).empty()) << "a birth date after the year 2030";
    for (const Type t : {Type::kLuMatricule, Type::kHuTaj, Type::kHuTaxId, Type::kAtSvnr, Type::kGrAfm, Type::kSiDavcna, Type::kDkCvr, Type::kNoOrgNr, Type::kFrSiren, Type::kPlNip})
        for (const Example& e : kExamples)
            if (e.type == t) { EXPECT_TRUE(Find(t, std::string("ref ") + e.value + " shipped", false).empty()) << TypeName(t); }
    EXPECT_EQ(Find(Type::kBrCnpj, "CNPJ 11.222.333/0001-81", false).size(), 1u);
    EXPECT_EQ(Find(Type::kFrNir, "NIR 1 59 10 35 891 839 36", false).size(), 1u);
    EXPECT_EQ(Find(Type::kInAadhaar, "Aadhaar 7536 5914 2267", false).size(), 1u);
    EXPECT_EQ(Find(Type::kInAadhaar, "Aadhaar 7536-5914-2267", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kInAadhaar, "Aadhaar 7536 5914-2267", false).empty()) << "one separator, used throughout";
    EXPECT_EQ(Find(Type::kAuTfn, "TFN 123 456 782", false).size(), 1u);
    EXPECT_EQ(Find(Type::kAuMedicare, "Medicare 2123 45670 1", false).size(), 1u);
    EXPECT_EQ(Find(Type::kAuMedicare, "Medicare 2123456701 2", false).size(), 1u);   // the optional reference number is a separate token: the card number is found
    EXPECT_EQ(Find(Type::kKrRrn, "900101-1234568", false).size(), 1u);
    // numbers issued since October 2020 have no check digit: a real date and the century digit are all there is, so the word is needed
    EXPECT_EQ(Find(Type::kKrRrn, "RRN 960121-1234567", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kKrRrn, "ref 960121-1234567", false).empty());
    EXPECT_TRUE(Find(Type::kKrRrn, "RRN 960231-1234567", false).empty()) << "31 February";
    EXPECT_EQ(Find(Type::kHkId, "HKID A123456(3)", false).size(), 1u);
    EXPECT_EQ(Find(Type::kBeNationalNumber, "rijksregisternummer 85.07.09-655.36", false).size(), 1u);
    EXPECT_EQ(Find(Type::kEsNif, "dni 12345678z", false).size(), 1u) << "the letter in either case";
    EXPECT_EQ(Find(Type::kIePps, "PPS 1234567T", false).size(), 1u) << "the eight-character form";
    EXPECT_TRUE(Find(Type::kIePps, "PPS 1234567X", false).empty());
    EXPECT_EQ(Find(Type::kIePps, "PPS 1234567TW and 1234567T", false).size(), 2u) << "the second letter is ignored by the check, so both are valid";
}

TEST(IdTable, MoreCountriesAreWrittenTheWayTheyAreWritten) {
    EXPECT_EQ(Find(Type::kClRut, "RUT 12.345.678-5", false).size(), 1u);
    EXPECT_EQ(Find(Type::kClRut, "RUT 12345678-5", false).size(), 1u);
    EXPECT_EQ(Find(Type::kClRut, "RUT 92.566.636-K", false).size(), 1u);
    EXPECT_EQ(Find(Type::kClRut, "RUT 92566636k", false).size(), 1u) << "the K in either case";
    EXPECT_EQ(Find(Type::kClRut, "ref 12.345.678-5 ok", false).size(), 1u) << "written as a RUT is written";
    EXPECT_TRUE(Find(Type::kClRut, "ref 123456785 ok", false).empty());
    EXPECT_EQ(Find(Type::kArCuit, "CUIT 30-48452630-9", false).size(), 1u);
    EXPECT_EQ(Find(Type::kArCuit, "ref 30-48452630-9", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kArCuit, "ref 30484526309", false).empty());
    EXPECT_EQ(Find(Type::kMyNric, "NRIC 690306-03-1805", false).size(), 1u);
    EXPECT_EQ(Find(Type::kChAhv, "AHV-Nr. 756.6439.7258.44", false).size(), 1u);
    EXPECT_EQ(Find(Type::kChAhv, "ref 756.6439.7258.44", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kChAhv, "barcode 7566439725844", false).empty()) << "an EAN-13 of a Swiss product has the same prefix and check";
    EXPECT_EQ(Find(Type::kCzRc, "rodne cislo 615114/7090", false).size(), 1u);
    EXPECT_EQ(Find(Type::kCzRc, "ref 615114/7090", false).size(), 1u);
    EXPECT_EQ(Find(Type::kMxCurp, "contact ANYI530102HCHHAJ31 today", false)[0].confidence, Confidence::kStrong);
    EXPECT_EQ(Find(Type::kRoCnp, "id 1370830026755", false)[0].confidence, Confidence::kMedium);
    EXPECT_EQ(Find(Type::kRoCnp, "CNP 1370830026755", false)[0].confidence, Confidence::kStrong);
}

TEST(IdTable, TheNumbersPresidioHasThatWeAddedAreFoundTheWayTheyAreWritten) {
    EXPECT_EQ(Find(Type::kItVat, "P.IVA IT00743110157 srl", false).size(), 1u);
    EXPECT_EQ(Find(Type::kItVat, "partita iva 00743110157", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kItVat, "ref 00743110157", false).empty());
    EXPECT_EQ(Find(Type::kDeVatId, "USt-IdNr. DE136695976", false).size(), 1u);
    EXPECT_EQ(Find(Type::kDeVatId, "ref DE136695976", false).size(), 1u) << "the DE prefix is the word";
    EXPECT_TRUE(Find(Type::kDeVatId, "ref 136695976", false).empty());
    EXPECT_EQ(Find(Type::kSeOrgNr, "ref 556016-0680", false).size(), 1u) << "written as an organisation number is written";
    EXPECT_TRUE(Find(Type::kSeOrgNr, "ref 811228-9874", false).empty()) << "a personnummer has a month as its third and fourth digits";
    EXPECT_EQ(Find(Type::kSgUen, "UEN 201330279E", false).size(), 1u);
    EXPECT_EQ(Find(Type::kSgUen, "UEN R13MH6888D", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kSgUen, "UEN 201330279F", false).empty());
    EXPECT_EQ(Find(Type::kInGstin, "invoice 27AAPFU0939F1ZV today", false)[0].confidence, Confidence::kStrong) << "a PAN inside, Z, a check: no word needed";
    EXPECT_TRUE(Find(Type::kInGstin, "27AAPFU0939F1ZW", false).empty());
    EXPECT_EQ(Find(Type::kKrBrn, "ref 884-14-89119", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kKrBrn, "ref 8841489119", false).empty());
    EXPECT_EQ(Find(Type::kUsNpi, "NPI: 1234567893", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kUsNpi, "id 1234567893", false).empty());
    EXPECT_EQ(Find(Type::kDeRvnr, "15 070649 C 103", false).size(), 1u);
    EXPECT_EQ(Find(Type::kDeRvnr, "see 15070649C103 please", false)[0].confidence, Confidence::kStrong);
    EXPECT_TRUE(Find(Type::kDeRvnr, "see 15070649C104 please", false).empty());
    EXPECT_EQ(Find(Type::kDeKvnr, "KVNR A123456780", false).size(), 1u);
    EXPECT_EQ(Find(Type::kUsMbi, "ref 1EG4-TE5-MK73", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kUsMbi, "ref 1EG4TE5MK73", false).empty());
    EXPECT_TRUE(Find(Type::kUsMbi, "MBI 1SG4TE5MK73", false).empty()) << "S is never used";
    EXPECT_EQ(Find(Type::kAuAcn, "ACN 004 085 616", false).size(), 1u);
}

TEST(IdTable, AWebAddressIsFoundWithItsPathAndWithoutTheSentenceAroundIt) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    const auto url = [](const std::string& text) {
        std::vector<std::string> out;
        for (const Match& m : Only(Type::kUrl).Find(text)) out.push_back(text.substr(m.pos, m.len));
        return out;
    };
    EXPECT_EQ(url("see https://example.com/a/b?x=1&y=2#top now"), std::vector<std::string>{"https://example.com/a/b?x=1&y=2#top"});
    EXPECT_EQ(url("Visit www.example.org."), std::vector<std::string>{"www.example.org"});
    EXPECT_EQ(url("(http://example.com/a_(b))"), std::vector<std::string>{"http://example.com/a_(b)"});
    EXPECT_EQ(url("(see http://example.com/page)"), std::vector<std::string>{"http://example.com/page"});
    EXPECT_EQ(url("at http://user:pw@host.example.net:8080/x?q=1, then"), std::vector<std::string>{"http://user:pw@host.example.net:8080/x?q=1"});
    EXPECT_EQ(url("HTTPS://EXAMPLE.COM/X and ftp://files.example.org/a.zip"), (std::vector<std::string>{"HTTPS://EXAMPLE.COM/X", "ftp://files.example.org/a.zip"}));
    EXPECT_TRUE(url("http://localhost:3000/").empty()) << "no dot, no top-level domain";
    EXPECT_TRUE(url("version 1.2.3 and example.com and www.").empty());
    EXPECT_TRUE(url("https://-bad-.com/ https://exa mple.com").size() <= 1u);
    EXPECT_TRUE(url("https://example.c0m/").empty()) << "the top-level domain is letters";
    // opt-in with the network pack, and the stand-in is on a reserved domain
    std::bitset<kTypeCount> b;
    ASSERT_TRUE(PackTypes("network", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kUrl)]);
    EXPECT_FALSE(DefaultTypes()[static_cast<std::size_t>(Type::kUrl)]);
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(Type::kUrl));
    for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
    SubstitutionMap map;
    const std::string out = Detector(c).Substitute("open https://intranet.corp.example/reports/q3 now", map, nullptr);
    ASSERT_EQ(map.entries().size(), 1u);
    EXPECT_EQ(map.entries()[0].surrogate.rfind("https://example.org/", 0), 0u) << map.entries()[0].surrogate;
    EXPECT_EQ(map.Restore(out), "open https://intranet.corp.example/reports/q3 now");
}

TEST(IdTable, AMexicanRfcMayHoldAnAmpersandAndAnNTilde) {
    // the name part is letters, & and the N-tilde: the scanner is asked at every word start when the type is on
    const std::string person = "Mi RFC es \xC3\x91" "AVA850101AB3, gracias.";
    const auto a = Find(Type::kMxRfc, person, false);
    ASSERT_EQ(a.size(), 1u);
    EXPECT_EQ(person.substr(a[0].pos, a[0].len), "\xC3\x91" "AVA850101AB3");
    EXPECT_EQ(a[0].confidence, Confidence::kStrong);
    EXPECT_EQ(Find(Type::kMxRfc, "empresa A&B850101K17 SA", false).size(), 1u);
    EXPECT_EQ(Find(Type::kMxRfc, "empresa CIA7006153F3 SA", false).size(), 1u) << "twelve characters: a company";
    EXPECT_EQ(Find(Type::kMxRfc, "rfc gode561231gr8", false).size(), 1u) << "lower case";
    EXPECT_EQ(Find(Type::kMxRfc, "RFC GODE561231JRA", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC GODE561231JR0", false).empty());
    EXPECT_EQ(Find(Type::kMxRfc, "rfc \xC3\xB1" "ava850101ab3", false).size(), 1u) << "a lower-case n-tilde";
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC \xC3\x91" "AVA850101AB4", false).empty()) << "a wrong check character";
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC XGODE561231GR8", false).empty()) << "glued to more letters";
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC GODE561231GR89", false).empty()) << "glued to more digits";
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC BUEI561231GR8", false).empty()) << "a prefix the register never issues";
    EXPECT_TRUE(Find(Type::kMxRfc, "RFC GODE561331GR8", false).empty()) << "not a date";
    // it is opt-in: the mx pack, which a user in Mexico gets from the region
    EXPECT_FALSE(DefaultTypes()[static_cast<std::size_t>(Type::kMxRfc)]);
    std::bitset<kTypeCount> b;
    ASSERT_TRUE(PackTypes("mx", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kMxRfc)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kMxCurp)]);
    ASSERT_TRUE(PackTypes("latam", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kMxRfc)]);
}

TEST(IdTable, TheAlphanumericBrazilianCnpjIsFoundAlongsideTheNumericOne) {
    // from July 2026 new CNPJs have letters in the first twelve characters
    EXPECT_EQ(Find(Type::kBrCnpj, "CNPJ B0CP9VH3SEWR63", false).size(), 1u);
    EXPECT_EQ(Find(Type::kBrCnpj, "CNPJ B0.CP9.VH3/SEWR-63", false).size(), 1u);
    EXPECT_EQ(Find(Type::kBrCnpj, "ref B0.CP9.VH3/SEWR-63", false).size(), 1u) << "written as a CNPJ is written";
    EXPECT_TRUE(Find(Type::kBrCnpj, "CNPJ B0CP9VH3SEWR64", false).empty()) << "a wrong check digit";
    EXPECT_TRUE(Find(Type::kBrCnpj, "ref B0CP9VH3SEWR63", false).empty()) << "a word or its written form";
    EXPECT_EQ(Find(Type::kBrCnpj, "CNPJ 11.222.333/0001-81", false).size(), 1u) << "the numeric form is unchanged";
}

TEST(IdTable, WordsWithDiacriticsAndInOtherScriptsAreRecognised) {
    EXPECT_EQ(Find(Type::kIlId, "\xD7\xAA\xD7\xA2\xD7\x95\xD7\x93\xD7\xAA \xD7\x96\xD7\x94\xD7\x95\xD7\xAA: 765828025", false).size(), 1u);   // Hebrew: identity card
    EXPECT_EQ(Find(Type::kGrAmka, "\xCE\x91\xCE\x9C\xCE\x9A\xCE\x91: 02019105200", false).size(), 1u);   // Greek: AMKA
    EXPECT_EQ(Find(Type::kBgEgn, "\xD0\x95\xD0\x93\xD0\x9D: 4130120565", false).size(), 1u);   // Cyrillic: EGN
    EXPECT_EQ(Find(Type::kCzRc, "rodn\xC3\xA9 \xC4\x8D\xC3\xADslo: 6151147090", false).size(), 1u);   // unformatted: only the word makes it one
    EXPECT_EQ(Find(Type::kTrTckn, "kimlik numaras\xC4\xB1 21532771862", false).size(), 1u);
}

TEST(IdTable, ANumberInGroupsThatGoesOnIsPartOfSomethingLonger) {
    // a card in fours: its first twelve digits pass the one-in-eleven My Number check by chance, and its last twelve might too
    EXPECT_TRUE(Find(Type::kJpMyNumber, "My Number 4111 1111 1111 1112", false).empty());
    EXPECT_TRUE(Find(Type::kInAadhaar, "Aadhaar 7536 5914 2267 8890", false).empty());
    EXPECT_EQ(Find(Type::kInAadhaar, "Aadhaar 7536 5914 2267.", false).size(), 1u);
    EXPECT_EQ(Find(Type::kInAadhaar, "Aadhaar 7536 5914 2267, 1234", false).size(), 1u) << "a comma ends it";
}

TEST(IdTable, ANumberGluedToOtherCharactersIsNotTheNumber) {
    EXPECT_TRUE(Find(Type::kBrCpf, "CPF 111444777351", false).empty());
    EXPECT_TRUE(Find(Type::kBrCpf, "CPF x11144477735", false).empty());
    EXPECT_TRUE(Find(Type::kCnResidentId, "a11010519491231002Xb", false).empty());
    const auto in_text = Find(Type::kBrCpf, "O CPF 111.444.777-35, por favor.", false);
    ASSERT_EQ(in_text.size(), 1u);
    EXPECT_EQ(std::string("O CPF 111.444.777-35, por favor.").substr(in_text[0].pos, in_text[0].len), "111.444.777-35");
}

TEST(IdTable, WordsInOtherScriptsAreRecognised) {
    // Japanese: "My Number: ..." in katakana; "corporate number" in kanji; Korean and Chinese likewise
    EXPECT_EQ(Find(Type::kJpMyNumber, "\xE3\x83\x9E\xE3\x82\xA4\xE3\x83\x8A\xE3\x83\xB3\xE3\x83\x90\xE3\x83\xBC\xEF\xBC\x9A""931685016188", false).size(), 1u);
    EXPECT_TRUE(Find(Type::kJpMyNumber, "ID 931685016188", false).empty());
    EXPECT_EQ(Find(Type::kKrRrn, "\xEC\xA3\xBC\xEB\xAF\xBC\xEB\x93\xB1\xEB\xA1\x9D\xEB\xB2\x88\xED\x98\xB8: 9001011234568", false)[0].confidence, Confidence::kStrong);
}

TEST(IdTable, ChecksumLessShapesNeedAWordOrAFormat) {
    // an ITIN is 9xx-7x-xxxx: the group ranges are the whole rule
    EXPECT_TRUE(Find(Type::kUsItin, "id 912701234", false).empty());
    EXPECT_EQ(Find(Type::kUsItin, "ITIN 912-70-1234", false).size(), 1u);
    EXPECT_EQ(Find(Type::kUsItin, "ref 912-70-1234", false).size(), 1u) << "written as an ITIN is written";
    EXPECT_TRUE(Find(Type::kUsItin, "ITIN 912-89-1234", false).empty()) << "group 89 is not issued";
}

TEST(IdTable, PacksGroupTheCountries) {
    std::bitset<kTypeCount> b;
    ASSERT_TRUE(PackTypes("br", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kBrCpf)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kBrCnpj)]);
    EXPECT_FALSE(b[static_cast<std::size_t>(Type::kEsNif)]);
    ASSERT_TRUE(PackTypes("eu", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kEsNif)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kPlPesel)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kCpr)]) << "the Nordic identifiers that exist since earlier belong to the EU pack";
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kPersonnummer)]);
    EXPECT_FALSE(b[static_cast<std::size_t>(Type::kBrCpf)]);
    ASSERT_TRUE(PackTypes("gdpr", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kIePps)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kUkUtr)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kNhs)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kFnr)]);
    ASSERT_TRUE(PackTypes("english", &b));
    for (Type t : {Type::kUsItin, Type::kAuTfn, Type::kCaSin, Type::kNzIrd, Type::kIePps, Type::kSsn, Type::kNino}) EXPECT_TRUE(b[static_cast<std::size_t>(t)]) << TypeName(t);
    EXPECT_FALSE(b[static_cast<std::size_t>(Type::kJpMyNumber)]);
    ASSERT_TRUE(PackTypes("asia", &b));
    for (Type t : {Type::kCnResidentId, Type::kJpMyNumber, Type::kKrRrn, Type::kTwId, Type::kInAadhaar, Type::kSgNric}) EXPECT_TRUE(b[static_cast<std::size_t>(t)]) << TypeName(t);
    ASSERT_TRUE(PackTypes("network", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kIpAddress)]);
    EXPECT_FALSE(PackTypes("atlantis", &b));
    // none of them is on by default: a country is opted into
    for (const Example& e : kExamples) EXPECT_FALSE(DefaultTypes()[static_cast<std::size_t>(e.type)]) << TypeName(e.type);
}

TEST(IdTable, EveryStandInPassesTheSameChecksAndKeepsTheWayItWasWritten) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    for (const Example& e : kExamples) {
        Config c;
        c.enabled.reset();
        c.enabled.set(static_cast<std::size_t>(e.type));
        for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
        c.surrogate_key = "ids-test";
        const Detector d(c);
        SubstitutionMap map;
        const std::string text = std::string("x ") + (*e.word ? std::string(e.word) + " " : std::string()) + e.value + " y";
        const std::string out = d.Substitute(text, map, nullptr);
        // with a hint the original is found; so the stand-in, which is a valid value, is found too
        ASSERT_EQ(map.entries().size(), 1u) << TypeName(e.type) << ": " << out;
        const std::string stand = map.entries()[0].surrogate;
        EXPECT_NE(stand, e.value) << TypeName(e.type);
        EXPECT_EQ(stand.size(), std::string(e.value).size()) << TypeName(e.type) << ": " << stand;
        const auto again = d.Find(stand, e.type);
        EXPECT_EQ(again.size(), 1u) << TypeName(e.type) << " stand-in " << stand << " must itself pass the check";
        EXPECT_EQ(map.Restore(out), text) << TypeName(e.type);
        EXPECT_NE(out.find(e.word), std::string::npos) << "the word before it is kept";
        // stable
        SubstitutionMap map2;
        EXPECT_EQ(d.Substitute(text, map2, nullptr), out);
    }
}

TEST(IdTable, AStandInKeepsTheSeparatorsOfTheOriginal) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(Type::kBrCpf));
    for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
    SubstitutionMap map;
    const std::string out = Detector(c).Substitute("CPF 111.444.777-35 e CPF 11144477735", map, nullptr);
    ASSERT_EQ(map.entries().size(), 2u);
    for (const auto& s : map.entries()) {
        if (s.original == "111.444.777-35") {
            EXPECT_EQ(s.surrogate.size(), 14u);
            EXPECT_EQ(s.surrogate[3], '.');
            EXPECT_EQ(s.surrogate[7], '.');
            EXPECT_EQ(s.surrogate[11], '-');
        } else {
            EXPECT_EQ(s.surrogate.size(), 11u);
            EXPECT_EQ(s.surrogate.find_first_not_of("0123456789"), std::string::npos);
        }
    }
    (void)out;
}

TEST(IdTable, TheCaveatsSayWhatAStandInCostsAndAnEmbeddedBirthDateIsOneOfThem) {
    const auto codes = [](Type t) {
        std::vector<std::string> c;
        for (const Caveat& v : CaveatsFor(t)) c.push_back(v.code);
        return c;
    };
    EXPECT_EQ(codes(Type::kBrCpf), (std::vector<std::string>{"exact-value", "derived-details"}));
    EXPECT_EQ(codes(Type::kCnResidentId), (std::vector<std::string>{"age-and-dates", "exact-value", "derived-details"}));
    EXPECT_EQ(codes(Type::kPlPesel).front(), "age-and-dates");
    EXPECT_EQ(codes(Type::kIpAddress), (std::vector<std::string>{"exact-value", "derived-details"}));
}

TEST(IdTable, ATypeIsAddressedByNameAndByAFieldName) {
    Type t;
    ASSERT_TRUE(ParseType("brcpf", &t));
    EXPECT_EQ(t, Type::kBrCpf);
    EXPECT_EQ(TypeForFieldName("cpf"), Type::kBrCpf);
    EXPECT_EQ(TypeForFieldName("Aadhaar"), Type::kInAadhaar);
    EXPECT_EQ(TypeForFieldName("my_number"), Type::kJpMyNumber);
    // a field called cpf says what an otherwise unremarkable number is
    EXPECT_EQ(Only(Type::kBrCpf).Find("11144477735", Type::kBrCpf).size(), 1u);
    EXPECT_TRUE(Only(Type::kBrCpf).Find("11144477735").empty());
}

// --- network identifiers ---------------------------------------------------------------------------------------------

namespace {
Detector Network() {
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(Type::kIpAddress));
    c.enabled.set(static_cast<std::size_t>(Type::kMacAddress));
    return Detector(c);
}
std::string Found(const std::string& text) {
    std::string out;
    for (const Match& m : Network().Find(text)) out += std::string(TypeName(m.type)) + ":" + text.substr(m.pos, m.len) + " ";
    return out;
}
}  // namespace

TEST(Network, APublicIpv4AddressIsFound) {
    EXPECT_EQ(Found("request from 142.250.74.14 at noon"), "IPAddress:142.250.74.14 ");
    EXPECT_EQ(Found("client 93.184.216.34."), "IPAddress:93.184.216.34 ");
    EXPECT_EQ(Found("a 151.101.1.69/24 block"), "IPAddress:151.101.1.69 ");
    // four single digits is a version far more often than an address (and the famous ones are public resolvers)
    EXPECT_EQ(Found("upgrade from 1.2.3.4 to 2.0.0.1"), "");
    EXPECT_EQ(Found("DNS 8.8.8.8"), "");
    EXPECT_EQ(Found("the ip is 8.8.8.8"), "IPAddress:8.8.8.8 ") << "with a word, it is an address";
}

TEST(Network, ARangeThatIdentifiesNobodyNeedsAWord) {
    for (const char* a : {"10.0.0.5", "192.168.1.20", "172.16.4.9", "127.0.0.1", "169.254.1.1", "203.0.113.7", "224.0.0.1"})
        EXPECT_EQ(Found(std::string("host ") + a + " up"), "") << a;
    EXPECT_EQ(Found("IP address 192.168.1.20 is on the LAN"), "IPAddress:192.168.1.20 ");
    EXPECT_EQ(Found("ip: 10.0.0.5"), "IPAddress:10.0.0.5 ");
}

TEST(Network, VersionsTimesAndAlmostAddressesAreNot) {
    EXPECT_EQ(Found("version 1.2.3.4 released"), "");
    EXPECT_EQ(Found("v8.8.8.8"), "");
    EXPECT_EQ(Found("1.2.3.4.5"), "");
    EXPECT_EQ(Found("256.1.1.1"), "");
    EXPECT_EQ(Found("01.2.3.4"), "") << "a leading zero";
    EXPECT_EQ(Found("at 12:30:45 today"), "");
    EXPECT_EQ(Found("score 3:2:1"), "");
    EXPECT_EQ(Found("the 8.8.8 sub-release"), "");
}

TEST(Network, Ipv6AddressesAreFoundWhenGlobal) {
    EXPECT_EQ(Found("addr 2606:4700:4700::1111 ok"), "IPAddress:2606:4700:4700::1111 ");
    EXPECT_EQ(Found("addr 2a00:1450:4001:81b::200e ok"), "IPAddress:2a00:1450:4001:81b::200e ");
    EXPECT_EQ(Found("ip 2606:4700:4700:0000:0000:0000:0000:1111"),
              "IPAddress:2606:4700:4700:0000:0000:0000:0000:1111 ");
    EXPECT_EQ(Found("ip 12:30:45"), "");
    EXPECT_EQ(Found("ip 2001:abcd:1234:5678:9abc:def0"), "");
    EXPECT_EQ(Found("2001:db8::1"), "") << "the documentation range";
    EXPECT_EQ(Found("fe80::1ff:fe23:4567:890a"), "") << "link-local";
    EXPECT_EQ(Found("IPv6 fe80::1ff:fe23:4567:890a"), "IPAddress:fe80::1ff:fe23:4567:890a ");
}

TEST(Network, MacAddressesInTheirUsualForms) {
    EXPECT_EQ(Found("nic 3C:22:FB:12:34:56 up"), "MACAddress:3C:22:FB:12:34:56 ");
    EXPECT_EQ(Found("nic 3c-22-fb-12-34-56 up"), "MACAddress:3c-22-fb-12-34-56 ");
    EXPECT_EQ(Found("MAC address 3c22.fb12.3456"), "MACAddress:3c22.fb12.3456 ");
    EXPECT_EQ(Found("nic 00:00:00:00:00:00"), "") << "all zeros names nobody";
    EXPECT_EQ(Found("ff:ff:ff:ff:ff:ff"), "");
    EXPECT_EQ(Found("3C:22:FB:12:34"), "") << "five pairs are not an address";
    EXPECT_EQ(Found("3C:22-FB:12:34:56"), "") << "one separator throughout";
    EXPECT_EQ(Found("build 1234.5678.9012"), "") << "digits only is not enough without a word";
}

TEST(Network, StandInsComeFromRangesReservedForDocumentation) {
    CURBLANE_REQUIRE(PII_SUBSTITUTION);
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(Type::kIpAddress));
    c.enabled.set(static_cast<std::size_t>(Type::kMacAddress));
    for (auto& op : c.operators) op.kind = Operator::Kind::kSurrogate;
    const Detector d(c);
    SubstitutionMap map;
    const std::string text = "client 93.184.216.34, v6 2606:4700:4700::1111, nic 3C:22:FB:12:34:56 and 3c-22-fb-12-34-57";
    const std::string out = d.Substitute(text, map, nullptr);
    ASSERT_EQ(map.entries().size(), 4u) << out;
    for (const auto& s : map.entries()) {
        if (s.type == Type::kIpAddress && s.original.find(':') == std::string::npos)
            EXPECT_TRUE(s.surrogate.rfind("192.0.2.", 0) == 0 || s.surrogate.rfind("198.51.100.", 0) == 0 || s.surrogate.rfind("203.0.113.", 0) == 0) << s.surrogate;
        else if (s.type == Type::kIpAddress)
            EXPECT_EQ(s.surrogate.rfind("2001:db8::", 0), 0u) << s.surrogate;
        else {
            EXPECT_EQ(s.surrogate.substr(0, 14).find("00"), 0u) << s.surrogate;   // 00:00:5E:00:53:xx / 00-00-5e-00-53-xx
            EXPECT_EQ(s.surrogate[2], s.original[2]) << "the separator is kept: " << s.surrogate;
        }
    }
    EXPECT_EQ(map.Restore(out), text);
}

TEST(IdTable, AWebAddressStartsBoundTheWorkAndTrailingBracketsAreCountedOnce) {
    Config c;
    c.enabled.reset();
    c.enabled.set(static_cast<std::size_t>(Type::kUrl));
    const Detector d(c);
    const auto t0 = std::chrono::steady_clock::now();
    // many starts inside one long run that never form an address, and a long run of closing brackets at the end of one
    std::string many;
    for (int i = 0; i < 40000; ++i) many += "http://-/";
    EXPECT_TRUE(d.Find(many).empty());
    const std::string brackets = "http://example.com/a" + std::string(200000, ')');
    const auto found = d.Find(brackets);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(brackets.substr(found[0].pos, found[0].len), "http://example.com/a");
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_LT(ms, 2000.0 * curblane_tests::kSlowBuild) << "took " << ms << " ms";
}

TEST(IdTable, ACountryPackHasTheOlderTypesOfThatCountryAndTheTablesTogether) {
    std::bitset<kTypeCount> b;
    ASSERT_TRUE(PackTypes("us", &b));
    for (Type t : {Type::kSsn, Type::kAbaRouting, Type::kUsItin, Type::kUsNpi, Type::kUsMbi, Type::kUsDea}) EXPECT_TRUE(b[static_cast<std::size_t>(t)]) << TypeName(t);
    ASSERT_TRUE(PackTypes("uk", &b));
    for (Type t : {Type::kNhs, Type::kNino, Type::kUkUtr}) EXPECT_TRUE(b[static_cast<std::size_t>(t)]) << TypeName(t);
    ASSERT_TRUE(PackTypes("nordic", &b));
    for (Type t : {Type::kCpr, Type::kPersonnummer, Type::kHetu, Type::kFnr, Type::kSeOrgNr}) EXPECT_TRUE(b[static_cast<std::size_t>(t)]) << TypeName(t);
    ASSERT_TRUE(PackTypes("se", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kPersonnummer)]);
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kSeOrgNr)]);
    ASSERT_TRUE(PackTypes("dk", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kCpr)]);
    ASSERT_TRUE(PackTypes("no", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kFnr)]);
    ASSERT_TRUE(PackTypes("fi", &b));
    EXPECT_TRUE(b[static_cast<std::size_t>(Type::kHetu)]);
    // every country a region can name gets, from its region, every type of its pack
    for (const char* region : {"US", "GB", "SE", "DK", "NO", "FI", "BR", "DE"}) {
        const auto packs = PacksForRegion(region);
        ASSERT_FALSE(packs.empty()) << region;
    }
}
