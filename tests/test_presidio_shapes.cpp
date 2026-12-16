// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// config/presidio-shapes.json: the identifiers that are only a shape (a postcode, a vehicle registration, a driving licence number), defined
// with the policy's own `identifiers` instead of built in. Each is checked against a sample sentence, with the word and without it.
#include <gtest/gtest.h>

#include <fstream>
#include <iterator>

#include "curblane/guardrail_engine.h"

using namespace curblane;
using nlohmann::json;

namespace {

struct Sample { const char* name; const char* word; const char* value; };

// the numbers are invented, in the shape the register uses
const Sample kSamples[] = {
    {"DePlz", "PLZ", "10115"}, {"DeKfz", "Kennzeichen", "B-AB 1234"}, {"DeHandelsregister", "", "HRB 12345"},
    {"DeIdCard", "Personalausweis", "L01X00T47"}, {"DeFuehrerschein", "Fuehrerschein", "B072RRE2I55"}, {"DeLanr", "LANR", "123456789"},
    {"DeBsnr", "BSNR", "987654321"}, {"DeSteuernummer", "Steuernummer", "181/815/08155"}, {"InVehicleRegistration", "registration", "MH12AB1234"},
    {"InVoterId", "EPIC", "ABC1234567"}, {"ItDriverLicense", "patente", "AB1234567C"}, {"ItIdentityCard", "CIE", "CA12345AA"},
    {"KrDriverLicense", "", "11-05-123456-01"}, {"NgNin", "NIN", "12345678901"}, {"NgVehicleRegistration", "plate", "ABC-123DE"},
    {"PhTinLong", "", "123-456-789-000"}, {"PhTin", "TIN", "123-456-789"}, {"PhUmid", "UMID", "0028-1234567-9"},
    {"TrLicensePlate", "plaka", "34 ABC 123"}, {"UkDrivingLicence", "DVLA", "MORGA657054SM9IJ"}, {"UkPostcode", "postcode", "SW1A 1AA"},
    {"UkVehicleRegistration", "registration", "AB12 CDE"}, {"UsBankAccount", "account number", "12345678901"},
    {"UsDriverLicense", "driver license", "D1234567"},
    {"CaPostalCode", "postal code", "K1A 0B1"}, {"Uuid", "", "123e4567-e89b-12d3-a456-426614174000"}, {"UsClaimNumber", "claim", "4829173650"},
    {"UsHealthMemberId", "member", "XYZ123456789"}, {"UsPrescriptionNumber", "Rx", "7391846205"},
    {"UsPriorAuthorization", "prior authorization", "5502918374"}, {"UsProviderTaxId", "provider tin", "12-3456789"},
    {"UsReferralNumber", "referral", "8402715936"}, {"ZaCompanyRegistration", "CIPC", "2010/123456/07"},
    {"ZaCompanyRegistrationOld", "CIPC", "CK1998/012345"}, {"ZaDriverLicense", "licence", "1234567890AB"}, {"ZaIncomeTax", "SARS", "0123456789"},
    {"ZaLicensePlate", "number plate", "CA 123 GP"}, {"ZaPassport", "passport", "A12345678"},
    {"ZaTrafficRegister", "traffic register", "8001015009087"}, {"ZaVatNumber", "VAT", "4123456789"}, {"PhPassport", "passport", "P1234567A"},
    {"PhPassportOld", "passport", "EB1234567"},
};

json Shapes() {
    std::ifstream in(std::string(CURBLANE_SOURCE_DIR) + "/config/presidio-shapes.json", std::ios::binary);
    return json::parse(std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
}

}  // namespace

TEST(PresidioShapes, ThePolicyLintsCleanAndEveryDefinitionIsWellFormed) {
    const json doc = Shapes();
    EXPECT_TRUE(Policy::Lint(doc).empty());
    EXPECT_EQ(doc["checks"]["pii"]["identifiers"].size(), sizeof(kSamples) / sizeof(kSamples[0])) << "a definition without a sample";
}

TEST(PresidioShapes, EachShapeIsRedactedWithItsWordAndLeftAloneWithout) {
    json doc = Shapes();
    doc["checks"]["pii"]["outboundAction"] = "modify";
    doc["checks"]["pii"]["types"] = json::array({"Email"});   // only the shapes under test
    GuardrailEngine e(Policy::FromJson(doc));
    e.RegisterDefaults();
    for (const Sample& s : kSamples) {
        const std::string word = s.word;
        const std::string with = (word.empty() ? "ref " : word + " ") + s.value + " ok.";
        const Verdict v = e.Check(CheckContext::ForOutbound(with));
        std::string tag = "{";
        for (const char* p = s.name; *p; ++p) tag.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(*p))));
        tag += "_1}";
        EXPECT_NE(v.replacement.find(tag), std::string::npos) << s.name << ": " << with << " -> " << v.replacement;
        if (!word.empty()) {
            const std::string without = std::string("ref ") + s.value + " ok.";
            EXPECT_EQ(e.Check(CheckContext::ForOutbound(without)).action, Action::kPass) << s.name << " needs its word: " << without;
        }
    }
}
