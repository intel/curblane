// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Where the user is. The host says (a country code or a locale tag; curblane does not guess), and the `pii` check also looks for that
// country's identifiers, for the text and for tool arguments, without the policy having to list every pack.
#include <gtest/gtest.h>

#include <thread>

#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"
#include "curblane/session.h"
#include "test_features.h"

using namespace curblane;
using nlohmann::json;

namespace {

GuardrailEngine Engine(const json& pii = json::object()) {
    json cfg = {{"outboundAction", "modify"}};
    cfg.update(pii);
    GuardrailEngine e(Policy::FromJson(json{{"checks", {{"pii", cfg}}}}));
    e.RegisterDefaults();
    return e;
}

const char* kCpfText = "O CPF do cliente e 111.444.777-35, obrigado.";

}  // namespace

TEST(Region, ACountryCodeOrALocaleTagNamesACountryAndALanguageDoesNot) {
    EXPECT_EQ(pii::NormalizeRegion("BR"), "BR");
    EXPECT_EQ(pii::NormalizeRegion("pt-BR"), "BR");
    EXPECT_EQ(pii::NormalizeRegion("pt_br"), "BR");
    EXPECT_EQ(pii::NormalizeRegion("en-GB"), "GB");
    EXPECT_EQ(pii::NormalizeRegion("zh-Hans-CN"), "CN");
    EXPECT_EQ(pii::NormalizeRegion("pt"), "") << "a language";
    EXPECT_EQ(pii::NormalizeRegion("in"), "") << "a language (Indonesian, in old tags), not India";
    EXPECT_EQ(pii::NormalizeRegion("BRA"), "");
    EXPECT_EQ(pii::NormalizeRegion(""), "");
    EXPECT_EQ(pii::NormalizeRegion("12"), "");
}

TEST(Region, ACountryHasItsPackAndTheEuAndUkShareTheGdprOne) {
    EXPECT_EQ(pii::PacksForRegion("BR"), std::vector<std::string>{"br"});
    EXPECT_EQ(pii::PacksForRegion("pt-BR"), std::vector<std::string>{"br"});
    EXPECT_EQ(pii::PacksForRegion("JP"), std::vector<std::string>{"jp"});
    EXPECT_EQ(pii::PacksForRegion("DE"), std::vector<std::string>{"gdpr"});
    EXPECT_EQ(pii::PacksForRegion("DK"), std::vector<std::string>{"gdpr"});
    EXPECT_EQ(pii::PacksForRegion("GB"), std::vector<std::string>{"gdpr"});
    EXPECT_EQ(pii::PacksForRegion("NO"), std::vector<std::string>{"gdpr"});
    EXPECT_TRUE(pii::PacksForRegion("AQ").empty());
    EXPECT_TRUE(pii::PacksForRegion("").empty());
}

TEST(Region, TheUsersCountrysIdentifiersAreFoundWithoutThePolicyListingThem) {
    GuardrailEngine e = Engine();   // the default types: no Brazilian CPF
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText)).action, Action::kPass);
    const Verdict br = e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("BR"));
    EXPECT_EQ(br.action, Action::kModify);
    EXPECT_EQ(br.replacement, "O CPF do cliente e {BRCPF_1}, obrigado.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("pt-BR")).action, Action::kModify) << "a locale tag works";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("DE")).action, Action::kPass) << "another country's packs do not";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("pt")).action, Action::kPass) << "a bare language is not a country";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("garbage")).action, Action::kPass);
    // and the other way: a German user's tax number
    const std::string de = "Meine Steuer-ID ist 29101314588.";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(de)).action, Action::kPass);
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(de).WithRegion("DE")).action, Action::kModify);
}

TEST(Region, ThePolicyCanSwitchItOffOrChooseThePacksItself) {
    GuardrailEngine off = Engine({{"regions", false}});
    EXPECT_EQ(off.Check(CheckContext::ForOutbound(kCpfText).WithRegion("BR")).action, Action::kPass);

    // a deployment that wants more for a country than the default: Brazil also gets the network identifiers
    GuardrailEngine custom = Engine({{"regionPacks", {{"BR", json::array({"br", "network"})}, {"XX", json::array({"+gdpr"})}}}});
    const Verdict v = custom.Check(CheckContext::ForOutbound("CPF 111.444.777-35 from 142.250.74.14").WithRegion("BR"));
    EXPECT_EQ(v.replacement, "CPF {BRCPF_1} from {IPADDRESS_1}");
    EXPECT_EQ(custom.Check(CheckContext::ForOutbound("Steuer-ID 29101314588").WithRegion("XX")).action, Action::kModify);

    // what the policy already turns on is not added twice and costs nothing
    GuardrailEngine already = Engine({{"types", json::array({"+br"})}});
    EXPECT_EQ(already.Check(CheckContext::ForOutbound(kCpfText)).action, Action::kModify);
    EXPECT_EQ(already.Check(CheckContext::ForOutbound(kCpfText).WithRegion("BR")).action, Action::kModify);
}

TEST(Region, ItComesFromJsonAndShowsInTheAuditRecordAndTheSession) {
    const CheckContext a = CheckContext::FromJson(json{{"checkpoint", "outbound"}, {"answer_text", "x"}, {"region", "BR"}});
    EXPECT_EQ(a.region, "BR");
    const CheckContext b = CheckContext::FromJson(json{{"checkpoint", "outbound"}, {"answer_text", "x"}, {"locale", "pt-BR"}});
    EXPECT_EQ(b.locale, "pt-BR");
    EXPECT_TRUE(b.region.empty());
    const CheckContext c = CheckContext::FromJson(json{{"checkpoint", "outbound"}, {"locale", "pt-BR"}, {"region", "DE"}});
    EXPECT_EQ(c.region, "DE");
    EXPECT_EQ(c.locale, "pt-BR") << "kept apart from the region";
    EXPECT_EQ(a.ToAuditJson()["region"], "BR");

    GuardrailEngine e = Engine();
    Session s(e, "cloud");
    s.SetRegion("BR");
    EXPECT_EQ(s.Outbound(kCpfText).action, Action::kModify);
    Session none(e, "cloud");
    EXPECT_EQ(none.Outbound(kCpfText).action, Action::kPass);
    EXPECT_EQ(s.Check(CheckContext::ForOutbound(kCpfText).WithRegion("DE")).action, Action::kPass) << "the call's own region wins";
}

TEST(Region, ItAppliesToToolArgumentsToo) {
    CURBLANE_REQUIRE(ACTION_CHECKS);
    GuardrailEngine e = Engine();
    CheckContext call = CheckContext::ForToolCall("web-search", {{"query", "CPF 111.444.777-35 fraude"}});
    EXPECT_EQ(e.Check(call).action, Action::kPass) << "an unremarkable search: the number is not one of the default types";
    call.region = "BR";
    const Verdict v = e.Check(call);
    EXPECT_EQ(v.action, Action::kEscalate) << "a Brazilian taxpayer number leaving in a search query";
    EXPECT_NE(v.reason.find("BrCpf"), std::string::npos) << v.reason;
}

TEST(Region, TheSettingsAreLinted) {
    EXPECT_TRUE(Policy::Lint(json{{"checks", {{"pii", {{"regions", true}, {"regionPacks", {{"BR", json::array({"br", "+network"})}, {"pt-BR", json::array({"br"})}}}}}}}}).empty());
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"pii", {{"regionPacks", {{"Brazil", json::array({"br"})}}}}}}}}).empty()) << "not a country code";
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"pii", {{"regionPacks", {{"BR", json::array({"brazl"})}}}}}}}}).empty()) << "not a pack";
    EXPECT_FALSE(Policy::Lint(json{{"checks", {{"pii", {{"regionPacks", {{"BR", "br"}}}}}}}}).empty()) << "not an array";
}

TEST(Region, SeveralThreadsAskingForDifferentCountriesAtOnceAreSafe) {
    GuardrailEngine e = Engine();
    const char* regions[] = {"BR", "DE", "JP", "US", "pt-BR", "CN", "XX", ""};
    std::vector<std::thread> threads;
    std::atomic<int> modified{0};
    for (int t = 0; t < 8; ++t)
        threads.emplace_back([&, t] {
            for (int i = 0; i < 300; ++i) {
                const Verdict v = e.Check(CheckContext::ForOutbound(kCpfText).WithRegion(regions[(t + i) % 8]));
                if (std::string(regions[(t + i) % 8]).find("BR") != std::string::npos || std::string(regions[(t + i) % 8]).find("br") != std::string::npos) {
                    if (v.action == Action::kModify) ++modified;
                }
            }
        });
    for (auto& th : threads) th.join();
    EXPECT_GT(modified.load(), 0);
}

TEST(Region, TheCountriesAddedLaterHaveTheirPacksToo) {
    for (const char* c : {"MX", "CL", "AR", "IL", "MY", "TR", "CH", "ID"}) EXPECT_FALSE(pii::PacksForRegion(c).empty()) << c;
    EXPECT_EQ(pii::PacksForRegion("es-MX"), std::vector<std::string>{"mx"});
    for (const char* c : {"BG", "CZ", "SK", "EE", "GR", "HR", "LT", "RO", "SI"}) EXPECT_EQ(pii::PacksForRegion(c), std::vector<std::string>{"gdpr"}) << c;
    GuardrailEngine e = Engine();
    const std::string curp = "Mi CURP es ANYI530102HCHHAJ31, gracias.";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(curp)).action, Action::kPass);
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(curp).WithRegion("es-MX")).replacement, "Mi CURP es {MXCURP_1}, gracias.");
    const std::string ro = "CNP 1370830026755";
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(ro).WithRegion("RO")).replacement, "CNP {ROCNP_1}");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(ro).WithRegion("CH")).action, Action::kPass) << "another country's pack";
}

TEST(Region, TheCountryOfTheTimezoneAndTheCountryOfTheLanguageAreBothLookedFor) {
    GuardrailEngine e = Engine();
    const std::string both = "CPF 111.444.777-35 and Steuer-ID 29101314588.";
    // a Brazilian (language pt-BR) living in Germany (timezone): both countries' numbers
    const Verdict v = e.Check(CheckContext::ForOutbound(both).WithRegion("DE").WithLocale("pt-BR"));
    EXPECT_EQ(v.replacement, "CPF {BRCPF_1} and Steuer-ID {DETAXID_1}.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(both).WithRegion("DE")).replacement, "CPF 111.444.777-35 and Steuer-ID {DETAXID_1}.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(both).WithLocale("pt-BR")).replacement, "CPF {BRCPF_1} and Steuer-ID 29101314588.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(both).WithLocale("pt")).action, Action::kPass) << "a language alone names no country";
    Session s(e, "cloud");
    s.SetRegion("DE");
    s.SetLocale("pt-BR");
    EXPECT_EQ(s.Outbound(both).replacement, "CPF {BRCPF_1} and Steuer-ID {DETAXID_1}.");
}

TEST(Region, ManyDifferentPairsOfCountriesDoNotGrowTheCacheWithoutEnd) {
    GuardrailEngine e = Engine();
    const char* codes[] = {"BR", "CN", "JP", "KR", "TW", "HK", "TH", "SG", "IN", "US", "CA", "AU", "NZ", "ZA", "MX", "CL", "AR", "IL", "MY", "TR",
                           "CH", "ID", "DE", "FR", "ES", "IT", "NL", "PL", "BE", "PT", "DK", "SE", "NO", "FI", "IE", "GB", "BG", "CZ", "EE", "GR"};
    for (const char* a : codes)
        for (const char* b : codes)
            EXPECT_NE(e.Check(CheckContext::ForOutbound("CPF 111.444.777-35").WithRegion(a).WithLocale(std::string("xx-") + b)).action, Action::kBlock);
    EXPECT_EQ(e.Check(CheckContext::ForOutbound(kCpfText).WithRegion("BR").WithLocale("xx-US")).action, Action::kModify) << "still protected after the limit";
}

TEST(Region, AUserInTheUsAndOneInTheUkGetTheirCountrysWholePack) {
    GuardrailEngine e = Engine();
    EXPECT_EQ(e.Check(CheckContext::ForOutbound("ITIN 912-70-1234 and NPI 1234567893.").WithRegion("US")).replacement, "ITIN {USITIN_1} and NPI {USNPI_1}.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound("UTR 12810 23822.").WithRegion("GB")).replacement, "UTR {UKUTR_1}.");
    EXPECT_EQ(e.Check(CheckContext::ForOutbound("Org nr 556016-0680.").WithRegion("SE")).replacement, "Org nr {SEORGNR_1}.");
}
