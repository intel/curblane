// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The names of the entity types, and the process-wide names of the identifiers a policy defines. Always built: a verdict, a
// call's context and a session name types (substitutions, restore) whether or not this build has the PII detector.
#include <array>
#include <atomic>
#include <mutex>

#include "entity_internal.h"

namespace curblane::entity {
namespace {

constexpr std::size_t kBuiltinCount = static_cast<std::size_t>(Type::kCustomFirst);
constexpr const char* kTypeNames[kBuiltinCount] = {
    "Email", "PhoneNumber", "SSN", "IBAN", "CreditCard", "CPR", "DateOfBirth", "Passport", "CryptoWallet",
    "Personnummer", "HETU", "FNR", "NHS", "NINO", "ABA", "Person", "Address", "Location",
    "IPAddress", "MACAddress", "BrCpf", "BrCnpj", "CnResidentId", "JpMyNumber", "JpCorporateNumber", "UsItin", "EsNif", "EsNie", "FrNir", "DeTaxId", "ItFiscalCode", "NlBsn", "IePps", "PlPesel", "BeNationalNumber", "PtNif", "UkUtr", "AuTfn", "AuAbn", "AuMedicare", "CaSin", "NzIrd", "InAadhaar", "InPan", "SgNric", "ZaId", "KrRrn", "TwId", "HkId", "ThTnin",
    "MxCurp", "ClRut", "ArCuit", "IlId", "MyNric", "TrTckn", "ChAhv", "IdNik", "BgEgn", "CzRc", "EeIk", "LtAsmens", "GrAmka", "HrOib", "RoCnp", "SiEmso", "MxRfc",
    "AuAcn", "ItVat", "DeVatId", "SeOrgNr", "SgUen", "InGstin", "KrBrn", "UsNpi", "DeRvnr", "DeKvnr", "UsMbi", "Url", "UsDea", "Organization", "Nrp", "Date", "Identifier",
    "AtSvnr", "IsKennitala", "GrAfm", "PlNip", "SiDavcna", "DkCvr", "NoOrgNr", "FiYtunnus", "FrSiren", "FrSiret", "PtCc", "LvPersonasKods", "HuTaj", "HuTaxId", "EuVat", "LuMatricule", "MtIdCard", "Age", "Imei", "Vin", "GpsCoordinate"};

constexpr std::size_t kMaxName = 32;

bool IEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (detail::ToLower(a[i]) != detail::ToLower(b[i])) return false;
    return true;
}

// --- the names: a slot per name, for the life of the process ------------------------------------------------------------------

struct Registry {
    std::mutex mu;
    std::array<std::string, kCustomSlots> names;
    std::array<std::atomic<const char*>, kCustomSlots> published{};   // set once, read without the lock
    std::size_t used = 0;
};

Registry& TheRegistry() {
    static Registry r;
    return r;
}

}  // namespace

const char* TypeName(Type t) {
    const std::size_t i = static_cast<std::size_t>(t);
    return i < kBuiltinCount ? kTypeNames[i] : detail::CustomTypeName(t);
}

const char* ConfidenceName(Confidence c) {
    switch (c) {
        case Confidence::kWeak: return "weak";
        case Confidence::kMedium: return "medium";
        case Confidence::kStrong: return "strong";
    }
    return "weak";
}

bool ParseType(std::string_view name, Type* out) {
    for (std::size_t i = 0; i < kBuiltinCount; ++i)
        if (IEquals(name, kTypeNames[i])) { *out = static_cast<Type>(i); return true; }
    return detail::FindCustomType(name, out);
}

bool ParseConfidence(std::string_view name, Confidence* out) {
    for (Confidence c : {Confidence::kWeak, Confidence::kMedium, Confidence::kStrong})
        if (IEquals(name, ConfidenceName(c))) { *out = c; return true; }
    return false;
}

std::optional<Type> TypeForFieldName(std::string_view key) {
    std::string k;
    for (char c : key) if (detail::IsAlnum(c)) k.push_back(detail::ToLower(c));
    struct Entry { const char* name; Type type; };
    static const Entry kEntries[] = {
        {"email", Type::kEmail}, {"emailaddress", Type::kEmail}, {"mail", Type::kEmail},
        {"phone", Type::kPhoneNumber}, {"phonenumber", Type::kPhoneNumber}, {"telephone", Type::kPhoneNumber},
        {"tel", Type::kPhoneNumber}, {"tlf", Type::kPhoneNumber}, {"telefon", Type::kPhoneNumber},
        {"mobile", Type::kPhoneNumber}, {"mobil", Type::kPhoneNumber}, {"cell", Type::kPhoneNumber},
        {"mobilephone", Type::kPhoneNumber}, {"fax", Type::kPhoneNumber},
        {"ssn", Type::kSsn}, {"socialsecuritynumber", Type::kSsn},
        {"iban", Type::kIban},
        {"creditcard", Type::kCreditCard}, {"cardnumber", Type::kCreditCard}, {"ccnumber", Type::kCreditCard},
        {"pan", Type::kCreditCard},
        {"cpr", Type::kCpr}, {"cprnr", Type::kCpr}, {"cprnummer", Type::kCpr},
        {"dob", Type::kDateOfBirth}, {"dateofbirth", Type::kDateOfBirth}, {"birthdate", Type::kDateOfBirth},
        {"birthday", Type::kDateOfBirth}, {"fodselsdato", Type::kDateOfBirth}, {"foedselsdato", Type::kDateOfBirth},
        {"passport", Type::kPassport}, {"passportnumber", Type::kPassport}, {"passportno", Type::kPassport},
        {"wallet", Type::kCryptoWallet}, {"walletaddress", Type::kCryptoWallet},
        {"personnummer", Type::kPersonnummer},
        {"hetu", Type::kHetu}, {"henkilotunnus", Type::kHetu},
        {"fnr", Type::kFnr}, {"fodselsnummer", Type::kFnr},
        {"nhs", Type::kNhs}, {"nhsnumber", Type::kNhs},
        {"nino", Type::kNino}, {"nationalinsurancenumber", Type::kNino},
        {"routing", Type::kAbaRouting}, {"routingnumber", Type::kAbaRouting}, {"aba", Type::kAbaRouting},
        {"name", Type::kPerson}, {"fullname", Type::kPerson}, {"firstname", Type::kPerson}, {"lastname", Type::kPerson},
        {"surname", Type::kPerson}, {"givenname", Type::kPerson}, {"familyname", Type::kPerson},
        {"customername", Type::kPerson}, {"patientname", Type::kPerson}, {"employeename", Type::kPerson},
        {"address", Type::kAddress}, {"streetaddress", Type::kAddress}, {"homeaddress", Type::kAddress},
        {"postaladdress", Type::kAddress}, {"street", Type::kAddress}, {"adresse", Type::kAddress},
        {"city", Type::kLocation},
        {"ip", Type::kIpAddress}, {"ipaddress", Type::kIpAddress}, {"mac", Type::kMacAddress}, {"macaddress", Type::kMacAddress},
        {"cpf", Type::kBrCpf}, {"cnpj", Type::kBrCnpj}, {"aadhaar", Type::kInAadhaar}, {"pan", Type::kInPan},
        {"tfn", Type::kAuTfn}, {"abn", Type::kAuAbn}, {"medicare", Type::kAuMedicare}, {"sin", Type::kCaSin},
        {"bsn", Type::kNlBsn}, {"pps", Type::kIePps}, {"pesel", Type::kPlPesel}, {"nir", Type::kFrNir},
        {"nif", Type::kEsNif}, {"dni", Type::kEsNif}, {"nie", Type::kEsNie}, {"codicefiscale", Type::kItFiscalCode},
        {"steuerid", Type::kDeTaxId}, {"idnr", Type::kDeTaxId}, {"mynumber", Type::kJpMyNumber}, {"kojinbango", Type::kJpMyNumber},
        {"rrn", Type::kKrRrn}, {"nric", Type::kSgNric}, {"tnin", Type::kThTnin}, {"itin", Type::kUsItin}, {"utr", Type::kUkUtr},
        {"idcard", Type::kCnResidentId}, {"shenfenzheng", Type::kCnResidentId}, {"hkid", Type::kHkId},
        {"curp", Type::kMxCurp}, {"rut", Type::kClRut}, {"run", Type::kClRut}, {"cuit", Type::kArCuit}, {"cuil", Type::kArCuit},
        {"mykad", Type::kMyNric}, {"tckn", Type::kTrTckn}, {"tckimlik", Type::kTrTckn}, {"ahv", Type::kChAhv}, {"avs", Type::kChAhv},
        {"nik", Type::kIdNik}, {"ktp", Type::kIdNik}, {"egn", Type::kBgEgn}, {"rodnecislo", Type::kCzRc}, {"isikukood", Type::kEeIk},
        {"asmenskodas", Type::kLtAsmens}, {"amka", Type::kGrAmka}, {"oib", Type::kHrOib}, {"cnp", Type::kRoCnp}, {"emso", Type::kSiEmso}, {"rfc", Type::kMxRfc},
        {"acn", Type::kAuAcn}, {"partitaiva", Type::kItVat}, {"piva", Type::kItVat}, {"ustid", Type::kDeVatId}, {"ustidnr", Type::kDeVatId},
        {"orgnr", Type::kSeOrgNr}, {"organisationsnummer", Type::kSeOrgNr}, {"uen", Type::kSgUen}, {"gstin", Type::kInGstin},
        {"brn", Type::kKrBrn}, {"npi", Type::kUsNpi}, {"rvnr", Type::kDeRvnr}, {"svnr", Type::kDeRvnr}, {"kvnr", Type::kDeKvnr},
        {"mbi", Type::kUsMbi}, {"url", Type::kUrl}, {"dea", Type::kUsDea}, {"website", Type::kUrl}, {"href", Type::kUrl},
        {"kennitala", Type::kIsKennitala}, {"afm", Type::kGrAfm}, {"nip", Type::kPlNip}, {"cvr", Type::kDkCvr}, {"ytunnus", Type::kFiYtunnus},
        {"siren", Type::kFrSiren}, {"siret", Type::kFrSiret}, {"personaskods", Type::kLvPersonasKods},
        {"age", Type::kAge}, {"alter", Type::kAge}, {"edad", Type::kAge}, {"idade", Type::kAge}, {"leeftijd", Type::kAge}, {"wiek", Type::kAge},
        {"matricule", Type::kLuMatricule}, {"taj", Type::kHuTaj}, {"tajszam", Type::kHuTaj}, {"adoazonosito", Type::kHuTaxId},
        {"imei", Type::kImei}, {"vin", Type::kVin}, {"chassisnumber", Type::kVin}, {"gps", Type::kGpsCoordinate},
        {"coordinates", Type::kGpsCoordinate}, {"latlong", Type::kGpsCoordinate}, {"latlng", Type::kGpsCoordinate}, {"geolocation", Type::kGpsCoordinate},
    };
    for (const Entry& e : kEntries) if (k == e.name) return e.type;
    return std::nullopt;
}

bool RegisterCustomType(std::string_view name, Type* out, std::string* error) {
    if (!detail::ValidCustomName(name, error)) return false;
    Registry& r = TheRegistry();
    std::lock_guard<std::mutex> lock(r.mu);
    for (std::size_t i = 0; i < r.used; ++i) {
        if (IEquals(r.names[i], name)) { *out = static_cast<Type>(static_cast<std::size_t>(Type::kCustomFirst) + i); return true; }
    }
    if (r.used == kCustomSlots) {
        if (error) *error = "name \"" + std::string(name) + "\": all " + std::to_string(kCustomSlots) + " identifier names this process allows are taken";
        return false;
    }
    r.names[r.used] = std::string(name);
    r.published[r.used].store(r.names[r.used].c_str(), std::memory_order_release);
    *out = static_cast<Type>(static_cast<std::size_t>(Type::kCustomFirst) + r.used);
    ++r.used;
    return true;
}

std::size_t CustomSlotsFree() {
    Registry& r = TheRegistry();
    std::lock_guard<std::mutex> lock(r.mu);
    return kCustomSlots - r.used;
}

namespace detail {

bool ValidCustomName(std::string_view n, std::string* error) {
    if (n.empty() || n.size() > kMaxName || !IsAlpha(n[0])) {
        if (error) *error = "name \"" + std::string(n) + "\": letters and digits, starting with a letter, 1 to 32 characters";
        return false;
    }
    for (char c : n) {
        if (!IsAlnum(c)) {
            if (error) *error = "name \"" + std::string(n) + "\": letters and digits only";
            return false;
        }
    }
    return true;
}

const char* CustomTypeName(Type t) {
    const std::size_t slot = static_cast<std::size_t>(t) - static_cast<std::size_t>(Type::kCustomFirst);
    if (slot >= kCustomSlots) return "";
    const char* n = TheRegistry().published[slot].load(std::memory_order_acquire);
    return n ? n : "Custom";
}

bool FindCustomType(std::string_view name, Type* out) {
    Registry& r = TheRegistry();
    std::lock_guard<std::mutex> lock(r.mu);
    for (std::size_t i = 0; i < r.used; ++i) {
        if (IEquals(r.names[i], name)) { *out = static_cast<Type>(static_cast<std::size_t>(Type::kCustomFirst) + i); return true; }
    }
    return false;
}

}  // namespace detail

}  // namespace curblane::entity
