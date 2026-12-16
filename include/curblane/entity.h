// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The entity vocabulary the core shares: what a match is (Type, Confidence, Match), what finds one (Recogniser), and the
// stand-ins a conversation knows (Substitution, SubstitutionMap). Always built. The detector that produces them is in
// curblane/pii.h, which re-exports these names in `curblane::pii`.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace curblane::entity {

/// What a match is. The name (see `TypeName`) is what the `pii` check reports, and its upper-case form is the
/// placeholder tag: `{EMAIL_1}`, `{CPR_2}`.
///
/// The order is also a ranking: when two types claim the same text with the same confidence and length, the later
/// one wins. A phone number is the loosest claim (any ten digits), a national identifier with a checksum the most
/// specific, so new types go towards the end.
enum class Type : std::uint8_t {
    kEmail,
    kPhoneNumber,
    kSsn,
    kIban,
    kCreditCard,
    kCpr,            ///< Danish civil registration number
    kDateOfBirth,    ///< a date straight after a word such as "born" or "DOB"
    kPassport,       ///< a document number straight after the word "passport"
    kCryptoWallet,   ///< Bitcoin (checksummed) or Ethereum address
    kPersonnummer,   ///< Swedish
    kHetu,           ///< Finnish
    kFnr,            ///< Norwegian
    kNhs,            ///< UK NHS number
    kNino,           ///< UK National Insurance number
    kAbaRouting,     ///< US bank routing number
    // Entities that no checksum identifies. A `Person` is found in a field named for it (`"name"`) or by a `Recogniser` (a language model, a service), as are
    // `Location`, `Organization` and `Nrp`. An `Address` is also found by the scanner when it has a street word, a name and a house number (pii_address.cpp).
    kPerson,         ///< a person's name
    kAddress,        ///< a street address
    kLocation,       ///< a named place smaller than a country: a city, a region, a landmark
    // Network identifiers (opt-in: the "network" pack).
    kIpAddress,        ///< an IPv4 or IPv6 address
    kMacAddress,       ///< a hardware (MAC) address
    // National identifiers, tax numbers and health numbers, described by a table (docs/pii-detection.md, "Countries"). Each is
    // found by its shape and its check digits; all are opt-in, through packs ("eu", "gdpr", "english", "cn", "jp", "br", ...)
    kBrCpf,            ///< Brazil: CPF, the personal tax number
    kBrCnpj,           ///< Brazil: CNPJ, the company registration number
    kCnResidentId,     ///< China: resident identity card number (18 characters)
    kJpMyNumber,       ///< Japan: My Number (individual number)
    kJpCorporateNumber, ///< Japan: corporate number
    kUsItin,           ///< US: individual taxpayer identification number
    kEsNif,            ///< Spain: DNI / NIF
    kEsNie,            ///< Spain: NIE (foreigners)
    kFrNir,            ///< France: social security number (NIR / INSEE)
    kDeTaxId,          ///< Germany: tax identification number (Steuer-ID)
    kItFiscalCode,     ///< Italy: codice fiscale
    kNlBsn,            ///< Netherlands: citizen service number (BSN)
    kIePps,            ///< Ireland: PPS number
    kPlPesel,          ///< Poland: PESEL
    kBeNationalNumber, ///< Belgium: national register number
    kPtNif,            ///< Portugal: NIF
    kUkUtr,            ///< UK: unique taxpayer reference
    kAuTfn,            ///< Australia: tax file number
    kAuAbn,            ///< Australia: business number (ABN)
    kAuMedicare,       ///< Australia: Medicare card number
    kCaSin,            ///< Canada: social insurance number
    kNzIrd,            ///< New Zealand: IRD number
    kInAadhaar,        ///< India: Aadhaar
    kInPan,            ///< India: permanent account number (PAN)
    kSgNric,           ///< Singapore: NRIC / FIN
    kZaId,             ///< South Africa: ID number
    kKrRrn,            ///< South Korea: resident registration number
    kTwId,             ///< Taiwan: national ID
    kHkId,             ///< Hong Kong: identity card number
    kThTnin,           ///< Thailand: national ID number
    kMxCurp,            ///< Mexico: CURP
    kClRut,             ///< Chile: RUT / RUN
    kArCuit,            ///< Argentina: CUIT / CUIL
    kIlId,              ///< Israel: identity number (teudat zehut)
    kMyNric,            ///< Malaysia: NRIC / MyKad number
    kTrTckn,            ///< Turkey: T.C. kimlik number
    kChAhv,             ///< Switzerland: AHV / AVS number
    kIdNik,             ///< Indonesia: NIK
    kBgEgn,             ///< Bulgaria: EGN
    kCzRc,              ///< Czech Republic and Slovakia: birth number (rodne cislo)
    kEeIk,              ///< Estonia: personal identification code (isikukood)
    kLtAsmens,          ///< Lithuania: personal code (asmens kodas)
    kGrAmka,            ///< Greece: AMKA
    kHrOib,             ///< Croatia: OIB
    kRoCnp,             ///< Romania: CNP
    kSiEmso,            ///< Slovenia: EMSO
    kMxRfc,                 ///< Mexico: RFC, the taxpayer registry key (12 or 13 characters, may contain & and an N-tilde)
    kAuAcn,                 ///< Australia: ACN, the company number
    kItVat,                 ///< Italy: partita IVA, the VAT number
    kDeVatId,               ///< Germany: USt-IdNr, the VAT identification number
    kSeOrgNr,               ///< Sweden: organisationsnummer
    kSgUen,                 ///< Singapore: UEN, the unique entity number
    kInGstin,               ///< India: GSTIN, the goods and services tax number
    kKrBrn,                 ///< South Korea: business registration number
    kUsNpi,                 ///< US: NPI, the national provider identifier
    kDeRvnr,                ///< Germany: Rentenversicherungsnummer (pension insurance number)
    kDeKvnr,                ///< Germany: Krankenversichertennummer (health insurance number)
    kUsMbi,                 ///< US: MBI, the Medicare beneficiary identifier
    kUrl,
    kUsDea,                     ///< US: DEA registration number (prescribers)
    kOrganization,              ///< an organisation's name (found by a recogniser only)
    kNrp,                       ///< a nationality, religious or political group (GDPR special-category data; found by a recogniser only)                   ///< a web address (opt-in, the network pack)
    kDate,                      ///< a written date anywhere in the text (opt-in, the "dates" pack): "14 March 1987", "1987-03-14", "03/14/1987"
    kIdentifier,                ///< a value straight after a word that says what it is: "customer id C-48213", "account number 000123456", "username mary.sadaka", "password hunter2" (the "labelled" pack)
    kAtSvnr,                    ///< Austria: Sozialversicherungsnummer (social insurance number)
    kIsKennitala,               ///< Iceland: kennitala (persons and organisations)
    kGrAfm,                     ///< Greece: AFM, the tax number
    kPlNip,                     ///< Poland: NIP, the tax number
    kSiDavcna,                  ///< Slovenia: davcna stevilka, the tax number
    kDkCvr,                     ///< Denmark: CVR, the company number
    kNoOrgNr,                   ///< Norway: organisasjonsnummer
    kFiYtunnus,                 ///< Finland: Y-tunnus, the business ID
    kFrSiren,                   ///< France: SIREN, the company number
    kFrSiret,                   ///< France: SIRET, the establishment number
    kPtCc,                      ///< Portugal: Cartao de Cidadao, the citizen card number
    kLvPersonasKods,            ///< Latvia: personas kods
    kHuTaj,                     ///< Hungary: TAJ, the social security number
    kHuTaxId,                   ///< Hungary: adoazonosito jel, the personal tax identification number
    kEuVat,                     ///< a European Union VAT number: the country prefix and the national number ("DK12345678", "ATU12345678")
    kLuMatricule,               ///< Luxembourg: matricule national (the national identification number)
    kMtIdCard,                  ///< Malta: identity card number
    kAge,                       ///< an age in years (0 to 120) straight after a word such as "age" or "aged", or before "years old"
    kImei,                      ///< a mobile device's IMEI: 15 digits with a Luhn check, written 35-209900-176148-1 or after "IMEI" (the "devices" pack)
    kVin,                       ///< a vehicle identification number: 17 characters (no I, O, Q) after "VIN" or "chassis no" (the "devices" pack)
    kGpsCoordinate,             ///< a latitude and longitude pair with three or more decimals, marked as one by a word, a degree sign or N/S/E/W (the "geo" pack)
    // Identifiers a policy defines (`checks.pii.identifiers`, `AddIdentifier`): kCustomSlots slots, each named when it is first
    // defined (`TypeName` gives the name). A slot is never given up, so a process can define kCustomSlots different names.
    kCustomFirst,
    kCount = kCustomFirst + 64
};

constexpr std::size_t kTypeCount = static_cast<std::size_t>(Type::kCount);
constexpr std::size_t kCustomSlots = kTypeCount - static_cast<std::size_t>(Type::kCustomFirst);
inline bool IsCustomType(Type t) { return t >= Type::kCustomFirst && t < Type::kCount; }

/// How sure a match is. Used to settle overlaps (the more certain wins, then the longer) and, through
/// `Config::min_confidence`, to drop the weakest.
enum class Confidence : std::uint8_t {
    kWeak,    ///< a shape that is only PII because the text says so (a bare number after the word "phone")
    kMedium,  ///< a shape with some structure but no checksum (a US SSN, a ten-digit phone number)
    kStrong,  ///< checksum-validated, or a structure nothing else has (IBAN, card, e-mail, CPR)
};

const char* TypeName(Type t);
const char* ConfidenceName(Confidence c);
bool ParseType(std::string_view name, Type* out);          ///< exact name, case-insensitive
bool ParseConfidence(std::string_view name, Confidence* out);

/// The type a JSON field name stands for ("tlf", "cpr", "iban", "dob"), if any. A value under such a key is
/// scanned with the type as a hint, so a bare `12345678` under `"phone"` is a phone number.
std::optional<Type> TypeForFieldName(std::string_view key);

struct Match {
    std::size_t pos = 0;
    std::size_t len = 0;
    Type type = Type::kEmail;
    Confidence confidence = Confidence::kStrong;
};

/// Something that finds entities no scanner can: a named-entity model, a gazetteer, a service. It is given a stretch of
/// text and returns the matches in it (positions relative to that text, a type, a confidence). It may be called from several
/// threads at once when the detector is shared, may be slow, and may throw: a throw is reported through `Detector::Find`'s
/// `recogniser_failed` and the matches of the built-in scanner are still returned.
using Recogniser = std::function<std::vector<Match>(std::string_view text)>;

/// One real value and the stand-in the model sees instead. The app keeps the list for a session and passes it
/// back with each call, so the same value always gets the same stand-in and nothing is stored in curblane.
struct Substitution {
    Type type = Type::kEmail;
    std::string original;
    std::string surrogate;
};

/// What a stand-in costs: a thing the model can no longer do correctly with it. A UI shows these when the person
/// hovers or clicks the stand-in. `code` is stable (to localise or to trace); `text` is English.
struct Caveat {
    const char* code;
    const char* text;
};
/// Caveats that hold for every stand-in of `type`:
///   "age-and-dates"   questions about age, birthdays or time since may be answered wrongly
///   "exact-value"     a tool that needs the real value (an id, a number, an address) fails unless the app restores it
///   "derived-details" what is read from the real value (a country, a bank, a network, a domain, a sex) is lost
std::vector<Caveat> CaveatsFor(Type type);

class StandInStream;

class SubstitutionMap {
    friend class StandInStream;
public:
    SubstitutionMap() = default;
    explicit SubstitutionMap(const std::vector<Substitution>& entries);

    /// A map that sees everything `base` knows and keeps what is added to it separately, so `base` (built once and
    /// shared, see `Session`) is never copied or changed. `base` must outlive the result and must not change while
    /// the result is in use. `entries()` of the result lists only what was added to it.
    static SubstitutionMap Over(const SubstitutionMap& base);

    /// Adds an entry; false (and no change) when its original or its surrogate is already in the map.
    bool Add(Substitution s);
    const Substitution* FindOriginal(Type type, std::string_view original) const;
    const Substitution* FindSurrogate(std::string_view surrogate) const;   ///< without regard to case
    const std::vector<Substitution>& entries() const { return entries_; }
    bool empty() const { return entries_.empty() && (!base_ || base_->empty()); }
    std::size_t size() const { return entries_.size() + (base_ ? base_->size() : 0); }
    /// How many entries of this type the map holds, here and in its base. Label numbers are counted up from it, so numbering a new value does
    /// not walk every label the map already has.
    std::size_t CountOf(Type type) const;

    /// Where the known surrogates are in `text` (whole tokens, in any case): sorted, not overlapping.
    std::vector<std::pair<std::size_t, std::size_t>> Spans(std::string_view text) const;

    /// `text` with every known surrogate (a whole token, in any case) replaced by its original. `used`, when
    /// given, receives the entries that were replaced, once each.
    std::string Restore(std::string_view text, std::vector<Substitution>* used = nullptr) const;

    /// The same for the arguments of a tool call. A stand-in of up to four digits (an age, a short number) is put back
    /// only when it is the whole value: a number that short turns up in times, room numbers and page numbers the model
    /// wrote, and "19:57 in room 57" must not become "19:34 in room 34".
    std::string RestoreArgument(std::string_view text, std::vector<Substitution>* used = nullptr) const;

private:
    std::string RestoreWith(std::string_view text, std::vector<Substitution>* used, bool short_numbers_whole_only) const;
    struct Hit { std::size_t pos, len; const Substitution* entry; };
    /// Every whole-token occurrence of a known surrogate in the lower-cased `low`, of this map and its base. `prev` is the byte
    /// before `low` when it continues an earlier text (-1 when it starts one), so a stand-in at its start is judged against it.
    void CollectHits(std::string_view low, std::vector<Hit>& out, int prev) const;
    std::vector<Hit> FindHits(std::string_view text, int prev = -1) const;
    /// The length of the longest suffix of the lower-cased `low` that is a proper prefix of some surrogate (a stand-in that may
    /// still be arriving).
    std::size_t PartialSuffix(std::string_view low) const;

    std::vector<Substitution> entries_;
    std::vector<std::string> surrogate_keys_;                    ///< parallel to entries_, lower case
    std::unordered_map<std::string, std::size_t> by_original_;   ///< normalised type + value -> index
    std::unordered_map<std::string, std::size_t> by_surrogate_;  ///< lower-case surrogate -> index
    std::unordered_map<int, std::size_t> count_by_type_;         ///< `Type` -> how many entries of it are in `entries_`
    /// Matching many stand-ins in one pass over the text instead of one scan per stand-in: each is filed under a hash
    /// of its first 4, 8, 12 or 16 bytes (the longest that fits), behind a bit filter on its first four. Stand-ins
    /// made from one template share their first bytes, so a short prefix alone would put thousands in one bucket.
    /// Ones shorter than four bytes are scanned for one by one.
    std::unordered_map<std::uint64_t, std::vector<std::uint32_t>> by_prefix_;
    std::vector<std::uint32_t> short_;
    std::vector<std::uint64_t> prefix_filter_;
    unsigned prefix_lengths_ = 0;   ///< bit i set: some stand-in is filed under length 4 * (i + 1)
    const SubstitutionMap* base_ = nullptr;
};

/// Puts the real values back in an answer that arrives in pieces. A stand-in cut in half by a chunk is held back until it is whole
/// (or is shown not to be one), and what is held back is never more than the longest stand-in. The rules are those of
/// `SubstitutionMap::Restore` (case-insensitive, whole tokens only, the longer stand-in wins where two overlap), and feeding a text in any
/// pieces gives what `Restore` gives for the whole. The same rules are in `adapters/curblane_standin.py` and `adapters/js/standin_stream.mjs`;
/// `tests/standin_vectors.json` is what all three are tested against.
///
///     entity::StandInStream stream(session_map);
///     for (chunk : model_chunks) out += stream.RestoreChunk(chunk);
///     out += stream.RestoreEnd();
///
/// The map is read on every call and must not change during one (add entries between calls, not during). One stream is for one answer and
/// one thread. A chunk may end inside a UTF-8 character: the bytes are passed on in order, so the text joins up.
class StandInStream {
public:
    /// A piece of the answer: plain text, or a stand-in (`standin` set, `text` is what the model wrote, `standin->original` the real value).
    /// A segment holds a copy of the entry, so it stays valid when the map grows or is rebuilt after it was returned.
    struct Segment {
        std::string text;
        std::optional<Substitution> standin;
    };

    explicit StandInStream(const SubstitutionMap& map) : map_(&map) {}

    std::vector<Segment> Write(std::string_view chunk);   ///< what can be decided now; the rest is held back
    std::vector<Segment> End();                           ///< what was held back, decided now
    std::string RestoreChunk(std::string_view chunk);     ///< `Write`, with the real values put in
    std::string RestoreEnd();                             ///< `End`, with the real values put in

private:
    std::vector<Segment> Emit(bool final);
    const SubstitutionMap* map_;
    std::string buf_;
    int prev_ = -1;   ///< the last byte already passed on, for the token boundary
};

/// The type name of a custom identifier, claiming a slot the first time a name is used; false when the name is not valid, is a
/// built-in type or pack, or all the slots are taken.
bool RegisterCustomType(std::string_view name, Type* out, std::string* error = nullptr);
/// How many more identifier names this process can take (they are never given back).
std::size_t CustomSlotsFree();

}  // namespace curblane::entity
