// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internals of the PII detector: byte classes, the validators (checksums, dates) and the scanner entry point.
#pragma once

#include <array>
#include <bitset>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "curblane/pii.h"
#include "entity_internal.h"
#include "safe_regex.h"

namespace curblane::pii {
/// A defined identifier, compiled (pii_custom.cpp).
struct CompiledIdentifier {
    Type type = Type::kCustomFirst;
    std::string name;
    std::vector<std::pair<std::bitset<256>, bool>> steps;   ///< per character: the bytes it accepts, and whether it may be absent
    std::bitset<256> first;
    std::size_t min_len = 0, max_len = 0;
    enum class Check { kNone, kLuhn, kWeighted } check = Check::kNone;
    std::vector<int> weights;
    int modulus = 11;
    std::vector<std::string> words;
    std::vector<const char*> word_ptrs;
    Confidence standing = Confidence::kMedium;   ///< what a match is without a word before it
    bool needs_word = false;
    std::size_t skip = 0;   ///< the letters and digits of a fixed prefix, which the check does not look at
    bool Valid(std::string_view value) const;    ///< `value`: the letters and digits of a match, upper case
};

/// A rule defined with a full regular expression, compiled (pii_regex.cpp).
struct CompiledRegex {
    CompiledRegex(const std::string& pattern, const ::curblane::detail::SafeRegex::Options& o) : re(pattern, o) {}
    Type type = Type::kCustomFirst;
    std::string name;
    ::curblane::detail::SafeRegex re;
    std::vector<std::string> words;
    std::vector<const char*> word_ptrs;
    Confidence standing = Confidence::kMedium;   ///< what a match is without a word before it
    bool needs_word = false;
};
}  // namespace curblane::pii

namespace curblane::pii::detail {

using entity::detail::IsDigit;
using entity::detail::IsUpper;
using entity::detail::IsLower;
using entity::detail::IsAlpha;
using entity::detail::IsAlnum;
using entity::detail::ToLower;
using entity::detail::ToUpper;
using entity::detail::Digit;

// --- validators (pii_checks.cpp) ----------------------------------------------------------------------------

/// Luhn mod-10 over a string of digits. False for anything that is not all digits, and for all zeros.
bool LuhnValid(std::string_view digits);

/// ISO 13616. Spaces and hyphens in `raw` are ignored. 15-34 characters, the country's own length when it is in
/// the registry table, mod-97 remainder 1. Lower case is accepted only whole and only for a country in the table.
bool IbanValid(std::string_view raw);

/// A card number (13-19 digits) that starts like a payment network issues them and has a length that network uses.
bool CardPlausible(std::string_view digits);

/// A real calendar date; `year` is the full year.
bool DateValid(int day, int month, int year);

/// DDMMYYSSSS: a real date, with the century taken from the seventh digit as the CPR register assigns it.
bool CprValid(std::string_view ten_digits);

/// Swedish: 10 digits (YYMMDDNNNC) or 12 (YYYYMMDDNNNC), a real date (day + 60 for a samordningsnummer), Luhn.
bool PersonnummerValid(std::string_view digits);

/// Finnish henkilotunnus without separators in the middle: "DDMMYY" + century sign + "ZZZ" + check character.
bool HetuValid(std::string_view s);

/// The national part of a European Union VAT number (without the country prefix; "EL" for Greece) against the rule of that country.
bool EuVatValid(std::string_view country, std::string_view body);

/// Norwegian fodselsnummer, 11 digits: a real date (day + 40 for a D-number) and both mod-11 control digits.
bool FnrValid(std::string_view eleven_digits);

/// UK NHS number, 10 digits, mod-11 check digit.
bool NhsValid(std::string_view ten_digits);

/// US ABA routing number, 9 digits, a Federal Reserve prefix and the 3-7-1 checksum.
bool AbaValid(std::string_view nine_digits);

/// Bitcoin legacy address (P2PKH / P2SH), base58check.
bool BitcoinBase58Valid(std::string_view address);

/// Bitcoin segwit address, bech32 / bech32m, human-readable part "bc".
bool BitcoinBech32Valid(std::string_view address);

/// SHA-256 digest.
std::array<std::uint8_t, 32> Sha256(std::string_view data);

// --- generating valid values, for surrogates (pii_checks.cpp) ------------------------------------------------------

/// The digit that makes `body` + digit pass Luhn.
char LuhnCheckDigit(std::string_view body);
/// The two ISO 13616 check digits for `country` + `bban`.
std::string IbanCheckDigits(std::string_view country, std::string_view bban);
/// Legacy Bitcoin address: version byte, a 20-byte hash, base58check.
std::string BitcoinLegacyAddress(std::uint8_t version, const std::uint8_t* hash20);
/// Segwit v0 address (bech32, hrp "bc") for a 20-byte witness program.
std::string BitcoinSegwitAddress(const std::uint8_t* program20);
/// The check character of a henkilotunnus: `nine_digits` is DDMMYY + ZZZ.
char HetuCheckChar(std::string_view nine_digits);
/// The two control digits of a fodselsnummer, from its first nine digits; empty when none exist for them.
std::string FnrControls(std::string_view nine_digits);
/// The NHS check digit for nine digits, or 0 when the number does not exist (the check would be 10).
char NhsCheckDigit(std::string_view nine_digits);
/// The ABA routing check digit for eight digits.
char AbaCheckDigit(std::string_view eight_digits);

// --- surrogates (pii_surrogate.cpp) ---------------------------------------------------------------------------------

/// A stand-in for `original`, of `type`, from the secret `key`; `attempt` picks another when one collides.
std::string MakeSurrogate(Type type, std::string_view key, std::string_view original, const Operator& op,
                          unsigned attempt);
/// A random per-Detector key, for when the config has none.
std::string RandomKey();

// --- scanner (pii_scan.cpp) -----------------------------------------------------------------------------------

/// The state of one scan: the text, which types are on, the field-name hint, where candidates go.
struct Scanner {
    std::string_view t;
    const std::bitset<kTypeCount>& on;
    std::optional<Type> hint;
    std::vector<Match>& out;

    /// The index of the first digit at or after `from`, or the size of the text. Asked for at positions that only grow, so a scan of the whole
    /// text costs one pass: the answer is kept, and is still right until the scan moves past it.
    std::size_t NextDigit(std::size_t from) const {
        if (from < digit_from || from > digit_at) { digit_from = from; digit_at = from; }
        while (digit_at < t.size() && !IsDigit(t[digit_at])) ++digit_at;
        return digit_at;
    }
    mutable std::size_t digit_from = 0, digit_at = 0;   ///< no digit in [digit_from, digit_at)

    bool On(Type k) const { return on[static_cast<std::size_t>(k)]; }
    char At(std::size_t i) const { return i < t.size() ? t[i] : '\0'; }
    bool Digits(std::size_t i, std::size_t k) const {
        if (i + k > t.size()) return false;
        for (std::size_t j = 0; j < k; ++j) if (!IsDigit(t[i + j])) return false;
        return true;
    }
    // not glued to a longer run of letters/digits on either side
    bool Isolated(std::size_t pos, std::size_t len) const {
        if (pos > 0 && IsAlnum(t[pos - 1])) return false;
        if (pos + len < t.size() && IsAlnum(t[pos + len])) return false;
        return true;
    }
    void Add(std::size_t pos, std::size_t len, Type k, Confidence c) { out.push_back({pos, len, k, c}); }
};

/// Words that say what a value is: `words` (lower case; a phrase has spaces), and `fillers` that may sit between a keyword
/// and the value ("number", "is").
struct Keywords {
    std::initializer_list<const char*> words;
    std::initializer_list<const char*> fillers;
};

/// True when a keyword is among the words just before `pos`. Words in other scripts (Chinese, Japanese, Korean: no spaces
/// between words, punctuation that is not ASCII) are looked for as text in the 64 bytes before `pos`.
bool KeywordsBefore(std::string_view t, std::size_t pos, const Keywords& k);

/// The structured identifiers described by a table (pii_ids.cpp): national IDs, tax numbers, health numbers. `token_len` is
/// the length of the run of letters and digits that starts at `i`. Returns the end of the longest match, or 0.
std::size_t MatchIds(Scanner& s, std::size_t i, std::size_t token_len);

/// A Mexican RFC starting at `i` (pii_ids.cpp); the name part may hold & and an N-tilde. Returns the end, or 0.
std::size_t MatchMxRfc(Scanner& s, std::size_t i);

/// A web address starting at `i` (pii_network.cpp). Returns the end, or 0.
std::size_t MatchUrl(Scanner& s, std::size_t i);

/// IP and MAC addresses (pii_network.cpp), tried where a digit or hex digit starts a word.
std::size_t MatchNetwork(Scanner& s, std::size_t i);

/// IMEI, VIN and GPS coordinate pairs (pii_devices.cpp), tried where a letter or digit starts a word. Returns the end of the longest match, or 0.
std::size_t MatchDevices(Scanner& s, std::size_t i);

/// A street address starting at `i` (pii_address.cpp): a street word, a name and a house number, with the units and the postcode and place that follow.
/// Tried where a digit or a capital letter starts a word. Returns the end of the match, or 0.
std::size_t MatchAddress(Scanner& s, std::size_t i);

/// A VIN's ninth character (the check digit, 0-9 or X) as ISO 3779 computes it from the other sixteen; 0 when `vin` is not 17 VIN characters.
char VinCheckChar(std::string_view vin);

/// A valid value of an identifier type for a stand-in (pii_ids.cpp). `original` is what is being replaced: the stand-in has its
/// separators and, for identifiers of variable length, its length. Empty when `type` is not a table identifier.
std::string GenerateId(Type type, std::uint64_t seed, std::string_view original);
/// The types the identifier table covers: when none is enabled the scanner does not consult it.
const std::bitset<kTypeCount>& TableTypes();
/// Whether `type` is a table identifier, and whether its value embeds a date of birth (a caveat for stand-ins).
bool IsTableId(Type type, bool* embeds_birth);
/// The packs the identifier table defines ("eu", "gdpr", "english", "cn", ...): types in the pack, or false when it is not one.
bool TablePack(std::string_view name, std::bitset<kTypeCount>* out);
/// The names of those packs.
std::vector<std::string> TablePackNames();

// --- identifiers a policy defines (pii_custom.cpp; their names: entity_types.cpp) -----------------------------------------------

using entity::detail::CustomTypeName;
using entity::detail::FindCustomType;
using entity::detail::ValidCustomName;
/// Whether `value` (a stand-in for a match of custom type `type`) passes the check of the identifier defined for that type.
bool CustomValid(const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids, Type type, std::string_view value);
/// A stand-in for `original` (a match of custom type `type`): digits for digits, upper case for upper case, lower for lower, the rest
/// and the fixed prefix kept; the same key, value and attempt give the same stand-in.
std::string CustomStandIn(const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids, Type type, std::string_view key,
                          std::string_view original, unsigned attempt);
/// Custom identifiers at the token starting at `i`; returns the end of the longest match, or 0.
std::size_t MatchCustom(Scanner& s, std::size_t i, const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids);
/// The matches of the rules defined with regular expressions (pii_regex.cpp), appended to `out`. The text is searched in overlapping
/// pieces of 32 KB (a match longer than 2 KB is not promised); `incomplete` is set when a rule could not finish one (the work limit).
void ScanRegexes(std::string_view text, const std::bitset<kTypeCount>& enabled,
                 const std::vector<std::shared_ptr<const CompiledRegex>>& rules, std::vector<Match>& out, bool* incomplete);
/// Like `KeywordsBefore`, for words that are not a static list.
bool WordsBefore(std::string_view t, std::size_t pos, const std::vector<const char*>& words);

/// Appends every candidate match in `text` for the enabled types. Candidates may overlap; `Detector::Find` settles that.
void Scan(std::string_view text, const std::bitset<kTypeCount>& enabled, std::optional<Type> hint,
          std::vector<Match>& out, const std::vector<std::shared_ptr<const CompiledIdentifier>>* identifiers = nullptr);

}  // namespace curblane::pii::detail
