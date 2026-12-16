// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Substitution: stand-ins for PII, so a model can still reason about "that email" or "that card" while the real
// value stays out of its context. How it is meant to be used: docs/substitution.md.
//
// A stand-in has the type and shape of the value it replaces and passes the same validators (a card passes Luhn,
// a CPR has a real date), so it reads as the real thing to the model and is itself recognised as PII by the
// detector. It comes from a range that is reserved or unissued, so it does not belong to a real person.
#include <algorithm>
#include <cstring>
#include <random>
#include <unordered_set>

#include "curblane/pii.h"
#include "pii_internal.h"

namespace curblane::pii {

std::string RandomKey();

namespace {

using detail::Digit;

// lower case, without spaces and hyphens: how values are compared
std::string Normalize(std::string_view v) {
    std::string s;
    for (char c : v) if (c != ' ' && c != '-') s.push_back(detail::ToLower(c));
    return s;
}

// A deterministic stream of numbers from a seed: SHA-256 in counter mode.
class Stream {
public:
    explicit Stream(std::string seed) : seed_(std::move(seed)) { Refill(); }
    int Range(int lo, int hi) {   // inclusive
        if (pos_ + 4 > block_.size()) Refill();
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v = (v << 8) | block_[pos_++];
        return lo + static_cast<int>(v % static_cast<std::uint32_t>(hi - lo + 1));
    }
    char DigitChar() { return static_cast<char>('0' + Range(0, 9)); }
    std::string Digits(int n) { std::string s; for (int i = 0; i < n; ++i) s.push_back(DigitChar()); return s; }
    char AlnumLower() { const int v = Range(0, 35); return static_cast<char>(v < 10 ? '0' + v : 'a' + (v - 10)); }
    void Bytes(std::uint8_t* out, int n) { for (int i = 0; i < n; ++i) out[i] = static_cast<std::uint8_t>(Range(0, 255)); }

private:
    void Refill() {
        const auto d = detail::Sha256(seed_ + "#" + std::to_string(counter_++));
        block_.assign(d.begin(), d.end());
        pos_ = 0;
    }
    std::string seed_;
    std::vector<std::uint8_t> block_;
    std::size_t pos_ = 0;
    unsigned counter_ = 0;
};

std::string Two(int n) { return std::string{static_cast<char>('0' + n / 10), static_cast<char>('0' + n % 10)}; }

std::string Group4(const std::string& s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); i += 4) { if (i) out.push_back(' '); out += s.substr(i, 4); }
    return out;
}

// A birth date that exists in the 1900s: day 1-28 so that every month has it.
struct Birth { int day, month, year; };
Birth RandomBirth(Stream& r) { return {r.Range(1, 28), r.Range(1, 12), r.Range(1940, 1999)}; }

// Card: a Visa test range (4000 0000 ...), Luhn-valid. With `keep` > 0 the last `keep` digits of the original
// are kept; one free digit before them is chosen so that the number still passes Luhn.
std::string Card(Stream& r, std::string_view original, int keep) {
    std::string tail;
    for (std::size_t i = original.size(); i-- > 0 && static_cast<int>(tail.size()) < keep;)
        if (detail::IsDigit(original[i])) tail.insert(tail.begin(), original[i]);
    keep = static_cast<int>(tail.size());
    if (keep > 6) { keep = 6; tail = tail.substr(tail.size() - 6); }
    std::string digits = "40000000";
    const int free_digits = 16 - 8 - keep;
    if (keep == 0) {
        digits += r.Digits(7);
        digits.push_back(detail::LuhnCheckDigit(digits));
    } else {
        digits += r.Digits(free_digits);
        digits += tail;
        // one of the free digits is rewritten until the whole passes Luhn
        const std::size_t slot = 8 + static_cast<std::size_t>(free_digits) - 1;
        for (char d = '0'; d <= '9'; ++d) {
            digits[slot] = d;
            const std::string body = digits.substr(0, 15);
            if (detail::LuhnCheckDigit(body) == digits[15]) break;
        }
    }
    return Group4(digits);
}

std::string CryptoWallet(Stream& r, std::string_view original) {
    std::uint8_t hash[20];
    r.Bytes(hash, 20);
    if (original.size() > 1 && original[0] == '0' && (original[1] == 'x' || original[1] == 'X')) {
        static const char* hex = "0123456789abcdef";
        std::string out = "0x";
        for (int i = 0; i < 20; ++i) { out.push_back(hex[hash[i] >> 4]); out.push_back(hex[hash[i] & 15]); }
        return out;
    }
    if (original.size() > 2 && detail::ToLower(original[0]) == 'b' && detail::ToLower(original[1]) == 'c' && original[2] == '1')
        return detail::BitcoinSegwitAddress(hash);
    return detail::BitcoinLegacyAddress(0x00, hash);
}

// Names, streets and places are made of syllables, not drawn from a list of real ones, so a stand-in is unlikely to be someone's
// actual name or address; it cannot be guaranteed (any name could be somebody's). The given names are common in several
// languages so the text reads naturally; the surnames and places are invented.
std::string PersonName(Stream& r) {
    static const char* const kGiven[] = {"Anna", "Marco", "Elena", "Jonas", "Priya", "Tomas", "Leila", "Henrik", "Sofia", "Daniel",
                                         "Mira", "Lukas", "Nadia", "Oskar", "Ines", "Felix", "Amara", "Viktor", "Clara", "Idris"};
    static const char* const kFirst[] = {"Bran", "Dal", "Ever", "Hol", "Kel", "Lund", "Mar", "Nor", "Os", "Pen", "Quin", "Rad",
                                         "Sel", "Tor", "Vand", "Wen"};
    static const char* const kLast[] = {"ford", "ham", "ley", "mont", "ner", "stad", "ton", "wick", "berg", "lund"};
    return std::string(kGiven[r.Range(0, 19)]) + " " + kFirst[r.Range(0, 15)] + kLast[r.Range(0, 9)];
}

std::string StreetAddress(Stream& r) {
    static const char* const kKind[] = {"Street", "Road", "Lane", "Avenue", "Way"};
    static const char* const kStem[] = {"Example", "Sample", "Test", "Demo"};
    return std::to_string(r.Range(1, 199)) + " " + kStem[r.Range(0, 3)] + " " + kKind[r.Range(0, 4)] + ", Exampleton 00000";
}

std::string PlaceName(Stream& r) {
    static const char* const kA[] = {"Ash", "Brook", "Cinder", "Dun", "Elm", "Fern", "Glen", "Haw", "Iron", "Juniper", "Kes", "Lark"};
    static const char* const kB[] = {"dale", "mere", "fell", "moor", "wood", "ford", "haven", "stead"};
    return std::string(kA[r.Range(0, 11)]) + kB[r.Range(0, 7)];
}

// A network address from a range reserved for documentation (RFC 5737, RFC 3849, RFC 7042): no stand-in is anyone's address.
std::string IpStandIn(Stream& r, std::string_view original) {
    if (original.find(':') != std::string_view::npos) {
        static const char* hex = "0123456789abcdef";
        std::string s = "2001:db8::";
        for (int g = 0; g < 2; ++g) {
            if (g) s.push_back(':');
            for (int k = 0; k < 4; ++k) s.push_back(hex[r.Range(0, 15)]);
        }
        return s;
    }
    static const char* nets[] = {"192.0.2.", "198.51.100.", "203.0.113."};
    return std::string(nets[r.Range(0, 2)]) + std::to_string(r.Range(1, 254));
}
std::string MacStandIn(Stream& r, std::string_view original) {
    // 00-00-5E-00-53-xx is the range reserved for documentation (RFC 7042); keep the way the original is written
    static const char* hex = "0123456789ABCDEF";
    const bool dots = original.find('.') != std::string_view::npos;
    const char sep = original.find('-') != std::string_view::npos ? '-' : ':';
    const int last = r.Range(0, 255);
    const char b[6][3] = {{'0', '0', 0}, {'0', '0', 0}, {'5', 'E', 0}, {'0', '0', 0}, {'5', '3', 0}, {hex[last >> 4], hex[last & 15], 0}};
    std::string s;
    if (dots) {
        s = std::string(b[0]) + b[1] + "." + b[2] + b[3] + "." + b[4] + b[5];
        for (char& c : s) c = static_cast<char>(c >= 'A' && c <= 'F' ? c + 32 : c);
        return s;
    }
    for (int k = 0; k < 6; ++k) { if (k) s.push_back(sep); s += b[k]; }
    return s;
}

// A handset IMEI whose TAC is 00, the range the GSMA keeps for test equipment, with a Luhn digit; written in the groups of the original.
std::string ImeiStandIn(Stream& r, std::string_view original) {
    const std::string body = "00" + r.Digits(12);
    const std::string all = body + detail::LuhnCheckDigit(body);
    if (original.size() != 18) return all;
    const char sep = original[2];
    return all.substr(0, 2) + sep + all.substr(2, 6) + sep + all.substr(8, 6) + sep + all.substr(14);
}

// A VIN that passes its own check digit. There is no reserved range, so it could belong to a real vehicle: unlikely by chance, not impossible.
std::string VinStandIn(Stream& r) {
    static const char kAlphabet[] = "ABCDEFGHJKLMNPRSTUVWXYZ0123456789";
    static const char kYear[] = "ABCDEFGHJKLMNPRSTVWXY";
    std::string vin = "1Z";
    for (int k = 0; k < 6; ++k) vin.push_back(kAlphabet[r.Range(0, 32)]);
    vin.push_back('0');
    vin.push_back(kYear[r.Range(0, 20)]);
    vin.push_back(kAlphabet[r.Range(0, 32)]);
    vin += r.Digits(6);
    vin[8] = detail::VinCheckChar(vin);
    return vin;
}

// A coordinate pair written like the original (decimals, degree signs, hemisphere letters, labels), with every digit redrawn inside the
// range of its number: 0-89 for the latitude, 0-179 for the longitude. It lands wherever it lands; it is not a reserved place.
std::string GpsStandIn(Stream& r, std::string_view original) {
    std::string out(original);
    int number = 0;
    std::size_t k = 0;
    while (k < out.size()) {
        if (!detail::IsDigit(out[k])) { ++k; continue; }
        std::size_t e = k;
        while (e < out.size() && detail::IsDigit(out[e])) ++e;
        const std::size_t n = e - k;
        for (std::size_t j = 0; j < n; ++j) {
            int lo = 0, hi = 9;
            if (n == 2 && j == 0) { lo = 1; hi = number == 0 ? 8 : 9; }
            if (n == 3) { if (j == 0) lo = hi = 1; else if (j == 1) hi = 7; }
            out[k + j] = static_cast<char>('0' + r.Range(lo, hi));
        }
        k = e;
        if (k < out.size() && out[k] == '.') {
            ++k;
            while (k < out.size() && detail::IsDigit(out[k])) out[k++] = r.DigitChar();
        }
        ++number;
    }
    return out;
}

std::string Generate(Type type, Stream& r, std::string_view original, const Operator& op) {
    bool embeds_birth = false;
    if (detail::IsTableId(type, &embeds_birth)) {   // a national identifier: made from its table row, so it passes its own check digits
        const std::uint64_t seed = (static_cast<std::uint64_t>(r.Range(0, 1 << 30)) << 32) | static_cast<std::uint64_t>(r.Range(0, 1 << 30));
        return detail::GenerateId(type, seed, original);
    }
    switch (type) {
        case Type::kIpAddress: return IpStandIn(r, original);
        case Type::kMacAddress: return MacStandIn(r, original);
        case Type::kIdentifier: {   // the shape of the original: digits for digits, letters for letters of the same case, the rest kept
            std::string out(original);
            for (std::size_t k = 0; k < out.size(); ++k) {
                if (detail::IsDigit(out[k])) out[k] = static_cast<char>('0' + r.Range(k == 0 ? 1 : 0, 9));
                else if (detail::IsUpper(out[k])) out[k] = static_cast<char>('A' + r.Range(0, 25));
                else if (detail::IsAlpha(out[k])) out[k] = r.AlnumLower() < 'a' || r.AlnumLower() > 'z' ? 'x' : r.AlnumLower();
            }
            return out;
        }
        case Type::kUrl: {   // example.org is reserved for documentation; the scheme of the original is kept
            std::string scheme;
            const std::size_t sep = original.find("://");
            if (sep != std::string_view::npos) scheme = std::string(original.substr(0, sep + 3));
            std::string path = "/";
            for (int i = 0; i < 8; ++i) path.push_back(r.AlnumLower());
            return scheme + (scheme.empty() ? "www.example.org" : "example.org") + path;
        }
        case Type::kEmail: {
            std::string local = "user.";
            for (int i = 0; i < 6; ++i) local.push_back(r.AlnumLower());
            return local + "@example.org";
        }
        case Type::kPhoneNumber: {
            static const int kArea[] = {202, 212, 303, 312, 415, 512, 617, 702};
            // 555-0100 .. 555-0199 is reserved for fiction
            return "+1 " + std::to_string(kArea[r.Range(0, 7)]) + " 555 01" + Two(r.Range(0, 99));
        }
        case Type::kSsn:
            // area 9xx is never issued as an SSN; the group avoids the ITIN ranges
            return "9" + Two(r.Range(0, 99)) + "-" + Two(r.Range(10, 49)) + "-" + std::to_string(r.Range(1000, 9999));
        case Type::kIban: {
            // a bank code no bank has, sort code 000000
            const std::string bban = "ZZZZ000000" + r.Digits(8);
            return Group4("GB" + detail::IbanCheckDigits("GB", bban) + bban);
        }
        case Type::kCreditCard: return Card(r, original, op.keep);
        case Type::kCpr:
            for (;;) {
                const Birth b = RandomBirth(r);   // 1940-1999: the seventh digit 0-3 selects the 1900s
                const std::string cpr = Two(b.day) + Two(b.month) + Two(b.year % 100) + "-" + std::to_string(r.Range(0, 3)) + r.Digits(3);
                // not also a Swedish personnummer or a Finnish henkilotunnus, which would claim it
                if (!detail::PersonnummerValid(cpr.substr(0, 6) + cpr.substr(7)) && !detail::HetuValid(cpr)) return cpr;
            }
        case Type::kDate: case Type::kDateOfBirth: {
            const Birth b = RandomBirth(r);
            return std::to_string(b.year) + "-" + Two(b.month) + "-" + Two(b.day);
        }
        case Type::kAge: return std::to_string(r.Range(18, 80));
        case Type::kImei: return ImeiStandIn(r, original);
        case Type::kVin: return VinStandIn(r);
        case Type::kGpsCoordinate: return GpsStandIn(r, original);
        case Type::kPassport: {
            const int n = static_cast<int>(std::clamp<std::size_t>(original.size(), 6, 9));
            return "ZZ" + r.Digits(n - 2);
        }
        case Type::kCryptoWallet: return CryptoWallet(r, original);
        case Type::kPersonnummer:
            for (;;) {
                const Birth b = RandomBirth(r);
                const std::string body = Two(b.year % 100) + Two(b.month) + Two(b.day) + r.Digits(3);
                const std::string pnr = body.substr(0, 6) + "-" + body.substr(6) + detail::LuhnCheckDigit(body);
                if (!detail::HetuValid(pnr)) return pnr;   // a henkilotunnus would claim it
            }
        case Type::kHetu: {
            const Birth b = RandomBirth(r);
            const std::string nine = Two(b.day) + Two(b.month) + Two(b.year % 100) + std::to_string(r.Range(2, 899) + 1000).substr(1);
            return nine.substr(0, 6) + "-" + nine.substr(6) + detail::HetuCheckChar(nine);
        }
        case Type::kFnr: {
            const Birth b = RandomBirth(r);   // an individual number below 500 selects the 1900s
            for (;;) {
                const std::string nine = Two(b.day) + Two(b.month) + Two(b.year % 100) + std::to_string(r.Range(0, 499) + 1000).substr(1);
                const std::string controls = detail::FnrControls(nine);
                if (!controls.empty()) return nine + controls;
            }
        }
        case Type::kNhs:
            for (;;) {
                const std::string nine = r.Digits(9);
                const char check = detail::NhsCheckDigit(nine);
                if (check) return nine.substr(0, 3) + " " + nine.substr(3, 3) + " " + nine.substr(6) + check;
            }
        case Type::kNino: {
            static const char kFirst[] = "ABCEGHJKLMNOPRSTWXYZ";
            static const char kSecond[] = "ABCEGHJKLMNPRSTWXYZ";
            for (;;) {
                const std::string pair = std::string{kFirst[r.Range(0, 19)], kSecond[r.Range(0, 18)]};
                if (pair == "BG" || pair == "GB" || pair == "NK" || pair == "KN" || pair == "NT" || pair == "TN" || pair == "ZZ") continue;
                const std::string d = r.Digits(6);
                return pair + " " + d.substr(0, 2) + " " + d.substr(2, 2) + " " + d.substr(4) + " " + static_cast<char>('A' + r.Range(0, 3));
            }
        }
        case Type::kAbaRouting: {
            const std::string eight = Two(r.Range(1, 12)) + r.Digits(6);
            return eight + detail::AbaCheckDigit(eight);
        }
        case Type::kPerson: return PersonName(r);
        case Type::kAddress: return StreetAddress(r);
        case Type::kLocation: return PlaceName(r);
        case Type::kOrganization: return PlaceName(r) + " Ltd";
        case Type::kCount: case Type::kCustomFirst: break;
        default: break;   // the national identifiers: made from their table row above, before this switch
    }
    return std::string();
}

}  // namespace

// One random key per process, not per Detector: an engine that is rebuilt (a policy reload, a server's engine cache
// being cleared) must keep handing out the same stand-ins for the same values. Across restarts the key is new;
// `Config::surrogate_key` pins it.
std::string RandomKey() {
    static const std::string key = [] {
        std::random_device rd;
        std::string k;
        for (int i = 0; i < 8; ++i) k += std::to_string(rd());
        return k;
    }();
    return key;
}

// --- generating a stand-in ------------------------------------------------------------------------------------------

namespace detail {

std::string RandomKey() { return ::curblane::pii::RandomKey(); }

std::string MakeSurrogate(Type type, std::string_view key, std::string_view original, const Operator& op,
                          unsigned attempt) {
    Stream r(std::string(key) + "" + TypeName(type) + "" + Normalize(original) + "" + std::to_string(attempt));
    return Generate(type, r, original, op);
}

}  // namespace detail

}  // namespace curblane::pii
