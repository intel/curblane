// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Validators for the PII detector: checksums, dates, and the lengths and prefixes that tell a real identifier
// from a digit run that merely has the right shape.
//
// The bech32 checksum follows BIP 173 / BIP 350 (reference code by Pieter Wuille, MIT).
#include <algorithm>
#include <cstring>
#include <map>

#include "pii_internal.h"

namespace curblane::pii::detail {

bool LuhnValid(std::string_view digits) {
    int sum = 0;
    bool alt = false;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        if (!IsDigit(*it)) return false;
        int n = Digit(*it);
        if (alt) { n *= 2; if (n > 9) n -= 9; }
        sum += n;
        alt = !alt;
    }
    return sum > 0 && sum % 10 == 0;
}

// --- IBAN -------------------------------------------------------------------------------------------------------

namespace {

// Length of an IBAN per country, from the IBAN registry. A country not listed (or added since) falls back to the
// generic 15-34 range, so a new country is still found.
std::size_t IbanCountryLength(std::string_view country) {
    static const std::map<std::string, std::size_t, std::less<>> kLengths = {
        {"AD", 24}, {"AE", 23}, {"AL", 28}, {"AT", 20}, {"AZ", 28}, {"BA", 20}, {"BE", 16}, {"BG", 22},
        {"BH", 22}, {"BR", 29}, {"BY", 28}, {"CH", 21}, {"CR", 22}, {"CY", 28}, {"CZ", 24}, {"DE", 22},
        {"DK", 18}, {"DO", 28}, {"EE", 20}, {"EG", 29}, {"ES", 24}, {"FI", 18}, {"FO", 18}, {"FR", 27},
        {"GB", 22}, {"GE", 22}, {"GI", 23}, {"GL", 18}, {"GR", 27}, {"GT", 28}, {"HR", 21}, {"HU", 28},
        {"IE", 22}, {"IL", 23}, {"IQ", 23}, {"IS", 26}, {"IT", 27}, {"JO", 30}, {"KW", 30}, {"KZ", 20},
        {"LB", 28}, {"LC", 32}, {"LI", 21}, {"LT", 20}, {"LU", 20}, {"LV", 21}, {"LY", 25}, {"MC", 27},
        {"MD", 24}, {"ME", 22}, {"MK", 19}, {"MR", 27}, {"MT", 31}, {"MU", 30}, {"NL", 18}, {"NO", 15},
        {"PK", 24}, {"PL", 28}, {"PS", 29}, {"PT", 25}, {"QA", 29}, {"RO", 24}, {"RS", 22}, {"SA", 24},
        {"SC", 31}, {"SE", 24}, {"SI", 19}, {"SK", 24}, {"SM", 27}, {"TL", 23}, {"TN", 24}, {"TR", 26},
        {"UA", 29}, {"VA", 22}, {"VG", 24}, {"XK", 20},
    };
    const auto it = kLengths.find(country);
    return it == kLengths.end() ? 0 : it->second;
}

}  // namespace

bool IbanValid(std::string_view raw) {
    char s[40];
    std::size_t n = 0;
    bool lower = false, upper = false;
    for (char c : raw) {
        if (c == ' ' || c == '-') continue;
        if (n == sizeof(s)) return false;
        lower = lower || IsLower(c);
        upper = upper || IsUpper(c);
        s[n++] = ToUpper(c);
    }
    if (n < 15 || n > 34) return false;
    const std::size_t want = IbanCountryLength(std::string_view(s, 2));
    if (want && n != want) return false;
    // Lower case is how people type an IBAN into a chat, but in lower case a string is also a git SHA, a slug or a
    // word. So it is accepted only whole (not mixed) and only for a country whose length is known.
    if (lower && (upper || !want)) return false;
    // move the first four characters to the end and read letters as 10..35; the remainder modulo 97 must be 1
    int rem = 0;
    for (std::size_t k = 0; k < n; ++k) {
        const char c = s[(k + 4) % n];
        if (IsDigit(c)) rem = (rem * 10 + Digit(c)) % 97;
        else if (IsUpper(c)) rem = (rem * 100 + (c - 'A' + 10)) % 97;
        else return false;
    }
    return rem == 1;
}

// --- card -------------------------------------------------------------------------------------------------------

bool CardPlausible(std::string_view d) {
    const std::size_t n = d.size();
    if (n < 12 || n > 19) return false;
    const auto pre = [&](std::size_t k) {  // leading k digits as a number (`d` is all digits)
        int v = 0;
        for (std::size_t i = 0; i < k; ++i) v = v * 10 + Digit(d[i]);
        return v;
    };
    const auto between = [&](std::size_t k, int lo, int hi) { return pre(k) >= lo && pre(k) <= hi; };
    switch (d[0]) {
        case '1': return n == 15;                                          // UATP
        case '2': return between(4, 2221, 2720) ? n == 16                  // Mastercard
                       : between(4, 2200, 2204) && n >= 16;                // Mir
        case '3':
            if (pre(2) == 34 || pre(2) == 37) return n == 15;              // American Express
            if (between(3, 300, 305) || pre(4) == 3095 || pre(2) == 36 || pre(2) == 38 || pre(2) == 39)
                return n >= 14;                                            // Diners Club
            return between(4, 3528, 3589) && n >= 16;                      // JCB
        case '4': return n == 13 || n == 16 || n == 19;                    // Visa
        case '5':
            if (between(2, 51, 55)) return n == 16;                        // Mastercard
            return (pre(2) == 50 || between(2, 56, 58)) && n >= 12;        // Maestro
        case '6':
            if (pre(4) == 6011 || between(3, 644, 649) || pre(2) == 65 || pre(2) == 60 || pre(2) == 62)
                return n >= 16;                                            // Discover, RuPay, UnionPay
            return (pre(2) == 63 || pre(2) == 67) && n >= 12;              // Maestro, InterPayment
        case '8': return (pre(4) == 8600 || pre(2) == 81 || pre(2) == 82) && n >= 16;  // Uzcard, RuPay
        case '9': return (pre(4) == 9792 || pre(4) == 9860) && n == 16;    // Troy, Humo
        default: return false;
    }
}

// --- dates and national identifiers ---------------------------------------------------------------------------

bool DateValid(int day, int month, int year) {
    if (month < 1 || month > 12 || day < 1 || year < 1) return false;
    static const int kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    return day <= (month == 2 && leap ? 29 : kDays[month - 1]);
}

namespace {

bool AllDigits(std::string_view s, std::size_t n) {
    if (s.size() != n) return false;
    for (char c : s) if (!IsDigit(c)) return false;
    return true;
}

int Two(std::string_view s, std::size_t i) { return Digit(s[i]) * 10 + Digit(s[i + 1]); }

}  // namespace

// The mod-11 check digit is not required: numbers issued since 2007 do not all satisfy it. The century is taken
// from the seventh digit (0-3: 1900s; 4 and 9: 2000s for years up to 36, else 1900s; 5-8: 2000s up to 57, else 1800s).
bool CprValid(std::string_view d) {
    if (!AllDigits(d, 10)) return false;
    const int yy = Two(d, 4), seventh = Digit(d[6]);
    int century = 1900;
    if (seventh == 4 || seventh == 9) century = yy <= 36 ? 2000 : 1900;
    else if (seventh >= 5) century = yy <= 57 ? 2000 : 1800;
    return DateValid(Two(d, 0), Two(d, 2), century + yy);
}

bool PersonnummerValid(std::string_view d) {
    if (!AllDigits(d, 10) && !AllDigits(d, 12)) return false;
    const std::string_view ten = d.substr(d.size() - 10);
    if (!LuhnValid(ten)) return false;
    int day = Two(ten, 4), month = Two(ten, 2);
    if (day > 60) day -= 60;  // samordningsnummer
    if (d.size() == 12) return DateValid(day, month, Two(d, 0) * 100 + Two(d, 2));
    const int yy = Two(ten, 0);  // the century is not written: the date must exist in one of the two
    return DateValid(day, month, 1900 + yy) || DateValid(day, month, 2000 + yy);
}

bool HetuValid(std::string_view s) {
    if (s.size() != 11 || !AllDigits(s.substr(0, 6), 6) || !AllDigits(s.substr(7, 3), 3)) return false;
    int century = 0;
    switch (s[6]) {
        case '+': century = 1800; break;
        case '-': case 'U': case 'V': case 'W': case 'X': case 'Y': century = 1900; break;
        case 'A': case 'B': case 'C': case 'D': case 'E': case 'F': century = 2000; break;
        default: return false;
    }
    if (!DateValid(Two(s, 0), Two(s, 2), century + Two(s, 4))) return false;
    const int individual = Digit(s[7]) * 100 + Digit(s[8]) * 10 + Digit(s[9]);
    if (individual < 2 || individual > 899) return false;
    long n = 0;
    for (std::size_t i = 0; i < 6; ++i) n = n * 10 + Digit(s[i]);
    n = n * 1000 + individual;
    return s[10] == "0123456789ABCDEFHJKLMNPRSTUVWXY"[n % 31];
}

bool FnrValid(std::string_view d) {
    if (!AllDigits(d, 11)) return false;
    int day = Two(d, 0), month = Two(d, 2);
    if (day > 40) day -= 40;      // D-number
    if (month > 40) month -= 40;  // H-number
    const int yy = Two(d, 4);
    const int individual = Digit(d[6]) * 100 + Digit(d[7]) * 10 + Digit(d[8]);
    int century;
    if (individual < 500) century = 1900;
    else if (individual < 750 && yy >= 54) century = 1800;
    else if (individual >= 900 && yy >= 40) century = 1900;
    else if (yy < 40) century = 2000;
    else return false;
    if (!DateValid(day, month, century + yy)) return false;
    static const int k1[] = {3, 7, 6, 1, 8, 9, 4, 5, 2};
    static const int k2[] = {5, 4, 3, 2, 7, 6, 5, 4, 3, 2};
    int s1 = 0, s2 = 0;
    for (int i = 0; i < 9; ++i) s1 += k1[i] * Digit(d[i]);
    int c1 = 11 - s1 % 11;
    if (c1 == 11) c1 = 0;
    if (c1 == 10 || c1 != Digit(d[9])) return false;
    for (int i = 0; i < 10; ++i) s2 += k2[i] * Digit(d[i]);
    int c2 = 11 - s2 % 11;
    if (c2 == 11) c2 = 0;
    return c2 != 10 && c2 == Digit(d[10]);
}

bool NhsValid(std::string_view d) {
    if (!AllDigits(d, 10)) return false;
    int sum = 0;
    for (int i = 0; i < 9; ++i) sum += (10 - i) * Digit(d[i]);
    int check = 11 - sum % 11;
    if (check == 11) check = 0;
    return check != 10 && check == Digit(d[9]);
}

bool AbaValid(std::string_view d) {
    if (!AllDigits(d, 9)) return false;
    const int prefix = Two(d, 0);  // Federal Reserve districts, thrifts, electronic transfers, the Treasury
    if (!((prefix >= 1 && prefix <= 12) || (prefix >= 21 && prefix <= 32) || (prefix >= 61 && prefix <= 72) ||
          prefix == 80))
        return false;
    static const int w[] = {3, 7, 1, 3, 7, 1, 3, 7, 1};
    int sum = 0;
    for (int i = 0; i < 9; ++i) sum += w[i] * Digit(d[i]);
    return sum % 10 == 0;
}

// --- SHA-256 and the Bitcoin address checksums ------------------------------------------------------------------

std::array<std::uint8_t, 32> Sha256(std::string_view data) {
    static const std::uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    std::uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::string msg(data);
    const std::uint64_t bits = static_cast<std::uint64_t>(data.size()) * 8;
    msg.push_back(static_cast<char>(0x80));
    while (msg.size() % 64 != 56) msg.push_back('\0');
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<char>((bits >> (i * 8)) & 0xff));
    const auto rotr = [](std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
    for (std::size_t off = 0; off < msg.size(); off += 64) {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const auto* p = reinterpret_cast<const unsigned char*>(msg.data() + off + i * 4);
            w[i] = (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) | (std::uint32_t{p[2]} << 8) | p[3];
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 4; ++j) out[i * 4 + j] = static_cast<std::uint8_t>(h[i] >> (24 - j * 8));
    return out;
}

bool BitcoinBase58Valid(std::string_view a) {
    static const char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (a.size() < 26 || a.size() > 35 || (a[0] != '1' && a[0] != '3')) return false;
    std::uint8_t bytes[25] = {0};  // the address is 25 bytes: version, 20-byte hash, 4-byte checksum
    for (char c : a) {
        const char* p = std::memchr(kAlphabet, c, 58) ? static_cast<const char*>(std::memchr(kAlphabet, c, 58)) : nullptr;
        if (!p || c == '\0') return false;
        int carry = static_cast<int>(p - kAlphabet);
        for (int i = 24; i >= 0; --i) {
            carry += 58 * bytes[i];
            bytes[i] = static_cast<std::uint8_t>(carry & 0xff);
            carry >>= 8;
        }
        if (carry) return false;  // does not fit in 25 bytes
    }
    if (bytes[0] != 0x00 && bytes[0] != 0x05) return false;
    const auto first = Sha256(std::string_view(reinterpret_cast<const char*>(bytes), 21));
    const auto second = Sha256(std::string_view(reinterpret_cast<const char*>(first.data()), 32));
    return std::memcmp(second.data(), bytes + 21, 4) == 0;
}

bool BitcoinBech32Valid(std::string_view a) {
    static const char kCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if (a.size() < 14 || a.size() > 90) return false;
    bool lower = false, upper = false;
    for (char c : a) { lower = lower || IsLower(c); upper = upper || IsUpper(c); }
    if (lower && upper) return false;
    std::string s(a);
    for (char& c : s) c = ToLower(c);
    if (s.compare(0, 3, "bc1") != 0) return false;
    std::uint32_t chk = 1;
    const auto step = [&](std::uint32_t v) {
        static const std::uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        const std::uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (int i = 0; i < 5; ++i) if ((top >> i) & 1) chk ^= gen[i];
    };
    step('b' >> 5); step('c' >> 5); step(0); step('b' & 31); step('c' & 31);  // the human-readable part "bc"
    for (std::size_t i = 3; i < s.size(); ++i) {
        const char* p = static_cast<const char*>(std::memchr(kCharset, s[i], 32));
        if (!p) return false;
        step(static_cast<std::uint32_t>(p - kCharset));
    }
    return chk == 1 || chk == 0x2bc830a3;  // bech32 (segwit v0) or bech32m (v1 and later)
}

}  // namespace curblane::pii::detail

// --- generating valid values ------------------------------------------------------------------------------------

namespace curblane::pii::detail {

char LuhnCheckDigit(std::string_view body) {
    int sum = 0;
    for (std::size_t i = 0; i < body.size(); ++i) {
        int n = Digit(body[body.size() - 1 - i]);
        if (i % 2 == 0) { n *= 2; if (n > 9) n -= 9; }   // the check digit will sit to the right of the body
        sum += n;
    }
    return static_cast<char>('0' + (10 - sum % 10) % 10);
}

std::string IbanCheckDigits(std::string_view country, std::string_view bban) {
    std::string rearranged(bban);
    rearranged.append(country);
    rearranged += "00";
    int rem = 0;
    for (char c : rearranged) {
        const char u = ToUpper(c);
        if (IsDigit(u)) rem = (rem * 10 + Digit(u)) % 97;
        else rem = (rem * 100 + (u - 'A' + 10)) % 97;
    }
    const int check = 98 - rem;
    return std::string{static_cast<char>('0' + check / 10), static_cast<char>('0' + check % 10)};
}

std::string BitcoinLegacyAddress(std::uint8_t version, const std::uint8_t* hash20) {
    static const char kAlphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    std::uint8_t bytes[25];
    bytes[0] = version;
    std::memcpy(bytes + 1, hash20, 20);
    const auto first = Sha256(std::string_view(reinterpret_cast<const char*>(bytes), 21));
    const auto second = Sha256(std::string_view(reinterpret_cast<const char*>(first.data()), 32));
    std::memcpy(bytes + 21, second.data(), 4);
    // base58 of the 25 bytes: repeated division by 58
    std::string out;
    std::uint8_t work[25];
    std::memcpy(work, bytes, 25);
    std::size_t start = 0;
    while (start < 25 && work[start] == 0) ++start;   // leading zero bytes are written as '1'
    const std::size_t zeros = start;
    while (start < 25) {
        int rem = 0;
        for (std::size_t i = start; i < 25; ++i) {
            const int cur = rem * 256 + work[i];
            work[i] = static_cast<std::uint8_t>(cur / 58);
            rem = cur % 58;
        }
        out.push_back(kAlphabet[rem]);
        while (start < 25 && work[start] == 0) ++start;
    }
    out.append(zeros, '1');
    std::reverse(out.begin(), out.end());
    return out;
}

std::string BitcoinSegwitAddress(const std::uint8_t* program20) {
    static const char kCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    // witness version 0, then the 160-bit program regrouped into 5-bit values
    std::vector<std::uint8_t> data = {0};
    std::uint32_t acc = 0;
    int bits = 0;
    for (int i = 0; i < 20; ++i) {
        acc = ((acc << 8) | program20[i]) & 0xFFF;   // only the low `bits` (< 13) are ever read; BIP 173 masks the same way
        bits += 8;
        while (bits >= 5) { bits -= 5; data.push_back(static_cast<std::uint8_t>((acc >> bits) & 31)); }
    }
    if (bits) data.push_back(static_cast<std::uint8_t>((acc << (5 - bits)) & 31));
    std::uint32_t chk = 1;
    const auto step = [&](std::uint32_t v) {
        static const std::uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        const std::uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (int i = 0; i < 5; ++i) if ((top >> i) & 1) chk ^= gen[i];
    };
    step('b' >> 5); step('c' >> 5); step(0); step('b' & 31); step('c' & 31);
    for (std::uint8_t v : data) step(v);
    for (int i = 0; i < 6; ++i) step(0);
    const std::uint32_t polymod = chk ^ 1;
    std::string out = "bc1";
    for (std::uint8_t v : data) out.push_back(kCharset[v]);
    for (int i = 0; i < 6; ++i) out.push_back(kCharset[(polymod >> (5 * (5 - i))) & 31]);
    return out;
}

char HetuCheckChar(std::string_view nine) {
    long n = 0;
    for (char c : nine) n = n * 10 + Digit(c);
    return "0123456789ABCDEFHJKLMNPRSTUVWXY"[n % 31];
}

std::string FnrControls(std::string_view nine) {
    static const int k1[] = {3, 7, 6, 1, 8, 9, 4, 5, 2};
    static const int k2[] = {5, 4, 3, 2, 7, 6, 5, 4, 3, 2};
    int s1 = 0;
    for (int i = 0; i < 9; ++i) s1 += k1[i] * Digit(nine[i]);
    int c1 = 11 - s1 % 11;
    if (c1 == 11) c1 = 0;
    if (c1 == 10) return {};
    int s2 = 0;
    for (int i = 0; i < 9; ++i) s2 += k2[i] * Digit(nine[i]);
    s2 += k2[9] * c1;
    int c2 = 11 - s2 % 11;
    if (c2 == 11) c2 = 0;
    if (c2 == 10) return {};
    return std::string{static_cast<char>('0' + c1), static_cast<char>('0' + c2)};
}

char NhsCheckDigit(std::string_view nine) {
    int sum = 0;
    for (int i = 0; i < 9; ++i) sum += (10 - i) * Digit(nine[i]);
    int check = 11 - sum % 11;
    if (check == 11) check = 0;
    return check == 10 ? '\0' : static_cast<char>('0' + check);
}

char AbaCheckDigit(std::string_view eight) {
    static const int w[] = {3, 7, 1, 3, 7, 1, 3, 7};
    int sum = 0;
    for (int i = 0; i < 8; ++i) sum += w[i] * Digit(eight[i]);
    return static_cast<char>('0' + (10 - sum % 10) % 10);
}

}  // namespace curblane::pii::detail
