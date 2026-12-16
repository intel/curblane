// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// National identifiers, tax numbers and health numbers, described by a table.
//
// An identifier is a spec: the shape of its characters (digits, letters), where separators may sit, a validator over the
// characters (the check digits, an embedded date), the words that say what it is (in the languages it is written in), and how
// selective it is on its own. One matcher reads every spec; one generator makes a stand-in from the same spec. Adding a
// country is a table row, its validator, and test values: docs/pii-detection.md, "Adding an identifier".
//
// The validators follow the issuing authorities' published rules, and were checked against python-stdnum (a separate project,
// used only as a test oracle) on random input: tests/ids_oracle.py. Where that library has no module (Singapore NRIC, Australian
// Medicare, Taiwan and Hong Kong IDs, Korean RRN) the rule is the published one and the tests use published examples.
#include <algorithm>
#include <array>
#include <cstring>
#include <ctime>

#include <cstdio>

#include "pii_cjk_words.h"
#include "pii_id_tables.h"
#include "pii_internal.h"
#include "pii_words_utf8.h"

namespace curblane::pii::detail {
namespace {

// --- small helpers ------------------------------------------------------------------------------------------------

bool AllDigits(std::string_view v) {
    if (v.empty()) return false;
    for (char c : v) if (!IsDigit(c)) return false;
    return true;
}
bool AllSame(std::string_view v) {
    for (char c : v) if (c != v[0]) return false;
    return true;
}
int D(char c) { return c - '0'; }
int Num(std::string_view v, std::size_t from, std::size_t n) {
    int x = 0;
    for (std::size_t i = 0; i < n; ++i) x = x * 10 + D(v[from + i]);
    return x;
}
int Weighted(std::string_view v, const int* w, std::size_t n) {
    int s = 0;
    for (std::size_t i = 0; i < n; ++i) s += D(v[i]) * w[i];
    return s;
}

// A deterministic source of values for stand-ins.
struct Rng {
    std::uint64_t x;
    std::uint64_t Next() {
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        return x * 0x2545F4914F6CDD1DULL;
    }
    int Range(int lo, int hi) { return lo + static_cast<int>((Next() >> 11) % static_cast<std::uint64_t>(hi - lo + 1)); }
    std::string Digits(int n) { std::string s; for (int i = 0; i < n; ++i) s.push_back(static_cast<char>('0' + Range(0, 9))); return s; }
    char Letter() { return static_cast<char>('A' + Range(0, 25)); }
};
std::string Two(int v) { return std::string{static_cast<char>('0' + v / 10 % 10), static_cast<char>('0' + v % 10)}; }

// --- validators: each takes the characters of the value, upper-cased, without separators --------------------------------

// Brazil -------------------------------------------------------------------------------------------------------------
bool CpfValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || AllSame(v)) return false;
    int s = 0;
    for (int i = 0; i < 9; ++i) s += D(v[i]) * (10 - i);
    int d1 = s * 10 % 11 % 10;
    if (d1 != D(v[9])) return false;
    s = 0;
    for (int i = 0; i < 10; ++i) s += D(v[i]) * (11 - i);
    return s * 10 % 11 % 10 == D(v[10]);
}
bool CnpjValid(std::string_view v) {
    if (v.size() != 14 || !AllDigits(v) || AllSame(v)) return false;
    static const int w1[12] = {5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};
    static const int w2[13] = {6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};
    int r = Weighted(v, w1, 12) % 11;
    if ((r < 2 ? 0 : 11 - r) != D(v[12])) return false;
    r = Weighted(v, w2, 13) % 11;
    return (r < 2 ? 0 : 11 - r) == D(v[13]);
}

// China: 18 characters, region (6), birth date (8), sequence (3), check (digit or X) -----------------------------------
char RicCheck(std::string_view v17) {
    static const int w[17] = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
    return "10X98765432"[Weighted(v17, w, 17) % 11];
}
bool RicValid(std::string_view v) {
    if (v.size() != 18 || !AllDigits(v.substr(0, 17)) || v[0] == '0') return false;
    if (!(IsDigit(v[17]) || v[17] == 'X')) return false;
    const int y = Num(v, 6, 4);
    if (y < 1900 || y > 2100 || !DateValid(Num(v, 12, 2), Num(v, 10, 2), y)) return false;
    return RicCheck(v.substr(0, 17)) == v[17];
}

// Japan --------------------------------------------------------------------------------------------------------------
int MyNumberCheck(std::string_view v11) {
    int s = 0;
    for (int n = 1; n <= 11; ++n) s += D(v11[11 - n]) * (n <= 6 ? n + 1 : n - 5);
    const int r = s % 11;
    return r <= 1 ? 0 : 11 - r;
}
bool MyNumberValid(std::string_view v) { return v.size() == 12 && AllDigits(v) && MyNumberCheck(v.substr(0, 11)) == D(v[11]); }
bool JpCorporateValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v)) return false;
    int s = 0;
    for (int n = 1; n <= 12; ++n) s += D(v[13 - n]) * (n % 2 ? 1 : 2);
    return 9 - s % 9 == D(v[0]);
}

// United States ------------------------------------------------------------------------------------------------------
bool ItinValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || v[0] != '9') return false;
    const int g = Num(v, 3, 2);
    return (g >= 50 && g <= 65) || (g >= 70 && g <= 88) || (g >= 90 && g <= 92) || (g >= 94 && g <= 99);
}

// Spain: a letter from the number modulo 23 --------------------------------------------------------------------------
char SpanishLetter(int n) { return "TRWAGMYFPDXBNJZSQVHLCKE"[n % 23]; }
bool NifValid(std::string_view v) {
    return v.size() == 9 && AllDigits(v.substr(0, 8)) && SpanishLetter(Num(v, 0, 8)) == v[8];
}
bool NieValid(std::string_view v) {
    if (v.size() != 9 || (v[0] != 'X' && v[0] != 'Y' && v[0] != 'Z') || !AllDigits(v.substr(1, 7))) return false;
    return SpanishLetter((v[0] - 'X') * 10000000 + Num(v, 1, 7)) == v[8];
}

// France: NIR, 13 digits and a key of two ---------------------------------------------------------------------------
bool NirValid(std::string_view v) {
    if (v.size() != 15 || !AllDigits(v)) return false;
    const char sex = v[0];
    if (sex != '1' && sex != '2' && sex != '3' && sex != '4' && sex != '7' && sex != '8') return false;
    const int month = Num(v, 3, 2), dept = Num(v, 5, 2);
    if (!((month >= 1 && month <= 12) || month == 20 || (month >= 30 && month <= 42) || month >= 50)) return false;
    if (dept == 0 || dept == 96) return false;
    std::uint64_t n = 0;
    for (int i = 0; i < 13; ++i) n = n * 10 + static_cast<std::uint64_t>(D(v[static_cast<std::size_t>(i)]));
    return 97 - static_cast<int>(n % 97) == Num(v, 13, 2);
}

// Germany: Steuer-ID, ISO 7064 mod 11,10 and a rule about repeated digits --------------------------------------------
bool DeTaxIdValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || v[0] == '0') return false;
    int count[10] = {};
    for (int i = 0; i < 10; ++i) ++count[D(v[static_cast<std::size_t>(i)])];
    int repeated = 0;
    for (int c : count) { if (c > 3) return false; if (c > 1) { ++repeated; } }
    if (repeated != 1) return false;
    int product = 10;
    for (int i = 0; i < 10; ++i) {
        int sum = (D(v[static_cast<std::size_t>(i)]) + product) % 10;
        if (sum == 0) sum = 10;
        product = sum * 2 % 11;
    }
    int check = 11 - product;
    if (check == 10) check = 0;
    return check == D(v[10]);
}

// Italy: codice fiscale ----------------------------------------------------------------------------------------------
int CfValue(char c, bool odd) {
    static const int kOdd[26] = {1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23};
    if (IsDigit(c)) return odd ? kOdd[c - '0'] : c - '0';
    return odd ? kOdd[c - 'A'] : c - 'A';
}
char CfCheck(std::string_view v15) {
    int s = 0;
    for (std::size_t i = 0; i < 15; ++i) s += CfValue(v15[i], i % 2 == 0);
    return static_cast<char>('A' + s % 26);
}
bool ItFiscalCodeValid(std::string_view v) {
    if (v.size() != 16) return false;
    for (int i : {0, 1, 2, 3, 4, 5, 8, 11, 15}) if (!IsUpper(v[static_cast<std::size_t>(i)])) return false;
    for (int i : {6, 7, 9, 10, 12, 13, 14}) if (!IsDigit(v[static_cast<std::size_t>(i)])) return false;
    if (std::strchr("ABCDEHLMPRST", v[8]) == nullptr) return false;
    const int day = Num(v, 9, 2);
    if (!((day >= 1 && day <= 31) || (day >= 41 && day <= 71))) return false;
    return CfCheck(v.substr(0, 15)) == v[15];
}

// Netherlands: BSN, the "11 test" ---------------------------------------------------------------------------------------
bool BsnValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || AllSame(v)) return false;
    int s = 0;
    for (int i = 0; i < 8; ++i) s += D(v[static_cast<std::size_t>(i)]) * (9 - i);
    s -= D(v[8]);
    return s % 11 == 0;
}

// Ireland: PPS, 7 digits and a letter (and from 2013 a second letter A, B or H) --------------------------------------------
bool PpsValid(std::string_view v) {
    static const char kAlpha[] = "WABCDEFGHIJKLMNOPQRSTUV";
    if ((v.size() != 8 && v.size() != 9) || !AllDigits(v.substr(0, 7)) || !IsUpper(v[7])) return false;
    int s = 0;
    for (int i = 0; i < 7; ++i) s += D(v[static_cast<std::size_t>(i)]) * (8 - i);
    if (v.size() == 9) {
        if (!IsUpper(v[8])) return false;
        if (v[8] == 'A' || v[8] == 'B' || v[8] == 'H') {   // the 2013 format: the second letter takes part in the check
            const char* p = std::strchr(kAlpha, v[8]);
            if (!p) return false;
            s += 9 * static_cast<int>(p - kAlpha);
        }
    }
    return kAlpha[s % 23] == v[7];
}

// Poland: PESEL ------------------------------------------------------------------------------------------------------
bool PeselValid(std::string_view v) {
    static const int w[10] = {1, 3, 7, 9, 1, 3, 7, 9, 1, 3};
    if (v.size() != 11 || !AllDigits(v)) return false;
    if ((10 - Weighted(v, w, 10) % 10) % 10 != D(v[10])) return false;
    int month = Num(v, 2, 2), year = Num(v, 0, 2);
    const int century[5] = {1900, 2000, 2100, 2200, 1800};
    if (month / 20 > 4) return false;
    year += century[month / 20];
    month %= 20;
    return DateValid(Num(v, 4, 2), month, year);
}

// Belgium: national register number ----------------------------------------------------------------------------------
bool BeNationalValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v)) return false;
    const int month = Num(v, 2, 2), day = Num(v, 4, 2);
    if (month > 12 || day > 31) return false;
    std::uint64_t n = 0;
    for (int i = 0; i < 9; ++i) n = n * 10 + static_cast<std::uint64_t>(D(v[static_cast<std::size_t>(i)]));
    const int key = Num(v, 9, 2);
    if (97 - static_cast<int>(n % 97) == key) return true;   // born in the 1900s
    // born in the 2000s: the check is over the number with a 2 in front; and the birth year cannot be in the future
    const int this_year = 1970 + static_cast<int>(static_cast<std::int64_t>(std::time(nullptr)) / 31556952);
    return 2000 + Num(v, 0, 2) <= this_year && 97 - static_cast<int>((n + 2000000000ULL) % 97) == key;
}

// Portugal: NIF ------------------------------------------------------------------------------------------------------
bool PtNifValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || v[0] == '0') return false;
    int s = 0;
    for (int i = 0; i < 8; ++i) s += D(v[static_cast<std::size_t>(i)]) * (9 - i);
    return (11 - s % 11) % 11 % 10 == D(v[8]);
}

// United Kingdom: unique taxpayer reference --------------------------------------------------------------------------
bool UtrValid(std::string_view v) {
    static const int w[9] = {6, 7, 8, 9, 10, 5, 4, 3, 2};
    if (v.size() != 10 || !AllDigits(v)) return false;
    return "21987654321"[Weighted(v.substr(1), w, 9) % 11] == v[0];
}

// Australia ----------------------------------------------------------------------------------------------------------
bool TfnValid(std::string_view v) {
    static const int w[9] = {1, 4, 3, 7, 5, 8, 6, 9, 10};
    return v.size() == 9 && AllDigits(v) && Weighted(v, w, 9) % 11 == 0;
}
bool AbnValid(std::string_view v) {
    static const int w[11] = {10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19};
    if (v.size() != 11 || !AllDigits(v) || v[0] == '0') return false;   // 1 is taken from the first digit: it cannot be 0
    int s = 0;
    for (int i = 0; i < 11; ++i) s += (D(v[static_cast<std::size_t>(i)]) - (i == 0 ? 1 : 0)) * w[i];
    return s % 89 == 0;
}
bool MedicareValid(std::string_view v) {
    static const int w[8] = {1, 3, 7, 9, 1, 3, 7, 9};
    if ((v.size() != 10 && v.size() != 11) || !AllDigits(v) || v[0] < '2' || v[0] > '6') return false;
    return Weighted(v, w, 8) % 10 == D(v[8]) && v[9] != '0';
}

// Canada -------------------------------------------------------------------------------------------------------------
bool SinValid(std::string_view v) { return v.size() == 9 && AllDigits(v) && v[0] != '0' && v[0] != '8' && LuhnValid(v); }

// New Zealand: IRD ---------------------------------------------------------------------------------------------------
bool IrdValid(std::string_view v) {
    static const int primary[8] = {3, 2, 7, 6, 5, 4, 3, 2};
    static const int secondary[8] = {7, 4, 3, 2, 5, 2, 7, 6};
    if ((v.size() != 8 && v.size() != 9) || !AllDigits(v)) return false;
    const int n = Num(v, 0, v.size());
    if (!(n > 10000000 && n < 150000000)) return false;
    std::string body(v.substr(0, v.size() - 1));
    body.insert(0, 8 - body.size(), '0');   // the digits before the check digit, zero padded to eight
    int c = (11 - Weighted(body, primary, 8) % 11) % 11;
    if (c == 10) c = (11 - Weighted(body, secondary, 8) % 11) % 11;
    return c != 10 && c == D(v.back());
}

// India --------------------------------------------------------------------------------------------------------------
bool VerhoeffValid(std::string_view v) {
    static const int d[10][10] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
                                  {3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
                                  {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
                                  {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}};
    static const int p[8][10] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
                                 {8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
                                 {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}};
    int c = 0;
    for (std::size_t i = 0; i < v.size(); ++i) c = d[c][p[i % 8][D(v[v.size() - 1 - i])]];
    return c == 0;
}
bool AadhaarValid(std::string_view v) {
    if (v.size() != 12 || !AllDigits(v) || v[0] < '2') return false;
    std::string rev(v.rbegin(), v.rend());
    if (rev == v) return false;   // an Aadhaar number is never a palindrome
    return VerhoeffValid(v);
}
bool PanValid(std::string_view v) {
    if (v.size() != 10) return false;
    for (int i : {0, 1, 2, 3, 4, 9}) if (!IsUpper(v[static_cast<std::size_t>(i)])) return false;
    if (!AllDigits(v.substr(5, 4)) || v.substr(5, 4) == "0000") return false;
    return std::strchr("ABCFGHLJPTK", v[3]) != nullptr;
}

// Singapore: NRIC / FIN ----------------------------------------------------------------------------------------------
char SgNricCheck(char prefix, std::string_view d7) {
    static const int w[7] = {2, 7, 6, 5, 4, 3, 2};
    int s = Weighted(d7, w, 7);
    if (prefix == 'T' || prefix == 'G') s += 4;
    const int r = s % 11;
    if (prefix == 'S' || prefix == 'T') return "JZIHGFEDCBA"[r];
    return "XWUTRQPNMLK"[r];
}
bool SgNricValid(std::string_view v) {
    if (v.size() != 9 || std::strchr("STFG", v[0]) == nullptr || !AllDigits(v.substr(1, 7)) || !IsUpper(v[8])) return false;
    return SgNricCheck(v[0], v.substr(1, 7)) == v[8];
}

// South Africa -------------------------------------------------------------------------------------------------------
bool ZaIdValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v)) return false;
    const int yy = Num(v, 0, 2);
    if (!DateValid(Num(v, 4, 2), Num(v, 2, 2), yy < 30 ? 2000 + yy : 1900 + yy) && !DateValid(Num(v, 4, 2), Num(v, 2, 2), 1900 + yy)) return false;
    if (v[10] != '0' && v[10] != '1') return false;
    return LuhnValid(v);
}

// South Korea: resident registration number ---------------------------------------------------------------------------
bool KrRrnValid(std::string_view v) {
    static const int w[12] = {2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5};
    if (v.size() != 13 || !AllDigits(v)) return false;
    const int g = D(v[6]);
    int century = (g == 1 || g == 2 || g == 5 || g == 6) ? 1900 : (g == 3 || g == 4 || g == 7 || g == 8) ? 2000 : (g == 9 || g == 0) ? 1800 : 0;
    if (!century || !DateValid(Num(v, 4, 2), Num(v, 2, 2), century + Num(v, 0, 2))) return false;
    return (11 - Weighted(v, w, 12) % 11) % 10 == D(v[12]);
}

// Taiwan: national ID (a letter for the county, then 9 digits) ----------------------------------------------------------
bool TwIdValid(std::string_view v) {
    static const char kLetters[] = "ABCDEFGHJKLMNPQRSTUVXYWZIO";   // A=10, B=11, ... in this order
    if (v.size() != 10 || !IsUpper(v[0]) || !AllDigits(v.substr(1)) || std::strchr("1289", v[1]) == nullptr) return false;
    const char* p = std::strchr(kLetters, v[0]);
    if (!p) return false;
    const int code = 10 + static_cast<int>(p - kLetters);
    int s = code / 10 + code % 10 * 9;
    for (int i = 1; i <= 8; ++i) s += D(v[static_cast<std::size_t>(i)]) * (9 - i);
    s += D(v[9]);
    return s % 10 == 0;
}

// Hong Kong: identity card, one or two letters, six digits, a check character ---------------------------------------------
bool HkIdValid(std::string_view v) {
    if (v.size() != 8 && v.size() != 9) return false;
    const std::size_t letters = v.size() - 7;
    for (std::size_t i = 0; i < letters; ++i) if (!IsUpper(v[i])) return false;
    if (!AllDigits(v.substr(letters, 6))) return false;
    const char check = v.back();
    if (!(IsDigit(check) || check == 'A')) return false;
    int s = (letters == 1 ? 36 : v[0] - 'A' + 10) * 9 + (v[letters - 1] - 'A' + 10) * 8;
    for (int i = 0; i < 6; ++i) s += D(v[letters + static_cast<std::size_t>(i)]) * (7 - i);
    s += check == 'A' ? 10 : D(check);
    return s % 11 == 0;
}

// Thailand: national ID ----------------------------------------------------------------------------------------------
bool ThTninValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v) || v[0] == '0' || v[0] == '9') return false;
    int s = 0;
    for (int i = 0; i < 12; ++i) s += D(v[static_cast<std::size_t>(i)]) * (13 - i);
    return (11 - s % 11) % 10 == D(v[12]);
}


// Mexico: CURP -----------------------------------------------------------------------------------------------------------
char CurpCheck(std::string_view v17) {
    static const char kAlphabet[] = "0123456789ABCDEFGHIJKLMN&OPQRSTUVWXYZ";   // the register's order puts an N-tilde after N
    int s = 0;
    for (std::size_t i = 0; i < 17; ++i) s += static_cast<int>(std::strchr(kAlphabet, v17[i]) - kAlphabet) * (18 - static_cast<int>(i));
    return static_cast<char>('0' + (10 - s % 10) % 10);
}
bool MxCurpValid(std::string_view v) {
    if (v.size() != 18) return false;
    for (int i : {0, 1, 2, 3, 10, 11, 12, 13, 14, 15}) if (!IsUpper(v[static_cast<std::size_t>(i)])) return false;
    if (!AllDigits(v.substr(4, 6)) || !(IsDigit(v[16]) || IsUpper(v[16])) || !IsDigit(v[17])) return false;
    for (const char* b : kMxCurpBlacklist) if (v.substr(0, 4) == b) return false;
    if (v[10] != 'H' && v[10] != 'M') return false;
    bool state = false;
    for (const char* s : kMxStates) state = state || v.substr(11, 2) == s;
    if (!state) return false;
    if (!DateValid(Num(v, 8, 2), Num(v, 6, 2), Num(v, 4, 2) + (IsDigit(v[16]) ? 1900 : 2000))) return false;
    return CurpCheck(v.substr(0, 17)) == v[17];
}

// Chile: RUT (a body of seven or eight digits and a check digit or K) ------------------------------------------------------
char RutCheck(std::string_view body) {
    int s = 0;
    for (std::size_t i = 0; i < body.size(); ++i) s += D(body[body.size() - 1 - i]) * (4 + (5 - static_cast<int>(i) % 6 + 6) % 6);
    return "0123456789K"[s % 11];
}
bool RutValid(std::string_view v) {
    if ((v.size() != 8 && v.size() != 9) || !AllDigits(v.substr(0, v.size() - 1))) return false;
    return RutCheck(v.substr(0, v.size() - 1)) == v.back();
}

// Argentina: CUIT / CUIL -----------------------------------------------------------------------------------------------------
char CuitCheck(std::string_view v10) {
    static const int w[10] = {5, 4, 3, 2, 7, 6, 5, 4, 3, 2};
    return "012345678990"[11 - Weighted(v10, w, 10) % 11];
}
bool CuitValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v)) return false;
    static const char* const kTypes[] = {"20", "23", "24", "27", "30", "33", "34", "50", "51", "55"};
    bool ok = false;
    for (const char* t : kTypes) ok = ok || v.substr(0, 2) == t;
    return ok && CuitCheck(v.substr(0, 10)) == v[10];
}

// Israel: identity number (nine digits, a Luhn check) ------------------------------------------------------------------------------
bool IlIdValid(std::string_view v) { return v.size() == 9 && AllDigits(v) && LuhnValid(v); }

// Malaysia: NRIC (a birth date, a place code, four digits) ------------------------------------------------------------------------
bool MyNricValid(std::string_view v) {
    if (v.size() != 12 || !AllDigits(v)) return false;
    if (kMyPlaceCodes[Num(v, 6, 2)] != '1') return false;
    const int mm = Num(v, 2, 2), dd = Num(v, 4, 2), yy = Num(v, 0, 2);
    return DateValid(dd, mm, 1900 + yy) || DateValid(dd, mm, 2000 + yy);
}

// Turkey: T.C. kimlik number (two check digits) -------------------------------------------------------------------------------------
bool TrTcknValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || v[0] == '0') return false;
    int w = 0, sum = 0;
    for (int i = 0; i < 9; ++i) { w += (i % 2 ? 1 : 3) * D(v[static_cast<std::size_t>(i)]); sum += D(v[static_cast<std::size_t>(i)]); }
    const int c1 = (10 - w % 10) % 10;
    return c1 == D(v[9]) && (c1 + sum) % 10 == D(v[10]);
}

// Switzerland: AHV / AVS number (an EAN-13 with the prefix 756) ---------------------------------------------------------------------
char Ean13Check(std::string_view v12) {
    int s = 0;
    for (std::size_t i = 0; i < 12; ++i) s += D(v12[i]) * (i % 2 ? 3 : 1);
    return static_cast<char>('0' + (10 - s % 10) % 10);
}
bool ChAhvValid(std::string_view v) {
    return v.size() == 13 && AllDigits(v) && v.substr(0, 3) == "756" && Ean13Check(v.substr(0, 12)) == v[12];
}

// Indonesia: NIK (six digits of region, a birth date with 40 added to the day for women, four digits) -----------------------------
bool IdNikValid(std::string_view v) {
    if (v.size() != 16 || !AllDigits(v)) return false;
    const int region = Num(v, 0, 4);
    if (!(kIdRegionBits[region / 8] >> (region % 8) & 1)) return false;
    const int dd = Num(v, 6, 2) % 40, mm = Num(v, 8, 2), yy = Num(v, 10, 2);
    return DateValid(dd, mm, 1900 + yy) || DateValid(dd, mm, 2000 + yy);
}

// South Korea, numbers issued since October 2020: the last digits are random, so only the date and the century digit can be checked.
bool KrRrnDateValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v)) return false;
    const int g = D(v[6]);
    const int century = (g == 1 || g == 2 || g == 5 || g == 6) ? 1900 : (g == 3 || g == 4 || g == 7 || g == 8) ? 2000 : (g == 9 || g == 0) ? 1800 : 0;
    return century && DateValid(Num(v, 4, 2), Num(v, 2, 2), century + Num(v, 0, 2));
}

// Bulgaria: EGN ----------------------------------------------------------------------------------------------------------------------
bool BgEgnValid(std::string_view v) {
    static const int w[9] = {2, 4, 8, 5, 10, 9, 7, 3, 6};
    if (v.size() != 10 || !AllDigits(v)) return false;
    int year = 1900 + Num(v, 0, 2), month = Num(v, 2, 2);
    if (month > 40) { year += 100; month -= 40; }
    else if (month > 20) { year -= 100; month -= 20; }
    if (!DateValid(Num(v, 4, 2), month, year)) return false;
    return Weighted(v, w, 9) % 11 % 10 == D(v[9]);
}

// Czech Republic and Slovakia: birth number (rodne cislo) -------------------------------------------------------------------------
bool CzRcValid(std::string_view v) {
    if ((v.size() != 9 && v.size() != 10) || !AllDigits(v)) return false;
    int year = 1900 + Num(v, 0, 2);
    const int raw_month = Num(v, 2, 2) % 50, month = raw_month % 20, day = Num(v, 4, 2);
    if (!((raw_month >= 1 && raw_month <= 12) || (raw_month >= 21 && raw_month <= 32))) return false;   // a month that is never issued
    if (v.size() == 9) {
        if (year >= 1980) year -= 100;
        if (year > 1953) return false;   // nine digits were issued only until 1953
    } else if (year < 1954) {
        year += 100;
    }
    if (!DateValid(day, month, year)) return false;
    return v.size() == 9 || Num(v, 0, 9) % 11 % 10 == D(v[9]);
}

// Estonia and Lithuania: personal codes (a century digit, a birth date, a two-pass mod 11 check) -----------------------------------
char Mod11TwoPassCheck(std::string_view v) {
    int c = 0;
    for (std::size_t i = 0; i < 10; ++i) c += (static_cast<int>(i % 9) + 1) * D(v[i]);
    c %= 11;
    if (c == 10) {
        c = 0;
        for (std::size_t i = 0; i < 10; ++i) c += (static_cast<int>((i + 2) % 9) + 1) * D(v[i]);
        c %= 11;
    }
    return static_cast<char>('0' + c % 10);
}
bool CenturyDateOk(std::string_view v) {
    const int first = D(v[0]);
    if (first < 1 || first > 8) return false;
    return DateValid(Num(v, 5, 2), Num(v, 3, 2), 1800 + (first - 1) / 2 * 100 + Num(v, 1, 2));
}
bool EeIkValid(std::string_view v) {
    return v.size() == 11 && AllDigits(v) && CenturyDateOk(v) && Mod11TwoPassCheck(v) == v[10];
}
bool LtAsmensValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v)) return false;
    if (v[0] != '9' && !CenturyDateOk(v)) return false;
    return Mod11TwoPassCheck(v) == v[10];
}

// Greece: AMKA (a birth date, then a Luhn check) -----------------------------------------------------------------------------------
bool GrAmkaValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || !LuhnValid(v)) return false;
    const int dd = Num(v, 0, 2), mm = Num(v, 2, 2), yy = Num(v, 4, 2);
    return DateValid(dd, mm, 1900 + yy) || DateValid(dd, mm, 2000 + yy);
}

// Croatia: OIB (ISO 7064, mod 11,10) ----------------------------------------------------------------------------------------------
char Mod1110Check(std::string_view digits) {
    int product = 10;
    for (std::size_t i = 0; i < digits.size(); ++i) {
        int sum = (D(digits[i]) + product) % 10;
        if (sum == 0) sum = 10;
        product = sum * 2 % 11;
    }
    return static_cast<char>('0' + (11 - product) % 10);
}
bool HrOibValid(std::string_view v) { return v.size() == 11 && AllDigits(v) && Mod1110Check(v.substr(0, 10)) == v[10]; }
bool DeVatDigitsValid(std::string_view v) { return v.size() == 9 && AllDigits(v) && v[0] != '0' && Mod1110Check(v.substr(0, 8)) == v[8]; }
bool DeVatPrefixedValid(std::string_view v) { return v.size() == 11 && v.substr(0, 2) == "DE" && DeVatDigitsValid(v.substr(2)); }

// Romania: CNP ---------------------------------------------------------------------------------------------------------------------
char CnpCheck(std::string_view v12) {
    static const int w[12] = {2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9};
    const int c = Weighted(v12, w, 12) % 11;
    return c == 10 ? '1' : static_cast<char>('0' + c);
}
bool RoCnpValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v) || v[0] == '0') return false;
    static const int century[10] = {0, 1900, 1900, 1800, 1800, 2000, 2000, 1900, 1900, 1900};
    if (!DateValid(Num(v, 5, 2), Num(v, 3, 2), century[D(v[0])] + Num(v, 1, 2))) return false;
    if (kRoCountyCodes[Num(v, 7, 2)] != '1') return false;
    return CnpCheck(v.substr(0, 12)) == v[12];
}

// Slovenia: EMSO ------------------------------------------------------------------------------------------------------------------
char EmsoCheck(std::string_view v12) {
    static const int w[12] = {7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2};
    return static_cast<char>('0' + (11 - Weighted(v12, w, 12) % 11) % 11 % 10);
}
bool SiEmsoValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v)) return false;
    const int y = Num(v, 4, 3);
    if (!DateValid(Num(v, 0, 2), Num(v, 2, 2), y < 800 ? 2000 + y : 1000 + y)) return false;
    return EmsoCheck(v.substr(0, 12)) == v[12];
}

// --- more of the EU and the EEA: social insurance, tax and company numbers ------------------------------------------------------------
// Each follows the issuing authority's published check; tests/ids_oracle.py compares it with python-stdnum, an independent implementation.

// A day and a month that can belong to some year (the century is not known): 29 February is allowed.
bool PlausibleDayMonth(int day, int month) { return month >= 1 && month <= 12 && day >= 1 && DateValid(day, month, 2000); }

// Austria: Sozialversicherungsnummer, 3 digits of serial, a check digit, then the birth date (DDMMYY) ---------------------------------
bool AtSvnrValid(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v) || v[0] == '0') return false;
    static const int w[10] = {3, 7, 9, 0, 5, 8, 4, 2, 1, 6};
    if (Weighted(v, w, 10) % 11 != D(v[3])) return false;
    return PlausibleDayMonth(Num(v, 4, 2), Num(v, 6, 2));
}

// Iceland: kennitala, DDMMYY + two random digits + a check digit + the century (9: 1900s, 0: 2000s); organisations add 40 to the day -----
bool IsKennitalaValid(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v) || (v[9] != '9' && v[9] != '0')) return false;
    int day = Num(v, 0, 2);
    if (day > 40) day -= 40;
    if (!DateValid(day, Num(v, 2, 2), (v[9] == '9' ? 1900 : 2000) + Num(v, 4, 2))) return false;
    static const int w[10] = {3, 2, 7, 6, 5, 4, 3, 2, 1, 0};
    return Weighted(v, w, 10) % 11 == 0;
}

// Greece: AFM, the tax number (nine digits, the last is the check) ----------------------------------------------------------------------
bool GrAfmValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || AllSame(v)) return false;
    int acc = 0;
    for (std::size_t i = 0; i < 8; ++i) acc = acc * 2 + D(v[i]);
    return acc * 2 % 11 % 10 == D(v[8]);
}

// Poland: NIP, the tax number --------------------------------------------------------------------------------------------------------------
bool PlNipValid(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v) || AllSame(v)) return false;
    static const int w[9] = {6, 5, 7, 2, 3, 4, 5, 6, 7};
    const int r = Weighted(v, w, 9) % 11;
    return r != 10 && r == D(v[9]);
}

// Slovenia: davcna stevilka, the tax number (eight digits, not starting 0) -----------------------------------------------------------------
bool SiDavcnaValid(std::string_view v) {
    if (v.size() != 8 || !AllDigits(v) || v[0] == '0') return false;
    int s = 0;
    for (int i = 0; i < 7; ++i) s += (8 - i) * D(v[static_cast<std::size_t>(i)]);
    int c = 11 - s % 11;
    if (c == 10) c = 0;
    return c <= 9 && c == D(v[7]);
}

// Denmark: CVR, the company number (eight digits, not starting 0) ------------------------------------------------------------------------
bool DkCvrValid(std::string_view v) {
    if (v.size() != 8 || !AllDigits(v) || v[0] == '0') return false;
    static const int w[8] = {2, 7, 6, 5, 4, 3, 2, 1};
    return Weighted(v, w, 8) % 11 == 0;
}

// Hungary: TAJ, the social security number (nine digits, the last a check digit) --------------------------------------------------------
bool HuTajValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v)) return false;
    int s = 0;
    for (std::size_t i = 0; i < 8; ++i) s += D(v[i]) * (i % 2 ? 7 : 3);
    return s % 10 == D(v[8]);
}

// Hungary: adoazonosito jel, the personal tax identification number (ten digits: 8, the birth date as days since 1867-01-01, a
// counter and a check digit) -----------------------------------------------------------------------------------------------------------
bool HuTaxIdValid(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v) || v[0] != '8' || Num(v, 1, 5) > 60000) return false;
    int s = 0;
    for (std::size_t i = 0; i < 9; ++i) s += D(v[i]) * static_cast<int>(i + 1);
    return s % 11 == D(v[9]);   // a remainder of 10 matches no digit
}

// Luxembourg: matricule national (the birth date YYYYMMDD, three digits, a Luhn digit over the first eleven and a Verhoeff digit over the first twelve)
bool LuMatriculeValid(std::string_view v) {
    if (v.size() != 13 || !AllDigits(v)) return false;
    const int year = Num(v, 0, 4);
    if (year < 1800 || year > 2100 || !DateValid(Num(v, 6, 2), Num(v, 4, 2), year)) return false;
    return LuhnValid(v.substr(0, 12)) && VerhoeffValid(v);
}

// Malta: identity card (seven digits and a letter that says which register: M, G, A, P, L, H, B or Z), no check digit ------------------------
bool MtIdCardValid(std::string_view v) {
    return v.size() == 8 && AllDigits(v.substr(0, 7)) && v[0] != '0' && std::strchr("MGAPLHBZ", v[7]) != nullptr;
}

// European Union VAT numbers: the national part after the country prefix, with the rule of the country --------------------------------------
int LuhnSumRightPlain(std::string_view d) {   // the Luhn sum with the rightmost digit left as it is
    int s = 0;
    bool twice = false;
    for (std::size_t i = d.size(); i-- > 0;) {
        int v = D(d[i]);
        if (twice) { v *= 2; if (v > 9) v -= 9; }
        s += v;
        twice = !twice;
    }
    return s % 10;
}
int Mod(int a, int m) { return ((a % m) + m) % m; }
bool VatAt(std::string_view v) { return v.size() == 9 && v[0] == 'U' && AllDigits(v.substr(1)) && D(v[8]) == Mod(6 - LuhnSumRightPlain(v.substr(1, 7)), 10); }
bool VatBe(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v) || (v[0] != '0' && v[0] != '1')) return false;
    const int sum = Num(v, 0, 8) + Num(v, 8, 2);
    return sum > 0 && sum % 97 == 0;
}
bool VatBg(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v)) return false;
    int c = 0;
    for (std::size_t i = 0; i < 8; ++i) c += static_cast<int>(i + 1) * D(v[i]);
    c %= 11;
    if (c == 10) {
        c = 0;
        for (std::size_t i = 0; i < 8; ++i) c += static_cast<int>(i + 3) * D(v[i]);
        c %= 11;
    }
    return c % 10 == D(v[8]);
}
bool VatCy(std::string_view v) {
    static const int t[10] = {1, 0, 5, 7, 9, 13, 15, 17, 19, 21};
    if (v.size() != 9 || !AllDigits(v.substr(0, 8)) || v.substr(0, 2) == "12" || !IsUpper(v[8])) return false;
    int s = 0;
    for (std::size_t i = 0; i < 8; ++i) s += i % 2 == 0 ? t[D(v[i])] : D(v[i]);
    return 'A' + s % 26 == v[8];
}
bool VatCz(std::string_view v) {
    if (!AllDigits(v)) return false;
    if (v.size() == 8) {
        if (v[0] == '9') return false;
        int s = 0;
        for (std::size_t i = 0; i < 7; ++i) s += (8 - static_cast<int>(i)) * D(v[i]);
        const int c = Mod(11 - s, 11);
        return (c == 0 ? 1 : c) % 10 == D(v[7]);
    }
    if (v.size() == 9 && v[0] == '6') {
        int s = 0;
        for (std::size_t i = 0; i < 7; ++i) s += (8 - static_cast<int>(i)) * D(v[i + 1]);
        const int c = s % 11;
        return Mod(8 - Mod(10 - c, 11), 10) == D(v[8]);
    }
    return CzRcValid(v);   // a sole trader: the birth number
}
bool VatEe(std::string_view v) {
    static const int w[9] = {3, 7, 1, 3, 7, 1, 3, 7, 1};
    return v.size() == 9 && AllDigits(v) && Weighted(v, w, 9) % 10 == 0;
}
bool VatEl(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v)) return false;
    int s = 0;
    for (std::size_t i = 0; i < 8; ++i) s = s * 2 + D(v[i]);
    return s * 2 % 11 % 10 == D(v[8]);
}
bool VatFi(std::string_view v) {
    static const int w[8] = {7, 9, 10, 5, 8, 4, 2, 1};
    return v.size() == 8 && AllDigits(v) && Weighted(v, w, 8) % 11 == 0;
}
int FrIndex(char c) {
    static const char kAlphabet[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    const char* p = c != '\0' ? std::strchr(kAlphabet, c) : nullptr;
    return p ? static_cast<int>(p - kAlphabet) : -1;
}
bool VatFr(std::string_view v) {
    if (v.size() != 11 || FrIndex(v[0]) < 0 || FrIndex(v[1]) < 0 || !AllDigits(v.substr(2))) return false;
    if (v.substr(2, 3) != "000" && LuhnSumRightPlain(v.substr(2)) != 0) return false;
    if (AllDigits(v)) return Num(v, 0, 2) == static_cast<int>((static_cast<long long>(Num(v, 2, 9)) * 100 + 12) % 97);
    const int check = IsDigit(v[0]) ? FrIndex(v[0]) * 24 + FrIndex(v[1]) - 10 : FrIndex(v[0]) * 34 + FrIndex(v[1]) - 100;
    return (Num(v, 2, 9) + 1 + check / 11) % 11 == check % 11;
}
bool VatHr(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v)) return false;
    int p = 10;
    for (std::size_t i = 0; i < 10; ++i) {
        int t = (D(v[i]) + p) % 10;
        if (t == 0) t = 10;
        p = t * 2 % 11;
    }
    return (p + D(v[10])) % 10 == 1;
}
bool VatHu(std::string_view v) {
    static const int w[8] = {9, 7, 3, 1, 9, 7, 3, 1};
    return v.size() == 8 && AllDigits(v) && Weighted(v, w, 8) % 10 == 0;
}
bool VatIe(std::string_view v) {
    static const char kAlphabet[] = "WABCDEFGHIJKLMNOPQRSTUV";
    const auto index = [](char c) { const char* p = c != '\0' ? std::strchr(kAlphabet, c) : nullptr; return p ? static_cast<int>(p - kAlphabet) : -1; };
    if ((v.size() != 8 && v.size() != 9) || !IsDigit(v[0]) || !AllDigits(v.substr(2, 5))) return false;
    for (std::size_t i = 7; i < v.size(); ++i) if (index(v[i]) < 0) return false;
    if (AllDigits(v.substr(0, 7))) {   // 7 digits and one or two letters
        int s = 0;
        for (std::size_t i = 0; i < 7; ++i) s += (8 - static_cast<int>(i)) * D(v[i]);
        if (v.size() == 9) s += 9 * index(v[8]);
        return kAlphabet[s % 23] == v[7];
    }
    if (!(IsUpper(v[1]) || v[1] == '+' || v[1] == '*')) return false;   // the old form: the second character is a letter or a symbol
    std::string body = std::string(v.substr(2, 5)) + v[0];
    body.insert(0, 7 - body.size(), '0');
    int s = 0;
    for (std::size_t i = 0; i < 7; ++i) s += (8 - static_cast<int>(i)) * D(body[i]);
    return kAlphabet[s % 23] == v[7];
}
bool VatLt(std::string_view v) {
    if (!AllDigits(v) || (v.size() != 9 && v.size() != 12) || v[v.size() == 9 ? 7 : 10] != '1') return false;
    int c = 0;
    for (std::size_t i = 0; i + 1 < v.size(); ++i) c += (1 + static_cast<int>(i) % 9) * D(v[i]);
    c %= 11;
    if (c == 10) {
        c = 0;
        for (std::size_t i = 0; i + 1 < v.size(); ++i) c += (1 + (static_cast<int>(i) + 2) % 9) * D(v[i]);
    }
    return c % 11 % 10 == D(v.back());
}
bool VatLu(std::string_view v) { return v.size() == 8 && AllDigits(v) && Num(v, 0, 6) % 89 == Num(v, 6, 2); }
bool VatLv(std::string_view v) {
    static const int w[11] = {9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1};
    static const int p[10] = {10, 5, 8, 4, 2, 1, 6, 3, 7, 9};
    if (v.size() != 11 || !AllDigits(v)) return false;
    if (v[0] > '3') return Weighted(v, w, 11) % 11 == 3;   // a legal entity
    // a natural person: the personal code, with a real birth date unless it starts with 32 (issued from 2017, no date)
    if (v.substr(0, 2) != "32" && !DateValid(Num(v, 0, 2), Num(v, 2, 2), 1800 + D(v[6]) * 100 + Num(v, 4, 2))) return false;
    return (1 + Weighted(v, p, 10)) % 11 % 10 == D(v[10]);
}
bool VatMt(std::string_view v) {
    static const int w[8] = {3, 4, 6, 7, 8, 9, 10, 1};
    return v.size() == 8 && AllDigits(v) && v[0] != '0' && Weighted(v, w, 8) % 37 == 0;
}
bool VatNl(std::string_view v) {
    if (v.size() != 12 || !AllDigits(v.substr(0, 9)) || v[9] != 'B' || !AllDigits(v.substr(10)) || Num(v, 0, 9) <= 0 || Num(v, 10, 2) <= 0) return false;
    int s = 0;
    for (std::size_t i = 0; i < 8; ++i) s += (9 - static_cast<int>(i)) * D(v[i]);
    if ((s - D(v[8])) % 11 == 0) return true;   // the 11 test of the citizen service number
    int r = 0;   // otherwise modulo 97 over "NL" and the number with the letters as numbers (N = 23, L = 21, B = 11)
    for (const char c : std::string("2321") + std::string(v.substr(0, 9)) + "11" + std::string(v.substr(10))) r = (r * 10 + D(c)) % 97;
    return r == 1;
}
bool VatPl(std::string_view v) {
    static const int w[9] = {6, 5, 7, 2, 3, 4, 5, 6, 7};
    return v.size() == 10 && AllDigits(v) && Mod(Weighted(v, w, 9) - D(v[9]), 11) == 0;
}
bool VatPt(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || v[0] == '0') return false;
    int s = 0;
    for (std::size_t i = 0; i < 8; ++i) s += (9 - static_cast<int>(i)) * D(v[i]);
    return Mod(11 - s, 11) % 10 == D(v[8]);
}
bool VatRo(std::string_view v) {
    static const int w[9] = {7, 5, 3, 2, 1, 7, 5, 3, 2};
    if (v.size() < 2 || v.size() > 10 || !AllDigits(v) || v[0] == '0') return false;
    std::string body(v.substr(0, v.size() - 1));
    body.insert(0, 9 - body.size(), '0');
    return 10 * Weighted(body, w, 9) % 11 % 10 == D(v.back());
}
bool VatSe(std::string_view v) { return v.size() == 12 && AllDigits(v) && v.substr(10) == "01" && LuhnSumRightPlain(v.substr(0, 10)) == 0; }
bool VatSi(std::string_view v) {
    if (v.size() != 8 || !AllDigits(v) || v[0] == '0') return false;
    int s = 0;
    for (std::size_t i = 0; i < 7; ++i) s += (8 - static_cast<int>(i)) * D(v[i]);
    const int c = 11 - s % 11;
    return (c == 10 ? 0 : c) == D(v[7]);
}
bool VatSk(std::string_view v) {
    if (v.size() != 10 || !AllDigits(v)) return false;
    if (CzRcValid(v)) return true;   // a birth number
    if (v[0] == '0') return false;
    const int third = D(v[2]);
    if (third != 2 && third != 3 && third != 4 && third != 7 && third != 8 && third != 9) return false;
    int r = 0;
    for (const char c : v) r = (r * 10 + D(c)) % 11;
    return r == 0;
}

// Norway: organisasjonsnummer (nine digits) -------------------------------------------------------------------------------------------------
bool NoOrgNrValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v) || v[0] == '0') return false;
    static const int w[9] = {3, 2, 7, 6, 5, 4, 3, 2, 1};
    return Weighted(v, w, 9) % 11 == 0;
}

// Finland: Y-tunnus, the business ID (seven digits, a hyphen, a check digit) --------------------------------------------------------------
bool FiYtunnusValid(std::string_view v) {
    if (v.size() != 8 || !AllDigits(v)) return false;
    static const int w[7] = {7, 9, 10, 5, 8, 4, 2};
    const int r = Weighted(v, w, 7) % 11;
    if (r == 1) return false;
    return (r == 0 ? 0 : 11 - r) == D(v[7]);
}

// France: SIREN (nine digits) and SIRET (the SIREN and five digits of the establishment): Luhn; La Poste's establishments (SIREN 356000000)
// use a digit sum divisible by five instead -------------------------------------------------------------------------------------------------
bool FrSirenValid(std::string_view v) { return v.size() == 9 && AllDigits(v) && !AllSame(v) && LuhnValid(v); }
bool FrSiretValid(std::string_view v) {
    if (v.size() != 14 || !AllDigits(v) || !FrSirenValid(v.substr(0, 9))) return false;
    if (v.substr(0, 9) == "356000000" && v != "35600000000048") {
        int s = 0;
        for (char c : v) s += D(c);
        return s % 5 == 0;
    }
    return LuhnValid(v);
}

// Portugal: Cartao de Cidadao, the citizen card number: the 8-digit document number, a check digit, a two-character version and a check digit ----
bool PtCcValid(std::string_view v) {
    if (v.size() != 12 || !AllDigits(v.substr(0, 9)) || !IsDigit(v[11])) return false;
    int s = 0;
    for (std::size_t n = 0; n < 11; ++n) {
        const char c = v[10 - n];   // from the last character before the check digit
        int x;
        if (IsDigit(c)) x = D(c);
        else if (c >= 'A' && c <= 'Z') x = 10 + (c - 'A');
        else return false;
        if (n % 2 == 0) { x *= 2; if (x > 9) x -= 9; }
        s += x;
    }
    return (10 - s % 10) % 10 == D(v[11]);
}

// Latvia: personas kods, DDMMYY-C + four digits (C: 0, 1, 2 for 1800s, 1900s, 2000s); codes issued since 2017 start with 32 and carry no date ---
bool LvPersonasKodsValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || v[0] > '3') return false;
    if (!(v[0] == '3' && v[1] == '2')) {
        if (v[6] > '2') return false;
        if (!DateValid(Num(v, 0, 2), Num(v, 2, 2), 1800 + 100 * D(v[6]) + Num(v, 4, 2))) return false;
    }
    static const int w[10] = {10, 5, 8, 4, 2, 1, 6, 3, 7, 9};
    return (1 + Weighted(v, w, 10)) % 11 % 10 == D(v[10]);
}

// Australia: ACN -------------------------------------------------------------------------------------------------------------
bool AcnValid(std::string_view v) {
    if (v.size() != 9 || !AllDigits(v)) return false;
    int s = 0;
    for (int i = 0; i < 9; ++i) s += D(v[static_cast<std::size_t>(i)]) * (i - 8);
    return ((s % 10) + 10) % 10 == D(v[8]);
}

// Italy: partita IVA (eleven digits, a province code, Luhn) ------------------------------------------------------------------------
bool ItVatDigitsValid(std::string_view v) {
    if (v.size() != 11 || !AllDigits(v) || Num(v, 0, 7) == 0) return false;
    const int province = Num(v, 7, 3);
    if (!((province >= 1 && province <= 100) || province == 120 || province == 121 || province == 888 || province == 999)) return false;
    return LuhnValid(v);
}
bool ItVatPrefixedValid(std::string_view v) { return v.size() == 13 && v.substr(0, 2) == "IT" && ItVatDigitsValid(v.substr(2)); }

// Germany: USt-IdNr (nine digits, the last an ISO 7064 mod 11,10 check) -----------------------------------------------------------
bool DeVatDigitsValid(std::string_view v);   // after Mod1110Check
bool DeVatPrefixedValid(std::string_view v);

// Sweden: organisationsnummer (ten digits, Luhn; the third digit is 2 or more, which is what tells it from a personnummer) ----------
bool SeOrgNrValid(std::string_view v) { return v.size() == 10 && AllDigits(v) && v[2] >= '2' && LuhnValid(v); }

// Singapore: UEN (three kinds) ------------------------------------------------------------------------------------------------------
int ThisYear() { return 1970 + static_cast<int>(static_cast<std::int64_t>(std::time(nullptr)) / 31556952); }
bool SgUenValid(std::string_view v) {
    if (v.size() == 9) {   // a business: eight digits and a letter
        if (!AllDigits(v.substr(0, 8)) || !IsUpper(v[8])) return false;
        static const int w[8] = {10, 4, 9, 3, 8, 2, 7, 1};
        return "XMKECAWLJDB"[Weighted(v, w, 8) % 11] == v[8];
    }
    if (v.size() != 10) return false;
    if (IsDigit(v[0])) {   // a local company: the year, five digits and a letter
        if (!AllDigits(v.substr(0, 9)) || !IsUpper(v[9]) || Num(v, 0, 4) > ThisYear()) return false;
        static const int w[9] = {10, 8, 6, 4, 9, 7, 5, 3, 1};
        return "ZKCMDNERGWH"[Weighted(v, w, 9) % 11] == v[9];
    }
    // any other entity: R, S or T, the year, a two-letter entity type, four digits and a letter
    if (v[0] != 'R' && v[0] != 'S' && v[0] != 'T') return false;
    if (!AllDigits(v.substr(1, 2)) || !AllDigits(v.substr(5, 4))) return false;
    if (v[0] == 'T' && Num(v, 1, 2) > ThisYear() % 100) return false;
    static const char* const kTypes[] = {"CC", "CD", "CH", "CL", "CM", "CP", "CS", "CX", "DP", "FB", "FC", "FM", "FN", "GA", "GB", "GS", "HS", "LL", "LP",
                                         "MB", "MC", "MD", "MH", "MM", "MQ", "NB", "NR", "PA", "PB", "PF", "RF", "RP", "SM", "SS", "TC", "TU", "VH", "XL"};
    bool ok = false;
    for (const char* t : kTypes) ok = ok || v.substr(3, 2) == t;
    if (!ok) return false;
    static const char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWX0123456789";
    static const int w[9] = {4, 3, 5, 3, 10, 2, 2, 5, 7};
    int s = 0;
    for (std::size_t i = 0; i < 9; ++i) {
        const char* p = std::strchr(kAlphabet, v[i]);
        if (!p) return false;
        s += static_cast<int>(p - kAlphabet) * w[i];
    }
    return kAlphabet[((s - 5) % 11 + 11) % 11] == v[9];
}

// India: GSTIN (a state code, a PAN, an entity number, Z, and a Luhn mod 36 check character) --------------------------------------
int Luhn36Sum(std::string_view v) {
    static const char kAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    int total = 0;
    bool dbl = false;
    for (std::size_t i = v.size(); i-- > 0;) {
        int x = static_cast<int>(std::strchr(kAlphabet, v[i]) - kAlphabet);
        if (dbl) { x *= 2; x = x / 36 + x % 36; }
        total += x;
        dbl = !dbl;
    }
    return total % 36;
}
char Luhn36Check(std::string_view body) {   // the character that makes body + it pass
    static const char kAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for (int c = 0; c < 36; ++c) {
        std::string t(body);
        t.push_back(kAlphabet[c]);
        if (Luhn36Sum(t) == 0) return kAlphabet[c];
    }
    return '0';
}
bool InGstinValid(std::string_view v) {
    if (v.size() != 15) return false;
    for (std::size_t i = 0; i < 15; ++i) if (!IsAlnum(v[i]) || IsLower(v[i])) return false;
    if (!AllDigits(v.substr(0, 2)) || Num(v, 0, 2) < 1 || Num(v, 0, 2) > 37) return false;
    if (!PanValid(v.substr(2, 10))) return false;
    if (v[12] == '0' || v[13] != 'Z') return false;
    return Luhn36Sum(v) == 0;
}

// South Korea: business registration number (ten digits; the first three are 101 or more, the middle two not 00, the serial not 0000) ---
bool KrBrnValid(std::string_view v) {
    return v.size() == 10 && AllDigits(v) && Num(v, 0, 3) >= 101 && v.substr(3, 2) != "00" && v.substr(5, 4) != "0000";
}

// United States: NPI (ten digits starting 1 or 2; Luhn over the number with the prefix 80840) ---------------------------------------
bool UsNpiValid(std::string_view v) {
    return v.size() == 10 && AllDigits(v) && (v[0] == '1' || v[0] == '2') && LuhnValid(std::string("80840") + std::string(v));
}

// Germany: Rentenversicherungsnummer (area, birth date, the first letter of the birth name, a serial, a check digit) -----------------
int CrossSum(int n) { return n / 10 + n % 10; }
bool DeRvnrValid(std::string_view v) {
    if (v.size() != 12 || !AllDigits(v.substr(0, 8)) || !IsUpper(v[8]) || !AllDigits(v.substr(9, 3))) return false;
    const int dd = Num(v, 2, 2), mm = Num(v, 4, 2), yy = Num(v, 6, 2);
    if (!DateValid(dd, mm, 1900 + yy) && !DateValid(dd, mm, 2000 + yy)) return false;
    std::string digits(v.substr(0, 8));
    digits += Two(v[8] - 'A' + 1);
    digits += std::string(v.substr(9, 2));
    static const int w[12] = {2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1};
    int s = 0;
    for (std::size_t i = 0; i < 12; ++i) s += CrossSum(D(digits[i]) * w[i]);
    return s % 10 == D(v[11]);
}

// Germany: Krankenversichertennummer (a letter, eight digits, a check digit) -----------------------------------------------------------
bool DeKvnrValid(std::string_view v) {
    if (v.size() != 10 || !IsUpper(v[0]) || !AllDigits(v.substr(1))) return false;
    std::string digits = Two(v[0] - 'A' + 1) + std::string(v.substr(1, 8));
    int s = 0;
    for (std::size_t i = 0; i < 10; ++i) s += CrossSum(D(digits[i]) * (i % 2 ? 2 : 1));
    return s % 10 == D(v[9]);
}

// United States: DEA registration number (two letters, seven digits; the seventh is (d1 + d3 + d5 + 2 * (d2 + d4 + d6)) mod 10) ---------
bool UsDeaValid(std::string_view v) {
    if (v.size() != 9 || !IsUpper(v[0]) || !IsUpper(v[1]) || !AllDigits(v.substr(2))) return false;
    if (std::strchr("ABCDEFGHJKLMPRSTUX", v[0]) == nullptr) return false;
    const int d[7] = {D(v[2]), D(v[3]), D(v[4]), D(v[5]), D(v[6]), D(v[7]), D(v[8])};
    return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 == d[6];
}

// United States: MBI (eleven characters in a fixed pattern of digits, letters and letters-or-digits; S, L, O, I, B, Z are never used) ---
bool UsMbiValid(std::string_view v) {
    if (v.size() != 11) return false;
    const auto letter = [](char c) { return IsUpper(c) && std::strchr("SLOIBZ", c) == nullptr; };
    const auto either = [&](char c) { return IsDigit(c) || letter(c); };
    return v[0] >= '1' && v[0] <= '9' && letter(v[1]) && either(v[2]) && IsDigit(v[3]) && letter(v[4]) && either(v[5]) && IsDigit(v[6]) &&
           letter(v[7]) && letter(v[8]) && IsDigit(v[9]) && IsDigit(v[10]);
}

// Brazil: the alphanumeric CNPJ (from July 2026: twelve letters or digits and two check digits) -------------------------------------
bool CnpjAlnumValid(std::string_view v) {
    if (v.size() != 14 || !AllDigits(v.substr(12))) return false;
    bool letter = false;
    for (std::size_t i = 0; i < 12; ++i) {
        if (!IsAlnum(v[i]) || IsLower(v[i])) return false;
        letter = letter || IsUpper(v[i]);
    }
    if (!letter) return false;   // all digits: the numeric form decides
    static const int w1[12] = {5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};
    static const int w2[13] = {6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2};
    int s1 = 0, s2 = 0;
    for (std::size_t i = 0; i < 12; ++i) { s1 += (v[i] - '0') * w1[i]; s2 += (v[i] - '0') * w2[i]; }
    const int d1 = (11 - s1 % 11) % 11 % 10;
    s2 += d1 * w2[12];
    const int d2 = (11 - s2 % 11) % 11 % 10;
    return d1 == D(v[12]) && d2 == D(v[13]);
}


// --- Mexico: RFC (3 or 4 name letters that may be & or an N-tilde, a date, a homoclave with a check character) ----------------
// It does not fit the table: the name part has characters outside ASCII letters and digits, so the scanner is asked about it at every
// word start (and at an & or an N-tilde) when the type is on. Cost: one prefix test per word, a few bytes each.
int RfcIndex(char c) {
    if (IsDigit(c)) return c - '0';
    if (c >= 'A' && c <= 'N') return 10 + (c - 'A');
    if (c == '&') return 24;
    if (c >= 'O' && c <= 'Z') return 25 + (c - 'O');
    if (c == ' ') return 37;
    if (c == '#') return 38;   // the N-tilde, written # inside the validator
    return -1;
}
char RfcCheck(std::string_view v11or12) {
    if (v11or12.size() != 11 && v11or12.size() != 12) return '\0';
    std::string padded = std::string(12 - v11or12.size(), ' ') + std::string(v11or12);
    int sum = 0;
    for (std::size_t i = 0; i < 12; ++i) {
        const int index = RfcIndex(padded[i]);
        if (index < 0 || index > 38) return '\0';
        sum += index * (13 - static_cast<int>(i));
    }
    const int r = (11 - sum % 11) % 11;
    return r == 10 ? 'A' : static_cast<char>('0' + r);
}
// `v`: 12 or 13 characters, upper case, an N-tilde as '#'.
bool MxRfcValid(std::string_view v) {
    if (v.size() != 12 && v.size() != 13) return false;
    const std::size_t name = v.size() - 9;   // 3 for a company, 4 for a person
    for (std::size_t i = 0; i < name; ++i) if (!(IsUpper(v[i]) || v[i] == '&' || v[i] == '#')) return false;
    if (!AllDigits(v.substr(name, 6))) return false;
    if (name == 4) for (const char* b : kMxRfcBlacklist) if (v.substr(0, 4) == b) return false;
    const int yy = Num(v, name, 2), mm = Num(v, name + 2, 2), dd = Num(v, name + 4, 2);
    if (!DateValid(dd, mm, 1900 + yy) && !DateValid(dd, mm, 2000 + yy)) return false;
    const char a = v[name + 6], b = v[name + 7], c = v[name + 8];
    if (!((a >= '1' && a <= '9') || (a >= 'A' && a <= 'V'))) return false;
    if (!((b >= '1' && b <= '9') || IsUpper(b))) return false;
    if (!(IsDigit(c) || c == 'A')) return false;
    return RfcCheck(v.substr(0, v.size() - 1)) == c;
}
std::string MakeMxRfc(Rng& r, bool person) {
    std::string v;
    do {
        v.clear();
        for (int i = 0; i < (person ? 4 : 3); ++i) v.push_back(r.Letter());
        if (person) for (const char* b : kMxRfcBlacklist) if (v == b) v.clear();
    } while (v.empty());
    v += Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28));
    v.push_back("123456789ABCDEFGHIJKLMNOPQRSTUV"[r.Range(0, 30)]);
    v.push_back("123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[r.Range(0, 34)]);
    v.push_back(RfcCheck(v));
    return v;
}

// --- making a valid value, where random characters would rarely pass (dates inside) -----------------------------------------

std::string MakeRic(Rng& r) {
    static const int regions[] = {11, 12, 13, 14, 15, 21, 22, 23, 31, 32, 33, 34, 35, 36, 37, 41, 42, 43, 44, 45, 46, 50, 51, 52, 53, 54, 61, 62, 63, 64, 65};
    std::string v = Two(regions[r.Range(0, 30)]) + Two(r.Range(1, 99)) + Two(r.Range(1, 99)) + std::to_string(r.Range(1950, 2005)) +
                    Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(3);
    v.push_back(RicCheck(v));
    return v;
}
std::string MakeNir(Rng& r) {
    std::string v = std::to_string(r.Range(1, 2)) + Two(r.Range(40, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 95)) +
                    r.Digits(3) + r.Digits(3);
    std::uint64_t n = 0;
    for (char c : v) n = n * 10 + static_cast<std::uint64_t>(D(c));
    return v + Two(97 - static_cast<int>(n % 97));
}
std::string MakePesel(Rng& r) {
    const int year = r.Range(1950, 2005), month = r.Range(1, 12);
    std::string v = Two(year % 100) + Two(year >= 2000 ? month + 20 : month) + Two(r.Range(1, 28)) + r.Digits(4);
    static const int w[10] = {1, 3, 7, 9, 1, 3, 7, 9, 1, 3};
    v.push_back(static_cast<char>('0' + (10 - Weighted(v, w, 10) % 10) % 10));
    return v;
}
std::string MakeBeNational(Rng& r) {
    std::string v = Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(3);
    std::uint64_t n = 0;
    for (char c : v) n = n * 10 + static_cast<std::uint64_t>(D(c));
    return v + Two(97 - static_cast<int>(n % 97));
}
std::string MakeItFiscalCode(Rng& r) {
    std::string v;
    for (int i = 0; i < 6; ++i) v.push_back(r.Letter());
    v += Two(r.Range(50, 99)) + std::string(1, "ABCDEHLMPRST"[r.Range(0, 11)]) + Two(r.Range(1, 28)) + std::string(1, r.Letter()) + r.Digits(3);
    v.push_back(CfCheck(v));
    return v;
}
std::string MakeZaId(Rng& r) {
    std::string v = Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(4) + std::to_string(r.Range(0, 1)) + "8";
    v.push_back(LuhnCheckDigit(v));
    return v;
}
std::string MakeKrRrn(Rng& r) {
    std::string v = Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + std::to_string(r.Range(1, 2)) + r.Digits(5);
    static const int w[12] = {2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5};
    v.push_back(static_cast<char>('0' + (11 - Weighted(v, w, 12) % 11) % 10));
    return v;
}
std::string MakeSgNric(Rng& r) {
    const char prefix = "STFG"[r.Range(0, 3)];
    const std::string d = r.Digits(7);
    return std::string(1, prefix) + d + SgNricCheck(prefix, d);
}
std::string MakeLuMatricule(Rng& r) {
    const std::string body = std::to_string(1940 + r.Range(0, 65)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(3);
    const std::string twelve = body + LuhnCheckDigit(body);
    for (char c = '0'; c <= '9'; ++c) if (VerhoeffValid(twelve + c)) return twelve + c;
    return twelve + '0';
}
std::string MakeHuTaxId(Rng& r) {
    for (;;) {
        std::string v = "8" + std::to_string(100000 + r.Range(0, 60000)).substr(1) + r.Digits(3);
        int s = 0;
        for (std::size_t i = 0; i < 9; ++i) s += D(v[i]) * static_cast<int>(i + 1);
        if (s % 11 != 10) return v + static_cast<char>('0' + s % 11);
    }
}
std::string MakeMedicare(Rng& r) {
    static const int w[8] = {1, 3, 7, 9, 1, 3, 7, 9};
    std::string v = std::to_string(r.Range(2, 6)) + r.Digits(7);
    v.push_back(static_cast<char>('0' + Weighted(v, w, 8) % 10));
    v.push_back(static_cast<char>('0' + r.Range(1, 9)));
    return v;
}

std::string MakeCurp(Rng& r) {
    std::string v;
    do {
        v.clear();
        for (int i = 0; i < 4; ++i) v.push_back(r.Letter());
        for (const char* b : kMxCurpBlacklist) if (v == b) v.clear();
    } while (v.empty());
    v += Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + std::string(1, "HM"[r.Range(0, 1)]) +
         kMxStates[r.Range(0, static_cast<int>(sizeof(kMxStates) / sizeof(kMxStates[0])) - 1)];
    for (int i = 0; i < 3; ++i) v.push_back(r.Letter());
    v.push_back(static_cast<char>('0' + r.Range(0, 9)));
    v.push_back(CurpCheck(v));
    return v;
}
std::string MakeRut(Rng& r) {
    std::string v = std::to_string(r.Range(5000000, 25999999));
    v.push_back(RutCheck(v));
    return v;
}
std::string MakeCuit(Rng& r) {
    static const char* const kTypes[] = {"20", "23", "24", "27", "30", "33", "34"};
    std::string v = std::string(kTypes[r.Range(0, 6)]) + r.Digits(8);
    v.push_back(CuitCheck(v));
    return v;
}
std::string MakeMyNric(Rng& r) {
    int place;
    do place = r.Range(1, 99); while (kMyPlaceCodes[place] != '1');
    return Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + Two(place) + r.Digits(4);
}
std::string MakeAhv(Rng& r) {
    std::string v = "756" + r.Digits(9);
    v.push_back(Ean13Check(v));
    return v;
}
std::string MakeNik(Rng& r) {
    int region;
    do region = r.Range(1100, 9999); while (!(kIdRegionBits[region / 8] >> (region % 8) & 1));
    const int day = r.Range(1, 28) + (r.Range(0, 1) ? 40 : 0);
    char buf[5];
    std::snprintf(buf, sizeof(buf), "%04d", region);
    return std::string(buf) + Two(r.Range(1, 30)) + Two(day) + Two(r.Range(1, 12)) + Two(r.Range(50, 99)) + r.Digits(4);
}
std::string MakeEgn(Rng& r) {
    static const int w[9] = {2, 4, 8, 5, 10, 9, 7, 3, 6};
    std::string v = Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(3);
    v.push_back(static_cast<char>('0' + Weighted(v, w, 9) % 11 % 10));
    return v;
}
std::string MakeCzRc(Rng& r) {
    std::string v = Two(r.Range(54, 99)) + Two(r.Range(1, 12) + (r.Range(0, 1) ? 50 : 0)) + Two(r.Range(1, 28)) + r.Digits(3);
    v.push_back(static_cast<char>('0' + Num(v, 0, 9) % 11 % 10));
    return v;
}
std::string MakePersonalCode(Rng& r) {   // Estonia and Lithuania
    std::string v = std::string(1, static_cast<char>('3' + r.Range(0, 1))) + Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + r.Digits(3);
    v.push_back(Mod11TwoPassCheck(v));
    return v;
}
std::string MakeAmka(Rng& r) {
    std::string v = Two(r.Range(1, 28)) + Two(r.Range(1, 12)) + Two(r.Range(50, 99)) + r.Digits(4);
    v.push_back(LuhnCheckDigit(v));
    return v;
}
std::string MakeCnp(Rng& r) {
    int county;
    do county = r.Range(1, 52); while (kRoCountyCodes[county] != '1');
    std::string v = std::string(1, static_cast<char>('1' + r.Range(0, 1))) + Two(r.Range(50, 99)) + Two(r.Range(1, 12)) + Two(r.Range(1, 28)) + Two(county) + r.Digits(3);
    v.push_back(CnpCheck(v));
    return v;
}
std::string MakeEmso(Rng& r) {
    std::string v = Two(r.Range(1, 28)) + Two(r.Range(1, 12)) + std::to_string(r.Range(950, 999)) + Two(r.Range(50, 59)) + r.Digits(3);
    v.push_back(EmsoCheck(v));
    return v;
}


std::string MakeGstin(Rng& r) {
    std::string v = Two(r.Range(1, 37));
    for (int i = 0; i < 3; ++i) v.push_back(r.Letter());
    v.push_back("ABCFGHLJPT"[r.Range(0, 9)]);
    v.push_back(r.Letter());
    v += r.Digits(4);
    v.push_back(r.Letter());
    v.push_back(static_cast<char>('1' + r.Range(0, 8)));
    v.push_back('Z');
    v.push_back(Luhn36Check(v));
    return v;
}
std::string MakeRvnr(Rng& r) {
    std::string v = Two(r.Range(2, 89)) + Two(r.Range(1, 28)) + Two(r.Range(1, 12)) + Two(r.Range(50, 99)) + std::string(1, r.Letter()) + Two(r.Range(0, 99));
    std::string digits = v.substr(0, 8) + Two(v[8] - 'A' + 1) + v.substr(9, 2);
    static const int w[12] = {2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1};
    int s = 0;
    for (std::size_t i = 0; i < 12; ++i) s += CrossSum(D(digits[i]) * w[i]);
    v.push_back(static_cast<char>('0' + s % 10));
    return v;
}
std::string MakeKvnr(Rng& r) {
    std::string v(1, r.Letter());
    v += r.Digits(8);
    std::string digits = Two(v[0] - 'A' + 1) + v.substr(1, 8);
    int s = 0;
    for (std::size_t i = 0; i < 10; ++i) s += CrossSum(D(digits[i]) * (i % 2 ? 2 : 1));
    v.push_back(static_cast<char>('0' + s % 10));
    return v;
}
std::string MakeMbi(Rng& r) {
    static const char kLetters[] = "ACDEFGHJKMNPQRTUVWXY";
    const auto L = [&] { return kLetters[r.Range(0, 19)]; };
    const auto E = [&] { return r.Range(0, 1) ? static_cast<char>('0' + r.Range(0, 9)) : L(); };
    std::string v;
    v.push_back(static_cast<char>('1' + r.Range(0, 8)));
    v.push_back(L()); v.push_back(E());
    v.push_back(static_cast<char>('0' + r.Range(0, 9)));
    v.push_back(L()); v.push_back(E());
    v.push_back(static_cast<char>('0' + r.Range(0, 9)));
    v.push_back(L()); v.push_back(L());
    v += r.Digits(2);
    return v;
}

// --- context words (lower case; a word in another script is looked for as text) ----------------------------------------------

const std::initializer_list<const char*> kFill = {"number", "no", "nr", "nummer", "numero", "n\xC3\xBAmero", "num", "n\xC2\xBA", "is", "es",
                                                  "ist", "er", "\xC3\xA9", "est", "de", "du", "di", "van", "des"};
const Keywords kWordsCpf = {{"cpf", "cadastro de pessoa f\xC3\xADsica", "cadastro de pessoas f\xC3\xADsicas"}, kFill};
const Keywords kWordsCnpj = {{"cnpj", "cadastro nacional da pessoa jur\xC3\xAD""dica"}, kFill};
const Keywords kWordsRic = {{CJK_ZH_SHENFENZHENG, CJK_ZH_SHENFENZHENGHAO, CJK_ZH_SHENFENZHENGHAOMA, CJK_ZH_GONGMIN, CJK_ZH_JUMIN,
                             "id card", "identity card", "resident identity card", "citizen id", "sfz"}, kFill};
const Keywords kWordsMyNumber = {{CJK_JA_MYNUMBER, CJK_JA_KOJIN, "my number", "mynumber", "individual number"}, kFill};
const Keywords kWordsJpCorp = {{CJK_JA_HOJIN, "corporate number", "houjin bangou"}, kFill};
const Keywords kWordsItin = {{"itin", "taxpayer identification", "individual taxpayer"}, kFill};
const Keywords kWordsEs = {{"dni", "nif", "nie", "documento", "identidad", "dni nie", "tarjeta de residencia", "n i f", "n i e", "cif"}, kFill};
const Keywords kWordsFr = {{"nir", "insee", "s\xC3\xA9""curit\xC3\xA9 sociale", "securite sociale", "num\xC3\xA9ro de s\xC3\xA9""curit\xC3\xA9 sociale",
                            "s\xC3\xA9""cu", "carte vitale", "social security"}, kFill};
const Keywords kWordsDeTax = {{"steuer id", "steuerid", "steueridentifikationsnummer", "identifikationsnummer", "idnr", "tin",
                               "tax id", "tax identification", "steuernummer"}, kFill};
const Keywords kWordsIt = {{"codice fiscale", "cod fisc", "cf", "c f", "fiscal code", "tax code"}, kFill};
const Keywords kWordsNl = {{"bsn", "burgerservicenummer", "sofinummer", "sofi", "citizen service number"}, kFill};
const Keywords kWordsIe = {{"pps", "ppsn", "pps number", "personal public service"}, kFill};
const Keywords kWordsPl = {{"pesel"}, kFill};
const Keywords kWordsBe = {{"rijksregisternummer", "num\xC3\xA9ro national", "numero national", "rrn", "national number", "registre national"}, kFill};
const Keywords kWordsPt = {{"nif", "nipc", "contribuinte", "n\xC3\xBAmero de contribuinte"}, kFill};
const Keywords kWordsUk = {{"utr", "unique taxpayer reference", "taxpayer reference", "self assessment"}, kFill};
const Keywords kWordsTfn = {{"tfn", "tax file number"}, kFill};
const Keywords kWordsAbn = {{"abn", "australian business number"}, kFill};
const Keywords kWordsMedicare = {{"medicare", "medicare card"}, kFill};
const Keywords kWordsSin = {{"sin", "social insurance", "nas", "num\xC3\xA9ro d'assurance sociale"}, kFill};
const Keywords kWordsIrd = {{"ird", "inland revenue", "ird number"}, kFill};
const Keywords kWordsAadhaar = {{"aadhaar", "aadhar", "uid", "uidai", "adhar"}, kFill};
const Keywords kWordsPan = {{"pan", "permanent account number", "pan card"}, kFill};
const Keywords kWordsSg = {{"nric", "fin", "identity card", "ic no", "ic number"}, kFill};
const Keywords kWordsZa = {{"id number", "identity number", "rsa id", "south african id", "id no"}, kFill};
const Keywords kWordsKr = {{CJK_KO_RRN, CJK_KO_RRN_SHORT, "rrn", "resident registration"}, kFill};
const Keywords kWordsTw = {{CJK_TW_SHENFENZHENGZIHAO, CJK_TW_SHENFENZHENG, "national id", "id number", "identity card"}, kFill};
const Keywords kWordsHk = {{CJK_HK_SHENFENZHENG, "hkid", "hk id", "identity card", "id card"}, kFill};
const Keywords kWordsTh = {{"tnin", "national id", "citizen id", "id card"}, kFill};
const Keywords kWordsAcn = {{"acn", "australian company number"}, kFill};
const Keywords kWordsItVat = {{"partita iva", "p iva", "piva", "iva", "vat", "vat number"}, kFill};
const Keywords kWordsDeVat = {{"ust idnr", "ustidnr", "ust id", "umsatzsteuer id", "umsatzsteuer identifikationsnummer", "vat id", "vat", "vat number"}, kFill};
const Keywords kWordsSeOrg = {{"organisationsnummer", "org nr", "orgnr", "org nummer", "organization number"}, kFill};
const Keywords kWordsUen = {{"uen", "unique entity number", "business registration number"}, kFill};
const Keywords kWordsGst = {{"gstin", "gst", "gst number", "gst no"}, kFill};
const Keywords kWordsKrBrn = {{NA_KO_BRN, NA_KO_BRN_SHORT, "business registration number", "brn"}, kFill};
const Keywords kWordsNpi = {{"npi", "national provider identifier", "npi number"}, kFill};
const Keywords kWordsRvnr = {{"rentenversicherungsnummer", "versicherungsnummer", "sozialversicherungsnummer", "rvnr", "svnr", "sv nummer", "rentenversicherung"}, kFill};
const Keywords kWordsKvnr = {{"krankenversichertennummer", "kvnr", "versichertennummer", "krankenversicherung", "krankenkasse"}, kFill};
const Keywords kWordsDea = {{"dea", "dea number", "dea no", "dea registration"}, kFill};
const Keywords kWordsMbi = {{"mbi", "medicare beneficiary identifier", "medicare number", "medicare id"}, kFill};
const Keywords kWordsMx = {{"curp", "clave \xC3\xBAnica de registro de poblaci\xC3\xB3n", "clave unica de registro de poblacion", NA_MX_CLAVE}, kFill};
const Keywords kWordsCl = {{"rut", "run", "rol \xC3\xBAnico tributario", "rol unico tributario", "c\xC3\xA9""dula de identidad", "cedula de identidad"}, kFill};
const Keywords kWordsAr = {{"cuit", "cuil", "cdi"}, kFill};
const Keywords kWordsIl = {{"teudat zehut", "teudat zeut", "te'udat zehut", "israeli id", "id number", NA_IL_TZ, NA_IL_TZ_SHORT, NA_IL_MISPAR}, kFill};
const Keywords kWordsMy = {{"nric", "mykad", "my kad", "ic number", "ic no", "no kp", "kad pengenalan", "identity card"}, kFill};
const Keywords kWordsTr = {{"tckn", "tc kimlik", "t c kimlik", "kimlik no", "kimlik numaras\xC4\xB1", "kimlik numarasi", "tc no", "tc kimlik no"}, kFill};
const Keywords kWordsCh = {{"ahv", "avs", "ahv nr", "ahv nummer", "sozialversicherungsnummer", "num\xC3\xA9ro avs", "numero avs", "ahv number", "avs number"}, kFill};
const Keywords kWordsId = {{"nik", "ktp", "no ktp", "e ktp", "nomor induk kependudukan"}, kFill};
const Keywords kWordsBg = {{"egn", NA_BG_EGN, NA_BG_EGN_L, NA_BG_EGN_FULL}, kFill};
const Keywords kWordsCz = {{"rodne cislo", "rodn\xC3\xA9 \xC4\x8D\xC3\xADslo", "rc", "birth number"}, kFill};
const Keywords kWordsEe = {{"isikukood", "isikukoodi", "personal identification code"}, kFill};
const Keywords kWordsLt = {{"asmens kodas", "asmens kodo", "personal code"}, kFill};
const Keywords kWordsGr = {{"amka", NA_GR_AMKA, NA_GR_AMKA_L}, kFill};
const Keywords kWordsHr = {{"oib", "osobni identifikacijski broj"}, kFill};
const Keywords kWordsRo = {{"cnp", "cod numeric personal"}, kFill};
const Keywords kWordsAt = {{"svnr", "sv nummer", "sv-nummer", "sozialversicherungsnummer", "versicherungsnummer", "e-card nummer", "ecard nummer"}, kFill};
const Keywords kWordsIs = {{"kennitala", "kt", "kennitalan"}, kFill};
const Keywords kWordsGrAfm = {{"afm", "a.f.m", "a f m", "\xCE""\x91""\xCE""\xA6""\xCE""\x9C", "\xCE""\xB1""\xCF""\x86""\xCE""\xBC"}, kFill};
const Keywords kWordsPlNip = {{"nip", "numer identyfikacji podatkowej", "identyfikacja podatkowa"}, kFill};
const Keywords kWordsSiDav = {{"davcna stevilka", "dav\xC4""\x8D""na \xC5""\xA1""tevilka", "davcna", "id za ddv", "ddv"}, kFill};
const Keywords kWordsDkCvr = {{"cvr", "cvr-nr", "cvr nr", "cvr nummer", "cvr-nummer"}, kFill};
const Keywords kWordsNoOrg = {{"organisasjonsnummer", "organisasjonsnr", "org nr", "org.nr", "orgnr", "org nummer", "org.nummer"}, kFill};
const Keywords kWordsFiY = {{"y-tunnus", "ytunnus", "y tunnus", "business id", "fo-nummer", "fo nummer", "yritys- ja yhteis\xC3""\xB6""tunnus"}, kFill};
const Keywords kWordsFrSiren = {{"siren", "n\xC2""\xB0"" siren", "numero siren", "num\xC3""\xA9""ro siren"}, kFill};
const Keywords kWordsFrSiret = {{"siret", "n\xC2""\xB0"" siret", "numero siret", "num\xC3""\xA9""ro siret"}, kFill};
const Keywords kWordsPtCc = {{"cart\xC3""\xA3""o de cidad\xC3""\xA3""o", "cartao de cidadao", "cart\xC3""\xA3""o cidad\xC3""\xA3""o", "cartao cidadao", "bilhete de identidade", "documento de identifica\xC3""\xA7""\xC3""\xA3""o"}, kFill};
const Keywords kWordsHuTaj = {{"taj", "taj sz\xC3\xA1m", "tajsz\xC3\xA1m", "taj szam", "tajszam", "taj-sz\xC3\xA1m"}, kFill};
const Keywords kWordsHuTaxId = {{"ad\xC3\xB3" "azonos\xC3\xAD" "t\xC3\xB3", "ad\xC3\xB3" "azonos\xC3\xAD" "t\xC3\xB3 jel", "adoazonosito", "adoazonosito jel"}, kFill};
const Keywords kWordsLu = {{"matricule", "matricule national", "num\xC3\xA9ro d'identification", "numero d'identification", "identifiant national"}, kFill};
const Keywords kWordsMt = {{"id card", "identity card", "karta tal-identit\xC3\xA0", "karta tal-identita", "karta"}, kFill};
const Keywords kWordsLv = {{"personas kods", "personas kodu", "personas koda", "personas kodam"}, kFill};
const Keywords kWordsSi = {{"emso", "enotna maticna stevilka", NA_SI_EMSO, NA_SI_MATICNA}, kFill};

// --- the table --------------------------------------------------------------------------------------------------------

// How much the shape and the check say on their own: `kStrong`, a pass of the validator is enough; `kMedium`, it is a medium
// match alone and strong with a word; `kNeedsWord`, a pass of the validator proves too little (a nine-digit number with a one in
// eleven check), so it is a match only with a word or a field name, or, when `formatted_stands`, when written the way the
// number is written (with its separators).
enum class Standing : std::uint8_t { kStrong, kMedium, kNeedsWord };

struct IdSpec {
    Type type;
    const char* core;      ///< one class per value character: 9 digit, A upper-case letter, a letter of either case, X letter or digit; '?' after one makes it optional (at the end)
    std::array<std::uint8_t, 8> groups;   ///< sizes of the groups separators may sit between; zero ends the list (all zero: no separators)
    const char* seps;      ///< per boundary the one separator it is written with, or, with `any_sep`, the set one of which is used throughout
    bool any_sep;
    bool (*valid)(std::string_view);
    const Keywords* words;
    Standing standing;
    bool formatted_stands;
    bool embeds_birth;
    const char* packs;     ///< comma separated
    std::string (*make)(Rng&);   ///< a valid value, where random characters rarely pass; null: random until `valid`
};

const IdSpec kSpecs[] = {
    // Brazil (the alphanumeric CNPJ first: stand-ins are made from the last row of a type)
    {Type::kBrCnpj, "XXXXXXXXXXXX99", {2, 3, 3, 4, 2}, "../-", false, CnpjAlnumValid, &kWordsCnpj, Standing::kNeedsWord, true, false, "br,latam", nullptr},
    {Type::kBrCpf, "99999999999", {3, 3, 3, 2}, "..-", false, CpfValid, &kWordsCpf, Standing::kNeedsWord, true, false, "br,latam", nullptr},
    {Type::kBrCnpj, "99999999999999", {2, 3, 3, 4, 2}, "../-", false, CnpjValid, &kWordsCnpj, Standing::kMedium, true, false, "br,latam", nullptr},
    // China, Hong Kong, Taiwan
    {Type::kCnResidentId, "99999999999999999X", {6, 8, 3, 1}, " ", true, RicValid, &kWordsRic, Standing::kStrong, true, true, "cn,asia", MakeRic},
    {Type::kHkId, "AA999999X", {0}, "", false, HkIdValid, &kWordsHk, Standing::kMedium, false, false, "hk,asia", nullptr},
    {Type::kHkId, "A999999X", {0}, "", false, HkIdValid, &kWordsHk, Standing::kMedium, false, false, "hk,asia", nullptr},
    {Type::kTwId, "A999999999", {0}, "", false, TwIdValid, &kWordsTw, Standing::kMedium, false, false, "tw,asia", nullptr},
    // Japan
    {Type::kJpMyNumber, "999999999999", {4, 4, 4}, " -", true, MyNumberValid, &kWordsMyNumber, Standing::kNeedsWord, true, false, "jp,asia", nullptr},
    {Type::kJpCorporateNumber, "9999999999999", {0}, "", false, JpCorporateValid, &kWordsJpCorp, Standing::kNeedsWord, false, false, "jp,asia", nullptr},
    // South Korea, Thailand, Singapore, India
    {Type::kKrRrn, "9999999999999", {6, 7}, "-", false, KrRrnDateValid, &kWordsKr, Standing::kNeedsWord, false, true, "kr,asia", nullptr},
    {Type::kKrRrn, "9999999999999", {6, 7}, "-", false, KrRrnValid, &kWordsKr, Standing::kMedium, true, true, "kr,asia", MakeKrRrn},
    {Type::kThTnin, "9999999999999", {1, 4, 5, 2, 1}, "- ", true, ThTninValid, &kWordsTh, Standing::kNeedsWord, true, false, "th,asia", nullptr},
    {Type::kSgNric, "A9999999A", {0}, "", false, SgNricValid, &kWordsSg, Standing::kMedium, false, false, "sg,asia,english", MakeSgNric},
    {Type::kInAadhaar, "999999999999", {4, 4, 4}, " -", true, AadhaarValid, &kWordsAadhaar, Standing::kNeedsWord, true, false, "in,asia,english", nullptr},
    {Type::kInPan, "AAAAA9999A", {0}, "", false, PanValid, &kWordsPan, Standing::kMedium, false, false, "in,asia,english", nullptr},
    // United States, Canada, United Kingdom, Ireland
    {Type::kUsItin, "999999999", {3, 2, 4}, "- ", true, ItinValid, &kWordsItin, Standing::kNeedsWord, true, false, "us,english", nullptr},
    {Type::kCaSin, "999999999", {3, 3, 3}, "- ", true, SinValid, &kWordsSin, Standing::kNeedsWord, true, false, "ca,english", nullptr},
    {Type::kUkUtr, "9999999999", {5, 5}, " ", true, UtrValid, &kWordsUk, Standing::kNeedsWord, true, false, "uk,gdpr,english", nullptr},
    {Type::kIePps, "9999999A A?", {0}, "", false, PpsValid, &kWordsIe, Standing::kMedium, false, false, "ie,eu,gdpr,english", nullptr},
    // Australia, New Zealand, South Africa
    {Type::kAuTfn, "999999999", {3, 3, 3}, " ", true, TfnValid, &kWordsTfn, Standing::kNeedsWord, true, false, "au,english", nullptr},
    {Type::kAuAbn, "99999999999", {2, 3, 3, 3}, " ", true, AbnValid, &kWordsAbn, Standing::kNeedsWord, true, false, "au,english", nullptr},
    {Type::kAuMedicare, "9999999999 9?", {4, 5, 1}, " ", true, MedicareValid, &kWordsMedicare, Standing::kNeedsWord, true, false, "au,english", MakeMedicare},
    {Type::kNzIrd, "99999999 9?", {0}, "", false, IrdValid, &kWordsIrd, Standing::kNeedsWord, false, false, "nz,english", nullptr},
    {Type::kZaId, "9999999999999", {0}, "", false, ZaIdValid, &kWordsZa, Standing::kMedium, false, true, "za,english", MakeZaId},
    // the EU
    {Type::kEsNif, "99999999a", {0}, "", false, NifValid, &kWordsEs, Standing::kMedium, false, false, "es,eu,gdpr", nullptr},
    {Type::kEsNie, "a9999999a", {0}, "", false, NieValid, &kWordsEs, Standing::kMedium, false, false, "es,eu,gdpr", nullptr},
    {Type::kFrNir, "999999999999999", {1, 2, 2, 2, 3, 3, 2}, " ", true, NirValid, &kWordsFr, Standing::kMedium, true, true, "fr,eu,gdpr", MakeNir},
    {Type::kDeTaxId, "99999999999", {2, 3, 3, 3}, " ", true, DeTaxIdValid, &kWordsDeTax, Standing::kNeedsWord, true, false, "de,eu,gdpr", nullptr},
    {Type::kItFiscalCode, "AAAAAA99A99A999A", {0}, "", false, ItFiscalCodeValid, &kWordsIt, Standing::kStrong, false, true, "it,eu,gdpr", MakeItFiscalCode},
    {Type::kNlBsn, "999999999", {0}, "", false, BsnValid, &kWordsNl, Standing::kNeedsWord, false, false, "nl,eu,gdpr", nullptr},
    {Type::kPlPesel, "99999999999", {0}, "", false, PeselValid, &kWordsPl, Standing::kMedium, false, true, "pl,eu,gdpr", MakePesel},
    {Type::kBeNationalNumber, "99999999999", {2, 2, 2, 3, 2}, "..-.", false, BeNationalValid, &kWordsBe, Standing::kNeedsWord, true, true, "be,eu,gdpr", MakeBeNational},
    {Type::kPtNif, "999999999", {0}, "", false, PtNifValid, &kWordsPt, Standing::kNeedsWord, false, false, "pt,eu,gdpr", nullptr},
    // Latin America, Israel, Turkey, Switzerland, Indonesia, Malaysia
    {Type::kMxCurp, "AAAA999999AAAAAAX9", {0}, "", false, MxCurpValid, &kWordsMx, Standing::kStrong, false, true, "mx,latam", MakeCurp},
    {Type::kClRut, "9999999X", {1, 3, 3, 1}, "..-", false, RutValid, &kWordsCl, Standing::kNeedsWord, true, false, "cl,latam", nullptr},
    {Type::kClRut, "9999999X", {7, 1}, "-", false, RutValid, &kWordsCl, Standing::kNeedsWord, true, false, "cl,latam", nullptr},
    {Type::kClRut, "99999999X", {8, 1}, "-", false, RutValid, &kWordsCl, Standing::kNeedsWord, true, false, "cl,latam", nullptr},
    {Type::kClRut, "99999999X", {2, 3, 3, 1}, "..-", false, RutValid, &kWordsCl, Standing::kNeedsWord, true, false, "cl,latam", MakeRut},
    {Type::kArCuit, "99999999999", {2, 8, 1}, "--", false, CuitValid, &kWordsAr, Standing::kNeedsWord, true, false, "ar,latam", MakeCuit},
    {Type::kIlId, "999999999", {0}, "", false, IlIdValid, &kWordsIl, Standing::kNeedsWord, false, false, "il", nullptr},
    {Type::kMyNric, "999999999999", {6, 2, 4}, "--", false, MyNricValid, &kWordsMy, Standing::kNeedsWord, true, true, "my,asia", MakeMyNric},
    {Type::kTrTckn, "99999999999", {0}, "", false, TrTcknValid, &kWordsTr, Standing::kNeedsWord, false, false, "tr", nullptr},
    {Type::kChAhv, "9999999999999", {3, 4, 4, 2}, "...", false, ChAhvValid, &kWordsCh, Standing::kNeedsWord, true, false, "ch", MakeAhv},
    {Type::kIdNik, "9999999999999999", {0}, "", false, IdNikValid, &kWordsId, Standing::kNeedsWord, false, true, "id,asia", MakeNik},
    // more of the EU
    {Type::kBgEgn, "9999999999", {0}, "", false, BgEgnValid, &kWordsBg, Standing::kNeedsWord, false, true, "bg,eu,gdpr", MakeEgn},
    {Type::kCzRc, "999999999 9?", {6, 4}, "/", false, CzRcValid, &kWordsCz, Standing::kNeedsWord, true, true, "cz,sk,eu,gdpr", MakeCzRc},
    {Type::kEeIk, "99999999999", {0}, "", false, EeIkValid, &kWordsEe, Standing::kNeedsWord, false, true, "ee,eu,gdpr", MakePersonalCode},
    {Type::kLtAsmens, "99999999999", {0}, "", false, LtAsmensValid, &kWordsLt, Standing::kNeedsWord, false, true, "lt,eu,gdpr", MakePersonalCode},
    {Type::kGrAmka, "99999999999", {0}, "", false, GrAmkaValid, &kWordsGr, Standing::kNeedsWord, false, true, "gr,eu,gdpr", MakeAmka},
    {Type::kHrOib, "99999999999", {0}, "", false, HrOibValid, &kWordsHr, Standing::kNeedsWord, false, false, "hr,eu,gdpr", nullptr},
    {Type::kRoCnp, "9999999999999", {0}, "", false, RoCnpValid, &kWordsRo, Standing::kMedium, false, true, "ro,eu,gdpr", MakeCnp},
    {Type::kSiEmso, "9999999999999", {0}, "", false, SiEmsoValid, &kWordsSi, Standing::kNeedsWord, false, true, "si,eu,gdpr", MakeEmso},
    // gaps against Presidio's recognisers: company, VAT and health numbers
    {Type::kAuAcn, "999999999", {3, 3, 3}, " ", true, AcnValid, &kWordsAcn, Standing::kNeedsWord, true, false, "au,english", nullptr},
    {Type::kItVat, "AA99999999999", {0}, "", false, ItVatPrefixedValid, &kWordsItVat, Standing::kMedium, false, false, "it,eu,gdpr", nullptr},
    {Type::kItVat, "99999999999", {0}, "", false, ItVatDigitsValid, &kWordsItVat, Standing::kNeedsWord, false, false, "it,eu,gdpr", nullptr},
    {Type::kDeVatId, "AA999999999", {0}, "", false, DeVatPrefixedValid, &kWordsDeVat, Standing::kMedium, false, false, "de,eu,gdpr", nullptr},
    {Type::kDeVatId, "999999999", {0}, "", false, DeVatDigitsValid, &kWordsDeVat, Standing::kNeedsWord, false, false, "de,eu,gdpr", nullptr},
    {Type::kSeOrgNr, "9999999999", {6, 4}, "-", false, SeOrgNrValid, &kWordsSeOrg, Standing::kNeedsWord, true, false, "se,nordic,eu,gdpr", nullptr},
    {Type::kSgUen, "A99AA9999A", {0}, "", false, SgUenValid, &kWordsUen, Standing::kMedium, false, false, "sg,asia,english", nullptr},
    {Type::kSgUen, "999999999A", {0}, "", false, SgUenValid, &kWordsUen, Standing::kNeedsWord, false, false, "sg,asia,english", nullptr},
    {Type::kSgUen, "99999999A", {0}, "", false, SgUenValid, &kWordsUen, Standing::kNeedsWord, false, false, "sg,asia,english", nullptr},
    {Type::kInGstin, "99AAAAA9999AXXX", {0}, "", false, InGstinValid, &kWordsGst, Standing::kStrong, false, false, "in,asia,english", MakeGstin},
    {Type::kKrBrn, "9999999999", {3, 2, 5}, "--", false, KrBrnValid, &kWordsKrBrn, Standing::kNeedsWord, true, false, "kr,asia", nullptr},
    {Type::kUsNpi, "9999999999", {0}, "", false, UsNpiValid, &kWordsNpi, Standing::kNeedsWord, false, false, "us", nullptr},
    {Type::kDeRvnr, "99999999A999", {2, 6, 1, 3}, " ", true, DeRvnrValid, &kWordsRvnr, Standing::kStrong, true, true, "de,eu,gdpr", MakeRvnr},
    {Type::kDeKvnr, "A999999999", {0}, "", false, DeKvnrValid, &kWordsKvnr, Standing::kMedium, false, false, "de,eu,gdpr", MakeKvnr},
    {Type::kUsDea, "AA9999999", {0}, "", false, UsDeaValid, &kWordsDea, Standing::kMedium, false, false, "us", nullptr},
    {Type::kUsMbi, "9AX9AX9AA99", {4, 3, 4}, "--", false, UsMbiValid, &kWordsMbi, Standing::kNeedsWord, true, false, "us", MakeMbi},
    // the EU and the EEA, completed: social insurance, tax and company numbers Presidio has no recogniser for
    {Type::kAtSvnr, "9999999999", {4, 6}, " ", true, AtSvnrValid, &kWordsAt, Standing::kNeedsWord, true, true, "at,eu,gdpr", nullptr},
    {Type::kIsKennitala, "9999999999", {6, 4}, "-", false, IsKennitalaValid, &kWordsIs, Standing::kNeedsWord, true, true, "is,gdpr", nullptr},
    {Type::kGrAfm, "999999999", {0}, "", false, GrAfmValid, &kWordsGrAfm, Standing::kNeedsWord, false, false, "gr,eu,gdpr", nullptr},
    {Type::kPlNip, "9999999999", {3, 3, 2, 2}, "-", true, PlNipValid, &kWordsPlNip, Standing::kNeedsWord, true, false, "pl,eu,gdpr", nullptr},
    {Type::kSiDavcna, "99999999", {0}, "", false, SiDavcnaValid, &kWordsSiDav, Standing::kNeedsWord, false, false, "si,eu,gdpr", nullptr},
    {Type::kDkCvr, "99999999", {2, 2, 2, 2}, " ", true, DkCvrValid, &kWordsDkCvr, Standing::kNeedsWord, false, false, "dk,nordic,eu,gdpr", nullptr},
    {Type::kNoOrgNr, "999999999", {3, 3, 3}, " ", true, NoOrgNrValid, &kWordsNoOrg, Standing::kNeedsWord, false, false, "no,nordic,gdpr", nullptr},
    {Type::kFiYtunnus, "99999999", {7, 1}, "-", false, FiYtunnusValid, &kWordsFiY, Standing::kNeedsWord, true, false, "fi,nordic,eu,gdpr", nullptr},
    {Type::kFrSiren, "999999999", {3, 3, 3}, " .", true, FrSirenValid, &kWordsFrSiren, Standing::kNeedsWord, false, false, "fr,eu,gdpr", nullptr},
    {Type::kFrSiret, "99999999999999", {3, 3, 3, 5}, " .", true, FrSiretValid, &kWordsFrSiret, Standing::kNeedsWord, true, false, "fr,eu,gdpr", nullptr},
    {Type::kPtCc, "999999999XX9", {8, 1, 3}, " ", true, PtCcValid, &kWordsPtCc, Standing::kNeedsWord, true, false, "pt,eu,gdpr", nullptr},
    {Type::kLvPersonasKods, "99999999999", {6, 5}, "-", false, LvPersonasKodsValid, &kWordsLv, Standing::kNeedsWord, true, true, "lv,eu,gdpr", nullptr},
    {Type::kLuMatricule, "9999999999999", {4, 2, 2, 3, 2}, " ", true, LuMatriculeValid, &kWordsLu, Standing::kNeedsWord, true, true, "lu,eu,gdpr", MakeLuMatricule},
    {Type::kMtIdCard, "9999999A", {0}, "", false, MtIdCardValid, &kWordsMt, Standing::kNeedsWord, false, false, "mt,eu,gdpr", nullptr},
    {Type::kHuTaj, "999999999", {3, 3, 3}, " -", true, HuTajValid, &kWordsHuTaj, Standing::kNeedsWord, true, false, "hu,eu,gdpr", nullptr},
    {Type::kHuTaxId, "9999999999", {0}, "", false, HuTaxIdValid, &kWordsHuTaxId, Standing::kNeedsWord, false, true, "hu,eu,gdpr", MakeHuTaxId},
};
constexpr std::size_t kSpecCount = sizeof(kSpecs) / sizeof(kSpecs[0]);

// --- reading a spec's shape ---------------------------------------------------------------------------------------------

struct Shape {
    std::vector<char> cls;
    std::vector<bool> optional;
    std::vector<std::size_t> boundaries;   // value positions before which a separator may stand
    std::size_t min_len = 0, max_len = 0;
};

Shape ShapeOf(const IdSpec& sp) {
    Shape sh;
    for (const char* p = sp.core; *p; ++p) {
        if (*p == ' ') continue;   // a space in `core` only keeps the table readable
        if (*p == '?') { sh.optional.back() = true; continue; }
        sh.cls.push_back(*p);
        sh.optional.push_back(false);
    }
    sh.max_len = sh.cls.size();
    sh.min_len = sh.max_len;
    for (std::size_t k = sh.cls.size(); k > 0 && sh.optional[k - 1]; --k) --sh.min_len;
    std::size_t at = 0;
    for (std::size_t g = 0; g < sp.groups.size() && sp.groups[g]; ++g) {
        at += sp.groups[g];
        if (at < sh.min_len) sh.boundaries.push_back(at);
    }
    return sh;
}

bool ClassOk(char cls, char c) {
    switch (cls) {
        case '9': return IsDigit(c);
        case 'A': return IsUpper(c);
        case 'a': return IsAlpha(c);
        case 'X': return IsAlnum(c);
        default: return c == cls;
    }
}

struct Entry {
    const IdSpec* spec;
    Shape shape;
};

constexpr std::size_t kMaxLen = 40;

struct Index {
    std::vector<Entry> entries;
    std::array<std::vector<const Entry*>, 2 * kMaxLen> by_start;   // [letter start][token length]
    Index() {
        entries.reserve(kSpecCount);
        for (const IdSpec& sp : kSpecs) entries.push_back({&sp, ShapeOf(sp)});
        for (const Entry& e : entries) {
            std::vector<std::size_t> lens;
            for (std::size_t L = e.shape.min_len; L <= e.shape.max_len; ++L) lens.push_back(L);   // written without separators
            if (!e.shape.boundaries.empty()) lens.push_back(e.shape.boundaries.front());            // the first group of a written one
            if (e.spec->type == Type::kHkId) lens.push_back(e.shape.max_len - 1);                    // "A123456(3)": the parenthesis ends the token
            std::sort(lens.begin(), lens.end());
            lens.erase(std::unique(lens.begin(), lens.end()), lens.end());
            const char first = e.spec->core[0];
            for (std::size_t L : lens) {
                if (L >= kMaxLen) continue;
                if (first == '9' || first == 'X') by_start[L].push_back(&e);
                if (first == 'A' || first == 'a' || first == 'X') by_start[kMaxLen + L].push_back(&e);
            }
        }
    }
};

const Index& TheIndex() {
    static const Index idx;
    return idx;
}

// One try: the characters from `i`, read as the shape. Returns the end and the value (upper-cased, no separators), or 0.
std::size_t Read(const Scanner& s, std::size_t i, const Entry& e, std::string* value, bool* formatted) {
    const IdSpec& sp = *e.spec;
    const Shape& sh = e.shape;
    value->clear();
    std::size_t pos = i;
    int state = 0;      // 0 not known, 1 written without separators, 2 written with them
    char used = 0;      // the separator in use when one is used throughout
    std::size_t next_boundary = 0;
    for (std::size_t k = 0; k < sh.cls.size(); ++k) {
        if (next_boundary < sh.boundaries.size() && k == sh.boundaries[next_boundary]) {
            const char c = s.At(pos);
            bool is_sep;
            if (sp.any_sep) is_sep = std::strchr(sp.seps, c) != nullptr && c != '\0' && (used == 0 || c == used);
            else is_sep = c == sp.seps[next_boundary];
            if (is_sep) {
                if (state == 1) return 0;
                state = 2;
                used = c;
                ++pos;
            } else {
                if (state == 2) return 0;
                state = 1;
            }
            ++next_boundary;
        }
        char c = s.At(pos);
        const bool last = k + 1 == sh.cls.size() || (k + 2 == sh.cls.size() && sh.optional[k + 1]);
        bool wrapped = false;
        if (sp.type == Type::kHkId && k + 1 == sh.cls.size() && c == '(') {   // "A123456(7)": the check character in parentheses
            wrapped = true;
            c = s.At(++pos);
        }
        (void)last;
        if (!ClassOk(sh.cls[k], c)) {
            if (sh.optional[k]) break;
            return 0;
        }
        value->push_back(ToUpper(c));
        ++pos;
        if (wrapped) {
            if (s.At(pos) != ')') return 0;
            ++pos;
        }
    }
    *formatted = state == 2;
    // A number written in groups that goes on into more groups, or begins part-way through a run of them, is part of something
    // longer (a card number in fours, a long reference): "4111 1111 1111 1112" is not the twelve digits "4111 1111 1111".
    if (state == 2) {
        if (s.At(pos) == used && IsDigit(s.At(pos + 1))) return 0;
        if (i >= 2 && s.t[i - 1] == used && IsDigit(s.t[i - 2])) return 0;
    }
    return pos;
}

}  // namespace

bool EuVatValid(std::string_view country, std::string_view body) {
    struct Rule { const char* country; bool (*valid)(std::string_view); };
    static const Rule kRules[] = {{"AT", VatAt}, {"BE", VatBe}, {"BG", VatBg}, {"CY", VatCy}, {"CZ", VatCz}, {"DK", DkCvrValid}, {"EE", VatEe},
                                  {"EL", VatEl}, {"FI", VatFi}, {"FR", VatFr}, {"HR", VatHr}, {"HU", VatHu}, {"IE", VatIe}, {"LT", VatLt},
                                  {"LU", VatLu}, {"LV", VatLv}, {"MT", VatMt}, {"NL", VatNl}, {"PL", VatPl}, {"PT", VatPt}, {"RO", VatRo},
                                  {"SE", VatSe}, {"SI", VatSi}, {"SK", VatSk}};
    for (const Rule& r : kRules) if (country == r.country) return r.valid(body);
    return false;
}

std::size_t MatchIds(Scanner& s, std::size_t i, std::size_t token_len) {
    if (token_len >= kMaxLen) return 0;
    const Index& idx = TheIndex();
    const std::size_t slot = (IsDigit(s.t[i]) ? 0 : kMaxLen) + token_len;
    std::size_t adv = 0;
    std::string value;
    for (const Entry* e : idx.by_start[slot]) {
        const IdSpec& sp = *e->spec;
        if (!s.On(sp.type)) continue;
        bool formatted = false;
        const std::size_t end = Read(s, i, *e, &value, &formatted);
        if (!end || value.size() < e->shape.min_len || !s.Isolated(i, end - i)) continue;
        if (!sp.valid(value)) continue;
        const bool word = (s.hint && *s.hint == sp.type) || (sp.words && KeywordsBefore(s.t, i, *sp.words));
        Confidence c;
        switch (sp.standing) {
            case Standing::kStrong: c = Confidence::kStrong; break;
            case Standing::kMedium: c = word ? Confidence::kStrong : formatted && sp.formatted_stands ? Confidence::kStrong : Confidence::kMedium; break;
            default:
                if (word) c = Confidence::kStrong;
                else if (formatted && sp.formatted_stands) c = Confidence::kMedium;
                else continue;
        }
        s.Add(i, end - i, sp.type, c);
        adv = std::max(adv, end);
    }
    return adv;
}

bool IEqualsLower(std::string_view a, const char* b) {
    if (a.size() != std::strlen(b)) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (ToLower(a[i]) != b[i]) return false;
    return true;
}

std::size_t MatchMxRfc(Scanner& s, std::size_t i) {
    const auto high = [](char c) { return static_cast<unsigned char>(c) >= 0x80; };
    if (i > 0 && (IsAlnum(s.t[i - 1]) || s.t[i - 1] == '&' || high(s.t[i - 1]))) return 0;
    std::string v;
    std::size_t p = i;
    while (v.size() < 4) {   // the name part: letters, & and an N-tilde (UTF-8, either case)
        const char c = s.At(p);
        if (IsAlpha(c)) { v.push_back(ToUpper(c)); ++p; }
        else if (c == '&') { v.push_back('&'); ++p; }
        else if (c == '\xC3' && (s.At(p + 1) == '\x91' || s.At(p + 1) == '\xB1')) { v.push_back('#'); p += 2; }
        else break;
    }
    if (v.size() < 3 || !IsDigit(s.At(p))) return 0;
    if (v.size() == 4 && !s.Digits(p, 6)) return 0;
    for (std::size_t k = 0; k < 6 + 3; ++k) {
        const char c = s.At(p + k);
        if (!IsAlnum(c)) return 0;
        v.push_back(ToUpper(c));
    }
    const std::size_t end = p + 9;
    if (IsAlnum(s.At(end)) || s.At(end) == '&' || high(s.At(end))) return 0;
    if (!MxRfcValid(v)) return 0;
    s.Add(i, end - i, Type::kMxRfc, Confidence::kStrong);
    return end;
}

const std::bitset<kTypeCount>& TableTypes() {
    static const std::bitset<kTypeCount> mask = [] {
        std::bitset<kTypeCount> m;
        for (const IdSpec& sp : kSpecs) m.set(static_cast<std::size_t>(sp.type));
        return m;
    }();
    return mask;
}

bool IsTableId(Type type, bool* embeds_birth) {
    if (type == Type::kMxRfc) {
        if (embeds_birth) *embeds_birth = true;
        return true;
    }
    for (const IdSpec& sp : kSpecs) {
        if (sp.type == type) {
            if (embeds_birth) *embeds_birth = sp.embeds_birth;
            return true;
        }
    }
    return false;
}

std::string GenerateId(Type type, std::uint64_t seed, std::string_view original) {
    const IdSpec* spec = nullptr;
    for (const IdSpec& sp : kSpecs) if (sp.type == type) spec = &sp;
    if (type == Type::kMxRfc) {
        Rng rr{seed | 1};
        for (int i = 0; i < 8; ++i) rr.Next();
        std::size_t want = 0;
        for (char c : original) want += IsAlnum(c) || c == '&' || static_cast<unsigned char>(c) == 0xC3;
        return MakeMxRfc(rr, want != 12);
    }
    if (!spec) return {};
    Rng r{seed | 1};
    for (int i = 0; i < 8; ++i) r.Next();
    const Shape sh = ShapeOf(*spec);
    std::size_t want = 0;   // the number of value characters of the original (for variable-length values)
    for (char c : original) want += IsAlnum(c);
    if (want < sh.min_len || want > sh.max_len) want = sh.max_len;
    std::string core;
    if (spec->make) {
        core = spec->make(r);
        if (want < core.size() && want >= sh.min_len) core.resize(want);   // a shorter value of a variable-length identifier
        if (spec->valid && !spec->valid(core)) core = spec->make(r);
    } else {
        for (int attempt = 0; attempt < 40000; ++attempt) {
            core.clear();
            for (std::size_t k = 0; k < want; ++k) {
                const char cls = sh.cls[k];
                core.push_back(cls == '9' ? static_cast<char>('0' + r.Range(0, 9)) : cls == 'X' && r.Range(0, 1) ? static_cast<char>('0' + r.Range(0, 9)) : r.Letter());
            }
            if (spec->valid(core)) break;
        }
    }
    // put the original's separators back, where it had them
    std::string out;
    std::size_t used = 0;
    for (char c : original) {
        if (IsAlnum(c)) { if (used < core.size()) out.push_back(core[used++]); }
        else out.push_back(c);
    }
    while (used < core.size()) out.push_back(core[used++]);
    return out;
}

bool TablePack(std::string_view name, std::bitset<kTypeCount>* out) {
    bool any = false;
    std::bitset<kTypeCount> set;
    if (IEqualsLower(name, "mx") || IEqualsLower(name, "latam")) { set.set(static_cast<std::size_t>(Type::kMxRfc)); any = true; }   // not in the table: its own matcher
    for (const IdSpec& sp : kSpecs) {
        const std::string_view packs = sp.packs;
        std::size_t from = 0;
        while (from <= packs.size()) {
            std::size_t to = packs.find(',', from);
            if (to == std::string_view::npos) to = packs.size();
            const std::string_view p = packs.substr(from, to - from);
            if (p.size() == name.size()) {
                bool eq = true;
                for (std::size_t k = 0; k < p.size() && eq; ++k) eq = ToLower(p[k]) == ToLower(name[k]);
                if (eq) { set.set(static_cast<std::size_t>(sp.type)); any = true; }
            }
            from = to + 1;
        }
    }
    if (any) *out = set;
    return any;
}

std::vector<std::string> TablePackNames() {
    std::vector<std::string> names;
    for (const IdSpec& sp : kSpecs) {
        const std::string_view packs = sp.packs;
        std::size_t from = 0;
        while (from <= packs.size()) {
            std::size_t to = packs.find(',', from);
            if (to == std::string_view::npos) to = packs.size();
            const std::string p(packs.substr(from, to - from));
            if (std::find(names.begin(), names.end(), p) == names.end()) names.push_back(p);
            from = to + 1;
        }
    }
    return names;
}

}  // namespace curblane::pii::detail
