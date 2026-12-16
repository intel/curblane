// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The PII scanner: one pass over the text, no regular expressions.
//
// A structured identifier starts a word (the byte before it is not a letter or digit), so the scanner looks only
// at word starts and at a few anchor bytes ('@', '+', '(' and the brackets of "[at]"). At each it runs the
// matchers that can start there; each fails on its first bytes in the common case. Prose costs a table lookup
// per byte.
//
// Matchers append *candidates*; they may overlap and disagree about the type. `Detector::Find` settles that.
// Adding a detector: docs/pii-detection.md.
#include <algorithm>
#include <cstring>

#include "pii_internal.h"
#include "pii_cjk_words.h"

namespace curblane::pii::detail {
namespace {

// Between the groups of a phone number. Not a line break: "...0958\n18,Sam" must not take the next row's id.
bool IsSep(char c) { return c == ' ' || c == '-' || c == '.' || c == '\t'; }

std::string DigitsOf(std::string_view s) {
    std::string d;
    for (char c : s) if (IsDigit(c)) d.push_back(c);
    return d;
}

std::size_t CountDigits(std::string_view s) {
    std::size_t n = 0;
    for (char c : s) n += IsDigit(c);
    return n;
}

// A candidate that is a little too long (it swallowed a following word or number group): drop trailing
// space- or hyphen-separated groups until `valid` accepts it. Returns the accepted length, or 0.
template <typename Valid>
std::size_t FitCandidate(std::string_view cand, Valid valid) {
    for (;;) {
        if (valid(cand)) return cand.size();
        const std::size_t sp = cand.find_last_of(" -");
        if (sp == std::string_view::npos) return 0;
        cand = cand.substr(0, sp);
    }
}

// --- context: the words just before a value --------------------------------------------------------------------

bool WordByte(char c) { return IsAlnum(c) || static_cast<unsigned char>(c) >= 0x80; }

// True when a keyword is among the words just before `pos`, with at most two filler words after it:
// "tel", "Phone number:", "date of birth is". Whole words only, so "hotel" is not "tel".
template <class Words, class Fillers>
bool ContextBeforeT(std::string_view t, std::size_t pos, const Words& kwords, const Fillers& kfillers) {
    const std::size_t from = pos > 56 ? pos - 56 : 0;
    std::string words[10];
    int n = 0;
    std::string cur;
    const auto flush = [&] {
        if (cur.empty()) return;
        if (n == 10) { for (int i = 1; i < 10; ++i) words[i - 1] = std::move(words[i]); --n; }
        words[n++] = std::move(cur);
        cur.clear();
    };
    for (std::size_t i = from; i < pos; ++i) {
        if (WordByte(t[i])) cur.push_back(ToLower(t[i]));
        else flush();
    }
    flush();
    for (int fillers = 0; fillers <= 2 && fillers < n; ++fillers) {
        const int last = n - 1 - fillers;
        for (const char* kw : kwords) {
            // the keyword's words, compared with the words ending at `last`
            int m = 1;
            for (const char* p = kw; *p; ++p) m += *p == ' ';
            if (m > last + 1) continue;
            const char* p = kw;
            bool ok = true;
            for (int j = last - m + 1; j <= last && ok; ++j) {
                const char* e = std::strchr(p, ' ');
                const std::size_t len = e ? static_cast<std::size_t>(e - p) : std::strlen(p);
                ok = words[j].size() == len && words[j].compare(0, len, p, len) == 0;
                p = e ? e + 1 : p + len;
            }
            if (ok) return true;
        }
        // the word at `last` must itself be a filler for the next round
        bool filler = false;
        for (const char* f : kfillers) filler = filler || words[last] == f;
        if (!filler) return false;
    }
    return false;
}
// A keyword list split into words once (a list has dozens of entries and is asked about for every number that could be a phone number
// or a date), per thread because the cache is not locked. The views point into the lists' literals, which live for the whole program.
struct KeywordTable {
    std::vector<std::vector<std::string_view>> entries;   // each keyword as its words
    std::vector<std::string_view> fillers;
    std::vector<std::string_view> lasts;   // the last word of each keyword, sorted: a word that is not here ends no keyword
};

const KeywordTable& TableFor(const Keywords& k) {
    thread_local std::vector<std::pair<const void*, KeywordTable>> cache;
    const void* key = k.words.begin();
    for (const auto& e : cache) if (e.first == key) return e.second;
    KeywordTable t;
    for (const char* kw : k.words) {
        std::vector<std::string_view> parts;
        const char* p = kw;
        while (true) {
            const char* e = std::strchr(p, ' ');
            parts.emplace_back(p, e ? static_cast<std::size_t>(e - p) : std::strlen(p));
            if (!e) break;
            p = e + 1;
        }
        t.entries.push_back(std::move(parts));
    }
    for (const char* f : k.fillers) t.fillers.emplace_back(f);
    for (const auto& parts : t.entries) t.lasts.push_back(parts.back());
    std::sort(t.lasts.begin(), t.lasts.end());
    t.lasts.erase(std::unique(t.lasts.begin(), t.lasts.end()), t.lasts.end());
    cache.emplace_back(key, std::move(t));
    return cache.back().second;
}

bool ContextBefore(std::string_view t, std::size_t pos, const Keywords& k) {
    const KeywordTable& table = TableFor(k);
    const std::size_t from = pos > 56 ? pos - 56 : 0;
    char buf[56];   // the window, lower-cased (ASCII only)
    const std::size_t nb = pos - from;
    for (std::size_t i = 0; i < nb; ++i) buf[i] = ToLower(t[from + i]);
    std::string_view words[10];   // the last ten words of it
    int n = 0;
    for (std::size_t i = 0; i < nb;) {
        if (!WordByte(buf[i])) { ++i; continue; }
        std::size_t j = i;
        while (j < nb && WordByte(buf[j])) ++j;
        if (n == 10) { for (int q = 1; q < 10; ++q) words[q - 1] = words[q]; --n; }
        words[n++] = std::string_view(buf + i, j - i);
        i = j;
    }
    for (int fillers = 0; fillers <= 2 && fillers < n; ++fillers) {
        const int last = n - 1 - fillers;
        const std::string_view lw = words[last];
        const bool ends_a_keyword = std::binary_search(table.lasts.begin(), table.lasts.end(), lw);
        for (const auto& parts : table.entries) {
            if (!ends_a_keyword) break;
            if (parts.back() != lw) continue;   // the keyword's last word is the word at `last`
            const int m = static_cast<int>(parts.size());
            if (m > last + 1) continue;
            bool ok = true;
            for (int j = 0; j + 1 < m && ok; ++j) ok = words[last - m + 1 + j] == parts[static_cast<std::size_t>(j)];
            if (ok) return true;
        }
        // the word at `last` must itself be a filler for the next round
        bool filler = false;
        for (const std::string_view f : table.fillers) filler = filler || lw == f;
        if (!filler) return false;
    }
    return false;
}

// Words that say a number is a phone number, in the languages curblane has country packs for (English, Danish and the other Nordic
// languages, German, French, Spanish, Italian, Dutch, Polish, Portuguese, Turkish, Finnish). A word with a diacritic is written as UTF-8
// escapes; the comparison lower-cases ASCII letters only, so these are the usual forms ("Téléphone", "teléfono").
const Keywords kPhoneWords = {
    {"phone", "telephone", "tel", "tlf", "telefon", "mobile", "mobil", "cell", "cellphone", "fax", "whatsapp",
     "sms", "call", "phonenumber", "telefonnummer", "mobilnummer", "telefonnr", "tlfnr",
     // German, Swiss
     "handy", "rufnummer", "festnetz", "natel", "mobiltelefon", "telefonnr", "tel nr",
     // French
     "t\xC3\xA9l\xC3\xA9phone", "t\xC3\xA9l", "portable", "num\xC3\xA9ro de t\xC3\xA9l\xC3\xA9phone",
     // Spanish, Portuguese, Italian
     "tel\xC3\xA9""fono", "telefono", "tfno", "tlfno", "m\xC3\xB3vil", "movil", "celular", "cellulare", "telefone", "telem\xC3\xB3vel",
     "telemovel", "fone",
     // Dutch, Polish, Turkish, Finnish
     "telefoonnummer", "telefoon", "gsm", "mobiel", "kom\xC3\xB3rka", "komorka", "komorkowy", "kom\xC3\xB3rkowy", "cep", "puhelin", "puhelinnumero",
     "matkapuhelin"},
    {"number", "no", "nr", "nummer", "on", "at", "is", "er", "numero", "num\xC3\xA9ro", "n\xC3\xBAmero", "numer", "ist", "es", "est",
     "de", "du", "del", "di", "van", "jest", "num"}};
const Keywords kCprWords = {{"cpr", "cprnr", "cprnummer", "personnummer"},
                            {"number", "no", "nr", "nummer", "is", "er"}};
const Keywords kNhsWords = {{"nhs"}, {"number", "no", "nr", "is"}};
const Keywords kAbaWords = {{"routing", "aba", "rtn"}, {"number", "no", "nr", "is", "transit"}};
const Keywords kBirthWords = {
    {"dob", "d o b", "born", "birthday", "birthdate", "birth date", "date of birth", "birth", "f\xC3\xB8""dt",
     "f\xC3\xB8""dselsdato", "foedselsdato", "fodselsdato", "geboren", "geburtsdatum", "f\xC3\xB6""delsedatum",
     // German, Swedish
     "geb", "geburtstag", "f\xC3\xB6""dd",
     // French
     "n\xC3\xA9", "n\xC3\xA9""e", "date de naissance", "naissance", "date naissance",
     // Spanish, Portuguese, Italian
     "nacido", "nacida", "nacimiento", "fecha de nacimiento", "fecha nacimiento", "nascido", "nascida", "nascimento",
     "data de nascimento", "data nascimento", "nato", "nata", "nascita", "data di nascita", "data nascita",
     // Dutch
     "geboortedatum", "geboortedag",
     // Polish
     "urodzony", "urodzona", "urodzenia", "data urodzenia", "ur"},
    {"on", "is", "er", "den", "am", "date", "d", "le", "la", "el", "il", "em", "op", "dnia", "w", "en", "del", "de", "ist", "jest"}};

// Satisfied by the words before the value, or by a field name that said what the value is.
bool Gated(const Scanner& s, std::size_t pos, Type k, const Keywords& kw) {
    return (s.hint && *s.hint == k) || ContextBefore(s.t, pos, kw);
}

// --- e-mail ----------------------------------------------------------------------------------------------------

// Length of a UTF-8 punctuation or space sequence at `p` that cannot be part of an address (curly quotes,
// dashes, the non-breaking space, CJK and fullwidth punctuation); 0 when the bytes at `p` are not one.
std::size_t NonAddressUtf8(std::string_view t, std::size_t p) {
    const auto u = [&](std::size_t k) { return k < t.size() ? static_cast<unsigned char>(t[k]) : 0u; };
    if (u(p) == 0xC2 && u(p + 1) >= 0xA0 && u(p + 1) <= 0xBF) return 2;     // U+00A0..U+00BF
    if (u(p) == 0xE2 && (u(p + 1) == 0x80 || u(p + 1) == 0x81)) return 3;   // U+2000..U+207F
    if (u(p) == 0xE3 && u(p + 1) == 0x80) return 3;                          // U+3000..U+303F
    if (u(p) == 0xEF && (u(p + 1) == 0xBC || u(p + 1) == 0xBD)) return 3;   // fullwidth forms
    return 0;
}

bool High(char c) { return static_cast<unsigned char>(c) >= 0x80; }

// The address around the '@' at `at`: extend left over local-part characters and right over the domain, then
// require a dot and a top-level domain of two or more letters (or an "xn--" one). `floor` is where the previous
// match ended. Returns the end, and sets `begin`; 0 when there is no address.
std::size_t EmailAround(const Scanner& s, std::size_t at, std::size_t floor, std::size_t* begin) {
    const std::string_view t = s.t;
    const auto local = [&](char c) {
        return IsAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-' || High(c);
    };
    const auto domain = [&](char c) { return IsAlnum(c) || c == '.' || c == '-' || High(c); };
    std::size_t b = at;
    while (b > floor && at - b < 64 && local(t[b - 1])) --b;
    // The address starts after the last quote, dash or space sequence in the run: "mail—alex@x.com" is the
    // address alex@x.com. (Lead bytes only match at a character start, so stepping by byte is safe.)
    for (std::size_t q = b, start = b; q < at;) {
        if (const std::size_t skip = NonAddressUtf8(t, q)) { q += skip; start = q; }
        else ++q;
        b = start;
    }
    if (b >= at) return 0;
    std::size_t e = at + 1;
    while (e < t.size() && e - at < 255 && domain(t[e])) ++e;
    // the last '.' in the domain whose following run of letters is >= 2
    for (std::size_t d = e; d-- > at + 2;) {
        if (t[d] != '.') continue;
        std::size_t k = d + 1;
        // an IDN top-level domain in its ASCII form ("xn--p1ai") has digits and hyphens
        const bool puny = t.compare(k, 4, "xn--") == 0;
        while (k < e && (IsAlpha(t[k]) || (puny && (IsDigit(t[k]) || t[k] == '-')))) ++k;
        if (k - (d + 1) >= 2) { *begin = b; return k; }
    }
    return 0;
}

// Addresses written to get past a filter: "alex.morgan [at] example.com", "alex.morgan(at)example.com",
// "alex dot morgan at example dot com". A bracketed (at) is unambiguous. The plain word " at " is not ("look at
// example.com"), so it counts only in a candidate that also spells a dot as " dot ". `i` is at the marker.
std::size_t ObfuscatedEmailAround(const Scanner& s, std::size_t i, std::size_t floor, std::size_t* begin,
                                  bool* word_form) {
    const std::string_view t = s.t;
    const auto lower_at = [&](std::size_t p, const char* lit) {
        for (std::size_t j = 0; lit[j]; ++j) if (p + j >= t.size() || ToLower(t[p + j]) != lit[j]) return false;
        return true;
    };
    const auto label = [&](char c) { return IsAlnum(c) || c == '-'; };
    const auto local = [&](char c) { return IsAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'; };
    std::size_t mlen = 0;
    bool bracketed = false;
    for (const char* m : {"[at]", "(at)", "{at}", "<at>"}) if (lower_at(i, m)) { mlen = 4; bracketed = true; }
    if (!bracketed) {
        if (!lower_at(i, " at ")) return 0;
        mlen = 4;
    }
    // the local part, to the left: letters, digits and . _ % + -, and spelled-out dots between words
    bool word_dot = false;
    const std::size_t lend = bracketed && i > floor && t[i - 1] == ' ' ? i - 1 : i;  // "x [at] y"
    std::size_t b = lend;
    while (b > floor && lend - b < 64) {
        if (local(t[b - 1])) { --b; continue; }
        if (b >= floor + 6 && lower_at(b - 5, " dot ") && local(t[b - 6])) { b -= 5; word_dot = true; continue; }
        break;
    }
    if (b == lend) return 0;
    // a spelled-out dot at `p`: its length, or 0
    const auto dot_at = [&](std::size_t p) -> std::size_t {
        if (p < t.size() && t[p] == '.') return 1;
        if (lower_at(p, " dot ")) { word_dot = true; return 5; }
        const std::size_t q = p < t.size() && t[p] == ' ' ? p + 1 : p;  // "example {dot} com"
        for (const char* m : {"[dot]", "(dot)", "{dot}", "<dot>"}) {
            if (!lower_at(q, m)) continue;
            word_dot = true;
            return q + 5 + (q + 5 < t.size() && t[q + 5] == ' ' ? 1 : 0) - p;
        }
        return 0;
    };
    std::size_t e = i + mlen;
    if (bracketed && e < t.size() && t[e] == ' ') ++e;
    std::size_t end = 0;
    bool saw_sep = false;
    while (e < t.size() && e - i < 255) {
        std::size_t l = e;
        while (l < t.size() && label(t[l])) ++l;
        if (l == e) break;
        std::size_t alpha = 0;
        while (e + alpha < l && IsAlpha(t[e + alpha])) ++alpha;
        if (saw_sep && alpha == l - e && alpha >= 2) end = l;
        const std::size_t d = dot_at(l);
        if (!d) break;
        saw_sep = true;
        e = l + d;
    }
    if (!end || (!bracketed && !word_dot)) return 0;
    *begin = b;
    *word_form = !bracketed;
    return end;
}

// --- numbers -----------------------------------------------------------------------------------------------------

// US SSN: three digits, two, four, the same separator in both gaps (none, space, hyphen or dot). Not area 000, 666
// or 9xx, not group 00 or serial 0000, not one digit repeated (a form placeholder).
std::size_t MatchSsn(Scanner& s, std::size_t i) {
    if (!s.Digits(i, 3)) return 0;
    const char a = s.t[i];
    if ((a == '0' && s.t[i + 1] == '0' && s.t[i + 2] == '0') || (a == '6' && s.t[i + 1] == '6' && s.t[i + 2] == '6') ||
        a == '9')
        return 0;
    std::size_t p = i + 3;
    const char sep = s.At(p);
    const bool has_sep = sep == '-' || sep == ' ' || sep == '.';
    if (has_sep) ++p;
    if (!s.Digits(p, 2) || (s.t[p] == '0' && s.t[p + 1] == '0')) return 0;
    p += 2;
    if (has_sep) { if (s.At(p) != sep) return 0; ++p; }
    if (!s.Digits(p, 4) || (s.t[p] == '0' && s.t[p + 1] == '0' && s.t[p + 2] == '0' && s.t[p + 3] == '0')) return 0;
    p += 4;
    if (!s.Isolated(i, p - i)) return 0;
    bool varied = false;
    char first = 0;
    for (std::size_t k = i; k < p; ++k) {
        if (!IsDigit(s.t[k])) continue;
        if (!first) first = s.t[k];
        else if (s.t[k] != first) varied = true;
    }
    if (!varied) return 0;
    // nine bare digits straight after a phone word are a phone number (a Spanish or Portuguese mobile, a Dutch number), not an SSN
    if (!has_sep && s.On(Type::kPhoneNumber) && ContextBefore(s.t, i, kPhoneWords)) return 0;
    s.Add(i, p - i, Type::kSsn, has_sep ? Confidence::kMedium : Confidence::kWeak);
    return p;
}

// A payment card: 13-19 digits, each optionally followed by one space or hyphen, passing Luhn and starting and
// ending like a card network issues them.
std::size_t MatchCard(Scanner& s, std::size_t i) {
    char digits[19];
    std::size_t n = 0, p = i, end = i;
    while (p < s.t.size() && n < 19 && IsDigit(s.t[p])) {
        digits[n++] = s.t[p];
        end = ++p;
        if (n < 19 && p + 1 < s.t.size() && (s.t[p] == ' ' || s.t[p] == '-') && IsDigit(s.t[p + 1])) ++p;
    }
    if (n < 13 || !s.Isolated(i, end - i)) return 0;
    const std::string_view d(digits, n);
    if (!LuhnValid(d) || !CardPlausible(d)) return 0;
    s.Add(i, end - i, Type::kCreditCard, Confidence::kStrong);
    return end;
}

// Danish CPR number: DDMMYY-SSSS, or ten digits straight after the word CPR.
std::size_t MatchCpr(Scanner& s, std::size_t i) {
    if (s.Digits(i, 6) && s.At(i + 6) == '-' && s.Digits(i + 7, 4)) {
        if (!s.Isolated(i, 11)) return 0;
        const std::string d = DigitsOf(s.t.substr(i, 11));
        if (!CprValid(d)) return 0;
        s.Add(i, 11, Type::kCpr, Confidence::kStrong);
        return i + 11;
    }
    if (s.Digits(i, 10) && s.Isolated(i, 10) && CprValid(s.t.substr(i, 10)) && Gated(s, i, Type::kCpr, kCprWords)) {
        // the word CPR and a real date together are better evidence than the digit shape the phone rule matches
        s.Add(i, 10, Type::kCpr, Confidence::kStrong);
        return i + 10;
    }
    return 0;
}

// Three digits, three digits, four digits, with the usual separators and an optional parenthesised area code.
std::size_t TenDigitCore(const Scanner& s, std::size_t p) {
    if (s.At(p) == '(') ++p;
    if (!s.Digits(p, 3)) return 0;
    p += 3;
    if (s.At(p) == ')') ++p;
    if (IsSep(s.At(p))) ++p;
    if (!s.Digits(p, 3)) return 0;
    p += 3;
    if (IsSep(s.At(p))) ++p;
    if (!s.Digits(p, 4)) return 0;
    return p + 4;
}

// North American ten-digit number, with an optional "+<country>" or a leading 1.
std::size_t MatchTenDigitPhone(Scanner& s, std::size_t i) {
    std::size_t end = 0;
    const char c = s.At(i);
    if (c == '+') {
        std::size_t run = 0;
        while (run < 3 && IsDigit(s.At(i + 1 + run))) ++run;
        for (std::size_t k = run; k >= 1 && !end; --k) {
            std::size_t p = i + 1 + k;
            if (IsSep(s.At(p))) ++p;
            end = TenDigitCore(s, p);
        }
    } else {
        if (c == '1') {
            std::size_t p = i + 1;
            if (IsSep(s.At(p))) ++p;
            end = TenDigitCore(s, p);
        }
        if (!end) end = TenDigitCore(s, i);
    }
    if (!end || !s.Isolated(i, end - i)) return 0;
    s.Add(i, end - i, Type::kPhoneNumber, Confidence::kMedium);
    return end;
}

bool IntlDigitsOk(std::string_view cand) {
    std::size_t digits = CountDigits(cand);
    if (cand.compare(0, 2, "00") == 0) digits -= 2;
    return digits >= 8 && digits <= 15;
}

// An international number carries its prefix: "+" or "00", a country code, then groups of digits in whatever
// grouping the country uses. 8-15 digits in all (E.164). A national number without a prefix is not matched here.
std::size_t MatchIntlPhone(Scanner& s, std::size_t i) {
    std::size_t p = i + (s.At(i) == '+' ? 1 : 2);
    std::size_t country = 0;
    while (country < 3 && IsDigit(s.At(p))) { ++p; ++country; }
    if (!country) return 0;
    int groups = 0;
    // where each group ended, and how many digits the number has up to there, for the cut below
    std::size_t ends[6] = {0, 0, 0, 0, 0, 0};
    std::size_t digits_to[6] = {0, 0, 0, 0, 0, 0};
    std::size_t digits = country;
    char first_sep = 0;
    while (groups < 6) {
        std::size_t q = p;
        const char sep = IsSep(s.At(q)) ? s.At(q) : '\0';
        if (sep) ++q;
        if (s.At(q) == '(') ++q;
        std::size_t d = 0;
        while (d < 4 && IsDigit(s.At(q + d))) ++d;
        if (!d) break;
        // A number that has run past what a number usually is, and whose next group is joined by a different separator
        // than the rest ("+1 415 555 2671 123-45-6789"), has taken the first group of the next number: the group before
        // the change is that number's, as long as what is left is still a whole number.
        if (!first_sep && sep && groups >= 1) first_sep = sep;
        if (first_sep && sep && sep != first_sep && groups >= 3 && digits > 11 && digits - (digits_to[groups - 1] - digits_to[groups - 2]) >= 8) {
            p = ends[groups - 2];
            groups -= 1;
            break;
        }
        q += d;
        if (s.At(q) == ')') ++q;
        p = q;
        digits += d;
        ends[groups] = q;
        digits_to[groups] = digits;
        ++groups;
    }
    if (groups < 2) return 0;
    const std::size_t len = FitCandidate(s.t.substr(i, p - i), IntlDigitsOk);
    if (!len || !s.Isolated(i, len)) return 0;
    s.Add(i, len, Type::kPhoneNumber, Confidence::kStrong);
    return i + len;
}

bool NationalDigitsOk(std::string_view cand) {
    const std::size_t d = CountDigits(cand);
    return d >= 8 && d <= 12;
}

// A national number with no prefix ("020 7946 0958", "12 34 56 78") is only a phone number when the text says so:
// straight after a word such as "phone", "tel" or "tlf", or under a field named for one.
std::size_t MatchNationalPhone(Scanner& s, std::size_t i) {
    std::size_t p = i;
    if (s.At(p) == '(') ++p;
    std::size_t d = 0;
    while (d < 5 && IsDigit(s.At(p + d))) ++d;
    if (d < 2) return 0;
    p += d;
    if (s.At(p) == ')') ++p;
    int groups = 0;
    while (groups < 4) {
        std::size_t q = p;
        if (IsSep(s.At(q))) ++q;
        std::size_t g = 0;
        while (g < 4 && IsDigit(s.At(q + g))) ++g;
        if (g < 2) break;
        p = q + g;
        ++groups;
    }
    if (!groups) return 0;
    const std::size_t len = FitCandidate(s.t.substr(i, p - i), NationalDigitsOk);
    if (!len || !s.Isolated(i, len) || !Gated(s, i, Type::kPhoneNumber, kPhoneWords)) return 0;
    s.Add(i, len, Type::kPhoneNumber, Confidence::kWeak);
    return i + len;
}

// Swedish personnummer: 6 or 8 digits, an optional "-" or "+", 4 digits; a real date and a Luhn digit.
std::size_t MatchPersonnummer(Scanner& s, std::size_t i) {
    for (std::size_t head : {std::size_t{8}, std::size_t{6}}) {
        if (!s.Digits(i, head)) continue;
        std::size_t p = i + head;
        const bool sep = s.At(p) == '-' || s.At(p) == '+';
        if (sep) ++p;
        if (!s.Digits(p, 4) || !s.Isolated(i, p + 4 - i)) continue;
        if (!PersonnummerValid(DigitsOf(s.t.substr(i, p + 4 - i)))) continue;
        s.Add(i, p + 4 - i, Type::kPersonnummer, Confidence::kStrong);  // a Luhn digit and a real date
        return p + 4;
    }
    return 0;
}

// Finnish henkilotunnus: DDMMYY, a century sign, ZZZ and a check character.
std::size_t MatchHetu(Scanner& s, std::size_t i) {
    if (!s.Digits(i, 6) || !s.Digits(i + 7, 3) || i + 11 > s.t.size() || !s.Isolated(i, 11)) return 0;
    if (!HetuValid(s.t.substr(i, 11))) return 0;
    s.Add(i, 11, Type::kHetu, Confidence::kStrong);
    return i + 11;
}

// Norwegian fodselsnummer: 11 digits, optionally with a space after the date.
std::size_t MatchFnr(Scanner& s, std::size_t i) {
    if (!s.Digits(i, 6)) return 0;
    std::size_t p = i + 6;
    if (s.At(p) == ' ') ++p;
    if (!s.Digits(p, 5) || !s.Isolated(i, p + 5 - i)) return 0;
    if (!FnrValid(DigitsOf(s.t.substr(i, p + 5 - i)))) return 0;
    s.Add(i, p + 5 - i, Type::kFnr, Confidence::kStrong);
    return p + 5;
}

// UK NHS number: ten digits (3-3-4 with spaces or hyphens, or bare), straight after "NHS", mod-11 check digit.
std::size_t MatchNhs(Scanner& s, std::size_t i) {
    std::size_t p = i;
    if (!s.Digits(p, 3)) return 0;
    p += 3;
    const bool sep = s.At(p) == ' ' || s.At(p) == '-';
    if (sep) { ++p; if (!s.Digits(p, 3)) return 0; p += 3; if (s.At(p) != s.t[i + 3]) return 0; ++p; if (!s.Digits(p, 4)) return 0; p += 4; }
    else { if (!s.Digits(p, 7)) return 0; p += 7; }
    if (!s.Isolated(i, p - i) || !NhsValid(DigitsOf(s.t.substr(i, p - i))) || !Gated(s, i, Type::kNhs, kNhsWords)) return 0;
    s.Add(i, p - i, Type::kNhs, Confidence::kStrong);
    return p;
}

// US ABA routing number: nine digits straight after "routing" / "ABA", with the 3-7-1 checksum.
std::size_t MatchAba(Scanner& s, std::size_t i) {
    if (!s.Digits(i, 9) || !s.Isolated(i, 9) || !AbaValid(s.t.substr(i, 9)) || !Gated(s, i, Type::kAbaRouting, kAbaWords))
        return 0;
    s.Add(i, 9, Type::kAbaRouting, Confidence::kMedium);
    return i + 9;
}

// Ethereum address: 0x and 40 hex digits.
std::size_t MatchEthereum(Scanner& s, std::size_t i) {
    if (s.At(i) != '0' || s.At(i + 1) != 'x' || i + 42 > s.t.size()) return 0;
    for (std::size_t k = 2; k < 42; ++k) {
        const char c = s.t[i + k];
        if (!(IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return 0;
    }
    if (!s.Isolated(i, 42)) return 0;
    s.Add(i, 42, Type::kCryptoWallet, Confidence::kMedium);
    return i + 42;
}

// Bitcoin legacy address: starts with 1 or 3, 26-35 base58 characters, base58check.
std::size_t MatchBitcoinLegacy(Scanner& s, std::size_t i) {
    std::size_t e = i;
    while (e < s.t.size() && IsAlnum(s.t[e])) ++e;
    if (e - i < 26 || e - i > 35 || !s.Isolated(i, e - i) || !BitcoinBase58Valid(s.t.substr(i, e - i))) return 0;
    s.Add(i, e - i, Type::kCryptoWallet, Confidence::kStrong);
    return e;
}

// --- dates (of birth) ---------------------------------------------------------------------------------------------

// The `len` bytes at `i` are the word `lit` (lower case), in any case.
bool WordIsAt(const Scanner& s, std::size_t i, std::size_t len, const char* lit) {
    if (std::strlen(lit) != len) return false;
    for (std::size_t k = 0; k < len; ++k) if (ToLower(s.t[i + k]) != lit[k]) return false;
    return true;
}

// Month by name or abbreviation, in English, Danish, Norwegian, Swedish, German, French, Spanish, Italian, Dutch, Polish and Portuguese;
// 0 when `p` does not start a month. `len` is the length of the word in bytes. A name with a diacritic is spelled with UTF-8 escapes
// (and also without it: "fevrier"), and the Polish genitive ("14 marca") is there too. An abbreviation is the first three or more
// letters of a name ("mar", "janv", "sept"). A month is only taken for one after a day number, or before one, and a birth word must
// stand before the whole date, so a word that is a month in one language and something else in another ("mar", "mai") costs nothing.
int MonthAt(const Scanner& s, std::size_t p, std::size_t* len) {
    static const char* const kNames[12][13] = {
        {"january", "januar", "janvier", "enero", "gennaio", "januari", "stycznia", "stycze\xC5\x84", "janeiro", "j\xC3\xA4nner", nullptr},
        {"february", "februar", "f\xC3\xA9vrier", "fevrier", "febrero", "febbraio", "februari", "lutego", "luty", "fevereiro", nullptr},
        {"march", "marts", "m\xC3\xA4rz", "maerz", "mars", "marzo", "maart", "marca", "marzec", "mar\xC3\xA7o", "marco", nullptr},
        {"april", "avril", "abril", "aprile", "kwietnia", "kwiecie\xC5\x84", nullptr},
        {"may", "maj", "mai", "mayo", "maggio", "mei", "maja", "maio", nullptr},
        {"june", "juni", "juin", "junio", "giugno", "czerwca", "czerwiec", "junho", nullptr},
        {"july", "juli", "juillet", "julio", "luglio", "lipca", "lipiec", "julho", nullptr},
        {"august", "augusti", "ao\xC3\xBBt", "aout", "agosto", "augustus", "sierpnia", "sierpie\xC5\x84", nullptr},
        {"september", "septembre", "septiembre", "setiembre", "settembre", "wrze\xC5\x9Bnia", "wrzesie\xC5\x84", "setembro", nullptr},
        {"october", "oktober", "octobre", "octubre", "ottobre", "pa\xC5\xBA""dziernika", "pa\xC5\xBA""dziernik", "outubro", nullptr},
        {"november", "novembre", "noviembre", "listopada", "listopad", "novembro", nullptr},
        {"december", "dezember", "d\xC3\xA9""cembre", "decembre", "diciembre", "dicembre", "grudnia", "grudzie\xC5\x84", "dezembro", nullptr}};
    std::size_t word = 0;
    while (IsAlpha(s.At(p + word)) || static_cast<unsigned char>(s.At(p + word)) >= 0x80) ++word;
    if (word < 3) return 0;
    for (int m = 0; m < 12; ++m) {
        for (const char* const* name = kNames[m]; *name; ++name) {
            const std::size_t nl = std::strlen(*name);
            if (word > nl) continue;
            bool same = true;
            for (std::size_t j = 0; j < word && same; ++j) same = ToLower(s.t[p + j]) == (*name)[j];
            if (same) { *len = word; return m + 1; }
        }
    }
    return 0;
}

bool BirthYear(int y) { return y >= 1900 && y <= 2099; }

// The digits at `from` (at most `maxd` of them) as a number; returns how many there were.
std::size_t Number(const Scanner& s, std::size_t from, std::size_t maxd, int* v) {
    std::size_t d = 0;
    *v = 0;
    while (d < maxd && IsDigit(s.At(from + d))) { *v = *v * 10 + Digit(s.t[from + d]); ++d; }
    return d;
}

// "th", "st", "nd", "rd" after a day number
std::size_t OrdinalSuffix(const Scanner& s, std::size_t q) {
    const char a = ToLower(s.At(q)), b = ToLower(s.At(q + 1));
    return ((a == 't' && b == 'h') || (a == 's' && b == 't') || (a == 'n' && b == 'd') || (a == 'r' && b == 'd')) ? 2 : 0;
}

// 1987-03-14, 1987/03/14, 14/03/1987, 14.03.1987, 14-03-1987. Returns the end, or 0.
std::size_t NumericDate(const Scanner& s, std::size_t i) {
    int a = 0, b = 0, y = 0;
    if (s.Digits(i, 4) && (s.At(i + 4) == '-' || s.At(i + 4) == '/' || s.At(i + 4) == '.')) {  // year first
        const char sep = s.t[i + 4];
        Number(s, i, 4, &y);
        const std::size_t d1 = Number(s, i + 5, 2, &a);
        if (!d1 || s.At(i + 5 + d1) != sep) return 0;
        const std::size_t d2 = Number(s, i + 6 + d1, 2, &b);
        if (!d2 || IsDigit(s.At(i + 6 + d1 + d2))) return 0;
        return BirthYear(y) && DateValid(b, a, y) ? i + 6 + d1 + d2 : 0;
    }
    const std::size_t d1 = Number(s, i, 2, &a);
    if (!d1) return 0;
    const std::size_t p = i + d1;
    const char sep = s.At(p);
    if (sep != '/' && sep != '.' && sep != '-') return 0;
    const std::size_t d2 = Number(s, p + 1, 2, &b);
    if (!d2 || s.At(p + 1 + d2) != sep) return 0;
    const std::size_t d3 = Number(s, p + 2 + d2, 4, &y);
    if (d3 != 4 || IsDigit(s.At(p + 2 + d2 + d3))) return 0;
    return BirthYear(y) && (DateValid(a, b, y) || DateValid(b, a, y)) ? p + 2 + d2 + d3 : 0;
}

// A small word between the parts of a written date: "14 de marzo de 1987" (es, pt), "14 of March 1987", "14 marzo di 1987".
// `q` is at the space before it; returns the position after it (at the next space), or `q` when there is none.
std::size_t DateConnector(const Scanner& s, std::size_t q) {
    if (s.At(q) != ' ') return q;
    static const char* const kWords[] = {"de", "del", "of", "di", "da"};
    std::size_t w = 0;
    while (IsAlpha(s.At(q + 1 + w))) ++w;
    if (!w || s.At(q + 1 + w) != ' ') return q;
    for (const char* word : kWords)
        if (w == std::strlen(word) && WordIsAt(s, q + 1, w, word)) return q + 1 + w;
    return q;
}

// "14 March 1987", "14. marts 1987", "14th of March, 1987", "14 de março de 1987", "14 mars 1987", "14 marca 1987".
std::size_t DayMonthYear(const Scanner& s, std::size_t i) {
    int a = 0, y = 0;
    const std::size_t d1 = Number(s, i, 2, &a);
    if (!d1) return 0;
    std::size_t q = i + d1;
    q += OrdinalSuffix(s, q);
    if (s.At(q) == '.') ++q;
    if (s.At(q) != ' ') return 0;
    q = DateConnector(s, q);
    std::size_t ml = 0;
    const int month = MonthAt(s, q + 1, &ml);
    if (!month) return 0;
    q += 1 + ml;
    if (s.At(q) == '.') ++q;
    if (s.At(q) == ',') ++q;
    if (s.At(q) != ' ') return 0;
    q = DateConnector(s, q);
    const std::size_t dy = Number(s, q + 1, 4, &y);
    if (dy != 4 || IsDigit(s.At(q + 1 + dy))) return 0;
    return BirthYear(y) && DateValid(a, month, y) ? q + 1 + dy : 0;
}

// "March 14, 1987"
std::size_t MonthDayYear(const Scanner& s, std::size_t i) {
    int a = 0, y = 0;
    {   // cheap test first (this is asked about every capitalised word): a word, an optional dot, a space and a digit
        std::size_t w = 0;
        while (IsAlpha(s.At(i + w)) || static_cast<unsigned char>(s.At(i + w)) >= 0x80) ++w;
        std::size_t e = i + w;
        if (w < 3 || w > 16) return 0;
        if (s.At(e) == '.') ++e;
        if (s.At(e) != ' ' || !IsDigit(s.At(e + 1))) return 0;
    }
    std::size_t ml = 0;
    const int month = MonthAt(s, i, &ml);
    if (!month) return 0;
    std::size_t q = i + ml;
    if (s.At(q) == '.') ++q;
    if (s.At(q) != ' ') return 0;
    const std::size_t d1 = Number(s, q + 1, 2, &a);
    if (!d1) return 0;
    q += 1 + d1;
    q += OrdinalSuffix(s, q);
    if (s.At(q) == ',') ++q;
    if (s.At(q) != ' ') return 0;
    const std::size_t dy = Number(s, q + 1, 4, &y);
    if (dy != 4 || IsDigit(s.At(q + 1 + dy))) return 0;
    return BirthYear(y) && DateValid(a, month, y) ? q + 1 + dy : 0;
}

std::size_t DateAt(const Scanner& s, std::size_t i) {
    if (!IsDigit(s.At(i))) return MonthDayYear(s, i);
    const std::size_t e = NumericDate(s, i);
    return e ? e : DayMonthYear(s, i);
}

const Keywords kAgeWords = {
    {"age", "aged", "age of", "alter", "\xC3\xA2ge", "edad", "eta", "et\xC3\xA0", "idade", "leeftijd", "wiek", "\xC3\xA5lder", "alder"},
    {"is", "was", "ist", "est", "es", "er", "de", "of", "van", "w"}};

// "years old", "year-old", "yr old", "y/o" and a few forms in other languages straight after a number.
bool AgeWordAfter(const Scanner& s, std::size_t p) {
    if (s.At(p) == '-' || s.At(p) == ' ') ++p;
    static const char* const kAfter[] = {"years old", "year old", "year-old", "years-old", "yrs old", "yr old", "yr-old", "y/o", "yo", "jahre alt", "jahren", "jaar oud", "a\xC3\xB1os de edad",
                                         "anos de idade", "anni di et\xC3\xA0"};
    for (const char* w : kAfter) {
        const std::string_view word = w;
        if (p + word.size() > s.t.size()) continue;
        bool same = true;
        for (std::size_t k = 0; k < word.size() && same; ++k) same = ToLower(s.t[p + k]) == word[k];
        if (same && !IsAlnum(s.At(p + word.size()))) return true;
    }
    return false;
}

// An age: one to three digits, 0 to 120, after a word that says it is one, or before "years old".
std::size_t MatchAge(Scanner& s, std::size_t i) {
    std::size_t n = 0;
    int v = 0;
    while (n < 3 && IsDigit(s.At(i + n))) v = v * 10 + (s.At(i + n) - '0'), ++n;
    if (n == 0 || v > 120 || (n > 1 && s.At(i) == '0') || !s.Isolated(i, n)) return 0;
    if (!Gated(s, i, Type::kAge, kAgeWords) && !AgeWordAfter(s, i + n)) return 0;
    s.Add(i, n, Type::kAge, Confidence::kMedium);
    return i + n;
}

// A European Union VAT number: a country prefix in capitals, one optional space, the national number, checked with the rule of the country.
std::size_t MatchEuVat(Scanner& s, std::size_t i) {
    static const char* const kCountries[] = {"AT", "BE", "BG", "CY", "CZ", "DK", "EE", "EL", "FI", "FR", "HR", "HU", "IE", "LT",
                                             "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK"};
    if (!IsUpper(s.At(i)) || !IsUpper(s.At(i + 1)) || (i > 0 && IsAlnum(s.t[i - 1]))) return 0;
    const std::string_view country = s.t.substr(i, 2);
    bool known = false;
    for (const char* c : kCountries) known = known || country == c;
    if (!known) return 0;
    std::size_t e = i + 2;
    if (s.At(e) == ' ') ++e;
    // the characters of the national part, with one space, dot or hyphen allowed between two of them; each prefix of it ends at a place the
    // number may stop ("DK12345678 5" is the number and a 5)
    std::string body;
    std::vector<std::size_t> ends;
    while (body.size() < 14) {
        const char c = s.At(e);
        if (IsDigit(c) || IsAlpha(c) || ((c == '+' || c == '*') && body.size() == 1 && country == "IE")) {
            body.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
            ++e;
            ends.push_back(e);
        } else if ((c == ' ' || c == '.' || c == '-') && !body.empty() && (IsDigit(s.At(e + 1)) || IsAlpha(s.At(e + 1)))) {
            ++e;
        } else {
            break;
        }
    }
    for (std::size_t n = body.size(); n > 0; --n) {
        if (IsAlnum(s.At(ends[n - 1])) || !EuVatValid(country, std::string_view(body).substr(0, n))) continue;
        s.Add(i, ends[n - 1] - i, Type::kEuVat, Confidence::kMedium);
        return ends[n - 1];
    }
    return 0;
}

std::size_t MatchDateOfBirth(Scanner& s, std::size_t i) {
    const std::size_t end = DateAt(s, i);
    if (!end || !s.Isolated(i, end - i) || !Gated(s, i, Type::kDateOfBirth, kBirthWords)) return 0;
    s.Add(i, end - i, Type::kDateOfBirth, Confidence::kMedium);
    return end;
}

// A written date with no word before it asking for a birth: weak, so a date of birth after "born" keeps its own type.
std::size_t MatchDate(Scanner& s, std::size_t i) {
    const std::size_t end = DateAt(s, i);
    if (!end || !s.Isolated(i, end - i)) return 0;
    s.Add(i, end - i, Type::kDate, Confidence::kWeak);
    return end;
}

// --- letters first -------------------------------------------------------------------------------------------------

// IBAN: two letters, two check digits, then groups of four, separated by spaces or hyphens or not.
std::size_t MatchIban(Scanner& s, std::size_t i) {
    std::size_t p = i + 4, groups = 0;
    while (groups < 7) {
        std::size_t q = p;
        if (s.At(q) == ' ' || s.At(q) == '-') ++q;
        std::size_t k = 0;
        while (k < 4 && IsAlnum(s.At(q + k))) ++k;
        if (k < 4) break;
        p = q + 4;
        ++groups;
    }
    if (groups < 2) return 0;
    // a last group of one to three characters
    {
        std::size_t q = p;
        if (s.At(q) == ' ' || s.At(q) == '-') ++q;
        std::size_t k = 0;
        while (k < 3 && IsAlnum(s.At(q + k))) ++k;
        if (k) p = q + k;
    }
    const std::size_t len = FitCandidate(s.t.substr(i, p - i), IbanValid);
    if (!len || !s.Isolated(i, len)) return 0;
    s.Add(i, len, Type::kIban, Confidence::kStrong);
    return i + len;
}

// UK National Insurance number: two letters (not every pair), six digits, a letter A-D; spaces optional.
std::size_t MatchNino(Scanner& s, std::size_t i) {
    const auto first_ok = [](char c) { return IsUpper(c) && c != 'D' && c != 'F' && c != 'I' && c != 'Q' && c != 'U' && c != 'V'; };
    const auto second_ok = [](char c) { return IsUpper(c) && c != 'D' && c != 'F' && c != 'I' && c != 'O' && c != 'Q' && c != 'U' && c != 'V'; };
    if (!first_ok(s.t[i]) || !second_ok(s.At(i + 1))) return 0;
    const char pair[3] = {s.t[i], s.t[i + 1], '\0'};
    for (const char* bad : {"BG", "GB", "NK", "KN", "NT", "TN", "ZZ"}) if (std::strcmp(pair, bad) == 0) return 0;
    std::size_t p = i + 2;
    for (int g = 0; g < 3; ++g) {
        if (s.At(p) == ' ') ++p;
        if (!s.Digits(p, 2)) return 0;
        p += 2;
    }
    if (s.At(p) == ' ') ++p;
    const char last = s.At(p);
    if (last < 'A' || last > 'D') return 0;
    ++p;
    if (!s.Isolated(i, p - i)) return 0;
    s.Add(i, p - i, Type::kNino, Confidence::kMedium);
    return p;
}

// Bitcoin segwit address: bc1 and bech32 characters.
std::size_t MatchBitcoinSegwit(Scanner& s, std::size_t i) {
    if (ToLower(s.t[i]) != 'b' || ToLower(s.At(i + 1)) != 'c' || s.At(i + 2) != '1') return 0;
    std::size_t e = i;
    while (e < s.t.size() && IsAlnum(s.t[e])) ++e;
    if (!s.Isolated(i, e - i) || !BitcoinBech32Valid(s.t.substr(i, e - i))) return 0;
    s.Add(i, e - i, Type::kCryptoWallet, Confidence::kStrong);
    return e;
}

bool WordIs(const Scanner& s, std::size_t i, std::size_t len, const char* lit) { return WordIsAt(s, i, len, lit); }

// A letter or a byte of a multi-byte character: the words around a number may be in any script.
bool WordLike(char c) { return IsAlpha(c) || static_cast<unsigned char>(c) >= 0x80; }

// A passport number straight after the word for it ("passport", "Reisepass", "passeport", "pasaporte", "passaporto", "paspoort",
// "paszport", "passaporte"), 6-9 letters and digits with at least one digit.
std::size_t MatchPassport(Scanner& s, std::size_t i) {
    static const char* const kPassportWords[] = {"passport", "pasnummer", "passnummer", "reisepass", "reisepassnummer", "passeport", "pasaporte",
                                                 "passaporto", "paspoort", "paspoortnummer", "paszport", "passaporte"};
    static const char* const kFillers[] = {"number", "no", "nr", "n", "nummer", "is", "er", "numero", "num\xC3\xA9ro", "n\xC3\xBAmero", "numer",
                                           "n\xC2\xBA", "n\xC2\xB0", "ist", "es", "est", "jest", "de", "del", "di", "van"};
    std::size_t w = 0;
    while (WordLike(s.At(i + w))) ++w;
    if (w < 8 || w > 16) return 0;   // the shortest passport word is eight bytes, the longest sixteen
    bool known = false;
    for (const char* word : kPassportWords) known = known || WordIs(s, i, w, word);
    if (!known) return 0;
    std::size_t p = i + w;
    const auto skip_separators = [&] {
        while (s.At(p) == ' ' || s.At(p) == ':' || s.At(p) == '#' || s.At(p) == '.' || s.At(p) == '-') ++p;
    };
    for (int round = 0; round < 3; ++round) {
        skip_separators();
        std::size_t fw = 0;
        while (WordLike(s.At(p + fw))) ++fw;
        bool filler = false;
        if (fw) for (const char* f : kFillers) filler = filler || WordIs(s, p, fw, f);
        if (!filler) break;
        p += fw;
    }
    skip_separators();
    std::size_t e = p;
    bool digit = false;
    while (IsAlnum(s.At(e))) { digit = digit || IsDigit(s.t[e]); ++e; }
    if (e - p < 6 || e - p > 9 || !digit || !s.Isolated(p, e - p)) return 0;
    s.Add(p, e - p, Type::kPassport, Confidence::kMedium);
    return e;
}

// A value straight after a word that says what it is. The word is the evidence, so the shape asked of the value is loose; each group of
// words has its own idea of a value. Order, ticket, invoice and tracking numbers are not on the lists: they are not about a person.
#define CURBLANE_PASSWORD_WORDS "password", "passwd", "pwd", "passcode", "passphrase", "kodeord", "passwort", "mot de passe"
#define CURBLANE_USER_WORDS "username", "user name", "login", "user id", "userid", "login name", "brugernavn", "benutzername", "screen name", "handle"
#define CURBLANE_ZIP_WORDS "zip", "zipcode", "zip code", "postal code", "postcode", "post code", "postnummer", "plz", "postleitzahl"
#define CURBLANE_ID_WORDS     "account number", "account no", "account", "acct", "acct no", "customer id", "customer number", "customer no", "client id", "client number",     "member id", "member number", "membership number", "membership id", "employee id", "employee number", "employee no", "staff id", "staff number",     "patient id", "patient number", "medical record number", "medical record no", "mrn", "record number", "beneficiary number", "beneficiary id",     "policy number", "policy no", "pin", "account pin", "student id", "student number", "badge number", "badge id", "kundenummer", "kundennummer",     "mitarbeiternummer", "kontonummer", "driver license number", "drivers license number", "driver licence number", "driver license no",     "license number", "licence number"
const Keywords kLabelPassword = {{CURBLANE_PASSWORD_WORDS}, {"is", "was", "of", "er", "ist", "est", "set", "to", "used", "using"}};
const Keywords kLabelUser = {{CURBLANE_USER_WORDS}, {"is", "was", "of", "er", "ist", "est", "name", "id"}};
const Keywords kLabelZip = {{CURBLANE_ZIP_WORDS}, {"is", "er", "ist", "code", "no", "number"}};
// A card's security code (3 or 4 digits) and a code sent to log in or confirm a payment (4 to 8): a credential for as long as it is valid.
#define CURBLANE_CVV_WORDS "cvv", "cvv2", "cvc", "cvc2", "csc", "security code", "card code", "card security code", "card verification", \
    "card verification value", "card verification code"
#define CURBLANE_OTP_WORDS "otp", "one time code", "one time password", "one time passcode", "verification code", "login code", "sign in code", \
    "signin code", "auth code", "authentication code", "confirmation code", "2fa", "2fa code", "mfa", "mfa code", "sms code", "security code"
const Keywords kLabelCvv = {{CURBLANE_CVV_WORDS}, {"is", "was", "er", "ist", "est", "code", "number", "no", "value"}};
const Keywords kLabelOtp = {{CURBLANE_OTP_WORDS}, {"is", "was", "er", "ist", "est", "code", "number", "no", "value"}};
const Keywords kLabelId = {{CURBLANE_ID_WORDS},
                           {"number", "no", "nr", "id", "is", "was", "of", "er", "ist", "est", "code", "num", "numero"}};
// All of them in one list: one lookup says whether any label is there, and the four above are asked only then.
const Keywords kLabelAny = {{CURBLANE_PASSWORD_WORDS, CURBLANE_USER_WORDS, CURBLANE_ZIP_WORDS, CURBLANE_ID_WORDS, CURBLANE_CVV_WORDS, CURBLANE_OTP_WORDS},
                            {"is", "was", "of", "er", "ist", "est", "set", "to", "used", "using", "name", "id", "code", "no", "number", "nr", "num",
                             "numero", "value"}};

// The same labels in Chinese, which has no spaces to split words on: each is read from the bytes just before the value.
const std::initializer_list<const char*> kZhPassword = {CJK_ZH_MIMA, CJK_ZH_KOULING};
const std::initializer_list<const char*> kZhUser = {CJK_ZH_YONGHUMING, CJK_ZH_DENGLUMING};
const std::initializer_list<const char*> kZhZip = {CJK_ZH_YOUBIAN, CJK_ZH_YOUZHENGBIANMA};
const std::initializer_list<const char*> kZhId = {CJK_ZH_ZHANGHAO, CJK_ZH_ZHANGHAO_TRAD, CJK_ZH_KAHAO, CJK_ZH_ZHANGHUHAOMA, CJK_ZH_KEHUBIANHAO,
                                                  CJK_ZH_KEHUHAO, CJK_ZH_YUANGONGBIANHAO, CJK_ZH_GONGHAO, CJK_ZH_BINGLIHAO, CJK_ZH_BINGANHAO,
                                                  CJK_ZH_HUANZHEBIANHAO, CJK_ZH_HUIYUANHAO, CJK_ZH_HUIYUANBIANHAO, CJK_ZH_XUEHAO, CJK_ZH_YONGHUBIANHAO};
const std::initializer_list<const char*> kZhCvv = {CJK_ZH_ANQUANMA};
const std::initializer_list<const char*> kZhOtp = {CJK_ZH_YANZHENGMA, CJK_ZH_ANQUANMA};

bool StartsAt(std::string_view t, std::size_t p, const char* lit) {
    const std::size_t n = std::strlen(lit);
    return p + n <= t.size() && t.compare(p, n, lit) == 0;
}

// A Chinese label ends right before its value, and only a colon, a space, "is" or "as" (shi, wei) may stand between them:
// the gap in "password changed in 2024" has words in it, so that is not a label.
bool ZhLabelBefore(std::string_view t, std::size_t pos, std::initializer_list<const char*> words) {
    std::size_t q = pos;
    const auto tail = [&](const char* lit) {
        const std::size_t n = std::strlen(lit);
        return q >= n && t.compare(q - n, n, lit) == 0;
    };
    while (q > 0 && pos - q <= 12) {
        const char c = t[q - 1];
        if (c == ' ' || c == '\t' || c == ':' || c == '=' || c == '#') --q;
        else if (tail("\xEF\xBC\x9A") || tail("\xE6\x98\xAF") || tail("\xE4\xB8\xBA")) q -= 3;
        else break;
    }
    if (q == 0 || pos - q > 12 || static_cast<unsigned char>(t[q - 1]) < 0x80) return false;
    for (const char* w : words) if (tail(w)) return true;
    return false;
}

bool EqualsLower(std::string_view a, const char* b) {
    if (a.size() != std::strlen(b)) return false;
    for (std::size_t k = 0; k < a.size(); ++k) if (ToLower(a[k]) != b[k]) return false;
    return true;
}

// A one-time code written before its label: "482913 is your Google verification code", "1234 is your code", and in Chinese the
// value followed by "is your" and the word for a verification code. `p` is the end of the value.
bool OtpAfter(const Scanner& s, std::size_t p) {
    const std::string_view t = s.t;
    if (StartsAt(t, p, CJK_ZH_SHININ) || StartsAt(t, p, CJK_ZH_SHINI)) {
        const std::string_view rest = t.substr(p + 9, 40);   // "is your" is three characters, nine bytes, in either form
        for (const char* w : {CJK_ZH_YANZHENGMA, CJK_ZH_ANQUANMA}) if (rest.find(w) != std::string_view::npos) return true;
        return false;
    }
    if (s.At(p) != ' ') return false;
    const auto word = [&](std::string_view* w) {
        while (s.At(p) == ' ') ++p;
        std::size_t e = p;
        while (IsAlnum(s.At(e)) || s.At(e) == '-') ++e;
        if (e == p) return false;
        *w = t.substr(p, e - p);
        p = e;
        return true;
    };
    std::string_view w;
    if (!word(&w) || !(EqualsLower(w, "is") || EqualsLower(w, "as")) || !word(&w) || !EqualsLower(w, "your")) return false;
    for (int k = 0; k < 3; ++k) {   // up to two words (the service's name, "verification"), then the word for a code
        if (!word(&w)) return false;
        if (EqualsLower(w, "code") || EqualsLower(w, "otp") || EqualsLower(w, "passcode") || EqualsLower(w, "password") || EqualsLower(w, "pin")) return true;
    }
    return false;
}

std::size_t LabelledTokenEnd(const Scanner& s, std::size_t i) {
    std::size_t e = i;
    while (e < s.t.size() && e - i < 48 &&
           (IsAlnum(s.t[e]) || ((s.t[e] == '-' || s.t[e] == '_' || s.t[e] == '.') && IsAlnum(s.At(e + 1))))) ++e;
    return e;
}

std::size_t MatchLabelled(Scanner& s, std::size_t i, std::size_t run_end) {
    const std::string_view t = s.t;
    // Most words are plain letters followed by a space or a stop. Nothing below fits them (a value needs a digit, or a joiner, or a
    // symbol), so they are refused after a few byte tests, before anything else is looked at.
    bool run_digit = false;
    for (std::size_t k = i; k < run_end; ++k) run_digit = run_digit || IsDigit(t[k]);
    if (!run_digit) {
        const char next = s.At(run_end);
        const bool ends = next == '\0' || next == ' ' || next == '\t' || next == '\n' || next == '\r' || next == ',' || next == ';' ||
                          next == ':' || next == ')' || next == '"' || next == '\'' || ((next == '.' || next == '-' || next == '_') && !IsAlnum(s.At(run_end + 1)));
        if (ends) return 0;
    }
    // The shape of the value is tested first (a few byte tests); the words before it, which cost more, only when the shape fits.
    const std::size_t e = LabelledTokenEnd(s, i);
    const std::size_t n = e - i;
    std::size_t digits = 0;
    bool joiner = false;
    for (std::size_t k = i; k < e; ++k) { digits += IsDigit(t[k]); joiner = joiner || t[k] == '-' || t[k] == '_' || t[k] == '.'; }
    const bool id_shape = n >= 4 && n <= 24 && (digits >= 3 || (digits >= 2 && n >= 6));
    const bool zip_shape = n >= 4 && n <= 10 && digits >= 3;
    const bool user_shape = n >= 3 && n <= 32 && (digits > 0 || joiner);
    // a password may hold any printable character: up to the next space, without the punctuation that ends a clause; Chinese text ends it too
    std::size_t pe = i;
    while (pe < t.size() && pe - i < 48 && t[pe] != ' ' && t[pe] != '\t' && t[pe] != '\n' && t[pe] != '\r' &&
           static_cast<unsigned char>(t[pe]) < 0xE3)
        ++pe;
    while (pe > i && std::strchr(".,;:)\"'", t[pe - 1])) --pe;
    const std::size_t pn = pe - i;
    bool pw_shape = false;
    if (pn >= 4 && pn <= 40) {
        bool symbol = false;
        for (std::size_t k = i; k < pe; ++k) symbol = symbol || (!IsAlnum(t[k]) && static_cast<unsigned char>(t[k]) < 0x80);
        pw_shape = digits > 0 || symbol;
    }
    if (!(id_shape || zip_shape || user_shape || pw_shape)) return 0;
    const bool code_shape = digits == n && n >= 3 && n <= 8;
    if (code_shape && n >= 4 && s.Isolated(i, n) && OtpAfter(s, e)) {   // the value first: "482913 is your verification code"
        s.Add(i, n, Type::kIdentifier, Confidence::kMedium);
        return e;
    }
    const bool english = ContextBefore(t, i, kLabelAny);
    const auto label = [&](const Keywords& en, std::initializer_list<const char*> zh) {
        return (english && ContextBefore(t, i, en)) || ZhLabelBefore(t, i, zh);
    };
    if (pw_shape && label(kLabelPassword, kZhPassword)) {
        s.Add(i, pn, Type::kIdentifier, Confidence::kMedium);
        return pe;
    }
    bool ok = false;
    if (user_shape && label(kLabelUser, kZhUser)) ok = true;
    else if (zip_shape && label(kLabelZip, kZhZip)) ok = true;
    else if (id_shape && label(kLabelId, kZhId)) ok = true;
    else if (code_shape && n <= 4 && label(kLabelCvv, kZhCvv)) ok = true;
    else if (code_shape && n >= 4 && label(kLabelOtp, kZhOtp)) ok = true;
    if (!ok) return 0;
    s.Add(i, n, Type::kIdentifier, Confidence::kMedium);
    return e;
}

// --- the passes ------------------------------------------------------------------------------------------------------

std::size_t DigitStart(Scanner& s, std::size_t i) {
    std::size_t adv = 0;
    const auto take = [&](std::size_t e) { adv = std::max(adv, e); };
    const char c = s.t[i];
    if (s.On(Type::kSsn)) take(MatchSsn(s, i));
    if (s.On(Type::kCreditCard)) take(MatchCard(s, i));
    if (s.On(Type::kCpr)) take(MatchCpr(s, i));
    if (s.On(Type::kPhoneNumber)) {
        take(MatchTenDigitPhone(s, i));
        if (c == '0' && s.At(i + 1) == '0') take(MatchIntlPhone(s, i));
        take(MatchNationalPhone(s, i));
    }
    if (s.On(Type::kPersonnummer)) take(MatchPersonnummer(s, i));
    if (s.On(Type::kHetu)) take(MatchHetu(s, i));
    if (s.On(Type::kFnr)) take(MatchFnr(s, i));
    if (s.On(Type::kNhs)) take(MatchNhs(s, i));
    if (s.On(Type::kAbaRouting)) take(MatchAba(s, i));
    if (s.On(Type::kDateOfBirth)) take(MatchDateOfBirth(s, i));
    if (s.On(Type::kAge)) take(MatchAge(s, i));
    if (s.On(Type::kDate)) take(MatchDate(s, i));
    if (s.On(Type::kCryptoWallet)) {
        if (c == '0') take(MatchEthereum(s, i));
        if (c == '1' || c == '3') take(MatchBitcoinLegacy(s, i));
    }
    return adv;
}

std::size_t LetterStart(Scanner& s, std::size_t i) {
    std::size_t adv = 0;
    const auto take = [&](std::size_t e) { adv = std::max(adv, e); };
    const char c = s.t[i];
    if (s.On(Type::kIban) && IsAlpha(s.At(i + 1)) && IsDigit(s.At(i + 2)) && IsDigit(s.At(i + 3))) take(MatchIban(s, i));
    if (s.On(Type::kNino) && IsUpper(c) && IsUpper(s.At(i + 1))) take(MatchNino(s, i));
    if (s.On(Type::kCryptoWallet) && (c == 'b' || c == 'B') && ToLower(s.At(i + 1)) == 'c' && s.At(i + 2) == '1')
        take(MatchBitcoinSegwit(s, i));
    if (s.On(Type::kPassport) && (c == 'p' || c == 'P' || c == 'r' || c == 'R')) take(MatchPassport(s, i));
    if (s.On(Type::kEuVat) && IsUpper(c)) take(MatchEuVat(s, i));
    if (s.On(Type::kDateOfBirth) && IsUpper(c)) take(MatchDateOfBirth(s, i));
    if (s.On(Type::kDate) && IsUpper(c)) take(MatchDate(s, i));
    return adv;
}

// A value that came from a field named for its type: the whole (trimmed) string may be the value.
void WholeValue(Scanner& s) {
    std::size_t b = 0, e = s.t.size();
    while (b < e && (s.t[b] == ' ' || s.t[b] == '\t' || s.t[b] == '\n' || s.t[b] == '\r')) ++b;
    while (e > b && (s.t[e - 1] == ' ' || s.t[e - 1] == '\t' || s.t[e - 1] == '\n' || s.t[e - 1] == '\r')) --e;
    if (b == e) return;
    if (*s.hint == Type::kPassport && s.On(Type::kPassport)) {
        bool digit = false, ok = e - b >= 6 && e - b <= 9;
        for (std::size_t k = b; k < e && ok; ++k) { ok = IsAlnum(s.t[k]); digit = digit || IsDigit(s.t[k]); }
        if (ok && digit) s.Add(b, e - b, Type::kPassport, Confidence::kMedium);
    }
}

}  // namespace

void Scan(std::string_view text, const std::bitset<kTypeCount>& enabled, std::optional<Type> hint,
          std::vector<Match>& out, const std::vector<std::shared_ptr<const CompiledIdentifier>>* identifiers) {
    Scanner s{text, enabled, hint, out};
    bool custom = false;
    if (identifiers) for (const auto& id : *identifiers) custom = custom || s.On(id->type);
    if (hint) WholeValue(s);
    const std::size_t n = text.size();
    const bool email = s.On(Type::kEmail), phone = s.On(Type::kPhoneNumber);
    const bool network = s.On(Type::kIpAddress) || s.On(Type::kMacAddress);
    const bool ids = (enabled & TableTypes()).any();
    const bool rfc = s.On(Type::kMxRfc);
    const bool url = s.On(Type::kUrl);
    const bool labelled = s.On(Type::kIdentifier);
    const bool devices = s.On(Type::kImei) || s.On(Type::kVin) || s.On(Type::kGpsCoordinate);
    const bool address = s.On(Type::kAddress);
    std::size_t email_floor = 0, obf_floor = 0;
    std::size_t i = 0;
    while (i < n) {
        const char c = text[i];
        if (IsAlnum(c)) {
            std::size_t j = i + 1;
            while (j < n && IsAlnum(text[j])) ++j;
            std::size_t adv = 0;
            if (i == 0 || !IsAlnum(text[i - 1])) {
                adv = IsDigit(c) ? DigitStart(s, i) : LetterStart(s, i);
                if (ids) adv = std::max(adv, MatchIds(s, i, j - i));
                if (network) adv = std::max(adv, MatchNetwork(s, i));
                if (devices) adv = std::max(adv, MatchDevices(s, i));
                if (address) adv = std::max(adv, MatchAddress(s, i));
                if (labelled) adv = std::max(adv, MatchLabelled(s, i, j));
                if (custom) adv = std::max(adv, MatchCustom(s, i, *identifiers));
                if (rfc && IsAlpha(c)) adv = std::max(adv, MatchMxRfc(s, i));
                if (url && (c == 'h' || c == 'H' || c == 'w' || c == 'W' || c == 'f' || c == 'F')) adv = std::max(adv, MatchUrl(s, i));
            }
            i = std::max(adv, j);
            continue;
        }
        if (rfc && (c == '&' || static_cast<unsigned char>(c) == 0xC3)) {   // an RFC may start with & or an N-tilde
            if (const std::size_t e = MatchMxRfc(s, i)) { i = e; continue; }
        }
        if (address && static_cast<unsigned char>(c) >= 0xC3 && (i == 0 || !WordByte(text[i - 1]))) {   // a street may start with a capital outside ASCII
            if (const std::size_t e = MatchAddress(s, i)) { i = e; continue; }
        }
        switch (c) {
            case '@':
                if (email) {
                    std::size_t begin = 0;
                    if (const std::size_t end = EmailAround(s, i, email_floor, &begin)) {
                        s.Add(begin, end - begin, Type::kEmail, Confidence::kStrong);
                        email_floor = end;
                        i = end;
                        continue;
                    }
                }
                break;
            case '+':
                if (phone && (i == 0 || !IsAlnum(text[i - 1]))) {
                    std::size_t adv = MatchIntlPhone(s, i);
                    adv = std::max(adv, MatchTenDigitPhone(s, i));
                    if (adv) { i = adv; continue; }
                }
                break;
            case '(':
                if (phone && (i == 0 || !IsAlnum(text[i - 1]))) {
                    std::size_t adv = MatchTenDigitPhone(s, i);
                    adv = std::max(adv, MatchNationalPhone(s, i));
                    if (adv) { i = adv; continue; }
                }
                [[fallthrough]];
            case '[': case '{': case '<':
                if (email && i >= obf_floor) {
                    std::size_t begin = 0;
                    bool word = false;
                    if (const std::size_t end = ObfuscatedEmailAround(s, i, obf_floor, &begin, &word)) {
                        s.Add(begin, end - begin, Type::kEmail, Confidence::kStrong);
                        obf_floor = end;
                        i = std::max(i, end);
                        continue;
                    }
                }
                break;
            case ' ':
                if (email && i >= obf_floor && (text[std::min(i + 1, n - 1)] == 'a' || text[std::min(i + 1, n - 1)] == 'A')) {
                    std::size_t begin = 0;
                    bool word = false;
                    if (const std::size_t end = ObfuscatedEmailAround(s, i, obf_floor, &begin, &word)) {
                        s.Add(begin, end - begin, Type::kEmail, word ? Confidence::kMedium : Confidence::kStrong);
                        obf_floor = end;
                        i = end;
                        continue;
                    }
                }
                break;
            default: break;
        }
        ++i;
    }
}


bool WordsBefore(std::string_view t, std::size_t pos, const std::vector<const char*>& words) {
    static const std::initializer_list<const char*> kFillers = {"number", "no", "nr", "nummer", "is", "es", "ist", "er", "id", "code", "ref"};
    if (ContextBeforeT(t, pos, words, kFillers)) return true;
    const std::size_t from = pos > 64 ? pos - 64 : 0;
    const std::string_view window = t.substr(from, pos - from);
    for (const char* w : words) {
        bool high = false;
        for (const char* p = w; *p; ++p) high = high || static_cast<unsigned char>(*p) >= 0x80;
        if (high && window.find(w) != std::string_view::npos) return true;
    }
    return false;
}

bool KeywordsBefore(std::string_view t, std::size_t pos, const Keywords& k) {
    if (ContextBefore(t, pos, k)) return true;
    // words in scripts without spaces are matched as text in the bytes just before the value
    const std::size_t from = pos > 64 ? pos - 64 : 0;
    const std::string_view window = t.substr(from, pos - from);
    for (const char* w : k.words) {
        bool high = false;
        for (const char* p = w; *p; ++p) high = high || static_cast<unsigned char>(*p) >= 0x80;
        if (high && window.find(w) != std::string_view::npos) return true;
    }
    return false;
}

}  // namespace curblane::pii::detail
