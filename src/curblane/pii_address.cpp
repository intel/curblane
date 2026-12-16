// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Street addresses, found by their words: a word that says what kind of street it is (Rua, Calle, Via, rue, Straße, gatan, katu, Street),
// a name, and a house number. No regular expressions and no backtracking: one pass over the tokens that follow a word start, each read once.
//
// An address is built from three parts, any of which may be missing the others' company but the first:
//   head   the street and its number:    "Rua das Flores, 123"   "Calle 45 # 12-34"   "Hauptstraße 12"   "12 rue de la Paix"   "12 Main Street"
//   units  what follows the number:      ", apto 12"   ", 2. th"   " Wohnung 4"
//   tail   postcode and place:           ", 01310-100 São Paulo"   " - Bela Vista, São Paulo - SP, 01310-200"   ", 75002 Paris"
// A head alone is a medium match; with a tail (a postcode among the places that follow it) the match is strong and covers all of it. A postcode
// and a city without a street are not reported: they name an area, not a home.
//
// What it does not find: a street with no word for it ("Vodickova 36"), a name in lower case, a house name, a city or country on its own, and the
// languages not listed below (Czech, Slovak, Greek, the Baltic languages). Streets are in the order of the country they are written in, so a head
// has one of four shapes (the word before the name and the number after it; the number before the word; the word as the end of the name;
// the English order), which the tables below sort the words into.
#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "pii_internal.h"

namespace curblane::pii::detail {
namespace {

enum Kind : unsigned {
    kTypeFirst = 1,     // Rua, Calle, Via, ul.: before the name; the house number follows the name
    kNumberFirst = 2,   // rue, avenue: the house number comes first ("12 rue de la Paix")
    kEnglish = 4,       // Street, Road: ends the name; the house number comes first
    kNoName = 8,        // Postfach, Apartado: the number follows at once
    kParticle = 16,     // de, das, von: in the middle of a name, lower case
    kHash = 32,         // no., n.o: before the house number
    kComplement = 64,   // apto, piso: after the house number, with a unit
    kAbbrev = 128,      // may be written lower case when it has its dot (ul., av.), or its slash (c/)
    kLowerOk = 256,     // may start a street in lower case (rue de la Loi 16), as French words do
};

struct Word { const char* text; unsigned kinds; };

// Lower case, ASCII; a word with a letter outside ASCII is written as UTF-8 bytes.
const Word kWords[] = {
    // Portuguese, Brazil
    {"rua", kTypeFirst}, {"r", kTypeFirst | kAbbrev}, {"avenida", kTypeFirst}, {"av", kTypeFirst | kAbbrev}, {"alameda", kTypeFirst},
    {"travessa", kTypeFirst}, {"tv", kTypeFirst | kAbbrev}, {"pra\xC3\xA7""a", kTypeFirst}, {"praca", kTypeFirst}, {"p\xC3\xA7""a", kTypeFirst | kAbbrev},
    {"largo", kTypeFirst}, {"estrada", kTypeFirst}, {"estr", kTypeFirst | kAbbrev}, {"rodovia", kTypeFirst}, {"rod", kTypeFirst | kAbbrev},
    {"viela", kTypeFirst}, {"beco", kTypeFirst}, {"passagem", kTypeFirst}, {"caminho", kTypeFirst}, {"quadra", kTypeFirst}, {"qd", kTypeFirst | kAbbrev},
    // Spanish and Latin America
    {"calle", kTypeFirst}, {"c/", kTypeFirst | kAbbrev}, {"cl", kTypeFirst | kAbbrev}, {"carrera", kTypeFirst}, {"cra", kTypeFirst | kAbbrev},
    {"kr", kTypeFirst | kAbbrev}, {"avda", kTypeFirst | kAbbrev}, {"paseo", kTypeFirst}, {"plaza", kTypeFirst}, {"pza", kTypeFirst | kAbbrev},
    {"camino", kTypeFirst}, {"carretera", kTypeFirst}, {"ctra", kTypeFirst | kAbbrev}, {"ronda", kTypeFirst}, {"traves\xC3\xAD""a", kTypeFirst},
    {"travesia", kTypeFirst}, {"trv", kTypeFirst | kAbbrev}, {"jir\xC3\xB3n", kTypeFirst}, {"jiron", kTypeFirst}, {"jr", kTypeFirst | kAbbrev},
    {"pasaje", kTypeFirst}, {"psje", kTypeFirst | kAbbrev}, {"diagonal", kTypeFirst}, {"transversal", kTypeFirst}, {"bulevar", kTypeFirst},
    {"boulevard", kTypeFirst | kNumberFirst}, {"cerrada", kTypeFirst}, {"privada", kTypeFirst}, {"prolongaci\xC3\xB3n", kTypeFirst}, {"rambla", kTypeFirst},
    {"carrer", kTypeFirst}, {"avinguda", kTypeFirst}, {"passeig", kTypeFirst}, {"pla\xC3\xA7""a", kTypeFirst}, {"cam\xC3\xAD", kTypeFirst},
    // Italian
    {"via", kTypeFirst}, {"viale", kTypeFirst}, {"piazza", kTypeFirst}, {"piazzale", kTypeFirst}, {"corso", kTypeFirst}, {"vicolo", kTypeFirst},
    {"strada", kTypeFirst}, {"lungomare", kTypeFirst}, {"salita", kTypeFirst}, {"borgo", kTypeFirst}, {"vico", kTypeFirst},
    // French, Belgian, Luxembourgish, Swiss: the number first in France, after the name in Belgium and Switzerland
    {"rue", kNumberFirst | kTypeFirst | kLowerOk}, {"avenue", kNumberFirst | kTypeFirst | kLowerOk | kEnglish}, {"bd", kNumberFirst | kTypeFirst | kAbbrev},
    {"place", kNumberFirst | kTypeFirst | kEnglish}, {"chemin", kNumberFirst | kTypeFirst | kLowerOk}, {"impasse", kNumberFirst | kTypeFirst | kLowerOk},
    {"all\xC3\xA9""e", kNumberFirst | kTypeFirst | kLowerOk}, {"allee", kNumberFirst | kTypeFirst | kLowerOk}, {"quai", kNumberFirst | kTypeFirst | kLowerOk},
    {"cours", kNumberFirst | kTypeFirst}, {"route", kNumberFirst | kTypeFirst}, {"passage", kNumberFirst | kTypeFirst},
    {"square", kNumberFirst | kTypeFirst | kEnglish}, {"sentier", kNumberFirst | kTypeFirst | kLowerOk}, {"voie", kNumberFirst | kTypeFirst | kLowerOk},
    {"cit\xC3\xA9", kNumberFirst | kTypeFirst}, {"esplanade", kNumberFirst | kTypeFirst}, {"rond-point", kNumberFirst | kTypeFirst},
    {"faubourg", kNumberFirst | kTypeFirst},
    // German
    {"platz", kTypeFirst},
    // Polish, Croatian, Slovenian, Serbian
    {"ul", kTypeFirst | kAbbrev}, {"ulica", kTypeFirst}, {"al", kTypeFirst | kAbbrev}, {"aleja", kTypeFirst}, {"aleje", kTypeFirst}, {"pl", kTypeFirst | kAbbrev},
    {"plac", kTypeFirst}, {"os", kTypeFirst | kAbbrev}, {"osiedle", kTypeFirst}, {"cesta", kTypeFirst}, {"trg", kTypeFirst},
    // Romanian
    {"strada", kTypeFirst}, {"str", kTypeFirst | kAbbrev}, {"bulevardul", kTypeFirst}, {"calea", kTypeFirst}, {"aleea", kTypeFirst},
    {"pia\xC8\x9B""a", kTypeFirst}, {"piata", kTypeFirst},
    // English, Irish
    {"street", kEnglish}, {"st", kEnglish | kAbbrev}, {"road", kEnglish}, {"rd", kEnglish | kAbbrev}, {"ave", kEnglish | kAbbrev}, {"lane", kEnglish},
    {"ln", kEnglish | kAbbrev}, {"drive", kEnglish}, {"dr", kEnglish | kAbbrev}, {"sq", kEnglish | kAbbrev}, {"park", kEnglish}, {"terrace", kEnglish},
    {"close", kEnglish}, {"court", kEnglish}, {"ct", kEnglish | kAbbrev}, {"way", kEnglish}, {"pl", kEnglish | kTypeFirst | kAbbrev}, {"crescent", kEnglish},
    {"gardens", kEnglish}, {"grove", kEnglish}, {"quay", kEnglish}, {"row", kEnglish}, {"hill", kEnglish}, {"blvd", kEnglish | kAbbrev},
    {"walk", kEnglish}, {"mews", kEnglish}, {"parade", kEnglish}, {"rise", kEnglish}, {"green", kEnglish},
    // boxes
    {"postfach", kNoName}, {"postbus", kNoName}, {"postboks", kNoName}, {"postbox", kNoName}, {"apartado", kNoName}, {"casilla", kNoName},
    {"caixa", kTypeFirst},
    // inside a name
    {"de", kParticle}, {"del", kParticle}, {"della", kParticle}, {"delle", kParticle}, {"dei", kParticle}, {"degli", kParticle}, {"di", kParticle},
    {"da", kParticle}, {"das", kParticle}, {"do", kParticle}, {"dos", kParticle}, {"du", kParticle}, {"des", kParticle}, {"la", kParticle},
    {"las", kParticle}, {"le", kParticle}, {"les", kParticle}, {"lo", kParticle}, {"los", kParticle}, {"el", kParticle}, {"e", kParticle},
    {"y", kParticle}, {"von", kParticle}, {"van", kParticle}, {"vom", kParticle}, {"zu", kParticle}, {"zur", kParticle}, {"der", kParticle},
    {"den", kParticle}, {"het", kParticle}, {"af", kParticle}, {"am", kParticle}, {"an", kParticle}, {"im", kParticle}, {"of", kParticle},
    {"the", kParticle}, {"g\xC3\xA9n\xC3\xA9ral", kParticle}, {"mar\xC3\xA9""chal", kParticle}, {"docteur", kParticle}, {"pr\xC3\xA9sident", kParticle},
    {"professeur", kParticle}, {"colonel", kParticle}, {"commandant", kParticle}, {"lieutenant", kParticle}, {"abb\xC3\xA9", kParticle},
    {"saint", kParticle}, {"sainte", kParticle},
    // before the house number
    {"no", kHash}, {"n\xC2\xBA", kHash}, {"n\xC2\xB0", kHash}, {"nr", kHash}, {"num", kHash}, {"n\xC3\xBAm", kHash}, {"numero", kHash},
    // after the house number
    {"apto", kComplement}, {"apt", kComplement}, {"apartamento", kComplement}, {"ap", kComplement}, {"sala", kComplement}, {"conj", kComplement},
    {"conjunto", kComplement}, {"bloco", kComplement}, {"bl", kComplement}, {"andar", kComplement}, {"piso", kComplement}, {"puerta", kComplement},
    {"pta", kComplement}, {"dpto", kComplement}, {"depto", kComplement}, {"oficina", kComplement}, {"ofic", kComplement}, {"int", kComplement},
    {"interior", kComplement}, {"lote", kComplement}, {"casa", kComplement}, {"torre", kComplement}, {"etage", kComplement}, {"etg", kComplement},
    {"stiege", kComplement}, {"top", kComplement}, {"t\xC3\xBCr", kComplement}, {"lgh", kComplement}, {"wohnung", kComplement}, {"whg", kComplement},
    {"apartment", kComplement}, {"flat", kComplement}, {"unit", kComplement}, {"suite", kComplement}, {"escalera", kComplement}, {"esc", kComplement},
    {"planta", kComplement}, {"local", kComplement}, {"loja", kComplement}, {"cj", kComplement},
};

// A word that ends a street name, written on its own ("Karl Johans gate") or as the end of one ("Hauptstra\xC3\x9F""e"). Lower case.
const char* const kSuffixes[] = {
    // German, Austrian, Swiss
    "stra\xC3\x9F""e", "strasse", "str", "gasse", "weg", "allee", "platz", "ring", "damm", "ufer", "chaussee", "steig", "pfad", "promenade",
    // Dutch, Flemish
    "straat", "laan", "plein", "gracht", "kade", "singel", "steeg", "dreef", "dijk", "kaai",
    // Danish
    "gade", "vej", "v\xC3\xA6nge", "v\xC3\xA6nget", "all\xC3\xA9", "plads", "torv", "str\xC3\xA6""de",
    // Norwegian
    "gate", "gata", "veien", "vegen", "veg", "vei", "plass", "torget", "torg", "bakken", "gaten", "brygge",
    // Swedish
    "gatan", "v\xC3\xA4gen", "v\xC3\xA4g", "gr\xC3\xA4nd", "backen", "stigen", "all\xC3\xA9n",
    // Finnish
    "katu", "kuja", "tie", "tori", "polku", "kaari", "puistikko", "ranta", "raitti",
    // Icelandic
    "vegur", "braut",
    // Hungarian
    "utca", "\xC3\xBAt", "t\xC3\xA9r", "k\xC3\xB6r\xC3\xBAt",
};

// Words that are a street only when written on their own after a name ("Hansa Ring 5", "Karl Johans gate 12"): at the end of a longer word they are
// too common in other words (engineering, navigate, delegate).
const char* const kAloneOnly[] = {"ring", "gate"};

bool HighByte(char c) { return static_cast<unsigned char>(c) >= 0x80; }
bool WordByte(char c) { return IsAlnum(c) || HighByte(c) || c == '\''; }

// A capital letter at `p`: ASCII, Latin-1 (A-grave to Thorn, not the multiplication sign) or Latin Extended-A, where the capitals are the even code
// points up to U+0137, the odd ones from U+0139 to U+0148, the even ones from U+014A to U+0177, and U+0178 to U+017E (odd).
bool UpperAt(const Scanner& s, std::size_t p) {
    const unsigned char c = static_cast<unsigned char>(s.At(p));
    if (c >= 'A' && c <= 'Z') return true;
    const unsigned char d = static_cast<unsigned char>(s.At(p + 1));
    if (c == 0xC3) return d >= 0x80 && d <= 0x9E && d != 0x97;
    if (c == 0xC4 || c == 0xC5) {
        if (d < 0x80 || d > 0xBF) return false;
        const unsigned cp = ((c & 0x1Fu) << 6) | (d & 0x3Fu);
        if (cp <= 0x137) return cp % 2 == 0;
        if (cp >= 0x139 && cp <= 0x148) return cp % 2 == 1;
        if (cp >= 0x14A && cp <= 0x177) return cp % 2 == 0;
        return cp == 0x178 || (cp >= 0x179 && cp <= 0x17E && cp % 2 == 1);
    }
    return false;
}

struct Entry { std::string_view word; unsigned kinds; };

const std::vector<Entry>& Table() {
    static const std::vector<Entry> table = [] {
        std::vector<Entry> t;
        for (const Word& w : kWords) {
            const auto same = std::find_if(t.begin(), t.end(), [&](const Entry& e) { return e.word == w.text; });
            if (same != t.end()) same->kinds |= w.kinds;
            else t.push_back({w.text, w.kinds});
        }
        std::sort(t.begin(), t.end(), [](const Entry& a, const Entry& b) { return a.word < b.word; });
        return t;
    }();
    return table;
}

unsigned KindsOf(std::string_view lower) {
    const std::vector<Entry>& t = Table();
    const auto it = std::lower_bound(t.begin(), t.end(), lower, [](const Entry& e, std::string_view w) { return e.word < w; });
    return it != t.end() && it->word == lower ? it->kinds : 0;
}

struct Tok {
    std::size_t b = 0, e = 0;
    unsigned kinds = 0;
    bool word = false, number = false, hash = false, upper = false, dot = false;
    std::string_view Text(const Scanner& s) const { return s.t.substr(b, e - b); }
};

// A house number: one to five digits, a letter or "bis" and "ter" after them, a second part after a dash or a slash (71-21, 12/4, 123-125), "s/n"
// for a house with no number.
bool ReadNumber(const Scanner& s, std::size_t q, Tok* t) {
    std::size_t p = q;
    std::size_t digits = 0;
    while (IsDigit(s.At(p)) && digits < 6) { ++p; ++digits; }
    if (digits > 5 || IsDigit(s.At(p))) return false;
    if (IsAlpha(s.At(p)) && !WordByte(s.At(p + 1))) ++p;
    else if ((s.t.substr(p, 3) == "bis" || s.t.substr(p, 3) == "ter") && !WordByte(s.At(p + 3))) p += 3;
    if ((s.At(p) == '-' || s.At(p) == '/') && IsDigit(s.At(p + 1))) {
        std::size_t r = p + 1, more = 0;
        while (IsDigit(s.At(r)) && more < 5) { ++r; ++more; }
        if (!IsDigit(s.At(r))) {
            p = r;
            if (IsAlpha(s.At(p)) && !WordByte(s.At(p + 1))) ++p;
        }
    }
    // the ordinal sign of "3\xC2\xBA", and not the start of a decimal number or a longer word
    if (s.At(p) == '\xC2' && (s.At(p + 1) == '\xBA' || s.At(p + 1) == '\xAA')) p += 2;
    if (WordByte(s.At(p)) || (s.At(p) == '.' && IsDigit(s.At(p + 1)))) return false;
    *t = Tok{};
    t->b = q;
    t->e = p;
    t->number = true;
    return true;
}

// The token that starts at `q`: a house number, a "#", or a word (letters, with an inner hyphen or apostrophe, and a final dot when it is short:
// an abbreviation).
bool ReadTok(const Scanner& s, std::size_t q, Tok* t) {
    const char c = s.At(q);
    if (IsDigit(c)) return ReadNumber(s, q, t);
    *t = Tok{};
    t->b = q;
    if (c == '#') { t->e = q + 1; t->hash = true; return true; }
    if ((c == 's' || c == 'S') && s.At(q + 1) == '/' && ToLower(s.At(q + 2)) == 'n' && !WordByte(s.At(q + 3))) {
        t->e = q + 3;
        t->number = true;
        return true;
    }
    if (!WordByte(c)) return false;
    std::size_t e = q;
    for (;;) {
        if (e - q > 48) return false;   // no street word is this long, and a run of hyphen-joined words must not be read again from each of its starts
        if (WordByte(s.At(e))) ++e;
        else if (s.At(e) == '-' && e > q && WordByte(s.At(e + 1))) ++e;
        else break;
    }
    bool slash = false;
    if (e - q == 1 && (c == 'c' || c == 'C') && s.At(e) == '/') { ++e; slash = true; }   // "C/ Mayor"
    else if (s.At(e) == '.' && e - q <= 5) { ++e; t->dot = true; }
    t->e = e;
    t->word = true;
    t->upper = UpperAt(s, q);
    const std::size_t len = e - q - (t->dot ? 1 : 0);
    if (len <= 24) {
        char lower[25];
        for (std::size_t k = 0; k < len; ++k) lower[k] = ToLower(s.t[q + k]);
        t->kinds = KindsOf(std::string_view(lower, len));
        // a short form in lower case is a word of the language ("av", "ul", "st") unless it has its dot or its slash
        if ((t->kinds & kAbbrev) && !t->upper && !t->dot && !slash) t->kinds = 0;
    }
    return true;
}

// The separator before the next token: one or two spaces, or a comma and the spaces after it. Returns where the next token starts, or 0.
std::size_t Gap(const Scanner& s, std::size_t p, bool* comma) {
    *comma = false;
    std::size_t q = p;
    if (s.At(q) == ',') { *comma = true; ++q; }
    std::size_t spaces = 0;
    while (s.At(q) == ' ' && spaces < 2) { ++q; ++spaces; }
    if (s.At(q) == ' ' || (!*comma && spaces == 0)) return 0;
    return q;
}

bool IsParticle(const Tok& t) { return t.word && (t.kinds & kParticle) && !t.upper; }
bool NameWord(const Tok& t) { return t.word && (t.upper || IsParticle(t)); }

// Does the word end a street name: on its own, or as the end of a longer one with at least three letters (four for a short ending) before it.
struct Suffix { std::string_view word; bool alone_only; };

const std::vector<Suffix>& SuffixesEndingIn(unsigned char last) {
    static const std::array<std::vector<Suffix>, 256> index = [] {
        std::array<std::vector<Suffix>, 256> a;
        for (const char* x : kSuffixes) {
            const std::string_view w = x;
            const bool alone = std::any_of(std::begin(kAloneOnly), std::end(kAloneOnly), [&](const char* o) { return w == o; });
            a[static_cast<unsigned char>(w.back())].push_back({w, alone});
        }
        return a;
    }();
    return index[last];
}
bool EndsStreetName(const Scanner& s, const Tok& t, bool alone_ok) {
    const std::size_t len = t.e - t.b - (t.dot ? 1 : 0);
    if (len == 0 || len > 40) return false;
    char lower[41];
    for (std::size_t k = 0; k < len; ++k) lower[k] = ToLower(s.t[t.b + k]);
    const std::string_view w(lower, len);
    for (const Suffix& x : SuffixesEndingIn(static_cast<unsigned char>(w.back()))) {
        if (w == x.word) { if (alone_ok) return true; continue; }
        if (x.alone_only) continue;
        const std::size_t stem = x.word.size() >= 4 ? 3 : 4;
        if (w.size() >= x.word.size() + stem && w.substr(w.size() - x.word.size()) == x.word) return true;
    }
    return false;
}

// --- after the house number -------------------------------------------------------------------------------------------------------------

// The unit after a complement word: one to four letters or digits ("12", "B", "3A").
std::size_t ReadUnit(const Scanner& s, std::size_t q) {
    std::size_t e = q;
    while (IsAlnum(s.At(e)) && e - q < 5) ++e;
    if (e == q || e - q > 4 || WordByte(s.At(e))) return 0;
    return e;
}

// "apto 12", "piso 3", "bloco B", and the floor and side of a Danish or Swedish address ("2. th", "3 tr").
std::size_t ReadUnits(const Scanner& s, std::size_t p) {
    for (int n = 0; n < 2; ++n) {
        bool comma = false;
        const std::size_t q = Gap(s, p, &comma);
        if (!q) break;
        Tok t;
        if (ReadTok(s, q, &t) && t.word && (t.kinds & kComplement)) {
            bool again = false;
            const std::size_t u = Gap(s, t.e, &again);
            const std::size_t ue = u && !again ? ReadUnit(s, u) : 0;
            if (!ue) break;
            p = ue;
            continue;
        }
        if (IsDigit(s.At(q)) && comma) {
            std::size_t e = q;
            while (IsDigit(s.At(e)) && e - q < 3) ++e;
            if (e - q > 2) break;
            if (s.At(e) == '.') ++e;
            if (s.At(e) == ' ') ++e;
            std::size_t w = e;
            while (IsAlpha(s.At(w)) && w - e < 4) ++w;
            const std::string_view side = s.t.substr(e, w - e);
            if (!(side == "th" || side == "tv" || side == "mf" || side == "tr" || side == "st") || WordByte(s.At(w))) break;
            p = w;
            continue;
        }
        break;
    }
    return p;
}

// --- the tail: postcode and place ---------------------------------------------------------------------------------------------------------

// The place that follows a postcode: one to four capitalised words (and the small words between them), the last of them capitalised.
std::size_t ReadPlace(const Scanner& s, std::size_t q) {
    std::size_t end = 0, p = q;
    for (int n = 0; n < 4; ++n) {
        Tok t;
        if (!ReadTok(s, p, &t) || !NameWord(t) || (t.dot && !t.upper)) break;
        if (t.upper) end = t.e;
        bool comma = false;
        const std::size_t next = Gap(s, t.e, &comma);
        if (!next || comma) break;
        p = next;
    }
    return end;
}

bool LabelWord(std::string_view w) {
    static const char* const kLabels[] = {"cep", "cp", "plz", "postnr", "postnummer", "postcode", "cap", "zip", "kod", "irsz"};
    for (const char* l : kLabels) if (w == l) return true;
    return false;
}

// A postcode at `q`, after an optional label ("CEP", "PLZ") and country prefix ("DK-", "D-"). Returns its end, or 0. `*sure` says the shape is one only a
// postcode has (01310-100, 1012 AB, 114 32); a plain run of four to seven digits is also a house number or a year, so it needs a place after it.
std::size_t ReadPostcode(const Scanner& s, std::size_t q, bool* sure) {
    std::size_t p = q;
    std::size_t w = p;
    while (IsAlpha(s.At(w)) && w - p < 11) ++w;
    if (w > p) {
        std::string lower;
        for (std::size_t k = p; k < w; ++k) lower.push_back(ToLower(s.t[k]));
        if (LabelWord(lower)) {
            p = w;
            if (s.At(p) == '.') ++p;
            if (s.At(p) == ':') ++p;
            while (s.At(p) == ' ') ++p;
        }
    }
    // country prefix: DK-2100, D-10115, NL-1012 AB
    if (IsUpper(s.At(p)) && s.At(p + 1) == '-' && IsDigit(s.At(p + 2))) p += 2;
    else if (IsUpper(s.At(p)) && IsUpper(s.At(p + 1)) && s.At(p + 2) == '-' && IsDigit(s.At(p + 3))) p += 3;
    const auto digits = [&](std::size_t from, std::size_t n) { return s.Digits(from, n); };
    const auto isolated = [&](std::size_t end) { return !WordByte(s.At(end)); };
    *sure = true;
    // Argentina, the CPA: a letter, four digits, three letters (C1043AAZ)
    if (IsUpper(s.At(p)) && digits(p + 1, 4) && IsUpper(s.At(p + 5)) && IsUpper(s.At(p + 6)) && IsUpper(s.At(p + 7)) && isolated(p + 8)) return p + 8;
    if (!IsDigit(s.At(p))) return 0;
    if (digits(p, 5) && s.At(p + 5) == '-' && digits(p + 6, 3) && isolated(p + 9)) return p + 9;   // Brazil, the CEP
    if (digits(p, 4) && s.At(p + 4) == '-' && digits(p + 5, 3) && isolated(p + 8)) return p + 8;   // Portugal
    if (digits(p, 2) && s.At(p + 2) == '-' && digits(p + 3, 3) && isolated(p + 6)) return p + 6;   // Poland
    if (digits(p, 4) && (s.At(p + 4) == ' ' || IsUpper(s.At(p + 4))) && !digits(p + 5, 1)) {       // the Netherlands
        const std::size_t l = p + 4 + (s.At(p + 4) == ' ' ? 1 : 0);
        if (IsUpper(s.At(l)) && IsUpper(s.At(l + 1)) && isolated(l + 2)) return l + 2;
    }
    if (digits(p, 3) && s.At(p + 3) == ' ' && digits(p + 4, 2) && isolated(p + 6)) return p + 6;   // Sweden, the Czech Republic, Slovakia
    *sure = false;
    std::size_t n = 0;
    while (IsDigit(s.At(p + n)) && n < 8) ++n;
    if (n >= 4 && n <= 7 && isolated(p + n)) return p + n;
    return 0;
}

// What may stand between two parts of the tail: a comma, a dash between spaces, a line break, or only a space (before a postcode).
std::size_t SegmentGap(const Scanner& s, std::size_t p, bool* plain) {
    *plain = false;
    std::size_t q = p;
    if (s.At(q) == ',') ++q;
    else if (s.At(q) == ' ' && s.At(q + 1) == '-' && s.At(q + 2) == ' ') q += 3;
    else if (s.At(q) == '\n') ++q;
    else if (s.At(q) == '\r' && s.At(q + 1) == '\n') q += 2;
    else if (s.At(q) == ' ') *plain = true;
    else return 0;
    while (s.At(q) == ' ') ++q;
    return q;
}

// Places and a postcode after the street: ", 01310-100 S\xC3\xA3o Paulo", " - Bela Vista, S\xC3\xA3o Paulo - SP, 01310-200", "\n10115 Berlin". Returns the end of the
// postcode (and of the place after it), or 0 when no postcode comes within a few parts.
std::size_t ReadTail(const Scanner& s, std::size_t p) {
    std::size_t q = p;
    for (int part = 0; part < 5; ++part) {
        bool plain = false;
        const std::size_t start = SegmentGap(s, q, &plain);
        if (!start) return 0;
        bool sure = false;
        if (const std::size_t pe = ReadPostcode(s, start, &sure)) {
            bool comma = false;
            const std::size_t gap = Gap(s, pe, &comma);
            const std::size_t place = gap && !comma ? ReadPlace(s, gap) : 0;
            if (place) return place;
            return sure ? pe : 0;
        }
        if (plain) return 0;
        const std::size_t place = ReadPlace(s, start);
        if (!place) return 0;
        q = place;
    }
    return 0;
}

std::size_t Finish(Scanner& s, std::size_t start, std::size_t end) {
    end = ReadUnits(s, end);
    Confidence conf = Confidence::kMedium;
    if (const std::size_t tail = ReadTail(s, end)) {
        end = tail;
        conf = Confidence::kStrong;
    }
    s.Add(start, end - start, Type::kAddress, conf);
    return end;
}

// --- the four shapes of a head --------------------------------------------------------------------------------------------------------------

// "Rua das Flores, 123", "Calle 45 # 12-34", "Via Roma 12", "ul. Marsza\xC5\x82kowska 12/4", "Postfach 1234": the word, the name, the number.
std::size_t MatchTypeFirst(Scanner& s, std::size_t i, const Tok& type) {
    std::size_t p = type.e;
    int names = 0;
    bool last_is_capital_word = false, hash = false;
    for (int k = 0; k < 9; ++k) {
        bool comma = false;
        const std::size_t q = Gap(s, p, &comma);
        Tok t;
        if (!q || !ReadTok(s, q, &t)) return 0;
        if (t.number) {
            const bool house = (k == 0 && (type.kinds & kNoName)) || (names > 0 && (hash || comma || last_is_capital_word));
            if (house) return Finish(s, i, t.e);
            if (comma) return 0;
            ++names;
            last_is_capital_word = false;
        } else if (t.hash) {
            if (names == 0) return 0;
            hash = true;
        } else if (t.word && (t.kinds & kHash) && names > 0 && !comma) {
            hash = true;
        } else if (NameWord(t) && !comma) {
            ++names;
            last_is_capital_word = t.upper;
        } else {
            return 0;
        }
        p = t.e;
    }
    return 0;
}

// "12 rue de la Paix", "12, avenue des Champs-\xC3\x89lys\xC3\xA9""es": the number, the word, the name. And "12 Main Street": the number, the name, the word.
std::size_t MatchNumberFirst(Scanner& s, std::size_t i, const Tok& number) {
    bool comma = false;
    std::size_t q = Gap(s, number.e, &comma);
    Tok t;
    if (!q || !ReadTok(s, q, &t) || !t.word) return 0;
    if (t.kinds & kNumberFirst) {
        std::size_t end = 0, p = t.e;
        int consumed = 0;
        for (int k = 0; k < 7; ++k) {
            bool c2 = false;
            q = Gap(s, p, &c2);
            Tok n;
            if (!q || c2 || !ReadTok(s, q, &n)) break;
            if (n.number) { if (consumed == 0) break; end = n.e; p = n.e; ++consumed; continue; }
            if (!NameWord(n) || (n.dot && !n.upper)) break;
            if (n.upper) end = n.e;
            p = n.e;
            ++consumed;
        }
        if (end) return Finish(s, i, end);
    }
    // the name, then a word that ends it
    if (comma || !(t.upper || IsParticle(t))) return 0;
    std::size_t p = t.e;
    bool capital = t.upper;
    for (int k = 0; k < 3; ++k) {
        bool c2 = false;
        q = Gap(s, p, &c2);
        Tok n;
        if (!q || c2 || !ReadTok(s, q, &n) || !n.word) return 0;
        if ((n.kinds & kEnglish) && capital) return Finish(s, i, n.e);
        if (!NameWord(n)) return 0;
        capital = capital || n.upper;
        p = n.e;
    }
    return 0;
}

// "Hauptstra\xC3\x9F""e 12", "Karl Johans gate 12", "Mannerheimintie 5", "Kalverstraat 92": the name ends in a word for a street, and the number follows.
std::size_t MatchSuffixStyle(Scanner& s, std::size_t i, const Tok& first) {
    Tok t = first;
    for (int k = 0; k < 4; ++k) {
        if (k > 0) {
            bool comma = false;
            const std::size_t q = Gap(s, t.e, &comma);
            if (!q || comma || !ReadTok(s, q, &t) || !t.word) return 0;
        }
        if (EndsStreetName(s, t, k > 0)) {
            bool comma = false;
            const std::size_t q = Gap(s, t.e, &comma);
            Tok n;
            if (q && ReadTok(s, q, &n) && n.number) return Finish(s, i, n.e);
            return 0;
        }
        if (!NameWord(t)) return 0;
    }
    return 0;
}

}  // namespace

std::size_t MatchAddress(Scanner& s, std::size_t i) {
    if (!IsDigit(s.t[i])) {
        // A street has a house number a few words on, so most of a text is refused here without reading a word of it
        if (s.NextDigit(i) > i + 96) return 0;
        // and in lower case only an abbreviation with its dot or slash, and the few French words that are written that way, can start one
        if (IsLower(s.t[i])) {
            std::size_t e = i;
            while (IsAlpha(s.At(e)) && e - i < 10) ++e;
            const std::string_view run = s.t.substr(i, e - i);
            static const std::string_view kPlain[] = {"rue", "chemin", "impasse", "allee", "quai", "boulevard", "avenue", "voie", "sentier"};
            static const std::string_view kDotted[] = {"av", "r", "tv", "estr", "rod", "qd", "cl", "cra", "kr", "avda", "pza", "ctra", "trv", "jr", "psje", "ul",
                                                       "al", "pl", "os", "str", "bd", "c"};
            const bool dotted = s.At(e) == '.' || s.At(e) == '/';
            const auto listed = [&](const std::string_view* first, const std::string_view* last) {
                return std::any_of(first, last, [&](std::string_view w) { return run.size() == w.size() && run == w; });
            };
            if (dotted ? !listed(std::begin(kDotted), std::end(kDotted)) : !listed(std::begin(kPlain), std::end(kPlain))) return 0;
        }
    }
    Tok t;
    if (!ReadTok(s, i, &t)) return 0;
    if (t.number) return MatchNumberFirst(s, i, t);
    if (!t.word) return 0;
    if (t.kinds & (kTypeFirst | kNoName)) {
        if (t.upper || (t.kinds & (kAbbrev | kLowerOk))) {
            if (const std::size_t e = MatchTypeFirst(s, i, t)) return e;
        }
    }
    return t.upper ? MatchSuffixStyle(s, i, t) : 0;
}

}  // namespace curblane::pii::detail
