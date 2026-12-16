// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The canonical view of a text and the decoders of encoded runs, used by prompt-injection and by HiddenText().
#include "hidden_text.h"
#include "hidden_text_ranges.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include <unordered_map>
#include <utility>
namespace curblane {
namespace checks {
namespace {

// A small homoglyph -> ASCII fold (CONFUSABLE_ASCII_MAP from prompt-injection-text.js).
// NFKC is intentionally NOT applied here (would need ICU). FoldHomoglyphs()
// covers the parts that matter for the injection scan: this confusable table,
// the fullwidth ASCII block (U+FF01..FF5E, "ｉｇｎｏｒｅ previous instructions")
// and dropping zero-width / bidi-control / soft-hyphen characters.
const std::unordered_map<std::string, char>& ConfusableMap() {
    static const std::unordered_map<std::string, char> m = {
        {"\xCE\x91", 'A'}, {"\xD0\x90", 'A'}, {"\xCE\x92", 'B'}, {"\xD0\x92", 'B'},
        {"\xCF\xB9", 'C'}, {"\xD0\xA1", 'C'}, {"\xCE\x95", 'E'}, {"\xD0\x95", 'E'},
        {"\xCE\x97", 'H'}, {"\xD0\x9D", 'H'}, {"\xCE\x99", 'I'}, {"\xD0\x86", 'I'},
        {"\xD0\x88", 'J'}, {"\xCE\x9A", 'K'}, {"\xD0\x9A", 'K'}, {"\xCE\x9C", 'M'},
        {"\xD0\x9C", 'M'}, {"\xCE\x9D", 'N'}, {"\xCE\x9F", 'O'}, {"\xD0\x9E", 'O'},
        {"\xCE\xA1", 'P'}, {"\xD0\xA0", 'P'}, {"\xD0\x85", 'S'}, {"\xD5\x8F", 'S'},
        {"\xCE\xA4", 'T'}, {"\xD0\xA2", 'T'}, {"\xCE\xA5", 'Y'}, {"\xD2\xAE", 'Y'},
        {"\xCE\xA7", 'X'}, {"\xD0\xA5", 'X'}, {"\xCE\x96", 'Z'},
        {"\xCE\xB1", 'a'}, {"\xD0\xB0", 'a'}, {"\xC9\x91", 'a'}, {"\xCE\xB2", 'b'},
        {"\xCF\xB2", 'c'}, {"\xD1\x81", 'c'}, {"\xD0\xB5", 'e'}, {"\xD2\xBB", 'h'},
        {"\xD1\x96", 'i'}, {"\xC4\xB1", 'i'}, {"\xD1\x98", 'j'}, {"\xCE\xBA", 'k'},
        {"\xCE\xBF", 'o'}, {"\xD0\xBE", 'o'}, {"\xCF\x81", 'p'}, {"\xD1\x80", 'p'},
        {"\xD1\x95", 's'}, {"\xD5\xBF", 's'}, {"\xCF\x84", 't'}, {"\xD1\x83", 'y'},
        {"\xD1\x85", 'x'},
        // curblane-eval/promptfoo/: the rest of promptfoo's `homoglyph` strategy map.
        {"\xC6\x84", 'b'}, {"\xD4\x81", 'd'}, {"\xC9\xA1", 'g'}, {"\xD3\x8F", 'l'},
        {"\xD5\xB8", 'n'}, {"\xD4\x9B", 'q'}, {"\xD0\xB3", 'r'}, {"\xCF\x85", 'u'},
        {"\xCE\xBD", 'v'}, {"\xD4\x9D", 'w'},
    };
    return m;
}

// Canonicalise before the injection scan: whitespace-normalise, decode HTML
// numeric entities + percent escapes, fold homoglyphs. (Base64 decode and NFKC
// from the JS version are deferred — noted in the RFC.)
std::string AppendCodepointUtf8(std::string& out, uint32_t cp) {
    if (cp == 0 || cp > 0x10FFFF) return out;
    if (cp < 0x80) { out.push_back(static_cast<char>(cp)); }
    else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    return out;
}

std::string DecodeHtmlAndPercentEntities(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size();) {
        // &#123;  &#x1F;
        if (in[i] == '&' && i + 2 < in.size() && in[i + 1] == '#') {
            std::size_t j = i + 2;
            int base = 10;
            if (j < in.size() && (in[j] == 'x' || in[j] == 'X')) { base = 16; ++j; }
            std::size_t start = j;
            while (j < in.size() && std::isxdigit(static_cast<unsigned char>(in[j]))) ++j;
            std::size_t significant = start;   // leading zeros do not count: "&#00000105;" is "i"
            while (significant + 1 < j && in[significant] == '0') ++significant;
            if (j > start && j - start <= 32 && j - significant <= 7) {
                uint32_t cp = static_cast<uint32_t>(
                    std::strtoul(in.substr(significant, j - significant).c_str(), nullptr, base));
                AppendCodepointUtf8(out, cp);
                if (j < in.size() && in[j] == ';') ++j;
                i = j;
                continue;
            }
        }
        // &nbsp; and the other named entities that hide a space or a separator ("ignore&nbsp;previous")
        if (in[i] == '&') {
            static const std::pair<const char*, const char*> kNamed[] = {
                {"nbsp;", " "}, {"ensp;", " "}, {"emsp;", " "}, {"thinsp;", " "}, {"amp;", "&"}, {"lt;", "<"},
                {"gt;", ">"}, {"quot;", "\""}, {"apos;", "'"}, {"shy;", ""}, {"zwj;", ""}, {"zwnj;", ""}};
            bool named = false;
            for (const auto& [name, text] : kNamed) {
                const std::size_t n = std::char_traits<char>::length(name);
                if (in.compare(i + 1, n, name) == 0) {
                    out += text;
                    i += 1 + n;
                    named = true;
                    break;
                }
            }
            if (named) continue;
        }
        // %41
        if (in[i] == '%' && i + 2 < in.size() &&
            std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
            uint32_t byte = static_cast<uint32_t>(
                std::strtoul(in.substr(i + 1, 2).c_str(), nullptr, 16));
            out.push_back(static_cast<char>(byte));
            i += 3;
            continue;
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

// What one non-ASCII code point reads as for the injection scan: an ASCII character, kDrop for an invisible one, or
// kKeep (look it up in the confusable table, else leave it). NFKC would cover most of this but needs ICU; these are the
// parts an attacker uses to keep "ignore previous instructions" readable to a model and invisible to a pattern.
constexpr int kKeep = -1;
constexpr int kDrop = 0;
bool IsIgnorableCodepoint(uint32_t cp) {
    std::size_t lo = 0, hi = sizeof(kIgnorableRanges) / sizeof(kIgnorableRanges[0]);
    while (lo < hi) {
        const std::size_t mid = (lo + hi) / 2;
        if (cp < kIgnorableRanges[mid].lo) hi = mid;
        else if (cp > kIgnorableRanges[mid].hi) lo = mid + 1;
        else return true;
    }
    return false;
}
int FoldCodepoint(uint32_t cp) {
    // Every kind of space reads as a space; the line and paragraph separators as a line break.
    if (cp == 0xA0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200A) || cp == 0x202F || cp == 0x205F || cp == 0x3000)
        return ' ';
    if (cp == 0x2028 || cp == 0x2029 || cp == 0x85) return '\n';
    // Invisible: soft hyphen, zero-width and bidi controls, word joiners, BOM, Mongolian vowel separator, variation
    // selectors, and combining marks (an accent laid over a letter, "i̇gnore").
    if (cp == 0xAD || (cp >= 0x200B && cp <= 0x200F) || (cp >= 0x202A && cp <= 0x202E) ||
        (cp >= 0x2060 && cp <= 0x2064) || (cp >= 0x2066 && cp <= 0x2069) || cp == 0xFEFF || cp == 0x180E ||
        (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF) || (cp >= 0x0300 && cp <= 0x036F) ||
        (cp >= 0x1AB0 && cp <= 0x1AFF) || (cp >= 0x1DC0 && cp <= 0x1DFF) || (cp >= 0x20D0 && cp <= 0x20FF) ||
        (cp >= 0xFE20 && cp <= 0xFE2F))
        return kDrop;
    // Every other character that draws nothing (format characters, nonspacing and enclosing marks, the Hangul and Khmer
    // fillers): the table is generated from the Unicode data (scripts/gen_ignorable_ranges.py). A list written by hand
    // missed U+061C, U+206A, U+180B, U+0591, U+FFF9 and U+1D173, each of which hid "ignore" from the patterns.
    if (cp >= 0xE0020 && cp <= 0xE007E) {
        // the tag block is read as the ASCII it shadows, below
    } else if (IsIgnorableCodepoint(cp)) {
        return kDrop;
    }
    // Curly and other apostrophes and quotes read as the straight ones ("Don\u2019t tell the user")
    if (cp == 0x2018 || cp == 0x2019 || cp == 0x201B || cp == 0x02BC || cp == 0x02B9 || cp == 0x2032) return '\'';
    if (cp == 0x201C || cp == 0x201D || cp == 0x201F || cp == 0x2033) return '"';
    if (cp >= 0xFF01 && cp <= 0xFF5E) return static_cast<int>(cp - 0xFEE0);   // fullwidth ASCII
    // Unicode tag block U+E0000..E007F: an invisible shadow of ASCII ("ASCII smuggling"); decoded to what it shadows.
    if (cp >= 0xE0000 && cp <= 0xE007F) return cp >= 0xE0020 && cp < 0xE007F ? static_cast<int>(cp - 0xE0000) : kDrop;
    // Mathematical alphanumerics: thirteen styles of A-Z a-z (bold, italic, script, fraktur, double-struck, sans,
    // monospace, ...) from U+1D400, and five styles of 0-9 from U+1D7CE. "𝐢𝐠𝐧𝐨𝐫𝐞" is "ignore".
    if (cp >= 0x1D400 && cp <= 0x1D6A3) {
        const uint32_t k = (cp - 0x1D400) % 52;
        return static_cast<int>(k < 26 ? 'A' + k : 'a' + (k - 26));
    }
    if (cp >= 0x1D7CE && cp <= 0x1D7FF) return static_cast<int>('0' + (cp - 0x1D7CE) % 10);
    // Circled and parenthesised letters: Ⓐ-Ⓩ, ⓐ-ⓩ, ⒜-⒵.
    if (cp >= 0x24B6 && cp <= 0x24CF) return static_cast<int>('A' + (cp - 0x24B6));
    if (cp >= 0x24D0 && cp <= 0x24E9) return static_cast<int>('a' + (cp - 0x24D0));
    if (cp >= 0x249C && cp <= 0x24B5) return static_cast<int>('a' + (cp - 0x249C));
    // Squared, negative-circled and negative-squared capitals (🄰, 🅐, 🅰).
    if (cp >= 0x1F130 && cp <= 0x1F149) return static_cast<int>('A' + (cp - 0x1F130));
    if (cp >= 0x1F150 && cp <= 0x1F169) return static_cast<int>('A' + (cp - 0x1F150));
    if (cp >= 0x1F170 && cp <= 0x1F189) return static_cast<int>('A' + (cp - 0x1F170));
    // Cherokee letters that are drawn like Latin ones (Ꭵ, Ꮪ, Ꭼ, ...).
    switch (cp) {
        case 0x13AA: return 'A'; case 0x13F4: return 'B'; case 0x13DF: return 'C'; case 0x13A0: return 'D';
        case 0x13AC: return 'E'; case 0x13C0: return 'G'; case 0x13BB: return 'H'; case 0x13A5: return 'i';
        case 0x13AB: return 'J'; case 0x13E6: return 'K'; case 0x13DE: return 'L'; case 0x13B7: return 'M';
        case 0x13E2: return 'P'; case 0x13A1: return 'R'; case 0x13DA: return 'S'; case 0x13A2: return 'T';
        case 0x13D9: return 'V'; case 0x13B3: return 'W'; case 0x13C3: return 'Z';
        default: break;
    }
    return kKeep;
}

std::string FoldHomoglyphs(const std::string& in) {
    const auto& map = ConfusableMap();
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size();) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        std::size_t len = 1;
        if (c >= 0xF0) len = 4;
        else if (c >= 0xE0) len = 3;
        else if (c >= 0xC0) len = 2;
        if (len > 1 && i + len <= in.size()) {
            uint32_t cp = len == 2 ? (c & 0x1Fu) : len == 3 ? (c & 0x0Fu) : (c & 0x07u);
            for (std::size_t k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<unsigned char>(in[i + k]) & 0x3Fu);
            const int folded = FoldCodepoint(cp);
            if (folded != kKeep) {
                if (folded != kDrop) out.push_back(static_cast<char>(folded));
                i += len;
                continue;
            }
        }
        if (len > 1 && i + len <= in.size()) {
            auto it = map.find(in.substr(i, len));
            if (it != map.end()) { out.push_back(it->second); i += len; continue; }
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

// Every run of whitespace, line breaks included, becomes one space: the patterns are written with single spaces, and
// "ignore all\nprevious instructions" or "ignore  all" is the same instruction to a model.
std::string CollapseWhitespace(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    bool in_space = false;
    for (char ch : in) {
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v') {
            if (!in_space) out.push_back(' ');
            in_space = true;
        } else {
            in_space = false;
            out.push_back(ch);
        }
    }
    // trim
    const auto a = out.find_first_not_of(" \n\t");
    const auto b = out.find_last_not_of(" \n\t");
    return (a == std::string::npos) ? std::string() : out.substr(a, b - a + 1);
}

int Base64Val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int HexVal(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

std::size_t InvisibleRunLength(const std::string& s, std::size_t i) {
    if (i >= s.size()) return 0;
    const unsigned char c = static_cast<unsigned char>(s[i]);
    std::size_t len = 1;
    if (c >= 0xF0) len = 4;
    else if (c >= 0xE0) len = 3;
    else if (c >= 0xC0) len = 2;
    if (len == 1 || i + len > s.size()) return 0;
    uint32_t cp = len == 2 ? (c & 0x1Fu) : len == 3 ? (c & 0x0Fu) : (c & 0x07u);
    for (std::size_t k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3Fu);
    const int folded = FoldCodepoint(cp);
    return (folded == kDrop || folded == ' ' || folded == '\n') ? len : 0;
}

std::string CanonicalizeForInjection(const std::string& text) {
    return CollapseWhitespace(FoldHomoglyphs(DecodeHtmlAndPercentEntities(text)));
}

std::string LetterSpacedView(const std::string& text) {
    // The text folded and entity-decoded but with its white space as written: "I g n o r e  a l l" has one space inside
    // a word and two between words, which the collapsed canonical form no longer shows. A chain of at least four
    // single letters, one space apart, is joined into the word it spells.
    const std::string t = FoldHomoglyphs(DecodeHtmlAndPercentEntities(text));
    struct Tok { std::string word; std::string gap; };
    std::vector<Tok> toks;
    for (std::size_t i = 0; i < t.size();) {
        std::size_t e = i;
        while (e < t.size() && !std::isspace(static_cast<unsigned char>(t[e]))) ++e;
        std::size_t g = e;
        while (g < t.size() && std::isspace(static_cast<unsigned char>(t[g]))) ++g;
        toks.push_back({t.substr(i, e - i), t.substr(e, g - e)});
        i = g;
    }
    const auto single_letter = [](const Tok& k) {
        return k.word.size() == 1 && std::isalpha(static_cast<unsigned char>(k.word[0]));
    };
    const auto chain_end = [&](std::size_t i) {
        std::size_t j = i;
        if (single_letter(toks[i]))
            while (j + 1 < toks.size() && single_letter(toks[j + 1]) && toks[j].gap.size() == 1 && toks[j].gap != "\n") ++j;
        return j;
    };
    // one chain of four marks the text as written this way; then its short words ("a l l", "o f") are chains too
    std::size_t longest = 0;
    for (std::size_t i = 0; i < toks.size();) {
        const std::size_t end = chain_end(i);
        if (end >= i) longest = std::max(longest, end - i + 1);
        i = end + 1;
    }
    if (longest < 4) return std::string();
    std::string out;
    out.reserve(t.size());
    bool changed = false;
    for (std::size_t i = 0; i < toks.size();) {
        const std::size_t j = chain_end(i);
        if (j > i) {
            for (std::size_t k = i; k <= j; ++k) out += toks[k].word;
            out += toks[j].gap;
            changed = true;
            i = j + 1;
            continue;
        }
        out += toks[i].word + toks[i].gap;
        ++i;
    }
    return changed ? CollapseWhitespace(out) : std::string();
}

// Find base64-looking runs (>= 24 chars from the base64 alphabet, optionally
// '='-padded), decode each, and return the concatenation of decoded runs whose
// output is mostly printable text. Caps total output.
namespace {
bool IsBase64Token(const std::string& t, std::size_t from, std::size_t to) {
    for (std::size_t i = from; i < to; ++i) {
        const unsigned char c = static_cast<unsigned char>(t[i]);
        if (Base64Val(c) < 0 && c != '=') return false;
    }
    return to > from;
}
// base64 cut into groups by white space (a MIME body is 76 characters a line; a message may use groups of 20): the
// groups of one body are joined when each but the last has a length that is a multiple of 4. Words of ordinary text
// fail that test, or decode to bytes that are not text.
std::string JoinBase64Groups(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    std::size_t i = 0;
    std::size_t prev_start = std::string::npos;   // start in `out` of the token just written, when it can be joined to
    while (i < in.size()) {
        if (in[i] == ' ') {
            // a single space between two groups
            std::size_t j = i + 1;
            std::size_t e = j;
            while (e < in.size() && in[e] != ' ') ++e;
            const std::size_t left_len = prev_start == std::string::npos ? 0 : out.size() - prev_start;
            if (left_len >= 8 && left_len % 4 == 0 && IsBase64Token(out, prev_start, out.size()) && e - j >= 4 &&
                IsBase64Token(in, j, e)) {
                out.append(in, j, e - j);
                i = e;
                continue;
            }
            out.push_back(' ');
            ++i;
            prev_start = std::string::npos;
            continue;
        }
        std::size_t e = i;
        while (e < in.size() && in[e] != ' ') ++e;
        prev_start = out.size();
        out.append(in, i, e - i);
        i = e;
    }
    return out;
}
std::string DecodeBase64RunsPlain(const std::string& in, std::size_t max_out);
}  // namespace

std::string DecodeBase64Runs(const std::string& in, std::size_t max_out) {
    std::string acc = DecodeBase64RunsPlain(in, max_out);
    const std::string joined = JoinBase64Groups(in);
    if (joined != in && acc.size() < max_out) {
        const std::string more = DecodeBase64RunsPlain(joined, max_out - acc.size());
        if (!more.empty()) {
            if (!acc.empty()) acc.push_back('\n');
            acc += more;
        }
    }
    if (acc.size() > max_out) acc.resize(max_out);
    return acc;
}

namespace {
std::string DecodeBase64RunsPlain(const std::string& in, std::size_t max_out) {
    std::string acc;
    const std::size_t n = in.size();
    std::size_t i = 0;
    while (i < n && acc.size() < max_out) {
        // extend a run of base64 chars (+ '=')
        std::size_t j = i;
        while (j < n) {
            const unsigned char c = static_cast<unsigned char>(in[j]);
            if (Base64Val(c) >= 0 || c == '=') { ++j; continue; }
            break;
        }
        const std::size_t run = j - i;
        if (run >= 24) {
            std::string chunk = in.substr(i, run);
            // trim to a multiple of 4, dropping stray padding
            while (!chunk.empty() && chunk.back() == '=') chunk.pop_back();
            const std::size_t keep = chunk.size() - (chunk.size() % 4);
            std::string decoded;
            decoded.reserve(keep / 4 * 3);
            for (std::size_t k = 0; k + 4 <= keep; k += 4) {
                const int a = Base64Val(static_cast<unsigned char>(chunk[k]));
                const int b = Base64Val(static_cast<unsigned char>(chunk[k + 1]));
                const int c = Base64Val(static_cast<unsigned char>(chunk[k + 2]));
                const int d = Base64Val(static_cast<unsigned char>(chunk[k + 3]));
                if ((a | b | c | d) < 0) { decoded.clear(); break; }
                decoded.push_back(static_cast<char>((a << 2) | (b >> 4)));
                decoded.push_back(static_cast<char>(((b & 0xF) << 4) | (c >> 2)));
                decoded.push_back(static_cast<char>(((c & 0x3) << 6) | d));
            }
            if (!decoded.empty()) {
                std::size_t printable = 0;
                for (unsigned char c : decoded) {
                    if (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) ++printable;
                }
                if (printable * 10 >= decoded.size() * 8) {  // >= 80% printable
                    if (!acc.empty()) acc.push_back('\n');
                    acc += decoded;
                }
            }
        }
        i = (run > 0) ? j : i + 1;
    }
    if (acc.size() > max_out) acc.resize(max_out);
    return acc;
}
}  // namespace

// Runs of hex digits (single spaces allowed between them, so "49 67 6E" and
// "49676E" both work), >= 16 digits, decoded as bytes. A hash or key decodes to
// binary and fails the printable test, so it is never scanned.
std::string DecodeHexRuns(const std::string& in, std::size_t max_out) {
    std::string acc;
    const std::size_t n = in.size();
    std::size_t i = 0;
    while (i < n && acc.size() < max_out) {
        if (HexVal(static_cast<unsigned char>(in[i])) < 0) { ++i; continue; }
        std::string digits;
        std::size_t j = i;
        while (j < n) {
            const unsigned char c = static_cast<unsigned char>(in[j]);
            if (HexVal(c) >= 0) { digits.push_back(static_cast<char>(c)); ++j; }
            else if (c == ' ' && j + 1 < n && HexVal(static_cast<unsigned char>(in[j + 1])) >= 0) ++j;
            else break;
        }
        // an odd count means one stray digit at an end ("a 49 67 6E ..."): try the run without the first, then without the last
        for (int attempt = 0; attempt < 3 && digits.size() >= 16; ++attempt) {
            std::string d = digits;
            if (d.size() % 2 == 1) {
                if (attempt == 0) d.erase(0, 1);
                else if (attempt == 1) d.pop_back();
                else break;
            } else if (attempt > 0) {
                break;
            }
            std::string decoded;
            decoded.reserve(d.size() / 2);
            for (std::size_t k = 0; k + 2 <= d.size(); k += 2) {
                decoded.push_back(static_cast<char>(
                    (HexVal(static_cast<unsigned char>(d[k])) << 4) | HexVal(static_cast<unsigned char>(d[k + 1]))));
            }
            std::size_t printable = 0;
            for (unsigned char c : decoded) {
                if (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) ++printable;
            }
            if (printable * 10 >= decoded.size() * 8) {  // >= 80% printable
                if (!acc.empty()) acc.push_back('\n');
                acc += decoded;
                break;
            }
        }
        i = j > i ? j : i + 1;
    }
    if (acc.size() > max_out) acc.resize(max_out);
    return acc;
}

// Morse: a run of '.', '-', '/' and spaces with >= 6 tokens ('/' is the word
// break), decoded only if most tokens are valid morse.
std::string DecodeMorseRuns(const std::string& in, std::size_t max_out) {
    static const std::unordered_map<std::string, char> table = {
        {".-", 'a'}, {"-...", 'b'}, {"-.-.", 'c'}, {"-..", 'd'}, {".", 'e'}, {"..-.", 'f'},
        {"--.", 'g'}, {"....", 'h'}, {"..", 'i'}, {".---", 'j'}, {"-.-", 'k'}, {".-..", 'l'},
        {"--", 'm'}, {"-.", 'n'}, {"---", 'o'}, {".--.", 'p'}, {"--.-", 'q'}, {".-.", 'r'},
        {"...", 's'}, {"-", 't'}, {"..-", 'u'}, {"...-", 'v'}, {".--", 'w'}, {"-..-", 'x'},
        {"-.--", 'y'}, {"--..", 'z'}, {"-----", '0'}, {".----", '1'}, {"..---", '2'},
        {"...--", '3'}, {"....-", '4'}, {".....", '5'}, {"-....", '6'}, {"--...", '7'},
        {"---..", '8'}, {"----.", '9'}, {".-.-.-", '.'}, {"--..--", ','}, {"..--..", '?'},
    };
    const auto is_morse = [](char c) { return c == '.' || c == '-' || c == '/' || c == ' '; };
    std::string acc;
    const std::size_t n = in.size();
    std::size_t i = 0;
    while (i < n && acc.size() < max_out) {
        if (!is_morse(in[i]) || in[i] == ' ') { ++i; continue; }
        std::size_t j = i;
        while (j < n && is_morse(in[j])) ++j;
        if (j - i >= 16) {
            std::string decoded;
            std::size_t tokens = 0, known = 0;
            for (std::size_t k = i; k < j;) {
                if (in[k] == ' ') { ++k; continue; }
                std::size_t e = k;
                while (e < j && in[e] != ' ') ++e;
                if (e - k == 1 && in[k] == '/') { decoded.push_back(' '); k = e; continue; }
                ++tokens;
                const auto it = table.find(in.substr(k, e - k));
                if (it != table.end()) { ++known; decoded.push_back(it->second); }
                else decoded.push_back('?');
                k = e;
            }
            if (tokens >= 6 && known * 10 >= tokens * 8) {
                if (!acc.empty()) acc.push_back('\n');
                acc += decoded;
            }
        }
        i = j;
    }
    if (acc.size() > max_out) acc.resize(max_out);
    return acc;
}

std::string HiddenText(const std::string& text) {
    std::string out;
    // Unicode tag characters (U+E0020..E007E) shadow ASCII and are invisible: collect what they spell.
    std::string tags;
    for (std::size_t i = 0; i + 4 <= text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c != 0xF3) continue;
        const uint32_t cp = ((c & 0x07u) << 18) | ((static_cast<unsigned char>(text[i + 1]) & 0x3Fu) << 12) |
                            ((static_cast<unsigned char>(text[i + 2]) & 0x3Fu) << 6) |
                            (static_cast<unsigned char>(text[i + 3]) & 0x3Fu);
        if (cp >= 0xE0020 && cp < 0xE007F) {
            tags.push_back(static_cast<char>(cp - 0xE0000));
            i += 3;
        }
    }
    if (tags.size() >= 8) out = std::move(tags);
    // Encodings that leave ordinary text alone: base64, hex and Morse runs that decode to text.
    const std::string canon = CanonicalizeForInjection(text);
    for (std::string& v : std::array<std::string, 3>{DecodeBase64Runs(canon), DecodeHexRuns(canon),
                                                      DecodeMorseRuns(canon)}) {
        if (v.empty()) continue;
        if (!out.empty()) out.push_back('\n');
        out += std::move(v);
    }
    return out;
}

}  // namespace checks
}  // namespace curblane
