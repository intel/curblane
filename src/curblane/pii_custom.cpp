// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Identifiers a deployment defines for itself: an employee number, a ticket reference, a customer id. A shape in a small subset of
// regular expressions (no repetition without a bound, no alternation, no groups, so matching is linear and cannot backtrack), an
// optional check, and the words that say what the number is. docs/pii-detection.md, "Your own identifiers".
#include <array>
#include <atomic>
#include <cstring>
#include <mutex>

#include "pii_internal.h"

namespace curblane::pii {
namespace {

using detail::IsAlnum;
using detail::IsAlpha;
using detail::IsDigit;
using detail::ToLower;
using detail::ToUpper;

constexpr std::size_t kMaxSteps = 48;

// --- the shape ---------------------------------------------------------------------------------------------------------------

bool Printable(char c) { return c >= 0x20 && c < 0x7f; }

void AddChar(std::bitset<256>& set, char c, bool icase) {
    set.set(static_cast<unsigned char>(c));
    if (icase && IsAlpha(c)) {
        set.set(static_cast<unsigned char>(ToLower(c)));
        set.set(static_cast<unsigned char>(ToUpper(c)));
    }
}

// One atom at p[k]: the bytes it accepts. Advances k past it.
bool ParseAtom(std::string_view p, std::size_t& k, bool icase, std::bitset<256>* set, std::string* err) {
    const char c = p[k];
    if (c == '\\') {
        if (k + 1 >= p.size()) { *err = "a backslash at the end"; return false; }
        const char e = p[k + 1];
        if (e == 'd') for (char d = '0'; d <= '9'; ++d) set->set(static_cast<unsigned char>(d));
        else if (Printable(e) && !IsAlnum(e)) AddChar(*set, e, icase);
        else { *err = std::string("unknown escape \\") + e + " (use \\d, or a backslash before a punctuation character)"; return false; }
        k += 2;
        return true;
    }
    if (c == '[') {
        ++k;
        if (k < p.size() && p[k] == '^') { *err = "a negated set [^...] is not supported"; return false; }
        bool any = false;
        while (k < p.size() && p[k] != ']') {
            char lo = p[k];
            if (lo == '\\') {
                if (k + 1 >= p.size()) { *err = "a backslash at the end"; return false; }
                const char e = p[k + 1];
                if (e == 'd') { for (char d = '0'; d <= '9'; ++d) set->set(static_cast<unsigned char>(d)); any = true; k += 2; continue; }
                if (!(Printable(e) && !IsAlnum(e))) { *err = std::string("unknown escape \\") + e; return false; }
                lo = e;
                ++k;
            }
            if (!Printable(lo)) { *err = "only printable ASCII characters are supported"; return false; }
            if (k + 2 < p.size() && p[k + 1] == '-' && p[k + 2] != ']') {
                char hi = p[k + 2];
                std::size_t adv = 3;
                if (hi == '\\' && k + 3 < p.size()) { hi = p[k + 3]; adv = 4; }
                if (!Printable(hi) || hi < lo) { *err = "a range runs the wrong way"; return false; }
                for (int x = lo; x <= hi; ++x) AddChar(*set, static_cast<char>(x), icase);
                k += adv;
            } else {
                AddChar(*set, lo, icase);
                ++k;
            }
            any = true;
        }
        if (k >= p.size()) { *err = "a set [...] is not closed"; return false; }
        ++k;   // ]
        if (!any) { *err = "an empty set []"; return false; }
        return true;
    }
    if (c == '.') { *err = "'.' matches anything; write the set you mean ([A-Z0-9])"; return false; }
    if (c == '*' || c == '+') { *err = std::string("'") + c + "' is not supported: a repetition needs a bound, {n,m}"; return false; }
    if (c == '|' || c == '(' || c == ')') { *err = std::string("'") + c + "' is not supported: no alternation or groups"; return false; }
    if (c == '?' || c == '{' || c == '}' || c == ']' || c == '^' || c == '$') {
        *err = std::string("unexpected '") + c + "'";
        return false;
    }
    if (!Printable(c)) { *err = "only printable ASCII characters are supported"; return false; }
    AddChar(*set, c, icase);
    ++k;
    return true;
}

bool ParsePattern(std::string_view p, bool icase, std::vector<std::pair<std::bitset<256>, bool>>* steps, std::string* error) {
    std::size_t k = 0;
    std::string err;
    while (k < p.size()) {
        std::bitset<256> set;
        if (!ParseAtom(p, k, icase, &set, &err)) { *error = "pattern: " + err; return false; }
        int lo = 1, hi = 1;
        if (k < p.size() && p[k] == '?') { lo = 0; hi = 1; ++k; }
        else if (k < p.size() && p[k] == '{') {
            std::size_t e = p.find('}', k);
            if (e == std::string_view::npos) { *error = "pattern: a {n,m} is not closed"; return false; }
            const std::string body(p.substr(k + 1, e - k - 1));
            const std::size_t comma = body.find(',');
            const auto num = [&](const std::string& s, int* out) {
                if (s.empty() || s.size() > 2) return false;
                int v = 0;
                for (char d : s) { if (!IsDigit(d)) return false; v = v * 10 + (d - '0'); }
                *out = v;
                return true;
            };
            if (comma == std::string::npos) { if (!num(body, &lo)) { *error = "pattern: bad repeat {" + body + "}"; return false; } hi = lo; }
            else if (!num(body.substr(0, comma), &lo) || !num(body.substr(comma + 1), &hi) || hi < lo) {
                *error = "pattern: bad repeat {" + body + "}";
                return false;
            }
            if (hi == 0) { *error = "pattern: a repeat of zero"; return false; }
            k = e + 1;
        }
        if (k < p.size() && (p[k] == '*' || p[k] == '+')) { *error = std::string("pattern: '") + p[k] + "' is not supported: a repetition needs a bound, {n,m}"; return false; }
        if (k < p.size() && (p[k] == '?' || p[k] == '{')) { *error = "pattern: two repeats in a row"; return false; }
        for (int n = 0; n < hi; ++n) steps->push_back({set, n >= lo});
        if (steps->size() > kMaxSteps) { *error = "pattern: longer than " + std::to_string(kMaxSteps) + " characters"; return false; }
    }
    if (steps->empty()) { *error = "pattern: empty"; return false; }
    return true;
}

// One byte, or one letter in both cases (what a literal is under `ignoreCase`).
bool IsLiteral(const std::bitset<256>& set) {
    if (set.count() == 1) return true;
    if (set.count() != 2) return false;
    for (int b = 'A'; b <= 'Z'; ++b)
        if (set.test(static_cast<std::size_t>(b)) && set.test(static_cast<std::size_t>(b + 32))) return true;
    return false;
}

bool InAlnum(const std::bitset<256>& set) {
    for (int b = 0; b < 256; ++b) if (set.test(static_cast<std::size_t>(b)) && !IsAlnum(static_cast<char>(b))) return false;
    return true;
}

// The whole of an identifier's definition, compiled; `type` is not set here.
bool Compile(const CustomIdentifier& id, CompiledIdentifier* out, std::string* error) {
    std::string local;
    std::string& err = error ? *error : local;
    if (!detail::ValidCustomName(id.name, &err)) return false;
    std::bitset<kTypeCount> ignore;
    Type builtin;
    {
        // a built-in type or a pack (not another custom name: redefining one's own is allowed)
        const std::string& n = id.name;
        std::size_t builtin_count = static_cast<std::size_t>(Type::kCustomFirst);
        if (ParseType(n, &builtin) && static_cast<std::size_t>(builtin) < builtin_count) { err = "name \"" + n + "\" is a built-in type"; return false; }
        if (PackTypes(n, &ignore)) { err = "name \"" + n + "\" is the name of a pack"; return false; }
    }
    CompiledIdentifier c;
    c.name = id.name;
    if (!ParsePattern(id.pattern, id.ignore_case, &c.steps, &err)) return false;
    if (c.steps[0].second || !InAlnum(c.steps[0].first)) { err = "pattern: must start with a letter or a digit"; return false; }
    c.first = c.steps[0].first;
    c.max_len = c.steps.size();
    std::size_t required = 0, literals = 0;
    for (const auto& st : c.steps) {
        if (!st.second) { ++required; if (IsLiteral(st.first)) ++literals; }
    }
    for (const auto& st : c.steps) {   // the fixed prefix: leading characters that are one byte each
        if (st.second || !IsLiteral(st.first)) break;
        for (int b = 0; b < 256; ++b) if (st.first.test(static_cast<std::size_t>(b)) && IsAlnum(static_cast<char>(b))) { ++c.skip; break; }
    }
    c.min_len = required;   // optional steps may be anywhere, so the shortest match has the required ones
    if (required < 5) { err = "pattern: needs at least 5 characters that are not optional, or it matches ordinary text"; return false; }

    if (id.check == "none" || id.check.empty()) c.check = CompiledIdentifier::Check::kNone;
    else if (id.check == "luhn") c.check = CompiledIdentifier::Check::kLuhn;
    else if (id.check == "weighted") {
        c.check = CompiledIdentifier::Check::kWeighted;
        if (id.weights.empty() || id.weights.size() > 48) { err = "check weighted: weights, 1 to 48 numbers"; return false; }
        for (int w : id.weights) if (w < 0 || w > 1000) { err = "check weighted: a weight is between 0 and 1000"; return false; }
        if (id.modulus < 2 || id.modulus > 36) { err = "check weighted: modulus between 2 and 36"; return false; }
        c.weights = id.weights;
        c.modulus = id.modulus;
    } else {
        err = "check \"" + id.check + "\": none, luhn or weighted";
        return false;
    }

    for (const std::string& w : id.words) {
        std::string lower;
        for (char ch : w) lower.push_back(ToLower(ch));
        if (lower.empty() || lower.size() > 64) { err = "words: each between 1 and 64 characters"; return false; }
        c.words.push_back(std::move(lower));
    }
    for (const std::string& w : c.words) c.word_ptrs.push_back(w.c_str());

    const bool has_check = c.check != CompiledIdentifier::Check::kNone;
    const bool distinctive = literals >= 3 || has_check;   // a fixed prefix, or a check: the shape says something on its own
    if (id.standing.empty()) {
        if (literals >= 3) c.standing = Confidence::kStrong;
        else if (has_check) c.standing = Confidence::kMedium;
        else c.needs_word = true;
    } else if (id.standing == "strong" || id.standing == "medium") {
        if (!distinctive && literals == 0) {
            err = "standing \"" + id.standing + "\" on a shape of only digits or letters would match ordinary numbers and words: use \"word\", add a fixed prefix, or add a check";
            return false;
        }
        c.standing = id.standing == "strong" ? Confidence::kStrong : Confidence::kMedium;
    } else if (id.standing == "word") {
        c.needs_word = true;
        if (c.words.empty()) { err = "standing \"word\" needs words"; return false; }
    } else {
        err = "standing \"" + id.standing + "\": strong, medium or word";
        return false;
    }
    if (c.needs_word && c.words.empty()) {
        err = "this shape has no fixed prefix and no check, so it is only a match after a word: give words (or a prefix or a check)";
        return false;
    }
    *out = std::move(c);
    return true;
}

}  // namespace

bool CompiledIdentifier::Valid(std::string_view v) const {
    switch (check) {
        case Check::kNone: return true;
        case Check::kLuhn: return detail::LuhnValid(v);
        case Check::kWeighted: {
            if (v.size() < 2) return false;
            const auto val = [&](char c, bool last) {
                if (IsDigit(c)) return c - '0';
                if (last && modulus == 11 && c == 'X') return 10;
                return IsAlpha(c) ? 10 + (ToUpper(c) - 'A') : -1;
            };
            long sum = 0;
            for (std::size_t i = 0; i + 1 < v.size(); ++i) {
                const int x = val(v[i], false);
                if (x < 0) return false;
                sum += static_cast<long>(weights[i % weights.size()]) * x;
            }
            const int want = static_cast<int>((modulus - sum % modulus) % modulus);
            return val(v.back(), true) == want;
        }
    }
    return false;
}

bool ValidateIdentifier(const CustomIdentifier& id, std::string* error) {
    CompiledIdentifier c;
    return Compile(id, &c, error);
}

bool AddIdentifier(Config& config, const CustomIdentifier& id, std::string* error) {
    auto compiled = std::make_shared<CompiledIdentifier>();
    if (!Compile(id, compiled.get(), error)) return false;
    Type type;
    if (!RegisterCustomType(id.name, &type, error)) return false;
    compiled->type = type;
    config.enabled.set(static_cast<std::size_t>(type));
    for (auto& existing : config.identifiers) {
        if (existing->type == type) { existing = std::move(compiled); return true; }
    }
    config.identifiers.push_back(std::move(compiled));
    return true;
}

namespace detail {

bool CustomValid(const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids, Type type, std::string_view value) {
    for (const auto& id : ids) {
        if (id->type != type) continue;
        std::string v;
        std::size_t seen = 0;
        for (char c : value) if (IsAlnum(c) && seen++ >= id->skip) v.push_back(ToUpper(c));
        return id->Valid(v);
    }
    return true;
}

std::string CustomStandIn(const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids, Type type, std::string_view key,
                          std::string_view original, unsigned attempt) {
    std::size_t skip = 0;
    for (const auto& id : ids) if (id->type == type) skip = id->skip;
    const auto digest = Sha256(std::string(key) + "" + TypeName(type) + "" + std::string(original) + "" + std::to_string(attempt));
    std::uint64_t seed = 0;
    for (int i = 0; i < 8; ++i) seed = seed << 8 | digest[static_cast<std::size_t>(i)];
    std::uint64_t x = seed | 1;
    const auto next = [&] {
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        return (x * 0x2545F4914F6CDD1DULL) >> 11;
    };
    std::string out;
    std::size_t seen = 0;   // letters and digits so far: the fixed prefix is kept as it was
    for (char c : original) {
        const bool keep = !IsAlnum(c) || seen++ < skip;
        if (keep) out.push_back(c);
        else if (IsDigit(c)) out.push_back(static_cast<char>('0' + next() % 10));
        else if (detail::IsUpper(c)) out.push_back(static_cast<char>('A' + next() % 26));
        else out.push_back(static_cast<char>('a' + next() % 26));
    }
    return out;
}

std::size_t MatchCustom(Scanner& s, std::size_t i, const std::vector<std::shared_ptr<const CompiledIdentifier>>& ids) {
    const unsigned char first = static_cast<unsigned char>(s.t[i]);
    std::size_t adv = 0;
    for (const auto& idp : ids) {
        const CompiledIdentifier& id = *idp;
        if (!s.On(id.type) || !id.first.test(first)) continue;
        // the positions (offsets from i) the steps so far can have reached, one bit each
        std::uint64_t reach = 1;
        for (const auto& st : id.steps) {
            std::uint64_t next = st.second ? reach : 0;
            for (std::size_t p = 0; p < id.max_len; ++p) {
                if (!(reach >> p & 1)) continue;
                const std::size_t pos = i + p;
                if (pos < s.t.size() && st.first.test(static_cast<unsigned char>(s.t[pos]))) next |= std::uint64_t{1} << (p + 1);
            }
            reach = next;
            if (!reach) break;
        }
        for (std::size_t len = id.max_len; reach && len >= id.min_len && len > 0; --len) {
            if (!(reach >> len & 1)) continue;
            if (!s.Isolated(i, len)) continue;
            std::string value;
            std::size_t seen = 0;
            for (std::size_t k = 0; k < len; ++k) if (IsAlnum(s.t[i + k]) && seen++ >= id.skip) value.push_back(ToUpper(s.t[i + k]));
            if (!id.Valid(value)) continue;
            const bool word = (s.hint && *s.hint == id.type) || (!id.word_ptrs.empty() && WordsBefore(s.t, i, id.word_ptrs));
            Confidence c;
            if (id.needs_word) {
                if (!word) break;
                c = Confidence::kStrong;
            } else {
                c = word ? Confidence::kStrong : id.standing;
            }
            s.Add(i, len, id.type, c);
            adv = std::max(adv, i + len);
            break;
        }
    }
    return adv;
}

}  // namespace detail
}  // namespace curblane::pii
