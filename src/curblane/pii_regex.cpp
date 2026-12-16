// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Rules a deployment defines with a full regular expression: `checks.pii.regexes`, and what Presidio's custom recognizers become
// (scripts/presidio_import.py). The pattern runs on the linear-time matcher in safe_regex.cpp, so a pattern cannot make a scan run
// long. Compare pii_custom.cpp: an identifier there is a bounded shape with a check digit and a stand-in made from its shape; a rule
// here is any pattern and has the placeholder (or a shape-keeping stand-in) and no check.
#include <algorithm>
#include <memory>

#include "pii_internal.h"

namespace curblane::pii {
namespace {

using detail::ToLower;

constexpr std::size_t kMaxPattern = 4096;
constexpr std::size_t kWindow = 32 * 1024;    // bytes given to the matcher at once
constexpr std::size_t kOverlap = 2 * 1024;    // the next piece starts this far back, so a match across the cut is whole in one
constexpr std::size_t kContext = 16;          // bytes before a piece's first kept position, so `\b` and `^` see their neighbour
constexpr std::size_t kMaxMatchesPerRule = 10000;

// Ordinary text. A pattern that finds something in it would flood a policy with findings, so it must say "word" and be
// gated on a word before it.
constexpr const char* kOrdinary[] = {
    "Please send the report by Friday. The meeting is at 10:30 on 5 May 2025 in room 12.",
    "Version 2.4.1 was released and 300 people attended. Total: $1,250.00 (about 15%).",
    "Chapter 3, page 47, line 8. OK, see the TODO list and the README for details.",
    "Hello world, this is a plain sentence with a few words, some Capitals and a number like 42.",
};

bool Compile(const CustomRegex& r, std::shared_ptr<CompiledRegex>* out, std::string* error) {
    std::string local;
    std::string& err = error ? *error : local;
    if (!detail::ValidCustomName(r.name, &err)) return false;
    {
        Type builtin;
        std::bitset<kTypeCount> ignore;
        if (ParseType(r.name, &builtin) && static_cast<std::size_t>(builtin) < static_cast<std::size_t>(Type::kCustomFirst)) {
            err = "name \"" + r.name + "\" is a built-in type";
            return false;
        }
        if (PackTypes(r.name, &ignore)) { err = "name \"" + r.name + "\" is the name of a pack"; return false; }
    }
    if (r.pattern.empty()) { err = "pattern: empty"; return false; }
    if (r.pattern.size() > kMaxPattern) { err = "pattern: longer than " + std::to_string(kMaxPattern) + " characters"; return false; }
    ::curblane::detail::SafeRegex::Options o;
    o.ignore_case = r.ignore_case;
    o.dot_all = r.dot_all;
    o.multiline = r.multiline;
    auto c = std::make_shared<CompiledRegex>(r.pattern, o);
    if (c->re.status() != ::curblane::detail::SafeRegex::Status::kOk) {
        err = "pattern: " + c->re.error() + (c->re.status() == ::curblane::detail::SafeRegex::Status::kUnsupported
                                                 ? " is not supported (lookahead, lookbehind, backreferences and \\p{...} are left out so that a match cannot backtrack)"
                                                 : "");
        return false;
    }
    if (c->re.Search("") == ::curblane::detail::SafeRegex::Result::kMatch) { err = "pattern: matches an empty text, so it would match everywhere"; return false; }
    c->name = r.name;

    for (const std::string& w : r.words) {
        std::string lower;
        for (char ch : w) lower.push_back(ToLower(ch));
        if (lower.empty() || lower.size() > 64) { err = "words: each between 1 and 64 characters"; return false; }
        c->words.push_back(std::move(lower));
    }
    for (const std::string& w : c->words) c->word_ptrs.push_back(w.c_str());

    if (r.standing.empty() || r.standing == "medium") c->standing = Confidence::kMedium;
    else if (r.standing == "strong") c->standing = Confidence::kStrong;
    else if (r.standing == "weak") c->standing = Confidence::kWeak;
    else if (r.standing == "word") {
        c->needs_word = true;
        if (c->words.empty()) { err = "standing \"word\" needs words"; return false; }
    } else {
        err = "standing \"" + r.standing + "\": strong, medium, weak or word";
        return false;
    }
    if (!c->needs_word) {
        for (const char* text : kOrdinary) {
            std::vector<::curblane::detail::SafeRegex::Match> found;
            if (c->re.FindAll(text, &found, 1) == ::curblane::detail::SafeRegex::Result::kMatch) {
                const std::string seen(text + found[0].begin, found[0].end - found[0].begin);
                err = "pattern: also matches ordinary text (\"" + seen + "\"), so it would flag it. Make it narrower, or give words and standing \"word\"";
                return false;
            }
        }
    }
    *out = std::move(c);
    return true;
}

}  // namespace

bool ValidateRegex(const CustomRegex& rule, std::string* error) {
    std::shared_ptr<CompiledRegex> c;
    return Compile(rule, &c, error);
}

bool AddRegex(Config& config, CustomRegex rule, std::string* error) {
    std::shared_ptr<CompiledRegex> compiled;
    if (!Compile(rule, &compiled, error)) return false;
    Type type;
    if (!RegisterCustomType(rule.name, &type, error)) return false;
    compiled->type = type;
    config.enabled.set(static_cast<std::size_t>(type));
    for (auto& existing : config.regexes) {
        if (existing->type == type) { existing = std::move(compiled); return true; }
    }
    config.regexes.push_back(std::move(compiled));
    return true;
}

namespace detail {

void ScanRegexes(std::string_view text, const std::bitset<kTypeCount>& enabled,
                 const std::vector<std::shared_ptr<const CompiledRegex>>& rules, std::vector<Match>& out, bool* incomplete) {
    using Matcher = ::curblane::detail::SafeRegex;
    const auto boundary = [&](std::size_t at) {   // the nearest character start at or after `at`
        while (at < text.size() && (static_cast<unsigned char>(text[at]) & 0xC0) == 0x80) ++at;
        return at;
    };
    for (const auto& rule : rules) {
        if (!enabled.test(static_cast<std::size_t>(rule->type))) continue;
        std::size_t kept = 0, cut = 0;
        while (true) {
            const std::size_t ps = boundary(cut > kContext ? cut - kContext : 0);
            const std::size_t pe = std::min(text.size(), boundary(ps + kWindow));
            const bool last = pe >= text.size();
            const std::size_t next_cut = last ? text.size() : std::max(cut + 1, boundary(pe - kOverlap));
            std::vector<Matcher::Match> found;
            const auto result = rule->re.FindAll(std::string(text.substr(ps, pe - ps)), &found);
            if (result == Matcher::Result::kTooLong && incomplete) *incomplete = true;
            for (const Matcher::Match& m : found) {
                const std::size_t pos = ps + m.begin;
                if (pos < cut || (!last && pos >= next_cut)) continue;
                const std::size_t len = m.end - m.begin;
                const bool word = !rule->word_ptrs.empty() && WordsBefore(text, pos, rule->word_ptrs);
                Confidence c;
                if (rule->needs_word) {
                    if (!word) continue;
                    c = Confidence::kStrong;
                } else {
                    c = word ? Confidence::kStrong : rule->standing;
                }
                out.push_back({pos, len, rule->type, c});
                if (++kept >= kMaxMatchesPerRule) break;
            }
            if (last || kept >= kMaxMatchesPerRule) break;
            cut = next_cut;
        }
    }
}

}  // namespace detail
}  // namespace curblane::pii
