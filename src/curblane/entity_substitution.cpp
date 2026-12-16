// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The stand-ins known to a conversation (SubstitutionMap), and what a person should know about a stand-in of each type
// (CaveatsFor). Always built: a host may hand curblane its own list of stand-ins (CheckContext::substitutions, Session), and
// `restore` puts the real values back, whether or not this build makes stand-ins itself (pii_surrogate.cpp).
#include <algorithm>
#include <unordered_set>

#include "curblane/features.h"
#include "entity_internal.h"
#if CURBLANE_HAS_PII
#include "pii_internal.h"
#endif

namespace curblane::entity {
namespace {

std::string Lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = detail::ToLower(c);
    return out;
}

// lower case, without spaces and hyphens: how values are compared
std::string Normalize(std::string_view v) {
    std::string s;
    for (char c : v) if (c != ' ' && c != '-') s.push_back(detail::ToLower(c));
    return s;
}

std::string OriginalKey(Type t, std::string_view original) {
    return std::to_string(static_cast<int>(t)) + ":" + Normalize(original);
}

}  // namespace

// --- caveats ----------------------------------------------------------------------------------------------------

std::vector<Caveat> CaveatsFor(Type type) {
    if (IsCustomType(type)) {   // an identifier the policy defined
        static const Caveat exact = {"exact-value", "The assistant sees a stand-in. A tool that needs the real value will fail unless the app puts the real one back."};
        static const Caveat derived = {"derived-details", "Whatever the real value tells (a department, a region, a date) is not available to the assistant; the stand-in only has its shape."};
        return {exact, derived};
    }
#if CURBLANE_HAS_PII   // the identifier table is part of the detector
    {
        bool embeds_birth = false;   // a national identifier from the table
        if (pii::detail::IsTableId(type, &embeds_birth)) {
            static const Caveat age = {"age-and-dates", "The assistant sees a stand-in whose embedded date of birth is not the real one, so answers about age may be wrong."};
            static const Caveat exact = {"exact-value", "The assistant sees a stand-in. A tool that needs the real value will fail unless the app puts the real one back."};
            static const Caveat derived = {"derived-details", "What can be read from the real value (country, region, sex, issuing authority) is not available to the assistant."};
            if (embeds_birth) return {age, exact, derived};
            return {exact, derived};
        }
    }
#endif
    static const Caveat kAge = {"age-and-dates",
                                "The assistant sees a stand-in date, so answers about age, birthdays or time since may be wrong."};
    static const Caveat kExact = {"exact-value",
                                  "The assistant sees a stand-in. A tool that needs the real value will fail unless the app puts the real one back."};
    static const Caveat kDerived = {"derived-details",
                                    "What can be read from the real value (country, bank, network, domain, sex) is not available to the assistant."};
    switch (type) {
        case Type::kDateOfBirth: case Type::kDate: case Type::kAge: return {kAge, kExact};
        case Type::kCpr: case Type::kPersonnummer: case Type::kHetu: case Type::kFnr: return {kAge, kExact, kDerived};
        case Type::kEmail: case Type::kPhoneNumber: case Type::kIban: case Type::kCreditCard: case Type::kCryptoWallet:
        case Type::kSsn: case Type::kNhs: case Type::kNino: case Type::kAbaRouting: return {kExact, kDerived};
        case Type::kPassport: return {kExact};
        case Type::kPerson: case Type::kAddress: case Type::kLocation: case Type::kOrganization: case Type::kNrp: return {kExact, kDerived};
        case Type::kIpAddress: case Type::kMacAddress: case Type::kUrl: case Type::kIdentifier: case Type::kEuVat: return {kExact, kDerived};
        default: break;
    }
    return {};
}

// --- the map ----------------------------------------------------------------------------------------------------

SubstitutionMap::SubstitutionMap(const std::vector<Substitution>& entries) {
    for (const Substitution& s : entries) Add(s);
}

SubstitutionMap SubstitutionMap::Over(const SubstitutionMap& base) {
    SubstitutionMap m;
    m.base_ = &base;
    return m;
}

namespace {

constexpr std::size_t kFilterBits = 1u << 18;   // 32 KB; a false positive only costs a bucket lookup

std::uint32_t Key4(const char* p) {
    std::uint32_t k = 0;
    for (int i = 0; i < 4; ++i) k |= static_cast<std::uint32_t>(static_cast<unsigned char>(p[i])) << (8 * i);
    return k;
}
std::size_t FilterSlot(std::uint32_t key) { return (key * 2654435761u) >> 14; }   // top 18 bits

// Hash of the first `len` bytes (FNV-1a), mixed with the length. A collision only costs a failed comparison.
std::uint64_t PrefixHash(const char* p, std::size_t len) {
    std::uint64_t h = 1469598103934665603ull ^ len;
    for (std::size_t i = 0; i < len; ++i) h = (h ^ static_cast<unsigned char>(p[i])) * 1099511628211ull;
    return h;
}
// The longest of 4, 8, 12, 16 that fits in `size` bytes (size >= 4).
std::size_t FileLength(std::size_t size) { return size >= 16 ? 16 : size / 4 * 4; }

// Below this many stand-ins one scan per stand-in is cheaper than visiting every position of the text.
constexpr std::size_t kIndexedFrom = 16;

}  // namespace

bool SubstitutionMap::Add(Substitution s) {
    if (s.original.empty() || s.surrogate.empty()) return false;
    std::string ok = OriginalKey(s.type, s.original), sk = Lower(s.surrogate);
    if (by_original_.count(ok) || by_surrogate_.count(sk)) return false;
    if (base_ && (base_->FindOriginal(s.type, s.original) || base_->FindSurrogate(s.surrogate))) return false;
    const std::size_t index = entries_.size();
    if (sk.size() >= 4) {
        const std::size_t len = FileLength(sk.size());
        by_prefix_[PrefixHash(sk.data(), len)].push_back(static_cast<std::uint32_t>(index));
        prefix_lengths_ |= 1u << (len / 4 - 1);
        if (prefix_filter_.empty()) prefix_filter_.assign(kFilterBits / 64, 0);
        const std::size_t slot = FilterSlot(Key4(sk.data()));
        prefix_filter_[slot / 64] |= std::uint64_t{1} << (slot % 64);
    } else {
        short_.push_back(static_cast<std::uint32_t>(index));
    }
    by_original_.emplace(std::move(ok), index);
    by_surrogate_.emplace(sk, index);
    surrogate_keys_.push_back(std::move(sk));
    entries_.push_back(std::move(s));
    return true;
}

const Substitution* SubstitutionMap::FindOriginal(Type type, std::string_view original) const {
    const auto it = by_original_.find(OriginalKey(type, original));
    if (it != by_original_.end()) return &entries_[it->second];
    return base_ ? base_->FindOriginal(type, original) : nullptr;
}

const Substitution* SubstitutionMap::FindSurrogate(std::string_view surrogate) const {
    const auto it = by_surrogate_.find(Lower(surrogate));
    if (it != by_surrogate_.end()) return &entries_[it->second];
    return base_ ? base_->FindSurrogate(surrogate) : nullptr;
}

namespace {

// Whole token: not glued to more letters or digits on a side where the needle itself has one.
bool WholeToken(std::string_view low, std::size_t at, const std::string& needle) {
    if (at > 0 && detail::IsAlnum(low[at - 1]) && detail::IsAlnum(needle.front())) return false;
    const std::size_t end = at + needle.size();
    if (end < low.size() && detail::IsAlnum(low[end]) && detail::IsAlnum(needle.back())) return false;
    return true;
}

}  // namespace

void SubstitutionMap::CollectHits(std::string_view low, std::vector<Hit>& out) const {
    if (base_) base_->CollectHits(low, out);
    if (entries_.empty()) return;
    const auto scan_one = [&](std::size_t e) {
        const std::string& needle = surrogate_keys_[e];
        for (std::size_t at = low.find(needle); at != std::string_view::npos; at = low.find(needle, at + 1))
            if (WholeToken(low, at, needle)) out.push_back({at, needle.size(), &entries_[e]});
    };
    if (entries_.size() < kIndexedFrom) {
        for (std::size_t e = 0; e < entries_.size(); ++e) scan_one(e);
        return;
    }
    for (std::uint32_t e : short_) scan_one(e);
    if (by_prefix_.empty() || low.size() < 4) return;
    for (std::size_t at = 0; at + 4 <= low.size(); ++at) {
        const std::size_t slot = FilterSlot(Key4(low.data() + at));
        if (!(prefix_filter_[slot / 64] >> (slot % 64) & 1)) continue;
        for (unsigned i = 0; i < 4; ++i) {
            const std::size_t len = 4 * (i + 1);
            if (!(prefix_lengths_ >> i & 1) || at + len > low.size()) continue;
            const auto it = by_prefix_.find(PrefixHash(low.data() + at, len));
            if (it == by_prefix_.end()) continue;
            for (std::uint32_t e : it->second) {
                const std::string& needle = surrogate_keys_[e];
                if (at + needle.size() <= low.size() && low.compare(at, needle.size(), needle) == 0 &&
                    WholeToken(low, at, needle))
                    out.push_back({at, needle.size(), &entries_[e]});
            }
        }
    }
}

// Every occurrence of a known surrogate as a whole token (not glued to more letters or digits), the longer one
// where two overlap, in order of position.
std::vector<SubstitutionMap::Hit> SubstitutionMap::FindHits(std::string_view text) const {
    std::vector<Hit> out;
    if (empty() || text.empty()) return out;
    const std::string low = Lower(text);
    std::vector<Hit> hits;
    CollectHits(low, hits);
    std::sort(hits.begin(), hits.end(), [](const Hit& a, const Hit& b) { return a.pos != b.pos ? a.pos < b.pos : a.len > b.len; });
    std::size_t last = 0;
    for (const Hit& h : hits) {
        if (h.pos < last) continue;   // inside a longer one already taken
        out.push_back(h);
        last = h.pos + h.len;
    }
    return out;
}

std::vector<std::pair<std::size_t, std::size_t>> SubstitutionMap::Spans(std::string_view text) const {
    std::vector<std::pair<std::size_t, std::size_t>> spans;
    for (const Hit& h : FindHits(text)) spans.emplace_back(h.pos, h.len);
    return spans;
}

std::string SubstitutionMap::Restore(std::string_view text, std::vector<Substitution>* used) const {
    return RestoreWith(text, used, false);
}

std::string SubstitutionMap::RestoreArgument(std::string_view text, std::vector<Substitution>* used) const {
    return RestoreWith(text, used, true);
}

std::string SubstitutionMap::RestoreWith(std::string_view text, std::vector<Substitution>* used, bool short_numbers_whole_only) const {
    const std::vector<Hit> hits = FindHits(text);
    if (hits.empty()) return std::string(text);
    std::string out;
    std::size_t last = 0;
    std::unordered_set<const Substitution*> seen;
    const auto trimmed_is = [&](const std::string& s) {
        std::size_t a = 0, b = text.size();
        while (a < b && (text[a] == ' ' || text[a] == '\t')) ++a;
        while (b > a && (text[b - 1] == ' ' || text[b - 1] == '\t')) --b;
        return text.substr(a, b - a) == s;
    };
    for (const Hit& h : hits) {
        if (short_numbers_whole_only) {
            const std::string& sur = h.entry->surrogate;
            bool digits = !sur.empty() && sur.size() <= 4;
            for (char c : sur) digits = digits && c >= '0' && c <= '9';
            if (digits && !trimmed_is(sur)) continue;   // left as the model wrote it
        }
        out.append(text.substr(last, h.pos - last));
        out += h.entry->original;
        last = h.pos + h.len;
        if (used && seen.insert(h.entry).second) used->push_back(*h.entry);
    }
    out.append(text.substr(last));
    return out;
}

}  // namespace curblane::entity
