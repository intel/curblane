// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/pii.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <unordered_set>
#include <utility>

#include "pii_internal.h"

namespace curblane::pii {
namespace {

bool IEquals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) if (detail::ToLower(a[i]) != detail::ToLower(b[i])) return false;
    return true;
}

std::bitset<kTypeCount> Bit(Type t) { return std::bitset<kTypeCount>(1) << static_cast<std::size_t>(t); }

// lower case, with spaces and hyphens removed: how values are compared against the allow-list and hashed
std::string Normalize(std::string_view v) {
    std::string s;
    for (char c : v) if (c != ' ' && c != '-') s.push_back(detail::ToLower(c));
    return s;
}

std::string Tag(Type t) {
    std::string tag = "{";
    for (const char* p = TypeName(t); *p; ++p) tag.push_back(detail::ToUpper(*p));
    return tag;
}

std::string Mask(std::string_view v, const Operator& op) {
    std::size_t remaining = 0;
    for (char c : v) remaining += detail::IsAlnum(c) || static_cast<unsigned char>(c) >= 0xC0;
    const std::size_t keep = static_cast<std::size_t>(std::max(op.keep, 0));
    std::string out;
    bool keep_character = false;
    for (std::size_t i = 0; i < v.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(v[i]);
        if (c >= 0x80 && c < 0xC0) {
            if (keep_character) out.push_back(v[i]);
            continue;
        }
        if (!(detail::IsAlnum(v[i]) || c >= 0xC0)) {
            keep_character = false;
            out.push_back(v[i]);
            continue;
        }
        if (remaining > 0) --remaining;
        keep_character = remaining < keep;
        if (keep_character)
            out.push_back(v[i]);
        else out.push_back(op.mask_char);
    }
    return out;
}

std::string HashTag(Type t, std::string_view v, const Operator& op) {
    const auto digest = detail::Sha256(op.salt + Normalize(v));
    char hex[9];
    std::snprintf(hex, sizeof(hex), "%02x%02x%02x%02x", digest[0], digest[1], digest[2], digest[3]);
    return Tag(t) + "#" + hex + "}";
}

}  // namespace

std::bitset<kTypeCount> DefaultTypes() {
    return Bit(Type::kEmail) | Bit(Type::kPhoneNumber) | Bit(Type::kSsn) | Bit(Type::kIban) | Bit(Type::kCreditCard) |
           Bit(Type::kCpr) | Bit(Type::kDateOfBirth) | Bit(Type::kPassport) | Bit(Type::kCryptoWallet);
}

int PrivacyLevel(Type t) {
    // The four levels of docs/privacy-levels.md. Level 1 (tastes, habits, tone) is never personal data here, so no type has it.
    static const struct { const char* name; int level; } kLevels[] = {
        // 4: usable the moment it is read; zero retention
        {"Credential", 4}, {"BusinessSecret", 4},
        // 3: harm if it leaks
        {"SSN", 3}, {"IBAN", 3}, {"CreditCard", 3}, {"Passport", 3}, {"CryptoWallet", 3}, {"ABA", 3}, {"NHS", 3}, {"NINO", 3},
        {"CPR", 3}, {"Personnummer", 3}, {"HETU", 3}, {"FNR", 3}, {"GpsCoordinate", 3}, {"Nrp", 3}, {"HealthInfo", 3},
        {"FinancialInfo", 3}, {"Itinerary", 3}, {"LegalRecord", 3},
        // 2: identifies or locates a person
        {"Person", 2}, {"Address", 2}, {"Organization", 2}, {"Email", 2}, {"PhoneNumber", 2}, {"DateOfBirth", 2}, {"IPAddress", 2},
        {"MACAddress", 2}, {"Identifier", 2}, {"Relationship", 2}, {"Age", 2}, {"Imei", 2}, {"Vin", 2},
    };
    const char* name = TypeName(t);
    if (!name || !*name) return 0;   // a custom slot nobody has named
    for (const auto& e : kLevels) if (IEquals(name, e.name)) return e.level;
    if (detail::TableTypes().test(static_cast<std::size_t>(t))) return 3;   // the national identifiers and tax numbers
    return 0;
}

bool PackTypes(std::string_view name, std::bitset<kTypeCount>* out) {
    if (IEquals(name, "default")) { *out = DefaultTypes(); return true; }
    // "pl2", "pl3", "pl4": every type at that level or above, so a policy says how far up from the bottom it protects
    if (name.size() == 3 && (name[0] == 'p' || name[0] == 'P') && (name[1] == 'l' || name[1] == 'L') && name[2] >= '2' && name[2] <= '4') {
        const int floor = name[2] - '0';
        out->reset();
        for (std::size_t i = 0; i < kTypeCount; ++i)
            if (PrivacyLevel(static_cast<Type>(i)) >= floor) out->set(i);
        return true;
    }
    if (IEquals(name, "all")) { out->set(); out->reset(static_cast<std::size_t>(Type::kDate)); out->reset(static_cast<std::size_t>(Type::kAge)); return true; }   // a date and an age are not identifiers: "dates" and "ages" ask for them
    // The older packs name types the table does not know (CPR, NHS, SSN, ...); a country in the table adds to them (the "us" pack has the SSN
    // and the routing number as well as the ITIN, the NPI and the Medicare identifier).
    std::bitset<kTypeCount> older;
    bool is_older = true;
    if (IEquals(name, "nordic")) older = Bit(Type::kCpr) | Bit(Type::kPersonnummer) | Bit(Type::kHetu) | Bit(Type::kFnr);
    else if (IEquals(name, "uk")) older = Bit(Type::kNhs) | Bit(Type::kNino);
    else if (IEquals(name, "us")) older = Bit(Type::kSsn) | Bit(Type::kAbaRouting);
    else if (IEquals(name, "dk")) older = Bit(Type::kCpr);
    else if (IEquals(name, "se")) older = Bit(Type::kPersonnummer);
    else if (IEquals(name, "fi")) older = Bit(Type::kHetu);
    else if (IEquals(name, "no")) older = Bit(Type::kFnr);
    else if (IEquals(name, "labelled")) { *out = Bit(Type::kIdentifier); return true; }
    else if (IEquals(name, "dates")) { *out = Bit(Type::kDate); return true; }
    else if (IEquals(name, "vat")) { *out = Bit(Type::kEuVat) | Bit(Type::kDeVatId) | Bit(Type::kItVat); return true; }
    else if (IEquals(name, "ages")) { *out = Bit(Type::kAge); return true; }
    else if (IEquals(name, "devices")) { *out = Bit(Type::kImei) | Bit(Type::kVin); return true; }
    else if (IEquals(name, "geo")) { *out = Bit(Type::kGpsCoordinate); return true; }
    else if (IEquals(name, "names")) { *out = Bit(Type::kPerson) | Bit(Type::kAddress); return true; }
    else if (IEquals(name, "network")) { *out = Bit(Type::kIpAddress) | Bit(Type::kMacAddress) | Bit(Type::kUrl); return true; }
    else is_older = false;
    // the identifier table's own packs ("eu", "gdpr", "english", "cn", ...), which add to the older ones where they overlap
    std::bitset<kTypeCount> table;
    const bool in_table = detail::TablePack(name, &table);
    if (!is_older && !in_table) return false;
    if (in_table) {
        if (IEquals(name, "eu") || IEquals(name, "gdpr")) table |= Bit(Type::kEuVat) | Bit(Type::kCpr) | Bit(Type::kPersonnummer) | Bit(Type::kHetu);
        if (IEquals(name, "gdpr")) table |= Bit(Type::kFnr) | Bit(Type::kNhs) | Bit(Type::kNino) | Bit(Type::kIban);
        if (IEquals(name, "english")) table |= Bit(Type::kSsn) | Bit(Type::kNhs) | Bit(Type::kNino) | Bit(Type::kAbaRouting);
    }
    *out = older | table;
    return true;
}

Config::Config() : enabled(DefaultTypes()) {}

std::string NormalizeRegion(std::string_view tag) {
    // a country is two upper-case letters ("BR"), or the last two letters of a locale tag ("pt-BR", "pt_br"); a bare lower-case "pt" or "in"
    // is a language, not a country
    std::string region;
    if (tag.size() == 2 && detail::IsUpper(tag[0]) && detail::IsUpper(tag[1])) region = std::string(tag);
    else if (tag.size() >= 4 && (tag[tag.size() - 3] == '-' || tag[tag.size() - 3] == '_') && detail::IsAlpha(tag[tag.size() - 2]) &&
             detail::IsAlpha(tag[tag.size() - 1]))
        region = std::string(tag.substr(tag.size() - 2));
    else return {};
    for (char& c : region) c = detail::ToUpper(c);
    return region;
}

std::vector<std::string> PacksForRegion(std::string_view tag) {
    const std::string r = NormalizeRegion(tag);
    if (r.empty()) return {};
    static const char* const kGdpr[] = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU",
                                        "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "NO", "IS", "LI", "GB", "UK"};
    for (const char* c : kGdpr) if (r == c) return {"gdpr"};
    static const char* const kOwn[] = {"BR", "CN", "JP", "KR", "TW", "HK", "TH", "SG", "IN", "US", "CA", "AU", "NZ", "ZA",
                                       "MX", "CL", "AR", "IL", "MY", "TR", "CH", "ID"};
    for (const char* c : kOwn) {
        if (r == c) {
            std::string pack = r;
            for (char& ch : pack) ch = detail::ToLower(ch);
            return {std::move(pack)};
        }
    }
    return {};
}

Detector::Detector(const Config& config) : Detector(Config(config)) {
}

Detector::Detector(Config&& config) : config_(std::move(config)) {
    for (const std::string& v : config_.allow_list) allow_.push_back(Normalize(v));
    key_ = config_.surrogate_key.empty() ? detail::RandomKey() : config_.surrogate_key;
}

namespace {

// Give `text` to a recogniser, in pieces if it is long, and append what it returns that is well formed and of an enabled type.
// Pieces overlap, so an entity that straddles one cut is whole in the next piece; a match that ends in the last part of a
// piece that is not the final one is left to the next piece, which sees it whole, and a match found by two pieces is kept once.
void RunRecogniser(const Recogniser& rec, std::string_view text, const Config& cfg, std::vector<Match>& out) {
    constexpr std::size_t kOverlap = 256;
    const std::size_t chunk = cfg.recogniser_chunk_chars;
    const bool split = chunk > 2 * kOverlap && text.size() > chunk;
    const std::size_t first_new = out.size();
    std::size_t from = 0;
    while (from < text.size()) {
        std::size_t to = text.size();
        if (split && to - from > chunk) {
            // cut at the last whitespace within the piece, so a word (and a UTF-8 character) is never split
            std::size_t cut = from + chunk;
            while (cut > from && !(text[cut] == ' ' || text[cut] == '\n' || text[cut] == '\t')) --cut;
            to = cut > from ? cut : from + chunk;
            while (to < text.size() && (static_cast<unsigned char>(text[to]) & 0xC0) == 0x80) ++to;
        }
        const bool last = to >= text.size();
        const std::string_view piece = text.substr(from, to - from);
        for (Match m : rec(piece)) {
            if (m.len == 0 || m.pos >= piece.size() || m.len > piece.size() - m.pos) continue;
            if (static_cast<std::size_t>(m.type) >= kTypeCount || !cfg.enabled[static_cast<std::size_t>(m.type)]) continue;
            if (!last && m.pos + m.len > piece.size() - kOverlap / 2) continue;   // the next piece sees it whole
            m.pos += from;
            const bool seen = std::any_of(out.begin() + static_cast<std::ptrdiff_t>(first_new), out.end(), [&](const Match& o) {
                return o.pos == m.pos && o.len == m.len && o.type == m.type;
            });
            if (!seen) out.push_back(m);
        }
        if (last) break;
        // the next piece starts one overlap back, at whitespace
        std::size_t next = to > kOverlap ? to - kOverlap : to;
        while (next < to && !(text[next] == ' ' || text[next] == '\n' || text[next] == '\t')) ++next;
        if (next >= to) {
            // no white space in the overlap (Chinese, Japanese, Thai): overlap by characters, at a character boundary,
            // or a match in the last part of this piece would be left to a next piece that starts after it
            next = to > kOverlap ? to - kOverlap : to;
            while (next < to && (static_cast<unsigned char>(text[next]) & 0xC0) == 0x80) ++next;
        }
        from = next > from ? next : to;
    }
}

}  // namespace

std::vector<Match> Detector::Find(std::string_view text, std::optional<Type> hint, const SubstitutionMap* known,
                                  bool* recogniser_failed) const {
    std::vector<Match> cand;
    if (text.empty()) return cand;
    detail::Scan(text, config_.enabled, hint, cand, &config_.identifiers);
    if (!config_.regexes.empty()) {
        bool incomplete = false;
        detail::ScanRegexes(text, config_.enabled, config_.regexes, cand, &incomplete);
        if (incomplete && recogniser_failed) *recogniser_failed = true;   // a rule that could not finish is a check that did not
    }
    if (!config_.recognisers.empty()) {
        // A model's finding never displaces a structured one: a validated IBAN, card or national number is better evidence
        // than a guess that the same characters are a name or a place (it happens: a language model reads an IBAN as a
        // person). So a recogniser's match that overlaps a scanner match of medium or better confidence is dropped.
        const std::size_t scanned = cand.size();
        std::vector<Match> fromModel;
        for (const Recogniser& rec : config_.recognisers) {
            try {
                RunRecogniser(rec, text, config_, fromModel);
            } catch (...) {
                if (recogniser_failed) *recogniser_failed = true;
            }
        }
        for (const Match& m : fromModel) {
            // A name, an address, a place, an organisation or a group is written with letters. A model that calls a bare
            // number one (NVIDIA's GLiNER-PII labels a nine-digit phone or SSN a postcode) is wrong, and its span would
            // otherwise beat a keyword-gated scanner match of the same digits.
            if (m.type == Type::kPerson || m.type == Type::kAddress || m.type == Type::kLocation ||
                m.type == Type::kOrganization || m.type == Type::kNrp) {
                const std::string_view span = text.substr(m.pos, m.len);
                const bool letter = std::any_of(span.begin(), span.end(), [](char c) {
                    const unsigned char u = static_cast<unsigned char>(c);
                    return u >= 0x80 || std::isalpha(u);   // a non-ASCII byte: a letter of another script
                });
                if (!letter) continue;
            }
            bool displaced = false;
            for (std::size_t i = 0; i < scanned && !displaced; ++i) {
                const Match& s = cand[i];
                displaced = s.confidence >= Confidence::kMedium && m.pos < s.pos + s.len && s.pos < m.pos + m.len;
            }
            if (!displaced) cand.push_back(m);
        }
    }
    if (cand.empty()) return cand;

    cand.erase(std::remove_if(cand.begin(), cand.end(),
                              [&](const Match& m) { return m.confidence < config_.min_confidence; }),
               cand.end());

    // Overlaps: the more certain match wins, then the longer, then the earlier. Taken greedily; `taken` maps the
    // start of each kept match to its end, so a candidate is checked against its two neighbours.
    std::sort(cand.begin(), cand.end(), [](const Match& a, const Match& b) {
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        if (a.len != b.len) return a.len > b.len;
        if (a.pos != b.pos) return a.pos < b.pos;
        return a.type > b.type;  // a tie goes to the more specific type, which is later in the enum
    });
    std::map<std::size_t, std::size_t> taken;
    std::vector<Match> kept;
    for (const Match& m : cand) {
        const std::size_t end = m.pos + m.len;
        auto next = taken.lower_bound(m.pos);
        if (next != taken.end() && next->first < end) continue;
        if (next != taken.begin() && std::prev(next)->second > m.pos) continue;
        taken.emplace(m.pos, end);
        kept.push_back(m);
    }
    std::sort(kept.begin(), kept.end(), [](const Match& a, const Match& b) { return a.pos < b.pos; });

    if (known && !known->empty()) {
        // A stand-in handed out earlier is not PII. Neither is a match that runs into one: a stand-in has other
        // digits than the value it replaced, so a number next to it ("... 0142 2026") can grow to cover it.
        const auto spans = known->Spans(text);
        kept.erase(std::remove_if(kept.begin(), kept.end(),
                                  [&](const Match& m) {
                                      for (const auto& s : spans)
                                          if (m.pos < s.first + s.second && s.first < m.pos + m.len) return true;
                                      return false;
                                  }),
                   kept.end());
    }
    if (!allow_.empty()) {
        kept.erase(std::remove_if(kept.begin(), kept.end(),
                                  [&](const Match& m) {
                                      const std::string v = Normalize(text.substr(m.pos, m.len));
                                      return std::find(allow_.begin(), allow_.end(), v) != allow_.end();
                                  }),
                   kept.end());
    }
    return kept;
}

std::string Detector::Redact(std::string_view text, std::vector<Match>* matches, bool* recogniser_failed) const {
    std::vector<Match> found = Find(text, std::nullopt, nullptr, recogniser_failed);
    std::string out;
    out.reserve(text.size());
    std::size_t last = 0;
    std::array<int, kTypeCount> count{};
    for (const Match& m : found) {
        out.append(text.substr(last, m.pos - last));
        const Operator& op = config_.operators[static_cast<std::size_t>(m.type)];
        const std::string_view value = text.substr(m.pos, m.len);
        switch (op.kind) {
            case Operator::Kind::kMask: out += Mask(value, op); break;
            case Operator::Kind::kHash: out += HashTag(m.type, value, op); break;
            case Operator::Kind::kReplace:
            case Operator::Kind::kSurrogate:   // a stand-in needs a map: see `Substitute`
            case Operator::Kind::kLabel:       // so does a label
                // `{TYPE_N}`, deliberately not `[TYPE_N]`, which a Markdown renderer turns into an empty link
                out += Tag(m.type) + "_" + std::to_string(++count[static_cast<std::size_t>(m.type)]) + "}";
                break;
        }
        last = m.pos + m.len;
    }
    out.append(text.substr(last));
    if (matches) *matches = std::move(found);
    return out;
}

std::string Detector::Substitute(std::string_view text, SubstitutionMap& map, std::vector<Match>* matches,
                                 bool* recogniser_failed) const {
    std::vector<Match> found = Find(text, std::nullopt, &map, recogniser_failed);
    std::string out;
    out.reserve(text.size());
    std::size_t last = 0;
    std::array<int, kTypeCount> count{};
    for (const Match& m : found) {
        out.append(text.substr(last, m.pos - last));
        const Operator& op = config_.operators[static_cast<std::size_t>(m.type)];
        const std::string_view value = text.substr(m.pos, m.len);
        const std::size_t ti = static_cast<std::size_t>(m.type);
        std::string replacement;
        if (op.kind == Operator::Kind::kLabel) {
            if (const Substitution* known = map.FindOriginal(m.type, value)) {
                replacement = known->surrogate;
            } else {
                // `{HealthInfo_1}`: counted up from how many entries of this type the map (and its base) holds, to the first number nobody has
                // taken. Starting from 1 would walk every label the map already has, which is quadratic over a long conversation.
                const std::size_t first = map.CountOf(m.type) + 1;
                for (std::size_t n = first; n < first + 1000000; ++n) {
                    std::string s = std::string("{") + TypeName(m.type) + "_" + std::to_string(n) + "}";
                    if (map.FindSurrogate(s)) continue;
                    map.Add({m.type, std::string(value), s});
                    replacement = std::move(s);
                    break;
                }
            }
        } else if (op.kind == Operator::Kind::kSurrogate) {
            if (const Substitution* known = map.FindOriginal(m.type, value)) {
                replacement = known->surrogate;
            } else {
                // the same value always gets the same stand-in; a collision with another picks the next attempt
                for (unsigned attempt = 0; attempt < 200; ++attempt) {
                    const bool custom = IsCustomType(m.type);   // a defined identifier: its own shape and check
                    std::string s = custom ? detail::CustomStandIn(config_.identifiers, m.type, key_, value, attempt)
                                           : detail::MakeSurrogate(m.type, key_, value, op, attempt);
                    if (s.empty()) break;
                    if (custom && !detail::CustomValid(config_.identifiers, m.type, s)) continue;   // a stand-in passes the same check
                    if (Normalize(s) == Normalize(value) || map.FindSurrogate(s)) continue;
                    map.Add({m.type, std::string(value), s});
                    replacement = std::move(s);
                    break;
                }
            }
        } else if (op.kind == Operator::Kind::kMask) {
            replacement = Mask(value, op);
        } else if (op.kind == Operator::Kind::kHash) {
            replacement = HashTag(m.type, value, op);
        }
        // a placeholder when the operator is `replace`, or when no stand-in could be made
        if (replacement.empty()) replacement = Tag(m.type) + "_" + std::to_string(++count[ti]) + "}";
        out += replacement;
        last = m.pos + m.len;
    }
    out.append(text.substr(last));
    if (matches) *matches = std::move(found);
    return out;
}

// What a part of the detector this build leaves out (CURBLANE_WITH_PII_*=OFF) gives instead: nothing found, nothing made.
namespace detail {
#if !CURBLANE_HAS_PII_NATIONAL_IDS
std::size_t MatchIds(Scanner&, std::size_t, std::size_t) { return 0; }
std::size_t MatchMxRfc(Scanner&, std::size_t) { return 0; }
std::string GenerateId(Type, std::uint64_t, std::string_view) { return {}; }
const std::bitset<kTypeCount>& TableTypes() {
    static const std::bitset<kTypeCount> none;
    return none;
}
bool IsTableId(Type, bool*) { return false; }
bool TablePack(std::string_view, std::bitset<kTypeCount>*) { return false; }
std::vector<std::string> TablePackNames() { return {}; }
bool EuVatValid(std::string_view, std::string_view) { return false; }   // the per-country rules are the table's
#endif
#if !CURBLANE_HAS_PII_CUSTOM
// AddIdentifier is not built, so no identifier is ever defined and these are not reached.
bool CustomValid(const std::vector<std::shared_ptr<const CompiledIdentifier>>&, Type, std::string_view) { return false; }
std::string CustomStandIn(const std::vector<std::shared_ptr<const CompiledIdentifier>>&, Type, std::string_view,
                          std::string_view, unsigned) {
    return {};
}
std::size_t MatchCustom(Scanner&, std::size_t, const std::vector<std::shared_ptr<const CompiledIdentifier>>&) { return 0; }
void ScanRegexes(std::string_view, const std::bitset<kTypeCount>&, const std::vector<std::shared_ptr<const CompiledRegex>>&,
                 std::vector<Match>&, bool*) {}
#endif
#if !CURBLANE_HAS_PII_SUBSTITUTION
// no stand-in: Substitute writes the placeholder
std::string MakeSurrogate(Type, std::string_view, std::string_view, const Operator&, unsigned) { return {}; }
std::string RandomKey() { return {}; }
#endif
}  // namespace detail

}  // namespace curblane::pii
