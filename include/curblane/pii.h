// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// PII detection: find structured personal data in text, name its type, and redact it.
// How it works, and how to add a detector: docs/pii-detection.md.
#pragma once

#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "curblane/entity.h"
#include "curblane/features.h"

namespace curblane::pii {

// What the core shares (types, matches, recognisers, stand-ins) lives in curblane/entity.h; these names stay valid here.
using entity::Type;
using entity::kTypeCount;
using entity::kCustomSlots;
using entity::IsCustomType;
using entity::Confidence;
using entity::TypeName;
using entity::ConfidenceName;
using entity::ParseType;
using entity::ParseConfidence;
using entity::TypeForFieldName;
using entity::Match;
using entity::Recogniser;
using entity::Substitution;
using entity::Caveat;
using entity::CaveatsFor;
using entity::SubstitutionMap;
using entity::RegisterCustomType;
using entity::CustomSlotsFree;

/// What `Redact` writes in place of a match.
struct Operator {
    enum class Kind : std::uint8_t {
        kReplace,  ///< `{TYPE_n}` (the default)
        kMask,     ///< letters and digits replaced by `mask_char`, the last `keep` kept: `**** **** **** 1111`
        kHash,     ///< `{TYPE#xxxxxxxx}`: the first 8 hex digits of SHA-256(salt + the value without separators)
        kSurrogate,  ///< a realistic stand-in of the same type (see `Detector::Substitute`); `Redact` writes `{TYPE_n}`
        kLabel,      ///< a readable, numbered tag that is listed like a stand-in and so can be put back: `{HealthInfo_1}`.
                     ///< For a value that has no shape to imitate (a diagnosis, a payment and its purpose). The number
                     ///< counts the tags of that type the map already holds, so a host that keeps its list keeps its numbers.
                     ///< `Redact` writes `{TYPE_n}`
    };
    Kind kind = Kind::kReplace;
    int keep = 0;   ///< kMask: trailing characters kept. kSurrogate, CreditCard only: trailing digits kept
    char mask_char = '*';
    std::string salt;
};

class Detector;

// The detector, below, is built only with CURBLANE_WITH_PII (curblane/features.h); the names above always are.
#if CURBLANE_HAS_PII

#if CURBLANE_HAS_PII_CUSTOM
/// An identifier a deployment defines for itself (an employee number, a ticket reference, a customer id): a shape, an optional check
/// and the words that say what it is. Described in docs/pii-detection.md, "Your own identifiers".
struct CustomIdentifier {
    std::string name;      ///< letters and digits, starting with a letter, up to 32; the type name and the placeholder (`{EMPLOYEEID_1}`)
    /// The shape, in a small subset of regular expressions that cannot backtrack: literals (`EMP-`), `\d`, sets (`[A-Z]`, `[A-Za-z0-9]`,
    /// `[0-9a-f]`), each optionally followed by `?`, `{n}` or `{n,m}`. Nothing else (no `*`, `+`, `|`, groups). Starts with a letter or digit.
    std::string pattern;
    bool ignore_case = false;
    /// "none", "luhn", or "weighted" (the last character is a check character: the weighted sum of the others modulo `modulus`).
    std::string check = "none";
    std::vector<int> weights;   ///< weighted: repeated from the first character
    int modulus = 11;           ///< weighted
    std::vector<std::string> words;   ///< what is written before it ("employee id", "badge"); compared as whole words, any case
    /// "strong" (the shape and check are enough), "medium" (a medium match, strong after a word), "word" (only after a word), or ""
    /// (decided from the pattern: strong with a fixed prefix of three characters or more, medium with a check, otherwise word).
    std::string standing;
    Type type = Type::kCustomFirst;   ///< set by `AddIdentifier`
};

/// Whether `id` is well formed (a name, a pattern in the subset, a check, a standing that does not flood). `error` receives why not.
bool ValidateIdentifier(const CustomIdentifier& id, std::string* error);

/// A rule a deployment defines with a full regular expression (`checks.pii.regexes`): what Presidio's custom recognizers are, and what
/// an identifier above cannot be because it needs `+`, `*`, `|` or groups. The syntax is ECMAScript's without lookaround and
/// backreferences, run by a matcher that cannot backtrack, so its time is linear in the text (docs/pii-detection.md, "Your own rules").
struct CustomRegex {
    std::string name;      ///< as for an identifier: letters and digits, starting with a letter, up to 32
    std::string pattern;   ///< up to 4096 characters
    bool ignore_case = false;
    bool dot_all = false;      ///< `.` also matches a new line
    bool multiline = false;    ///< `^` and `$` also match at a new line
    std::vector<std::string> words;   ///< what is written just before it; compared as whole words, any case
    /// "strong", "medium", "weak" (what a match is without a word before it) or "word" (only after one of `words`). "" means "medium".
    /// A match after one of the words is strong. A pattern that also matches ordinary text must say "word".
    std::string standing;
};

/// Whether `rule` is well formed. `error` receives why not (an unsupported construct, a name, a pattern that matches ordinary text).
bool ValidateRegex(const CustomRegex& rule, std::string* error);
#endif  // CURBLANE_HAS_PII_CUSTOM
struct CompiledIdentifier;
struct CompiledRegex;

struct Config {
    /// Types the detector looks for. Default: `DefaultTypes()`.
    std::bitset<kTypeCount> enabled;
    Confidence min_confidence = Confidence::kWeak;
    /// Values that are not PII here (the support address, a published test card). Compared case-insensitively
    /// with spaces and hyphens removed.
    std::vector<std::string> allow_list;
    std::array<Operator, kTypeCount> operators;
    /// Secret that makes surrogates unpredictable. Empty: one random key per process (so a rebuilt Detector or engine
    /// hands out the same stand-ins), which is enough as the app keeps the mapping; set one to get the same
    /// surrogates across restarts.
    std::string surrogate_key;
    /// Recognisers run in addition to the built-in scanner. Only the types in `enabled` are kept from what they return.
    std::vector<Recogniser> recognisers;
    /// A text longer than this is given to the recognisers in overlapping pieces cut at whitespace (a model has a context window and a
    /// cost per character); the positions are put back. 0: never split.
    std::size_t recogniser_chunk_chars = 8000;
    /// The identifiers added with `AddIdentifier`.
    std::vector<std::shared_ptr<const CompiledIdentifier>> identifiers;
    /// The rules added with `AddRegex`.
    std::vector<std::shared_ptr<const CompiledRegex>> regexes;

    Config();  ///< `enabled = DefaultTypes()`
};

/// The types on unless a policy says otherwise: the global ones, CPR, and the ones that need a keyword or a
/// checksum to match at all (date of birth, passport, crypto wallet).
std::bitset<kTypeCount> DefaultTypes();
/// A named group of types: "default", "all", "nordic" (SE, FI, NO), "uk" (NHS, NINO), "us" (ABA), "names" (Person, Address:
/// the entities the built-in rules can find; add `Location` for what a recogniser finds)..
/// False when the name is not a pack.
bool PackTypes(std::string_view name, std::bitset<kTypeCount>* out);

/// The privacy level of a type, 2 to 4 (docs/privacy-levels.md), or 0 for a type that has none. `PackTypes` offers them as the packs
/// "pl2", "pl3" and "pl4": a level and every level above it. Types a deployment names for itself (`--ner-custom-entities`) are
/// looked up by name when the pack is read, so declare them before the policy is loaded.
int PrivacyLevel(Type type);

/// The upper-case ISO 3166-1 alpha-2 country code in a country code ("BR") or at the end of a locale tag ("pt-BR", "pt_br"); empty when there is
/// none. A bare lower-case language ("pt", "in") is not taken for a country.
std::string NormalizeRegion(std::string_view region_or_locale);
/// The packs worth turning on for a user in that country (a country code or a locale): its own pack, and for the EU, the EEA and the UK
/// the "gdpr" pack. Empty for a country with no identifier here.
std::vector<std::string> PacksForRegion(std::string_view region_or_locale);

#if CURBLANE_HAS_PII_CUSTOM
/// Defines `id` on `config`: claims its type slot, compiles the shape, turns the type on. False, with `error`, when it is not valid.
bool AddIdentifier(Config& config, const CustomIdentifier& id, std::string* error = nullptr);
/// Defines `rule` on `config`: claims its type slot, compiles the pattern, turns the type on. False, with `error`, when it is not valid.
bool AddRegex(Config& config, CustomRegex rule, std::string* error = nullptr);
#endif

class Detector {
public:
    explicit Detector(Config&& config = Config());
    explicit Detector(const Config& config);

    /// Matches in `text`, in order of position, none overlapping. With `hint`, text is known to hold a value of
    /// that type (it came from a field named for it), so a keyword-gated rule of that type needs no keyword.
    /// `known`: surrogates already handed out; text equal to one of them is a stand-in, not PII, and is skipped.
    /// `recogniser_failed`, when given, is set if a recogniser threw: the result is then what the scanner and the other
    /// recognisers found, and names or places may be missing from it.
    std::vector<Match> Find(std::string_view text, std::optional<Type> hint = std::nullopt,
                            const SubstitutionMap* known = nullptr, bool* recogniser_failed = nullptr) const;

    /// `text` with every match replaced as its operator says. `matches`, when given, receives them.
    std::string Redact(std::string_view text, std::vector<Match>* matches = nullptr,
                       bool* recogniser_failed = nullptr) const;

    /// Like `Redact`, but a type whose operator is `kSurrogate` gets a stand-in of the same type and shape that
    /// passes the same validator (a card that passes Luhn, a CPR with a real date) instead of a placeholder. The
    /// same value always gets the same stand-in: it is looked up in `map` first, and new ones are added to it.
    /// Stand-ins come from reserved or unissued ranges (example.org, 555-01xx, a bank code no bank has, 9xx
    /// SSNs), so none belongs to a real person; for cards that cannot be guaranteed, only made very unlikely.
    /// `matches` receives what was replaced.
    std::string Substitute(std::string_view text, SubstitutionMap& map, std::vector<Match>* matches = nullptr,
                           bool* recogniser_failed = nullptr) const;

    const Config& config() const { return config_; }

private:
    Config config_;
    std::vector<std::string> allow_;  ///< `config_.allow_list`, normalized
    std::string key_;                 ///< `config_.surrogate_key`, or a random one
};

#endif  // CURBLANE_HAS_PII

}  // namespace curblane::pii
