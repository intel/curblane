// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: a regular expression matcher that cannot backtrack. Two users: JSON Schema's `pattern` and `patternProperties`
// (src/curblane/json_schema.cpp), which only ask whether it matches, and the custom PII rules `checks.pii.regexes`
// (src/curblane/pii_regex.cpp), which also ask where. The pattern comes from a tool's declared schema or a policy and the
// text from a model or a tool, so neither may be able to make a match run long: this is a Thompson-NFA (Pike VM)
// simulation, whose time is linear in the text for a given pattern, with the pattern's program and the text both bounded.
//
// Syntax: the part of ECMAScript (non-Unicode mode) that schemas use. Literals and identity escapes, `.`, classes
// `[...]` with ranges and negation, `\d \D \w \W \s \S`, `\t \n \r \f \v \0 \xHH \uHHHH`, `^ $` (whole text unless
// `multiline`), `\b \B` (ASCII word characters), groups `( )`, `(?: )`, `(?<name> )`, alternation, and `* + ? {n} {n,}
// {n,m}`. A lazy form (`*?`) is the same for a yes/no answer and changes the span FindAll reports, as it does in Perl,
// Python and ECMAScript (leftmost, then the first alternative the pattern prefers). Not supported, reported as such and
// never guessed: backreferences, lookahead and lookbehind, `\p{...}`, `\cX`, `\u{...}`.
//
// Case folding under `ignore_case` covers ASCII, Latin-1, Latin Extended-A, Greek and Cyrillic letters. Python's `\w` and
// `\b` know every script's letters and this one's know ASCII's, so a rule can differ next to an accented letter.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace curblane::detail {

class SafeRegex {
public:
    enum class Status { kOk, kUnsupported, kInvalid, kTooLarge };
    enum class Result { kMatch, kNoMatch, kTooLong };

    struct Options {
        bool ignore_case = false;
        bool dot_all = false;    ///< `.` also matches a line terminator
        bool multiline = false;  ///< `^` and `$` also match after and before "\n"
    };

    /// Compiles `pattern`. Check status() before Search(); a pattern that is not kOk never matches.
    explicit SafeRegex(const std::string& pattern) : SafeRegex(pattern, Options()) {}
    SafeRegex(const std::string& pattern, const Options& options);

    Status status() const { return status_; }
    /// Why the pattern did not compile (empty when it did).
    const std::string& error() const { return error_; }

    /// Whether the pattern matches somewhere in `utf8_text` (ECMAScript `RegExp.prototype.test`). kTooLong when the text
    /// is longer than kMaxTextCodePoints or the work would pass kMaxWork: the caller decides what that means (the
    /// schema validator counts it as a mismatch).
    Result Search(const std::string& utf8_text) const;

    /// A match: byte offsets into the text, [begin, end).
    struct Match {
        std::size_t begin = 0, end = 0;
    };
    /// The non-empty matches, left to right and not overlapping, the way Python's `finditer` finds them (leftmost, then the
    /// alternative the pattern prefers, greedy unless the quantifier is lazy). At most `max_matches` are returned. kMatch when
    /// there is at least one, kNoMatch when there is none. kTooLong when the text is longer than kMaxTextCodePoints or the
    /// work for the whole text would pass kMaxWork (a pattern like `a.*b|a` rescans, so its work is not linear); `out` then
    /// holds what was found before that, and the caller decides what it means.
    Result FindAll(const std::string& utf8_text, std::vector<Match>* out, std::size_t max_matches = 1000) const;

    static constexpr std::size_t kMaxInstructions = 10000;
    static constexpr std::size_t kMaxTextCodePoints = 1 << 16;
    static constexpr std::uint64_t kMaxWork = 50'000'000;   // instruction visits for one Search
    static constexpr int kMaxRepeat = 1000;                 // the largest n or m in {n,m}

    struct Range {
        std::uint32_t lo, hi;
    };
    struct Inst {
        enum Op : std::uint8_t { kSet, kSplit, kJmp, kBol, kEol, kWordB, kNotWordB, kMatch } op;
        std::uint32_t x = 0, y = 0;   // kSet: the set's index (x); kSplit: two targets; kJmp: one target
    };

private:
    Status status_ = Status::kOk;
    bool multiline_ = false;
    std::string error_;
    std::vector<Inst> prog_;
    std::vector<std::vector<Range>> sets_;   // sorted, merged ranges; a code point matches when it is in one
};

}  // namespace curblane::detail
