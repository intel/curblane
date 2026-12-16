// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: a regular expression matcher that cannot backtrack, for JSON Schema's `pattern` and `patternProperties`
// (src/curblane/json_schema.cpp). The pattern comes from a tool's declared schema and the text from a model, so neither
// may be able to make a match run long: this is a Thompson-NFA (Pike VM) simulation, whose time is linear in the text
// for a given pattern, with the pattern's program and the text both bounded.
//
// Syntax: the part of ECMAScript (non-Unicode mode) that schemas use. Literals and identity escapes, `.`, classes
// `[...]` with ranges and negation, `\d \D \w \W \s \S`, `\t \n \r \f \v \0 \xHH \uHHHH`, `^ $` (whole text, no
// multiline), groups `( )`, `(?: )`, `(?<name> )`, alternation, and `* + ? {n} {n,} {n,m}` (lazy forms accepted; for a
// yes/no match they are the same). Not supported, reported as such and never guessed: backreferences, lookahead and
// lookbehind, `\b \B`, `\p{...}`, `\cX`, `\u{...}`.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace curblane::detail {

class SafeRegex {
public:
    enum class Status { kOk, kUnsupported, kInvalid, kTooLarge };
    enum class Result { kMatch, kNoMatch, kTooLong };

    /// Compiles `pattern`. Check status() before Search(); a pattern that is not kOk never matches.
    explicit SafeRegex(const std::string& pattern);

    Status status() const { return status_; }
    /// Why the pattern did not compile (empty when it did).
    const std::string& error() const { return error_; }

    /// Whether the pattern matches somewhere in `utf8_text` (ECMAScript `RegExp.prototype.test`). kTooLong when the text
    /// is longer than kMaxTextCodePoints or the work would pass kMaxWork: the caller decides what that means (the
    /// schema validator counts it as a mismatch).
    Result Search(const std::string& utf8_text) const;

    static constexpr std::size_t kMaxInstructions = 10000;
    static constexpr std::size_t kMaxTextCodePoints = 1 << 16;
    static constexpr std::uint64_t kMaxWork = 50'000'000;   // instruction visits for one Search
    static constexpr int kMaxRepeat = 1000;                 // the largest n or m in {n,m}

    struct Range {
        std::uint32_t lo, hi;
    };
    struct Inst {
        enum Op : std::uint8_t { kSet, kSplit, kJmp, kBol, kEol, kMatch } op;
        std::uint32_t x = 0, y = 0;   // kSet: the set's index (x); kSplit: two targets; kJmp: one target
    };

private:
    Status status_ = Status::kOk;
    std::string error_;
    std::vector<Inst> prog_;
    std::vector<std::vector<Range>> sets_;   // sorted, merged ranges; a code point matches when it is in one
};

}  // namespace curblane::detail
