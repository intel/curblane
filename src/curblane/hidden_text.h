// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: what a text hides from a reader (entities, homoglyphs, encoded runs). Shared by `prompt-injection`, `pii`,
// `exfil` and `semantic`, so it is built whatever checks are.
#pragma once

#include <cstddef>
#include <string>

namespace curblane {
namespace checks {

/// Whitespace collapsed, HTML numeric and named entities and percent escapes decoded, homoglyphs folded to ASCII.
std::string CanonicalizeForInjection(const std::string& text);

/// `text` with every chain of at least four single letters one space apart joined into the word it spells ("I g n o r e
/// a l l" -> "ignore all"; words are the places with a longer gap), canonicalised; empty when no chain was found.
std::string LetterSpacedView(const std::string& text);

/// Byte length of the invisible or space-like code point at `s[i]` (zero-width, bidi control, soft hyphen, combining
/// mark, Unicode space), or 0 when `s[i]` is not one. Lets a scanner step over what a model reads straight through.
std::size_t InvisibleRunLength(const std::string& s, std::size_t i);

/// The base64 runs (24 characters or more) in `in` that decode to mostly printable text, newline-joined.
std::string DecodeBase64Runs(const std::string& in, std::size_t max_out = 8192);
/// The hex runs (16 digits or more, single spaces allowed) in `in` that decode to mostly printable text, newline-joined.
std::string DecodeHexRuns(const std::string& in, std::size_t max_out = 8192);
/// The Morse runs (6 tokens or more, mostly valid) in `in`, decoded and newline-joined.
std::string DecodeMorseRuns(const std::string& in, std::size_t max_out = 8192);

/// What `text` hides from a reader: what invisible Unicode tag characters spell, and the base64, hex and Morse runs in
/// it that decode to text. Empty when it hides nothing. Bounded (each decoder stops at 8 KiB).
std::string HiddenText(const std::string& text);

}  // namespace checks
}  // namespace curblane
