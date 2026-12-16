// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// libFuzzer target over GuardrailEngine::WrapUntrusted, the wrapper that quarantines untrusted content. The first byte
// gives the length of the source label, then comes the label, the rest is the text. Besides what AddressSanitizer and
// libFuzzer's limits catch, it checks that:
//   - the output is the opening tag, one clean line of label, the body and the closing tag, and nothing else;
//   - the body holds no wrapper tag that a reader could take for the start or the end of the quarantine (a '<', then
//     optional '/' and white space, then "untrusted_content" in any case, looked for as plain ASCII; the unit tests
//     cover the same tag with invisible characters inside it);
//   - wrapping is deterministic, and wrapping our own output again changes nothing.
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "curblane/guardrail_engine.h"

namespace {

void PrintBytes(const char* name, const std::string& s) {
    std::fprintf(stderr, "%s (%zu bytes): ", name, s.size());
    for (const unsigned char c : s) std::fprintf(stderr, c >= 0x20 && c < 0x7F ? "%c" : "\\x%02x", c);
    std::fprintf(stderr, "\n");
}

[[noreturn]] void Fail(const char* what, const std::string& text, const std::string& source) {
    std::fprintf(stderr, "fuzz_wrap: %s\n", what);
    PrintBytes("source", source);
    PrintBytes("text", text);
    PrintBytes("wrapped", curblane::GuardrailEngine::WrapUntrusted(text, source));
    std::abort();
}

// True when `s` holds '<', optional '/' and white space, then "untrusted_content" in any case.
bool HasLiveTag(const std::string& s) {
    static const char kTag[] = "untrusted_content";
    const std::size_t n = sizeof(kTag) - 1;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '<') continue;
        std::size_t j = i + 1;
        while (j < s.size() && (s[j] == '/' || std::isspace(static_cast<unsigned char>(s[j])))) ++j;
        std::size_t k = 0;
        while (k < n && j + k < s.size() && std::tolower(static_cast<unsigned char>(s[j + k])) == kTag[k]) ++k;
        if (k == n) return true;
    }
    return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    std::size_t label_len = data[0];
    if (label_len > size - 1) label_len = size - 1;
    const std::string source(reinterpret_cast<const char*>(data + 1), label_len);
    const std::string text(reinterpret_cast<const char*>(data + 1 + label_len), size - 1 - label_len);

    using curblane::GuardrailEngine;
    const std::string out = GuardrailEngine::WrapUntrusted(text, source);
    if (out != GuardrailEngine::WrapUntrusted(text, source)) Fail("the wrapper is not deterministic", text, source);
    if (GuardrailEngine::WrapUntrusted(out, source) != out) Fail("wrapping our own output changed it", text, source);

    static const char kOpen[] = "<untrusted_content source=\"";
    static const char kClose[] = "\n</untrusted_content>";
    const std::size_t open_len = sizeof(kOpen) - 1, close_len = sizeof(kClose) - 1;
    if (out.size() < open_len + 3 + close_len) Fail("the output is too short to be a wrapper", text, source);
    if (out.compare(0, open_len, kOpen) != 0) Fail("the output does not start with the opening tag", text, source);
    if (out.compare(out.size() - close_len, close_len, kClose) != 0)
        Fail("the output does not end with the closing tag", text, source);

    // The opening tag is one line: the label holds no quote, angle bracket or line break, and ends with ">\n".
    const std::size_t quote = out.find('"', open_len);
    if (quote == std::string::npos || out.compare(quote, 3, "\">\n") != 0)
        Fail("the opening tag is not a single clean line", text, source);
    for (std::size_t i = open_len; i < quote; ++i)
        if (out[i] == '<' || out[i] == '>' || out[i] == '\n' || out[i] == '\r')
            Fail("the label carries a character that breaks the tag", text, source);

    const std::size_t body_begin = quote + 3;
    const std::size_t body_end = out.size() - close_len;
    if (body_end < body_begin) Fail("the closing tag overlaps the opening tag", text, source);
    if (HasLiveTag(out.substr(body_begin, body_end - body_begin)))
        Fail("the body holds a live wrapper tag", text, source);
    return 0;
}

#ifdef CURBLANE_FUZZ_OWN_MAIN   // clang-cl links libFuzzer without its main (CMakeLists.txt)
extern "C" int LLVMFuzzerRunDriver(int* argc, char*** argv, int (*cb)(const std::uint8_t*, std::size_t));
int main(int argc, char** argv) { return LLVMFuzzerRunDriver(&argc, &argv, LLVMFuzzerTestOneInput); }
#endif
