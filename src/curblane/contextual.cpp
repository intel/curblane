// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/contextual.h"

#include <algorithm>
#include <map>
#include <stdexcept>
#include <utility>

#include <nlohmann/json.hpp>

#include "contextual_data.h"

namespace curblane::contextual {
namespace {

bool IsContinuation(char c) { return (static_cast<unsigned char>(c) & 0xC0) == 0x80; }

std::size_t Characters(std::string_view s) {
    std::size_t n = 0;
    for (char c : s) n += !IsContinuation(c);
    return n;
}

bool IsSpace(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }

std::string Trim(std::string_view s) {
    std::size_t a = 0, b = s.size();
    while (a < b && IsSpace(s[a])) ++a;
    while (b > a && IsSpace(s[b - 1])) --b;
    return std::string(s.substr(a, b - a));
}

// The list a model answered with. A reply that is no list is an error, not an empty answer.
nlohmann::json ParseItems(std::string reply) {
    for (std::size_t open = reply.find("<think>"); open != std::string::npos; open = reply.find("<think>")) {   // a reasoning model's thoughts
        const std::size_t close = reply.find("</think>", open);
        if (close == std::string::npos) break;
        reply.erase(open, close + 8 - open);
    }
    std::string s = Trim(reply);
    if (s.rfind("```", 0) == 0) {   // a fenced block, with or without a language
        std::size_t at = 3;
        while (at < s.size() && ((s[at] >= 'a' && s[at] <= 'z') || (s[at] >= 'A' && s[at] <= 'Z'))) ++at;
        while (at < s.size() && IsSpace(s[at])) ++at;
        s.erase(0, at);
    }
    if (s.size() >= 3 && s.compare(s.size() - 3, 3, "```") == 0) {
        s.erase(s.size() - 3);
        while (!s.empty() && IsSpace(s.back())) s.pop_back();
    }
    s = Trim(s);
    const std::size_t start = s.find('['), end = s.rfind(']');
    if (start == std::string::npos || end == std::string::npos || end < start)
        throw std::runtime_error("the model's reply has no JSON list");
    nlohmann::json items = nlohmann::json::parse(s.substr(start, end - start + 1), nullptr, /*allow_exceptions=*/false);
    if (items.is_discarded()) throw std::runtime_error("the model's reply is not valid JSON");
    if (!items.is_array()) throw std::runtime_error("the model's reply is not a list");
    return items;
}

struct Piece {
    std::size_t offset;
    std::string_view text;
};

// Pieces of at most `size` bytes, cut at whitespace, each starting `overlap` bytes before the end of the last, never inside a UTF-8 character.
std::vector<Piece> Windows(std::string_view text, std::size_t size, std::size_t overlap) {
    std::vector<Piece> out;
    std::size_t start = 0;
    while (start < text.size()) {
        std::size_t end = std::min(text.size(), start + size);
        if (end < text.size()) {
            const std::size_t space = text.rfind(' ', end - 1), newline = text.rfind('\n', end - 1);
            std::size_t cut = std::string_view::npos;
            if (space != std::string_view::npos && space >= start) cut = space;
            if (newline != std::string_view::npos && newline >= start && (cut == std::string_view::npos || newline > cut)) cut = newline;
            if (cut != std::string_view::npos && cut > start + size / 2) end = cut;
            else while (end > start + 1 && IsContinuation(text[end])) --end;
        }
        out.push_back({start, text.substr(start, end - start)});
        if (end >= text.size()) break;
        start = std::max(end > overlap ? end - overlap : 0, start + 1);
        while (start < text.size() && IsContinuation(text[start])) ++start;
    }
    return out;
}

// A finding a later piece repeats is dropped, and the longer of two of one type that overlap is kept.
std::vector<entity::Match> MergeWindowed(std::vector<entity::Match> found) {
    std::stable_sort(found.begin(), found.end(), [](const entity::Match& a, const entity::Match& b) {
        return a.pos != b.pos ? a.pos < b.pos : a.len > b.len;
    });
    std::vector<entity::Match> out;
    for (const entity::Match& e : found) {
        if (!out.empty() && e.pos < out.back().pos + out.back().len && e.type == out.back().type) {
            if (e.pos + e.len > out.back().pos + out.back().len) out.back().len = e.pos + e.len - out.back().pos;
            continue;
        }
        out.push_back(e);
    }
    return out;
}

}  // namespace

const std::vector<Category>& Categories() {
    static const std::vector<Category> all = [] {
        std::vector<Category> v;
        for (const auto& row : detail::kCategories) v.push_back({row.name, row.type, row.level, row.what});
        return v;
    }();
    return all;
}

std::string Prompt() {
    std::string list;
    for (const Category& c : Categories()) list += (list.empty() ? "- " : "\n- ") + c.name + ": " + c.what;
    std::string out = detail::kPromptTemplate;
    const std::size_t at = out.find("{categories}");
    out.replace(at, 12, list);
    return out;
}

bool RegisterTypes(std::string* error) {
    for (const Category& c : Categories()) {
        entity::Type t;
        if (entity::ParseType(c.type, &t)) continue;
        std::string why;
        if (!entity::RegisterCustomType(c.type, &t, &why)) {
            if (error) *error = "cannot claim the type \"" + c.type + "\"" + (why.empty() ? "" : ": " + why);
            return false;
        }
    }
    return true;
}

entity::Recogniser MakeRecogniser(Complete complete, Options options) {
    if (options.window < 256 || options.overlap > options.window / 2 || options.min_span == 0 || options.max_span < options.min_span ||
        options.max_per_span == 0 || options.max_items == 0 || options.max_reply_bytes == 0)
        throw std::invalid_argument("contextual::Options: a window of at least 256 bytes, an overlap of at most half of it, 1 <= min_span <= max_span, and non-zero limits");
    RegisterTypes();   // a category whose type cannot be claimed is skipped below
    std::map<std::string, entity::Type> kind;
    for (const Category& c : Categories()) {
        entity::Type t;
        if (entity::ParseType(c.type, &t)) kind.emplace(c.name, t);
    }
    return [complete = std::move(complete), options, system = Prompt(), kind = std::move(kind)](std::string_view text) {
        std::vector<entity::Match> out;
        for (const Piece& piece : Windows(text, options.window, options.overlap)) {
            std::string reply = complete(system, "<<<TEXT\n" + std::string(piece.text) + "\nTEXT>>>");
            if (reply.size() > options.max_reply_bytes) throw std::runtime_error("the model's reply is over " + std::to_string(options.max_reply_bytes) + " bytes");
            const nlohmann::json items = ParseItems(std::move(reply));
            std::size_t looked_at = 0;
            for (const auto& item : items) {
                if (++looked_at > options.max_items) break;
                if (!item.is_object() || !item.contains("text") || !item["text"].is_string() || !item.contains("category") || !item["category"].is_string())
                    continue;
                const auto type = kind.find(item["category"].get<std::string>());
                if (type == kind.end()) continue;
                const std::string fragment = Trim(item["text"].get<std::string>());
                const std::size_t characters = Characters(fragment);
                if (characters < options.min_span || characters > options.max_span) continue;
                std::size_t taken = 0;   // only what is in the text, word for word, is a finding
                for (std::size_t at = piece.text.find(fragment); at != std::string_view::npos && taken < options.max_per_span;
                     at = piece.text.find(fragment, at + 1), ++taken)
                    out.push_back({piece.offset + at, fragment.size(), type->second, options.confidence});
            }
        }
        return MergeWindowed(std::move(out));
    };
}

}  // namespace curblane::contextual
