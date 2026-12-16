// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// JSON from outside the process (a request, a model service's reply) is parsed with a depth limit. nlohmann's parser is
// iterative, so it accepts any depth, but copying, comparing, dumping and destroying the value recurse: 10,000 nested
// arrays in a 20 KB body overflow the stack and kill the server (a stack overflow cannot be caught).
#pragma once

#include <nlohmann/json.hpp>

#include <stdexcept>
#include <string>

namespace curblane::server {

inline constexpr int kMaxJsonDepth = 100;

/// Parses `text`. A value nested deeper than kMaxJsonDepth is an error: thrown, or (allow_exceptions false) a discarded
/// value, as for a syntax error.
inline nlohmann::json ParseBounded(const std::string& text, bool allow_exceptions = true) {
    const auto limit = [](int depth, nlohmann::json::parse_event_t, nlohmann::json&) {
        if (depth > kMaxJsonDepth) throw std::runtime_error("the JSON is nested deeper than 100 levels");
        return true;
    };
    try {
        return nlohmann::json::parse(text, limit, true);
    } catch (const std::exception&) {
        if (allow_exceptions) throw;
        return nlohmann::json(nlohmann::json::value_t::discarded);
    }
}

}  // namespace curblane::server
