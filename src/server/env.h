// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Environment variable lookup that does not use std::getenv: MSVC's /sdl (the
// Intel compiler flag standard) rejects it, and _dupenv_s is the replacement.

#include <cstdlib>
#include <optional>
#include <string>

namespace curblane::server {

// The value of `name`, or nullopt when it is not set (an empty value is returned as "").
inline std::optional<std::string> GetEnv(const char* name) {
#ifdef _WIN32
    char* raw = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&raw, &len, name) != 0 || raw == nullptr) return std::nullopt;
    std::string value(raw);
    std::free(raw);
    return value;
#else
    const char* raw = std::getenv(name);
    if (raw == nullptr) return std::nullopt;
    return std::string(raw);
#endif
}

}  // namespace curblane::server
