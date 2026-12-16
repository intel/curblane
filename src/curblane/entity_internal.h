// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internals of the entity vocabulary (curblane/entity.h): byte classes, and the names of the identifiers a policy defines.
#pragma once

#include <string>
#include <string_view>

#include "curblane/entity.h"

namespace curblane::entity::detail {

inline bool IsDigit(char c) { return c >= '0' && c <= '9'; }
inline bool IsUpper(char c) { return c >= 'A' && c <= 'Z'; }
inline bool IsLower(char c) { return c >= 'a' && c <= 'z'; }
inline bool IsAlpha(char c) { return IsUpper(c) || IsLower(c); }
inline bool IsAlnum(char c) { return IsDigit(c) || IsAlpha(c); }
inline char ToLower(char c) { return IsUpper(c) ? static_cast<char>(c + ('a' - 'A')) : c; }
inline char ToUpper(char c) { return IsLower(c) ? static_cast<char>(c - ('a' - 'A')) : c; }
inline int Digit(char c) { return c - '0'; }

// --- identifiers a policy defines (their names: entity_types.cpp) -------------------------------------------------------

/// The name of a custom type's slot, and the slot of a name (case-insensitive); false when no identifier has that name.
const char* CustomTypeName(Type t);
bool FindCustomType(std::string_view name, Type* out);
/// Letters and digits, starting with a letter, at most 32: what an identifier may be called.
bool ValidCustomName(std::string_view name, std::string* error);

}  // namespace curblane::entity::detail
