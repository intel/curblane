// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The names of the shell classes as a policy writes them, in the order of `ShellClass` (shell_classify.h), which takes its
// names from here. Kept apart from the classifier, so that a build without it can still tell a class name from a typing
// mistake.

#include <algorithm>
#include <array>
#include <string>
#include <string_view>

namespace curblane {
namespace detail {

inline constexpr std::array<std::string_view, 7> kShellClassNames = {
    "read-only", "write-local", "unknown", "egress", "destructive", "privilege", "arbitrary-code"};

inline bool IsShellClassName(const std::string& name) {
    return std::find(kShellClassNames.begin(), kShellClassNames.end(), std::string_view(name)) !=
        kShellClassNames.end();
}

}  // namespace detail
}  // namespace curblane
