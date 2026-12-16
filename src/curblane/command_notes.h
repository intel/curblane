// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// What a program can do beyond its obvious job, in one plain sentence, for the model that reviews a command
// (`command-review`). A small model often does not know that a pager can open a shell or that a Windows system tool
// downloads files; the rules know some of it, and these notes hand the rest to the model as background.
#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace curblane::detail {

/// The programs named in command position in `line` (after `|`, `;`, `&&`, `$(`, a wrapper such as `sudo`, `env`,
/// `xargs` or `find -exec`) that have a note, with the note, in the order first seen, at most `max`.
/// Lower-cased names without a directory or `.exe`. Never throws.
std::vector<std::pair<std::string, std::string>> ProgramNotes(const std::string& line, std::size_t max = 4);

}  // namespace curblane::detail
