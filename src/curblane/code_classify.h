// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: what a short program an agent writes and runs at once would do (`python3 -c "..."`, `node -e "..."`, a
// here-document piped into an interpreter), from reading it, never running it (curblane-eval/code/README.md). It answers in the
// shell classifier's classes and applies the same path rules (outside the working tree, `.git`, credential stores, an
// agent's own configuration). Whatever it cannot follow is not safe: running code, a module it does not know, a name
// or a path computed at run time.
#pragma once

#include <string>

#include "shell_classify.h"

namespace curblane::detail {

enum class CodeLanguage { kPython, kJavaScript };

/// The program's class and the reasons for it, prefixed with `who` ("python", "node"). Never throws.
ShellVerdict ClassifyCode(const std::string& code, CodeLanguage language, const std::string& who);

}  // namespace curblane::detail
