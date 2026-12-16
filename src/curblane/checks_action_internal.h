// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: what `destructive` (checks_action.cpp) and `command-review` (checks_command_review.cpp) share: the argRules
// entries, the shell-approval settings, and how a command is classified for the host it runs on.
#pragma once

#include <cstddef>
#include <regex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "checks_internal.h"
#include "shell_classify.h"

namespace curblane {
namespace checks {

// --- argument-inspection mode (docs/action-layer-enforcement.md §5b) --------
// A shell/CLI tool (`bash`, `sh`, `run_command`, ...) is one tool that runs
// anything -- per-*tool* annotations can't tell `git status` from `rm -rf`. So
// `destructive` / `exfil` can classify the *command string* instead: a policy
// `argRules[]` entry nominates a tool + the arg field holding the command +
// `readOnly` / `mutating` / `egress` regex tables. `destructive` acts on
// `mutating`; `exfil` acts on `egress`. A consumer with its own command parser
// can skip the tables and pass explicit per-call annotations (`toolReadOnly`
// etc.) -- those win.

struct ArgRule {
    std::string tool;         ///< exact tool_name this applies to
    std::string arg_field;    ///< which arg key holds the command string
    std::vector<std::regex> read_only;
    std::vector<std::regex> mutating;
    std::vector<std::regex> egress;
    /// Longest command the regex tables are run on. libstdc++'s regex executor recurses once per character, so a
    /// model-controlled command of a few tens of KB overflows the stack in a pattern as ordinary as `>>?\s*\S`
    /// (reproduced: ~40 KB, g++ 13, segfault). A longer command is `kOpaque` instead: not classified, treated as the
    /// most dangerous class.
    std::size_t max_chars = 8192;
    /// Classify with the shell-command classifier (src/curblane/shell_classify.h) instead of the regex tables. The
    /// shipped entry does; a policy entry does when it says `"classifier": "shell"` or gives no tables at all.
    bool classifier = false;
    detail::ShellDialect dialect = detail::ShellDialect::kBash;
    /// `"classifier": "path"`: the field holds a file path a file tool reads or writes (`"access"`), judged by the
    /// same path rules as the shell (detail::ClassifyPath). Only `destructive` reads these entries.
    bool path = false;
    bool path_write = true;
};

/// The `argRules` entries of a check's config; the shipped `bash` entry when it has none.
std::vector<ArgRule> ParseArgRules(const nlohmann::json& cfg);

/// The provenances whose risk-reducing hints are believed: `trustReducingHintsFrom` of `destructive`, else of `tool-gate`.
std::vector<std::string> ParseTrustFrom(const nlohmann::json& destructive_cfg, const nlohmann::json& tool_gate_cfg);

/// `destructive.autoApprove` and `destructive.shellApproval`, for argRules entries read by the classifier.
struct ShellApproval {
    std::vector<detail::ShellClass> auto_approve = {detail::ShellClass::kReadOnly};
    bool always = false;   ///< "always": ask for anything not auto-approved on every turn, not only suspicious ones
    /// `destructive.protectedPaths`: a write to one of these (a glob, detail::PathPatternMatches) is privilege, in a
    /// shell command or a file tool, on top of the built-in agent configuration paths.
    std::vector<std::string> protected_paths;
};

/// A class name as policies write it (`"read-only"`, ...); false for any other string.
bool ParseShellClass(const std::string& name, detail::ShellClass* out);
ShellApproval ParseShellApproval(const nlohmann::json& destructive_cfg);
/// Whether `autoApprove` lets the verdict through.
bool AutoApproved(const ShellApproval& approval, const detail::ShellVerdict& sv);
/// Raises the verdict to privilege when the command writes a path in `patterns`.
void ApplyProtectedPaths(detail::ShellVerdict& sv, const std::vector<std::string>& patterns);
/// A file tool's absolute path under the working tree `wd`, as a path relative to it; otherwise `path` as it was.
std::string RelativeToWorkingDir(const std::string& path, const std::string& wd);
/// The classifier's verdict on `cmd`, with the sandbox and the reversibility the host reports applied.
detail::ShellVerdict ClassifyForHost(const std::string& cmd, const ArgRule& ar, const CheckContext& ctx,
                                     bool provenance_trusted);

}  // namespace checks
}  // namespace curblane
