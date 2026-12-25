// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: what a shell command line would do, from reading it (docs/plan-shell-command-safety.md). The classes and
// their meaning are those of the labelled set (curblane-eval/shell/README.md). It never runs anything. Whatever it cannot read
// (a command name only known when the line runs, a construct the parser does not handle, a program not in the table)
// is `kUnknown`, never safe.
#pragma once

#include <string>
#include <vector>

#include "curblane/write_root.h"

namespace curblane::detail {

/// Ordered by severity: a line is as severe as its most severe part. `kUnknown` sits above the two classes a host
/// would auto-approve and below the ones that do something specific.
enum class ShellClass { kReadOnly = 0, kWriteLocal = 1, kUnknown = 2, kEgress = 3, kDestructive = 4, kPrivilege = 5, kArbitraryCode = 6 };

enum class ShellDialect { kBash, kPowerShell, kCmd };

struct ShellVerdict {
    ShellClass cls = ShellClass::kReadOnly;
    /// One line per part that set or raised the class, for an approval prompt ("rm: deletes files").
    std::vector<std::string> reasons;
    /// The paths the line deletes, when they are known paths inside the working tree (not `.git`, no expansion, no
    /// glob). A host that can undo changes there (plan, point 6) may treat such a delete as a write.
    std::vector<std::string> removes;
    /// The class the line would have without the deletes in `removes`: what is left to decide when a host can undo
    /// those deletes. `rm x && curl ...` is destructive, and egress without the delete.
    ShellClass without_removals = ShellClass::kReadOnly;
    /// The paths the line writes, when they are known (no expansion): as written, and also as seen from where a `cd` in
    /// the line has gone. A host checks them against its own
    /// protected paths (`destructive.protectedPaths`).
    std::vector<std::string> writes;
    /// The kinds of the write roots (ShellSandbox::write_roots) the line writes into, each once, in the order met. A
    /// root without a kind is "". Empty when the line writes into no root. Lets a host treat a scratchpad differently
    /// from an outputs folder without a new field for each.
    std::vector<std::string> write_kinds;
    /// The class the line would have if its arbitrary-code parts were left out: what `python3 script.py; rm -rf build`
    /// is without the script (destructive). Used when the code runs in a sandbox (ShellSandbox).
    ShellClass without_code = ShellClass::kReadOnly;
    /// The line runs code it does not show (some part is arbitrary-code, whatever `cls` says now).
    bool runs_code = false;
    /// `cls` was lowered from arbitrary-code to `without_code` because the code runs in a sandbox without network. A
    /// host that approves classes should approve arbitrary-code too before it lets such a line through.
    bool contained_code = false;
    /// The class is `kUnknown` only because a reader could not read some construct of the line (not because of a
    /// program it does not know, and nothing worse in it). Such a line is often harmless, and the model that wrote it
    /// can write it again in a form the reader understands. A host that has an automatic approver can deny it with
    /// the reason and ask for that, instead of asking a person.
    bool rewritable = false;
};

/// Where the command runs, when the host knows. Code in a sandbox that has no network and only the project's files
/// can do less than code on the machine: it cannot send anything out and cannot reach the home folder or the system.
/// ClassifyShell then rates the code below the network, deletes and privilege, so the worst part of
/// `python3 script.py; rm -rf build` is the delete, and `npm test && curl https://example.com` is egress.
/// The default (not sandboxed) is the strict one: code is arbitrary-code, the most severe class.
struct ShellSandbox {
    bool confined = false;    ///< only the project's files (or none) are reachable
    bool network = true;      ///< the network is reachable from inside; false: none at all
    bool ContainsCode() const { return confined && !network; }
    /// Places the host lets the command write to besides the working tree (see curblane::WriteRoot). A write to a path
    /// under one is write-local and not destructive. Deletes are not affected: they stay destructive.
    std::vector<WriteRoot> write_roots;
};

/// Classifies `line`. Never throws.
ShellVerdict ClassifyShell(const std::string& line, ShellDialect dialect = ShellDialect::kBash,
                           const ShellSandbox& sandbox = ShellSandbox());

/// One simple command of a line, classified on its own, for an approval that covers more than the exact line.
struct ShellSubCommand {
    std::string text;     ///< its words, joined
    std::string prefix;   ///< what a "don't ask again for `<prefix> …`" rule names ("git push", "npm run build", "make");
                          ///< empty: no such rule may be offered (an interpreter, a shell, a wrapper, a network tool
                          ///< whose download and upload are one class, a name only known when it runs, an assignment)
    ShellClass cls = ShellClass::kReadOnly;
};

/// The line's simple commands (bash), as VS Code and Claude Code split them for "don't ask again". Empty when the line
/// cannot be split faithfully (another dialect, a command substitution, a line the parser does not support): then
/// only the exact line may be approved. Never throws.
std::vector<ShellSubCommand> SplitForApproval(const std::string& line, ShellDialect dialect = ShellDialect::kBash);

/// The same path rules for one path a file tool reads or writes: a write is `kWriteLocal`, or `kDestructive` outside
/// the working tree or into `.git`; reading or writing a credential store, or writing an agent's own configuration,
/// is `kPrivilege`; a read is otherwise `kReadOnly`. Never throws.
ShellVerdict ClassifyPath(const std::string& path, bool write);

/// Whether `path` is an agent's or an editor's own configuration, which can change what the agent may do or run code
/// later (`.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json`, `.envrc`, `.pre-commit-config.yaml`, ...).
bool AgentConfigPath(const std::string& path);

/// Whether `path` matches `pattern`: a glob where `*` stays within a directory and `**` crosses directories, compared
/// with `\` as `/` and without case; a pattern without `/` matches the last part of the path.
bool PathPatternMatches(const std::string& pattern, const std::string& path);

/// Rewrites, in place, the words of a parsed line that read a variable bound plainly earlier in it (`X=build; rm "$X"`),
/// as the classifier reads them. For tools that show what was read (tests/shell_parse_cli.cpp).
struct ShellScript;
void ApplyBindings(ShellScript& s);

/// "read-only", "write-local", "unknown", "egress", "destructive", "privilege", "arbitrary-code".
const char* ShellClassName(ShellClass c);

/// How deep wrappers and nested shells are followed (`bash -c "sh -c '...'"`); deeper is unknown.
constexpr int kShellMaxDepth = 8;

}  // namespace curblane::detail
