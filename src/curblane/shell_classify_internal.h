// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal to the shell-command classifier: what shell_classify.cpp (bash, the command table) and shell_powershell.cpp
// share.
#pragma once

#include <string>
#include <vector>

#include "program_spec.h"
#include "shell_classify.h"
#include "shell_parse.h"

namespace curblane::detail::shellc {

/// Raises `v` to `c` (never lowers it), recording `why` when it says something.
void Raise(ShellVerdict& v, ShellClass c, const std::string& why);
/// Folds `from` into `into`.
void Merge(ShellVerdict& into, const ShellVerdict& from);
/// A path a command writes to: outside the working tree or into .git is destructive; unknown when not known.
void CheckWritePath(ShellVerdict& v, const ShellWord& w, const std::string& who);
/// Whether an absolute path is under one of the write roots of the classification in progress on this thread
/// (ShellSandbox::write_roots). False outside a classification.
bool InWriteRoot(const std::string& path);
/// A delete of named paths (recorded in ShellVerdict::removes when each is known and inside the tree).
void RaiseRemoval(ShellVerdict& v, const std::vector<const ShellWord*>& targets, const std::string& who);
/// A native program and its arguments, through the bash command table (`git`, `curl`, `python`, ...).
void ClassifyNative(const std::vector<ShellWord>& argv, bool piped_in, int depth, ShellVerdict& v);
/// A program by its spec (program_spec.h), the arguments after its name; for the Windows specs.
void ApplyProgramSpec(const ProgramSpec& spec, const std::string& name, const std::vector<ShellWord>& argv, int depth,
                      ShellVerdict& v);
/// A whole line in either dialect, one level deeper.
ShellVerdict ClassifyAt(const std::string& line, ShellDialect dialect, int depth);
/// The PowerShell dialect (shell_powershell.cpp).
ShellVerdict ClassifyPowerShellLine(const std::string& line, int depth);
/// What the PowerShell reader took for commands, for the differential test against PowerShell's own parser
/// (curblane-eval/shell/differential/).
struct PsReadCommand {
    std::vector<std::string> words;   ///< the command name (after a call operator) and its arguments: values when known
    std::vector<bool> known;          ///< per word: its value is static (no variable, group or subexpression)
    std::vector<bool> param;          ///< per word: taken for a parameter (`-Name`, `-Name:value`)
    bool native = false;              ///< taken for a native program, which gets an array argument as written
};
struct PsRead {
    ShellVerdict verdict;                 ///< ClassifyShell's, for the whole line
    std::vector<PsReadCommand> commands;  ///< every command classified as one, nested ones too, in that order
    /// every file redirection's target (`> out.txt`, `2>> log`), nested ones too: its value when known, and whether it is
    std::vector<std::pair<std::string, bool>> redirects;
    bool unsupported = false;             ///< a part was not read (a statement it does not follow, unbalanced, ...)
    std::string why;
};
/// Classifies `line` as PowerShell, recording what the reader took for commands.
PsRead ReadPowerShell(const std::string& line);
/// The cmd.exe dialect (shell_powershell.cpp).
ShellVerdict ClassifyCmdLine(const std::string& line, int depth);
/// An environment variable that makes programs run what it names (PAGER, LD_PRELOAD, PATH, COMSPEC, ...).
bool RunsProgramEnv(const std::string& name);
/// The credential store a path names or may reach (`~/.ssh/id_rsa`, `/etc/shadow`, `.env`, a glob over the home
/// directory), or "" when it names none.
std::string CredentialPath(const ShellWord& w);
/// Raises `v` to privilege when `program` (lower case, no directory) reads what one of `args` names and that is a
/// credential store. Programs that only see names (`ls`, `stat`, `cd`, `echo`, `Test-Path`) are left alone.
void CheckCredentialReads(ShellVerdict& v, const std::string& program, const std::vector<ShellWord>& args);

}  // namespace curblane::detail::shellc
