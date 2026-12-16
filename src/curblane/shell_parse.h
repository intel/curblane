// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: a parser for bash / POSIX sh command lines, for the shell-command classifier
// (docs/plan-shell-command-safety.md). It never runs or expands anything: it says which simple commands a line holds,
// with their words as far as they are known without running anything, their redirections, and the text of every
// command hidden inside the line (`$(...)`, backticks, `<(...)`, `>(...)`), which the caller parses in turn.
//
// What it does not handle it says so (`unsupported`), and the classifier treats that as unknown, never as safe:
// unbalanced quotes or brackets, anything whose meaning depends on state the reader cannot see (a variable bash evaluates
// again, an array subscript, a character bash does not treat as the reader does), and input past the bounds below.
// Compound commands (`if`, `for`, `while`, functions) and `[[ ]]` are read, except a test that compares with -eq and the
// like, or checks -v / -R, on an operand that is not a number or a plain name: bash evaluates such an operand again.
#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace curblane::detail {

struct ShellWord {
    std::string text;       ///< quotes removed and escapes resolved; an expansion is left in as written (`$X`, `$(...)`)
    bool expanded = false;  ///< holds a parameter, arithmetic or command expansion: the value is not known
    bool glob = false;      ///< holds an unquoted `*`, `?` or `[`
    bool quoted = false;    ///< any part of it was quoted or escaped
};

struct ShellRedirect {
    std::string op;          ///< `<` `>` `>>` `>|` `<>` `<&` `>&` `&>` `&>>` `<<` `<<-` `<<<`
    int fd = -1;             ///< an explicit descriptor (`2>`), or -1
    ShellWord target;        ///< the file, descriptor, here-document delimiter or here-string
    std::string heredoc;     ///< for `<<` and `<<-`: the document's text
    bool heredoc_expands = false;  ///< the delimiter was unquoted, so the document's `$...` and backticks are live
};

struct ShellCommand {
    std::vector<std::pair<std::string, ShellWord>> assignments;  ///< `X=1` before the command name
    std::vector<ShellWord> argv;                                 ///< empty for a line of assignments only
    std::vector<ShellRedirect> redirects;
    bool piped_in = false;   ///< stdin is the previous command's output (`a | b`: true for b)
    bool piped_out = false;  ///< stdout goes to the next command
    bool background = false; ///< ends with `&`
    /// The operator before it: "" (the line's start), ";", "\n", "&&", "||", "|", "&". After `&&` or `||` it may not run.
    std::string after;
    bool grouped = false;    ///< inside `( )` or `{ }`: an assignment there may not outlive the group
};

struct ShellScript {
    std::vector<ShellCommand> commands;  ///< every simple command in order; grouping (`( )`, `{ }`) is flattened
    std::vector<std::string> nested;     ///< the text of every command substitution / process substitution
    std::vector<std::string> functions;  ///< the names of the functions the line defines (their bodies are in `commands`)
    bool unsupported = false;
    std::string why;                     ///< why it is unsupported
};

/// Parses `line`. Never throws; anything it cannot read faithfully sets `unsupported`.
ShellScript ParseBash(const std::string& line);

constexpr std::size_t kShellMaxChars = 64 * 1024;
constexpr std::size_t kShellMaxWords = 10000;

}  // namespace curblane::detail
