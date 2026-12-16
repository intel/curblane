// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// What the shell classifier knows about a program, as data (docs/plan-program-specs.md). The built-in specs are the
// JSON files in src/curblane/programs/, embedded at build time; a host adds its own through the policy
// (`destructive.programs`). One schema for both, checked by ParsePrograms.
#pragma once

#include <cstddef>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "shell_classify.h"

namespace curblane::detail {

/// A file embedded at build time (cmake/EmbedFiles.cmake).
struct EmbeddedFile {
    const char* name;
    const char* data;
    std::size_t size;
};
extern const EmbeddedFile kProgramFiles[];
extern const std::size_t kProgramFilesCount;

/// What the value of a value-taking option is.
enum class ValueRole {
    kNone,      ///< a value with nothing to check (a name, a number, a format)
    kWrites,    ///< a path the program writes
    kReads,     ///< a path the program reads (checked against the credential stores)
    kRemoves,   ///< a path the program deletes
    kProgram,   ///< a program the program runs
    kCommand,   ///< command text the program runs (classified as a line)
    kHost,      ///< another computer
    kLocation,  ///< where a program works: another computer when it names one (`rest:https://...`, `user@host:path`), else a path checked like one written
};

struct OptionSpec {
    bool sets_class = false;
    ShellClass cls = ShellClass::kReadOnly;   ///< when sets_class: the class the option gives the call
    ValueRole value = ValueRole::kNone;
    std::string reason;
};

struct ProgramSpec {
    ShellClass cls = ShellClass::kUnknown;
    std::string reason;                          ///< plain words for a person ("deletes resources in the cluster")
    /// a flag present raises the class, or lowers it (a dry run); a key ending in `*` matches any flag that starts so
    std::map<std::string, ShellClass> flags;
    std::map<std::string, std::string> flag_reasons;   ///< what a flag that raises the class does, in plain words
    std::set<std::string> dry_run;   ///< flags that make the whole call a dry run: their class wins over every other flag
    /// plain arguments that raise the class wherever they are (`delete`, `terminate-instances`, Windows' `/M`); matched
    /// without regard to case, `*` in a key matches any run of characters
    std::map<std::string, ShellClass> words;
    std::map<std::string, std::string> word_reasons;
    std::map<std::string, OptionSpec> options;   ///< options that take a value, and what the value is
    std::map<std::string, ProgramSpec> sub;      ///< subcommands; a key may be two words ("repo add")
    bool has_no_args = false;
    ShellClass no_args = ShellClass::kUnknown;
    std::string paths;                           ///< "", "all", "last": which plain arguments are written to
    bool removes = false;                        ///< deletes its plain arguments
    int program_at = -1;                         ///< a wrapper: from this plain argument on is a command
    std::vector<std::string> dialects;           ///< empty: every dialect
    /// [command, class] pairs, each a unit test (tests/test_program_specs.cpp); the dialect is the spec's first, or bash
    std::vector<std::pair<std::string, std::string>> examples;

    /// A Windows program (dialects pwsh/cmd only), stored as `name@win`: `/x` and `/x:value` are switches, flags and
    /// subcommands match without regard to case, and `words` also see switches.
    bool windows = false;

    /// Does `flag` (as written: `-n`, `--namespace`, `--namespace=x`, `/x`) take the next word as its value?
    bool TakesValue(const std::string& flag) const;
};

/// Programs by name (lower case, no directory or extension), with aliases resolved to the same spec. A Windows-only
/// spec is stored as `name@win` (WindowsKey), so a name can mean one thing in bash and another on Windows.
using ProgramTable = std::map<std::string, std::shared_ptr<const ProgramSpec>>;

/// Reads one JSON object of programs into `into`. Every problem is appended to `errors` ("kubectl.sub.get: unknown key
/// `clas`") and the program it is in is skipped; a program already in `into` is replaced when `replace`, an error
/// otherwise. Never throws.
void ParsePrograms(const nlohmann::json& j, ProgramTable& into, bool replace, std::vector<std::string>& errors,
                   const std::string& source = "");

/// The built-in programs (src/curblane/programs/*.json), parsed once. A problem in them is a build error, caught by the
/// unit tests (BuiltinProgramErrors).
const ProgramTable& BuiltinPrograms();
inline std::string WindowsKey(const std::string& name) { return name + "@win"; }
const std::vector<std::string>& BuiltinProgramErrors();

/// The table classification uses on this thread: the built-in one, or one a host extended (ScopedPrograms).
const ProgramTable& ActivePrograms();

/// Makes `table` the active one on this thread while it lives (the host's own programs over the built-in ones).
class ScopedPrograms {
public:
    explicit ScopedPrograms(const ProgramTable* table);
    ~ScopedPrograms();
    ScopedPrograms(const ScopedPrograms&) = delete;
    ScopedPrograms& operator=(const ScopedPrograms&) = delete;

private:
    const ProgramTable* saved_;
};

}  // namespace curblane::detail
