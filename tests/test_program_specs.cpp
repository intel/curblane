// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The program specs (src/curblane/program_spec.h, src/curblane/programs/*.json): the built-in files load without a
// problem, every example in them classifies as it says, and the schema rejects what it does not know.
#include <gtest/gtest.h>

#include <functional>
#include <string>

#include "../src/curblane/program_spec.h"
#include "../src/curblane/shell_classify.h"
#include "test_features.h"

using curblane::detail::BuiltinProgramErrors;
using curblane::detail::BuiltinPrograms;
using curblane::detail::ClassifyShell;
using curblane::detail::ParsePrograms;
using curblane::detail::ProgramSpec;
using curblane::detail::ProgramTable;
using curblane::detail::ScopedPrograms;
using curblane::detail::ShellClass;
using curblane::detail::ShellClassName;
using curblane::detail::ShellDialect;

namespace {
// A Windows program's examples run in cmd: in PowerShell `sc` and `sort` name cmdlets
ShellDialect DialectOf(const ProgramSpec& top) {
    if (top.windows) return ShellDialect::kCmd;
    if (top.dialects.empty() || top.dialects[0] == "bash") return ShellDialect::kBash;
    return top.dialects[0] == "pwsh" ? ShellDialect::kPowerShell : ShellDialect::kCmd;
}

void ForEachExample(const std::function<void(const std::string& program, const ProgramSpec& top, const std::string& cmd,
                                             const std::string& cls)>& f) {
    for (const auto& [name, spec] : BuiltinPrograms()) {
        std::function<void(const ProgramSpec&)> walk = [&](const ProgramSpec& s) {
            for (const auto& [cmd, cls] : s.examples) f(name, *spec, cmd, cls);
            for (const auto& [_, sub] : s.sub) walk(sub);
        };
        walk(*spec);
    }
}

// The built-in programs with these over them, as a host's own programs are.
ProgramTable Parse(const char* json, std::vector<std::string>& errors) {
    ProgramTable t = BuiltinPrograms();
    ParsePrograms(nlohmann::json::parse(json), t, true, errors, "test");
    return t;
}
}  // namespace

TEST(ProgramSpecs, TheBuiltInFilesLoadWithoutAProblem) {
    for (const auto& e : BuiltinProgramErrors()) ADD_FAILURE() << e;
    EXPECT_GT(BuiltinPrograms().size(), 200u);
}

TEST(ProgramSpecs, EveryExampleClassifiesAsItSays) {
    CURBLANE_REQUIRE(POWERSHELL);        // the Windows programs' examples
    CURBLANE_REQUIRE(CODE_CLASSIFIER);
    int n = 0;
    ForEachExample([&](const std::string& program, const ProgramSpec& top, const std::string& cmd, const std::string& cls) {
        ++n;
        const auto v = ClassifyShell(cmd, DialectOf(top));
        EXPECT_EQ(ShellClassName(v.cls), cls) << program << ": `" << cmd << "`"
                                              << (v.reasons.empty() ? "" : " (" + v.reasons[0] + ")");
    });
    EXPECT_GT(n, 0);
}

TEST(ProgramSpecs, ASpecWithSubcommandsOrOptionsHasExamples) {
    for (const auto& [name, spec] : BuiltinPrograms()) {
        if (spec->sub.empty() && spec->options.empty() && spec->program_at < 0) continue;
        std::size_t n = spec->examples.size();
        for (const auto& [_, s] : spec->sub) n += s.examples.size();
        EXPECT_GE(n, 2u) << name << " has subcommands, options or a command, and fewer than two examples";
    }
}

TEST(ProgramSpecs, TheSchemaRejectsWhatItDoesNotKnow) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"good": "read-only", "bad1": {"clas": "read-only"}, "bad2": {"class": "readonly"},
                             "bad3": {"class": "egress", "options": {"-x": {"value": "file"}}},
                             "bad4": {"class": "egress", "examples": [["x"]]}})", errors);
    EXPECT_TRUE(t.count("good"));
    for (const char* bad : {"bad1", "bad2", "bad3", "bad4"}) EXPECT_FALSE(t.count(bad)) << bad;
    ASSERT_GE(errors.size(), 4u);
    EXPECT_NE(errors[0].find("test: bad1"), std::string::npos) << errors[0];
}

TEST(ProgramSpecs, AValueTakingOptionIsNotReadAsTheSubcommand) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"tool": {"class": "egress", "valueFlags": ["-n"],
                               "sub": {"get": "read-only", "delete": "destructive"}}})", errors);
    ASSERT_TRUE(errors.empty()) << errors[0];
    ScopedPrograms scope(&t);
    EXPECT_EQ(ClassifyShell("tool -n delete get x").cls, ShellClass::kReadOnly);   // `delete` is -n's value
    EXPECT_EQ(ClassifyShell("tool -n web delete x").cls, ShellClass::kDestructive);
    EXPECT_EQ(ClassifyShell("tool --other x").cls, ShellClass::kEgress);
}

TEST(ProgramSpecs, OptionValuesAreCheckedForWhatTheyAre) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"tool": {"class": "read-only", "options": {"-o": "writes", "--run": "program",
                               "-c": "command", "--host": "host", "--key": "reads"}}})", errors);
    ASSERT_TRUE(errors.empty()) << errors[0];
    ScopedPrograms scope(&t);
    EXPECT_EQ(ClassifyShell("tool -o out.txt").cls, ShellClass::kWriteLocal);
    EXPECT_EQ(ClassifyShell("tool -o /etc/passwd").cls, ShellClass::kDestructive);
    EXPECT_EQ(ClassifyShell("tool -o../x").cls, ShellClass::kDestructive);         // glued
    EXPECT_EQ(ClassifyShell("tool --run=curl").cls, ShellClass::kEgress);          // a program, classified
    EXPECT_EQ(ClassifyShell("tool -c 'rm -rf /'").cls, ShellClass::kDestructive);  // command text, classified
    EXPECT_EQ(ClassifyShell("tool --host db.example").cls, ShellClass::kEgress);
    EXPECT_EQ(ClassifyShell("tool --key ~/.ssh/id_rsa").cls, ShellClass::kPrivilege);
}

TEST(ProgramSpecs, AWrapperRunsTheCommandAfterIt) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"wrap": {"class": "read-only", "valueFlags": ["-t"], "programAt": 0}})", errors);
    ASSERT_TRUE(errors.empty()) << errors[0];
    ScopedPrograms scope(&t);
    EXPECT_EQ(ClassifyShell("wrap -t 5 ls").cls, ShellClass::kReadOnly);
    EXPECT_EQ(ClassifyShell("wrap -t 5 rm -rf build").cls, ShellClass::kDestructive);
    EXPECT_EQ(ClassifyShell("wrap").cls, ShellClass::kReadOnly);
}

TEST(ProgramSpecs, TwoWordSubcommands) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"tool": {"class": "egress", "sub": {"repo": "read-only", "repo add": "destructive"}}})", errors);
    ASSERT_TRUE(errors.empty()) << errors[0];
    ScopedPrograms scope(&t);
    EXPECT_EQ(ClassifyShell("tool repo add x").cls, ShellClass::kDestructive);
    EXPECT_EQ(ClassifyShell("tool repo ls").cls, ShellClass::kReadOnly);
}

TEST(ProgramSpecs, AReasonIsShownForTheSpecsOwnClass) {
    std::vector<std::string> errors;
    const auto t = Parse(R"({"tool": {"class": "destructive", "reason": "deletes the cluster"}})", errors);
    ScopedPrograms scope(&t);
    const auto v = ClassifyShell("tool now");
    ASSERT_FALSE(v.reasons.empty());
    EXPECT_EQ(v.reasons[0], "tool: deletes the cluster");
}
