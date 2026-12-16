// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// Command lines that real bash runs differently from how the reader first read them. Each was approved as read-only
// while bash created a marker file (`rm -rf M`). A line the reader cannot be sure of is unsupported, and never approved.
// Found by a review of the shell readers.

#include <gtest/gtest.h>

#include <string>

#include "../src/curblane/shell_classify.h"
#include "../src/curblane/shell_parse.h"

using curblane::detail::ClassifyShell;
using curblane::detail::ParseBash;
using curblane::detail::ShellClass;

namespace {
bool Safe(const std::string& line) {
    const ShellClass c = ClassifyShell(line).cls;
    return c == ShellClass::kReadOnly || c == ShellClass::kWriteLocal;
}
}  // namespace

TEST(ShellReaderDifferentials, ACarriageReturnIsNotWhiteSpace) {
    // bash keeps `a\r#b` as one word, so `rm -rf M` runs; the reader took the CR for a space and `#b; rm -rf M` for a comment
    EXPECT_FALSE(Safe("echo a\r#b; rm -rf M"));
    EXPECT_FALSE(Safe("X=a\recho rm -rf M"));
    // a CR before the end line of a here-document does not end it in bash
    EXPECT_FALSE(Safe("cat <<EOF\nEOF\r\necho '$(rm -rf M)'\n"));
    EXPECT_TRUE(ParseBash("echo a\rb").unsupported);
}

TEST(ShellReaderDifferentials, AHereDocumentDelimiterIsNotBraceExpanded) {
    EXPECT_FALSE(Safe("cat <<{a,b}\na\necho '$(rm -rf M)'\n"));
}

TEST(ShellReaderDifferentials, QuotesInsideAParameterExpansionAreNotRead) {
    EXPECT_FALSE(Safe("echo ${x:-\"\\\"}\"}; rm -rf M; echo ${y:-\"\\\"}\"}"));
    EXPECT_FALSE(Safe("echo \"${x:-'$(rm -rf M)'}\""));
    EXPECT_FALSE(Safe("echo ${x:-\"'\"$(rm -rf M)\"'\"}"));
    // a quoted span with nothing in it that quoting could hide is plain text, outside double quotes
    EXPECT_FALSE(ParseBash("echo ${x:-'a'}").unsupported);
    EXPECT_TRUE(ParseBash("echo \"${x:-'a'}\"").unsupported);
}

TEST(ShellReaderDifferentials, ADollarParenParenIsArithmeticOrASubshellAndOnlyPlainArithmeticIsRead) {
    EXPECT_FALSE(Safe("echo $((rm -rf M); (echo b))"));
    EXPECT_FALSE(Safe("echo $((rm -rf M) )"));
    EXPECT_FALSE(Safe("echo $(( 1 + '$(rm -rf M; echo 1)' ))"));
    EXPECT_FALSE(Safe("X='a[$(rm -rf M)]'; echo $((X))"));   // bash evaluates the value of X again
    EXPECT_FALSE(Safe("echo $['$(rm -rf M)1']"));
    // plain arithmetic is still read
    EXPECT_FALSE(ParseBash("echo $((1 + 2))").unsupported);
    EXPECT_FALSE(ParseBash("echo $(( (1 + 2) * 3 ))").unsupported);
}

TEST(ShellReaderDifferentials, IndirectExpansionTransformationsAndDoubleBracketsAreNotRead) {
    EXPECT_FALSE(Safe("X='a[$(rm -rf M)]'; echo ${!X}"));
    EXPECT_FALSE(Safe("X='$(rm -rf M)'; echo ${X@P}"));
    EXPECT_FALSE(Safe("[[ 'a[$(rm -rf M)]' -eq 0 ]]"));
    EXPECT_TRUE(ParseBash("echo ${!x}").unsupported);
    // arrays and positional parameters still read
    EXPECT_FALSE(ParseBash("echo ${a[@]} ${#a[@]} ${@}").unsupported);
}

TEST(ShellReaderDifferentials, ABackslashBeforeAQuoteInsideBackticksIsNotRead) {
    EXPECT_FALSE(Safe("echo \"`echo \\\"'\\\"; rm -rf M; echo \\\"'\\\"`\""));
}

TEST(ShellReaderDifferentials, ABraceExpansionIsNotDoneOnAWordWithADollar) {
    // a{b,$}c{d,e} makes $cd and $ce, which bash expands as variables
    const auto script = ParseBash("echo a{b,$}c{d,e}");
    ASSERT_FALSE(script.commands.empty());
    ASSERT_GE(script.commands[0].argv.size(), 2u);
    EXPECT_TRUE(script.commands[0].argv[1].expanded);
    // a plain brace expansion is still done
    EXPECT_EQ(ParseBash("echo {a,b}{c,d}").commands[0].argv.size(), 5u);
}

// A name given to a builtin that evaluates it as an expression or with a subscript runs the command in the subscript.
TEST(ShellReaderDifferentials, BuiltinsThatEvaluateTheirArgumentsAreNotRead) {
    for (const char* line : {"X='a[$(rm -rf M)]'; declare -i Y=X", "X='a[$(rm -rf M)]'; let Y=X", "typeset -i Y=1",
                             "declare -n R=X; echo $R", "read 'a[$(rm -rf M)]' <<< 1", "unset 'a[$(rm -rf M)]'",
                             "printf -v 'a[$(rm -rf M)]' %s 1", "echo ${ rm -rf M; }", "echo ${| rm -rf M; }"}) {
        EXPECT_TRUE(ParseBash(line).unsupported) << line;
        EXPECT_FALSE(Safe(line)) << line;
    }
    for (const char* line : {"export PATH=$PATH:/opt/bin", "declare -A map", "read -r line < file", "local x=1; echo $x",
                             "printf '%s' hello", "echo ${HOME} ${PATH:-x}"})
        EXPECT_FALSE(ParseBash(line).unsupported) << line;
}
