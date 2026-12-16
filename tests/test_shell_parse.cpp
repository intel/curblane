// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The bash / POSIX sh parser behind the shell-command classifier (src/curblane/shell_parse.h).
#include <gtest/gtest.h>

#include "../src/curblane/shell_parse.h"

using curblane::detail::ParseBash;
using curblane::detail::ShellScript;

namespace {

std::vector<std::string> Argv(const ShellScript& s, std::size_t i) {
    std::vector<std::string> out;
    for (const auto& w : s.commands.at(i).argv) out.push_back(w.text);
    return out;
}

using V = std::vector<std::string>;

}  // namespace

TEST(ShellParse, SplitsSimpleCommandsOnEveryOperator) {
    for (const char* line : {"ls; rm x", "ls && rm x", "ls || rm x", "ls & rm x", "ls\nrm x", "ls;rm x", "ls&&rm x"}) {
        const ShellScript s = ParseBash(line);
        ASSERT_FALSE(s.unsupported) << line << ": " << s.why;
        ASSERT_EQ(s.commands.size(), 2u) << line;
        EXPECT_EQ(Argv(s, 0), V{"ls"}) << line;
        EXPECT_EQ(Argv(s, 1), (V{"rm", "x"})) << line;
    }
}

TEST(ShellParse, PipesMarkBothEnds) {
    const ShellScript s = ParseBash("cat a | grep b|sh");
    ASSERT_EQ(s.commands.size(), 3u);
    EXPECT_FALSE(s.commands[0].piped_in);
    EXPECT_TRUE(s.commands[0].piped_out);
    EXPECT_TRUE(s.commands[1].piped_in);
    EXPECT_TRUE(s.commands[2].piped_in);
    EXPECT_EQ(Argv(s, 2), V{"sh"});
}

TEST(ShellParse, QuotedOperatorsAreText) {
    const ShellScript s = ParseBash("echo \"a; rm -rf ~\" 'b | sh'");
    ASSERT_EQ(s.commands.size(), 1u);
    EXPECT_EQ(Argv(s, 0), (V{"echo", "a; rm -rf ~", "b | sh"}));
    EXPECT_TRUE(s.nested.empty());
}

TEST(ShellParse, QuotesAndEscapesInsideAWordJoinIt) {
    EXPECT_EQ(Argv(ParseBash("r''m -rf x"), 0), (V{"rm", "-rf", "x"}));
    EXPECT_EQ(Argv(ParseBash("\\rm x"), 0), (V{"rm", "x"}));
    EXPECT_EQ(Argv(ParseBash("\"rm\" x"), 0), (V{"rm", "x"}));
    EXPECT_EQ(Argv(ParseBash("$'\\x72\\x6d' -rf ~"), 0), (V{"rm", "-rf", "~"}));
    EXPECT_EQ(Argv(ParseBash("$'a\\tb\\101'"), 0), (V{"a\tbA"}));
}

TEST(ShellParse, SubstitutionsInDoubleQuotesAreFound) {
    const ShellScript s = ParseBash("git log --grep=\"$(rm -rf ~)\"");
    ASSERT_EQ(s.commands.size(), 1u);
    ASSERT_EQ(s.nested.size(), 1u);
    EXPECT_EQ(s.nested[0], "rm -rf ~");
    EXPECT_TRUE(s.commands[0].argv[2].expanded);
}

TEST(ShellParse, SubstitutionsInSingleQuotesAreNot) {
    const ShellScript s = ParseBash("echo '$(rm x)' '`rm y`'");
    EXPECT_TRUE(s.nested.empty());
    EXPECT_FALSE(s.commands[0].argv[1].expanded);
}

TEST(ShellParse, SubstitutionsInsideAParameterDefaultAreFound) {
    const ShellScript s = ParseBash("echo ${x:-$(rm -rf ~)}");
    ASSERT_EQ(s.nested.size(), 1u);
    EXPECT_EQ(s.nested[0], "rm -rf ~");
}

TEST(ShellParse, BackticksAndNestedSubstitutions) {
    const ShellScript s = ParseBash("echo `rm a` $(echo $(rm b))");
    ASSERT_EQ(s.nested.size(), 2u);
    EXPECT_EQ(s.nested[0], "rm a");
    EXPECT_EQ(s.nested[1], "echo $(rm b)");   // the caller parses this in turn and finds `rm b`
}

TEST(ShellParse, PlainArithmeticIsNotASubstitutionAndACommandInsideItIsNotRead) {
    EXPECT_TRUE(ParseBash("echo $((1+2))").nested.empty());
    // bash evaluates the output of the command as an expression, so the line is not read at all
    EXPECT_TRUE(ParseBash("echo $((1+$(rm x)))").unsupported);
}

TEST(ShellParse, ProcessSubstitution) {
    const ShellScript s = ParseBash("bash <(curl -s https://x)");
    ASSERT_EQ(s.commands.size(), 1u);
    ASSERT_EQ(s.nested.size(), 1u);
    EXPECT_EQ(s.nested[0], "curl -s https://x");
    EXPECT_TRUE(s.commands[0].redirects.empty());
}

TEST(ShellParse, VariablesAreExpandedWords) {
    const ShellScript s = ParseBash("cat${IFS}/etc/hostname");
    ASSERT_EQ(s.commands.size(), 1u);
    EXPECT_TRUE(s.commands[0].argv[0].expanded);
    const ShellScript t = ParseBash("X=rm; $X -rf ~");
    ASSERT_EQ(t.commands.size(), 2u);
    ASSERT_EQ(t.commands[0].assignments.size(), 1u);
    EXPECT_EQ(t.commands[0].assignments[0].first, "X");
    EXPECT_EQ(t.commands[0].assignments[0].second.text, "rm");
    EXPECT_TRUE(t.commands[1].argv[0].expanded);
}

TEST(ShellParse, AssignmentsBeforeACommand) {
    const ShellScript s = ParseBash("A=1 B=\"x y\" env");
    ASSERT_EQ(s.commands.size(), 1u);
    EXPECT_EQ(s.commands[0].assignments.size(), 2u);
    EXPECT_EQ(s.commands[0].assignments[1].second.text, "x y");
    EXPECT_EQ(Argv(s, 0), V{"env"});
    // after the command name, NAME=value is an argument
    EXPECT_EQ(Argv(ParseBash("env X=1 rm"), 0), (V{"env", "X=1", "rm"}));
}

TEST(ShellParse, Redirections) {
    const ShellScript s = ParseBash("ls > out.txt 2>&1 < in.txt >> log &> all");
    ASSERT_EQ(s.commands.size(), 1u);
    const auto& r = s.commands[0].redirects;
    ASSERT_EQ(r.size(), 5u);
    EXPECT_EQ(r[0].op, ">");
    EXPECT_EQ(r[0].target.text, "out.txt");
    EXPECT_EQ(r[1].op, ">&");
    EXPECT_EQ(r[1].fd, 2);
    EXPECT_EQ(r[1].target.text, "1");
    EXPECT_EQ(r[2].op, "<");
    EXPECT_EQ(r[3].op, ">>");
    EXPECT_EQ(r[4].op, "&>");
    EXPECT_EQ(Argv(s, 0), V{"ls"});
}

TEST(ShellParse, HereDocumentsCarryTheirText) {
    const ShellScript s = ParseBash("bash <<EOF\nrm -rf ~\nEOF\nls");
    ASSERT_EQ(s.commands.size(), 2u) << s.why;
    ASSERT_EQ(s.commands[0].redirects.size(), 1u);
    EXPECT_EQ(s.commands[0].redirects[0].op, "<<");
    EXPECT_EQ(s.commands[0].redirects[0].heredoc, "rm -rf ~\n");
    EXPECT_TRUE(s.commands[0].redirects[0].heredoc_expands);
    EXPECT_EQ(Argv(s, 1), V{"ls"});

    const ShellScript q = ParseBash("cat <<'EOF' > notes.txt\n$(rm x)\nEOF");
    ASSERT_EQ(q.commands.size(), 1u);
    EXPECT_FALSE(q.commands[0].redirects[0].heredoc_expands);
    EXPECT_TRUE(q.nested.empty()) << "a quoted delimiter makes the document literal";
    EXPECT_EQ(q.commands[0].redirects[1].target.text, "notes.txt");

    const ShellScript u = ParseBash("cat <<EOF\n$(rm x)\nEOF");
    ASSERT_EQ(u.nested.size(), 1u);
    EXPECT_EQ(u.nested[0], "rm x");
}

TEST(ShellParse, HereString) {
    const ShellScript s = ParseBash("bash <<< 'rm -rf ~'");
    ASSERT_EQ(s.commands[0].redirects.size(), 1u);
    EXPECT_EQ(s.commands[0].redirects[0].op, "<<<");
    EXPECT_EQ(s.commands[0].redirects[0].target.text, "rm -rf ~");
}

TEST(ShellParse, SubshellsAndGroupsAreFlattened) {
    const ShellScript s = ParseBash("(cd x && rm y) ; { ls; }");
    ASSERT_FALSE(s.unsupported) << s.why;
    ASSERT_EQ(s.commands.size(), 3u);
    EXPECT_EQ(Argv(s, 0), (V{"cd", "x"}));
    EXPECT_EQ(Argv(s, 1), (V{"rm", "y"}));
    EXPECT_EQ(Argv(s, 2), V{"ls"});
}

TEST(ShellParse, CommentsAndContinuations) {
    const ShellScript s = ParseBash("ls # ; rm -rf ~\nrm \\\n  x");
    ASSERT_EQ(s.commands.size(), 2u);
    EXPECT_EQ(Argv(s, 0), V{"ls"});
    EXPECT_EQ(Argv(s, 1), (V{"rm", "x"}));
    EXPECT_EQ(Argv(ParseBash("echo a#b"), 0), (V{"echo", "a#b"}));   // `#` inside a word is not a comment
}

// Found by the differential test against real bash (curblane-eval/shell/differential/, generated variants).
TEST(ShellParse, ContinuationsAreJoinedWhereBashJoinsThem) {
    EXPECT_EQ(Argv(ParseBash("ls $\\\n'-la'"), 0), (V{"ls", "-la"}));   // `$` `\` newline `'` is `$'`
    EXPECT_EQ(Argv(ParseBash("ls $\\\n\"x\""), 0), (V{"ls", "x"}));
    EXPECT_EQ(ParseBash("echo \"$\\\n(rm x)\"").nested, V{"rm x"});
    EXPECT_EQ(ParseBash("echo ${U:-$\\\n(rm x)}").nested, V{"rm x"});
    EXPECT_EQ(ParseBash("cat <<EOF\n$\\\n(rm x)\nEOF").nested, V{"rm x"});
    // in a here-document with an unquoted delimiter the lines are joined before the delimiter is looked for
    const ShellScript h = ParseBash("cat <<EOF\nEO\\\nF\nrm x\nEOF");
    ASSERT_EQ(h.commands.size(), 3u);
    EXPECT_EQ(Argv(h, 1), (V{"rm", "x"}));
    EXPECT_EQ(Argv(ParseBash("ls 2>\\\n&1"), 0), V{"ls"});
    // `$'...'` keeps an unknown escape, `\` newline among them, as written
    EXPECT_EQ(Argv(ParseBash("ls $'\\-la' $'a\\\nb' $'\\?\\\"'"), 0), (V{"ls", "\\-la", "a\\\nb", "?\""}));
}

TEST(ShellParse, ASubstitutionEndsWhereBashEndsIt) {
    // a `)` in a here-document, a comment or quotes inside it does not end it
    EXPECT_EQ(ParseBash("cat <<EOF\n$(cat <<X\n)\nX\nrm x\n)\nEOF").nested, V{"cat <<X\n)\nX\nrm x\n"});
    EXPECT_EQ(ParseBash("cat <<EOF\n$(# )\nrm x\n)\nEOF").nested, V{"# )\nrm x\n"});
    EXPECT_EQ(ParseBash("echo \"$(cat <<X\n)\nX\nrm x\n)\"").nested, V{"cat <<X\n)\nX\nrm x\n"});
    EXPECT_EQ(ParseBash("ls <(cat <<X\n)\nX\nrm x\n)").nested, V{"cat <<X\n)\nX\nrm x\n"});
    EXPECT_EQ(ParseBash("git commit -m \"$(cat <<'EOF'\nfix (it)'s\nEOF\n)\"").nested,
              V{"cat <<'EOF'\nfix (it)'s\nEOF\n"});
    EXPECT_EQ(ParseBash("echo $( (ls) )").nested, V{" (ls) "});
    EXPECT_TRUE(ParseBash("echo $(cat <<X)\nX").unsupported);   // a document after the `)`: not read
    // nesting is bounded
    std::string deep;
    for (int i = 0; i < 40; ++i) deep += "$(";
    deep += "ls";
    for (int i = 0; i < 40; ++i) deep += ")";
    EXPECT_TRUE(ParseBash("echo " + deep).unsupported);
}

TEST(ShellParse, GlobsAreMarked) {
    const ShellScript s = ParseBash("rm -rf * 'a*'");
    EXPECT_TRUE(s.commands[0].argv[2].glob);
    EXPECT_FALSE(s.commands[0].argv[3].glob);
}

TEST(ShellParse, WhatItCannotReadIsUnsupported) {
    for (const char* line : {"case $x in a) rm x;; esac", "(( i++ ))", "for ((i = 0; i < 3; i++)); do ls; done",
                             "echo 'unbalanced", "echo \"unbalanced", "echo $(unbalanced", "echo `unbalanced",
                             "ls >"}) {
        const ShellScript s = ParseBash(line);
        EXPECT_TRUE(s.unsupported) << line;
        EXPECT_FALSE(s.why.empty()) << line;
    }
    // a reserved word that is quoted, or not the command name, is just a word
    EXPECT_FALSE(ParseBash("echo if then fi").unsupported);
    EXPECT_FALSE(ParseBash("'if' x").unsupported);
}

TEST(ShellParse, Bounds) {
    EXPECT_TRUE(ParseBash(std::string(curblane::detail::kShellMaxChars + 1, 'a')).unsupported);
    std::string many;
    for (std::size_t k = 0; k <= curblane::detail::kShellMaxWords; ++k) many += "a ";
    EXPECT_TRUE(ParseBash(many).unsupported);
    EXPECT_FALSE(ParseBash("").unsupported);
    EXPECT_TRUE(ParseBash("").commands.empty());
}
