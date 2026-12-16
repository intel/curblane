// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// PowerShell command lines that PowerShell 7 runs differently from how the reader first read them. Each was approved as
// read-only while pwsh created a marker file (`ni M`). A line the reader cannot be sure of is not approved. Found by a
// review of the shell readers.

#include <gtest/gtest.h>

#include <string>

#include "../src/curblane/shell_classify.h"

using curblane::detail::ClassifyShell;
using curblane::detail::ShellClass;
using curblane::detail::ShellDialect;

namespace {
bool Safe(const std::string& line) {
    const ShellClass c = ClassifyShell(line, ShellDialect::kPowerShell).cls;
    return c == ShellClass::kReadOnly || c == ShellClass::kWriteLocal;
}
// rm -rf is not what pwsh would run here, but it is what the classifier cannot call safe: it shows the line was read
// as commands, or was not read at all.
}  // namespace

TEST(PowerShellReaderDifferentials, AHereStringOpenedWithACurlyQuoteIsNotRead) {
    // PowerShell takes the curly quotes for quotes: the body ends at the line that starts with ’@ and what follows is run
    EXPECT_FALSE(Safe("echo @\xE2\x80\x98\n\xE2\x80\x99\n\xE2\x80\x99@\nRemove-Item -Recurse C:/x\n\xE2\x80\x99 #\xE2\x80\x99\n"));
    EXPECT_FALSE(Safe("echo @\xE2\x80\x9C\n\xE2\x80\x9D\n\xE2\x80\x9D@\nRemove-Item -Recurse C:/x\n\xE2\x80\x9D #\xE2\x80\x9D\n"));
    // an ASCII here-string is still read
    EXPECT_TRUE(Safe("echo @'\nhello\n'@"));
}

TEST(PowerShellReaderDifferentials, ABareCarriageReturnEndsALine) {
    EXPECT_FALSE(Safe("echo @\"\r\nx\r\"@\r\nRemove-Item -Recurse C:/x\r\n\"@\"#\"\r\n"));
    EXPECT_FALSE(Safe("echo a\rRemove-Item -Recurse C:/x"));
    // CR LF is an ordinary Windows line ending
    EXPECT_TRUE(Safe("Get-ChildItem\r\nGet-Date"));
}

TEST(PowerShellReaderDifferentials, AScriptBlockInAnAttributeIsNotRead) {
    EXPECT_FALSE(Safe("[ValidateScript({Remove-Item -Recurse C:/x; $true})][int]$x = 1"));
    // a type literal and a typed hash table are still read
    EXPECT_TRUE(Safe("[System.IO.Path]::GetFileName('a.txt')"));
    EXPECT_TRUE(Safe("[pscustomobject]@{a=1}"));
}
