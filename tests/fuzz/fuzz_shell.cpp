// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// libFuzzer target over the shell readers and the classifier (docs/plan-parser-differential.md). The first byte picks
// the dialect (bash, PowerShell, cmd), the rest is the line. Besides what AddressSanitizer and libFuzzer's time and
// memory limits catch (a crash, a read out of bounds, a hang, a blow-up), it checks that:
//   - the verdict is the same twice (nothing depends on state left behind);
//   - a line a reader says it could not read is never approved: bash's ParseBash, PowerShell's reader.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "../../src/curblane/shell_classify.h"
#include "../../src/curblane/shell_classify_internal.h"
#include "../../src/curblane/shell_parse.h"

using namespace curblane::detail;

namespace {

bool Approved(ShellClass c) { return c == ShellClass::kReadOnly || c == ShellClass::kWriteLocal; }

[[noreturn]] void Fail(const char* what, const std::string& line) {
    std::fprintf(stderr, "fuzz_shell: %s\nline (%zu bytes): ", what, line.size());
    for (const unsigned char c : line) std::fprintf(stderr, c >= 0x20 && c < 0x7F ? "%c" : "\\x%02x", c);
    std::fprintf(stderr, "\n");
    std::abort();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    const ShellDialect dialect = data[0] % 3 == 0   ? ShellDialect::kBash
                                 : data[0] % 3 == 1 ? ShellDialect::kPowerShell
                                                    : ShellDialect::kCmd;
    const std::string line(reinterpret_cast<const char*>(data + 1), size - 1);

    const ShellVerdict v = ClassifyShell(line, dialect);
    const ShellVerdict again = ClassifyShell(line, dialect);
    if (v.cls != again.cls || v.reasons != again.reasons) Fail("the verdict differs on the same line", line);

    if (dialect == ShellDialect::kBash && Approved(v.cls) && ParseBash(line).unsupported)
        Fail("approved a line the bash reader cannot read", line);
    if (dialect == ShellDialect::kPowerShell) {
        const shellc::PsRead r = shellc::ReadPowerShell(line);
        if (r.verdict.cls != v.cls) Fail("ReadPowerShell's verdict is not ClassifyShell's", line);
        if (Approved(v.cls) && r.unsupported) Fail("approved a line the PowerShell reader cannot read", line);
    }
    return 0;
}

#ifdef CURBLANE_FUZZ_OWN_MAIN   // clang-cl links libFuzzer without its main (CMakeLists.txt)
extern "C" int LLVMFuzzerRunDriver(int* argc, char*** argv, int (*cb)(const std::uint8_t*, std::size_t));
int main(int argc, char** argv) { return LLVMFuzzerRunDriver(&argc, &argv, LLVMFuzzerTestOneInput); }
#endif
