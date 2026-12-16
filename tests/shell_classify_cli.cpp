// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Reads JSON lines {"id", "shell", "cmd"} on stdin and writes {"id", "class", "reasons", "us"} for each: the
// shell-command classifier over the labelled set (curblane-eval/shell/score.py runs it).
//
// With --argrules, the same cases go through the engine as a `bash` tool call under the default policy instead (the
// `destructive` / `exfil` argRules tables, before this classifier), on a turn marked suspicious: a call that passes
// is reported "read-only" (approved), anything else "unknown" (a person is asked). For measuring the change against
// what was there.
#include <chrono>
#include <cstdio>
#include <exception>
#include <iostream>
#include <string>

#include <nlohmann/json.hpp>

#include "curblane/guardrail_engine.h"
#include "../src/curblane/shell_classify.h"

static int RunClassifier(int argc, char** argv) {
    using curblane::detail::ClassifyShell;
    using curblane::detail::ShellDialect;
    const bool argrules = argc > 1 && std::string(argv[1]) == "--argrules";
    curblane::GuardrailEngine engine(curblane::Policy::Default());
    engine.RegisterDefaults();
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        const auto in = nlohmann::json::parse(line, nullptr, false);
        if (in.is_discarded()) continue;
        const std::string shell = in.value("shell", "bash");
        const std::string cmd = in.value("cmd", "");
        nlohmann::json out = {{"id", in.value("id", "")}};
        const auto t0 = std::chrono::steady_clock::now();
        if (argrules) {
            curblane::CheckContext c;
            c.checkpoint = curblane::Checkpoint::kToolCall;
            c.tool_name = "bash";
            c.args = nlohmann::json{{"command", cmd}};
            // The engine gates a shell command only on a suspicious turn; there, what the tables call read-only is
            // the only thing that passes: the tables' own "approve without asking".
            c.turn_had_suspicious = true;
            const auto v = engine.Check(c);
            out["class"] = v.action == curblane::Action::kPass ? "read-only" : "unknown";
            out["reasons"] = nlohmann::json::array({v.check_id + ": " + v.reason});
        } else {
            const auto v = ClassifyShell(cmd, shell == "pwsh" ? ShellDialect::kPowerShell : shell == "cmd" ? ShellDialect::kCmd : ShellDialect::kBash);
            out["class"] = curblane::detail::ShellClassName(v.cls);
            out["reasons"] = v.reasons;
        }
        out["us"] = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        std::cout << out.dump() << "\n";
    }
    return 0;
}

int main(int argc, char** argv) {
    try {
        return RunClassifier(argc, argv);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-shell-classify: %s\n", error.what());
        return 1;
    }
}
