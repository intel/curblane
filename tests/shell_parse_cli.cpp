// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Reads JSON lines {"id", "cmd"} on stdin and writes, for each, what the bash reader found (docs/plan-parser-differential.md):
//   {"id", "class", "unsupported", "why", "commands": [{"argv": [...], "known": bool, "glob": [index, ...]}]}
// with the commands of every command substitution too (bash runs those as well). "known": every word's text is what
// bash will pass (no expansion), after the variables the classifier substitutes; "glob": the words bash matches
// against file names. curblane-eval/shell/differential/ compares this with what real bash runs.
//
// With `--shell pwsh`, what the PowerShell reader took for commands (nested ones too), each word with whether its value
// is static and is a parameter, and whether the command was taken for a native program: {"id", "class", "unsupported",
// "why", "commands": [{"argv": [...], "known": [bool, ...], "param": [bool, ...], "native": bool}],
// "redirects": [{"text", "known"}]} (every file redirection's target), compared with
// PowerShell's own parser.
#include <cstdio>
#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <string>

#include <nlohmann/json.hpp>

#include "../src/curblane/shell_classify.h"
#include "../src/curblane/shell_classify_internal.h"
#include "../src/curblane/shell_parse.h"

static int RunParser(int argc, char** argv) {
    using namespace curblane::detail;
    const bool pwsh = argc == 3 && std::strcmp(argv[1], "--shell") == 0 && std::strcmp(argv[2], "pwsh") == 0;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        const auto in = nlohmann::json::parse(line, nullptr, false);
        if (in.is_discarded()) continue;
        const std::string cmd = in.value("cmd", "");
        nlohmann::json out = {{"id", in.value("id", "")}};
        if (pwsh) {
            const shellc::PsRead r = shellc::ReadPowerShell(cmd);
            out["class"] = ShellClassName(r.verdict.cls);
            out["unsupported"] = r.unsupported;
            out["why"] = r.why;
            nlohmann::json commands = nlohmann::json::array();
            for (const auto& c : r.commands)
                commands.push_back({{"argv", c.words}, {"known", c.known}, {"param", c.param}, {"native", c.native}});
            out["commands"] = commands;
            nlohmann::json redirects = nlohmann::json::array();
            for (const auto& [text, known] : r.redirects) redirects.push_back({{"text", text}, {"known", known}});
            out["redirects"] = redirects;
            std::cout << out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
            continue;
        }
        out["class"] = ShellClassName(ClassifyShell(cmd, ShellDialect::kBash).cls);
        nlohmann::json commands = nlohmann::json::array();
        bool unsupported = false;
        std::string why;
        std::function<void(const std::string&, int)> walk = [&](const std::string& text, int depth) {
            if (depth > 8) return;
            ShellScript s = ParseBash(text);
            if (!s.unsupported) ApplyBindings(s);
            if (s.unsupported) {
                unsupported = true;
                if (why.empty()) why = s.why;
                return;
            }
            for (const auto& c : s.commands) {
                if (c.argv.empty()) continue;
                nlohmann::json argv = nlohmann::json::array();
                nlohmann::json glob = nlohmann::json::array();
                bool known = true;
                for (const auto& w : c.argv) {
                    if (w.glob) glob.push_back(argv.size());   // set only for a `*?[` written without quotes
                    argv.push_back(w.text);
                    known = known && !w.expanded;
                }
                commands.push_back({{"argv", argv}, {"known", known}, {"glob", glob}});
            }
            for (const auto& n : s.nested) walk(n, depth + 1);
        };
        walk(cmd, 0);
        out["unsupported"] = unsupported;
        out["why"] = why;
        out["commands"] = commands;
        // a word can hold bytes that are not UTF-8 (`$'\x80'`): written as U+FFFD rather than throwing
        std::cout << out.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    }
    return 0;
}

int main(int argc, char** argv) {
    try {
        return RunParser(argc, argv);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-shell-parse: %s\n", error.what());
        return 1;
    }
}
