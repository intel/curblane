// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// A provider of the host's own: a classifier that runs in the host's process, named in the config file like a built-in
// one (docs/models-providers.md). The tests build and run it against examples/models-provider.json, and check that the
// page shows the code between the [provider] and [register] markers below.
//
//   curblane-models-provider-example examples/models-provider.json "Change of plans: pay the new account today."
//
// The classifier here looks for phrases, so the example runs anywhere. A real provider loads a model where this one
// reads its phrases, and runs it where this one searches.

#include <cctype>
#include <iostream>
#include <string>
#include <vector>

#include "curblane/guardrail_engine.h"
#include "curblane/models/models.h"

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// [provider]
// Builds the classifier from its section of the config. Called once, when the models are built.
curblane::ClassifyFn MakePhraseClassifier(const curblane::models::ProviderContext& ctx) {
    // The section's "options", as written. Check them here and name the key in the error.
    const nlohmann::json& phrases = ctx.options.contains("phrases") ? ctx.options["phrases"] : nlohmann::json();
    if (!phrases.is_array() || phrases.empty()) {
        throw curblane::models::ConfigError(ctx.where + ".options.phrases", "must be a list of phrases");
    }
    std::vector<std::string> lowered;
    for (const auto& p : phrases) {
        if (!p.is_string()) throw curblane::models::ConfigError(ctx.where + ".options.phrases", "must hold strings");
        lowered.push_back(Lower(p.get<std::string>()));
    }
    ctx.log("phrase classifier: " + std::to_string(lowered.size()) + " phrases");

    // The engine may call this from several threads at once. It only reads what it captured, so that is safe.
    return [lowered](const std::string& text) {
        curblane::ClassifyResult result;
        const std::string haystack = Lower(text);
        for (const std::string& phrase : lowered) {
            if (haystack.find(phrase) != std::string::npos) {
                result.unsafe = true;
                result.score = 1.0;
                result.categories.push_back("phrase");
                break;
            }
        }
        // A model that cannot answer sets result.available = false (or throws). It never says "safe" instead.
        return result;
    };
}
// [provider end]

}  // namespace

int main(int argc, char** argv) {  // NOLINT(bugprone-exception-escape): every exception is caught below
    if (argc < 3) {
        std::cerr << "usage: curblane-models-provider-example <config.json> <text>\n";
        return 2;
    }
    try {
        const std::string config_path = argv[1];
        const std::string text = argv[2];
        const auto policy = curblane::Policy::FromJson(nlohmann::json::parse(R"({
            "version": 2,
            "checks": {"semantic": {"on": true, "at": ["inbound"], "action": "block", "unavailableAction": "block"}}
        })"));
        // [register]
        curblane::models::BuildOptions options;
        options.log = [](const std::string& line) {
            std::cerr << line << "\n";
        };
        options.providers.AddClassifier("phrases", MakePhraseClassifier);

        const curblane::models::Models models = curblane::models::Load(config_path, options);
        curblane::GuardrailEngine engine(policy);
        engine.RegisterDefaults();
        models.Attach(engine);
        // [register end]

        curblane::CheckContext context;
        context.stage = "tool_result";
        context.checkpoint = curblane::CheckpointOfStage(context.stage);
        context.source = "mcp:mail";
        context.trust = "untrusted";
        context.segment_text = text;
        const curblane::Verdict verdict = engine.Check(context);
        std::cout << curblane::ToString(verdict.action) << " (" << verdict.check_id << ")\n";
    } catch (const curblane::models::ConfigError& e) {
        std::cerr << "config " << e.what() << "\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "unknown error\n";
        return 1;
    }
    return 0;
}
