// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Evaluation tool, not a test: reads JSON lines {"text": "..."} from stdin and prints one JSON line per input,
// {"spans": [{"start": n, "end": n, "type": "Email"}, ...]}, with byte offsets into the text.
// `curblane-pii-spans [pack ...]` turns on the named packs ("all", "default", "names", ...); with none, the default types.
// curblane-eval/pii/benchmark.py drives it and converts the offsets to characters.
#include <cstdio>
#include <exception>
#include <iostream>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "curblane/pii.h"
#ifdef CURBLANE_SPANS_WITH_NER
#include "curblane/models/entity_http.h"
#endif

static int RunProbe(int argc, char** argv) {
    using namespace curblane::pii;
    Config c;
    int packs = 0;
    for (int i = 1; i < argc; ++i) {
#ifdef CURBLANE_SPANS_WITH_NER
        // `--ner-url URL`: the model is asked the way `curblane-server --ner-url` asks it (curblane::models::MakeHttpRecogniser)
        if (std::string(argv[i]) == "--ner-url" && i + 1 < argc) {
            curblane::models::EntityHttpConfig cfg;
            cfg.base_url = argv[++i];
            cfg.entities = {"Person", "Address", "Location", "Organization", "Nrp", "Date", "Identifier"};
            cfg.timeout_ms = 60000;
            c.recognisers.push_back(curblane::models::MakeHttpRecogniser(std::move(cfg)));
            continue;
        }
#endif
        ++packs;
    }
    if (packs > 0) c.enabled.reset();
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--ner-url") { ++i; continue; }
        std::bitset<kTypeCount> pack;
        if (!PackTypes(argv[i], &pack)) { std::cerr << "unknown pack: " << argv[i] << "\n"; return 2; }
        c.enabled |= pack;
    }
    const Detector d(c);
    std::string line;
    while (std::getline(std::cin, line)) {
        auto spans = nlohmann::json::array();
        const auto in = nlohmann::json::parse(line, nullptr, false);
        if (in.is_object() && in.contains("text") && in["text"].is_string()) {
            const std::string text = in["text"].get<std::string>();
            for (const Match& m : d.Find(text))
                spans.push_back({{"start", m.pos}, {"end", m.pos + m.len}, {"type", TypeName(m.type)}});
        }
        std::cout << nlohmann::json{{"spans", spans}}.dump() << "\n";
    }
    return 0;
}

int main(int argc, char** argv) {
    try {
        return RunProbe(argc, argv);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-pii-spans: %s\n", error.what());
        return 1;
    }
}
