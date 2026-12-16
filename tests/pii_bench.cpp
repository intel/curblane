// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Throughput of the PII detector. Not a test: `curblane-pii-bench [megabytes]` prints MB/s for text with no PII
// in it and for text dense with it, for the default types and for all of them, and for the whole engine's
// outbound path (which scans at most one window of a text, so is timed on one).
#include <charconv>
#include <chrono>
#include <cstdio>
#include <exception>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>

#include "curblane/guardrail_engine.h"
#include "curblane/pii.h"

using namespace curblane;

namespace {

template <class F>
double Seconds(F f, int reps) {
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < reps; ++i) f();
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count() / reps;
}

}  // namespace

static int RunBenchmark(int argc, char** argv) {
    std::size_t megabytes = 1;
    if (argc > 1) {
        const std::string_view argument(argv[1]);
        const auto result = std::from_chars(argument.data(), argument.data() + argument.size(), megabytes);
        if (result.ec != std::errc{} || result.ptr != argument.data() + argument.size() ||
            megabytes > std::numeric_limits<std::size_t>::max() / 1000000) {
            std::cerr << "megabytes must be a non-negative integer within the supported size\n";
            return 2;
        }
    }
    const std::size_t size = megabytes * 1000000;
    const char* prose_parts[] = {
        "The quarterly report covers shipping volumes, supplier lead times and warehouse capacity across three regions. ",
        "Order 20261012123456 shipped on the 12th; see commit 9fceb02d0ae598e95dc970b74767f19372d61af8 for details. ",
        "Totals were 1,234,567.89 DKK incl. VAT, version 1.2.3.4567, and the build took 14 ms. "};
    const char* pii_parts[] = {
        "Contact alex.morgan@example.com or call +44 20 7946 0958. ",
        "Card 4111 1111 1111 1111, IBAN DE89 3704 0044 0532 0130 00, SSN 078-05-1120, CPR 010190-1234. "};
    std::string prose, dense;
    while (prose.size() < size) for (const char* p : prose_parts) prose += p;
    while (dense.size() < size) { for (const char* p : prose_parts) dense += p; for (const char* p : pii_parts) dense += p; }

    pii::Config all_cfg;
    all_cfg.enabled.set();
    pii::Config subst_cfg;
    for (auto& op : subst_cfg.operators) op.kind = pii::Operator::Kind::kSurrogate;
    const pii::Detector defaults, all(all_cfg), substituting(subst_cfg);
    GuardrailEngine engine(Policy::Default());
    engine.RegisterDefaults();

    std::size_t sink = 0;
    for (const std::string* text : {&prose, &dense}) {
        const double mb = static_cast<double>(text->size()) / 1e6;
        // The engine scans at most Policy::kHardMaxScanChars of a text, so it is timed on one scan window.
        CheckContext c;
        c.checkpoint = Checkpoint::kOutbound;
        c.answer_text = text->substr(0, Policy::kHardMaxScanChars - 1000);
        const double window_mb = static_cast<double>(c.answer_text.size()) / 1e6;
        std::cout << (text == &prose ? "text with no PII" : "text with PII every ~400 bytes") << " (" << mb << " MB)\n"
                  << "  Find, default types : " << mb / Seconds([&] { sink += defaults.Find(*text).size(); }, 10) << " MB/s\n"
                  << "  Find, all types     : " << mb / Seconds([&] { sink += all.Find(*text).size(); }, 10) << " MB/s\n"
                  << "  Redact, default     : " << mb / Seconds([&] { sink += defaults.Redact(*text).size(); }, 10) << " MB/s\n"
                  << "  Substitute (stand-ins, new map each time): "
                  << mb / Seconds([&] { pii::SubstitutionMap m; sink += substituting.Substitute(*text, m).size(); }, 10) << " MB/s\n"
                  << "  engine, outbound    : " << window_mb / Seconds([&] { sink += engine.Check(c).replacement.size(); }, 3) << " MB/s\n";
    }
    return sink == 42 ? 1 : 0;  // keep the optimiser honest
}

int main(int argc, char** argv) {
    try {
        return RunBenchmark(argc, argv);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-pii-bench: %s\n", error.what());
        return 1;
    }
}
