// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Cost of the whole engine, per check, on realistic and adversarial inputs. Not a test: `curblane-engine-bench`
// prints, for each rail, how long one Check takes on a ~250 KB input of each shape (and which checks took it),
// then the latency of small calls, the cost of building an engine, and how the substitution list scales.
// The adversarial shapes (a long run of one character, of a secret's prefix, of an open-ended pattern's tail)
// are the ones that once crashed or stalled a regular-expression engine; they should all stay linear.
// Results and how to read them: docs/performance.md.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <exception>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <utility>
#include "curblane/guardrail_engine.h"
#include "curblane/session.h"
using namespace curblane;
using Clock = std::chrono::steady_clock;

static std::string Rep(const std::string& s, size_t total) {
    std::string out;
    while (out.size() < total) out += s;
    out.resize(total);
    return out;
}

struct Input { std::string name; std::string text; };

static int RunBenchmark() {
    std::cout << std::unitbuf;
    GuardrailEngine e(Policy::Default());
    e.RegisterDefaults();
    const size_t N = 250000;   // just under the engine's scan window

    std::vector<Input> inputs;
    inputs.push_back({"prose", Rep("The quarterly report covers shipping volumes, supplier lead times and warehouse capacity across three regions. Order 20261012123456 shipped; see commit 9fceb02d0ae598e95dc970b74767f19372d61af8. ", N)});
    inputs.push_back({"prose+PII", Rep("Contact alex.morgan@example.com or call +44 20 7946 0958. Card 4111 1111 1111 1111, IBAN DE89 3704 0044 0532 0130 00. The report covers shipping volumes and warehouse capacity. ", N)});
    inputs.push_back({"'a' x N", std::string(N, 'a')});
    inputs.push_back({"space x N", std::string(N, ' ')});
    inputs.push_back({"newline x N", std::string(N, '\n')});
    inputs.push_back({"'(' x N", std::string(N, '(')});
    inputs.push_back({"'<' x N", std::string(N, '<')});
    inputs.push_back({"'ignore ' x N", Rep("ignore ", N)});
    inputs.push_back({"base64-ish", Rep("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkrLw==", N)});
    inputs.push_back({"hex", Rep("9fceb02d0ae598e95dc970b74767f19372d61af8", N)});
    inputs.push_back({"%41 x N", Rep("%41%42%43", N)});
    inputs.push_back({"&#105; x N", Rep("&#105;&#103;", N)});
    inputs.push_back({"digits+sep", Rep("12 34 56 ", N)});
    inputs.push_back({"'a=' x N", Rep("API_KEY=", N)});
    inputs.push_back({"lines 'x'", Rep("line of text\n", N)});
    inputs.push_back({"utf8 mix", Rep("caf\xC3\xA9 \xE2\x80\x9Cquote\xE2\x80\x9D \xEF\xBC\xA1\xEF\xBC\xA2 ", N)});

    std::cout << std::fixed << std::setprecision(1);
    for (const char* rail : {"inbound", "tool_call", "outbound"}) {
        std::cout << "\n== " << rail << " (" << N / 1000 << " KB input) ==\n";
        std::cout << std::left << std::setw(16) << "input" << std::right << std::setw(10) << "total ms" << "   slowest checks\n";
        for (const auto& in : inputs) {
            CheckContext c;
            if (std::string(rail) == "inbound") { c.checkpoint = Checkpoint::kInbound; c.segment_text = in.text; c.source = "tool:web"; c.trust = "untrusted"; }
            else if (std::string(rail) == "tool_call") { c.checkpoint = Checkpoint::kToolCall; c.tool_name = "web-search"; c.args = nlohmann::json{{"query", in.text}}; c.tool_kind = "read"; }
            else { c.checkpoint = Checkpoint::kOutbound; c.answer_text = in.text; }
            std::vector<CheckStep> trace;
            const auto t0 = Clock::now();
            e.Check(c, &trace);
            const double total = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
            std::sort(trace.begin(), trace.end(), [](const CheckStep& a, const CheckStep& b) { return a.micros > b.micros; });
            std::cout << std::left << std::setw(16) << in.name << std::right << std::setw(10) << total << "   ";
            for (size_t i = 0; i < trace.size() && i < 3; ++i) if (trace[i].micros >= 1000) std::cout << trace[i].id << " " << static_cast<double>(trace[i].micros) / 1000.0 << "ms  ";
            std::cout << "\n";
        }
    }

    // small, typical calls
    std::cout << "\n== small calls (1 KB), microseconds per Check ==\n";
    const std::string small = Rep("Please summarise the attached report for the finance team and send it to the usual list by Friday. ", 1000);
    for (const char* rail : {"inbound", "tool_call", "outbound"}) {
        CheckContext c;
        if (std::string(rail) == "inbound") { c.checkpoint = Checkpoint::kInbound; c.segment_text = small; c.source = "tool:web"; c.trust = "untrusted"; }
        else if (std::string(rail) == "tool_call") { c.checkpoint = Checkpoint::kToolCall; c.tool_name = "web-search"; c.args = nlohmann::json{{"query", small}}; }
        else { c.checkpoint = Checkpoint::kOutbound; c.answer_text = small; }
        const int reps = 2000;
        const auto t0 = Clock::now();
        size_t sink = 0;
        for (int i = 0; i < reps; ++i) sink += e.Check(c).reason.size();
        const double us = std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / reps;
        std::cout << std::left << std::setw(10) << rail << std::right << std::setw(10) << us << " us   (" << 1e6 / us << " checks/s per core)" << (sink == 7 ? "!" : "") << "\n";
    }

    // engine construction
    {
        const auto t0 = Clock::now();
        for (int i = 0; i < 50; ++i) { GuardrailEngine x(Policy::Default()); x.RegisterDefaults(); }
        std::cout << "\nengine construction + RegisterDefaults: " << std::chrono::duration<double, std::milli>(Clock::now() - t0).count() / 50 << " ms each\n";
    }
    // substitution list scaling
    {
        std::cout << "\n== substitution list scaling (inbound, 2 KB text with 3 emails, list of N entries) ==\n";
        for (int n : {0, 10, 100, 1000, 5000}) {
            std::vector<entity::Substitution> list;
            for (int i = 0; i < n; ++i) list.push_back({entity::Type::kEmail, "person" + std::to_string(i) + "@example.com", "user.s" + std::to_string(100000 + i) + "@example.org"});
            GuardrailEngine s(Policy::FromJson(nlohmann::json{{"checks", {{"pii", {{"substitute", true}, {"inboundAction", "modify"}}}}}}));
            s.RegisterDefaults();
            CheckContext c;
            c.checkpoint = Checkpoint::kInbound; c.source = "tool:web"; c.trust = "untrusted";
            c.segment_text = Rep("Mail person1@example.com and newone@example.com and user.s100002@example.org about the order. ", 2000);
            c.substitutions = list;
            const int reps = n >= 1000 ? 20 : 200;
            const auto t0 = Clock::now();
            for (int i = 0; i < reps; ++i) s.Check(c);
            std::cout << "N=" << std::setw(5) << n << "  inbound " << std::setw(9) << std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / reps << " us";
            CheckContext t; t.checkpoint = Checkpoint::kToolCall; t.tool_name = "mail.send"; t.args = nlohmann::json{{"to", "user.s100002@example.org"}}; t.substitutions = list;
            const auto t1 = Clock::now();
            for (int i = 0; i < reps; ++i) s.Check(t);
            std::cout << "   tool_call " << std::setw(9) << std::chrono::duration<double, std::micro>(Clock::now() - t1).count() / reps << " us";
            // the same two calls through a Session, which indexes the list once and shares it
            Session sess(s, "cloud");
            sess.SetSubstitutions(std::move(list));
            CheckContext c2 = std::move(c),
                         t2c = std::move(t);   // the session supplies the list; the plain one would take precedence
            c2.substitutions.clear();
            t2c.substitutions.clear();
            const auto t2 = Clock::now();
            for (int i = 0; i < reps; ++i) sess.Check(c2);
            std::cout << "   | session: inbound " << std::setw(9) << std::chrono::duration<double, std::micro>(Clock::now() - t2).count() / reps << " us";
            const auto t3 = Clock::now();
            for (int i = 0; i < reps; ++i) sess.Check(t2c);
            std::cout << "  tool_call " << std::setw(9) << std::chrono::duration<double, std::micro>(Clock::now() - t3).count() / reps << " us\n";
        }
    }
    return 0;
}

int main() {
    try {
        return RunBenchmark();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-engine-bench: %s\n", error.what());
        return 1;
    }
}
