// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Test tool, not a test: reads lines "<Type>\t<value>" from stdin and prints 1 when the detector, with only that type on and the
// field-name hint saying what the value is, reports the whole value as that type, else 0. tests/ids_oracle.py feeds it random
// values and compares the answers with an independent implementation of the same rules (python-stdnum).
#include <cstdio>
#include <exception>
#include <iostream>
#include <string>

#include "curblane/pii.h"

static int RunProbe() {
    using namespace curblane::pii;
    std::string line;
    while (std::getline(std::cin, line)) {
        const std::size_t tab = line.find('\t');
        Type t{};
        if (tab == std::string::npos || !ParseType(line.substr(0, tab), &t)) { std::cout << "?\n"; continue; }
        const std::string value = line.substr(tab + 1);
        Config c;
        c.enabled.reset();
        c.enabled.set(static_cast<std::size_t>(t));
        const Detector d(c);
        const auto found = d.Find(value, t);
        std::cout << (found.size() == 1 && found[0].type == t && found[0].pos == 0 && found[0].len == value.size() ? '1' : '0') << "\n";
    }
    return 0;
}

int main() {
    try {
        return RunProbe();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "curblane-ids-probe: %s\n", error.what());
        return 1;
    }
}
