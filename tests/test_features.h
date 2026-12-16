// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Skipping a test that needs a check this build of curblane leaves out (CURBLANE_WITH_<MODULE>, curblane/features.h).
#pragma once

#include <gtest/gtest.h>

#include "curblane/features.h"

// A function, not the macro itself, so the condition is not a constant expression (MSVC C4127 under /WX).
inline bool CurblaneBuilt(int has) { return has != 0; }

#define CURBLANE_REQUIRE(module)                                                       \
    if (!CurblaneBuilt(CURBLANE_HAS_##module)) {                                       \
        GTEST_SKIP() << "this build of curblane leaves out " #module;                  \
    }

// For a test over the shipped policies, which turn on every check.
#define CURBLANE_REQUIRE_EVERY_MODULE()   \
    CURBLANE_REQUIRE(CONTENT_LIMITS)      \
    CURBLANE_REQUIRE(PROMPT_INJECTION)    \
    CURBLANE_REQUIRE(TOOL_SCHEMA)         \
    CURBLANE_REQUIRE(OUTPUT_INJECTION)    \
    CURBLANE_REQUIRE(SEMANTIC)            \
    CURBLANE_REQUIRE(ALIGNMENT)           \
    CURBLANE_REQUIRE(PII)                 \
    CURBLANE_REQUIRE(PII_NATIONAL_IDS)    \
    CURBLANE_REQUIRE(PII_CUSTOM)          \
    CURBLANE_REQUIRE(PII_SUBSTITUTION)    \
    CURBLANE_REQUIRE(SECRETS)             \
    CURBLANE_REQUIRE(SHELL_CLASSIFIER)    \
    CURBLANE_REQUIRE(JUDGE)               \
    CURBLANE_REQUIRE(ACTION_CHECKS)
