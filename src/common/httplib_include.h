// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The one way the server includes cpp-httplib. The vendored header defines _CRT_SECURE_NO_WARNINGS on Windows, which
// switches off the /sdl rejections of getenv, fopen and the like for the rest of a source file when no CRT header has been
// included before it (AGENTS.md: never define it). Including the CRT headers first makes that define have no effect.
#pragma once

// clang-format off
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <httplib.h>
// clang-format on
