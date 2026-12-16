// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The time limits in the tests that feed a large input to a scanner are there to catch work that grows faster than the
// input (a quadratic scan), not to measure speed. A Debug build runs several times slower than a Release build (no
// optimisation, checked iterators), so its limits are wider. A scan that is quadratic misses them by far more.
#pragma once

namespace curblane_tests {
#ifdef NDEBUG
inline constexpr int kSlowBuild = 1;
#else
inline constexpr int kSlowBuild = 5;
#endif
}  // namespace curblane_tests
