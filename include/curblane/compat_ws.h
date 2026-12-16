// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Drop-in shim for callers that still spell the engine's namespace
// `ws::guardrails` (where `ws` means *websocket*). Include this instead of
// "curblane/guardrail_engine.h" to keep existing `ws::guardrails::Foo` names
// resolving without call-site edits.
//
//   #include "curblane/compat_ws.h"
//   ws::guardrails::GuardrailEngine engine(ws::guardrails::Policy::Default());
//
// New code should use `curblane::` directly.

#include "curblane/guardrail_engine.h"

namespace ws {
namespace guardrails = ::curblane;
}
