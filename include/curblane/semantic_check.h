// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The "semantic" rail — a seam for a LOCAL neural content-safety classifier
// (Meta PromptGuard-86M, Llama Guard 3 1B, ShieldGemma, …) that catches what the
// deterministic regex checks structurally cannot: multilingual / transliterated
// injections, paraphrased jailbreaks, obfuscated indirect payloads.
//
// This header only defines the ADAPTER. No model, no OpenVINO, no extra
// dependency ships here. A caller wires a real classifier via
// GuardrailEngine::SetSemanticClassifier(ClassifyFn); until then the `semantic`
// check in guardrail-policy.json stays `"on": false` and nothing runs.
//
// See docs/prompt-injection-defense-strategy.md (Layer 2) for the intended
// PromptGuard-on-NPU deployment.

#include <nlohmann/json.hpp>

#include "curblane/features.h"
#include "curblane/guardrail_engine.h"

namespace curblane {

// `ClassifyResult` / `ClassifyFn` are declared in guardrail_engine.h (the engine
// holds a ClassifyFn member).

#if CURBLANE_HAS_SEMANTIC
/// Build a CheckFn that runs `classify` over the text for the active checkpoint
/// (`segment_text` on inbound, `answer_text` on outbound) and maps the result to
/// a Verdict.
///
/// `cfg` is the `checks.semantic` object from the policy:
///   { "threshold": 0.8,               // min score to act on
///     "action": "flag" | "block",     // what an unsafe result produces
///     "unavailableAction": "pass" | "flag" | "block" }  // classify() unavailable
///                                       // (no classifier, or result.available == false);
///                                       // default "pass", or "block" when the check's
///                                       // `failMode` is "closed"
///
/// Trusted inbound content is skipped (same as the regex prompt-injection
/// check). A throwing `classify` is left to propagate — the engine's
/// fail-open/closed wrapper (RunOne) then applies the policy's failMode.
CheckFn MakeSemanticCheck(ClassifyFn classify, const nlohmann::json& cfg);
#endif  // CURBLANE_HAS_SEMANTIC

}  // namespace curblane
