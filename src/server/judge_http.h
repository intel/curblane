// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The model judge over HTTP (curblane/judge.h): an OpenAI-compatible /chat/completions endpoint serving an
// instruction model, the same one the semantic classifier and the alignment judge can use.

#include <string>

#include <nlohmann/json.hpp>

#include "curblane/judge.h"

namespace curblane::server {

struct JudgeHttpConfig {
    std::string base_url;
    std::string model;
    std::string bearer_token;
    int timeout_ms = 20000;
    int max_tokens = 512;
    nlohmann::json request_extra = nlohmann::json::object();   ///< e.g. llama.cpp's {"id_slot": 1}; never `messages`
    /// Stop the reply before its `reason`: the verdict and confidence come first, so with the same prompt they are what
    /// the full reply would have said, and the time spent writing the reason is saved. Verdicts then carry no reason.
    bool verdict_only = false;
    /// The verdict token and no more: the reply stops at the comma after `{"violates": true`, and the model's
    /// probabilities for `true` and `false` at that token give the confidence (p(true) / (p(true) + p(false))), the way
    /// decision models such as Jev and Cloudflare's Clef answer. At temperature 0 the verdict is the one the full reply
    /// would have given. Needs `top_logprobs` (llama.cpp has it; without them the verdict is read from the text).
    /// Verdicts carry no reason. Takes precedence over `verdict_only`.
    bool decision = false;
};

/// The chat messages for one question: the task's instructions plus the answer format, then the content.
nlohmann::json JudgeMessages(const JudgeRequest& req);

/// `{"violates": bool, "confidence": 0..1, "reason": "..."}` (a <think> block, fences or prose around it tolerated;
/// so is a reply cut off before `reason`, as verdict-only mode asks); anything else is `available = false`.
JudgeResult ParseJudgeReply(const std::string& assistant_text);

/// Decision mode: the choice's `logprobs`, read at the first token written as `true` or `false`. No such token is
/// `available = false`.
JudgeResult ParseJudgeDecision(const nlohmann::json& logprobs);

JudgeFn MakeHttpJudge(JudgeHttpConfig cfg);

}  // namespace curblane::server
