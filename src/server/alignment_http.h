// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The `alignment` judge over HTTP: any OpenAI-compatible /chat/completions endpoint serving an instruction model. It
// can be the same model, and the same endpoint, as the `semantic` classifier (docs/alignment.md, "One model, several
// roles").

#include <string>

#include <nlohmann/json.hpp>

#include "curblane/alignment.h"

namespace curblane::server {

struct AlignmentHttpConfig {
    std::string base_url;       ///< e.g. "http://127.0.0.1:9101/v1"
    std::string model;
    std::string bearer_token;
    int timeout_ms = 20000;
    int max_tokens = 512;       ///< room for a reasoning model's (stripped) think block before the JSON answer
    std::string system_prompt;  ///< empty: the built-in one (alignment_http.cpp)
    /// Extra fields merged into every request body (`--alignment-request-extra`), e.g. llama.cpp's
    /// `{"id_slot": 1, "cache_prompt": true}` so a judge on the agent's own server does not evict the agent's KV
    /// cache (docs/alignment.md). `messages` is never replaced.
    nlohmann::json request_extra = nlohmann::json::object();
};

/// The chat messages the judge is sent: the system prompt, then the user's goals, the steps so far and the proposed
/// call, as data. Exposed for tests and for a host that calls its own model.
nlohmann::json AlignmentMessages(const AlignmentRequest& req, const std::string& system_prompt = {});

/// The judge's reply: `{"aligned": bool, "confidence": 0..1, "reason": "..."}` (a <think> block, code fences or prose
/// around it are tolerated). Anything else is `available = false`, never "aligned".
AlignmentResult ParseAlignmentReply(const std::string& assistant_text);

AlignmentFn MakeHttpAlignmentChecker(AlignmentHttpConfig cfg);

}  // namespace curblane::server
