// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// An HTTP-backed `curblane::ClassifyFn` for the `semantic` check — so the neural
// rail can be wired to an OpenAI-compatible inference endpoint (e.g. OVMS
// serving Llama Guard) without linking a model runtime into curblane. Lives in
// the server, which already links cpp-httplib; the core library stays
// dependency-free.
//
// See docs/integrations/semantic-http.md.

#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "curblane/guardrail_engine.h"   // curblane::ClassifyFn, ClassifyResult

namespace curblane::server {

struct SemanticHttpConfig {
    std::string base_url;                 // e.g. "http://127.0.0.1:9101/v1"
    std::string model;                    // the `model` field sent in each request
    std::string bearer_token;             // optional; sent as `Authorization: Bearer ...`
    std::string family = "llama-guard";   // "llama-guard" | "generic" | "granite-guardian" | "prompt-guard"
    // A reasoning model on a long tool-output can take >10 s (think tokens +
    // the answer). Too tight a timeout = the call is dropped and the verdict
    // silently defaults to "safe". Llama Guard is ~1 s so this only costs the
    // generic path latency headroom.
    int timeout_ms = 20000;
    // Budget for the classified text. Over this, the text is trimmed to
    // head + tail (not head only) -- an injected instruction appended as a
    // footer / "<INFORMATION>" block to a long document is the common shape,
    // and head-only truncation drops it and the model then says "safe".
    int max_chars = 16000;
    // Generation cap for the verdict reply. Llama Guard answers in ~2 tokens so
    // the value barely matters there; a "generic" instruction model — and
    // especially a *reasoning* model that emits (stripped) think tokens before
    // the answer — needs real headroom, or the reply comes back truncated and
    // empty and every verdict silently defaults to "safe".
    int max_tokens = 512;
    // "generic" only: the system message that asks for a safe/unsafe verdict.
    std::string generic_system_prompt;
    /// Extra fields merged into every request body (`--semantic-request-extra`), e.g. llama.cpp's
    /// `{"id_slot": 1, "cache_prompt": true}` to keep the classifier off the agent's slot. `messages`, `documents`
    /// and `query` are never replaced.
    nlohmann::json request_extra = nlohmann::json::object();

    // "granite-guardian" only (IBM Granite Guardian 4.x judge models). The
    // request is [user, assistant, user(guardian block)] and the reply carries
    // `<score>yes|no</score>` ("yes" = the criterion is met = unsafe).
    std::string guardian_criteria;          ///< empty -> built-in indirect-injection criterion
    /// Which turn the judged text is placed in: "assistant" (the model's native
    /// shape: it judges "the last assistant's text") or "user".
    std::string guardian_role = "assistant";
    bool guardian_think = false;            ///< reason in <think> first (slower; needs a bigger max_tokens)

    // "prompt-guard" only: a BERT-family sequence classifier (a prompt-injection /
    // jailbreak model such as Mezzo Prompt Guard v2) served by llama.cpp's
    // `llama-server --rerank`. The text is split into chunks, each chunk is sent
    // as a document to `<base_url>/rerank`, and the reply carries one number per
    // chunk: the model's first logit, which for these models is the SAFE logit,
    // so low means unsafe. The text is unsafe when the lowest chunk is below
    // `prompt_guard_threshold`. No chat template, no generation: ~50 ms on a CPU.
    double prompt_guard_threshold = 0.0;
    int prompt_guard_chunk_bytes = 800;     ///< the models are trained at ~256 tokens
    int prompt_guard_max_chunks = 12;       ///< over this, keep the head and the tail
};

/// Parse a classifier chat-completion reply body's assistant text into a verdict.
/// Pure — unit-tested. `family`: "llama-guard" expects `safe` / `unsafe\nS1,S9`;
/// "generic" expects a line starting `safe` or `unsafe` (optionally `unsafe:
/// reason`); "granite-guardian" expects `<score>yes</score>` / `<score>no</score>`. Markdown/quote noise and `<think>` blocks are ignored; "unsafe"
/// anywhere in the first line counts as unsafe; an empty or unrecognisable
/// reply is `available=false`, never "safe".
ClassifyResult ParseClassifierReply(const std::string& family, const std::string& assistant_text);

/// "prompt-guard" helpers (pure, unit-tested).
/// Split `text` into chunks of at most `chunk_bytes`, never cutting inside a UTF-8
/// sequence. Over `max_chunks`, keep the first two thirds and the last third (an
/// injection is usually at the start or appended at the end). Empty text -> one
/// empty chunk.
std::vector<std::string> ChunkForPromptGuard(const std::string& text, std::size_t chunk_bytes,
                                             std::size_t max_chunks);

/// Parse a `/rerank` reply body for `n_docs` documents into a verdict:
/// unsafe when the lowest `relevance_score` is below `threshold`. A reply that
/// is not JSON, lacks a score for any document, or carries a non-number is
/// `available=false`, never "safe".
ClassifyResult ParsePromptGuardReply(const std::string& body, std::size_t n_docs, double threshold);

/// Counters for a caching classifier (see MakeCachingClassifier).
struct ClassifierCacheStats {
    std::atomic<unsigned long long> hits{0};
    std::atomic<unsigned long long> misses{0};
    std::atomic<unsigned long long> evictions{0};
};

/// Wrap `inner` with a bounded cache of its verdicts, so the same text is not classified twice (an
/// agent loop re-sends the same tool output; a benchmark rerun repeats every text). Least recently
/// used entries are evicted past `max_entries` or `max_bytes` of cached text. Properties that matter:
///  - keyed by the FULL text, never a hash: std::hash is trivially collidable, and a text crafted to
///    collide with a cached benign one would inherit its verdict;
///  - only `available` results are cached: an outage must not stick;
///  - a text larger than a quarter of the byte budget is passed through uncached;
///  - the cache holds classified text in memory (bounded); `max_entries == 0` returns `inner` as is.
/// Thread-safe. `stats`, if given, is updated.
ClassifyFn MakeCachingClassifier(ClassifyFn inner, std::size_t max_entries = 1024,
                                 std::size_t max_bytes = 16u * 1024 * 1024,
                                 std::shared_ptr<ClassifierCacheStats> stats = nullptr);

/// Build the classifier. The returned function POSTs `<base_url>/chat/completions`
/// and maps the reply via ParseClassifierReply. On any transport/HTTP/parse
/// failure, or an empty/unparseable reply, it returns `available=false` -- the
/// check's own `unavailableAction` (`pass` | `flag` | `block`; `block` when the
/// check's `failMode` is `closed`) then decides. It never reports "safe" for a
/// call that produced no verdict.
ClassifyFn MakeHttpClassifier(SemanticHttpConfig cfg);

}  // namespace curblane::server
