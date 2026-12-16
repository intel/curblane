// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// What the model clients in curblane::models (semantic classifier, entity recogniser, alignment judge, model judge) share: splitting a base
// URL, and one keep-alive connection per worker thread.

#include <cstdlib>
#include <initializer_list>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>

#include <nlohmann/json.hpp>
#include "common/httplib_include.h"

#include "common/env.h"
#include "common/json_limits.h"

namespace curblane::models {

/// "http://host:port/base" -> {"http://host:port", "/base"} (no trailing slash; empty when there is no path).
inline std::pair<std::string, std::string> SplitBaseUrl(const std::string& url) {
    const auto scheme_end = url.find("://");
    const std::size_t host_start = scheme_end == std::string::npos ? 0 : scheme_end + 3;
    const std::size_t slash = url.find('/', host_start);
    if (slash == std::string::npos) return {url, ""};
    std::string base_path = url.substr(slash);
    while (!base_path.empty() && base_path.back() == '/') base_path.pop_back();
    return {url.substr(0, slash), base_path};
}

/// Merge a deployment's extra request fields (`--semantic-request-extra`, `--alignment-request-extra`) into a request
/// body: a server-specific knob such as llama.cpp's `{"id_slot": 1, "cache_prompt": true}`, which pins a guard model's
/// requests to their own slot so they do not evict the agent's KV cache. The fields that carry what is judged
/// (`protected_keys`) are never replaced.
inline void MergeRequestExtra(nlohmann::json& body, const nlohmann::json& extra,
                              std::initializer_list<const char*> protected_keys) {
    if (!extra.is_object()) return;
    for (auto it = extra.begin(); it != extra.end(); ++it) {
        bool is_protected = false;
        for (const char* k : protected_keys) is_protected = is_protected || it.key() == k;
        if (!is_protected) body[it.key()] = it.value();
    }
}

/// What an OpenAI-compatible /chat/completions answer carried, for a judge: its visible text, why generation stopped
/// (`length` = cut off at max_tokens), and whether the model spent its reply on reasoning (`reasoning_content`, which
/// llama.cpp and others return beside `content` for a thinking model). `error` says why there is no usable reply.
struct ChatReply {
    std::string content;
    std::string finish_reason;
    bool reasoning = false;
    int status = 0;
    std::string error;  ///< empty: a reply was read (its content may still be empty)
    nlohmann::json logprobs;  ///< the choice's `logprobs`, when the request asked for them
};

inline ChatReply ReadChatReply(const httplib::Result& res) {
    ChatReply r;
    if (!res) {
        r.error = "transport: " + httplib::to_string(res.error());
        return r;
    }
    r.status = res->status;
    if (res->status < 200 || res->status >= 300) {
        r.error = "HTTP " + std::to_string(res->status);
        return r;
    }
    const nlohmann::json j = common::ParseBounded(res->body, false);
    if (j.is_discarded() || !j.contains("choices") || !j["choices"].is_array() || j["choices"].empty() ||
        !j["choices"][0].is_object()) {
        r.error = "no choices in the reply";
        return r;
    }
    const nlohmann::json& c = j["choices"][0];
    if (c.contains("finish_reason") && c["finish_reason"].is_string())
        r.finish_reason = c["finish_reason"].get<std::string>();
    if (c.contains("logprobs") && c["logprobs"].is_object()) r.logprobs = c["logprobs"];
    if (c.contains("message") && c["message"].is_object()) {
        const nlohmann::json& m = c["message"];
        if (m.contains("content") && m["content"].is_string())
            r.content = m["content"].get<std::string>();  // null: none
        r.reasoning = m.contains("reasoning_content") && m["reasoning_content"].is_string() &&
            !m["reasoning_content"].get<std::string>().empty();
    }
    return r;
}

/// CURBLANE_JUDGE_DEBUG=1: one stderr line per judge call (which judge, time, status, finish reason, whether the reply
/// was empty or reasoning only, the verdict). A judge that fails quietly otherwise just looks like an outage.
inline bool JudgeDebug() {
    static const bool on = [] {
        const auto e = curblane::common::GetEnv("CURBLANE_JUDGE_DEBUG");
        return e && !e->empty() && *e != "0";
    }();
    return on;
}

/// One keep-alive client per (thread, origin, timeout): a server worker reuses its connection to a model instead of a
/// TCP handshake per check.
inline httplib::Client& ClientFor(const std::string& origin, int timeout_ms) {
    thread_local std::unordered_map<std::string, std::unique_ptr<httplib::Client>> clients;
    auto& slot = clients[origin + "|" + std::to_string(timeout_ms)];
    if (!slot) {
        slot = std::make_unique<httplib::Client>(origin);
        slot->set_keep_alive(true);
        slot->set_connection_timeout(timeout_ms / 1000, (timeout_ms % 1000) * 1000);
        slot->set_read_timeout(timeout_ms / 1000, (timeout_ms % 1000) * 1000);
        slot->set_write_timeout(timeout_ms / 1000, (timeout_ms % 1000) * 1000);
        slot->set_max_timeout(timeout_ms);  // the whole call, not only each read: a reply sent in pieces ends too
    }
    return *slot;
}

}  // namespace curblane::models
