// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The guardrail HTTP endpoint logic, independent of the transport so it can be
// unit-tested without opening a socket. main.cpp adapts cpp-httplib request /
// response objects onto this.

#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "conversation_signals.h"
#include "curblane/guardrail_engine.h"   // curblane::ClassifyFn

namespace curblane::server {

struct Result {
    int status = 200;
    nlohmann::json body;
};

/// The `X-Curblane-*` response headers a check result should carry, derived from
/// the response body. Empty for non-check bodies. `X-Curblane-Engine` is added
/// by the transport, not here. Values are single-line and length-bounded.
std::vector<std::pair<std::string, std::string>> VerdictHeaders(const nlohmann::json& body);

// --- request guard ---------------------------------------------------------
// The server is a local sidecar, but a browser on the same machine can still
// reach 127.0.0.1 -- and the agents this protects browse attacker-controlled
// pages. The guard closes the browser paths and adds an optional shared secret:
//   * `Host` must be one of `allowed_hosts` (defeats DNS rebinding);
//   * a request carrying an `Origin` header is refused (a browser made it; no
//     legitimate client of this API is a web page);
//   * a POST must be `Content-Type: application/json` (a cross-site form or
//     `text/plain` POST is a CORS "simple request" that needs no preflight);
//   * when `token` is set, `Authorization: Bearer <token>` is required.
struct GuardConfig {
    std::string token;                        ///< empty -> no bearer check
    std::vector<std::string> allowed_hosts;   ///< lowercase host names, no port
};

struct GuardResult {
    int status = 0;        ///< 0 = allowed; else the HTTP status to answer with
    std::string code;
    std::string message;
};

GuardResult CheckRequestGuard(const GuardConfig& cfg, const std::string& method,
                              const std::string& content_type, const std::string& origin,
                              const std::string& host, const std::string& authorization);

struct HandlersOptions {
    /// Accept a per-request `policy` field (the eval harnesses use it; `--allow-request-policy`). Off by default: a
    /// request carrying one is refused with 403, because a caller could otherwise switch every check off
    /// (`"policy":"off"`) -- and the caller can be the very agent the server screens.
    bool allow_request_policy = false;
    /// Refuse a per-request `policy` that Policy::Lint finds problems with (400
    /// `invalid_policy`) instead of running it with the offending keys ignored.
    bool strict_policy = false;
    /// Every request carries the server's bearer token (`--token-file` / CURBLANE_TOKEN). Without it an approval is
    /// not accepted at /v1/guardrails/decision: the agent the server screens may reach the server too, and must not
    /// approve its own calls. A refusal is accepted either way (it only makes things stricter).
    bool callers_authenticated = false;
    /// The judge for the `alignment` check (curblane/models/alignment_http.h). Empty: the check, when a policy turns it on, reports
    /// itself unavailable. With it, the server keeps each `conversation_id`'s history for the judge.
    AlignmentFn alignment_checker;
    /// The model judge for `topic-control` and `grounding` (curblane/models/judge_http.h). With it and `grounding` on, the server keeps
    /// each `conversation_id`'s retrieved text for the turn.
    JudgeFn judge;
    /// Find people, addresses and places for the `pii` check (see curblane/models/entity_http.h), side by side. Empty: only the built-in scanner.
    std::vector<entity::Recogniser> entity_recognisers;
    /// Called once for every `check` that was evaluated, `pass` included, with a record that describes the decision and
    /// carries none of the content: `{kind: "evaluation", ts, conversation_id?, context, verdict}` (`ToAuditJson` of
    /// both). `curblane-server --audit-log` writes each as one JSON line. Called on the request's thread: keep it short.
    std::function<void(const nlohmann::json&)> audit;
};

class Handlers {
public:
    /// `policy_dir` is a directory holding guardrail-policy.json; empty -> the
    /// built-in secure default (Policy::Default()). The file is re-read when its
    /// mtime changes; a file that fails to parse keeps the last good policy (and
    /// logs) rather than silently dropping to the defaults. `semantic_classifier`,
    /// when set, is installed on every engine so the `semantic` check runs when
    /// the policy enables it (it stays off by default).
    explicit Handlers(std::string policy_dir, ClassifyFn semantic_classifier = {}, HandlersOptions options = {});

    /// POST /v1/guardrails/check — body { checkpoint, context, policy?,
    /// conversation_id?, reset_conversation? }. A `conversation_id` (top-level
    /// or inside `context`) opts into the server's per-conversation turn-signal
    /// tally so a stateless caller still gets `turn_had_suspicious`: an
    /// injection-family flag on an `inbound` check arms it, a `tool_call` check
    /// reads it (for `tool-gate`), and the `outbound` check ends the turn. Once
    /// armed it STAYS armed for the conversation (the injected text is still in
    /// the history); `reset_conversation: true` clears it. A `pii`/`exfil`/flood
    /// finding does NOT arm it. See docs/integrations/gateway-adapter.md.
    Result Check(const std::string& raw_body) const;
    /// POST /v1/guardrails/wrap — body { text, source, trust?, tool_annotations? }
    /// (`untrustedContentHint`/`untrusted_output` override a "trusted" claim).
    Result Wrap(const std::string& raw_body) const;
    /// POST /v1/guardrails/decision — body { conversation_id, tool_name, args, decision: "approved" | "denied",
    /// option? (one of the verdict's `approval_options`), standing? (= option exact) }: the person's answer to an
    /// escalated call, for the `decisions` check (a refusal sticks; an approval for the exact call, a prefix or a class
    /// is not asked again in this conversation; a run of refusals arms suspicion).
    Result Decision(const std::string& raw_body) const;
    /// GET  /healthz
    Result Health() const;

    static nlohmann::json MakeError(const std::string& type,
                                    const std::string& code,
                                    const std::string& message);

    /// Test/diagnostic access to the conversation tally.
    std::size_t TrackedConversations() const { return signals_->size(); }

    /// Test/diagnostic: is a semantic classifier wired?
    bool HasSemanticClassifier() const { return static_cast<bool>(semantic_classifier_); }

private:
    struct State;  // policy/engine caches + their mutex (shared so Handlers stays copyable)

    Policy BasePolicy() const;

public:
    /// What Policy::Lint found in the policy file as last loaded (empty when clean, when the
    /// built-in default is in use, or when there is no file).
    std::vector<std::string> PolicyWarnings() const;

    /// Problems with an allowlist policy's rail selection (see Policy::SelectionErrors and
    /// GuardrailEngine::SelectionErrors). Unlike warnings these are never advisory: the server
    /// refuses to start with any, and answers a request override that has any with 400.
    std::vector<std::string> PolicyErrors() const;

private:
    std::shared_ptr<const GuardrailEngine> EngineFor(const Policy& policy) const;

    std::string policy_dir_;
    std::shared_ptr<ConversationSignals> signals_;
    ClassifyFn semantic_classifier_;
    HandlersOptions options_;
    std::shared_ptr<State> state_;
};

}  // namespace curblane::server
