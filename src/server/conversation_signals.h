// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Per-conversation turn-signal tally for the HTTP server.
//
// The OpenAI Chat Completions shape carries no conversation id, so a stateless
// gateway adapter (docs/integrations/gateway-adapter.md) can't tell curblane
// "this turn already had suspicious untrusted content in scope" — which is what
// `refusal-review` needs on the `outbound` rail.
//
// When a /v1/guardrails/check request carries `conversation_id`, the server:
//   - on an `inbound` check: OR-accumulates whether the segment was untrusted
//     and whether its verdict was flag/block/escalate (NoteInbound), and adds
//     the admitted segment size to a running per-turn char count (AddTurnChars,
//     read back as CheckContext.turn_chars_so_far for `context-budget`);
//   - on a `tool_call` check: reads WITHOUT clearing (Peek) — so a requested
//     call is judged against whether this turn already had suspicious untrusted
//     content in scope (what `tool-gate` needs);
//   - on an `outbound` check: reads AND ends the turn (ConsumeTurn) — turn
//     signals into CheckContext.turn_had_* and the char count back to 0.
//
// SUSPICION IS STICKY. Ending a turn resets `had_untrusted` and the char count
// but NOT `had_suspicious`: the injected content is still in the conversation
// history the model reads on the next turn, so a consequential call there must
// still be gated. It clears only on an explicit Reset(id) (a caller that
// starts a fresh context), TTL expiry, or eviction.
//
// Signals build up across the inbound calls of a turn, are read (not reset) by
// each tool_call, and end with the turn's outbound call. Bounded (max entries) and TTL'd so an abandoned
// conversation can't pin memory. A full table makes room by dropping the oldest PLAIN entry; entries that hold
// suspicion or a decision of the person (a refusal, a standing approval) are never dropped to make room, because any
// local process can mint ids without a token. When every entry is of that kind a new id gets no entry, and a
// conversation that cannot be tracked is read as suspicious (the strict case) until room is made by expiry.
// In-memory only — a restart forgets everything.

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "curblane/alignment.h"

namespace curblane::server {

class ConversationSignals {
public:
    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    explicit ConversationSignals(
        std::size_t max_entries = 4096,
        std::chrono::seconds ttl = std::chrono::hours(1),
        Clock now = [] { return std::chrono::steady_clock::now(); });

    struct Turn {
        bool had_untrusted = false;
        bool had_suspicious = false;
        long long chars = 0;  ///< running char count of admitted inbound segments this turn
        std::vector<std::string> evidence;   ///< the turn's retrieved text (only when recorded: `grounding` on)
    };

    /// Record what an `inbound` check saw for `id`. OR-accumulates.
    void NoteInbound(const std::string& id, bool untrusted, bool suspicious);

    /// Add `n` admitted chars to `id`'s running per-turn count and return the
    /// count BEFORE this add (i.e. what the next segment should see as
    /// `turn_chars_so_far`). `n <= 0` just returns the current count.
    long long AddTurnChars(const std::string& id, long long n);

    /// Apply a signed correction to `id`'s running count (clamped at 0). Used to
    /// swap a reserved size for the size actually admitted.
    void AdjustTurnChars(const std::string& id, long long delta);

    /// Forget everything about `id` (a caller starting a fresh context).
    void Reset(const std::string& id);

    /// Read the accumulated turn signals for `id` WITHOUT resetting them
    /// (a `tool_call` check judges against them but does not end the turn).
    /// Refreshes the entry's last-seen so a long run of tool calls can't let it
    /// TTL out. Returns a default Turn for an unknown id.
    Turn Peek(const std::string& id);

    /// Read the accumulated turn signals for `id` and end the turn: `had_untrusted`
    /// and the char count reset, `had_suspicious` is KEPT (see above). Returns a
    /// default Turn for an unknown id.
    Turn ConsumeTurn(const std::string& id);

    /// The conversation's history for the `alignment` check (curblane/alignment.h): null for an unknown id or one
    /// with nothing recorded. The returned snapshot is never changed afterwards.
    std::shared_ptr<const Trajectory> History(const std::string& id);
    /// Record the user's own request / a step. Kept with the entry, so it lives as long as the conversation's other
    /// signals (TTL, eviction) and is forgotten by Reset.
    void RecordGoal(const std::string& id, std::string goal);
    void RecordStep(const std::string& id, TrajectoryStep step);
    /// The person's answer to an escalated call, `option` one of the verdict's `approval_options` (ApplyDecision).
    void Decide(const std::string& id, const std::string& tool_name, const nlohmann::json& args, bool approved,
                const nlohmann::json& option);
    /// Keep a retrieved text the model read this turn, for the `grounding` check; handed out and cleared by
    /// ConsumeTurn. Bounded (32 KB per conversation): what does not fit is not kept.
    void RecordEvidence(const std::string& id, std::string text);

    std::size_t size() const;  // for tests / diagnostics

public:
    struct Entry {   // public for the eviction rule and the tests, not part of the interface
        bool had_untrusted = false;
        bool had_suspicious = false;
        long long turn_chars = 0;
        std::shared_ptr<const Trajectory> history;
        std::vector<std::string> evidence;
        std::size_t evidence_chars = 0;
        std::chrono::steady_clock::time_point last_seen;
    };

private:
    void PruneLocked();  // caller holds mutex_
    Entry* Touch(const std::string& id);   // caller holds mutex_; null when the table holds only valuable entries
    bool saturated_ = false;               // the last Touch found no room

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> map_;
    std::size_t max_entries_;
    std::chrono::seconds ttl_;
    Clock now_;
};

}  // namespace curblane::server
