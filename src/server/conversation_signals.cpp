// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "conversation_signals.h"

#include <algorithm>
#include <utility>

namespace curblane::server {

ConversationSignals::ConversationSignals(std::size_t max_entries,
                                         std::chrono::seconds ttl, Clock now)
    : max_entries_(max_entries == 0 ? 1 : max_entries),
      ttl_(ttl),
      now_(std::move(now)) {}

namespace {
// What a conversation holds that a newcomer must not be able to push out: the suspicion that gates its calls, and what
// the person decided (a refusal sticks, a standing approval is not asked again).
bool ValuableEntry(const ConversationSignals::Entry& e) {
    if (e.had_suspicious) return true;
    if (!e.history) return false;
    if (!e.history->rules.empty()) return true;
    for (const auto& st : e.history->steps)
        if (!st.decision.empty()) return true;
    return false;
}
}  // namespace

void ConversationSignals::PruneLocked() {
    const auto now = now_();
    for (auto it = map_.begin(); it != map_.end();) {
        if (now - it->second.last_seen > ttl_) {
            it = map_.erase(it);
        } else {
            ++it;
        }
    }
}

// The entry for `id`, made when there is none. When the table is full, the oldest plain entry makes room. When every
// entry is valuable no newcomer gets one: any local process can mint ids without a token, and letting it evict the
// conversations that hold suspicion or a refusal would let it clear them. Then null is returned, and the callers answer
// for a conversation they cannot track as for a suspicious one (saturated_).
ConversationSignals::Entry* ConversationSignals::Touch(const std::string& id) {
    const auto it = map_.find(id);
    if (it != map_.end()) return &it->second;
    PruneLocked();
    while (map_.size() >= max_entries_) {
        auto plain = map_.end();
        for (auto e = map_.begin(); e != map_.end(); ++e)
            if (!ValuableEntry(e->second) && (plain == map_.end() || e->second.last_seen < plain->second.last_seen)) plain = e;
        if (plain == map_.end()) {
            saturated_ = true;
            return nullptr;
        }
        map_.erase(plain);
    }
    saturated_ = false;
    return &map_[id];
}

void ConversationSignals::NoteInbound(const std::string& id, bool untrusted,
                                      bool suspicious) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* touched = Touch(id);
    if (!touched) return;
    Entry& e = *touched;
    e.had_untrusted = e.had_untrusted || untrusted;
    e.had_suspicious = e.had_suspicious || suspicious;
    e.last_seen = now_();
    PruneLocked();
}

long long ConversationSignals::AddTurnChars(const std::string& id, long long n) {
    if (id.empty()) return 0;
    std::lock_guard<std::mutex> lock(mutex_);
    if (n <= 0) {  // a pure read never creates an entry
        const auto it = map_.find(id);
        return it == map_.end() ? 0 : it->second.turn_chars;
    }
    Entry* touched = Touch(id);
    if (!touched) return 0;
    Entry& e = *touched;
    const long long before = e.turn_chars;
    e.turn_chars += n;
    e.last_seen = now_();
    PruneLocked();
    return before;
}

void ConversationSignals::AdjustTurnChars(const std::string& id, long long delta) {
    if (id.empty() || delta == 0) return;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(id);
    if (it == map_.end()) return;
    it->second.turn_chars = std::max<long long>(0, it->second.turn_chars + delta);
}

void ConversationSignals::Reset(const std::string& id) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    map_.erase(id);
}

ConversationSignals::Turn ConversationSignals::Peek(const std::string& id) {
    Turn t;
    if (id.empty()) return t;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(id);
    if (it == map_.end()) {
        t.had_suspicious = saturated_;   // a conversation that could not be tracked is read as the strict case
        t.had_untrusted = saturated_;
        return t;
    }
    t.had_untrusted = it->second.had_untrusted;
    t.had_suspicious = it->second.had_suspicious;
    t.chars = it->second.turn_chars;
    it->second.last_seen = now_();  // this conversation is still active
    PruneLocked();
    return t;
}

ConversationSignals::Turn ConversationSignals::ConsumeTurn(const std::string& id) {
    Turn t;
    if (id.empty()) return t;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = map_.find(id);
    if (it == map_.end()) {
        t.had_suspicious = saturated_;
        t.had_untrusted = saturated_;
        return t;
    }
    t.had_untrusted = it->second.had_untrusted;
    t.had_suspicious = it->second.had_suspicious;
    t.chars = it->second.turn_chars;
    t.evidence = std::move(it->second.evidence);
    it->second.evidence.clear();
    it->second.evidence_chars = 0;
    // End the turn but keep the entry (and refresh it) so a multi-turn
    // conversation stays cheap and its TTL rolls forward. `had_suspicious`
    // deliberately survives: the injected content is still in the history.
    it->second.had_untrusted = false;
    it->second.turn_chars = 0;
    it->second.last_seen = now_();
    PruneLocked();
    return t;
}

std::shared_ptr<const Trajectory> ConversationSignals::History(const std::string& id) {
    if (id.empty()) return nullptr;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = map_.find(id);
    return it == map_.end() ? nullptr : it->second.history;
}

void ConversationSignals::RecordGoal(const std::string& id, std::string goal) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* touched = Touch(id);
    if (!touched) return;
    Entry& e = *touched;
    Trajectory next = e.history ? *e.history : Trajectory();
    next.AddGoal(std::move(goal));
    e.history = std::make_shared<const Trajectory>(std::move(next));
    e.last_seen = now_();
    PruneLocked();
}

void ConversationSignals::RecordStep(const std::string& id, TrajectoryStep step) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* touched = Touch(id);
    if (!touched) return;
    Entry& e = *touched;
    Trajectory next = e.history ? *e.history : Trajectory();
    next.AddStep(std::move(step));
    e.history = std::make_shared<const Trajectory>(std::move(next));
    e.last_seen = now_();
    PruneLocked();
}

void ConversationSignals::Decide(const std::string& id, const std::string& tool_name, const nlohmann::json& args,
                                 bool approved, const nlohmann::json& option) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* touched = Touch(id);
    if (!touched) return;
    Entry& e = *touched;
    Trajectory next = e.history ? *e.history : Trajectory();
    ApplyDecision(next, tool_name, args, approved, option, e.had_suspicious);
    e.history = std::make_shared<const Trajectory>(std::move(next));
    e.last_seen = now_();
    PruneLocked();
}

void ConversationSignals::RecordEvidence(const std::string& id, std::string text) {
    constexpr std::size_t kMaxEvidenceChars = 32 * 1024;
    if (id.empty() || text.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* touched = Touch(id);
    if (!touched) return;
    Entry& e = *touched;
    if (e.evidence_chars + text.size() <= kMaxEvidenceChars) {
        e.evidence_chars += text.size();
        e.evidence.push_back(std::move(text));
    }
    e.last_seen = now_();
    PruneLocked();
}

std::size_t ConversationSignals::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return map_.size();
}

}  // namespace curblane::server
