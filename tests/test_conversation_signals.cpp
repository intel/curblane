// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// Per-conversation turn-signal tally used by the HTTP server for stateless
// callers (gateway adapters).

#include <gtest/gtest.h>

#include <chrono>

#include "server/conversation_signals.h"

using curblane::server::ConversationSignals;

TEST(ConversationSignals, RecordStepCopiesLvalue) {
    ConversationSignals s;
    curblane::TrajectoryStep step;
    step.tool_name = "read_file";
    s.RecordStep("c1", step);
    step.tool_name = "changed";
    const auto history = s.History("c1");
    ASSERT_TRUE(history);
    ASSERT_EQ(history->steps.size(), 1u);
    EXPECT_EQ(history->steps[0].tool_name, "read_file");
}

TEST(ConversationSignals, AccumulatesThenConsumesAndResets) {
    ConversationSignals s;

    s.NoteInbound("c1", /*untrusted=*/true, /*suspicious=*/false);
    s.NoteInbound("c1", /*untrusted=*/false, /*suspicious=*/true);  // OR-accumulate

    auto t = s.ConsumeTurn("c1");
    EXPECT_TRUE(t.had_untrusted);
    EXPECT_TRUE(t.had_suspicious);

    // turn ended -> per-turn state resets, entry stays; suspicion is STICKY
    // (the injected content is still in the history next turn)
    auto t2 = s.ConsumeTurn("c1");
    EXPECT_FALSE(t2.had_untrusted);
    EXPECT_TRUE(t2.had_suspicious);

    // ...until the caller explicitly starts a fresh context
    s.Reset("c1");
    EXPECT_FALSE(s.ConsumeTurn("c1").had_suspicious);
}

TEST(ConversationSignals, PeekReadsWithoutResetting) {
    ConversationSignals s;
    s.NoteInbound("c1", /*untrusted=*/true, /*suspicious=*/true);
    s.AddTurnChars("c1", 42);

    auto p1 = s.Peek("c1");
    EXPECT_TRUE(p1.had_untrusted);
    EXPECT_TRUE(p1.had_suspicious);
    EXPECT_EQ(p1.chars, 42);

    // still there after a Peek -- a tool_call check must not end the turn
    auto p2 = s.Peek("c1");
    EXPECT_TRUE(p2.had_suspicious);
    EXPECT_EQ(p2.chars, 42);

    // ConsumeTurn ends the turn (chars reset) but suspicion persists
    EXPECT_TRUE(s.ConsumeTurn("c1").had_suspicious);
    EXPECT_TRUE(s.Peek("c1").had_suspicious);
    EXPECT_EQ(s.Peek("c1").chars, 0);
}

TEST(ConversationSignals, PeekUnknownIdIsEmpty) {
    ConversationSignals s;
    auto p = s.Peek("never-seen");
    EXPECT_FALSE(p.had_untrusted);
    EXPECT_FALSE(p.had_suspicious);
    EXPECT_EQ(p.chars, 0);
}

TEST(ConversationSignals, UnknownIdIsEmpty) {
    ConversationSignals s;
    auto t = s.ConsumeTurn("never-seen");
    EXPECT_FALSE(t.had_untrusted);
    EXPECT_FALSE(t.had_suspicious);
}

TEST(ConversationSignals, TurnCharsAccumulateAndResetOnConsume) {
    ConversationSignals s;
    EXPECT_EQ(s.AddTurnChars("c1", 0), 0);        // nothing yet
    EXPECT_EQ(s.AddTurnChars("c1", 500), 0);      // returns count BEFORE the add
    EXPECT_EQ(s.AddTurnChars("c1", 300), 500);
    EXPECT_EQ(s.AddTurnChars("c1", 0), 800);      // read current

    auto t = s.ConsumeTurn("c1");
    EXPECT_EQ(t.chars, 800);
    EXPECT_EQ(s.AddTurnChars("c1", 0), 0);        // reset for the next turn
    EXPECT_EQ(s.AddTurnChars("other", 0), 0);     // isolated
}

TEST(ConversationSignals, IdsAreIsolated) {
    ConversationSignals s;
    s.NoteInbound("a", true, true);
    s.NoteInbound("b", true, false);

    auto ta = s.ConsumeTurn("a");
    EXPECT_TRUE(ta.had_suspicious);
    auto tb = s.ConsumeTurn("b");
    EXPECT_TRUE(tb.had_untrusted);
    EXPECT_FALSE(tb.had_suspicious);
}

TEST(ConversationSignals, EmptyIdIsIgnored) {
    ConversationSignals s;
    s.NoteInbound("", true, true);
    EXPECT_EQ(s.size(), 0u);
    auto t = s.ConsumeTurn("");
    EXPECT_FALSE(t.had_suspicious);
}

TEST(ConversationSignals, TtlEviction) {
    auto now = std::chrono::steady_clock::now();
    ConversationSignals s(/*max_entries=*/1024, /*ttl=*/std::chrono::seconds(10),
                          /*now=*/[&now] { return now; });
    s.NoteInbound("old", true, true);
    EXPECT_EQ(s.size(), 1u);

    now += std::chrono::seconds(11);          // past the TTL
    s.NoteInbound("fresh", true, false);       // triggers a prune
    EXPECT_EQ(s.size(), 1u);
    EXPECT_FALSE(s.ConsumeTurn("old").had_suspicious);   // evicted
    EXPECT_TRUE(s.ConsumeTurn("fresh").had_untrusted);
}

TEST(ConversationSignals, MaxEntriesEviction) {
    auto now = std::chrono::steady_clock::now();
    ConversationSignals s(/*max_entries=*/2, /*ttl=*/std::chrono::hours(1),
                          /*now=*/[&now] { return now; });
    s.NoteInbound("a", true, false); now += std::chrono::seconds(1);
    s.NoteInbound("b", true, false); now += std::chrono::seconds(1);
    s.NoteInbound("c", true, false);           // over budget -> oldest ("a") dropped

    EXPECT_EQ(s.size(), 2u);
    EXPECT_FALSE(s.ConsumeTurn("a").had_untrusted);
    EXPECT_TRUE(s.ConsumeTurn("b").had_untrusted);
    EXPECT_TRUE(s.ConsumeTurn("c").had_untrusted);
}

TEST(ConversationSignals, SuspiciousEntriesAreEvictedLast) {
    auto now = std::chrono::steady_clock::now();
    ConversationSignals s(/*max_entries=*/3, /*ttl=*/std::chrono::hours(1),
                          /*now=*/[&now] { return now; });
    s.NoteInbound("victim", true, /*suspicious=*/true);
    // an attacker floods the tally with throw-away ids
    for (int i = 0; i < 50; ++i) {
        now += std::chrono::seconds(1);
        s.NoteInbound("junk" + std::to_string(i), true, false);
    }
    EXPECT_EQ(s.size(), 3u);
    EXPECT_TRUE(s.Peek("victim").had_suspicious);
}

TEST(ConversationSignals, AdjustTurnCharsClampsAtZeroAndResetForgets) {
    ConversationSignals s;
    EXPECT_EQ(s.AddTurnChars("c", 100), 0);
    s.AdjustTurnChars("c", -30);
    EXPECT_EQ(s.AddTurnChars("c", 0), 70);
    s.AdjustTurnChars("c", -1000);
    EXPECT_EQ(s.AddTurnChars("c", 0), 0);
    s.NoteInbound("c", true, true);
    s.Reset("c");
    EXPECT_EQ(s.size(), 0u);
    // a pure read never creates an entry
    EXPECT_EQ(s.AddTurnChars("ghost", 0), 0);
    EXPECT_EQ(s.size(), 0u);
}
