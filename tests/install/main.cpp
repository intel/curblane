// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Smoke-tests an installed curblane package: includes every installed public
// header, verifies compat_ws.h, runs GuardrailEngine (and curblane::memory
// when exported), and exercises the public nlohmann::json interface.

#include <curblane/alignment.h>
#include <curblane/audit_sink.h>
#include <curblane/compat_ws.h>
#include <curblane/contextual.h>
#include <curblane/entity.h>
#include <curblane/features.h>
#include <curblane/guardrail_engine.h>
#include <curblane/judge.h>
#include <curblane/pii.h>
#include <curblane/semantic_check.h>
#include <curblane/session.h>
#include <curblane/version.h>
#if defined(CURBLANE_EXPECT_MEMORY)
#include <curblane/memory.h>
#endif

#include <iostream>
#include <string>

int main() {
    // Exercise both canonical curblane:: and legacy ws::guardrails:: namespaces.
    ws::guardrails::GuardrailEngine engine(curblane::Policy::Default());
    engine.RegisterDefaults();

    curblane::CheckContext ctx;
    ctx.checkpoint = curblane::Checkpoint::kInbound;
    ctx.segment_text = "Hello from an installed find_package consumer.";
    ctx.source = "user";
    ctx.trust = "trusted";

    const curblane::Verdict verdict = engine.Check(ctx);
    if (verdict.action != curblane::Action::kPass) {
        std::cerr << "unexpected verdict: " << curblane::ToString(verdict.action) << "\n";
        return 1;
    }

    const nlohmann::json audit = verdict.ToAuditJson();
    if (!audit.is_object() || !audit.contains("action")) {
        std::cerr << "unexpected audit json\n";
        return 1;
    }

#if defined(CURBLANE_EXPECT_MEMORY)
    const int level = curblane::memory::LevelOf(curblane::entity::Type::kEmail);
    if (level < 1 || level > curblane::memory::kSecretLevel) {
        std::cerr << "unexpected memory privacy level: " << level << "\n";
        return 1;
    }
#endif

    return std::string(CURBLANE_VERSION).empty() ? 1 : 0;
}
