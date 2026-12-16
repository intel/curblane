// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// What a host needs from Core: load a policy, run a check, read the verdict.
#include <curblane/guardrail_engine.h>

int main() {
    curblane::GuardrailEngine engine(curblane::Policy::Default());
    engine.RegisterDefaults();
    curblane::CheckContext ctx;
    ctx.checkpoint = curblane::Checkpoint::kInbound;
    ctx.segment_text = "hello";
    ctx.source = "user";
    ctx.trust = "trusted";
    return engine.Check(ctx).action == curblane::Action::kPass ? 0 : 1;
}
