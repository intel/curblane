// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Optional audit tap for the guardrail engine.
//
// GuardrailEngine::SetAuditSink(AuditSink*) installs one; the engine then calls
// OnVerdict() for every composed verdict whose action is not `pass`. The sink is
// NOT owned and must outlive the engine. Default is nullptr (no audit).
//
// A zero-dependency no-op path is the whole point: the core library never
// serializes or stores anything itself. Concrete sinks live with their caller —
// a consumer client can forward to its own append-only event ledger.

#include "curblane/guardrail_engine.h"

namespace curblane {

struct AuditSink {
    virtual ~AuditSink() = default;

    /// `ctx` is the (pre-mutation) context the rail ran on; `verdict` is the
    /// composed result actually returned to the caller.
    ///
    /// BOTH CARRY CONTENT: the text that was screened (real personal data, credentials), the tool arguments, the
    /// stand-in list with its real values, and the verdict's replacement and restored arguments. A sink that stores or
    /// forwards them stores what the engine exists to keep out of logs. Write `ctx.ToAuditJson()` and
    /// `verdict.ToAuditJson()` instead: they describe the decision and carry none of the content.
    ///
    /// Implementations must be
    /// thread-safe if the engine is shared, must not throw, and should be cheap
    /// — the engine calls this synchronously on the request path.
    virtual void OnVerdict(Checkpoint checkpoint,
                           const CheckContext& ctx,
                           const Verdict& verdict) = 0;
};

}  // namespace curblane
