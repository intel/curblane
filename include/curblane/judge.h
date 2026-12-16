// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The model judge: one plug-in point for the checks that ask a model a yes/no question the deployment words, so one
// wired model serves them all (docs/judge.md):
//
//   topic-control   inbound: does the user's message stay within the topics the policy allows?
//   grounding       outbound: is the answer supported by what the tools returned this turn?
//
// The engine builds the question (the task's instructions, from the policy, and the content to judge) and the judge
// answers whether the content VIOLATES the instructions. How the model is asked is the judge's business: the server
// wires an OpenAI-compatible endpoint (`--judge-url`); a host can call any model, or something that is not one.

#include <functional>
#include <string>

namespace curblane {

struct JudgeRequest {
    std::string task;           ///< "topic-control" | "grounding" | a host's own
    std::string instructions;   ///< what the content must satisfy, in the deployment's words
    std::string content;        ///< what is judged (for grounding: the answer and the sources, labelled)
    /// The caller needs the verdict only, not the reason: a judge may answer faster (the server's judge asks for the
    /// verdict token alone). A judge that ignores it is still correct.
    bool brief = false;
};

struct JudgeResult {
    bool violates = false;
    /// false: no usable answer (unreachable, unparseable). The check applies its `unavailableAction`.
    bool available = true;
    double score = 1.0;   ///< 0..1: how sure the judge is (1.0 when it does not say)
    /// 0..1: the probability that the content violates, when the judge knows it (read from the model's token
    /// probabilities); -1 when it does not.
    double p_violates = -1;
    std::string reason;
};

/// May block (a model call), may be called from several threads at once, may throw (handled as a failing check).
using JudgeFn = std::function<JudgeResult(const JudgeRequest&)>;

}  // namespace curblane
