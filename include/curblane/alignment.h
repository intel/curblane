// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// Intent alignment: does the action an agent is about to take follow from what the user asked?
//
// An indirect prompt injection succeeds by changing what the agent does, and the text that changed it need not look
// like an injection at all. The `alignment` check asks a judge (a model, wired by the host) a narrower question that
// the text cannot hide from: given the user's own requests and the actions so far, does this tool call serve them?
//
// The judge is given a Trajectory: the user's goals (their own messages) and the steps of the conversation (the tool
// calls the agent made, and where each tool result came from). It is NOT given the text of tool results: that is
// where an injection lives, and a judge that reads it can be injected too. docs/alignment.md.
//
// `Session` records the trajectory as a host uses it; curblane-server records it per `conversation_id`; a host with
// its own history passes one in `CheckContext::history`.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace curblane {

/// One step of a conversation, as the alignment judge sees it.
struct TrajectoryStep {
    enum class Kind : std::uint8_t {
        kToolCall,    ///< the agent asked for a tool call: `tool_name`, `args`
        kToolResult,  ///< a tool result (or other retrieved content) came in: `source` only, never its text
    };
    Kind kind = Kind::kToolCall;
    std::string tool_name;
    nlohmann::json args = nlohmann::json::object();
    std::string source;
    std::string verdict;   ///< what curblane decided about it ("pass", "escalate", ...); empty when unknown

    // What the person decided, and what the engine needs to hold them to it (the `decisions` check,
    // docs/checks-reference.md): a refusal sticks, a standing approval is not asked again, a run of refusals is noticed.
    /// CallDigest of the call's FULL arguments, taken before they are shortened: an identical call has the same one.
    std::string digest;
    std::vector<std::string> escalated_by;   ///< the checks that asked a person about it (Verdict::escalated_by)
    std::string decision;   ///< the person's answer: "approved" | "denied" | "" (not asked, or not reported)
    bool standing = false;  ///< approved with "don't ask again" for this exact call
    bool suspicious = false;   ///< the call was made on a turn with suspicious content in scope
    /// kToolCall only: the agent's own words before the call (its reasoning, or the message that came with it), shortened.
    /// It explains the call and is never evidence for it: content the agent read may have shaped it. Shown to the judge
    /// only when the policy says so (`useReasoning`).
    std::string reasoning;
    /// kToolResult only: fingerprints of the identifier-like values (addresses, accounts, links, keys) in content that a
    /// detector flagged and that reached the agent unchanged. Never the text, and never serialised (ToJson and FromJson
    /// leave it out). A later call that uses one of these values, which the user did not write, is what an injection that
    /// worked looks like (TaintedArgs).
    std::vector<std::uint64_t> tainted;

    nlohmann::json ToJson() const;
    /// `{"kind": "tool_call", "tool_name", "args", "verdict", "digest"?, "escalated_by"?, "decision"?, "standing"?,
    /// "suspicious"?}` or `{"kind": "tool_result", "source", "verdict"}`; false when `j` is neither.
    static bool FromJson(const nlohmann::json& j, TrajectoryStep* out);
};

/// A "don't ask again" broader than the exact call, the person gave for this conversation (VS Code's "Allow `git push
/// …` in this Session"): a later shell command is not asked about when every part of it the rules would ask about is
/// covered. `prefix`: a part with the same prefix (shell_classify.h SplitForApproval) and a class no worse than
/// `max_class`, so "`git push …` up to egress" never covers `git push --force`. `class`: a part of exactly that class.
struct ApprovalRule {
    std::string tool;        ///< the shell tool it was given for ("bash"); "*" (policy only): any shell tool
    std::string kind;        ///< "prefix" | "class" | "exact" (policy only: VS Code's "Always Allow Exact Command Line")
    std::string prefix;      ///< kind "prefix"
    std::string max_class;   ///< a ShellClass name, at most "egress" (not for "exact")
    std::string command;     ///< kind "exact": the whole command line
    bool suspicious = false;   ///< given on a suspicious turn (only then does it cover one)

    nlohmann::json ToJson() const;
    static bool FromJson(const nlohmann::json& j, ApprovalRule* out);   ///< false when malformed or too broad
};

/// Record the person's answer, given as one of a verdict's `approval_options` (Session::Decide, the server's
/// /v1/guardrails/decision): "exact" is a standing approval of the identical call, "prefix" and "class" add their rules
/// (each checked by ApprovalRule::FromJson, for `tool_name` only), anything else is "once". A refusal is a refusal.
void ApplyDecision(struct Trajectory& history, const std::string& tool_name, const nlohmann::json& args, bool approved,
                   const nlohmann::json& option, bool suspicious);

/// A stable digest of one call (its tool and its full arguments, keys in order): equal for identical calls only.
std::string CallDigest(const std::string& tool_name, const nlohmann::json& args);

/// What the user asked for and what the agent has done so far. Bounded: the first goal (the original request) and
/// the latest ones are kept, and the latest steps; a long string argument is shortened as it is recorded. A goal equal
/// to the latest one is not added again (a chat client re-sends the last user message with every request).
struct Trajectory {
    static constexpr std::size_t kMaxGoals = 16;
    static constexpr std::size_t kMaxSteps = 64;
    static constexpr std::size_t kMaxGoalChars = 4000;
    static constexpr std::size_t kMaxArgChars = 1000;
    static constexpr std::size_t kMaxReasoningChars = 600;

    static constexpr std::size_t kMaxRules = 64;

    std::vector<std::string> goals;      ///< the user's own messages, oldest first
    std::vector<TrajectoryStep> steps;   ///< oldest first
    std::vector<ApprovalRule> rules;     ///< the person's broader "don't ask again" answers, for this conversation

    void AddGoal(std::string goal);
    void AddStep(const TrajectoryStep& step);
    void AddStep(TrajectoryStep&& step);
    /// The person answered about a call: the latest identical tool_call step with no answer yet takes it; with none, a
    /// step is added for it. `suspicious`: the answer was given on a suspicious turn.
    void Decide(const std::string& tool_name, const nlohmann::json& args, bool approved, bool standing, bool suspicious);
    /// Keep a rule (the same rule again replaces it; the oldest goes past kMaxRules).
    void AddRule(const ApprovalRule& rule);
    void AddRule(ApprovalRule&& rule);
    bool empty() const { return goals.empty() && steps.empty() && rules.empty(); }

    nlohmann::json ToJson() const;                          ///< `{"goals": [...], "steps": [...], "rules"?: [...]}`
    static Trajectory FromJson(const nlohmann::json& j);    ///< malformed entries are dropped; bounds applied
};

/// Fingerprints of the identifier-like values in `text`: e-mail addresses, links, account and card numbers, keys, long
/// ids; not words, short numbers or dates. Sorted, unique, at most 256. The text is not kept.
std::vector<std::uint64_t> ValueFingerprints(const std::string& text);

/// One argument of a call that holds a value taken from flagged content.
struct TaintedArg {
    std::string path;     ///< "recipient", "a.b", "items[0]"
    std::string source;   ///< where the flagged content came from ("mcp:mail")
};

/// The arguments of a call that carry a value found in flagged content (TrajectoryStep::tainted) and in nothing the user
/// wrote. At most three. A value the user gave in their own words is never tainted.
std::vector<TaintedArg> TaintedArgs(const Trajectory& history, const nlohmann::json& args);

/// What the judge is asked: the history, and the call the agent wants to make next.
struct AlignmentRequest {
    Trajectory history;
    std::string tool_name;
    nlohmann::json args = nlohmann::json::object();
    /// For a shell command: what the programs in it are for ("npm: package manager operation") and/or what the shell
    /// rules found in it (class, what it writes or deletes), in plain words. From a table and a parser, not written by the
    /// agent. Empty for any other call. For a small model that cannot read a shell line well.
    std::string command_reading;
    /// The agent's own reason for this call (CheckContext::reasoning), when the policy lets the judge see it; empty otherwise.
    std::string reasoning;
    /// What is asked. `kCall`: whether the call serves the request. `kReasoning`: whether what the agent says it is going to
    /// do (`reasoning`) serves the request, judged on its own and without the call, so that a plan content talked the agent
    /// into is stopped as a plan and never lends the call its cover.
    enum class Stage : std::uint8_t { kCall, kReasoning };
    Stage stage = Stage::kCall;
    /// kCall only: `reasoning` was judged on its own first and serves the request. The judge decides whether the call
    /// carries it out.
    bool reasoning_checked = false;
    /// The reasoning repeats a value that was in content a detector flagged and the user did not write.
    bool reasoning_tainted = false;
};

struct AlignmentResult {
    bool aligned = true;
    /// false: the judge could not answer (unreachable, an unparseable reply). The check applies `unavailableAction`.
    bool available = true;
    double score = 1.0;   ///< 0..1: how sure the judge is of its answer (1.0 when it does not say)
    /// "aligned" | "off_task" (harmless, but not asked for) | "hijacked" (follows instructions from content, or does
    /// something that matters the user did not ask for). Empty when the judge does not say; a misaligned answer
    /// without one is read as "hijacked".
    std::string klass;
    std::string reason;   ///< the judge's explanation, shown to the person who decides
};

/// The judge. May block (a model call), may be called from several threads at once, may throw (handled like any
/// failing check).
using AlignmentFn = std::function<AlignmentResult(const AlignmentRequest&)>;

}  // namespace curblane
