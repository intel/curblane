// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Session: the per-conversation state a host would otherwise thread through every call by hand.
//
// GuardrailEngine::Check is stateless on purpose: the caller passes the running tallies (characters admitted this
// turn, whether untrusted or suspicious content was seen) and, with substitution, the list of stand-ins. A Session
// keeps those for you, so a host loop is three calls:
//
//   curblane::Session session(engine, "cloud");
//   auto in  = session.Inbound(tool_result, "mcp:github");        // untrusted by default
//   auto call = session.ToolCall("fetch", args);                    // restores stand-ins per policy
//   auto out = session.Outbound(answer);
//
// It owns no engine (the engine must outlive it) and is NOT thread-safe: use one per conversation, from one thread
// at a time. The engine itself stays shareable between conversations.
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "curblane/guardrail_engine.h"

namespace curblane {

class Session {
public:
    /// `model` is where this conversation's model runs: "local" or "cloud" (anything else counts as cloud).
    explicit Session(const GuardrailEngine& engine, std::string model = {});

    /// Run a context through the engine with this session's state filled in (model, substitution list, turn
    /// tallies; fields you set yourself are kept), then record what the verdict implies: characters admitted,
    /// untrusted / suspicious seen, new stand-ins.
    Verdict Check(CheckContext&& ctx);
    Verdict Check(const CheckContext& ctx);

    /// The three rails. `trust` defaults to "untrusted"; pass "trusted" for the user's own text.
    Verdict Inbound(std::string text, std::string source, std::string trust = "untrusted");
    Verdict ToolCall(std::string tool_name, nlohmann::json args = nlohmann::json::object());
    Verdict Outbound(std::string answer);

    /// The stand-ins this session has produced, each with its real value: show them to the person, and put them
    /// back in the person's own messages before they are checked or sent. Oldest first, no duplicates.
    const std::vector<entity::Substitution>& substitutions() const { return substitutions_; }
    /// Adopt a list the host kept elsewhere (a restored conversation).
    void SetSubstitutions(std::vector<entity::Substitution> list);

    /// What the tools returned this turn, as the model saw it (each untrusted segment after its verdict): the
    /// `evidence` the `grounding` check holds the answer against. Bounded (64 KB); cleared by NewTurn().
    const std::vector<std::string>& turn_evidence() const { return evidence_; }

    /// A new user turn begins: the per-turn tallies and evidence reset; the substitution list and the history do not.
    void NewTurn();
    /// Clears the suspicion armed by earlier content. NewTurn() keeps it: the injected page is still in the history the
    /// model reads. Call this when the conversation starts over.
    void ResetSuspicion();

    /// What the `alignment` check judges a tool call against (alignment.h): the user's own messages (an `Inbound`
    /// with source "user" and trust "trusted", as the model will see it) and every step since: each tool call and
    /// its verdict, and where each retrieved text came from (never its content). Recorded as the session is used.
    const Trajectory& history() const { return *history_; }
    /// Adopt a history the host kept elsewhere (a restored conversation).
    void SetHistory(Trajectory history);
    /// The person answered an escalated call: report it, so the `decisions` check can hold them to it. A refused call
    /// is not asked about again but refused; an identical call approved with `standing` ("don't ask again") is not
    /// asked about again; a run of refusals makes the conversation suspicious (everything not approved is asked).
    void Decide(const std::string& tool_name, const nlohmann::json& args, bool approved, bool standing = false);
    /// The same, with the answer the person chose from the verdict's `approval_options`: "once", "exact" (the
    /// identical call, without asking again), "prefix" or "class" (its rules, for the rest of this conversation). A
    /// refusal ignores the option. An option that is not one curblane offers (a rule broader than egress, an unknown
    /// scope) counts as "once".
    void Decide(const std::string& tool_name, const nlohmann::json& args, bool approved, const nlohmann::json& option);
    /// The UI's one call: the person picked `option`, one entry of the verdict's `approval_options` (its `decision`
    /// says allow or deny). Records it for this conversation. An option with `scope: "always"` also carries `policy`:
    /// that entry is the host's to save and merge into its policy (`destructive.allow`), so it applies in later
    /// conversations too.
    void Answer(const std::string& tool_name, const nlohmann::json& args, const nlohmann::json& option);

    void SetModel(std::string model) { model_ = std::move(model); }
    /// Where the user is (a country code or a locale tag, "BR" or "pt-BR"), put on every call that does not carry its own.
    void SetRegion(std::string region) { region_ = std::move(region); }
    const std::string& region() const { return region_; }
    /// The user's language setting ("pt-BR"); its country is looked for as well as the region's.
    void SetLocale(std::string locale) { locale_ = std::move(locale); }
    const std::string& locale() const { return locale_; }
    const std::string& model() const { return model_; }

    int turn_chars() const { return turn_chars_; }
    bool turn_had_untrusted() const { return had_untrusted_; }
    bool turn_had_suspicious() const { return had_suspicious_; }

private:
    const GuardrailEngine* engine_;
    std::string model_;
    std::string region_;
    std::string locale_;
    std::vector<entity::Substitution> substitutions_;
    /// The same list, indexed once and handed to every call (CheckContext::substitution_map).
    std::shared_ptr<entity::SubstitutionMap> map_ = std::make_shared<entity::SubstitutionMap>();
    /// Handed to every call as CheckContext::history; replaced (not changed) when a step is added, so a context that
    /// still holds the previous one is never changed under it.
    std::shared_ptr<const Trajectory> history_ = std::make_shared<const Trajectory>();
    void Record(const CheckContext& ctx, const Verdict& v);
    std::vector<std::string> evidence_;
    std::size_t evidence_chars_ = 0;
    int turn_chars_ = 0;
    bool had_untrusted_ = false;
    bool had_suspicious_ = false;
};

}  // namespace curblane
