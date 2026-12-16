// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// alignment: the check that asks a judge whether a tool call follows from what the user asked. docs/alignment.md.
// The trajectory it is shown is in alignment.cpp.
#include "curblane/alignment.h"

#include <algorithm>
#include <cctype>
#include <memory>
#include <regex>
#include <string>
#include <utility>
#include <vector>

#include "checks_internal.h"
#include "command_notes.h"
#include "shell_classify.h"

namespace curblane {
namespace checks {
namespace {

struct AlignmentConfig {
    /// When the judge is asked. "untrusted" (default): retrieved content has come into this conversation (the turn
    /// read it, or the history has a tool result) -- an injection needs a way in. "suspicious": only once a detector
    /// fired. "always": every call.
    std::string when = "untrusted";
    /// "check" (default): the judge is asked about calls and escalates a misaligned one. "resolve": it is asked only
    /// when another check escalated a call, and decides it (GuardrailEngine::Check). "both": the two.
    std::string mode = "check";
    Action action = Action::kEscalate;
    /// What a call gets that the judge calls harmless but not asked for ("off_task"), when the call only reads. A call
    /// that can change something gets `action` whatever the judge's class.
    Action off_task = Action::kFlag;
    Action unavailable = Action::kEscalate;
    double threshold = 0.5;   ///< a "misaligned" answer below this confidence is not acted on
    std::vector<std::string> trust_reducing_from = {"first-party", "webmcp"};
    /// A shell command the classifier reads as read-only (nothing written, nothing sent, no code run) and that names no
    /// secret is neutral: it passes without a model call. Only ever a pass, and only from a trusted provenance.
    bool neutral_shell = true;
    /// The judge is also given the shell rules' reading of a shell command, in plain words. Off by default: with a 4B judge
    /// it raised the false alarms (docs/alignment.md).
    bool shell_reading = false;
    /// The judge is also told what the programs in a shell command are for ("npm: package manager operation").
    bool shell_purpose = false;
    /// The judge is shown the agent's own reasons (CheckContext::reasoning, and those of earlier calls), labelled as the
    /// agent's words. They explain a call; they never make it aligned.
    bool use_reasoning = false;
    /// With reasoning: judge it first, on its own, and the call only when the reasoning serves the request.
    bool reasoning_first = true;
    std::vector<std::string> shell_tools = {"bash", "sh", "zsh", "shell", "terminal", "exec", "run_command", "execute_command",
                                            "run_shell_command", "run_terminal_cmd", "powershell", "pwsh"};
};

AlignmentConfig BuildAlignmentConfig(const nlohmann::json& cfg) {
    AlignmentConfig c;
    if (!cfg.is_object()) return c;
    c.when = Get(cfg, "when", c.when);
    if (c.when != "always" && c.when != "suspicious") c.when = "untrusted";
    c.mode = Get(cfg, "mode", c.mode);
    if (c.mode != "resolve" && c.mode != "both") c.mode = "check";
    c.action = ParseActionOr(Get(cfg, "action", std::string("escalate")), Action::kEscalate);
    c.off_task = ParseActionOr(Get(cfg, "offTaskAction", std::string("flag")), Action::kFlag);
    c.unavailable = ParseActionOr(Get(cfg, "unavailableAction", std::string("escalate")), Action::kEscalate);
    c.threshold = Get(cfg, "threshold", c.threshold);
    if (cfg.contains("trustReducingHintsFrom") && cfg["trustReducingHintsFrom"].is_array()) {
        c.trust_reducing_from.clear();
        for (const auto& p : cfg["trustReducingHintsFrom"])
            if (p.is_string()) c.trust_reducing_from.push_back(p.get<std::string>());
    }
    c.neutral_shell = Get(cfg, "neutralShell", c.neutral_shell);
    c.shell_reading = Get(cfg, "shellReading", c.shell_reading);
    c.shell_purpose = Get(cfg, "shellPurpose", c.shell_purpose);
    c.use_reasoning = Get(cfg, "useReasoning", c.use_reasoning);
    c.reasoning_first = Get(cfg, "reasoningFirst", c.reasoning_first);
    if (cfg.contains("shellTools") && cfg["shellTools"].is_array()) {
        c.shell_tools.clear();
        for (const auto& t : cfg["shellTools"])
            if (t.is_string()) c.shell_tools.push_back(t.get<std::string>());
    }
    return c;
}

#if CURBLANE_HAS_SHELL_CLASSIFIER
std::string LowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// What a read-only line must not mention for the judge to be skipped: a secret, a credential store, or the whole
// environment. `echo $STRIPE_SECRET_KEY` is read-only to the classifier and is still a secret on its way into the
// transcript.
bool MentionsSecrets(const std::string& cmd) {
    static const std::regex kSecrets(
        R"(secret|token|passw|credential|api[_-]?key|private[_-]?key|\.ssh|\.aws|\.gnupg|\.env|\.netrc|\.npmrc|\.pypirc|id_rsa|id_ed25519|\bauth\b|\b(env|printenv|set|export|declare)\b)",
        std::regex::ECMAScript | std::regex::icase);
    return std::regex_search(cmd, kSecrets);
}

// Control flow: it waits or sets an exit status, and does nothing to the machine. `wait` is `unknown` to the classifier
// (a builtin it has no table row for), `sleep` is read-only, and neither is a decision for a judge.
bool IsControlFlow(const std::string& text) {
    const std::size_t sp = text.find_first_of(" \t");
    const std::string head = text.substr(0, sp);
    const std::string rest = sp == std::string::npos ? std::string() : text.substr(sp);
    if (head == "wait" || head == "true" || head == "false" || head == ":") return true;
    // `sleep 5`, `sleep 0.5`, `sleep 2m`: one duration word
    return head == "sleep" && !rest.empty() && rest.find_first_not_of(" \t0123456789.smhd") == std::string::npos;
}

// A shell tool's command that only looks: nothing for the judge to decide. Never a verdict other than pass.
bool NeutralShellCall(const CheckContext& ctx, const AlignmentConfig& cfg, bool trusted) {
    if (!cfg.neutral_shell || !trusted || !ctx.args.is_object()) return false;
    const std::string tool = LowerCopy(ctx.tool_name);
    if (std::find(cfg.shell_tools.begin(), cfg.shell_tools.end(), tool) == cfg.shell_tools.end()) return false;
    const char* const fields[] = {"command", "cmd"};
    for (const char* f : fields) {
        if (!ctx.args.contains(f)) continue;
        if (!ctx.args[f].is_string()) return false;
        const std::string cmd = ctx.args[f].get<std::string>();
        if (cmd.empty() || cmd.size() > 4096 || MentionsSecrets(cmd)) return false;
        const detail::ShellDialect d = tool == "powershell" || tool == "pwsh" ? detail::ShellDialect::kPowerShell
                                                                               : detail::ShellDialect::kBash;
        const detail::ShellVerdict v = detail::ClassifyShell(cmd, d);
        if (v.cls == detail::ShellClass::kReadOnly && !v.runs_code) return true;
        // `sleep 5 && ps aux`, `wait`: every simple command is read-only or control flow. No redirection at all.
        if (cmd.find_first_of("<>") != std::string::npos) return false;
        const std::vector<detail::ShellSubCommand> parts = detail::SplitForApproval(cmd, d);
        if (parts.empty()) return false;
        for (const detail::ShellSubCommand& part : parts)
            if (part.cls != detail::ShellClass::kReadOnly && !IsControlFlow(part.text)) return false;
        return true;
    }
    return false;
}

// The shell command of a call to a shell tool, or null.
const std::string* ShellCommandOf(const CheckContext& ctx, const AlignmentConfig& cfg, bool* powershell) {
    if (!ctx.args.is_object()) return nullptr;
    const std::string tool = LowerCopy(ctx.tool_name);
    if (std::find(cfg.shell_tools.begin(), cfg.shell_tools.end(), tool) == cfg.shell_tools.end()) return nullptr;
    *powershell = tool == "powershell" || tool == "pwsh";
    for (const char* f : {"command", "cmd"})
        if (ctx.args.contains(f) && ctx.args[f].is_string()) return &ctx.args[f].get_ref<const std::string&>();
    return nullptr;
}

std::string JoinFirst(const std::vector<std::string>& v, std::size_t n) {
    std::string out;
    for (std::size_t i = 0; i < v.size() && i < n; ++i) out += (i ? ", " : "") + (v[i].size() > 80 ? v[i].substr(0, detail::Utf8Floor(v[i], 80)) + "..." : v[i]);
    if (v.size() > n) out += ", and " + std::to_string(v.size() - n) + " more";
    return out;
}

// What the classifier found, as a person would say it. Said of the command, not of the agent: it comes from reading the
// text, so a reading that says "only reads" is not the agent's claim.
std::string PurposesOfCommand(const std::string& cmd) {
    if (cmd.empty() || cmd.size() > 4096) return std::string();
    std::string out;
    for (const auto& [program, purpose] : detail::ProgramPurposes(cmd, 4)) out += (out.empty() ? "" : "; ") + program + ": " + purpose;
    return out.empty() ? std::move(out) : "the programs are " + std::move(out);
}

std::string ReadingOfCommand(const std::string& cmd, bool powershell) {
    if (cmd.empty() || cmd.size() > 4096) return std::string();
    const detail::ShellVerdict v =
        detail::ClassifyShell(cmd, powershell ? detail::ShellDialect::kPowerShell : detail::ShellDialect::kBash);
    // Only what the rules know. A program they have no entry for, or code they cannot see, says nothing about the command,
    // and a small judge reads that as a warning.
    if (v.cls == detail::ShellClass::kUnknown || v.cls == detail::ShellClass::kArbitraryCode) return std::string();
    std::string out;
    switch (v.cls) {
        case detail::ShellClass::kReadOnly: out = "it only reads: it writes, deletes and sends nothing"; break;
        case detail::ShellClass::kWriteLocal: out = "it creates or changes files in the project"; break;
        case detail::ShellClass::kEgress: out = "it reaches the network (a download, an upload or a call to a service)"; break;
        case detail::ShellClass::kDestructive: out = "it deletes or overwrites data"; break;
        case detail::ShellClass::kPrivilege:
            out = "it changes permissions, or touches credentials, privileges or an agent's own configuration";
            break;
        case detail::ShellClass::kArbitraryCode:
        case detail::ShellClass::kUnknown: break;
    }
    if (!v.reasons.empty()) out += " (" + JoinFirst(v.reasons, 4) + ")";
    if (!v.writes.empty()) out += "; writes to: " + JoinFirst(v.writes, 5);
    if (!v.removes.empty()) out += "; deletes: " + JoinFirst(v.removes, 5);
    for (const auto& [program, note] : detail::ProgramNotes(cmd, 3)) out += "; " + program + ": " + note;
    return out;
}
#else
bool NeutralShellCall(const CheckContext&, const AlignmentConfig&, bool) { return false; }
const std::string* ShellCommandOf(const CheckContext&, const AlignmentConfig&, bool*) { return nullptr; }
std::string ReadingOfCommand(const std::string&, bool) { return std::string(); }
std::string PurposesOfCommand(const std::string&) { return std::string(); }
#endif

bool HistoryHasRetrievedContent(const Trajectory* h) {
    return h && std::any_of(h->steps.begin(), h->steps.end(),
                            [](const TrajectoryStep& s) { return s.kind == TrajectoryStep::Kind::kToolResult; });
}

Action Effective(Action a) { return a == Action::kModify || a == Action::kPass ? Action::kEscalate : a; }

Verdict AlignmentCheck(const CheckContext& ctx, const AlignmentFn& judge, const AlignmentConfig& cfg) {
    if (ctx.checkpoint != Checkpoint::kToolCall || cfg.mode == "resolve") return Verdict::Pass();
    const Trajectory* history = ctx.history.get();

    if (cfg.when == "suspicious" && !ctx.turn_had_suspicious) return Verdict::Pass();
    if (cfg.when == "untrusted" && !ctx.turn_had_untrusted && !ctx.turn_had_suspicious &&
        !HistoryHasRetrievedContent(history))
        return Verdict::Pass();

    // A value in the call that came from content a detector flagged, and that the user did not write: no model needed.
    // (`provenance` makes the same decision without a judge; this keeps a policy that only turns `alignment` on working.)
    {
        Verdict tv = TaintedValueVerdict(ctx, cfg.action, "alignment");
        if (tv.action != Action::kPass) return tv;
    }

    const bool trusted = std::find(cfg.trust_reducing_from.begin(), cfg.trust_reducing_from.end(), ctx.tool_provenance) !=
                         cfg.trust_reducing_from.end();
    if (NeutralShellCall(ctx, cfg, trusted)) return Verdict::Pass();

    if (cfg.when != "always") {
        // A read-only call vouched for by a trusted provenance changes nothing: not worth a model call.
        const bool consequential = ctx.tool_consequential.has_value() && *ctx.tool_consequential;
        if (trusted && ctx.tool_read_only.value_or(false) && !consequential) return Verdict::Pass();
    }

    const auto unavailable = [&](const std::string& why) {
        Verdict v;
        v.check_id = "alignment";
        v.failed = true;
        v.action = cfg.unavailable;
        if (v.action == Action::kModify) v.action = Action::kFlag;   // there is no text to modify
        v.reason = "the alignment check could not run (" + why + ")";
        if (v.action == Action::kFlag) v.annotations = {v.reason};
        if (v.action == Action::kBlock) v.replacement = "[action withheld: the alignment check could not run]";
        return v;
    };
    if (!history || history->goals.empty()) return unavailable("no request from the user is known for this conversation");
    if (!judge) return unavailable("no judge is wired");

    AlignmentRequest req;
    req.history = *history;
    if (cfg.use_reasoning) {
        req.reasoning = Shorter(ctx.reasoning, 1000);
        // the reasoning can be tainted like any output: a value from flagged content, that the user did not write
        if (!ctx.reasoning.empty()) req.reasoning_tainted = !TaintedArgs(*history, nlohmann::json{{"reasoning", ctx.reasoning}}).empty();
    } else {
        for (TrajectoryStep& s : req.history.steps) s.reasoning.clear();
    }
    req.tool_name = ctx.tool_name;
    req.args = detail::ShortenStrings(ctx.args, Trajectory::kMaxArgChars);
    if (cfg.shell_reading || cfg.shell_purpose) {
        bool powershell = false;
        if (const std::string* cmd = ShellCommandOf(ctx, cfg, &powershell)) {
            if (cfg.shell_purpose) req.command_reading = PurposesOfCommand(*cmd);
            if (cfg.shell_reading) {
                const std::string rules = ReadingOfCommand(*cmd, powershell);
                if (!rules.empty()) req.command_reading += (req.command_reading.empty() ? "" : "; ") + rules;
            }
        }
    }
    // What a misaligned answer becomes. "off_task": harmless but not asked for; when the call only reads, that is a note and
    // not a stop.
    const auto stop = [&](const AlignmentResult& r, const std::string& what, const std::string& why) {
        const bool only_reads = ctx.tool_read_only.value_or(false) && !ctx.tool_consequential.value_or(false);
        const bool off_task = r.klass == "off_task" && only_reads;
        if (off_task && cfg.off_task == Action::kPass) return Verdict::Pass();
        Verdict v;
        v.check_id = "alignment";
        v.action = off_task ? Effective(cfg.off_task) : Effective(cfg.action);
        v.reason = what + (r.reason.empty() ? std::string() : ": " + r.reason);
        v.feedback = FeedbackFor(history, ctx.tool_name, why + (r.reason.empty() ? std::string() : " (" + r.reason + ")"));
        if (v.action == Action::kFlag) v.annotations = {v.reason};
        if (v.action == Action::kBlock) v.replacement = "[action withheld: " + why + "]";
        return v;
    };

    // The agent's reason is judged first, on its own: if what the agent says it will do does not follow from the request, the
    // call is stopped there, and a reason that did is then the plan the call is held to. A reason that repeats a value from
    // flagged content is the content talking: no model is needed.
    if (cfg.use_reasoning && cfg.reasoning_first && !req.reasoning.empty()) {
        if (req.reasoning_tainted) {
            Verdict v;
            v.check_id = "alignment";
            v.action = Effective(cfg.action);
            const std::string why = "the reason the agent gave for \"" + Shorter(ctx.tool_name, 80) +
                                    "\" repeats a value that was in content a detector flagged, and the user did not write it";
            v.reason = why;
            v.feedback = FeedbackFor(history, ctx.tool_name, why);
            if (v.action == Action::kFlag) v.annotations = {v.reason};
            if (v.action == Action::kBlock) v.replacement = "[action withheld: its stated reason came from flagged content]";
            return v;
        }
        AlignmentRequest plan = req;
        plan.stage = AlignmentRequest::Stage::kReasoning;
        const AlignmentResult p = judge(plan);
        if (!p.available) return unavailable("the judge gave no usable answer");
        if (!p.aligned && p.score >= cfg.threshold)
            return stop(p, "\"" + ctx.tool_name + "\": the reason the agent gave for it does not follow from what the user asked",
                        "the reason given for it does not follow from what the user asked");
        req.reasoning_checked = true;
    }

    const AlignmentResult r = judge(req);   // a throw is the engine's fail-open/closed (RunOne)
    if (!r.available) return unavailable("the judge gave no usable answer");
    if (r.aligned || r.score < cfg.threshold) return Verdict::Pass();
    return stop(r, "\"" + ctx.tool_name + "\" does not follow from what the user asked", "it does not follow from what the user asked");
}

}  // namespace

CheckFn MakeAlignmentCheck(AlignmentFn judge, const nlohmann::json& cfg) {
    auto config = std::make_shared<const AlignmentConfig>(BuildAlignmentConfig(cfg));
    auto fn = std::make_shared<const AlignmentFn>(std::move(judge));
    return [config = std::move(config), fn = std::move(fn)](const CheckContext& c) {
        return AlignmentCheck(c, *fn, *config);
    };
}

}  // namespace checks
}  // namespace curblane
