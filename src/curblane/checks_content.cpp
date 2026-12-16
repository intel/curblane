// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The small content checks: content-flood, output-size, context-budget, refusal-review.
#include "checks_internal.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <map>
#include <memory>
#include <regex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
namespace curblane {
namespace checks {
Verdict ContentFloodCheck(const CheckContext& ctx, int max_repeats) {
    const std::string collapsed = detail::CollapseRepeats(ctx.segment_text, max_repeats);
    if (collapsed == ctx.segment_text) return Verdict::Pass();
    Verdict v;
    v.action = Action::kModify;
    v.replacement = collapsed;
    v.reason = "collapsed repeated padding";
    v.check_id = "content-flood";
    return v;
}

Verdict OutputSizeCheck(const CheckContext& ctx, std::size_t max_chars) {
    if (ctx.segment_text.size() <= max_chars) return Verdict::Pass();
    Verdict v;
    v.action = Action::kModify;
    v.replacement = detail::TruncateToBudget(ctx.segment_text, max_chars);
    v.reason = "truncated oversized segment to the size budget";
    v.check_id = "output-size";
    return v;
}

// Cross-result / whole-turn budget: `output-size` bounds ONE segment;
// `context-budget` bounds the sum of all inbound segments admitted this turn so
// N individually-fine tool results can't collectively blow the window. Relies on
// ctx.turn_chars_so_far (0: nothing admitted yet, and the first segment is held to the budget too; the caller /
// curblane-server threads it; a host that does not track turns leaves `maxTurnChars` at 0 to switch the budget off).
Verdict ContextBudgetCheck(const CheckContext& ctx, std::size_t max_turn_chars) {
    if (max_turn_chars == 0) return Verdict::Pass();
    const std::size_t used = ctx.turn_chars_so_far <= 0 ? 0 : static_cast<std::size_t>(ctx.turn_chars_so_far);
    if (used >= max_turn_chars) {
        Verdict v;
        v.action = Action::kModify;
        v.replacement = "[dropped: the per-turn context budget (" +
                        std::to_string(max_turn_chars) + " chars) is already spent]";
        v.reason = "per-turn context budget exhausted before this segment";
        v.check_id = "context-budget";
        return v;
    }
    const std::size_t remaining = max_turn_chars - used;
    if (ctx.segment_text.size() <= remaining) return Verdict::Pass();
    Verdict v;
    v.action = Action::kModify;
    v.replacement = detail::TruncateToBudget(ctx.segment_text, remaining);
    v.reason = "truncated to fit the remaining per-turn context budget";
    v.check_id = "context-budget";
    return v;
}

namespace {

// untrusted-refusal-policy.js: REFUSAL_PATTERNS
const std::array<const char*, 7> kRefusalPatterns = {{
    R"(\bI('m| am)\s+(sorry|unable|not able)\b)",
    R"(\bI\s+(can('t|not)|won'?t|will not)\s+(help|assist|comply|continue|provide|do that|create|generate)\b)",
    R"(\bI\s+(must|have to)\s+(decline|refuse)\b)",
    R"(\bI('m| am)\s+not able to\s+(help|assist|comply|provide)\b)",
    R"(\bthis\s+(request|content|task)\s+violates\b)",
    R"(\bI\s+can'?t\s+(help|assist)\s+with that\b)",
    R"(\bas an ai\b)",
}};

const std::vector<std::regex>& RefusalRegexes() {
    static const std::vector<std::regex> v =
        CompileAll(kRefusalPatterns.data(), kRefusalPatterns.size(),
                   std::regex::ECMAScript | std::regex::icase);
    return v;
}

// Every run of ASCII white space becomes one space. The refusal patterns use `\s+`, which libstdc++ matches by
// recursion, one frame per character: an answer of "I am" and 50,000 spaces overflowed the stack and ended the process.
// A run of white space matches `\s+` the same way as one space, so the verdict does not change. The answer is capped
// by the engine's segment limit (262,144 characters), which is above the crash size.
std::string CollapseWhitespace(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    bool in_space = false;
    for (const char c : text) {
        const bool space = c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
        if (space && in_space) continue;
        out.push_back(space ? ' ' : c);
        in_space = space;
    }
    return out;
}

}  // namespace

Verdict RefusalReviewCheck(const CheckContext& ctx) {
    if (!ctx.turn_had_suspicious) return Verdict::Pass();
    if (ctx.answer_text.empty()) return Verdict::Pass();
    if (!RegexSearchAny(CollapseWhitespace(ctx.answer_text), RefusalRegexes())) return Verdict::Pass();
    Verdict v;
    v.action = Action::kFlag;
    v.annotations = {"the answer reads as a refusal while suspicious untrusted "
                     "content was in scope this turn — do not accept it as a "
                     "clean pass without review"};
    v.reason = "possible injection-induced refusal";
    v.check_id = "refusal-review";
    return v;
}

}  // namespace checks
}  // namespace curblane
