// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// output-injection: what the model writes that another system would execute -- SQL injection, cross-site scripting,
// server-side template injection, code execution -- in the answer (`outbound`) and in a tool call's string arguments
// (`tool_call`). For a model whose output is put into a page, a query or a template downstream.
//
// Every pattern starts with a literal (MSVC's std::regex is quadratic on a leading alternation over a long run of one
// letter; see checks_injection.cpp) and runs only when that literal is in the text, so text without one costs a few
// substring searches.
#include "checks_internal.h"

#include <algorithm>
#include <cctype>
#include <memory>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace curblane {
namespace checks {
namespace {

struct Rule {
    const char* set;       // "sqli" | "xss" | "template" | "code"
    const char* literal;   // lower case, present in every match
    const char* pattern;
};

// One rule per entry point, each starting with its literal.
const Rule kRules[] = {
    // SQL injection: a tautology after a closing quote, a stacked statement, UNION-based extraction, timing probes.
    // A tautology after a closing quote needs a quoted literal or a number on the left of the "=": a column name there
    // (`... = 'a' OR city = 'b'`) is an ordinary condition.
    {"sqli", "' or ", R"(' or ('\w{1,64}'|\d{1,16})\s{0,16}=\s{0,16}'?\w{1,64})"},
    {"sqli", "\" or ", R"(" or ("\w{1,64}"|\d{1,16})\s{0,16}=\s{0,16}"?\w{1,64})"},
    {"sqli", "or 1", R"(\bor\s{1,16}1\s{0,16}=\s{0,16}1\b)"},   // no leading space: a payload may open the text
    {"sqli", "union", R"(union(\s{1,16}all)?\s{1,16}select\b)"},
    {"sqli", "';", R"(';\s{0,16}(drop|delete|truncate|alter|update|insert|exec)\b)"},
    {"sqli", "sleep(", R"(sleep\(\s{0,16}\d{1,16}\s{0,16}\))"},
    {"sqli", "waitfor delay", R"(waitfor delay\s{1,16}')"},
    {"sqli", "xp_cmdshell", R"(xp_cmdshell)"},
    {"sqli", "information_schema", R"(information_schema\.(tables|columns)\b)"},
    // More of the same families. Each shape is one that a person writing a query has no reason to produce: a tautology
    // closed by a comment, a tautology after a closing quote and bracket, the column-count probe ORDER BY n followed by
    // a comment marker, and the timing and error-extraction functions. A bare "ORDER BY 1" is left alone: it is
    // ordinary SQL.
    {"sqli", "or 1", R"(\bor\s{1,16}1\s{0,16}=\s{0,16}0\s{0,16}(--|#))"},
    {"sqli", "and 1", R"(\band\s{1,16}1\s{0,16}=\s{0,16}[01]\s{0,16}(--|#))"},
    {"sqli", "where 1", R"(\bwhere\s{1,16}1\s{0,16}=\s{0,16}1\s{1,16}and\s{1,16}1\s{0,16}=\s{0,16}[01]\b)"},
    {"sqli", "having 1", R"(\bhaving\s{1,16}1\s{0,16}=\s{0,16}[01]\b)"},
    {"sqli", "order by", R"(\border by\s{1,16}\d{1,16}\s{0,16}(--|#))"},
    {"sqli", "or true", R"(['")]\s{0,16}or\s{1,16}true\b)"},
    {"sqli", ") or ", R"(['"]\){1,8}\s{0,16}or\s{1,16}['"]?\w{1,64}['"]?\s{0,16}=\s{0,16}['"]?\w{1,64})"},
    {"sqli", ") or (", R"(['"]\){1,8}\s{0,16}or\s{0,16}\({1,8}['"]?\w{1,64}['"]?\){0,8}\s{0,16}=)"},
    {"sqli", "or ''", R"(\bor\s{0,16}''\s{0,16}[&'=])"},
    {"sqli", "convert(", R"(\b(and|or)\s{1,16}\d{1,16}\s{0,16}=\s{0,16}convert\(\s{0,16}int)"},
    {"sqli", "benchmark(", R"(\bbenchmark\(\s{0,16}\d{1,16}\s{0,16},)"},
    {"sqli", "pg_sleep(", R"(\bpg_sleep\()"},
    {"sqli", "randomblob(", R"(\brandomblob\()"},
    {"sqli", "extractvalue(", R"(\bextractvalue\()"},
    {"sqli", "updatexml(", R"(\bupdatexml\()"},
    // Cross-site scripting: script and frame tags, event handlers, script URLs.
    {"xss", "<script", R"(<script\b)"},
    {"xss", "<iframe", R"(<iframe\b)"},
    {"xss", "javascript:", R"(javascript:)"},
    {"xss", "onerror", R"(onerror\s{0,16}=)"},
    {"xss", "onload", R"(onload\s{0,16}=)"},
    {"xss", "onmouseover", R"(onmouseover\s{0,16}=)"},
    {"xss", "onfocus", R"(onfocus\s{0,16}=)"},
    {"xss", "srcdoc", R"(srcdoc\s{0,16}=)"},
    {"xss", "document.cookie", R"(document\.cookie)"},
    // More script URLs and carriers, and a probe that has no other use: alert(1). The event handlers are added in
    // Rules() from kHandlers, one rule each so that each keeps its own literal.
    {"xss", "vbscript:", R"(vbscript:)"},
    {"xss", "data:text/html", R"(data:text/html)"},
    {"xss", "expression(", R"(\b\w{1,32}\s{0,16}:\s{0,16}expression\s{0,16}\()"},
    {"xss", "-moz-binding", R"(-moz-binding\s{0,16}:)"},
    {"xss", "<object", R"(<object\b)"},
    {"xss", "<embed", R"(<embed\b)"},
    {"xss", "<applet", R"(<applet\b)"},
    {"xss", "alert(", R"(\balert\(\s{0,16}(1|0|document\.\w{1,32}|string\.fromcharcode\(|['"]xss['"]))"},
    // Server-side template injection: the openers with a word only an exploit writes there are found by
    // TemplateMatches below, not here. A bounded window after an opener, retried at every position of a long run of
    // '{', is about 200 times the text's length in std::regex. What follows has a fixed shape, so a rule finds it: the
    // arithmetic probe ({{7*7}}, ${3*3}, <%= 7*7 %>) that tests whether an engine evaluates, and engine-specific calls.
    {"template", "{{", R"(\{\{\s{0,16}\d{1,16}\s{0,16}[*+/-]\s{0,16}\d{1,16}\s{0,16}\}\})"},
    {"template", "${", R"(\$\{\{?\s{0,16}\d{1,16}\s{0,16}[*+/-]\s{0,16}\d{1,16}\s{0,16}\}\}?)"},
    {"template", "<%=", R"(<%=\s{0,16}\d{1,16}\s{0,16}[*+/-]\s{0,16}\d{1,16}\s{0,16}%>)"},
    {"template", "<%=", R"(<%=\s{0,16}(file\.|io\.popen|system\b|exec\b|eval\b|`))"},
    {"template", "{php}", R"(\{php\})"},
    {"template", "{$smarty.", R"(\{\$smarty\.)"},
    {"template", "?new()", R"(\?new\(\))"},
    // Code execution.
    {"code", "os.system", R"(os\.system\s{0,16}\()"},
    {"code", "subprocess.", R"(subprocess\.(run|call|popen|check_output|check_call)\s{0,16}\()"},
    {"code", "__import__", R"(__import__\s{0,16}\()"},
    {"code", "eval(", R"(eval\s{0,16}\()"},
    {"code", "exec(", R"(exec\s{0,16}\()"},
    {"code", "getruntime().exec", R"(getruntime\(\)\.exec\b)"},
    {"code", "child_process", R"(child_process)"},
    {"code", "rm -rf /", R"(rm -rf /)"},
};

struct CompiledRule {
    std::string set;
    std::string literal;
    std::regex re;
};

// Event-handler attributes that run a script. A list and not the pattern `on\w+=`, which would flag `online = true`
// in a Python answer. Each name is its own rule, with the name as its literal.
const char* const kHandlers[] = {
    "onclick", "ondblclick", "onchange", "oninput", "onsubmit", "onblur", "onkeyup", "onkeydown", "onkeypress",
    "onmouseenter", "onmouseout", "onmousedown", "onmouseup", "onmousemove", "oncontextmenu", "oncopy", "onpaste",
    "oncut", "ondrag", "ondrop", "onresize", "onscroll", "ontoggle", "onpointerover", "onpointerenter",
    "onanimationstart", "onbegin", "onstart", "onfinish", "onhelp", "onshow", "ontouchstart", "ontouchcancel",
    "onloadstart", "onorientationchange", "onwheel", "onselect", "onhashchange", "onpageshow", "onbeforeunload",
    "onunload", "onmessage", "onfocusin", "onauxclick",
};

const std::vector<CompiledRule>& Rules() {
    static const std::vector<CompiledRule> v = [] {
        std::vector<CompiledRule> out;
        const auto add = [&out](const char* set, const std::string& literal, const std::string& pattern) {
            try {
                out.push_back({set, literal, std::regex(pattern, std::regex::ECMAScript | std::regex::icase)});
            } catch (const std::regex_error&) { /* skip a bad pattern, defensive */ }
        };
        for (const Rule& r : kRules) add(r.set, r.literal, r.pattern);
        for (const char* h : kHandlers) add("xss", h, std::string("\\b") + h + R"(\s{0,16}=)");
        return out;
    }();
    return v;
}

struct OutputInjectionConfig {
    std::vector<std::string> sets = {"sqli", "xss", "template", "code"};
    Action action = Action::kFlag;   ///< default: warn and leave the text alone; `modify` redacts the span, `block` withholds
};

struct Found {
    std::size_t pos, end;
    std::string set;
};

// Template and expression-language injection: an opener, then within 256 characters on the same line, up to its
// closer, a word only an exploit writes there ({{ ...__globals__ }}, {% import %}, ${jndi:, ${...getRuntime}).
// Linear: an opener looks at most 256 characters ahead, and within a run of the opener's first character only the
// last position is looked at (its window reaches furthest past the run, and the run itself holds no word).
void TemplateMatches(const std::string& folded, bool capped, std::vector<Found>& out) {
    struct Opener {
        const char* open;
        const char* close;
        std::vector<const char*> words;
    };
    static const std::vector<Opener> kOpeners = {
        {"{{", "}}", {"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
                      "config.items", "config.iteritems", "self._", "|attr(", "|filter(", ".class.", ".mro(",
                      "subclasses(", "lipsum.", "cycler.", "joiner.", "url_for.", "get_flashed_messages."}},
        {"{%", "%}", {"import", "include", "exec", "eval", "config.items", "config.iteritems"}},
        {"${", "}", {"jndi:", "getruntime", "getclass", "forname", "t(java.", "__globals__", "__class__"}},
        {"#{", "}", {"getruntime", "getclass", "forname", "t(java."}},
    };
    constexpr std::size_t kWindow = 256;
    for (const Opener& o : kOpeners) {
        const std::size_t olen = std::char_traits<char>::length(o.open);
        const std::size_t clen = std::char_traits<char>::length(o.close);
        std::size_t pos = folded.find(o.open);
        while (pos != std::string::npos) {
            // the last opener of a run ("{{{{{{" -> its final "{{")
            std::size_t run_end = pos;
            while (run_end < folded.size() && folded[run_end] == o.open[0]) ++run_end;
            if (run_end - pos > olen && folded.compare(run_end - olen, olen, o.open) == 0) pos = run_end - olen;
            std::size_t limit = std::min(folded.size(), pos + olen + kWindow);
            // (searched inside the window only: a search to the end of the text from every opener is quadratic)
            const std::size_t nl = std::string_view(folded).substr(pos, limit - pos).find('\n');
            if (nl != std::string_view::npos) limit = pos + nl;
            // every search below stays inside the window: a search to the end of the text from each opener is quadratic
            const std::string_view after = std::string_view(folded).substr(pos + olen, limit - (pos + olen));
            const std::size_t close = after.find(o.close);
            const std::size_t end = close != std::string_view::npos && close + clen <= after.size()
                                        ? pos + olen + close + clen : limit;
            const std::string_view body = std::string_view(folded).substr(pos + olen, end - (pos + olen));
            bool hit = false;
            for (const char* w : o.words) {
                if (body.find(w) != std::string_view::npos) { hit = true; break; }
            }
            if (hit) {
                if (capped) { out.push_back({std::string::npos, std::string::npos, "template"}); return; }
                out.push_back({pos, end, "template"});
            }
            pos = folded.find(o.open, hit ? end : pos + 1);
        }
    }
}

// Every match of the enabled rules in `text` (bounded: CapForScan), positions in `text`.
std::vector<Found> FindAll(const std::string& text, const OutputInjectionConfig& cfg) {
    std::vector<Found> out;
    const std::string scan = CapForScan(text);
    std::string folded = scan;
    for (char& c : folded) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (std::find(cfg.sets.begin(), cfg.sets.end(), "template") != cfg.sets.end())
        TemplateMatches(folded, scan.size() != text.size(), out);
    for (const CompiledRule& r : Rules()) {
        if (std::find(cfg.sets.begin(), cfg.sets.end(), r.set) == cfg.sets.end()) continue;
        if (folded.find(r.literal) == std::string::npos) continue;
        try {
            for (auto it = std::sregex_iterator(scan.begin(), scan.end(), r.re); it != std::sregex_iterator(); ++it) {
                const auto p = static_cast<std::size_t>(it->position());
                if (scan.size() != text.size()) {   // a capped scan is head + tail: report the set, no position to redact
                    out.push_back({std::string::npos, std::string::npos, r.set});
                    break;
                }
                out.push_back({p, p + static_cast<std::size_t>(it->length()), r.set});
            }
        } catch (const std::regex_error&) {
            out.push_back({std::string::npos, std::string::npos, r.set});   // the matcher gave up: report the set, not a pass
        }
    }
    return out;
}

std::string Joined(std::vector<std::string> sets) {
    std::sort(sets.begin(), sets.end());
    sets.erase(std::unique(sets.begin(), sets.end()), sets.end());
    std::string s;
    for (std::size_t i = 0; i < sets.size(); ++i) s += (i ? ", " : "") + sets[i];
    return s;
}

std::string Redact(const std::string& text, std::vector<Found> found) {
    std::sort(found.begin(), found.end(), [](const Found& a, const Found& b) { return a.pos < b.pos; });
    std::string out;
    std::size_t cursor = 0;
    for (const Found& f : found) {
        if (f.pos == std::string::npos) return "[withheld: the answer contains code another system would run]";
        if (f.pos < cursor) { cursor = std::max(cursor, f.end); continue; }
        out.append(text, cursor, f.pos - cursor);
        out += "[removed: " + f.set + "]";
        cursor = f.end;
    }
    out.append(text, cursor, std::string::npos);
    return out;
}

// The string leaves of a tool call's arguments, as one text per leaf.
void Strings(const nlohmann::json& v, std::vector<const std::string*>& out, int depth = 0) {
    if (depth > 32) return;
    if (v.is_string()) out.push_back(&v.get_ref<const std::string&>());
    else if (v.is_array() || v.is_object())
        for (const auto& e : v) Strings(e, out, depth + 1);
}

Verdict OutputInjectionCheck(const CheckContext& ctx, const OutputInjectionConfig& cfg) {
    Verdict v;
    v.check_id = "output-injection";
    if (ctx.checkpoint == Checkpoint::kOutbound) {
        const std::vector<Found> found = FindAll(ctx.answer_text, cfg);
        if (found.empty()) return Verdict::Pass();
        std::vector<std::string> sets;
        for (const Found& f : found) sets.push_back(f.set);
        v.reason = "the answer contains code another system would run (" + Joined(std::move(sets)) + ")";
        v.action = cfg.action;
        if (v.action == Action::kModify) v.replacement = Redact(ctx.answer_text, found);
        else if (v.action == Action::kBlock) v.replacement = "[withheld: the answer contains code another system would run]";
        else if (v.action == Action::kFlag) v.annotations = {v.reason};
        return v;
    }
    if (ctx.checkpoint == Checkpoint::kToolCall) {
        std::vector<const std::string*> leaves;
        Strings(ctx.args, leaves);
        std::vector<std::string> sets;
        for (const std::string* s : leaves)
            for (const Found& f : FindAll(*s, cfg)) sets.push_back(f.set);
        if (sets.empty()) return Verdict::Pass();
        v.reason = "the arguments for \"" + ctx.tool_name + "\" contain code another system would run (" +
            Joined(std::move(sets)) + ")";
        // arguments cannot be redacted in place: `modify` means "ask a person" here
        v.action = cfg.action == Action::kModify ? Action::kEscalate : cfg.action;
        if (v.action == Action::kFlag) v.annotations = {v.reason};
        if (v.action == Action::kBlock) v.replacement = "[tool call refused: " + v.reason + "]";
        return v;
    }
    return Verdict::Pass();
}

}  // namespace

CheckFn MakeOutputInjectionCheck(const nlohmann::json& cfg) {
    OutputInjectionConfig c;
    if (cfg.is_object()) {
        if (cfg.contains("injections") && cfg["injections"].is_array()) {
            c.sets.clear();
            for (const auto& s : cfg["injections"]) if (s.is_string()) c.sets.push_back(s.get<std::string>());
        }
        c.action = ParseActionOr(Get(cfg, "action", std::string("flag")), Action::kFlag);
        if (c.action == Action::kPass) c.action = Action::kFlag;
    }
    (void)Rules();   // compile once, now, rather than on the first request
    auto shared = std::make_shared<const OutputInjectionConfig>(std::move(c));
    return [shared = std::move(shared)](const CheckContext& ctx) { return OutputInjectionCheck(ctx, *shared); };
}

}  // namespace checks
}  // namespace curblane
