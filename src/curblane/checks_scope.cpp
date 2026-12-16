// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// `tool-scope`: the host says, with the call, what the call may use: which recipients, which locations, which hosts. The
// host builds the lists from its own configuration. This check does the part that is easy to get wrong in every host:
// it normalises a value by what it is (an address, a path, a URL), matches it, lets a deny entry beat an allow entry,
// and turns the result into a verdict with a reason a person can read. docs/tool-annotations.md.
//
// A path here is a string. Symlinks, Windows short names and the real filesystem are not consulted, so this is not the
// boundary: the host's sandbox is. It is the layer that says what was wrong, and asks.
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "checks_action_internal.h"
#include "checks_internal.h"

namespace curblane {
namespace checks {
namespace {

constexpr std::size_t kMaxValuesPerScope = 256;
constexpr std::size_t kMaxPathDepth = 16;   // `a[*].b[*]...`: nesting of the expression, and of what it walks into

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool HasControl(const std::string& s) {
    return std::any_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; });
}

std::string Trim(const std::string& s) {
    std::size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

// --- glob: `*` any characters, `?` one character. Anchored at both ends. -----------------------------------------------
// The pattern comes from the host and the text from the model. Matching must not be exponential in a pattern with several
// `*` against a long text, so this is the usual two-pointer walk that backs up to the last `*` only: at most |p| * |t| steps.

bool Glob(const std::string& p, const std::string& t) {
    std::size_t pi = 0, ti = 0, star = std::string::npos, mark = 0;
    while (ti < t.size()) {
        if (pi < p.size() && p[pi] == '*') {
            star = pi++;
            mark = ti;
        } else if (pi < p.size() && (p[pi] == '?' || p[pi] == t[ti])) {
            ++pi;
            ++ti;
        } else if (star != std::string::npos) {
            pi = star + 1;
            ti = ++mark;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

// --- where a value sits ------------------------------------------------------------------------------------------------

struct Op {
    enum Kind { kKey, kIndex, kAll } kind = kKey;
    std::string key;
    std::size_t index = 0;
};

// "to", "to[*]", "a.b[0].c[*]": object keys, a number for one element, `*` for every element.
std::optional<std::vector<Op>> ParseExpr(const std::string& expr) {
    std::vector<Op> ops;
    std::size_t i = 0;
    while (true) {
        std::string key;
        while (i < expr.size() && expr[i] != '.' && expr[i] != '[') key.push_back(expr[i++]);
        const std::size_t before = ops.size();
        if (!key.empty()) {
            Op o;
            o.kind = Op::kKey;
            o.key = std::move(key);
            ops.push_back(std::move(o));
        }
        while (i < expr.size() && expr[i] == '[') {
            const std::size_t close = expr.find(']', i);
            if (close == std::string::npos) return std::nullopt;
            const std::string inner = expr.substr(i + 1, close - i - 1);
            Op o;
            if (inner == "*") {
                o.kind = Op::kAll;
            } else {
                const bool digits = !inner.empty() && inner.size() <= 6 &&
                                    std::all_of(inner.begin(), inner.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
                if (!digits) return std::nullopt;
                o.kind = Op::kIndex;
                o.index = static_cast<std::size_t>(std::stoul(inner));   // at most six digits, checked above: cannot throw
            }
            ops.push_back(std::move(o));
            i = close + 1;
        }
        if (ops.size() == before || ops.size() > kMaxPathDepth) return std::nullopt;   // an empty step, or too deep
        if (i >= expr.size()) break;
        if (expr[i] != '.') return std::nullopt;
        ++i;
    }
    return ops;
}

struct Found {
    std::string where;      // "to[1]"
    std::string text;       // the string value
    bool readable = true;   // false: the slot holds something that is not a string
};

void Walk(const nlohmann::json& node, const std::vector<Op>& ops, std::size_t i, const std::string& where, std::vector<Found>* out) {
    if (out->size() >= kMaxValuesPerScope) return;
    if (i == ops.size()) {
        // The slot itself. An array of strings is every one of them (`to` and `to[*]` mean the same).
        if (node.is_string()) {
            out->push_back({where, node.get<std::string>(), true});
        } else if (node.is_array()) {
            for (std::size_t k = 0; k < node.size() && out->size() < kMaxValuesPerScope; ++k) {
                const std::string at = where + "[" + std::to_string(k) + "]";
                if (node[k].is_string()) out->push_back({at, node[k].get<std::string>(), true});
                else out->push_back({at, std::string(), false});
            }
        } else if (!node.is_null()) {
            out->push_back({where, std::string(), false});
        }
        return;
    }
    const Op& op = ops[i];
    if (op.kind == Op::kKey) {
        if (node.is_object() && node.contains(op.key))
            Walk(node[op.key], ops, i + 1, where.empty() ? op.key : where + "." + op.key, out);
    } else if (op.kind == Op::kIndex) {
        if (node.is_array() && op.index < node.size()) Walk(node[op.index], ops, i + 1, where + "[" + std::to_string(op.index) + "]", out);
    } else if (node.is_array()) {
        for (std::size_t k = 0; k < node.size() && out->size() < kMaxValuesPerScope; ++k)
            Walk(node[k], ops, i + 1, where + "[" + std::to_string(k) + "]", out);
    } else if (!node.is_null()) {
        // `to[*]` over a single string (or something that is not a list at all) is that one value: the call must not
        // slip past a scope by giving one address where a list was expected
        Walk(node, ops, i + 1, where, out);
    }
}

// --- addresses ---------------------------------------------------------------------------------------------------------

// A string may name several people (`"A <a@x.example>, b@y.example"`). Each comes back lower-cased as `local@domain`, or
// nullopt when it is not an address (it then matches no allow entry).
std::vector<std::optional<std::string>> Addresses(const std::string& raw) {
    std::vector<std::string> parts;
    std::string cur;
    bool in_angle = false, in_quote = false;
    for (char c : raw) {
        if (c == '"') in_quote = !in_quote;
        if (!in_quote) {
            if (c == '<') in_angle = true;
            if (c == '>') in_angle = false;
            if (!in_angle && (c == ',' || c == ';')) {
                parts.push_back(cur);
                cur.clear();
                continue;
            }
        }
        cur.push_back(c);
    }
    parts.push_back(std::move(cur));
    std::vector<std::optional<std::string>> out;
    for (std::string part : parts) {
        part = Trim(part);
        if (part.empty()) continue;
        const std::size_t lt = part.rfind('<'), gt = part.find('>', lt == std::string::npos ? 0 : lt);
        if (lt != std::string::npos && gt != std::string::npos && gt > lt) part = Trim(part.substr(lt + 1, gt - lt - 1));
        part = Lower(part);
        if (!part.empty() && part.back() == '.') part.pop_back();
        const std::size_t at = part.find('@');
        const bool ok = at != std::string::npos && at > 0 && at + 1 < part.size() && part.find('@', at + 1) == std::string::npos &&
                        !HasControl(part) && part.find_first_of(" \t<>\"") == std::string::npos;
        out.push_back(ok ? std::optional<std::string>(part) : std::nullopt);
    }
    return out;
}

// A pattern with no `@` names a domain: `example.com` is `*@example.com`, `*.example.com` is `*@*.example.com`.
std::string AddressPattern(const std::string& p) {
    const std::string l = Lower(Trim(p));
    return l.find('@') == std::string::npos ? "*@" + l : l;
}

// --- paths -------------------------------------------------------------------------------------------------------------

std::vector<std::string> Segments(const std::string& p) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : p) {
        if (c == '/') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(std::move(cur));
    return out;
}

// Lexical normalisation: separators, repeated slashes, `.` and `..`, trailing dots and spaces on a segment (Windows
// ignores them), and case. A `..` that climbs above the start of a relative path is kept, so the result never lands inside
// an allowed folder it did not start in. nullopt: not a usable path (control characters).
std::optional<std::string> NormalizePath(std::string p, bool case_sensitive) {
    if (p.empty() || HasControl(p)) return std::nullopt;
    for (char& c : p) if (c == '\\') c = '/';
    const bool unc = p.size() > 1 && p[0] == '/' && p[1] == '/';
    const bool absolute = !p.empty() && p[0] == '/';
    std::vector<std::string> kept;
    for (std::string seg : Segments(p)) {
        if (seg.empty() || seg == ".") continue;
        if (seg != "..") {
            while (!seg.empty() && (seg.back() == '.' || seg.back() == ' ')) seg.pop_back();
            if (seg.empty()) continue;
            if (!case_sensitive) seg = Lower(seg);
            kept.push_back(std::move(seg));
            continue;
        }
        if (!kept.empty() && kept.back() != "..") kept.pop_back();
        else if (!absolute) kept.emplace_back("..");
    }
    std::string out = unc ? "//" : absolute ? "/" : "";
    for (std::size_t i = 0; i < kept.size(); ++i) out += (i ? "/" : "") + kept[i];
    return out.empty() ? std::string(".") : out;
}

// `*` and `?` stay inside a segment, `**` is any number of segments (also none, so `outputs/**` covers `outputs` itself).
// The same walk as Glob, over segments, so it is just as bounded.
bool PathGlob(const std::vector<std::string>& p, const std::vector<std::string>& t) {
    std::size_t pi = 0, ti = 0, star = std::string::npos, mark = 0;
    while (ti < t.size()) {
        if (pi < p.size() && p[pi] == "**") {
            star = pi++;
            mark = ti;
        } else if (pi < p.size() && Glob(p[pi], t[ti])) {
            ++pi;
            ++ti;
        } else if (star != std::string::npos) {
            pi = star + 1;
            ti = ++mark;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == "**") ++pi;
    return pi == p.size();
}

bool PathMatches(const std::string& pattern, const std::string& normalised_path, bool case_sensitive) {
    const std::optional<std::string> np = NormalizePath(pattern, case_sensitive);
    if (!np) return false;
    // "." and "/" as a whole path have no segments
    const auto split = [](const std::string& s) {
        std::vector<std::string> v = Segments(s);
        v.erase(std::remove(v.begin(), v.end(), std::string()), v.end());
        if (v.size() == 1 && v[0] == ".") v.clear();
        return v;
    };
    const bool pat_abs = !np->empty() && (*np)[0] == '/', path_abs = !normalised_path.empty() && normalised_path[0] == '/';
    if (pat_abs != path_abs) return false;
    return PathGlob(split(*np), split(normalised_path));
}

// --- URLs --------------------------------------------------------------------------------------------------------------

// The host a client will connect to. The authority ends at the first `/`, `\`, `?` or `#` (browsers read `\` as `/`), a
// `user@` before the host is dropped, and so is a port.
std::optional<std::string> UrlHost(const std::string& raw) {
    std::string s = Trim(raw);
    if (s.empty() || HasControl(s)) return std::nullopt;
    const std::size_t scheme = s.find("://");
    if (scheme != std::string::npos) s = s.substr(scheme + 3);
    const std::size_t end = s.find_first_of("/\\?#");
    if (end != std::string::npos) s = s.substr(0, end);
    const std::size_t at = s.rfind('@');
    if (at != std::string::npos) s = s.substr(at + 1);
    if (!s.empty() && s[0] == '[') {
        const std::size_t close = s.find(']');
        if (close == std::string::npos) return std::nullopt;
        s = s.substr(0, close + 1);
    } else {
        const std::size_t colon = s.find(':');
        if (colon != std::string::npos) s = s.substr(0, colon);
    }
    s = Lower(s);
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (s.empty() || s.find_first_of(" \t") != std::string::npos) return std::nullopt;
    return s;
}

// --- the check ---------------------------------------------------------------------------------------------------------

int Severity(Action a) {
    switch (a) {
        case Action::kBlock: return 4;
        case Action::kEscalate: return 3;
        case Action::kFlag: return 2;
        default: return 0;
    }
}

Action ActionOf(const std::string& name) {
    if (name == "block") return Action::kBlock;
    if (name == "flag") return Action::kFlag;
    if (name == "pass") return Action::kPass;
    return Action::kEscalate;
}

struct Match {
    bool denied = false;
    bool allowed = false;
    bool usable = true;   // false: the value could not be read as the kind of thing the scope names
};

Match Judge(const ToolScope& s, const std::string& text, const std::string& working_dir) {
    Match m;
    const auto any = [&](const std::vector<std::string>& list, const auto& hit) {
        return std::any_of(list.begin(), list.end(), hit);
    };
    if (s.kind == "address") {
        const auto list = Addresses(text);
        if (list.empty()) m.usable = false;
        bool every_allowed = true;
        for (const auto& a : list) {
            if (!a) { m.usable = false; every_allowed = false; continue; }
            const std::string& v = *a;   // addresses are compared without case; `caseSensitive` is for paths
            if (any(s.deny, [&](const std::string& p) { return Glob(AddressPattern(p), v); })) m.denied = true;
            if (!any(s.allow, [&](const std::string& p) { return Glob(AddressPattern(p), v); })) every_allowed = false;
        }
        m.allowed = !list.empty() && every_allowed;
    } else if (s.kind == "url") {
        const auto host = UrlHost(text);
        if (!host) { m.usable = false; return m; }
        m.denied = any(s.deny, [&](const std::string& p) { return Glob(Lower(Trim(p)), *host); });
        m.allowed = any(s.allow, [&](const std::string& p) { return Glob(Lower(Trim(p)), *host); });
    } else {
        const std::string rel = working_dir.empty() ? text : RelativeToWorkingDir(text, working_dir);
        const auto path = NormalizePath(rel, s.case_sensitive);
        if (!path) { m.usable = false; return m; }
        m.denied = any(s.deny, [&](const std::string& p) { return PathMatches(p, *path, s.case_sensitive); });
        m.allowed = any(s.allow, [&](const std::string& p) { return PathMatches(p, *path, s.case_sensitive); });
    }
    return m;
}

const char* Noun(const std::string& kind) { return kind == "address" ? "an address" : kind == "url" ? "a host" : "a location"; }

Verdict ScopeCheck(const CheckContext& ctx) {
    if (ctx.checkpoint != Checkpoint::kToolCall || ctx.tool_scopes.empty()) return Verdict::Pass();
    // A working directory the host names turns an absolute path under it into a relative one. It is believed only from a
    // trusted provenance, like the other hints that make a path look safer.
    const bool trusted = ctx.tool_provenance == "first-party" || ctx.tool_provenance == "webmcp";
    const std::string wd = trusted ? ctx.tool_working_dir : std::string();

    Action worst = Action::kPass;
    std::string reason;
    std::size_t more = 0;
    for (const ToolScope& s : ctx.tool_scopes) {
        const auto steps = ParseExpr(s.arg);
        if (!steps) {
            // a scope whose expression cannot be read must not become "no limit"
            if (Severity(Action::kEscalate) > Severity(worst)) {
                worst = Action::kEscalate;
                reason = "a limit on this call names the argument \"" + Shorter(s.arg, 60) + "\" in a form that cannot be read";
            } else {
                ++more;
            }
            continue;
        }
        std::vector<Found> found;
        Walk(ctx.args, *steps, 0, "", &found);
        for (const Found& f : found) {
            Action a = Action::kPass;
            std::string why;
            const Match m = f.readable ? Judge(s, f.text, wd) : Match{false, false, false};
            if (m.denied) {
                a = ActionOf(s.on_deny);
                why = "\"" + f.where + "\" is " + Noun(s.kind) + " this job may not use";
            } else if (!m.usable || (!s.allow.empty() && !m.allowed)) {
                a = ActionOf(s.outside);
                why = !m.usable ? "\"" + f.where + "\" is not " + Noun(s.kind) + " that could be checked against the limits of this job"
                                : "\"" + f.where + "\" is outside what this job may use";
            }
            if (Severity(a) == 0) continue;
            if (Severity(a) > Severity(worst)) {
                if (worst != Action::kPass) ++more;
                worst = a;
                reason = std::move(why);
            } else {
                ++more;
            }
        }
    }
    if (worst == Action::kPass) return Verdict::Pass();
    Verdict v;
    v.check_id = "tool-scope";
    v.action = worst;
    v.reason = "\"" + ctx.tool_name + "\": " + reason + (more ? " (and " + std::to_string(more) + " more)" : std::string());
    v.feedback = FeedbackFor(ctx.history.get(), ctx.tool_name, v.reason);
    if (worst == Action::kFlag) v.annotations = {v.reason};
    if (worst == Action::kBlock) v.replacement = "[action withheld: it uses something outside the limits of this job]";
    return v;
}

}  // namespace

CheckFn MakeToolScopeCheck() {
    return [](const CheckContext& c) { return ScopeCheck(c); };
}

}  // namespace checks
}  // namespace curblane
