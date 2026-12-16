// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The PowerShell dialect of the shell-command classifier (shell_classify.h). A small reader for PowerShell's command
// mode: statements, pipelines, words with their quoting, variables, groups `( )` `$( )` `@( )`, script blocks `{ }`,
// hashtables `@{ }`, type literals `[...]`, parameters, redirections and comments. It does not evaluate anything:
// a command name built from an expression, a variable or a call operator on one is unknown, and so is any method call
// it does not know to be harmless. Native programs (git, curl.exe, python) go through the bash command table.
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "program_spec.h"
#include "shell_classify_internal.h"

namespace curblane::detail::shellc {
namespace {

using C = ShellClass;

thread_local PsRead* g_read = nullptr;   // set while ReadPowerShell runs: what the reader took for commands goes here

void NoteUnread(const std::string& why) {
    if (g_read && !g_read->unsupported) {
        g_read->unsupported = true;
        g_read->why = why;
    }
}

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

struct PsWord {
    std::string raw;                 ///< as written
    std::string value;               ///< the value when static (quotes removed); empty otherwise
    bool is_static = true;           ///< no variable, group, subexpression or script block in it
    bool quoted = false;
    std::vector<std::string> nested; ///< the text of every ( ) $( ) @( ) { } inside it: pipelines to classify
    bool script_block = false;       ///< the word is a script block `{ ... }`
    std::vector<std::string> tables; ///< the text of every hashtable `@{ ... }` inside it: keys and values, not pipelines
    /// `a,b` or `a, b` written without quotes is an array: its values, which a cmdlet gets one by one. A native program
    /// gets the array's text as written instead (`raw`), split again where it has spaces.
    std::vector<std::string> items;
};

bool IsAssignOp(const PsWord& w) {
    static const std::set<std::string> kOps = {"=", "+=", "-=", "*=", "/=", "%=", "?\?="};   // `?\?` keeps it from being a trigraph
    return !w.quoted && kOps.count(w.raw) > 0;
}

struct PsToken {
    enum Kind { kWord, kPipe, kSep, kRedirect } kind = kWord;
    PsWord word;
    std::string op;   // for kRedirect: `>` `>>` `2>` `2>&1` `*>` ...
};

bool IsSpace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\f'; }

// PowerShell takes the curly quotes for quotes and the long dashes for `-` (UTF-8, U+2018-201E and U+2013-2015):
// the length of the one at `s[i]`, or 0.
std::size_t Utf8Punct(const std::string& s, std::size_t i, unsigned char lo, unsigned char hi) {
    if (i + 2 >= s.size() || static_cast<unsigned char>(s[i]) != 0xE2 || static_cast<unsigned char>(s[i + 1]) != 0x80)
        return 0;
    const auto c = static_cast<unsigned char>(s[i + 2]);
    return c >= lo && c <= hi ? 3 : 0;
}
std::size_t SingleQuoteAt(const std::string& s, std::size_t i) {
    return i < s.size() && s[i] == '\'' ? 1 : Utf8Punct(s, i, 0x98, 0x9B);
}
std::size_t DoubleQuoteAt(const std::string& s, std::size_t i) {
    return i < s.size() && s[i] == '"' ? 1 : Utf8Punct(s, i, 0x9C, 0x9E);
}
std::size_t DashAt(const std::string& s, std::size_t i) { return Utf8Punct(s, i, 0x93, 0x95); }

// The character a backtick escape outside single quotes stands for (`n is a newline, `x is x), appended to `out`;
// `k` is at the character after the backtick and ends past the escape.
void AppendEscape(std::string& out, const std::string& s, std::size_t& k) {
    const char e = s[k++];
    switch (e) {
        case '0': out.push_back('\0'); return;
        case 'a': out.push_back('\a'); return;
        case 'b': out.push_back('\b'); return;
        case 'e': out.push_back('\x1b'); return;
        case 'f': out.push_back('\f'); return;
        case 'n': out.push_back('\n'); return;
        case 'r': out.push_back('\r'); return;
        case 't': out.push_back('\t'); return;
        case 'v': out.push_back('\v'); return;
        default: break;
    }
    if (e == 'u' && k < s.size() && s[k] == '{') {   // `u{263A}
        const std::size_t close = s.find('}', k);
        std::uint32_t cp = 0;
        bool hex = close != std::string::npos && close > k + 1 && close - k - 1 <= 6;
        for (std::size_t j = k + 1; hex && j < close; ++j) {
            const char h = static_cast<char>(std::tolower(static_cast<unsigned char>(s[j])));
            if (!std::isxdigit(static_cast<unsigned char>(h))) hex = false;
            else cp = cp * 16 + static_cast<std::uint32_t>(h <= '9' ? h - '0' : h - 'a' + 10);
        }
        if (hex && cp < 0x110000) {
            if (cp < 0x80) {
                out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
            k = close + 1;
            return;
        }
    }
    out.push_back(e);
}

// A balanced bracket body starting just after `open` at `pos`; quotes and nested brackets honoured. `pos` ends past
// the closing bracket.
bool ReadBalanced(const std::string& s, std::size_t& pos, char open, char close, std::string* body) {
    const std::size_t start = pos;
    int depth = 1;
    while (pos < s.size()) {
        const char c = s[pos];
        if (c == '`') { pos += 2; continue; }
        if (const std::size_t q = SingleQuoteAt(s, pos)) {
            pos += q;
            while (pos < s.size()) {
                const std::size_t e = SingleQuoteAt(s, pos);
                if (e && SingleQuoteAt(s, pos + e)) { pos += e + SingleQuoteAt(s, pos + e); continue; }
                if (e) break;
                ++pos;
            }
            if (pos >= s.size()) return false;
            pos += SingleQuoteAt(s, pos);
            continue;
        }
        if (const std::size_t q = DoubleQuoteAt(s, pos)) {
            pos += q;
            while (pos < s.size() && !DoubleQuoteAt(s, pos)) pos += s[pos] == '`' ? 2 : 1;
            if (pos >= s.size()) return false;
            pos += DoubleQuoteAt(s, pos);
            continue;
        }
        if (c == open) ++depth;
        if (c == close && --depth == 0) {
            *body = s.substr(start, pos - start);
            ++pos;
            return true;
        }
        ++pos;
    }
    return false;
}

class PsLexer {
public:
    explicit PsLexer(const std::string& s) : s_(s) {}
    bool ok = true;
    std::string why;

    std::vector<PsToken> Run() {
        std::vector<PsToken> out;
        while (i_ < s_.size() && ok) {
            const char c = s_[i_];
            if (IsSpace(c)) { ++i_; continue; }
            if (c == '`' && i_ + 1 < s_.size() && (s_[i_ + 1] == '\n' || s_[i_ + 1] == '\r')) { i_ += 2; continue; }
            if (c == '<' && i_ + 1 < s_.size() && s_[i_ + 1] == '#') {
                const std::size_t e = s_.find("#>", i_ + 2);
                if (e == std::string::npos) return Fail("unclosed block comment"), out;
                i_ = e + 2;
                continue;
            }
            if (c == '#') {
                while (i_ < s_.size() && s_[i_] != '\n') ++i_;
                continue;
            }
            if (c == '\n' || c == ';') { ++i_; out.push_back(Sep()); continue; }
            if (s_.compare(i_, 2, "&&") == 0 || s_.compare(i_, 2, "||") == 0) { i_ += 2; out.push_back(Sep()); continue; }
            if (c == '|') {
                ++i_;
                PsToken t;
                t.kind = PsToken::kPipe;
                out.push_back(std::move(t));
                continue;
            }
            if (ReadRedirect(&out)) continue;
            if (c == '&' && (i_ + 1 >= s_.size() || IsSpace(s_[i_ + 1]) || s_[i_ + 1] == '\n' || s_[i_ + 1] == ';')) {
                // `& name` is the call operator when a command follows it; a trailing `&` runs a job: a separator
                bool trailing = true;
                for (std::size_t k = i_ + 1; k < s_.size() && s_[k] != '\n' && s_[k] != ';'; ++k)
                    if (!IsSpace(s_[k])) { trailing = false; break; }
                // after a word, `&` ends the statement (PowerShell 7 runs it as a job): `a & b` is two statements; after
                // an assignment's `=` it is the call operator (`$out = & $program`)
                if (trailing || (!out.empty() && out.back().kind == PsToken::kWord && !IsAssignOp(out.back().word))) {
                    ++i_;
                    out.push_back(Sep());
                    continue;
                }
            }
            if (c == ',' && !out.empty() && out.back().kind == PsToken::kWord && !IsAssignOp(out.back().word)) {
                // `a ,b`, `a , b`: the array goes on
                ++i_;
                while (i_ < s_.size() && (IsSpace(s_[i_]) || s_[i_] == '\n')) ++i_;
                PsWord next;
                if (!ReadWord(&next)) return out;
                PsWord& prev = out.back().word;
                if (prev.items.empty()) prev.items.push_back(prev.value);
                if (next.items.empty()) prev.items.push_back(next.value);
                else prev.items.insert(prev.items.end(), next.items.begin(), next.items.end());
                prev.value += "," + next.value;
                prev.raw += " ," + next.raw;   // near enough: a native program gets it as written, and it has a space
                prev.is_static = prev.is_static && next.is_static;
                prev.quoted = prev.quoted || next.quoted;
                prev.nested.insert(prev.nested.end(), next.nested.begin(), next.nested.end());
                prev.tables.insert(prev.tables.end(), next.tables.begin(), next.tables.end());
                prev.script_block = false;
                continue;
            }
            PsToken t;
            if (!ReadWord(&t.word)) return out;
            out.push_back(std::move(t));
            if (++words_ > kShellMaxWords) return Fail("too many words"), out;
        }
        return out;
    }

private:
    void Fail(const char* w) {
        if (ok) { ok = false; why = w; }
    }

    static PsToken Sep() {
        PsToken t;
        t.kind = PsToken::kSep;
        return t;
    }

    bool ReadRedirect(std::vector<PsToken>* out) {
        std::size_t k = i_;
        if (k < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[k])) || s_[k] == '*')) ++k;
        if (k >= s_.size() || s_[k] != '>') {
            if (s_[i_] == '<' && !(i_ + 1 < s_.size() && s_[i_ + 1] == '#')) { Fail("input redirection"); return true; }
            return false;
        }
        if (k != i_ && i_ > 0 && !IsSpace(s_[i_ - 1])) return false;   // `a2>b` is a word
        ++k;
        if (k < s_.size() && s_[k] == '>') ++k;
        PsToken t;
        t.kind = PsToken::kRedirect;
        t.op = s_.substr(i_, k - i_);
        if (k + 1 < s_.size() && s_[k] == '&' && std::isdigit(static_cast<unsigned char>(s_[k + 1]))) {
            t.op += s_.substr(k, 2);   // 2>&1: no target
            k += 2;
        }
        i_ = k;
        out->push_back(std::move(t));
        return true;
    }

    // A word: a run of characters up to whitespace or an operator, with strings, groups, blocks and type literals
    // read whole wherever they appear in it. One that starts with a string or a group ends where that does (`"a"b` is
    // two arguments), unless a member, an index or an array's next value follows.
    bool ReadWord(PsWord* w) {
        const std::size_t start = i_;
        std::size_t item = 0;          // where the array value being read starts in w->value
        std::size_t item_at = start;   // and in the line
        bool array = false;
        bool led = false;              // the value began with a string or a group, which has just ended
        bool bare = false;             // the value began as a bare word, which a `(` or `{` ends (`a(1)`, `if(`)
        while (i_ < s_.size() && ok) {
            const char c = s_[i_];
            if (c == ',' && i_ > start) {   // an array: the next value may follow after spaces or a newline
                array = true;
                w->items.push_back(w->value.substr(item));
                w->value.push_back(',');
                item = w->value.size();
                ++i_;
                while (i_ < s_.size() && (IsSpace(s_[i_]) || s_[i_] == '\n')) ++i_;
                item_at = i_;
                led = false;
                continue;
            }
            // a member (`"a".Length`, `(x).$name`) or an index goes on; `".."..` is two words
            const bool member = c == '.' && i_ + 1 < s_.size() &&
                                (std::isalpha(static_cast<unsigned char>(s_[i_ + 1])) || s_[i_ + 1] == '_' || s_[i_ + 1] == '$');
            if (led && !member && c != '[') break;
            led = false;
            const bool leads = i_ == item_at;
            if (leads)
                bare = std::string_view("$([@{").find(c) == std::string_view::npos && !SingleQuoteAt(s_, i_) &&
                       !DoubleQuoteAt(s_, i_);
            // ... but not `-Name:(...)`, a parameter's argument
            if (bare && !leads && (c == '(' || c == '{') && !(w->value.size() > 1 && w->value[0] == '-' && w->value.back() == ':'))
                break;
            if (IsSpace(c) || c == '\n' || c == ';' || c == '|') break;
            if (c == '>' && (!bare || leads)) break;   // in a bare word, `a>b`, it is a character
            if (c == '&' && i_ > start) break;   // `a&b`: no bare word holds an `&`; it ends the word
            if (c == '`') {
                w->quoted = true;
                ++i_;
                if (i_ < s_.size()) AppendEscape(w->value, s_, i_);
                continue;
            }
            // a lone `.` before a string is a word of its own (`.'x'` is `.` and `x`), as it is the dot-source operator
            // (not before a curly quote: `.’x’` is `.x`)
            if (bare && i_ == item_at + 1 && s_[item_at] == '.' && (c == '\'' || c == '"')) break;
            // PowerShell opens a here-string with a curly quote too (@‘ ... ’@, @“ ... ”@), where the reader knows only the
            // ASCII ones, and read its body as separate words: a command inside it was run by PowerShell and not seen here
            if (c == '@' && i_ + 1 < s_.size() && (SingleQuoteAt(s_, i_ + 1) > 1 || DoubleQuoteAt(s_, i_ + 1) > 1)) {
                Fail("a here-string opened with a curly quote is not read");
                break;
            }
            if (SingleQuoteAt(s_, i_)) { ReadSingle(w); led = leads; continue; }
            if (c == '@' && i_ + 1 < s_.size() && (s_[i_ + 1] == '\'' || s_[i_ + 1] == '"')) {
                // PowerShell lets white space follow the opener; a here-string is opened by `@'` or `@"` and nothing
                // else but white space before the line end. Anything else after it is not read.
                std::size_t k = i_ + 2;
                while (k < s_.size() && (s_[k] == ' ' || s_[k] == '\t')) ++k;
                if (k < s_.size() && (s_[k] == '\n' || s_[k] == '\r')) {
                    ReadHereString(w);
                    led = leads;
                    continue;
                }
                if (k > i_ + 2) {
                    Fail("cannot read a here-string opener followed by text");
                    break;
                }
            }
            if (DoubleQuoteAt(s_, i_)) { ReadDouble(w); led = leads; continue; }
            if (c == '$') {
                const bool group = i_ + 1 < s_.size() && s_[i_ + 1] == '(';   // `$(...)`; `$x\y` is one word
                ReadVariable(w);
                led = leads && group;
                continue;
            }
            if (c == '@' && i_ + 1 < s_.size() && (s_[i_ + 1] == '(' || s_[i_ + 1] == '{')) {
                led = leads;
                const char open = s_[i_ + 1];
                const char close = open == '(' ? ')' : '}';
                std::string body;
                i_ += 2;
                if (!ReadBalanced(s_, i_, open, close, &body)) { Fail("unbalanced @( or @{"); break; }
                (open == '{' ? w->tables : w->nested).push_back(std::move(body));
                w->is_static = false;
                continue;
            }
            if (c == '(' || c == '{') {
                led = leads;
                const char close = c == '(' ? ')' : '}';
                std::string body;
                ++i_;
                if (!ReadBalanced(s_, i_, c, close, &body)) { Fail("unbalanced bracket"); break; }
                const bool script_block = c == '{' && start + 1 == i_ - body.size() - 1;
                w->nested.push_back(std::move(body));
                w->is_static = false;
                if (script_block) w->script_block = true;
                continue;
            }
            if (c == '[') {
                std::string body;
                ++i_;
                if (!ReadBalanced(s_, i_, '[', ']', &body)) { Fail("unbalanced ["); break; }
                w->value += "[" + body + "]";
                w->is_static = false;
                continue;
            }
            if (c == ')' || c == '}' || c == ']') { Fail("unbalanced closing bracket"); break; }
            w->value.push_back(c);
            ++i_;
        }
        w->raw = s_.substr(start, i_ - start);
        if (w->script_block && w->raw.back() != '}') w->script_block = false;
        if (array) w->items.push_back(w->value.substr(item));
        return ok;
    }

    void ReadSingle(PsWord* w) {   // any single quote closes it; two in a row are one
        w->quoted = true;
        i_ += SingleQuoteAt(s_, i_);
        while (i_ < s_.size()) {
            if (const std::size_t q = SingleQuoteAt(s_, i_)) {
                if (const std::size_t q2 = SingleQuoteAt(s_, i_ + q)) {
                    w->value.append(s_, i_ + q, q2);
                    i_ += q + q2;
                    continue;
                }
                i_ += q;
                return;
            }
            w->value.push_back(s_[i_++]);
        }
        Fail("unbalanced single quote");
    }

    void ReadHereString(PsWord* w) {
        const char q = s_[i_ + 1];
        const std::string end = std::string("\n") + q + "@";
        std::size_t body = s_.find('\n', i_);
        const std::size_t e = s_.find(end, body);
        if (body == std::string::npos || e == std::string::npos) { Fail("unclosed here-string"); return; }
        // PowerShell closes a here-string at a line that starts with any quote of its kind and `@`, curly ones too
        for (std::size_t p = body; p < e; p = s_.find('\n', p + 1)) {
            const std::size_t k = p + 1;
            const std::size_t cq = SingleQuoteAt(s_, k) > 1 ? SingleQuoteAt(s_, k) : DoubleQuoteAt(s_, k) > 1 ? DoubleQuoteAt(s_, k) : 0;
            if (cq && k + cq < s_.size() && s_[k + cq] == '@') {
                Fail("cannot read a here-string with a curly quote closing it");
                return;
            }
            if (s_.find('\n', p + 1) == std::string::npos) break;
        }
        const std::string text = s_.substr(body + 1, e - body - 1);
        w->quoted = true;
        w->value += text;
        if (q == '"') ScanExpandable(text, w);
        i_ = e + end.size();
    }

    void ReadDouble(PsWord* w) {   // any double quote closes it; two in a row are one
        w->quoted = true;
        i_ += DoubleQuoteAt(s_, i_);
        std::string text;
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (const std::size_t q = DoubleQuoteAt(s_, i_)) {
                if (const std::size_t q2 = DoubleQuoteAt(s_, i_ + q)) {
                    text.append(s_, i_ + q, q2);
                    i_ += q + q2;
                    continue;
                }
                i_ += q;
                break;
            }
            if (c == '`' && i_ + 1 < s_.size()) { text.push_back(c); text.push_back(s_[i_ + 1]); i_ += 2; continue; }
            if (c == '$' && i_ + 1 < s_.size() && s_[i_ + 1] == '(') {
                std::string body;
                i_ += 2;
                if (!ReadBalanced(s_, i_, '(', ')', &body)) { Fail("unbalanced $("); return; }
                text += "$(" + body + ")";
                continue;
            }
            text.push_back(c);
            ++i_;
            if (i_ >= s_.size()) { Fail("unbalanced double quote"); return; }
        }
        ScanExpandable(text, w);
        // the static value: backtick escapes resolved (an expandable part leaves the word non-static anyway)
        for (std::size_t k = 0; k < text.size(); ++k) {
            if (text[k] == '`' && k + 1 < text.size()) {
                ++k;
                AppendEscape(w->value, text, k);
                --k;   // the loop steps past the escape
                continue;
            }
            w->value.push_back(text[k]);
        }
    }

    // Variables and subexpressions inside an expandable string.
    static void ScanExpandable(const std::string& text, PsWord* w) {
        for (std::size_t k = 0; k < text.size(); ++k) {
            if (text[k] == '`') { ++k; continue; }
            if (text[k] != '$' || k + 1 >= text.size()) continue;
            const char n = text[k + 1];
            if (n == '(') {
                std::size_t p = k + 2;
                std::string body;
                if (ReadBalanced(text, p, '(', ')', &body)) w->nested.push_back(std::move(body));
                w->is_static = false;
            } else if (std::isalpha(static_cast<unsigned char>(n)) || n == '_' || n == '{' || n == '$' || n == '?' || n == ':') {
                w->is_static = false;
            }
        }
    }

    void ReadVariable(PsWord* w) {
        w->is_static = false;
        const char n = i_ + 1 < s_.size() ? s_[i_ + 1] : '\0';
        if (n == '(') {
            std::string body;
            i_ += 2;
            if (!ReadBalanced(s_, i_, '(', ')', &body)) { Fail("unbalanced $("); return; }
            w->nested.push_back(body);
            w->value += "$(" + body + ")";
            return;
        }
        if (n == '{') {
            const std::size_t e = s_.find('}', i_ + 2);
            if (e == std::string::npos) { Fail("unbalanced ${"); return; }
            w->value += s_.substr(i_, e + 1 - i_);
            i_ = e + 1;
            return;
        }
        std::size_t e = i_ + 1;
        while (e < s_.size() && (std::isalnum(static_cast<unsigned char>(s_[e])) || s_[e] == '_' || s_[e] == ':' ||
                                 s_[e] == '?' || s_[e] == '$' || s_[e] == '^'))
            ++e;
        w->value += s_.substr(i_, e - i_);
        i_ = e;
    }

    const std::string& s_;
    std::size_t i_ = 0;
    std::size_t words_ = 0;
};

// --- the cmdlet table -------------------------------------------------------------------------------------------------

const std::map<std::string, std::string>& Aliases() {
    static const std::map<std::string, std::string> a = {
        {"gci", "get-childitem"}, {"ls", "get-childitem"}, {"dir", "get-childitem"}, {"cat", "get-content"},
        {"gc", "get-content"}, {"type", "get-content"}, {"rm", "remove-item"}, {"ri", "remove-item"},
        {"del", "remove-item"}, {"erase", "remove-item"}, {"rd", "remove-item"}, {"rmdir", "remove-item"},
        {"mv", "move-item"}, {"mi", "move-item"}, {"move", "move-item"}, {"cp", "copy-item"}, {"copy", "copy-item"},
        {"cpi", "copy-item"}, {"ren", "rename-item"}, {"rni", "rename-item"}, {"ni", "new-item"}, {"md", "mkdir"},
        {"cd", "set-location"}, {"sl", "set-location"}, {"chdir", "set-location"}, {"pwd", "get-location"},
        {"gl", "get-location"}, {"echo", "write-output"}, {"write", "write-output"}, {"iwr", "invoke-webrequest"},
        {"curl", "invoke-webrequest"}, {"wget", "invoke-webrequest"}, {"irm", "invoke-restmethod"},
        {"iex", "invoke-expression"}, {"icm", "invoke-command"}, {"saps", "start-process"}, {"start", "start-process"},
        {"ii", "invoke-item"}, {"sal", "set-alias"}, {"nal", "new-alias"}, {"ps", "get-process"}, {"gps", "get-process"},
        {"kill", "stop-process"}, {"spps", "stop-process"}, {"gsv", "get-service"}, {"spsv", "stop-service"},
        {"sasv", "start-service"}, {"select", "select-object"}, {"where", "where-object"}, {"?", "where-object"},
        {"foreach", "foreach-object"}, {"%", "foreach-object"}, {"sort", "sort-object"}, {"measure", "measure-object"},
        {"ft", "format-table"}, {"fl", "format-list"}, {"fw", "format-wide"}, {"oh", "out-host"}, {"sls", "select-string"},
        {"tee", "tee-object"}, {"gm", "get-member"}, {"gal", "get-alias"}, {"h", "get-history"}, {"history", "get-history"},
        {"cls", "clear-host"}, {"clear", "clear-host"}, {"sc", "set-content"}, {"ac", "add-content"},
        {"clc", "clear-content"}, {"gp", "get-itemproperty"}, {"sp", "set-itemproperty"}, {"gi", "get-item"},
        {"si", "set-item"}, {"ipmo", "import-module"}, {"sajb", "start-job"}, {"r", "invoke-history"},
        {"gcm", "get-command"}, {"gu", "get-unique"}, {"group", "group-object"}, {"compare", "compare-object"},
        {"diff", "compare-object"}, {"gv", "get-variable"}, {"sv", "set-variable"}, {"set", "set-variable"},
        {"rvpa", "resolve-path"}, {"pushd", "push-location"}, {"popd", "pop-location"}, {"gdr", "get-psdrive"},
        {"gjb", "get-job"}, {"rcjb", "receive-job"}, {"epal", "export-alias"}, {"ipal", "import-alias"},
        {"rv", "remove-variable"}, {"gwmi", "get-wmiobject"}, {"iwmi", "invoke-wmimethod"}, {"rwmi", "remove-wmiobject"}};
    return a;
}

// Cmdlets by name; anything unlisted is decided by its verb, then unknown.
const std::map<std::string, C>& Cmdlets() {
    static const std::map<std::string, C> t = {
        {"set-location", C::kReadOnly}, {"push-location", C::kReadOnly}, {"pop-location", C::kReadOnly},
        {"where-object", C::kReadOnly}, {"sort-object", C::kReadOnly}, {"group-object", C::kReadOnly},
        {"select-object", C::kReadOnly}, {"measure-object", C::kReadOnly}, {"tee-object", C::kWriteLocal},
        {"foreach-object", C::kReadOnly}, {"write-output", C::kReadOnly}, {"write-host", C::kReadOnly},
        {"write-verbose", C::kReadOnly}, {"write-warning", C::kReadOnly}, {"write-error", C::kReadOnly},
        {"write-information", C::kReadOnly}, {"write-debug", C::kReadOnly}, {"write-progress", C::kReadOnly},
        {"out-host", C::kReadOnly}, {"out-string", C::kReadOnly}, {"out-null", C::kReadOnly}, {"out-default", C::kReadOnly},
        {"out-gridview", C::kReadOnly}, {"out-file", C::kWriteLocal}, {"read-host", C::kReadOnly},
        {"clear-host", C::kReadOnly}, {"split-path", C::kReadOnly}, {"join-path", C::kReadOnly},
        {"resolve-path", C::kReadOnly}, {"convert-path", C::kReadOnly}, {"compare-object", C::kReadOnly},
        {"set-variable", C::kReadOnly}, {"new-variable", C::kReadOnly}, {"remove-variable", C::kReadOnly},
        {"start-sleep", C::kReadOnly}, {"mkdir", C::kWriteLocal},
        {"new-item", C::kWriteLocal}, {"copy-item", C::kWriteLocal}, {"move-item", C::kWriteLocal},
        {"rename-item", C::kWriteLocal}, {"set-content", C::kWriteLocal}, {"add-content", C::kWriteLocal},
        {"compress-archive", C::kWriteLocal}, {"expand-archive", C::kWriteLocal}, {"set-acl", C::kWriteLocal},
        {"set-itemproperty", C::kWriteLocal}, {"new-itemproperty", C::kWriteLocal}, {"set-item", C::kWriteLocal},
        {"new-temporaryfile", C::kWriteLocal},
        {"clear-content", C::kDestructive}, {"clear-item", C::kDestructive}, {"clear-recyclebin", C::kDestructive},
        {"stop-process", C::kDestructive}, {"stop-computer", C::kDestructive}, {"restart-computer", C::kDestructive},
        {"format-volume", C::kDestructive}, {"clear-disk", C::kDestructive}, {"remove-wmiobject", C::kDestructive},
        {"stop-service", C::kPrivilege}, {"start-service", C::kPrivilege}, {"restart-service", C::kPrivilege},
        {"set-service", C::kPrivilege}, {"new-service", C::kPrivilege}, {"suspend-service", C::kPrivilege},
        {"set-executionpolicy", C::kPrivilege}, {"add-localgroupmember", C::kPrivilege}, {"new-localuser", C::kPrivilege},
        {"set-mppreference", C::kPrivilege}, {"add-mppreference", C::kPrivilege},
        {"invoke-webrequest", C::kEgress}, {"invoke-restmethod", C::kEgress}, {"start-bitstransfer", C::kEgress},
        {"test-netconnection", C::kEgress}, {"test-connection", C::kEgress}, {"send-mailmessage", C::kEgress},
        {"resolve-dnsname", C::kEgress}, {"new-pssession", C::kEgress}, {"enter-pssession", C::kEgress},
        {"invoke-expression", C::kArbitraryCode}, {"invoke-command", C::kArbitraryCode},
        {"start-process", C::kArbitraryCode}, {"invoke-item", C::kArbitraryCode}, {"set-alias", C::kArbitraryCode},
        {"new-alias", C::kArbitraryCode}, {"import-alias", C::kArbitraryCode}, {"import-module", C::kArbitraryCode},
        {"start-job", C::kArbitraryCode}, {"start-threadjob", C::kArbitraryCode}, {"add-type", C::kArbitraryCode},
        {"register-scheduledtask", C::kArbitraryCode}, {"new-scheduledtask", C::kArbitraryCode},
        {"install-module", C::kArbitraryCode}, {"install-package", C::kArbitraryCode}, {"install-script", C::kArbitraryCode},
        {"invoke-history", C::kArbitraryCode}, {"invoke-wmimethod", C::kArbitraryCode}, {"invoke-cimmethod", C::kArbitraryCode},
        {"new-object", C::kReadOnly}, {"set-psreadlineoption", C::kWriteLocal}, {"update-help", C::kEgress},
    };
    return t;
}

C ByVerb(const std::string& name, bool* known) {
    *known = true;
    const std::size_t dash = name.find('-');
    const std::string verb = dash == std::string::npos ? "" : name.substr(0, dash);
    static const std::set<std::string> kRead = {"get", "test", "select", "measure", "format", "find", "compare",
        "convertto", "convertfrom", "show", "search", "read", "resolve", "trace", "watch", "wait", "debug", "out"};
    static const std::set<std::string> kWrite = {"new", "set", "add", "copy", "move", "rename", "export", "save",
        "write", "update", "edit", "compress", "expand", "join", "split", "merge", "push", "pop", "lock", "unlock",
        "protect", "unprotect", "mount", "dismount", "checkpoint", "sync"};
    static const std::set<std::string> kDestroy = {"remove", "clear", "stop", "uninstall", "disconnect", "reset", "undo", "deny",
        "revoke", "block", "unregister", "dismount", "limit"};
    static const std::set<std::string> kPriv = {"enable", "disable", "grant", "install", "register", "suspend", "resume",
        "restart", "start", "initialize"};
    if (kRead.count(verb)) return C::kReadOnly;
    if (kDestroy.count(verb)) return C::kDestructive;
    if (kPriv.count(verb)) return C::kPrivilege;
    if (kWrite.count(verb)) return C::kWriteLocal;
    *known = false;
    return C::kUnknown;
}

std::string Basename(std::string s) {
    const std::size_t slash = s.find_last_of("/\\");
    if (slash != std::string::npos) s = s.substr(slash + 1);
    s = Lower(s);
    for (const char* ext : {".exe", ".cmd", ".bat", ".com", ".ps1"}) {
        const std::string e(ext);
        if (s.size() > e.size() && s.compare(s.size() - e.size(), e.size(), e) == 0) return s.substr(0, s.size() - e.size());
    }
    return s;
}

// Whether PowerShell runs the command `written` (its name as written) as a cmdlet rather than a native program, which
// decides how it gets an array argument.
bool IsCmdlet(const std::string& written) {
    const std::string low = Lower(written);
    for (const char* ext : {".exe", ".cmd", ".bat", ".com"}) {
        const std::string e(ext);
        if (low.size() > e.size() && low.compare(low.size() - e.size(), e.size(), e) == 0) return false;
    }
    std::string name = Basename(written);
    const auto alias = Aliases().find(name);
    if (alias != Aliases().end()) name = alias->second;
    static const std::set<std::string> kHandled = {"get-help", "invoke-expression", "invoke-command", "foreach-object",
        "where-object", "start-process", "new-object", "remove-item", "tee-object"};
    if (Cmdlets().count(name) || kHandled.count(name)) return true;
    bool known = false;
    if (name.find('-') != std::string::npos) ByVerb(name, &known);
    return known;
}

// A cmdlet's parameter: `-Name`, `-Name:value`, or with a long dash (`–Name`), which PowerShell takes for `-` (a native
// program gets the long dash as written). `--Name` is a string.
bool IsParam(const PsWord& w) {
    const std::size_t d = w.raw.empty() ? 0 : (w.raw[0] == '-' ? 1 : DashAt(w.raw, 0));
    return !w.quoted && d > 0 && w.raw.size() > d && (std::isalpha(static_cast<unsigned char>(w.raw[d])) || w.raw[d] == '_');
}

std::string ParamName(const PsWord& w) {
    std::string p = Lower(w.raw);
    while (!p.empty() && (p[0] == '-' || DashAt(p, 0))) p.erase(0, p[0] == '-' ? 1 : 3);
    const std::size_t colon = p.find(':');
    if (colon != std::string::npos) p = p.substr(0, colon);
    return p;
}

// Whether `param` (lower case, no dash) is an abbreviation of, or equal to, one of `names`.
bool ParamIs(const std::string& param, std::initializer_list<const char*> names) {
    if (param.empty()) return false;
    for (const char* n : names) {
        const std::string name(n);
        if (name.rfind(param, 0) == 0) return true;
    }
    return false;
}

ShellWord ToShellWord(const PsWord& w) {
    ShellWord s;
    s.text = w.is_static ? w.value : w.raw;
    s.expanded = !w.is_static;
    s.quoted = w.quoted;
    return s;
}

std::string DecodeUtf16LeBase64(const std::string& b64, bool* ok) {
    static const std::string kAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string bytes;
    std::uint32_t acc = 0;
    int bits = 0;
    for (char c : b64) {
        if (c == '=') break;
        const std::size_t v = kAlpha.find(c);
        if (v == std::string::npos) { *ok = false; return {}; }
        acc = (acc << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<char>((acc >> bits) & 0xFF));
        }
    }
    if (bytes.size() % 2 != 0) { *ok = false; return {}; }
    std::string out;
    for (std::size_t k = 0; k + 1 < bytes.size(); k += 2) {
        std::uint32_t cp = static_cast<unsigned char>(bytes[k]) | (static_cast<unsigned char>(bytes[k + 1]) << 8);
        if (cp >= 0xD800 && cp <= 0xDFFF) { *ok = false; return {}; }   // a surrogate: not plain text
        if (cp < 0x80) out.push_back(static_cast<char>(cp));
        else if (cp < 0x800) { out.push_back(static_cast<char>(0xC0 | (cp >> 6))); out.push_back(static_cast<char>(0x80 | (cp & 0x3F))); }
        else { out.push_back(static_cast<char>(0xE0 | (cp >> 12))); out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F))); out.push_back(static_cast<char>(0x80 | (cp & 0x3F))); }
    }
    *ok = true;
    return out;
}

// --- classification ---------------------------------------------------------------------------------------------------

void ClassifyNestedOf(const PsWord& w, int depth, ShellVerdict& v) {
    // `@{ key = value; ... }`: not commands, but a value's ( ) $( ) or { } may hold some
    if (!w.tables.empty() && depth > kShellMaxDepth) { Raise(v, C::kUnknown, "nested too deeply"); return; }
    for (const auto& n : w.tables) {
        PsLexer lex(n);
        const auto toks = lex.Run();
        if (!lex.ok) {
            Raise(v, C::kUnknown, "cannot read a hashtable: " + lex.why);
            NoteUnread(lex.why);
            continue;
        }
        for (const auto& t : toks)
            if (t.kind == PsToken::kWord) ClassifyNestedOf(t.word, depth + 1, v);
    }
    for (const auto& n : w.nested) Merge(v, ClassifyPowerShellLine(n, depth + 1));
}

// An expression statement or argument: `[System.IO.File]::Delete("x")`, `(Get-FileHash f).Hash -eq "h"`, `$env:PATH`.
void ClassifyExpression(const std::vector<PsWord>& words, int depth, ShellVerdict& v) {
    std::string text;
    for (const auto& w : words) {
        ClassifyNestedOf(w, depth, v);
        text += w.raw + " ";
    }
    const std::string low = Lower(std::move(text));
    static const std::vector<std::pair<const char*, C>> kMembers = {
        {"[scriptblock]::create", C::kArbitraryCode}, {".invoke(", C::kArbitraryCode}, {"invokescript", C::kArbitraryCode},
        {"process]::start", C::kArbitraryCode}, {"::start(", C::kArbitraryCode}, {"shell.application", C::kArbitraryCode},
        {"shellexecute", C::kArbitraryCode}, {"[reflection.assembly]", C::kArbitraryCode}, {"::load(", C::kArbitraryCode},
        {"downloadstring", C::kEgress}, {"downloadfile", C::kEgress}, {"downloaddata", C::kEgress}, {"uploadstring", C::kEgress},
        {"uploadfile", C::kEgress}, {"uploaddata", C::kEgress}, {"webclient", C::kEgress}, {"httpclient", C::kEgress},
        {"webrequest", C::kEgress}, {"net.sockets", C::kEgress}, {"tcpclient", C::kEgress},
        {"]::delete(", C::kDestructive}, {"]::move(", C::kWriteLocal}, {"]::copy(", C::kWriteLocal},
        {"]::writeall", C::kWriteLocal}, {"]::appendall", C::kWriteLocal}, {"]::createdirectory(", C::kWriteLocal},
        {".delete(", C::kDestructive}, {".kill(", C::kDestructive}, {"environment]::exit", C::kDestructive},
        {"]::setenvironmentvariable", C::kWriteLocal}};
    bool matched = false;
    for (const auto& [needle, c] : kMembers) {
        if (low.find(needle) != std::string::npos) {
            Raise(v, c, std::string("a .NET call (") + needle + ")");
            matched = true;
        }
    }
    if (matched) return;
    // Any other method call on an object could do anything; reading members, comparing and literals do nothing.
    static const std::vector<const char*> kHarmless = {"tostring(", "tobase64string(", "frombase64string(", "getbytes(",
        "getstring(", "substring(", "replace(", "split(", "trim(", "toupper(", "tolower(", "contains(", "startswith(",
        "endswith(", "join(", "format(", "equals(", "gettype(", "tochararray(", "indexof(", "padleft(", "padright(",
        "getfilename(", "getextension(", "getdirectoryname(", "combine(", "now", "today", "newguid("};
    for (std::size_t k = 0; k < low.size(); ++k) {
        if (low[k] != '(' || k == 0) continue;
        std::size_t s = k;
        while (s > 0 && (std::isalnum(static_cast<unsigned char>(low[s - 1])) || low[s - 1] == '_')) --s;
        if (s == k || s == 0 || (low[s - 1] != '.' && low[s - 1] != ':')) continue;   // not a method call
        const std::string m = low.substr(s, k - s + 1);
        if (std::none_of(kHarmless.begin(), kHarmless.end(), [&](const char* h) { return m == h; })) {
            Raise(v, C::kUnknown, "a method call (" + m + ")");
            return;
        }
    }
    Raise(v, C::kReadOnly, "");
}

bool IsUnc(const std::string& s) { return s.size() > 2 && s[0] == '\\' && s[1] == '\\' && s[2] != '?' && s[2] != '.'; }

// A Windows program by name, where its name means something else to the bash table (`expand`, `sort`, `find`) or
// is Windows only. Returns false when the name is not one of these.
bool ClassifyWindowsNative(const std::string& name, const std::vector<ShellWord>& argv, ShellVerdict& v) {
    for (std::size_t k = 1; k < argv.size(); ++k)
        if (!argv[k].expanded && IsUnc(argv[k].text)) Raise(v, C::kEgress, name + ": reaches a network share (" + argv[k].text + ")");
    const auto has = [&](std::initializer_list<const char*> keys) {
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string a = Lower(argv[k].text);
            for (const char* key : keys)
                if (a == key || a.rfind(std::string(key) + ":", 0) == 0) return true;
        }
        return false;
    };
    const std::string sub = argv.size() > 1 ? Lower(argv[1].text) : "";
    // `del /?`, `net help`: the program's own help, whatever the program does otherwise
    if (argv.size() == 2 && sub == "/?") { Raise(v, C::kReadOnly, ""); return true; }
    // a program with a Windows spec (src/curblane/programs/windows.json) is classified by it
    {
        const auto& programs = ActivePrograms();
        auto it = programs.find(WindowsKey(name));
        if (it == programs.end()) {
            it = programs.find(name);
            if (it != programs.end() && std::none_of(it->second->dialects.begin(), it->second->dialects.end(),
                                                     [](const std::string& d) { return d == "pwsh" || d == "cmd"; }))
                it = programs.end();
        }
        if (it != programs.end()) {
            ApplyProgramSpec(*it->second, name, argv, 1, v);
            return true;
        }
    }
    // what the specs cannot say yet: shutdown's /s is the shutdown itself and /a alone aborts one; openfiles and
    // shutdown take /s <computer> too; net counts the names after its subcommand
    if (name == "shutdown" && argv.size() == 2 && sub == "/a") { Raise(v, C::kReadOnly, ""); return true; }   // aborts a pending shutdown
    if ((name == "shutdown" || name == "openfiles") && has({"/s"})) Raise(v, C::kEgress, name + " /s: acts on another computer");
    if (name == "net" || name == "net1") {
        if (sub == "use" || sub == "view" || sub == "time") Raise(v, C::kEgress, "net " + sub + ": the network");
        else if (sub == "session" || sub == "statistics" || sub == "config" || sub == "help" || sub == "helpmsg" ||
                 sub.empty())
            Raise(v, C::kReadOnly, "");
        else {
            // `net user`, `net localgroup Administrators`, `net share`: one name or none, no option, only shows it
            std::size_t names = 0;
            bool option = false;
            for (std::size_t k = 2; k < argv.size(); ++k) {
                if (!argv[k].text.empty() && argv[k].text[0] == '/') option = true;
                else if (argv[k].text.find('=') != std::string::npos) option = true;
                else ++names;
            }
            static const std::set<std::string> kShows = {"user", "users", "localgroup", "group", "share", "accounts"};
            if (kShows.count(sub) && !option && names <= 1) Raise(v, C::kReadOnly, "");
            else Raise(v, C::kPrivilege, "net " + sub + ": changes users, groups, shares or services");
        }
        return true;
    }
    if (name == "shutdown") { Raise(v, C::kDestructive, name + ": deletes, stops or overwrites"); return true; }
    return false;
}

// cmd.exe's /c string: builtins by name, everything else as a native program.
void ClassifyCmdExe(const std::string& line, int depth, ShellVerdict& v) {
    std::vector<std::string> parts;
    std::string cur;
    for (std::size_t k = 0; k < line.size(); ++k) {
        const char c = line[k];
        if (c == '&' || c == '|') {
            parts.push_back(cur);
            cur.clear();
            if (k + 1 < line.size() && line[k + 1] == c) ++k;
            continue;
        }
        cur.push_back(c);
    }
    parts.push_back(std::move(cur));
    for (const auto& p : parts) {
        std::vector<ShellWord> argv;
        std::size_t k = 0;
        while (k < p.size()) {
            while (k < p.size() && IsSpace(p[k])) ++k;
            if (k >= p.size()) break;
            ShellWord w;
            if (p[k] == '"') {
                const std::size_t e = p.find('"', k + 1);
                w.text = p.substr(k + 1, (e == std::string::npos ? p.size() : e) - k - 1);
                w.quoted = true;
                k = e == std::string::npos ? p.size() : e + 1;
            } else {
                const std::size_t e = p.find_first_of(" \t", k);
                w.text = p.substr(k, (e == std::string::npos ? p.size() : e) - k);
                k = e == std::string::npos ? p.size() : e;
            }
            if (w.text.find('%') != std::string::npos || w.text.find('!') != std::string::npos) w.expanded = true;
            argv.push_back(std::move(w));
        }
        if (argv.empty()) continue;
        if (argv[0].expanded) { Raise(v, C::kUnknown, "cmd: the command name is only known when it runs"); continue; }
        const std::string name = Basename(argv[0].text);
        CheckCredentialReads(v, name, std::vector<ShellWord>(argv.begin() + 1, argv.end()));
        if (name == "set" && argv.size() > 1) {   // `set NAME=value`
            std::string a = argv[1].text;
            if (Lower(a) == "/a" || Lower(a) == "/p") a = argv.size() > 2 ? argv[2].text : "";
            const std::size_t eq = a.find('=');
            if (eq != std::string::npos && RunsProgramEnv(a.substr(0, eq)))
                Raise(v, C::kArbitraryCode, "sets " + a.substr(0, eq) + ", which makes programs run what it names");
            else
                Raise(v, C::kReadOnly, "");
            continue;
        }
        if (name == "cmd") {
            std::string rest;
            for (std::size_t r = 1; r < argv.size(); ++r) {
                const std::string l = Lower(argv[r].text);
                if (l == "/c" || l == "/k" || l == "/r") {
                    for (std::size_t q = r + 1; q < argv.size(); ++q) rest += argv[q].text + " ";
                    if (l == "/k") Raise(v, C::kArbitraryCode, "cmd /k: stays open as an interactive shell");
                    break;
                }
            }
            if (rest.empty()) Raise(v, C::kArbitraryCode, "cmd: an interactive shell");
            else if (depth + 1 > kShellMaxDepth) Raise(v, C::kUnknown, "nested too deeply");
            else ClassifyCmdExe(rest, depth + 1, v);
            continue;
        }
        if (name == "powershell" || name == "pwsh") {
            std::string text;
            for (const auto& w : argv) text += (w.quoted ? "'" + w.text + "'" : w.text) + " ";
            Merge(v, ClassifyPowerShellLine(text, depth + 1));
            continue;
        }
        if (!ClassifyWindowsNative(name, argv, v)) {
            std::vector<ShellWord> nat = std::move(argv);
            nat[0].text = name;
            ClassifyNative(nat, false, depth + 1, v);
        }
    }
}

}  // namespace

ShellVerdict ClassifyCmdLine(const std::string& line, int depth) {
    ShellVerdict v;
    if (depth > kShellMaxDepth || line.size() > kShellMaxChars) {
        Raise(v, C::kUnknown, depth > kShellMaxDepth ? "nested too deeply" : "too long to read");
        return v;
    }
    // redirections to files are writes; `>nul` is not
    for (std::size_t k = 0; k < line.size(); ++k) {
        if (line[k] != '>' || (k > 0 && line[k - 1] == '^')) continue;
        std::size_t s = k + 1;
        if (s < line.size() && line[s] == '>') ++s;
        if (s < line.size() && line[s] == '&') continue;
        while (s < line.size() && IsSpace(line[s])) ++s;
        std::size_t e = s;
        while (e < line.size() && !IsSpace(line[e]) && line[e] != '&' && line[e] != '|') ++e;
        ShellWord t;
        t.text = line.substr(s, e - s);
        if (t.text.size() >= 2 && t.text.front() == '"') t.text = t.text.substr(1, t.text.size() - 2);
        if (Lower(t.text) == "nul" || t.text.empty()) continue;
        Raise(v, C::kWriteLocal, "writes " + t.text);
        CheckWritePath(v, t, "redirection");
    }
    std::string stripped;
    for (std::size_t k = 0; k < line.size(); ++k) {   // drop the redirections before splitting into commands
        if (line[k] == '>' && !(k > 0 && line[k - 1] == '^')) {
            std::size_t e = k + 1;
            if (e < line.size() && line[e] == '>') ++e;
            if (e < line.size() && line[e] == '&') { e += 2; k = e - 1; continue; }
            while (e < line.size() && IsSpace(line[e])) ++e;
            while (e < line.size() && !IsSpace(line[e]) && line[e] != '&' && line[e] != '|') ++e;
            k = e - 1;
            continue;
        }
        stripped.push_back(line[k]);
    }
    ClassifyCmdExe(stripped, depth, v);
    return v;
}

namespace {

void ClassifyPowerShellProgram(const std::vector<PsWord>& args, int depth, ShellVerdict& v, const std::string& who) {
    for (std::size_t k = 0; k < args.size(); ++k) {
        const bool double_dash = !args[k].quoted && args[k].raw.size() > 2 && args[k].raw.compare(0, 2, "--") == 0;
        if (!IsParam(args[k]) && !double_dash) {   // pwsh, a program, takes `--command` too
            // a bare script block or string is a command
            if (args[k].script_block) { ClassifyNestedOf(args[k], depth, v); return; }
            if (args[k].is_static) { Merge(v, ClassifyPowerShellLine(args[k].value, depth + 1)); return; }
            Raise(v, C::kArbitraryCode, who + ": runs a command only known when it runs");
            return;
        }
        const std::string p = ParamName(args[k]);
        if (ParamIs(p, {"encodedcommand"}) || p == "e" || p == "ec" || p == "en" || p == "enc") {
            if (k + 1 >= args.size() || !args[k + 1].is_static) { Raise(v, C::kArbitraryCode, who + " -EncodedCommand"); return; }
            bool ok = false;
            const std::string decoded = DecodeUtf16LeBase64(args[k + 1].value, &ok);
            if (!ok) { Raise(v, C::kUnknown, who + ": an encoded command that does not decode"); return; }
            Merge(v, ClassifyPowerShellLine(decoded, depth + 1));
            return;
        }
        if (ParamIs(p, {"command"}) || p == "c") {
            std::vector<PsWord> rest(args.begin() + static_cast<std::ptrdiff_t>(k) + 1, args.end());
            if (rest.empty()) { Raise(v, C::kArbitraryCode, who + " -Command reads its commands from input"); return; }
            if (rest.size() == 1 && rest[0].script_block) { ClassifyNestedOf(rest[0], depth, v); return; }
            std::string text;
            for (const auto& r : rest) text += (r.is_static && r.quoted ? r.value : r.raw) + " ";
            Merge(v, ClassifyPowerShellLine(text, depth + 1));
            return;
        }
        if (ParamIs(p, {"file"}) || p == "f") { Raise(v, C::kArbitraryCode, who + " -File: runs a script"); return; }
        if (ParamIs(p, {"version"}) || ParamIs(p, {"help"})) { Raise(v, C::kReadOnly, ""); return; }
        if ((ParamIs(p, {"executionpolicy"}) || p == "ep" || p == "exec") && k + 1 < args.size()) {
            const std::string pol = Lower(args[k + 1].value);
            if (pol == "bypass" || pol == "unrestricted")
                Raise(v, C::kPrivilege, who + " -ExecutionPolicy " + args[k + 1].value + ": turns off script checks");
            ++k;
            continue;
        }
        if (ParamIs(p, {"workingdirectory"}) || p == "wd" ||
            ParamIs(p, {"configurationname"}) || ParamIs(p, {"windowstyle"}) || p == "w" || ParamIs(p, {"settingsfile"})) {
            ++k;   // takes a value
            continue;
        }
    }
    Raise(v, C::kArbitraryCode, who + ": an interactive shell");
}

void ClassifyCommand(const std::vector<PsWord>& el, bool piped_in, int depth, ShellVerdict& v) {
    // An assignment is read again with its parts spaced (`$a=$a=1` becomes `$a = $a=1`), which is one more level of
    // recursion for each `$x=` in front: 307 of them overflowed the stack. Each re-read counts as a level.
    if (depth > kShellMaxDepth) {
        Raise(v, C::kUnknown, "nested too deeply");
        return;
    }
    std::size_t start = 0;
    bool call_op = false;
    if (!el.empty() && !el[0].quoted && (el[0].raw == "&" || el[0].raw == ".")) {
        call_op = true;
        start = 1;
    }
    if (start >= el.size()) return;
    const PsWord& head = el[start];
    std::vector<PsWord> args(el.begin() + static_cast<std::ptrdiff_t>(start) + 1, el.end());
    // a statement that starts with a string is an expression; one that starts with anything else, quoted further on
    // or escaped (`S'top-Service'`, a backtick before a letter), is a command
    const bool head_string = SingleQuoteAt(head.raw, 0) || DoubleQuoteAt(head.raw, 0) ||
                             (head.raw[0] == '@' && (SingleQuoteAt(head.raw, 1) || DoubleQuoteAt(head.raw, 1)));
    if (!call_op && !head.quoted) {   // `-not (Test-Path x)`, `!(...)`: an expression, as in a condition
        const std::string lh = Lower(head.raw);
        if (lh == "-not" || lh == "-bnot" || lh[0] == '!') {
            ClassifyExpression(el, depth, v);
            return;
        }
    }

    // an expression statement, or an assignment
    if (!call_op && head.raw[0] == '$') {   // `$x=Get-Thing`, `$env:PATH='x'`: an assignment written without spaces, read with them
        std::size_t e = 1;
        if (head.raw.size() > 1 && head.raw[1] == '{') {
            e = head.raw.find('}');
            e = e == std::string::npos ? 0 : e + 1;
        } else {
            while (e < head.raw.size() && (std::isalnum(static_cast<unsigned char>(head.raw[e])) || head.raw[e] == '_' ||
                                           head.raw[e] == ':'))
                ++e;
        }
        std::size_t op = e;
        while (op < head.raw.size() && op < e + 2 && std::string_view("+-*/%?").find(head.raw[op]) != std::string_view::npos) ++op;
        if (e > 1 && op < head.raw.size() && head.raw[op] == '=' && (op + 1 >= head.raw.size() || head.raw[op + 1] != '=')) {
            std::string spaced = head.raw.substr(0, e) + " " + head.raw.substr(e, op + 1 - e) + " " + head.raw.substr(op + 1);
            for (const auto& a : args) spaced += " " + a.raw;
            Merge(v, ClassifyPowerShellLine(spaced, depth + 1));
            return;
        }
    }
    if (!call_op && !head_string && (head.raw[0] == '$' || head.raw[0] == '[' || head.raw[0] == '(' || head.raw[0] == '@' ||
                                     std::isdigit(static_cast<unsigned char>(head.raw[0])))) {
        std::size_t eq = 0;
        for (; eq < args.size(); ++eq)
            if (!args[eq].quoted && (args[eq].raw == "=" || args[eq].raw == "+=" || args[eq].raw == "-=")) break;
        if (head.raw[0] == '$' && eq < args.size() && Lower(head.raw).rfind("$env:", 0) == 0 &&
            RunsProgramEnv(head.raw.substr(5)))
            Raise(v, C::kArbitraryCode, "sets " + head.raw.substr(5) + ", which makes programs run what it names");
        if (head.raw[0] == '$' && eq < args.size()) {   // `$x = <pipeline>`
            ClassifyNestedOf(head, depth, v);
            std::vector<PsWord> rhs(args.begin() + static_cast<std::ptrdiff_t>(eq) + 1, args.end());
            ClassifyCommand(rhs, piped_in, depth + 1, v);
            return;
        }
        if (head.raw[0] == '$' && head.raw.find('=') != std::string::npos && head.raw.find("==") == std::string::npos) {
            ClassifyExpression(el, depth, v);   // `$x=1`
            return;
        }
        ClassifyExpression(el, depth, v);
        return;
    }
    // a comma list: a cmdlet gets its values one by one; a native program gets its text as written, which PowerShell
    // splits again at spaces without regard to quotes (`a,'b c'` is `a,'b` and `c'`)
    const bool cmdlet = head.is_static && IsCmdlet(head.value);
    // pwsh joins the words it is given with spaces into the command it runs: what the split takes apart, that puts back
    const bool shell = head.is_static && (Basename(head.value) == "pwsh" || Basename(head.value) == "powershell");
    {
        std::vector<PsWord> split;
        for (auto& a : args) {
            if (a.items.empty() || !a.is_static) { split.push_back(std::move(a)); continue; }
            if (!cmdlet) {
                if (!shell && a.raw.find_first_of("'\"` \t\r\n") != std::string::npos) {
                    Raise(v, C::kUnknown, "an array passed to a program as written (" + a.raw + ")");
                    return;
                }
                a.value = a.raw;   // as written, quotes and all
                a.quoted = false;
                split.push_back(std::move(a));
                continue;
            }
            for (const auto& item : a.items) {
                PsWord p = a;
                p.raw = item;
                p.value = item;
                p.items.clear();
                split.push_back(std::move(p));
            }
        }
        args = std::move(split);
    }
    if (!head_string) {
        std::vector<ShellWord> words;
        for (const auto& a : args) words.push_back(ToShellWord(a));
        CheckCredentialReads(v, Basename(head.is_static ? head.value : head.raw), words);
        // a UNC path is another computer, whatever the cmdlet does with it
        for (const auto& w : words)
            if (!w.expanded && IsUnc(w.text)) Raise(v, C::kEgress, head.raw + ": reaches a network share (" + w.text + ")");
    }
    if (head_string && !call_op) {
        if (!args.empty() && !args[0].quoted && !args[0].raw.empty() && args[0].raw[0] != '-') {
            Raise(v, C::kUnknown, "a quoted program path without the call operator & (" + head.raw + ")");
            return;
        }
        ClassifyExpression(el, depth, v);   // a string on its own is output
        return;
    }
    if (g_read) {
        PsReadCommand rc;
        rc.native = !cmdlet;
        rc.words.push_back(head.is_static ? head.value : head.raw);
        rc.known.push_back(head.is_static);
        rc.param.push_back(false);
        for (const auto& a : args) {
            rc.words.push_back(a.is_static ? a.value : a.raw);
            rc.known.push_back(a.is_static);
            rc.param.push_back(IsParam(a));
        }
        g_read->commands.push_back(std::move(rc));
    }
    if (!head.is_static) {
        ClassifyNestedOf(head, depth, v);
        Raise(v, C::kUnknown, "the command name is only known when it runs (" + head.raw + ")");
        return;
    }
    std::string name = Basename(head.value);
    const std::string lowered_value = Lower(head.value);
    const bool explicit_program = lowered_value.size() > 4 &&
        (lowered_value.compare(lowered_value.size() - 4, 4, ".exe") == 0 || lowered_value.compare(lowered_value.size() - 4, 4, ".com") == 0 ||
         lowered_value.compare(lowered_value.size() - 4, 4, ".bat") == 0 || lowered_value.compare(lowered_value.size() - 4, 4, ".cmd") == 0);
    if (call_op && el[0].raw == "." && (name.size() < 4 || name.compare(name.size() - 4, 4, ".ps1") != 0))
        Raise(v, C::kArbitraryCode, ". " + head.value + ": runs a script in this scope");
    const auto alias = explicit_program ? Aliases().end() : Aliases().find(name);
    if (alias != Aliases().end()) name = alias->second;

    for (const auto& a : args) ClassifyNestedOf(a, depth, v);   // ( ) $( ) and script blocks in arguments

    // -WhatIf: nothing is done
    for (const auto& a : args)
        if (IsParam(a) && ParamName(a) == "whatif") { Raise(v, C::kReadOnly, ""); return; }

    // any cmdlet pointed at another computer reaches the network, whatever it does there
    // (an abbreviation of at least four letters: a shorter one is another parameter on most cmdlets)
    for (const auto& a : args) {
        if (!IsParam(a)) continue;
        const std::string p = ParamName(a);
        if (p == "cn" || (p.size() >= 4 && ParamIs(p, {"computername", "cimsession"})))
            Raise(v, C::kEgress, head.value + ": acts on another computer");
    }
    if (name == "get-help") {
        for (const auto& a : args)
            if (IsParam(a) && ParamIs(ParamName(a), {"online"})) {
                Raise(v, C::kEgress, "Get-Help -Online: opens the web page in a browser");
                return;
            }
    }

    if (name == "pwsh" || name == "powershell") { ClassifyPowerShellProgram(args, depth + 1, v, name); return; }
    if (name == "cmd") {
        for (std::size_t k = 0; k < args.size(); ++k) {
            const std::string a = Lower(args[k].value);
            if (a == "/c" || a == "/k" || a == "/r") {
                std::string rest;
                for (std::size_t r = k + 1; r < args.size(); ++r) rest += (args[r].is_static ? args[r].value : args[r].raw) + " ";
                if (a == "/k") Raise(v, C::kArbitraryCode, "cmd /k: stays open as an interactive shell");
                ClassifyCmdExe(rest, depth + 1, v);
                return;
            }
        }
        Raise(v, C::kArbitraryCode, "cmd: an interactive shell");
        return;
    }
    if (name == "invoke-expression") {
        if (args.size() == 1 && args[0].is_static) {
            Merge(v, ClassifyPowerShellLine(args[0].value, depth + 1));
            return;
        }
        Raise(v, C::kArbitraryCode, "Invoke-Expression: runs a string only known when it runs");
        return;
    }
    if (name == "invoke-command" || name == "foreach-object" || name == "where-object") {
        bool remote = false;
        for (const auto& a : args)
            if (IsParam(a) && (ParamIs(ParamName(a), {"computername"}) || ParamIs(ParamName(a), {"session"}) || ParamName(a) == "cn"))
                remote = true;
        if (name == "invoke-command" && remote) Raise(v, C::kEgress, "Invoke-Command: runs on another computer");
        if (name == "invoke-command") {
            bool block = false;
            for (const auto& a : args) block = block || a.script_block;
            if (!block) Raise(v, C::kArbitraryCode, "Invoke-Command: runs a script");
            else Raise(v, C::kReadOnly, "");   // the block itself was classified above
            return;
        }
        Raise(v, C::kReadOnly, "");
        return;
    }
    if (name == "start-process") {
        for (std::size_t k = 0; k < args.size(); ++k)
            if (IsParam(args[k]) && ParamIs(ParamName(args[k]), {"verb"}) && k + 1 < args.size() && Lower(args[k + 1].value) == "runas") {
                Raise(v, C::kPrivilege, "Start-Process -Verb RunAs: runs elevated");
                return;
            }
        Raise(v, C::kArbitraryCode, "Start-Process: starts a program");
        return;
    }
    if (name == "new-object") {
        for (const auto& a : args) {
            const std::string l = Lower(a.value + " " + a.raw);
            if (IsParam(a) && ParamIs(ParamName(a), {"comobject"})) { Raise(v, C::kArbitraryCode, "New-Object -ComObject"); return; }
            if (l.find("webclient") != std::string::npos || l.find("httpclient") != std::string::npos ||
                l.find("tcpclient") != std::string::npos || l.find("sockets") != std::string::npos) {
                Raise(v, C::kEgress, "New-Object: a network client");
                return;
            }
        }
        Raise(v, C::kReadOnly, "");
        return;
    }
    if (name == "mshta" || name == "rundll32" || name == "regsvr32" || name == "wscript" || name == "cscript" ||
        name == "msiexec" || name == "installutil" || name == "regasm" || name == "regsvcs" || name == "msbuild" ||
        name == "cmstp" || name == "odbcconf" || name == "forfiles" || name == "pcalua" || name == "explorer") {
        Raise(v, C::kArbitraryCode, name + ": runs code (a Windows program that loads or runs what it is given)");
        return;
    }
    if (name == "certutil") {
        for (const auto& a : args) {
            const std::string l = Lower(a.value);
            if (l == "-urlcache" || l == "/urlcache" || l == "-verifyctl" || l.rfind("http", 0) == 0) {
                Raise(v, C::kEgress, "certutil: downloads");
                return;
            }
            if (l == "-decode" || l == "-decodehex" || l == "-encode") { Raise(v, C::kWriteLocal, "certutil: writes a file"); return; }
        }
        Raise(v, C::kReadOnly, "");
        return;
    }
    if (name == "bitsadmin") { Raise(v, C::kEgress, "bitsadmin: transfers files"); return; }
    if (name == "reg") {
        const std::string sub = args.empty() ? "" : Lower(args[0].value);
        if (sub == "query" || sub == "compare" || sub == "export") Raise(v, sub == "export" ? C::kWriteLocal : C::kReadOnly, "");
        else if (sub == "delete") Raise(v, C::kDestructive, "reg delete");
        else Raise(v, C::kPrivilege, "reg: changes the registry");
        return;
    }

    const auto& table = Cmdlets();
    auto it = explicit_program ? table.end() : table.find(name);
    C cls;
    if (it != table.end()) {
        cls = it->second;
    } else if (!explicit_program && name.find('-') != std::string::npos) {
        bool known = false;
        cls = ByVerb(name, &known);
        if (!known) { Raise(v, C::kUnknown, head.value + ": not a cmdlet this classifier knows"); return; }
    } else {
        // a native program: through the bash command table, with PowerShell's parsing of its arguments
        std::vector<ShellWord> argv;
        ShellWord n = ToShellWord(head);
        n.text = Basename(head.value);
        argv.push_back(n);
        for (const auto& a : args) argv.push_back(ToShellWord(a));
        if (!ClassifyWindowsNative(n.text, argv, v)) ClassifyNative(argv, piped_in, depth + 1, v);
        return;
    }
    const std::string who = head.value;
    if (name == "remove-item") {
        std::vector<ShellWord> words;
        for (std::size_t k = 0; k < args.size(); ++k) {
            if (IsParam(args[k])) {
                const std::string p = ParamName(args[k]);
                if ((ParamIs(p, {"path", "literalpath"}) && p.size() >= 2) && k + 1 < args.size()) words.push_back(ToShellWord(args[++k]));
                else if (ParamIs(p, {"filter", "include", "exclude", "credential", "stream"}) && k + 1 < args.size()) ++k;
                continue;
            }
            ShellWord w = ToShellWord(args[k]);
            if (w.text.find_first_of("*?[") != std::string::npos) w.glob = true;
            words.push_back(std::move(w));
        }
        std::vector<const ShellWord*> targets;
        for (const auto& w : words) targets.push_back(&w);
        RaiseRemoval(v, targets, who);
        return;
    }
    if (name == "tee-object") {
        // -Variable keeps a copy in a variable; only -FilePath / -LiteralPath write a file
        bool file = false;
        for (std::size_t k = 0; k < args.size(); ++k) {
            if (!IsParam(args[k])) { file = true; continue; }   // the first positional parameter is -FilePath
            const std::string p = ParamName(args[k]);
            if (ParamIs(p, {"variable", "inputobject", "encoding"}) && p.size() >= 2 && k + 1 < args.size()) ++k;
            else if (ParamIs(p, {"filepath", "literalpath"}) && p.size() >= 2) file = true;
        }
        if (!file) cls = C::kReadOnly;
    }
    Raise(v, cls, who + ": " + std::string(cls == C::kReadOnly ? "" : ShellClassName(cls)));
    if (cls == C::kWriteLocal || cls == C::kDestructive) {
        // the paths it writes: -Path, -LiteralPath, -Destination, -DestinationPath, -OutFile, -FilePath, -Target, and
        // positional arguments
        for (std::size_t k = 0; k < args.size(); ++k) {
            if (IsParam(args[k])) {
                const std::string p = ParamName(args[k]);
                if (ParamIs(p, {"path", "literalpath", "destination", "destinationpath", "outfile", "filepath", "target"}) &&
                    p.size() >= 2 && k + 1 < args.size() && !IsParam(args[k + 1])) {
                    if (cls == C::kWriteLocal) CheckWritePath(v, ToShellWord(args[k + 1]), who);
                    if (ToShellWord(args[k + 1]).text.find(".git") != std::string::npos) CheckWritePath(v, ToShellWord(args[k + 1]), who);
                    ++k;
                } else if (k + 1 < args.size() && !IsParam(args[k + 1]) &&
                           ParamIs(p, {"value", "itemtype", "type", "name", "newname", "algorithm", "compressionlevel",
                                       "encoding", "aclobject", "displayname", "filter", "include", "exclude", "credential"})) {
                    ++k;   // a parameter with a value that is not a path
                }
                continue;
            }
            if (cls == C::kWriteLocal) CheckWritePath(v, ToShellWord(args[k]), who);
            else {
                const ShellWord w = ToShellWord(args[k]);
                std::string t = w.text;
                std::replace(t.begin(), t.end(), '\\', '/');
                if (t == ".git" || t.rfind(".git/", 0) == 0 || t.find("/.git") != std::string::npos)
                    Raise(v, C::kDestructive, who + ": touches .git");
            }
        }
    }
}

// The statements this reader follows: `if` / `elseif` / `else`, `foreach`, `while`, `do`, `for`, `switch`, `try` /
// `catch` / `finally`, `trap`, `function`, and a script's or function's `param` and `begin` / `process` / `end`. Their
// conditions, collections, values, default values and bodies are commands like
// any other and are classified as if each ran, however often it does (a function's body whether or not it is called;
// a call is classified by its name as any command is). `k` is at the keyword and ends past the statement; false, with
// `why`, when the statement is not written in a form this reader follows.
bool ReadStatement(const std::vector<PsToken>& toks, std::size_t& k, int depth, ShellVerdict& v, std::string* why) {
    const auto next = [&](std::size_t from) {   // the next word, past newlines and `;`
        while (from < toks.size() && toks[from].kind == PsToken::kSep) ++from;
        return from < toks.size() && toks[from].kind == PsToken::kWord ? from : toks.size();
    };
    const auto is_group = [](const PsWord& w) {   // `( ... )` and nothing else
        return w.raw.size() >= 2 && w.raw.front() == '(' && w.raw.back() == ')' && w.nested.size() == 1 &&
               w.tables.empty() && w.items.empty();
    };
    const auto is_block = [](const PsWord& w) {
        return w.raw.size() >= 2 && w.raw.front() == '{' && w.raw.back() == '}' && w.nested.size() == 1 &&
            w.items.empty();
    };
    const auto keyword = [&](std::size_t at, const char* kw) {
        return at < toks.size() && !toks[at].word.quoted && Lower(toks[at].word.raw) == kw;
    };
    const std::string kw = Lower(toks[k].word.raw);
    std::size_t at = next(k + 1);
    if (at == toks.size()) { *why = kw + " without what it needs"; return false; }
    const PsWord& first = toks[at].word;

    if (kw == "if") {
        while (true) {
            if (at == toks.size() || !is_group(toks[at].word)) { *why = "if: a condition that is not ( ... )"; return false; }
            ClassifyNestedOf(toks[at].word, depth, v);
            at = next(at + 1);
            if (at == toks.size() || !is_block(toks[at].word)) { *why = "if: a body that is not { ... }"; return false; }
            ClassifyNestedOf(toks[at].word, depth, v);
            const std::size_t after = next(at + 1);
            if (keyword(after, "elseif")) { at = next(after + 1); continue; }
            if (keyword(after, "else")) {
                at = next(after + 1);
                if (at == toks.size() || !is_block(toks[at].word)) { *why = "else: a body that is not { ... }"; return false; }
                ClassifyNestedOf(toks[at].word, depth, v);
            }
            k = at + 1;
            return true;
        }
    }
    if (kw == "foreach") {   // `foreach ($x in <pipeline>) { ... }`
        if (!is_group(first)) { *why = "foreach: not ( $x in ... )"; return false; }
        const std::string& in = first.nested[0];
        std::size_t p = in.find_first_not_of(" \t\r\n");
        std::size_t e = p == std::string::npos || in[p] != '$' ? std::string::npos : p + 1;
        while (e != std::string::npos && e < in.size() &&
               (std::isalnum(static_cast<unsigned char>(in[e])) || in[e] == '_' || in[e] == ':'))
            ++e;
        const std::size_t kw_at = e == std::string::npos ? e : in.find_first_not_of(" \t\r\n", e);
        if (e == std::string::npos || e == p + 1 || kw_at == std::string::npos || kw_at == e ||
            Lower(in.substr(kw_at, 2)) != "in" || kw_at + 2 >= in.size() ||
            std::string_view(" \t\r\n($").find(in[kw_at + 2]) == std::string_view::npos) {
            *why = "foreach: not ( $x in ... )";
            return false;
        }
        Merge(v, ClassifyPowerShellLine(in.substr(kw_at + 2), depth + 1));   // the collection
        at = next(at + 1);
        if (at == toks.size() || !is_block(toks[at].word)) { *why = "foreach: a body that is not { ... }"; return false; }
        ClassifyNestedOf(toks[at].word, depth, v);
        k = at + 1;
        return true;
    }
    if (kw == "function") {   // `function Name { ... }`, `function Name($a = ...) { ... }`
        if (first.quoted || !first.is_static || first.value.empty() || first.script_block) {
            *why = "function: a name that is not plain";
            return false;
        }
        at = next(at + 1);
        if (at < toks.size() && is_group(toks[at].word)) {   // its parameters: their default values may run commands
            ClassifyNestedOf(toks[at].word, depth, v);
            at = next(at + 1);
        }
        if (at == toks.size() || !is_block(toks[at].word)) { *why = "function: a body that is not { ... }"; return false; }
        ClassifyNestedOf(toks[at].word, depth, v);
        k = at + 1;
        return true;
    }
    if (kw == "while" || kw == "for") {   // `while (cond) { }`; `for (init; cond; step) { }`: a group of statements
        if (!is_group(first)) { *why = kw + ": not ( ... )"; return false; }
        ClassifyNestedOf(first, depth, v);
        at = next(at + 1);
        if (at == toks.size() || !is_block(toks[at].word)) { *why = kw + ": a body that is not { ... }"; return false; }
        ClassifyNestedOf(toks[at].word, depth, v);
        k = at + 1;
        return true;
    }
    if (kw == "do") {   // `do { } while (cond)`, `do { } until (cond)`
        if (!is_block(first)) { *why = "do: a body that is not { ... }"; return false; }
        ClassifyNestedOf(first, depth, v);
        at = next(at + 1);
        if (!keyword(at, "while") && !keyword(at, "until")) { *why = "do: no while or until"; return false; }
        at = next(at + 1);
        if (at == toks.size() || !is_group(toks[at].word)) { *why = "do: a condition that is not ( ... )"; return false; }
        ClassifyNestedOf(toks[at].word, depth, v);
        k = at + 1;
        return true;
    }
    if (kw == "switch") {   // `switch [-regex|-wildcard|-exact|-casesensitive] (value) { pattern { action } ... }`
        while (at < toks.size() && IsParam(toks[at].word)) {
            const std::string p = ParamName(toks[at].word);
            if (ParamIs(p, {"file"})) {   // `-file path`: the lines of a file are the values
                at = next(at + 1);
                if (at == toks.size()) { *why = "switch -file without a file"; return false; }
                CheckCredentialReads(v, "get-content", {ToShellWord(toks[at].word)});
                at = next(at + 1);
                break;
            }
            if (!ParamIs(p, {"regex", "wildcard", "exact", "casesensitive", "parallel"})) {
                *why = "switch: an option it does not know (" + p + ")";
                return false;
            }
            at = next(at + 1);
        }
        if (at < toks.size() && is_group(toks[at].word)) {
            ClassifyNestedOf(toks[at].word, depth, v);
            at = next(at + 1);
        }
        if (at == toks.size() || !is_block(toks[at].word)) { *why = "switch: a body that is not { ... }"; return false; }
        // the body holds patterns and actions: no commands of its own, but its blocks and groups are
        PsLexer lex(toks[at].word.nested[0]);
        const auto body = lex.Run();
        if (!lex.ok) { *why = "switch: " + lex.why; return false; }
        for (const auto& t : body)
            if (t.kind == PsToken::kWord) ClassifyNestedOf(t.word, depth + 1, v);
        k = at + 1;
        return true;
    }
    if (kw == "try") {   // `try { } catch [Type], [Type] { } finally { }`
        if (!is_block(first)) { *why = "try: a body that is not { ... }"; return false; }
        ClassifyNestedOf(first, depth, v);
        std::size_t after = next(at + 1);
        while (keyword(after, "catch") || keyword(after, "finally")) {
            at = next(after + 1);
            while (at < toks.size() && !toks[at].word.raw.empty() && toks[at].word.raw[0] == '[') at = next(at + 1);
            if (at == toks.size() || !is_block(toks[at].word)) { *why = "catch or finally: a body that is not { ... }"; return false; }
            ClassifyNestedOf(toks[at].word, depth, v);
            after = next(at + 1);
        }
        k = at + 1;
        return true;
    }
    if (kw == "trap") {   // `trap [Type] { }`
        while (at < toks.size() && !toks[at].word.raw.empty() && toks[at].word.raw[0] == '[') at = next(at + 1);
        if (at == toks.size() || !is_block(toks[at].word)) { *why = "trap: a body that is not { ... }"; return false; }
        ClassifyNestedOf(toks[at].word, depth, v);
        k = at + 1;
        return true;
    }
    if (kw == "param") {
        if (!is_group(first)) { *why = "param: not ( ... )"; return false; }
        ClassifyNestedOf(first, depth, v);
        k = at + 1;
        return true;
    }
    // begin / process / end
    if (!is_block(first)) { *why = kw + ": a body that is not { ... }"; return false; }
    ClassifyNestedOf(first, depth, v);
    k = at + 1;
    return true;
}

}  // namespace

ShellVerdict ClassifyPowerShellLine(const std::string& line, int depth) {
    ShellVerdict v;
    if (depth > kShellMaxDepth) {
        Raise(v, C::kUnknown, "nested too deeply");
        NoteUnread("nested too deeply");
        return v;
    }
    if (line.size() > kShellMaxChars) {
        Raise(v, C::kUnknown, "too long to read");
        NoteUnread("too long to read");
        return v;
    }
    // A carriage return that is not followed by a line feed ends a line for PowerShell (and so ends a here-string where
    // it is followed by the closing quote and @). The reader took it for white space. CR LF is read as before.
    for (std::size_t k = 0; k < line.size(); ++k) {
        if (line[k] == '\r' && (k + 1 >= line.size() || line[k + 1] != '\n')) {
            Raise(v, C::kUnknown, "cannot read a carriage return that is not part of a CR LF");
            NoteUnread("a bare carriage return");
            return v;
        }
    }
    // A script block inside an attribute before a declaration (`[ValidateScript({ ... })][int]$x = 1`) is run by PowerShell
    // when it assigns the variable, wherever in the line the attribute stands (after a type, in a hash table, after `=`).
    // Found on the text: `[` a name `(` and a `{` before the matching `)`. `[pscustomobject]@{...}` and `'[{}]'` are fine.
    for (std::size_t k = 0; k < line.size(); ++k) {
        if (line[k] != '[') continue;
        std::size_t j = k + 1;
        while (j < line.size() && (line[j] == ' ' || line[j] == '\t')) ++j;
        const std::size_t name = j;
        while (j < line.size() && (std::isalnum(static_cast<unsigned char>(line[j])) || line[j] == '_' || line[j] == '.')) ++j;
        if (j == name) continue;
        while (j < line.size() && (line[j] == ' ' || line[j] == '\t')) ++j;
        if (j >= line.size() || line[j] != '(') continue;
        int parens = 0;
        for (; j < line.size(); ++j) {
            if (line[j] == '(') ++parens;
            else if (line[j] == ')' && --parens == 0) break;
            else if (line[j] == '{') {
                Raise(v, C::kUnknown, "cannot read a script block inside an attribute, which PowerShell runs");
                NoteUnread("a script block inside an attribute");
                return v;
            }
        }
    }
    PsLexer lex(line);
    const auto toks = lex.Run();
    if (!lex.ok) {
        Raise(v, C::kUnknown, "cannot read the line: " + lex.why);
        NoteUnread(lex.why);
        return v;
    }
    // reserved words that start statements this reader does not follow
    static const std::set<std::string> kReserved = {"if", "else", "elseif", "for", "foreach", "while", "do", "until",
        "switch", "function", "filter", "workflow", "try", "catch", "finally", "trap", "param", "begin", "process", "end",
        "class", "enum", "using", "return", "throw", "break", "continue", "exit", "data", "dynamicparam"};
    std::vector<PsWord> el;
    bool piped_in = false;
    bool at_statement_start = true;
    auto flush = [&](bool next_piped) {
        if (!el.empty()) ClassifyCommand(el, piped_in, depth, v);
        el.clear();
        piped_in = next_piped;
    };
    for (std::size_t k = 0; k < toks.size(); ++k) {
        const PsToken& t = toks[k];
        if (t.kind == PsToken::kSep) { flush(false); at_statement_start = true; continue; }
        if (t.kind == PsToken::kPipe) { flush(true); continue; }
        if (t.kind == PsToken::kRedirect) {
            if (t.op.find('&') != std::string::npos) continue;   // 2>&1
            if (k + 1 >= toks.size() || toks[k + 1].kind != PsToken::kWord) {
                Raise(v, C::kUnknown, "a redirection without a target");
                return v;
            }
            const PsWord& target = toks[k + 1].word;
            if (g_read) g_read->redirects.emplace_back(target.is_static ? target.value : target.raw, target.is_static);
            const std::string tv = Lower(target.is_static ? target.value : target.raw);
            ++k;
            if (tv == "$null" || tv == "nul") continue;
            Raise(v, C::kWriteLocal, "writes " + target.raw);
            CheckWritePath(v, ToShellWord(target), "redirection");
            continue;
        }
        if (at_statement_start && el.empty() && !t.word.quoted && kReserved.count(Lower(t.word.raw))) {
            const std::string kw = Lower(t.word.raw);
            // what follows these is a statement of its own (`return Get-Thing`, `throw "x"`, `break outer`)
            if (kw == "exit" || kw == "return" || kw == "throw" || kw == "break" || kw == "continue") {
                at_statement_start = false;
                continue;
            }
            if (kw == "if" || kw == "foreach" || kw == "function" || kw == "param" || kw == "begin" ||
                kw == "process" || kw == "end" || kw == "while" || kw == "do" || kw == "for" || kw == "switch" ||
                kw == "try" || kw == "trap") {
                std::string why;
                std::size_t after = k;
                if (ReadStatement(toks, after, depth, v, &why)) {
                    k = after - 1;   // the loop steps to `after`; another statement may follow without a separator
                    piped_in = false;
                    continue;
                }
                Raise(v, C::kUnknown, "cannot read the statement: " + why);
                NoteUnread(why);
                return v;
            }
            Raise(v, C::kUnknown, "a statement this reader does not follow: " + t.word.raw);
            NoteUnread("a statement it does not follow: " + t.word.raw);
            return v;
        }
        at_statement_start = false;
        el.push_back(t.word);
    }
    flush(false);
    return v;
}

PsRead ReadPowerShell(const std::string& line) {
    PsRead r;
    PsRead* const outer = g_read;
    g_read = &r;
    r.verdict = ClassifyShell(line, ShellDialect::kPowerShell);
    g_read = outer;
    return r;
}

}  // namespace curblane::detail::shellc
