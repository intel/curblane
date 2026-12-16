// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "shell_parse.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstdint>
#include <set>
#include <string_view>
#include <utility>

namespace curblane::detail {
namespace {

bool IsNameStart(char c) { return std::isalpha(static_cast<unsigned char>(c)) || c == '_'; }
bool IsNameChar(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// `p` past any `\` newline at it: bash removes those before it reads the line further.
std::size_t SkipJoins(std::string_view t, std::size_t p) {
    while (p + 1 < t.size() && t[p] == '\\' && t[p + 1] == '\n') p += 2;
    return p;
}

// What one line may cost: substitutions inside substitutions are read once to find their end and again when parsed,
// so how deep they go and how much is read in all are bounded; past either the line is unsupported.
constexpr int kMaxNesting = 32;
constexpr std::size_t kMaxRead = 64 * kShellMaxChars;
struct Reading {
    std::size_t read = 0;
};

// The body of a command or process substitution whose `(` is just before `pos`: on success `pos` is past the `)`.
// Defined after Lexer, which it uses: bash finds the end by reading the body as commands.
bool ReadCommandBody(std::string_view t, std::size_t& pos, std::string* body, Reading& r, int depth,
                     std::string* why);

// $(( ... )) is arithmetic only when the text between the outer parentheses is one parenthesised expression; $((cmd) ) and
// $((a); (b)) are a subshell inside a command substitution. And a name in an arithmetic expression is evaluated again by
// bash (X='a[$(cmd)]'; echo $((X)) runs cmd). So the body must be one balanced pair of parentheses holding only numbers,
// white space and operators. A command substitution inside is not plain either: bash evaluates its output as an
// expression too.
bool IsPlainArithmetic(const std::string& body) {
    if (body.size() < 2 || body.front() != '(' || body.back() != ')') return false;
    int depth = 0;
    for (std::size_t i = 0; i < body.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(body[i]);
        if (c == '(') {
            ++depth;
        } else if (c == ')') {
            if (--depth == 0 && i + 1 != body.size()) return false;   // the first ( closes before the end
        } else if (!(std::isdigit(c) || std::isspace(c) ||
                     std::string_view("+-*/%<>=!&|^~?:,").find(static_cast<char>(c)) != std::string_view::npos)) {
            return false;
        }
    }
    return depth == 0;
}

// The body of an arithmetic `(( ... ))` whose first `(` is just before `pos`: on success `pos` is past the `)`.
// Quotes, escapes and nested parentheses are honoured.
bool ReadParenBody(std::string_view t, std::size_t& pos, std::string* body) {
    const std::size_t start = pos;
    int depth = 1;
    while (pos < t.size()) {
        const char c = t[pos];
        if (c == '\\') { pos += 2; continue; }
        if (c == '\'') {
            const std::size_t q = t.find('\'', pos + 1);
            if (q == std::string::npos) return false;
            pos = q + 1;
            continue;
        }
        if (c == '"') {
            ++pos;
            while (pos < t.size() && t[pos] != '"') pos += t[pos] == '\\' ? 2 : 1;
            if (pos >= t.size()) return false;
            ++pos;
            continue;
        }
        if (c == '`') {
            ++pos;
            while (pos < t.size() && t[pos] != '`') pos += t[pos] == '\\' ? 2 : 1;
            if (pos >= t.size()) return false;
            ++pos;
            continue;
        }
        if (c == '(') ++depth;
        if (c == ')' && --depth == 0) {
            *body = t.substr(start, pos - start);
            ++pos;
            return true;
        }
        ++pos;
    }
    return false;
}

// The body of a `${ ... }` whose `{` is just before `pos`.
bool ReadBraceBody(std::string_view t, std::size_t& pos, std::string* body, Reading& r, int nesting, bool in_double) {
    const std::size_t start = pos;
    int depth = 1;
    while (pos < t.size()) {
        const char c = t[pos];
        if (c == '\\') { pos += 2; continue; }
        // A quote inside a ${ ... } is not read: whether it quotes depends on whether the whole expansion is itself in
        // double quotes, and on a backslash before a double quote inside it. A mistake here hides a $( ... ) from the scan
        // (a command in single quotes inside a double-quoted ${x:-...} runs, and the reader took it for quoted text).
        // A quoted span with nothing in it that quoting could hide (no $, backtick, backslash or brace) is plain text in
        // either reading, when the expansion itself is not in double quotes.
        if (c == '\'' || c == '"') {
            if (in_double) return false;
            const std::size_t q = t.find(c, pos + 1);
            if (q == std::string_view::npos) return false;
            if (t.substr(pos + 1, q - pos - 1).find_first_of("$`\\{}") != std::string_view::npos) return false;
            pos = q + 1;
            continue;
        }
        if (c == '$' && SkipJoins(t, pos + 1) < t.size() && t[SkipJoins(t, pos + 1)] == '(') {
            std::string inner, why;
            pos = SkipJoins(t, pos + 1) + 1;
            if (!ReadCommandBody(t, pos, &inner, r, nesting + 1, &why)) return false;
            continue;
        }
        if (c == '{') ++depth;
        if (c == '}' && --depth == 0) {
            *body = t.substr(start, pos - start);
            ++pos;
            return true;
        }
        ++pos;
    }
    return false;
}

// The body of a backtick substitution whose opening backtick is just before `pos`, with its `\`` `\\` `\$` unescaped.
bool ReadBacktickBody(std::string_view t, std::size_t& pos, std::string* body) {
    body->clear();
    while (pos < t.size()) {
        const char c = t[pos];
        if (c == '\\' && pos + 1 < t.size() && t[pos + 1] == '"') return false;   // bash drops that backslash in double quotes
        if (c == '\\' && pos + 1 < t.size() && (t[pos + 1] == '`' || t[pos + 1] == '\\' || t[pos + 1] == '$')) {
            body->push_back(t[pos + 1]);
            pos += 2;
            continue;
        }
        if (c == '`') { ++pos; return true; }
        body->push_back(c);
        ++pos;
    }
    return false;
}

bool IsNameCh(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }

// What bash evaluates again in the body of a `${ ... }`, and the reader does not follow: indirection, a transformation
// (`${x@P}` expands the value as a prompt string), a subscript or a substring offset that is not a number (a name there
// is evaluated as an arithmetic expression, and X='a[$(cmd)]' makes that run cmd). Returns false, with `why`, for those.
bool CheckBraceBody(const std::string& body, std::string* why) {
    // bash 5.3: `${ command; }` and `${| command; }` run the command (a "funsub"); a parameter name never starts so
    if (!body.empty() && (std::isspace(static_cast<unsigned char>(body[0])) || body[0] == '|')) {
        *why = "a ${ command; } substitution (bash 5.3) is not read";
        return false;
    }
    if (!body.empty() && body[0] == '!') {
        *why = "indirect expansion ${!...} is not read";
        return false;
    }
    std::size_t k = 0;
    if (k < body.size() && body[k] == '#') ++k;   // ${#x}: the length, nothing is evaluated
    const bool had_hash = k == 1;
    const std::size_t name_begin = k;
    if (k < body.size() && std::string_view("@*?$!-").find(body[k]) != std::string_view::npos) ++k;
    else while (k < body.size() && IsNameCh(body[k])) ++k;
    // ${name@Q}: a transformation of the value (the operator letter ends the body)
    if (!had_hash && body.size() >= 2 && body[body.size() - 2] == '@' && k == body.size() - 2 && k > name_begin) {
        *why = "a ${...@op} transformation is not read";
        return false;
    }
    if (k < body.size() && body[k] == '[') {   // the subscript: @, * or a number
        const std::size_t close = body.find(']', k);
        if (close == std::string::npos) {
            *why = "an unbalanced subscript in ${...}";
            return false;
        }
        const std::string sub = body.substr(k + 1, close - k - 1);
        bool ok = !sub.empty();
        if (sub != "@" && sub != "*")
            for (char c : sub)
                if (!std::isdigit(static_cast<unsigned char>(c))) ok = false;
        if (!ok && !had_hash) {
            *why = "a subscript in ${...} that is not a number is evaluated by bash, and is not read";
            return false;
        }
        k = close + 1;
    }
    if (!had_hash && k + 1 < body.size() && body[k] == ':' &&
        std::string_view("-=?+").find(body[k + 1]) == std::string_view::npos) {
        for (std::size_t i = k + 1; i < body.size(); ++i) {   // ${x:OFFSET:LENGTH}: arithmetic
            const unsigned char c = static_cast<unsigned char>(body[i]);
            if (!(std::isdigit(c) || std::isspace(c) ||
                  std::string_view("+-*/%():").find(static_cast<char>(c)) != std::string_view::npos)) {
                *why = "an offset in ${...} that is not a number is evaluated by bash, and is not read";
                return false;
            }
        }
    }
    return true;
}

// Every command substitution inside `t` (an expansion's body, an arithmetic expression, a here-document), added to
// `nested`. `honor_single_quotes` is false for a here-document, where quotes are plain characters.
bool ScanForSubstitutions(std::string_view t, bool honor_single_quotes, std::vector<std::string>* nested,
                          Reading& r, int depth, std::string* why) {
    std::size_t pos = 0;
    while (pos < t.size()) {
        const char c = t[pos];
        if (c == '\\') { pos += 2; continue; }
        if (c == '\'' && honor_single_quotes) {
            const std::size_t q = t.find('\'', pos + 1);
            if (q == std::string::npos) return false;
            pos = q + 1;
            continue;
        }
        const std::size_t open = c == '$' ? SkipJoins(t, pos + 1) : t.size();   // `$` `\` newline `(` is `$(`
        if (open < t.size() && t[open] == '(') {
            const std::size_t second = SkipJoins(t, open + 1);
            if (second < t.size() && t[second] == '(') {   // $(( ... )): arithmetic only when it is plain
                std::size_t p = open + 1;
                std::string expr;
                if (!ReadParenBody(t, p, &expr)) return false;
                if (!IsPlainArithmetic(expr)) {
                    *why = "$(( is not plain arithmetic: it may be a subshell, or name a variable that bash evaluates again";
                    return false;
                }
                pos = p;
                continue;
            }
            std::string body;
            pos = open + 1;
            if (!ReadCommandBody(t, pos, &body, r, depth + 1, why)) return false;
            nested->push_back(std::move(body));
            continue;
        }
        if (c == '`') {
            std::string body;
            ++pos;
            if (!ReadBacktickBody(t, pos, &body)) return false;
            nested->push_back(std::move(body));
            continue;
        }
        if (c == '$' && open < t.size() && t[open] == '[') {
            *why = "$[ ... ] (old arithmetic) is not read";
            return false;
        }
        if (c == '$' && open < t.size() && t[open] == '{') {   // a ${ ... } inside a here-document or another expansion
            int nest = 1;
            std::size_t e = open + 1;
            for (; e < t.size() && nest > 0; ++e) {
                if (t[e] == '{') ++nest;
                else if (t[e] == '}') --nest;
            }
            if (nest != 0) return false;
            if (!CheckBraceBody(std::string(t.substr(open + 1, e - open - 2)), why)) return false;
            pos = open + 1;   // the body is scanned on, for what is nested in it
            continue;
        }
        ++pos;
    }
    return true;
}

void AppendUtf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x110000) {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

struct Token {
    enum Kind { kWord, kOp, kNewline } kind = kWord;
    ShellWord word;
    std::string op;
    int fd = -1;
    std::string heredoc;
    bool heredoc_expands = false;
};

// Bash's brace expansion of a word written without quotes (`file{1..3}`, `{src,docs}/x`): the words it becomes, at most
// `cap`. False when it would be more, or a range is not one bash forms, or the word holds more groups than `kMaxBraceDepth`
// (each group is one level of recursion, and the stack is not ours to spend: 1,731 `{,}` groups overflowed it before the cap
// was looked at). A `{` that starts no list or range stays.
constexpr int kMaxBraceDepth = 64;
bool BraceExpand(const std::string& s, std::size_t cap, std::vector<std::string>* out, int levels = 0) {
    if (levels > kMaxBraceDepth) return false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '{' || (i > 0 && s[i - 1] == '$')) continue;
        int depth = 0;
        std::size_t j = i;
        std::vector<std::size_t> commas;
        for (; j < s.size(); ++j) {
            if (s[j] == '{') ++depth;
            else if (s[j] == '}' && --depth == 0) break;
            else if (s[j] == ',' && depth == 1) commas.push_back(j);
        }
        if (j >= s.size()) return out->push_back(s), true;   // no closing brace: all literal
        const std::string prefix = s.substr(0, i), inner = s.substr(i + 1, j - i - 1), suffix = s.substr(j + 1);
        std::vector<std::string> alts;
        if (!commas.empty()) {
            std::size_t from = i + 1;
            for (const std::size_t c : commas) { alts.push_back(s.substr(from, c - from)); from = c + 1; }
            if (from > j) return false;
            alts.push_back(s.substr(from, j - from));
        } else {
            // a range: {a..e}, {1..10}, {1..10..2}, {05..10}
            const auto dots = inner.find("..");
            if (dots == std::string::npos) continue;   // `{x}`: literal, look further
            std::string lo = inner.substr(0, dots), hi = inner.substr(dots + 2), step = "1";
            const auto dots2 = hi.find("..");
            if (dots2 != std::string::npos) { step = hi.substr(dots2 + 2); hi = hi.substr(0, dots2); }
            const auto is_int = [](const std::string& x) {
                std::size_t k = (!x.empty() && (x[0] == '-' || x[0] == '+')) ? 1 : 0;
                return k < x.size() && x.size() - k <= 9 && x.find_first_not_of("0123456789", k) == std::string::npos;
            };
            if (!is_int(step)) continue;
            long st = std::labs(std::stol(step));
            if (st == 0) st = 1;
            if (is_int(lo) && is_int(hi)) {
                const long a = std::stol(lo), b = std::stol(hi);
                const bool pad = (lo.size() > 1 && lo[0] == '0') || (hi.size() > 1 && hi[0] == '0') ||
                                 (lo.size() > 2 && lo[0] == '-' && lo[1] == '0') || (hi.size() > 2 && hi[0] == '-' && hi[1] == '0');
                const std::size_t width = pad ? std::max(lo.size(), hi.size()) : 0;
                if (static_cast<std::size_t>(std::labs(b - a) / st) + 1 > cap) return false;
                for (long v = a; a <= b ? v <= b : v >= b; v += a <= b ? st : -st) {
                    std::string n = std::to_string(std::labs(v));
                    while (n.size() + (v < 0 ? 1 : 0) < width) n.insert(n.begin(), '0');
                    alts.push_back((v < 0 ? "-" : "") + n);
                }
            } else if (lo.size() == 1 && hi.size() == 1 && std::isalpha(static_cast<unsigned char>(lo[0])) &&
                       std::isalpha(static_cast<unsigned char>(hi[0]))) {
                const int a = lo[0], b = hi[0];
                for (int v = a; a <= b ? v <= b : v >= b; v += a <= b ? static_cast<int>(st) : -static_cast<int>(st))
                    alts.push_back(std::string(1, static_cast<char>(v)));
            } else {
                continue;   // not a range bash forms: literal
            }
        }
        for (const auto& alt : alts) {
            std::vector<std::string> rest;
            if (!BraceExpand(alt + suffix, cap, &rest, levels + 1)) return false;
            for (auto& r : rest) {
                if (out->size() >= cap) return false;
                out->push_back(prefix + r);
            }
        }
        return true;
    }
    out->push_back(s);
    return true;
}

class Lexer {
public:
    // `until_paren`: `s` is what follows a substitution's `(`, and reading stops at the `)` that ends it.
    Lexer(std::string_view s, ShellScript& out, Reading& r, int depth, bool until_paren = false)
        : s_(s), out_(out), r_(r), depth_(depth), until_paren_(until_paren) {}

    bool Run(std::vector<Token>* toks) {
        toks_ = toks;
        if (depth_ > kMaxNesting) return Fail("nested too deeply");
        while (i_ < s_.size()) {
            const char c = s_[i_];
            JoinOp();
            if (c == ' ' || c == '\t' || c == '\r') { ++i_; continue; }
            if (c == '\\' && i_ + 1 < s_.size() && s_[i_ + 1] == '\n') { i_ += 2; continue; }
            if (c == '#') {
                while (i_ < s_.size() && s_[i_] != '\n') ++i_;
                continue;
            }
            if (c == '\n') {
                ++i_;
                Token t;
                t.kind = Token::kNewline;
                toks_->push_back(std::move(t));
                if (!ReadHeredocs()) return false;
                continue;
            }
            if ((c == '<' || c == '>') && i_ + 1 < s_.size() && s_[i_ + 1] == '(') {   // process substitution
                std::string body, why;
                i_ += 2;
                if (!ReadCommandBody(s_, i_, &body, r_, depth_ + 1, &why))
                    return Fail(why.empty() ? "unbalanced process substitution" : why);
                out_.nested.push_back(body);
                Token t;
                t.word.text = std::string(1, c) + "(" + body + ")";
                t.word.expanded = true;
                if (!Push(std::move(t))) return false;
                continue;
            }
            if (ReadOp()) {
                if (closed_) return pending_.empty() || Fail("here-document after the end of a substitution");
                continue;
            }
            if (out_.unsupported) return false;
            Token t;
            if (!ReadWord(&t.word)) return false;
            // `2>` / `0<`: a word of digits glued to a redirection is its descriptor
            if (!t.word.quoted && !t.word.text.empty() && t.word.text.size() <= 4 &&
                t.word.text.find_first_not_of("0123456789") == std::string::npos && i_ < s_.size() &&
                (s_[i_] == '<' || s_[i_] == '>')) {
                const int fd = std::stoi(t.word.text);
                if (!ReadOp()) return Fail("bad redirection");
                toks_->back().fd = fd;
                continue;
            }
            // brace expansion: a word written without quotes becomes the words bash makes of it; one with quotes, or
            // that becomes too many, is known only when it runs
            if (brace_) {
                std::vector<std::string> words;
                // (a word with a $ is not expanded here: a{b,$}c makes $c, a variable the reader would keep as text)
                // (nor is the delimiter after << : bash does not brace-expand it, so <<{a,b} ends at the line {a,b})
                if (!want_delim_ && !here_string_ && !t.word.quoted && !t.word.expanded && t.word.text.find('$') == std::string::npos &&
                    BraceExpand(t.word.text, 64, &words)) {
                    for (std::size_t k = 0; k + 1 < words.size(); ++k) {
                        Token e = t;
                        e.word.text = words[k];
                        e.word.glob = e.word.text.find_first_of("*?[") != std::string::npos;
                        if (!Push(std::move(e))) return false;
                    }
                    t.word.text = words.back();
                    t.word.glob = t.word.text.find_first_of("*?[") != std::string::npos;
                } else if (t.word.text.find('{') != std::string::npos) {
                    t.word.expanded = true;
                }
            }
            if (!Push(std::move(t))) return false;
        }
        if (until_paren_) return Fail("unbalanced substitution");
        return ReadHeredocs();
    }

    // After an `until_paren` Run: the substitution's body (`\` newlines bash removes, removed), and how much of the
    // text it was given that took, with the `)`.
    std::string Body() const { return std::string(s_.substr(0, i_ - 1)); }
    std::size_t Used() const { return i_ + erased_; }

private:
    bool Fail(const char* why) {
        if (!out_.unsupported) {
            out_.unsupported = true;
            out_.why = why;
        }
        return false;
    }
    bool Fail(const std::string& why) { return Fail(why.c_str()); }

    // Bash removes a `\` newline before it reads the line any further, except in single quotes, `$'...'`, comments and
    // a here-document with a quoted delimiter: called where the reader looks ahead past one character.
    void Join(std::size_t p) {
        while (p + 1 < s_.size() && s_[p] == '\\' && s_[p + 1] == '\n') {
            if (!owned_) own_.assign(s_);   // the text is copied only once it has to change
            owned_ = true;
            own_.erase(p, 2);
            s_ = own_;
            erased_ += 2;
        }
    }

    bool Push(Token t) {
        if (++words_ > kShellMaxWords) return Fail("too many words");
        here_string_ = false;
        if (want_delim_) {   // the word after `<<` / `<<-` is a here-document's delimiter
            want_delim_ = false;
            pending_.push_back({toks_->size(), strip_tabs_});
        }
        toks_->push_back(std::move(t));
        return true;
    }

    // `&` `\` newline `&` is `&&`: an operator's characters are joined before it is read
    void JoinOp() {
        if (i_ >= s_.size() || std::string_view("&|;<>").find(s_[i_]) == std::string_view::npos) return;
        Join(i_ + 1);
        if (i_ + 1 < s_.size() && std::string_view("&|;<>-(").find(s_[i_ + 1]) != std::string_view::npos) Join(i_ + 2);
    }

    bool ReadOp() {
        JoinOp();
        static const char* const kOps[] = {"&>>", "<<<", "<<-", "&&", "||", "|&", ";;", "&>", ">>", "<<", "<&", ">&",
                                           "<>",  ">|",  "|",   "&",  ";",  "(",  ")",  "<",  ">"};
        for (const char* op : kOps) {
            const std::size_t n = std::char_traits<char>::length(op);
            if (s_.compare(i_, n, op) != 0) continue;
            const std::string o(op);
            if (o == ";;") {
                Fail("case statement");
                return false;
            }
            i_ += n;
            if (until_paren_ && o == "(") ++parens_;
            if (until_paren_ && o == ")" && parens_-- == 0) {   // the substitution's own `)`
                closed_ = true;
                return true;
            }
            Token t;
            t.kind = Token::kOp;
            t.op = o;
            toks_->push_back(std::move(t));
            if (o == "<<<") here_string_ = true;   // bash does not brace-expand the word after it
            if (o == "<<" || o == "<<-") {
                want_delim_ = true;
                strip_tabs_ = o == "<<-";
            }
            return true;
        }
        return false;
    }

    bool ReadHeredocs() {
        for (const auto& p : pending_) {
            Token& d = (*toks_)[p.first];
            const std::string& delim = d.word.text;
            std::string body;
            bool closed = false;
            while (i_ < s_.size()) {
                std::string line;
                for (bool more = true; more && i_ < s_.size();) {
                    std::size_t e = s_.find('\n', i_);
                    if (e == std::string::npos) e = s_.size();
                    line.append(s_, i_, e - i_);
                    i_ = e < s_.size() ? e + 1 : e;
                    // with the delimiter unquoted, a `\` newline joins two lines before the delimiter is looked for
                    const std::size_t last = line.find_last_not_of('\\');
                    const std::size_t slashes = line.size() - (last == std::string::npos ? 0 : last + 1);
                    more = !d.word.quoted && slashes % 2 == 1 && e < s_.size();
                    if (more) line.pop_back();
                }
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (p.second) line.erase(0, line.find_first_not_of('\t') == std::string::npos ? line.size()
                                                                                              : line.find_first_not_of('\t'));
                if (line == delim) { closed = true; break; }
                body += line;
                body.push_back('\n');
            }
            (void)closed;   // bash accepts a document ended by the end of input
            d.heredoc = body;
            d.heredoc_expands = !d.word.quoted;
            std::string why;
            if (d.heredoc_expands && !ScanForSubstitutions(body, false, &out_.nested, r_, depth_, &why))
                return Fail(why.empty() ? "unbalanced substitution in a here-document" : why);
        }
        pending_.clear();
        return true;
    }

    bool ReadWord(ShellWord* w) {
        brace_ = false;
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '&' || c == '|' || c == '(' ||
                c == ')' || c == '<' || c == '>')
                break;
            if (c == '\\') {
                if (i_ + 1 < s_.size() && s_[i_ + 1] == '\n') { i_ += 2; continue; }
                if (i_ + 1 < s_.size()) w->text.push_back(s_[i_ + 1]);
                w->quoted = true;
                i_ += 2;
                continue;
            }
            if (c == '\'') {
                const std::size_t q = s_.find('\'', i_ + 1);
                if (q == std::string::npos) return Fail("unbalanced single quote");
                w->text.append(s_, i_ + 1, q - i_ - 1);
                w->quoted = true;
                i_ = q + 1;
                continue;
            }
            if (c == '"') {
                if (!ReadDouble(w)) return false;
                continue;
            }
            if (c == '$') {
                if (!ReadDollar(w, false)) return false;
                continue;
            }
            if (c == '`') {
                if (!ReadBacktick(w)) return false;
                continue;
            }
            if (c == '*' || c == '?' || c == '[') w->glob = true;
            if (c == '{') brace_ = true;
            w->text.push_back(c);
            ++i_;
        }
        return true;
    }

    bool ReadDouble(ShellWord* w) {
        w->quoted = true;
        ++i_;
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == '"') { ++i_; return true; }
            if (c == '\\' && i_ + 1 < s_.size()) {
                const char n = s_[i_ + 1];
                if (n == '\n') { i_ += 2; continue; }
                if (n == '$' || n == '`' || n == '"' || n == '\\') {
                    w->text.push_back(n);
                    i_ += 2;
                    continue;
                }
            }
            if (c == '$') {
                if (!ReadDollar(w, true)) return false;
                continue;
            }
            if (c == '`') {
                if (!ReadBacktick(w)) return false;
                continue;
            }
            w->text.push_back(c);
            ++i_;
        }
        return Fail("unbalanced double quote");
    }

    bool ReadBacktick(ShellWord* w) {
        std::string body;
        ++i_;
        if (!ReadBacktickBody(s_, i_, &body)) return Fail("unbalanced backtick");
        out_.nested.push_back(body);
        w->text += "`" + body + "`";
        w->expanded = true;
        return true;
    }

    bool ReadDollar(ShellWord* w, bool in_double) {
        Join(i_ + 1);   // `$` `\` newline `(` is `$(`
        const char n = i_ + 1 < s_.size() ? s_[i_ + 1] : '\0';
        if (n == '\'' && !in_double) return ReadAnsiC(w);
        if (n == '"' && !in_double) {
            ++i_;
            return ReadDouble(w);
        }
        if (n == '(') {
            Join(i_ + 2);
            const bool arith = i_ + 2 < s_.size() && s_[i_ + 2] == '(';
            std::string body, why;
            i_ += 2;
            if (arith) {
                if (!ReadParenBody(s_, i_, &body)) return Fail("unbalanced substitution");
                if (!IsPlainArithmetic(body)) return Fail("$(( is not plain arithmetic: it may be a subshell, or name a variable that bash evaluates again");
                if (!ScanForSubstitutions(body, false, &out_.nested, r_, depth_, &why))
                    return Fail(why.empty() ? "unbalanced substitution" : why);
            } else {
                if (!ReadCommandBody(s_, i_, &body, r_, depth_ + 1, &why))
                    return Fail(why.empty() ? "unbalanced substitution" : why);
                out_.nested.push_back(body);
            }
            w->text += "$(" + body + ")";
            w->expanded = true;
            return true;
        }
        if (n == '{') {
            std::string body, why;
            i_ += 2;
            if (!ReadBraceBody(s_, i_, &body, r_, depth_, in_double)) return Fail("unbalanced ${...}");
            if (!CheckBraceBody(body, &why)) return Fail(why);
            if (!ScanForSubstitutions(body, false, &out_.nested, r_, depth_, &why))
                return Fail(why.empty() ? "unbalanced substitution" : why);
            w->text += "${" + body + "}";
            w->expanded = true;
            return true;
        }
        if (n == '[') return Fail("$[ ... ] (old arithmetic) is not read");
        if (IsNameStart(n)) {
            std::size_t e = i_ + 1;
            while (e < s_.size() && IsNameChar(s_[e])) Join(++e);
            w->text.append(s_, i_, e - i_);
            w->expanded = true;
            i_ = e;
            return true;
        }
        if (n != '\0' && (std::isdigit(static_cast<unsigned char>(n)) || std::string("@*#?$!-").find(n) != std::string::npos)) {
            w->text.append(s_, i_, 2);
            w->expanded = true;
            i_ += 2;
            return true;
        }
        w->text.push_back('$');   // a lone `$` is literal
        ++i_;
        return true;
    }

    bool ReadAnsiC(ShellWord* w) {   // $'...'
        w->quoted = true;
        i_ += 2;
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == '\'') { ++i_; return true; }
            if (c != '\\' || i_ + 1 >= s_.size()) {
                w->text.push_back(c);
                ++i_;
                continue;
            }
            const char e = s_[i_ + 1];
            i_ += 2;
            switch (e) {
                case 'a': w->text.push_back('\a'); break;
                case 'b': w->text.push_back('\b'); break;
                case 'e': case 'E': w->text.push_back('\x1b'); break;
                case 'f': w->text.push_back('\f'); break;
                case 'n': w->text.push_back('\n'); break;
                case 'r': w->text.push_back('\r'); break;
                case 't': w->text.push_back('\t'); break;
                case 'v': w->text.push_back('\v'); break;
                case 'x': case 'u': case 'U': {
                    const int max = e == 'x' ? 2 : e == 'u' ? 4 : 8;
                    std::uint32_t v = 0;
                    int k = 0;
                    while (k < max && i_ < s_.size() && HexVal(s_[i_]) >= 0) { v = v * 16 + HexVal(s_[i_]); ++i_; ++k; }
                    if (k == 0) { w->text.push_back('\\'); w->text.push_back(e); break; }
                    if (e == 'x') w->text.push_back(static_cast<char>(v));
                    else AppendUtf8(w->text, v);
                    break;
                }
                case 'c':
                    if (i_ < s_.size()) { w->text.push_back(static_cast<char>(s_[i_] & 0x1F)); ++i_; }
                    break;
                default:
                    if (e >= '0' && e <= '7') {
                        std::uint32_t v = static_cast<std::uint32_t>(e - '0');
                        int k = 1;
                        while (k < 3 && i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '7') { v = v * 8 + (s_[i_] - '0'); ++i_; ++k; }
                        w->text.push_back(static_cast<char>(v & 0xFF));
                    } else if (e == '\\' || e == '\'' || e == '"' || e == '?') {
                        w->text.push_back(e);
                    } else {   // an unknown escape, `\` newline among them, is kept as written
                        w->text.push_back('\\');
                        w->text.push_back(e);
                    }
            }
        }
        return Fail("unbalanced $'...'");
    }

    std::string_view s_;   // the text read: what the Lexer was given, or own_
    std::string own_;      // a copy of it, once Join has removed a `\` newline from it
    bool owned_ = false;
    ShellScript& out_;
    Reading& r_;
    const int depth_;
    const bool until_paren_;
    int parens_ = 0;          // `(` open inside the substitution
    bool closed_ = false;     // its `)` was read
    std::size_t erased_ = 0;  // characters Join removed
    std::vector<Token>* toks_ = nullptr;
    std::size_t i_ = 0;
    std::size_t words_ = 0;
    bool want_delim_ = false;
    bool here_string_ = false;   // the next word is the text of a `<<<` here-string
    bool brace_ = false;   // the word being read has an unquoted `{`
    bool strip_tabs_ = false;
    std::vector<std::pair<std::size_t, bool>> pending_;   // (delimiter token, strip tabs)
};

// Read as a command line, as bash finds the end: a `)` in quotes, a comment or a here-document, or that closes a
// subshell inside, does not end it. A `case` pattern's lone `)` does (the body then holds a `case`, which the caller's
// nested parse reports as unsupported).
bool ReadCommandBody(std::string_view t, std::size_t& pos, std::string* body, Reading& r, int depth,
                     std::string* why) {
    if (pos > t.size() || r.read > kMaxRead) {
        *why = "too long to read";
        return false;
    }
    ShellScript scratch;
    Lexer lex(t.substr(pos), scratch, r, depth, /*until_paren=*/true);
    std::vector<Token> toks;
    const bool ok = lex.Run(&toks);
    r.read += lex.Used();
    if (!ok) {
        *why = std::move(scratch.why);
        return false;
    }
    if (r.read > kMaxRead) {
        *why = "too long to read";
        return false;
    }
    *body = lex.Body();
    pos += lex.Used();
    return true;
}

bool IsReserved(const std::string& w) {
    static const char* const kReserved[] = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done",
                                            "case", "esac", "function", "select", "coproc"};
    for (const char* r : kReserved)
        if (w == r) return true;
    return false;
}

bool IsAssignment(const ShellWord& w) {
    if (w.text.empty() || !IsNameStart(w.text[0])) return false;
    std::size_t k = 1;
    while (k < w.text.size() && IsNameChar(w.text[k])) ++k;
    return k < w.text.size() && (w.text[k] == '=' || (w.text[k] == '+' && k + 1 < w.text.size() && w.text[k + 1] == '='));
}

bool IsRedirectOp(const std::string& op) {
    return op == "<" || op == ">" || op == ">>" || op == ">|" || op == "<>" || op == "<&" || op == ">&" || op == "&>" ||
           op == "&>>" || op == "<<" || op == "<<-" || op == "<<<";
}

}  // namespace

ShellScript ParseBash(const std::string& line) {
    ShellScript out;
    if (line.size() > kShellMaxChars) {
        out.unsupported = true;
        out.why = "too long";
        return out;
    }
    // A carriage return is an ordinary character to bash, in a word and in a here-document delimiter. The reader took it
    // for white space, so a # after one started a comment that bash does not see, and a CR before a here-document's end
    // line closed it where bash keeps reading.
    if (line.find('\r') != std::string::npos) {
        out.unsupported = true;
        out.why = "a carriage return";
        return out;
    }
    std::vector<Token> toks;
    Reading r;
    Lexer lex(line, out, r, 0);
    if (!lex.Run(&toks)) return out;

    ShellCommand cur;
    bool next_piped_in = false;
    bool closed = false;  // the last thing read closed a compound command (`done`, `fi`, `}`, `)`): a pipe or a
                          // redirection after it applies to that whole command
    std::string before;   // the operator before the command being read
    int groups = 0;       // `( )` and `{ }` open around it
    bool cur_grouped = false;
    auto finish = [&]() {
        // [[ ... ]], [ and test are read as a command and its arguments. With an arithmetic comparison (-eq and the
        // like, in [[ ]]) or -v / -R, bash evaluates a string operand as an expression or a variable name with an array
        // subscript, and a command substitution inside the subscript runs. That is read only when each operand is a
        // number, `$?` or `$#`, or (-v, -R) a plain name. `builtin` and `command` in front change nothing.
        std::size_t head = 0;
        while (head < cur.argv.size() && !cur.argv[head].quoted && !cur.argv[head].expanded &&
               (cur.argv[head].text == "builtin" || cur.argv[head].text == "command"))
            ++head;
        // Builtins that evaluate what they are given as an expression or a name with a subscript: `let`, an integer or
        // nameref attribute (`declare -i Y=X` evaluates X, `declare -n`), and a quoted argument that holds a substitution
        // (`read 'a[$(cmd)]'`, `unset 'a[$(cmd)]'`, `printf -v 'a[$(cmd)]'`): the builtin runs what the reader took for text.
        if (head < cur.argv.size() && !cur.argv[head].quoted && !cur.argv[head].expanded) {
            static const std::set<std::string> kEvaluating = {"declare", "typeset", "local", "export", "readonly", "let",
                                                              "read", "printf", "unset", "mapfile", "readarray", "getopts",
                                                              "wait"};
            const std::string& name = cur.argv[head].text;
            if (kEvaluating.count(name)) {
                bool printf_v = name != "printf";
                for (std::size_t a = head + 1; a < cur.argv.size(); ++a)
                    if (name == "printf" && cur.argv[a].text == "-v") printf_v = true;
                bool bad = name == "let" && cur.argv.size() > head + 1;
                for (std::size_t a = head + 1; a < cur.argv.size(); ++a) {
                    const ShellWord& w = cur.argv[a];
                    const bool option = !w.quoted && w.text.size() > 1 && w.text[0] == '-' && std::isalpha(static_cast<unsigned char>(w.text[1]));
                    if (option && name != "read" && name != "printf" && name != "wait" &&
                        (w.text.find('i') != std::string::npos || w.text.find('n') != std::string::npos))
                        bad = true;
                    if (printf_v && !w.expanded && (w.text.find("$(") != std::string::npos ||
                                                    w.text.find('`') != std::string::npos ||
                                                    w.text.find("${") != std::string::npos))
                        bad = true;
                }
                if (bad) {
                    out.unsupported = true;
                    out.why = "a builtin that evaluates its arguments as an expression or a name is not read";
                }
            }
        }
        if (head < cur.argv.size() &&
            (cur.argv[head].text == "[[" || cur.argv[head].text == "[" || cur.argv[head].text == "test")) {
            const auto plain_number = [](const ShellWord& w) {
                if (w.quoted && w.expanded) return false;
                const std::string& t = w.text;
                if (t == "$?" || t == "$#") return true;
                std::size_t i = !t.empty() && t[0] == '-' ? 1 : 0;
                if (i >= t.size()) return false;
                for (; i < t.size(); ++i)
                    if (!std::isdigit(static_cast<unsigned char>(t[i]))) return false;
                return true;
            };
            const auto plain_name = [](const ShellWord& w) {
                if (w.text.empty() || !IsNameStart(w.text[0])) return false;
                for (char ch : w.text)
                    if (!IsNameChar(ch)) return false;
                return !w.expanded;
            };
            for (std::size_t a = head + 1; a < cur.argv.size(); ++a) {
                const std::string& w = cur.argv[a].text;
                const bool arithmetic = (w == "-eq" || w == "-ne" || w == "-lt" || w == "-le" || w == "-gt" || w == "-ge");
                bool bad = false;
                if (arithmetic) {
                    // `test` and `[` compare numbers with these too, and evaluate a name there as an expression only in
                    // [[ ]]; the operands are checked the same way in all three
                    bad = a == head + 1 || a + 1 >= cur.argv.size() || !plain_number(cur.argv[a - 1]) ||
                          !plain_number(cur.argv[a + 1]);
                    if (cur.argv[head].text != "[[") bad = false;
                } else if ((w == "-v" || w == "-R")) {
                    bad = a + 1 >= cur.argv.size() || !plain_name(cur.argv[a + 1]);
                }
                if (bad) {
                    out.unsupported = true;
                    out.why = "a test that evaluates a string as an expression or a variable name is not read";
                }
            }
        }
        if (!cur.argv.empty() || !cur.assignments.empty() || !cur.redirects.empty()) {
            cur.piped_in = next_piped_in;
            cur.after = before;
            cur.grouped = cur_grouped || groups > 0;
            out.commands.push_back(std::move(cur));
            next_piped_in = false;
        }
        cur = ShellCommand();
        cur_grouped = false;
    };
    for (std::size_t k = 0; k < toks.size(); ++k) {
        Token& t = toks[k];
        if (t.kind == Token::kNewline) { finish(); before = "\n"; closed = false; continue; }
        if (t.kind == Token::kWord) {
            const bool at_start = cur.argv.empty();
            if (at_start && cur.assignments.empty() && !t.word.quoted && !t.word.expanded) {
                const std::string& w = t.word.text;
                // Loops and conditionals: their conditions and bodies are commands like any other, and are classified as
                // if each ran (however many times it does). The keywords only separate them.
                if (w == "while" || w == "until" || w == "if") { ++groups; continue; }
                if (w == "elif") { finish(); before = ";"; continue; }
                if (w == "do" || w == "then" || w == "else") { finish(); before = ";"; continue; }
                if (w == "done" || w == "fi") {
                    finish();
                    if (groups > 0) --groups;
                    before = ";";
                    closed = true;
                    continue;
                }
                if (w == "for" || w == "select") {
                    // `for NAME [in WORDS]`: NAME is bound to a word known only when it runs; the words themselves are
                    // already read (their substitutions are in `nested`)
                    if (k + 1 >= toks.size() || toks[k + 1].kind != Token::kWord || toks[k + 1].word.quoted ||
                        toks[k + 1].word.expanded) {
                        out.unsupported = true;
                        out.why = "compound command: " + w + " (arithmetic or unusual form)";
                        return out;
                    }
                    ShellCommand bind;
                    ShellWord unknown;
                    unknown.text = "$" + toks[k + 1].word.text;
                    unknown.expanded = true;
                    bind.assignments.emplace_back(toks[k + 1].word.text, unknown);
                    bind.after = before;
                    bind.grouped = true;
                    out.commands.push_back(std::move(bind));
                    ++k;
                    if (k + 1 < toks.size() && toks[k + 1].kind == Token::kWord && toks[k + 1].word.text == "in") {
                        ++k;
                        while (k + 1 < toks.size() && toks[k + 1].kind == Token::kWord && toks[k + 1].word.text != "do") ++k;
                    }
                    ++groups;
                    continue;
                }
                if (w == "function") {   // `function NAME [()] {`: the body follows as a group
                    if (k + 1 < toks.size() && toks[k + 1].kind == Token::kWord) out.functions.push_back(toks[++k].word.text);
                    if (k + 2 < toks.size() && toks[k + 1].kind == Token::kOp && toks[k + 1].op == "(" &&
                        toks[k + 2].kind == Token::kOp && toks[k + 2].op == ")")
                        k += 2;
                    continue;
                }
                if (IsReserved(w)) {
                    out.unsupported = true;
                    out.why = "compound command: " + w;
                    return out;
                }
                if (w == "{") { ++groups; continue; }   // grouping
                if (w == "}") { if (groups > 0) --groups; cur_grouped = true; finish(); closed = true; continue; }
                if (w == "!") continue;   // negation
            }
            closed = false;
            if (at_start && IsAssignment(t.word)) {
                const std::size_t eq = t.word.text.find('=');
                ShellWord v = t.word;
                v.text = t.word.text.substr(eq + 1);
                cur.assignments.emplace_back(t.word.text.substr(0, eq), v);
                continue;
            }
            cur.argv.push_back(t.word);
            continue;
        }
        // an operator
        if (IsRedirectOp(t.op)) {
            if (k + 1 >= toks.size() || toks[k + 1].kind != Token::kWord) {
                out.unsupported = true;
                out.why = "redirection without a target";
                return out;
            }
            ShellRedirect redirect;
            redirect.op = t.op;
            redirect.fd = t.fd;
            redirect.target = toks[k + 1].word;
            redirect.heredoc = toks[k + 1].heredoc;
            redirect.heredoc_expands = toks[k + 1].heredoc_expands;
            cur.redirects.push_back(std::move(redirect));
            ++k;
            continue;
        }
        if (t.op == "|" || t.op == "|&") {
            if (cur.argv.empty() && cur.redirects.empty() && closed) {   // `done | grep x`: the loop's output
                next_piped_in = true;
                before = "|";
                closed = false;
                continue;
            }
            if (cur.argv.empty() && cur.redirects.empty()) {
                out.unsupported = true;
                out.why = "pipe without a command";
                return out;
            }
            cur.piped_out = true;
            finish();
            next_piped_in = true;
            before = "|";
            continue;
        }
        if (t.op == "&") {
            cur.background = true;
            finish();
            before = "&";
            continue;
        }
        if (t.op == "(") {
            // `NAME() {`: a function definition. Its body is a group of commands, classified as if it ran: whatever a
            // later call does is in it.
            if (cur.argv.size() == 1 && cur.redirects.empty() && k + 1 < toks.size() && toks[k + 1].kind == Token::kOp &&
                toks[k + 1].op == ")") {
                out.functions.push_back(cur.argv[0].text);
                cur = ShellCommand();
                ++k;
                continue;
            }
            if (!cur.argv.empty()) {
                out.unsupported = true;
                out.why = "function definition";
                return out;
            }
            if (k + 1 < toks.size() && toks[k + 1].kind == Token::kOp && toks[k + 1].op == "(") {
                out.unsupported = true;
                out.why = "arithmetic command";
                return out;
            }
            ++groups;
            continue;   // a subshell: its commands are flattened into the line
        }
        if (t.op == ")") {
            cur_grouped = true;   // the command it closes was inside
            finish();
            if (groups > 0) --groups;
            closed = true;
            continue;   // what follows `)` is preceded by the operator after it
        }
        finish();   // ; && || and anything else that ends a command
        before = t.op;
        closed = false;
    }
    finish();
    return out;
}

}  // namespace curblane::detail
