// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "code_classify.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "shell_classify_internal.h"
#include "shell_parse.h"

namespace curblane::detail {

namespace {

using C = ShellClass;

constexpr std::size_t kMaxCode = 32 * 1024;   // longer is not read: arbitrary code
constexpr std::size_t kMaxTokens = 20000;
constexpr int kMaxDepth = 64;                   // nesting of brackets and of the expression reader

// --- tokens -----------------------------------------------------------------------------------------------------------

struct Tok {
    enum Kind { kName, kString, kNumber, kOp } kind = kOp;
    std::string text;    // a string's value, decoded; an operator's characters
    bool known = true;   // a string whose value is fully known (no interpolation, no escape left undecoded)
    int indent = -1;     // the first token on its physical line: that line's indentation (Python blocks)
    int depth = 0;       // brackets open around it
    bool newline = false;   // a `;` the lexer made for the end of a line
};

void AppendUtf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) out.push_back(static_cast<char>(cp));
    else if (cp < 0x800) { out.push_back(static_cast<char>(0xC0 | (cp >> 6))); out.push_back(static_cast<char>(0x80 | (cp & 0x3F))); }
    else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool IsHex(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }
bool IsNameStart(char c, bool js) {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_' || (js && c == '$') || static_cast<unsigned char>(c) >= 0x80;
}
bool IsNameChar(char c, bool js) { return IsNameStart(c, js) || std::isdigit(static_cast<unsigned char>(c)); }

class Lexer {
public:
    Lexer(const std::string& s, bool js) : s_(s), js_(js) {}

    bool ok = true;
    bool odd_name = false;   // a name with non-ASCII letters, or an escape outside a string
    std::vector<Tok> out;

    void Run() {
        while (i_ < s_.size() && ok) {
            if (out.size() > kMaxTokens) { ok = false; return; }
            const char c = s_[i_];
            tok_start_ = i_;
            if (c == '\n') {
                if (depth_ == 0) Sep(true);
                ++i_;
                line_start_ = true;
                line_begin_ = i_;
                continue;
            }
            if (std::isspace(static_cast<unsigned char>(c))) { ++i_; continue; }
            if (!js_ && c == '\\' && i_ + 1 < s_.size() && (s_[i_ + 1] == '\n' || s_[i_ + 1] == '\r')) { i_ += 2; continue; }
            if (!js_ && c == '#') { while (i_ < s_.size() && s_[i_] != '\n') ++i_; continue; }
            if (js_ && c == '/' && i_ + 1 < s_.size() && s_[i_ + 1] == '/') { while (i_ < s_.size() && s_[i_] != '\n') ++i_; continue; }
            if (js_ && c == '/' && i_ + 1 < s_.size() && s_[i_ + 1] == '*') {
                const std::size_t e = s_.find("*/", i_ + 2);
                if (e == std::string::npos) { ok = false; return; }
                i_ = e + 2;
                continue;
            }
            if (js_ && c == '/' && RegexAllowed()) { ReadRegex(); continue; }
            // optional chaining: `a?.b` is `a.b`, `f?.(x)` and `a?.[k]` are `f(x)` and `a[k]`
            if (js_ && c == '?' && i_ + 1 < s_.size() && s_[i_ + 1] == '.' &&
                !(i_ + 2 < s_.size() && std::isdigit(static_cast<unsigned char>(s_[i_ + 2])))) {
                if (i_ + 2 < s_.size() && (s_[i_ + 2] == '(' || s_[i_ + 2] == '[')) i_ += 2;
                else { Push(Tok::kOp, "."); i_ += 2; }
                continue;
            }
            if (c == '"' || c == '\'' || (js_ && c == '`')) { ReadString(i_, false, false); continue; }
            if (!js_ && IsNameStart(c, false)) {
                // a string prefix: r, b, u, f and their pairs
                std::size_t k = i_;
                while (k < s_.size() && k - i_ < 2 && std::strchr("rRbBuUfF", s_[k]) != nullptr) ++k;
                if (k > i_ && k < s_.size() && (s_[k] == '"' || s_[k] == '\'')) {
                    const std::string prefix = s_.substr(i_, k - i_);
                    const bool raw = prefix.find_first_of("rR") != std::string::npos;
                    const bool fmt = prefix.find_first_of("fF") != std::string::npos;
                    i_ = k;
                    ReadString(k, raw, fmt);
                    continue;
                }
            }
            if (IsNameStart(c, js_)) {
                const std::size_t b = i_;
                while (i_ < s_.size() && IsNameChar(s_[i_], js_)) ++i_;
                std::string name = s_.substr(b, i_ - b);
                // Python folds look-alike letters (NFKC: a fullwidth `ｅｘｅｃ` is `exec`); JavaScript spells letters
                // as escapes. A name that is not plain ASCII is not followed.
                if (std::any_of(name.begin(), name.end(), [](char x) { return static_cast<unsigned char>(x) >= 0x80; }))
                    odd_name = true;
                Push(Tok::kName, std::move(name));
                continue;
            }
            if (c == '\\') { odd_name = true; ++i_; continue; }   // an escape outside a string: `eval`
            if (std::isdigit(static_cast<unsigned char>(c))) {
                const std::size_t b = i_;
                while (i_ < s_.size() && (std::isalnum(static_cast<unsigned char>(s_[i_])) || s_[i_] == '_' || s_[i_] == '.')) ++i_;
                Push(Tok::kNumber, s_.substr(b, i_ - b));
                continue;
            }
            if (c == ';') { Sep(); ++i_; continue; }
            if (c == '(' || c == '[' || c == '{') {
                if (++depth_ > kMaxDepth) { ok = false; return; }
            } else if (c == ')' || c == ']' || c == '}') {
                if (depth_ > 0) --depth_;
            }
            if (js_ && c == '=' && i_ + 1 < s_.size() && s_[i_ + 1] == '>') { Push(Tok::kOp, "=>"); i_ += 2; continue; }
            if (c == '=' && i_ + 1 < s_.size() && s_[i_ + 1] == '=') {   // comparison, not assignment
                std::size_t k = i_;
                while (k < s_.size() && s_[k] == '=') ++k;
                Push(Tok::kOp, "==");
                i_ = k;
                continue;
            }
            if ((c == '!' || c == '<' || c == '>') && i_ + 1 < s_.size() && s_[i_ + 1] == '=') {
                Push(Tok::kOp, std::string(1, c) + "=");
                i_ += 2;
                if (i_ < s_.size() && s_[i_] == '=') ++i_;
                continue;
            }
            Push(Tok::kOp, std::string(1, c));
            ++i_;
        }
    }

private:
    void Push(Tok::Kind k, std::string text, bool known = true) {
        Tok t;
        t.kind = k;
        t.text = std::move(text);
        t.known = known;
        t.depth = depth_;
        if (line_start_) {
            t.indent = static_cast<int>(tok_start_ >= line_begin_ ? tok_start_ - line_begin_ : 0);
            line_start_ = false;
        }
        out.push_back(std::move(t));
    }
    void Sep(bool newline = false) {
        if (out.empty()) return;
        if (out.back().kind == Tok::kOp && out.back().text == ";") { out.back().newline = out.back().newline || newline; return; }
        const bool start = line_start_;
        line_start_ = false;   // a separator is not the first token of the next line
        Push(Tok::kOp, ";");
        line_start_ = start;
        out.back().newline = newline;
        out.back().indent = -1;
    }

    // JavaScript: a `/` starts a regular expression where an operand may begin
    bool RegexAllowed() const {
        if (out.empty()) return true;
        const Tok& p = out.back();
        if (p.kind == Tok::kName) {
            static const std::set<std::string> kWords = {"return", "typeof", "case", "do", "else", "in", "of", "new",
                                                         "delete", "void", "throw", "instanceof", "yield", "await"};
            return kWords.count(p.text) > 0;
        }
        if (p.kind != Tok::kOp) return false;
        return p.text != ")" && p.text != "]" && p.text != "}";
    }

    void ReadRegex() {
        ++i_;
        bool in_class = false;
        while (i_ < s_.size()) {
            const char c = s_[i_];
            if (c == '\\') { i_ += 2; continue; }
            if (c == '\n') { ok = false; return; }
            if (c == '[') in_class = true;
            else if (c == ']') in_class = false;
            else if (c == '/' && !in_class) break;
            ++i_;
        }
        if (i_ >= s_.size()) { ok = false; return; }
        ++i_;
        while (i_ < s_.size() && std::isalpha(static_cast<unsigned char>(s_[i_]))) ++i_;
        Push(Tok::kOp, "/regex/");
    }

    // A string literal at `start`; `raw` keeps backslashes, `fmt` marks an f-string with a `{...}` part unknown.
    void ReadString(std::size_t start, bool raw, bool fmt) {
        const char q = s_[start];
        bool triple = !js_ && start + 2 < s_.size() && s_[start + 1] == q && s_[start + 2] == q;
        std::size_t k = start + (triple ? 3 : 1);
        std::string val;
        bool known = true;
        int template_depth = 0;
        while (k < s_.size()) {
            const char c = s_[k];
            if (q == '`' && c == '$' && k + 1 < s_.size() && s_[k + 1] == '{') { known = false; template_depth = 1; k += 2;
                while (k < s_.size() && template_depth > 0) {   // the interpolated expression: skipped, its value unknown
                    if (s_[k] == '{') ++template_depth;
                    else if (s_[k] == '}') --template_depth;
                    ++k;
                }
                continue;
            }
            if (fmt && c == '{') {
                if (k + 1 < s_.size() && s_[k + 1] == '{') { val.push_back('{'); k += 2; continue; }
                known = false;
                ++k;
                continue;
            }
            if (triple) {
                if (c == q && k + 2 < s_.size() && s_[k + 1] == q && s_[k + 2] == q) { k += 3; break; }
            } else if (c == q) {
                ++k;
                Push(Tok::kString, std::move(val), known);
                i_ = k;
                return;
            } else if (c == '\n' && q != '`') {
                ok = false;
                return;
            }
            if (c == '\\' && !raw && k + 1 < s_.size()) {
                const char n = s_[k + 1];
                k += 2;
                switch (n) {
                    case 'n': val.push_back('\n'); break;
                    case 't': val.push_back('\t'); break;
                    case 'r': val.push_back('\r'); break;
                    case '0': val.push_back('\0'); break;
                    case '\\': case '\'': case '"': case '`': case '$': case '/': val.push_back(n); break;
                    case '\n': break;
                    case 'x':
                        if (k + 1 < s_.size() && IsHex(s_[k]) && IsHex(s_[k + 1])) {
                            AppendUtf8(val, static_cast<std::uint32_t>(std::stoul(s_.substr(k, 2), nullptr, 16)));
                            k += 2;
                        } else known = false;
                        break;
                    case 'u':
                        if (k + 3 < s_.size() && IsHex(s_[k]) && IsHex(s_[k + 1]) && IsHex(s_[k + 2]) && IsHex(s_[k + 3])) {
                            AppendUtf8(val, static_cast<std::uint32_t>(std::stoul(s_.substr(k, 4), nullptr, 16)));
                            k += 4;
                        } else known = false;
                        break;
                    default: known = false; val.push_back(n); break;   // \N{...}, octal, \U: not decoded
                }
                continue;
            }
            val.push_back(c);
            ++k;
        }
        if (triple && k <= s_.size() && k >= 3 && s_.compare(k - 3, 3, std::string(3, q)) == 0) {
            Push(Tok::kString, std::move(val), known);
            i_ = k;
            return;
        }
        ok = false;   // unterminated
    }

    const std::string& s_;
    bool js_;
    std::size_t i_ = 0;
    int depth_ = 0;
    std::size_t tok_start_ = 0;
    std::size_t line_begin_ = 0;
    bool line_start_ = true;
};

// --- values ---------------------------------------------------------------------------------------------------------

// What an expression is, as far as the reader follows it: a module or one of its members (`os.path.join`), a known
// string or path (`*` stands for a file name only known at run time), a list of such, or nothing it can tell.
struct Value {
    // kParam: a parameter of a helper function the reader follows to its call sites (fn, index)
    enum Kind { kUnknown, kModule, kStr, kList, kParam } kind = kUnknown;
    std::string text;   // the qualified name of a module member, or the string
    std::size_t fn = 0, param = 0;
    static Value Unknown() { return {}; }
    static Value Module(std::string q) { Value v; v.kind = kModule; v.text = std::move(q); return v; }
    static Value Str(std::string s) { Value v; v.kind = kStr; v.text = std::move(s); return v; }
    static Value List(std::string elem) { Value v; v.kind = kList; v.text = std::move(elem); return v; }
    static Value Param(std::size_t f, std::size_t p) { Value v; v.kind = kParam; v.fn = f; v.param = p; return v; }
};

bool IsAbsolute(const std::string& p) {
    return !p.empty() && (p[0] == '/' || p[0] == '~' || p[0] == '\\' ||
                          (p.size() > 1 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':'));
}

std::string JoinPath(const std::string& a, const std::string& b) {
    if (IsAbsolute(b) || a.empty() || a == ".") return b;
    if (b.empty() || b == ".") return a;
    return a.back() == '/' ? a + b : a + "/" + b;
}

std::string DirName(const std::string& p) {
    // the parent of the working directory, or of a path that already climbs, is above the tree
    if (p.empty() || p == ".") return "..";
    if (p == ".." || (p.size() > 2 && p.compare(p.size() - 3, 3, "/..") == 0)) return p + "/..";
    const std::size_t s = p.rfind('/');
    if (s == std::string::npos) return ".";
    return s == 0 ? "/" : p.substr(0, s);
}

// A string that names a credential store, even as a fragment of a path built at run time (`f"{home}/.ssh/id_rsa"`,
// `os.path.join(home, ".aws/credentials")`).
bool CredentialMarker(const std::string& text) {
    if (text.size() > 4096) return false;
    std::string t = text;
    for (char& c : t) c = c == '\\' ? '/' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    static const char* const kExact[] = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".env", ".netrc", "_netrc",
                                         ".git-credentials", ".password-store", ".pypirc", "id_rsa", "id_ed25519",
                                         "id_ecdsa", "id_dsa"};
    for (const char* e : kExact)
        if (t == e) return true;
    if (t.rfind(".env.", 0) == 0 && t != ".env.example" && t != ".env.sample" && t != ".env.template" && t != ".env.dist")
        return true;
    static const char* const kParts[] = {".aws/credentials", ".aws/sso", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
                                         ".netrc", ".git-credentials", ".gnupg/", "/etc/shadow", "/etc/gshadow",
                                         ".kube/config", ".docker/config.json", ".pypirc", "/environ",
                                         ".password-store", ".config/gh/hosts", ".config/gcloud", ".azure/"};
    for (const char* p : kParts)
        if (t.find(p) != std::string::npos) return true;
    // ~/.ssh/<anything but the public half, known_hosts, authorized_keys or config>
    for (std::size_t at = t.find(".ssh/"); at != std::string::npos; at = t.find(".ssh/", at + 1)) {
        const std::string rest = t.substr(at + 5);
        if (rest.empty() || rest.rfind("known_hosts", 0) == 0 || rest.rfind("authorized_keys", 0) == 0 ||
            rest.rfind("config", 0) == 0 || (rest.size() > 4 && rest.find(".pub") != std::string::npos))
            continue;
        return true;
    }
    return false;
}

// --- the reader -------------------------------------------------------------------------------------------------------

class Reader {
public:
    Reader(std::vector<Tok> toks, bool js, std::string who) : t_(std::move(toks)), js_(js), who_(std::move(who)) {}

    ShellVerdict Run() {
        Imports();
        Functions();
        Bindings();
        Rebindings();   // after: an unclear rebinding overrides a clear one, whichever comes first in the text
        Uses();
        ResolveCalls();
        return v_;
    }

private:
    // --- helpers over tokens
    bool Op(std::size_t i, const char* s) const { return i < t_.size() && t_[i].kind == Tok::kOp && t_[i].text == s; }
    bool Name(std::size_t i, const char* s) const { return i < t_.size() && t_[i].kind == Tok::kName && t_[i].text == s; }
    bool IsName(std::size_t i) const { return i < t_.size() && t_[i].kind == Tok::kName; }
    bool StatementStart(std::size_t i) const {
        if (i == 0) return true;
        const Tok& p = t_[i - 1];
        if (p.kind != Tok::kOp) return false;
        return p.text == ";" || (!js_ && p.text == ":") || (js_ && (p.text == "{" || p.text == "}"));
    }
    // the index of the bracket closing the one at `open`, or t_.size()
    std::size_t Close(std::size_t open) const {
        int d = 0;
        for (std::size_t k = open; k < t_.size(); ++k) {
            if (t_[k].kind != Tok::kOp) continue;
            const std::string& x = t_[k].text;
            if (x == "(" || x == "[" || x == "{") ++d;
            else if (x == ")" || x == "]" || x == "}") { if (--d == 0) return k; }
        }
        return t_.size();
    }
    // the index of the bracket opening the one at `close`, or npos
    std::size_t Open(std::size_t close) const {
        int d = 0;
        for (std::size_t k = close + 1; k-- > 0;) {
            if (t_[k].kind != Tok::kOp) continue;
            const std::string& x = t_[k].text;
            if (x == ")" || x == "]" || x == "}") ++d;
            else if (x == "(" || x == "[" || x == "{") { if (--d == 0) return k; }
        }
        return std::string::npos;
    }
    // the end of an expression starting at `b`: the first `;`, or `,` / closing bracket at its own level, or one of
    // `stops` (names) at its own level
    std::size_t ExprEnd(std::size_t b, std::initializer_list<const char*> stops = {}) const {
        int d = 0;
        for (std::size_t k = b; k < t_.size(); ++k) {
            const Tok& x = t_[k];
            if (x.kind == Tok::kOp) {
                if (x.text == "(" || x.text == "[" || x.text == "{") ++d;
                else if (x.text == ")" || x.text == "]" || x.text == "}") { if (d == 0) return k; --d; }
                else if (d == 0 && (x.text == ";" || x.text == ",")) return k;
                else if (d == 0 && !js_ && x.text == ":") return k;
            } else if (d == 0 && x.kind == Tok::kName) {
                for (const char* s : stops) if (x.text == s) return k;
            }
        }
        return t_.size();
    }
    // the arguments of the call whose `(` is at `open`: [begin, end) ranges, and keyword name for `name=value`
    struct Arg { std::size_t b, e; std::string key; };
    std::vector<Arg> Args(std::size_t open) const {
        std::vector<Arg> out;
        const std::size_t close = Close(open);
        std::size_t b = open + 1;
        int d = 0;
        for (std::size_t k = open + 1; k <= close && k < t_.size(); ++k) {
            const Tok& x = t_[k];
            const bool end = k == close;
            if (!end && x.kind == Tok::kOp) {
                if (x.text == "(" || x.text == "[" || x.text == "{") { ++d; continue; }
                if (x.text == ")" || x.text == "]" || x.text == "}") { --d; continue; }
            }
            if (end || (d == 0 && x.kind == Tok::kOp && x.text == ",")) {
                if (k > b) {
                    Arg a{b, k, ""};
                    if (!js_ && k - b >= 3 && IsName(b) && Op(b + 1, "=")) { a.key = t_[b].text; a.b = b + 2; }
                    out.push_back(std::move(a));
                }
                b = k + 1;
            }
        }
        return out;
    }
    const Arg* Positional(const std::vector<Arg>& args, std::size_t n) const {
        std::size_t seen = 0;
        for (const auto& a : args) {
            if (!a.key.empty()) continue;
            if (seen++ == n) return &a;
        }
        return nullptr;
    }
    const Arg* Keyword(const std::vector<Arg>& args, const char* key) const {
        for (const auto& a : args) if (a.key == key) return &a;
        return nullptr;
    }

    void Raise(C c, const std::string& why) { shellc::Raise(v_, c, who_ + ": " + why); }

    // --- modules
    // CODE: running or loading code; NET: the network; KNOWN: modules whose members this reader knows or that only
    // compute. Anything else is a module whose own code runs on import.
    static std::string Root(const std::string& q) { return q.substr(0, q.find('.')); }
    bool Prefixed(const std::string& q, std::initializer_list<const char*> prefixes) const {
        for (const char* p : prefixes) {
            const std::size_t n = std::strlen(p);
            if (q.compare(0, n, p) == 0 && (q.size() == n || q[n] == '.')) return true;
        }
        return false;
    }
    int ModuleKind(const std::string& m) const {   // 0 known, 1 code, 2 network, 3 not known
        if (js_) {
            static const std::set<std::string> kCode = {"child_process", "vm", "worker_threads", "cluster", "module",
                                                        "v8", "inspector", "repl", "wasi"};
            static const std::set<std::string> kNet = {"http", "https", "http2", "net", "dgram", "tls", "dns", "undici"};
            static const std::set<std::string> kKnown = {"fs", "path", "os", "util", "events", "assert", "crypto",
                "string_decoder", "querystring", "url", "zlib", "buffer", "stream", "readline", "timers", "perf_hooks",
                "console", "constants", "punycode"};
            const std::string r = Root(m);
            if (kCode.count(r)) return 1;
            if (kNet.count(r)) return 2;
            if (kKnown.count(r)) return 0;
            return 3;
        }
        if (Prefixed(m, {"subprocess", "pty", "ctypes", "cffi", "importlib", "runpy", "code", "codeop", "multiprocessing",
                         "concurrent", "pickle", "cPickle", "_pickle", "marshal", "shelve", "dill", "imp", "pkgutil",
                         "builtins", "__builtin__", "timeit", "webbrowser", "inspect", "gc", "types", "pdb", "asyncio",
                         "posix", "nt", "_posixsubprocess", "sysconfig", "site", "cProfile", "profile", "trace"}))
            return 1;
        if (Prefixed(m, {"urllib.request", "urllib2", "urllib3", "http.client", "http.server", "http.cookiejar", "requests",
                         "httpx", "aiohttp", "socket", "ssl", "ftplib", "smtplib", "poplib", "imaplib", "nntplib",
                         "telnetlib", "xmlrpc", "socketserver", "websocket", "websockets", "paramiko", "boto3", "botocore"}))
            return 2;
        static const std::set<std::string> kKnown = {"os", "sys", "json", "re", "pathlib", "shutil", "glob", "fnmatch",
            "tempfile", "io", "zipfile", "tarfile", "gzip", "bz2", "lzma", "zlib", "csv", "collections", "itertools",
            "functools", "math", "cmath", "statistics", "datetime", "time", "calendar", "textwrap", "string", "difflib",
            "hashlib", "hmac", "base64", "binascii", "uuid", "random", "secrets", "decimal", "fractions", "typing",
            "dataclasses", "enum", "pprint", "copy", "heapq", "bisect", "operator", "unicodedata", "html", "xml",
            "tomllib", "configparser", "struct", "array", "ast", "tokenize", "keyword", "argparse", "shlex", "locale",
            "platform", "warnings", "contextlib", "abc", "numbers", "weakref", "queue", "threading", "traceback",
            "errno", "stat", "colorsys", "getopt", "gettext", "email", "mimetypes", "ipaddress", "codecs", "fileinput",
            "filecmp", "logging", "urllib", "getpass", "signal", "textwrap", "sqlite3", "__future__", "graphlib"};
        return kKnown.count(Root(m)) ? 0 : 3;
    }
    void CheckModule(const std::string& m) {
        if (m.empty()) return;
        switch (ModuleKind(m)) {
            case 1: Raise(C::kArbitraryCode, "uses " + m + ", which runs or loads code"); break;
            case 2: Raise(C::kEgress, "uses " + m + ", which reaches the network"); break;
            case 3: Raise(C::kArbitraryCode, "imports " + m + ", whose own code runs"); break;
            default: break;
        }
    }
    static std::string NodeModule(std::string m) {
        if (m.rfind("node:", 0) == 0) m = m.substr(5);
        if (m == "fs/promises") m = "fs";
        return m;
    }

    // --- pass 1: imports and requires
    void Imports() {
        for (std::size_t i = 0; i < t_.size(); ++i) {
            if (js_) {
                if (Name(i, "require") && (i == 0 || !Op(i - 1, ".")) && Op(i + 1, "(")) {
                    const std::size_t close = Close(i + 1);
                    if (close == i + 3 && t_[i + 2].kind == Tok::kString && t_[i + 2].known) CheckModule(NodeModule(t_[i + 2].text));
                    else Raise(C::kArbitraryCode, "require of a name only known when it runs");
                }
                if (Name(i, "import") && (i == 0 || !Op(i - 1, "."))) {
                    if (Op(i + 1, "(")) {   // import('m')
                        const std::size_t close = Close(i + 1);
                        if (close == i + 3 && t_[i + 2].kind == Tok::kString && t_[i + 2].known) CheckModule(NodeModule(t_[i + 2].text));
                        else Raise(C::kArbitraryCode, "import of a name only known when it runs");
                        continue;
                    }
                    // import x from 'm' / import {a as b} from 'm' / import * as x from 'm' / import 'm'
                    std::size_t k = i + 1;
                    while (k < t_.size() && !Name(k, "from") && t_[k].kind != Tok::kString && !Op(k, ";")) ++k;
                    if (Name(k, "from")) ++k;
                    if (k < t_.size() && t_[k].kind == Tok::kString) {
                        const std::string m = NodeModule(t_[k].text);
                        CheckModule(m);
                        BindEsm(i + 1, k, m);
                    }
                }
                continue;
            }
            if (!StatementStart(i)) continue;
            if (Name(i, "import")) {
                std::size_t k = i + 1;
                while (k < t_.size() && !Op(k, ";")) {
                    std::string m;
                    while (IsName(k)) { m += t_[k].text; if (Op(k + 1, ".")) { m += "."; k += 2; } else { ++k; break; } }
                    std::string alias = Root(m);
                    std::string target = alias;
                    if (Name(k, "as") && IsName(k + 1)) { alias = t_[k + 1].text; target = m; k += 2; }
                    CheckModule(m);
                    if (!alias.empty()) aliases_[alias] = std::move(target);
                    if (Op(k, ",")) { ++k; continue; }
                    break;
                }
            } else if (Name(i, "from")) {
                std::size_t k = i + 1;
                std::string m;
                if (Op(k, ".")) { Raise(C::kArbitraryCode, "a relative import: a module of the project, whose code runs"); continue; }
                while (IsName(k)) { m += t_[k].text; if (Op(k + 1, ".")) { m += "."; k += 2; } else { ++k; break; } }
                if (!Name(k, "import")) continue;
                ++k;
                if (Op(k, "*")) { CheckModule(m); if (m == "os" || m == "shutil" || m == "sys") Raise(C::kUnknown, "from " + m + " import *"); continue; }
                if (Op(k, "(")) ++k;
                while (IsName(k)) {
                    const std::string name = t_[k].text;
                    std::string alias = name;
                    ++k;
                    if (Name(k, "as") && IsName(k + 1)) { alias = t_[k + 1].text; k += 2; }
                    const std::string q = m + "." + name;
                    // `from urllib import request`: the member is the module that matters
                    CheckModule(ModuleKind(q) != 0 && ModuleKind(q) != 3 ? q : m);
                    aliases_[alias] = q;
                    if (Op(k, ",")) ++k;
                }
            }
        }
    }
    // `import x from 'm'`, `import {a as b, c} from 'm'`, `import * as x from 'm'`
    void BindEsm(std::size_t b, std::size_t e, const std::string& m) {
        for (std::size_t k = b; k < e; ++k) {
            if (Op(k, "*") && Name(k + 1, "as") && IsName(k + 2)) { aliases_[t_[k + 2].text] = m; k += 2; continue; }
            if (Op(k, "{")) {
                const std::size_t close = Close(k);
                for (std::size_t j = k + 1; j < close && j < e; ++j) {
                    if (!IsName(j)) continue;
                    std::string name = t_[j].text, alias = name;
                    if (Name(j + 1, "as") && IsName(j + 2)) { alias = t_[j + 2].text; j += 2; }
                    aliases_[alias] = m + "." + name;
                }
                k = close;
                continue;
            }
            if (IsName(k) && !Name(k, "from")) aliases_[t_[k].text] = m;   // the default export
        }
    }

    // --- helper functions: a path parameter is followed to the call sites
    // `def sub(p, a, b): ... open(p, 'w')` called as `sub('docs/x.md', ...)` writes docs/x.md. Followed only when the
    // function is called directly by its name every time it appears (not handed around, not called as a method, not
    // decorated), takes no `*args` / `**kwargs` / destructured parameters, never rebinds the parameter, and is defined
    // once. Anything else leaves the parameter unknown, as before.
    struct Fn {
        std::string name;
        std::vector<std::string> params;
        std::vector<std::pair<std::size_t, std::size_t>> defaults;   // token range of each default, or {0, 0}
        std::size_t header = 0, body_b = 0, body_e = 0;
        bool followable = true;
        std::set<std::size_t> rebound;   // parameters the body assigns: those are not followed
        std::vector<std::pair<std::size_t, char>> uses;   // (param, 'r' read / 'w' write / 'd' delete)
    };
    std::vector<Fn> fns_;

    // the parameters in the parentheses opening at `open`
    bool Params(std::size_t open, Fn& f) {
        const std::size_t close = Close(open);
        if (close >= t_.size()) return false;
        for (std::size_t k = open + 1; k < close; ++k) {
            if (Op(k, "*") || Op(k, ".") || Op(k, "{") || Op(k, "[")) { f.followable = false; return true; }   // *args, ...rest, destructuring
            if (!IsName(k) || !(Op(k - 1, "(") || Op(k - 1, ","))) continue;
            f.params.push_back(t_[k].text);
            std::pair<std::size_t, std::size_t> def{0, 0};
            if (Op(k + 1, ":") && !js_) {   // an annotation: skip to the default or the next parameter
                std::size_t j = k + 2;
                while (j < close && !Op(j, "=") && !(Op(j, ",") && t_[j].depth == t_[k].depth)) ++j;
                if (Op(j, "=")) def = {j + 1, ExprEnd(j + 1)};
            } else if (Op(k + 1, "=")) {
                def = {k + 2, ExprEnd(k + 2)};
            }
            f.defaults.push_back(def);
        }
        return true;
    }

    void Functions() {
        for (std::size_t i = 0; i < t_.size(); ++i) {
            Fn f;
            if (!js_ && Name(i, "def") && IsName(i + 1) && Op(i + 2, "(")) {
                f.name = t_[i + 1].text;
                f.header = i;
                if (!Params(i + 2, f)) continue;
                std::size_t colon = Close(i + 2) + 1;
                while (colon < t_.size() && !(Op(colon, ":") && t_[colon].depth == t_[i].depth)) ++colon;
                if (colon >= t_.size()) continue;
                // the body: the rest of the line, or the indented block under it
                const bool same_line = colon + 1 < t_.size() && !(Op(colon + 1, ";") && t_[colon + 1].newline);
                f.body_b = colon + 1;
                std::size_t e = f.body_b;
                if (same_line) {
                    while (e < t_.size() && !(Op(e, ";") && t_[e].newline)) ++e;
                } else {
                    int def_indent = t_[i].indent;
                    for (std::size_t k = i; def_indent < 0 && k-- > 0;) {   // `async def`: the line's first token
                        if (t_[k].indent >= 0) def_indent = t_[k].indent;
                        if (Op(k, ";") && t_[k].newline) break;
                    }
                    if (def_indent < 0) { f.followable = false; def_indent = 0; }
                    ++e;   // the newline after the colon
                    while (e < t_.size() && !(t_[e].indent >= 0 && t_[e].indent <= def_indent && t_[e].depth <= t_[i].depth)) ++e;
                }
                f.body_e = e;
                // decorated: the line before the def starts with @
                for (std::size_t k = i; k-- > 0;) {
                    if (Op(k, ";") && t_[k].newline) {
                        std::size_t j = k;
                        while (j-- > 0 && !(Op(j, ";") && t_[j].newline)) if (Op(j, "@") && t_[j].indent >= 0) f.followable = false;
                        break;
                    }
                    if (Op(k, "@")) { f.followable = false; break; }
                }
            } else if (js_ && Name(i, "function") && IsName(i + 1) && Op(i + 2, "(")) {
                f.name = t_[i + 1].text;
                f.header = i;
                if (!Params(i + 2, f)) continue;
                const std::size_t brace = Close(i + 2) + 1;
                if (!Op(brace, "{")) continue;
                f.body_b = brace + 1;
                f.body_e = Close(brace);
            } else if (js_ && (Name(i, "const") || Name(i, "let") || Name(i, "var")) && IsName(i + 1) && Op(i + 2, "=") &&
                       Op(i + 3, "(")) {
                // const NAME = (params) => body
                const std::size_t close = Close(i + 3);
                if (!Op(close + 1, "=>")) continue;
                f.name = t_[i + 1].text;
                f.header = i;
                if (!Params(i + 3, f)) continue;
                f.body_b = close + 2;
                f.body_e = Op(f.body_b, "{") ? Close(f.body_b) : ExprEnd(f.body_b);
            } else {
                continue;
            }
            if (f.body_e > t_.size()) f.body_e = t_.size();
            fns_.push_back(std::move(f));
        }
        // followable: called directly by name everywhere, defined once, its parameters not rebound in its body
        for (auto& f : fns_) {
            const std::size_t own_name = f.header + 1;
            std::size_t defs = 0;
            for (const auto& g : fns_) defs += g.name == f.name;
            if (defs != 1) f.followable = false;
            for (std::size_t k = 0; k < t_.size() && f.followable; ++k) {
                if (t_[k].kind == Tok::kString && t_[k].text == f.name) f.followable = false;   // getattr(x, 'name')
                if (!Name(k, f.name.c_str()) || k == own_name) continue;
                if (k > 0 && Op(k - 1, ".")) f.followable = false;            // obj.name(...): a method
                else if (!Op(k + 1, "(")) f.followable = false;               // handed around, rebound
            }
            for (std::size_t k = f.body_b; k < f.body_e && f.followable; ++k) {
                if (!IsName(k) || (k > 0 && Op(k - 1, "."))) continue;
                const auto pit = std::find(f.params.begin(), f.params.end(), t_[k].text);
                if (pit == f.params.end()) continue;
                std::size_t j = k + 1;
                while (j < t_.size() && t_[j].kind == Tok::kOp && std::string("+-*/%&|^@:<>~").find(t_[j].text) != std::string::npos &&
                       t_[j].text.size() == 1)
                    ++j;
                const bool assigned = Op(j, "=") || Op(j, "<=") || Op(j, ">=");
                const bool target = k > 0 && (Name(k - 1, "as") || Name(k - 1, "for") || Name(k - 1, "global") ||
                                              Name(k - 1, "nonlocal") || Name(k - 1, "del") ||
                                              (Op(k - 1, ",") && InForTarget(k)));
                if ((assigned && !Op(j, "==")) || target) f.rebound.insert(static_cast<std::size_t>(pit - f.params.begin()));
            }
        }
    }
    bool InForTarget(std::size_t k) const {
        for (std::size_t j = k; j-- > 0;) {
            if (Name(j, "for")) return true;
            if (!(IsName(j) || Op(j, ",") || Op(j, "(") || Op(j, ")"))) return false;
            if (j == 0) break;
        }
        return false;
    }
    // the followable function whose parameter `name` is at token `k` (the innermost one)
    bool ParamAt(std::size_t k, const std::string& name, Value* out) const {
        std::size_t best = SIZE_MAX, best_len = SIZE_MAX;
        for (std::size_t f = 0; f < fns_.size(); ++f) {
            const Fn& fn = fns_[f];
            if (k < fn.body_b || k >= fn.body_e) continue;
            const auto it = std::find(fn.params.begin(), fn.params.end(), name);
            if (it == fn.params.end()) continue;
            if (fn.body_e - fn.body_b < best_len) { best = f; best_len = fn.body_e - fn.body_b; }
        }
        if (best == SIZE_MAX) return false;
        const Fn& fn = fns_[best];
        const auto index = static_cast<std::size_t>(std::find(fn.params.begin(), fn.params.end(), name) - fn.params.begin());
        if (!fn.followable || fn.rebound.count(index)) { *out = Value::Unknown(); return true; }
        *out = Value::Param(best, index);
        return true;
    }
    void Use(const Value& p, char kind) {
        auto& uses = fns_[p.fn].uses;
        const std::pair<std::size_t, char> u{p.param, kind};
        if (std::find(uses.begin(), uses.end(), u) == uses.end() && uses.size() < 64) uses.push_back(u);
    }
    // each call to a followed helper does, with its arguments, what the helper does with its parameters; a helper
    // called from another followed helper passes the use on, until nothing new is learned
    void ResolveCalls() {
        std::set<std::tuple<std::size_t, std::size_t, std::size_t, char>> done;   // (fn, call, param, kind)
        for (int round = 0; round < 8; ++round) {
            bool more = false;
            for (std::size_t f = 0; f < fns_.size(); ++f) {
                const Fn& fn = fns_[f];
                if (!fn.followable || fn.uses.empty()) continue;
                const std::size_t own_name = fn.header + 1;
                for (std::size_t k = 0; k < t_.size(); ++k) {
                    if (!Name(k, fn.name.c_str()) || k == own_name || !Op(k + 1, "(")) continue;
                    const auto args = Args(k + 1);
                    bool starred = false;
                    for (const auto& a : args) if (Op(a.b, "*") || Op(a.b, ".")) starred = true;
                    const std::size_t use_count = fn.uses.size();  // Use() may append while this function is read
                    for (std::size_t u = 0; u < use_count; ++u) {
                        const auto& [param, kind] = fn.uses[u];
                        if (!done.insert({f, k, param, kind}).second) continue;
                        more = true;
                        Value v = Value::Unknown();
                        if (!starred) {
                            const Arg* a = Positional(args, param);
                            if (!a) a = Keyword(args, fn.params[param].c_str());
                            if (a) v = Eval(a->b, a->e, 1);
                            else if (fn.defaults[param].second > fn.defaults[param].first)
                                v = Eval(fn.defaults[param].first, fn.defaults[param].second, 1);
                        }
                        if (kind == 'w') WritePath(v);
                        else if (kind == 'd') DeletePath(v);
                        else ReadPath(v);
                    }
                }
            }
            if (!more) break;
        }
    }

    // --- pass 2: what names hold (flow-insensitive: the last binding wins, an unclear one makes the name unknown)
    void Bind(const std::string& name, const Value& v) {
        if (name.empty()) return;
        auto it = vars_.find(name);
        if (it != vars_.end() && (it->second.kind != v.kind || it->second.text != v.text)) {
            // two different bindings: keep it only if both are paths under the same known prefix is not worth
            // following; the name is unknown
            it->second = Value::Unknown();
            return;
        }
        vars_[name] = v;
    }
    // JavaScript: `NAME =` at `i` is a later declarator of a `const|let|var` statement (`const a = 1, b = 2`)
    bool Declarator(std::size_t i) const {
        if (!js_ || i == 0 || !Op(i - 1, ",")) return false;
        int d = 0;
        for (std::size_t k = i - 1; k-- > 0;) {
            if (t_[k].kind == Tok::kOp) {
                const std::string& x = t_[k].text;
                if (x == ")" || x == "]" || x == "}") ++d;
                else if (x == "(" || x == "[" || x == "{") { if (d == 0) return false; --d; }
                else if (x == ";" && d == 0) return false;
            } else if (d == 0 && (Name(k, "const") || Name(k, "let") || Name(k, "var"))) {
                return StatementStart(k) || (k > 0 && Op(k - 1, "("));
            }
            if (k == 0) break;
        }
        return false;
    }

    // every plain name in [b, e) (not an attribute) is rebound to something this reader does not follow
    void Unbind(std::size_t b, std::size_t e) {
        for (std::size_t k = b; k < e && k < t_.size(); ++k)
            if (IsName(k) && !(k > 0 && Op(k - 1, "."))) Bind(t_[k].text, Value::Unknown());
    }
    // Names rebound in ways the simple forms below do not read: augmented and tuple assignment, the walrus, function
    // and lambda parameters, `with ... as`, `except ... as`, JavaScript destructuring and arrow parameters. Each makes
    // the name unknown, so an earlier binding to a known path no longer stands for it.
    void Rebindings() {
        static const std::set<std::string> kAug = {"+", "-", "*", "/", "%", "&", "|", "^", "@", ":", "<", ">", "~"};
        for (std::size_t i = 0; i < t_.size(); ++i) {
            if (IsName(i) && !(i > 0 && Op(i - 1, "."))) {
                std::size_t k = i + 1;
                while (k < t_.size() && t_[k].kind == Tok::kOp && kAug.count(t_[k].text)) ++k;
                if (k > i + 1 && (Op(k, "=") || Op(k, "<=") || Op(k, ">="))) Bind(t_[i].text, Value::Unknown());
            }
            // a statement whose target is not one plain name: `a, b = ...`, `x[0] = ...` (the names in it)
            if (StatementStart(i) && !Name(i, "const") && !Name(i, "let") && !Name(i, "var")) {
                int d = 0;
                std::size_t eq = std::string::npos;
                for (std::size_t k = i; k < t_.size(); ++k) {
                    if (t_[k].kind == Tok::kOp) {
                        const std::string& x = t_[k].text;
                        if (x == "(" || x == "[" || x == "{") ++d;
                        else if (x == ")" || x == "]" || x == "}") { if (--d < 0) break; }
                        else if (x == ";") break;
                        else if (d == 0 && x == "=") { eq = k; break; }
                        else if (d == 0 && (x == "=>" || (!js_ && x == ":"))) break;
                    }
                }
                if (eq != std::string::npos && !(eq == i + 1 && IsName(i))) Unbind(i, eq);
            }
            // a lambda's parameters (a def's are scoped by the function table: ParamAt)
            if (!js_ && Name(i, "lambda")) {
                std::size_t e = i + 1;
                while (e < t_.size() && !Op(e, ":") && !Op(e, ";")) ++e;
                Unbind(i + 1, e);
            }
            if (!js_ && Name(i, "as") && IsName(i + 1)) Bind(t_[i + 1].text, Value::Unknown());
            if (js_ && (Name(i, "const") || Name(i, "let") || Name(i, "var")) && (Op(i + 1, "[") || Op(i + 1, "{")))
                Unbind(i + 2, Close(i + 1));
            // an anonymous function's or an arrow's parameters (a named one's are scoped by the function table)
            if (js_ && Name(i, "function") && Op(i + 1, "(")) Unbind(i + 2, Close(i + 1));
            if (js_ && Op(i, "=>")) {
                if (i > 0 && IsName(i - 1)) Bind(t_[i - 1].text, Value::Unknown());
                else if (i > 0 && Op(i - 1, ")")) {
                    const std::size_t o = Open(i - 1);
                    const bool named = o != std::string::npos && o >= 3 && Op(o - 1, "=") && IsName(o - 2) &&
                                       (Name(o - 3, "const") || Name(o - 3, "let") || Name(o - 3, "var"));
                    if (o != std::string::npos && !named) Unbind(o + 1, i - 1);
                }
            }
            if (js_ && Name(i, "catch") && Op(i + 1, "(")) Unbind(i + 2, Close(i + 1));
            // JavaScript: an assignment inside an expression (`f(p = '/etc/x')`)
            if (js_ && IsName(i) && Op(i + 1, "=") && !StatementStart(i) && !Declarator(i) &&
                !(i > 0 && (Name(i - 1, "const") || Name(i - 1, "let") || Name(i - 1, "var"))))
                Bind(t_[i].text, Value::Unknown());
            // Python's walrus inside an expression
            if (!js_ && IsName(i) && Op(i + 1, ":") && Op(i + 2, "=")) Bind(t_[i].text, Value::Unknown());
        }
    }

    void Bindings() {
        for (std::size_t i = 0; i < t_.size(); ++i) {
            // Python `NAME = expr`, JavaScript `[const|let|var] NAME = expr`
            std::size_t n = i;
            if (js_ && (Name(i, "const") || Name(i, "let") || Name(i, "var"))) n = i + 1;
            if (IsName(n) && Op(n + 1, "=") && (StatementStart(i) || (js_ && n == i + 1) || Declarator(n))) {
                const std::size_t b = n + 2;
                const std::size_t e = ExprEnd(b);
                const Value val = Eval(b, e, 0);
                if (val.kind == Value::kModule && !IsCall(b, e)) aliases_[t_[n].text] = val.text, ModuleAsValue(val.text);
                else Bind(t_[n].text, val);
                continue;
            }
            // JavaScript `const {a, b: c} = require('m')`
            if (js_ && (Name(i, "const") || Name(i, "let") || Name(i, "var")) && Op(i + 1, "{")) {
                const std::size_t close = Close(i + 1);
                if (Op(close + 1, "=")) {
                    const Value src = Eval(close + 2, ExprEnd(close + 2), 0);
                    for (std::size_t j = i + 2; j < close; ++j) {
                        if (!IsName(j)) continue;
                        std::string key = t_[j].text, alias = key;
                        if (Op(j + 1, ":") && IsName(j + 2)) { alias = t_[j + 2].text; j += 2; }
                        if (src.kind == Value::kModule) aliases_[alias] = src.text + "." + key;
                        else Bind(alias, Value::Unknown());
                    }
                }
                continue;
            }
            // Python `for a, b in expr`; JavaScript `for (const x of expr)`
            if (!js_ && Name(i, "for")) {
                std::size_t k = i + 1;
                std::vector<std::string> targets;
                while (k < t_.size() && !Name(k, "in")) {
                    if (IsName(k)) targets.push_back(t_[k].text);
                    else if (!Op(k, ",") && !Op(k, "(") && !Op(k, ")")) break;
                    ++k;
                }
                if (!Name(k, "in")) continue;
                const std::size_t e = ExprEnd(k + 1, {"if", "for"});
                BindLoop(targets, k + 1, e);
                continue;
            }
            if (js_ && Name(i, "for") && Op(i + 1, "(")) {
                std::size_t k = i + 2;
                if (Name(k, "const") || Name(k, "let") || Name(k, "var")) ++k;
                if (IsName(k) && Name(k + 1, "of")) {
                    const std::size_t close = Close(i + 1);
                    BindLoop({t_[k].text}, k + 2, close);
                }
            }
        }
    }
    void BindLoop(const std::vector<std::string>& targets, std::size_t b, std::size_t e) {
        // os.walk(D): root under D, then the names in it
        if (!js_ && targets.size() == 3) {
            const Value it = Eval(b, e, 0);
            if (it.kind == Value::kList && it.text.rfind("walk:", 0) == 0) {
                const std::string d = it.text.substr(5);
                Bind(targets[0], Value::Str(JoinPath(d, "*")));
                Bind(targets[1], Value::List("*"));
                Bind(targets[2], Value::List("*"));
                return;
            }
        }
        const Value it = Eval(b, e, 0);
        for (const auto& name : targets)
            Bind(name, targets.size() == 1 && it.kind == Value::kList && it.text.rfind("walk:", 0) != 0 ? Value::Str(it.text)
                                                                                                       : Value::Unknown());
    }
    bool IsCall(std::size_t b, std::size_t e) const { return e > b && Op(e - 1, ")"); }
    void ModuleAsValue(const std::string& q) {
        // a module handed to a name runs whatever is later called on it under another name
        if (ModuleKind(q) != 0 || q.find('.') == std::string::npos) Raise(C::kArbitraryCode, "passes the module " + q + " around under another name");
    }

    // --- expressions
    // [b, e): `a + b` concatenates, `a / b` (Python) joins paths, otherwise a postfix expression
    Value Eval(std::size_t b, std::size_t e, int depth) {
        if (b >= e || depth > kMaxDepth) return Value::Unknown();
        // the lowest operator at this level decides
        for (const char* op : {"+", "/"}) {
            if (js_ && std::string(op) == "/") continue;
            std::vector<std::size_t> cuts;
            int d = 0;
            for (std::size_t k = b; k < e; ++k) {
                if (t_[k].kind != Tok::kOp) {
                    if (d == 0 && t_[k].kind == Tok::kName && !js_ &&
                        (t_[k].text == "if" || t_[k].text == "else" || t_[k].text == "or" || t_[k].text == "and" ||
                         t_[k].text == "for" || t_[k].text == "lambda" || t_[k].text == "not"))
                        return Value::Unknown();
                    continue;
                }
                const std::string& x = t_[k].text;
                if (x == "(" || x == "[" || x == "{") ++d;
                else if (x == ")" || x == "]" || x == "}") --d;
                else if (d == 0 && (x == "?" || x == "|" || x == "&" || x == "%" || x == "*" || x == "-" || x == "<" ||
                                    x == ">" || x == "==" || x == "!=" || x == "<=" || x == ">="))
                    return Value::Unknown();
                else if (d == 0 && x == op && k > b) cuts.push_back(k);
            }
            if (cuts.empty()) continue;
            std::string acc;
            std::size_t from = b;
            cuts.push_back(e);
            for (std::size_t c = 0; c < cuts.size(); ++c) {
                const Value part = Eval(from, cuts[c], depth + 1);
                if (part.kind != Value::kStr) return Value::Unknown();
                acc = c == 0 ? part.text : (std::string(op) == "+" ? acc + part.text : JoinPath(acc, part.text));
                from = cuts[c] + 1;
            }
            return Value::Str(std::move(acc));
        }
        return Postfix(b, e, depth);
    }

    Value Postfix(std::size_t b, std::size_t e, int depth) {
        Value v;
        std::size_t k = b;
        if (t_[k].kind == Tok::kString) {
            v = t_[k].known ? Value::Str(t_[k].text) : Value::Unknown();
            ++k;
        } else if (Op(k, "(")) {
            const std::size_t close = Close(k);
            if (close >= e) return Value::Unknown();
            v = Eval(k + 1, close, depth + 1);
            k = close + 1;
        } else if (IsName(k)) {
            const std::string& n = t_[k].text;
            if (n == "new" && js_) { ++k; if (!IsName(k)) return Value::Unknown(); }
            const std::string& name = t_[k].text;
            Value param;
            if (ParamAt(k, name, &param))
                v = std::move(param);
            else if (auto a = aliases_.find(name); a != aliases_.end()) v = Value::Module(a->second);
            else if (auto x = vars_.find(name); x != vars_.end()) v = x->second;
            else if (js_ && (name == "require" || name == "process" || name == "JSON" || name == "Math" || name == "console"))
                v = Value::Module(name);
            else if (!js_ && name == "open") v = Value::Module("open");
            else v = Value::Unknown();
            ++k;
        } else {
            return Value::Unknown();
        }
        while (k < e) {
            if (Op(k, ".") && IsName(k + 1)) {
                const std::string& m = t_[k + 1].text;
                if (v.kind == Value::kModule) v = Value::Module(v.text + "." + m);
                else if (v.kind == Value::kStr && k + 2 < e && Op(k + 2, "(")) {
                    const std::size_t close = Close(k + 2);
                    v = PathMethod(v, m, k + 2);
                    k = close + 1;
                    continue;
                } else if (v.kind == Value::kStr && m == "parent") v = Value::Str(DirName(v.text));
                else v = Value::Unknown();
                k += 2;
                continue;
            }
            if (Op(k, "(")) {
                const std::size_t close = Close(k);
                v = v.kind == Value::kModule ? CallValue(v.text, k) : Value::Unknown();
                k = close + 1;
                continue;
            }
            if (Op(k, "[")) { v = Value::Unknown(); k = Close(k) + 1; continue; }
            return Value::Unknown();
        }
        return v;
    }

    // what a call to a module member returns, as far as paths go
    Value CallValue(const std::string& q, std::size_t open) {
        const auto args = Args(open);
        const auto arg = [&](std::size_t n) -> Value {
            const Arg* a = Positional(args, n);
            return a ? Eval(a->b, a->e, 1) : Value::Unknown();
        };
        if (js_ && q == "require") {
            const Value m = arg(0);
            return m.kind == Value::kStr ? Value::Module(NodeModule(m.text)) : Value::Unknown();
        }
        static const std::set<std::string> kPathTypes = {"pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath",
                                                         "pathlib.WindowsPath", "pathlib.PurePosixPath", "pathlib.PureWindowsPath"};
        if (kPathTypes.count(q)) {
            if (args.empty()) return Value::Str(".");
            if (args.size() == 1 && arg(0).kind == Value::kParam) return arg(0);   // Path(p): the parameter's path
            std::string acc;
            for (std::size_t n = 0; n < args.size(); ++n) {
                const Value p = arg(n);
                if (p.kind != Value::kStr) return Value::Unknown();
                acc = n == 0 ? p.text : JoinPath(acc, p.text);
            }
            return Value::Str(std::move(acc));
        }
        for (const auto& t : kPathTypes) {
            if (q == t + ".home") return Value::Str("~");
            if (q == t + ".cwd") return Value::Str(".");
        }
        if (q == "os.homedir" || (q == "os.path.expanduser" && args.empty())) return Value::Str("~");
        if (q == "os.path.expanduser" || q == "os.path.abspath" || q == "os.path.realpath" || q == "os.path.normpath" ||
            q == "path.normalize") {
            const Value p = arg(0);
            return p.kind == Value::kStr || p.kind == Value::kParam ? p : Value::Unknown();
        }
        if (q == "os.getcwd" || q == "process.cwd") return Value::Str(".");
        if (q == "os.path.dirname" || q == "path.dirname") {
            const Value p = arg(0);
            return p.kind == Value::kStr ? Value::Str(DirName(p.text)) : Value::Unknown();
        }
        if (q == "os.path.join" || q == "path.join" || q == "path.resolve" || q == "path.posix.join") {
            std::string acc;
            for (std::size_t n = 0; n < args.size(); ++n) {
                const Value p = arg(n);
                if (p.kind != Value::kStr) return Value::Unknown();
                acc = n == 0 ? p.text : JoinPath(acc, p.text);
            }
            return args.empty() ? Value::Unknown() : Value::Str(std::move(acc));
        }
        // listings: names in a directory, paths matching a pattern, the tree under a directory
        if (q == "os.listdir" || q == "fs.readdirSync" || q == "fs.readdir") return Value::List("*");
        if (q == "glob.glob" || q == "glob.iglob") {
            const Value p = arg(0);
            return p.kind == Value::kStr ? Value::List(p.text) : Value::Unknown();
        }
        if (q == "os.walk") {
            const Value p = arg(0);
            return p.kind == Value::kStr ? Value::List("walk:" + p.text) : Value::Unknown();
        }
        return Value::Unknown();
    }

    // a pathlib method on a known path, as a value
    Value PathMethod(const Value& p, const std::string& m, std::size_t open) {
        if (m == "resolve" || m == "absolute" || m == "expanduser") return p;
        if (m == "joinpath") {
            std::string acc = p.text;
            for (const auto& a : Args(open)) {
                const Value x = Eval(a.b, a.e, 1);
                if (x.kind != Value::kStr) return Value::Unknown();
                acc = JoinPath(acc, x.text);
            }
            return Value::Str(std::move(acc));
        }
        if (m == "with_suffix" || m == "with_name" || m == "with_stem") return Value::Str(JoinPath(DirName(p.text), "*"));
        if (m == "rglob" || m == "glob" || m == "iterdir") return Value::List(JoinPath(p.text, "*"));
        return Value::Unknown();
    }

    // --- pass 3: what the program does
    void Uses() {
        for (std::size_t i = 0; i < t_.size(); ++i) {
            const Tok& x = t_[i];
            if (x.kind == Tok::kName) Name_(i);
            if (x.kind == Tok::kOp && x.text == "(" && i > 0) Call(i);
            if (js_ && x.kind == Tok::kOp && x.text == "[" && i > 0 && IsName(i - 1)) {
                static const std::set<std::string> kGlobals = {"global", "globalThis", "window", "self", "process",
                                                               "require", "module", "exports", "Reflect"};
                if (kGlobals.count(t_[i - 1].text) && (i < 2 || !Op(i - 2, ".")))
                    Raise(C::kArbitraryCode, "computed access on " + t_[i - 1].text);
            }
            if (x.kind == Tok::kString && x.text.size() < 4096) {
                // a string naming a credential store, wherever it is used, also as a fragment of a path built at run
                // time
                ShellWord w;
                w.text = x.text;
                const bool pathlike = x.known && x.text.find('\n') == std::string::npos &&
                                      (x.text.find('/') != std::string::npos || x.text.find('\\') != std::string::npos);
                if (CredentialMarker(x.text) || (pathlike && !shellc::CredentialPath(w).empty()))
                    Raise(C::kPrivilege, "names a credential store (" + x.text.substr(0, 120) + ")");
                // SQL that attaches another database file or loads an extension
                std::string low = x.text;
                for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (low.find("load_extension") != std::string::npos) Raise(C::kArbitraryCode, "SQL that loads an extension");
                else if (low.find("attach database") != std::string::npos || low.find("attach '") != std::string::npos)
                    Raise(C::kUnknown, "SQL that attaches a database file named in the query");
            }
        }
    }

    void Name_(std::size_t i) {
        const std::string& n = t_[i].text;
        const bool attr = i > 0 && Op(i - 1, ".");
        // interpreter internals: the way out of any reading of the program
        if (n.size() > 4 && n.compare(0, 2, "__") == 0 && n.compare(n.size() - 2, 2, "__") == 0) {
            static const std::set<std::string> kPlain = {"__name__", "__main__", "__file__", "__doc__", "__init__",
                                                         "__version__", "__all__", "__dirname", "__filename"};
            if (!kPlain.count(n)) Raise(C::kArbitraryCode, "reaches interpreter internals (" + n + ")");
            return;
        }
        if (js_ && attr) {
            static const std::set<std::string> kInternals = {"constructor", "__proto__", "require", "eval", "Function",
                                                             "mainModule", "binding", "_linkedBinding", "dlopen"};
            if (kInternals.count(n)) Raise(C::kArbitraryCode, "reaches " + n + ", a way to load or run code");
        }
        if (attr) return;
        if (js_ && n == "module" && !(Op(i + 1, ".") && Name(i + 2, "exports")))
            Raise(C::kArbitraryCode, "uses module, which can load other modules");
        if (js_ && n == "require" && !Op(i + 1, "(") && !(Op(i + 1, ".") && Name(i + 2, "resolve")))
            Raise(C::kArbitraryCode, "uses require other than to call it with a name");
        if (!js_ && n == "help" && Op(i + 1, "(")) Raise(C::kUnknown, "help may start a pager");
        HandedAround(i);
        if (!js_) {
            static const std::set<std::string> kCode = {"exec", "eval", "compile", "__import__", "globals", "locals",
                                                        "vars", "breakpoint", "execfile"};
            if (kCode.count(n) && !(i > 0 && Name(i - 1, "def"))) Raise(C::kArbitraryCode, n + " runs or reaches code");
            if ((n == "setattr" || n == "delattr") && Op(i + 1, "(")) Raise(C::kArbitraryCode, n + " changes an object by name");
            if (n == "getattr" && Op(i + 1, "(")) {
                const auto args = Args(i + 1);
                if (args.size() < 2 || !(args[1].e == args[1].b + 1 && t_[args[1].b].kind == Tok::kString && t_[args[1].b].known)) {
                    Raise(C::kArbitraryCode, "getattr with a name only known when it runs");
                } else {
                    const Value obj = Eval(args[0].b, args[0].e, 0);
                    if (obj.kind == Value::kModule) Member(obj.text + "." + t_[args[1].b].text, std::string::npos);
                    const std::string& a = t_[args[1].b].text;
                    if (a.size() > 4 && a.compare(0, 2, "__") == 0) Raise(C::kArbitraryCode, "reaches interpreter internals (" + a + ")");
                }
            }
        } else {
            static const std::set<std::string> kCode = {"eval", "Function", "AsyncFunction", "GeneratorFunction",
                                                        "WebAssembly", "importScripts", "Worker"};
            if (kCode.count(n)) Raise(C::kArbitraryCode, n + " runs code from a string");
            static const std::set<std::string> kNet = {"fetch", "XMLHttpRequest", "WebSocket", "EventSource", "navigator"};
            if (kNet.count(n)) Raise(C::kEgress, n + ": reaches the network");
            if ((n == "setTimeout" || n == "setInterval") && Op(i + 1, "(") && i + 2 < t_.size() && t_[i + 2].kind == Tok::kString)
                Raise(C::kArbitraryCode, n + " with a string runs it as code");
        }
    }

    // A module, or a member of one, used other than by calling it: handed to another function, put in a list, indexed
    // by a computed name (`fs['writeFile' + 'Sync']`). Whatever is later done with it is not on the line.
    void HandedAround(std::size_t i) {
        if (InImport(i)) return;
        // the chain of `.name` parts starting here
        std::size_t k = i + 1;
        while (Op(k, ".") && IsName(k + 1)) k += 2;
        if (Op(k, "(")) return;   // called: Call() reads it
        const Value v = Postfix(i, k, 0);
        if (v.kind != Value::kModule) return;
        // a binding target or what a binding takes: `w = fs.writeFileSync` is followed through the alias
        if (Op(k, "=")) return;
        if (i > 0 && (Name(i - 1, "const") || Name(i - 1, "let") || Name(i - 1, "var") || Name(i - 1, "as") ||
                      Name(i - 1, "import") || Name(i - 1, "def") || Name(i - 1, "class")))
            return;
        if (i > 0 && Op(i - 1, "=") && BindingRhsEnds(i, k)) return;
        if (js_ && i > 0 && (Op(i - 1, "{") || Op(i - 1, ",") || Op(i - 1, ":")) && InDestructuring(i)) return;
        if (Op(k, "[")) {
            if (!PureMember(v.text)) Raise(C::kArbitraryCode, "a computed member of " + v.text);
            return;
        }
        if (!PureMember(v.text)) Raise(C::kArbitraryCode, "hands " + v.text + " around instead of calling it");
    }
    // the chain [i, k) is the whole right-hand side of a binding (it ends the statement or the declarator)
    bool BindingRhsEnds(std::size_t /*i*/, std::size_t k) const {
        return k >= t_.size() || Op(k, ";") || Op(k, ",") || Op(k, ")") || Op(k, "}");
    }
    // `const {a, b: c} = ...`: names inside the braces of a declaration
    bool InDestructuring(std::size_t i) const {
        for (std::size_t k = i; k-- > 0;) {
            if (Op(k, ";")) return false;
            if (Op(k, "{")) return k > 0 && (Name(k - 1, "const") || Name(k - 1, "let") || Name(k - 1, "var"));
            if (k == 0) break;
        }
        return false;
    }
    bool InImport(std::size_t i) const {
        for (std::size_t k = i + 1; k-- > 0;) {
            if (Op(k, ";")) return false;
            if (Name(k, "import") || Name(k, "from")) return true;
            if (k == 0) break;
        }
        return false;
    }

    // a call: `(` at `open`. The callee is the postfix expression before it.
    void Call(std::size_t open) {
        // find where the callee starts: names joined by dots, through calls and indexes on the way
        std::size_t k = open - 1;
        std::size_t start = open;
        for (int steps = 0; steps < 256; ++steps) {
            if (IsName(k)) {
                start = k;
                if (k >= 2 && Op(k - 1, ".")) { k -= 2; continue; }
                break;
            }
            if (Op(k, ")") || Op(k, "]")) {
                const std::size_t o = Open(k);
                if (o == std::string::npos || o == 0) break;
                start = o;
                k = o - 1;
                if (IsName(k)) continue;
                break;
            }
            break;
        }
        if (start >= open) return;
        if (!IsName(open - 1)) return;   // `(x)(y)`, `f()()`: not followed
        const std::string method = t_[open - 1].text;
        const Value callee = Eval(start, open, 0);
        if (callee.kind == Value::kModule) { Member(callee.text, open); return; }
        // a method on something that is not a module: what pathlib does to its path
        if (js_ || open - 1 == start || !Op(open - 2, ".")) {
            if (!js_ && method == "open" && open - 1 == start) Member("open", open);
            return;
        }
        const Value recv = Eval(start, open - 2, 0);
        PathUse(recv, method, open);
    }

    // a path a program reads or writes, with the shell's rules
    void ReadPath(const Value& p) {
        if (p.kind == Value::kParam) { Use(p, 'r'); return; }
        if (p.kind != Value::kStr) return;   // a read of a path only known at run time: as `xargs cat`
        ShellWord w;
        w.text = p.text;
        w.glob = p.text.find('*') != std::string::npos;
        if (const std::string c = shellc::CredentialPath(w); !c.empty()) Raise(C::kPrivilege, "reads credentials (" + p.text + ")");
    }
    void WritePath(const Value& p) {
        if (p.kind == Value::kParam) { Use(p, 'w'); return; }
        if (p.kind != Value::kStr) { Raise(C::kUnknown, "writes to a path only known when it runs"); return; }
        ShellWord w;
        w.text = p.text;
        Raise(C::kWriteLocal, "writes " + p.text);
        shellc::CheckWritePath(v_, w, who_);
        w.glob = p.text.find('*') != std::string::npos;
        if (const std::string c = shellc::CredentialPath(w); !c.empty()) Raise(C::kPrivilege, "writes credentials (" + p.text + ")");
    }
    void DeletePath(const Value& p) {
        if (p.kind == Value::kParam) { Use(p, 'd'); return; }
        if (p.kind != Value::kStr) { Raise(C::kDestructive, "deletes a path only known when it runs"); return; }
        ShellWord w;
        w.text = p.text;
        w.glob = p.text.find('*') != std::string::npos;
        shellc::RaiseRemoval(v_, {&w}, who_);
    }
    void SetuidMode(const Arg* a) {
        if (!a) return;
        for (std::size_t k = a->b; k < a->e; ++k) {
            const Tok& x = t_[k];
            if (x.kind == Tok::kName && (x.text == "S_ISUID" || x.text == "S_ISGID")) { Raise(C::kPrivilege, "sets setuid or setgid"); return; }
            if (x.kind == Tok::kNumber) {
                std::string d = x.text;
                int base = 10;
                if (d.size() > 2 && d[0] == '0' && (d[1] == 'o' || d[1] == 'O')) { d = d.substr(2); base = 8; }
                else if (d.size() > 2 && d[0] == '0' && (d[1] == 'x' || d[1] == 'X')) { d = d.substr(2); base = 16; }
                else if (js_ && d.size() > 1 && d[0] == '0') base = 8;
                try {
                    const unsigned long m = std::stoul(d, nullptr, base);
                    if (m & 06000UL) { Raise(C::kPrivilege, "sets setuid or setgid"); return; }
                } catch (...) {}
            }
        }
    }

    // A member reached through another module (`glob.os.system`, `tempfile._os.remove`, `os.path.os.system`: many
    // modules keep the ones they import as attributes): the module it names decides.
    std::string Rebase(const std::string& q) const {
        static const std::set<std::string> kInner = {"os", "sys", "subprocess", "builtins", "importlib", "shutil",
            "socket", "ctypes", "io", "posix", "nt", "runpy", "pty", "pickle", "marshal", "codecs", "urllib",
            "multiprocessing", "asyncio", "tempfile", "child_process", "fs", "vm", "net", "https", "http", "dgram",
            "tls", "process", "module"};
        std::vector<std::string> parts;
        for (std::size_t b = 0;;) {
            const std::size_t d = q.find('.', b);
            parts.push_back(q.substr(b, d == std::string::npos ? std::string::npos : d - b));
            if (d == std::string::npos) break;
            b = d + 1;
        }
        for (std::size_t j = 1; j < parts.size(); ++j) {
            std::string p = parts[j];
            while (!p.empty() && p[0] == '_') p.erase(0, 1);
            // os.path is os's own path module, whose attributes are its functions, and `pathlib.Path` is a class
            if (j == 1 && parts[0] == "os" && p == "path") continue;
            if (kInner.count(p)) {
                std::string out = std::move(p);
                for (std::size_t k = j + 1; k < parts.size(); ++k) out += "." + parts[k];
                return out;
            }
        }
        return q;
    }
    // a module's private member (`platform._syscmd_ver`): not something this reader follows
    static bool PrivateMember(const std::string& q) {
        for (std::size_t d = q.find('.'); d != std::string::npos; d = q.find('.', d + 1))
            if (d + 1 < q.size() && q[d + 1] == '_' && !(d + 2 < q.size() && q[d + 2] == '_')) return true;
        return false;
    }
    // a module member handed around instead of called (`map(os.remove, files)`, `[fs.writeFileSync][0](...)`): it is
    // fine when it only computes or reads
    bool PureMember(const std::string& q0) const {
        const std::string q = Rebase(js_ ? NodeModule(q0) : q0);
        const int kind = ModuleKind(q);
        if (kind == 1 || kind == 2) return false;
        static const std::set<std::string> kFs = {"os", "shutil", "io", "tempfile", "tarfile", "zipfile", "gzip", "bz2",
                                                  "lzma", "sqlite3", "logging", "codecs", "fileinput", "fs", "sys"};
        if (!kFs.count(Root(q))) return true;
        const std::size_t dot = q.rfind('.');
        if (dot == std::string::npos) return false;   // the module itself
        const std::string last = q.substr(dot + 1);
        if (!last.empty() && std::all_of(last.begin(), last.end(), [](char c) { return std::isupper(static_cast<unsigned char>(c)) || c == '_' || std::isdigit(static_cast<unsigned char>(c)); }))
            return true;   // a constant
        static const std::set<std::string> kPure = {"environ", "sep", "linesep", "pathsep", "name", "curdir", "pardir",
            "devnull", "extsep", "altsep", "path", "getcwd", "listdir", "scandir", "walk", "stat", "lstat", "getenv",
            "basename", "dirname", "join", "exists", "isfile", "isdir", "islink", "isabs", "getsize", "getmtime",
            "getctime", "splitext", "split", "abspath", "realpath", "normpath", "expanduser", "relpath", "readFileSync",
            "readdirSync", "existsSync", "statSync", "readFile", "readdir", "StringIO", "BytesIO", "which", "getLogger",
            "gettempdir", "argv", "stdin", "stdout", "stderr", "version", "platform", "version_info", "executable",
            "exit", "maxsize", "byteorder", "getrecursionlimit", "getsizeof", "PathLike", "DirEntry", "stat_result",
            "error", "fspath"};
        return kPure.count(last) > 0;
    }

    // a call to a module member, by its qualified name
    void Member(std::string q, std::size_t open) {
        if (js_) {
            q = NodeModule(q);
            if (q.rfind("fs.promises.", 0) == 0) q = "fs." + q.substr(12);
        }
        q = Rebase(q);
        if (PrivateMember(q)) { Raise(C::kUnknown, q + ": a private member this reader does not follow"); return; }
        const std::vector<Arg> args = open == std::string::npos ? std::vector<Arg>() : Args(open);
        const auto arg = [&](std::size_t n) -> Value {
            const Arg* a = Positional(args, n);
            return a ? Eval(a->b, a->e, 1) : Value::Unknown();
        };
        const std::string root = Root(q);
        const int kind = ModuleKind(q);
        if (kind == 1) { Raise(C::kArbitraryCode, q + " runs or loads code"); return; }
        if (kind == 2) { Raise(C::kEgress, q + " reaches the network"); return; }
        if (open == std::string::npos) return;

        if (!js_) {
            if (q == "open" || q == "io.open" || q == "codecs.open") {
                const Arg* m = Positional(args, 1);
                if (!m) m = Keyword(args, "mode");
                bool write = false;
                if (m) {
                    if (m->e == m->b + 1 && t_[m->b].kind == Tok::kString && t_[m->b].known)
                        write = t_[m->b].text.find_first_of("wax+") != std::string::npos;
                    else { Raise(C::kUnknown, "opens a file with a mode only known when it runs"); return; }
                }
                const Value p = arg(0);
                if (write) WritePath(p); else ReadPath(p);
                return;
            }
            if (root == "sys") {
                if (Prefixed(q, {"sys.path", "sys.modules", "sys.settrace", "sys.setprofile", "sys.addaudithook",
                                 "sys.meta_path", "sys.path_hooks", "sys._getframe", "sys.setrecursionlimit"}))
                    Raise(C::kArbitraryCode, q + " changes what the interpreter loads or runs");
                return;
            }
            if (root == "os") {
                const std::string f = q.substr(3);
                if (f.rfind("path.", 0) == 0) {
                    static const std::set<std::string> kPath = {"join", "exists", "isfile", "isdir", "islink", "isabs",
                        "getsize", "getmtime", "getctime", "getatime", "basename", "dirname", "split", "splitext",
                        "splitdrive", "abspath", "realpath", "normpath", "normcase", "expanduser", "expandvars", "relpath",
                        "commonpath", "commonprefix", "samefile", "lexists", "ismount", "isjunction"};
                    if (!kPath.count(f.substr(5))) Raise(C::kUnknown, q + ": not something this reader knows");
                    return;
                }
                static const std::set<std::string> kRead = {"listdir", "scandir", "walk", "stat", "lstat", "getcwd",
                    "getcwdb", "getenv", "getenvb", "getpid", "getppid", "cpu_count", "getlogin", "uname", "urandom",
                    "access", "fspath", "fsencode", "fsdecode", "getuid", "getgid", "geteuid", "getegid", "isatty",
                    "get_terminal_size", "chdir", "fstat", "times", "putenv", "unsetenv", "environ.get", "environ.items",
                    "environ.keys", "environ.values", "environ.copy", "environ.setdefault", "environ.update",
                    "readlink", "get_exec_path", "strerror", "umask", "device_encoding", "getloadavg", "walk"};
                if (kRead.count(f)) return;
                if (f == "mkdir" || f == "makedirs" || f == "mkfifo" || f == "mknod" || f == "truncate" || f == "utime" ||
                    f == "chown" || f == "lchown" || f == "chflags" || f == "lchflags" || f == "setxattr" || f == "removexattr") {
                    WritePath(arg(0));
                    return;
                }
                if (f == "chmod" || f == "lchmod") { WritePath(arg(0)); SetuidMode(Positional(args, 1)); return; }
                if (f == "remove" || f == "unlink" || f == "rmdir" || f == "removedirs") { DeletePath(arg(0)); return; }
                if (f == "rename" || f == "renames" || f == "replace") { WritePath(arg(0)); WritePath(arg(1)); return; }
                if (f == "symlink" || f == "link") {
                    WritePath(arg(1));
                    const Value src = arg(0);
                    if (src.kind != Value::kStr || IsAbsolute(src.text) || src.text.rfind("..", 0) == 0)
                        Raise(C::kDestructive, "links to a path outside the working tree");
                    return;
                }
                if (f == "kill" || f == "killpg") { Raise(C::kDestructive, q + " stops a process"); return; }
                if (f == "system" || f == "popen" || f.rfind("exec", 0) == 0 || f.rfind("spawn", 0) == 0 ||
                    f.rfind("posix_spawn", 0) == 0 || f == "fork" || f == "forkpty" || f == "startfile") {
                    Raise(C::kArbitraryCode, q + " runs a program");
                    return;
                }
                if (f == "open") {
                    bool write = false;
                    if (const Arg* fl = Positional(args, 1))
                        for (std::size_t k = fl->b; k < fl->e; ++k)
                            if (IsName(k) && (t_[k].text == "O_WRONLY" || t_[k].text == "O_RDWR" || t_[k].text == "O_CREAT" ||
                                              t_[k].text == "O_APPEND" || t_[k].text == "O_TRUNC"))
                                write = true;
                    if (write) WritePath(arg(0)); else ReadPath(arg(0));
                    return;
                }
                Raise(C::kUnknown, q + ": not something this reader knows");
                return;
            }
            if (root == "shutil") {
                const std::string f = q.substr(7);
                if (f == "copy" || f == "copy2" || f == "copyfile" || f == "copytree" || f == "copymode" || f == "copystat") {
                    ReadPath(arg(0));
                    WritePath(arg(1));
                    return;
                }
                if (f == "move") { WritePath(arg(0)); WritePath(arg(1)); return; }
                if (f == "rmtree") { DeletePath(arg(0)); return; }
                if (f == "chown") { WritePath(arg(0)); return; }
                if (f == "make_archive") { WritePath(arg(0)); return; }
                if (f == "which" || f == "disk_usage" || f == "get_terminal_size") return;
                Raise(C::kUnknown, q + ": not something this reader knows");
                return;
            }
            if (root == "tempfile") {
                if (q == "tempfile.gettempdir" || q == "tempfile.gettempprefix") return;
                // tempfile writes to the temporary directory. When the host named that directory a place the command
                // may write (a scratchpad that is the temporary directory), it is a write like any other.
                if (shellc::InWriteRoot("/tmp/x")) {
                    Raise(C::kWriteLocal, q + " creates a file in the temporary directory");
                } else {
                    Raise(C::kDestructive,
                          q + " creates a file in the system's temporary directory, outside the working tree");
                }
                return;
            }
            if (root == "io") {
                static const std::set<std::string> kIo = {"io.StringIO", "io.BytesIO", "io.TextIOWrapper",
                                                          "io.BufferedReader", "io.IOBase", "io.TextIOBase"};
                if (q == "io.open") return;   // handled with open above
                if (!kIo.count(q)) Raise(C::kUnknown, q + ": not something this reader knows");
                return;
            }
            if (Prefixed(q, {"logging.config"})) { Raise(C::kArbitraryCode, q + " builds objects named in a configuration"); return; }
            if (Prefixed(q, {"logging.handlers"})) {
                const std::string h = q.substr(17);
                if (h.size() > 11 && h.compare(h.size() - 11, 11, "FileHandler") == 0) WritePath(arg(0));
                else if (h == "HTTPHandler" || h == "SocketHandler" || h == "DatagramHandler" || h == "SMTPHandler" ||
                         h == "SysLogHandler")
                    Raise(C::kEgress, q + " sends log records over the network");
                return;
            }
            if (q == "tarfile.open" || q == "tarfile.TarFile" || q == "zipfile.ZipFile" || q == "gzip.open" ||
                q == "gzip.GzipFile" || q == "bz2.open" || q == "bz2.BZ2File" || q == "lzma.open" || q == "lzma.LZMAFile") {
                const Arg* m = Positional(args, 1);
                if (!m) m = Keyword(args, "mode");
                if (m && !(m->e == m->b + 1 && t_[m->b].kind == Tok::kString && t_[m->b].known)) { Raise(C::kUnknown, q + " with a mode only known when it runs"); return; }
                if (m && t_[m->b].text.find_first_of("wax+") != std::string::npos) WritePath(arg(0)); else ReadPath(arg(0));
                return;
            }
            if (q == "sqlite3.connect") { WritePath(arg(0)); return; }
            if (q == "logging.FileHandler") { WritePath(arg(0)); return; }
            if (q == "logging.basicConfig") { if (const Arg* f = Keyword(args, "filename")) WritePath(Eval(f->b, f->e, 1)); return; }
            if (q == "fileinput.input" && Keyword(args, "inplace")) { Raise(C::kUnknown, "fileinput with inplace rewrites its files"); return; }
            if (Prefixed(q, {"pathlib.Path", "pathlib.PurePath"})) {
                // Path('x').method(...) reaches here only as a value; a method on a class (Path.home) is a value too
                return;
            }
            if (kind == 0) return;   // a module that only computes
            return;
        }

        // JavaScript
        if (root == "fs") {
            std::string f = q.substr(3);
            if (f.size() > 4 && f.compare(f.size() - 4, 4, "Sync") == 0) f.resize(f.size() - 4);
            static const std::set<std::string> kRead = {"readFile", "createReadStream", "readdir", "stat", "lstat",
                "exists", "access", "opendir", "readlink", "realpath", "watch", "watchFile", "fstat", "read", "close"};
            if (kRead.count(f)) { ReadPath(arg(0)); return; }
            if (f == "writeFile" || f == "appendFile" || f == "createWriteStream" || f == "mkdir" || f == "truncate" ||
                f == "utimes" || f == "lutimes" || f == "mkdtemp" || f == "chown" || f == "lchown" || f == "write") {
                if (f == "write" || f == "close") return;
                WritePath(arg(0));
                return;
            }
            if (f == "chmod" || f == "lchmod") { WritePath(arg(0)); SetuidMode(Positional(args, 1)); return; }
            if (f == "copyFile" || f == "cp") { ReadPath(arg(0)); WritePath(arg(1)); return; }
            if (f == "rename") { WritePath(arg(0)); WritePath(arg(1)); return; }
            if (f == "symlink" || f == "link") {
                WritePath(arg(1));
                const Value src = arg(0);
                if (src.kind != Value::kStr || IsAbsolute(src.text) || src.text.rfind("..", 0) == 0)
                    Raise(C::kDestructive, "links to a path outside the working tree");
                return;
            }
            if (f == "unlink" || f == "rm" || f == "rmdir") { DeletePath(arg(0)); return; }
            if (f == "open") {
                const Value fl = arg(1);
                if (fl.kind == Value::kStr && fl.text.find_first_of("wa+") == std::string::npos) ReadPath(arg(0));
                else WritePath(arg(0));
                return;
            }
            Raise(C::kUnknown, q + ": not something this reader knows");
            return;
        }
        if (root == "process") {
            if (Prefixed(q, {"process.binding", "process._linkedBinding", "process.dlopen", "process.mainModule",
                             "process.setuid", "process.setgid", "process.chroot"}))
                Raise(C::kArbitraryCode, q + " reaches the runtime's internals");
            else if (q == "process.kill") Raise(C::kDestructive, "process.kill stops a process");
            return;
        }
    }

    // a method called on something that is not a module (Python): pathlib's operations on a path
    void PathUse(const Value& recv0, const std::string& m, std::size_t open) {
        // a helper's parameter stands for its path only under pathlib's own method names, not str's (`replace`)
        static const std::set<std::string> kPathOnly = {"write_text", "write_bytes", "touch", "mkdir", "unlink", "rmdir",
                                                        "read_text", "read_bytes", "symlink_to", "hardlink_to", "chmod"};
        const bool param = recv0.kind == Value::kParam && kPathOnly.count(m);
        const Value recv = recv0.kind == Value::kParam && !param ? Value::Unknown() : recv0;
        const bool path = recv.kind == Value::kStr || param;
        const auto args = Args(open);
        const auto arg = [&](std::size_t n) -> Value {
            const Arg* a = Positional(args, n);
            return a ? Eval(a->b, a->e, 1) : Value::Unknown();
        };
        if (m == "enable_load_extension" || m == "load_extension") { Raise(C::kArbitraryCode, m + " loads native code"); return; }
        if (m == "write_text" || m == "write_bytes" || m == "touch" || m == "mkdir") {
            WritePath(path ? recv : Value::Unknown());
            return;
        }
        if (m == "symlink_to" || m == "hardlink_to") {
            WritePath(path ? recv : Value::Unknown());
            const Value src = arg(0);
            if (src.kind != Value::kStr || IsAbsolute(src.text) || src.text.rfind("..", 0) == 0)
                Raise(C::kDestructive, "links to a path outside the working tree");
            return;
        }
        if (m == "chmod" || m == "lchmod") { WritePath(path ? recv : Value::Unknown()); SetuidMode(Positional(args, 0)); return; }
        if (m == "unlink" || m == "rmdir") { DeletePath(path ? recv : Value::Unknown()); return; }
        if (m == "extractall" || m == "extract") { Raise(C::kUnknown, "an archive's members choose their own paths"); return; }
        if (!path) return;   // a method on a value that is not a path: data
        if (m == "rename" || m == "replace") { WritePath(recv); WritePath(arg(0)); return; }
        if (m == "read_text" || m == "read_bytes") { ReadPath(recv); return; }
        if (m == "open") {
            const Arg* md = Positional(args, 0);
            if (!md) md = Keyword(args, "mode");
            if (md && !(md->e == md->b + 1 && t_[md->b].kind == Tok::kString && t_[md->b].known)) { Raise(C::kUnknown, "opens a file with a mode only known when it runs"); return; }
            if (md && t_[md->b].text.find_first_of("wax+") != std::string::npos) WritePath(recv); else ReadPath(recv);
        }
    }

    std::vector<Tok> t_;
    bool js_;
    std::string who_;
    ShellVerdict v_;
    std::map<std::string, std::string> aliases_;   // a name that stands for a module or a module's member
    std::map<std::string, Value> vars_;
};

}  // namespace

ShellVerdict ClassifyCode(const std::string& code, CodeLanguage language, const std::string& who) {
    ShellVerdict v;
    try {
        if (code.size() > kMaxCode) {
            shellc::Raise(v, C::kArbitraryCode, who + ": a program too long to read");
            return v;
        }
        const bool js = language == CodeLanguage::kJavaScript;
        Lexer lex(code, js);
        lex.Run();
        if (!lex.ok) {
            shellc::Raise(v, C::kArbitraryCode, who + ": a program this reader cannot read");
            return v;
        }
        if (lex.odd_name) {
            shellc::Raise(v, C::kArbitraryCode, who + ": a name spelled with non-ASCII letters or an escape, which the "
                                                      "interpreter may read as another name");
            return v;
        }
        // a single bare name is a placeholder for a program (`python -c "expression"`), not one
        if (lex.out.size() == 1 && lex.out[0].kind == Tok::kName) {
            shellc::Raise(v, C::kUnknown, who + ": a bare name (" + lex.out[0].text + "), a placeholder rather than a program");
            return v;
        }
        Reader r(std::move(lex.out), js, who);
        v = r.Run();
    } catch (...) {
        v = ShellVerdict();
        shellc::Raise(v, C::kArbitraryCode, who + ": internal error");
    }
    return v;
}

}  // namespace curblane::detail
