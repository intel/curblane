// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "secret_scan.h"

#include <cstring>

namespace curblane::detail {
namespace {

bool Digit(char c) { return c >= '0' && c <= '9'; }
bool Upper(char c) { return c >= 'A' && c <= 'Z'; }
bool Lower(char c) { return c >= 'a' && c <= 'z'; }
bool Alnum(char c) { return Digit(c) || Upper(c) || Lower(c); }
bool Space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
bool UpperDigitUnderscore(char c) { return Upper(c) || Digit(c) || c == '_'; }

struct Text {
    std::string_view t;
    char At(std::size_t i) const { return i < t.size() ? t[i] : '\0'; }
    bool Starts(std::size_t i, const char* lit) const {
        const std::size_t n = std::strlen(lit);
        return i + n <= t.size() && t.compare(i, n, lit) == 0;
    }
    // `k` characters from `i` on that all satisfy `pred`
    template <typename Pred>
    bool Run(std::size_t i, std::size_t k, Pred pred) const {
        if (i + k > t.size()) return false;
        for (std::size_t j = 0; j < k; ++j) if (!pred(t[i + j])) return false;
        return true;
    }
    std::size_t SkipSpace(std::size_t i) const {
        while (i < t.size() && Space(t[i])) ++i;
        return i;
    }
};

bool TokenChar(char c) { return Alnum(c) || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '-'; }

// sk-  then 20 or more of [A-Za-z0-9_-]   (the optional "proj-" is made of such characters)
bool OpenAI(const Text& x, std::size_t i) {
    return x.Starts(i, "sk-") && x.Run(i + 3, 20, [](char c) { return Alnum(c) || c == '_' || c == '-'; });
}

// AKIA or ASIA, then 16 of [A-Z0-9]
bool Aws(const Text& x, std::size_t i) {
    return (x.Starts(i, "AKIA") || x.Starts(i, "ASIA")) && x.Run(i + 4, 16, [](char c) { return Upper(c) || Digit(c); });
}

// gh[pousr]_  then 36 or more alphanumerics
bool GitHub(const Text& x, std::size_t i) {
    if (!x.Starts(i, "gh")) return false;
    const char k = x.At(i + 2);
    return (k == 'p' || k == 'o' || k == 'u' || k == 's' || k == 'r') && x.At(i + 3) == '_' && x.Run(i + 4, 36, Alnum);
}

// xox[baprs]-  then 10 or more of [A-Za-z0-9-]
bool Slack(const Text& x, std::size_t i) {
    if (!x.Starts(i, "xox")) return false;
    const char k = x.At(i + 3);
    return (k == 'b' || k == 'a' || k == 'p' || k == 'r' || k == 's') && x.At(i + 4) == '-' &&
           x.Run(i + 5, 10, [](char c) { return Alnum(c) || c == '-'; });
}

// [Aa]uthorization \s* : \s* [Bb]earer \s+ then 12 or more token characters
bool Bearer(const Text& x, std::size_t i) {
    if ((x.At(i) != 'A' && x.At(i) != 'a') || !x.Starts(i + 1, "uthorization")) return false;
    std::size_t p = x.SkipSpace(i + 13);
    if (x.At(p) != ':') return false;
    p = x.SkipSpace(p + 1);
    if ((x.At(p) != 'B' && x.At(p) != 'b') || !x.Starts(p + 1, "earer")) return false;
    p += 6;
    if (!Space(x.At(p))) return false;
    return x.Run(x.SkipSpace(p), 12, TokenChar);
}

// -----BEGIN [RSA |EC |OPENSSH |DSA |PGP ]PRIVATE KEY-----
bool PrivateKey(const Text& x, std::size_t i) {
    if (!x.Starts(i, "-----BEGIN ")) return false;
    const std::size_t p = i + 11;
    if (x.Starts(p, "PRIVATE KEY-----")) return true;
    for (const char* kind : {"RSA ", "EC ", "OPENSSH ", "DSA ", "PGP "}) {
        const std::size_t n = std::strlen(kind);
        if (x.Starts(p, kind) && x.Starts(p + n, "PRIVATE KEY-----")) return true;
    }
    return false;
}

// A name that contains SECRET, TOKEN, PASSWORD, PASSWD, API_KEY / APIKEY or ACCESS_KEY, then [=:], then a value of
// at least 6 non-space characters:  MY_API_KEY = abcdef...   The name may have up to 64 upper-case letters, digits
// and underscores after the keyword (and any number before it).
bool EnvSecret(const Text& x, std::size_t i) {
    static const char* const kWords[] = {"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "ACCESS_KEY"};
    for (const char* w : kWords) {
        if (!x.Starts(i, w)) continue;
        std::size_t p = i + std::strlen(w);
        std::size_t tail = 0;
        while (tail <= 64 && UpperDigitUnderscore(x.At(p + tail))) ++tail;
        if (tail > 64) continue;   // a longer name does not fit; a keyword later in the run is tried at its own turn
        p = x.SkipSpace(p + tail);
        if (x.At(p) != '=' && x.At(p) != ':') continue;
        p = x.SkipSpace(p + 1);
        if (x.Run(p, 6, [](char c) { return !Space(c); })) return true;
    }
    return false;
}

// [Cc]ookie \s* : \s* then name=value pairs separated by ";", one of whose values has 16 or more characters. The header
// of a request (Cookie:) or a response (Set-Cookie:); a session cookie is a credential. Short values (theme=dark) are not.
bool SessionCookie(const Text& x, std::size_t i) {
    if ((i > 0 && Alnum(x.At(i - 1))) || !x.Starts(i + 1, "ookie")) return false;
    std::size_t p = i + 6;
    while (x.At(p) == ' ' || x.At(p) == '\t') ++p;
    if (x.At(p) != ':') return false;
    for (++p; x.At(p) == ' ' || x.At(p) == '\t'; ++p) {}
    for (int pair = 0; pair < 8; ++pair) {
        std::size_t q = p;
        while (q - p <= 64 && (Alnum(x.At(q)) || x.At(q) == '_' || x.At(q) == '.' || x.At(q) == '-')) ++q;
        if (q == p || q - p > 64 || x.At(q) != '=') return false;
        std::size_t v = 0;
        while (v < 16 && x.At(q + 1 + v) != '\0' && !Space(x.At(q + 1 + v)) && x.At(q + 1 + v) != ';') ++v;
        if (v == 16) return true;
        p = q + 1 + v;
        if (x.At(p) != ';') return false;
        for (++p; x.At(p) == ' ' || x.At(p) == '\t'; ++p) {}
    }
    return false;
}

}  // namespace

std::vector<std::string> FindSecretTypes(std::string_view text) {
    bool openai = false, aws = false, github = false, slack = false, bearer = false, key = false, env = false, cookie = false;
    const Text x{text};
    for (std::size_t i = 0; i < text.size(); ++i) {
        switch (text[i]) {
            case 's': openai = openai || OpenAI(x, i); break;
            case 'g': github = github || GitHub(x, i); break;
            case 'x': slack = slack || Slack(x, i); break;
            case '-': key = key || PrivateKey(x, i); break;
            case 'a': bearer = bearer || Bearer(x, i); break;
            case 'A':
                aws = aws || Aws(x, i);
                bearer = bearer || Bearer(x, i);
                env = env || EnvSecret(x, i);
                break;
            case 'S': case 'T': case 'P': env = env || EnvSecret(x, i); break;
            case 'C': case 'c': cookie = cookie || SessionCookie(x, i); break;
            default: break;
        }
        if (openai && aws && github && slack && bearer && key && env && cookie) break;
    }
    std::vector<std::string> out;
    if (openai) out.emplace_back("OpenAIKey");
    if (aws) out.emplace_back("AWSAccessKey");
    if (github) out.emplace_back("GitHubToken");
    if (slack) out.emplace_back("SlackToken");
    if (bearer) out.emplace_back("BearerToken");
    if (key) out.emplace_back("PrivateKey");
    if (env) out.emplace_back("EnvSecret");
    if (cookie) out.emplace_back("SessionCookie");
    return out;
}

}  // namespace curblane::detail
