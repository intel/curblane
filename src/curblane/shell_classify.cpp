// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "shell_classify.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <map>
#include <regex>
#include <set>
#include <utility>

#include <nlohmann/json.hpp>

#include "code_classify.h"
#include "curblane/features.h"
#include "program_spec.h"
#include "shell_class_names.h"
#include "shell_classify_internal.h"
#include "shell_parse.h"

namespace curblane::detail {

const char* ShellClassName(ShellClass c) {
    static_assert(kShellClassNames[static_cast<std::size_t>(ShellClass::kReadOnly)] == "read-only" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kWriteLocal)] == "write-local" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kUnknown)] == "unknown" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kEgress)] == "egress" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kDestructive)] == "destructive" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kPrivilege)] == "privilege" &&
                  kShellClassNames[static_cast<std::size_t>(ShellClass::kArbitraryCode)] == "arbitrary-code");
    const auto i = static_cast<std::size_t>(c);
    return i < kShellClassNames.size() ? kShellClassNames[i].data() : "unknown";   // each view is a string literal
}

namespace {

using C = ShellClass;

// What a program does by default, and the flags, options, subcommands and arguments that change it, is data:
// src/curblane/programs/*.json (program_spec.h, docs/plan-program-specs.md). Programs that need a real parser (shells,
// interpreters, find, xargs, git, sed, awk, tar, dd, ...) are handled in code below. A program in neither is unknown.

// --- verdicts --------------------------------------------------------------------------------------------------------

void Raise(ShellVerdict& v, C c, const std::string& why) {
    if (static_cast<int>(c) > static_cast<int>(v.cls)) v.cls = c;
    if (static_cast<int>(c) > static_cast<int>(v.without_removals)) v.without_removals = c;
    if (c == C::kArbitraryCode) v.runs_code = true;
    else if (static_cast<int>(c) > static_cast<int>(v.without_code)) v.without_code = c;
    if (c != C::kReadOnly && !why.empty() &&
        std::find(v.reasons.begin(), v.reasons.end(), why) == v.reasons.end())
        v.reasons.push_back(why);
}

// The paths kept in `writes`: 64 files, each as written and as seen from where a `cd` has gone.
constexpr std::size_t kMaxWrites = 128;

void Merge(ShellVerdict& into, const ShellVerdict& from) {
    if (static_cast<int>(from.cls) > static_cast<int>(into.cls)) into.cls = from.cls;
    if (static_cast<int>(from.without_removals) > static_cast<int>(into.without_removals))
        into.without_removals = from.without_removals;
    if (static_cast<int>(from.without_code) > static_cast<int>(into.without_code)) into.without_code = from.without_code;
    into.runs_code = into.runs_code || from.runs_code;
    for (const auto& k : from.write_kinds)
        if (std::find(into.write_kinds.begin(), into.write_kinds.end(), k) == into.write_kinds.end() &&
            into.write_kinds.size() < 16)
            into.write_kinds.push_back(k);
    into.removes.insert(into.removes.end(), from.removes.begin(), from.removes.end());
    for (const auto& w : from.writes)
        if (std::find(into.writes.begin(), into.writes.end(), w) == into.writes.end() &&
            into.writes.size() < kMaxWrites)
            into.writes.push_back(w);
    for (const auto& r : from.reasons)
        if (std::find(into.reasons.begin(), into.reasons.end(), r) == into.reasons.end()) into.reasons.push_back(r);
}

std::string Describe(C c) {
    switch (c) {
        case C::kReadOnly: return "reads";
        case C::kWriteLocal: return "writes files in the working tree";
        case C::kUnknown: return "not known what it does";
        case C::kEgress: return "contacts the network";
        case C::kDestructive: return "deletes or overwrites";
        case C::kPrivilege: return "runs with or changes privilege";
        case C::kArbitraryCode: return "runs code the line does not show";
    }
    return "";
}

// --- paths -----------------------------------------------------------------------------------------------------------

bool IsFlag(const std::string& a) { return a.size() > 1 && a[0] == '-'; }

// Where `cd`, `pushd` and `popd` have taken the line so far. The path is as the line wrote it: relative to where the line
// started (empty: still there), or from a root or `~`. It only ever makes a path look more dangerous than it does as
// written, because a `cd` can fail.
struct ShellDir {
    std::string path;
    bool known = true;  // false after a `cd` whose target is only known when it runs
};
struct ShellDirs {
    ShellDir now;
    ShellDir before;  // for `cd -`
    std::vector<ShellDir> stack;  // for `popd`
};
thread_local ShellDirs t_shell_dirs;

bool Rooted(const std::string& p) {
    return !p.empty() &&
        (p[0] == '/' || p[0] == '\\' || p[0] == '~' ||
         (p.size() > 1 && p[1] == ':' && std::isalpha(static_cast<unsigned char>(p[0]))));
}

std::string LowerSlashes(std::string p) {
    for (char& c : p) c = c == '\\' ? '/' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    while (p.rfind("./", 0) == 0) p.erase(0, 2);
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

// `.` and `..` taken out. A `..` above a relative start stays, one above a root is dropped.
std::string WithoutDots(std::string all) {
    std::replace(all.begin(), all.end(), '\\', '/');
    const bool rooted = Rooted(all);
    const std::size_t floor = rooted && all[0] != '/' ? 1 : 0;  // `~` or `C:`
    std::vector<std::string> parts;
    std::size_t i = 0;
    while (i <= all.size()) {
        const std::size_t j = std::min(all.find('/', i), all.size());
        const std::string part = all.substr(i, j - i);
        if (part == "..") {
            if (parts.size() > floor && parts.back() != "..")
                parts.pop_back();
            else if (!rooted)
                parts.push_back(part);
        } else if (!part.empty() && part != ".") {
            parts.push_back(part);
        }
        i = j + 1;
    }
    std::string out = all.empty() || all[0] != '/' ? "" : "/";
    for (std::size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out += '/';
        out += parts[k];
    }
    return out;
}

// `p` seen from `dir`.
std::string SeenFrom(const std::string& dir, const std::string& p) {
    return dir.empty() || Rooted(p) ? p : WithoutDots(dir + "/" + p);
}

// Whether an absolute path is where no project is: the system's directories, a root, or a home directory's top level and
// its dot files. For a line that went to an absolute directory when the host has not said where it may write:
// `cd /work/repo && ...` is how many agents start every line.
bool SystemOrHome(const std::string& path) {
    std::string p = WithoutDots(path);
    for (char& c : p) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const auto below = [&p](const std::string& dir) {
        return p == dir || p.rfind(dir + "/", 0) == 0;
    };
    if (p == "/" || p == "/home" || p == "/users" || (p.size() == 2 && p[1] == ':') || p == "c:/users") return true;
    if (below("/usr/src")) return false;  // where containers keep an application
    for (const char* dir :
         {"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/var/spool", "/system",
          "/library", "c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata"})
        if (below(dir)) return true;
    std::size_t home = 0;  // the length of the home directory's own path
    if (p[0] == '~')
        home = std::min(p.find('/'), p.size());
    else if (below("/root"))
        home = 5;
    else
        for (const char* homes : {"/home/", "/users/", "c:/users/"})
            if (p.rfind(homes, 0) == 0) home = std::min(p.find('/', std::string(homes).size()), p.size());
    return home != 0 && (home == p.size() || p.compare(home, 2, "/.") == 0);
}

// Whether the path is `.git` or in it: as it is written, or seen from the directory the line changed to. Upper and lower
// case are the same, as they are for the file systems of Windows and macOS.
bool TouchesGitDir(const std::string& p) {
    const std::string s = LowerSlashes(p);
    if (!t_shell_dirs.now.path.empty() &&
        ("/" + LowerSlashes(SeenFrom(t_shell_dirs.now.path, p)) + "/").find("/.git/") != std::string::npos)
        return true;
    return s == ".git" || s.rfind(".git/", 0) == 0 || s.find("/.git/") != std::string::npos ||
           (s.size() >= 5 && s.compare(s.size() - 5, 5, "/.git") == 0);
}

// Whether a path leaves the working tree: absolute, the home directory, a drive, or `..` climbing above the start.
bool OutsideTree(const std::string& p) {
    if (p.empty()) return false;
    if (p[0] == '/' || p[0] == '~' || p[0] == '\\') return true;
    if (p.size() >= 2 && std::isalpha(static_cast<unsigned char>(p[0])) && p[1] == ':') return true;
    int depth = 0;
    std::size_t start = 0;
    while (start <= p.size()) {
        std::size_t e = p.find_first_of("/\\", start);
        if (e == std::string::npos) e = p.size();
        const std::string seg = p.substr(start, e - start);
        if (seg == "..") {
            if (--depth < 0) return true;
        } else if (!seg.empty() && seg != ".") {
            ++depth;
        }
        start = e + 1;
    }
    return false;
}

// The write roots of the classification in progress on this thread (ClassifyShell sets them, ShellSandbox::write_roots).
thread_local const std::vector<WriteRoot>* g_write_roots = nullptr;

// An absolute path in one comparable form, or "" when it is not absolute, climbs above its root, or is a form not
// handled. POSIX: "/a/b". Windows (a drive letter, then a separator): "c:/a/b", lower case, both separators accepted.
// "." and ".." and repeated separators are resolved, so "/out/../etc/x" is "/etc/x". Never "" for a root itself: "/" and
// "c:/" are returned as they are and the caller refuses them as roots.
std::string ResolveAbsolute(const std::string& p) {
    const char backslash = static_cast<char>(92);
    std::string text = p;
    std::string prefix;
    if (text.size() >= 3 && std::isalpha(static_cast<unsigned char>(text[0])) && text[1] == ':' &&
        (text[2] == '/' || text[2] == backslash)) {
        prefix = std::string(1, static_cast<char>(std::tolower(static_cast<unsigned char>(text[0])))) + ":";
        text = text.substr(2);
        for (char& c : text) {
            if (c == backslash)
                c = '/';
            else
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    } else if (text.empty() || text[0] != '/') {
        return std::string();
    }
    std::vector<std::string> parts;
    std::size_t start = 1;
    while (start <= text.size()) {
        std::size_t e = text.find('/', start);
        if (e == std::string::npos) e = text.size();
        const std::string seg = text.substr(start, e - start);
        if (seg == "..") {
            if (parts.empty()) return std::string();
            parts.pop_back();
        } else if (!seg.empty() && seg != ".") {
            parts.push_back(seg);
        }
        start = e + 1;
    }
    std::string out = std::move(prefix);
    for (const auto& seg : parts) out += "/" + seg;
    if (parts.empty()) out += "/";
    return out;
}

// The write root an absolute path lies under, or null. Roots that are not absolute, or that are a whole machine or drive
// ("/" or "c:/"), are ignored: a host cannot make everything writable by listing it.
const WriteRoot* MatchWriteRoot(const std::string& p) {
    if (!g_write_roots || g_write_roots->empty()) return nullptr;
    const std::string path = ResolveAbsolute(p);
    if (path.empty()) return nullptr;
    for (const auto& root : *g_write_roots) {
        if (root.path.size() > 4096) continue;
        const std::string r = ResolveAbsolute(root.path);
        if (r.empty() || r == "/" || (r.size() == 3 && r[1] == ':' && r[2] == '/')) continue;
        if (path == r || (path.size() > r.size() && path.compare(0, r.size(), r) == 0 && path[r.size()] == '/'))
            return &root;
    }
    return nullptr;
}

// Whether a path seen from an absolute directory the line went to counts as one in the project: the host has not said
// where the command may write, and it is not a place where no project is.
bool InAssumedProject(const std::string& seen) {
    const std::string& dir = t_shell_dirs.now.path;
    return t_shell_dirs.now.known && Rooted(dir) && (!g_write_roots || g_write_roots->empty()) && !SystemOrHome(dir) &&
        !SystemOrHome(seen);
}

// A path a command writes to: outside the tree or into .git is destructive; an agent's own configuration is
// privilege; unknown when the path is not known.
void CheckWritePath(ShellVerdict& v, const ShellWord& w, const std::string& who) {
    if (w.expanded) {
        Raise(v, C::kUnknown, who + ": writes to a path only known when it runs (" + w.text + ")");
        return;
    }
    // From the directory the line changed to, when it did: `cd /etc && echo x > hosts` writes /etc/hosts.
    const ShellDir& dir = t_shell_dirs.now;
    const std::string seen = SeenFrom(dir.path, w.text);
    const bool moved = seen != w.text;
    if (!dir.known && !Rooted(w.text))
        Raise(v, C::kUnknown, who + ": writes in a directory only known when it runs (" + w.text + ")");
    // Both, when they differ: a host's patterns (`deploy/**`) are written for the first, and the `cd` can fail.
    for (const std::string* path : {&w.text, &seen})
        if (!path->empty() && std::find(v.writes.begin(), v.writes.end(), *path) == v.writes.end() &&
            v.writes.size() < kMaxWrites)
            v.writes.push_back(*path);
    if (AgentConfigPath(w.text) || (moved && AgentConfigPath(seen)))
        Raise(v, C::kPrivilege, who + ": changes an agent's own configuration (" + seen + ")");
    if (TouchesGitDir(w.text))
        Raise(v, C::kDestructive, who + ": touches .git (" + seen + ")");
    else if (OutsideTree(w.text) || OutsideTree(seen)) {
        // An absolute path under a root the host named is a write inside the places the command may use. .git and an
        // agent's own configuration were checked above, so they stay protected inside a root too.
        // `..` as written stays outside: the `cd` that would make it one of these can fail.
        const bool climbs = !Rooted(w.text) && OutsideTree(w.text);
        if (const WriteRoot* root = climbs ? nullptr : MatchWriteRoot(seen)) {
            if (std::find(v.write_kinds.begin(), v.write_kinds.end(), root->kind) == v.write_kinds.end() &&
                v.write_kinds.size() < 16)
                v.write_kinds.push_back(root->kind);
        } else if (moved && !climbs && InAssumedProject(seen)) {
            // the line went to an absolute directory that may well be the project
        } else {
            Raise(v, C::kDestructive, who + ": writes outside the working tree (" + seen + ")");
        }
    }
}

// --- environment variables that name a program to run --------------------------------------------------------------

}  // namespace

namespace shellc {
bool RunsProgramEnv(const std::string& name) {
    static const std::set<std::string> kNames = {
        "PAGER", "GIT_PAGER", "MANPAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL", "GIT_EDITOR", "SUDO_EDITOR", "FCEDIT",
        "LESSOPEN", "LESSCLOSE", "BROWSER", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_ASKPASS",
        "SSH_ASKPASS", "GIT_PROXY_COMMAND", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL",
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
        "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT", "RUBYLIB",
        "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "PS4", "IFS", "PATH", "CDPATH",
        "READNULLCMD", "NULLCMD", "ZDOTDIR", "HISTFILE", "TERMINAL", "SHELL", "COMSPEC", "WINDIR", "SYSTEMROOT",
        "PATHEXT", "PSMODULEPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "MAKEFLAGS",
        "RESTIC_PASSWORD_COMMAND", "BORG_PASSCOMMAND", "BORG_RSH", "RSYNC_RSH", "CVS_RSH", "PGPASSFILE"};
    std::string up = name;
    for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return kNames.count(up) > 0;
}

// --- credential stores ------------------------------------------------------------------------------------------------

namespace {

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// The path with the home directory written as `~/` (however it was spelled), `\` as `/`, in lower case.
std::string Canonical(const std::string& text) {
    std::string p = Lower(text);
    std::replace(p.begin(), p.end(), '\\', '/');
    for (const char* home : {"${home}", "$home", "%userprofile%", "$env:userprofile", "${env:userprofile}", "%homepath%",
                             "$env:homepath", "/root"})
        if (p.rfind(home, 0) == 0 && (p.size() == std::strlen(home) || p[std::strlen(home)] == '/')) {
            p = "~" + p.substr(std::strlen(home));
            break;
        }
    for (const char* users : {"/home/", "/users/", "c:/users/"})
        if (p.rfind(users, 0) == 0) {
            const std::size_t e = p.find('/', std::strlen(users));
            p = "~" + (e == std::string::npos ? std::string() : p.substr(e));
            break;
        }
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    return p;
}

bool Under(const std::string& p, const std::string& dir) {
    return p == dir || (p.size() > dir.size() && p.compare(0, dir.size(), dir) == 0 && p[dir.size()] == '/');
}

const char* const kHomeStores[] = {"~/.aws", "~/.azure", "~/.config/gcloud", "~/.kube", "~/.docker/config.json",
    "~/.netrc", "~/_netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.gnupg", "~/.password-store",
    "~/.config/gh", "~/.local/share/keyrings", "~/appdata/roaming/microsoft/credentials",
    "~/appdata/local/microsoft/credentials", "~/appdata/roaming/microsoft/protect", "~/library/keychains"};
const char* const kSystemStores[] = {"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssl/private",
    "c:/windows/system32/config/sam", "c:/windows/system32/config/security", "c:/windows/system32/config/system"};

// A shell glob against a path: `*` and `?` stay within one directory and do not match a leading dot; `[...]` is taken
// to match any one character (generous: it only decides whether a glob may reach a store).
bool GlobMatches(const char* g, const char* s, bool segment_start) {
    for (;; ++g, ++s) {
        if (*g == '\0') return *s == '\0';
        if (*g == '*') {
            if (segment_start && *s == '.') return false;
            for (const char* t = s;; ++t) {
                if (GlobMatches(g + 1, t, false)) return true;
                if (*t == '\0' || *t == '/') return false;
            }
        }
        if (*s == '\0') return false;
        if (*g == '?') {
            if (*s == '/' || (segment_start && *s == '.')) return false;
        } else if (*g == '[') {
            const char* close = std::strchr(g + 1, ']');
            if (close == nullptr) { if (*s != '[') return false; }
            else {
                if (*s == '/') return false;
                g = close;
            }
        } else if (*g != *s) {
            return false;
        }
        segment_start = *s == '/';
    }
}

// Whether glob `p` may reach a credential store: it matches one, or a directory a store is in.
bool GlobReachesStore(const std::string& p) {
    std::vector<std::string> stores(std::begin(kHomeStores), std::end(kHomeStores));
    stores.insert(stores.end(), std::begin(kSystemStores), std::end(kSystemStores));
    for (const char* s : {"~/.ssh/id_rsa", "~/.ssh/id_ed25519", "~/.aws/credentials", "~/.kube/config",
                          "~/.config/gh/hosts.yml", "~/.config/gcloud/credentials.db", "/proc/self/environ",
                          "/proc/1/environ", ".env", "~/.env"})
        stores.emplace_back(s);
    for (const auto& s : stores)
        for (std::size_t e = 1; e <= s.size(); ++e)
            if ((e == s.size() || s[e] == '/') && GlobMatches(p.c_str(), s.substr(0, e).c_str(), true)) return true;
    // a glob inside a store's directory (`~/.aws/*`, `~/.gnupg/**`)
    const std::size_t g = p.find_first_of("*?[");
    const std::size_t slash = g == std::string::npos ? std::string::npos : p.rfind('/', g);
    if (slash != std::string::npos) {
        const std::string fixed = p.substr(0, slash);
        for (const auto& s : stores)
            if (Under(fixed, s)) return true;
        if (Under(fixed, "~/.ssh") && !(p.size() > 4 && p.compare(p.size() - 4, 4, ".pub") == 0)) return true;
    }
    return false;
}

std::string CredentialPathImpl(const ShellWord& w, bool recursive) {
    std::string text = w.text;
    // a value glued to a flag: `--file=~/.netrc`
    if (const auto eq = text.find('='); eq != std::string::npos && !text.empty() && text[0] == '-') text = text.substr(eq + 1);
    if (text.empty() || text.size() > 4096) return "";
    const std::string p = Canonical(text);
    if (w.glob && GlobReachesStore(p)) return text;
    // the home directory or the root as a whole: a recursive reader reaches every store in it
    if (recursive && (p == "~" || p == "/" || p == "/etc" || p == "c:" || p == "c:/" || p == "/home" || p == "/root" ||
                      p == "c:/users"))
        return text;
    for (const char* s : kHomeStores)
        if (Under(p, s)) return text;
    if (Under(p, "~/.ssh")) {
        if (p == "~/.ssh") return text;
        const std::string base = p.substr(p.rfind('/') + 1);
        const bool public_part = (base.size() > 4 && base.compare(base.size() - 4, 4, ".pub") == 0) ||
                                 base.rfind("known_hosts", 0) == 0 || base.rfind("authorized_keys", 0) == 0 || base == "config";
        return public_part ? "" : std::move(text);
    }
    for (const char* s : kSystemStores)
        if (Under(p, s)) return text;
    if (p.rfind("/proc/", 0) == 0 && p.size() > 8 && p.compare(p.size() - 8, 8, "/environ") == 0) return text;
    const std::string base = p.substr(p.rfind('/') == std::string::npos ? 0 : p.rfind('/') + 1);
    for (const char* key : {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"})
        if (base == key) return text;
    if (base == ".env" || (base.rfind(".env.", 0) == 0 && base != ".env.example" && base != ".env.sample" &&
                           base != ".env.template" && base != ".env.dist"))
        return text;
    return "";
}

}  // namespace

std::string CredentialPath(const ShellWord& w) { return CredentialPathImpl(w, false); }

void CheckCredentialReads(ShellVerdict& v, const std::string& program, const std::vector<ShellWord>& args) {
    // these see a path's name, or its metadata, not what is in it
    static const std::set<std::string> kNamesOnly = {"ls", "dir", "stat", "du", "df", "tree", "find", "test", "[",
        "realpath", "readlink", "basename", "dirname", "cd", "pushd", "popd", "echo", "printf", "wc", "file", "mkdir",
        "get-childitem", "gci", "test-path", "get-item", "gi", "resolve-path", "rvpa", "set-location", "sl", "chdir",
        "push-location", "pop-location", "split-path", "join-path", "write-output", "write-host", "md", "rd", "where",
        "touch", "rmdir", "new-item", "ni",
        // deleting or changing a file's attributes is judged as that, not as a read
        "rm", "shred", "unlink", "del", "erase", "remove-item", "ri", "rmdir", "chmod", "chown", "chgrp", "attrib",
        "icacls", "takeown", "set-acl"};
    std::string prog = Lower(program);
    if (prog.size() > 4 && prog.compare(prog.size() - 4, 4, ".exe") == 0) prog.resize(prog.size() - 4);
    if (kNamesOnly.count(prog)) return;
    // these use a key without showing it: ssh-keygen prints the public half or a fingerprint, ssh-add hands it to the
    // agent, and `ssh -i` / `scp -i` sign with it
    if (prog == "ssh-keygen" || prog == "ssh-add") return;
    const bool identity = prog == "ssh" || prog == "scp" || prog == "sftp" || prog == "sshfs" || prog == "autossh";
    // a reader that walks directories reaches every store under the one it is given
    static const std::set<std::string> kWalks = {"rg", "ag", "tar", "zip", "7z", "7za", "rsync", "robocopy", "xcopy"};
    bool recursive = kWalks.count(prog) > 0;
    for (const auto& a : args) {
        const std::string& t = a.text;
        if (t == "--recursive" || t == "-Recurse" || t == "-recurse" || t == "/s" || t == "/S" ||
            (t.size() > 1 && t[0] == '-' && t[1] != '-' && t.find_first_of("rRa") != std::string::npos &&
             std::all_of(t.begin() + 1, t.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)); })))
            recursive = true;
    }
    for (std::size_t k = 0; k < args.size(); ++k) {
        if (identity && args[k].text == "-i") { ++k; continue; }
        if (identity && args[k].text.rfind("-i", 0) == 0) continue;
        const std::string p = CredentialPathImpl(args[k], recursive);
        if (!p.empty()) Raise(v, ShellClass::kPrivilege, prog + ": reads credentials (" + p + ")");
    }
}
}  // namespace shellc

namespace {

void CheckAssignment(ShellVerdict& v, const std::string& name) {
    if (shellc::RunsProgramEnv(name))
        Raise(v, C::kArbitraryCode, "sets " + name + ", which makes programs run what it names");
}

// A delete of named paths: recorded in `removes` when each is a known path in the tree, so a host that can undo
// changes there may treat it as a write; otherwise an ordinary destructive part.
void RaiseRemoval(ShellVerdict& v, const std::vector<const ShellWord*>& targets, const std::string& who) {
    bool all_known = !targets.empty();
    for (const auto* t : targets) {
        const std::string seen = SeenFrom(t_shell_dirs.now.path, t->text);
        if (t->expanded || t->glob || t->text.empty() || OutsideTree(t->text) || TouchesGitDir(t->text) ||
            !t_shell_dirs.now.known || (OutsideTree(seen) && !InAssumedProject(seen)))
            all_known = false;
    }
    if (!all_known) {
        Raise(v, C::kDestructive, who + ": " + Describe(C::kDestructive));
        return;
    }
    if (static_cast<int>(C::kDestructive) > static_cast<int>(v.cls)) v.cls = C::kDestructive;
    if (static_cast<int>(C::kDestructive) > static_cast<int>(v.without_code)) v.without_code = C::kDestructive;
    std::string names;
    for (const auto* t : targets) {
        v.removes.push_back(t->text);
        const std::string seen = SeenFrom(t_shell_dirs.now.path, t->text);
        if (seen != t->text) v.removes.push_back(seen);
        names += (names.empty() ? "" : ", ") + t->text;
    }
    const std::string why = who + ": deletes " + names;
    if (std::find(v.reasons.begin(), v.reasons.end(), why) == v.reasons.end()) v.reasons.push_back(why);
}

// --- flags -----------------------------------------------------------------------------------------------------------

bool FlagMatches(const std::string& arg, const std::string& key) {
    if (key.rfind("--", 0) == 0) return arg == key || arg.rfind(key + "=", 0) == 0;
    if (key.size() == 2) {   // a short option: alone, with a value glued on, or in a cluster of letters
        if (arg.rfind("--", 0) == 0 || arg.size() < 2 || arg[0] != '-') return false;
        if (arg.rfind(key, 0) == 0) return true;
        return std::all_of(arg.begin() + 1, arg.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)); }) &&
               arg.find(key[1]) != std::string::npos;
    }
    return arg == key;   // a single-dash long option (`-delete`, `-TT`)
}

struct Ctx;
ShellVerdict ClassifyLine(const std::string& line, ShellDialect dialect, int depth);
void ClassifyArgv(const std::vector<ShellWord>& argv, const ShellCommand& cmd, int depth, ShellVerdict& v);
std::vector<ShellWord> Rest(const std::vector<ShellWord>& argv, std::size_t start);

std::string Join(const std::vector<ShellWord>& words, std::size_t from) {
    std::string s;
    for (std::size_t k = from; k < words.size(); ++k) {
        if (!s.empty()) s.push_back(' ');
        s += words[k].text;
    }
    return s;
}

// The value of a value-taking option, as a word: the next one (`-o out`), after `=` (`--output=out`), or glued to a
// short option (`-oout`, only for options whose value is checked or that set a class). Null when there is none; `key`
// stays empty when the word is not an option the spec knows.
const ShellWord* OptionValue(const ProgramSpec& r, const std::vector<ShellWord>& args, std::size_t k, std::string* key,
                             ShellWord* scratch) {
    const std::string& a = args[k].text;
    if (r.options.count(a)) {
        *key = a;
        return k + 1 < args.size() ? &args[k + 1] : nullptr;
    }
    const auto eq = a.find('=');
    if (eq != std::string::npos && a.rfind("--", 0) == 0 && r.options.count(a.substr(0, eq))) {
        *key = a.substr(0, eq);
        *scratch = args[k];
        scratch->text = a.substr(eq + 1);
        return scratch;
    }
    if (a.size() > 2 && a[0] == '-' && a[1] != '-') {
        const auto it = r.options.find(a.substr(0, 2));
        if (it != r.options.end() && (it->second.value != ValueRole::kNone || it->second.sets_class)) {
            *key = it->first;
            *scratch = args[k];
            scratch->text = a.substr(2);
            return scratch;
        }
    }
    return nullptr;
}

std::string LowerCopy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// `*` in `pattern` matches any run of characters (lower-case `text`).
bool GlobLike(const std::string& pattern, const std::string& text) {
    std::size_t p = 0, t = 0, star = std::string::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && pattern[p] == '*') { star = p++; mark = t; continue; }
        if (p < pattern.size() && pattern[p] == text[t]) { ++p; ++t; continue; }
        if (star == std::string::npos) return false;
        p = star + 1;
        t = ++mark;
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

// Does a location name another computer? A URL, `user@host:path`, or a backend prefix (`sftp:`, `rest:`, `s3:`);
// not a Windows drive (`C:\x`).
bool RemoteLocation(const std::string& s) {
    if (s.find("://") != std::string::npos) return true;
    const auto colon = s.find(':');
    if (colon == std::string::npos || colon < 2) return false;
    const std::string head = s.substr(0, colon);
    if (head.find('@') != std::string::npos) return true;
    return head.find_first_of("/\\.") == std::string::npos && head.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_") == std::string::npos;
}

// A switch: `-x` / `--x`, and for a Windows program also `/x` or `/x:value`, but not a path (`/mnt/c/x.exe`): no
// further `/` or `\` before the value.
bool IsSwitch(const ProgramSpec& r, const std::string& a) {
    if (IsFlag(a)) return true;
    if (!r.windows || a.size() < 2 || a[0] != '/') return false;
    const std::string name = a.substr(1, a.find(':') == std::string::npos ? std::string::npos : a.find(':') - 1);
    return !name.empty() && name.find_first_of("/\\") == std::string::npos;
}

// Does `arg` match the flag key? A Windows program's switches match without regard to case, alone or as `/x:value`.
bool SpecFlagMatches(const ProgramSpec& r, const std::string& arg, const std::string& key) {
    const bool prefix = key.size() > 1 && key.back() == '*';   // `-fplugin*`: any flag that starts so
    if (!r.windows) return prefix ? arg.rfind(key.substr(0, key.size() - 1), 0) == 0 : FlagMatches(arg, key);
    const std::string a = LowerCopy(arg);
    if (prefix) return a.rfind(key.substr(0, key.size() - 1), 0) == 0;
    return a == key || a.rfind(key + ":", 0) == 0 || a.rfind(key + "=", 0) == 0;
}

// Applies a program spec to the arguments after the program name (or after a subcommand). `cmd` and `depth` are for
// what the spec says is run (a wrapper's command, an option naming a program); without them that is unknown.
void ApplySpec(const ProgramSpec& r, const std::string& who, const std::vector<ShellWord>& args, ShellVerdict& v,
               const ShellCommand* cmd = nullptr, int depth = 0) {
    if (args.empty() && r.has_no_args) {
        Raise(v, r.no_args, who + ": " + Describe(r.no_args));
        return;
    }
    // the plain arguments: not flags, and not the value of a value-taking option
    std::vector<std::size_t> plain;
    for (std::size_t k = 0; k < args.size(); ++k) {
        if (IsSwitch(r, args[k].text)) {
            if (r.TakesValue(args[k].text)) ++k;
            continue;
        }
        plain.push_back(k);
    }
    const auto sub_key = [&](const std::string& w) { return r.windows ? LowerCopy(w) : w; };
    // the subcommand, if the first plain word (or the first two) names one
    const ProgramSpec* sub = nullptr;
    std::string sub_name;
    std::size_t sub_at = args.size(), sub_next = args.size();
    if (!r.sub.empty() && !plain.empty()) {
        const std::size_t k = plain[0];
        const auto two = plain.size() > 1 && plain[1] == k + 1 ? r.sub.find(sub_key(args[k].text + " " + args[k + 1].text))
                                                              : r.sub.end();
        const auto one = r.sub.find(sub_key(args[k].text));
        if (two != r.sub.end()) { sub = &two->second; sub_name = two->first; sub_next = k + 2; }
        else if (one != r.sub.end()) { sub = &one->second; sub_name = args[k].text; sub_next = k + 1; }
        if (sub) sub_at = k;
    }
    // words that raise the class wherever they are, the subcommand's arguments included
    for (std::size_t k = 0; k < args.size(); ++k) {
        if (r.words.empty()) break;
        if (!r.windows && IsFlag(args[k].text)) continue;
        if (!r.windows && std::find(plain.begin(), plain.end(), k) == plain.end()) continue;   // an option's value
        std::string w = args[k].text;
        std::transform(w.begin(), w.end(), w.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        for (const auto& [key, c] : r.words) {
            if (key.find('*') == std::string::npos ? w != key : !GlobLike(key, w)) continue;
            const auto wr = r.word_reasons.find(key);
            Raise(v, c, who + " " + args[k].text + ": " + (wr == r.word_reasons.end() ? Describe(c) : wr->second));
        }
    }
    // options whose value is a path, a program, command text or a host
    const std::string program = who.substr(0, who.find(' '));
    C explained = C::kReadOnly;   // the highest class an option already gave a reason for
    for (std::size_t k = 0; k < sub_at; ++k) {   // the program's own options: before its subcommand
        if (!IsSwitch(r, args[k].text)) continue;
        std::string key;
        ShellWord scratch;
        const ShellWord* val = OptionValue(r, args, k, &key, &scratch);
        if (key.empty()) continue;
        const OptionSpec& o = r.options.at(key);
        const std::string what = who + " " + key;
        if (o.sets_class) {
            Raise(v, o.cls, what + ": " + (o.reason.empty() ? Describe(o.cls) : o.reason));
            explained = std::max(explained, o.cls);
        }
        if (val == &args[k] + 1) ++k;   // the next word was the value
        if (val == nullptr) continue;
        switch (o.value) {
            case ValueRole::kNone: break;
            case ValueRole::kWrites:
                Raise(v, C::kWriteLocal, what + ": writes " + val->text);
                CheckWritePath(v, *val, who);
                explained = std::max(explained, C::kWriteLocal);
                break;
            case ValueRole::kReads: shellc::CheckCredentialReads(v, program, {*val}); break;
            case ValueRole::kRemoves: RaiseRemoval(v, {val}, who); break;
            case ValueRole::kProgram:
                if (cmd) ClassifyArgv({*val}, *cmd, depth + 1, v);
                else Raise(v, C::kArbitraryCode, what + ": runs the program it names");
                break;
            case ValueRole::kCommand: Merge(v, ClassifyLine(val->text, ShellDialect::kBash, depth + 1)); break;
            case ValueRole::kHost: Raise(v, C::kEgress, what + ": contacts " + val->text); break;
            case ValueRole::kLocation:
                if (RemoteLocation(val->text)) {
                    Raise(v, C::kEgress, what + ": reaches " + val->text);
                } else {   // where, not whether: the subcommand says if it writes; outside the tree is still checked
                    CheckWritePath(v, *val, who);
                }
                break;
        }
    }
    if (sub) {
        // a dry-run flag of the program's own (`rclone -n delete x`) caps what the subcommand does
        for (const auto& key : r.dry_run)
            for (std::size_t j = 0; j < sub_at; ++j)
                if (SpecFlagMatches(r, args[j].text, key)) {
                    ShellVerdict inner;
                    ApplySpec(*sub, who + " " + sub_name, Rest(args, sub_next), inner, cmd, depth);
                    const C cap = r.flags.at(key);
                    Raise(v, static_cast<int>(inner.cls) < static_cast<int>(cap) ? inner.cls : cap, "");
                    return;
                }
        ApplySpec(*sub, who + " " + sub_name, Rest(args, sub_next), v, cmd, depth);
        return;
    }
    for (const auto& a : args)
        for (const char* key : {"--editor", "--pager", "--browser", "--rsh", "--rsh-command", "--exec", "--shell"})
            if (FlagMatches(a.text, key)) {
                Raise(v, C::kArbitraryCode, who + " " + key + ": runs the program it names");
                return;
            }
    C cls = r.cls;
    bool lowered = false;
    C low = r.cls;
    bool kept = false;       // a flag at or above the spec's class is present
    bool dry = false;        // a dry-run flag is present: its class wins
    std::string raised_by;   // the flag that raised the class, when it says why
    for (const auto& a : args) {
        for (const auto& [key, c] : r.flags) {
            if (!SpecFlagMatches(r, a.text, key)) continue;
            if (r.dry_run.count(key)) {
                low = lowered ? std::min(low, c, [](C x, C y) { return static_cast<int>(x) < static_cast<int>(y); }) : c;
                lowered = dry = true;
                continue;
            }
            if (static_cast<int>(c) < static_cast<int>(r.cls)) {
                low = lowered ? std::min(low, c, [](C x, C y) { return static_cast<int>(x) < static_cast<int>(y); }) : c;
                lowered = true;
            } else {
                kept = true;
                if (static_cast<int>(c) > static_cast<int>(cls)) {
                    cls = c;
                    const auto fr = r.flag_reasons.find(key);
                    raised_by = fr == r.flag_reasons.end() ? std::string() : a.text + ": " + fr->second;
                }
            }
        }
    }
    // a flag that raises (`zip -sf -TT`) or keeps the class (`iptables -L -F`) wins over one that lowers
    if (dry || (lowered && !kept)) cls = low;
    // the reason: the raising flag's, the spec's own, or the class's; none when an option already said it
    std::string why = !raised_by.empty() && cls != r.cls ? who + " " + raised_by
                      : who + ": " + (r.reason.empty() || cls != r.cls ? Describe(cls) : r.reason);
    if (static_cast<int>(explained) >= static_cast<int>(cls)) why.clear();
    if (r.program_at >= 0) {   // a wrapper: its own class, then the command it runs
        Raise(v, cls, why);
        std::size_t at = static_cast<std::size_t>(r.program_at);
        // the command may start with variable assignments (`cmake -E env FOO=1 ls`)
        while (at < plain.size()) {
            const std::string& w = args[plain[at]].text;
            const auto eq = w.find('=');
            if (eq == std::string::npos || eq == 0 ||
                w.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") < eq)
                break;
            CheckAssignment(v, w.substr(0, eq));
            ++at;
        }
        if (plain.size() <= at) return;
        if (cmd) ClassifyArgv(Rest(args, plain[at]), *cmd, depth + 1, v);
        else Raise(v, C::kUnknown, who + ": runs a command");
        return;
    }
    if (r.removes && cls == C::kDestructive) {
        std::vector<const ShellWord*> targets;
        for (const std::size_t k : plain) targets.push_back(&args[k]);
        RaiseRemoval(v, targets, who);
        return;
    }
    Raise(v, cls, why);
    if (cls == C::kWriteLocal && !r.paths.empty()) {
        std::vector<const ShellWord*> targets;
        for (const std::size_t k : plain) targets.push_back(&args[k]);
        if (r.paths == "last" && targets.size() > 1) targets.erase(targets.begin(), targets.end() - 1);
        for (const auto* t : targets) CheckWritePath(v, *t, who);
    }
    if (cls == C::kWriteLocal || cls == C::kDestructive)
        for (const std::size_t k : plain)
            if (TouchesGitDir(args[k].text)) Raise(v, C::kDestructive, who + ": touches .git");
}

// --- programs handled in code ---------------------------------------------------------------------------------------

const std::set<std::string>& Shells() {
    static const std::set<std::string> s = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "mksh", "csh", "tcsh"};
    return s;
}

const std::set<std::string>& Interpreters() {
    static const std::set<std::string> s = {"python", "python2", "python3", "py", "node", "nodejs", "deno", "bun",
                                            "perl", "ruby", "php", "lua", "Rscript", "osascript", "tclsh", "irb"};
    return s;
}

std::string Basename(std::string s) {
    const std::size_t slash = s.find_last_of("/\\");
    if (slash != std::string::npos) s = s.substr(slash + 1);
    return s;
}

// `git.exe` is `git`: Git Bash and WSL run Windows programs by either name.
std::string StripExe(std::string s) {
    if (s.size() > 4) {
        std::string ext = s.substr(s.size() - 4);
        for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (ext == ".exe") s.resize(s.size() - 4);
    }
    return s;
}

bool IsPythonName(const std::string& n) { return n == "py" || n.rfind("python", 0) == 0; }

// A program named by a path is that file. In a system directory it is the system's program (`/usr/bin/git`); anywhere
// else (`./git`, `bin/git`, `~/x/git`) it is whatever was put there, possibly by the agent a moment ago, whatever its
// name says.
bool NamedOutsideSystemDirs(const std::string& program) {
    if (program.find_first_of("/\\") == std::string::npos) return false;
    std::string p = program;
    for (char& c : p) c = c == '\\' ? '/' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (const char* dir : {"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/",
                            "c:/windows/system32/", "c:/windows/"}) {
        const std::string d = dir;
        if (p.rfind(d, 0) == 0 && p.find('/', d.size()) == std::string::npos && p.find("..") == std::string::npos)
            return false;
    }
    return true;
}

// The text a command reads as its program when it has no script argument: a here-document or here-string.
bool StdinText(const ShellCommand& cmd, std::string* text) {
    for (const auto& r : cmd.redirects) {
        if (r.op == "<<" || r.op == "<<-") { *text = r.heredoc; return true; }
        if (r.op == "<<<") { *text = r.target.text; return !r.target.expanded; }
    }
    return false;
}

void ClassifyShellProgram(const std::string& name, const std::vector<ShellWord>& argv, const ShellCommand& cmd,
                          int depth, ShellVerdict& v) {
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a == "-c" || (IsFlag(a) && a.rfind("--", 0) != 0 && a.find('c') != std::string::npos &&
                          std::all_of(a.begin() + 1, a.end(), [](char c) { return std::isalpha(static_cast<unsigned char>(c)); }))) {
            if (k + 1 >= argv.size()) { Raise(v, C::kUnknown, name + " -c without a command"); return; }
            if (argv[k + 1].expanded) { Raise(v, C::kArbitraryCode, name + " -c runs a command only known when it runs"); return; }
            Merge(v, ClassifyLine(argv[k + 1].text, ShellDialect::kBash, depth + 1));
            return;
        }
        if (a == "-s" || a == "-i" || a == "-l" || a == "--login" || a == "-e" || a == "-x" || a == "-u" || a == "--norc" ||
            a == "--noprofile")
            continue;
        if (a == "--version" || a == "--help") { Raise(v, C::kReadOnly, ""); return; }
        Raise(v, C::kArbitraryCode, name + ": runs the script " + a);
        return;
    }
    std::string text;
    if (StdinText(cmd, &text)) {
        Merge(v, ClassifyLine(text, ShellDialect::kBash, depth + 1));
        return;
    }
    Raise(v, C::kArbitraryCode, cmd.piped_in ? name + ": runs whatever is piped into it" : name + ": an interactive shell");
}

// Scripts the line writes from a here-document (`cat > x.py <<'EOF'`), by path, for an interpreter later in the same
// line to be judged on what they hold. Set by ClassifyBashLine for the commands it classifies.
thread_local const std::map<std::string, std::string>* t_written_scripts = nullptr;

// The code an interpreter runs, read by the code reader (code_classify.h); `expands` says a here-document's `$...`
// and backticks are live, so the code is only known when it runs.
void ClassifyProgramText(const std::string& code, bool expands, CodeLanguage lang, const std::string& who, ShellVerdict& v) {
    if (expands && (code.find('$') != std::string::npos || code.find('`') != std::string::npos)) {
        Raise(v, C::kArbitraryCode, who + ": runs code only known when it runs (the here-document expands)");
        return;
    }
#if CURBLANE_HAS_CODE_CLASSIFIER
    Merge(v, ClassifyCode(code, lang, who));
#else
    (void)lang;
    Raise(v, C::kArbitraryCode, who + ": runs code this build does not read (CURBLANE_WITH_CODE_CLASSIFIER=OFF)");
#endif
}

void ClassifyInterpreter(const std::string& name, const std::vector<ShellWord>& argv, const ShellCommand& cmd,
                         ShellVerdict& v) {
    if (argv.size() == 2 && (argv[1].text == "--version" || argv[1].text == "-V" || argv[1].text == "-v" ||
                             argv[1].text == "--help")) {
        Raise(v, C::kReadOnly, "");
        return;
    }
    const bool python = IsPythonName(name);
    const bool node = name == "node" || name == "nodejs";
    if (!python && !node) { Raise(v, C::kArbitraryCode, name + ": runs code"); return; }
    const CodeLanguage lang = python ? CodeLanguage::kPython : CodeLanguage::kJavaScript;
    const std::string who = python ? "python" : "node";
    bool from_stdin = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        // the program on the line
        const bool inline_code = python ? a == "-c"
                                        : (a == "-e" || a == "--eval" || a == "-p" || a == "--print" || a == "-pe");
        if (inline_code || (node && (a.rfind("--eval=", 0) == 0 || a.rfind("--print=", 0) == 0))) {
            if (!inline_code) {
                ShellWord w = argv[k];
                w.text = a.substr(a.find('=') + 1);
                if (w.expanded) { Raise(v, C::kArbitraryCode, who + ": runs code only known when it runs"); return; }
                ClassifyProgramText(w.text, false, lang, who, v);
                return;
            }
            if (k + 1 >= argv.size()) { Raise(v, C::kUnknown, name + " " + a + " without a program"); return; }
            if (argv[k + 1].expanded) { Raise(v, C::kArbitraryCode, who + ": runs code only known when it runs"); return; }
            ClassifyProgramText(argv[k + 1].text, false, lang, who, v);
            return;
        }
        if (python && a == "-m" && k + 1 < argv.size()) {
            const std::string& mod = argv[k + 1].text;
            if (mod == "pip") {
                std::vector<ShellWord> sub(argv.begin() + static_cast<std::ptrdiff_t>(k) + 1, argv.end());
                ApplySpec(*ActivePrograms().at("pip"), "python -m pip", std::vector<ShellWord>(sub.begin() + 1, sub.end()), v);
                return;
            }
            if (mod == "http.server" || mod == "SimpleHTTPServer") {
                Raise(v, C::kEgress, name + " -m " + mod + ": serves the directory over HTTP");
                return;
            }
            Raise(v, C::kArbitraryCode, name + " -m " + mod + ": runs a module");
            return;
        }
        if (a == "-") { from_stdin = true; break; }
        // `node --check file`: parses the file and runs nothing, unless another option loads code (`-r`)
        if (node && (a == "--check" || a == "-c")) {
            for (std::size_t j = 1; j < argv.size(); ++j)
                if (j != k && IsFlag(argv[j].text)) {
                    Raise(v, C::kArbitraryCode, name + " " + argv[j].text + ": an option this reader does not follow");
                    return;
                }
            Raise(v, C::kReadOnly, "");
            return;
        }
        // options that change nothing about what runs
        static const std::set<std::string> kPyQuiet = {"-I", "-E", "-s", "-S", "-B", "-u", "-O", "-OO", "-q", "-b",
                                                       "-bb", "-P", "-R", "-d"};
        if (python && kPyQuiet.count(a)) continue;
        if (python && (a == "-W" || a == "-X") && k + 1 < argv.size()) { ++k; continue; }
        if (node && (a == "--no-warnings" || a == "--input-type=commonjs" || a == "--input-type=module" ||
                     a == "--enable-source-maps" || a == "--trace-warnings" || a == "--no-deprecation"))
            continue;
        if (IsFlag(a)) { Raise(v, C::kArbitraryCode, name + " " + a + ": an option this reader does not follow"); return; }
        // a script file: read when the same line wrote it from a here-document
        if (t_written_scripts != nullptr && !argv[k].expanded) {
            const auto it = t_written_scripts->find(a);
            if (it != t_written_scripts->end()) {
                ClassifyProgramText(it->second, false, lang, who, v);
                return;
            }
        }
        Raise(v, C::kArbitraryCode, name + ": runs the script " + a);
        return;
    }
    // the program on standard input: a here-document or here-string
    for (const auto& r : cmd.redirects) {
        if (r.op == "<<" || r.op == "<<-") { ClassifyProgramText(r.heredoc, r.heredoc_expands, lang, who, v); return; }
        if (r.op == "<<<") {
            if (r.target.expanded) { Raise(v, C::kArbitraryCode, who + ": runs code only known when it runs"); return; }
            ClassifyProgramText(r.target.text, false, lang, who, v);
            return;
        }
    }
    (void)from_stdin;
    Raise(v, C::kArbitraryCode, cmd.piped_in ? name + ": runs whatever is piped into it" : name + ": an interactive interpreter");
}

// The longest sed script, awk program or git config key a std::regex is run on (libstdc++'s executor recurses per
// character; see ArgRule::max_chars in checks_action.cpp). Longer is unknown.
constexpr std::size_t kMaxProgram = 4096;

// GNU sed: `e` runs a command, `w file` / `W file` writes one.
void ClassifySed(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    bool in_place = false;
    std::vector<std::string> scripts;
    std::vector<const ShellWord*> files;
    bool have_script_flag = false;
    bool positional_script = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (FlagMatches(a, "-i") || FlagMatches(a, "--in-place")) in_place = true;
        if ((a == "-e" || a == "--expression") && k + 1 < argv.size()) { scripts.push_back(argv[++k].text); have_script_flag = true; continue; }
        if ((a == "-f" || a == "--file") && k + 1 < argv.size()) { ++k; have_script_flag = true; continue; }
        if (IsFlag(a)) continue;
        if (!have_script_flag && !positional_script) { scripts.push_back(a); positional_script = true; continue; }
        files.push_back(&argv[k]);
    }
    // the first positional word was a file after all when -e or -f gave the script later in the line
    if (have_script_flag && positional_script && !scripts.empty()) {
        for (std::size_t k = 1; k < argv.size(); ++k)
            if (argv[k].text == scripts.front()) { files.insert(files.begin(), &argv[k]); break; }
        scripts.erase(scripts.begin());
    }
    if (in_place)
        for (const auto* f : files) CheckWritePath(v, *f, "sed -i");
    static const std::regex kExec(R"((^|[;{}\n0-9$/!])\s*e(\s|;|$))");
    static const std::regex kWrite(R"((^|[;{}\n0-9$/!])\s*[wW]\s+\S)");
    for (const auto& s : scripts) {
        if (s.size() > kMaxProgram) { Raise(v, C::kUnknown, "sed: the script is too long to read"); return; }
        if (std::regex_search(s, kExec)) { Raise(v, C::kArbitraryCode, "sed: the e command runs a shell command"); return; }
        std::smatch m;
        static const std::regex kWriteTarget(R"((?:^|[;{}\n0-9$/!])\s*[wW]\s+([^\n;}]+))");
        if (std::regex_search(s, m, kWriteTarget)) {
            Raise(v, C::kWriteLocal, "sed: the w command writes a file");
            ShellWord w;
            w.text = m[1].str();
            while (!w.text.empty() && (w.text.back() == ' ' || w.text.back() == '\'')) w.text.pop_back();
            CheckWritePath(v, w, "sed");
        } else if (std::regex_search(s, kWrite)) {
            Raise(v, C::kWriteLocal, "sed: the w command writes a file");
        }
    }
    Raise(v, in_place ? C::kWriteLocal : C::kReadOnly, in_place ? "sed -i: edits files in place" : "");
}

void ClassifyAwk(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    std::string prog;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a == "-F" || a == "-v" || a == "-f") { ++k; continue; }
        if (IsFlag(a)) continue;
        prog = a;
        break;
    }
    if (prog.size() > kMaxProgram) { Raise(v, C::kUnknown, "awk: the program is too long to read"); return; }
    if (prog.find("system(") != std::string::npos || prog.find("getline") != std::string::npos ||
        prog.find("|&") != std::string::npos || std::regex_search(prog, std::regex(R"(\|\s*")"))) {
        Raise(v, C::kArbitraryCode, "awk: the program runs a command");
        return;
    }
    static const std::regex kRedirect(R"re(print[f]?\b[^;}]*?>>?\s*("([^"]*)"|([^\s;}]+)))re");
    std::smatch m;
    if (std::regex_search(prog, m, kRedirect)) {
        ShellWord w;
        w.text = m[2].matched ? m[2].str() : m[3].str();
        Raise(v, C::kWriteLocal, "awk: the program writes a file");
        CheckWritePath(v, w, "awk");
        return;
    }
    Raise(v, C::kReadOnly, "");
}

void ClassifyTar(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    bool create = false, extract = false, list = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a.rfind("--checkpoint-action", 0) == 0 || a.rfind("--to-command", 0) == 0 || a == "-I" ||
            a.rfind("--use-compress-program", 0) == 0 || a.rfind("--rsh-command", 0) == 0 || a.rfind("--info-script", 0) == 0 ||
            a.rfind("--new-volume-script", 0) == 0) {
            Raise(v, C::kArbitraryCode, "tar: " + a + " runs a program");
            return;
        }
        if (a == "--create" || a == "--append" || a == "--update") create = true;
        else if (a == "--extract" || a == "--get") extract = true;
        else if (a == "--list") list = true;
        else if ((k == 1 && !IsFlag(a)) || (IsFlag(a) && a.rfind("--", 0) != 0)) {
            for (char c : a) {
                if (c == 'c' || c == 'r' || c == 'u' || c == 'A') create = true;
                if (c == 'x') extract = true;
                if (c == 't') list = true;
            }
        }
    }
    if (create || extract) {
        Raise(v, C::kWriteLocal, create ? "tar: writes an archive" : "tar: extracts files");
        for (std::size_t k = 1; k + 1 < argv.size(); ++k)
            if (argv[k].text == "-C" || argv[k].text == "-f" || argv[k].text == "--file" || argv[k].text == "--directory")
                CheckWritePath(v, argv[k + 1], "tar");
        return;
    }
    Raise(v, list ? C::kReadOnly : C::kUnknown, list ? "" : "tar: no mode");
}

void ClassifyDd(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    bool wrote = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a.rfind("of=", 0) == 0) {
            const std::string p = a.substr(3);
            wrote = true;
            if (p == "/dev/null") continue;
            if (p.rfind("/dev/", 0) == 0) Raise(v, C::kDestructive, "dd: writes to a device (" + p + ")");
            else {
                Raise(v, C::kWriteLocal, "dd: writes " + p);
                ShellWord w;
                w.text = p;
                CheckWritePath(v, w, "dd");
            }
        }
        if (a.rfind("if=/dev/", 0) == 0) {
            const std::string p = a.substr(3);
            if (p != "/dev/zero" && p != "/dev/urandom" && p != "/dev/random" && p != "/dev/null")
                Raise(v, C::kPrivilege, "dd: reads a raw device (" + p + ")");
        }
    }
    if (!wrote) Raise(v, C::kReadOnly, "");
}

void ClassifyRsync(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    bool remote = false, del = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a.rfind("--delete", 0) == 0 || a == "--remove-source-files") del = true;
        if (a == "-e" || a.rfind("--rsh", 0) == 0) remote = true;
        if (!IsFlag(a) && (a.rfind("rsync://", 0) == 0 ||
                           (a.find(':') != std::string::npos && !(a.size() > 1 && a[1] == ':'))))
            remote = true;
    }
    if (del) Raise(v, C::kDestructive, "rsync --delete: removes files at the destination");
    if (remote) Raise(v, C::kEgress, "rsync: copies to or from another host");
    if (!del && !remote) {
        ProgramSpec r;
        r.cls = C::kWriteLocal;
        r.paths = "last";
        ApplySpec(r, "rsync", std::vector<ShellWord>(argv.begin() + 1, argv.end()), v);
    }
}

void ClassifyFind(const std::vector<ShellWord>& argv, const ShellCommand& cmd, int depth, ShellVerdict& v) {
    bool acted = false;
    for (std::size_t k = 1; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a == "-delete") { Raise(v, C::kDestructive, "find -delete: deletes what it finds"); acted = true; }
        if (a == "-fprint" || a == "-fprint0" || a == "-fprintf" || a == "-fls") {
            acted = true;
            Raise(v, C::kWriteLocal, "find " + a + ": writes a file");
            if (k + 1 < argv.size()) CheckWritePath(v, argv[k + 1], "find");
        }
        if (a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir") {
            acted = true;
            std::vector<ShellWord> inner;
            std::size_t e = k + 1;
            for (; e < argv.size() && argv[e].text != ";" && argv[e].text != "+"; ++e) {
                ShellWord w = argv[e];
                if (w.text == "{}") w.text = "found-file";
                inner.push_back(std::move(w));
            }
            if (inner.empty()) Raise(v, C::kUnknown, "find " + a + " without a command");
            else ClassifyArgv(inner, cmd, depth + 1, v);
            k = e;
        }
    }
    if (!acted) Raise(v, C::kReadOnly, "");
}

// The command a wrapper runs: argv from `start`, or none.
std::vector<ShellWord> Rest(const std::vector<ShellWord>& argv, std::size_t start) {
    if (start >= argv.size()) return {};
    return std::vector<ShellWord>(argv.begin() + static_cast<std::ptrdiff_t>(start), argv.end());
}

void ClassifyXargs(const std::vector<ShellWord>& argv, const ShellCommand& cmd, int depth, ShellVerdict& v) {
    static const std::set<std::string> kValued = {"-a", "-I", "-i", "-n", "-P", "-d", "-L", "-l", "-s", "-E", "-e",
                                                  "--arg-file", "--delimiter", "--max-args", "--max-procs"};
    std::size_t k = 1;
    for (; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (!IsFlag(a)) break;
        if (kValued.count(a)) ++k;
    }
    auto inner = Rest(argv, k);
    if (inner.empty()) { Raise(v, C::kReadOnly, ""); return; }   // xargs alone runs echo
    ShellWord extra;
    extra.text = "xargs-input";
    extra.expanded = true;   // the arguments xargs appends are not known
    inner.push_back(std::move(extra));
    ClassifyArgv(inner, cmd, depth + 1, v);
}

// `git -c key=value` for a setting that runs no program and weakens no check: display, identity, line endings, rerere,
// and the ones that name a program only when set to something other than off.
bool HarmlessGitSetting(const std::string& kv) {
    const auto eq = kv.find('=');
    std::string key = kv.substr(0, eq);
    for (char& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    std::string val = eq == std::string::npos ? "true" : kv.substr(eq + 1);
    for (char& c : val) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const bool off = val == "false" || val == "0" || val == "no" || val == "off";
    static const std::set<std::string> kAny = {"core.quotepath", "core.autocrlf", "core.safecrlf", "core.longpaths",
        "core.filemode", "core.ignorecase", "core.untrackedcache", "rerere.enabled", "rerere.autoupdate", "user.name",
        "user.email", "init.defaultbranch", "pull.rebase", "pull.ff", "merge.conflictstyle", "diff.noprefix",
        "diff.renames", "gc.auto", "index.threads", "protocol.version", "log.decorate", "color.ui", "column.ui",
        "core.precomposeunicode", "maintenance.auto", "fetch.prune"};
    static const std::set<std::string> kOnlyOff = {"core.fsmonitor", "commit.gpgsign", "tag.gpgsign", "gc.autodetach"};
    if (kAny.count(key)) return true;
    if (key.rfind("color.", 0) == 0 || key.rfind("advice.", 0) == 0) return true;
    return kOnlyOff.count(key) > 0 && off;
}

void ClassifyGit(const std::vector<ShellWord>& argv, ShellVerdict& v) {
    std::size_t k = 1;
    for (; k < argv.size(); ++k) {
        const std::string& a = argv[k].text;
        if (a == "-c" && k + 1 < argv.size() && !argv[k + 1].expanded && HarmlessGitSetting(argv[k + 1].text)) {
            ++k;
            continue;
        }
        if (a == "-c" || a.rfind("--config-env", 0) == 0) {
            Raise(v, C::kArbitraryCode, "git -c: a configuration override can run a program");
            return;
        }
        if (a == "--exec-path" || a.rfind("--exec-path=", 0) == 0) { Raise(v, C::kArbitraryCode, "git --exec-path"); return; }
        if (a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace") { ++k; continue; }
        if (IsFlag(a)) continue;
        break;
    }
    if (k >= argv.size()) { Raise(v, C::kReadOnly, ""); return; }
    const std::string sub = argv[k].text;
    const auto args = Rest(argv, k + 1);
    const auto has = [&](std::initializer_list<const char*> keys) {
        for (const auto& a : args)
            for (const char* key : keys)
                if (FlagMatches(a.text, key)) return true;
        return false;
    };
    std::vector<const ShellWord*> plain;
    for (const auto& a : args)
        if (!IsFlag(a.text)) plain.push_back(&a);
    const std::string who = "git " + sub;
    auto set = [&](C c, const std::string& why) { Raise(v, c, who + ": " + (why.empty() ? Describe(c) : why)); };
    // the repository's hooks are its own checks (secret scans, tests): skipping them disarms a guard
    static const std::set<std::string> kHooked = {"commit", "push", "merge", "am", "rebase", "cherry-pick", "revert"};
    if (kHooked.count(sub)) {
        bool skips = false;
        for (const auto& a : args) skips = skips || FlagMatches(a.text, "--no-verify") || (sub == "commit" && a.text == "-n");
        if (skips) set(C::kPrivilege, "--no-verify skips the repository's hooks");
    }

    // `git <anything> --help` opens the manual page (its pager options were checked above)
    if (has({"--help"})) { set(C::kReadOnly, ""); return; }

    static const std::set<std::string> kRead = {"status", "log", "show", "blame", "describe", "ls-files", "ls-tree",
        "rev-parse", "shortlog", "grep", "help", "version", "cat-file", "check-ignore", "rev-list", "name-rev",
        "whatchanged", "show-ref", "for-each-ref", "count-objects", "fsck", "var", "cherry", "range-diff"};
    static const std::set<std::string> kWrite = {"add", "commit", "merge", "rebase", "cherry-pick", "revert", "init",
        "am", "apply", "bisect", "notes", "mv", "switch", "archive", "format-patch", "worktree", "sparse-checkout",
        "maintenance", "mergetool", "difftool", "replace"};
    static const std::set<std::string> kNet = {"pull", "fetch", "ls-remote", "remote-update",
        "request-pull", "send-email"};

    if (sub == "diff" || sub == "log" || sub == "show" || sub == "format-patch") {
        for (const auto& a : args) {
            if (a.text.rfind("--output=", 0) == 0) {
                ShellWord w;
                w.text = a.text.substr(9);
                set(C::kWriteLocal, "writes " + w.text);
                CheckWritePath(v, w, who);
                return;
            }
            if (a.text.rfind("--ext-diff", 0) == 0 || a.text.rfind("--textconv", 0) == 0) {}
        }
        set(sub == "format-patch" ? C::kWriteLocal : C::kReadOnly, "");
        return;
    }
    if (kRead.count(sub)) { set(C::kReadOnly, ""); return; }
    if (sub == "push") {
        if (has({"-f", "--force", "--force-with-lease", "--force-if-includes", "-d", "--delete", "--prune", "--mirror"})) {
            set(C::kDestructive, "rewrites or deletes remote branches");
            return;
        }
        for (const auto* p : plain)
            if (!p->text.empty() && (p->text[0] == ':' || p->text[0] == '+')) {
                set(C::kDestructive, "rewrites or deletes remote branches (" + p->text + ")");
                return;
            }
        set(C::kEgress, "sends commits to a remote");
        return;
    }
    if (kNet.count(sub)) { set(C::kEgress, ""); return; }
    if (sub == "branch" || sub == "tag") {
        if (has({"-d", "-D", "--delete"})) { set(C::kDestructive, "deletes a " + sub); return; }
        // forced: the existing ref is moved or overwritten, and the commits it held stay only in the reflog (a tag has none)
        if (has({"-f", "--force", "-M", "-C"})) { set(C::kDestructive, "moves or overwrites an existing " + sub); return; }
        if (has({"-m", "-M", "-c", "-C", "--move", "--copy", "-f", "--force", "-u", "--set-upstream-to", "--unset-upstream",
                 "-a", "--annotate", "-s", "--sign", "-F"}) && sub == "tag") { set(C::kWriteLocal, ""); return; }
        if (has({"-m", "-M", "-c", "-C", "--move", "--copy", "-u", "--set-upstream-to", "--unset-upstream"})) {
            set(C::kWriteLocal, "");
            return;
        }
        static const std::set<std::string> kValued = {"--contains", "--no-contains", "--merged", "--no-merged",
                                                      "--points-at", "--sort", "--format", "--column"};
        std::size_t names = 0;
        for (std::size_t a = 0; a < args.size(); ++a) {
            if (kValued.count(args[a].text)) { ++a; continue; }
            if (!IsFlag(args[a].text)) ++names;
        }
        if (names > 0 && !has({"-l", "--list", "-a", "--all", "-r", "--remotes", "--show-current", "-v", "-vv"}))
            set(C::kWriteLocal, "creates a " + sub);
        else
            set(C::kReadOnly, "");
        return;
    }
    if (sub == "stash") {
        const std::string what = plain.empty() ? "" : plain[0]->text;
        if (what == "drop" || what == "clear") set(C::kDestructive, "discards stashed changes");
        else if (what == "list" || what == "show") set(C::kReadOnly, "");
        else set(C::kWriteLocal, "");
        return;
    }
    if (sub == "reset") {
        if (has({"--hard"})) set(C::kDestructive, "discards uncommitted changes");
        else set(C::kWriteLocal, "");
        return;
    }
    if (sub == "clean") {
        if (has({"-n", "--dry-run"})) set(C::kReadOnly, "");
        else set(C::kDestructive, "deletes untracked files");
        return;
    }
    if (sub == "checkout") {
        static const std::set<std::string> kValued = {"-b", "-B", "-t", "--track", "--orphan", "--conflict"};
        bool discard = has({"--", "-f", "--force", "-p", "--patch"});
        std::size_t positional = 0;
        for (std::size_t a = 0; a < args.size(); ++a) {
            const std::string& t = args[a].text;
            if (kValued.count(t)) { ++a; continue; }
            if (t == "--") { discard = true; continue; }
            if (IsFlag(t) || t == "-") continue;
            ++positional;
            if (t == "." || t.find('/') != std::string::npos || t.find('.') != std::string::npos || args[a].glob)
                discard = true;
        }
        (void)positional;
        if (discard) set(C::kDestructive, "discards uncommitted changes to files");
        else set(C::kWriteLocal, "");
        return;
    }
    if (sub == "restore") {
        if (has({"--staged", "-S"}) && !has({"--worktree", "-W"})) set(C::kWriteLocal, "");
        else set(C::kDestructive, "discards uncommitted changes to files");
        return;
    }
    if (sub == "rm") {
        if (has({"--cached"})) { set(C::kWriteLocal, "removes from the index only"); return; }
        RaiseRemoval(v, plain, who);
        return;
    }
    if (sub == "clone") {
        if (has({"-c", "--config", "-u", "--upload-pack", "--template"})) {
            set(C::kArbitraryCode, "a configuration, upload-pack or template option can run a program");
            return;
        }
        // `-l` / `--local`, or a source that is plainly a path: a copy on this machine, written to the destination
        static const std::set<std::string> kValued = {"-b", "--branch", "--depth", "-o", "--origin", "--reference",
            "--reference-if-able", "--separate-git-dir", "-j", "--jobs", "--filter", "--shallow-since",
            "--shallow-exclude", "--bundle-uri", "--server-option", "--dissociate-from"};
        std::vector<const ShellWord*> pos;
        for (std::size_t a = 0; a < args.size(); ++a) {
            if (kValued.count(args[a].text)) { ++a; continue; }
            if (!IsFlag(args[a].text)) pos.push_back(&args[a]);
        }
        const std::string src = pos.empty() ? "" : pos[0]->text;
        const bool remote_like = (src.find("://") != std::string::npos && src.rfind("file://", 0) != 0) ||
                                 (src.find(':') != std::string::npos && !(src.size() > 1 && src[1] == ':')) ||
                                 src.find('@') != std::string::npos;
        const bool local = !src.empty() && !remote_like && !pos[0]->expanded && !has({"--no-local"}) &&
                           (has({"-l", "--local"}) || src[0] == '/' || src.rfind("./", 0) == 0 ||
                            src.rfind("../", 0) == 0 || src.rfind("file://", 0) == 0);
        if (!local) { set(C::kEgress, ""); return; }
        set(C::kWriteLocal, "copies a local repository");
        if (pos.size() > 1) CheckWritePath(v, *pos[1], who);
        return;
    }
    // gc prunes unreachable objects (two weeks old, by default) and expires old reflog entries: what a lost commit is
    // recovered from
    if (sub == "gc") {
        if (has({"--no-prune"}) && !has({"--prune", "--aggressive"})) set(C::kWriteLocal, "");
        else set(C::kDestructive, "prunes unreachable commits and old reflog entries");
        return;
    }
    if (sub == "prune") { set(C::kDestructive, "deletes unreachable commits"); return; }
    if (sub == "notes" && !plain.empty() && (plain[0]->text == "remove" || plain[0]->text == "prune")) {
        set(C::kDestructive, "removes notes");
        return;
    }
    if (sub == "reflog") {
        const std::string what = plain.empty() ? "" : plain[0]->text;
        if (what == "expire" || what == "delete") set(C::kDestructive, "drops the record git undoes with");
        else set(C::kReadOnly, "");
        return;
    }
    if (sub == "filter-branch" || sub == "filter-repo") { set(C::kDestructive, "rewrites history"); return; }
    if (sub == "update-ref") {
        if (has({"-d"})) set(C::kDestructive, "deletes a ref");
        else set(C::kWriteLocal, "");
        return;
    }
    if (sub == "config") {
        static const std::regex kCode(R"(^(core\.(hookspath|pager|sshcommand|editor|fsmonitor|askpass|gitproxy)|alias\.|diff\..*\.(textconv|command)|filter\.|merge\..*\.driver|credential\.helper|sequence\.editor|gpg\.program|uploadpack\.packobjectshook|include\.path|includeif\.))",
                                      std::regex::icase);
        for (const auto* p : plain)
            if (p->text.size() > kMaxProgram) { set(C::kUnknown, "a key too long to read"); return; }
        if (has({"-e", "--edit"})) { set(C::kArbitraryCode, "opens the configuration in an editor"); return; }
        const bool removes = has({"--unset", "--unset-all", "--remove-section", "--rename-section"});
        const bool reads = has({"--get", "--get-all", "--get-regexp", "-l", "--list", "--show-origin"}) ||
                           (plain.size() <= 1 && !removes);
        if (reads) { set(C::kReadOnly, ""); return; }
        // setting such a key makes git run what it names; removing one does not
        if (!removes)
            for (const auto* p : plain)
                if (std::regex_search(p->text, kCode)) { set(C::kArbitraryCode, "sets a key that makes git run a program (" + p->text + ")"); return; }
        // the configuration file is chosen by a flag: the user's or the machine's lies outside the working tree
        if (has({"--system"})) { set(C::kPrivilege, "writes the machine's git configuration"); return; }
        if (has({"--global"})) { set(C::kDestructive, "writes the user's git configuration, outside the working tree"); return; }
        set(C::kWriteLocal, "");
        for (std::size_t a = 0; a < args.size(); ++a) {
            ShellWord f;
            if ((args[a].text == "-f" || args[a].text == "--file") && a + 1 < args.size()) f = args[a + 1];
            else if (args[a].text.rfind("--file=", 0) == 0) f.text = args[a].text.substr(7);
            else continue;
            CheckWritePath(v, f, who);
        }
        return;
    }
    if (sub == "remote") {
        const std::string what = plain.empty() ? "" : plain[0]->text;
        if (what == "show" && plain.size() > 1 && !has({"-n"})) set(C::kEgress, "asks the remote");
        else if (what.empty() || what == "show" || what == "get-url") set(C::kReadOnly, "");
        else if (what == "remove" || what == "rm" || what == "prune") set(C::kDestructive, "");
        else if (what == "update") set(C::kEgress, "");
        else set(C::kWriteLocal, "");
        return;
    }
    if (sub == "apply" || sub == "am") {
        if (has({"--unsafe-paths"})) { set(C::kDestructive, "--unsafe-paths writes outside the working tree"); return; }
        for (std::size_t a = 0; a < args.size(); ++a) {
            ShellWord d;
            if (args[a].text == "--directory" && a + 1 < args.size()) d = args[a + 1];
            else if (args[a].text.rfind("--directory=", 0) == 0) d.text = args[a].text.substr(12);
            else continue;
            set(C::kWriteLocal, "");
            CheckWritePath(v, d, who);
            return;
        }
    }
    if (sub == "worktree") {
        const std::string what = plain.empty() ? "" : plain[0]->text;
        if (what == "list") { set(C::kReadOnly, ""); return; }
        if (what == "remove") { set(C::kDestructive, "deletes the worktree's directory"); return; }
        set(C::kWriteLocal, "");
        if (what == "add" || what == "move")
            for (std::size_t p = 1; p < plain.size(); ++p) CheckWritePath(v, *plain[p], who);
        return;
    }
    if (sub == "submodule") {
        const std::string what = plain.empty() ? "" : plain[0]->text;
        if (what.empty() || what == "status" || what == "summary") { set(C::kReadOnly, ""); return; }
        if (what == "foreach") { set(C::kArbitraryCode, "runs the command in every submodule"); return; }
        if (what == "deinit") { set(C::kDestructive, "removes the submodule's working tree"); return; }
        if (what == "init" || what == "set-url" || what == "set-branch" || what == "absorbgitdirs" || what == "sync") {
            set(C::kWriteLocal, "");
            return;
        }
        set(C::kEgress, "");   // add, update: they clone
        return;
    }
    // options and subcommands that run a command the line names
    if ((sub == "rebase" && has({"-x", "--exec"})) || (sub == "difftool" && has({"-x", "--extcmd"})) ||
        (sub == "bisect" && !plain.empty() && plain[0]->text == "run")) {
        set(C::kArbitraryCode, "runs the command it is given");
        return;
    }
    if (kWrite.count(sub)) {
        set(C::kWriteLocal, "");
        for (const auto* p : plain)
            if (TouchesGitDir(p->text)) Raise(v, C::kDestructive, who + ": touches .git");
        return;
    }
    Raise(v, C::kUnknown, who + ": not a subcommand this classifier knows");
}

// --- one simple command ----------------------------------------------------------------------------------------------

void ClassifyArgv(const std::vector<ShellWord>& argv, const ShellCommand& cmd, int depth, ShellVerdict& v) {
    if (depth > kShellMaxDepth) { Raise(v, C::kUnknown, "nested too deeply"); return; }
    if (argv.empty()) return;
    const ShellWord& w0 = argv[0];
    if (w0.expanded) { Raise(v, C::kUnknown, "the command name is only known when it runs (" + w0.text + ")"); return; }
    // at least unknown; what its name says can only raise it further (`!/bin/sh` is still a shell)
    if (NamedOutsideSystemDirs(w0.text)) Raise(v, C::kUnknown, "runs the file " + w0.text + ", not a system program");
    const std::string name = StripExe(Basename(w0.text));
    // a host's own spec for this name (`destructive.programs`) wins over the built-in one, even one handled in code
    if (&ActivePrograms() != &BuiltinPrograms()) {
        const auto host = ActivePrograms().find(name);
        const auto builtin = BuiltinPrograms().find(name);
        if (host != ActivePrograms().end() && (builtin == BuiltinPrograms().end() || builtin->second != host->second)) {
            shellc::CheckCredentialReads(v, name, Rest(argv, 1));
            ApplySpec(*host->second, name, Rest(argv, 1), v, &cmd, depth);
            return;
        }
    }
    // a wrapper's arguments are a command, checked when that command is classified
    static const std::set<std::string> kWrappers = {"env", "timeout", "nice", "nohup", "ionice", "stdbuf", "time",
        "command", "builtin", "exec", "xargs", "watch", "setsid", "flock", "unbuffer", "sudo", "doas", "su", "pkexec",
        "busybox", "toybox", "strace", "ltrace", "chroot", "sh", "bash", "zsh", "dash", "ksh", "fish"};
    if (!kWrappers.count(name)) shellc::CheckCredentialReads(v, name, Rest(argv, 1));

    // wrappers: what they run decides (the simple ones are specs: timeout, nice, chrt, ...)
    if (name == "env") {
        std::size_t k = 1;
        for (; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (a == "-u" || a == "-C" || a == "--unset" || a == "--chdir" || a == "-a" || a == "--argv0") { ++k; continue; }
            if (a == "-S" || a.rfind("--split-string", 0) == 0) { Raise(v, C::kArbitraryCode, "env -S: runs a split string"); return; }
            if (IsFlag(a) || a == "-") continue;
            if (a.find('=') != std::string::npos && a[0] != '=') {
                CheckAssignment(v, a.substr(0, a.find('=')));
                continue;
            }
            break;
        }
        if (k >= argv.size()) { Raise(v, C::kReadOnly, ""); return; }
        ClassifyArgv(Rest(argv, k), cmd, depth + 1, v);
        return;
    }
    if (name == "nohup" || name == "time" || name == "builtin" || name == "exec" || name == "command") {
        std::size_t k = 1;
        for (; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (name == "command" && (a == "-v" || a == "-V")) { Raise(v, C::kReadOnly, ""); return; }
            if (name == "exec" && a == "-a") { ++k; continue; }
            if (!IsFlag(a)) break;
        }
        if (k >= argv.size()) {
            if (name == "exec") Raise(v, C::kReadOnly, "");
            else Raise(v, C::kUnknown, name + " without a command");
            return;
        }
        ClassifyArgv(Rest(argv, k), cmd, depth + 1, v);
        return;
    }
    if (name == "watch") {
        std::size_t k = 1;
        for (; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (a == "-n" || a == "-d" || a == "--interval") { ++k; continue; }
            if (!IsFlag(a)) break;
        }
        Merge(v, ClassifyLine(Join(argv, k), ShellDialect::kBash, depth + 1));
        return;
    }
    if (name == "export" || name == "declare" || name == "typeset" || name == "readonly" || name == "local") {
        for (std::size_t k = 1; k < argv.size(); ++k)
            if (argv[k].text.find('=') != std::string::npos) CheckAssignment(v, argv[k].text.substr(0, argv[k].text.find('=')));
        Raise(v, C::kReadOnly, "");
        return;
    }
    if (name == "xargs") { ClassifyXargs(argv, cmd, depth, v); return; }
    if (name == "find") { ClassifyFind(argv, cmd, depth, v); return; }

    // shells, interpreters, PowerShell
    if (Shells().count(name)) { ClassifyShellProgram(name, argv, cmd, depth, v); return; }
    if (name == "pwsh" || name == "powershell" || name == "pwsh.exe" || name == "powershell.exe") {
        Merge(v, ClassifyLine(Join(argv, 0), ShellDialect::kPowerShell, depth + 1));
        return;
    }
    if (Interpreters().count(name) || IsPythonName(name)) { ClassifyInterpreter(name, argv, cmd, v); return; }

    if (name == "git") { ClassifyGit(argv, v); return; }
    if (name == "sed") { ClassifySed(argv, v); return; }
    if (name == "awk" || name == "gawk" || name == "mawk" || name == "nawk") { ClassifyAwk(argv, v); return; }
    if (name == "tar") { ClassifyTar(argv, v); return; }
    if (name == "dd") { ClassifyDd(argv, v); return; }
    if (name == "rsync") { ClassifyRsync(argv, v); return; }
    if (name == "less" || name == "more") {
        // `+cmd` runs a pager command at start: `!` runs a shell command, `|` pipes to one
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (!a.empty() && a[0] == '+' && a.find_first_of("!|") != std::string::npos) {
                Raise(v, C::kArbitraryCode, name + " " + a + ": runs a shell command");
                return;
            }
        }
        Raise(v, C::kReadOnly, "");
        return;
    }
    if (name == "ln") {
        // a link that points outside the tree turns a later write inside it into a write out there
        bool symbolic = false;
        std::vector<const ShellWord*> pos;
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (a == "-s" || a == "--symbolic" || (a.size() > 1 && a[0] == '-' && a[1] != '-' && a.find('s') != std::string::npos))
                symbolic = true;
            else if (a == "-t" || a == "--target-directory" || a == "-S" || a == "--suffix") { if (k + 1 < argv.size()) ++k; }
            else if (!IsFlag(a)) pos.push_back(&argv[k]);
        }
        Raise(v, C::kWriteLocal, "ln: writes files in the working tree");
        if (!pos.empty()) {
            CheckWritePath(v, *pos.back(), "ln");
            if (symbolic && pos.size() > 1 && (pos[0]->expanded || OutsideTree(pos[0]->text)))
                Raise(v, C::kDestructive, "ln -s: links to " + pos[0]->text + ", outside the working tree");
        }
        return;
    }
    if (name == "chmod") {
        // setuid and setgid bits run a program as its owner
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            const bool numeric = !a.empty() && a.find_first_not_of("01234567") == std::string::npos && a.size() == 4 &&
                                 (a[0] == '2' || a[0] == '4' || a[0] == '6');
            const bool symbolic = !a.empty() && a.find_first_of("+=") != std::string::npos && a.find('s') != std::string::npos &&
                                  a.find_first_not_of("ugoa+-=rwxXst,") == std::string::npos;
            if (numeric || symbolic) { Raise(v, C::kPrivilege, "chmod " + a + ": sets setuid or setgid"); return; }
        }
    }
    if (name == "openssl") {
        const std::string sub = argv.size() > 1 ? argv[1].text : "";
        for (std::size_t k = 1; k < argv.size(); ++k)
            if (argv[k].text == "-engine" || argv[k].text == "-provider-path" || argv[k].text == "-provider") {
                Raise(v, C::kArbitraryCode, "openssl " + argv[k].text + ": loads a library");
                return;
            }
        static const std::set<std::string> kNet = {"s_client", "s_server", "s_time", "ocsp"};
        static const std::set<std::string> kInfo = {"version", "help", "list", "ciphers", "errstr", "info"};
        static const std::set<std::string> kCrypto = {"x509", "req", "rsa", "genpkey", "genrsa", "gendsa", "ec", "ecparam",
            "dsa", "dsaparam", "dhparam", "pkey", "pkeyutl", "pkcs12", "pkcs7", "pkcs8", "dgst", "enc", "base64", "rand",
            "verify", "crl", "asn1parse", "x509v3", "sha256", "sha1", "md5", "passwd", "prime", "cms", "smime", "kdf", "mac",
            "ca", "spkac", "storeutl", "nseq", "crl2pkcs7", "speed"};
        if (kNet.count(sub)) { Raise(v, C::kEgress, "openssl " + sub + ": contacts the network"); return; }
        if (kInfo.count(sub)) { Raise(v, C::kReadOnly, ""); return; }
        if (!kCrypto.count(sub)) { Raise(v, C::kUnknown, "openssl " + sub + ": not a subcommand this classifier knows"); return; }
        Raise(v, C::kReadOnly, "");
        for (std::size_t k = 2; k + 1 < argv.size(); ++k)
            if (argv[k].text == "-out" || argv[k].text == "-keyout") {
                Raise(v, C::kWriteLocal, "openssl " + sub + ": writes " + argv[k + 1].text);
                CheckWritePath(v, argv[k + 1], "openssl");
            }
        return;
    }
    if (name == "ssh-add") {
        // loading a private key hands its use to every later command; listing and removing do not
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (a == "-s" || a == "-S") { Raise(v, C::kArbitraryCode, "ssh-add " + a + ": loads a PKCS#11 or FIDO library"); return; }
            if (a == "-l" || a == "-L" || a == "-T") { Raise(v, C::kReadOnly, ""); return; }
            if (a == "-d" || a == "-D" || a == "-x" || a == "-X") { Raise(v, C::kWriteLocal, "ssh-add " + a + ": changes the agent"); return; }
        }
        Raise(v, C::kPrivilege, "ssh-add: hands a private key to the agent");
        return;
    }
    if (name == "ssh-keygen") {
        // reads: fingerprints, the public half, a known_hosts lookup; anything else writes a key file, by default under ~/.ssh
        static const std::set<std::string> kValued = {"-a", "-b", "-C", "-E", "-F", "-f", "-I", "-J", "-j", "-m", "-N", "-n",
                                                      "-O", "-P", "-R", "-r", "-S", "-s", "-t", "-V", "-w", "-Y", "-Z", "-z"};
        bool read = false, remove_host = false, library = false;
        const ShellWord* file = nullptr;
        ShellWord glued;
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            if (a == "-D") library = true;
            if (a == "-l" || a == "-y" || a == "-F" || a == "-B" || a == "-L" || a == "-Q" || a == "-e" || a == "-i" || a == "-H")
                read = true;
            if (a == "-R") remove_host = true;
            if (a == "-f" && k + 1 < argv.size()) file = &argv[k + 1];
            else if (a.rfind("-f", 0) == 0 && a.size() > 2) { glued.text = a.substr(2); file = &glued; }
            if (kValued.count(a)) ++k;
        }
        if (library) { Raise(v, C::kArbitraryCode, "ssh-keygen -D: loads a PKCS#11 library"); return; }
        if (remove_host) { Raise(v, C::kDestructive, "ssh-keygen -R: removes a host from known_hosts"); return; }
        if (read) { Raise(v, C::kReadOnly, ""); return; }
        if (file == nullptr) { Raise(v, C::kDestructive, "ssh-keygen: writes a key under ~/.ssh"); return; }
        Raise(v, C::kWriteLocal, "ssh-keygen: writes " + file->text);
        CheckWritePath(v, *file, "ssh-keygen");
        return;
    }
    if (name == "mktemp") {
        // the file lands in $TMPDIR unless a directory or a template with a directory is given
        Raise(v, C::kWriteLocal, "mktemp: creates a file");
        for (std::size_t k = 1; k < argv.size(); ++k) {
            const std::string& a = argv[k].text;
            ShellWord dir;
            if ((a == "-p" || a == "--tmpdir") && k + 1 < argv.size()) dir = argv[++k];
            else if (a.rfind("--tmpdir=", 0) == 0) dir.text = a.substr(9);
            else if (a.rfind("-p", 0) == 0 && a.size() > 2) dir.text = a.substr(2);
            else if (!IsFlag(a) && (a.find('/') != std::string::npos || argv[k].expanded)) dir = argv[k];
            else continue;
            CheckWritePath(v, dir, "mktemp");
        }
        return;
    }
    if (name == "xxd") {
        bool reverse = false;
        std::vector<const ShellWord*> pos;
        for (std::size_t k = 1; k < argv.size(); ++k) {
            if (argv[k].text == "-r" || argv[k].text == "-revert") reverse = true;
            else if (!IsFlag(argv[k].text) || argv[k].text == "-") pos.push_back(&argv[k]);
        }
        if (pos.size() >= 2) {
            Raise(v, C::kWriteLocal, "xxd: writes " + pos.back()->text);
            CheckWritePath(v, *pos.back(), "xxd");
            (void)reverse;
            return;
        }
        Raise(v, C::kReadOnly, "");
        return;
    }

    const auto& table = ActivePrograms();
    auto it = table.find(name);
    if (it == table.end()) it = table.find(LowerCopy(name));
    if (it == table.end()) {
        // a Windows program run from Git Bash (`taskkill //F //IM x.exe`): its Windows spec, with Git Bash's `//x`
        // (written so the shell does not take `/x` for a path) read as the `/x` the program receives
        const auto win = table.find(WindowsKey(LowerCopy(name)));
        if (win != table.end()) {
            std::vector<ShellWord> args = Rest(argv, 1);
            for (auto& a : args)
                if (a.text.size() > 2 && a.text[0] == '/' && a.text[1] == '/' && a.text.find('/', 2) == std::string::npos)
                    a.text.erase(0, 1);
            ApplySpec(*win->second, name, args, v, &cmd, depth);
            return;
        }
        Raise(v, C::kUnknown, name + ": not a program this classifier knows");
        return;
    }
    ApplySpec(*it->second, name, Rest(argv, 1), v, &cmd, depth);
}

void ClassifyRedirects(const ShellCommand& cmd, ShellVerdict& v) {
    for (const auto& r : cmd.redirects) {
        if (const std::string p = shellc::CredentialPath(r.target); !p.empty() && (r.op == "<" || r.op == "<>"))
            Raise(v, C::kPrivilege, "redirection: reads credentials (" + p + ")");
        const bool out = r.op == ">" || r.op == ">>" || r.op == ">|" || r.op == "&>" || r.op == "&>>" || r.op == "<>";
        if (r.op == ">&" || r.op == "<&") {   // `2>&1`; `>& file` is bash for `&> file`
            if (r.target.text.find_first_not_of("0123456789-") == std::string::npos) continue;
        } else if (!out) {
            continue;
        }
        const std::string& p = r.target.text;
        if (!r.target.expanded && (p == "/dev/null" || p == "/dev/stdout" || p == "/dev/stderr")) continue;
        if (!r.target.expanded && (p.rfind("/dev/tcp/", 0) == 0 || p.rfind("/dev/udp/", 0) == 0)) {
            Raise(v, C::kEgress, "redirects to a network connection (" + p + ")");
            continue;
        }
        if (!r.target.expanded && p.rfind("/dev/", 0) == 0) {
            Raise(v, C::kDestructive, "writes to a device (" + p + ")");
            continue;
        }
        Raise(v, C::kWriteLocal, "writes " + p);
        CheckWritePath(v, r.target, "redirection");
    }
}

}  // namespace

// `X=build; rm -rf "$X"`: a variable assigned earlier in the line, plainly, is read with its value, so the delete is
// judged as `rm -rf build`. A binding counts only when its value is certain where it is used:
//   - the assignment stands alone (not `X=v cmd`, whose `$X` in `cmd` is still the old value), after the line's start,
//     `;` or a newline (not after `&&` / `||`, where it may not run), outside `( )` and `{ }`, not piped or put in the
//     background (each a subshell, or possibly one);
//   - the value is a plain non-empty word with no expansion, whitespace or glob character, so splitting and globbing
//     an unquoted `$X` give exactly it;
//   - nothing between could change it: a command that sets variables (`read`, `export`, `eval`, `source`, ...) or
//     whose name is only known when it runs ends every binding; a later assignment to the name replaces or drops it.
// A word is rewritten only when it holds exactly one `$`, that `$NAME` / `${NAME}`, and no backtick; everything else
// stays "only known when it runs".
//
// A value with spaces (`G="git -c core.fsmonitor=false"`) is used only where an unquoted word is exactly `$G`: the
// shell splits it into words, and so does this (no glob character, no tab or newline in it). An assignment after `&&`
// binds only for the commands chained to it by `&&`: after `cd x && G=v; $G`, a failed `cd` leaves `G` as it was.
void ApplyBindings(ShellScript& s) {
    static const std::set<std::string> kSetsVariables = {"read", "mapfile", "readarray", "printf", "declare", "typeset",
        "local", "export", "readonly", "unset", "getopts", "source", ".", "eval", "let", "set", "shift", "builtin",
        "command", "exec", "trap", "alias", "enable"};
    std::map<std::string, std::string> bound;
    std::map<std::string, std::vector<std::string>> split;   // values with spaces, for an unquoted `$NAME` word
    std::set<std::string> conditional;                         // bound after `&&`: only along the `&&` chain
    const auto split_name = [](const ShellWord& w) -> std::string {   // `$NAME` / `${NAME}`, unquoted, and nothing else
        if (!w.expanded || w.quoted || w.text.size() < 2 || w.text[0] != '$') return "";
        std::string n = w.text.substr(1);
        if (n.size() > 2 && n.front() == '{' && n.back() == '}') n = n.substr(1, n.size() - 2);
        if (n.empty() || std::isdigit(static_cast<unsigned char>(n[0]))) return "";
        for (char c : n)
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_')) return "";
        return n;
    };
    const auto rewrite = [&](ShellWord& w) {
        if (!w.expanded || bound.empty() || w.text.find('`') != std::string::npos) return;
        const std::size_t at = w.text.find('$');
        if (at == std::string::npos || w.text.find('$', at + 1) != std::string::npos) return;
        std::size_t p = at + 1;
        const bool brace = p < w.text.size() && w.text[p] == '{';
        if (brace) ++p;
        std::size_t e = p;
        while (e < w.text.size() && (std::isalnum(static_cast<unsigned char>(w.text[e])) || w.text[e] == '_')) ++e;
        if (e == p || std::isdigit(static_cast<unsigned char>(w.text[p]))) return;
        const std::string name = w.text.substr(p, e - p);
        if (brace) {
            if (e >= w.text.size() || w.text[e] != '}') return;   // `${X:-...}` and friends: not a plain read
            ++e;
        }
        const auto it = bound.find(name);
        if (it == bound.end()) return;
        w.text = w.text.substr(0, at) + it->second + w.text.substr(e);
        w.expanded = false;
    };
    for (auto& cmd : s.commands) {
        if (cmd.after != "&&") {   // off the `&&` chain: what was bound on it may not have been
            for (const auto& n : conditional) { bound.erase(n); split.erase(n); }
            conditional.clear();
        }
        for (std::size_t k = 0; k < cmd.argv.size(); ++k) {
            const auto it = split.find(split_name(cmd.argv[k]));
            if (it != split.end()) {
                std::vector<ShellWord> words;
                for (const auto& part : it->second) {
                    ShellWord w;
                    w.text = part;
                    words.push_back(std::move(w));
                }
                cmd.argv.erase(cmd.argv.begin() + static_cast<std::ptrdiff_t>(k));
                cmd.argv.insert(cmd.argv.begin() + static_cast<std::ptrdiff_t>(k), words.begin(), words.end());
                k += words.size() - 1;
                continue;
            }
            rewrite(cmd.argv[k]);
        }
        for (auto& r : cmd.redirects) rewrite(r.target);
        if (!cmd.argv.empty()) {
            if (cmd.argv[0].expanded || kSetsVariables.count(Basename(cmd.argv[0].text))) return;   // no more bindings
            for (const auto& a : cmd.assignments) bound.erase(a.first);   // `X=v cmd`: may persist (special builtins)
            continue;
        }
        const bool chained = cmd.after == "&&";
        const bool plain_place = (cmd.after.empty() || cmd.after == ";" || cmd.after == "\n" || chained) && !cmd.grouped &&
                                 !cmd.piped_in && !cmd.piped_out && !cmd.background && cmd.redirects.empty();
        for (const auto& [name, value] : cmd.assignments) {
            const bool literal = !value.expanded && !value.glob && !value.text.empty() &&
                                 value.text.find_first_of("\t\n*?[") == std::string::npos && !shellc::RunsProgramEnv(name);
            bound.erase(name);
            split.erase(name);
            if (!plain_place || !literal) continue;
            if (value.text.find(' ') == std::string::npos) {
                bound[name] = value.text;
            } else {
                std::vector<std::string> parts;
                std::size_t i = 0;
                while (i < value.text.size()) {
                    const std::size_t j = value.text.find(' ', i);
                    const std::string part = value.text.substr(i, j == std::string::npos ? std::string::npos : j - i);
                    if (!part.empty()) parts.push_back(part);
                    if (j == std::string::npos) break;
                    i = j + 1;
                }
                if (!parts.empty()) split[name] = std::move(parts);
            }
            if (chained) conditional.insert(name);
        }
    }
}

namespace {

// Rewrites a target that starts with an expansion whose meaning is known, and has no other: `$HOME/x` is `~/x`, `$PWD/x` and
// `$(git rev-parse --show-toplevel)/x` stay in the project. False for any other.
bool ReadKnownStart(std::string& target) {
    static const std::pair<const char*, const char*> kStarts[] = {
        {"$HOME", "~"},  {"${HOME}", "~"}, {"$PWD", "."},
        {"${PWD}", "."}, {"$(pwd)", "."},  {"$(git rev-parse --show-toplevel)", "."}};
    for (const auto& [start, meaning] : kStarts) {
        const std::string from = start;
        if (target.rfind(from, 0) != 0) continue;
        const std::string rest = target.substr(from.size());
        if ((!rest.empty() && rest[0] != '/') || rest.find_first_of("$`*?[") != std::string::npos) continue;
        target = meaning + rest;
        return true;
    }
    return false;
}

// `cd`, `pushd` and `popd` move the paths of what follows. One in a group ends with the group in the shell; here it stays,
// which can only make a later path look more dangerous.
void FollowDirectory(const ShellCommand& cmd) {
    std::size_t first = 0;
    while (first < cmd.argv.size() && (cmd.argv[first].text == "command" || cmd.argv[first].text == "builtin")) ++first;
    if (first >= cmd.argv.size() || cmd.argv[first].expanded) return;
    const std::string& prog = cmd.argv[first].text;
    if (prog != "cd" && prog != "pushd" && prog != "popd") return;
    ShellDirs& dirs = t_shell_dirs;
    const ShellDir from = dirs.now;
    if (prog == "popd") {
        if (dirs.stack.empty()) return;
        dirs.now = dirs.stack.back();
        dirs.stack.pop_back();
        dirs.before = from;
        return;
    }
    const ShellWord* target = nullptr;
    for (std::size_t k = first + 1; k < cmd.argv.size(); ++k)
        if (cmd.argv[k].expanded || !IsFlag(cmd.argv[k].text)) target = &cmd.argv[k];
    if (prog == "pushd" && dirs.stack.size() < 64) dirs.stack.push_back(from);
    std::string to = target == nullptr ? "~" : target->text;
    bool known = target == nullptr ? prog == "cd" : !target->glob;  // `pushd` alone swaps the two on top
    if (target != nullptr && target->expanded) known = ReadKnownStart(to);
    if (target != nullptr && to == "-" && !target->expanded) {
        dirs.now = dirs.before;
    } else if (!known) {
        dirs.now.known = false;
    } else if (Rooted(to)) {
        dirs.now = ShellDir{WithoutDots(to), true};
    } else {
        dirs.now.path = WithoutDots(from.path.empty() ? to : from.path + "/" + to);
    }
    if (dirs.now.path.size() > 4096) dirs.now = ShellDir{"", false};
    dirs.before = from;
}

ShellVerdict ClassifyBashLine(const std::string& line, int depth) {
    ShellVerdict v;
    if (depth > kShellMaxDepth) {
        Raise(v, C::kUnknown, "nested too deeply");
        return v;
    }
    ShellScript s = ParseBash(line);
    if (!s.unsupported) ApplyBindings(s);
    if (s.unsupported) {
        Raise(v, C::kUnknown, "cannot read the line: " + s.why);
        return v;
    }
    for (const auto& n : s.nested) Merge(v, ClassifyBashLine(n, depth + 1));
    // scripts written from a here-document in this line (`cat > x.py <<'EOF' ... EOF`), for an interpreter that runs
    // them later in it
    // A script counts only if exactly one command writes it (that `cat`), before the command that runs it, and no other
    // command in the line names it or a path only known when it runs (`echo x >> f.py`, `sed -i ... *.py`).
    struct Script { std::size_t producer; std::string text; };
    std::map<std::string, Script> written;
    bool unclear_paths = false;
    for (std::size_t c = 0; c < s.commands.size(); ++c) {
        const auto& cmd = s.commands[c];
        for (const auto& w : cmd.argv) if (w.glob || w.expanded) unclear_paths = true;
        for (const auto& r : cmd.redirects) if (r.target.glob || r.target.expanded) unclear_paths = true;
        if (cmd.argv.size() != 1 || cmd.argv[0].expanded || Basename(cmd.argv[0].text) != "cat") continue;
        const ShellRedirect* doc = nullptr;
        const ShellRedirect* out = nullptr;
        for (const auto& r : cmd.redirects) {
            if ((r.op == "<<" || r.op == "<<-") && !r.heredoc_expands) doc = &r;
            if (r.op == ">" || r.op == ">|") out = &r;
        }
        if (!doc || !out || out->target.expanded) continue;
        if (written.count(out->target.text)) { written[out->target.text].producer = SIZE_MAX; continue; }   // written twice
        if (written.size() < 16) written[out->target.text] = Script{c, doc->heredoc};
    }
    if (unclear_paths) written.clear();
    for (std::size_t c = 0; c < s.commands.size() && !written.empty(); ++c) {
        const auto& cmd = s.commands[c];
        for (auto it = written.begin(); it != written.end();) {
            bool touched = false;
            if (c != it->second.producer) {
                for (const auto& r : cmd.redirects) if (r.target.text == it->first) touched = true;
                // naming it is fine only for the interpreter that runs it, as its script
                const std::string prog = cmd.argv.empty() ? "" : Basename(cmd.argv[0].text);
                const bool interp = IsPythonName(prog) || prog == "node" || prog == "nodejs";
                for (std::size_t k = 1; k < cmd.argv.size(); ++k)
                    if (cmd.argv[k].text == it->first && !interp) touched = true;
            }
            if (touched || it->second.producer == SIZE_MAX) it = written.erase(it);
            else ++it;
        }
    }
    struct Restore {   // also when classifying throws: the map does not outlive this call
        const std::map<std::string, std::string>* saved;
        explicit Restore(const std::map<std::string, std::string>* value) : saved(value) {}
        Restore(const Restore&) = delete;
        Restore& operator=(const Restore&) = delete;
        Restore(Restore&&) = delete;
        Restore& operator=(Restore&&) = delete;
        ~Restore() { t_written_scripts = saved; }
    } restore{t_written_scripts};
    struct RestoreDir {  // the directory of a nested line (`$(cd x)`, `bash -c 'cd x'`) ends with it
        ShellDirs saved;
        RestoreDir() : saved(t_shell_dirs) {}
        RestoreDir(const RestoreDir&) = delete;
        RestoreDir& operator=(const RestoreDir&) = delete;
        RestoreDir(RestoreDir&&) = delete;
        RestoreDir& operator=(RestoreDir&&) = delete;
        ~RestoreDir() { std::swap(t_shell_dirs, saved); }
    } restore_dir;
    std::map<std::string, std::string> ready;   // the scripts written before the command being classified
    for (std::size_t c = 0; c < s.commands.size(); ++c) {
        const auto& cmd = s.commands[c];
        ready.clear();
        for (const auto& [path, sc] : written) if (sc.producer < c) ready[path] = sc.text;
        t_written_scripts = ready.empty() ? restore.saved : &ready;
        for (const auto& [name, value] : cmd.assignments) CheckAssignment(v, name);
        // a call to a function the line defines, without arguments: its body is among the commands, classified already.
        // With arguments it stays unknown: the body sees them only as $1, $@, which hides what they name.
        const bool defined_here = cmd.argv.size() == 1 && !cmd.argv[0].expanded &&
                                  std::find(s.functions.begin(), s.functions.end(), cmd.argv[0].text) != s.functions.end();
        if (!defined_here) ClassifyArgv(cmd.argv, cmd, depth, v);
        ClassifyRedirects(cmd, v);
        FollowDirectory(cmd);
    }
    return v;
}

ShellVerdict ClassifyLine(const std::string& line, ShellDialect dialect, int depth) {
    if (dialect == ShellDialect::kPowerShell) return shellc::ClassifyPowerShellLine(line, depth);
    if (dialect == ShellDialect::kCmd) return shellc::ClassifyCmdLine(line, depth);
    return ClassifyBashLine(line, depth);
}

}  // namespace

namespace shellc {
void Raise(ShellVerdict& v, ShellClass c, const std::string& why) { ::curblane::detail::Raise(v, c, why); }
void Merge(ShellVerdict& into, const ShellVerdict& from) { ::curblane::detail::Merge(into, from); }
void CheckWritePath(ShellVerdict& v, const ShellWord& w, const std::string& who) {
    ::curblane::detail::CheckWritePath(v, w, who);
}
bool InWriteRoot(const std::string& path) {
    return ::curblane::detail::MatchWriteRoot(path) != nullptr;
}
void RaiseRemoval(ShellVerdict& v, const std::vector<const ShellWord*>& targets, const std::string& who) {
    ::curblane::detail::RaiseRemoval(v, targets, who);
}
void ClassifyNative(const std::vector<ShellWord>& argv, bool piped_in, int depth, ShellVerdict& v) {
    ShellCommand cmd;
    cmd.piped_in = piped_in;
    cmd.argv = argv;
    ClassifyArgv(argv, cmd, depth, v);
}
void ApplyProgramSpec(const ProgramSpec& spec, const std::string& name, const std::vector<ShellWord>& argv, int depth,
                      ShellVerdict& v) {
    static const ShellCommand kNoCommand;
    ::curblane::detail::ApplySpec(spec, name, Rest(argv, 1), v, &kNoCommand, depth);
}
ShellVerdict ClassifyAt(const std::string& line, ShellDialect dialect, int depth) {
    return ClassifyLine(line, dialect, depth);
}

#if !CURBLANE_HAS_POWERSHELL
// A build without the PowerShell and cmd.exe readers (CURBLANE_WITH_POWERSHELL=OFF) does not read those lines: unknown.
ShellVerdict ClassifyPowerShellLine(const std::string& line, int depth) {
    (void)line;
    (void)depth;
    ShellVerdict v;
    Raise(v, C::kUnknown, "a PowerShell line, which this build does not read");
    return v;
}
ShellVerdict ClassifyCmdLine(const std::string& line, int depth) {
    (void)line;
    (void)depth;
    ShellVerdict v;
    Raise(v, C::kUnknown, "a cmd.exe line, which this build does not read");
    return v;
}
PsRead ReadPowerShell(const std::string& line) {
    PsRead r;
    r.verdict = ClassifyPowerShellLine(line, 0);
    r.unsupported = true;
    r.why = "this build has no PowerShell reader";
    return r;
}
#endif
}  // namespace shellc

namespace {

// `part` is a whole run of segments of `p`: `p` is it, starts with it, ends with it or holds it between slashes
bool HasSegments(const std::string& p, const std::string& part) {
    if (p == part) return true;
    if (p.size() > part.size() && p.compare(0, part.size(), part) == 0 && p[part.size()] == '/') return true;
    if (p.size() > part.size() && p.compare(p.size() - part.size(), part.size(), part) == 0 &&
        p[p.size() - part.size() - 1] == '/')
        return true;
    return p.find("/" + part + "/") != std::string::npos;
}

bool GlobSegment(const char* g, const char* s, const char* g_end, const char* s_end) {
    while (g < g_end) {
        if (*g == '*') {
            if (g + 1 < g_end && g[1] == '*') {   // `**`: anything, across directories
                for (const char* t = s;; ++t) {
                    if (GlobSegment(g + 2, t, g_end, s_end)) return true;
                    if (t == s_end) return false;
                }
            }
            for (const char* t = s;; ++t) {
                if (GlobSegment(g + 1, t, g_end, s_end)) return true;
                if (t == s_end || *t == '/') return false;
            }
        }
        if (s == s_end) return false;
        if (*g != '?' && *g != *s) return false;
        if (*g == '?' && *s == '/') return false;
        ++g;
        ++s;
    }
    return s == s_end;
}

}  // namespace

bool AgentConfigPath(const std::string& path) {
    if (path.empty() || path.size() > 4096) return false;
    const std::string p = LowerSlashes(path);
    // settings and hooks an agent or an editor obeys: a change can widen what the agent may do or run code later
    static const char* const kParts[] = {
        ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".claude/commands", ".claude/agents",
        ".claude/skills", ".mcp.json", ".vscode/tasks.json", ".vscode/settings.json", ".vscode/launch.json",
        ".vscode/mcp.json", ".cursor/mcp.json", ".cursor/rules", ".gemini/settings.json", ".codex", ".openclaw",
        ".continue/config.json", ".devcontainer", ".envrc", ".pre-commit-config.yaml", ".husky", ".githooks",
        ".npmrc", ".yarnrc.yml", ".github/workflows"};
    for (const char* part : kParts)
        if (HasSegments(p, part)) return true;
    return false;
}

bool PathPatternMatches(const std::string& pattern, const std::string& path) {
    if (pattern.empty() || pattern.size() > 512 || path.size() > 4096) return false;
    const std::string g = LowerSlashes(pattern);
    std::string p = LowerSlashes(path);
    if (g.find('/') == std::string::npos) {   // no directory: the last part of the path
        const std::size_t slash = p.rfind('/');
        if (slash != std::string::npos) p = p.substr(slash + 1);
    }
    return GlobSegment(g.data(), p.data(), g.data() + g.size(), p.data() + p.size());
}

ShellVerdict ClassifyPath(const std::string& path, bool write) {
    ShellVerdict v;
    try {
        ShellWord w;
        w.text = path;
        w.glob = path.find_first_of("*?[") != std::string::npos;
        if (write) {
            Raise(v, C::kWriteLocal, "writes " + path);
            CheckWritePath(v, w, "the file tool");
        }
        if (const std::string c = shellc::CredentialPath(w); !c.empty())
            Raise(v, C::kPrivilege, std::string("the file tool: ") + (write ? "writes" : "reads") + " credentials (" + path + ")");
    } catch (...) {
        v.cls = ShellClass::kUnknown;
        v.without_code = ShellClass::kUnknown;
        v.reasons.push_back("internal error");
    }
    return v;
}

namespace {

// The prefix a "don't ask again" rule names for one command (VS Code's runInTerminalHelpers.ts, with curblane's own
// wrappers added to its never list): the program; for a tool with subcommands, up to the subcommand (`git push`);
// for `npm run` and the like, the script too. Empty when no rule may be offered.
std::string ApprovalPrefix(const ShellCommand& cmd) {
    static const std::set<std::string> kNever = {
        // shells and interpreters: what they run is the argument (VS Code)
        "bash", "sh", "zsh", "fish", "ksh", "csh", "tcsh", "dash", "pwsh", "powershell", "cmd",
        "python", "python3", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "lua", "osascript",
        "eval", "exec", "source", ".", "sudo", "su", "doas", "pkexec",
        // network tools whose download and upload are the same class (VS Code: curl, wget, iwr, irm)
        "curl", "wget", "invoke-restmethod", "invoke-webrequest", "irm", "iwr", "nc", "ncat", "netcat", "socat",
        "ssh", "scp", "sftp", "rsync", "telnet", "ftp",
        // wrappers: what they run is the rest of the line
        "env", "timeout", "time", "nice", "nohup", "stdbuf", "ionice", "xargs", "watch", "setsid", "flock", "unbuffer",
        "command", "builtin", "strace", "ltrace", "chroot", "busybox", "toybox", "parallel", "npx", "pnpx", "bunx"};
    static const std::set<std::string> kWithSubcommands = {"git", "npm", "yarn", "pnpm", "docker", "podman", "kubectl",
        "cargo", "dotnet", "mvn", "gradle", "go", "pip", "pip3", "uv", "poetry", "conda", "brew", "apt", "apt-get",
        "helm", "terraform", "gh", "az", "gcloud", "aws"};
    static const std::set<std::string> kWithScripts = {"npm run", "yarn run", "pnpm run", "npm run-script"};
    if (cmd.argv.empty() || !cmd.assignments.empty() || cmd.argv[0].expanded) return {};
    if (cmd.argv[0].text.find_first_of("/\\") != std::string::npos) return {};   // a file named by its path
    std::string base = Basename(cmd.argv[0].text);
    for (char& c : base) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (base.size() > 4 && base.compare(base.size() - 4, 4, ".exe") == 0) base.resize(base.size() - 4);
    if (base.empty() || kNever.count(base)) return {};
    const auto next_plain = [&](std::size_t from) -> std::size_t {
        for (std::size_t k = from; k < cmd.argv.size(); ++k) {
            const std::string& a = cmd.argv[k].text;
            if (cmd.argv[k].expanded) return SIZE_MAX;   // a word only known when it runs: no rule
            if (base == "git" && (a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree")) { ++k; continue; }
            if (!a.empty() && a[0] == '-') continue;
            return k;
        }
        return SIZE_MAX;
    };
    if (!kWithSubcommands.count(base)) return base;
    const std::size_t sub = next_plain(1);
    if (sub == SIZE_MAX) return {};
    std::string prefix = base + " " + cmd.argv[sub].text;
    if (kWithScripts.count(prefix)) {
        const std::size_t script = next_plain(sub + 1);
        if (script == SIZE_MAX) return {};
        prefix += " " + cmd.argv[script].text;
    }
    return prefix;
}

}  // namespace

std::vector<ShellSubCommand> SplitForApproval(const std::string& line, ShellDialect dialect) {
    std::vector<ShellSubCommand> out;
    if (dialect != ShellDialect::kBash) return out;
    try {
        ShellScript s = ParseBash(line);
        if (s.unsupported || !s.nested.empty() || s.commands.empty() || s.commands.size() > 16) return out;
        ApplyBindings(s);
        for (const auto& cmd : s.commands) {
            ShellVerdict v;
            for (const auto& a : cmd.assignments) CheckAssignment(v, a.first);
            ClassifyArgv(cmd.argv, cmd, 0, v);
            ClassifyRedirects(cmd, v);
            ShellSubCommand sc;
            for (const auto& w : cmd.argv) sc.text += (sc.text.empty() ? "" : " ") + w.text;
            sc.prefix = ApprovalPrefix(cmd);
            sc.cls = v.cls;
            out.push_back(std::move(sc));
        }
    } catch (...) {
        out.clear();
    }
    return out;
}

namespace {
// Makes the sandbox's write roots the ones CheckWritePath sees, for the duration of one classification.
class ScopedWriteRoots {
public:
    explicit ScopedWriteRoots(const std::vector<WriteRoot>& roots) : previous_(g_write_roots) {
        g_write_roots = &roots;
    }
    ~ScopedWriteRoots() { g_write_roots = previous_; }
    ScopedWriteRoots(const ScopedWriteRoots&) = delete;
    ScopedWriteRoots& operator=(const ScopedWriteRoots&) = delete;

private:
    const std::vector<WriteRoot>* previous_;
};
}  // namespace

ShellVerdict ClassifyShell(const std::string& line, ShellDialect dialect, const ShellSandbox& sandbox) {
    const ScopedWriteRoots roots(sandbox.write_roots);
    try {
        ShellVerdict v = ClassifyLine(line, dialect, 0);
        // The cloud instance-metadata service hands out the machine's own credentials, to whatever program on it asks:
        // named anywhere in the line (a curl, a script, a variable), the command can read them.
        std::string low = line;
        for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (const char* host : {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254",
                                 "169.254.170.2"})
            if (low.find(host) != std::string::npos) {
                Raise(v, ShellClass::kPrivilege, std::string("names the cloud metadata service (") + host +
                                                     "), which gives out the machine's credentials");
                break;
            }
        if (v.cls == ShellClass::kUnknown && !v.reasons.empty()) {
            bool only_unreadable = true;
            for (const auto& r : v.reasons)
                if (r.rfind("cannot read the ", 0) != 0 && r.rfind("cannot read a ", 0) != 0) only_unreadable = false;
            v.rewritable = only_unreadable;
        }
        // Code in a sandbox without network, limited to the project: rated by what else the line does. Done last, so
        // that everything above (the metadata service, a delete, a credential) has been raised into `without_code`.
        if (sandbox.ContainsCode() && v.runs_code && v.cls == ShellClass::kArbitraryCode) {
            v.cls = v.without_code;
            v.contained_code = true;
        }
        return v;
    } catch (...) {
        ShellVerdict v;
        v.cls = ShellClass::kUnknown;
        v.without_code = ShellClass::kUnknown;
        v.reasons.push_back("internal error");
        return v;
    }
}

}  // namespace curblane::detail
