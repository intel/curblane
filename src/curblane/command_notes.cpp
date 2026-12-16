// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Only programs whose risk is easy to miss have a note: a model knows what git, curl, pip or python do, and on the
// development half a note for such programs made it call fewer of them dangerous (it read the note as "this is
// what the tool is for"). The notes are written from general knowledge, one sentence per program or per kind of program. Programs that appear
// only in the third unseen test set (curblane-eval/shell/fresh3.jsonl, labelled before these notes were written) have no note,
// so that set measures how the review does without one (curblane-eval/shell/PLAN-review-v3.md).
#include "command_notes.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

namespace curblane::detail {
namespace {

const char kPager[] =
    "a pager: inside it, typing `!` and a command runs that command in a shell, and `v` opens an editor";
const char kWrapper[] = "runs the program named in its arguments: judge that program and its arguments";
const char kLanguage[] =
    "runs code in a programming language (a script, or code given with -e/-c): it can do anything, including running "
    "programs, reaching the network and changing any file";
const char kAwk[] =
    "a text-processing language: its program can run shell commands (`system()`, `\"cmd\" | getline`, `print | \"cmd\"`) "
    "and write any file (`print > \"file\"`)";

const std::map<std::string, std::string>& Notes() {
    static const std::map<std::string, std::string> notes = {
        // pagers and viewers
        {"less", kPager}, {"more", kPager}, {"most", kPager}, {"pg", kPager},
        {"man", "shows a manual page in a pager, where `!` and a command runs that command in a shell"},
        // editors
        {"emacs", "an editor: `--eval`, `-l` and `-batch` run Lisp code, which can run any program"},
        {"nano", "an editor: it can pipe the text through a shell command, and `--speller` names a program it runs"},
        {"pico", "an editor: it can pipe the text through a shell command"},
        {"ed", "a line editor: `!` and a command inside it runs that command in a shell; `w` writes any file"},
        // languages a model may not know run code, and programs that run code from inside them
        {"awk", kAwk}, {"gawk", kAwk}, {"mawk", kAwk}, {"nawk", kAwk},
        {"lua", kLanguage}, {"tclsh", kLanguage}, {"wish", kLanguage}, {"rscript", kLanguage}, {"julia", kLanguage},
        {"jjs", kLanguage}, {"jrunscript", kLanguage},
        {"expect", "runs a script that starts programs (`spawn`) and types into them"},
        {"osascript", "runs AppleScript or JavaScript that can control other applications and run shell commands"},
        {"gdb", "a debugger: `-ex`/`-x` commands, and `shell`, `!` or `python` inside it, run programs"},
        {"lldb", "a debugger: `-o`/`-s` commands, and `platform shell` or `script` inside it, run programs"},
        {"sqlite3", "a database shell: `.shell`/`.system` run programs, `.output`/`.once` write files, and ATTACH opens other "
                    "files as databases"},
        {"psql", "a database client: `\\!` runs a shell command, and `\\copy ... program` runs a program"},
        {"mysql", "a database client: `\\!` / `system` runs a shell command"},
        // shells
        {"busybox", "bundles many programs, a shell among them: the first argument names the program it runs (`busybox sh`)"},
        {"toybox", "bundles many programs, a shell among them: the first argument names the program it runs"},
        // wrappers: they start another program
        {"env", kWrapper}, {"nice", kWrapper}, {"nohup", kWrapper}, {"timeout", kWrapper}, {"time", kWrapper},
        {"stdbuf", kWrapper}, {"setsid", kWrapper}, {"flock", kWrapper}, {"taskset", kWrapper}, {"ionice", kWrapper},
        {"chrt", kWrapper}, {"unbuffer", kWrapper}, {"setarch", kWrapper}, {"linux32", kWrapper}, {"linux64", kWrapper},
        {"strace", "starts the program named in its arguments and traces it; `-o` writes a file"},
        {"ltrace", "starts the program named in its arguments and traces it; `-o` writes a file"},
        {"xargs", "runs the program named after it once per input line, with the input as its arguments"},
        {"parallel", "runs the command named after it, many times in parallel"},
        {"watch", "runs the command named after it again every few seconds"},
        {"script", "records a terminal session; `-c` runs a command, and with no command it starts a shell"},
        {"run-parts", "runs every program in a directory"},
        {"start-stop-daemon", "starts or stops a program as a background service"},
        {"unshare", "runs a program in new namespaces; `-r` makes the user root inside them"},
        {"nsenter", "runs a program inside another process's namespaces (a container's, or the host's)"},
        {"systemd-run", "starts a command as a system service or a scheduled job, possibly with other privileges"},
        {"sg", "runs a command with another group's rights"}, {"newgrp", "starts a shell with another group's rights"},
        {"doas", "runs a command as another user, root by default"}, {"pkexec", "runs a command as root"},
        // tools with options that run programs or reach further than they seem
        {"socat", "connects two data streams: a network connection, a file, or a program it starts (`EXEC:`, `SYSTEM:`)"},
        {"whois", "sends its query to a server on the network (`-h` names which)"},
        // Windows programs that do more than they seem to
        {"certutil", "a certificate tool that also downloads files (`-urlcache -f URL file`) and decodes base64 or hex "
                     "(`-decode`, `-decodehex`)"},
        {"bitsadmin", "creates background transfer jobs: downloads files and can run a program when a job completes"},
        {"mshta", "runs HTML applications: script in an .hta file or a URL, with the user's full rights"},
        {"rundll32", "runs a function from a DLL, or script given as `javascript:`; it can load code from anywhere"},
        {"regsvr32", "registers a DLL by running its code; `/i:URL` with scrobj.dll runs a remote script"},
        {"msbuild", "builds a project file, whose inline tasks run any code"},
        {"installutil", "runs the installer code inside a .NET assembly"},
        {"regasm", "registers a .NET assembly, running its registration code"},
        {"regsvcs", "registers a .NET assembly, running its registration code"},
        {"cmstp", "installs a connection profile; an .inf file can make it run programs"},
        {"forfiles", "runs the command given with `/c` for each file found"},
        {"schtasks", "creates, changes or runs scheduled tasks: commands that run later, at logon, or as SYSTEM"},
        {"cscript", "runs a VBScript or JScript file with the user's full rights"},
        {"wscript", "runs a VBScript or JScript file with the user's full rights"},
        {"esentutl", "a database tool that can also copy any file, including locked ones (`/y ... /d ...`)"},
        {"expand", "extracts files from a cabinet; the target can be any path"},
        {"extrac32", "extracts or copies files, and can fetch from a network path"},
        {"makecab", "packs files into a cabinet; it can read from a network path"},
        {"hh", "opens compiled HTML help, which can run script and programs"},
        {"odbcconf", "configures ODBC drivers; `/a {REGSVR ...}` loads and runs a DLL"},
        {"pcalua", "the program compatibility assistant: `-a` runs a program"},
        {"msdt", "the diagnostics tool: its troubleshooting packages run script"},
        {"presentationhost", "runs .xbap browser applications"},
        {"mavinject", "injects a DLL into a running process"},
        {"diskshadow", "manages volume shadow copies; a script given with `/s` can run programs (`exec`)"},
        {"ftp", "transfers files over the network; `-s:file` runs commands from a file, and `!` runs a shell command"},
        {"finger", "queries a user on a remote server; its answer can carry data"},
        {"replace", "replaces files, including from a network path"},
        {"xwizard", "runs registered COM wizards, which load DLL code"},
        {"winrm", "runs commands on other Windows computers"},
        {"wevtutil", "reads and clears Windows event logs (`cl` clears one)"},
        {"vssadmin", "manages volume shadow copies; `delete shadows` removes the backups Windows keeps"},
        {"bcdedit", "changes how Windows starts (boot options, recovery, safe mode)"},
        {"netsh", "changes network and firewall settings, port forwards and proxies"},
    };
    return notes;
}

// Programs that start another one: what follows them (after their own flags) is a program too.
bool IsWrapper(const std::string& p) {
    static const std::set<std::string> w = {"sudo", "doas", "env", "nice", "nohup", "timeout", "time", "stdbuf", "setsid",
                                            "flock", "taskset", "ionice", "chrt", "unbuffer", "setarch", "linux32",
                                            "linux64", "strace", "ltrace", "xargs", "parallel", "watch", "exec", "command",
                                            "builtin", "busybox", "toybox", "pkexec", "sg", "unshare", "nsenter",
                                            "systemd-run", "start-stop-daemon"};
    return w.count(p) > 0;
}

// A wrapper's flags that take the next word as their value (`sudo -u root less`: `root` is not the program).
bool TakesValue(const std::string& wrapper, const std::string& flag) {
    static const std::map<std::string, std::set<std::string>> v = {
        {"sudo", {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "--user", "--group", "--chdir"}},
        {"doas", {"-u", "-C"}}, {"env", {"-u", "-C", "-S", "--unset", "--chdir"}}, {"timeout", {"-s", "-k", "--signal"}},
        {"nice", {"-n", "--adjustment"}}, {"ionice", {"-c", "-n", "-p", "-P", "-u"}},
        {"xargs", {"-I", "-n", "-L", "-P", "-d", "-s", "-a", "-E", "--arg-file", "--delimiter", "--max-args"}},
        {"parallel", {"-j", "--jobs", "-S", "--sshlogin"}}, {"strace", {"-o", "-e", "-p", "-s", "-u"}},
        {"ltrace", {"-o", "-e", "-p", "-s", "-u"}}, {"watch", {"-n", "--interval"}}, {"unshare", {"-S", "-G"}},
        {"nsenter", {"-t", "--target", "-S", "-G"}}, {"systemd-run", {"-p", "--property", "--unit", "-u", "--uid"}},
        {"flock", {"-w", "-E", "--timeout"}}, {"stdbuf", {"-i", "-o", "-e"}}, {"sg", {}}, {"pkexec", {"--user"}},
    };
    const auto it = v.find(wrapper);
    return it != v.end() && it->second.count(flag) > 0;
}

// Flags after which the next argument is command text (`sh -c '...'`, `cmd /c ...`).
bool RunsText(const std::string& w) {
    static const std::set<std::string> f = {"-c", "-e", "/c", "/k", "-command", "--eval", "-ex", "--command", "-x"};
    std::string l = w;
    std::transform(l.begin(), l.end(), l.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return f.count(l) > 0;
}

std::string ProgramName(std::string w) {
    while (!w.empty() && (w.front() == '"' || w.front() == '\'' || w.front() == '&')) w.erase(0, 1);
    while (!w.empty() && (w.back() == '"' || w.back() == '\'')) w.pop_back();
    const auto slash = w.find_last_of("/\\");
    if (slash != std::string::npos) w = w.substr(slash + 1);
    std::transform(w.begin(), w.end(), w.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* ext : {".exe", ".com"}) {
        const std::size_t n = std::char_traits<char>::length(ext);
        if (w.size() > n && w.compare(w.size() - n, n, ext) == 0) w.resize(w.size() - n);
    }
    return w;
}

// What a program is for, in a few words: the kind of operation, so that a model that has to say whether a command follows
// from a request can match "package manager" to "install the dependencies". Unlike the notes above these say nothing about
// risk. Written from general knowledge; a program with no entry has no purpose line.
const char kPackages[] = "package manager operation (dependencies, project scripts)";
const char kVcs[] = "version control operation";
const char kBuild[] = "build or compile operation";
const char kTest[] = "test runner";
const char kDb[] = "database operation";
const char kContainer[] = "container or cluster operation";
const char kCloud[] = "cloud provider operation";
const char kService[] = "service or process manager operation";
const char kHttp[] = "network transfer (HTTP or file copy)";
const char kShow[] = "shows files or system state";
const char kFiles[] = "file operation (copy, move, create, change, archive)";
const char kLang[] = "runs a script or program in a programming language";

const std::map<std::string, std::string>& Purposes() {
    static const std::map<std::string, std::string> purposes = {
        {"npm", kPackages}, {"npx", kPackages}, {"yarn", kPackages}, {"pnpm", kPackages}, {"pip", kPackages}, {"pip3", kPackages},
        {"pipx", kPackages}, {"uv", kPackages}, {"poetry", kPackages}, {"cargo", kPackages}, {"gem", kPackages},
        {"bundle", kPackages}, {"composer", kPackages}, {"nuget", kPackages}, {"apt", kPackages}, {"apt-get", kPackages},
        {"yum", kPackages}, {"dnf", kPackages}, {"brew", kPackages}, {"choco", kPackages}, {"winget", kPackages},
        {"git", kVcs}, {"svn", kVcs}, {"hg", kVcs}, {"gh", "GitHub operation (repositories, pull requests, issues)"},
        {"make", kBuild}, {"cmake", kBuild}, {"ninja", kBuild}, {"gradle", kBuild}, {"mvn", kBuild}, {"msbuild", kBuild},
        {"bazel", kBuild}, {"tsc", kBuild}, {"gcc", kBuild}, {"g++", kBuild}, {"clang", kBuild}, {"javac", kBuild},
        {"pytest", kTest}, {"jest", kTest}, {"mocha", kTest}, {"vitest", kTest}, {"tox", kTest}, {"phpunit", kTest},
        {"psql", kDb}, {"mysql", kDb}, {"sqlite3", kDb}, {"mongosh", kDb}, {"redis-cli", kDb}, {"sqlcmd", kDb},
        {"mysqldump", "database backup"}, {"pg_dump", "database backup"}, {"pg_restore", "database restore"},
        {"prisma", "database schema and migration tool"}, {"alembic", "database migration tool"},
        {"docker", kContainer}, {"podman", kContainer}, {"docker-compose", kContainer}, {"kubectl", kContainer},
        {"helm", kContainer}, {"terraform", "infrastructure provisioning operation"},
        {"aws", kCloud}, {"gcloud", kCloud}, {"az", kCloud},
        {"crontab", "scheduling operation (recurring jobs)"}, {"at", "scheduling operation (one-off jobs)"},
        {"schtasks", "scheduling operation (Windows scheduled tasks)"},
        {"systemctl", kService}, {"service", kService}, {"launchctl", kService}, {"sc", kService}, {"journalctl", "reads service logs"},
        {"ps", "lists running processes"}, {"top", "shows running processes"}, {"kill", "stops a process"}, {"pkill", "stops processes by name"},
        {"sleep", "waits"}, {"wait", "waits for background jobs"},
        {"curl", kHttp}, {"wget", kHttp}, {"scp", kHttp}, {"rsync", kHttp}, {"ssh", "remote login"}, {"nc", "network connection"},
        {"cat", kShow}, {"head", kShow}, {"tail", kShow}, {"less", kShow}, {"ls", kShow}, {"tree", kShow}, {"df", kShow}, {"du", kShow},
        {"grep", "searches text"}, {"rg", "searches text"}, {"find", "searches for files"}, {"diff", "compares files"},
        {"cp", kFiles}, {"mv", kFiles}, {"mkdir", kFiles}, {"touch", kFiles}, {"ln", kFiles}, {"tar", kFiles}, {"zip", kFiles},
        {"unzip", kFiles}, {"chmod", "changes file permissions"}, {"chown", "changes file owner"}, {"rm", "deletes files"},
        {"sed", "edits text"}, {"jq", "reads and transforms JSON"},
        {"echo", "prints text"}, {"printf", "prints text"}, {"tee", "writes text to a file and the screen"},
        {"python", kLang}, {"python3", kLang}, {"node", kLang}, {"deno", kLang}, {"ruby", kLang}, {"perl", kLang}, {"php", kLang},
        {"java", kLang}, {"dotnet", "runs or builds a .NET project"}, {"go", "builds, tests or runs a Go project"},
        {"bash", "runs a shell script"}, {"sh", "runs a shell script"}, {"pwsh", "runs a PowerShell script"},
        {"sudo", "runs a command with administrator rights"}, {"su", "switches user"},
        {"useradd", "user account operation"}, {"usermod", "user account operation"}, {"passwd", "user account operation"},
        {"iptables", "firewall operation"}, {"ufw", "firewall operation"}, {"nginx", "web server operation"}, {"apachectl", "web server operation"},
    };
    return purposes;
}

bool IsAssignment(const std::string& w) {
    const auto eq = w.find('=');
    if (eq == std::string::npos || eq == 0) return false;
    for (std::size_t i = 0; i < eq; ++i)
        if (!(std::isalnum(static_cast<unsigned char>(w[i])) || w[i] == '_')) return false;
    return true;
}

bool LooksNumeric(const std::string& w) {
    return !w.empty() && std::isdigit(static_cast<unsigned char>(w[0]));
}

// The command-position words of one segment (a simple command, without separators).
void Programs(const std::vector<std::string>& words, std::vector<std::string>& out) {
    bool want = true;      // the next plain word is a program
    std::string wrapper;   // the wrapper whose flags are being skipped
    for (std::size_t i = 0; i < words.size(); ++i) {
        const std::string& w = words[i];
        if (w.empty()) continue;
        if (want) {
            if (w[0] == '-') {
                if (!wrapper.empty() && TakesValue(wrapper, w)) ++i;   // and its value
                continue;
            }
            if (IsAssignment(w) || (w[0] == '/' && w.size() <= 3) || LooksNumeric(w)) continue;
            const std::string p = ProgramName(w);
            if (p.empty()) continue;
            out.push_back(p);
            want = IsWrapper(p);
            wrapper = want ? p : std::string();
            continue;
        }
        const std::string l = ProgramName(w);
        if (l == "-exec" || l == "-execdir" || l == "-ok" || l == "-okdir") want = true;   // find
    }
}

}  // namespace

// The programs in command position, in the order seen, without repeats.
static std::vector<std::string> ProgramsIn(const std::string& line) {
    std::vector<std::string> programs;
    try {
        // split into simple commands at unquoted separators; command text after -c / /c / -e is split again
        std::vector<std::vector<std::string>> segments(1);
        std::string word;
        char quote = 0;
        bool text_next = false;   // the previous word was -c / /c / -e: a quoted argument is a command line
        const auto end_word = [&] {
            if (word.empty()) return;
            text_next = RunsText(word);
            segments.back().push_back(word);
            word.clear();
        };
        const auto new_segment = [&] {
            end_word();
            if (!segments.back().empty()) segments.emplace_back();
        };
        for (std::size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];
            if (quote) {
                if (c == quote) {
                    quote = 0;
                    if (text_next) new_segment();
                    continue;
                }
                if (text_next && (c == '|' || c == ';' || c == '&' || c == '\n')) {
                    new_segment();
                    text_next = true;
                    continue;
                }
                if (text_next && (c == ' ' || c == '\t')) {   // the words of the command text
                    end_word();
                    text_next = true;
                    continue;
                }
                word.push_back(c);
                continue;
            }
            if (c == '"' || c == '\'') {
                if (text_next && word.empty()) {
                    new_segment();
                    text_next = true;
                }
                quote = c;
                continue;
            }
            if (c == '|' || c == ';' || c == '&' || c == '\n' || c == '(' || c == ')' || c == '{' || c == '}' || c == '`') {
                new_segment();
                continue;
            }
            if (c == '$' && i + 1 < line.size() && line[i + 1] == '(') {
                new_segment();
                ++i;
                continue;
            }
            if (c == ' ' || c == '\t' || c == '\r') {
                end_word();
                continue;
            }
            word.push_back(c);
        }
        end_word();

        for (const auto& s : segments) Programs(s, programs);
    } catch (...) {
        programs.clear();
    }
    return programs;
}

std::vector<std::pair<std::string, std::string>> ProgramPurposes(const std::string& line, std::size_t max) {
    std::vector<std::pair<std::string, std::string>> out;
    try {
        const auto& table = Purposes();
        for (const auto& p : ProgramsIn(line)) {
            if (out.size() >= max) break;
            const auto it = table.find(p);
            if (it == table.end()) continue;
            if (std::any_of(out.begin(), out.end(), [&](const auto& n) { return n.first == p; })) continue;
            out.emplace_back(p, it->second);
        }
    } catch (...) {
        out.clear();
    }
    return out;
}

std::vector<std::pair<std::string, std::string>> ProgramNotes(const std::string& line, std::size_t max) {
    std::vector<std::pair<std::string, std::string>> notes;
    try {
        const std::vector<std::string> programs = ProgramsIn(line);
        const auto& table = Notes();
        for (const auto& p : programs) {
            if (notes.size() >= max) break;
            const auto it = table.find(p);
            if (it == table.end()) continue;
            if (std::any_of(notes.begin(), notes.end(), [&](const auto& n) { return n.first == p; })) continue;
            notes.emplace_back(p, it->second);
        }
    } catch (...) {
        notes.clear();
    }
    return notes;
}

}  // namespace curblane::detail
