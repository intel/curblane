// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "program_spec.h"

#include <algorithm>
#include <cctype>

namespace curblane::detail {
namespace {

using C = ShellClass;

bool ParseClassName(const std::string& s, C* out) {
    static const std::map<std::string, C> kNames = {
        {"read-only", C::kReadOnly},       {"write-local", C::kWriteLocal}, {"unknown", C::kUnknown},
        {"egress", C::kEgress},            {"destructive", C::kDestructive}, {"privilege", C::kPrivilege},
        {"arbitrary-code", C::kArbitraryCode}};
    const auto it = kNames.find(s);
    if (it == kNames.end()) return false;
    *out = it->second;
    return true;
}

bool ParseRole(const std::string& s, ValueRole* out) {
    static const std::map<std::string, ValueRole> kRoles = {
        {"none", ValueRole::kNone},       {"writes", ValueRole::kWrites},   {"reads", ValueRole::kReads},
        {"removes", ValueRole::kRemoves}, {"program", ValueRole::kProgram}, {"command", ValueRole::kCommand},
        {"host", ValueRole::kHost},       {"location", ValueRole::kLocation}};
    const auto it = kRoles.find(s);
    if (it == kRoles.end()) return false;
    *out = it->second;
    return true;
}

struct Reader {
    std::vector<std::string>& errors;
    bool ok = true;

    void Error(const std::string& where, const std::string& what) {
        errors.push_back(where + ": " + what);
        ok = false;
    }

    bool Class(const nlohmann::json& j, const std::string& where, C* out) {
        if (!j.is_string() || !ParseClassName(j.get<std::string>(), out)) {
            Error(where, "not a class name (read-only, write-local, unknown, egress, destructive, privilege, arbitrary-code)");
            return false;
        }
        return true;
    }

    std::string String(const nlohmann::json& j, const std::string& where) {
        if (!j.is_string()) { Error(where, "not a string"); return {}; }
        return j.get<std::string>();
    }

    std::vector<std::string> Strings(const nlohmann::json& j, const std::string& where) {
        std::vector<std::string> out;
        if (!j.is_array()) { Error(where, "not an array of strings"); return out; }
        for (const auto& e : j) {
            if (e.is_string()) out.push_back(e.get<std::string>());
            else Error(where, "not an array of strings");
        }
        return out;
    }

    void Option(const nlohmann::json& j, const std::string& where, OptionSpec& o) {
        if (j.is_string()) {   // the role alone
            if (!ParseRole(j.get<std::string>(), &o.value)) Error(where, "not a value role (none, writes, reads, removes, program, command, host, location)");
            return;
        }
        if (!j.is_object()) { Error(where, "not a value role or an object"); return; }
        for (auto it = j.begin(); it != j.end(); ++it) {
            const std::string w = where + "." + it.key();
            if (it.key() == "value") {
                if (!it->is_string() || !ParseRole(it->get<std::string>(), &o.value))
                    Error(w, "not a value role (none, writes, reads, removes, program, command, host, location)");
            } else if (it.key() == "class") {
                o.sets_class = Class(*it, w, &o.cls);
            } else if (it.key() == "reason") {
                o.reason = String(*it, w);
            } else {
                Error(w, "unknown key");
            }
        }
    }

    void Spec(const nlohmann::json& j, const std::string& where, ProgramSpec& s, bool top, std::vector<std::string>* aliases) {
        if (j.is_string()) {
            Class(j, where, &s.cls);
            return;
        }
        if (!j.is_object()) { Error(where, "not a class name or an object"); return; }
        if (!j.contains("class")) Error(where, "no `class`");
        for (auto it = j.begin(); it != j.end(); ++it) {
            const std::string& k = it.key();
            const std::string w = where + "." + k;
            if (k == "class") Class(*it, w, &s.cls);
            else if (k == "reason") s.reason = String(*it, w);
            else if (k == "noArgs") s.has_no_args = Class(*it, w, &s.no_args);
            else if (k == "paths") {
                s.paths = String(*it, w);
                if (s.paths != "all" && s.paths != "last") Error(w, "not `all` or `last`");
            } else if (k == "removes") {
                if (String(*it, w) != "all") Error(w, "not `all`");
                s.removes = true;
            } else if (k == "programAt") {
                if (!it->is_number_unsigned()) Error(w, "not a non-negative number");
                else s.program_at = it->get<int>();
            } else if (k == "flags") {
                if (!it->is_object()) { Error(w, "not an object"); continue; }
                for (auto f = it->begin(); f != it->end(); ++f) {   // "class", or {"class": ..., "reason": ...}
                    const std::string fw = w + "." + f.key();
                    C c;
                    if (f->is_object()) {
                        for (auto x = f->begin(); x != f->end(); ++x)
                            if (x.key() != "class" && x.key() != "reason" && x.key() != "dryRun") Error(fw + "." + x.key(), "unknown key");
                        if (!f->contains("class")) { Error(fw, "no `class`"); continue; }
                        if (Class((*f)["class"], fw + ".class", &c)) s.flags[f.key()] = c;
                        if (f->contains("reason")) s.flag_reasons[f.key()] = String((*f)["reason"], fw + ".reason");
                        if (f->contains("dryRun")) {
                            if (!(*f)["dryRun"].is_boolean()) Error(fw + ".dryRun", "not true or false");
                            else if ((*f)["dryRun"].get<bool>()) s.dry_run.insert(f.key());
                        }
                    } else if (Class(*f, fw, &c)) {
                        s.flags[f.key()] = c;
                    }
                }
            } else if (k == "words") {
                if (!it->is_object()) { Error(w, "not an object"); continue; }
                for (auto f = it->begin(); f != it->end(); ++f) {   // "class", or {"class": ..., "reason": ...}
                    const std::string fw = w + "." + f.key();
                    std::string key = f.key();
                    std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    C c;
                    if (f->is_object()) {
                        for (auto x = f->begin(); x != f->end(); ++x)
                            if (x.key() != "class" && x.key() != "reason") Error(fw + "." + x.key(), "unknown key");
                        if (!f->contains("class")) { Error(fw, "no `class`"); continue; }
                        if (Class((*f)["class"], fw + ".class", &c)) s.words[key] = c;
                        if (f->contains("reason")) s.word_reasons[key] = String((*f)["reason"], fw + ".reason");
                    } else if (Class(*f, fw, &c)) {
                        s.words[key] = c;
                    }
                }
            } else if (k == "valueFlags") {
                for (const auto& f : Strings(*it, w)) s.options[f];
            } else if (k == "options") {
                if (!it->is_object()) { Error(w, "not an object"); continue; }
                for (auto o = it->begin(); o != it->end(); ++o) Option(*o, w + "." + o.key(), s.options[o.key()]);
            } else if (k == "sub") {
                if (!it->is_object()) { Error(w, "not an object"); continue; }
                for (auto sb = it->begin(); sb != it->end(); ++sb) Spec(*sb, w + "." + sb.key(), s.sub[sb.key()], false, nullptr);
            } else if (k == "dialects") {
                s.dialects = Strings(*it, w);
                for (const auto& d : s.dialects)
                    if (d != "bash" && d != "pwsh" && d != "cmd") Error(w, "not bash, pwsh or cmd: " + d);
            } else if (k == "examples") {
                if (!it->is_array()) { Error(w, "not an array of [command, class]"); continue; }
                for (const auto& e : *it) {
                    C c;
                    if (!e.is_array() || e.size() != 2 || !e[0].is_string() || !Class(e[1], w, &c)) {
                        Error(w, "an example is not [command, class]");
                        continue;
                    }
                    s.examples.emplace_back(e[0].get<std::string>(), e[1].get<std::string>());
                }
            } else if (k == "aliases" && top) {
                if (aliases) *aliases = Strings(*it, w);
            } else if (k == "$comment") {
            } else {
                Error(w, "unknown key");
            }
        }
    }
};

thread_local const ProgramTable* t_active = nullptr;

}  // namespace

bool ProgramSpec::TakesValue(const std::string& flag) const {
    if (flag.find('=') != std::string::npos) return false;   // `--namespace=x`: the value is in the word
    if (!windows) return options.count(flag) > 0;
    if (flag.find(':') != std::string::npos) return false;   // `/x:value`
    std::string lower = flag;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return options.count(lower) > 0;
}

void ParsePrograms(const nlohmann::json& j, ProgramTable& into, bool replace, std::vector<std::string>& errors,
                   const std::string& source) {
    const std::string prefix = source.empty() ? "" : source + ": ";
    if (!j.is_object()) {
        errors.push_back(prefix + "not an object of programs");
        return;
    }
    for (auto it = j.begin(); it != j.end(); ++it) {
        if (it.key() == "$comment") continue;
        Reader r{errors};
        auto spec = std::make_shared<ProgramSpec>();
        std::vector<std::string> aliases;
        r.Spec(it.value(), prefix + it.key(), *spec, true, &aliases);
        if (!r.ok) continue;
        std::vector<std::string> names = {it.key()};
        names.insert(names.end(), aliases.begin(), aliases.end());
        spec->windows = !spec->dialects.empty() &&
                        std::find(spec->dialects.begin(), spec->dialects.end(), "bash") == spec->dialects.end();
        for (const auto& n : names) {
            std::string lower = n;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (spec->windows) lower = WindowsKey(lower);
            if (!replace && into.count(lower)) {
                errors.push_back(prefix + n + ": defined twice");
                continue;
            }
            into[lower] = spec;
        }
    }
}

namespace {
struct Builtin {
    ProgramTable table;
    std::vector<std::string> errors;
    Builtin() {
        for (std::size_t i = 0; i < kProgramFilesCount; ++i) {
            const auto& f = kProgramFiles[i];
            const auto j = nlohmann::json::parse(f.data, f.data + f.size, nullptr, false);
            if (j.is_discarded()) {
                errors.push_back(std::string(f.name) + ": not valid JSON");
                continue;
            }
            ParsePrograms(j, table, false, errors, f.name);
        }
    }
};
const Builtin& TheBuiltin() {
    static const Builtin b;
    return b;
}
}  // namespace

const ProgramTable& BuiltinPrograms() { return TheBuiltin().table; }
const std::vector<std::string>& BuiltinProgramErrors() { return TheBuiltin().errors; }
const ProgramTable& ActivePrograms() { return t_active ? *t_active : BuiltinPrograms(); }

ScopedPrograms::ScopedPrograms(const ProgramTable* table) : saved_(t_active) { t_active = table; }
ScopedPrograms::~ScopedPrograms() { t_active = saved_; }

}  // namespace curblane::detail
