// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// curblane-server — the guardrail engine over HTTP.
//
// A client running its own agent/tool loop (OpenAI-compatible, Lemonade, BYO)
// screens its prompts, tool calls and final answers by POSTing them here before
// feeding them to its model — exactly what an in-process caller does with
// GuardrailEngine::Check(). Deterministic, synchronous, no model call (unless a
// semantic classifier is wired in a custom build).
//
// Wire contract provides `guardrails/check` queries and
// `POST /api/guardrails/check` REST endpoints, allowing clients and agents to point
// at this server cleanly.
//
//   POST /v1/guardrails/check   { checkpoint, context, policy?, conversation_id? }
//                                                    -> { verdict, schema_version }
//   POST /v1/guardrails/wrap    { text, source, trust?, tool_annotations? }
//                                -> { text, wrapped, system_note, schema_version }
//   POST /v1/guardrails/decision { conversation_id, tool_name, args, decision, standing? } -> { recorded }
//   GET  /healthz                -> { status, engine, checks, tracked_conversations, schema_version }
//   (the /api/guardrails/* paths are accepted as aliases)
//
// Request guard (see handlers.h): POSTs must be `Content-Type: application/json`,
// a request with an `Origin` header or a `Host` outside the allow-list is
// refused, and `--token-file` / CURBLANE_TOKEN adds a required bearer token.
// Bodies are capped (`--max-body-bytes`, default 4 MiB).
//
// Every response carries `X-Curblane-Engine: <version>` and a `schema_version`
// field; a check response also carries `X-Curblane-Verdict`, `X-Curblane-Reason`
// and `X-Curblane-Check` headers mirroring the verdict. `conversation_id` opts a
// caller into the server's per-conversation turn-signal tally
// (docs/integrations/gateway-adapter.md).

#include <cstddef>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <initializer_list>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "httplib_include.h"
#include <nlohmann/json.hpp>

#include "handlers.h"
#include "curblane/features.h"
#if CURBLANE_HAS_ALIGNMENT
#include "alignment_http.h"
#endif
#if CURBLANE_HAS_JUDGE
#include "judge_http.h"
#endif
#if CURBLANE_HAS_PII
#include "entity_http.h"
#endif
#include "env.h"
#if CURBLANE_HAS_SEMANTIC
#include "semantic_http.h"
#endif
#include "curblane/version.h"

namespace {

struct Options {
    std::string host = "127.0.0.1";
    int port = 8731;
    std::string policy_dir;   // dir containing guardrail-policy.json ("" -> built-in default)
    int threads = 0;          // 0 -> httplib default
    std::size_t max_body_bytes = 4u * 1024 * 1024;
    std::string token_path;   // file holding the required bearer token (or env CURBLANE_TOKEN)
    std::string audit_log_path;   // a JSON line per check, without content (or env CURBLANE_AUDIT_LOG)
    std::string config_path;      // the server's configuration file (or env CURBLANE_CONFIG): see ApplyConfig
    std::string token_env;        // the environment variable holding the required bearer token (config: token.env)
    // One token for the model services that have none of their own, sent only to a host on this machine (like the reverse proxies that
    // front local model servers); allow_remote_backend_token lifts that.
    std::string backend_token_path, backend_token_env;
    bool allow_remote_backend_token = false;
    std::string semantic_token_env, ner_token_env, alignment_token_env, judge_token_env;
    std::vector<std::string> allowed_hosts;   // extra accepted Host names
    bool allow_request_policy = false;
    bool allow_unauthenticated = false;   // listen off loopback without a bearer token
    bool require_token = false;           // refuse to start without a bearer token, loopback or not (config: requireToken)
    bool strict_policy = false;     // a policy with unknown/mistyped keys is an error
    bool validate_policy = false;   // lint the policy file, print the result, exit

    // --- optional `semantic` classifier over HTTP -------------------------
    std::string semantic_url;              // e.g. http://127.0.0.1:9101/v1
    std::string semantic_model;
    std::string semantic_token_path;
    std::string semantic_family = "llama-guard";  // | "generic"
    std::string semantic_system_prompt_path;      // "generic" only; overrides the built-in
                                                    // content-safety default (semantic_http.cpp)
    std::string semantic_criteria_path;           // "granite-guardian" only: criterion text file
    std::string semantic_guardian_role = "assistant";  // "granite-guardian": turn holding the text
    bool semantic_think = false;                  // "granite-guardian": reason before scoring
    double semantic_pg_threshold = 0.0;           // "prompt-guard": unsafe when the lowest chunk's safe logit is below this
    int semantic_max_tokens = 512;   // generation cap for the verdict reply
    int semantic_timeout_ms = 20000;
    int semantic_cache_entries = 1024;  // verdicts cached by exact text; 0 disables

    // --- optional entity recogniser (people, addresses, places) over HTTP ----
    std::vector<std::string> ner_urls;  // e.g. http://127.0.0.1:9201 (docs/entity-recognition.md); repeatable
    std::string ner_token_path;
    std::string ner_language = "en";
    int ner_timeout_ms = 5000;
    int ner_cache_entries = 1024;       // answers cached by exact text; 0 disables
    double ner_score_threshold = 0.0;   // sent to the service

    // --- optional `alignment` judge over HTTP ------------------------------
    // Unset url / model / token fall back to the semantic classifier's: one model can serve both roles.
    std::string alignment_url;
    std::string alignment_model;
    std::string alignment_token_path;
    std::string alignment_system_prompt_path;
    int alignment_timeout_ms = 20000;
    int alignment_max_tokens = 512;
    // Extra request fields for a model server (llama.cpp's {"id_slot": 1, "cache_prompt": true}): keeps a guard model
    // on its own slot when it shares the agent's server, so it does not evict the agent's KV cache.
    nlohmann::json alignment_request_extra = nlohmann::json::object();

    // --- optional model judge (topic-control, grounding) over HTTP ------------
    // Unset url / model / token fall back to the alignment judge's, then the semantic classifier's.
    std::string judge_url;
    std::string judge_model;
    std::string judge_token_path;
    int judge_timeout_ms = 20000;
    int judge_max_tokens = 512;
    nlohmann::json judge_request_extra = nlohmann::json::object();
    bool judge_verdict_only = false;
    bool judge_decision = false;
    nlohmann::json semantic_request_extra = nlohmann::json::object();
};

std::string ReadFileTrimmed(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

// A token file for a model service: one that cannot be read or is empty is an error, not "no token" (the service would
// then be called without credentials and answer 401 on every check).
std::string ReadTokenFile(const std::string& path, const char* flag) {
    std::string t = ReadFileTrimmed(path);
    if (t.empty()) {
        std::cerr << flag << " " << path << " is missing or empty\n";
        std::exit(2);
    }
    return t;
}

std::string DirOf(const std::string& path) {
    // Either a directory holding guardrail-policy.json, or a policy file by its own name (Policy::LoadDefault tells them apart). A file with
    // another name used to be read as its directory's guardrail-policy.json, which silently ran a different policy than the one named.
    return path;
}

// std::stoi that reports a bad value and exits instead of terminating on throw.
long long ParseNumber(const char* name, const std::string& v, long long lo, long long hi) {
    try {
        std::size_t used = 0;
        const long long n = std::stoll(v, &used);
        if (used == v.size() && n >= lo && n <= hi) return n;
    } catch (const std::exception&) {
    }
    std::cerr << name << " needs an integer in [" << lo << ", " << hi << "], got '" << v << "'\n";
    std::exit(2);
}

// A JSON object given on the command line, or exit with the reason.
nlohmann::json ParseJsonObject(const char* name, const std::string& v) {
    const nlohmann::json j = nlohmann::json::parse(v, nullptr, /*allow_exceptions=*/false);
    if (j.is_discarded() || !j.is_object()) {
        std::cerr << name << " needs a JSON object, e.g. '{\"id_slot\": 1, \"cache_prompt\": true}', got '" << v << "'\n";
        std::exit(2);
    }
    return j;
}


// --- the server's own configuration file (--config / CURBLANE_CONFIG) ------------------------------------------------
// Where the model services are and which credentials reach them: a deployment's business, not the policy's. The policy says what
// is checked and may come with a request (when the server allows it); a request must never choose where the server connects, so none
// of this is read from a policy. Relative paths are taken from the directory of the config file.

[[noreturn]] void ConfigError(const std::string& where, const std::string& what) {
    std::cerr << "curblane-server: config " << where << ": " << what << "\n";
    std::exit(2);
}

void OnlyKeys(const nlohmann::json& obj, std::initializer_list<const char*> allowed, const std::string& where) {
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        if (!it.key().empty() && it.key()[0] == '_') continue;   // a comment
        bool known = false;
        for (const char* k : allowed) known = known || it.key() == k;
        if (!known) ConfigError(where, "unknown key \"" + it.key() + "\"");
    }
}

std::string ConfigString(const nlohmann::json& obj, const char* key, const std::string& where) {
    if (!obj.contains(key)) return {};
    if (!obj[key].is_string()) ConfigError(where + "." + key, "must be a string");
    return obj[key].get<std::string>();
}

long long ConfigNumber(const nlohmann::json& obj, const char* key, const std::string& where, long long lo, long long hi, long long fallback) {
    if (!obj.contains(key)) return fallback;
    if (!obj[key].is_number_integer()) ConfigError(where + "." + key, "must be a whole number");
    const long long n = obj[key].get<long long>();
    if (n < lo || n > hi) ConfigError(where + "." + key, "must be between " + std::to_string(lo) + " and " + std::to_string(hi));
    return n;
}

// "token": {"file": "path", "env": "NAME"}: where a bearer token is read from. The file is read when the server starts; the value is
// never written to the config.
void ConfigToken(const nlohmann::json& obj, const std::string& where, const std::function<std::string(const std::string&)>& rel,
                 std::string* file, std::string* env) {
    if (!obj.contains("token")) return;
    const nlohmann::json& t = obj["token"];
    if (!t.is_object()) ConfigError(where + ".token", "must be an object like {\"file\": \"token.txt\"} or {\"env\": \"NAME\"}");
    OnlyKeys(t, {"file", "env"}, where + ".token");
    const std::string f = ConfigString(t, "file", where + ".token"), e = ConfigString(t, "env", where + ".token");
    if (!f.empty() && !e.empty()) ConfigError(where + ".token", "give \"file\" or \"env\", not both");
    if (!f.empty()) *file = rel(f);
    if (!e.empty()) *env = e;
}

void ApplyConfig(Options& o, const std::string& config_path) {
    std::ifstream in(config_path, std::ios::binary);
    if (!in) ConfigError(config_path, "cannot be read");
    std::ostringstream text;
    text << in.rdbuf();
    const nlohmann::json j = nlohmann::json::parse(text.str(), nullptr, /*allow_exceptions=*/false);
    if (j.is_discarded() || !j.is_object()) ConfigError(config_path, "is not a JSON object");
    const std::filesystem::path base = std::filesystem::path(config_path).parent_path();
    const auto rel = [&base](const std::string& p) -> std::string {
        if (p.empty()) return p;
        const std::filesystem::path q(p);
        return q.is_absolute() ? p : (base / q).string();
    };
    OnlyKeys(j, {"host", "port", "policy", "auditLog", "token", "requireToken", "allowedHosts", "backendToken", "allowRemoteBackendToken", "models"}, "");
    if (j.contains("host")) o.host = ConfigString(j, "host", "host");
    if (j.contains("port")) o.port = static_cast<int>(ConfigNumber(j, "port", "", 1, 65535, o.port));
    if (j.contains("policy")) o.policy_dir = rel(ConfigString(j, "policy", ""));
    if (j.contains("auditLog")) o.audit_log_path = rel(ConfigString(j, "auditLog", ""));
    ConfigToken(j, "", rel, &o.token_path, &o.token_env);
    if (j.contains("requireToken")) {
        if (!j["requireToken"].is_boolean()) ConfigError("requireToken", "must be true or false");
        o.require_token = j["requireToken"].get<bool>();
    }
    if (j.contains("allowedHosts")) {
        if (!j["allowedHosts"].is_array()) ConfigError("allowedHosts", "must be a list of names");
        for (const auto& h : j["allowedHosts"]) {
            if (!h.is_string()) ConfigError("allowedHosts", "must be a list of names");
            o.allowed_hosts.push_back(h.get<std::string>());
        }
    }
    if (j.contains("backendToken")) {
        nlohmann::json holder = {{"token", j["backendToken"]}};
        ConfigToken(holder, "backendToken", rel, &o.backend_token_path, &o.backend_token_env);
    }
    if (j.contains("allowRemoteBackendToken")) {
        if (!j["allowRemoteBackendToken"].is_boolean()) ConfigError("allowRemoteBackendToken", "must be true or false");
        o.allow_remote_backend_token = j["allowRemoteBackendToken"].get<bool>();
    }
    if (!j.contains("models")) return;
    const nlohmann::json& m = j["models"];
    if (!m.is_object()) ConfigError("models", "must be an object");
    OnlyKeys(m, {"semantic", "alignment", "judge", "entity"}, "models");
    const auto section = [&](const char* name, std::initializer_list<const char*> keys) -> const nlohmann::json* {
        if (!m.contains(name)) return nullptr;
        if (!m[name].is_object()) ConfigError(std::string("models.") + name, "must be an object");
        OnlyKeys(m[name], keys, std::string("models.") + name);
        return &m[name];
    };
    if (const auto* s = section("semantic", {"url", "model", "family", "timeoutMs", "maxTokens", "cacheEntries", "token"})) {
        const std::string w = "models.semantic";
        if (s->contains("url")) o.semantic_url = ConfigString(*s, "url", w);
        if (s->contains("model")) o.semantic_model = ConfigString(*s, "model", w);
        if (s->contains("family")) o.semantic_family = ConfigString(*s, "family", w);
        o.semantic_timeout_ms = static_cast<int>(ConfigNumber(*s, "timeoutMs", w, 1, 3600000, o.semantic_timeout_ms));
        o.semantic_max_tokens = static_cast<int>(ConfigNumber(*s, "maxTokens", w, 1, 1 << 20, o.semantic_max_tokens));
        o.semantic_cache_entries = static_cast<int>(ConfigNumber(*s, "cacheEntries", w, 0, 1 << 20, o.semantic_cache_entries));
        ConfigToken(*s, w, rel, &o.semantic_token_path, &o.semantic_token_env);
    }
    if (const auto* s = section("alignment", {"url", "model", "timeoutMs", "maxTokens", "token"})) {
        const std::string w = "models.alignment";
        if (s->contains("url")) o.alignment_url = ConfigString(*s, "url", w);
        if (s->contains("model")) o.alignment_model = ConfigString(*s, "model", w);
        o.alignment_timeout_ms = static_cast<int>(ConfigNumber(*s, "timeoutMs", w, 1, 3600000, o.alignment_timeout_ms));
        o.alignment_max_tokens = static_cast<int>(ConfigNumber(*s, "maxTokens", w, 1, 1 << 20, o.alignment_max_tokens));
        ConfigToken(*s, w, rel, &o.alignment_token_path, &o.alignment_token_env);
    }
    if (const auto* s = section("judge", {"url", "model", "timeoutMs", "maxTokens", "token"})) {
        const std::string w = "models.judge";
        if (s->contains("url")) o.judge_url = ConfigString(*s, "url", w);
        if (s->contains("model")) o.judge_model = ConfigString(*s, "model", w);
        o.judge_timeout_ms = static_cast<int>(ConfigNumber(*s, "timeoutMs", w, 1, 3600000, o.judge_timeout_ms));
        o.judge_max_tokens = static_cast<int>(ConfigNumber(*s, "maxTokens", w, 1, 1 << 20, o.judge_max_tokens));
        ConfigToken(*s, w, rel, &o.judge_token_path, &o.judge_token_env);
    }
    if (const auto* s = section("entity", {"urls", "language", "timeoutMs", "scoreThreshold", "cacheEntries", "token"})) {
        const std::string w = "models.entity";
        if (s->contains("urls")) {
            if (!(*s)["urls"].is_array()) ConfigError(w + ".urls", "must be a list of urls");
            for (const auto& u : (*s)["urls"]) {
                if (!u.is_string()) ConfigError(w + ".urls", "must be a list of urls");
                o.ner_urls.push_back(u.get<std::string>());
            }
        }
        if (s->contains("language")) o.ner_language = ConfigString(*s, "language", w);
        o.ner_timeout_ms = static_cast<int>(ConfigNumber(*s, "timeoutMs", w, 1, 3600000, o.ner_timeout_ms));
        o.ner_cache_entries = static_cast<int>(ConfigNumber(*s, "cacheEntries", w, 0, 1 << 20, o.ner_cache_entries));
        if (s->contains("scoreThreshold")) {
            if (!(*s)["scoreThreshold"].is_number()) ConfigError(w + ".scoreThreshold", "must be a number");
            o.ner_score_threshold = (*s)["scoreThreshold"].get<double>();
        }
        ConfigToken(*s, w, rel, &o.ner_token_path, &o.ner_token_env);
    }
}

// The bearer token a model service gets: its own (a file or an environment variable), read now. A token that is named and missing or
// empty is an error, not "no token": the service would be called without credentials and answer 401 on every check.
std::string ResolveToken(const std::string& file, const std::string& env, const char* what) {
    if (!file.empty()) return ReadTokenFile(file, what);
    if (env.empty()) return {};
    const auto v = curblane::server::GetEnv(env.c_str());
    if (!v || v->empty()) {
        std::cerr << what << ": the environment variable " << env << " is not set or is empty\n";
        std::exit(2);
    }
    return *v;
}

#if CURBLANE_HAS_SEMANTIC || CURBLANE_HAS_JUDGE || CURBLANE_HAS_ALIGNMENT || CURBLANE_HAS_PII
// True when the url's host is this machine. The shared backend token follows only to such a host.
bool IsLoopbackUrl(const std::string& url) {
    const std::size_t scheme = url.find("://");
    std::string host = url.substr(scheme == std::string::npos ? 0 : scheme + 3);
    host = host.substr(0, host.find_first_of("/?#"));
    const std::size_t at = host.rfind('@');
    if (at != std::string::npos) host = host.substr(at + 1);
    if (!host.empty() && host[0] == '[') {
        host = host.substr(1, host.find(']') == std::string::npos ? std::string::npos : host.find(']') - 1);
    } else {
        host = host.substr(0, host.find(':'));
    }
    for (char& c : host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (host == "localhost" || host == "::1") return true;
    // 127.0.0.0/8, as a dotted IPv4 literal: a name that merely starts with "127." ("127.attacker.invalid") is a DNS name
    if (host.rfind("127.", 0) != 0) return false;
    int parts = 0;
    std::size_t i = 0;
    while (i <= host.size()) {
        const std::size_t dot = host.find('.', i);
        const std::string part = host.substr(i, dot == std::string::npos ? std::string::npos : dot - i);
        if (part.empty() || part.size() > 3 || part.find_first_not_of("0123456789") != std::string::npos || std::stoi(part) > 255)
            return false;
        ++parts;
        if (dot == std::string::npos) break;
        i = dot + 1;
    }
    return parts == 4;
}
#endif

Options ParseArgs(int argc, char** argv) {
    Options o;
    // the configuration file first, so that the environment and the flags override it
    for (int i = 1; i + 1 < argc; ++i) if (std::string(argv[i]) == "--config") o.config_path = argv[i + 1];
    if (o.config_path.empty()) if (const auto env = curblane::server::GetEnv("CURBLANE_CONFIG"); env && !env->empty()) o.config_path = *env;
    if (!o.config_path.empty()) ApplyConfig(o, o.config_path);
    if (const auto env = curblane::server::GetEnv("CURBLANE_POLICY")) o.policy_dir = DirOf(*env);
    // a process manager that starts the server with no arguments sets these
    if (const auto env = curblane::server::GetEnv("CURBLANE_HOST"); env && !env->empty()) o.host = *env;
    if (const auto env = curblane::server::GetEnv("CURBLANE_PORT"); env && !env->empty())
        o.port = static_cast<int>(ParseNumber("CURBLANE_PORT", *env, 1, 65535));
    if (const auto env = curblane::server::GetEnv("CURBLANE_AUDIT_LOG"); env && !env->empty()) o.audit_log_path = *env;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        const auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << name << " needs a value\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--host") o.host = next("--host");
        else if (a == "--port") o.port = static_cast<int>(ParseNumber("--port", next("--port"), 1, 65535));
        else if (a == "--policy") o.policy_dir = DirOf(next("--policy"));
        else if (a == "--threads") o.threads = static_cast<int>(ParseNumber("--threads", next("--threads"), 0, 4096));
        else if (a == "--max-body-bytes")
            o.max_body_bytes = static_cast<std::size_t>(
                ParseNumber("--max-body-bytes", next("--max-body-bytes"), 1024, 1LL << 30));
        else if (a == "--token-file") o.token_path = next("--token-file");
        else if (a == "--audit-log") o.audit_log_path = next("--audit-log");
        else if (a == "--config") next("--config");   // read above
        else if (a == "--require-token") o.require_token = true;
        else if (a == "--backend-token-file") o.backend_token_path = next("--backend-token-file");
        else if (a == "--allow-remote-backend-token") o.allow_remote_backend_token = true;
        else if (a == "--allowed-host") o.allowed_hosts.push_back(next("--allowed-host"));
        else if (a == "--allow-request-policy") o.allow_request_policy = true;
        else if (a == "--allow-unauthenticated") o.allow_unauthenticated = true;
        else if (a == "--no-request-policy") o.allow_request_policy = false;   // the default; kept for old scripts
        else if (a == "--strict-policy") o.strict_policy = true;
        else if (a == "--validate-policy") o.validate_policy = true;
        else if (a == "--semantic-url") o.semantic_url = next("--semantic-url");
        else if (a == "--semantic-model") o.semantic_model = next("--semantic-model");
        else if (a == "--semantic-token") o.semantic_token_path = next("--semantic-token");
        else if (a == "--semantic-family") o.semantic_family = next("--semantic-family");
        else if (a == "--semantic-system-prompt-file")
            o.semantic_system_prompt_path = next("--semantic-system-prompt-file");
        else if (a == "--semantic-criteria-file")
            o.semantic_criteria_path = next("--semantic-criteria-file");
        else if (a == "--semantic-guardian-role")
            o.semantic_guardian_role = next("--semantic-guardian-role");
        else if (a == "--semantic-think") o.semantic_think = true;
        else if (a == "--semantic-pg-threshold") {
            const std::string v = next("--semantic-pg-threshold");
            char* end = nullptr;
            const double d = std::strtod(v.c_str(), &end);
            if (v.empty() || end == nullptr || *end != '\0' || !std::isfinite(d)) {
                std::cerr << "--semantic-pg-threshold: not a number: " << v << "\n";
                std::exit(2);
            }
            o.semantic_pg_threshold = d;
        }
        else if (a == "--semantic-max-tokens")
            o.semantic_max_tokens = static_cast<int>(
                ParseNumber("--semantic-max-tokens", next("--semantic-max-tokens"), 1, 1 << 20));
        else if (a == "--semantic-cache-entries")
            o.semantic_cache_entries = static_cast<int>(
                ParseNumber("--semantic-cache-entries", next("--semantic-cache-entries"), 0, 1 << 20));
        else if (a == "--ner-url") o.ner_urls.push_back(next("--ner-url"));
        else if (a == "--ner-token-file") o.ner_token_path = next("--ner-token-file");
        else if (a == "--ner-language") o.ner_language = next("--ner-language");
        else if (a == "--ner-timeout-ms")
            o.ner_timeout_ms = static_cast<int>(ParseNumber("--ner-timeout-ms", next("--ner-timeout-ms"), 1, 3600000));
        else if (a == "--ner-cache-entries")
            o.ner_cache_entries = static_cast<int>(
                ParseNumber("--ner-cache-entries", next("--ner-cache-entries"), 0, 1 << 20));
        else if (a == "--ner-score-threshold") {
            const std::string v = next("--ner-score-threshold");
            char* end = nullptr;
            const double d = std::strtod(v.c_str(), &end);
            if (v.empty() || end == nullptr || *end != '\0' || !std::isfinite(d) || d < 0 || d > 1) {
                std::cerr << "--ner-score-threshold: not a number between 0 and 1: " << v << "\n";
                std::exit(2);
            }
            o.ner_score_threshold = d;
        }
        else if (a == "--alignment-request-extra")
            o.alignment_request_extra = ParseJsonObject("--alignment-request-extra", next("--alignment-request-extra"));
        else if (a == "--semantic-request-extra")
            o.semantic_request_extra = ParseJsonObject("--semantic-request-extra", next("--semantic-request-extra"));
        else if (a == "--judge-url") o.judge_url = next("--judge-url");
        else if (a == "--judge-model") o.judge_model = next("--judge-model");
        else if (a == "--judge-token") o.judge_token_path = next("--judge-token");
        else if (a == "--judge-timeout-ms")
            o.judge_timeout_ms = static_cast<int>(ParseNumber("--judge-timeout-ms", next("--judge-timeout-ms"), 1, 3600000));
        else if (a == "--judge-max-tokens")
            o.judge_max_tokens = static_cast<int>(ParseNumber("--judge-max-tokens", next("--judge-max-tokens"), 1, 1 << 20));
        else if (a == "--judge-verdict-only") o.judge_verdict_only = true;
        else if (a == "--judge-decision") o.judge_decision = true;
        else if (a == "--judge-request-extra")
            o.judge_request_extra = ParseJsonObject("--judge-request-extra", next("--judge-request-extra"));
        else if (a == "--alignment-url") o.alignment_url = next("--alignment-url");
        else if (a == "--alignment-model") o.alignment_model = next("--alignment-model");
        else if (a == "--alignment-token") o.alignment_token_path = next("--alignment-token");
        else if (a == "--alignment-system-prompt-file")
            o.alignment_system_prompt_path = next("--alignment-system-prompt-file");
        else if (a == "--alignment-timeout-ms")
            o.alignment_timeout_ms = static_cast<int>(
                ParseNumber("--alignment-timeout-ms", next("--alignment-timeout-ms"), 1, 3600000));
        else if (a == "--alignment-max-tokens")
            o.alignment_max_tokens = static_cast<int>(
                ParseNumber("--alignment-max-tokens", next("--alignment-max-tokens"), 1, 1 << 20));
        else if (a == "--semantic-timeout-ms")
            o.semantic_timeout_ms = static_cast<int>(
                ParseNumber("--semantic-timeout-ms", next("--semantic-timeout-ms"), 1, 3600000));
        else if (a == "-h" || a == "--help") {
            std::cout <<
                "curblane-server — Semantic Guardrails HTTP endpoint\n\n"
                "Usage: curblane-server [options]\n"
                "  --host <addr>       bind address (default 127.0.0.1 — localhost only; env CURBLANE_HOST)\n"
                "  --port <n>          bind port (default 8731; env CURBLANE_PORT)\n"
                "  --config <path>     a JSON file with the host, port, policy, token and the model services\n"
                "                      (url, model, token file or environment variable); flags override it\n"
                "                      (env CURBLANE_CONFIG; docs/server-config.md)\n"
                "  --backend-token-file <path>  one bearer token for the model services without their own,\n"
                "                      sent only to a host on this machine (env CURBLANE_BACKEND_TOKEN)\n"
                "  --allow-remote-backend-token  let that token go to a host that is not on this machine\n"
                "  --audit-log <path>  append one JSON line per check, with the decision and none of the\n"
                "                      content (env CURBLANE_AUDIT_LOG)\n"
                "  --policy <path>     dir holding guardrail-policy.json, or the file itself\n"
                "                      (env CURBLANE_POLICY; unset -> built-in secure default)\n"
                "  --threads <n>       worker threads (default: httplib's default)\n"
                "  --max-body-bytes <n>  reject request bodies larger than this (default 4194304)\n"
                "  --token-file <path> require `Authorization: Bearer <file contents>` on every\n"
                "                      request (env CURBLANE_TOKEN also works)\n"
                "  --require-token     refuse to start without a bearer token, even on loopback (config: requireToken)\n"
                "  --allow-unauthenticated  listen on an address other than loopback without a bearer token\n"
                "                      (refused otherwise: anyone who can reach the port could use it)\n"
                "  --allowed-host <h>  accept this Host header name too (repeatable); by default\n"
                "                      only localhost / 127.0.0.1 / ::1 and --host are accepted\n"
                "  --allow-request-policy  accept a per-request `policy` field (default: refused with\n"
                "                      403, since it can switch checks off); for eval harnesses and\n"
                "                      callers you trust as much as the policy file\n"
                "  --validate-policy   lint the policy file (unknown or mistyped keys), print the result and\n"
                "                      exit 0 (clean) or 1 (problems)\n"
                "  --strict-policy     treat policy problems as errors: refuse to start with a bad policy\n"
                "                      file, and answer a request `policy` with problems with 400\n"
                "\n"
                "  wire the `semantic` check to an OpenAI-compatible endpoint (the check\n"
                "  still only runs when the policy sets checks.semantic.on = true):\n"
                "  --semantic-url <base>     e.g. http://127.0.0.1:9101/v1\n"
                "  --semantic-model <id>    the model name to send\n"
                "  --semantic-token <path>  file holding a bearer token (optional)\n"
                "  --semantic-family <k>    llama-guard (default) | generic | granite-guardian |\n"
                "                           prompt-guard (a BERT-family classifier on llama-server --rerank)\n"
                "  --semantic-pg-threshold <x>  prompt-guard: unsafe when the lowest chunk's safe logit is\n"
                "                           below x (default 0; lower = fewer flags)\n"
                "  --semantic-criteria-file <path>  granite-guardian: the criterion text (default: a\n"
                "                           built-in indirect-prompt-injection criterion)\n"
                "  --semantic-guardian-role <r>  granite-guardian: put the judged text in the\n"
                "                           `assistant` (default) or `user` turn\n"
                "  --semantic-think         granite-guardian: reason in <think> first (slower; raise\n"
                "                           --semantic-max-tokens)\n"
                "  --semantic-system-prompt-file <path>  \"generic\" only: replaces the built-in\n"
                "                           content-safety prompt (e.g. an injection-detection\n"
                "                           prompt to point a plain instruct model at instead of\n"
                "                           a content-safety model like Llama Guard — see\n"
                "                           docs/integrations/semantic-http.md)\n"
                "  --semantic-max-tokens <n>  verdict-reply generation cap (default 512; raise for\n"
                "                           a reasoning model that emits think tokens first)\n"
                "  --semantic-timeout-ms <n>  per-call timeout (default 20000)\n"
                "  --ner-url <base>    an entity service that finds people, addresses and places for the\n"
                "                      `pii` check; repeat the flag to run several side by side\n"
                "                      `pii` check (docs/entity-recognition.md); the policy turns the types on:\n"
                "                      \"types\": [\"+names\", \"+Location\"]\n"
                "  --ner-token-file <path>   bearer token for the entity service\n"
                "  --ner-language <code>     language sent to the service (default en)\n"
                "  --ner-timeout-ms <n>      per call (default 5000)\n"
                "  --ner-cache-entries <n>   cache answers by exact text (default 1024; 0 disables)\n"
                "  --ner-score-threshold <x> sent to the service (0..1, default 0)\n"
                "\n"
                "  wire the `alignment` judge (does a tool call follow from what the user asked?) to an\n"
                "  OpenAI-compatible endpoint; the policy turns the check on (checks.alignment.on = true).\n"
                "  Any of url / model / token left out is taken from --semantic-*: one model can serve both.\n"
                "  --alignment-url <base>      e.g. http://127.0.0.1:9101/v1\n"
                "  --alignment-model <id>      the model name to send\n"
                "  --alignment-token <path>    file holding a bearer token\n"
                "  --alignment-system-prompt-file <path>  replaces the built-in judge prompt\n"
                "  --alignment-timeout-ms <n>  per call (default 20000)\n"
                "  --alignment-max-tokens <n>  reply cap (default 512; raise for a reasoning model)\n"
                "  --alignment-request-extra <json>  fields added to every judge request, e.g. llama.cpp's\n"
                "                           '{\"id_slot\": 1, \"cache_prompt\": true}' so a judge on the agent's own\n"
                "                           server keeps to its own slot and does not evict the agent's KV cache\n"
                "  --semantic-request-extra <json>   the same for the semantic classifier's requests\n"
                "\n"
                "  wire the model judge the `topic-control` and `grounding` checks ask (the policy turns them on).\n"
                "  Any of url / model / token left out is taken from --alignment-*, then --semantic-*.\n"
                "  --judge-url <base>          e.g. http://127.0.0.1:9101/v1\n"
                "  --judge-model <id>          the model name to send\n"
                "  --judge-token <path>        file holding a bearer token\n"
                "  --judge-timeout-ms <n>      per call (default 20000)\n"
                "  --judge-max-tokens <n>      reply cap (default 512)\n"
                "  --judge-request-extra <json>  fields added to every judge request (e.g. '{\"id_slot\": 1}')\n"
                "  --judge-verdict-only        stop each reply before its reason: same verdicts, less time;\n"
                "                              flagged verdicts then carry no reason from the judge\n"
                "  --judge-decision            one token: the verdict from p(true)/p(false) after '{\"violates\":'\n"
                "                              (needs assistant prefill + top_logprobs, as llama.cpp has); no reason\n"
                "  --semantic-cache-entries <n>  cache the classifier's verdicts by exact text, so a repeated\n"
                "                           tool output is not classified twice (default 1024, 16 MB of text\n"
                "                           at most; 0 disables; the cache holds classified text in memory)\n";
            std::exit(0);
        } else {
            std::cerr << "unknown option: " << a << " (try --help)\n";
            std::exit(2);
        }
    }
    return o;
}

void Send(httplib::Response& res, const curblane::server::Result& r) {
    res.status = r.status;
    res.set_header("X-Curblane-Engine", CURBLANE_VERSION);
    // Mirror the verdict on headers so a gateway adapter can react without
    // parsing the body (docs/integrations/gateway-adapter.md).
    for (const auto& [k, val] : curblane::server::VerdictHeaders(r.body)) {
        res.set_header(k, val);
    }
    res.set_content(r.body.dump(), "application/json");
}

}  // namespace

bool IsWildcardBind(const std::string& host) {
    return host == "0.0.0.0" || host == "::" || host == "[::]";
}

int main(int argc, char** argv) try {
    const Options opt = ParseArgs(argc, argv);

    // The HTTP client is built without TLS: an https URL would be accepted here and then fail every call, with the
    // shared token (if it is sent at all) in clear text on a plain connection. Say so at start.
    {
        std::vector<std::pair<std::string, std::string>> urls = {{"--semantic-url", opt.semantic_url},
                                                                  {"--judge-url", opt.judge_url},
                                                                  {"--alignment-url", opt.alignment_url}};
        for (const auto& u : opt.ner_urls) urls.emplace_back("--ner-url", u);
        for (const auto& [flag, url] : urls) {
            std::string low = url.substr(0, 8);
            for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (low == "https://") {
                std::cerr << flag << " " << url << ": this server speaks plain http to its model services (its HTTP client is "
                          << "built without TLS). Put the service behind a local http endpoint, or a tunnel.\n";
                return 2;
            }
        }
    }

    curblane::server::GuardConfig guard;
    guard.allowed_hosts = {"localhost", "127.0.0.1", "::1"};
    if (!IsWildcardBind(opt.host)) {
        std::string h = opt.host;
        if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
        for (char& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        guard.allowed_hosts.push_back(std::move(h));
    }
    for (std::string h : opt.allowed_hosts) {
        for (char& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        guard.allowed_hosts.push_back(std::move(h));
    }
    if (!opt.token_path.empty()) {
        guard.token = ReadFileTrimmed(opt.token_path);
        if (guard.token.empty()) {
            std::cerr << "--token-file " << opt.token_path << " is missing or empty\n";
            return 2;
        }
    } else if (!opt.token_env.empty()) {
        guard.token = ResolveToken({}, opt.token_env, "the bearer token (token.env)");
    } else if (const auto env = curblane::server::GetEnv("CURBLANE_TOKEN"); env && !env->empty()) {
        guard.token = *env;
    }

#if CURBLANE_HAS_SEMANTIC || CURBLANE_HAS_JUDGE || CURBLANE_HAS_ALIGNMENT || CURBLANE_HAS_PII
    // one token for the model services that have none of their own
    const std::string shared_env = opt.backend_token_path.empty() && opt.backend_token_env.empty() &&
                                           !curblane::server::GetEnv("CURBLANE_BACKEND_TOKEN").value_or("").empty()
                                       ? std::string("CURBLANE_BACKEND_TOKEN")
                                       : opt.backend_token_env;
    const std::string shared_token = ResolveToken(opt.backend_token_path, shared_env, "the backend token");
    const auto bearer_for = [&](std::string own, const std::string& url) -> std::string {
        if (!own.empty() || shared_token.empty()) return own;
        if (!opt.allow_remote_backend_token && !IsLoopbackUrl(url)) {
            std::cerr << "curblane-server: the backend token is not sent to " << url
                      << ", which is not on this machine (allowRemoteBackendToken / --allow-remote-backend-token lifts that)\n";
            return {};
        }
        return shared_token;
    };
#endif
    if (opt.require_token && guard.token.empty()) {
        std::cerr << "curblane-server: a bearer token is required (requireToken / --require-token) and none was given: set token.file, "
                     "token.env, --token-file or CURBLANE_TOKEN\n";
        return 2;
    }
    const bool loopback_only = opt.host == "127.0.0.1" || opt.host == "localhost" ||
                               opt.host == "::1" || opt.host == "[::1]";
    if (!loopback_only && guard.token.empty()) {
        if (!opt.allow_unauthenticated) {
            std::cerr << "curblane-server: refusing to listen on " << opt.host
                      << " without a bearer token: anyone who can reach this port could use it. Give --token-file "
                         "(or CURBLANE_TOKEN), or --allow-unauthenticated if the network is trusted\n";
            return 2;
        }
        std::cerr << "WARNING: listening on " << opt.host
                  << " without a bearer token (--allow-unauthenticated): "
                     "anyone who can reach this port can use it\n";
    }

    curblane::ClassifyFn semantic;
    if (!opt.semantic_url.empty()) {
#if !CURBLANE_HAS_SEMANTIC
        std::cerr << "--semantic-url: this build of curblane leaves the semantic check out (CURBLANE_WITH_SEMANTIC=OFF)\n";
        return 2;
#else
        if (opt.semantic_model.empty()) {
            std::cerr << "--semantic-url requires --semantic-model\n";
            return 2;
        }
        curblane::server::SemanticHttpConfig sc;
        sc.base_url = opt.semantic_url;
        sc.model = opt.semantic_model;
        sc.family = opt.semantic_family;
        sc.max_tokens = opt.semantic_max_tokens;
        sc.timeout_ms = opt.semantic_timeout_ms;
        sc.request_extra = opt.semantic_request_extra;
        sc.bearer_token = bearer_for(ResolveToken(opt.semantic_token_path, opt.semantic_token_env, "--semantic-token"), opt.semantic_url);
        sc.guardian_role = opt.semantic_guardian_role;
        sc.guardian_think = opt.semantic_think;
        sc.prompt_guard_threshold = opt.semantic_pg_threshold;
        if (!opt.semantic_criteria_path.empty()) {
            sc.guardian_criteria = ReadFileTrimmed(opt.semantic_criteria_path);
        }
        if (!opt.semantic_system_prompt_path.empty()) {
            sc.generic_system_prompt = ReadFileTrimmed(opt.semantic_system_prompt_path);
        }
        semantic = curblane::server::MakeCachingClassifier(
            curblane::server::MakeHttpClassifier(std::move(sc)),
            static_cast<std::size_t>(opt.semantic_cache_entries));
#endif
    }

    curblane::server::HandlersOptions hopts;
    hopts.allow_request_policy = opt.allow_request_policy;
    hopts.callers_authenticated = !guard.token.empty();
    hopts.strict_policy = opt.strict_policy;
    struct AuditLog {
        explicit AuditLog(const std::string& path) : path(path) {
            file.open(path, std::ios::app | std::ios::binary);
        }

        bool IsOpen() const {
            const std::lock_guard<std::mutex> lock(mutex);
            return file.is_open();
        }

        void Write(const nlohmann::json& record) {
            const std::string line = record.dump() + "\n";
            const std::lock_guard<std::mutex> lock(mutex);
            if (!file) {
                file.clear();
                file.close();
                file.open(path, std::ios::app | std::ios::binary);
            }
            file << line;
            file.flush();
            if (!file) std::cerr << "curblane-server: the audit log " << path << " could not be written; retrying with the next record\n";
        }

        mutable std::mutex mutex;
        std::ofstream file;
        std::string path;
    };

    std::shared_ptr<AuditLog> audit_log;
    if (!opt.audit_log_path.empty()) {
        audit_log = std::make_shared<AuditLog>(opt.audit_log_path);
        if (!audit_log->IsOpen()) {
            std::cerr << "cannot open the audit log " << opt.audit_log_path << "\n";
            return 2;
        }
        hopts.audit = [audit_log = std::move(audit_log)](const nlohmann::json& record) {
            audit_log->Write(record);
        };
    }
    if (!opt.judge_url.empty() || !opt.judge_model.empty()) {
#if !CURBLANE_HAS_JUDGE
        std::cerr << "--judge-url: this build of curblane leaves the judge checks out (CURBLANE_WITH_JUDGE=OFF)\n";
        return 2;
#else
        // one model, several roles: what is not given is taken from the alignment judge, then the classifier
        const auto first = [](std::initializer_list<const std::string*> xs) -> const std::string* {
            for (const std::string* x : xs) if (!x->empty()) return x;
            return nullptr;
        };
        curblane::server::JudgeHttpConfig jc;
        if (const std::string* base_url = first({&opt.judge_url, &opt.alignment_url, &opt.semantic_url}))
            jc.base_url = *base_url;
        if (const std::string* model = first({&opt.judge_model, &opt.alignment_model, &opt.semantic_model}))
            jc.model = *model;
        std::string judge_token = ResolveToken(opt.judge_token_path, opt.judge_token_env, "the judge token");
        if (judge_token.empty() && opt.judge_url.empty())
            judge_token = !opt.alignment_url.empty() ? ResolveToken(opt.alignment_token_path, opt.alignment_token_env, "the alignment token")
                                                     : ResolveToken(opt.semantic_token_path, opt.semantic_token_env, "--semantic-token");
        if (jc.base_url.empty() || jc.model.empty()) {
            std::cerr << "the judge needs a url and a model (--judge-url / --judge-model, or the --alignment-* / "
                         "--semantic-* ones it falls back to)\n";
            return 2;
        }
        jc.bearer_token = bearer_for(std::move(judge_token), jc.base_url);
        jc.timeout_ms = opt.judge_timeout_ms;
        jc.max_tokens = opt.judge_max_tokens;
        jc.request_extra = opt.judge_request_extra;
        jc.verdict_only = opt.judge_verdict_only;
        jc.decision = opt.judge_decision;
        std::cerr << "curblane-server: judge: " << jc.model << " @ " << jc.base_url << "\n";
        hopts.judge = curblane::server::MakeHttpJudge(std::move(jc));
#endif
    }
    if (!opt.alignment_url.empty() || !opt.alignment_model.empty()) {
#if !CURBLANE_HAS_ALIGNMENT
        std::cerr << "--alignment-url: this build of curblane leaves the alignment check out (CURBLANE_WITH_ALIGNMENT=OFF)\n";
        return 2;
#else
        curblane::server::AlignmentHttpConfig ac;
        ac.base_url = opt.alignment_url.empty() ? opt.semantic_url : opt.alignment_url;
        ac.model = opt.alignment_model.empty() ? opt.semantic_model : opt.alignment_model;
        std::string alignment_token = ResolveToken(opt.alignment_token_path, opt.alignment_token_env, "the alignment token");
        if (alignment_token.empty() && opt.alignment_url.empty())
            alignment_token = ResolveToken(opt.semantic_token_path, opt.semantic_token_env, "--semantic-token");
        if (ac.base_url.empty() || ac.model.empty()) {
            std::cerr << "the alignment judge needs a url and a model (--alignment-url / --alignment-model, or the "
                         "--semantic-url / --semantic-model it falls back to)\n";
            return 2;
        }
        ac.bearer_token = bearer_for(std::move(alignment_token), ac.base_url);
        if (!opt.alignment_system_prompt_path.empty()) ac.system_prompt = ReadFileTrimmed(opt.alignment_system_prompt_path);
        ac.timeout_ms = opt.alignment_timeout_ms;
        ac.max_tokens = opt.alignment_max_tokens;
        ac.request_extra = opt.alignment_request_extra;   // not inherited from --semantic-*: the judge may want its own slot
        std::cerr << "curblane-server: alignment judge: " << ac.model << " @ " << ac.base_url << "\n";
        hopts.alignment_checker = curblane::server::MakeHttpAlignmentChecker(std::move(ac));
#endif
    }
#if !CURBLANE_HAS_PII
    if (!opt.ner_urls.empty()) {
        std::cerr << "--ner-url: this build of curblane leaves the PII detector out (CURBLANE_WITH_PII=OFF)\n";
        return 2;
    }
#else
    for (const std::string& ner_url : opt.ner_urls) {
        curblane::server::EntityHttpConfig ec;
        ec.base_url = ner_url;
        ec.language = opt.ner_language;
        ec.timeout_ms = opt.ner_timeout_ms;
        ec.score_threshold = opt.ner_score_threshold;
        ec.bearer_token = bearer_for(ResolveToken(opt.ner_token_path, opt.ner_token_env, "--ner-token-file"), ner_url);
        std::vector<std::string> supported, languages;
        if (curblane::server::QuerySupportedEntities(ec, &supported, &languages)) {
            std::cerr << "curblane-server: entity service supports:";
            for (const auto& e : supported) std::cerr << " " << e;
            if (!languages.empty()) {
                std::cerr << " (languages:";
                for (const auto& l : languages) std::cerr << " " << l;
                std::cerr << ")";
            }
            std::cerr << "\n";
        } else {
            // not fatal: the service may start after the server, and `pii.entities.onUnavailable` decides what a miss means
            std::cerr << "curblane-server: WARNING: the entity service at " << ner_url
                      << " did not answer /v1/entities/supported; names and places are checked only while it is reachable\n";
        }
        hopts.entity_recognisers.push_back(curblane::server::MakeCachingRecogniser(
            curblane::server::MakeHttpRecogniser(std::move(ec)), static_cast<std::size_t>(opt.ner_cache_entries)));
    }
#endif
    const curblane::server::Handlers h(opt.policy_dir, std::move(semantic), std::move(hopts));

    // A bad rail selection is not a warning: the point of an allowlist is that what the file says is
    // what runs. Refuse to start (or fail --validate-policy) rather than run something else.
    const auto selection_errors = h.PolicyErrors();
    if (!selection_errors.empty()) {
        for (const auto& e : selection_errors) std::cout << e << "\n";
        std::cerr << "curblane-server: the policy has " << selection_errors.size()
                  << " error(s) (an unreadable file or a bad checkSelection); not starting\n";
        return opt.validate_policy ? 1 : 2;
    }
    if (opt.validate_policy || opt.strict_policy) {
        const auto problems = h.PolicyWarnings();
        if (opt.validate_policy) {
            if (problems.empty()) std::cout << "policy OK\n";
            for (const auto& w : problems) std::cout << w << "\n";
            return problems.empty() ? 0 : 1;
        }
        if (!problems.empty()) {
            std::cerr << "curblane-server: --strict-policy: the policy file has " << problems.size()
                      << " problem(s); not starting\n";
            return 2;
        }
    }

    httplib::Server server;
    server.set_payload_max_length(opt.max_body_bytes);
    server.set_logger([](const httplib::Request&, const httplib::Response& response) {
        if (response.status >= 400 && response.status < 500) {
            std::cerr << "{\"kind\":\"request_rejected\",\"status\":" << response.status << "}\n";
        }
    });
    server.set_pre_routing_handler(
        [&guard](const httplib::Request& q, httplib::Response& r) {
            const auto g = curblane::server::CheckRequestGuard(
                guard, q.method, q.get_header_value("Content-Type"),
                q.get_header_value("Origin"), q.get_header_value("Host"),
                q.get_header_value("Authorization"));
            if (g.status == 0) return httplib::Server::HandlerResponse::Unhandled;
            Send(r, {g.status, curblane::server::Handlers::MakeError("invalid_request_error",
                                                                       g.code, g.message)});
            return httplib::Server::HandlerResponse::Handled;
        });
    if (opt.threads > 0) {
        server.new_task_queue = [n = opt.threads] { return new httplib::ThreadPool(n); };
    }

    const auto check = [&](const httplib::Request& q, httplib::Response& r) { Send(r, h.Check(q.body)); };
    const auto wrap  = [&](const httplib::Request& q, httplib::Response& r) { Send(r, h.Wrap(q.body)); };

    server.Post("/v1/guardrails/check",  check);
    server.Post("/api/guardrails/check", check);
    server.Post("/v1/guardrails/wrap",   wrap);
    server.Post("/api/guardrails/wrap",  wrap);
    server.Post("/v1/guardrails/decision", [&](const httplib::Request& q, httplib::Response& r) { Send(r, h.Decision(q.body)); });
    server.Get("/healthz", [&](const httplib::Request&, httplib::Response& r) { Send(r, h.Health()); });
    server.Get("/health", [&](const httplib::Request&, httplib::Response& r) { Send(r, h.Health()); });

    server.set_exception_handler([](const httplib::Request&, httplib::Response& res, std::exception_ptr ep) {
        // The detail goes to the log; the caller gets a fixed message (an exception text can carry paths and library internals).
        try { if (ep) std::rethrow_exception(ep); }
        catch (const std::exception& e) { std::cerr << "curblane-server: internal error: " << e.what() << "\n"; }
        catch (...) { std::cerr << "curblane-server: internal error (not a std::exception)\n"; }
        const std::string what = "internal error";
        res.status = 500;
        res.set_header("X-Curblane-Engine", CURBLANE_VERSION);
        res.set_content(
            curblane::server::Handlers::MakeError("internal_error", "internal_error", what).dump(),
            "application/json");
    });

    std::cerr << "curblane-server listening on http://" << opt.host << ":" << opt.port
              << (opt.policy_dir.empty() ? "  (built-in default policy)"
                                         : "  (policy dir: " + opt.policy_dir + ")")
              << (opt.semantic_url.empty()
                      ? ""
                      : "  (semantic: " + opt.semantic_family + " @ " + opt.semantic_url +
                            " model=" + opt.semantic_model + ")")
              << "\n";
    if (!server.listen(opt.host, opt.port)) {
        std::cerr << "failed to bind " << opt.host << ":" << opt.port << "\n";
        return 1;
    }
    return 0;
} catch (const std::exception& error) {
    std::cerr << "curblane-server: fatal error: " << error.what() << "\n";
    return 2;
} catch (...) {
    std::cerr << "curblane-server: fatal error (non-standard exception)\n";
    return 2;
}
