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

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>
#include "common/httplib_include.h"

#include "common/env.h"
#include "curblane/features.h"
#include "curblane/models/models.h"
#include "curblane/version.h"
#include "handlers.h"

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
    // The model services: the config file's backendToken and models, with the flags laid over them (curblane/models/models.h).
    curblane::models::Config models;
    std::vector<std::string> allowed_hosts;   // extra accepted Host names
    bool allow_request_policy = false;
    bool allow_unauthenticated = false;   // listen off loopback without a bearer token
    bool require_token = false;           // refuse to start without a bearer token, loopback or not (config: requireToken)
    bool strict_policy = false;     // a policy with unknown/mistyped keys is an error
    bool validate_policy = false;  // lint the policy file, print the result, exit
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
// The entity types of the protocol (docs/entity-recognition.md), in their canonical spelling. A name that is none of them
// would reach the service, which drops what it does not support, and nothing would ever be found, with no error.
// So it is refused when the server starts. Case does not matter.
constexpr const char* kEntityTypesHelp =
    "Person, Address, Location, Organization, Nrp, Date or Identifier, or the name of any other type curblane has (IBAN, CreditCard, SSN, ...); "
    "a name of your own goes in --ner-custom-entities";
// The canonical spelling of a type curblane has, or nullopt. The seven of the protocol and every other built-in type (so a service that
// finds IBANs or card numbers can be asked for them) are known. A name of the deployment's own is not: it has to be declared with
// --ner-custom-entities, so that a typo does not become a type nothing will ever find.
std::optional<std::string> KnownEntityType(const std::string& name) {
    curblane::entity::Type t;
    if (!curblane::entity::ParseType(name, &t) || curblane::entity::IsCustomType(t)) return std::nullopt;
    return std::string(curblane::entity::TypeName(t));
}

// A type name of the deployment's own, for --ner-custom-entities: it takes one of the process's custom type slots now, so the
// policy can turn it on (`+EmployeeId`) and the reply parser knows it. The reason is empty when it was taken.
std::string ClaimCustomEntity(const std::string& name) {
    curblane::entity::Type t;
    if (curblane::entity::ParseType(name, &t) && !curblane::entity::IsCustomType(t))
        return "\"" + name + "\" is a type curblane has: ask for it with --ner-entities";
    std::string why;
    if (curblane::entity::RegisterCustomType(name, &t, &why)) return "";
    if (why.empty()) return "not a valid type name";
    return why;
}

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
    // backendToken, allowRemoteBackendToken and models: read by the library, so an embedding host reads them the same way
    try {
        curblane::models::ApplyConfig(j, base, &o.models);
    } catch (const curblane::models::ConfigError& e) {
        ConfigError(e.where(), e.reason());
    }
}

// The bearer token a model service gets: its own (a file or an environment variable), read now. A token that is named and missing or
// empty is an error, not "no token": the service would be called without credentials and answer 401 on every check.
std::string ResolveToken(const std::string& file, const std::string& env, const char* what) {
    if (!file.empty()) return ReadTokenFile(file, what);
    if (env.empty()) return {};
    const auto v = curblane::common::GetEnv(env.c_str());
    if (!v || v->empty()) {
        std::cerr << what << ": the environment variable " << env << " is not set or is empty\n";
        std::exit(2);
    }
    return *v;
}


Options ParseArgs(int argc, char** argv) {
    Options o;
    // the configuration file first, so that the environment and the flags override it
    for (int i = 1; i + 1 < argc; ++i) if (std::string(argv[i]) == "--config") o.config_path = argv[i + 1];
    if (o.config_path.empty())
        if (const auto env = curblane::common::GetEnv("CURBLANE_CONFIG"); env && !env->empty()) o.config_path = *env;
    if (!o.config_path.empty()) ApplyConfig(o, o.config_path);
    if (const auto env = curblane::common::GetEnv("CURBLANE_POLICY")) o.policy_dir = DirOf(*env);
    // a process manager that starts the server with no arguments sets these
    if (const auto env = curblane::common::GetEnv("CURBLANE_HOST"); env && !env->empty()) o.host = *env;
    if (const auto env = curblane::common::GetEnv("CURBLANE_PORT"); env && !env->empty())
        o.port = static_cast<int>(ParseNumber("CURBLANE_PORT", *env, 1, 65535));
    if (const auto env = curblane::common::GetEnv("CURBLANE_AUDIT_LOG"); env && !env->empty()) o.audit_log_path = *env;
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
        else if (a == "--require-token")
            o.require_token = true;
        else if (a == "--backend-token-file")
            o.models.backend_token = {next("--backend-token-file"), {}};
        else if (a == "--allow-remote-backend-token")
            o.models.allow_remote_backend_token = true;
        else if (a == "--allowed-host") o.allowed_hosts.push_back(next("--allowed-host"));
        else if (a == "--allow-request-policy") o.allow_request_policy = true;
        else if (a == "--allow-unauthenticated") o.allow_unauthenticated = true;
        else if (a == "--no-request-policy")
            o.allow_request_policy = false;  // the default; kept for old scripts
        else if (a == "--strict-policy")
            o.strict_policy = true;
        else if (a == "--validate-policy")
            o.validate_policy = true;
        else if (a == "--semantic-url")
            o.models.semantic.url = next("--semantic-url");
        else if (a == "--semantic-model")
            o.models.semantic.model = next("--semantic-model");
        else if (a == "--semantic-token")
            o.models.semantic.token = {next("--semantic-token"), {}};
        else if (a == "--semantic-family")
            o.models.semantic.family = next("--semantic-family");
        else if (a == "--semantic-system-prompt-file")
            o.models.semantic.system_prompt_file = next("--semantic-system-prompt-file");
        else if (a == "--semantic-criteria-file")
            o.models.semantic.criteria_file = next("--semantic-criteria-file");
        else if (a == "--semantic-guardian-role")
            o.models.semantic.guardian_role = next("--semantic-guardian-role");
        else if (a == "--semantic-think")
            o.models.semantic.think = true;
        else if (a == "--semantic-pg-threshold") {
            const std::string v = next("--semantic-pg-threshold");
            char* end = nullptr;
            const double d = std::strtod(v.c_str(), &end);
            if (v.empty() || end == nullptr || *end != '\0' || !std::isfinite(d)) {
                std::cerr << "--semantic-pg-threshold: not a number: " << v << "\n";
                std::exit(2);
            }
            o.models.semantic.prompt_guard_threshold = d;
        } else if (a == "--semantic-max-tokens")
            o.models.semantic.max_tokens =
                static_cast<int>(ParseNumber("--semantic-max-tokens", next("--semantic-max-tokens"), 1, 1 << 20));
        else if (a == "--semantic-cache-entries")
            o.models.semantic.cache_entries = static_cast<std::size_t>(
                ParseNumber("--semantic-cache-entries", next("--semantic-cache-entries"), 0, 1 << 20));
        else if (a == "--ner-url")
            o.models.entity.urls.push_back(next("--ner-url"));
        else if (a == "--ner-token-file")
            o.models.entity.token = {next("--ner-token-file"), {}};
        else if (a == "--ner-language")
            o.models.entity.language = next("--ner-language");
        else if (a == "--ner-entities") {
            o.models.entity.entities.clear();
            const std::string list = next("--ner-entities");
            for (std::size_t from = 0; from <= list.size();) {
                const std::size_t comma = list.find(',', from);
                const std::size_t end = comma == std::string::npos ? list.size() : comma;
                if (end > from) {
                    const std::string name = list.substr(from, end - from);
                    const auto type = KnownEntityType(name);
                    if (!type) {
                        std::cerr << "--ner-entities: unknown entity type '" << name << "' (use " << kEntityTypesHelp << ")\n";
                        std::exit(2);
                    }
                    o.models.entity.entities.push_back(*type);
                }
                from = end + 1;
            }
        }
        else if (a == "--ner-custom-entities") {
            const std::string list = next("--ner-custom-entities");
            for (std::size_t from = 0; from <= list.size();) {
                const std::size_t comma = list.find(',', from);
                const std::size_t end = comma == std::string::npos ? list.size() : comma;
                if (end > from) {
                    const std::string name = list.substr(from, end - from);
                    const std::string why = ClaimCustomEntity(name);
                    if (!why.empty()) {
                        std::cerr << "--ner-custom-entities: " << why << "\n";
                        std::exit(2);
                    }
                    o.models.entity.custom_entities.push_back(name);
                }
                from = end + 1;
            }
        }
        else if (a == "--ner-timeout-ms")
            o.models.entity.timeout_ms =
                static_cast<int>(ParseNumber("--ner-timeout-ms", next("--ner-timeout-ms"), 1, 3600000));
        else if (a == "--ner-cache-entries")
            o.models.entity.cache_entries =
                static_cast<std::size_t>(ParseNumber("--ner-cache-entries", next("--ner-cache-entries"), 0, 1 << 20));
        else if (a == "--ner-score-threshold") {
            const std::string v = next("--ner-score-threshold");
            char* end = nullptr;
            const double d = std::strtod(v.c_str(), &end);
            if (v.empty() || end == nullptr || *end != '\0' || !std::isfinite(d) || d < 0 || d > 1) {
                std::cerr << "--ner-score-threshold: not a number between 0 and 1: " << v << "\n";
                std::exit(2);
            }
            o.models.entity.score_threshold = d;
        } else if (a == "--alignment-request-extra")
            o.models.alignment.request_extra =
                ParseJsonObject("--alignment-request-extra", next("--alignment-request-extra"));
        else if (a == "--semantic-request-extra")
            o.models.semantic.request_extra =
                ParseJsonObject("--semantic-request-extra", next("--semantic-request-extra"));
        else if (a == "--judge-url")
            o.models.judge.url = next("--judge-url");
        else if (a == "--judge-model")
            o.models.judge.model = next("--judge-model");
        else if (a == "--judge-token")
            o.models.judge.token = {next("--judge-token"), {}};
        else if (a == "--judge-timeout-ms")
            o.models.judge.timeout_ms =
                static_cast<int>(ParseNumber("--judge-timeout-ms", next("--judge-timeout-ms"), 1, 3600000));
        else if (a == "--judge-max-tokens")
            o.models.judge.max_tokens =
                static_cast<int>(ParseNumber("--judge-max-tokens", next("--judge-max-tokens"), 1, 1 << 20));
        else if (a == "--judge-verdict-only")
            o.models.judge.verdict_only = true;
        else if (a == "--judge-decision")
            o.models.judge.decision = true;
        else if (a == "--alignment-decision")
            o.models.alignment.decision = true;
        else if (a == "--judge-request-extra")
            o.models.judge.request_extra = ParseJsonObject("--judge-request-extra", next("--judge-request-extra"));
        else if (a == "--alignment-url")
            o.models.alignment.url = next("--alignment-url");
        else if (a == "--alignment-model")
            o.models.alignment.model = next("--alignment-model");
        else if (a == "--alignment-token")
            o.models.alignment.token = {next("--alignment-token"), {}};
        else if (a == "--alignment-system-prompt-file")
            o.models.alignment.system_prompt_file = next("--alignment-system-prompt-file");
        else if (a == "--alignment-timeout-ms")
            o.models.alignment.timeout_ms =
                static_cast<int>(ParseNumber("--alignment-timeout-ms", next("--alignment-timeout-ms"), 1, 3600000));
        else if (a == "--alignment-max-tokens")
            o.models.alignment.max_tokens =
                static_cast<int>(ParseNumber("--alignment-max-tokens", next("--alignment-max-tokens"), 1, 1 << 20));
        else if (a == "--semantic-timeout-ms")
            o.models.semantic.timeout_ms =
                static_cast<int>(ParseNumber("--semantic-timeout-ms", next("--semantic-timeout-ms"), 1, 3600000));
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
                "  --ner-entities <list>     entity types to ask for, comma separated (default Person,Address,Location,\n"
                "                            Date,Identifier). Add Organization or Nrp to find them, or any other type\n"
                "                            curblane has (IBAN, CreditCard, SSN, ...) for a service that finds them\n"
                "  --ner-custom-entities <list>  type names of your own to ask for as well (EmployeeId, ...). Each takes one\n"
                "                            of the 64 identifier names a process can have; turn it on in the policy\n"
                "                            with \"+EmployeeId\" (docs/presidio.md)\n"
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
                "  --alignment-decision        one token: the verdict from p(true)/p(false) after '{\"aligned\":'; a call\n"
                "                              judged misaligned is asked again for its class and reason\n"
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
    } else if (const auto env = curblane::common::GetEnv("CURBLANE_TOKEN"); env && !env->empty()) {
        guard.token = *env;
    }

    if (opt.require_token && guard.token.empty()) {
        std::cerr << "curblane-server: a bearer token is required (requireToken / --require-token) and none was given: "
                     "set token.file, "
                     "token.env, --token-file or CURBLANE_TOKEN\n";
        return 2;
    }
    const bool loopback_only =
        opt.host == "127.0.0.1" || opt.host == "localhost" || opt.host == "::1" || opt.host == "[::1]";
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

    // The model services. CURBLANE_BACKEND_TOKEN is the shared token when neither the config nor a flag names one.
    curblane::models::Config model_config = opt.models;
    if (model_config.backend_token.Empty() &&
        !curblane::common::GetEnv("CURBLANE_BACKEND_TOKEN").value_or("").empty()) {
        model_config.backend_token.env = "CURBLANE_BACKEND_TOKEN";
    }
    curblane::models::Models models;
    try {
        curblane::models::BuildOptions build;
        build.log = [](const std::string& line) {
            std::cerr << "curblane-server: " << line << "\n";
        };
        models = curblane::models::Models::Build(model_config, build);
    } catch (const curblane::models::ConfigError& e) {
        std::cerr << "curblane-server: config " << e.what() << "\n";
        return 2;
    }

    curblane::server::HandlersOptions hopts;
    hopts.allow_request_policy = opt.allow_request_policy;
    hopts.callers_authenticated = !guard.token.empty();
    hopts.strict_policy = opt.strict_policy;
    struct AuditLog {
        explicit AuditLog(std::string log_path) : path(std::move(log_path)) {
            file.open(path, std::ios::app | std::ios::binary);
        }

        bool IsOpen() const {
            const std::lock_guard<std::mutex> lock(mutex);
            return file.is_open();
        }

        void Write(const nlohmann::json& record) {
            const std::string line = record.dump() + "\n";
            const std::lock_guard<std::mutex> lock(mutex);
            // A failed write leaves the stream in a failed state for good, even when the disk has room again: say it
            // once, and try the file again with the next record.
            if (!file) {
                file.clear();
                file.close();
                file.open(path, std::ios::app | std::ios::binary);
            }
            file << line;
            file.flush();
            if (!file) {
                std::cerr << "curblane-server: the audit log " << path
                          << " could not be written; retrying with the next record\n";
            }
        }

        mutable std::mutex mutex;
        std::ofstream file;
        std::string path;
    };

    if (!opt.audit_log_path.empty()) {
        auto audit_log = std::make_shared<AuditLog>(opt.audit_log_path);
        if (!audit_log->IsOpen()) {
            std::cerr << "cannot open the audit log " << opt.audit_log_path << "\n";
            return 2;
        }
        hopts.audit = [audit_log = std::move(audit_log)](const nlohmann::json& record) {
            audit_log->Write(record);
        };
    }
    hopts.judge = models.judge();
    hopts.alignment_checker = models.alignment();
    hopts.entity_recognisers = models.recognisers();
    const curblane::server::Handlers h(opt.policy_dir, models.semantic(), std::move(hopts));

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

    const auto check = [&](const httplib::Request& q, httplib::Response& r) {
        Send(r, h.Check(q.body));
    };
    const auto wrap  = [&](const httplib::Request& q, httplib::Response& r) { Send(r, h.Wrap(q.body)); };

    server.Post("/v1/guardrails/check", check);
    server.Post("/api/guardrails/check", check);
    server.Post("/v1/guardrails/wrap", wrap);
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
              << (opt.policy_dir.empty() ? "  (built-in default policy)" : "  (policy dir: " + opt.policy_dir + ")")
              << (opt.models.semantic.url.empty() ? ""
                                                  : "  (semantic: " +
                          (opt.models.semantic.family.empty() ? std::string("llama-guard")
                                                              : opt.models.semantic.family) +
                          " @ " + opt.models.semantic.url + " model=" + opt.models.semantic.model + ")")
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
