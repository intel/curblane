// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

#include "curblane/models/models.h"

#include <cctype>
#include <fstream>
#include <initializer_list>
#include <optional>
#include <sstream>
#include <utility>

#include "common/env.h"
#include "curblane/features.h"
#include "curblane/models/alignment_http.h"
#include "curblane/models/entity_http.h"
#include "curblane/models/judge_http.h"
#include "curblane/models/semantic_http.h"

namespace curblane::models {
namespace {

using nlohmann::json;

[[maybe_unused]] std::string ReadFileTrimmed(const std::filesystem::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

// --- reading the file ------------------------------------------------------------------------------------------------

// The keys each part of the file may hold. ConfigKeys() lists them for the documentation test, so the reference
// (docs/models-config.md) and the parser cannot drift apart. Function-local statics: building them cannot throw
// before main.
using KeyList = std::vector<const char*>;
const KeyList& TopKeys() {
    static const KeyList keys = {"backendToken", "allowRemoteBackendToken", "models"};
    return keys;
}
const KeyList& ModelsKeys() {
    static const KeyList keys = {"semantic", "alignment", "judge", "entity"};
    return keys;
}
const KeyList& SemanticKeys() {
    static const KeyList keys = {"provider",  "options",   "url",          "model", "family",
                                 "timeoutMs", "maxTokens", "cacheEntries", "token"};
    return keys;
}
const KeyList& AlignmentKeys() {
    static const KeyList keys = {"provider", "options", "url", "model", "timeoutMs", "maxTokens", "token"};
    return keys;
}
const KeyList& JudgeKeys() {
    static const KeyList keys = {"provider", "options", "url", "model", "timeoutMs", "maxTokens", "token"};
    return keys;
}
const KeyList& EntityKeys() {
    static const KeyList keys = {"provider",       "options",   "urls",           "language",     "entities",
                                 "customEntities", "timeoutMs", "scoreThreshold", "cacheEntries", "token"};
    return keys;
}
const KeyList& TokenKeys() {
    static const KeyList keys = {"file", "env"};
    return keys;
}
// Read by curblane-server only. ReadConfig accepts them, so one file can serve the server and an embedding host.
const KeyList& ServerKeys() {
    static const KeyList keys = {"host", "port", "policy", "auditLog", "token", "requireToken", "allowedHosts"};
    return keys;
}

void OnlyKeys(const json& obj, const std::vector<const char*>& allowed, const std::string& where) {
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        if (!it.key().empty() && it.key()[0] == '_') continue;  // a comment
        bool known = false;
        for (const char* k : allowed) known = known || it.key() == k;
        if (!known) throw ConfigError(where.empty() ? "config" : where, "unknown key \"" + it.key() + "\"");
    }
}

std::string Key(const std::string& where, const char* key) {
    return where.empty() ? std::string(key) : where + "." + key;
}

std::string String(const json& obj, const char* key, const std::string& where) {
    if (!obj.contains(key)) return {};
    if (!obj[key].is_string()) throw ConfigError(Key(where, key), "must be a string");
    return obj[key].get<std::string>();
}

long long Number(const json& obj, const char* key, const std::string& where, long long lo, long long hi,
                 long long fallback) {
    if (!obj.contains(key)) return fallback;
    if (!obj[key].is_number_integer()) throw ConfigError(Key(where, key), "must be a whole number");
    const long long n = obj[key].get<long long>();
    if (n < lo || n > hi) {
        throw ConfigError(Key(where, key), "must be between " + std::to_string(lo) + " and " + std::to_string(hi));
    }
    return n;
}

bool Bool(const json& obj, const char* key, const std::string& where, bool fallback) {
    if (!obj.contains(key)) return fallback;
    if (!obj[key].is_boolean()) throw ConfigError(Key(where, key), "must be true or false");
    return obj[key].get<bool>();
}

std::vector<std::string> Strings(const json& obj, const char* key, const std::string& where, const char* what) {
    std::vector<std::string> out;
    if (!obj[key].is_array()) throw ConfigError(Key(where, key), std::string("must be a list of ") + what);
    for (const auto& v : obj[key]) {
        if (!v.is_string()) throw ConfigError(Key(where, key), std::string("must be a list of ") + what);
        out.push_back(v.get<std::string>());
    }
    return out;
}

// "provider": "name" and "options": {...}. The options are the provider's to read: only their shape is checked here.
void Provider(const json& section, const std::string& where, std::string* name, json* options) {
    if (section.contains("provider")) {
        *name = String(section, "provider", where);
        if (name->empty()) throw ConfigError(where + ".provider", "must not be empty");
    }
    if (section.contains("options")) {
        if (!section["options"].is_object()) throw ConfigError(where + ".options", "must be an object");
        *options = section["options"];
    }
}

// "token": {"file": "path"} or {"env": "NAME"}.
void Token(const json& obj, const char* key, const std::string& where, const std::filesystem::path& base,
           TokenSource* out) {
    if (!obj.contains(key)) return;
    const std::string w = Key(where, key);
    const json& t = obj[key];
    if (!t.is_object()) throw ConfigError(w, "must be an object like {\"file\": \"token.txt\"} or {\"env\": \"NAME\"}");
    OnlyKeys(t, TokenKeys(), w);
    const std::string f = String(t, "file", w), e = String(t, "env", w);
    if (!f.empty() && !e.empty()) throw ConfigError(w, "give \"file\" or \"env\", not both");
    if (!f.empty()) {
        const std::filesystem::path p(f);
        *out = TokenSource{p.is_absolute() ? f : (base / p).string(), {}};
    }
    if (!e.empty()) *out = TokenSource{{}, e};
}

// The protocol's seven entity types and every other type curblane has, in canonical spelling. A deployment's own name
// has to be declared in customEntities, so a typo does not become a type nothing will ever find.
std::optional<std::string> KnownEntityType(const std::string& name) {
    entity::Type t;
    if (!entity::ParseType(name, &t) || entity::IsCustomType(t)) return std::nullopt;
    return std::string(entity::TypeName(t));
}

std::string ClaimCustomEntity(const std::string& name) {
    entity::Type t;
    if (entity::ParseType(name, &t) && !entity::IsCustomType(t)) {
        return "\"" + name + "\" is a type curblane has: ask for it in models.entity.entities";
    }
    std::string why;
    if (entity::RegisterCustomType(name, &t, &why)) return "";
    if (why.empty()) return "not a valid type name";
    return why;
}

constexpr const char* kEntityTypesHelp =
    "Person, Address, Location, Organization, Nrp, Date or Identifier, or the name of any other type curblane has "
    "(IBAN, CreditCard, SSN, ...); a name of your own goes in models.entity.customEntities";

// --- building --------------------------------------------------------------------------------------------------------

// The token a source names, read now. Named and missing or empty is an error: the service would answer 401 on every
// check, which looks like a model that never finds anything.
std::string ReadToken(const TokenSource& src, const std::string& where) {
    if (!src.file.empty()) {
        std::string t = ReadFileTrimmed(src.file);
        if (t.empty()) throw ConfigError(where, "the token file " + src.file + " is missing or empty");
        return t;
    }
    if (src.env.empty()) return {};
    const auto v = common::GetEnv(src.env.c_str());
    if (!v || v->empty()) throw ConfigError(where, "the environment variable " + src.env + " is not set or is empty");
    return *v;
}

// True when the url's host is this machine: the shared backend token follows only to such a host.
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
    // 127.0.0.0/8 as a dotted IPv4 literal: a name that merely starts with "127." ("127.attacker.invalid") is a DNS name
    if (host.rfind("127.", 0) != 0) return false;
    int parts = 0;
    std::size_t i = 0;
    while (i <= host.size()) {
        const std::size_t dot = host.find('.', i);
        const std::string part = host.substr(i, dot == std::string::npos ? std::string::npos : dot - i);
        if (part.empty() || part.size() > 3) return false;
        for (char c : part) {
            if (c < '0' || c > '9') return false;
        }
        if (std::stoi(part) > 255) return false;
        ++parts;
        if (dot == std::string::npos) break;
        i = dot + 1;
    }
    return parts == 4;
}

// The clients are built without TLS: an https url would be accepted and then fail every call, with a token, if one is
// sent, on a connection that is not encrypted. Refuse it when the models are built.
[[maybe_unused]] void RequirePlainHttp(const std::string& url, const std::string& where) {
    std::string low = url.substr(0, 8);
    for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (low == "https://") {
        throw ConfigError(where,
                          url +
                              ": the model clients speak plain http (they are built without TLS). Put the "
                              "service behind a local http endpoint, or a tunnel");
    }
}

[[maybe_unused]] const std::string& First(std::initializer_list<const std::string*> xs) {
    static const std::string kEmpty;
    for (const std::string* x : xs) {
        if (!x->empty()) return *x;
    }
    return kEmpty;
}

[[noreturn, maybe_unused]] void NotInThisBuild(const std::string& where, const char* option) {
    throw ConfigError(where, std::string("this build of curblane leaves out the check it serves (") + option + "=OFF)");
}

// A provider's client. Its own ConfigError passes through. Another exception, or no client at all, is reported with the
// section's name, so a host's provider fails the way a bad key does.
template <typename Fn, typename Factory>
[[maybe_unused]] Fn Built(const Factory& factory, const ProviderContext& ctx) {
    Fn fn;
    try {
        fn = factory(ctx);
    } catch (const ConfigError&) {
        throw;
    } catch (const std::exception& ex) {
        throw ConfigError(ctx.where, "the " + ctx.provider + " provider failed: " + ex.what());
    }
    if (!fn) throw ConfigError(ctx.where + ".provider", "the " + ctx.provider + " provider built no client");
    return fn;
}

// --- the built-in providers: the HTTP clients --------------------------------------------------------------------------

#if CURBLANE_HAS_SEMANTIC
const char* const kFamilies[] = {"llama-guard", "generic", "granite-guardian", "prompt-guard"};

// openai-chat asks a chat model (llama-guard, generic, granite-guardian), rerank a classifier (prompt-guard).
ClassifyFn BuiltinClassifier(const ProviderContext& ctx, bool rerank) {
    const SemanticSettings& s = ctx.config->semantic;
    if (ctx.url.empty()) throw ConfigError(ctx.where + ".url", "is needed by the " + ctx.provider + " provider");
    RequirePlainHttp(ctx.url, ctx.where + ".url");
    if (ctx.model.empty()) throw ConfigError(ctx.where + ".model", "is needed with a url");
    const std::string family = !s.family.empty() ? s.family : rerank ? "prompt-guard" : "llama-guard";
    bool known = false;
    for (const char* f : kFamilies) known = known || family == f;
    if (!known) {
        throw ConfigError(ctx.where + ".family",
                          "unknown family \"" + family + "\" (llama-guard, generic, granite-guardian or prompt-guard)");
    }
    if (rerank && family != "prompt-guard") {
        throw ConfigError(ctx.where + ".family", "the rerank provider asks the prompt-guard family only");
    }
    if (!rerank && family == "prompt-guard") {
        throw ConfigError(ctx.where + ".family", "prompt-guard is asked through the rerank provider");
    }
    SemanticHttpConfig sc;
    sc.base_url = ctx.url;
    sc.model = ctx.model;
    sc.family = family;
    sc.max_tokens = ctx.max_tokens;
    sc.timeout_ms = ctx.timeout_ms;
    sc.request_extra = s.request_extra;
    sc.bearer_token = ctx.bearer_token;
    sc.guardian_role = s.guardian_role;
    sc.guardian_think = s.think;
    sc.prompt_guard_threshold = s.prompt_guard_threshold;
    if (!s.criteria_file.empty()) sc.guardian_criteria = ReadFileTrimmed(s.criteria_file);
    if (!s.system_prompt_file.empty()) sc.generic_system_prompt = ReadFileTrimmed(s.system_prompt_file);
    return MakeHttpClassifier(std::move(sc));
}
#endif

#if CURBLANE_HAS_JUDGE
JudgeFn BuiltinJudge(const ProviderContext& ctx) {
    const JudgeSettings& j = ctx.config->judge;
    if (ctx.url.empty() || ctx.model.empty()) {
        throw ConfigError(ctx.where,
                          "needs a url and a model (its own, or the alignment judge's or the classifier's it "
                          "falls back to)");
    }
    RequirePlainHttp(ctx.url, ctx.where + ".url");
    JudgeHttpConfig jc;
    jc.base_url = ctx.url;
    jc.model = ctx.model;
    jc.bearer_token = ctx.bearer_token;
    jc.timeout_ms = ctx.timeout_ms;
    jc.max_tokens = ctx.max_tokens;
    jc.request_extra = j.request_extra;
    jc.verdict_only = j.verdict_only;
    jc.decision = j.decision;
    ctx.log("judge: " + jc.model + " @ " + jc.base_url);
    return MakeHttpJudge(std::move(jc));
}
#endif

#if CURBLANE_HAS_ALIGNMENT
AlignmentFn BuiltinAlignment(const ProviderContext& ctx) {
    const AlignmentSettings& a = ctx.config->alignment;
    if (ctx.url.empty() || ctx.model.empty()) {
        throw ConfigError(ctx.where, "needs a url and a model (its own, or the classifier's it falls back to)");
    }
    RequirePlainHttp(ctx.url, ctx.where + ".url");
    AlignmentHttpConfig ac;
    ac.base_url = ctx.url;
    ac.model = ctx.model;
    ac.bearer_token = ctx.bearer_token;
    if (!a.system_prompt_file.empty()) ac.system_prompt = ReadFileTrimmed(a.system_prompt_file);
    ac.timeout_ms = ctx.timeout_ms;
    ac.max_tokens = ctx.max_tokens;
    ac.decision = a.decision;
    ac.request_extra = a.request_extra;  // not taken from the classifier: the judge may want its own slot
    ctx.log("alignment judge: " + ac.model + " @ " + ac.base_url);
    return MakeHttpAlignmentChecker(std::move(ac));
}
#endif

#if CURBLANE_HAS_PII
entity::Recogniser BuiltinRecogniser(const ProviderContext& ctx) {
    const EntitySettings& e = ctx.config->entity;
    if (ctx.url.empty()) throw ConfigError(ctx.where + ".urls", "is needed by the " + ctx.provider + " provider");
    RequirePlainHttp(ctx.url, ctx.where + ".urls");
    EntityHttpConfig ec;
    ec.base_url = ctx.url;
    ec.language = e.language;
    if (!e.entities.empty()) ec.entities = e.entities;
    for (const std::string& custom : e.custom_entities) ec.entities.push_back(custom);
    ec.timeout_ms = ctx.timeout_ms;
    ec.score_threshold = e.score_threshold;
    ec.bearer_token = ctx.bearer_token;
    if (ctx.probe) {
        std::vector<std::string> supported, languages;
        if (QuerySupportedEntities(ec, &supported, &languages)) {
            std::string line = "entity service supports:";
            for (const auto& t : supported) line += " " + t;
            if (!languages.empty()) {
                line += " (languages:";
                for (const auto& l : languages) line += " " + l;
                line += ")";
            }
            ctx.log(line);
        } else {
            // not an error: the service may start after the host, and pii.entities.onUnavailable decides what a miss means
            ctx.log("WARNING: the entity service at " + ctx.url +
                    " did not answer /v1/entities/supported; names and places are checked only while it is reachable");
        }
    }
    return MakeHttpRecogniser(std::move(ec));
}
#endif

template <typename F>
void AddProvider(std::map<std::string, F>& to, const std::string& name, F factory) {
    if (name.empty()) throw std::invalid_argument("a provider needs a name");
    if (!factory) throw std::invalid_argument("the provider \"" + name + "\" has no factory");
    if (!to.emplace(name, std::move(factory)).second) {
        throw std::invalid_argument("there is a provider \"" + name + "\" for this role already");
    }
}

template <typename F>
const F* FindProvider(const std::map<std::string, F>& in, const std::string& name) {
    const auto it = in.find(name);
    return it == in.end() ? nullptr : &it->second;
}

template <typename F>
std::vector<std::string> NamesOf(const std::map<std::string, F>& in) {
    std::vector<std::string> out;
    out.reserve(in.size());
    for (const auto& kv : in) out.push_back(kv.first);
    return out;
}

}  // namespace

Providers::Providers() {
#if CURBLANE_HAS_SEMANTIC
    classifiers_.emplace("openai-chat", [](const ProviderContext& ctx) {
        return BuiltinClassifier(ctx, false);
    });
    classifiers_.emplace("rerank", [](const ProviderContext& ctx) {
        return BuiltinClassifier(ctx, true);
    });
#endif
#if CURBLANE_HAS_ALIGNMENT
    alignments_.emplace("openai-chat", BuiltinAlignment);
#endif
#if CURBLANE_HAS_JUDGE
    judges_.emplace("openai-chat", BuiltinJudge);
#endif
#if CURBLANE_HAS_PII
    recognisers_.emplace("entities-http", BuiltinRecogniser);
#endif
}

Providers& Providers::AddClassifier(const std::string& name, ClassifierFactory factory) {
    AddProvider(classifiers_, name, std::move(factory));
    return *this;
}
Providers& Providers::AddAlignment(const std::string& name, AlignmentFactory factory) {
    AddProvider(alignments_, name, std::move(factory));
    return *this;
}
Providers& Providers::AddJudge(const std::string& name, JudgeFactory factory) {
    AddProvider(judges_, name, std::move(factory));
    return *this;
}
Providers& Providers::AddRecogniser(const std::string& name, RecogniserFactory factory) {
    AddProvider(recognisers_, name, std::move(factory));
    return *this;
}

std::vector<std::string> Providers::Names(const std::string& role) const {
    if (role == "semantic") return NamesOf(classifiers_);
    if (role == "alignment") return NamesOf(alignments_);
    if (role == "judge") return NamesOf(judges_);
    if (role == "entity") return NamesOf(recognisers_);
    return {};
}

const ClassifierFactory* Providers::classifier(const std::string& name) const {
    return FindProvider(classifiers_, name);
}
const AlignmentFactory* Providers::alignment(const std::string& name) const {
    return FindProvider(alignments_, name);
}
const JudgeFactory* Providers::judge(const std::string& name) const {
    return FindProvider(judges_, name);
}
const RecogniserFactory* Providers::recogniser(const std::string& name) const {
    return FindProvider(recognisers_, name);
}

bool Providers::IsBuiltin(const std::string& role, const std::string& name) {
    if (role == "semantic") return name == "openai-chat" || name == "rerank";
    if (role == "alignment" || role == "judge") return name == "openai-chat";
    if (role == "entity") return name == "entities-http";
    return false;
}

void ApplyConfig(const json& document, const std::filesystem::path& base_dir, Config* config) {
    Config& c = *config;
    if (!document.is_object()) throw ConfigError("config", "is not a JSON object");
    c.base_dir = base_dir;
    Token(document, "backendToken", "", base_dir, &c.backend_token);
    c.allow_remote_backend_token = Bool(document, "allowRemoteBackendToken", "", c.allow_remote_backend_token);
    if (!document.contains("models")) return;
    const json& m = document["models"];
    if (!m.is_object()) throw ConfigError("models", "must be an object");
    OnlyKeys(m, ModelsKeys(), "models");
    const auto section = [&](const char* name, const std::vector<const char*>& keys) -> const json* {
        if (!m.contains(name)) return nullptr;
        const std::string w = std::string("models.") + name;
        if (!m[name].is_object()) throw ConfigError(w, "must be an object");
        OnlyKeys(m[name], keys, w);
        return &m[name];
    };
    if (const json* s = section("semantic", SemanticKeys())) {
        const std::string w = "models.semantic";
        auto& o = c.semantic;
        Provider(*s, w, &o.provider, &o.options);
        if (s->contains("url")) o.url = String(*s, "url", w);
        if (s->contains("model")) o.model = String(*s, "model", w);
        if (s->contains("family")) o.family = String(*s, "family", w);
        o.timeout_ms = static_cast<int>(Number(*s, "timeoutMs", w, 1, 3600000, o.timeout_ms));
        o.max_tokens = static_cast<int>(Number(*s, "maxTokens", w, 1, 1 << 20, o.max_tokens));
        o.cache_entries = static_cast<std::size_t>(
            Number(*s, "cacheEntries", w, 0, 1 << 20, static_cast<long long>(o.cache_entries)));
        Token(*s, "token", w, base_dir, &o.token);
    }
    if (const json* s = section("alignment", AlignmentKeys())) {
        const std::string w = "models.alignment";
        auto& o = c.alignment;
        Provider(*s, w, &o.provider, &o.options);
        if (s->contains("url")) o.url = String(*s, "url", w);
        if (s->contains("model")) o.model = String(*s, "model", w);
        o.timeout_ms = static_cast<int>(Number(*s, "timeoutMs", w, 1, 3600000, o.timeout_ms));
        o.max_tokens = static_cast<int>(Number(*s, "maxTokens", w, 1, 1 << 20, o.max_tokens));
        Token(*s, "token", w, base_dir, &o.token);
    }
    if (const json* s = section("judge", JudgeKeys())) {
        const std::string w = "models.judge";
        auto& o = c.judge;
        Provider(*s, w, &o.provider, &o.options);
        if (s->contains("url")) o.url = String(*s, "url", w);
        if (s->contains("model")) o.model = String(*s, "model", w);
        o.timeout_ms = static_cast<int>(Number(*s, "timeoutMs", w, 1, 3600000, o.timeout_ms));
        o.max_tokens = static_cast<int>(Number(*s, "maxTokens", w, 1, 1 << 20, o.max_tokens));
        Token(*s, "token", w, base_dir, &o.token);
    }
    if (const json* s = section("entity", EntityKeys())) {
        const std::string w = "models.entity";
        auto& o = c.entity;
        Provider(*s, w, &o.provider, &o.options);
        if (s->contains("urls")) {
            for (std::string& u : Strings(*s, "urls", w, "urls")) o.urls.push_back(std::move(u));
        }
        if (s->contains("language")) o.language = String(*s, "language", w);
        if (s->contains("entities")) {
            o.entities.clear();
            for (const std::string& e : Strings(*s, "entities", w, "entity types")) {
                const auto type = KnownEntityType(e);
                if (!type)
                    throw ConfigError(w + ".entities",
                                      "unknown entity type \"" + e + "\" (use " + kEntityTypesHelp + ")");
                o.entities.push_back(*type);
            }
        }
        if (s->contains("customEntities")) {
            for (const std::string& e : Strings(*s, "customEntities", w, "type names")) {
                const std::string why = ClaimCustomEntity(e);
                if (!why.empty()) throw ConfigError(w + ".customEntities", why);
                o.custom_entities.push_back(e);
            }
        }
        o.timeout_ms = static_cast<int>(Number(*s, "timeoutMs", w, 1, 3600000, o.timeout_ms));
        o.cache_entries = static_cast<std::size_t>(
            Number(*s, "cacheEntries", w, 0, 1 << 20, static_cast<long long>(o.cache_entries)));
        if (s->contains("scoreThreshold")) {
            if (!(*s)["scoreThreshold"].is_number()) throw ConfigError(w + ".scoreThreshold", "must be a number");
            o.score_threshold = (*s)["scoreThreshold"].get<double>();
        }
        Token(*s, "token", w, base_dir, &o.token);
    }
}

Config ReadConfig(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw ConfigError(path.string(), "cannot be read");
    std::ostringstream text;
    text << in.rdbuf();
    const json doc = json::parse(text.str(), nullptr, /*allow_exceptions=*/false);
    if (doc.is_discarded() || !doc.is_object()) throw ConfigError(path.string(), "is not a JSON object");
    // The keys only curblane-server reads are allowed, so one file can serve the server and an embedding host.
    std::vector<const char*> allowed = TopKeys();
    allowed.insert(allowed.end(), ServerKeys().begin(), ServerKeys().end());
    OnlyKeys(doc, allowed, "");
    Config c;
    ApplyConfig(doc, path.parent_path(), &c);
    return c;
}

std::vector<std::string> ConfigKeys() {
    std::vector<std::string> out;
    out.emplace_back("allowRemoteBackendToken");
    for (const char* t : TokenKeys()) out.push_back(std::string("backendToken.") + t);
    const std::pair<const char*, const std::vector<const char*>*> sections[] = {{"semantic", &SemanticKeys()},
                                                                                {"alignment", &AlignmentKeys()},
                                                                                {"judge", &JudgeKeys()},
                                                                                {"entity", &EntityKeys()}};
    for (const auto& [name, keys] : sections) {
        for (const char* k : *keys) {
            const std::string key = std::string("models.") + name + "." + k;
            if (std::string(k) == "token") {
                for (const char* t : TokenKeys()) out.push_back(key + "." + t);
            } else {
                out.push_back(key);
            }
        }
    }
    return out;
}

Models Models::Build(const Config& c, const BuildOptions& options) {
    const LogFn log = [&options](const std::string& line) {
        if (options.log) options.log(line);
    };
    Models out;
    for (const char* role : {"semantic", "alignment", "judge", "entity"})
        out.status_[role] = json{{"configured", false}};

    const std::string shared = ReadToken(c.backend_token, "backendToken");
    // A service's own token, or else the shared one, which goes only to this machine. A provider with no url runs in
    // the host's process and gets only a token of its own.
    [[maybe_unused]] const auto bearer_for = [&](std::string own, const std::string& url) -> std::string {
        if (!own.empty() || shared.empty() || url.empty()) return own;
        if (!c.allow_remote_backend_token && !IsLoopbackUrl(url)) {
            log("the backend token is not sent to " + url +
                ", which is not on this machine (allowRemoteBackendToken / --allow-remote-backend-token lifts that)");
            return {};
        }
        return std::string(shared);
    };
    // The context a role's provider is built with: the name given, or the built-in default, checked against what
    // BuildOptions has.
    [[maybe_unused]] const auto context = [&](const char* role, const std::string& named, const char* fallback,
                                              const json& provider_options, bool known) {
        ProviderContext ctx;
        ctx.role = role;
        ctx.where = std::string("models.") + role;
        ctx.provider = named.empty() ? fallback : named;
        ctx.options = provider_options;
        ctx.base_dir = c.base_dir;
        ctx.config = &c;
        ctx.probe = options.probe_entity_services;
        ctx.log = log;
        if (!known) {
            std::string have;
            for (const std::string& n : options.providers.Names(role)) have += (have.empty() ? "" : ", ") + n;
            throw ConfigError(ctx.where + ".provider",
                              "no provider \"" + ctx.provider + "\" for the " + role + " role (this build has: " +
                                  (have.empty() ? "none" : have) + "). A host adds its own to BuildOptions::providers");
        }
        if (Providers::IsBuiltin(role, ctx.provider) && !provider_options.empty()) {
            throw ConfigError(ctx.where + ".options", "the built-in provider " + ctx.provider + " takes no options");
        }
        return ctx;
    };
    [[maybe_unused]] const auto status = [&out](const ProviderContext& ctx) {
        out.status_[ctx.role] =
            json{{"configured", true}, {"provider", ctx.provider}, {"url", ctx.url}, {"model", ctx.model}};
    };

    const SemanticSettings& s = c.semantic;
    if (!s.url.empty() || !s.provider.empty()) {
#if !CURBLANE_HAS_SEMANTIC
        NotInThisBuild("models.semantic", "CURBLANE_WITH_SEMANTIC");
#else
        const char* fallback = s.family == "prompt-guard" ? "rerank" : "openai-chat";
        const std::string name = s.provider.empty() ? fallback : s.provider;
        ProviderContext ctx =
            context("semantic", s.provider, fallback, s.options, options.providers.classifier(name) != nullptr);
        ctx.url = s.url;
        ctx.model = s.model;
        ctx.timeout_ms = s.timeout_ms;
        ctx.max_tokens = s.max_tokens;
        ctx.bearer_token = bearer_for(ReadToken(s.token, "models.semantic.token"), s.url);
        out.semantic_ =
            MakeCachingClassifier(Built<ClassifyFn>(*options.providers.classifier(name), ctx), s.cache_entries);
        status(ctx);
#endif
    }

    const JudgeSettings& j = c.judge;
    const AlignmentSettings& a = c.alignment;
    if (!j.url.empty() || !j.model.empty() || !j.provider.empty()) {
#if !CURBLANE_HAS_JUDGE
        NotInThisBuild("models.judge", "CURBLANE_WITH_JUDGE");
#else
        const std::string name = j.provider.empty() ? "openai-chat" : j.provider;
        ProviderContext ctx =
            context("judge", j.provider, "openai-chat", j.options, options.providers.judge(name) != nullptr);
        // one model, several roles: what is not given is taken from the alignment judge, then the classifier
        ctx.url = First({&j.url, &a.url, &s.url});
        ctx.model = First({&j.model, &a.model, &s.model});
        std::string token = ReadToken(j.token, "models.judge.token");
        if (token.empty() && j.url.empty()) {
            token = !a.url.empty() ? ReadToken(a.token, "models.alignment.token")
                                   : ReadToken(s.token, "models.semantic.token");
        }
        ctx.bearer_token = bearer_for(std::move(token), ctx.url);
        ctx.timeout_ms = j.timeout_ms;
        ctx.max_tokens = j.max_tokens;
        out.judge_ = Built<JudgeFn>(*options.providers.judge(name), ctx);
        status(ctx);
#endif
    }

    if (!a.url.empty() || !a.model.empty() || !a.provider.empty()) {
#if !CURBLANE_HAS_ALIGNMENT
        NotInThisBuild("models.alignment", "CURBLANE_WITH_ALIGNMENT");
#else
        const std::string name = a.provider.empty() ? "openai-chat" : a.provider;
        ProviderContext ctx =
            context("alignment", a.provider, "openai-chat", a.options, options.providers.alignment(name) != nullptr);
        ctx.url = a.url.empty() ? s.url : a.url;
        ctx.model = a.model.empty() ? s.model : a.model;
        std::string token = ReadToken(a.token, "models.alignment.token");
        if (token.empty() && a.url.empty()) token = ReadToken(s.token, "models.semantic.token");
        ctx.bearer_token = bearer_for(std::move(token), ctx.url);
        ctx.timeout_ms = a.timeout_ms;
        ctx.max_tokens = a.max_tokens;
        out.alignment_ = Built<AlignmentFn>(*options.providers.alignment(name), ctx);
        status(ctx);
#endif
    }

    const EntitySettings& e = c.entity;
    if (!e.urls.empty() || !e.provider.empty()) {
#if !CURBLANE_HAS_PII
        NotInThisBuild("models.entity", "CURBLANE_WITH_PII");
#else
        const std::string name = e.provider.empty() ? "entities-http" : e.provider;
        const bool known = options.providers.recogniser(name) != nullptr;
        // one recogniser for each url, or one with no url for a provider that runs in-process
        const std::vector<std::string> urls = e.urls.empty() ? std::vector<std::string>{std::string()} : e.urls;
        json listed = json::array();
        std::string provider;
        for (const std::string& url : urls) {
            ProviderContext ctx = context("entity", e.provider, "entities-http", e.options, known);
            ctx.url = url;
            ctx.timeout_ms = e.timeout_ms;
            ctx.bearer_token = bearer_for(ReadToken(e.token, "models.entity.token"), url);
            out.recognisers_.push_back(MakeCachingRecogniser(
                Built<entity::Recogniser>(*options.providers.recogniser(name), ctx), e.cache_entries));
            if (!url.empty()) listed.push_back(url);
            provider = ctx.provider;
        }
        out.status_["entity"] = json{{"configured", true}, {"provider", provider}, {"urls", listed}};
#endif
    }
    return out;
}

void Models::Attach(GuardrailEngine& engine) const {
    if (semantic_) engine.SetSemanticClassifier(semantic_);
    if (alignment_) engine.SetAlignmentChecker(alignment_);
    if (judge_) engine.SetJudge(judge_);
    for (const entity::Recogniser& r : recognisers_) engine.AddEntityRecogniser(r);
}

json Models::Status() const {
    return status_;
}

Models Load(const std::filesystem::path& path, const BuildOptions& options) {
    return Models::Build(ReadConfig(path), options);
}

}  // namespace curblane::models
