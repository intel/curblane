// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The models an engine asks, from one config file: where each model is served, which credentials reach it, and how it
// is asked. The same `models` section `curblane-server --config` reads (docs/models-config.md), so a deployment can
// use one file for both.
//
//   auto models = curblane::models::Load("curblane-models.json");
//   curblane::GuardrailEngine engine(policy);
//   engine.RegisterDefaults();
//   models.Attach(engine);
//
// The policy still decides which checks run. A role the file leaves out is not attached, and a check the policy turns
// on without its model reports itself unavailable, as it does without this file.
//
// Each role is built by a provider. The built-in ones speak HTTP to a model server. A host adds its own (an in-process
// runtime, say) to BuildOptions::providers, and a section names it with "provider" (docs/models-providers.md).

#include <cstddef>
#include <filesystem>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "curblane/alignment.h"
#include "curblane/entity.h"
#include "curblane/guardrail_engine.h"
#include "curblane/judge.h"

namespace curblane::models {

/// A config that cannot be used: `where` names the key (`models.semantic.timeoutMs`) or the file, and what() says
/// `<where>: <reason>`.
class ConfigError : public std::runtime_error {
public:
    ConfigError(std::string where, const std::string& reason)
        : std::runtime_error(where + ": " + reason), where_(std::move(where)), reason_(reason) {}
    const std::string& where() const noexcept { return where_; }
    const std::string& reason() const noexcept { return reason_; }

private:
    std::string where_;
    std::string reason_;
};

/// Where a bearer token is read from: a file (its trailing white space dropped) or an environment variable. Read when
/// the models are built, never written back. A source that is named and yields nothing is an error, never "no token".
struct TokenSource {
    std::string file;
    std::string env;
    bool Empty() const { return file.empty() && env.empty(); }
};

/// The `semantic` classifier (docs/integrations/semantic-http.md).
struct SemanticSettings {
    std::string provider;                  ///< empty: `rerank` for the prompt-guard family, else `openai-chat`
    nlohmann::json options = nlohmann::json::object();   ///< a host provider's own settings, as written
    std::string url;                       ///< e.g. http://127.0.0.1:9101/v1
    std::string model;
    std::string family;                    ///< llama-guard (the default) | generic | granite-guardian | prompt-guard
    int timeout_ms = 20000;
    int max_tokens = 512;
    std::size_t cache_entries = 1024;      ///< verdicts kept by exact text; 0: none
    TokenSource token;
    std::string system_prompt_file;        ///< `generic` only
    std::string criteria_file;             ///< `granite-guardian` only
    std::string guardian_role = "assistant";
    bool think = false;                    ///< `granite-guardian` only
    double prompt_guard_threshold = 0.0;   ///< `prompt-guard` only
    nlohmann::json request_extra = nlohmann::json::object();
};

/// The `alignment` judge (docs/alignment.md). An empty url, model or token is taken from the classifier.
struct AlignmentSettings {
    std::string provider;   ///< empty: `openai-chat`
    nlohmann::json options = nlohmann::json::object();
    std::string url;
    std::string model;
    int timeout_ms = 20000;
    int max_tokens = 512;
    TokenSource token;
    std::string system_prompt_file;
    bool decision = false;
    nlohmann::json request_extra = nlohmann::json::object();   ///< not taken from the classifier
};

/// The model judge for topic-control, grounding and command-review (docs/judge.md). An empty url, model or token is
/// taken from the alignment judge, then the classifier.
struct JudgeSettings {
    std::string provider;   ///< empty: `openai-chat`
    nlohmann::json options = nlohmann::json::object();
    std::string url;
    std::string model;
    int timeout_ms = 20000;
    int max_tokens = 512;
    TokenSource token;
    bool verdict_only = false;
    bool decision = false;
    nlohmann::json request_extra = nlohmann::json::object();
};

/// The entity services that find names, addresses and places (docs/entity-recognition.md), asked side by side.
struct EntitySettings {
    std::string provider;   ///< empty: `entities-http`
    nlohmann::json options = nlohmann::json::object();
    std::vector<std::string> urls;
    std::string language = "en";
    std::vector<std::string> entities;          ///< canonical type names; empty: the client's default list
    std::vector<std::string> custom_entities;   ///< the deployment's own type names, claimed when parsed
    int timeout_ms = 5000;
    std::size_t cache_entries = 1024;
    double score_threshold = 0.0;
    TokenSource token;
};

/// What a config file says about the models. Plain data: a host may fill it in code instead of reading a file, and
/// curblane-server lays its command-line flags over it.
struct Config {
    TokenSource backend_token;               ///< for the services with no token of their own, on this machine only
    bool allow_remote_backend_token = false; ///< send `backend_token` to a service elsewhere too
    SemanticSettings semantic;
    AlignmentSettings alignment;
    JudgeSettings judge;
    EntitySettings entity;
    std::filesystem::path base_dir;  ///< the config file's directory (set by ApplyConfig), for providers' paths
};

/// Reads `backendToken`, `allowRemoteBackendToken` and `models` from `document` into `config`, over what it holds: a
/// key the document leaves out keeps its value. Other top-level keys are the caller's to check. Relative paths are
/// taken from `base_dir`. A key it does not know, a value of the wrong type or out of range, or an entity type name
/// it does not know throws ConfigError naming the key. A name in `customEntities` is claimed as a custom entity type
/// (entity::RegisterCustomType) here, so the policy can turn it on.
void ApplyConfig(const nlohmann::json& document, const std::filesystem::path& base_dir, Config* config);

/// Reads a config file. Its top level may hold the keys ApplyConfig reads, the keys only curblane-server reads (they
/// are ignored here, so one file serves both), and comments (keys that start with `_`). Throws ConfigError.
Config ReadConfig(const std::filesystem::path& path);

/// Every key ApplyConfig reads, spelled with dots (`models.semantic.timeoutMs`, `models.judge.token.env`). For
/// tooling and for the test that keeps docs/models-config.md and the parser in step.
std::vector<std::string> ConfigKeys();

/// How Build reports what is not an error but should be seen: a token it will not send to a remote service, an entity
/// service that did not answer. Empty: nothing is reported.
using LogFn = std::function<void(const std::string& line)>;

/// What a provider is given to build the client for one role. Build fills it in after the config is read: the
/// fallbacks between roles are applied and the token is read.
struct ProviderContext {
    std::string role;  ///< semantic | alignment | judge | entity
    std::string where;  ///< `models.semantic`: the prefix for a ConfigError about this section
    std::string provider;  ///< the provider's name, as registered
    /// The service's url. For a judge, the alignment judge's or the classifier's when it has none of its own. For an
    /// entity provider, one url of `urls`: the factory is called once for each, or once with an empty url when there
    /// are none. May be empty for a provider that runs in-process.
    std::string url;
    std::string model;  ///< with the same fallbacks as the url
    std::string bearer_token;  ///< read from the section's token, or the shared backend token. Empty: send none
    int timeout_ms = 0;
    int max_tokens = 0;  ///< 0 for an entity provider
    nlohmann::json options = nlohmann::json::object();  ///< the section's `options`, as written
    std::filesystem::path base_dir;  ///< the config file's directory: take relative paths in `options` from here
    const Config* config = nullptr;  ///< the whole config, for the built-in providers' own settings
    bool probe = true;  ///< BuildOptions::probe_entity_services: ask the service now whether it answers
    LogFn log;  ///< never empty
};

/// A factory builds one client from its context. It throws ConfigError (name the key with `where`) for settings it
/// cannot use, and returns a function that the engine may call from several threads at once. The function must report
/// a model that could not answer as unavailable (`available = false`, or a throw), never as "safe".
using ClassifierFactory = std::function<ClassifyFn(const ProviderContext&)>;
using AlignmentFactory = std::function<AlignmentFn(const ProviderContext&)>;
using JudgeFactory = std::function<JudgeFn(const ProviderContext&)>;
using RecogniserFactory = std::function<entity::Recogniser(const ProviderContext&)>;

/// The providers Build may use, by role and name. Starts with the built-in ones:
///
///   semantic    openai-chat (llama-guard, generic, granite-guardian), rerank (prompt-guard)
///   alignment   openai-chat
///   judge       openai-chat
///   entity      entities-http (curblane's entity protocol, docs/entity-recognition.md)
///
/// Plain data, copied into BuildOptions: there is no registry shared by the whole process.
class Providers {
public:
    Providers();

    /// Add a provider. Throws std::invalid_argument when the name is empty, the factory is empty, or the role has a
    /// provider of that name already (a built-in one included).
    Providers& AddClassifier(const std::string& name, ClassifierFactory factory);
    Providers& AddAlignment(const std::string& name, AlignmentFactory factory);
    Providers& AddJudge(const std::string& name, JudgeFactory factory);
    Providers& AddRecogniser(const std::string& name, RecogniserFactory factory);

    /// The names a role has, sorted: for error messages and tooling. `role` is semantic, alignment, judge or entity.
    std::vector<std::string> Names(const std::string& role) const;

    const ClassifierFactory* classifier(const std::string& name) const;
    const AlignmentFactory* alignment(const std::string& name) const;
    const JudgeFactory* judge(const std::string& name) const;
    const RecogniserFactory* recogniser(const std::string& name) const;

    /// True for a name curblane registers itself. A built-in provider takes no `options`.
    static bool IsBuiltin(const std::string& role, const std::string& name);

private:
    std::map<std::string, ClassifierFactory> classifiers_;
    std::map<std::string, AlignmentFactory> alignments_;
    std::map<std::string, JudgeFactory> judges_;
    std::map<std::string, RecogniserFactory> recognisers_;
};

struct BuildOptions {
    LogFn log;
    /// The providers a section may name. Add a host's own here before Build or Load.
    Providers providers;
    /// Ask each entity service what it supports when building (`GET /v1/entities/supported`), and log the answer.
    /// A service that does not answer is logged, not an error: it may start after the host.
    bool probe_entity_services = true;
};

/// The model clients a Config describes, ready to give to an engine. Copyable and cheap to copy: every client is a
/// shared function object, safe to call from several threads at once.
class Models {
public:
    /// Builds the clients, each with its section's provider. Reads the token files and variables now. Throws
    /// ConfigError when a section names a provider BuildOptions does not have, a role is given without what its
    /// provider needs (a url with no model), a token named in the config cannot be read, a url is `https` (the
    /// clients speak plain http), or this build of curblane leaves out the check a role serves. A provider's own
    /// ConfigError passes through. Any other exception from a provider becomes a ConfigError naming the section.
    static Models Build(const Config& config, const BuildOptions& options = {});

    /// Gives every client this holds to `engine`: the classifier, the alignment judge, the model judge and each entity
    /// recogniser. A role with no client is left as the engine has it. Call before the engine is shared.
    void Attach(GuardrailEngine& engine) const;

    const ClassifyFn& semantic() const { return semantic_; }
    const AlignmentFn& alignment() const { return alignment_; }
    const JudgeFn& judge() const { return judge_; }
    const std::vector<entity::Recogniser>& recognisers() const { return recognisers_; }

    /// Which roles have a client, as `{"semantic": {"configured": true, "provider": ..., "url": ..., "model": ...},
    /// ...}`. Says nothing about whether a service answers. Holds no token.
    nlohmann::json Status() const;

private:
    ClassifyFn semantic_;
    AlignmentFn alignment_;
    JudgeFn judge_;
    std::vector<entity::Recogniser> recognisers_;
    nlohmann::json status_ = nlohmann::json::object();
};

/// ReadConfig, then Models::Build.
Models Load(const std::filesystem::path& path, const BuildOptions& options = {});

}  // namespace curblane::models
