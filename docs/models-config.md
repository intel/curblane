# The models config: where each model is served

One JSON file says which model services curblane asks, where they are and which credentials reach them. An application
that embeds curblane reads it with `curblane::models::Load`, and `curblane-server --config` reads the same keys, so one
file can serve both. This page lists every key. How to get from nothing to a working engine is in
[models-quickstart.md](models-quickstart.md), and the secure setup for deploying a guard model is in
[guard-model-deployment.md](guard-model-deployment.md).

The file names endpoints and nothing else. curblane ships no model weights: you download a model, serve it (OpenVINO
Model Server, llama.cpp's `llama-server`, a small entity service) and point the file at it. A model the application
runs in its own process is named the same way, by a provider the application adds
([models-providers.md](models-providers.md)).

```json
{
  "backendToken": { "env": "CURBLANE_BACKEND_TOKEN" },
  "models": {
    "semantic": {
      "url": "http://127.0.0.1:9113/v1",
      "model": "mezzo",
      "family": "prompt-guard"
    },
    "alignment": { "url": "http://127.0.0.1:9102/v1", "model": "qwen3" },
    "entity": { "urls": ["http://127.0.0.1:9201"], "entities": ["Person", "Organization", "Address"] }
  }
}
```

The policy still decides which checks run. A role the file leaves out gets no model, and a check the policy turns on
without its model reports itself unavailable. Its `unavailableAction` then decides what happens, and a missing model
never reads as "safe".

- [Keys](#keys)
- [Roles that share a model](#roles-that-share-a-model)
- [Tokens](#tokens)
- [Errors](#errors)
- [Reading it from C++](#reading-it-from-c)

## Keys

A relative path is taken from the directory of the file. A key that starts with `_` is a comment. A number has to be a
whole number in the range given.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `backendToken.file`, `backendToken.env` | string | none | One token for the services that have none of their own, sent only to a service on this machine ([tokens](#tokens)) |
| `allowRemoteBackendToken` | true or false | false | Send `backendToken` to a service that is not on this machine too |
| `models.semantic.provider` | string | `openai-chat`, or `rerank` for the `prompt-guard` family | What builds the client: a built-in provider, or one the host added ([models-providers.md](models-providers.md)) |
| `models.semantic.options` | object | none | The host provider's own settings, passed to it as written. A built-in provider takes none |
| `models.semantic.url` | string | none | The classifier for the `semantic` check, an OpenAI-compatible base url ending in `/v1`. Without it, or a provider, there is no classifier |
| `models.semantic.model` | string | none | The `model` field of each request. Needed with a url |
| `models.semantic.family` | string | `llama-guard`, or `prompt-guard` with the `rerank` provider | How the model is asked and its answer read: `llama-guard`, `generic`, `granite-guardian` or `prompt-guard` (a BERT-style classifier on `llama-server --rerank`, or a DeBERTa one on the OpenVINO service in `adapters/prompt_guard/`). [integrations/semantic-http.md](integrations/semantic-http.md) describes each |
| `models.semantic.timeoutMs` | number, 1 to 3600000 | 20000 | How long one call may take. A call that runs out is unavailable |
| `models.semantic.maxTokens` | number, 1 to 1048576 | 512 | The reply's length limit. A reasoning model needs room for its thinking before the answer |
| `models.semantic.cacheEntries` | number, 0 to 1048576 | 1024 | Verdicts kept by exact text, so the same tool result is not classified twice. 0 keeps none |
| `models.semantic.token.file`, `models.semantic.token.env` | string | none | The classifier's own token |
| `models.alignment.provider` | string | `openai-chat` | What builds the client: a built-in provider, or one the host added ([models-providers.md](models-providers.md)) |
| `models.alignment.options` | object | none | The host provider's own settings, passed to it as written. A built-in provider takes none |
| `models.alignment.url` | string | the classifier's | The judge for the `alignment` check ([alignment.md](alignment.md)) |
| `models.alignment.model` | string | the classifier's | Setting the url, the model or the provider turns the judge on |
| `models.alignment.timeoutMs` | number, 1 to 3600000 | 20000 | |
| `models.alignment.maxTokens` | number, 1 to 1048576 | 512 | |
| `models.alignment.token.file`, `models.alignment.token.env` | string | the classifier's, when the url is too | |
| `models.judge.provider` | string | `openai-chat` | What builds the client: a built-in provider, or one the host added ([models-providers.md](models-providers.md)) |
| `models.judge.options` | object | none | The host provider's own settings, passed to it as written. A built-in provider takes none |
| `models.judge.url` | string | the alignment judge's, then the classifier's | The judge for `topic-control`, `grounding` and `command-review` ([judge.md](judge.md)) |
| `models.judge.model` | string | the alignment judge's, then the classifier's | Setting the url, the model or the provider turns the judge on |
| `models.judge.timeoutMs` | number, 1 to 3600000 | 20000 | |
| `models.judge.maxTokens` | number, 1 to 1048576 | 512 | |
| `models.judge.token.file`, `models.judge.token.env` | string | the one it takes the url from | |
| `models.entity.provider` | string | `entities-http` | What builds the client: a built-in provider, or one the host added ([models-providers.md](models-providers.md)) |
| `models.entity.options` | object | none | The host provider's own settings, passed to it as written. A built-in provider takes none |
| `models.entity.urls` | list of strings | none | Entity services that find names, addresses and places ([entity-recognition.md](entity-recognition.md)). Several are asked side by side and a finding from any counts |
| `models.entity.language` | string | `en` | Sent with each text |
| `models.entity.entities` | list of strings | Person, Address, Location, Date, Identifier | The types to ask for. A type nobody asks for is never found, so `Organization` and `Nrp` have to be named. Case does not matter, and the canonical spelling is sent |
| `models.entity.customEntities` | list of strings | none | Type names of your own, asked for as well. Each is claimed when the file is read, so the policy can turn it on |
| `models.entity.timeoutMs` | number, 1 to 3600000 | 5000 | |
| `models.entity.scoreThreshold` | number | 0 | Sent to the service, which may drop weaker findings. curblane's own floor is the policy's `minConfidence` |
| `models.entity.cacheEntries` | number, 0 to 1048576 | 1024 | Answers kept by exact text |
| `models.entity.token.file`, `models.entity.token.env` | string | none | |

`curblane-server` also reads `host`, `port`, `policy`, `auditLog`, `token`, `requireToken` and `allowedHosts` from the
same file ([server-config.md](server-config.md)). `Load` accepts those keys and leaves them alone. A few settings exist
only as server flags for now: the system prompt and criteria files, the Granite Guardian options, the `prompt-guard`
threshold and the extra request fields (`--semantic-request-extra` and the like). In C++ they are fields of
`curblane::models::Config`.

The built-in clients speak plain http: they are built without TLS. An `https` url given to one of them is refused when
the models are built, because it would fail every call. A service elsewhere goes behind a local http endpoint or a
tunnel, or a provider of the host's own that speaks TLS.

An unknown `family` is refused too, and `prompt-guard` goes with the `rerank` provider only. Without a `provider` key
the family picks it, so a file written before providers existed reads the same.

## Roles that share a model

One instruction model can be the classifier and both judges. Give the classifier a url and a model, and name only the
model for the others:

```json
"models": {
  "semantic": { "url": "http://127.0.0.1:9101/v1", "model": "qwen3", "family": "generic" },
  "alignment": { "model": "qwen3" },
  "judge": { "model": "qwen3" }
}
```

The alignment judge takes what it does not set from the classifier. The model judge takes it from the alignment judge,
then the classifier. A token comes along with the url it belongs to.

## Tokens

A token is never written in the file. It is named, and read when the models are built:

```json
"token": { "file": "secrets/classifier.token" }
"token": { "env": "CLASSIFIER_TOKEN" }
```

Give `file` or `env`, not both. A file's trailing white space is dropped. A token that is named and cannot be read is an
error. Leaving it out would mean calling the service without credentials, and a 401 on every check looks like a model
that never finds anything.

A service's own token is sent to it wherever it is. `backendToken` is for the usual setup where one local secret
guards every model server on the machine. It goes to a service that has no token of its own, and only when that
service's url is on this machine (`localhost`, `127.x.x.x`, `::1`). Configs get copied, and a url edited to point
elsewhere must not receive a secret meant for the local servers. A url elsewhere gets no token and a line in the log
says so. `allowRemoteBackendToken` changes that.

`curblane-server` also takes the shared token from `CURBLANE_BACKEND_TOKEN` when the file names none.

## Errors

A mistake stops the load with the key's name, so a typo is never ignored:

| What is wrong | The error |
|---|---|
| A key it does not know | `models.semantic: unknown key "modle"` |
| A value of the wrong type | `models.semantic.timeoutMs: must be a whole number` |
| A number out of range | `models.semantic.timeoutMs: must be between 1 and 3600000` |
| An entity type it does not know | `models.entity.entities: unknown entity type "Organisation" (use Person, Address, ...)` |
| A url without a model | `models.semantic.model: is needed with a url` |
| A token that cannot be read | `models.semantic.token: the environment variable CLASSIFIER_TOKEN is not set or is empty` |
| An `https` url | `models.semantic.url: https://...: the model clients speak plain http ...` |
| An unknown family | `models.semantic.family: unknown family "llama-gaurd" (llama-guard, generic, granite-guardian or prompt-guard)` |
| A provider BuildOptions does not have | `models.semantic.provider: no provider "openvino" for the semantic role (this build has: openai-chat, rerank) ...` |
| `options` for a built-in provider | `models.semantic.options: the built-in provider openai-chat takes no options` |
| A role this build leaves out | `models.alignment: this build of curblane leaves out the check it serves (CURBLANE_WITH_ALIGNMENT=OFF)` |

In C++ each is a `curblane::models::ConfigError`. `where()` is the key, `reason()` the rest. `curblane-server` prints
it after `curblane-server: config ` and exits with status 2.

An entity service that does not answer when the models are built is logged, not an error: it may start after your
application. While it is down, the `pii` check's `entities.onUnavailable` decides what a text gets.

## Reading it from C++

```cpp
#include <curblane/models/models.h>

curblane::models::Models models = curblane::models::Load("curblane-models.json");   // throws ConfigError
models.Attach(engine);
```

`Load` is `ReadConfig` followed by `Models::Build`. Use them apart to change the config in code before building, the
way `curblane-server` lays its flags over the file:

```cpp
curblane::models::Config config = curblane::models::ReadConfig("curblane-models.json");
config.semantic.prompt_guard_threshold = -1.0;
curblane::models::BuildOptions options;
options.log = [](const std::string& line) { std::cerr << line << "\n"; };
const curblane::models::Models models = curblane::models::Models::Build(config, options);
```

`Models` is cheap to copy and safe to use from several threads. `Status()` says which roles have a model (provider, url
and model, never a token). `ConfigKeys()` lists every key on this page, and a test fails when the two differ.
