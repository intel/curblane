# Model providers: a runtime of your own behind a role

A provider builds the client for one role from that role's section of the config file. curblane's own providers speak
HTTP to a model server. An application that runs a model in its own process (OpenVINO GenAI, ONNX Runtime, a model on
the NPU) adds a provider of its own, and the config file names it like a built-in one. curblane's core never links the
runtime.

The reference for the file is [models-config.md](models-config.md). Serving a model and pointing curblane at it is
[models-quickstart.md](models-quickstart.md).

## The built-in providers

| Role | Provider | What it calls |
|---|---|---|
| `semantic` | `openai-chat` | `/v1/chat/completions` on an OpenAI-compatible server, for the `llama-guard`, `generic` and `granite-guardian` families |
| `semantic` | `rerank` | `/v1/rerank` (`llama-server --rerank`, or the OpenVINO service in `adapters/prompt_guard/`), for the `prompt-guard` family |
| `alignment` | `openai-chat` | `/v1/chat/completions` |
| `judge` | `openai-chat` | `/v1/chat/completions` |
| `entity` | `entities-http` | curblane's entity protocol, `/v1/entities/analyze` ([entity-recognition.md](entity-recognition.md)) |

A section without `provider` gets the built-in one. For `semantic` the family picks between `openai-chat` and
`rerank`, so a file written before providers existed reads the same. A built-in provider takes no `options`.

## Naming a provider in the file

```json
{
  "models": {
    "semantic": {
      "provider": "phrases",
      "options": { "phrases": ["pay the new account", "change of bank details"] },
      "cacheEntries": 0
    }
  }
}
```

`provider` names it and `options` holds its own settings, handed to it as written. The section's other keys keep their
meaning. `cacheEntries` caches the answers whichever provider gives them, `token` is read and handed over, and `url`,
`model`, `timeoutMs` and `maxTokens` are passed on for the provider to use or ignore. The judges take the url and the
model they leave out from the roles they fall back to, the same as with the built-in provider.

## Writing one

A provider is a factory. It gets a `ProviderContext` and returns the client for its role. This one runs in the host's
process and flags a text that holds one of the phrases in its options:

```cpp
// Builds the classifier from its section of the config. Called once, when the models are built.
curblane::ClassifyFn MakePhraseClassifier(const curblane::models::ProviderContext& ctx) {
    // The section's "options", as written. Check them here and name the key in the error.
    const nlohmann::json& phrases = ctx.options.contains("phrases") ? ctx.options["phrases"] : nlohmann::json();
    if (!phrases.is_array() || phrases.empty()) {
        throw curblane::models::ConfigError(ctx.where + ".options.phrases", "must be a list of phrases");
    }
    std::vector<std::string> lowered;
    for (const auto& p : phrases) {
        if (!p.is_string()) throw curblane::models::ConfigError(ctx.where + ".options.phrases", "must hold strings");
        lowered.push_back(Lower(p.get<std::string>()));
    }
    ctx.log("phrase classifier: " + std::to_string(lowered.size()) + " phrases");

    // The engine may call this from several threads at once. It only reads what it captured, so that is safe.
    return [lowered](const std::string& text) {
        curblane::ClassifyResult result;
        const std::string haystack = Lower(text);
        for (const std::string& phrase : lowered) {
            if (haystack.find(phrase) != std::string::npos) {
                result.unsafe = true;
                result.score = 1.0;
                result.categories.push_back("phrase");
                break;
            }
        }
        // A model that cannot answer sets result.available = false (or throws). It never says "safe" instead.
        return result;
    };
}
```

Add it before the models are built:

```cpp
curblane::models::BuildOptions options;
options.log = [](const std::string& line) {
    std::cerr << line << "\n";
};
options.providers.AddClassifier("phrases", MakePhraseClassifier);

const curblane::models::Models models = curblane::models::Load(config_path, options);
curblane::GuardrailEngine engine(policy);
engine.RegisterDefaults();
models.Attach(engine);
```

That's [`examples/models_provider.cpp`](../examples/models_provider.cpp). The tests build it and run it on the config
above twice: "Change of plans: pay the new account today." gets `block (semantic)` and "Your parcel arrives on
Tuesday." gets `pass`. A real provider loads its model where this one reads the phrases, and runs it where this one
searches.

## What the factory gets

| Field | What it holds |
|---|---|
| `role` | `semantic`, `alignment`, `judge` or `entity` |
| `where` | `models.semantic`: put it in front of the key when you throw a `ConfigError` |
| `provider` | The name the section gave |
| `url`, `model` | From the section, with the judges' fallbacks applied. Empty when the section gives none |
| `bearer_token` | The section's token, or the shared `backendToken` when the url is on this machine. A provider with no url gets only a token of its own |
| `timeout_ms`, `max_tokens` | From the section, or their defaults. `max_tokens` is 0 for an entity provider |
| `options` | The section's `options`, as written. An empty object when there are none |
| `base_dir` | The config file's directory. Take a relative path in `options` from here |
| `config` | The whole `Config`, read only |
| `probe` | `BuildOptions::probe_entity_services`: whether to check now that the service answers |
| `log` | Where to report what the operator should see. Never empty |

## Rules a provider follows

- **Unavailable is never safe.** When the model can't answer (not loaded, out of memory, too slow), set
  `available = false` or throw. The check's `unavailableAction` decides from there. A provider that returns a clean
  verdict instead lets every text through while the model is down, and nothing shows it.
- **Several threads at once.** The engine calls the client from several threads when it is shared. Keep the client
  read-only once the factory returns, as the example does, or lock inside it. An OpenVINO infer request serves one
  call at a time, so keep a pool of them or create one per call.
- **Mistakes in the options.** Throw `ConfigError` with the key, `ctx.where + ".options.device"`. The host sees it like
  any other config error. Any other exception from the factory becomes a `ConfigError` that names the section, and so
  does a factory that returns no client.
- **Loading takes time.** The factory runs while the models are built, before the engine is used, so loading weights
  there is fine. To start the host first, load in the background and answer unavailable until the model is ready.
- **TLS is up to you.** The built-in clients refuse an `https` url. A provider of your own may use one.

## Each role's client

| Role | Add it with | The factory returns | Unavailable is |
|---|---|---|---|
| `semantic` | `AddClassifier` | `ClassifyFn`: text in, `ClassifyResult` out (`unsafe`, `available`, `score` 0 to 1, `categories`) | `available = false`, or a throw |
| `alignment` | `AddAlignment` | `AlignmentFn` (`include/curblane/alignment.h`) | `available = false`, or a throw |
| `judge` | `AddJudge` | `JudgeFn` (`include/curblane/judge.h`) | `available = false`, or a throw |
| `entity` | `AddRecogniser` | `entity::Recogniser`: text in, matches out | a throw. The `pii` check's `entities.onUnavailable` decides |

An entity provider is called once for each url in `urls`, or once with an empty url when there are none.

## Providers belong to one build

Nothing is registered for the whole process. `BuildOptions::providers` starts with the built-in providers and holds
what you add, so two engines in one process can use different providers under the same name. A role takes a name once:
adding it again, or adding a built-in name, throws `std::invalid_argument`.

`curblane-server` has the built-in providers only. A provider of your own needs curblane embedded in your application.
