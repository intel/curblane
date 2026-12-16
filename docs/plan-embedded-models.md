# Plan: models for embedded curblane, from one config file

*2026-12-10. Design for review. Nothing here is built yet.*

An application that embeds `curblane::curblane` today gets the model checks as callbacks: `SetSemanticClassifier`,
`SetAlignmentChecker`, `SetJudge` and `SetEntityRecogniser`. The code that calls a model over HTTP lives in
`src/server/` (`semantic_http.cpp`, `alignment_http.cpp`, `judge_http.cpp`, `entity_http.cpp`), and only
`curblane-server` gets it. So every embedder writes its own model client.

One agent SDK that embeds curblane shows what that costs. Its integration is a C bridge plus about 400 lines of Rust
that call a DeBERTa prompt-injection model on `llama-server --rerank`, with their own `/tokenize` call, threshold,
`above`/`below` switch and environment variables. curblane-server's `prompt-guard` family already does most of
that. The bridge also turns on only the `semantic` check, so curblane's own `prompt-injection` rules never run and
the result is a model check alone. From the outside that reads as "curblane is rule based, the model is ours".

The fix is to ship the model clients as a library that reads the same `models` config the server reads. An
embedder points it at a file that says where each model is served, and gets the rules and the models in one engine.

Intel does not distribute model weights here. The file only names endpoints. The user downloads and serves the
models (OVMS, `llama-server`, a small Python service), and the docs say which model IDs work and how to serve them.

## What the embedder writes

```cpp
#include <curblane/guardrail_engine.h>
#include <curblane/models.h>

auto models = curblane::models::Load("curblane-models.json");   // throws with the key's name on a bad file
curblane::GuardrailEngine engine(policy);
engine.RegisterDefaults();
models->Attach(engine);   // sets the classifier, judges and recognisers the file names
```

`curblane-models.json`, the same shape as `models` in `config/curblane-server.example.json`:

```json
{
  "backendToken": { "env": "MODELS_TOKEN" },
  "models": {
    "semantic": {
      "url": "http://127.0.0.1:9101/v1",
      "model": "deberta-v3-small-prompt-injection-v2",
      "family": "prompt-guard",
      "blockWhen": "below",
      "threshold": 0.0
    },
    "alignment": { "url": "http://127.0.0.1:9102/v1", "model": "qwen3" },
    "entity": { "urls": ["http://127.0.0.1:9201"], "entities": ["Person", "Organization", "Address"] }
  }
}
```

The policy stays where it is and says which checks run. A hybrid prompt-injection screen is both checks on:

```json
"checks": {
  "prompt-injection": { "on": true },
  "semantic": { "on": true, "at": ["inbound"], "unavailableAction": "block" }
}
```

A role the file leaves out is not attached, and a check the policy turns on without its model reports itself
unavailable, as it does today.

## The pieces

1. **A new target, `curblane::models`** (`include/curblane/models.h`, `src/models/`). It links `curblane::curblane`,
   the vendored cpp-httplib and the platform socket library. Core keeps its promise in `docs/embedding.md` of linking
   `nlohmann_json` and nothing else. Built when `CURBLANE_BUILD_MODELS` is ON, which defaults to ON in a top-level
   build and OFF when embedded, like the server. The server links it.
2. **The HTTP clients move** from `curblane::server` to `curblane::models`, unchanged in behaviour:
   `MakeHttpClassifier`, `MakeHttpAlignmentChecker`, `MakeHttpJudge`, `MakeHttpRecogniser`, the caches, and
   `http_client.h`. The public headers go to `include/curblane/models/`. The helpers the server shares with them
   (`env.h`, `json_limits.h`, `httplib_include.h`) go to `src/common/`. The old headers in `src/server/` were never
   installed or on a public include path, so no forwarding headers are needed. The tests stay in
   `curblane-server-tests` for now, because several drive the server's handlers too.
3. **One config parser.** `ApplyConfig` in `src/server/main.cpp` parses `models` by hand today. That part moves into
   `curblane::models::ParseConfig(json, base_dir)` and the server calls it, so the two can never read the file
   differently. The same rules carry over: an unknown key or a value out of range stops the load with the key's name,
   relative paths are taken from the file's directory, and the shared `backendToken` goes only to a loopback URL
   unless `allowRemoteBackendToken` says otherwise.
4. **Providers, so a new kind of model is not a core change.** Each role has a registry from a provider name to a
   factory. (As built, the registry is a `Providers` object in `BuildOptions` instead of free `Register*` functions,
   so there is no state shared by the whole process, and the factory's argument is a `ProviderContext` that carries
   the section's `options`. [models-providers.md](models-providers.md) describes it.)

   ```cpp
   namespace curblane::models {
   using ClassifierFactory = std::function<ClassifyFn(const nlohmann::json& section, const Context&)>;
   void RegisterClassifier(std::string provider, ClassifierFactory);
   // and RegisterJudge, RegisterAlignment, RegisterRecogniser
   }
   ```

   The built-in providers are the protocols curblane speaks now: `openai-chat` (the `llama-guard`, `generic` and
   `granite-guardian` families), `rerank` (`prompt-guard`) and `entities-http` (curblane's own entity protocol).
   A section picks one with `"provider"`. Without it, `family` decides, so every existing config keeps working. A
   host with an in-process runtime (OpenVINO GenAI, ONNX Runtime) registers its own provider, say `"openvino"`, and
   the file can name it. Core never sees the runtime. `Context` carries the resolved token, the config's directory
   and a logger.
5. **A status call.** `Models::Status()` returns per role whether it is configured and, with `Probe()`, whether
   the service answers (`GET /v1/models`, `/health`, or `/v1/entities/supported`). The SDK integration wrote its own
   readiness wait. Startup code can call this one instead.
6. **A C API** (`include/curblane/c_api.h`, target `curblane::c`), so Rust, Python and Go hosts stop writing their own
   bridge:

   ```c
   curblane_engine* curblane_engine_new(const char* policy_json, const char* models_path, char** error);
   int  curblane_check(curblane_engine*, const char* context_json, char** verdict_json);
   void curblane_string_free(char*);
   void curblane_engine_free(curblane_engine*);
   ```

   JSON in and out, in the same shapes as the REST API (`docs/rest-api.md`), so one schema serves both. The engine is
   built once and is safe to share across threads. The bridge in the SDK builds a new engine for every check, which
   this replaces.

## Changes to the `prompt-guard` family

The SDK's own client does three things curblane's does not. All three go in.

1. **`blockWhen`** (`below` or `above`, default `below`), because models differ in which label comes first and the
   rerank score is that first logit. `threshold` becomes a key in the file too. Today it is only a flag
   (`--semantic-pg-threshold`).
2. **Windows counted in tokens.** Today the text is cut into 800-byte chunks. With `"window": "tokens"` the client
   asks the server's `/tokenize` for the length and cuts by tokens, up to `maxTokens` per window, so no window is
   silently truncated by the server. Byte chunks stay the default, since not every server has `/tokenize`.
3. **The score is kept.** The verdict carries the model's score (the logit through a sigmoid, so 0..1) instead of 0 or 1, so the audit log
   and a host's UI can show how close a call was.

## What stays with the host

Starting and supervising the model servers (the SDK's client can start a `llama-server` itself), downloading
weights, and choosing which models to run. The docs below make each of those a short, tested recipe.

## Documentation

The model docs today are spread over seven pages, each written for the server: `semantic-http.md`, `entity-recognition.md`, `entity-models.md`, `judge.md`, `alignment.md`,
`server-config.md` and `intel-differentiation.md`. None starts from "I embed curblane and want a model behind it".
Good docs are part of this work, and each PR below brings the docs for what it adds.

### The pages

| Page | For | What it holds |
|---|---|---|
| `docs/models.md` (new) | anyone who wants a model behind curblane | The hub. Which check uses which role, what each role buys (with the measured numbers and a link to where they come from), rules alone against rules plus models, and one path from nothing to a working hybrid engine in about 15 minutes. Links out to everything else instead of repeating it |
| `docs/models-quickstart.md` (new) | an embedder on a fresh machine | One page per language in sections: C++, C, Rust. Serve a prompt-injection model with `llama-server`, write the file, attach, run one check that blocks and one that passes, read the verdict. Every command copied from a test |
| `docs/models-config.md` (new) | operators and embedders | The reference for the file: every key, type, default, range and the error you get for a wrong value. Shared by `curblane-server --config` and `Load`, so `server-config.md` keeps the listener and token parts and links here for `models` |
| `docs/models-catalogue.md` (new) | whoever picks the models | Per role, the models measured: Hugging Face ID, licence, size, what it scored and where, the serve command for OVMS and for `llama-server`, the `family`, `blockWhen` and `threshold` to use. The user downloads the weights. The page says so at the top |
| `docs/models-troubleshooting.md` (new) | someone whose model "does nothing" | The failures seen in practice, each with its symptom, how to confirm it and the fix: a 401 from a missing token, `blockWhen` the wrong way round (every text blocked or none), a threshold never calibrated, the server truncating a long text, a reasoning model running out of `maxTokens`, the classifier on the agent's KV slot. `CURBLANE_JUDGE_DEBUG` and `Probe()` as the first two things to try |
| `docs/models-providers.md` (new) | someone adding a runtime | Writing a provider: the factory, `Context`, thread safety, how to report unavailable (never "safe"), and a complete in-process example |
| `docs/api-reference.md`, `docs/embedding.md` | existing | `curblane::models`, `curblane::c` and the new build option |
| `docs/integrations/openworker-harness.md` | existing | Rewritten around the C API: the bridge and the Rust client the SDK has today, and the dozen lines that replace them |
| `docs/README.md` | existing | The new pages in the index, with `models.md` near the top |

### How they stay right

- **Snippets come from code that is built and run.** Each code block in the quickstart is cut from a file in
  `examples/models/` (C++, C, Rust), built in CI against a stub model server in `tests/models/` that answers like
  `llama-server` and OVMS. The memory example already works this way.
- **Every config in the docs is parsed by `ParseConfig` in a test**, the way the policy cookbook's examples are
  linted.
- **The reference and the parser match.** A test lists the keys `ParseConfig` accepts and the keys
  `models-config.md` documents, and fails when they differ in either direction.
- **The catalogue's numbers link to the run that produced them.** No number without a source. A model that was not
  measured is listed as not measured.
- **Someone new follows the quickstart on a clean Linux box** before the C API PR merges, and every place they get
  stuck is fixed in the page. The SDK team is the obvious reader to ask.
- The pages follow the house style: say what the code does today, with the file and the command.

## Steps, one PR each, docs included

1. Move the four clients and `http_client.h` into `curblane::models`. Server unchanged in
   behaviour, all tests pass. Debug and Release. Docs: `api-reference.md` and `embedding.md` for the new target.
2. `ParseConfig` in the library, the server switched to it, and `Load` plus `Attach`. Config tests move. Docs:
   `models-config.md` with the key-match test, `server-config.md` trimmed to link to it, the C++ part of the
   quickstart.
3. The provider registry, with the three built-in providers registered through it. Docs: `models-providers.md`
   with its example built in CI.
4. `prompt-guard`: `blockWhen`, token windows, the score. Docs: the catalogue's prompt-injection rows, checked
   against the models listed, and the first troubleshooting entries.
5. The C API, with a C test and a small Rust example under `examples/rust/`, checked against the SDK's prompt-guard
   tests (a whole invoice reaches the classifier, a text past the scan budget is unavailable, not truncated). Docs:
   the C and Rust parts of the quickstart, the clean-box walkthrough, `openworker-harness.md`.
6. `models.md`, the rest of the catalogue (judges, entity models), troubleshooting completed, and the index.

Steps 1 to 3 are the bulk and change no behaviour. Step 5 is what lets the SDK drop its bridge and its Rust client.

## Open questions

- Should `Attach` refuse an engine whose policy turns on a check the file has no model for, or leave that to the
  check's `unavailableAction` as today? I lean to the latter plus a warning from `Lint`.
- The config tag for a host provider: `"provider"` on the section, or a top-level `providers` map with settings
  shared across roles (one OpenVINO device for all three)?
- Is a C API something the SDK team would use, or would they rather have a Rust crate on top of it that we keep in
  this repo?
