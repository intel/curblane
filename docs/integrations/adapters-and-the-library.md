# Adapters and the C++ library

The adapters in `adapters/` are written in Python and JavaScript because the hosts they serve are. This page is for a host that is C++ and wants to know what
it can use directly, what it would have to write, and what is deliberately left to the host's own language. The rule from the [integration
overview](README.md#the-invariant-why-this-stays-stable-as-consumers-change) holds: the library knows nothing about transport or frameworks, and every integration is a
thin caller.

- [What there is in C++](#what-there-is-in-c)
- [What is not in C++, and why](#what-is-not-in-c-and-why)
- [Logic that exists more than once](#logic-that-exists-more-than-once)
- [Using the memory guard from C++](#using-the-memory-guard-from-c)
- [Adding an adapter](#adding-an-adapter)

## What there is in C++

| Need | Python / JS | C++ |
|---|---|---|
| Put real values back, whole text | `curblane_standin.restore` | `SubstitutionMap::Restore` (`entity.h`) |
| Put real values back in an answer that streams | `StandInStream` (`curblane_standin.py`, `js/standin_stream.mjs`) | `entity::StandInStream` (`entity.h`) |
| A conversation's substitution list and turn state | the host keeps it | `curblane::Session` (`session.h`) |
| Keep personal data out of a long-term memory | `adapters/memory/curblane_memory.py` | `memory::MemoryGuard` and `memory::PrivacyStore` (`memory.h`, target `curblane::memory`) |
| Levels 2 to 4 and the `pl2`, `pl3`, `pl4` packs | `LEVELS` in `curblane_memory.py` | `pii::PrivacyLevel`, `memory::LevelOf` |
| A model that finds names or places | `adapters/ner/entity_service.py` over HTTP | `GuardrailEngine::SetEntityRecogniser` takes a callback. `curblane::models::MakeHttpRecogniser` (`curblane/models/entity_http.h`) speaks the same protocol |
| A model that finds what a text means (health, money, trips, secrets) | the `llm` backend of `entity_service.py` | `contextual::MakeRecogniser` (`contextual.h`): you give it a function that calls your model, in process, with no service |
| Screen an OpenAI-style request or response | `curblane_gateway.py` over HTTP | none needed: a C++ host has its own request types and calls `Session` or `GuardrailEngine::Check` |

## What is not in C++, and why

- **LiteLLM, the reference proxy and the OpenClaw plugin** are for hosts that are Python, a gateway, or JavaScript. They speak HTTP to `curblane-server` and belong in the
  host's language. A C++ host is pattern A of the overview and calls the engine directly.
- **The `llm` backend's HTTP client.** The Python backend calls an OpenAI-compatible endpoint itself. `contextual::MakeRecogniser` does not: it takes a function that
  returns the model's reply, because a C++ host usually has its own runtime to call (OpenVINO Model Server, llama.cpp, LiteRT) and no reason to go through HTTP. The checks on
  the answer are the same in both.
- **The gateway helpers** (`new_untrusted_segments`, `apply_verdict_to_text`, `screen_request`, `screen_response`) work on OpenAI request and response bodies. A C++ host that calls the engine from its own loop does not need them. A C++ host that serves an OpenAI-style API does: Soma's reverse proxy in front of its backends is one, and it is not screened today ([soma.md](soma.md#the-reverse-proxy)). **There is no C++ version yet.** It is worth writing once the owners of such a host want that surface screened, and the proxy streams its answers, which the Python adapter does not.

## Logic that exists more than once

Three pieces are written in more than one language. Each is held together by a test, so that changing one fails the others.

| Logic | Where | What keeps them equal |
|---|---|---|
| Restore: case-insensitive, whole tokens only, the longer stand-in wins, a stand-in cut by a chunk is held back | C++ `entity_substitution.cpp`, `curblane_standin.py`, `js/standin_stream.mjs` | `tests/standin_vectors.json`: every case, cut at every point, in all three test suites (`StandInStream.*`, `test_curblane_standin.py`, `standin_stream.test.mjs`) |
| The level of each type | C++ `PrivacyLevel` in `pii.cpp`, Python `LEVELS` in `curblane_memory.py` | `test_the_levels_here_are_the_levels_in_the_core` reads `pii.cpp` and compares |
| The contextual recogniser: the prompt, the twelve categories, the limits, and what a model reply must give (a fragment counts only if it is in the text word for word, and a reply that is no list is an error) | C++ `contextual.cpp`, Python `LlmBackend` | `tests/contextual_vectors.json`: the prompt and categories are compared word for word, and every case runs in `test_llm_backend.py` and `tests/test_contextual.cpp` |
| The store's file format (version, and each entry's type, level, original and stand-in, keys sorted, one space of indent) | C++ `PrivacyStore`, Python `JsonPrivacyStore` | `tests/memory_store_v1.json`: each reads it, and each writes it back byte for byte |
| The memory guard's rules (what is kept, level 4 never on disk, only issued tags restored) | `memory.cpp`, `curblane_memory.py` | the same cases in `tests/test_memory.cpp` and `adapters/memory/test_curblane_memory.py` |

The vectors are the place to add a case when restore has a bug: add it once and all three implementations are tested against it. The one thing the
three do not share is character handling. The Python and JS code cut and compare by character, the C++ code by byte. The vectors include text that is not ASCII, and the C++ test
cuts inside a character, so the results are the same. A stand-in with a character whose lower case has a different length is the case to watch.

## Using the memory guard from C++

`examples/memory.cpp` is the whole loop. The tests build and run it (`example.memory`), so what follows compiles. The parts:

```cpp
contextual::RegisterTypes();   // before the policy is parsed, so `+pl3` includes the meaning-based types

const std::optional<Policy> policy = Policy::Parse(R"({
    "checks": { "pii": { "types": ["+pl3"], "substitute": true, "inboundAction": "modify", "outboundAction": "modify" } }
})", &problems);

GuardrailEngine engine(*policy);
engine.SetEntityRecogniser(contextual::MakeRecogniser(StandInModel));   // your function that calls a local model
engine.RegisterDefaults();

memory::PrivacyStore store;
memory::PrivacyStore::Open("memory-privacy.json", {}, &store, &error);
memory::MemoryGuard guard(engine, store, /*level=*/3);

const auto r = guard.Protect(said);          // r.ok is false when it could not check or blocked: do not store or send the text
memory_service.Save(r.text);                 // "My doctor says it is {HealthInfo_1}. ..."

std::string shown = guard.Restore(answer);   // the person reads their own words
auto stream = guard.RestoreStream();         // or, for an answer in pieces, RestoreChunk for each and RestoreEnd at the end
```

Build with `-DCURBLANE_BUILD_MEMORY=ON`. That is the default for a top-level build and off when embedded, like the server. Link `curblane::memory`. It needs the PII
detector and stand-ins, and it adds no dependency. The meaning-based types (`HealthInfo`, `Credential`, ...) are types of the deployment's own, and
`contextual::RegisterTypes()` claims them ([privacy-levels.md](../privacy-levels.md#finding-what-the-packs-name)).

Things to know:

- **The file is the secret.** It holds real values for levels 2 and 3. On POSIX it is created readable by its owner only. On Windows it takes the folder's permissions, so
  keep it in the person's own profile.
- **Level 4 is not on disk** unless `PrivacyStore::Options::retain_secrets` is set, and a tag for a forgotten secret stays a tag. `Open` also takes level 4 entries that an earlier run kept out of the file, and fails if it cannot rewrite it.
- **Register your types before `Open`.** A type name in a store file that this process does not know is an error. It is never claimed as a custom type, because a data file must not be able to use up the process's custom type slots.
- **One thread at a time** for a C++ store and guard, and nothing may change it while a restore stream is being read. If two callers do both ask with the same list and make the same tag for two values, `Add` refuses the second and `Protect` says so. The Python guard serializes concurrent `protect` calls with the store's lock, so they cannot collide.
- **`Protect` can fail.** It refuses (not ok) when the check could not run, when it blocked, and when the policy changed the text without listing substitutions, which is what a policy without `substitute` does: placeholders cannot be put back. Use the example policy.
- **The file can be shared with Python.** The C++ store and `JsonPrivacyStore` in `adapters/memory/curblane_memory.py` read and write the same JSON file, so a host in either language can keep a person's list. The Python `PrivacyStore` is SQLite and is a different file, so use `JsonPrivacyStore` if the file is shared.

## Adding an adapter

A new caller for a host that is none of the above needs three things, in this order.

1. Map the host's lifecycle onto the three checkpoints and render the five verdicts ([the overview](README.md#the-invariant-why-this-stays-stable-as-consumers-change)).
2. If it uses substitution, keep the list the verdict returns, pass it back, and restore for the person with something that follows the rules in
   [the table above](#logic-that-exists-more-than-once). If it is not written in C++, Python or JS, run `tests/standin_vectors.json` through it. Those cases are
   what a restore has to get right, including the cuts.
3. If it persists anything, treat the file as the data it protects: private to the user, written whole, and without level 4.
