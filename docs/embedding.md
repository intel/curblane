# Embedding curblane in another project

curblane is an independently released library. A host project links the **Core** target
`curblane::curblane` and nothing else. This page documents the integration contract: what builds,
what is selected by what, how to pin a release, and who tests what. It is enforced by the
`embedding-contract` CTest case, not just described.

## 1. What an embedded build contains

Embedded (`add_subdirectory` or `FetchContent`) curblane builds **only** `curblane::curblane`. Every other
option defaults off:

| Option | Standalone | Embedded | Controls |
|---|---|---|---|
| `CURBLANE_BUILD_SERVER` | ON | OFF | `curblane-server`, `curblane::server_handlers` (turns on `CURBLANE_BUILD_MODELS`) |
| `CURBLANE_BUILD_MODELS` | ON | OFF | `curblane::models` (`curblane/models/*.h`): the HTTP clients for the model checks, the ones `curblane-server` uses. Adds cpp-httplib (vendored, used inside the target only), the thread library and, on Windows, `ws2_32` |
| `CURBLANE_INSTALL` | ON | OFF | every `install()` / export rule |
| `CURBLANE_BUILD_TESTS` | ON | OFF | umbrella, **Core tests only** (kept for compatibility) |
| `CURBLANE_BUILD_CORE_TESTS` | = `CURBLANE_BUILD_TESTS` | OFF | `curblane-tests`, the embedding contract |
| `CURBLANE_BUILD_SERVER_TESTS` | ON | OFF | `curblane-server-tests` (needs `CURBLANE_BUILD_SERVER`) |
| `CURBLANE_BUILD_MODELS_TESTS` | ON | OFF | `curblane-models-tests` and the models example (needs `CURBLANE_BUILD_MODELS`) |
| `CURBLANE_BUILD_ADAPTER_TESTS` | ON | OFF | the Python gateway adapter tests |
| `CURBLANE_BUILD_MEMORY` | ON | OFF | `curblane::memory` (`memory.h`): the host side of a privacy-preserving long-term memory. Needs `CURBLANE_WITH_PII` and `CURBLANE_WITH_PII_SUBSTITUTION`; adds no dependency |
| `CURBLANE_WITH_CONTENT_LIMITS`, `CURBLANE_WITH_PROMPT_INJECTION`, `CURBLANE_WITH_TOOL_SCHEMA`, `CURBLANE_WITH_OUTPUT_INJECTION`, `CURBLANE_WITH_SEMANTIC`, `CURBLANE_WITH_ALIGNMENT`, `CURBLANE_WITH_PII`, `CURBLANE_WITH_PII_NATIONAL_IDS`, `CURBLANE_WITH_PII_CUSTOM`, `CURBLANE_WITH_PII_SUBSTITUTION`, `CURBLANE_WITH_SECRETS`, `CURBLANE_WITH_SHELL_CLASSIFIER`, `CURBLANE_WITH_POWERSHELL`, `CURBLANE_WITH_CODE_CLASSIFIER`, `CURBLANE_WITH_JUDGE`, `CURBLANE_WITH_ACTION_CHECKS` | ON | ON | whether that check is compiled into `curblane::curblane` (the generated `curblane/features.h` says which are); a `PII_*` option is part of the PII detector, and `POWERSHELL` and `CODE_CLASSIFIER` of the shell classifier, and is off without it |

Rules the build keeps:

- The compiler-flag options (`CURBLANE_HARDEN`, `CURBLANE_WARNINGS_AS_ERRORS`, `CURBLANE_SPECTRE_MITIGATIONS`,
  `CURBLANE_CFI`; `cmake/IntelHardening.cmake`, AGENTS.md "Compiler flags") only add PRIVATE compile and link options to
  curblane's own targets: no header, ABI, rail or behaviour changes. Embedded, warnings are not errors.
- No option changes the public headers, the ABI, the default rail set or the behaviour of
  `curblane::curblane`. A build flag can add a component; it can never make one build less protected than
  another. Which rails run is **policy** (section 2). The one exception is the `CURBLANE_WITH_<MODULE>` options,
  ON in every build: a host that turns one OFF leaves that check out of Core (`MakeSemanticCheck`, and without PII
  `pii::Detector` and the rest of the detector API, are then not declared), the default policy no longer lists it, and
  `Policy::Lint` reports a policy that turns it on. Without PII or the credential scanner, `exfil` still runs and looks
  for less. Without the detector's table of national identifiers its packs are unknown; without custom identifiers
  `checks.pii.identifiers` is not read; without stand-ins `substitute` gives placeholders. Without the shell classifier, `destructive` and `exfil` read a command with the regex tables,
  `command-review` is left out, path rules and `destructive.programs` are not read, and an approval offers only
  "once" and "exact"; `Policy::Lint` reports each key that no longer applies. Without its PowerShell and cmd.exe
  readers a line in those dialects is `unknown`; without its code reader, code given to an interpreter is
  `arbitrary-code`. Without the judge checks `SetJudge` is still there and nothing asks it. Without the action checks
  no tool call is gated or asked about: `approval_options` stays empty and the person's answers are not remembered.
- `curblane::curblane` links `nlohmann_json` and nothing else: no listener, subprocess, model runtime,
  hardware SDK or Python. Core never includes a server, adapter, accelerator or evaluation type.
- Each test group has its own switch, so a group's tests are never registered because of another's. Turning
  on a server-test switch without the server is a configure error, not a silent skip.
- Nothing is installed into the host's tree unless `CURBLANE_INSTALL=ON`.
- The host's `CMAKE_MSVC_RUNTIME_LIBRARY` reaches the Core target; curblane does not set its own.
  (GoogleTest, which only the tests use, follows it too.)

These are the defaults, so a host needs to set nothing; setting them explicitly (as below) documents the intent
and keeps the footprint if a default ever changes. The `embedding-contract` test sets none of them and checks
the defaults:

```cmake
set(CURBLANE_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(CURBLANE_BUILD_TESTS  OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(curblane)
target_link_libraries(api_server PRIVATE curblane::curblane)
```

The `embedding-contract` test embeds curblane in a stand-in host project (`tests/embedding/`) with a
different MSVC runtime and fails if a server, a test target, GoogleTest, an install rule or an extra link
dependency appears. A new component that does not respect the defaults above fails it.

## 2. Three different things select features

| What is being selected | Control | Example | In `guardrail-policy.json`? |
|---|---|---|---|
| A Core rail's decision behaviour | policy | enable `prompt-injection`, disable `pii` | yes |
| Whether optional code exists in the application | CMake option | the server | no |
| Whether an optional service is launched or contacted | deployment config | the server process, `--semantic-url` | no |
| Structural provenance wrapping at the caller | integration code | `WrapUntrusted` before prompt assembly | no |

Setting `checks.semantic.on` selects the rail; the application still has to supply the classifier.

### Exact rail selection: `checkSelection`

By default a policy document is merged onto the built-in default, so a check the document does not mention
keeps its default, and a later release that adds a default-on check switches it on for you. A host that must
run **exactly** the rails it reviewed uses an allowlist:

```json
{
  "version": 2,
  "checkSelection": { "mode": "allowlist", "enabled": ["prompt-injection", "tool-gate"] },
  "checks": {
    "prompt-injection": { "on": true, "at": ["inbound"] },
    "tool-gate":        { "on": true, "at": ["tool_call"], "action": "escalate" }
  }
}
```

In allowlist mode only the ids in `enabled` can run, whatever the defaults or the `checks` entries say. That
includes a check registered by the host that has no policy entry. The rest of the policy (`failMode`,
`approvalGate`, ...) keeps its merge-on-default behaviour. These are **errors**, not warnings, because the
point is that the file says what runs:

- `enabled` names something that is not a check (the message suggests the nearest id),
- a `checks` entry for a check that is not in `enabled`, even `"on": false`,
- an enabled check whose own entry says `"on": false`,
- an enabled check with no implementation: a host check never registered, or `semantic` with no classifier
  wired (otherwise it would answer "unavailable" on every request),
- a missing `enabled`, an unknown `mode`, a wrong type.

`FromJson` never throws (a policy typo must not crash a server), so the host checks:

```cpp
const auto doc = nlohmann::json::parse(file_text);
auto errs = curblane::Policy::SelectionErrors(doc, {/* ids of the host's own checks */});
curblane::GuardrailEngine engine(curblane::Policy::FromJson(doc));
engine.RegisterDefaults();               // and the host's engine.Register(...) calls
for (auto& e : engine.SelectionErrors()) errs.push_back(e);
if (!errs.empty()) { /* refuse to run */ }
```

`curblane-server` does this itself. It refuses to start with any selection error, even without
`--strict-policy`. A reload that introduces one is refused and the previous policy stays in force. A request
`policy` override that breaks the selection, or that configures a check the base allowlist did not enable,
gets `400 invalid_policy`. In a policy *document* `mode: "default"` returns to the merge-on-default behaviour.

An override (a request `policy`, an agent's `guardrails:` object) can only **narrow** an allowlist: it cannot
switch to `mode: "default"` and cannot name a check the base did not enable. `Policy::SelectionErrors(doc, {},
&base)` reports it, and `Policy::ForAgent` enforces it even when the caller does not look (the base's
allowlist stays, and the override's `enabled` is intersected with the base's).

## 3. Pinning a release

A tag is the human-facing version; the **full commit SHA is the build pin**, because a tag can be moved.
Releases are signed, protected, annotated `vX.Y.Z` tags; the release notes record the commit SHA, the
platforms and any public-API or policy-schema change. SemVer: MAJOR breaks the C++ API, the installed CMake
package or the serialized policy/wire contract; MINOR adds compatible capability; PATCH changes behaviour
without touching those.

A host keeps the declaration in **one** CMake module that all of its entry points include. A starting
point (the module itself lives in the host repository):

```cmake
# cmake/FetchCurblane.cmake
include_guard(GLOBAL)
include(FetchContent)

set(CURBLANE_VERSION  "v1.1.0")
set(CURBLANE_REVISION "<40-character release commit SHA>")

if(DEFINED ENV{CURBLANE_SOURCE_DIR} AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_CURBLANE)
    set(FETCHCONTENT_SOURCE_DIR_CURBLANE "$ENV{CURBLANE_SOURCE_DIR}")
endif()
if(FETCHCONTENT_SOURCE_DIR_CURBLANE)
    if(CI OR RELEASE_BUILD)
        message(FATAL_ERROR "a local curblane source override is not allowed in CI or release builds")
    endif()
    message(WARNING "curblane: UNPINNED local source ${FETCHCONTENT_SOURCE_DIR_CURBLANE} "
                    "(expected ${CURBLANE_VERSION} @ ${CURBLANE_REVISION})")
endif()

FetchContent_Declare(curblane
    GIT_REPOSITORY https://github.com/intel/curblane.git
    GIT_TAG        ${CURBLANE_REVISION})
set(CURBLANE_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(CURBLANE_BUILD_TESTS  OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(curblane)
```

Only a deliberate dependency-upgrade change moves the version and the SHA together, and it runs
curblane's release suite and the host's integration tests.

## 4. Who tests what

| Test | Owner |
|---|---|
| Engine semantics, policy composition, verdicts, deterministic checks, `checkSelection` | curblane |
| Server endpoints, the semantic adapter | curblane (each behind its own switch) |
| The policy the host ships, its checkpoint wiring, tool classification, loop effects, wire contracts | the host |
| One small contract test that loads the host's policy against the curblane release it pins | the host |

The host does not keep a copy of curblane's engine suite. A host-side copy makes an upstream API change look
like a downstream regression and drifts.

## 5. Adding a component

A new CMake option is admitted for an independently usable component that brings a non-core dependency,
executable, listener, privileged capability, platform toolchain or material build cost, and only if it:

1. has one namespaced target or executable and explicit link dependencies,
2. defaults off when embedded and cannot be switched on by another component,
3. has its own test switch, never appended to Core tests by directory discovery,
4. adds no include directories, definitions, flags, `enable_testing()`, install rules or dependencies to Core
   or the global scope,
5. has an agreed maintainer, security owner and release owner.

Anything else lives in an experimental directory (`curblane-eval/`, reference proxies) that no root target,
default CTest run, package export or release pipeline references.
