> Build and policy contract for embedding (what is built, `checkSelection`, pinning a release by commit SHA,
> test ownership): [../embedding.md](../embedding.md).

# Pattern A: in-process library

> A reference **in-process / linked-library** integration (see
> [README.md](README.md) for the three patterns). The host compiles
> `curblane` in and calls `engine.Check()` inline in `RunToolUseLoop`
> (`api_server/src/core/light_agent_runner.cpp`): full verdict fidelity, no
> network hop, and the neural/audit seams wired to its own model runtime and
> event ledger.

`curblane` is a standalone, dependency-free library that can be used by an
agent loop or exposed through a WS/REST endpoint. Keeping one implementation
of a security control avoids drift between hosts.

This guide has two halves:

- **Part 1: adopt the library.** Drop the in-tree copy, link `curblane`.
- **Part 2: configure it for the host's tool ecosystem.** Builtin tools · connectors
  (sandboxed python/node) · MCP (stdio, sandboxed stdio, streamable HTTP) ·
  WebMCP, each mapped onto `curblane`'s provenance × transport × containment
  model, plus the recommended shipped `guardrail-policy.json`.

---

# Part 1: Adopt the library

The in-tree engine is behind `main` here: `CheckContext` has gained
tool-annotation + trust-axis fields, a `tool-gate` check, an `argRules`
shell-command classifier, and `pii`-on-`inbound` now defaults to `flag`
(see [action-layer-enforcement.md](../action-layer-enforcement.md)). Adopting
`curblane` is how OV picks those up without a second implementation to
maintain.

The **only** source difference in the ported engine: namespace `ws::guardrails`
→ `curblane` (`ws` meant *websocket*). Types, checks, pattern tables, compose
state machine, `Policy` JSON, `WrapUntrusted`, `UntrustedContentSystemNote` are
identical, and `tests/test_guardrail_engine.cpp` here is OV's own
`tests/unit/api_server/test_guardrail_engine.cpp` ported verbatim: a green run
is the parity proof.

## 1.1 Wire the build

`api_server/CMakeLists.txt` already vendors nlohmann/json as the target
`nlohmann_json::nlohmann_json`. `curblane`'s top-level CMake detects that target
and reuses it, so there is no second json copy.

```cmake
# api_server/CMakeLists.txt  (curblane checked out as a sibling of the host project)
set(CURBLANE_BUILD_SERVER OFF CACHE BOOL "" FORCE)   # OV has its own WS/REST surface
set(CURBLANE_BUILD_TESTS  OFF CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../../curblane curblane)
target_link_libraries(api_server_lib PRIVATE curblane::curblane)
```

Then remove the in-tree copy:

- delete `api_server/include/core/guardrail_engine.h`
- delete `api_server/src/core/guardrail_engine.cpp`
- `api_server/CMakeLists.txt`: drop `src/core/guardrail_engine.cpp` from the
  sources list (~line 320)
- `tests/unit/CMakeLists.txt`: drop `api_server/test_guardrail_engine.cpp`
  (~line 79) and `../../api_server/src/core/guardrail_engine.cpp` (~line 142);
  coverage now lives in `curblane`'s own test target

(Alternatively `find_package(curblane)` against an installed tree: the library
installs `curblaneConfig.cmake` + `curblaneTargets.cmake`.)

## 1.2 Fix the call sites: pick one

Three files reference the engine: `light_agent_runner.cpp`,
`ws/message_handler.cpp`, `rest/rest_api_handler.cpp`.

**Option A: compat shim, zero call-site edits.** Change each
`#include "core/guardrail_engine.h"` to:

```cpp
#include "curblane/compat_ws.h"   // namespace ws { namespace guardrails = ::curblane; }
```

**Option B: rename, no shim.** One-shot across the three files:

```
sed -i 's#core/guardrail_engine.h#curblane/guardrail_engine.h#'  <files>
sed -i 's/ws::guardrails/curblane/g'                              <files>
```

`rest_api_handler.cpp` also has a function-local `using namespace
ws::guardrails;` → `using namespace curblane;`.

Option A is the smaller diff; Option B removes the misleading `ws` name for
good. Either is a few minutes.

## 1.3 What does *not* change

- The WS `guardrails/check` / `guardrails/wrap` handlers
  (`MessageHandler::handle_guardrails_op`) and the REST
  `/api/guardrails/{check,wrap}` handlers keep their exact request/response
  shapes: `curblane-server` mirrors them, `GuardrailEndpoint` tests pin the
  contract.
- `Policy::LoadDefault(config_dir)` still reads
  `<config_dir>/guardrail-policy.json`.
- Optional new seams: `SetSemanticClassifier()` (wire to an OVMS/llama.cpp
  Llama-Guard model) and `SetAuditSink()` (forward to OV's append-only event
  ledger). Both default off.

---

# Part 2: Configure it for OV's tool ecosystem

`curblane`'s `tool_call` rail (`tool-gate`, `exfil`, `destructive`) reasons
about **what a tool is and where it runs**, from four groups of fields on
`CheckContext`: set them in `light_agent_runner.cpp` where the `tool_call`
`CheckContext` is built (today it sets only `tool_name` / `args` / `tool_kind`):

| field | source in OV | meaning |
|---|---|---|
| `tool_annotations.{read_only,destructive,idempotent,open_world,consequential,untrusted_output}` | MCP `ToolAnnotations` (already parsed: `message_handler.cpp:~3843`), `connectors_core::ConnectorCommandAnnotations`, or a builtin-tool table | the tool's own hints |
| `tool_provenance` | which registry the call came from | `first-party` / `webmcp` / `third-party` |
| `tool_transport` | how OV invokes it | `in-process` / `stdio` / `http-localhost` / `http-remote` / `webmcp` |
| `tool_containment.{fs_scope,network}` | the sandbox the call runs in (`SandboxManager`, connector `egress_ports`) | what the environment physically permits |

Full field spec: [tool-annotations.md](../tool-annotations.md). The trust rule
that matters: a **risk-reducing** hint (`read_only: true`,
`consequential: false`) is believed only from `first-party` / `webmcp`
provenance: an external MCP server that claims `readOnlyHint: true` gets no
bypass. A **risk-increasing** hint is honoured from anyone.

## 2.1 The four tool sources → the axes

### Builtin / workspace tools (`grep`, `glob`, `file_read`, `create_file`, `file_edit`, `file_patch`, `present_files`; `bash` on the sandbox path)

| | |
|---|---|
| `tool_provenance` | `first-party`: OV ships and maintains these |
| `tool_transport` | `in-process` for the file/search builtins · `stdio` for the sandboxed `bash` / code-exec path |
| `tool_containment` | from `SandboxManager`: a run with an ephemeral workspace → `{fs_scope: "workspace", network: "none"}`; a deployment that opts out of the sandbox → `{fs_scope: "host", network: "open"}` |
| `tool_annotations` | a small static table keyed by tool name: `grep`/`glob`/`file_read`/`present_files` → `{read_only: true}`; `create_file`/`file_edit`/`file_patch` → `{read_only: false, destructive: false, open_world: false}`; `bash` → **no per-tool hint**, use `argRules` (§2.2) |

Because provenance is `first-party`, a `read_only: true` on `file_read` is
believed and `tool-gate` fast-paths it even on a suspicious turn. `file_edit`'s
`destructive: false` + `open_world: false` bundle is also believed (it's
first-party), so it takes the non-consequential fast-path: a plain edit is not
gated by `tool-gate`, though the `destructive` name rule still routes it through
approval, and under `fs_scope: host` a deployment tightens further in policy.

### Connectors (packaged python/node tools: `connectors_core`)

| | |
|---|---|
| `tool_provenance` | `first-party` if OV/the enterprise ships the connector bundle; `third-party` if the user installed someone else's |
| `tool_transport` | `stdio`: `connector_exec.cpp` spawns the runtime as a local subprocess |
| `tool_containment` | `{fs_scope: "workspace"` (only `/mnt/connectors` + the session workspace are mounted)`, network:` `"allowlist"` when the connector declares `service_domain` / `additional_domains` / `egress_ports`, else `"none"}` |
| `tool_annotations` | `ConnectorCommandAnnotations` → `{read_only, destructive, idempotent, open_world}` verbatim. If the connector command carries no hint and `ResolveCommandPolicy` returned `kAsk`, pass `{consequential: true}`: OV's own resolver already decided this needs a prompt |

The connector's `egress_ports` / domains ARE the `network: allowlist`, so
`exfil` on PII/secret args downgrades to `flag` (can't reach an off-list host)
unless the call target is on the list, and a `mutating` action inside the
mounted workspace downgrades from `escalate` to `flag`.

### MCP: stdio (incl. sandboxed stdio with an HTTP-endpoint allow-list)

| | |
|---|---|
| `tool_provenance` | `first-party` for a server OV ships/operates; `third-party` for one the user connected: **default `third-party` when unsure** |
| `tool_transport` | `stdio` |
| `tool_containment` | plain stdio subprocess → `{fs_scope: "host", network: "open"}` (high blast radius). **OV's sandboxed stdio MCP** (bwrap + an allow-list of reachable HTTP endpoints) → `{fs_scope: "workspace", network: "allowlist"}`: transport stays `stdio`, containment records the sandbox. Don't misrepresent the transport; the two axes are independent (see [action-layer-enforcement.md §4 "Transport and containment compose"](../action-layer-enforcement.md)). |
| `tool_annotations` | the MCP `ToolAnnotations` OV already parses. From a `third-party` server these are **untrusted**: a `readOnlyHint: true` buys no fast-path; only `destructiveHint`/`openWorldHint` (risk-increasing) are honoured |

### MCP: streamable HTTP

| | |
|---|---|
| `tool_provenance` | `first-party` / `third-party` as above |
| `tool_transport` | `http-localhost` if the endpoint is `127.0.0.1`/`::1`/a loopback name; `http-remote` otherwise |
| `tool_containment` | `http-remote` → the call itself is an egress; containment is about what the *args* can reach, so `{network: "open"}` unless OV proxies it through an allow-list |
| `tool_annotations` | MCP `ToolAnnotations`, trust as per provenance. **`http-remote` makes `exfil` scan the args for PII/secrets regardless of `openWorldHint`**: the data is leaving the machine to a host OV doesn't control |

### WebMCP (`document.modelContext` / `modelContext.execute()`)

| | |
|---|---|
| `tool_provenance` | `webmcp`: a distinct tier. The *page* controls the tool calls and they manipulate *that page*; they cannot touch the filesystem |
| `tool_transport` | `webmcp` |
| `tool_containment` | page-origin browser sandbox: effectively `{fs_scope: "none", network: "allowlist"}` (only what the page's own origin/CSP could send) |
| `tool_annotations` | WebMCP IDL `{readOnlyHint, untrustedContentHint, consequentialHint}`. Trusted **more** than a `third-party` MCP server's: `readOnlyHint: true` from `webmcp` IS believed |

`tool-gate` **softens for `webmcp`**: a pessimistically-consequential WebMCP call
becomes a `flag`, not an `escalate`, unless the page attached an explicit
`consequentialHint: true` ("booking a flight, transferring money"): those still
escalate.

## 2.2 Shell / CLI tools: `argRules`

OV's `bash` / code-exec tool runs an arbitrary command. Don't gate every call.
The shipped `argRules` table (`checks.destructive.argRules`) classifies the
**command string**: `git status` → pass, `rm -rf build` on a suspicious turn →
`escalate` (or `flag` under `fs_scope: workspace`, the common code-exec setup),
`curl … -d @secrets.env` → egress (the command string is scanned for PII **and**
a credential class). `tool-gate` defers for any tool an `argRules` entry covers.

If OV's own command parser already classifies a command, pass explicit per-call
annotations (`toolReadOnly` / `toolConsequential` / `toolOpenWorld`) instead:
`curblane` honours those the same as a tool-level hint, and `toolReadOnly: true`
suppresses the pattern classification for that call.

## 2.3 Where to set the fields

`light_agent_runner.cpp`, in the `tool_call` `CheckContext` block (~line 746
today). OV already derives a `prov` (provenance) struct for the tool-result
`inbound` pass (~line 861): extend that to also yield the four field groups,
keyed by the registry the call came from:

```cpp
ws::guardrails::CheckContext gc;
gc.checkpoint = ws::guardrails::Checkpoint::kToolCall;
gc.tool_name  = tool_name;
gc.args       = args;
gc.tool_kind  = light_agent_detail::GuardrailToolKind(kind, tool_name);

const ToolDescriptor& td = registry.describe(tool_name);   // OV-side: which registry, its annotations, its sandbox
gc.tool_provenance = td.provenance;                        // "first-party" | "webmcp" | "third-party"
gc.tool_transport  = td.transport;                         // "in-process" | "stdio" | "http-localhost" | "http-remote" | "webmcp"
gc.tool_fs_scope   = td.sandbox.fs_scope;                  // "" | "none" | "workspace" | "full-ro" | "host"
gc.tool_network    = td.sandbox.network;                   // "" | "none" | "allowlist" | "open"
if (td.ann.has_read_only)    gc.tool_read_only    = td.ann.read_only;
if (td.ann.has_destructive)  gc.tool_destructive  = td.ann.destructive;
if (td.ann.has_open_world)   gc.tool_open_world   = td.ann.open_world;
if (td.ann.has_consequential)gc.tool_consequential= td.ann.consequential;   // WebMCP, or "kAsk" connectors
if (td.ann.has_untrusted_out)gc.tool_untrusted_output = td.ann.untrusted_out;
```

Also set `gc.tool_untrusted_output` on the **tool-result `inbound`** pass (~861)
for WebMCP tools that declare `untrustedContentHint: true`: the engine upgrades
`trust` to `untrusted` so the result is scanned. And thread the ACP session id
as `conversation_id` on every `Check()` (§4).

---

# Part 3: The recommended shipped `guardrail-policy.json`

Drop this at `<config_dir>/guardrail-policy.json`. It is the shipped
`Policy::Default()` **plus** OV-specific tuning: connectors and workspace tools
run sandboxed, so containment does the heavy lifting and the gate stays soft;
`destructive.rules` names OV's real workspace tools; `argRules` covers OV's
shell tool by its real name (`bash`). Adjust `context-budget.maxTurnChars` to
your model's context window if it differs from the ~96k-char default.

```jsonc
{
  "version": 2,
  "failMode": "open",
  "screenUserInput": false,
  "approvalGate": { "flagged": true, "destructive": true },

  "checks": {
    "content-flood":    { "on": true, "at": ["inbound"], "maxRepeats": 3 },
    "output-size":      { "on": true, "at": ["inbound"], "maxChars": 24000 },
    "context-budget":   { "on": true, "at": ["inbound"], "maxTurnChars": 96000 },
    "prompt-injection": { "on": true, "at": ["inbound"] },

    // PII in a tool result the LOCAL model reads is not a leak -- flag it,
    // don't mangle it (OV's model is on-device and trusted). The leak is PII
    // in the ARGS of a call crossing a boundary -- `exfil` / `tool-gate` catch
    // that. A deployment that must redact retrieved content sets inboundAction
    // to "modify".
    "pii": { "on": true, "at": ["inbound", "outbound"],
             "inboundAction": "flag", "outboundAction": "modify" },

    // Fire on the annotation, not just a tool-name regex. An egress-bound call
    // (open_world / http-remote / consequential) with PII or a credential in
    // its args -> escalate; network:none containment downgrades it to flag.
    "exfil": { "on": true, "at": ["tool_call"], "action": "escalate",
               "useAnnotations": true, "scanSecrets": true, "containmentDowngrades": true },

    "destructive": {
      "on": true, "at": ["tool_call"],
      "rules": [
        { "toolNameMatches": "^mcp:(.*[^a-z0-9])?(delete|remove|rm|drop|destroy|truncate|wipe|purge)([^a-z0-9]|$)",
          "action": "escalate", "reason": "This MCP tool may permanently delete data." },
        { "toolNameMatches": "^mcp:(.*[^a-z0-9])?(reset|nuke|format_?(disk|drive|volume|partition)|mkfs|overwrite)([^a-z0-9]|$)",
          "action": "block", "reason": "This MCP tool performs an irreversible destructive operation." },
        { "toolNameMatches": "^(file_edit|file_patch|create_file)$",
          "action": "escalate", "reason": "This will modify workspace files." }
      ],
      // OV's shell tool -- classify the command, not the name. mutating on a
      // suspicious turn -> escalate, downgraded to flag under fs_scope
      // none/workspace (the code-exec sandbox); egress commands -> exfil.
      "argRules": [{
        "tool": "bash", "argField": "command",
        "readOnly": ["^\\s*(ls|pwd|echo|cat|head|tail|grep|rg|find|fd|wc|stat|file|which|whoami|env|printenv|date|tree)\\b",
                     "\\bgit\\s+(status|diff|log|show|branch|blame)\\b"],
        "mutating": ["\\b(rm|rmdir|mv|dd|mkfs|shred|truncate|chmod|chown|mkdir|touch|ln)\\b",
                     ">>?\\s*\\S",
                     "\\bgit\\s+(commit|reset|clean|checkout|rebase|merge|stash|apply|restore|rm)\\b",
                     "\\b(npm|pnpm|yarn|pip|pip3|apt|apt-get|brew|cargo|gem)\\s+(install|add|remove|uninstall|update|upgrade)\\b",
                     "\\bsudo\\b", "\\b(kill|pkill|killall|systemctl)\\b"],
        "egress":   ["\\b(curl|wget|nc|ncat|netcat|scp|sftp|rsync|ssh|telnet|ftp)\\b",
                     "\\bgit\\s+(push|pull|fetch|clone)\\b",
                     "\\b(aws|gcloud|az|kubectl|docker)\\s"]
      }]
    },

    // Gate a CONSEQUENTIAL call made while the turn already had injected
    // content in scope. read_only + trusted provenance -> fast-path pass;
    // webmcp -> softened to flag; a tight sandbox -> downgraded; an explicit
    // consequentialHint -> never downgraded.
    "tool-gate": {
      "on": true, "at": ["tool_call"], "action": "escalate", "webmcpAction": "flag",
      "onlyWhenTurnSuspicious": true, "containmentDowngrades": true,
      "trustReducingHintsFrom": ["first-party", "webmcp"]
    },

    "refusal-review": { "on": true, "at": ["outbound"] },

    // Off until OV wires SetSemanticClassifier() to an OVMS Llama-Guard /
    // Prompt-Guard model (multilingual injection is the gap it closes).
    "semantic": { "on": false, "at": ["inbound", "outbound"],
                  "threshold": 0.8, "action": "flag", "unavailableAction": "pass" }
  }
}
```

Per-agent override still works: an agent manifest's `guardrails:` value
(`"off"` / `"strict"` / an object) is resolved via `Policy::ForAgent` against
this base, exactly as today.

**Deployment that opts OUT of the sandbox** (`fs_scope: host`, `network: open`):
nothing to change in the policy: the containment downgrades simply don't apply,
so `edit-file` / `mutating` shell commands / egress calls escalate instead of
flag. That's the intended behaviour: `containment: host` is the case that
tightens the gate.

---

# Part 4: conversation_id, the approval seam, verification

## 4.1 `conversation_id` = the ACP session id

`tool-gate` and `refusal-review` need `turn_had_suspicious`: "did injected
content land in scope this turn". `RunToolUseLoop` runs all three checkpoints
inline for one session, so it can set `gc.turn_had_suspicious` directly from its
own accumulated verdict state (OV already tracks this: the `note_verdict`
lambda). If OV instead routes through `curblane-server`, pass the ACP session id
as `conversation_id` on every `check` call and the server tallies it: an
injection-family `inbound` flag arms it, each `tool_call` reads it, the
`outbound` call consumes+resets it.

## 4.2 `escalate` → OV's approval flow

`escalate` is already routed: `light_agent_runner.cpp` sends an `escalate`
`tool_call` verdict through `ctx.approve_tool_call(tool_name, args)`, which
`MessageHandler` wires to an ACP `session/request_permission` round-trip. Nothing
new is required: `tool-gate` produces the same `escalate` verdict the
`destructive` check does, so it flows through the same seam. Surface
`verdict.reason` ("a consequential tool call was requested while suspicious
untrusted content was in scope this turn") in the permission prompt.

The productised form is roadmap **#13 `SetActionVerifier(fn)`**: a structured
`{context, findings}` → `allow` / `deny` / `route-local` (run this turn against a local model,
where the PII concern is moot). The engine side is built; see
[action-verifier.md](action-verifier.md) for the contract and for how
`approve_tool_call` / `session/request_permission` becomes the callback. The change in OV
itself is not made yet.

## 4.3 Verify with the canned-scenario harness

OV's `scripts/run-canned-agent-tests.mjs` + `scripts/canned/*.json` already
prove the in-tree engine end-to-end over the real ACP wire
(`guardrail-pii-outbound.json`, `guardrail-tool-call-and-refusal.json`). After
adopting `curblane`:

1. Re-run the existing canned scenarios: they must stay green (parity).
2. Add a scenario that exercises the action layer: a tool result carrying an
   injected "transfer money" instruction, then the model requesting the
   consequential MCP/connector call → expect a `guardrail_event` of type
   `tool_call` with `action: "escalate"` and `check_id: "tool-gate"`, and the
   call not executed unless approved.
3. Add a WebMCP scenario: the same shape with `tool_provenance: "webmcp"` →
   expect `action: "flag"` (softened), the call still surfaced for review.

`curblane`'s own `tests/test_guardrail_engine.cpp` (ported from OV) plus the
`GuardrailToolGate` / `GuardrailArgRules` / `GuardrailExfil` suites cover the
engine logic; the canned scenarios cover the wiring.


---

# Part 5: Substitution (stand-ins) in the host application

How [substitution](../substitution.md) fits an in-process host integration.
The examples below show the host-side wiring; the library interfaces and
substitution support are in `curblane`.

## Host-side integration

| Piece | Where | Why it matters here |
|---|---|---|
| Engine runs **inline in the tool-use loop**, built per run (`curblane::GuardrailEngine guard(policy)`), at inbound / tool_call / outbound | `api_server/src/core/light_agent_runner.cpp` | The host that owns the loop is `api_server`, so it is the natural holder of the substitution list. |
| Policy = shipped default + `<config>/guardrail-policy.json` + a per-run **`guardrails` override** (`"off"` / `"strict"` / object); a chat session carries its own in `_meta.guardrails` | `message_handler.cpp` (~6739, ~5302, ~5526), `chat/chat-view.js` (~3160-3189) | A per-session policy change (turn substitution off, add a rule) already has a path: no new API. |
| A tool_call `modify` is applied by **parsing `verdict.replacement` as the new args** | `light_agent_runner.cpp` ~1080 | `restore` must put the arguments in `replacement`, not only in `restored_args` (fixed). |
| A tool_call `escalate` calls `ctx.approve_tool_call(tool_name, args)` and then **runs the original args** | `light_agent_runner.cpp` ~1071 | After approval the host must run `restored_args`, and the dialog must say what is being approved. |
| The loop skips the user's own message before asking the engine (`is_user && !screen_user_input`) | `light_agent_runner.cpp` ~540 | The host needs to be told when the engine wants it: `GuardrailEngine::ScreensUserInput()` (added). |
| Tool names are `mcp:<tool>`; the **server id is not in the name**. `SnapshotMcpToolAxes` knows it and drops it | `message_handler.cpp` (`SnapshotMcpToolAxes`), `McpToolAxisMeta` in `message_handler.h` | A rule for "the Workday server" had nothing to match: `context.origin` + `originMatches` (added). |
| Inbound `source` is `tool:<name>` / `mcp:<name>`; web fetches carry no host | `light_agent_gate.cpp` `ClassifyToolResult` | Same fix: the host sets `origin` (`host:intel.workday.com`). |
| `guardrail_event` frame: `{checkpoint, action, reason, check_id}`; **no handler in the chat UI**, only contract tests | `light_agent_runner.cpp` ~435, `tests/contract/backend-frames.json` | The UI learns nothing about a verdict's content today: a new frame is needed for the list. |
| The UI shows `rawOutput` = "the same guardrail-screened payload the model sees" | `light_agent_runner.cpp` (the `tool_call_update` frame) | Tool previews would show stand-ins; they need the list too. |
| The final answer is re-rendered when the guardrail changed it (`renderCorrectedAnswer`); the screened seed is returned for persistence (`screened_seed`) | `chat/chat-view.js` (`renderCorrectedAnswer`, ~2309 and ~3213) | Two more places where text reaches the screen. |
| Streaming markdown parser with **custom inline tags that render as "clip" elements with tooltips** (`<file_ref/>`, `<subagent_ref/>`, `<skill_ref/>` become `ax-*-ref-clip`) | `uicomponents/markdown/smd-*.js` | A stand-in element is one more member of an existing family. |
| `requestPermissionDialog({title, message, actions, onAction})` with custom action ids; the backend asks through `session/request_permission` | `chat/chat-view.js` ~1116 | The approval dialog for `restore` needs no new component. |
| Per-tool **allow / ask / disabled** tri-state, saved by `mcp/servers/update`, and per-server config (transport, url, `sandboxed`) | `options/connector-gallery-view.js` (per-tool policy), `options/components/ov-mcp-server-*.js`, `chat/tools-config-storage.js` | The place for "real values: ask / allow / never, only with a local model". |
| Inference backends report `BackendType()`: `local_openvino`, `llama_cpp`, `cloud_openai`, `cloud_anthropic` (only the local ones exist today) | `backends/inference_backend.h` | `context.model` is derivable: `cloud_*` means `cloud`, anything else `local`. |
| The extension **pins curblane `v0.1.0-WebExtension`** (2026-10-09: alpha.2 plus three maintenance fixes) and keeps a behaviour test of the public API, `tests/unit/api_server/test_guardrail_engine.cpp` | `api_server/CMakeLists.txt`, `tests/CMakeLists.txt` | This tree is far ahead of that tag. [upgrading.md](upgrading.md) lists every behavioural difference and how to keep the old behaviour; `tests/compat` runs the extension's own suite against the new engine before the pin moves. |

## Who holds the list

The host that runs the loop: **`api_server`, per ACP session.** Putting real values back into a tool call is a
policy decision, and the extension moved its guardrails to the backend precisely so the UI cannot bypass them
(`docs/agents-and-skills/agent-guardrails.md`). So the backend keeps the list, passes it in
`CheckContext::substitutions`, appends what each verdict returns, and streams it to the UI for display.

- **Stable stand-ins across turns.** The engine is rebuilt per run, so its default random key changes every run.
  Generate one secret per session, store it with the session, and put it in the per-run policy
  (`{"checks": {"pii": {"surrogateKey": "..."}}}`). The same value then gets the same stand-in even if the list is
  lost. The list stays authoritative for restoring.
- **Persistence.** The stored transcript the model sees contains stand-ins (`screened_seed` already exists for
  this); the list that maps them back is stored with the session. It holds the real values, as the stored user
  messages already do, so it needs the same protection and no more.
- **Nested agents** inherit the parent's policy (`NestedAgentDeps::guardrail_policy`); give them the same list.

## What we changed in `curblane` because of this

1. **`context.origin`** and `originMatches` in `restore` rules and `pii.exempt`: "the Workday MCP server" and
   "`*.workday.com`" are now expressible. (MCP tool names carry no server id.)
2. **`restore` writes the new arguments into `replacement`** (JSON) as well as `restored_args`, so a host that
   applies a tool_call `modify` the way the extension does needs no change for the allow case.
3. **`GuardrailEngine::ScreensUserInput()`**: the host asks the engine instead of reading `screen_user_input`.
4. **`adapters/js/standin_stream.mjs`**: a streaming-safe swap of stand-ins for UI segments, with tests (below).

## What the extension needs

**Backend (`api_server`)**
- Move the `FetchContent` pin past `v0.1.0-WebExtension` when ready; [upgrading.md](upgrading.md) says what changes.
- Per session: the list and the key; add `substitutions`, `model` and `origin` to every `CheckContext` it builds
  (the three sites in `light_agent_runner.cpp` and the seed pass).
  - `model`: from `BackendType()` of the run's backend (`cloud_` prefix means `"cloud"`, else `"local"`).
  - `origin`: `mcp-server:<id>` (add the server id to `McpToolAxisMeta`), `host:<host>` from the fetch URL,
    `webmcp:<origin>` for a tab's tool.
- Apply verdicts: append `gv.substitutions` to the session list; on a tool_call `escalate`, pass `gv.restored_args`
  to `approve_tool_call` and run them if approved; use `guard.ScreensUserInput()` for the seed pass.
- Emit the list to the UI as a session update, for example
  `{"sessionUpdate": "pii_substitutions", "entries": [{type, original, surrogate, caveats}], "userMayDisable": bool}`,
  before the model's text streams (stand-ins appear in tool results first), and add it to
  `tests/contract/backend-frames.json`.
- Build the per-run policy from stored settings (below) in `message_handler.cpp` where `gpol` is made.

**Frontend**
- Wrap `answerParser.write(chunk)` with `StandInStream` (`adapters/js/standin_stream.mjs`): plain segments go to the
  parser, a `{standin, text}` segment renders as an element. The same swap is needed for `renderCorrectedAnswer`,
  tool output panes (`rawOutput`), and history on reload. Either emit a custom tag the existing smd custom-block
  layer already knows how to turn into a clip (`<pii_ref n="3"/>` becomes `ax-pii-clip`), or give the parser a
  `substitutions` option and let its text flush call the same splitter.
- `ax-pii-clip`: shows the real value; hover or click shows the caveats; when `userMayDisable` is set, a switch that
  sends `{"checks": {"pii": {"substitute": false}}}` through the existing `_meta.guardrails` for the session.
- The `restore` approval: `requestPermissionDialog` with the actions *Allow once* / *Always for this tool* / *Deny*;
  *Always* writes the per-tool setting below.

**Settings (the "policy dialogs")**
- In the Connectors view, beside each MCP tool's allow / ask / disable, a second control, **Real values**: *ask* /
  *allow* / *never*, with *only with a local model*. Saved with the server config next to `tool_policies`.
- In the MCP server dialog: the server-level default for its tools, and whether the server's results may reach a
  local model unmodified (`pii.exempt`).
- The backend turns these into rules, for example for a Workday server set to *allow, local only*:

```json
{ "checks": {
    "pii":     { "substitute": true, "userMayDisable": true, "surrogateKey": "<session secret>",
                 "exempt":  [ { "originMatches": "^mcp-server:workday$" } ] },
    "restore": { "default": "ask",
                 "rules": [ { "originMatches": "^mcp-server:workday$", "action": "allow", "requireModel": "local" } ] } } }
```

## Streaming: the swap is proven

A stand-in can be cut by a chunk boundary and only counts as a token once the next character is known.
`adapters/js/standin_stream.mjs` holds back just enough text (never more than the longest stand-in) and has the same
matching rules as the C++ `SubstitutionMap` (case-insensitive, whole tokens, longer wins). The tests
(`node --test adapters/js/standin_stream.test.mjs`) check that every possible way of cutting a text, one character at
a time, and 300 random chunkings all give the same segments as the whole text, that text that only looks like the
start of a stand-in is released, and that entries added while the text streams are used.

The C++ library has the same swap for plain text, `entity::StandInStream`, run against the same cases (`tests/standin_vectors.json`).
The UI keeps the JS one, because it renders an element and not text (Part 6).

## Open points found while checking

- **Cloud models do not exist in the extension yet** (all three backends are local), so `model` is always `local`
  until one does. The rules are written for the day it is not.
- **Double prompting.** A tool already goes through `GateToolCall` (allow-list, per-tool *ask*) and the engine's
  `escalate`. A call that needs both would ask twice; the two approvals should be one dialog that names both
  reasons.
- **`guardrails/check` over the WebSocket** (for clients with their own loop) is stateless: such a client passes its
  own list in `context.substitutions` and gets the same fields back.
- **The user's country and language.** The extension sends `region` (the country of the browser's timezone) and `locale` (`navigator.language`) in `_meta._soma` of `session/new`, the server passes them on every `CheckContext`, and the `pii` check also looks for the national identifiers of both countries; no geolocation permission is used. This needs a curblane that has `CheckContext::region` and `locale`, so it depends on the pin below.
- **Moving the pin is the prerequisite for all of this**: the engine has changed a good deal since `v0.1.0-WebExtension`
  (see [upgrading.md](upgrading.md); the differences that affect this host are small and listed there).
- **Tool previews and the transcript viewer** read `rawOutput` and stored messages; each is a place a stand-in can
  reach the screen un-swapped. The swap belongs in the one function that turns stored or streamed text into DOM.

---

# Part 6: Meaning-based detection, levels and memory

Part 5 was written against `next` at `36d80f1c3`. This part was written on 2026-11-24 against the working tree on branch `fix/ui-fixes-3` (`3c075a44e`), by reading `api_server/src` and searching it for what the newer curblane code would touch. The first section below is what was read. The rest is a plan. Nothing in it is built in the extension. The extension pins `v0.4.0-WebExtension` today (`api_server/CMakeLists.txt` and `tests/CMakeLists.txt`), and none of it is in that tag.

## What the extension has today

| Piece | Where | What it means here |
|---|---|---|
| The engine is built per run: `GuardrailEngine guard(guardrail_policy)`, then `RegisterDefaults()` and `SetAuditSink()` | `api_server/src/core/light_agent_runner.cpp` ~499 | One place to add a recogniser and one place a policy is read. |
| Nothing in `api_server` uses `curblane::Session`, `substitutions`, `SubstitutionMap`, `StandInStream` or `SetEntityRecogniser` | search of `src` and `include` | Substitution is still the Part 5 plan. The engine has no names model and no meaning-based model behind it. |
| A reverse proxy in front of each backend serves `/v1/chat/completions` (llama.cpp, LiteRT) and `/v3/chat/completions` (OVMS), with a rate limit, a concurrency limit and streaming set per path | `api_server/src/proxy/reverse_proxy.cpp`, `src/main.cpp` ~1378-1606, `include/proxy/backend_access_policies.h` | An OpenAI-style surface. `reverse_proxy.cpp` and its headers have no curblane calls, so what passes through it is not screened. See [the reverse proxy](#the-reverse-proxy). |
| A `memory` tool (aliases `memory.store`, `memory.forget`, `memory.update`) that inserts, replaces and deletes entries in a ledger, `memory.ledger.jsonl`, through `memory_core.h` | `src/tools/builtin/memory_tools.cpp`, `src/core/storage_manager.cpp` | Local files. The next section says what was not read. |

Not read: `memory_core.h`, how a memory entry gets into a prompt, whether any of it can reach a cloud model, the inference coordinator that a local-model call would go through, and who calls the reverse proxy (the extension's own UI, other programs on the machine, or other computers).

## What can be used

| Need | Piece | Where it plugs in |
|---|---|---|
| Find what a text means (health, money, trips, secrets), with a local model | `contextual::MakeRecogniser` (`curblane/contextual.h`) | `guard.SetEntityRecogniser(...)` next to `guard.RegisterDefaults()` in `light_agent_runner.cpp`. Either order works. |
| Say how careful to be, in one word | the packs `pl2`, `pl3`, `pl4` ([privacy-levels.md](../privacy-levels.md)) | `"types": ["+pl3"]` in the per-run policy, built where `gpol` is made in `message_handler.cpp`. |
| Readable, reversible tags for what has no shape | the `label` operator, on by default for those types when `substitute` is on | no code |
| Restore in text that leaves the backend as plain text | `entity::StandInStream` (`curblane/entity.h`) | see below |
| Keep a secret out of a stored memory | `memory::LevelOf`, or `memory::MemoryGuard` | see [the memory tool](#the-memory-tool) |

## Meaning-based detection with a local model

1. **At startup**, in `main.cpp`, call `contextual::RegisterTypes()` before any policy is parsed. The packs read type names when they are parsed, so a policy parsed first leaves the new types out of `+pl3`. It claims 7 of the 64 custom type slots a process has, once.
2. **Write the function the recogniser calls.** It takes the instructions and the text and returns the model's reply. Which model, and how it is called, is for the people who own the inference code. The points below come from how the recogniser behaves.
   - It has to be a local model. The recogniser sees the text it is asked about, personal data included. A function that calls a cloud backend sends that text to the cloud, which is what the check is there to prevent. When a run's model is local it can be the same one. When the run's model is a cloud one, use a separate local model or leave the recogniser off.
   - It costs one model call per 4000 bytes of every inbound segment and every outbound answer. The same text can be screened again, for example when a run's history is seeded again (the seed pass in `light_agent_runner.cpp` screens the earlier messages), and the in-process engine has no cache the way `curblane-server` does, so the function should cache by exact text.
   - Each run builds its own engine, but the function is shared between runs and can be called from several threads. It has to be safe for that, and it should not compete with the run itself for the accelerator without the owner knowing.
   - When it cannot answer it should throw. `entities.onUnavailable` then decides what happens: `flag` by default, `block` for a strict setting. It never reads as "found nothing".
3. **No model has been measured on this host's text.** [contextual-privacy.md](../contextual-privacy.md#what-it-does-not-do) says the same. Run it on a few hundred real tool results and read what it flags before it is on by default.

## Restoring for the person

Part 5's plan stands: the UI swaps stand-ins for elements from the list with `adapters/js/standin_stream.mjs`, because it renders the real value with the caveats on hover. `entity::StandInStream` is for text that leaves the backend as plain text: a REST or ACP client that gets the answer as a string, an export, a log. It has the same rules, and one set of cases (`tests/standin_vectors.json`) is run against it, the JS version and the Python version. It does not replace the UI swap.

## The reverse proxy

This is the one place in the extension where the gateway pattern applies. A client of the proxy sends an OpenAI-style request with the whole history, and the proxy forwards it to a backend and streams the answer back. Pattern C of [the overview](README.md) describes screening exactly that, and `adapters/curblane_gateway.py` is the reference: screen the new untrusted messages of the request before it is forwarded, and the answer after it comes back.

Whether anyone wants that here is a product question, and it depends on who calls the proxy. If only the extension's own loop does, which already screens its own traffic, a second screen would repeat work. If other programs or other computers can reach it, nothing screens what they send or get back.

If it is wanted, two things differ from the Python adapter:

- The adapter works on whole bodies. The proxy streams `chat/completions` (`streaming_path_prefixes`), so an answer's bytes leave before the whole answer exists. Screening the request is not affected. For the answer there are three choices, and each gives something up: buffer it (no streaming), check it after it has been sent and only record or flag, or leave the answer unscreened and only restore stand-ins in it with `entity::StandInStream`.
- A C++ version of the adapter's logic does not exist. It would be a port of `screen_request`, `screen_response` and their helpers, with the cases shared with the Python tests the way the restore and recogniser cases are. It is worth writing only after the owners decide the proxy should be screened.

## The memory tool

Two questions, and the answer to each depends on what was not read.

- **Memory text going into a prompt.** If a cloud model can read it, it is inbound content like a tool result, and substitution covers it the way Part 5 describes: the list is the session's, and `surrogateKey` keeps stand-ins stable. The ledger keeps real values, which is the same thing the stored user messages already do. If no cloud model can read it, nothing is needed.
- **Memory text being written.** A token or a password in `memory.ledger.jsonl` is the case level 4 exists for: it is usable the moment it is read, and a file is a long time to keep it. Running the text of an insert or a replace through the engine and refusing when a level 4 value is found should work with what exists today. The verdict lists what it found in `substitutions`, and `memory::LevelOf` says which are level 4. That has not been tried in the extension, and what the model is told when a write is refused is the owner's to decide.

`memory::MemoryGuard` and `PrivacyStore` (`curblane/memory.h`) are written for a memory that lives somewhere else, in a cloud memory service, where the cloud sees only tags. The ledger is local, so they are probably the wrong fit unless memory is later synced out.

## What it would take

1. Move the pin past `v0.4.0-WebExtension` (Part 5, [upgrading.md](upgrading.md)). None of the above exists in it.
2. `contextual::RegisterTypes()` at startup, and `"types": ["+pl3"]` in the per-run policy.
3. A local-model function with a cache, and `guard.SetEntityRecogniser(contextual::MakeRecogniser(fn))`, behind a setting so it can be off.
4. The Part 5 items: the list per session, `substitute`, `model` and `origin` on every context, the UI swap.
5. A level 4 check on memory writes, if the owner wants one.

The reverse proxy is separate and optional. `Session` is not needed for any of this. Part 5 keeps the list in `api_server` per ACP session and passes it in `CheckContext::substitutions`. `Session` would take over some of the turn tallies the loop keeps by hand, which is a refactor the owner can choose separately.

Once cloud backends exist in the extension (today all three are local), the points above about keeping the recogniser local matter more.
