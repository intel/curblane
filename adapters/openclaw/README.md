# OpenClaw plugin (reference)

A small OpenClaw plugin that calls a `curblane-server`. It is a reference for the pattern in
[docs/integrations/openclaw-plugin.md](../../docs/integrations/openclaw-plugin.md), which says why each hook is used the way it is and what to check before relying on it.

| File | What it is |
|---|---|
| [`curblane-hooks.mjs`](curblane-hooks.mjs) | The handlers, as plain functions with no OpenClaw import: `before_tool_call` (a `tool_call` check; `escalate` becomes the host's approval request, never `allow-always` by default), `message_sending` (a `model_output` check; rewrite, stub or cancel), `tool_result_persist` (a `tool_result` check, **off by default**) |
| [`curblane-client.mjs`](curblane-client.mjs) | `CurblaneClient` (async, honours the host's abort signal and its own timeout) and `SyncCurblaneClient` (for a hook that must return synchronously: the call runs on a worker thread and the hook waits) |
| [`index.mjs`](index.mjs) | The entry: `definePluginEntry`, settings from `api.pluginConfig`, hooks registered with `api.on` |
| [`openclaw.plugin.json`](openclaw.plugin.json), [`package.json`](package.json) | The manifest and package, with the settings schema |
| [`guardrail-policy.json`](guardrail-policy.json) | A policy for `curblane-server --policy` that classifies OpenClaw's `exec` command and asks a person for everything that is not read-only |
| [`curblane-hooks.test.mjs`](curblane-hooks.test.mjs) | `node --test adapters/openclaw/curblane-hooks.test.mjs`: 21 tests, no OpenClaw and no dependencies (a stand-in server for the HTTP clients) |

```bash
./build/src/server/curblane-server --port 8731 --policy adapters/openclaw/guardrail-policy.json
node --test adapters/openclaw/curblane-hooks.test.mjs
```

## Status

- The hooks and the clients are tested, and were run against a real `curblane-server`: a card number in an outgoing message is redacted, an injection in a tool result is replaced, a destructive command asks, a read-only one passes.
- **It has not been loaded into an OpenClaw gateway.** The `before_tool_call` contract (event, context, result, approval) is from OpenClaw's documentation and is used as documented. The `message_sending` and `tool_result_persist` shapes are from OpenClaw's type definitions.
  The shape of the agent message inside `tool_result_persist` is not documented, so `messageText` and `withMessageText` read the common shapes (a string, or text blocks) and are the one place to adapt.
- It does not put stand-ins in what the model sees, or restore real values: no hook is documented that rewrites the prompt text, and substitution needs a per-conversation list. The guide says what that would take.
- Install it the way OpenClaw documents (`openclaw plugins install ...`, then `openclaw plugins inspect curblane --runtime --json`) and read the checklist at the end of the guide first.
