# Using Curblane from TypeScript

Many agent harnesses are written in JavaScript or TypeScript (OpenClaw and its plugins, Node-based coding agents, browser-side agents with a Node backend). They use the HTTP sidecar pattern: `curblane-server` runs next to the harness and the harness makes a `fetch` call at each hook. This page shows the calls with types, a three-call agent loop, and what to do with each answer.

The code is in [`examples/typescript/`](../../examples/typescript/):

| File | What it is |
|---|---|
| `curblane.ts` | A client with no dependencies: `check`, `wrap` and `decide`, the request and response types, and a `CurblaneError` for every failure. |
| `agent-loop.ts` | A runnable example: screen what the agent reads, gate a tool call with a person answering the escalation, check the final answer. |
| `curblane.test.ts` | Tests against a fake server (`node --test`). They run under `ctest` as `examples-typescript` when Node is 22.18 or later. |

Node 22.18 or later runs the `.ts` files as they are, because it strips the types. For an older Node, or a bundler, compile them like any other TypeScript. `npm install` and `npm run typecheck` in that folder check them with `tsc`.

## Run it

```bash
echo "my-token" > token.txt
curblane-server --port 8731 --policy adapters/openclaw/guardrail-policy.json --token-file token.txt

CURBLANE_TOKEN=my-token node examples/typescript/agent-loop.ts
```

The policy asks about every shell command that is not read-only. The output shows a page with an injected instruction coming back with that passage removed and the rest wrapped as untrusted, `ls -la` passing, `git push origin main` stopping for a person, and an email address in the answer replaced by `{EMAIL_1}`.

## The three calls

```ts
import { Curblane } from './curblane.ts';

const guard = new Curblane({ url: 'http://127.0.0.1:8731', token: process.env.CURBLANE_TOKEN });
const conversationId = crypto.randomUUID();   // one per conversation: the server keeps the turn's state

// 1. What the agent read
const v = await guard.check('inbound', { segment_text: page, source: 'tool:web-fetch' }, { conversationId });

// 2. What the agent wants to do
const call = await guard.check('tool_call', { tool_name: 'exec', args: { command: 'git push origin main' } }, { conversationId });

// 3. What the agent says
const out = await guard.check('outbound', { answer_text: answer }, { conversationId });
```

Give every call of one conversation the same `conversationId`. The server then knows that untrusted content came in earlier in the turn, and a tool call that follows it is gated harder. Without one, each call is judged alone, unless you pass the turn's flags (`turn_had_suspicious`, `turn_had_untrusted`) yourself.

## What to do with a verdict

| `action` | At `inbound` | At `tool_call` | At `outbound` |
|---|---|---|---|
| `pass` | Use the text. | Run the call. | Send the answer. |
| `modify` | Use `replacement`: only the injected passage or the personal data is changed. | Run the call with `JSON.parse(replacement)` as its arguments. | Send `replacement`. |
| `flag` | Use the text. The conversation is now suspicious. | Run the call and keep `annotations` in your log. | Send the answer. |
| `block` | Keep it out of the context. | Refuse the call. | Send `replacement`, or refuse. |
| `escalate` | `replacement` has the injected passage removed. Use that, or ask a person. | Ask a person (next section). | Hold the answer for a person, or send `replacement`. |

Wrap what you keep from `inbound` with `guard.wrap(text, source)`. It marks the text as data, and `system_note` is a sentence to add to the system prompt once.

## Asking a person

An `escalate` on a tool call comes with `reason`, which says why in a sentence ("`exec` would run a command that is egress: git push: sends commits to a remote"), and `approval_options`, the answers to offer. Show them in your own prompt, then report what the person chose:

```ts
if (call.action === 'escalate') {
  const choice = await showPrompt(call.reason, call.approval_options ?? []);   // your UI; returns an option or 'denied'
  await guard.decide({ conversationId, toolName: 'exec', args, option: choice });
  if (choice !== 'denied' && choice.decision === 'approved') runIt();
}
```

The options are the ones a VS Code terminal prompt offers: allow once, allow this exact command, allow `git push …` for the conversation, allow every command of one class, each also as an "always" that carries a `policy` fragment for you to save. [rest-api.md](../rest-api.md#2b-post-v1guardrailsdecision) lists them all. Pass the chosen option back to `decide` unchanged. Curblane then does not ask again for what the person allowed, and a refusal sticks.

The server accepts an approval only when it was started with `--token-file`, and the client sends that token. Without a token it answers 403, so the agent being screened cannot approve its own calls.

## When Curblane is down

Every method throws `CurblaneError`, with a `status` when the server answered. Decide per hook what an outage means:

```ts
try {
  verdict = await guard.check('tool_call', ctx, { conversationId });
} catch (e) {
  if (!(e instanceof CurblaneError)) throw e;
  return refuse('the guardrail is unreachable');   // a consequential call: refuse
}
```

For a hook that only screens text, letting it through and logging the error may be the better choice. The client has a 5 second timeout by default (`timeoutMs`).

## Hooks that must be synchronous

Some harness hooks cannot await. [`adapters/openclaw/curblane-client.mjs`](../../adapters/openclaw/curblane-client.mjs) has a `SyncCurblaneClient` for them, which runs the call on a worker thread and waits with `Atomics.wait`. Use it only where a hook is documented as synchronous, and keep its timeout short. The OpenClaw plugin in the same folder, with its hooks and its policy, is described in [openclaw-plugin.md](openclaw-plugin.md).

## The other endpoints

`check`, `wrap` and `decide` cover the loop. The full request and response schemas, the response headers and the error codes are in [rest-api.md](../rest-api.md).
