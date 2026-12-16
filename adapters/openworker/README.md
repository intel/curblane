# Curblane hooks for the OpenWorker Harness SDK

Design, measured results and the facts about OpenWorker's hooks: [docs/integrations/openworker-harness.md](../../docs/integrations/openworker-harness.md).
Pinned to `@openworkerai/harness-sdk` 0.1.0-beta.5. Run the tests with `npm test` (node 20.3 or newer, no dependencies).

| File | What it gives you |
|---|---|
| `curblane_hooks.mjs` | `createCurblaneHooks`, the four blocking hooks. Also `approvalAdvice`, `wrapUntrusted`, `fetchSystemNote`, `providerToCurblaneConfig`. |
| `curblane_kit.mjs` | What an application needs around them. `checkReady`, `sendGuarded` and `resumeAfterOutage` for the case where curblane is down. `runState` to tell a parked run from a run waiting for a person. `codingToolMeta` for the harness's own tools. `wrapTool` and `instructionsWithNote` for untrusted output. |
| `policies/shell-ask.json` | Shell rules for `coding.run_shell` and `coding.process_start`. Anything that is not read-only goes to a person on every turn (`shellApproval: "always"`). Same as `guardrail-policy.json`. |
| `policies/shell-default.json` | The same rules without `shellApproval`. Commands are only asked about on a turn where something suspicious came in, so `rm -rf ~` on a clean turn passes. Fewer prompts, less cover. |
| `policies/hardened.json` | What happens when a check cannot answer: `failMode: closed`, a block when the entity service is down, and provenance on `block`. Merge it onto another policy (`--policy` twice). [docs/hardening.md](../../docs/hardening.md) |
| `policies/pii-all.json` | Personal data and secrets on every inbound and outbound text: all types and packs (`+all`) and the credential scanner. On the project's PII suite this found 527 of 527 with no false alarms in 189 lookalikes. Try it on your own text first. |

Copy the profile you want into the policy folder you give `curblane-server --policy`, named `guardrail-policy.json`.

`createCurblaneHooks({ applyReplacement: true })` is for an OpenWorker host where hooks can return replacement text ([kenchris/openworker#1](https://github.com/kenchris/openworker/pull/1)). A `modify` or `escalate` verdict that carries a `replacement` then becomes a replace, so only the injected passage is removed. It is off by default, because a stock host parks the run when a hook returns a replacement. A block is never turned into a replace, and tool calls stay allow or block.

When curblane is down, `session.send` throws before the message, and after it the run parks with a `safety` interruption. Use `sendGuarded` for the first case and `resumeAfterOutage` for the second. Resuming runs the checks again and does not approve anything.
