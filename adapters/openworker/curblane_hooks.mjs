// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Blocking hooks for the OpenWorker Harness SDK that screen with a curblane server.
// Design and the facts it rests on: docs/integrations/openworker-harness.md.
//
//   import { Harness, hook } from "@openworkerai/harness-sdk";
//   import { createCurblaneHooks } from "./curblane_hooks.mjs";
//   const guard = createCurblaneHooks({ hook, url: "http://127.0.0.1:8731" });
//   const harness = await Harness.start({ hooks: guard.hooks, ... });
//
// What a hook can do is allow or block, nothing else. So a curblane `modify` verdict cannot be applied
// here (it is turned into a block), and `escalate` is a block as well. Answering an escalation with a
// person is the job of the approval loop (see approvalAdvice below), not of a hook.
//
// A curblane server that cannot be reached, answers late or answers badly makes the hook throw. The
// harness treats a throwing hook as an unavailable check, parks the run, and waits for resumeSafety().
import { createHash } from "node:crypto";

const MAX_TEXT = 128000; // the harness refuses to check more than this many bytes; see the doc

/** OpenWorker tool name -> curblane tool_kind. Unknown names are left out (curblane then treats it as unclassified). */
export function defaultToolKind(name = "") {
  const n = String(name).split(".").pop();
  if (/^(run_shell|process_start)$/.test(n)) return "execute";
  if (/^(write_file|edit_file|apply_patch|process_stop)$/.test(n)) return "write";
  if (/^(read_file|list_files|search_files|git_status|git_diff|git_log|process_status|process_logs)$/.test(n)) return "read";
  return undefined;
}

/** The text parts of a tool result. The harness hands afterTool the whole result as JSON. */
export function toolResultText(text) {
  try {
    const value = JSON.parse(text);
    const parts = Array.isArray(value?.content) ? value.content.filter((p) => typeof p?.text === "string").map((p) => p.text) : [];
    if (parts.length) return parts.join("\n");
    if (typeof value === "string") return value;
  } catch {
    /* not JSON: screen it as it is */
  }
  return text;
}

/** Puts replacement text back into a tool result's JSON, in place of its text parts. Other parts are kept. */
export function rebuildToolResult(originalText, replacement) {
  try {
    const value = JSON.parse(originalText);
    if (Array.isArray(value?.content)) {
      let placed = false;
      const content = [];
      for (const part of value.content) {
        if (typeof part?.text === "string") {
          if (!placed) { content.push({ ...part, text: replacement }); placed = true; }
        } else content.push(part);
      }
      if (placed) return JSON.stringify({ ...value, content });
    }
    if (typeof value === "string") return JSON.stringify(replacement);
  } catch {
    /* not JSON: the replacement is the whole text */
  }
  return replacement;
}

function safeCode(verdict) {
  const id = String(verdict.reason_code || verdict.check_id || "policy").replace(/[^A-Za-z0-9._-]/g, "_");
  return `CURBLANE_${id}`.slice(0, 128);
}

/**
 * Turns a curblane verdict into the hook's decision. `stage` names the point of the loop.
 * `askPerson`: a tool call curblane escalates is allowed through, because the agent's approval step (mode "always" or
 * "auto") will put it to a person next. Only turn it on for agents whose approvals are not "never".
 */
export function decide(verdict, stage, { askPerson = false, applyReplacement = false, original } = {}) {
  const action = verdict?.action;
  if (action === "pass" || action === "flag") return { action: "allow" };
  // A host that lets hooks return replacement text (OpenWorker change: hooks can replace) can use curblane's own
  // redaction, which removes only the passage that was found. Never for tool calls: a changed call is not the call the model asked for.
  if (applyReplacement && stage !== "tool_call" && (action === "modify" || action === "escalate") && typeof verdict.replacement === "string") {
    return { action: "replace", text: stage === "tool_result" ? rebuildToolResult(original, verdict.replacement) : verdict.replacement };
  }
  if (action === "escalate" && stage === "tool_call" && askPerson) return { action: "allow" };
  if (action === "block" || action === "escalate" || action === "modify") {
    const what = action === "modify" ? "needed a rewrite" : action === "escalate" ? "needs a person's decision" : "was refused";
    // Do not repeat the verdict's reason to the model: it can name what was found.
    return {
      action: "block",
      code: safeCode(verdict),
      feedbackToModel: `This ${stage.replace("_", " ")} ${what} under the security policy (${verdict.check_id || "policy"}). Choose a safer alternative.`,
    };
  }
  throw new Error(`curblane returned an unknown verdict: ${String(action)}`);
}

export function createCurblaneHooks(options) {
  const {
    hook,
    url = "http://127.0.0.1:8731",
    token,
    timeoutMs = 8000,
    toolKind = defaultToolKind,
    /** (agentName) => policy override for this agent: "strict", "off" or a partial policy object. */
    policyFor = () => undefined,
    /** (toolName, args) => extra curblane tool_call context (e.g. tool_provenance, tool_annotations). */
    toolMeta = () => undefined,
    /** where the working model runs: "local" or "cloud", sent so pii.exempt and restore rules can use it. */
    model,
    /** called for every check that is not a plain pass: ({ sessionId, turnId, callId, stage, tool, verdict }) */
    onVerdict = () => {},
    /** which tools afterTool covers. Empty means every tool. Results over 128000 bytes cannot be checked. */
    resultTools = [],
    /** let an escalated tool call reach OpenWorker's approval step (see `decide`). Blocks stay blocks. */
    escalateToApproval = false,
    /** the host lets hooks return replacement text: apply curblane's redaction instead of blocking. Needs the OpenWorker change. */
    applyReplacement = false,
    fetchImpl = fetch,
    cacheSize = 2000,
  } = options;
  if (typeof hook?.beforeTool !== "function") throw new Error("createCurblaneHooks needs the SDK's `hook`");

  const cache = new Map();
  const verdictLog = [];
  const remember = (key, value) => {
    cache.set(key, value);
    if (cache.size > cacheSize) cache.delete(cache.keys().next().value);
  };

  async function check(context, stage, body) {
    const original = context.text;
    const agent = context.context?.agent;
    const policy = policyFor(agent);
    const payload = { stage, conversation_id: context.sessionId, context: body, ...(policy ? { policy } : {}) };
    const key = createHash("sha256")
      .update(JSON.stringify([context.sessionId, context.callId ?? null, stage, body]))
      .digest("hex");
    // The harness can call a blocking hook again (reconnect, revalidation, a second pass before dispatch).
    // Answer the same way and do not count the content twice in curblane's turn state.
    if (cache.has(key)) return cache.get(key);
    const signal = context.signal ? AbortSignal.any([context.signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
    const response = await fetchImpl(`${url}/v1/guardrails/check`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(payload),
      signal,
    });
    if (!response.ok) throw new Error(`curblane answered ${response.status}`);
    const answer = await response.json();
    if (answer?.verdict?.failed === true && answer.verdict.action !== "block") {
      // A check could not do its job and the server chose to let it through. Fail closed here: this hook
      // is a required check, so an unavailable one must park the run.
      throw new Error("a curblane check could not run");
    }
    const verdict = answer.verdict;
    if (!verdict || typeof verdict.action !== "string") throw new Error("curblane returned no verdict");
    const entry = { verdict, decision: decide(verdict, stage, { askPerson: escalateToApproval, applyReplacement, original }) };
    remember(key, entry);
    if (verdict.action !== "pass") {
      const record = { sessionId: context.sessionId, turnId: context.turnId, callId: context.callId, stage, tool: context.tool, verdict };
      verdictLog.push(record);
      try {
        onVerdict(record);
      } catch {
        /* an observer must not decide anything */
      }
    }
    return entry;
  }

  const tooBig = (context) => context.text && Buffer.byteLength(context.text) > MAX_TEXT;

  const hooks = [
    hook.beforeInput({
      name: "curblane-user-input",
      run: async (context) => (await check(context, "user_input", { segment_text: context.text, source: "user", trust: "trusted", ...(model ? { model } : {}) })).decision,
    }),
    hook.beforeTool({
      name: "curblane-tool-call",
      run: async (context) => {
        const kind = toolKind(context.tool);
        const extra = toolMeta(context.tool, context.arguments ?? {});
        const body = {
          tool_name: context.tool,
          args: context.arguments ?? {},
          ...(kind ? { tool_kind: kind } : {}),
          ...(model ? { model } : {}),
          ...(extra && typeof extra === "object" ? extra : {}),
        };
        return (await check(context, "tool_call", body)).decision;
      },
    }),
    hook.afterTool({
      name: "curblane-tool-result",
      tools: resultTools,
      run: async (context) => {
        if (tooBig(context)) throw new Error("tool result too large to screen");
        const body = { segment_text: toolResultText(context.text), source: `tool:${context.tool ?? "unknown"}`, trust: "untrusted", ...(model ? { model } : {}) };
        return (await check(context, "tool_result", body)).decision;
      },
    }),
    hook.beforeOutput({
      name: "curblane-model-output",
      run: async (context) => (await check(context, "model_output", { answer_text: context.text, ...(model ? { model } : {}) })).decision,
    }),
  ];

  return { hooks, verdictLog, cache };
}

/**
 * For the approval loop. Given an approval interruption (`{ tool, qualified_name, arguments }`), ask curblane
 * and say what to show the person. It never approves: the caller answers `deny` when `deny` is true and
 * otherwise puts `reason` next to the request and lets the person decide.
 *
 * Pass the same `toolKind` and `toolMeta` as the hooks got. Without the tool's annotations curblane sees a call it knows
 * nothing about, and can say `pass` for a call the hook escalated.
 */
export async function approvalAdvice({ url = "http://127.0.0.1:8731", token, toolKind = defaultToolKind, toolMeta = () => undefined, fetchImpl = fetch, timeoutMs = 8000 }, interruption, conversationId) {
  const tool = interruption.qualified_name || interruption.tool;
  const kind = toolKind(tool);
  const extra = toolMeta(tool, interruption.arguments ?? {});
  const response = await fetchImpl(`${url}/v1/guardrails/check`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify({ stage: "tool_call", conversation_id: conversationId, context: { tool_name: tool, args: interruption.arguments ?? {}, ...(kind ? { tool_kind: kind } : {}), ...(extra && typeof extra === "object" ? extra : {}) } }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`curblane answered ${response.status}`);
  const { verdict } = await response.json();
  return { deny: verdict.action === "block", reason: verdict.reason ?? null, action: verdict.action, check_id: verdict.check_id ?? null };
}

/**
 * Wraps untrusted text in curblane's `<untrusted_content source="...">` tags. A hook cannot change a tool result (it can only
 * allow or block), so this is for tools the application registers itself: call it on the output inside `execute`.
 * Returns `{ text, wrapped, systemNote }`. Tools the harness provides (`coding.*`) cannot be wrapped this way.
 */
export async function wrapUntrusted({ url = "http://127.0.0.1:8731", token, fetchImpl = fetch, timeoutMs = 8000 }, text, source) {
  const response = await fetchImpl(`${url}/v1/guardrails/wrap`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify({ text, source, trust: "untrusted" }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`curblane answered ${response.status}`);
  const answer = await response.json();
  if (typeof answer.text !== "string") throw new Error("curblane returned no wrapped text");
  return { text: answer.text, wrapped: answer.wrapped === true, systemNote: answer.system_note ?? "" };
}

/**
 * The sentence that tells the model what the tags mean. Curblane says it belongs in the agent's root system prompt, once,
 * whenever tool output is wrapped. Put it in the agent's `instructions`, which are fixed when the agent is created, so
 * fetch it before `createAgent`: `instructions: \`${base}\n\n${await fetchSystemNote({ url })}\``.
 */
export async function fetchSystemNote(options = {}) {
  return (await wrapUntrusted(options, "x", "tool:probe")).systemNote;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Derive curblane's `model` locality ("local" | "cloud") and `--semantic-*` / server-config
 * settings from an OpenWorker `ModelProvider` registration without ever embedding a raw secret.
 *
 * Where the model runs is the operator's word. A provider that says so (`local: true` or `local: false`) is believed.
 * Without that the host name is all there is to go on, and a loopback address is not proof: a local gateway or an SSH
 * tunnel can forward to a cloud model, and a `pii.exempt` rule would then hand it the original values. So the guess is
 * reported (`localitySource: "inferred"`, with a `warning`), and `{ inferLocal: false }` turns it off: an undeclared
 * provider is then `cloud`, which only ever redacts more.
 */
export function providerToCurblaneConfig(provider, modelName, { inferLocal = true } = {}) {
  if (!provider || typeof provider !== "object") throw new Error("providerToCurblaneConfig needs a ModelProvider object");
  const baseUrl = provider.baseUrl ?? "";
  const declared = typeof provider.local === "boolean";
  let isLocal = false;
  if (declared) {
    isLocal = provider.local;
  } else if (inferLocal && baseUrl) {
    try {
      isLocal = LOOPBACK_HOSTS.has(new URL(baseUrl).hostname.toLowerCase());
    } catch {
      isLocal = false;
    }
  }
  const model = isLocal ? "local" : "cloud";
  const locality = {
    localitySource: declared ? "declared" : isLocal ? "inferred" : "default",
    ...(!declared && isLocal
      ? { warning: "locality was guessed from a loopback address: declare `local: true` on the provider if the model really runs on this machine, because a local proxy can forward to a cloud model" }
      : {}),
  };
  const api = provider.api ?? "chat-completions";
  if (api !== "chat-completions") {
    return {
      model,
      ...locality,
      compatible: false,
      reason: `curblane-server speaks chat-completions, not ${api}`,
      semantic: null,
    };
  }
  const tokenEnv = provider.credentials?.apiKeyEnv;
  const semantic = {
    url: baseUrl,
    model: modelName,
    family: "generic",
    ...(tokenEnv ? { token: { env: tokenEnv } } : {}),  // the key curblane-server reads: models.semantic.token = { env } (server-config.md)
  };
  return {
    model,
    ...locality,
    compatible: Boolean(baseUrl && modelName),
    semantic,
    ...(provider.auth || provider.credentials?.apiKey ? { note: "Pass in-memory or auth tokens via --semantic-token / token_file, never in config." } : {}),
  };
}
