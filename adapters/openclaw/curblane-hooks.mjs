// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// OpenClaw hook handlers that call curblane. No dependency on OpenClaw itself: the entry file (index.mjs) registers these with
// api.on(...), and the tests call them directly. See docs/integrations/openclaw-plugin.md for why each hook is used the way it is.
//
//   before_tool_call      -> a tool_call check. The one hook that can block, rewrite the parameters and ask a person.
//   message_sending       -> a model_output check on outgoing text.
//   tool_result_persist  -> a tool_result check, OFF by default: the hook is synchronous, and OpenClaw's documentation does not say
//                           whether a rewrite there reaches the model. Turn it on (screenToolResults) only after testing that.
//
// What this does not do: put stand-ins in what the model sees (no hook is documented that rewrites the prompt text), and restore
// real values (that needs the per-conversation list and a prompt hook). Both are in the guide, with what to check first.

/** The tool kinds curblane's tool-gate and destructive checks use. Anything not listed is sent without one. */
const DEFAULT_TOOL_KINDS = { exec: 'execute', bash: 'execute', shell: 'execute', apply_patch: 'write', write: 'write', edit: 'write', read: 'read' };

export const DEFAULTS = {
  // What a curblane outage means, per hook. before_tool_call is always closed: the host blocks on a throw anyway, and this says so.
  messageSendingOnError: 'cancel',   // 'cancel' | 'pass'
  toolResultOnError: 'block',        // 'block' | 'pass'
  screenToolResults: false,
  onOutboundBlock: 'stub',           // 'stub' (send curblane's safe stub) | 'cancel'
  flagAsApproval: false,             // a `flag` on a tool call becomes a question to a person
  allowAlways: false,                // offer "allow always" on an escalated call. Off: it is a standing permission for one judged call
  approvalTimeoutMs: 60_000,
  toolKinds: DEFAULT_TOOL_KINDS,
  profiles: {},                      // { owner: <policy>, guest: <policy> } picked from ctx.requester.senderIsOwner; a partial curblane policy
};

const MAX_DESCRIPTION = 600;

export function conversationId(ctx) {
  const id = ctx?.sessionKey ?? ctx?.sessionId;
  return id ? `openclaw:${id}` : undefined;
}

/** The policy override for the person who asked, from what the host proved. A missing field is unproven, not false, so it gets the stricter profile. */
export function profileFor(ctx, profiles) {
  if (!profiles || !Object.keys(profiles).length) return undefined;
  const r = ctx?.requester;
  if (r?.senderIsOwner === true && profiles.owner !== undefined) return profiles.owner;
  return profiles.guest ?? profiles.default;
}

/** Curblane's `reason` is free text for a person; clip it for a field with a size. */
const clip = (s, n = MAX_DESCRIPTION) => (s && s.length > n ? s.slice(0, n - 1) + '…' : s ?? '');

function argsFrom(verdict) {
  if (verdict.restored_args && typeof verdict.restored_args === 'object') return verdict.restored_args;
  if (typeof verdict.replacement === 'string') {
    try {
      const v = JSON.parse(verdict.replacement);
      if (v && typeof v === 'object' && !Array.isArray(v)) return v;
    } catch { /* falls through */ }
  }
  return undefined;
}

/** curblane's verdict for a tool call -> what before_tool_call returns. Pure, so it is tested without a host. */
export function toolCallResult(verdict, { toolName, kind, cfg, onApproval }) {
  switch (verdict.action) {
    case 'pass':
      return undefined;
    case 'flag':
      if (!cfg.flagAsApproval) return undefined;
      return approval(verdict, { toolName, kind, cfg, onApproval, severity: 'warning' });
    case 'modify': {
      const params = argsFrom(verdict);
      // A modify whose new arguments cannot be read must not run the original: fail closed.
      return params ? { params } : { block: true, blockReason: 'curblane changed this call but its new arguments could not be read' };
    }
    case 'escalate':
      return approval(verdict, { toolName, kind, cfg, onApproval, severity: kind === 'execute' ? 'critical' : 'warning' });
    case 'block':
    default:   // an action this plugin does not know is not a pass
      return { block: true, blockReason: clip(verdict.reason || 'blocked by curblane', 300) };
  }
}

function approval(verdict, { toolName, kind, cfg, onApproval, severity }) {
  const r = {
    title: `Curblane: ${toolName}`,
    description: clip(verdict.reason || 'This call needs approval.'),
    severity,
    timeoutMs: cfg.approvalTimeoutMs,
    allowedDecisions: cfg.allowAlways ? ['allow-once', 'allow-always', 'deny'] : ['allow-once', 'deny'],
  };
  if (onApproval) r.onResolution = (decision) => onApproval({ toolName, kind, decision, check: verdict.check_id });
  return { requireApproval: r };
}

// --- tool results: the message text, in the shapes an agent message is likely to have. OpenClaw's documentation does not give the shape, so
// --- this is the one place to adapt (and the first thing to check) if a version differs.
export function messageText(message) {
  const c = message?.content;
  if (typeof c === 'string') return c;
  if (Array.isArray(c)) {
    const texts = c.filter((b) => b && b.type === 'text' && typeof b.text === 'string').map((b) => b.text);
    return texts.length ? texts.join('\n') : undefined;
  }
  return undefined;
}

export function withMessageText(message, text) {
  const c = message.content;
  if (typeof c === 'string') return { ...message, content: text };
  if (Array.isArray(c)) return { ...message, content: [{ type: 'text', text }] };
  return { ...message, content: text };
}

// Input that OpenClaw produced itself. Any other provenance, including one we have never heard of, is screened.
const INTERNAL_PROVENANCE = ['inter_session', 'internal_system'];

export function createHooks({ client, syncClient, config = {}, log = () => {} }) {
  const cfg = { ...DEFAULTS, ...config, toolKinds: { ...DEFAULTS.toolKinds, ...(config.toolKinds || {}) } };

  async function beforeAgentRun(event, ctx) {
    const provenance = ctx?.inputProvenance?.kind;
    if ((ctx?.trigger && ctx.trigger !== 'user') || INTERNAL_PROVENANCE.includes(provenance)) {
      log('info', 'user_input check skipped for non-user run', { trigger: ctx?.trigger, provenance });
      return undefined;
    }

    const prompt = event?.prompt;
    if (typeof prompt !== 'string') {
      return { outcome: 'block', reason: 'Curblane could not inspect the incoming message.' };
    }

    // TODO: Refine this owner/guest split using verified group membership and channel roles.
    // The rest of the plugin reads the owner flag from ctx.requester, so look there first.
    const isOwner = (ctx?.requester?.senderIsOwner ?? event.senderIsOwner) === true;
    const source = isOwner ? 'user' : 'channel';
    const trust = isOwner ? 'trusted' : 'untrusted';
    let verdict;
    try {
      verdict = await client.check(
        {
          stage: 'user_input',
          context: { segment_text: prompt, source, trust },
          conversationId: conversationId(ctx),
        },
        { signal: ctx?.abortSignal },
      );
    } catch (err) {
      log('error', 'curblane check failed on before_agent_run', { err: err?.name ?? 'Error' });
      return { outcome: 'block', reason: 'Curblane could not inspect the incoming message.' };
    }

    const advisoryFlag = verdict.action === 'flag' && verdict.advisory === true;
    const allowed = verdict.failed !== true && (verdict.action === 'pass' || advisoryFlag);
    log('info', 'user_input', { action: verdict.action, check: verdict.check_id, allowed });
    return allowed
      ? { outcome: 'pass' }
      : { outcome: 'block', reason: 'Curblane blocked or could not inspect the incoming message.' };
  }

  async function beforeToolCall(event, ctx) {
    const kind = event.toolKind === 'code_mode_exec' ? 'execute' : cfg.toolKinds[event.toolName];
    const context = { tool_name: event.toolName, args: event.params ?? {} };
    if (kind) context.tool_kind = kind;
    let verdict;
    try {
      verdict = await client.check(
        { stage: 'tool_call', context, conversationId: conversationId(ctx), policy: profileFor(ctx, cfg.profiles) },
        { signal: ctx?.abortSignal });
    } catch (err) {
      log('error', 'curblane check failed on before_tool_call; blocking the call', { tool: event.toolName, err: String(err.message) });
      return { block: true, blockReason: 'the safety check was unavailable' };
    }
    log('info', 'tool_call', { tool: event.toolName, action: verdict.action, check: verdict.check_id });
    return toolCallResult(verdict, {
      toolName: event.toolName,
      kind,
      cfg,
      onApproval: async ({ decision, ...details }) => {
        const approved = decision === 'allow-once' || decision === 'allow-always';
        if (!approved && decision !== 'deny') {
          log('info', 'approval outcome not reported', { ...details, decision, check: verdict.check_id });
          return;
        }
        const id = conversationId(ctx);
        if (!id) {
          log('error', 'could not report approval without a conversation id', { tool: event.toolName, check: verdict.check_id });
          return;
        }
        // The older `scope` shorthand: curblane keeps no saved rules, so allow-always only covers this exact call for the conversation.
        const option = { scope: decision === 'allow-always' ? 'exact' : 'once' };
        try {
          await client.decide({
            conversationId: id,
            toolName: event.toolName,
            args: event.params ?? {},
            decision: approved ? 'approved' : 'denied',
            option,
          });
          log('info', 'approval outcome reported', { ...details, decision, check: verdict.check_id });
        } catch (err) {
          log('error', 'failed to report approval outcome', { tool: event.toolName, decision, check: verdict.check_id, err: err?.name ?? 'Error' });
        }
      },
    });
  }

  async function messageSending(event, ctx) {
    let verdict;
    try {
      verdict = await client.check({ stage: 'model_output', context: { answer_text: event.content }, conversationId: conversationId(ctx) });
    } catch (err) {
      log('error', 'curblane check failed on message_sending', { err: String(err.message) });
      return cfg.messageSendingOnError === 'pass' ? undefined : { cancel: true, cancelReason: 'the safety check was unavailable' };
    }
    log('info', 'model_output', { action: verdict.action, check: verdict.check_id });
    switch (verdict.action) {
      case 'pass':
      case 'flag':
        return undefined;
      case 'modify':
        return typeof verdict.replacement === 'string' ? { content: verdict.replacement } : { cancel: true, cancelReason: 'the replacement was missing' };
      default:   // block, escalate (a send cannot wait for a person), or an action this plugin does not know
        if (cfg.onOutboundBlock === 'stub' && typeof verdict.replacement === 'string' && verdict.replacement) return { content: verdict.replacement };
        return { cancel: true, cancelReason: clip(verdict.reason || 'blocked by curblane', 300) };
    }
  }

  // Synchronous on purpose: OpenClaw ignores an async result from this hook.
  function toolResultPersist(event, ctx) {
    if (!cfg.screenToolResults || !syncClient) return undefined;
    const text = messageText(event.message);
    if (text === undefined || text === '') return undefined;
    const fail = () => (cfg.toolResultOnError === 'pass' ? undefined : { message: withMessageText(event.message, '[tool result withheld: the safety check was unavailable]') });
    let verdict;
    try {
      verdict = syncClient.check({
        stage: 'tool_result',
        context: { segment_text: text, source: `tool:${event.toolName ?? ctx?.toolName ?? 'unknown'}`, trust: 'untrusted' },
        conversationId: conversationId(ctx),
      });
    } catch (err) {
      log('error', 'curblane check failed on tool_result_persist', { err: String(err.message) });
      return fail();
    }
    log('info', 'tool_result', { tool: event.toolName, action: verdict.action, check: verdict.check_id });
    switch (verdict.action) {
      case 'pass':
      case 'flag':
        return undefined;
      case 'modify':
      case 'block':
      case 'escalate':   // a result cannot wait for a person either: curblane's stub or replacement stands in
        return typeof verdict.replacement === 'string' ? { message: withMessageText(event.message, verdict.replacement) } : fail();
      default:
        return fail();
    }
  }

  return { beforeAgentRun, beforeToolCall, messageSending, toolResultPersist, cfg };
}
