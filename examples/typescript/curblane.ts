// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// A typed client for curblane-server (docs/rest-api.md), with no dependencies. Node 22.18 or later runs it as it is (type
// stripping); for older Node or a bundler, compile it with tsc or esbuild like any other TypeScript file.
//
//   const guard = new Curblane({ url: 'http://127.0.0.1:8731', token: process.env.CURBLANE_TOKEN });
//   const verdict = await guard.check('inbound', { segment_text: page, source: 'tool:web-fetch' }, { conversationId });
//
// Every method throws CurblaneError on a transport failure, a status other than 200 or an answer that is not a verdict.
// What an outage means is the caller's decision: a hook that guards a consequential call usually refuses, one that screens
// a reply may let it through.

export type Checkpoint = 'inbound' | 'tool_call' | 'outbound';
export type Action = 'pass' | 'modify' | 'flag' | 'block' | 'escalate';

/** One answer a person may give to an escalated call, as the verdict offers it. Hand the chosen one back to `decide` unchanged. */
export interface ApprovalOption {
  id: string;                                    // "allow-once", "allow-prefix", "deny", ...
  decision: 'approved' | 'denied';
  kind: 'once' | 'exact' | 'prefix' | 'class';
  scope: 'once' | 'conversation' | 'always';     // "always": save `policy` in the host's own settings
  label: string;                                 // for the prompt, e.g. "Allow `git push …` in this conversation"
  description?: string;
  primary?: boolean;                             // the default button
  rules?: unknown[];
  policy?: unknown;
}

export interface Substitution {
  type: string;
  original: string;
  surrogate: string;
  caveats?: { code: string; text: string }[];
}

export interface Verdict {
  action: Action;
  reason?: string;                  // for the person deciding (omitted on pass)
  reason_code?: string;             // check_id in lower-case letters, digits and underscores
  check_id?: string;
  replacement?: string;             // modify, block: the text or the tool arguments (as JSON) to use instead
  annotations?: string[];
  approval_options?: ApprovalOption[];   // escalate on a tool call
  substitutions?: Substitution[];        // stand-ins put in the text, for the UI to show and restore
  restored_args?: Record<string, unknown>;
}

/** What a check looks at. `segment_text` for inbound, `tool_name` and `args` for tool_call, `answer_text` for outbound. */
export interface CheckContext {
  segment_text?: string;
  source?: string;                         // "user", "tool:web-fetch", "mcp:github", ...
  trust?: 'trusted' | 'untrusted';         // untrusted unless you say otherwise
  tool_name?: string;
  args?: Record<string, unknown>;
  origin?: string;                         // where the data came from, or where the call goes
  answer_text?: string;
  turn_had_suspicious?: boolean;           // filled in for you when a conversationId is given
  [field: string]: unknown;
}

export interface CurblaneOptions {
  url?: string;          // default http://127.0.0.1:8731
  token?: string;        // the server's --token-file (needed to report an approval)
  timeoutMs?: number;    // default 5000
}

export class CurblaneError extends Error {
  status: number | undefined;
  constructor(message: string, opts: { status?: number; cause?: unknown } = {}) {
    super(message, { cause: opts.cause });
    this.name = 'CurblaneError';
    this.status = opts.status;
  }
}

export class Curblane {
  readonly base: string;
  readonly token: string | undefined;
  readonly timeoutMs: number;

  constructor(opts: CurblaneOptions = {}) {
    this.base = (opts.url ?? 'http://127.0.0.1:8731').replace(/\/$/, '');
    this.token = opts.token;
    this.timeoutMs = opts.timeoutMs ?? 5000;
  }

  /** Screen content at one checkpoint. With a `conversationId` the server keeps the turn's state (untrusted so far, suspicious, size). */
  async check(checkpoint: Checkpoint, context: CheckContext, opts: { conversationId?: string; signal?: AbortSignal } = {}): Promise<Verdict> {
    const body: Record<string, unknown> = { checkpoint, context };
    if (opts.conversationId) body.conversation_id = opts.conversationId;
    const json = await this.post('/v1/guardrails/check', body, opts.signal);
    const verdict = (json as { verdict?: Verdict }).verdict;
    if (!verdict?.action) throw new CurblaneError('curblane answered 200 without a verdict', { status: 200 });
    return verdict;
  }

  /** Wrap untrusted text in `<untrusted_content>` tags. `system_note` is the sentence to add to the system prompt, once. */
  async wrap(text: string, source: string, opts: { signal?: AbortSignal } = {}): Promise<{ text: string; wrapped: boolean; system_note: string }> {
    return (await this.post('/v1/guardrails/wrap', { text, source }, opts.signal)) as { text: string; wrapped: boolean; system_note: string };
  }

  /**
   * Report what the person chose for an escalated tool call: one entry of the verdict's `approval_options`, or `'denied'`.
   * The server accepts an approval only when it was started with a token, so the agent it screens cannot approve its own calls.
   */
  async decide(args: { conversationId: string; toolName: string; args: Record<string, unknown>; option: ApprovalOption | 'denied' }): Promise<void> {
    const body: Record<string, unknown> = { conversation_id: args.conversationId, tool_name: args.toolName, args: args.args };
    if (args.option === 'denied') body.decision = 'denied';
    else { body.decision = args.option.decision; body.option = args.option; }
    await this.post('/v1/guardrails/decision', body);
  }

  private async post(path: string, body: unknown, signal?: AbortSignal): Promise<unknown> {
    const signals = [AbortSignal.timeout(this.timeoutMs)];
    if (signal) signals.push(signal);
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    let res: Response;
    let text: string;
    try {
      res = await fetch(this.base + path, { method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.any(signals) });
      text = await res.text();
    } catch (cause) {
      throw new CurblaneError(`curblane unreachable or timed out: ${(cause as Error)?.message ?? cause}`, { cause });
    }
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch (cause) {
      throw new CurblaneError(`curblane answered ${res.status} with a body that is not JSON`, { status: res.status, cause });
    }
    if (res.status !== 200) {
      const message = (json as { error?: { message?: string } })?.error?.message ?? text.slice(0, 200);
      throw new CurblaneError(`curblane answered ${res.status}: ${message}`, { status: res.status });
    }
    return json;
  }
}
