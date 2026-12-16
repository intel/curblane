// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Two small clients for curblane-server's POST /v1/guardrails/check, dependency-free (Node 22 or later).
//
//   CurblaneClient      async, for hooks that may be async (before_tool_call, message_sending). Honours an AbortSignal, such
//                       as the host's ctx.abortSignal, and a timeout of its own.
//   SyncCurblaneClient  for hooks that must return synchronously (tool_result_persist, before_message_write): the HTTP call
//                       runs on a worker thread and this thread waits for it with Atomics.wait. It blocks the run for as long
//                       as curblane takes, so use a short timeout, and only where a hook is documented as synchronous.
//
// Both throw CurblaneError on transport or contract failures. `check` expects a verdict; `decide` expects a recorded acknowledgement.
import { Worker } from 'node:worker_threads';

export class CurblaneError extends Error {
  constructor(message, { status, cause } = {}) {
    super(message, { cause });
    this.name = 'CurblaneError';
    this.status = status;
  }
}

export function resolveAuthToken(configToken, env = process.env) {
  if (typeof configToken === 'string' && configToken.length > 0) return configToken;
  return typeof env.CURBLANE_TOKEN === 'string' && env.CURBLANE_TOKEN.length > 0
    ? env.CURBLANE_TOKEN
    : undefined;
}

function requestBody({ stage, checkpoint, context, conversationId, policy }) {
  const body = { context };
  if (stage) body.stage = stage;
  if (checkpoint) body.checkpoint = checkpoint;
  if (conversationId) body.conversation_id = conversationId;
  if (policy !== undefined) body.policy = policy;
  return JSON.stringify(body);
}

function headers(token) {
  const h = { 'content-type': 'application/json' };
  if (token) h.authorization = `Bearer ${token}`;
  return h;
}

function verdictOf(status, text) {
  let json;
  try { json = JSON.parse(text); } catch (cause) { throw new CurblaneError(`curblane answered ${status} with a body that is not JSON`, { status, cause }); }
  if (status !== 200) throw new CurblaneError(`curblane answered ${status}: ${json?.error?.message ?? text.slice(0, 200)}`, { status });
  if (!json?.verdict?.action) throw new CurblaneError('curblane answered 200 without a verdict', { status });
  return json.verdict;
}

function recordedOf(status, text) {
  let json;
  try { json = JSON.parse(text); } catch (cause) { throw new CurblaneError(`curblane answered ${status} with a body that is not JSON`, { status, cause }); }
  if (status !== 200) throw new CurblaneError(`curblane answered ${status}: ${json?.error?.message ?? text.slice(0, 200)}`, { status });
  if (json?.recorded !== true) throw new CurblaneError('curblane did not acknowledge the decision', { status });
  return json;
}

export class CurblaneClient {
  /** @param {{url: string, token?: string, timeoutMs?: number}} opts */
  constructor({ url, token, timeoutMs = 5000 }) {
    this.baseUrl = url.replace(/\/$/, '');
    this.url = this.baseUrl + '/v1/guardrails/check';
    this.token = token;
    this.timeoutMs = timeoutMs;
  }

  /** @returns {Promise<object>} the verdict */
  async check(req, { signal } = {}) {
    const signals = [AbortSignal.timeout(this.timeoutMs)];
    if (signal) signals.push(signal);
    let res, text;
    try {
      res = await fetch(this.url, { method: 'POST', headers: headers(this.token), body: requestBody(req), signal: AbortSignal.any(signals) });
      text = await res.text();
    } catch (cause) {
      throw new CurblaneError(`curblane unreachable or timed out: ${cause?.message ?? cause}`, { cause });
    }
    return verdictOf(res.status, text);
  }

  /** @returns {Promise<object>} the acknowledgement */
  async decide({ conversationId, toolName, args, decision, option }, { signal } = {}) {
    const body = { conversation_id: conversationId, tool_name: toolName, args, decision };
    if (option !== undefined) body.option = option;
    const signals = [AbortSignal.timeout(this.timeoutMs)];
    if (signal) signals.push(signal);
    let res, text;
    try {
      res = await fetch(this.baseUrl + '/v1/guardrails/decision', {
        method: 'POST',
        headers: headers(this.token),
        body: JSON.stringify(body),
        signal: AbortSignal.any(signals),
      });
      text = await res.text();
    } catch (cause) {
      throw new CurblaneError(`curblane decision report failed: ${cause?.message ?? cause}`, { cause });
    }
    return recordedOf(res.status, text);
  }
}

// The worker: one fetch per message, the answer written into shared memory.
const WORKER_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const ctl = new Int32Array(workerData.sab, 0, 2);          // [0] state (0 waiting, 1 done), [1] byte length
const out = new Uint8Array(workerData.sab, 8);
parentPort.on('message', async ({ url, init, timeoutMs }) => {
  let payload;
  try {
    const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    payload = JSON.stringify({ status: res.status, text: await res.text() });
  } catch (e) {
    payload = JSON.stringify({ error: String(e && e.message || e) });
  }
  let bytes = new TextEncoder().encode(payload);
  if (bytes.length > out.length) bytes = new TextEncoder().encode(JSON.stringify({ error: 'answer larger than the shared buffer' }));
  out.set(bytes);
  Atomics.store(ctl, 1, bytes.length);
  Atomics.store(ctl, 0, 1);
  Atomics.notify(ctl, 0);
});
`;

export class SyncCurblaneClient {
  /** @param {{url: string, token?: string, timeoutMs?: number, maxAnswerBytes?: number}} opts */
  constructor({ url, token, timeoutMs = 1500, maxAnswerBytes = 2 * 1024 * 1024 }) {
    this.url = url.replace(/\/$/, '') + '/v1/guardrails/check';
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.sab = new SharedArrayBuffer(8 + maxAnswerBytes);
    this.ctl = new Int32Array(this.sab, 0, 2);
    this.worker = new Worker(WORKER_SOURCE, { eval: true, workerData: { sab: this.sab } });
    this.worker.unref();
  }

  /** @returns {object} the verdict */
  check(req) {
    Atomics.store(this.ctl, 0, 0);
    this.worker.postMessage({ url: this.url, init: { method: 'POST', headers: headers(this.token), body: requestBody(req) }, timeoutMs: this.timeoutMs });
    // A little longer than the worker's own timeout, so the worker's error is the one reported.
    const waited = Atomics.wait(this.ctl, 0, 0, this.timeoutMs + 500);
    if (waited === 'timed-out') throw new CurblaneError('curblane did not answer in time');
    const len = Atomics.load(this.ctl, 1);
    const reply = JSON.parse(new TextDecoder().decode(new Uint8Array(this.sab, 8, len).slice()));
    if (reply.error) throw new CurblaneError(`curblane unreachable or timed out: ${reply.error}`);
    return verdictOf(reply.status, reply.text);
  }

  close() { return this.worker.terminate(); }
}
