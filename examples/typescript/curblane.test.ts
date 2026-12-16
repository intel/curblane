// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The client against a fake server (node's built-in test runner, no packages): the request each method sends, and what each failure
// becomes. Run: node --test examples/typescript/curblane.test.ts
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { test } from 'node:test';
import { Curblane, CurblaneError, type ApprovalOption } from './curblane.ts';

type Seen = { path: string; authorization: string | undefined; body: any };

/** A server that answers every request with `reply(path)` and records what it was sent. */
async function fake(reply: (path: string) => { status: number; body: string }): Promise<{ url: string; seen: Seen[]; close: () => Promise<void> }> {
  const seen: Seen[] = [];
  const server: Server = createServer(async (req: IncomingMessage, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    seen.push({ path: req.url ?? '', authorization: req.headers.authorization, body: raw ? JSON.parse(raw) : undefined });
    const r = reply(req.url ?? '');
    res.writeHead(r.status, { 'content-type': 'application/json' }).end(r.body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  return { url: `http://127.0.0.1:${port}`, seen, close: () => new Promise((resolve) => server.close(() => resolve())) };
}

test('check sends the checkpoint, the context, the conversation id and the token, and returns the verdict', async () => {
  const f = await fake(() => ({ status: 200, body: JSON.stringify({ schema_version: 1, verdict: { action: 'modify', replacement: 'safe' } }) }));
  try {
    const guard = new Curblane({ url: f.url, token: 's3cret' });
    const v = await guard.check('inbound', { segment_text: 'hello', source: 'web' }, { conversationId: 'c-1' });
    assert.equal(v.action, 'modify');
    assert.equal(v.replacement, 'safe');
    assert.equal(f.seen[0]!.path, '/v1/guardrails/check');
    assert.equal(f.seen[0]!.authorization, 'Bearer s3cret');
    assert.deepEqual(f.seen[0]!.body, { checkpoint: 'inbound', context: { segment_text: 'hello', source: 'web' }, conversation_id: 'c-1' });
  } finally {
    await f.close();
  }
});

test('wrap returns the wrapped text and the system note', async () => {
  const f = await fake(() => ({ status: 200, body: JSON.stringify({ text: '<untrusted_content source="x">t</untrusted_content>', wrapped: true, system_note: 'note' }) }));
  try {
    const w = await new Curblane({ url: f.url }).wrap('t', 'x');
    assert.equal(w.wrapped, true);
    assert.equal(f.seen[0]!.path, '/v1/guardrails/wrap');
    assert.equal(f.seen[0]!.authorization, undefined);
  } finally {
    await f.close();
  }
});

test('decide sends the chosen option, and a plain denial without one', async () => {
  const f = await fake(() => ({ status: 200, body: '{"recorded":true}' }));
  try {
    const guard = new Curblane({ url: f.url, token: 't' });
    const option: ApprovalOption = { id: 'allow-prefix', decision: 'approved', kind: 'prefix', scope: 'conversation', label: 'Allow `git push …`', rules: [{ kind: 'prefix' }] };
    await guard.decide({ conversationId: 'c-1', toolName: 'exec', args: { command: 'git push' }, option });
    await guard.decide({ conversationId: 'c-1', toolName: 'exec', args: { command: 'git push' }, option: 'denied' });
    assert.equal(f.seen[0]!.path, '/v1/guardrails/decision');
    assert.equal(f.seen[0]!.body.decision, 'approved');
    assert.deepEqual(f.seen[0]!.body.option, option);
    assert.equal(f.seen[1]!.body.decision, 'denied');
    assert.equal(f.seen[1]!.body.option, undefined);
  } finally {
    await f.close();
  }
});

test('an error status becomes a CurblaneError with the server message and status', async () => {
  const f = await fake(() => ({ status: 403, body: JSON.stringify({ error: { message: 'an approval is accepted only with a token' } }) }));
  try {
    await assert.rejects(new Curblane({ url: f.url }).decide({ conversationId: 'c', toolName: 't', args: {}, option: 'denied' }), (e: unknown) => {
      assert.ok(e instanceof CurblaneError);
      assert.equal(e.status, 403);
      assert.match(e.message, /only with a token/);
      return true;
    });
  } finally {
    await f.close();
  }
});

test('a body that is not JSON, and a 200 without a verdict, are errors', async () => {
  let reply = { status: 200, body: 'not json' };
  const f = await fake(() => reply);
  try {
    const guard = new Curblane({ url: f.url });
    await assert.rejects(guard.check('outbound', { answer_text: 'x' }), CurblaneError);
    reply = { status: 200, body: '{"schema_version":1}' };
    await assert.rejects(guard.check('outbound', { answer_text: 'x' }), /without a verdict/);
  } finally {
    await f.close();
  }
});

test('an unreachable server and a timeout are CurblaneErrors, so the caller can decide what an outage means', async () => {
  await assert.rejects(new Curblane({ url: 'http://127.0.0.1:1', timeoutMs: 500 }).check('inbound', { segment_text: 'x' }), CurblaneError);
  const slow = createServer(() => { /* never answers */ });
  await new Promise<void>((resolve) => slow.listen(0, '127.0.0.1', resolve));
  const { port } = slow.address() as { port: number };
  try {
    await assert.rejects(new Curblane({ url: `http://127.0.0.1:${port}`, timeoutMs: 200 }).check('inbound', { segment_text: 'x' }), /unreachable or timed out/);
  } finally {
    slow.closeAllConnections();
    await new Promise((resolve) => slow.close(resolve));
  }
});
