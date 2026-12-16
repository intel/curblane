// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// node --test adapters/js
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { StandInStream, splitStandIns } from './standin_stream.mjs';

const entries = [
  { type: 'Email', original: 'alex.morgan@example.com', surrogate: 'user.x4dncl@example.org' },
  { type: 'CreditCard', original: '4111 1111 1111 1111', surrogate: '4000 0000 1234 5674' },
  { type: 'DateOfBirth', original: '14 March 1987', surrogate: '1976-04-07' },
];

const run = (chunks, list = entries) => {
  const s = new StandInStream(() => list);
  const out = [];
  for (const c of chunks) out.push(...s.write(c));
  out.push(...s.end());
  // merge the text segments the way a renderer would see them
  const merged = [];
  for (const seg of out) {
    const prev = merged[merged.length - 1];
    if (!seg.standin && prev && !prev.standin) prev.text += seg.text;
    else merged.push(seg.standin ? seg : { text: seg.text });
  }
  return merged;
};
const show = (segs) => segs.map((s) => (s.standin ? `[${s.standin.original}]` : s.text)).join('');

test('a stand-in becomes a segment with its entry, the rest stays text', () => {
  const segs = splitStandIns('Mail user.x4dncl@example.org now.', entries);
  assert.deepEqual(segs.map((s) => !!s.standin), [false, true, false]);
  assert.equal(segs[1].standin.original, 'alex.morgan@example.com');
  assert.equal(show(segs), 'Mail [alex.morgan@example.com] now.');
});

test('a stand-in cut in half by a chunk boundary is still found', () => {
  const segs = run(['Mail user.x4d', 'ncl@exam', 'ple.org now.']);
  assert.equal(show(segs), 'Mail [alex.morgan@example.com] now.');
});

test('every way of cutting the text gives the same result as the whole text', () => {
  const text = 'Card 4000 0000 1234 5674, mail USER.X4DNCL@EXAMPLE.ORG, born 1976-04-07. Not user.x4dnclx@example.org or 11976-04-07.';
  const whole = show(splitStandIns(text, entries));
  assert.equal(whole.includes('[4111 1111 1111 1111]'), true);
  assert.equal(whole.includes('[alex.morgan@example.com]'), true);
  assert.equal(whole.includes('[14 March 1987]'), true);
  // glued to more letters or digits it is another token
  assert.equal(whole.includes('user.x4dnclx@example.org'), true);
  assert.equal(whole.includes('11976-04-07'), true);
  for (let i = 0; i <= text.length; i++) {
    for (let j = i; j <= text.length; j += 3) {
      assert.equal(show(run([text.slice(0, i), text.slice(i, j), text.slice(j)])), whole, `cut at ${i}, ${j}`);
    }
  }
  // one character at a time
  assert.equal(show(run([...text])), whole);
});

test('random chunking of random texts always equals the whole text', () => {
  let seed = 12345;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const pieces = ['word ', 'user.x4dncl@example.org', ' ', '4000 0000 1234 5674', '.', ',', '1976-04-07', 'user.x4', 'ncl', '\n', 'a', '9'];
  for (let n = 0; n < 300; n++) {
    let text = '';
    for (let k = rnd(14); k >= 0; k--) text += pieces[rnd(pieces.length)];
    const whole = show(splitStandIns(text, entries));
    const chunks = [];
    for (let at = 0; at < text.length;) { const len = 1 + rnd(8); chunks.push(text.slice(at, at + len)); at += len; }
    assert.equal(show(run(chunks)), whole, JSON.stringify(text));
  }
});

test('a stand-in that ends the chunk is not final until the next character: a glued letter makes it another token', () => {
  assert.equal(show(run(['born 1976-04-07', 'x and more'])), 'born 1976-04-07x and more');
  assert.equal(show(run(['born 1976-04-07', ' and more'])), 'born [14 March 1987] and more');
  assert.equal(show(run(['born 1976-04-07'])), 'born [14 March 1987]');
});

test('text that only looks like the start of a stand-in is not held back for ever', () => {
  const s = new StandInStream(() => entries);
  let emitted = '';
  for (const c of 'user.x4 is not a stand-in, nor is 4000 0000 12 this') emitted += s.write(c).map((x) => x.text).join('');
  emitted += s.end().map((x) => x.text).join('');
  assert.equal(emitted, 'user.x4 is not a stand-in, nor is 4000 0000 12 this');
});

test('what is held back is at most the longest stand-in', () => {
  const s = new StandInStream(() => entries);
  let heldMax = 0, total = 0, emitted = 0;
  for (const c of 'abc user.x4dncl@example.org 4000 0000 1234 567 and more text'.split('')) {
    total += 1;
    emitted += s.write(c).reduce((n, x) => n + x.text.length, 0);
    heldMax = Math.max(heldMax, total - emitted);
  }
  assert.ok(heldMax <= Math.max(...entries.map((e) => e.surrogate.length)), `held ${heldMax}`);
});

test('entries that arrive while the text streams are used', () => {
  const list = [];
  const s = new StandInStream(() => list);
  const out = [...s.write('first user.x4dncl@example.org ')];
  assert.equal(show(out).includes('[alex'), false);   // not known yet: plain text
  list.push(entries[0]);
  out.push(...s.write('then user.x4dncl@example.org.'), ...s.end());
  assert.equal(show(out).includes('[alex.morgan@example.com]'), true);
});

test('with no entries the text passes through unchanged', () => {
  assert.equal(show(run(['plain ', 'text'], [])), 'plain text');
  assert.equal(show(run([''], [])), '');
});

// The cases the C++ and Python restore code also run (tests/standin_vectors.json): any cut restores to the same text.
const vectors = JSON.parse(readFileSync(new URL('../../tests/standin_vectors.json', import.meta.url), 'utf8'));
test('every cut of every shared case restores to the expected text', () => {
  const restoreAll = (chunks) => run(chunks, vectors.entries).map((s) => (s.standin ? s.standin.original : s.text)).join('');
  for (const c of vectors.cases) {
    assert.equal(restoreAll([c.text]), c.restored, c.name);
    const chars = [...c.text];
    for (let cut = 0; cut <= chars.length; cut++) {
      assert.equal(restoreAll([chars.slice(0, cut).join(''), chars.slice(cut).join('')]), c.restored, `${c.name} cut at ${cut}`);
    }
  }
});
