// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Swap the stand-ins in a streamed text for UI segments, safe across chunk boundaries.
//
// A UI that shows the real value of a substitution (docs/substitution.md) has the session's list of
// { type, original, surrogate, caveats } and receives the model's answer in chunks. A stand-in can be cut in half
// by a chunk ("user.x4d" | "ncl@example.org"), and one only counts as a stand-in as a whole token (not glued to
// more letters or digits), which cannot be known until the next character arrives. This holds back just enough
// text to decide, and never more than the longest stand-in.
//
//   const stream = new StandInStream(() => session.substitutions);
//   for await (const chunk of modelChunks) render(stream.write(chunk));
//   render(stream.end());
//
// `render` gets an array of segments: { text } for plain text, { standin: entry, text } for a stand-in (`text` is
// what the model wrote, possibly in another case; `entry.original` is the real value to show). The list is read on
// every call, so entries that arrive while the answer streams are picked up.
//
// Dependency-free; works in a browser, a worker and Node. The matching rules are the same as the C++ side
// (SubstitutionMap::Restore): case-insensitive, whole tokens, the longer stand-in wins where two overlap.

const isAlnum = (c) => c !== undefined && /[A-Za-z0-9]/.test(c);

export class StandInStream {
  /** @param {() => Array<{surrogate: string}>} getEntries  the session's list, read on every call */
  constructor(getEntries) {
    this.getEntries = typeof getEntries === 'function' ? getEntries : () => getEntries || [];
    this.buf = '';
    this.prev = undefined;   // the last character already emitted, for the token boundary
  }

  /** @returns {Array<{text: string, standin?: object}>} */
  write(chunk) {
    this.buf += String(chunk ?? '');
    return this.#emit(false);
  }

  /** The text is over: whatever was held back is decided now. */
  end() {
    return this.#emit(true);
  }

  #emit(final) {
    const entries = (this.getEntries() || []).filter((e) => e && typeof e.surrogate === 'string' && e.surrogate);
    if (!this.buf) return [];
    const low = this.buf.toLowerCase();
    const hits = findHits(this.buf, low, entries, this.prev, final);
    let safe = this.buf.length;
    if (!final) {
      // a stand-in that may still be arriving: the longest suffix that is a proper prefix of one
      let hold = 0;
      for (const e of entries) {
        const s = e.surrogate.toLowerCase();
        for (let k = Math.min(s.length - 1, low.length); k > hold; k--) {
          if (low.endsWith(s.slice(0, k))) { hold = k; break; }
        }
      }
      safe -= hold;
      // a whole stand-in at the very end: whether it is a token depends on the next character
      // (also one that ends exactly at the end of what has arrived: a letter or digit in the next chunk would glue to it)
      for (const h of hits) {
        const open = h.end === this.buf.length && isAlnum(h.entry.surrogate[h.entry.surrogate.length - 1]);
        if (h.end > safe || open) safe = Math.min(safe, h.start);
      }
    }
    const segments = [];
    let at = 0;
    const text = (s) => { if (s) segments.push({ text: s }); };
    for (const h of hits) {
      if (h.end > safe) break;
      text(this.buf.slice(at, h.start));
      segments.push({ standin: h.entry, text: this.buf.slice(h.start, h.end) });
      at = h.end;
    }
    text(this.buf.slice(at, safe));
    if (safe > 0) this.prev = this.buf[safe - 1];
    this.buf = this.buf.slice(safe);
    return mergeText(segments);
  }
}

/** The whole text at once: the reference the streaming result must equal. */
export function splitStandIns(text, entries) {
  const s = new StandInStream(() => entries);
  return mergeText([...s.write(text), ...s.end()]);
}

function findHits(buf, low, entries, prev, final) {
  const hits = [];
  for (const entry of entries) {
    const needle = entry.surrogate.toLowerCase();
    for (let at = low.indexOf(needle); at !== -1; at = low.indexOf(needle, at + 1)) {
      const before = at === 0 ? prev : buf[at - 1];
      const end = at + needle.length;
      if (isAlnum(before) && isAlnum(needle[0])) continue;
      if (end < buf.length && isAlnum(buf[end]) && isAlnum(needle[needle.length - 1])) continue;
      hits.push({ start: at, end, entry });
    }
  }
  hits.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const out = [];
  let last = 0;
  for (const h of hits) {
    if (h.start < last) continue;   // inside a longer one already taken
    out.push(h);
    last = h.end;
  }
  return out;
}

function mergeText(segments) {
  const out = [];
  for (const s of segments) {
    const prev = out[out.length - 1];
    if (!s.standin && prev && !prev.standin) prev.text += s.text;
    else out.push(s.standin ? s : { text: s.text });
  }
  return out;
}
