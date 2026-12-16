# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
Swap the stand-ins in a text for what they stand for, in one piece or streamed, safe across chunk boundaries. Stdlib only.

A host that uses substitution (docs/substitution.md) holds the session's list of {type, original, surrogate} and has to put the real values back
in what a person reads. Done with str.replace this goes wrong in three ways: a stand-in cut in half by a chunk of a streamed answer is missed;
a stand-in glued to more letters or digits ("user.x4dncl@example.orgx") is replaced although it is another token; and where two stand-ins overlap
the shorter one wins. This is the Python twin of adapters/js/standin_stream.mjs and follows the same rules as the C++ side (SubstitutionMap::Restore):
case-insensitive, whole tokens only, the longer stand-in wins where two overlap, and what is held back while streaming is never more than the
longest stand-in.

    restore(text, entries)                       # the whole text: returns the text with the real values
    split(text, entries)                         # the whole text as segments: [{"text": ...}, {"text": ..., "standin": entry}, ...]

    stream = StandInStream(lambda: session.substitutions)    # the list is read on every call, so entries that arrive while streaming are used
    for chunk in model_chunks:
        out.append(stream.restore_chunk(chunk))   # text to send on now (possibly empty: a possible stand-in is held back)
    out.append(stream.restore_end())              # what was held back, decided now
"""
from __future__ import annotations

from typing import Callable, Iterable


def _is_alnum(c: str | None) -> bool:
    return c is not None and c != "" and c.isascii() and c.isalnum()


def _lower(s: str) -> str:
    # Same length as s: a character whose lower case is longer (or shorter) keeps its own form, so offsets stay valid.
    return "".join(c.lower() if len(c.lower()) == 1 else c for c in s)


def _entries(getter) -> list[dict]:
    got = getter() if callable(getter) else getter
    return [e for e in (got or []) if isinstance(e, dict) and isinstance(e.get("surrogate"), str) and e["surrogate"]]


def _find_hits(buf: str, low: str, entries: list[dict], prev: str | None) -> list[tuple[int, int, dict]]:
    hits = []
    for entry in entries:
        needle = _lower(entry["surrogate"])
        at = low.find(needle)
        while at != -1:
            before = prev if at == 0 else buf[at - 1]
            end = at + len(needle)
            glued_before = _is_alnum(before) and _is_alnum(needle[0])
            glued_after = end < len(buf) and _is_alnum(buf[end]) and _is_alnum(needle[-1])
            if not glued_before and not glued_after:
                hits.append((at, end, entry))
            at = low.find(needle, at + 1)
    hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    out, last = [], 0
    for h in hits:
        if h[0] < last:
            continue   # inside a longer one already taken
        out.append(h)
        last = h[1]
    return out


def _merge(segments: Iterable[dict]) -> list[dict]:
    out: list[dict] = []
    for s in segments:
        if "standin" not in s and out and "standin" not in out[-1]:
            out[-1]["text"] += s["text"]
        else:
            out.append(dict(s))
    return out


class StandInStream:
    """Segments, or text, from a text that arrives in chunks."""

    def __init__(self, entries):
        self._entries = entries   # a list, or a function returning the list
        self._buf = ""
        self._prev: str | None = None   # the last character already emitted, for the token boundary

    def write(self, chunk: str) -> list[dict]:
        self._buf += chunk or ""
        return self._emit(False)

    def end(self) -> list[dict]:
        return self._emit(True)

    def restore_chunk(self, chunk: str) -> str:
        return "".join(s["standin"]["original"] if "standin" in s else s["text"] for s in self.write(chunk))

    def restore_end(self) -> str:
        return "".join(s["standin"]["original"] if "standin" in s else s["text"] for s in self.end())

    def _emit(self, final: bool) -> list[dict]:
        entries = _entries(self._entries)
        if not self._buf:
            return []
        buf = self._buf
        low = _lower(buf)
        hits = _find_hits(buf, low, entries, self._prev)
        safe = len(buf)
        if not final:
            # a stand-in that may still be arriving: the longest suffix that is a proper prefix of one
            hold = 0
            for e in entries:
                s = _lower(e["surrogate"])
                for k in range(min(len(s) - 1, len(low)), hold, -1):
                    if low.endswith(s[:k]):
                        hold = k
                        break
            safe -= hold
            # a whole stand-in at the very end: whether it is a token depends on the next character
            # (also one that ends exactly at the end of what has arrived: a letter or digit in the next chunk would glue to it)
            for start, end, entry in hits:
                if end > safe or (end == len(buf) and _is_alnum(entry["surrogate"][-1])):
                    safe = min(safe, start)
        segments: list[dict] = []
        at = 0
        for start, end, entry in hits:
            if end > safe:
                break
            if start > at:
                segments.append({"text": buf[at:start]})
            segments.append({"standin": entry, "text": buf[start:end]})
            at = end
        if safe > at:
            segments.append({"text": buf[at:safe]})
        if safe > 0:
            self._prev = buf[safe - 1]
        self._buf = buf[safe:]
        return _merge(segments)


def split(text: str, entries) -> list[dict]:
    """The whole text at once: the reference a streamed result must equal."""
    s = StandInStream(entries)
    return _merge(s.write(text) + s.end())


def restore(text: str, entries) -> str:
    """The text with each stand-in replaced by its real value."""
    return "".join(seg["standin"]["original"] if "standin" in seg else seg["text"] for seg in split(text, entries))
