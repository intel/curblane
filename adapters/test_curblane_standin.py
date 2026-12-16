# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
# python3 -m unittest discover -s adapters      (stdlib only)
import json
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from curblane_standin import StandInStream, restore, split  # noqa: E402

ENTRIES = [
    {"type": "Email", "original": "alex.morgan@example.com", "surrogate": "user.x4dncl@example.org"},
    {"type": "CreditCard", "original": "4111 1111 1111 1111", "surrogate": "4000 0000 1234 5674"},
    {"type": "DateOfBirth", "original": "14 March 1987", "surrogate": "1976-04-07"},
]


def run(chunks, entries=ENTRIES):
    s = StandInStream(lambda: entries)
    out = []
    for c in chunks:
        out += s.write(c)
    out += s.end()
    merged = []
    for seg in out:
        if "standin" not in seg and merged and "standin" not in merged[-1]:
            merged[-1]["text"] += seg["text"]
        else:
            merged.append(dict(seg))
    return merged


def show(segs):
    return "".join(f"[{s['standin']['original']}]" if "standin" in s else s["text"] for s in segs)


VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), "..", "tests", "standin_vectors.json"), encoding="utf8"))


class TestSharedVectors(unittest.TestCase):
    """The cases the C++ and JS restore code also run (tests/standin_vectors.json): any cut restores to the same text."""

    def test_every_cut_of_every_case(self):
        entries = VECTORS["entries"]
        for case in VECTORS["cases"]:
            text = case["text"]
            self.assertEqual(restore(text, entries), case["restored"], case["name"])
            for cut in range(len(text) + 1):
                s = StandInStream(lambda: entries)
                got = s.restore_chunk(text[:cut]) + s.restore_chunk(text[cut:]) + s.restore_end()
                self.assertEqual(got, case["restored"], f"{case['name']} cut at {cut}")


class TestStandIn(unittest.TestCase):
    def test_a_standin_becomes_a_segment_with_its_entry(self):
        segs = split("Mail user.x4dncl@example.org now.", ENTRIES)
        self.assertEqual([("standin" in s) for s in segs], [False, True, False])
        self.assertEqual(segs[1]["standin"]["original"], "alex.morgan@example.com")
        self.assertEqual(show(segs), "Mail [alex.morgan@example.com] now.")

    def test_restore_gives_the_real_values(self):
        self.assertEqual(restore("Mail USER.X4DNCL@EXAMPLE.ORG, born 1976-04-07.", ENTRIES), "Mail alex.morgan@example.com, born 14 March 1987.")

    def test_glued_to_more_letters_or_digits_it_is_another_token(self):
        for text in ("user.x4dnclx@example.org", "11976-04-07", "x1976-04-07", "1976-04-078"):
            self.assertEqual(restore(text, ENTRIES), text, text)

    def test_a_standin_cut_in_half_by_a_chunk_is_found(self):
        self.assertEqual(show(run(["Mail user.x4d", "ncl@exam", "ple.org now."])), "Mail [alex.morgan@example.com] now.")

    def test_every_way_of_cutting_the_text_equals_the_whole_text(self):
        text = "Card 4000 0000 1234 5674, mail USER.X4DNCL@EXAMPLE.ORG, born 1976-04-07. Not user.x4dnclx@example.org or 11976-04-07."
        whole = show(split(text, ENTRIES))
        for needle in ("[4111 1111 1111 1111]", "[alex.morgan@example.com]", "[14 March 1987]", "user.x4dnclx@example.org", "11976-04-07"):
            self.assertIn(needle, whole)
        for i in range(len(text) + 1):
            for j in range(i, len(text) + 1, 3):
                self.assertEqual(show(run([text[:i], text[i:j], text[j:]])), whole, f"cut at {i}, {j}")
        self.assertEqual(show(run(list(text))), whole)   # one character at a time

    def test_random_chunking_of_random_texts_equals_the_whole_text(self):
        rnd = random.Random(12345)
        pieces = ["word ", "user.x4dncl@example.org", " ", "4000 0000 1234 5674", ".", ",", "1976-04-07", "user.x4", "ncl", "\n", "a", "9"]
        for _ in range(300):
            text = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 14)))
            whole = show(split(text, ENTRIES))
            chunks, at = [], 0
            while at < len(text):
                n = rnd.randint(1, 8)
                chunks.append(text[at:at + n])
                at += n
            self.assertEqual(show(run(chunks)), whole, repr(text))

    def test_a_standin_that_ends_the_chunk_is_not_final_until_the_next_character(self):
        self.assertEqual(show(run(["born 1976-04-07", "x and more"])), "born 1976-04-07x and more")
        self.assertEqual(show(run(["born 1976-04-07", " and more"])), "born [14 March 1987] and more")
        self.assertEqual(show(run(["born 1976-04-07"])), "born [14 March 1987]")

    def test_text_that_only_looks_like_a_standin_start_is_not_held_for_ever(self):
        s = StandInStream(lambda: ENTRIES)
        out = "".join(s.restore_chunk(c) for c in "user.x4 is not a stand-in, nor is 4000 0000 12 this") + s.restore_end()
        self.assertEqual(out, "user.x4 is not a stand-in, nor is 4000 0000 12 this")

    def test_what_is_held_back_is_at_most_the_longest_standin(self):
        s = StandInStream(lambda: ENTRIES)
        total = emitted = held_max = 0
        for c in "abc user.x4dncl@example.org 4000 0000 1234 567 and more text":
            total += 1
            emitted += len(s.restore_chunk(c)) if False else sum(len(x["text"]) for x in s.write(c))
            held_max = max(held_max, total - emitted)
        self.assertLessEqual(held_max, max(len(e["surrogate"]) for e in ENTRIES))

    def test_the_longer_standin_wins_where_two_overlap(self):
        entries = [{"original": "SHORT", "surrogate": "abc12"}, {"original": "LONG", "surrogate": "abc12345"}]
        self.assertEqual(restore("x abc12345 y abc12 z", entries), "x LONG y SHORT z")

    def test_entries_that_arrive_while_the_text_streams_are_used(self):
        lst = []
        s = StandInStream(lambda: lst)
        out = s.restore_chunk("first user.x4dncl@example.org ")
        self.assertNotIn("alex.morgan", out)
        lst.append(ENTRIES[0])
        out += s.restore_chunk("then user.x4dncl@example.org.") + s.restore_end()
        self.assertIn("alex.morgan@example.com", out)

    def test_no_entries_or_bad_entries_pass_the_text_through(self):
        self.assertEqual(restore("plain text", []), "plain text")
        self.assertEqual(restore("plain text", None), "plain text")
        self.assertEqual(restore("a b", [{"original": "x"}, {"surrogate": ""}, "junk", None]), "a b")
        self.assertEqual(show(run([""], [])), "")

    def test_text_whose_lower_case_changes_length_keeps_its_offsets(self):
        # 'İ' lower-cases to two characters; the offsets of what follows must not move
        entries = [{"original": "REAL", "surrogate": "user.x4dncl@example.org"}]
        self.assertEqual(restore("İİ user.x4dncl@example.org İ", entries), "İİ REAL İ")
        self.assertEqual(show(run(["İİ user.x4", "dncl@example.org İ"], entries)), "İİ [REAL] İ")


if __name__ == "__main__":
    unittest.main()
