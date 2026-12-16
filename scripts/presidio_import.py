#!/usr/bin/env python3
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""Turn Presidio custom recognizers (their YAML) into curblane `checks.pii.regexes` rules.

    python scripts/presidio_import.py recognizers.yaml > pii-rules.json
    curblane-server --policy pii-rules.json --validate-policy

The input is the `recognizers:` list Presidio reads (`AnalyzerEngineProvider`, `RecognizerRegistry.add_recognizers_from_yaml`):
`name`, `supported_entity`, `supported_language`, `patterns: [{name, regex, score}]`, `deny_list`, `deny_list_score`, `context`,
`global_regex_flags`. The output is a policy with `checks.pii.regexes`; merge it into your policy, or pass it as a second `--policy`.
What could not be converted, and what was changed on the way, is written to stderr, one line each. Nothing is guessed: a recognizer or a
pattern that cannot be carried over is left out and named.

What the converter does:
  * `regex`: Python's `re` syntax, read as curblane reads it (ECMAScript without lookaround and backreferences, linear time). `(?P<n>..)`
    becomes a plain group, a leading `(?i)`, `(?s)` or `(?m)` becomes a flag. Lookahead, lookbehind, backreferences and `\\p{..}` are
    refused and the pattern is left out.
  * `global_regex_flags` (default as in Presidio: IGNORECASE, MULTILINE and DOTALL) become `ignoreCase`, `multiline` and `dotAll`.
  * `score` becomes a standing: 0.8 and up `strong`, 0.5 and up `medium`, below that `weak`, or `word` when the recognizer also has
    `context` words (Presidio raises a low score when a context word is near, so a low score is only worth reporting there).
  * `context` becomes `words`. Curblane looks for them before the value, Presidio looks on both sides.
  * `deny_list` becomes one alternation of the escaped terms.
  * Patterns of one entity with the same standing are joined with `|`. A different standing is another rule, named after the entity
    and the standing (`Zipcode`, `ZipcodeWeak`), because a type has one standing.
  * Presidio entity names become curblane type names (`ZIP_CODE` becomes `ZipCode`). A name curblane already has as a built-in type
    (`EMAIL_ADDRESS`, `PHONE_NUMBER`) is left out: the built-in detector finds those, with check digits where there are any.
"""
import argparse
import json
import re
import sys

try:
    import yaml
except ImportError:   # Presidio needs PyYAML, so wherever Presidio is installed this is
    sys.exit("presidio_import.py needs PyYAML: pip install pyyaml")

# re.IGNORECASE, re.MULTILINE, re.DOTALL, the numbers Presidio's `global_regex_flags` holds
F_I, F_M, F_S = 2, 8, 16
PRESIDIO_DEFAULT_FLAGS = F_I | F_M | F_S

# The 105 built-in type names (src/curblane/entity_types.cpp) a rule cannot take, lower case, and the Presidio names for them.
BUILTIN_FROM_PRESIDIO = {
    "EMAIL_ADDRESS": "Email", "PHONE_NUMBER": "PhoneNumber", "CREDIT_CARD": "CreditCard", "IBAN_CODE": "Iban",
    "IP_ADDRESS": "IpAddress", "MAC_ADDRESS": "MacAddress", "US_SSN": "Ssn", "US_PASSPORT": "Passport", "UK_NHS": "Nhs",
    "UK_NINO": "Nino", "PERSON": "Person", "LOCATION": "Location", "URL": "Url", "DATE_TIME": "Date", "NRP": "Nrp",
    "ORGANIZATION": "Organization", "CRYPTO": "CryptoWallet", "US_BANK_NUMBER": "AbaRouting",
}


def type_name(entity: str) -> str:
    """ZIP_CODE -> ZipCode. Letters and digits, a letter first, 32 at most, as a curblane type name must be."""
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", entity) if p]
    name = "".join(p[:1].upper() + p[1:].lower() if p.isupper() else p[:1].upper() + p[1:] for p in parts)
    if not name:
        name = "Custom"
    if not name[0].isalpha():
        name = "P" + name
    return name[:32]


class Skip(Exception):
    pass


def convert_regex(rx: str):
    """Python pattern -> (curblane pattern, flags found inside it). Raises Skip with the reason."""
    flags = 0
    m = re.match(r"^\(\?([aiLmsux]+)\)", rx)
    if m:
        for ch in m.group(1):
            if ch == "i":
                flags |= F_I
            elif ch == "m":
                flags |= F_M
            elif ch == "s":
                flags |= F_S
            elif ch in "au":   # ASCII / Unicode mode: the matcher is ASCII for \w and \b either way
                pass
            else:
                raise Skip("the inline flag (?%s) is not supported" % ch)
        rx = rx[m.end():]
    if re.search(r"\(\?[aiLmsux-]+(?::|\))", rx):
        raise Skip("an inline flag inside the pattern is not supported (put it first, or use global_regex_flags)")
    # the constructs the matcher leaves out, found outside a character class and not escaped
    scrubbed = re.sub(r"\\.", "xx", rx)
    scrubbed = re.sub(r"\[(?:[^\]\\]|\\.)*\]", "x", scrubbed)
    for bad, why in (("(?=", "lookahead"), ("(?!", "lookahead"), ("(?<=", "lookbehind"), ("(?<!", "lookbehind"),
                     ("(?P=", "a backreference"), ("(?(", "a conditional"), ("(?>", "an atomic group"), ("(?#", "a comment group")):
        if bad in scrubbed:
            raise Skip("%s (%s) is not supported: a match that cannot backtrack has no lookaround or backreferences" % (why, bad))
    if re.search(r"\\[1-9]", rx):
        raise Skip("a backreference is not supported")
    if re.search(r"\\[pP]\{|\\[AZzG]|\\N\{|\\U[0-9a-fA-F]{8}", rx):
        raise Skip("this escape (\\p, \\A, \\Z, \\G, \\N, \\U) is not supported")
    if re.search(r"(?<!\\)[*+?}][+]", scrubbed):
        raise Skip("a possessive quantifier is not supported")
    rx = rx.replace("(?P<", "(?<")
    return rx, flags


def standing_for(score, has_context):
    s = float(score) if score is not None else 0.5
    if s >= 0.8:
        return "strong"
    if s >= 0.5:
        return "medium"
    return "word" if has_context else "weak"


def alternation(parts):
    if len(parts) == 1:
        return parts[0]
    return "|".join("(?:%s)" % p for p in parts)


def deny_pattern(terms):
    out = []
    for t in terms:
        t = str(t)
        if not t:
            continue
        esc = "".join(c if c.isalnum() or c == "_" else "\\" + c if c.isascii() and c.isprintable() else c for c in t)
        if t[0].isalnum() or t[0] == "_":
            esc = "\\b" + esc
        if t[-1].isalnum() or t[-1] == "_":
            esc = esc + "\\b"
        out.append(esc)
    return alternation(out) if out else None


def load_recognizers(path):
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if isinstance(doc, dict):
        doc = doc.get("recognizers", doc.get("recognizer_registry", {}).get("recognizers", []) if isinstance(doc.get("recognizer_registry"), dict) else [])
    if not isinstance(doc, list):
        sys.exit("%s: expected a list of recognizers, or a mapping with a `recognizers:` list" % path)
    return doc


def convert(recognizers, notes):
    groups = {}   # (entity, flags tuple, standing) -> {"patterns": [...], "words": set, "sources": [...]}
    order = []
    for idx, rec in enumerate(recognizers):
        if not isinstance(rec, dict):
            notes.append("recognizer #%d: not a mapping, left out" % (idx + 1))
            continue
        label = rec.get("name") or "recognizer #%d" % (idx + 1)
        if isinstance(rec, dict) and not (rec.get("patterns") or rec.get("deny_list")):
            kind = rec.get("type", "predefined")
            notes.append("%s: no patterns and no deny_list (%s recognizer): curblane's built-in detector or an entity service covers it, left out"
                         % (label, kind))
            continue
        entity = rec.get("supported_entity")
        if not entity:
            entity = (rec.get("supported_entities") or [None])[0]
        if not entity:
            notes.append("%s: no supported_entity, left out" % label)
            continue
        name = type_name(str(entity))
        if str(entity) in BUILTIN_FROM_PRESIDIO or name.lower() in {v.lower() for v in BUILTIN_FROM_PRESIDIO.values()}:
            notes.append("%s: %s is a type curblane already has (%s); its built-in detector is used, left out"
                         % (label, entity, BUILTIN_FROM_PRESIDIO.get(str(entity), name)))
            continue
        flags_default = rec.get("global_regex_flags", PRESIDIO_DEFAULT_FLAGS)
        context = [str(c) for c in (rec.get("context") or [])]
        entries = []   # (regex text, score, label)
        for p in rec.get("patterns") or []:
            if not isinstance(p, dict) or "regex" not in p:
                notes.append("%s: a pattern without a regex, left out" % label)
                continue
            entries.append((str(p["regex"]), p.get("score", 0.5), p.get("name", "pattern")))
        if rec.get("deny_list"):
            dp = deny_pattern(rec["deny_list"])
            if dp:
                entries.append((dp, rec.get("deny_list_score", 1.0), "deny_list"))
        for rx, score, pname in entries:
            try:
                if pname == "deny_list":
                    text, inline = rx, 0
                else:
                    text, inline = convert_regex(rx)
            except Skip as e:
                notes.append("%s / %s: %s, left out" % (label, pname, e))
                continue
            flags = (int(flags_default) if isinstance(flags_default, int) else PRESIDIO_DEFAULT_FLAGS) | inline
            standing = standing_for(score, bool(context))
            key = (name, flags & (F_I | F_M | F_S), standing)
            if key not in groups:
                groups[key] = {"patterns": [], "words": [], "labels": []}
                order.append(key)
            g = groups[key]
            if text not in g["patterns"]:
                g["patterns"].append(text)
            for c in context:
                if c.lower() not in [w.lower() for w in g["words"]]:
                    g["words"].append(c)
            g["labels"].append(label)
            if context and standing != "word":
                notes.append("%s / %s: context words are looked for before the value only (Presidio also looks after it)" % (label, pname))
    rules, used = [], {}
    for key in order:
        name, flags, standing = key
        g = groups[key]
        base = name
        if sum(1 for k in order if k[0] == name) > 1:
            # more than one standing for one entity: the strongest keeps the plain name
            rank = {"strong": 0, "medium": 1, "word": 2, "weak": 3}
            strongest = min((k for k in order if k[0] == name), key=lambda k: rank[k[2]])
            if key != strongest:
                base = (name + standing.capitalize())[:32]
        n = used.get(base, 0)
        used[base] = n + 1
        final = base if n == 0 else (base[:30] + str(n + 1))
        rule = {"name": final, "pattern": alternation(g["patterns"]), "standing": standing}
        if flags & F_I:
            rule["ignoreCase"] = True
        if flags & F_S:
            rule["dotAll"] = True
        if flags & F_M:
            rule["multiline"] = True
        if g["words"]:
            rule["words"] = g["words"]
        if standing == "word" and not g["words"]:
            rule["standing"] = "weak"
        if final != name:
            notes.append("%s: another standing than %s, so it is its own type, %s" % (name, name, final))
        rules.append(rule)
    return rules


def main():
    ap = argparse.ArgumentParser(description="Presidio custom recognizers (YAML) -> curblane checks.pii.regexes (JSON)")
    ap.add_argument("yaml", help="a Presidio recognizers file (the `recognizers:` list)")
    ap.add_argument("--out", help="write the policy here instead of stdout")
    ap.add_argument("--bare", action="store_true", help="write only the list of rules, not a whole policy")
    args = ap.parse_args()
    notes = []
    rules = convert(load_recognizers(args.yaml), notes)
    doc = rules if args.bare else {"checks": {"pii": {"regexes": rules}}}
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    for n in notes:
        print("presidio_import: " + n, file=sys.stderr)
    print("presidio_import: %d rule(s) written, %d note(s)" % (len(rules), len(notes)), file=sys.stderr)
    return 0 if rules else 2


if __name__ == "__main__":
    sys.exit(main())
