# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
Keep personal data out of a cloud assistant's long-term memory, and put it back for the person who reads. Stdlib only.

An assistant that remembers (a memory service, a vector store, a profile file) keeps what it was told. If the real value is told to it,
the real value is stored. This module sits between the person and the memory, on the person's machine:

    guard = MemoryGuard("http://127.0.0.1:8731", PrivacyStore("memory-privacy.sqlite"), level=3)

    safe = guard.protect("My doctor says it is type 2 diabetes. The deploy token is tk_8f3Qz2.")   # what goes to the memory and the model
    # "My doctor says it is {HealthInfo_1}. The deploy token is {Credential_1}."

    shown = guard.restore(model_answer)       # what the person reads: the real values back
    for chunk in guard.restore_stream(): ...  # the same, for an answer that arrives in pieces

It does not detect anything itself. Curblane's server does (`/v1/guardrails/check`, the `pii` check, with whatever finds the values: the
scanner, a names model, the `llm` backend of adapters/ner for what a text means). This module keeps the list curblane hands back
(docs/substitution.md: "the app keeps the list") so that the same value gets the same tag in every session, and so that a tag the
memory returns a month later can still be put back.

Three things it does that a plain table does not:

  * Levels (docs/privacy-levels.md). `level=3` protects levels 3 and 4 and leaves level 2 as written; the policy's `+pl2`, `+pl3`,
    `+pl4` packs decide what curblane looks for, and `level` here decides what is *kept*.
  * Zero retention for level 4. A password, a deploy token or an API key is replaced for the length of this process and is never
    written to disk (`retain_secrets=True` changes that). A tag for one that has been forgotten stays a tag, which is the point.
  * It asks before trusting. A tag in text that came back from the memory is put back only if this store issued it; text that merely
    looks like a tag stays as it is.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import curblane_standin as standin  # noqa: E402  (the same package directory)

# The level of each type, as in include/curblane/pii.h `PrivacyLevel`. A test keeps the two in step.
LEVELS = {
    "Credential": 4, "BusinessSecret": 4,
    "SSN": 3, "IBAN": 3, "CreditCard": 3, "Passport": 3, "CryptoWallet": 3, "ABA": 3, "NHS": 3, "NINO": 3, "CPR": 3,
    "Personnummer": 3, "HETU": 3, "FNR": 3, "GpsCoordinate": 3, "Nrp": 3, "HealthInfo": 3, "FinancialInfo": 3, "Itinerary": 3,
    "LegalRecord": 3,
    "Person": 2, "Address": 2, "Organization": 2, "Email": 2, "PhoneNumber": 2, "DateOfBirth": 2, "IPAddress": 2, "MACAddress": 2,
    "Identifier": 2, "Relationship": 2, "Age": 2, "Imei": 2, "Vin": 2,
}
SECRET_LEVEL = 4


def level_of(type_name: str) -> int:
    """2 to 4. A type with no level of its own (a national identifier from the table, a custom identifier) is 3: when in doubt, higher."""
    return LEVELS.get(type_name, 3)


class StoreConflict(ValueError):
    """An entry whose stand-in belongs to another value, or whose value has another stand-in. Two callers that checked against the same list can
    both make `{HealthInfo_1}`; taking either would make the tag read back as someone else's value, so the entry is refused. The message holds no
    real value."""


def _valid(e) -> bool:
    return isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k] for k in ("type", "original", "surrogate"))


def _same_value(a: dict, b: dict) -> bool:
    return a["type"] == b["type"] and a["original"].lower() == b["original"].lower()


def _same_standin(a: dict, b: dict) -> bool:
    return a["surrogate"].lower() == b["surrogate"].lower()


class PrivacyStore:
    """The substitution list, kept between sessions in SQLite. Level 4 entries are held in memory only, unless `retain_secrets`. That holds when the
    file is opened too: level 4 rows that an earlier run kept are moved to memory and deleted from the file, because zero retention is asked for now.

    On POSIX the file is made readable by its owner only. Values are held in ordinary strings for as long as the process lives, in the store and in the
    copies the caller makes: nothing is wiped when it is forgotten.

    One lock guards the store. A caller that reads the list and then adds to it (the guard does) holds `with store.locked():` across both, so two
    threads cannot both make the same tag from the same list."""

    def __init__(self, path: str = ":memory:", retain_secrets: bool = False):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA secure_delete = ON")   # a deleted row is overwritten, not left in the file as a free page: `forget` and zero retention mean it
        self._db.execute("CREATE TABLE IF NOT EXISTS substitutions (type TEXT NOT NULL, original TEXT NOT NULL, surrogate TEXT NOT NULL "
                         "COLLATE NOCASE UNIQUE, level INTEGER NOT NULL, PRIMARY KEY (type, original))")
        self._db.commit()
        if path != ":memory:" and os.name == "posix":
            os.chmod(path, 0o600)
        self._lock = threading.RLock()
        self._secrets: list[dict] = []
        self.retain_secrets = retain_secrets
        if not retain_secrets:
            rows = self._db.execute("SELECT type, original, surrogate FROM substitutions WHERE level >= ?", (SECRET_LEVEL,)).fetchall()
            self._secrets = [{"type": t, "original": o, "surrogate": s} for t, o, s in rows]
            if rows:
                self._db.execute("DELETE FROM substitutions WHERE level >= ?", (SECRET_LEVEL,))
                self._db.commit()

    def locked(self):
        """The store's lock, for `with store.locked():` around a read of the list and the add that depends on it."""
        return self._lock

    def entries(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT type, original, surrogate FROM substitutions").fetchall()
            return [{"type": t, "original": o, "surrogate": s} for t, o, s in rows] + [dict(e) for e in self._secrets]

    def _find(self, e: dict):
        """(the entry already holding this value, the entry already holding this stand-in): each None when there is none."""
        by_value = by_standin = None
        row = self._db.execute("SELECT type, original, surrogate FROM substitutions WHERE type = ? AND lower(original) = lower(?)",
                               (e["type"], e["original"])).fetchone()
        if row:
            by_value = {"type": row[0], "original": row[1], "surrogate": row[2]}
        row = self._db.execute("SELECT type, original, surrogate FROM substitutions WHERE surrogate = ?", (e["surrogate"],)).fetchone()
        if row:
            by_standin = {"type": row[0], "original": row[1], "surrogate": row[2]}
        for x in self._secrets:
            if _same_value(x, e):
                by_value = x
            if _same_standin(x, e):
                by_standin = x
        return by_value, by_standin

    def add(self, entries) -> int:
        """Remember what a verdict used. Returns how many were new. An entry already in the list, with the same stand-in, is not new. One whose stand-in
        is taken by another value, or whose value has another stand-in, is refused: the rest are stored, and `StoreConflict` is raised at the end."""
        new, problem = 0, ""
        with self._lock:
            for e in entries or []:
                if not _valid(e):
                    continue
                by_value, by_standin = self._find(e)
                if by_value is not None and by_value is by_standin or (by_value and by_standin and _same_value(by_value, by_standin)):
                    continue
                if by_value is not None or by_standin is not None:
                    problem = problem or f"the stand-in or the value of an entry is already in the list under another one ({e['surrogate']})"
                    continue
                level = level_of(e["type"])
                if level >= SECRET_LEVEL and not self.retain_secrets:
                    self._secrets.append({"type": e["type"], "original": e["original"], "surrogate": e["surrogate"]})
                else:
                    self._db.execute("INSERT INTO substitutions VALUES (?, ?, ?, ?)", (e["type"], e["original"], e["surrogate"], level))
                new += 1
            self._db.commit()
        if problem:
            raise StoreConflict(problem)
        return new

    def forget(self, min_level: int = 0, type_name: str | None = None) -> int:
        """Delete entries at `min_level` or above (or of one type). What the memory still holds for them can no longer be read."""
        with self._lock:
            before = len(self._secrets)
            self._secrets = [e for e in self._secrets if level_of(e["type"]) < min_level or (type_name and e["type"] != type_name)]
            q, args = "DELETE FROM substitutions WHERE level >= ?", [min_level]
            if type_name:
                q, args = q + " AND type = ?", args + [type_name]
            cur = self._db.execute(q, args)
            self._db.commit()
            return cur.rowcount + before - len(self._secrets)

    def close(self):
        self._db.close()


class JsonPrivacyStore:
    """The same list in the file format of the C++ library (`curblane::memory::PrivacyStore`, include/curblane/memory.h): a JSON file with a version and each
    entry's type, level, original and stand-in, rewritten whole through a temporary file and a rename. A file written by one is read by the other, so a host
    in either language can keep the list of a person's memory (tests/memory_store_v1.json is the file both are tested against). Same rules as `PrivacyStore`:
    level 4 is held in memory only unless `retain_secrets`, including when a file that an earlier run wrote with them is opened (they are moved to memory and
    removed from the file); on POSIX the file is readable by its owner only; on Windows it takes the folder's permissions. `path=None` keeps the list in
    memory only. A write that fails leaves no temporary file behind. Same lock rule as `PrivacyStore`."""

    VERSION = 1

    def __init__(self, path: str | None = None, retain_secrets: bool = False):
        self.path, self.retain_secrets = path, retain_secrets
        self._lock = threading.RLock()
        self._on_disk: list[dict] = []
        self._secrets: list[dict] = []
        if path and os.path.exists(path):
            with open(path, encoding="utf8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or data.get("version") != self.VERSION or not isinstance(data.get("entries"), list):
                raise ValueError(f"{path} is not a store of version {self.VERSION}")
            loaded: list[dict] = []
            for e in data["entries"]:
                entry = {"type": e["type"], "original": e["original"], "surrogate": e["surrogate"]} if isinstance(e, dict) and "type" in e and "original" in e and "surrogate" in e else None
                if entry is None or not _valid(entry) or any(_same_value(x, entry) or _same_standin(x, entry) for x in loaded):
                    raise ValueError(f"{path} has an empty or a bad entry, or two entries for the same value or stand-in")
                loaded.append(entry)
            if retain_secrets:
                self._on_disk = loaded
            else:   # zero retention is asked for now, whatever an earlier run chose
                self._on_disk = [e for e in loaded if level_of(e["type"]) < SECRET_LEVEL]
                self._secrets = [e for e in loaded if level_of(e["type"]) >= SECRET_LEVEL]
                if self._secrets:
                    self._save()

    def locked(self):
        """The store's lock, for `with store.locked():` around a read of the list and the add that depends on it."""
        return self._lock

    def entries(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self._on_disk + self._secrets]

    def add(self, entries) -> int:
        """Remember what a verdict used. See `PrivacyStore.add`."""
        new, changed, problem = 0, False, ""
        with self._lock:
            for e in entries or []:
                if not _valid(e):
                    continue
                every = self._on_disk + self._secrets
                by_value = next((x for x in every if _same_value(x, e)), None)
                by_standin = next((x for x in every if _same_standin(x, e)), None)
                if by_value is not None and by_value is by_standin:
                    continue
                if by_value is not None or by_standin is not None:
                    problem = problem or f"the stand-in or the value of an entry is already in the list under another one ({e['surrogate']})"
                    continue
                entry = {"type": e["type"], "original": e["original"], "surrogate": e["surrogate"]}
                new += 1
                if level_of(e["type"]) >= SECRET_LEVEL and not self.retain_secrets:
                    self._secrets.append(entry)
                else:
                    self._on_disk.append(entry)
                    changed = True
            if changed:
                self._save()
        if problem:
            raise StoreConflict(problem)
        return new

    def forget(self, min_level: int = 0, type_name: str | None = None) -> int:
        def goes(e):
            return level_of(e["type"]) >= min_level and (not type_name or e["type"] == type_name)
        with self._lock:
            before = len(self._on_disk) + len(self._secrets)
            self._on_disk = [e for e in self._on_disk if not goes(e)]
            self._secrets = [e for e in self._secrets if not goes(e)]
            gone = before - len(self._on_disk) - len(self._secrets)
            if gone:
                self._save()
            return gone

    def _save(self) -> None:
        if not self.path:
            return
        body = {"version": self.VERSION, "entries": [dict(e, level=level_of(e["type"])) for e in self._on_disk]}
        text = json.dumps(body, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        tmp = self.path + ".tmp"
        try:
            os.unlink(tmp)   # a leftover, or a link planted at this name, is removed and not written through
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)   # new, and private from the first byte on POSIX
        try:
            with os.fdopen(fd, "w", encoding="utf8", newline="\n") as f:
                f.write(text)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)   # a write that fails half way must not leave real values behind
            except OSError:
                pass
            raise

    def close(self):
        pass


class GuardError(Exception):
    """curblane could not check the text, or the list could not take what it found. The text is not passed on: the caller decides, and the default is
    not to store it."""


class MemoryGuard:
    def __init__(self, base_url: str, store: PrivacyStore, level: int = 2, token: str = "", model: str = "cloud",
                 source: str = "user", timeout: float = 30.0):
        if level not in (2, 3, 4):
            raise ValueError("level is 2, 3 or 4: level 1 is what the memory is for")
        self.url, self.store, self.level, self.token = base_url.rstrip("/"), store, level, token
        self.model, self.source, self.timeout = model, source, timeout

    def _check(self, text: str) -> dict:
        body = {"checkpoint": "inbound", "context": {"segment_text": text, "source": self.source, "trust": "untrusted",
                                                     "model": self.model, "substitutions": self.store.entries()}}
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url + "/v1/guardrails/check", data=json.dumps(body).encode("utf8"), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())["verdict"]
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            raise GuardError(f"could not check the text: {e}") from e

    def protect(self, text: str) -> str:
        """The text with every value at `level` or above replaced by what the memory may see. A value below `level` is left as written.

        The check and the add that follows it happen under the store's lock, so concurrent calls are served one at a time: two callers that checked
        against the same list would make the same tag for two values."""
        with self.store.locked():
            verdict = self._check(text)
            if verdict.get("failed"):
                raise GuardError(verdict.get("reason", "the check was incomplete"))
            if verdict.get("action") == "block":
                raise GuardError(verdict.get("reason", "blocked"))
            replacement = verdict.get("replacement")
            if verdict.get("action") != "modify" or not isinstance(replacement, str):
                return text
            used = verdict.get("substitutions") or []
            if not used:   # the text changed and nothing can put it back: the policy redacts instead of substituting
                raise GuardError("the policy changed the text but listed no substitutions: turn on `substitute` (config/privacy-levels.example.json)")
            keep_as_written = [e for e in used if level_of(e.get("type", "")) < self.level]
            if keep_as_written:   # the policy found it, the person said not to protect it at this level
                for e in keep_as_written:
                    replacement = _put_back(replacement, e)
            try:
                self.store.add([e for e in used if e not in keep_as_written])
            except StoreConflict as e:
                raise GuardError(f"the list was not updated: {e}") from e
            except (OSError, ValueError) as e:   # a file that cannot be written, a value that is not valid text
                raise GuardError(f"the list could not be saved ({type(e).__name__})") from e
            return replacement

    def restore(self, text: str) -> str:
        """Real values back, for the person. Only what this store issued is put back."""
        return standin.restore(text, self.store.entries())

    def restore_stream(self) -> "standin.StandInStream":
        """For an answer that arrives in chunks: `restore_chunk(chunk)` for each, `restore_end()` at the end."""
        return standin.StandInStream(self.store.entries)


def _put_back(text: str, entry: dict) -> str:
    return standin.restore(text, [entry])
