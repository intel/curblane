# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A reference entity service: the other end of `curblane-server --ner-url`.

It speaks curblane's entity protocol (docs/entity-recognition.md) around a pluggable backend. It exists so the protocol has a
working implementation to test against and to copy from; it is NOT the product's recogniser. A production deployment puts its own
model behind the same two endpoints (an OpenVINO token-classification model, a GLiNER export, whatever the project has vetted).

  python entity_service.py --backend spacy --model en_core_web_lg --port 9201
  python entity_service.py --backend hf --model gravitee-io/bert-small-pii-detection --port 9201
  python entity_service.py --backend gliner --model urchade/gliner_multi_pii-v1 --port 9201
  python entity_service.py --backend names --names names.txt --port 9201      # a word list; for tests

    POST /v1/entities/analyze   {"text", "language", "entities", "score_threshold"}
                             -> {"entities": [{"type", "start", "end", "score", "recogniser"}], "model": ...}
    GET  /v1/entities/supported -> {"entities": [...], "languages": [...]}
    GET  /healthz

`start`/`end` are positions in Unicode code points, `end` exclusive: Python's own string indices, which is why a Python
service is the easy case.
"""
import argparse
import hmac
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 1 << 20   # a request larger than this is refused before it is read

TYPES = ("Person", "Address", "Location", "Organization", "Nrp", "Date", "Identifier")


def windows(text: str, size: int, overlap: int):
    """Yield (offset, piece): pieces of at most `size` characters, cut at whitespace, each starting `overlap` characters before the
    end of the last. For a model with a context window shorter than the text curblane sends (curblane splits at `chunkChars`,
    default 8000; a BERT-family model reads 512 tokens, about 2000 characters)."""
    start = 0
    while start < len(text):
        end = min(len(text), start + size)
        if end < len(text):
            cut = max(text.rfind(" ", start, end), text.rfind("\n", start, end))
            end = cut if cut > start + size // 2 else end
        yield start, text[start:end]
        if end >= len(text):
            return
        start = max(end - overlap, start + 1)


def merge_windowed(found: list) -> list:
    """Drop a finding that a later window repeats (same type, same span) and keep the longer of two that overlap."""
    found.sort(key=lambda e: (e["start"], -(e["end"] - e["start"])))
    out = []
    for e in found:
        if out and e["start"] < out[-1]["end"] and e["type"] == out[-1]["type"]:
            if e["end"] > out[-1]["end"]:
                out[-1] = {**out[-1], "end": e["end"], "score": max(out[-1]["score"], e["score"])}
            continue
        out.append(e)
    return out


def join_adjacent(found: list, text: str) -> list:
    """Join two findings of the same type separated only by spaces (a first and a last name -> one person; a street
    and a postcode -> one address), for a model that labels the parts of an entity separately."""
    out = []
    for e in sorted(found, key=lambda e: e["start"]):
        if out and e["type"] == out[-1]["type"] and e["start"] >= out[-1]["end"] \
                and text[out[-1]["end"]:e["start"]].strip(" ") == "" and e["start"] - out[-1]["end"] <= 2:
            out[-1] = {**out[-1], "end": e["end"], "score": min(out[-1]["score"], e["score"])}
            continue
        out.append(e)
    return out


class Backend:
    name = "backend"
    languages = ("en",)
    entities = TYPES   # what this backend can find; the service lists only these

    def analyze(self, text: str, language: str, entities: set, threshold: float) -> list:
        """Return [{"type", "start", "end", "score"}] for the entities asked for."""
        raise NotImplementedError


class SpacyBackend(Backend):
    """spaCy's named-entity recogniser. spaCy gives no score per entity, so a fixed one is reported, as Presidio does."""

    SCORE = 0.85
    entities = ("Person", "Location", "Organization", "Nrp")   # spaCy's models have no street-address label
    LABELS = {"PERSON": "Person", "GPE": "Location", "LOC": "Location", "FAC": "Location", "ORG": "Organization", "NORP": "Nrp"}

    def __init__(self, model: str):
        import spacy  # imported here: the service is usable without it

        self.nlp = spacy.load(model, disable=["lemmatizer"])
        self.name = f"spacy:{model}"
        self.languages = (self.nlp.lang,)

    def analyze(self, text, language, entities, threshold):
        out = []
        for ent in self.nlp(text).ents:
            kind = self.LABELS.get(ent.label_)
            if kind and kind in entities and self.SCORE >= threshold:
                out.append({"type": kind, "start": ent.start_char, "end": ent.end_char, "score": self.SCORE})
        return out


class HfBackend(Backend):
    """A Hugging Face token-classification model (BERT-family NER or PII models). Its own labels are mapped to curblane's:
    person/name labels to Person, street/address labels to Address, location/city/country labels to Location."""

    def __init__(self, model_id: str, languages=("en",)):
        from transformers import pipeline  # imported here: the service is usable without it

        self.pipe = pipeline("token-classification", model=model_id, aggregation_strategy="simple", device=-1)
        self.name = f"hf:{model_id}"
        self.languages = tuple(languages)
        self.entities = TYPES

    @staticmethod
    def kind(label: str):
        u = label.upper().replace("B-", "").replace("I-", "")
        if "NAME" in u or u.startswith("PER") or u == "PERSON":
            return "Person"
        if "STREET" in u or "ADDRESS" in u or "BUILDING" in u:
            return "Address"
        if any(k in u for k in ("LOC", "GPE", "CITY", "COUNTRY", "STATE", "FAC")):
            return "Location"
        if u in ("ORG", "ORGANIZATION", "ORGANISATION", "COMPANY") or u.startswith("ORG"):
            return "Organization"
        if u in ("NORP", "NRP") or any(k in u for k in ("RELIGION", "NATIONALITY", "POLITICAL")):
            return "Nrp"
        if u in ("DATE", "DATE_TIME", "DATETIME"):
            return "Date"
        if u in ("PASSWORD", "FINANCIAL", "US_BANK_NUMBER", "USERNAME", "ACCOUNT_NUMBER"):
            return "Identifier"
        return None

    def analyze(self, text, language, entities, threshold):
        out = []
        # The model reads 512 tokens and many checkpoints do not declare that, so the pipeline's own chunking cannot be relied
        # on: give it windows of ~1500 characters (about 400 tokens), which also keeps one call's cost bounded.
        for offset, piece in windows(text, 1500, 150):
            for e in self.pipe(piece):
                kind = self.kind(e["entity_group"])
                score = float(e["score"])
                if kind and kind in entities and score >= threshold:
                    out.append({"type": kind, "start": offset + int(e["start"]), "end": offset + int(e["end"]),
                                "score": round(score, 4)})
        return merge_windowed(out)


class GlinerBackend(Backend):
    """A GLiNER span model: asked for the entity kinds by name, so one model gives people, addresses and places."""

    LABELS = {"person": "Person", "street address": "Address", "city": "Location", "location": "Location"}
    # A model trained on a fixed label vocabulary is asked in its own words. NVIDIA's GLiNER-PII (the default model of
    # NeMo Guardrails' GLiNER rail) uses the labels of NeMo's GLiNER server (examples/deployment/gliner_server,
    # DEFAULT_LABELS at v0.24.1); a name comes back as a first and a last name, joined below.
    MODEL_LABELS = {
        "nvidia/gliner-pii": {"first_name": "Person", "last_name": "Person", "street_address": "Address",
                              "city": "Location", "county": "Location", "state": "Location"},
    }

    def __init__(self, model_id: str, languages=("en", "fr", "de", "es", "it")):
        from gliner import GLiNER

        self.model = GLiNER.from_pretrained(model_id)
        self.name = f"gliner:{model_id}"
        self.languages = tuple(languages)
        self.entities = TYPES
        self.labels = self.MODEL_LABELS.get(model_id.lower(), self.LABELS)
        self.join_adjacent = model_id.lower() in self.MODEL_LABELS

    def analyze(self, text, language, entities, threshold):
        wanted = [label for label, kind in self.labels.items() if kind in entities]
        if not wanted:
            return []
        out = []
        # GLiNER reads about 384 words; longer text is cut, so give it windows of ~1200 characters
        for offset, piece in windows(text, 1200, 150):
            for e in self.model.predict_entities(piece, wanted, threshold=max(threshold, 0.5)):
                out.append({"type": self.labels[e["label"]], "start": offset + e["start"], "end": offset + e["end"],
                            "score": round(float(e["score"]), 4)})
        found = merge_windowed(out)
        return join_adjacent(found, text) if self.join_adjacent else found


class NamesBackend(Backend):
    """Finds the entries of a word list (`Person:Alex Morgan` per line; a bare line is a Person). For tests."""

    name = "names"
    SCORE = 0.9

    def __init__(self, path: str):
        self.entries = []
        with open(path, encoding="utf8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                kind, _, value = line.partition(":") if ":" in line else ("Person", "", line)
                self.entries.append((kind if kind in TYPES else "Person", value.strip()))

    def analyze(self, text, language, entities, threshold):
        out = []
        for kind, value in self.entries:
            if kind not in entities or not value or self.SCORE < threshold:
                continue
            at = text.find(value)
            while at >= 0:
                out.append({"type": kind, "start": at, "end": at + len(value), "score": self.SCORE})
                at = text.find(value, at + 1)
        return out


def make_handler(backend: Backend, token: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # quiet
            pass

        def _send(self, status, body):
            data = json.dumps(body).encode("utf8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorised(self):
            if token and not hmac.compare_digest(self.headers.get("Authorization", "").encode("utf8"),
                                                 f"Bearer {token}".encode("utf8")):
                self._send(401, {"error": "unauthorised"})
                return False
            return True

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "model": backend.name})
            if not self._authorised():
                return
            if self.path == "/v1/entities/supported":
                return self._send(200, {"entities": list(backend.entities), "languages": list(backend.languages)})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authorised():
                return
            if self.path != "/v1/entities/analyze":
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._send(400, {"error": "bad Content-Length"})
            if length < 0:
                return self._send(400, {"error": "bad Content-Length"})
            if length > MAX_BODY_BYTES:
                return self._send(413, {"error": f"request body over {MAX_BODY_BYTES} bytes"})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                text = body["text"]
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                wanted = set(body.get("entities") or backend.entities) & set(backend.entities)
                threshold = float(body.get("score_threshold", 0.0))
                found = backend.analyze(text, str(body.get("language", "en")), wanted, threshold)
            except (KeyError, ValueError, TypeError) as e:   # includes a body that is not JSON
                return self._send(400, {"error": str(e)})
            for e in found:
                e.setdefault("recogniser", backend.name)
            self._send(200, {"entities": found, "model": backend.name})

    return Handler


def serve(backend: Backend, host: str = "127.0.0.1", port: int = 0, token: str = "") -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(backend, token))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", choices=["spacy", "hf", "gliner", "names"], default="spacy")
    ap.add_argument("--model", default="en_core_web_lg", help="spaCy package, or a Hugging Face model id")
    ap.add_argument("--names", help="word list for the names backend")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9201)
    ap.add_argument("--token-file", help="require this bearer token")
    args = ap.parse_args(argv)
    token = open(args.token_file, encoding="utf8").read().strip() if args.token_file else ""
    backend = {"spacy": lambda: SpacyBackend(args.model), "hf": lambda: HfBackend(args.model),
               "gliner": lambda: GlinerBackend(args.model), "names": lambda: NamesBackend(args.names)}[args.backend]()
    srv = serve(backend, args.host, args.port, token)
    print(f"entity service ({backend.name}) on http://{args.host}:{srv.server_address[1]}", file=sys.stderr)
    srv.serve_forever()


if __name__ == "__main__":
    main()
