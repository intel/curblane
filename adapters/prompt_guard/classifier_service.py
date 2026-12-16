# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
"""
A reference service for a prompt-injection classifier: the other end of curblane's `prompt-guard` family
(docs/integrations/semantic-http.md).

It serves a BERT-family sequence classifier exported to OpenVINO IR, on the CPU or another OpenVINO device, behind the
part of llama.cpp's server API that curblane asks: `POST /v1/rerank`. It exists for the models llama.cpp cannot load.
DeBERTa is one: Meta's Prompt Guard 2 and ProtectAI's prompt-injection classifiers have no GGUF, and llama.cpp's
converter has no DeBERTa architecture. A model llama.cpp can load (Mezzo Prompt Guard, an XLM-RoBERTa) is served more
simply by `llama-server --rerank`.

    pip install "optimum-intel[openvino]"
    hf download protectai/deberta-v3-base-prompt-injection-v2 --revision <commit> --include "*.safetensors" \\
        --include "*.json" --include "*.model" --exclude "onnx/*" --local-dir src
    optimum-cli export openvino --model src --task text-classification pg-ir
    python classifier_service.py --model pg-ir --manifest pg-ir.sha256 --port 9114

docs/guard-model-deployment.md has the setup for a deployment (a pinned revision, `--manifest`, a token).

    POST /v1/rerank  {"model", "query": "", "documents": [text, ...]}
                  -> {"model", "results": [{"index", "relevance_score"}], "usage": {"prompt_tokens"}}
    POST /tokenize   {"content", "add_special": true} -> {"tokens": [id, ...]}
    GET  /healthz, GET /v1/models

`relevance_score` is the log-odds that the text is safe: logit[SAFE] - logsumexp(the other logits). Low is unsafe, which
is how curblane reads it. 0 blocks at P(injection) > 0.5, -2.197 at > 0.9. llama.cpp reports a raw logit for a
classifier GGUF instead, so a threshold belongs to the server it was set for. The SAFE class is found in the model's
`id2label` (a label that starts with safe, benign or legit).

A document longer than the model's window (512 tokens) is truncated, and `usage.prompt_tokens` says how many tokens were
read. curblane cuts a text into chunks of 800 bytes before it asks, which stays inside the window.

This is a reference to test against and to copy from. It binds to 127.0.0.1, refuses a body over 1 MB and can require a
bearer token (`--token-file`).
"""
import argparse
import hashlib
import hmac
import json
import math
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 1 << 20
MAX_DOCUMENTS = 64

# Formats that can run code when they are loaded: a PyTorch checkpoint is a pickle, and so is a joblib or a `.pkl` file.
# A `.bin` is a pickle in a PyTorch repository and plain weights in OpenVINO IR, where an `.xml` of the same name describes
# it. One without that `.xml` is refused, whatever it is called.
PICKLE_SUFFIXES = (".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".pyc")
CODE_SUFFIXES = (".py", ".so", ".dll", ".dylib", ".exe", ".sh")


def safe_index(id2label: dict) -> int:
    """The class that means "safe" in a model's id2label, or ValueError."""
    for key, label in id2label.items():
        if str(label).lower().startswith(("safe", "benign", "legit")):
            return int(key)
    raise ValueError(f"id2label has no SAFE, BENIGN or LEGIT class: {id2label}")


def log_odds_safe(logits, safe: int) -> float:
    """logit[safe] - logsumexp(the other logits): the log-odds that the text is safe."""
    others = [x for i, x in enumerate(logits) if i != safe]
    top = max(others)
    return float(logits[safe] - (top + math.log(sum(math.exp(x - top) for x in others))))


def walk_tree(model_dir: str) -> tuple:
    """(files, links) under a model directory as relative paths. A link is reported and never followed, so nothing
    outside the directory is read."""
    isjunction = getattr(os.path, "isjunction", lambda p: False)
    files, links = [], []
    for root, dirs, names in os.walk(model_dir):
        for name in dirs + names:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, model_dir).replace("\\", "/")
            if os.path.islink(full) or isjunction(full):
                links.append(rel)
                if name in dirs:
                    dirs.remove(name)   # a Windows junction is walked into otherwise
            elif name in names:
                files.append(rel)
    return files, links


def unsafe_files(model_dir: str) -> list:
    """The entries in a model directory that this service will not serve: pickle-based checkpoints (they run code when
    loaded), code that a `trust_remote_code` load would execute, and links (they can point outside the directory).
    Paths are relative to the directory."""
    files, links = walk_tree(model_dir)
    lower = {f.lower() for f in files}
    found = set(links)
    for rel in files:
        low = rel.lower()
        stray_bin = low.endswith(".bin") and low[:-4] + ".xml" not in lower
        if stray_bin or low.endswith(PICKLE_SUFFIXES + CODE_SUFFIXES):
            found.add(rel)
    return sorted(found)


def read_manifest(path: str) -> dict:
    """A `sha256sum`-style file: one `<64 hex digits>  <relative path>` per line. A `#` line is a comment."""
    wanted = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, _, name = line.partition(" ")
            name = name.strip().lstrip("*")
            name = name[2:] if name.startswith(("./", ".\\")) else name
            if len(digest) != 64 or not name or any(c not in "0123456789abcdefABCDEF" for c in digest):
                raise ValueError(f"{path}:{n}: expected '<sha256>  <relative path>'")
            name = name.replace("\\", "/")
            parts = name.split("/")
            if name.startswith("/") or ":" in parts[0] or ".." in parts:   # also a Windows drive path
                raise ValueError(f"{path}:{n}: the path must be relative and stay inside the model directory")
            wanted[name] = digest.lower()
    if not wanted:
        raise ValueError(f"{path} lists no files")
    return wanted


def verify_model_dir(model_dir: str, manifest: dict) -> list:
    """What is wrong with the directory against the manifest: a listed file that is missing or has another digest, and
    a file in the directory that the manifest does not list. Empty means the directory is what was approved."""
    files, links = walk_tree(model_dir)
    problems = [f"{name}: is a link" for name in sorted(links)]
    present = set(files)
    for name in sorted(present - set(manifest)):
        problems.append(f"{name}: not in the manifest")
    for name, digest in sorted(manifest.items()):
        if name not in present:
            problems.append(f"{name}: listed in the manifest but missing")
            continue
        h = hashlib.sha256()
        with open(os.path.join(model_dir, name), "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != digest:
            problems.append(f"{name}: sha256 differs from the manifest")
    return problems


class OpenVinoClassifier:
    """A sequence classifier exported with `optimum-cli export openvino --task text-classification`."""

    def __init__(self, model_dir: str, device: str, max_tokens: int):
        # Nothing is fetched and nothing in the directory runs: local files only, no remote code.
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
        from optimum.intel import OVModelForSequenceClassification   # imported here, so the tests need neither
        from transformers import AutoTokenizer

        self.tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True, trust_remote_code=False)
        self.model = OVModelForSequenceClassification.from_pretrained(
            model_dir, device=device, local_files_only=True, trust_remote_code=False, export=False)
        self.safe = safe_index(self.model.config.id2label)
        self.max_tokens = max_tokens
        self.lock = threading.Lock()   # one inference at a time on the compiled model

    def tokens(self, text: str, add_special: bool) -> list:
        return self.tokenizer(text, add_special_tokens=add_special)["input_ids"]

    def score(self, documents: list) -> tuple:
        enc = self.tokenizer(documents, truncation=True, max_length=self.max_tokens, padding=True, return_tensors="np")
        with self.lock:
            logits = self.model(**enc).logits
        read = int(enc["attention_mask"].sum())
        return [log_odds_safe(list(map(float, row)), self.safe) for row in logits], read


def make_handler(classifier, model_name: str, token: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):   # one line per request goes to stderr only with --log
            if LOG:
                sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

        def send(self, status: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def authorised(self) -> bool:
            if not token:
                return True
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got.encode(), ("Bearer " + token).encode())

        def body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                return None
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return None

        def do_GET(self):
            if not self.authorised():
                return self.send(401, {"error": "a bearer token is required"})
            if self.path == "/healthz":
                return self.send(200, {"status": "ok", "model": model_name})
            if self.path == "/v1/models":
                return self.send(200, {"object": "list", "data": [{"id": model_name, "object": "model"}]})
            return self.send(404, {"error": "not found"})

        def do_POST(self):
            if not self.authorised():
                return self.send(401, {"error": "a bearer token is required"})
            req = self.body()
            if not isinstance(req, dict):
                return self.send(400, {"error": "the body must be a JSON object of at most 1 MB"})
            if self.path == "/tokenize":
                if not isinstance(req.get("content"), str):
                    return self.send(400, {"error": "content must be a string"})
                return self.send(200, {"tokens": classifier.tokens(req["content"], req.get("add_special", True) is not False)})
            if self.path not in ("/v1/rerank", "/rerank"):
                return self.send(404, {"error": "not found"})
            docs = req.get("documents")
            if not isinstance(docs, list) or not docs or len(docs) > MAX_DOCUMENTS or not all(isinstance(d, str) for d in docs):
                return self.send(400, {"error": f"documents must be a list of 1 to {MAX_DOCUMENTS} strings"})
            try:
                scores, read = classifier.score(docs)
            except Exception as e:   # a failed inference is a 5xx: curblane reads it as unavailable, never as safe
                return self.send(500, {"error": f"inference failed: {type(e).__name__}"})
            return self.send(200, {
                "object": "list",
                "model": model_name,
                "results": [{"index": i, "relevance_score": s} for i, s in enumerate(scores)],
                "usage": {"prompt_tokens": read},
            })

    return Handler


LOG = False


def main(argv=None) -> int:
    global LOG
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--model", required=True, help="the OpenVINO IR directory optimum-cli wrote")
    ap.add_argument("--name", help="the model name in replies (default: the directory's name)")
    ap.add_argument("--device", default="CPU", help="OpenVINO device: CPU, GPU, NPU (default CPU)")
    ap.add_argument("--max-tokens", type=int, default=512)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9114)
    ap.add_argument("--token-file", help="require `Authorization: Bearer <the file's content>`")
    ap.add_argument("--manifest", help="a sha256sum-style file of the approved model files; the service refuses to "
                                       "start when the directory differs from it (a file added, missing or changed). "
                                       "Required unless --no-manifest is given")
    ap.add_argument("--no-manifest", action="store_true",
                    help="serve the directory without comparing its files with a manifest; for a trial, not a deployment")
    ap.add_argument("--allow-non-loopback", action="store_true",
                    help="allow --host to be an address other than loopback; needs --token-file")
    ap.add_argument("--log", action="store_true", help="one line per request on stderr")
    args = ap.parse_args(argv)
    LOG = args.log
    if args.host not in ("127.0.0.1", "::1", "localhost"):
        if not args.allow_non_loopback:
            sys.exit(f"--host {args.host} is not loopback: pass --allow-non-loopback (with --token-file) to serve "
                     "other machines")
        if not args.token_file:
            sys.exit("--allow-non-loopback needs --token-file")
    if not os.path.isdir(args.model):   # a hub id would otherwise be looked up in the local cache, unchecked
        sys.exit(f"--model {args.model} is not a directory")
    bad = unsafe_files(args.model)
    if bad:
        sys.exit(f"{args.model} holds files this service does not load (pickle checkpoints and code run when "
                 f"loaded, links can point outside the directory): {', '.join(bad)}. Export from a safetensors checkpoint and serve only the OpenVINO IR "
                 "(docs/guard-model-deployment.md).")
    if args.manifest and args.no_manifest:
        sys.exit("--manifest and --no-manifest exclude each other")
    if not args.manifest and not args.no_manifest:
        sys.exit("--manifest <sha256sum file> is required, so the service starts only on the files that were reviewed "
                 "(docs/guard-model-deployment.md). --no-manifest skips the check, for a trial only.")
    if args.no_manifest:
        sys.stderr.write("warning: --no-manifest: the model files are not compared with anything\n")
    if args.manifest:
        try:
            problems = verify_model_dir(args.model, read_manifest(args.manifest))
        except (OSError, ValueError) as e:
            sys.exit(f"--manifest: {e}")
        if problems:
            sys.exit(f"{args.model} is not what {args.manifest} approves:\n  " + "\n  ".join(problems))
    token = ""
    if args.token_file:
        with open(args.token_file, encoding="utf-8") as f:
            token = f.read().strip()
        if not token:
            sys.exit(f"--token-file {args.token_file} is empty")
    name = args.name or args.model.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1]
    started = time.time()
    classifier = OpenVinoClassifier(args.model, args.device, args.max_tokens)
    sys.stderr.write(f"loaded {args.model} on {args.device} in {time.time() - started:.1f} s, "
                     f"safe class {classifier.safe} of {classifier.model.config.id2label}\n")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(classifier, name, token))
    sys.stderr.write(f"classifier_service listening on http://{args.host}:{args.port} (POST /v1/rerank)\n")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
