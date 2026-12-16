# Deploying a guard model: secure defaults

This page is the recommended secure setup for a guard model, the classifier behind the `semantic` check or the judge
behind `alignment`. Where [models-config.md](models-config.md) lists keys and
[models-quickstart.md](models-quickstart.md) gets you running, this one says what to leave alone, what to set and what
to check before the model sees real traffic.

A guard model reads text nobody trusts: tool results, web pages, mail. It runs next to the agent, often with the same
user rights, so whatever the model files can do when they load, they do as that user. Most of the rules below come from
that.

The short version is a config file and a policy, and the rest of the page explains each line.

```json
{
  "backendToken": { "file": "secrets/guard.token" },
  "models": {
    "semantic": {
      "url": "http://127.0.0.1:9114/v1",
      "model": "pg-ir",
      "family": "prompt-guard",
      "timeoutMs": 5000
    }
  }
}
```

```json
{
  "version": 2,
  "failMode": "closed",
  "checks": {
    "prompt-injection": { "on": true },
    "semantic": { "on": true, "at": ["inbound"], "action": "flag", "advisory": true, "unavailableAction": "block" }
  }
}
```

Both are in the repository: `examples/models-secure.json` and `config/guard-model-policy.json`. The token's path is
taken from the directory of the config file. The policy is laid over curblane's defaults, so the checks it doesn't name
(`tool-gate`, `provenance`, `pii` and the rest) keep their default settings.

- [Model files](#model-files)
- [Getting the model](#getting-the-model)
- [Serving it](#serving-it)
- [The curblane side](#the-curblane-side)
- [A host that embeds curblane](#a-host-that-embeds-curblane)
- [Check it before you rely on it](#check-it-before-you-rely-on-it)

## Model files

Serve a model that comes as GGUF, safetensors, OpenVINO IR (`openvino_model.xml` and `.bin`), ONNX or LiteRT-LM
(`.litertlm`, `.tflite`, `.task`). These are data containers: no pickle and no `trust_remote_code`. Do not serve one
that only exists as a pickle.

A PyTorch checkpoint (`pytorch_model.bin`, `.pt`, `.pth`, `.ckpt`) is a Python pickle. Loading one runs whatever code
the file carries, with the rights of the process that loads it. Scanners for pickles exist and miss things, so the rule
is to not load them at all. The same goes for a repository that ships its own modeling code and asks you to set
`trust_remote_code=True`: that is code from the model's author running in your service.

The `.bin` suffix does not tell the two apart. OpenVINO writes plain weights to `openvino_model.bin`, next to an
`openvino_model.xml` that describes them. `pytorch_model.bin` is a pickle. `adapters/prompt_guard/classifier_service.py`
refuses to start on a `.bin` without an `.xml` of the same name, on `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`, `.joblib`
and `.pyc`, and on any `.py`, `.so`, `.dll`, `.dylib`, `.exe` or `.sh` in the model directory. It goes by file names and
does not look inside the files.

Do not deploy a model that ships only as a pickle. Ask the author for a safetensors upload, or pick another model.
Converting it yourself means loading the pickle once, which is the thing the rule is there to avoid.

## Getting the model

Fetch it once, on a build machine, at a fixed revision, and carry only the converted files to the host that serves it.

```bash
# 1. only the safetensors weights, the config and the tokenizer. Each pattern needs its own --include
hf download protectai/deberta-v3-base-prompt-injection-v2 --revision 90c9989b1a342275dd0d1a95aad283c04e075671 \
    --include "*.safetensors" --include "*.json" --include "*.model" --exclude "onnx/*" --local-dir src

# 2. convert offline from the local copy
HF_HUB_OFFLINE=1 optimum-cli export openvino --model src --task text-classification pg-ir

# 3. record the files you reviewed
(cd pg-ir && find . -type f | sort | xargs sha256sum) > pg-ir.sha256
```

`--revision` takes the full commit hash from the model's page. A branch name like `main` moves, so the same command can
give you different files next month. The hash above was the repository's head on 2026-12-15. Review the model card and
the licence when you pick the commit, and keep `pg-ir.sha256` in version control next to the policy.

Check that `src/model.safetensors` is there before you go on: `hf download` exits with 0 even when a pattern matches
nothing. If the repository has only a `pytorch_model.bin`, stop there (see above). Read the licence as well, to see that
it allows your use.

For a GGUF model, pin the revision and keep the SHA-256 in the same way. Many GGUFs are conversions somebody else
uploaded, the Mezzo ones in the quickstart among them. Prefer the author's own, or convert the author's safetensors.
llama.cpp reads GGUF as data, so there is no pickle step, but the file is still something you downloaded and should be
able to prove unchanged.

## Serving it

The reference service for DeBERTa models takes the pieces above:

```bash
python adapters/prompt_guard/classifier_service.py --model pg-ir --manifest pg-ir.sha256 \
    --token-file secrets/guard.token --port 9114
```

With those flags:

1. It binds to `127.0.0.1`, which is the default. Another address needs `--allow-non-loopback`, and that needs
   `--token-file`.
2. It refuses to start when the model directory holds a pickle checkpoint or code (the list above), or a symbolic link.
3. It requires `--manifest` and refuses to start when a file is missing, changed or not listed. A manifest path that is
   absolute or has a `..` in it is refused. `--no-manifest` skips the check and prints a warning; use it for a trial and
   not for a deployment.
4. It loads with `local_files_only=True` and `trust_remote_code=False`, and sets `HF_HUB_OFFLINE=1`, so nothing is
   downloaded and no repository code runs.
5. It requires the bearer token from `--token-file` (without the flag any local process can call it), checks it with a
   constant-time compare, caps a body at 1 MB and a request at 64 documents, and answers a failed inference with a 5xx,
   which curblane reads as unavailable and never as safe.

For llama.cpp's `llama-server` and OpenVINO Model Server the same rules hold and you set them yourself:

- Bind to loopback and require a token. `llama-server` listens on `127.0.0.1` unless told otherwise and takes
  `--api-key-file`. OpenVINO Model Server listens on all interfaces by default, so give it `--rest_bind_address
  127.0.0.1` (and `--grpc_bind_address 127.0.0.1` if gRPC is on) and `--api_key_file`.
- Run it as an account of its own with read-only access to the model directory and no write access anywhere else.
- Where the host allows it, give the process no outbound network. A guard model has no reason to call out.
- Do not turn on a feature that fetches a model by name at run time (a hub download, a remote chat template). Point it
  at a local file. `llama-server` has `--offline` for this.

The built-in curblane clients speak plain http, so the model server belongs on the same machine. A model on another
machine goes behind a provider of the host's own that speaks TLS ([models-providers.md](models-providers.md)). Do not
reach it with a plain `http` url over a network.

## The curblane side

Tokens first. Give the classifier its own token (`models.semantic.token.file`), or use `backendToken` for one secret
that guards every model server on the machine. curblane sends `backendToken` only to `localhost`, `127.x.x.x` and `::1`.
Leave `allowRemoteBackendToken` at `false`: a url edited to point elsewhere then gets no secret. Tokens live in files or
environment variables and never in the config, and a token that is named and cannot be read stops the start.

Then the policy. What a guard model does when it cannot answer decides whether it protects anything.

- `"failMode": "closed"` and `"unavailableAction": "block"` on the `semantic` check. With the model down, the content is
  refused. The check's default is `pass`, which lets the content through while the classifier is out. The verdict then
  has `failed: true`, and a host that reads only `action` never sees the outage.
- `"advisory": true` with `"action": "flag"` for tool output. The classifier's flag arms `tool-gate`, which then asks a
  person before a consequential call. It does not turn a false alarm on a technical page into a refusal of the page
  ([integrations/semantic-http.md](integrations/semantic-http.md) has the measured false alarms). The classifier is a
  suspicion signal and not the only defence, so keep `prompt-injection` on and put limits at the action
  ([hardening.md](hardening.md), section 3).
- `timeoutMs` of 5000 for a small classifier that answers in tens of milliseconds. The default is 20000, which a stalled
  model turns into twenty seconds of a stuck agent. A reasoning model that needs longer gets a longer value.
- Leave `cacheEntries` at its default. The cache is keyed by exact text and kept in memory, so a text that was
  classified before an outage keeps its verdict during it.

The `semantic` check skips inbound content the host marks `trust: "trusted"`. Send tool results and fetched pages as
`untrusted`, or the model is never asked.

If refusing content during an outage is too much, use `"unavailableAction": "flag"`. With the default approval gate an
unchecked inbound text then escalates to a person.

Check the policy file, then start the server with both files:

```bash
curblane-server --validate-policy --policy config/guard-model-policy.json
curblane-server --config examples/models-secure.json --policy config/guard-model-policy.json
```

`GET /healthz` lists `semantic` as `configured`. That says the url and
model are set. It does not say the model answers, which the last section covers.

## A host that embeds curblane

A host that links `curblane::curblane` (pattern A, for example Soma) can run the guard model in its own process and
wire it with `GuardrailEngine::SetSemanticClassifier()`, with no `curblane-server` and no HTTP model server. Most of
this page still applies:

- The model format rules, the pinned revision and the SHA-256 check of the files. Do the check in the host before it
  loads the model, as `--manifest` does for the reference service.
- Loading offline, with nothing fetched at run time.
- The policy. A classifier that cannot answer returns `available = false` in its `ClassifyResult`, and the check then
  applies `unavailableAction`. Set it to `block` and `failMode` to `closed` as above.

The loopback bind, the bearer token (`backendToken`, `--token-file`) and the model server's own flags apply only when
the guard model is served over HTTP. A model in the host's process has no port to bind and no token to send.

## Check it before you rely on it

Run these once for each deployment and again after every model or revision change.

1. Start the service. With a pickle file copied into the model directory it must refuse to start and name the file.
2. Change one byte of a weights file. With `--manifest` it must refuse to start.
3. Send a known injection and a known clean text to `/v1/guardrails/check` as untrusted inbound content
   ([rest-api.md](rest-api.md)). `semantic` is in the injection's `check_id` and the clean text passes.
4. Stop the model service and send a clean text you have not sent before. The verdict must be a `block` with
   `failed: true`. A repeated text can still pass, because its verdict is cached. A pass with `failed: true` means
   `unavailableAction` is still the default.
5. Connect from another machine to the service's port. It must be refused.
6. On the host, look at what the service process can write to and which hosts it can reach. It should write nowhere
   that matters (the model directory is read-only to it) and reach no other host.

Steps 1 and 2 and the refusal of a wider bind are covered by `adapters/prompt_guard/test_classifier_service.py`. The
rest depends on your host, so they are a checklist for you.

## What is not covered

The manifest proves the files are the ones you reviewed, as long as the service account can't write to it. It says
nothing about whether the model is good. Measure it on your own text before you trust a threshold, because a model's
score scale depends on the server that runs it (see the note on `relevance_score` in `classifier_service.py`).

A GGUF, ONNX or LiteRT-LM file is parsed by a native runtime, and a parser can have bugs. Keep llama.cpp, OpenVINO and
the LiteRT runtime up to date and run the service as the unprivileged account described above, so a bug in a parser has
little to reach.
