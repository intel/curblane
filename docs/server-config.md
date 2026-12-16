# Configuring curblane-server: models, endpoints and tokens

`curblane-server` reads two kinds of settings, and keeps them apart on purpose.

The **policy** (`guardrail-policy.json`) says what is checked and what happens to a finding. It can be changed while the server runs, and a request may carry its own when the server is started to allow that. The **server config** says where the server listens, which token it requires, and where the model services are and which credentials reach them. It is read once at start-up, from a file the operator owns. A request can never change it, so a caller cannot make the server connect somewhere else or send a token to a host of its choosing.

```bash
curblane-server --config /etc/curblane/server.json
# or, for a process manager that starts the server with no arguments:
CURBLANE_CONFIG=/etc/curblane/server.json curblane-server
```

Anything given on the command line overrides the file, and the file overrides the built-in defaults. The environment variables that already existed (`CURBLANE_POLICY`, `CURBLANE_TOKEN`) keep working, and there are a few new ones below. A change to the file needs a restart.

## The file

```json
{
  "host": "127.0.0.1",
  "port": 47900,
  "policy": "guardrail-policy.json",
  "auditLog": "/var/log/curblane/audit.jsonl",
  "token": { "file": "secrets/curblane.token" },
  "backendToken": { "file": "secrets/backend.token" },
  "models": {
    "semantic": {
      "url": "http://127.0.0.1:9101/v1",
      "model": "prompt-guard-2-86m",
      "family": "prompt-guard",
      "timeoutMs": 3000
    },
    "alignment": {
      "url": "http://127.0.0.1:9102/v1",
      "model": "local-model",
      "timeoutMs": 20000,
      "token": { "env": "CURBLANE_ALIGNMENT_TOKEN" }
    }
  }
}
```

A relative path in the file is taken from the directory of the file. A key the server does not know, a value of the wrong type or a number out of range stops the start with the key's name (`config models.semantic: unknown key "modle"`), so a typo is not silently ignored. An example to copy is [`config/curblane-server.example.json`](../config/curblane-server.example.json).

| Key | Meaning | Flag or variable that overrides it |
|---|---|---|
| `host`, `port` | Where to listen. Default `127.0.0.1:8731`. A host that is not loopback needs a `token`. | `--host`, `--port`, `CURBLANE_HOST`, `CURBLANE_PORT` |
| `policy` | The policy file, or the directory holding `guardrail-policy.json`. | `--policy`, `CURBLANE_POLICY` |
| `auditLog` | A file that gets one JSON line per check, with the decision and none of the content ([the audit log](#the-audit-log)). | `--audit-log`, `CURBLANE_AUDIT_LOG` |
| `token` | The bearer token callers must send. | `--token-file`, `CURBLANE_TOKEN` |
| `requireToken` | Refuse to start without a token, even on loopback. For a deployment where a token is mandatory, so that a missing secret stops the start instead of leaving the port open. | `--require-token` |
| `allowedHosts` | Extra `Host` header names to accept. | `--allowed-host` |
| `backendToken` | One token for the model services below that have none of their own. | `--backend-token-file`, `CURBLANE_BACKEND_TOKEN` |
| `allowRemoteBackendToken` | Let `backendToken` be sent to a host that is not on this machine. | `--allow-remote-backend-token` |
| `models.semantic` | The classifier for the `semantic` check: `url`, `model`, `family` (`llama-guard`, `generic`, `granite-guardian`, `prompt-guard`), `timeoutMs`, `maxTokens`, `cacheEntries`, `token`. | `--semantic-*` |
| `models.alignment` | The judge for the `alignment` check: `url`, `model`, `timeoutMs`, `maxTokens`, `token`. It falls back to the semantic model's url, model and token for what it does not set. | `--alignment-*` |
| `models.judge` | The judge for `topic-control` and `grounding`: `url`, `model`, `timeoutMs`, `maxTokens`, `token`. It falls back to the alignment judge, then the semantic model. | `--judge-*` |
| `models.entity` | The service that finds names, addresses and places: `urls` (a list), `language`, `timeoutMs`, `scoreThreshold`, `cacheEntries`, `token`. | `--ner-*` |

The flags that tune a model further (a system prompt file, `--semantic-request-extra`, the Granite criteria) are not in the file yet; use the flags for those.

## Tokens

A token is never written in the config. It is named, and read when the server starts:

```json
"token": { "file": "secrets/backend.token" }
"token": { "env": "CURBLANE_ALIGNMENT_TOKEN" }
```

Give `file` or `env`, not both. A file is read and its trailing white space dropped. A token that is named and cannot be found is an error that stops the start (`... is missing or empty`): the model service would otherwise be called without credentials and answer 401 on every check, which looks like a model that says nothing.

There are three tokens, for three directions.

1. **The server's own token** (`token`). Every request to curblane must send `Authorization: Bearer <token>`. It is required when the server listens on anything but loopback, and recommended when other processes on the machine could reach the port. A caller that holds it can also answer approvals, so keep it away from the agent being screened ([rest-api.md](rest-api.md#2b-post-v1guardrailsdecision)).
2. **A model service's own token** (`models.<role>.token`). Sent as `Authorization: Bearer` to that service, wherever it is.
3. **The shared backend token** (`backendToken`). For the common case where one local secret protects every model server on the machine, behind reverse proxies, so each role does not repeat it. It is sent to a service that has no token of its own, **and only when the service's url points at this machine** (`localhost`, `127.x.x.x`, `::1`). A url that is anywhere else gets no token and a line on stderr says why; `allowRemoteBackendToken` is the explicit way to change that. The rule exists because a config is often copied, and a model url that has been edited to point elsewhere must not receive a secret meant for the local servers.

## Model servers on the same machine

A model server that cannot check a caller by itself (OpenVINO Model Server, llama.cpp's `llama-server` without `--api-key`) is best put behind a small reverse proxy that listens on the public loopback port, checks the `Host` header, requires the bearer token, and lets through only the paths the callers use. The server then listens on a private port nobody else knows. This is how the OpenVINO browser extension keeps its local model servers private, and it fits curblane directly: curblane calls `POST /v1/chat/completions` on the classifier and the judges (the `prompt-guard` family calls the server's rerank endpoint instead), and `POST /v1/entities/analyze` and `GET /v1/entities/supported` on an entity service, so an allow list of those paths is enough. Everything else on the model server (its web UI, slot and cache control, model load and unload) stays unreachable even with a valid token.

```text
curblane-server --config server.json
      |  Authorization: Bearer <backend token>
      v
reverse proxy 127.0.0.1:9101   (Host check, token, path allow list)
      |
      v
model server 127.0.0.1:19101   (private port)
```

## Plain HTTP and TLS

Curblane speaks plain HTTP in both directions and ships no certificate. A deployment that needs TLS adds it with its own certificates, in front of the connection, in one of two places.

- **From curblane to a model service that is only reachable over HTTPS** (with a private certificate authority, for example): a small proxy on the loopback interface that terminates the TLS, holds the authority's certificate and the service's credentials, and listens on plain HTTP for curblane. The `url` in the config then points at the proxy.
- **From callers to curblane**, when the server has to listen on an address other than loopback: a reverse proxy that does the TLS in front of it. The server refuses to listen off loopback without a bearer token, and `requireToken` makes a token mandatory everywhere.

## What the server reports

`GET /healthz` (also `GET /health`) says which roles the server has been given:

```json
{ "status": "ok", "checks": ["pii", "prompt-injection", "semantic"],
  "models": { "semantic": { "configured": true }, "alignment": { "configured": false },
              "judge": { "configured": false }, "entity": { "configured": false } } }
```

`configured` means the server has a url and a model for the role. It does not mean the service answers: that is not probed, because a service that is down is a failed check, and the policy says what a failed check means (`unavailableAction` on the `semantic` check, `onUnavailable` on the entity service). A supervisor that wants to know whether a model is up should call it, or check the service directly.

## The audit log

With `auditLog` (or `--audit-log`, `CURBLANE_AUDIT_LOG`) every check is appended to a file as one JSON line, `pass` included:

```json
{"kind":"evaluation","ts":"2026-10-30T14:03:22.418Z","conversation_id":"ses_1","context":{"checkpoint":"tool_call","stage":"tool_call","tool_name":"read"},"verdict":{"action":"pass"}}
```

A record describes the decision and carries none of the content: no prompt, no tool arguments, no text that was redacted. `context` and `verdict` are the same `ToAuditJson()` records the C++ library gives an `AuditSink` ([api-reference.md](api-reference.md#seams)). The server only appends; rotating, shipping and expiring the file are the operator's. A file that cannot be opened stops the start.

HTTP requests answered with a 4xx status also emit a separate JSON line on standard error,
whether or not `auditLog` is configured, for example `{"kind":"request_rejected","status":400}`.
It includes no request path, headers or body. Configure the service log collector to retain these
events and restrict log writes and access to authorized users; rotation and storage limits are the
operator's responsibility. Connections rejected before an HTTP response may not produce an event.
