# Documentation Index

**Quick Start Guide: [getting-started.md](getting-started.md)**: Architectural concepts, checkpoint lifecycle, verdict handling, server deployment, and C++ library integration (~15 min).

**A PDF of any document** (to send to someone who reads documents rather than repositories): `pip install markdown-it-py`, then
`python scripts/md_to_pdf.py docs/nemo-comparison.md` writes `nemo-comparison.pdf` in the current directory (headless Chrome or
Edge; `--out` names the file). PDFs are not kept in the repository.

- [**roadmap.md**](roadmap.md): What is open, what has shipped, and what the release still needs.
- [**project-differentiation.md**](project-differentiation.md): Architectural comparison with NeMo Guardrails, Purple Llama, and Guardrails AI: action-layer gating, provenance × transport × containment trust model, WebMCP integration, and sandbox awareness.
- [**intel-differentiation.md**](intel-differentiation.md): Where the optional neural classifier runs on Intel silicon (NPU, AMX, iGPU via OpenVINO).
- [**agent-eval-status.md**](agent-eval-status.md): Agent security benchmark status board (AgentDojo suites, $\tau$-bench, DoomArena) and empirical evaluation results.
- [**action-layer-enforcement.md**](action-layer-enforcement.md): Technical specification for gating consequential tool calls via MCP/WebMCP metadata and human-in-the-loop escalation.

## Core Documentation

| Guide | Description |
|---|---|
| [overview.md](overview.md) | **Overview:** what each guardrail area protects against and why, how the checkpoints and verdicts fit together, how agents that write and run code are covered, the MCP and WebMCP annotation work, and which models to plug in. |
| [getting-started.md](getting-started.md) | **Developer Quickstart:** Architecture overview, server execution, library integration, and policy configuration. |
| [architecture.md](architecture.md) | **Architecture on one page:** what curblane is, where it runs, what it holds and does not, PII detect / replace / restore, how it sits next to a network-level PII service, who owns what. |
| [checkpoints.md](checkpoints.md) | **Checkpoints:** the three rails, `source` and `trust`, which call to make at each point of an agent loop, and how other frameworks' hook names line up. |
| [rest-api.md](rest-api.md) | **REST API Reference:** Comprehensive specification of `curblane-server` endpoints (`/v1/guardrails/check`, `/v1/guardrails/wrap`, `/healthz`), JSON schemas, headers, and conversation tracking. |
| [threats-and-defenses.md](threats-and-defenses.md) | **Threat Model & Defenses:** Comprehensive mapping of attack vectors, canonicalization pipelines, and defense mechanisms. |
| [hardening.md](hardening.md) | **Hardening:** what to set before you rely on Curblane (failure modes, where the model runs, an injection no detector saw, files, original values, the server's callers), and why one engine is easier to get right than two. |
| [guard-model-deployment.md](guard-model-deployment.md) | **Deploying a guard model:** secure defaults: which model formats to serve and which never (pickle checkpoints, remote code), fetching at a fixed revision, a file manifest, loopback and tokens, fail-closed policy, and a checklist to run before relying on it. |
| [nemo-comparison.md](nemo-comparison.md) | **Curblane and NeMo Guardrails, measured:** a decision document for architects. Capabilities side by side (sourced to NeMo's documentation at v0.24.1), and results on the same texts and the same agents with the same model: AgentDojo (four suites), shell commands, agent-written code, PII, topic control, grounding, speed, and what either choice still requires. |
| [research-shell-command-safety.md](research-shell-command-safety.md) | **Shell command safety, prior art:** how other agents and tools decide which commands may run (allowlists, parsers, classifiers), what may be reused under which licence. |
| [plan-shell-command-safety.md](plan-shell-command-safety.md) | **Shell command safety, the plan:** the classifier's design (seven classes, bash, PowerShell, cmd.exe), how it is measured, and the revisions; results in [curblane-eval/shell](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md), code the agent writes and runs in [curblane-eval/code](https://github.com/kenchris/curblane-eval/blob/main/code/README.md). |
| [judge.md](judge.md) | **The model judge:** one model for the checks that ask a yes/no question the deployment words: `topic-control` (the user's message against the allowed topics), `grounding` (the answer against the turn's retrieved text, flag only) and `command-review` (a second opinion on commands the rules did not approve, which only adds strictness). |
| [alignment.md](alignment.md) | **Intent alignment:** the `alignment` check asks a judge whether a tool call follows from what the user asked, from the user's requests and the agent's actions (never the retrieved text); how the history is kept, the policy, and how one model can serve several roles. |
| [checks-reference.md](checks-reference.md) | **Checks Reference:** Parameter configuration, default thresholds, algorithms, and verdict semantics for all built-in checks. |
| [safe-web-fetch.md](safe-web-fetch.md) | **Writing a safe web fetch tool:** the requirements (addresses, redirects, credentials, deadlines, caps, hidden content), how a rendering tool is constrained, what to tell curblane about it, and the black-box conformance suite in `tests/fetch_conformance/` that checks a tool written in any language. |
| [tool-annotations.md](tool-annotations.md) | **Tool Calling Specification:** Field names, trust axes (`tool_provenance`, `tool_transport`, `tool_containment`), argument rules, and policy syntax. |
| [prompt-injection-defense-strategy.md](prompt-injection-defense-strategy.md) | **Defense-in-Depth Architecture:** Multi-layer architecture spanning L1 structural isolation to L3 human-in-the-loop gating. |
| [integrations/upgrading.md](integrations/upgrading.md) | **Upgrading a host:** what is source-compatible, the behaviour differences since `v0.1.0-alpha.2` with how to keep the old behaviour, a measurement of the PII detector delta, and how to run a host's own tests against the new engine before moving the pin. |
| [models-quickstart.md](models-quickstart.md) | **Models behind curblane, a quickstart:** serve a classifier, write the config file, attach it to an engine in C++ and check a tool result, with rules and model in one engine. |
| [models-providers.md](models-providers.md) | **Model providers:** run a model in your own process (OpenVINO, ONNX Runtime) behind a role and name it in the config file. The factory, what it gets, the rules it follows and a complete example that the tests build and run. |
| [models-config.md](models-config.md) | **The models config:** every key of the file that says where each model is served, shared by `curblane::models::Load` and `curblane-server --config`, with tokens, roles that share a model and the errors. |
| [server-config.md](server-config.md) | **Configuring `curblane-server`:** the config file (host, port, policy, tokens, the model services and their endpoints), how tokens are read and where they may be sent, model servers behind a reverse proxy, the health report and the audit log. |
| [integrations/event-hook-sidecar.md](integrations/event-hook-sidecar.md) | **A host with event hooks and a decision sidecar:** starting and supervising the server, which call for which host event, how verdicts map to allow / block / approve / change, state, approvals, models and tokens, time and failure, audit, and the contract test to write first. |
| [host-integration-guide.md](host-integration-guide.md) | **Integrating curblane into an application:** the surfaces of an agent host and what curblane gives each, an adoption path in five levels, the reference loop, what to put in the context, what to do with each verdict, state to keep, where to enforce, testing, pitfalls. |
| [embedding.md](embedding.md) | **Embedding curblane in another project:** the build contract between the library and a host: targets, what is selected by what, pinning a release, who tests what. |
| [api-reference.md](api-reference.md) | **API reference:** the C++ library and the JSON wire format: `GuardrailEngine`, `CheckContext`, `Verdict`, `Policy`, the seams, `curblane::pii`, the checks, guarantees, versioning. |
| [performance.md](performance.md) | **Performance:** what each check costs, measured on Windows and Linux: per rail, small calls, the server, substitution lists, adversarial inputs, and what to do about the slow path. |
| [policy-cookbook.md](policy-cookbook.md) | **Policy cookbook:** recipes (region detectors, stand-ins, a trusted system with a local model only, per-tool real values, enterprise lock-down), how policies combine. Every example is lint-tested. |
| [substitution.md](substitution.md) | **Substitution:** stand-ins for personal data instead of redaction. Why it exists, how it works, the contract, policy rules for approved tools and local models, building the UI, pros and cons. |
| [entity-models.md](entity-models.md) | **Which model finds names and addresses:** three finalists (spaCy `en_core_web_lg` as Presidio uses it, `bert-small-pii-detection`, GLiNER PII) and the two best side by side, measured end to end, with pros and cons, licence, base model, training data, file formats and what is not established. |
| [privacy-levels.md](privacy-levels.md) | **Privacy levels:** four levels (kept, identifies a person, harms if leaked, usable at once), the packs `pl2`, `pl3`, `pl4`, and which types sit at which level. |
| [contextual-privacy.md](contextual-privacy.md) | **Contextual privacy:** finding what a text means (health, money, movements, secrets) with a local model, readable reversible labels, the memory guard that keeps the list between sessions, downlink restore, and what is never written to disk. |
| [presidio-coverage.md](presidio-coverage.md) | **Against Presidio:** every Presidio recogniser and the answer (covered, covered by the shapes policy, needs a model, not covered and why), where curblane is stricter and where Presidio is ahead. |
| [entity-recognition.md](entity-recognition.md) | **Names, addresses and places:** the recogniser plug-in a named-entity model sits behind, the `--ner-url` protocol, the policy, what happens when the model is down, where the text goes, and measured results against Presidio. |
| [pii-f1-benchmark.md](pii-f1-benchmark.md) | **PII F1 on five public datasets:** curblane, curblane with each of four models, and Presidio, scored in the definitions of the PII-TRACE paper, with speed, which model to pick, what the benchmark does not show, our own suites, and the commands to reproduce all of it. |
| [pii-detection.md](pii-detection.md) | **PII Detection:** How personal data is found and validated, the detector catalog, configuration, performance, and how to add a detector. |
| [source-layout.md](source-layout.md) | **Source layout:** which file holds what, how to add a check, how to add an injection pattern. |
| [coverity.md](coverity.md) | **Static-Analysis Checklist:** Exception-safety patterns Coverity/clang-tidy have flagged in registered check closures, and what to check before committing similar code. |
| [integrations/adapters-and-the-library.md](integrations/adapters-and-the-library.md) | **Adapters and the C++ library:** which adapter has a C++ counterpart and which does not and why, the logic that exists in more than one language and the test that keeps each equal, the memory guard from C++, adding an adapter. |
| [integrations/](integrations/) | **Integration Guides:** In-process C++, HTTP sidecar, and gateway proxy integration guides. |
| [integrations/openclaw-plugin.md](integrations/openclaw-plugin.md) | **An OpenClaw plugin:** which hook for which curblane call, the host approval, timeouts, and where the hooks are too weak (tool results). |
| [integrations/http-supervisor.md](integrations/http-supervisor.md) | **Behind an HTTP supervisor (OpenShell):** a PII service that sees whole request and response bodies: which call at which hook, redact and restore with a per-conversation list, restoring by destination, and what goes wrong. |
| [agent-eval-status.md](agent-eval-status.md) | **Evaluation Status:** Empirical results and methodology across AgentDojo and $\tau$-bench evaluation runs. |
Reproducible benchmark data and run artifacts: [curblane-eval](https://github.com/kenchris/curblane-eval).

