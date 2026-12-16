# Architectural & Competitive Differentiation

What sets `curblane` apart from other agent-guardrail systems: action-layer enforcement, the provenance × transport × containment trust model, native WebMCP integration, and deterministic runtime gating.

---

## Executive Summary

Traditional guardrail systems operate primarily as **content-filtering pipelines**, inspecting prompt and completion text for disallowed words or harmful content. `curblane` incorporates robust text screening at the `inbound` and `outbound` stages, but its core architectural differentiation centers on the **`tool_call` action layer** and a **multi-dimensional trust model**:

1. **Action-Layer Enforcement:** Rather than corrupting valid task context via aggressive redaction, `curblane` evaluates the consequential action itself before execution.
2. **Multi-Axis Trust Matrix:** Decisions evaluate **provenance** (origin), **transport** (communication channel), and **containment** (sandbox boundaries).
3. **Deterministic Performance:** Native C++ execution with zero external cloud dependencies or LLM judge overhead: microseconds for PII, credential and action-layer checks, about 40 µs per KB of ordinary text for injection screening ([performance.md](performance.md)).

---

## 1. Enforce at the Action Layer (Preserving Task Utility)

Indirect prompt injection attacks frequently reside inside benign data essential for task completion (financial statements, invoices, email bodies). Aggressive text redaction breaks task utility on content-heavy workflows.

`curblane` resolves this by gating the **consequential tool call** (e.g., executing a fund transfer, updating a credential, dispatching an email) when untrusted content has entered the turn context, escalating to human approval (`escalate`). The model's input content remains intact, preserving full utility for benign analysis while blocking unauthorized actions.

## 2. Multi-Dimensional Trust Model: Provenance × Transport × Containment

`curblane` structures tool evaluation across three explicit architectural axes:

| Axis | Values | Security Evaluation |
|---|---|---|
| **Provenance** | `first-party` · `webmcp` · `third-party` · `unknown` | Authority of tool metadata and risk claims. |
| **Transport** | `in-process` · `stdio` · `http-localhost` · `http-remote` · `webmcp` | Data egress potential and communication risk. |
| **Containment** | `fs_scope` (none/workspace/full-ro/host) · `network` (none/allowlist/open) | Physical constraints enforced by host sandboxing. |

### Asymmetric Trust Policy
- **Risk-reducing annotations** (`read_only: true`, `consequential: false`) are honored only from verified `first-party` and `webmcp` sources.
- **Risk-increasing annotations** (`consequential: true`, `open_world: true`) are enforced regardless of provenance.
- **Sandbox containment** (`network: "none"`) automatically adjusts mechanical risk verdicts (downgrading exfiltration escalations to informational flags where physical network egress is blocked).
provenance: a third-party server that says "trust me, I'm read-only" gets no
bypass. A risk-*increasing* hint is honoured from anyone. Full model:
[tool-annotations.md](tool-annotations.md).

## 3. WebMCP is a first-class tool source

[WebMCP](https://github.com/webmachinelearning/webmcp) lets a web page expose
tools to an agent via `document.modelContext.registerTool`. `curblane` treats
`provenance: "webmcp"` distinctly:

- its `ToolAnnotations` (`readOnlyHint`, `untrustedContentHint`,
  `consequentialHint`) are trusted **more** than a third-party MCP server's:
  the site controls the tool calls and they manipulate *that site*, not your
  filesystem;
- the blast radius is the page origin (browser sandbox), so `tool-gate`
  **softens**: a pessimistically-consequential WebMCP call becomes a `flag`,
  not an `escalate`, unless the page attached an explicit
  `consequentialHint: true`.

No other guardrail project has a WebMCP concept. As agentic browsing lands in
Chrome, this is a gap `curblane` already fills.

## 4. Sandbox-aware: it defers to containment

Sandboxed-by-default is now the norm, not an edge case: Claude Code's newer
default runs tools sandboxed; a host application can run shell/file tools
in a bwrap sandbox with a mounted workspace, and stdio MCP servers with an
HTTP-endpoint allow-list. `curblane` reads `tool_containment` and **downgrades
the mechanical verdict where the sandbox already makes the risk impossible**:

- `network: "none"` ⇒ an `exfil` `escalate` (PII/secret in the args) becomes a
  `flag`: the data physically cannot leave;
- `fs_scope: "workspace"` ⇒ a `mutating` shell command (`rm -rf build`) on a
  suspicious turn becomes a `flag`: the blast radius is a regenerable dir, not
  `~/.ssh`.

It does **not** downgrade a *semantically* consequential action:
`consequentialHint: true` ("transferring money") stays escalate-worthy no
matter how tight the sandbox, because the consequence is in the outside world
the tool reaches by design. The principle: hints reason, the sandbox enforces,
`curblane` defers to the stronger control.

## 5. Shell / CLI tools are classified by the command, not the name

A whole class of agents (Claude Code, OpenHands, Aider, Open Interpreter,
"OpenClaw"-style CLI agents) run everything through one or two tools
(`bash`, `run_command`). Per-*tool* annotations are useless there: a blanket
`consequentialHint: true` on `bash` is correct but gating every call makes the
agent unusable.

`curblane`'s `argRules` classify the **command string**: `bash("git status")`
is read-only (passes), `bash("rm -rf build")` is mutating (escalates on a
suspicious turn, or `flag` under a workspace sandbox),
`bash("curl … -d @secrets.env")` is egress (the command string is scanned for
PII **and** a credential class: API keys, bearer tokens, private-key blocks,
`SECRET=` env vars). A consumer with its own command parser passes explicit
per-call annotations instead. See
[tool-annotations.md](tool-annotations.md#shell--cli-tools--argrules).

## 6. No LLM judge

No check in `curblane` asks a model *"is this safe?"*. The security-critical
decisions (`destructive`, `exfil`, `tool-gate`) are **deterministic rule
evaluations**. This aligns with the formal-verification approaches described
by [ePCA](https://arxiv.org/abs/2605.29251) and [ShieldAgent](https://arxiv.org/abs/2503.22738):
for money / data / infra actions an LLM judge must not be the final authority,
because the judge is itself promptable. The `semantic` seam is a bounded,
scored *classifier* (Prompt Guard / Llama Guard), not a judge, and it's
optional.

## 7. Structural isolation is the front line, and it's language-independent

Before any pattern check, every untrusted segment is wrapped
`<untrusted_content source="…">` and the system prompt carries one standing
rule. This works by recognising the **source**, not the attack, so it holds
against multilingual, transliterated and novel-phrasing injection that every
English-biased regex and moderation model misses. The pattern checks are
explicitly defence-in-depth *behind* the wrapper.

## 8. One dependency-free implementation: a library, not a framework

- **One security control, one codebase.** The RFC's stated anti-pattern is two
  copies of a security control that drift; `curblane` is the canonical copy an
  agent loop and an HTTP endpoint both call.
- **No Python validator hub.** Guardrails AI distributes validators via a Hub
  (a supply-chain surface); `curblane`'s checks are a fixed, in-repo,
  dependency-free C++ set (one vendored header). Relevant when your threat model
  includes [malware that targets AI scanners](https://socket.dev/blog/npm-package-uses-prompt-injection-and-token-flooding-to-disrupt-ai-malware-scanners).
- **No framework lock-in.** Today it has no dialog-flow engine (as NeMo/Colang
  has) and does not wrap the LLM call. Three ways in: in-process C++ library, HTTP sidecar,
  gateway adapter ([integrations/](integrations/)), and it leans on the OpenAI
  gateway you already run rather than shipping [its own proxy](integrations/README.md#not-building-a-first-party-proxy).
- **Deterministic and synchronous.** Microseconds per check, tens of microseconds per KB for injection screening (see [performance.md](performance.md)), no network on the
  hot path (the `semantic` seam is the one opt-in exception).

## 9. PII is leakage, not an attack: the user is in charge

When the model is local and trusted, PII flowing to it is often exactly what
the user wants. `curblane`'s default is to **notice** PII about to cross a
trust boundary and hand the human the decision (approve / deny / route this
turn to a local model), with an audit trail, not to blanket-redact retrieved
content. `checks.pii.inboundAction` defaults to `flag`, not `modify`; a
deployment that wants in-place redaction opts in.

---

## How it compares

On the axes above (the full side-by-side with NeMo Guardrails, including its
conversational features, is [nemo-comparison.md](nemo-comparison.md); Purple Llama
ships models rather than an engine), against three representative tools.
✓ = has it, ~ = partial, ✗ = not a concept there.

| | curblane | NeMo Guardrails | Purple Llama (Llama Guard / Prompt Guard) | Guardrails AI |
|---|:-:|:-:|:-:|:-:|
| Content I/O screening | ✓ | ✓ | ✓ | ✓ |
| `tool_call` checkpoint | ✓ | ~ (execution rails) | ✗ | ✗ |
| Action-layer gate (consequential call, not content) | ✓ | ✗ | ✗ | ✗ |
| Provenance × transport × containment trust model | ✓ | ✗ | ✗ | ✗ |
| WebMCP as a distinct tool source | ✓ | ✗ | ✗ | ✗ |
| Sandbox-aware (defers to containment) | ✓ | ✗ | ✗ | ✗ |
| Shell-command classification (`bash` args, not name) | ✓ | ✗ | ✗ | ✗ |
| No LLM judge for security-critical actions | ✓ | ~ | n/a | ~ |
| Language-independent structural isolation | ✓ | ✗ | ✗ | ✗ |
| Deployment | lib · sidecar · gateway adapter | lib · microservice | models only | lib · OpenAI proxy |
| Dependency / supply-chain surface | 1 vendored header, C++ | Python + Colang | model weights | Python + Hub validators |
| Neural classifier | optional seam | integrations | **is** the product | integrations |

---

## What this is not

Where the emerging camp and the broad frameworks are ahead of `curblane`:

- **No trajectory reasoning.** Every `curblane` check is one segment / one call
  / one answer. It catches `mcp:db-drop`; it does not catch "this sequence of
  individually-benign calls exfiltrates the customer table." ShieldAgent
  reasons over the whole action trajectory. (roadmap #14 / #20 phase C.)
- **No formalisation of agent intent.** ePCA verifies a logical constraint the
  agent emitted; `curblane` matches a tool name / scans args / classifies a
  command string. The `SetActionVerifier(fn)` seam (roadmap #13, folded into
  #20 phase C) is the planned hook for a formal verifier, not built yet.
- **Rules are a table, not a policy language.** `destructive` / `exfil` /
  `argRules` are declarative JSON, tunable per deploy without a rebuild, but
  they are not Colang or a rules-from-policy-documents extractor.
- **Tool annotations are advisory.** A dishonest first-party tool that lies
  `readOnlyHint: true` gets the fast-path: the trust model bounds *who* you
  believe, it is not a lock on the door. Deterministic checks and the human
  gate run alongside, never instead.
- **Pattern checks are English-biased and single-decode.** HTML entities +
  percent-escapes + a homoglyph fold; no NFKC, no Base64/ROT13 chain. The
  `semantic` seam is the mitigation and it is opt-in.
- **`tool-gate` needs turn state.** It only fires once the caller threads
  `turn_had_suspicious` (or a per-conversation `conversation_id` tally). The
  AgentDojo eval doesn't yet, so the shipped engine is currently ahead of the
  last measured eval run (phase B closes this).
