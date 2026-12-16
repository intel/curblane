# Intel Platform Architecture & Silicon Differentiation

High-fidelity, neural-backed guardrails can introduce latency and compute overhead if naively executed on host CPU cores alongside agent execution loops. On Intel architectures, these workloads are offloaded onto dedicated hardware acceleration blocks, freeing host CPU cores for agent orchestration.

## Layer-to-Silicon Architecture Mapping

| Layer | Workload Profile | Target Hardware Engine | Implementation Status |
|---|---|---|---|
| **L1** Deterministic Checks (regex, homoglyph normalization, flood/size caps, PII, destructive rules) | Scalar string and schema evaluation (microseconds for PII, credentials and the action layer; ~40 µs/KB for the injection patterns, see [performance.md](performance.md)) | **Host CPU** (negligible utilization, fully portable) | Shipped |
| **L2** `semantic` Neural Classifier (Prompt Guard ~86M / Llama Guard 3 1B) | Transformer forward pass (INT8/BF16) per screened item | **NPU** (Core Ultra) · **CPU / AMX** (Xeon) · **iGPU/Arc** via OpenVINO / OVMS | HTTP adapter shipped; live-tested with OpenVINO Model Server |

Under this heterogeneous architecture, deterministic L1 screening operates at microsecond latencies for most checks (injection pattern screening is the exception, and the obvious candidate for SIMD multi-pattern matching), neural L2 classification runs on dedicated NPU/AMX matrix accelerators.

## 1. Client Acceleration: Neural Classification on NPU

`curblane-server --semantic-url …` interfaces with any OpenAI-compatible classifier endpoint. In Intel client environments, OpenVINO Model Server (OVMS) or OpenVINO GenAI hosts the classifier directly on the **NPU** of Intel Core Ultra processors (Lunar Lake, Arrow Lake, Panther Lake):

- **Meta Prompt Guard** (mDeBERTa, ~86–279M parameters): Dedicated multilingual injection and jailbreak detection, quantized to INT8, achieving ~10–15 ms latency with near-zero CPU/GPU utilization.
- **Llama Guard 3 1B**: Content safety and policy screening executed on client NPU or low-power compute blocks.

Offloading L2 screening to the NPU ensures the classifier never contends with the target LLM for iGPU/dGPU VRAM or with host applications for CPU cycles.

## 2. Server & Cloud Acceleration: AMX Matrix Offload on Xeon

In fleet and gateway proxy deployments running `curblane-server` without discrete accelerators, **Intel AMX** (Advanced Matrix Extensions on 4th Gen Xeon and newer) executes INT8/BF16 matrix multiplication directly on CPU cores. A Prompt Guard-class classifier runs with low latency on AMX without requiring dedicated accelerator cards.

## 3. End-to-End Request Flow

```mermaid
flowchart LR
    Inbound["Inbound Content"] --> L1["L1 Structural & Regex Checks\n(Host CPU, µs)"]
    Inbound --> L2["L2 Neural Classification\n(NPU / AMX / iGPU, ~10-15 ms)"]
    ToolCall["Tool Call Request"] --> L1Tool["L1 Destructive / Exfil Checks\n(Host CPU, µs)"]
    Completion["Final Completion"] --> L1Out["L1 PII Redaction & Outbound\n(Host CPU + NPU)"]
```

## 4. Ecosystem & Framework Alignment

- **Agent frameworks and gateways:** `curblane` functions as a reusable, modular safety layer available as a native C++ library, HTTP sidecar, or gateway proxy adapter.
- **On-Device Applications:** Embeds directly into desktop and browser runtimes with zero network latency.
- **OpenVINO / OVMS:** Standardizes neural model deployment across both client NPU and Xeon AMX endpoints.
