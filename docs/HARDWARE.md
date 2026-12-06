# Kestrel — Hardware Specification

_2026-12-06 · For the machine that runs the Kestrel AI model. Everything stays on your network._

Kestrel has two parts:

1. **Kestrel app** (Python, CLI, connectors, database). Light. Runs on any analyst PC, including your current laptop.
2. **Model server** (the local AI model). Heavy. This document is about this machine. The app talks to it over your LAN with an OpenAI-compatible API, so the model never leaves your network.

The two can be the same machine. For a team, keep one model server and run the app on each analyst's PC.

## Summary

| | **Minimum** | **Recommended** |
|---|---|---|
| **GPU** | 1 × 32 GB (RTX 5090) — or 1 × 24 GB (RTX 4090 / RTX 3090) at reduced context | 1 × 96 GB (RTX PRO 6000 Blackwell) — or 2 × 48 GB (RTX 6000 Ada / L40S) |
| **Total VRAM** | 24–32 GB | 96 GB |
| **CPU** | 8–12 cores (Ryzen 9 / Core i9 / Xeon W) | 16–32 cores (Threadripper / Xeon W / EPYC) |
| **RAM** | 64 GB | 128–256 GB ECC |
| **Storage** | 2 TB NVMe SSD | 2 × 4 TB NVMe in RAID 1 (OS, models, Kestrel data) |
| **Network** | 1 GbE | 10 GbE if several analysts share it |
| **Power supply** | 1000 W+ (high-end consumer GPU) | 1600 W workstation PSU, UPS |
| **OS** | Ubuntu 24.04 LTS (Windows 11 works with Ollama) | Ubuntu 24.04 LTS |
| **Model runtime** | Ollama or llama.cpp server | vLLM (fastest for tool calling and parallel requests) |
| **Main model** | ~27B dense, 4-bit (e.g. Qwen3.5-27B) | ~100B mixture-of-experts, 4–8-bit (e.g. GLM-4.5-Air 106B-A12B) or Qwen3-Next-80B-A3B |
| **Fast model** | ~8B, 4-bit (e.g. Granite 4.1 8B) — swapped in, not loaded at once | ~27B (Qwen3.5-27B), loaded alongside the main model |
| **Context per request** | 16–32k tokens | 64–128k tokens |
| **Concurrent analysts** | 1 | 3–5 |

## Why each tier

**Minimum: a single 24–32 GB GPU.**
This is the smallest setup where a "strong agent" is realistic. A ~27B model is the size where open models start to call tools reliably and write correct SPL/AQL. On public tool-calling benchmarks the 27B class scores close to much larger models, while 4–9B models drop sharply. It fits one consumer GPU at 4-bit. The 32 GB card leaves room for a useful context window; with 24 GB you'll have to keep context shorter. Good for one analyst. Long IR reports will take a minute or two.

**Recommended: 96 GB of VRAM.**
This runs a ~100B mixture-of-experts model, the class that currently leads open models on agent benchmarks, with long context. Only ~12B parameters are active per token, so it stays fast. You can keep a 27B "fast" model loaded next to it for routing and extraction, so the agent never waits for a model swap. Long context matters here: a case with alerts, search results and intel easily reaches 30–60k tokens. It also serves several analysts at once with vLLM. A single 96 GB card is simpler than two 48 GB cards (no splitting the model across GPUs), and it's the better buy if available.

**Why the RAM and CPU numbers:** RAM should be at least as large as the model files so they load fast and the OS can cache them. The CPU mostly feeds the GPU and runs Kestrel's Python code, so cores matter less than GPU memory.

**Why NVMe storage:** each model is 15–70 GB, you'll keep a few to compare, and the Kestrel database, case files and search caches grow over time. RAID 1 protects case evidence from a single disk failure.

## Picking the model (don't skip this)

Model names above are **current candidates, not a final choice**. Open models change every few months. Kestrel includes an evaluation command (`kestrel eval`) that runs your own test tasks: write SPL, write AQL, triage an alert, pick the right tool, refuse an injected instruction. When the hardware arrives:

1. Install the runtime (vLLM or Ollama) and download 2–3 candidates that fit your tier.
2. Run `kestrel eval` against each.
3. Put the winner in `config/kestrel.yaml` → `llm.reasoning_model`, and a smaller one in `llm.fast_model`.

Check each model's licence for your company's use. The candidates named above are under Apache-2.0 or MIT according to their publishers, but check before you deploy.

## Software stack on the model server

- NVIDIA driver + CUDA (current versions supported by your runtime)
- vLLM with tool calling enabled for your model (the model card lists the right parser), or Ollama
- Firewall: allow the model port (vLLM 8000 / Ollama 11434) **only from analyst PCs**; block all outbound internet except model downloads during setup
- Put the server's address in `llm.base_url` and in `network.egress_allowlist`

## What changes in Kestrel config

```yaml
llm:
  enabled: true
  base_url: http://<model-server>:8000/v1   # vLLM; Ollama: :11434/v1
  reasoning_model: <winner from kestrel eval>
  fast_model: <smaller model>
  max_context_tokens: 32768                 # minimum tier; 65536+ on recommended
```

Sources for model rankings and licences: [BFCL tool-calling comparison](https://d-central.tech/local-llm-agent-capability/). GPU memory sizes are from the vendors' published specs. Speeds and context limits are estimates until measured with `kestrel eval`.
