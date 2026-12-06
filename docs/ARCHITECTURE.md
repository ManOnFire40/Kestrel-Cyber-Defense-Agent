# Kestrel — Architecture Design (v0.5)

_Status: 2026-12-06 · P0 to P5 code complete, tested only with mocks (see README.md). Not yet run on real servers or the new hardware._

**Changes in v0.5 (full build):**
- **Target hardware changed.** You'll buy a dedicated machine, so section 4.2 (plan for the laptop) is replaced by [HARDWARE.md](HARDWARE.md). The main agent now targets a ~27B model or larger, not 3–8B.
- **All phases are coded:** Splunk ES, QRadar and KATA connectors, the agent with four modes, cases, the approval gate, the Sigma translator, a model evaluation harness, and a local web UI (section 13).
- **KATA 8.0 has no EDR API.** Kaspersky removed the EDR functional block from the KATA 8.0 API. The `kata` connector reads detections from 8.0, and host lookup and response actions only from 7.x (section 5.2).
- **KATA client certificates are file paths** (`client_cert`, `client_key`) rather than secrets, because httpx needs files. Only the key password goes in the credential store. Keep the cert folder readable only by the Kestrel account.
- Answered by building: [Q3] CLI and local web UI. [Q5] Python. [Q6] v1 can propose host isolation and release, file blocking (KATA 7.x), notable/offense status changes and notes, and MISP sightings.

**Changes in v0.4:** your PC specs are in (Ryzen 7 4800H, 32 GB RAM, GTX 1650 with 4 GB VRAM). Section 4.2 sets the model plan for this hardware. The main change: **every core feature works without the AI model**. The model adds explanation and drafting on top.

**Changes in v0.3 (from your answers):**
- The local model runs **on your current Windows PC** (section 4.1 now has hardware tiers. The final model depends on your specs).
- Splunk connector supports **both ES 7.x and ES 8.x**.
- KATA: **separate 7, 7.5 and 8 deployments**, all connected at once, **KEDR licensed**, so response actions are in scope (behind approval).

**Changes in v0.2 (from your answers):**
- **Local model only.** No cloud LLM. Section 4.1 covers the local model runtime and how the design changes to suit it.
- **EDR is Kaspersky KATA (KATA/KEDR) 7, 7.5 and 8.** The connector supports several versions at once (section 5.2).
- **SIEM is Splunk Enterprise Security.** Alerts come from ES notables/findings, not only raw searches (section 5.2).
- **Every vendor, not only your current stack.** Section 5.1 explains how any SIEM/EDR/TIP/SOAR/etc. plugs in, including vendors with no dedicated connector yet.

Items marked **[GUESS]** are assumptions I made to keep moving. Items marked **[Q#]** are open questions, collected in section 11. Please correct anything that's wrong; the design changes cheaply now and expensively later.

---

## 1. Goals and non-goals

**Kestrel is** an AI assistant for a SOC analyst that helps with four jobs:

| Job | What Kestrel does |
|---|---|
| Threat detection / triage | Pulls alerts (Splunk ES notables/findings, QRadar offenses, KATA/KEDR detections, and any other connected product), enriches them, explains them, suggests a verdict and next steps. |
| Incident response | Opens a case, builds a timeline, gathers evidence across SIEM/EDR/TIP, drafts the report, proposes containment actions for a human to approve. |
| Threat hunting | Turns a hypothesis (natural language or Sigma) into SPL / AQL, runs it, summarises results, pivots. |
| CTI | Looks up and scores IOCs across MISP and Group-IB, maps to actors / campaigns / ATT&CK, and pushes confirmed IOCs and sightings back to MISP. |

**Design principles**

1. **Vendor-agnostic core.** The core and the AI agents never talk to Splunk, QRadar, Kaspersky, MISP or Group-IB directly. They talk to *capabilities* (`siem.search`, `tip.lookup`, `edr.isolate`…). Each product is a *connector* that implements some capabilities.
2. **Local-only.** Code, config, data, case files, logs **and the AI model** run on your infrastructure under `D:\My Tools\Kestrel`. Kestrel makes no calls to cloud AI services. The only outbound traffic is to your own security tools and the threat-intel feeds you license (e.g. Group-IB).
3. **Read-only by default, human-approved writes.** Anything that changes the world (isolate a host, close an offense, publish to MISP) needs an explicit analyst approval, and is audit-logged.
4. **Untrusted-data hygiene.** Log lines, emails, URLs and CTI reports can contain prompt-injection text. Everything that comes back from a connector is *data*, never instructions to the agent.
5. **Boring tech.** Python, SQLite, plain files. Add infrastructure only when a real limit is hit.

**Non-goals (for now):** replacing the SIEM, storing raw logs, running 24/7 autonomous response, multi-user SaaS, any cloud LLM.

---

## 2. High-level view

```
                    ┌──────────────────────────────────────────┐
  Analyst  ───────► │  Interfaces: CLI (P0) · Web UI (later)   │
                    └──────────────────┬───────────────────────┘
                                       │
                    ┌──────────────────▼───────────────────────┐
                    │          Kestrel Orchestrator (agent)       │
                    │  routes the request, plans, calls tools   │
                    └───┬──────────┬──────────┬──────────┬──────┘
                        │          │          │          │
                 ┌──────▼──┐ ┌─────▼────┐ ┌───▼────┐ ┌───▼────┐
                 │ Triage  │ │   IR     │ │ Hunt   │ │  CTI   │   specialist agents
                 └──────┬──┘ └─────┬────┘ └───┬────┘ └───┬────┘   (prompt + tool subset)
                        └──────────┴────┬─────┴──────────┘
                                        │  neutral tools
                    ┌───────────────────▼───────────────────────┐
                    │  Tool layer: search_events, get_alerts,    │
                    │  lookup_ioc, translate_query, get_host,    │
                    │  propose_action, case_* ...                │
                    ├────────────────────────────────────────────┤
                    │  Services: Query Translator · Enrichment & │
                    │  Scoring · Case Manager · Approval Gate ·  │
                    │  Audit Log · Secrets · Normaliser          │
                    ├────────────────────────────────────────────┤
                    │  Connector Registry (capability lookup)    │
                    └───┬────────┬─────────┬─────────┬────────┬──┘
                        │        │         │         │        │
                     Splunk   QRadar   KATA/KEDR    MISP   Group-IB   (+ any vendor)
```

Storage: SQLite (`data\kestrel.db`) for cases, IOCs, alerts cache, audit log; `cases\<id>\` folders for evidence and reports.

---

## 3. Components

| Component | Responsibility | Notes |
|---|---|---|
| **Interface** | CLI first (`kestrel hunt ...`, `kestrel enrich 1.2.3.4`, `kestrel chat`). Web UI later. | **[GUESS]** CLI first because it is fastest to build and test. [Q3] |
| **Orchestrator** | Takes the analyst request, picks the specialist agent, keeps conversation state, enforces tool permissions. | One LLM loop with tool use. |
| **Specialist agents** | Triage, IR, Hunt, CTI. Each is a system prompt + an allowed tool subset + output schema. | Not separate processes; just "modes" of the same loop. Cheaper and simpler. |
| **LLM adapter (local only)** | Talks to a local model server through an OpenAI-compatible API (Ollama, llama.cpp server, LM Studio or vLLM). | Model and runtime can be swapped in config. See 4.1. |
| **Knowledge base (local RAG)** | Local search index over MITRE ATT&CK, your playbooks, Sigma rules, vendor field docs and past case reports. | Makes up for a smaller local model by giving it the right reference text. |
| **Tool layer** | Vendor-neutral functions the LLM can call (section 4). | Each tool has a JSON schema, a risk level and an audit hook. |
| **Query Translator** | Neutral hunt query → SPL / AQL (+ others via plugins). | Built on **Sigma + pySigma** (section 6). |
| **Enrichment & Scoring** | Fan-out IOC lookups to all TIP connectors, merge, dedupe, score. | Caches results with TTL to save API quota. |
| **Normaliser** | Converts vendor payloads into the Kestrel data model (section 7). | Lives inside each connector; core only sees normalised objects. |
| **Case Manager** | Cases, timeline, evidence, notes, report generation. | SQLite + per-case folder. |
| **Approval Gate** | Holds any write action until the analyst approves in the UI/CLI. | Shows exact action, target, connector, reason. |
| **Audit Log** | Append-only record of every tool call, query, action and approval. | Hash-chained rows so tampering is visible. |
| **Secrets** | Retrieves credentials at runtime (section 8). | Never in config files, never sent to the LLM. |
| **Connector Registry** | Loads connector plugins, reads their manifests, answers "who can do `siem.search`?". | Python entry points, so a new connector is a pip-installable package or a folder. |

---

## 4. Agent and tool layout

The LLM only sees **neutral tools**. Which product answers is decided by the registry and config, not by the model.

| Tool | Capability used | Risk | Used by |
|---|---|---|---|
| `search_events(query, timerange, sources?)` | `siem.search` | read | Hunt, IR, Triage |
| `translate_query(sigma_or_nl, target?)` | translator | none | Hunt |
| `get_alerts(filter)` / `get_alert(id)` | `siem.alerts`, `edr.detections` | read | Triage |
| `lookup_ioc(value, type?)` | `tip.lookup` (all TIPs) | read | all |
| `get_ioc_context(value)` (actors, campaigns, reports) | `tip.context` | read | CTI |
| `get_host(hostname/ip)` | `edr.host` | read | IR, Triage |
| `get_process_tree / get_host_events` | `edr.telemetry` | read | IR |
| `case_create / case_add_evidence / case_timeline / case_report` | internal | local write | IR |
| `propose_action(action, target, reason)` | `edr.isolate`, `edr.scan`, `siem.update_alert`, `tip.add_indicator`, `tip.add_sighting` | **write – needs approval** | IR, CTI |

Rules:
- The LLM **cannot** call a write capability directly. It can only *propose*; the Approval Gate executes after a human says yes.
- Each specialist agent gets only the tools it needs (Hunt can't propose isolation).
- Tool results are wrapped and labelled as untrusted data before going back to the model.
- Large results are summarised/truncated by code (row counts, top-N, field stats) before reaching the model, to fit the local model's context window.

### 4.1 Local model only

No cloud AI is used. The design changes to suit that:

- **Runtime:** a local model server with an OpenAI-compatible API. **[GUESS]** Ollama to start because it is the simplest on Windows; vLLM or llama.cpp server if you later move to a GPU server. Kestrel only talks to the API, so the runtime can be swapped.
- **Model choice by test, not by name.** Tool calling quality varies a lot between open-weight models and between runtimes. In P0 Kestrel gets a small benchmark (about 30 real tasks from your work: write SPL, write AQL, read an alert, pick the right tool) and we pick the best model that runs well on your hardware. [Q9]
- **More work in code, less in the model.** Deterministic code does IOC extraction, refang, scoring, query validation, field mapping and result statistics. The model only plans, explains and drafts. A smaller model then stays accurate.
- **Small, focused tool sets.** Each specialist agent sees at most about 6 to 8 tools, with strict JSON schemas, and its output is validated. Invalid output is retried with the error shown, then handed back to the analyst.
- **Local RAG** (above) supplies ATT&CK, playbooks and your field names so the model doesn't need to have memorised them.
- **Egress control:** a config allowlist of hosts Kestrel may call (your SIEMs, EDRs, TIPs). Anything else is refused. This gives a hard guarantee that data stays local.
- **Optional model routing:** a small fast model for extraction and classification, and a larger one for reasoning and reports, if your hardware allows two.

**Runs on your current PC.** Expected model size by hardware **[GUESS, to confirm with the benchmark]**:

| Your hardware | Model size that runs well | What to expect |
|---|---|---|
| No dedicated GPU, 16–32 GB RAM | 3–8B parameters, 4-bit, on CPU | Works but slow (tens of seconds per answer). Fine for enrichment and query drafting, weak for long IR reports. |
| GPU with 8 GB VRAM | 7–8B, 4-bit, fully on GPU | Fast. Good for tool calls and SPL/AQL drafts with the RAG and validation helpers. |
| GPU with 12–16 GB VRAM | 12–14B, 4-bit | Good all-round. Recommended minimum for triage and IR summaries. |
| GPU with 24 GB+ VRAM | 24–32B, 4-bit | Strongest local option. Best for reasoning and reports. |

Because Kestrel and the model share one PC, Kestrel keeps its own footprint small (SQLite, no extra services) and only one model is loaded at a time unless the GPU has room for two.

### 4.2 Plan for your PC (Ryzen 7 4800H · 32 GB RAM · GTX 1650 4 GB)

> **Replaced in v0.5:** Kestrel now targets a dedicated machine, see [HARDWARE.md](HARDWARE.md). Kept below for history.

**Honest assessment:** 4 GB of VRAM is the bottom tier. Only a small model (about 3–4B parameters, 4-bit) fits fully on the GPU. A 7–8B model must split between GPU and CPU, and anything larger runs on CPU only. Expect seconds to tens of seconds per answer, and weaker reasoning than cloud models. **[GUESS]** on exact speeds until the P0 benchmark measures them.

| Role | Model class | Where it runs | Used for |
|---|---|---|---|
| **Fast (default)** | 3–4B, 4-bit | GPU (fits in 4 GB with a modest context) | Picking tools, extracting entities, classifying alerts, short answers |
| **Reasoning** | 7–8B, 4-bit | Split GPU + CPU (32 GB RAM is enough) | Drafting Sigma/SPL/AQL, triage summaries, hunt plans |
| **Batch (optional)** | 12–14B, 4-bit | CPU only, slow | IR reports and case summaries you can leave running |

Only one model is loaded at a time. Candidate families for the benchmark: Qwen, Llama, Gemma, Phi and Mistral small models with tool-calling support. The benchmark picks; I won't fix a model name in advance.

**Design consequences**
1. **Core features don't need the model.** IOC enrichment and scoring, Sigma to SPL/AQL translation, alert fetching, KATA lookups, case management and the approval flow are all deterministic code. They work with the model off. The model explains, drafts and suggests on top of them.
2. **Templates before free text.** The hunt agent fills Sigma templates and a library of known-good queries rather than writing queries from scratch. pySigma validates everything it produces.
3. **Short context.** Results are reduced by code (counts, top-N, stats) to about 2–4k tokens before reaching the model, because long context costs VRAM.
4. **Laptop-aware.** The 4800H is a laptop chip, so long CPU runs heat up and may throttle. Batch jobs are queued and can be paused or cancelled.
5. **Upgrade path, no redesign.** Moving the model server to a stronger on-prem GPU machine later is a config change (one URL), and it still stays local. A 12–16 GB GPU would be the most useful single upgrade.

---

## 5. Connector interface

A connector is a Python package with a **manifest** and classes implementing **capability interfaces**.

**Manifest (example, `connectors/splunk/manifest.yaml`)**

```yaml
id: splunk
kind: siem
version: 0.1.0
capabilities: [siem.search, siem.alerts, siem.update_alert]
query_language: spl          # tells the translator which backend to use
config_schema:
  base_url: {type: string, required: true}
  verify_tls: {type: bool, default: true}
  index_scope: {type: list}
secrets: [api_token]         # names only; values come from the secret store
rate_limit: {requests_per_minute: 60}
```

**Capability interfaces (sketch, not code to build yet)**

| Capability | Methods (normalised in/out) |
|---|---|
| `siem.search` | `submit(query, timerange) -> job_id`, `status(job_id)`, `results(job_id, limit) -> [Event]`, `cancel(job_id)` |
| `siem.alerts` | `list_alerts(filter) -> [Alert]`, `get_alert(id) -> Alert` |
| `siem.update_alert` *(write)* | `set_status(id, status, note)` |
| `edr.host` | `get_host(selector) -> Asset` |
| `edr.detections` | `list_detections(filter) -> [Alert]` |
| `edr.telemetry` | `host_events(host, timerange) -> [Event]` |
| `edr.isolate` / `edr.scan` *(write)* | `isolate(host)`, `release(host)`, `scan(host, type)` |
| `tip.lookup` | `lookup(Observable) -> [IntelHit]` |
| `tip.context` | `context(Observable) -> IntelContext` (actors, campaigns, reports, ATT&CK) |
| `tip.add_indicator` / `tip.add_sighting` *(write)* | `add(Indicator, event_ref)`, `sighting(Observable, source)` |

Every connector also implements `health_check()` and declares its error types (auth failed, rate-limited, timeout, not found) so the core can retry or degrade gracefully. Search is async (submit/poll) because both Splunk search jobs and QRadar Ariel searches work that way.

**How your current stack maps** (APIs to confirm against your versions):

| Product | Likely API | Capabilities v1 |
|---|---|---|
| Splunk Enterprise Security | REST search jobs API / `splunk-sdk` (Python) for searches. ES notable event API (ES 7.x) or findings and investigations APIs (ES 8.x) for alerts and status updates. See 5.2. | `siem.search`, `siem.alerts`, later `siem.update_alert`, `case.sync` |
| QRadar | REST API: Ariel searches (AQL) and SIEM offenses endpoints. | `siem.search`, `siem.alerts`, later `siem.update_alert` |
| Kaspersky KATA / KEDR 7, 7.5, 8 | KATA REST API: Detects API (alerts), Threat Response actions API (network isolation, prevention rules, run tasks), sensor/host data. Certificate-based auth for external systems. See 5.2. | `edr.detections`, `edr.host`, later `edr.isolate`, `edr.prevent`, `edr.task` |
| MISP | REST API / PyMISP (`restSearch`, attributes, events, sightings). | `tip.lookup`, `tip.context`, later `tip.add_*` |
| Group-IB | Threat Intelligence API via Group-IB's Python library (`cyberintegrations`; newer `ciaops`). [Q2] | `tip.lookup`, `tip.context` |

Adding a new vendor (e.g. Sentinel, Elastic, CrowdStrike, OpenCTI) = new connector folder + manifest + classes. No core change.

### 5.1 Supporting every vendor

"All vendors" can't mean hand-writing hundreds of connectors up front. The design reaches broad coverage in four layers, from least to most effort per vendor:

| Layer | How it works | Covers |
|---|---|---|
| **1. Open standards** | Built-in generic connectors: **STIX/TAXII 2.1** (most TIPs: OpenCTI, ThreatConnect, Anomali, Recorded Future feeds), **Sigma** query output via pySigma backends (Splunk, QRadar, Elastic, Sentinel KQL, Chronicle/SecOps, LogRhythm and more), **syslog/CEF/LEEF and webhook ingest** for alerts, **OpenAI-compatible** for models. | Many products with no vendor-specific code. |
| **2. Declarative REST connector** | A YAML-only connector: base URL, auth type (token, basic, OAuth2, mTLS cert), endpoints per capability, paging, and a field mapping into the Kestrel model. No Python needed. | Most REST-based products for read capabilities. |
| **3. Python connector SDK** | For complex APIs (async search jobs, version quirks, write actions). Base classes per capability, retries, rate limits, error types. | Splunk, QRadar, KATA, MISP, Group-IB, and any vendor that needs real logic. |
| **4. Contract tests** | Every connector, whatever the layer, must pass the same test suite per capability using recorded API responses. | Keeps new vendors from breaking the core. |

**Categories** in the capability catalogue, so other kinds of tools fit too: `siem`, `edr`/`xdr`, `tip`, `soar`/ticketing (case sync), `sandbox` (detonation), `email` security, `firewall`/`proxy`/`dns` (block lists), `identity` (disable user), `vuln` (asset exposure), `asset`/CMDB. Only `siem`, `edr` and `tip` are built in the first phases. The rest are defined now so their connectors slot in later.

**Multiple instances and versions:** connectors are configured as *instances* (e.g. `kata-hq` on 8.0 and `kata-branch` on 7.0). Every tool call can target one instance, a group, or all instances of a capability, and results are tagged with the instance they came from.

**Vendor priority:** after your current stack I'd suggest Microsoft Sentinel/Defender, Elastic, CrowdStrike, OpenCTI and TheHive as the first extra connectors, since they're common. [Q10]

### 5.2 Notes on your specific products

**KATA / KEDR 7, 7.5 and 8**
- One `kata` connector with a **version adapter** per API version. On connect it reads the server version and picks the matching adapter, so all three versions can run side by side.
- Read in v1: detections (Detects API), alert details, host/sensor info. Write later, via the Approval Gate: network isolation, prevention rules (block by hash), run-task actions (Threat Response API).
- Auth is by client certificate registered on the KATA server for the external system. The certificate and key go into the secret store, not files in the folder.
- **Confirmed:** 7, 7.5 and 8 are separate deployments, all connected at once as separate instances (e.g. `kata-v7`, `kata-v75`, `kata-v8`). A lookup like "find this hash" or "is this host affected" fans out to all three and merges results, tagged by instance.
- **Confirmed:** KEDR is licensed, so response actions (network isolation, prevention rules, run tasks such as get file / kill process / run script) are planned for P4, always behind the Approval Gate. Each instance gets its own certificate and its own read-only vs response permission.
- **Checked against the docs (v0.5):** 7.0 to 7.5 share the Detects API, the sensors API and the settings API used for isolation and prevention. **8.0 removed the EDR block**, so on 8.0 only detections are available. The connector takes `version` from config and turns the EDR capabilities off for 8.x. In 8.0, EDR became a separate product, Kaspersky EDR Expert on OSMP. You run KATA 7 now and will upgrade; the plan for keeping response actions is in [KATA8_UPGRADE.md](KATA8_UPGRADE.md).

**Splunk Enterprise Security**
- Searches go through the standard Splunk REST search jobs API, whatever the ES version.
- Alerts and status updates go through the ES API. ES 7.x uses the notable event API. ES 8.x renames notables to *findings* and adds investigations, with API changes between minor versions. The Splunk connector has a version adapter for this, like KATA. **Confirmed:** both ES 7.x and 8.x are supported, picked automatically from the ES app version on connect.
- ES content (correlation searches, risk-based alerting, asset and identity lookups) is used for enrichment: Kestrel can read the ES asset/identity framework to add owner and criticality to hosts and users.

---

## 6. Hunting query translator

**Recommendation: don't build a translator from scratch. Use Sigma as the neutral hunt language and pySigma backends to emit SPL and AQL.**

- pySigma has a Splunk backend and an IBM-maintained QRadar AQL backend, plus backends for many other SIEMs, so new SIEMs come almost free.
- Field names differ per environment (your Splunk sourcetypes/CIM vs QRadar properties). pySigma *processing pipelines* handle this; Kestrel keeps one pipeline file per connector instance in `config\field_mappings\`.
- Flow: analyst hypothesis (natural language) → LLM drafts a **Sigma rule** (validated by pySigma, not trusted blindly) → translator emits SPL/AQL → shown to analyst → run via `siem.search`.
- Sigma can't express everything (complex stats, joins). For those, the Hunt agent may write native SPL/AQL directly, clearly flagged as "native, not portable", and still shown before running.
- Guard rails: every generated query gets a time-range limit and result cap; queries are shown to the analyst before execution **[GUESS: always show first in v1]**.

---

## 7. Data model

Aligned to open standards so connectors map to something well-known: **OCSF-inspired** for alerts/events, **STIX 2.1-inspired** for CTI. **[GUESS]** that you'd rather align to standards than invent a schema. Only the fields Kestrel needs are kept; the raw vendor payload is always stored alongside.

**Observable / IOC**
```
Observable:  id, type (ipv4|ipv6|domain|url|md5|sha1|sha256|email|filename|...),
             value (normalised: lower-case, refanged), first_seen, last_seen
IntelHit:    observable_id, source (misp|groupib|...), source_ref, verdict
             (malicious|suspicious|benign|unknown), confidence 0-100, tags,
             actors[], campaigns[], attack_techniques[], tlp, fetched_at, raw
IocScore:    observable_id, score 0-100, verdict, explanation, computed_at
```
Score = weighted merge of source verdicts × source confidence × freshness decay. Weights per source in config. **[GUESS]** formula; to be tuned with you.

**Alert**
```
Alert:  id, source (splunk|qradar|kaspersky|...), source_id, title, severity
        (info|low|medium|high|critical), status, created_at, rule_name,
        attack_techniques[], entities: {hosts[], users[], ips[], hashes[], urls[]},
        observables[], raw, kestrel_verdict?, kestrel_summary?
Event:  time, source, host, user, src_ip, dst_ip, process, cmdline, hash, url,
        action, raw   (search results normalised to this; extra fields kept in raw)
Asset:  hostname, ips[], os, owner?, criticality?, edr_status, isolation_state
```

**Case**
```
Case:      id (KES-YYYY-NNNN), title, status (open|investigating|contained|
           closed), severity, owner, created_at, closed_at, tags, tlp,
           linked_alerts[], linked_observables[]
Evidence:  case_id, kind (query|result|file|screenshot|note), path/hash,
           added_by, added_at, chain-of-custody hash
Timeline:  case_id, time, description, source_ref, added_by (analyst|kestrel)
Action:    case_id, capability, target, params, proposed_by, approved_by,
           approved_at, result, status (proposed|approved|rejected|done|failed)
```

Every write the agent makes is attributed (`added_by: kestrel`) so the report shows what the AI did vs the analyst.

---

## 8. Credential handling

- **Store:** Windows Credential Manager via the Python `keyring` library (DPAPI-protected, tied to your Windows account). **[GUESS]** you're on Windows only; it can swap to an encrypted file (age/KeePass) if Kestrel later runs elsewhere. [Q4]
- **Config holds names, not values:** `secrets: {api_token: "kestrel/splunk-prod/api_token"}`. `config\*.yaml` is safe to back up or share.
- **Least privilege:** one dedicated service account per tool, read-only roles for v1. Splunk: role limited to needed indexes. QRadar: authorized service token with minimal security profile. MISP: user-level API key (no admin), separate key with publish rights only when write is enabled. Group-IB: API key with only needed collections. Kaspersky: dedicated KSC account.
- **Never to the LLM:** secrets are injected inside the connector at call time; prompts, tool results and logs are scrubbed for tokens/passwords by a redaction filter.
- **TLS on by default**, with support for your internal CA bundle rather than `verify=False`.
- **Rotation:** `kestrel secrets set|rotate|test` CLI commands; `health_check()` flags expiring/invalid creds.
- **No cloud AI keys needed.** If the local model server is on another machine, its API key and TLS certificate are stored the same way.
- **KATA client certificates** are stored in the Windows certificate store or Credential Manager, not as loose files.

---

## 9. Folder layout

```
D:\My Tools\Kestrel\
  docs\            ARCHITECTURE.md (this file), decisions\ (ADR notes)
  kestrel\           core package: orchestrator, agents, tools, services
  kestrel\connectors\  built-in connectors: misp, groupib, splunk, qradar, kata
  kestrel\agent\    agent loop, modes and prompts, tools
  kestrel\web\      web UI server and static files
  evals\           model evaluation tasks
                   (third-party connectors install as separate packages via entry points)
  config\          kestrel.yaml, connectors.yaml, field_mappings\, scoring.yaml
  prompts\         system prompts per specialist agent (versioned text files)
  rules\sigma\     your hunt library
  data\            kestrel.db (SQLite), cache\
  cases\           KES-2026-0001\ evidence, report.md
  logs\            app logs, audit log export
  tests\           unit tests + recorded API fixtures (no live creds)
```

---

## 10. Phased build plan

Ordered so each phase is useful on its own and the risky write actions come last.

| Phase | Scope | Done when |
|---|---|---|
| **P0 Foundations** | Project skeleton, config loader, secrets (`keyring`), connector SDK + registry + contract tests, declarative REST connector, egress allowlist, SQLite schema, audit log, local LLM adapter, model benchmark, local knowledge base (ATT&CK), CLI shell. | `kestrel connectors test` shows health of each configured tool, and the benchmark has picked a local model. |
| **P1 CTI enrichment** | MISP + Group-IB connectors (read), Observable/IntelHit model, IOC refang/normalise, scoring, cache. Agent: CTI. | `kestrel enrich <ioc or file of iocs>` returns a merged, scored verdict with sources and actors. |
| **P2 Hunting** | Splunk + QRadar connectors (`siem.search`), Sigma + pySigma translator with per-SIEM field mappings (and every other pySigma backend available out of the box), Hunt agent (NL → Sigma → SPL/AQL), result summarisation. | Same hunt runs on both SIEMs from one Sigma rule; analyst approves each query before run. |
| **P3 Triage** | `siem.alerts` (ES notables/findings, QRadar offenses), KATA read connector with 7/7.5/8 version adapters (`edr.host`, `edr.detections`), auto-enrich alert entities, Triage agent summary + suggested verdict. | `kestrel triage <alert>` gives summary, enrichment, ATT&CK mapping and next-step suggestions. |
| **P4 Incident response** | Case manager, timeline, evidence, report generation, Approval Gate, first write actions (KATA network isolation / prevention rules, MISP add indicator/sighting, SIEM status update). | A full case can be run from alert to report, with every action approved and audited. |
| **P5 Hardening & reach** | Web UI, scheduled hunts, extra vendor connectors (5.1), STIX/TAXII and syslog/webhook ingest, prompt-injection test suite, evaluation set of past incidents to measure agent quality. | Agreed later. |

P1 and P2 line up with the next pieces you mentioned (IOC enrichment from MISP/Group-IB, SPL/AQL translator).

---

## 11. Open questions for you

1. ~~[Q1] LLM and data sensitivity.~~ **Answered:** local model only.
2. **[Q2] Exact products/versions.** **Partly answered:** KATA 7, 7.5 and 8, and Splunk Enterprise Security. Still open: QRadar on-prem or SaaS, and which version? Which Group-IB modules/licence (TI, which collections)?
3. **[Q3] Interface.** CLI first, then a local web UI — fine? Or do you want chat inside something you already use (Teams, Slack, SOAR)?
4. **[Q4] Runtime.** Single Windows workstation only, or will it later run on a server / for a team? (Affects secrets store, SQLite vs Postgres, auth.)
5. **[Q5] Language.** Python is my recommendation (pySigma, PyMISP, splunk-sdk, KlAkOAPI, Group-IB lib are all Python). OK?
6. **[Q6] Response actions.** Which write actions do you actually want Kestrel to be able to *propose* in v1: host isolation, scans, closing offenses/notables, publishing to MISP?
7. **[Q7] Existing content.** Do you have Sigma rules, saved searches, playbooks or IR report templates Kestrel should reuse?
8. **[Q8] Version control.** Everything is local by your choice. Want a local-only git repo in the folder (no remote) for history and rollback? I'd recommend it.
9. ~~[Q9] Hardware for the local model.~~ **Answered:** Ryzen 7 4800H, 32 GB RAM, GTX 1650 4 GB. Plan in 4.2.
10. **[Q10] Vendor priority.** Beyond your current stack, which vendors should come first? Or should I go with the common ones in 5.1?
11. ~~[Q11] KATA setup.~~ **Answered:** separate deployments, all used; KEDR licensed.
12. ~~[Q12] Splunk ES version.~~ **Answered:** support both 7.x and 8.x.

---

## 13. Web UI (v0.5)

`kestrel ui` serves a single-page app from the Kestrel process. No Node build and no third-party scripts or fonts, so it works on an offline analyst machine.

**Screens**
- **Queue:** alerts from every SIEM and EDR, newest first, with severity, source and entities. Selecting one shows details and hands it to the agent for triage.
- **Intel:** paste any text. Kestrel extracts indicators, looks them up, and shows the merged verdict and source hits.
- **Hunt:** the Sigma library, translation to SPL/AQL, and running a query on a chosen SIEM with a time range.
- **Cases:** list and detail with timeline, notes, linked alerts and indicators, status, and a Markdown report.
- **Approvals:** what the agent proposed. Approving needs your name and the target typed again.
- **Status:** connector health, model server, and audit log check.
- **Agent panel:** on every screen. It knows the current context (alert, case, hunt), streams each tool step, and asks before running searches.

**Security**
- Listens on 127.0.0.1 only and checks the Host header.
- A random token per start is put in the link it opens (`#token=`), kept in session storage, and sent on every API call.
- Strict Content Security Policy. Every value from alerts, logs and intel is rendered as text, never HTML.

**Design.** Black and green: near-black surfaces with a faint green cast, and one signal green (#2EE67F) used only for Kestrel itself and primary actions. Severity is drawn as bars. The only animation is the logo pulsing while the agent works. Logo: a K whose upper arm is a kestrel's wing (`assets/logo/`).
