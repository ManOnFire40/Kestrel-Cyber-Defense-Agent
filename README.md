<p align="center"><img src="assets/logo/kestrel-logo.svg" alt="Kestrel" width="320"></p>

# Kestrel

Local-first, vendor-agnostic cyber defense assistant for detection, incident
response, threat hunting and CTI. Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Hardware to run it: [docs/HARDWARE.md](docs/HARDWARE.md).

**Status: v0.2, full agent and web UI, code complete, not yet run on real servers.**
It was tested only with mocked vendor APIs and a scripted model (`pytest`, 83 tests).

## What's in it

- **Web UI** (`kestrel ui`): alert queue with AI triage, indicator lookup, hunting
  with Sigma translation, cases with timeline and report, approvals for response
  actions, connector status, and the Kestrel agent panel on every screen.
- **Agent** with four modes (triage, incident response, hunting, CTI). It uses your
  tools through connectors, cites what it found, and can only **propose** actions.
- **Connectors:** MISP, Group-IB, Splunk Enterprise Security (7.x and 8.x), QRadar,
  Kaspersky KATA/KEDR (7.0, 7.1, 7.5, 8.0). Other vendors plug in through the
  connector SDK.
- **Hunting:** Sigma rules in `rules\sigma\` translated to SPL or AQL with pySigma.
- **Cases:** `KES-YYYY-NNNN` ids, linked alerts and indicators, timeline, evidence
  files with SHA-256, Markdown report.
- **Model evaluation:** `kestrel eval` scores candidate local models on realistic
  tasks, including prompt-injection resistance, before you pick one.

## Commands

| Command                                                             | What it does                                                                                 |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `kestrel init`                                                    | Creates`config\kestrel.yaml`, `config\connectors.yaml`, `data\`, `cases\`, `logs\` |
| `kestrel secrets set NAME` / `check`                            | Stores credentials in Windows Credential Manager / shows what's missing                      |
| `kestrel connectors list` / `test`                              | Lists connectors with their capabilities and health-checks them                              |
| `kestrel ui`                                                      | Starts the web UI on`http://127.0.0.1:8765` and opens your browser                         |
| `kestrel chat [--mode ir] [--case KES-2026-0001]`                 | Interactive session with the agent                                                           |
| `kestrel ask "question"`                                          | One question to the agent                                                                    |
| `kestrel triage splunk-es <alert-id>`                             | AI triage of one alert                                                                       |
| `kestrel hunt "hypothesis"`                                       | AI-assisted hunt                                                                             |
| `kestrel alerts [--hours 24]`                                     | Recent alerts from every SIEM and EDR                                                        |
| `kestrel search splunk-es "index=... "`                           | Runs a native query on one SIEM                                                              |
| `kestrel translate rules\sigma\encoded_powershell.yml --lang spl` | Sigma to SPL or AQL                                                                          |
| `kestrel enrich 1.2.3.4 evil[.]com <hash>` / `-f report.txt`    | Indicator lookup and scoring                                                                 |
| `kestrel case new/list/show/status/report`                        | Case management                                                                              |
| `kestrel actions list/approve/reject`                             | Review what the agent proposed                                                               |
| `kestrel eval --model <name>`                                     | Scores a local model on`evals\*.yaml`                                                      |
| `kestrel llm test`                                                | Checks the local model server                                                                |
| `kestrel audit verify`                                            | Checks the tamper-evident audit log                                                          |

## Setup on the new machine (Windows)

Needs Python 3.10 or newer (`py --version`) and a local model server (Ollama or vLLM,
see `docs\HARDWARE.md`).

```powershell
cd "project path\Kestrel"
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,sigma]"
pytest                       # should say 83 passed
kestrel init
```

Then:

1. **Model.** Install Ollama, pull a candidate model, then compare candidates:
   `kestrel eval --model <name>`. Put the winner in `config\kestrel.yaml` as
   `llm.reasoning_model` (and a small one as `llm.fast_model`), set `llm.enabled: true`
   and `llm.max_context_tokens` to what the model is configured for.
2. **Connectors.** Edit `config\connectors.yaml`: set `enabled: true`, URLs, and logins
   for each tool. Add one KATA entry per deployment with its `version`.
3. **Network.** In `config\kestrel.yaml` add every tool's host to
   `network.egress_allowlist`, your domains to `network.internal_domains`, and your
   internal CA to `network.ca_bundle`.
4. **Credentials:** `kestrel secrets set splunk-es/token` (and the others), then
   `kestrel secrets check`.
5. **Test:** `kestrel connectors test`, then `kestrel alerts`, then `kestrel ui`.

### Service accounts to create

| Tool      | What Kestrel needs                                                                                                                              |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Splunk ES | Authentication token for a user that can search the needed indexes and the`notable` macro. `edit_notable_events` only if you enable updates |
| QRadar    | Authorized service token with Ariel search and offense read. Offense write only if you enable updates                                           |
| KATA/KEDR | An external system registered in KATA with a client certificate (PEM cert + key)                                                                |
| MISP      | API key of a read-only user (sightings need a user that can add them)                                                                           |
| Group-IB  | Portal email and API token                                                                                                                      |

## Safety built in

- **Approvals.** The agent can only propose a response action (isolate host, block file,
  change alert status, add a sighting). A person approves it in the UI by typing their
  name and the target again, or with `kestrel actions approve`. It runs once, and
  proposals expire after 24 hours.
- **Write access is off by default.** Each connector needs `allow_updates`,
  `allow_response` or `allow_sightings` set to `true` before even an approved action works.
- **Searches ask first.** With `agent.confirm_searches: true` you confirm each SIEM query
  the agent wants to run.
- **Untrusted data.** Alert text, logs and intel are passed to the model as data, never as
  instructions, and shown in the UI as plain text.
- **Egress allowlist.** Kestrel refuses to connect to any host you haven't listed,
  including on redirects.
- **Internal indicators stay internal.** Private IPs and your `internal_domains` are never
  sent to external services (Group-IB).
- **Local model only.** The model adapter refuses non-local model servers.
- **Web UI** listens on 127.0.0.1 only, needs a one-time token in the link it opens, and
  sends a strict Content Security Policy.
- **Secrets** live only in Windows Credential Manager. Logs are redacted.
- **Audit log** is hash-chained: every lookup, search, agent step, approval and action.

## Upgrading hardware or storage later

- **Bigger/other disk:** point `storage.data_dir`, `cases_dir`, `logs_dir` in
  `config\kestrel.yaml` to the new drive or NAS path, and move the folders.
- **Database server:** set `storage.url` to e.g. `postgresql+psycopg://kestrel@db-host/kestrel`
  and `pip install -e ".[postgres]"`. No code change needed.
- **Model on another machine:** change `llm.base_url` to that machine and add it to the
  allowlist.

## Things to verify against your real servers

- **KATA 8.0 has no EDR API.** Kaspersky removed the EDR block from the KATA 8.0 API, so
  Kestrel reads detections only from 8.0. Host lookup, isolation and file blocking work
  on 7.x. On 8.0, EDR moves to Kaspersky EDR Expert on OSMP. See
  [docs/KATA8_UPGRADE.md](docs/KATA8_UPGRADE.md) before you upgrade: the update deletes EDR data.
- **Group-IB:** response shapes come from public integration docs, not a live account.
  Run `kestrel connectors test groupib` and one `kestrel enrich --hits` and send the
  result (redact as needed).
- **Splunk, QRadar and KATA** request and response shapes follow the vendor API docs but
  were tested only against mocks. Run `kestrel connectors test` and `kestrel alerts` first.
- **Sigma field mappings:** the rules use Sigma's standard Windows fields. If your Splunk
  sourcetypes or QRadar fields differ, add a mapping file (see
  `config\field_mappings\README.md`). For QRadar, check the generated AQL's `devicetype`
  values match your log sources.
- **Scoring weights and thresholds** are a starting point. Tune them under `scoring`.

## Adding a connector

See the docstring in `kestrel/connectors/base.py`. Subclass `Connector` plus the
capabilities it offers (`TipLookup`, `SiemSearch`, `SiemAlerts`, `EdrHosts`,
`EdrResponse`, ...), declare `type`, `kind`, `Settings` and `secret_roles`, then register
it in `kestrel/connectors/registry.py` or ship it as a separate package with a
`kestrel.connectors` entry point. The agent and UI pick up its capabilities automatically.

## License

MIT. See [LICENSE](LICENSE).
