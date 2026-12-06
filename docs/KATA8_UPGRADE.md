# Response actions after the KATA 8 upgrade

_2026-12-06 · Plan. Today you run KATA 7 and plan to move to 8._

## What changes

- **KATA 8.0 drops the EDR block.** Kaspersky's KATA 8.0 help says the EDR functional block
  was excluded from 8.0, that **EDR data is deleted when you update**, and that EDR becomes a
  separate product: **Kaspersky EDR Expert (KEDR Expert) 8.0, on-premise**
  ([KATA 8.0 help](https://support.kaspersky.com/kata/8.0), [update article](https://support.kaspersky.com/16223)).
- **KEDR Expert 8 runs on Open Single Management Platform (OSMP)**, the same platform as
  Kaspersky Next XDR Expert, with endpoint agents built into Kaspersky Endpoint Security
  (Windows, Linux, Mac).
- **KATA 8.0 itself keeps** sandbox, network sensor (NDR) detections and the external-system
  APIs for scanning and reading alerts. Its help also lists "network isolation rules" under
  Threat response, but does not say whether external systems can create them through an API.

## What Kestrel does today

| Deployment | Read detections | Find host | Isolate / release host | Block file hash |
|---|---|---|---|---|
| KATA/KEDR 7.x | Yes | Yes | Yes (with approval) | Yes (with approval) |
| KATA 8.0 | Yes | No | No | No |

Nothing breaks on upgrade: set `version: "8.0"` on that connector and Kestrel stops offering
the EDR tools for it. You lose response actions until the next step is done.

## Plan

1. **Before the upgrade, export what you need from KATA 7 EDR.** The update deletes EDR data.
   Close or export open investigations, and pull any host telemetry you need for open cases.
   Kestrel cases keep their own timeline and evidence, so anything already attached to a
   Kestrel case stays.
2. **Keep the `kata` connector for KATA 8.0** for sandbox and NDR detections (already built).
3. **Add a `kedr_expert` connector for OSMP** (to build when you have it installed). It would
   offer the same capabilities the agent already uses: `edr.detections`, `edr.host`,
   `edr.response` (isolate, release, block hash), and possibly more that OSMP lists as
   response actions: terminate process, quarantine file, run scan, run command. Every one
   stays behind the approval gate and an `allow_response` switch. The agent, UI and approvals
   need no change because they work by capability, not by product.
4. **Fallback if OSMP's API can't run a response action:** Kaspersky Security Center's Open API
   (which OSMP is built on) can start tasks on hosts such as a scan, a database update or moving
   a host to an isolation group with a stricter policy. Kestrel would use that for the actions
   the OSMP API doesn't cover.

## What I'm not sure of yet

The public XDR Expert / OSMP help has a "REST API" chapter (token creation and request
authorization) and an "API Reference Guide", but the public text I could read doesn't say
**which response actions the API can trigger**. Isolation and prevention rules are listed as
manual and playbook actions; their API coverage is unconfirmed. I won't write the connector
against guessed endpoints.

## What you need in place

- **KEDR Expert 8 licence and OSMP deployment** (KATA 8.0 alone has no EDR). Ask your Kaspersky
  partner whether your current KEDR licence converts to KEDR Expert 8.
- **The API reference for your OSMP version.** It ships with the product (OSMP web console help,
  "API Reference Guide"). A copy or a screenshot of the endpoints list is enough for me to build
  the connector.
- **A dedicated OSMP account and API token for Kestrel**, read-only at first, with response
  rights added only when you turn on `allow_response`.
- **KES with the EDR agent** on endpoints (the KATA 7 Endpoint Agent is replaced).
- **Network access** from the Kestrel machine to the OSMP console API, added to
  `network.egress_allowlist`.
- **A test host** where isolation can be tried safely before production.
