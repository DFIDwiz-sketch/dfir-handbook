---
title: Events, Alerts & Incidents
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - siem
  - triage
---

# Events, Alerts & Incidents { #events-alerts }

!!! abstract "In one line"
    The third section of the **foundations part**. The previous section showed where a SOC's data comes from and how it reaches the SIEM; this one is about what the SOC does with it. It defines the three words every analyst uses — events, alerts and incidents — and follows data down the funnel: how much to collect, how event logs become alerts in the SIEM, how alert logs from security tools arrive already "alerting", what successful triage looks like and where to triage, and then the two kinds of alert — known-bad signatures and anomalies — and the workflow built around each.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Events, Alerts and Incidents — The Three Definitions, How Much to Collect, Event and Alert Log Flow, Triage, and Where to Triage](event-alert-collection.md) | Events, alerts and incidents defined (and why "alert" is the SOC's practical middle layer); the airport-security funnel with a week of invented numbers; one story from a 4625 spray (T1110.003) through a threshold alert to a 4624 RDP logon and 4688 discovery commands (T1078, T1021.001, T1033, T1069.002) and a declared incident; five event logs read field by field — Sysmon 3, Linux `pam_unix`, Squid, Apache combined, BIND query log; "how much should I collect?" as a worksheet with volumes and costs (5156 and 4663 as volume traps, missing cloud identity and `auditd` logs); the event log flow through parse, enrich and analytic rules; alert logs — a Suricata `fast.log` line, the same alert as EVE JSON and an NGFW threat log read field by field (T1189, T1204.002); the triage queue and its three keys; successful triage with a scoring pseudo-logic and a ranked six-alert queue; where to triage — point-product consoles vs one master queue, with a correlated fake-update alert (T1059.007) and deep links; 2026 view (NIST SP 800-61r3, vendor "incidents", tiered storage, Security Onion 3, ATT&CK v19/v20 Defense Evasion split, AI triage agents); practice questions |

!!! info "Coming next"
    The two types of alert — known-bad signature matches and anomaly-based alerts — what each one is saying, why anomalies produce more false positives (and why they are still worth having), how to design the triage workflow around the two types, sorting real IDS rule names into the two camps, the high-level workflow from event to case — followed by the section summary.

## Things to remember { #must-know }

1. Event = any observable occurrence; alert = an event flagged as possibly unwanted; incident = a confirmed (or imminent) policy violation that a person decides on.
2. The three form a funnel, and every filter in it can fail both ways — too many alerts, or incidents that never became alerts.
3. Translate each tool's vocabulary: a product's "incident" is often just a group of alerts.
4. Collect deliberately: security-relevant data, the right storage tier, and the high-value sources that are missing.
5. Event logs become alerts in the SIEM; alert logs from security tools arrive already alerting and need their own handling.
6. Triage turns all alerts into the most important one first: prioritisation, context and speed.
7. Rank by progression, asset criticality, account privilege and uniqueness — not by arrival order or vendor severity.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Defensible Networks & Data Sources](../defensible-network/index.md) — the previous section: where the data comes from
- [Alert Triage](../alert-triage/index.md) — ranking alerts in depth, in the analysis part
- [Detection Fidelity & Enrichment](../detection-fidelity/index.md) — making alerts more accurate
- [Alert Tuning](../alert-tuning/index.md) — keeping alert volume manageable
