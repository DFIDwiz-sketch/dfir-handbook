---
title: SIEM, Use Cases & SOAR
tags:
  - training
  - blue-team
  - soc
  - siem
  - soar
  - kibana
---

# SIEM, Use Cases & SOAR { #siem-tools }

!!! abstract "In one line"
    The sixth section of the **foundations part**. The SOC now has a home for cases (the incident management system) and for intelligence (the threat intelligence platform); this section covers the last two core tools. First the **SIEM** — the central store for every log and the place a SOC searches, alerts and reports: what it does as a system, the features that matter, how to choose one, and **use cases**, the documented outputs that turn a pile of logs into detection, written, tested and tracked. Then hands-on searching with **Kibana and KQL**, and finally **automation and orchestration with SOAR** and how all the SOC's tools fit together.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [SIEM and Use Cases — What a SIEM Does, the Features That Matter, Choosing a Product, and Writing, Testing and Tracking Use Cases](siem-use-cases.md) | SIEM as a system — logs in; aggregation, parsing, filtering, enrichment, indexing inside; search, visualisations, alerts and reports out — with one firewall syslog line followed through every stage field by field (time-zone trap, numeric fields, DHCP and GeoIP enrichment, T1048/T1567); the features that decide long-term happiness and how to test each in a trial; the product landscape and a weighted proof-of-value scorecard; use case vs rule (4625, 4771/4776, T1110.001/.003 and why spraying slips past "10 per user"); the five crafting steps worked end to end for "member added to a privileged group" — 4728/4732/4756 explained, a lab simulation with `net group`/`net localgroup`, the event XML field by field, a Sigma rule line by line (T1098.007), a 30-day back-test and exclusion vs enrichment; periodic re-testing with a re-test log that catches a broken audit policy; the documentation fields filled in; use case databases and an ATT&CK coverage table; 2026 view (Cisco–Splunk, QRadar SaaS to Palo Alto, Exabeam–LogRhythm, cloud-native and data-lake SIEMs, Sentinel to Defender portal, AI agents, detection as code, exposure validation, ATT&CK v19/v20); practice questions |

!!! info "Coming next"
    Searching with Kibana — the lab SIEM architecture, the Discover view and the Kibana Query Language with many worked queries, compared with Lucene and ES|QL; then automation and orchestration with SOAR, SOAR value-adds and how all the SOC tools fit together, which completes the section.

## Things to remember { #must-know }

1. A SIEM receives, parses, filters, enriches and indexes logs, then serves search, visualisation, alerting and reporting. Most failures hide in the middle stages.
2. The features that decide long-term happiness: fast search, a good query language, easy parsing of any format, flexible alerting.
3. Choose by trial with your own data, and price it at next year's volume.
4. A use case is a documented, actionable output — rule plus reason, data sources, response, false-positive handling and requirement. A rule alone is not a use case.
5. Five steps: define the condition, find the data sources, test true positives, back-test for false positives, document.
6. Re-test periodically; a silent rule may be a broken rule. Pair key use cases with data-source health checks.
7. Keep every use case in one database with the same fields, mapped to ATT&CK, so you can answer "what do we cover?"

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Threat Intelligence Platforms](../cti-platforms/index.md) — the previous section: CTI, TIPs and MISP
- [Log Pipeline & SIEM](../log-pipeline/index.md) — collection, formats, enrichment and storage in depth, in the host part
- [Analytic Design & Sigma](../detection-rules/index.md) — rule logic and Sigma, in the operations-improvement part
- [Automation & SOAR](../automation/index.md) — automation in depth, in the operations-improvement part
