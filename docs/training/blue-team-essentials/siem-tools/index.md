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
| 2 | [Searching with Kibana and KQL — the Elastic Stack as a SIEM, the Discover View, the Kibana Query Language Step by Step, and Lucene and ES\|QL Compared](kibana-kql.md) | The Elastic Stack as a SIEM — Agent/Beats, Logstash or ingest pipelines, Elasticsearch documents, indices and data streams, Kibana (library analogy); a Zeek DNS document field by field; why field mappings (keyword, text, wildcard, numeric, ip, date) decide what matches; the Discover view part by part with a short session (time picker, data view, top values, histogram zoom, filter pills); KQL from zero — free text, field:value, ranges and CIDR, and/or/not with the precedence trap, value lists, phrases, wildcards and case sensitivity, field exists, escaping Windows paths, nested fields — with Sysmon event 1, 4624/4625 (logon type 10), 4728/4732/4756 and a cheat sheet; a nine-query investigation from encoded PowerShell under Word to a two-host intrusion (T1566.001, T1204.002, T1059.001, T1027.010, T1218.011, T1071.001, T1105, T1036.005, T1041/T1567); Lucene (regex, fuzzy, ranges, `_exists_`) and ES\|QL (FROM/WHERE/EVAL/STATS/SORT/LIMIT, TO_LOWER) compared, with which to use when, and Kibana KQL vs Microsoft's Kusto; 2026 view (data views, Elastic Agent and data streams, ES\|QL GA and LOOKUP JOIN, Kibana 9, AI assistants, ECS into OpenTelemetry); practice questions |
| 3 | [SOAR and the SOC Tool Map — Automation vs Orchestration, SOAR Platforms and Value-Adds, How SIEM, TIP, IMS and SOAR Fit Together, and the Knowledge Base](soar-tool-map.md) | Automation (one task) vs orchestration (tasks chained with conditions) — a five-action library and a C2 triage workflow read line by line with a tier 2 approval gate; the six benefits with an invented before-and-after table; the SOAR landscape with 2026 status (Splunk SOAR, Cortex XSOAR to AgentiX, Siemplify in Google SecOps, Swimlane, FortiSOAR, D3, InsightConnect) and free workflow tools (Node-RED flow explained, StackStorm, n8n, Huginn, Airflow) plus Cortex for TheHive; seven value-adds as input, action, output and guardrail (spam-wave scoping T1566, domain blocking T1189/T1190, C2 enrichment T1071.001, isolation, password reset with session revocation T1078/T1539, passive DNS/WHOIS/GeoIP, rebuild requests); one C2 alert enriched end to end with the SOAR execution log and the case note; the SIEM–TIP–IMS–SOAR tool map and one indicator followed round the loop; knowledge base and git — seven keys, a wiki layout, a repository layout and a commit history read line by line; section summary table; 2026 view (SOAR folding into SIEM/XDR, agentic AI SOC platforms, no-code tools, TheHive licensing, docs-as-code); practice questions |

!!! success "Section complete"
    The SIEM, use cases and SOAR section is complete. Next in the foundations part: [**Know Your Enemy**](../know-your-enemy/index.md) — who attacks organisations and why (nation-state groups, organised crime and ransomware, hacktivists, hackers-for-hire and insiders), opportunistic versus targeted attacks, how vendors name threat groups, and case studies — the last foundations section before the network part.

## Things to remember { #must-know }

1. A SIEM receives, parses, filters, enriches and indexes logs, then serves search, visualisation, alerting and reporting. Most failures hide in the middle stages.
2. The features that decide long-term happiness: fast search, a good query language, easy parsing of any format, flexible alerting.
3. Choose by trial with your own data, and price it at next year's volume.
4. A use case is a documented, actionable output — rule plus reason, data sources, response, false-positive handling and requirement. A rule alone is not a use case.
5. Five steps: define the condition, find the data sources, test true positives, back-test for false positives, document.
6. Re-test periodically; a silent rule may be a broken rule. Pair key use cases with data-source health checks.
7. Keep every use case in one database with the same fields, mapped to ATT&CK, so you can answer "what do we cover?"
8. In KQL, pick the data view and time first, name the field, bracket mixed `and`/`or`, and check field type and case before trusting a zero result; use ES|QL to count, group and join, and Lucene for regex.
9. Automation does one task; orchestration chains tasks with logic. Automate read-only enrichment first and gate write actions (block, isolate, reset) with validation and approval.
10. SIEM, TIP, IMS and SOAR are one system: the TIP says what to look for, the SIEM reports what was seen, alerts become cases, cases feed the TIP, and SOAR connects them all. Keep everything else in a knowledge base people actually use and code in git.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Threat Intelligence Platforms](../cti-platforms/index.md) — the previous section: CTI, TIPs and MISP
- [Log Pipeline & SIEM](../log-pipeline/index.md) — collection, formats, enrichment and storage in depth, in the host part
- [Analytic Design & Sigma](../detection-rules/index.md) — rule logic and Sigma, in the operations-improvement part
- [Automation & SOAR](../automation/index.md) — automation in depth, in the operations-improvement part
- [Workflow Efficiency](../micro-automation/index.md) — small automations for an analyst's daily work
