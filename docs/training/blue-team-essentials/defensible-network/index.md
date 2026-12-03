---
title: Defensible Networks & Data Sources
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - nsm
  - logging
---

# Defensible Networks & Data Sources { #defensible-network }

!!! abstract "In one line"
    The second section of the **foundations part**. The SOC foundations section described the SOC as a system whose main input is events; this section asks where those events come from. It covers what makes a network defensible (monitored, inventoried, controlled, claimed, minimised, assessed, current, measured), the two sides of monitoring — network security monitoring ("data in motion") and endpoint and application monitoring ("data at rest") — and the cloud, then whether one side is enough without the other, when each one fails, an overview of all the common monitoring data sources, and why and how all that data must be centralised in a SIEM.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Defensible Networks and the Two Sides of Monitoring — What Makes a Network Defensible, Network Security Monitoring, Endpoint and Application Monitoring, and the Cloud](network-endpoint-visibility.md) | The eight properties of a defensible network, why they come roughly in that order, and an invented company scored 0–3 on each (with a Zeek `known_services.log` for passive inventory); the two sides of monitoring and why the split is only a checklist; the seven network-visibility questions and the data that answers each; one HTTPS upload seen five ways — flow record, firewall log, Zeek `conn.log`, Zeek `ssl.log` (SNI, JA4) and proxy log — read field by field; NSM defined, taps vs SPAN, what NSM finds mapped to ATT&CK (T1190, T1189, T1105, T1046, T1021, T1071.001, T1041, T1567.002, T1071.004, T1572) and an internal scan in `conn.log` (REJ, S0, SF); where to monitor, remote workers and Sysmon event 3 read line by line; the seven endpoint questions mapped to events 4688, 11707, 4104, 4698, 4697, 7045, 4624, 4625, 4648 and Sysmon 1, 11, 13; continuous security monitoring (and ISCM); a Sysmon event 1 of a renamed scanner read line by line (T1036.003); the two endpoint collection paths; cloud logging by abstraction level and the management plane, with a CloudTrail `RunInstances` record of a leaked key read line by line (T1078.004, T1496.001); 2026 view (built-in Sysmon in Windows 11, Zeek 9 and Suricata 8, JA4, TLS 1.3/ECH/DoH/QUIC, expanded Microsoft 365 audit logs, identity logs, SSE, EDR everywhere); practice questions |

!!! info "Coming next"
    Network versus endpoint data — "do we need high-quality X if we have Y?", two scenarios where one side fails (a disguised malware download and an EDR that attackers switch off), why endpoint data gives more detail, an overview of all the common monitoring data sources, investigating without central search, and how network, endpoint and cloud data get into the SIEM — followed by the section summary.

## Things to remember { #must-know }

1. A defensible network is monitored, inventoried, controlled, claimed, minimised, assessed, current and measured — and monitoring comes first because it feeds the rest.
2. Monitoring has two sides, network and endpoint; the split is only a checklist. What matters is that security-relevant logs are collected.
3. Each network source answers different questions: flows (who, when, how much), firewall (allowed or denied), Zeek (which protocol, which name), proxy (which user, which URL), PCAP (everything, briefly).
4. Ask "where aren't we monitoring?" — branches, east-west traffic, remote workers and the cloud.
5. Endpoint data names the process, the user and the command line; know whether it lives in the SIEM or in the EDR console.
6. In the cloud, log what your level of abstraction allows — and always the management plane.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [SOC Foundations](../soc-foundations/index.md) — the previous section: the SOC as a system and its critical information
- [Log pipeline & SIEM](../log-pipeline/index.md) — collection, formats, enrichment and storage in depth
- [Windows logging](../windows-logging/index.md) — the endpoint event logs
- [DNS](../dns/index.md) — the start of the network part
