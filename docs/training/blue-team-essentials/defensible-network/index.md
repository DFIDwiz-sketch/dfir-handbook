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
| 2 | [Network vs Endpoint Data and Centralising It — Do We Need Both, When Each Side Fails, the Data Sources Overview, and How Data Reaches the SIEM](data-sources-centralisation.md) | "Do we need high-quality X if we have Y?" — the short and the hard answer, the deciding factors and a one-page justification for data-centre sensors; scenario 1, a disguised `calc.exe` download seen in Zeek `http.log`/`files.log` and why network-only analysis is slow (sandbox evasion); the endpoint process tree read line by line (4688/Sysmon 1, Sysmon 11, 7045, 4697, 4946, Sysmon 3; T1204.002, T1543.003, T1036.004, T1562.004) and the three questions — is it bad, what permissions, how to clean up; scenario 2, the failed EDR — BYOVD and EDR killers (T1562.001, T1068), endpoints as unreliable observers, signals that a host went blind (7045 kernel driver, Sysmon 6, 7036, Sysmon 4, Defender 5001, 1102/104, heartbeat gap) and a Zeek beacon and exfiltration from an "offline" host; strengths of network vs endpoint data; the monitoring data sources overview; port 4444 seen by a firewall and by Sysmon (T1571, T1190); a twelve-console investigation without central search vs one KQL search across all sources; how data gets to the SIEM — Zeek, flow collectors (a NetFlow record as JSON), agents and cloud connectors — and normalisation (ECS, OCSF; NAT and time-zone traps); section summary; 2026 view (EDR killers, SIEM consolidation, Sentinel in the Defender portal and its data lake, security data pipelines, OCSF, XDR/NDR, built-in Sysmon); practice questions |

!!! success "Section complete"
    The defensible networks and data sources section is complete. Next in the foundations part: [**Events, Alerts and Incidents**](../events-alerts/index.md) — understanding your tools, the difference between events, alerts and incidents, how much to collect, event and alert log flow, alert triage, and the two types of alerts (signatures and anomalies) with the workflow built around them.

## Things to remember { #must-know }

1. A defensible network is monitored, inventoried, controlled, claimed, minimised, assessed, current and measured — and monitoring comes first because it feeds the rest.
2. Monitoring has two sides, network and endpoint; the split is only a checklist. What matters is that security-relevant logs are collected.
3. Each network source answers different questions: flows (who, when, how much), firewall (allowed or denied), Zeek (which protocol, which name), proxy (which user, which URL), PCAP (everything, briefly).
4. Ask "where aren't we monitoring?" — branches, east-west traffic, remote workers and the cloud.
5. Endpoint data names the process, the user and the command line; know whether it lives in the SIEM or in the EDR console.
6. In the cloud, log what your level of abstraction allows — and always the management plane.
7. Ideally collect both network and endpoint data. Endpoint data is more detailed; network data from taps is the witness an attacker on the host cannot switch off. Alert when a host goes quiet.
8. Centralise everything searchable in a SIEM, convert non-text data (traffic, flows) into logs, and normalise field names so one search covers every source.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [SOC Foundations](../soc-foundations/index.md) — the previous section: the SOC as a system and its critical information
- [Log pipeline & SIEM](../log-pipeline/index.md) — collection, formats, enrichment and storage in depth
- [Windows logging](../windows-logging/index.md) — the endpoint event logs
- [DNS](../dns/index.md) — the start of the network part
