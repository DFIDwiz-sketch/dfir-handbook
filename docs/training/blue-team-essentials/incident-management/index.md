---
title: Incident Management & Playbooks
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - playbooks
---

# Incident Management & Playbooks { #incident-management }

!!! abstract "In one line"
    The fourth section of the **foundations part**. The events, alerts and incidents section ended with "if an alert is an attack, make a case and investigate"; this section is about the tools and habits for doing that well. It covers how a SOC organises its data and which tool holds what, incident management systems — how to choose one, how they fit with the SIEM, SOAR and threat intelligence platform, and the features that matter — playbooks and how to write ones that work, incident categorisation frameworks (VERIS and the US federal scheme) and what to measure with them, and TheHive as a worked example of an incident management system.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Incident Management Systems and Playbooks — Organising SOC Data, Choosing an IMS, the Systems View, the Features That Matter, and Writing Playbooks That Work](ims-playbooks.md) | The six kinds of SOC data and the tools that hold them (IMS/SIRP, TIP, SIEM, SOAR, knowledge base and code), with the hospital analogy and one phishing case traced across all six; three ways to get an IMS (help-desk ticketing, SIEM built-in, security-specific) compared; why the choice matters and a weighted trial scorecard with seven hands-on test scenarios; the systems view — alerts in, a case built field by field from a SIEM alert (case template, typed observables, IOC flags, earlier sightings), TIP and SOAR links, closed cases and metrics out; the features that matter (playbook workflow, TIP integration, keyboard speed, mass actions, plus access control, audit history and API); playbooks as checklists, a malicious-email-wave playbook written out with mandatory, optional and conditional steps (T1566.001/.002), a KQL proxy search and its results, an Exchange Online compliance-search purge line by line, event 4724 (T1098); creating playbooks in five steps, worked for an endpoint-malware playbook and revised from measured step times; 2026 view (cases in XDR/SIEM consoles, TheHive licence tiers, DFIR-IRIS, OASIS CACAO 2.0, CISA playbooks, NIST SP 800-61r3, AI in cases, RE&CT); practice questions |
| 2 | [Incident Categorisation — Why It Drives Your Metrics, VERIS and the Four A's, the US Federal Scheme and Weighted Incident Scoring, and Categorising with the End in Mind](categorisation.md) | Categorisation as the source of metrics; simple vs medium vs detailed schemes compared (and the diagnosis-code analogy); VERIS's four A's — actor, action, asset, attribute — with their main values and why attributes come in pairs (possession, authenticity, utility); a business email compromise written as a simplified VERIS record and read line by line, mapped to ATT&CK (T1566.002, T1078.004, T1564.008, T1534); three incidents (BEC, ransomware, insider copy) categorised side by side; the US federal notification scheme — functional and information impact, recoverability and attack vectors; weighted incident scoring (NCISS categories) with an adapted invented weighting computed for all three incidents; begin with the end in mind — question, numbers, threshold, action; a closure form and a monthly report with normal ranges and triggered actions; keeping categorisation consistent (picklists, "Other", inter-rater checks); 2026 view (DBIR 2026 on VERIS, CISA guidelines, pending CIRCIA rule, SEC 8-K, NIS2, Australia's ransomware payment reporting and ASD's C1–C6, NIST SP 800-61r3, ATT&CK v19 IDs); practice questions |
| 3 | [TheHive — How a Case Flows, Assigning Cases and Tasks, Case Templates, Observables and Cortex, Closing a Case, and What to Demand from Any IMS](thehive.md) | TheHive's entities (alert, case, case template, task and task log, observable, Cortex analyzer and responder) with the restaurant-kitchen analogy and a mapping to generic IMS terms; one phishing wave end to end — Sysmon event 1 and event 4688 (Word spawning encoded PowerShell, T1566.001 → T1204.002 → T1059.005/.001), an alert created through the v1 API and read line by line (`sourceRef` de-duplication, severity, TLP/PAP, pre-parsed observables), ignore/import/merge in the queue, a case template with tasks grouped by kill-chain stage and mandatory flags, task-level assignment between a newer and a senior analyst and a task-by-task shift hand-over, observables entered in bulk with IOC and sighted flags explained, a KQL DNS search to confirm sightings, correlation across cases, Cortex analyzer taxonomies and responders with TLP/PAP limits, closure with resolution, impact, categorisation fields and a summary (and via API), a month of closures as metrics; what to demand from any IMS; 2026 view (Community/Gold/Platinum/ONE licences, TheHive 5.6–5.8 and 6 with TheHive Flow, MCP server, Cortex 4, cases in XDR consoles); practice questions |

!!! success "Section complete"
    The incident management and playbooks section is complete. Next in the foundations part: [**Threat Intelligence Platforms**](../cti-platforms/index.md) — what cyber threat intelligence is (intelligence, threat and CTI defined, good versus bad CTI), what a threat intelligence platform does and which features matter, threat feeds, and MISP as a worked example.

## Things to remember { #must-know }

1. Six kinds of SOC data, usually six tools: IMS, TIP, SIEM, SOAR, code repository and knowledge base — often combined in fewer products.
2. The IMS is the SOC's memory: alerts in, cases worked through tasks, closed and categorised cases and metrics out.
3. Choose the IMS with a weighted scorecard and real test scenarios; analysts live in it all day.
4. Observables tie cases together across time; TIP integration is a must-have.
5. A playbook is the SOC's checklist for one case type: mandatory and optional steps, containment early.
6. Build playbooks by planning, choosing and ordering, labelling, implementing — then measure and revise.
7. Categorise with the end in mind: question → numbers → threshold → action; borrow values from VERIS (four A's) and the federal scheme (vectors, impact).
8. In TheHive (and most IMSs): validated alerts become cases, templates create tasks, tasks can be assigned to different analysts, observables carry IOC and sighted flags and correlate across cases, Cortex enriches and responds, and closure records resolution, impact, categories and a summary.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Events, Alerts & Incidents](../events-alerts/index.md) — the previous section: how alerts become cases
- [Automation & SOAR](../automation/index.md) — automating playbook steps, in the operations improvement part
- [Quality & Case Review](../quality-review/index.md) — closing and reviewing cases well
