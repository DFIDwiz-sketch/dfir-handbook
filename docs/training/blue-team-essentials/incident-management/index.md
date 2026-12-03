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

!!! info "Coming next"
    Incident categorisation frameworks — why categorisation is the source of your metrics, VERIS and its four A's (actor, action, asset, attribute) applied to invented incidents, the US federal incident notification scheme (attack vectors, functional and information impact, recoverability) and the weighted national incident scoring approach, and tips for categorising with the end in mind — then TheHive as a worked incident management system.

## Things to remember { #must-know }

1. Six kinds of SOC data, usually six tools: IMS, TIP, SIEM, SOAR, code repository and knowledge base — often combined in fewer products.
2. The IMS is the SOC's memory: alerts in, cases worked through tasks, closed and categorised cases and metrics out.
3. Choose the IMS with a weighted scorecard and real test scenarios; analysts live in it all day.
4. Observables tie cases together across time; TIP integration is a must-have.
5. A playbook is the SOC's checklist for one case type: mandatory and optional steps, containment early.
6. Build playbooks by planning, choosing and ordering, labelling, implementing — then measure and revise.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Events, Alerts & Incidents](../events-alerts/index.md) — the previous section: how alerts become cases
- [Automation & SOAR](../automation/index.md) — automating playbook steps, in the operations improvement part
- [Quality & Case Review](../quality-review/index.md) — closing and reviewing cases well
