---
title: Threat Intelligence Platforms
tags:
  - training
  - blue-team
  - soc
  - threat-intel
  - cti
  - misp
---

# Threat Intelligence Platforms { #cti-platforms }

!!! abstract "In one line"
    The fifth section of the **foundations part**. The incident management section ended with closed cases becoming intelligence about who attacks you and how; this section is about intelligence itself and the platform that stores and shares it. It starts with what cyber threat intelligence actually is — intelligence, threat and CTI defined, intent, capability and opportunity, and why an indicator without context is nearly worthless — then looks at threat intelligence platforms (TIPs): who produces and consumes intelligence in a SOC, the features and requirements that matter, defanged indicators, the TIP workflow, products and threat-intel feeds, and finally MISP as a worked example.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [What Cyber Threat Intelligence Is — Intelligence, Threat and CTI Defined, Intent, Capability and Opportunity, and Good vs Bad CTI](cti-definitions.md) | CTI as advantage, not a blocklist ("offence informs defence"); three nested rings — intelligence, threat intelligence, CTI; intelligence as analysis against a requirement for a decision (weather and traffic reports) with a written PIR and the same feed material shown as data, information and intelligence; threat as intent + capability + opportunity, with a burglar analogy and a scored threat matrix for an invented company showing that opportunity is what defenders control (T1190, T1566.001); CTI operations vs analysis and the common themes of the definitions; good vs bad CTI side by side, defanged and mapped to ATT&CK (T1566.002, T1204.002, T1059.005, T1053.005, T1071.001); one threat-intel alert triaged twice — blind and with context — using event 4698, a KQL hunt and the task XML; the context fields every indicator needs ("observable + context", observable aggregator); 2026 view (CTI-CMM, vendor consolidation, AI in CTI, faster-rotating infrastructure, TLP 2.0, ATT&CK v19/v20, ASD's CTIS, CISA advisories); practice questions |
| 2 | [Threat Intelligence Platforms — Producers and Consumers, Features and Requirements, Defanged Indicators, the TIP Workflow, Products and Threat-Intel Feeds](tip-features-feeds.md) | Producers (CTI team) and consumers (analysts), and analysts as producers when cases close; a TIP as knowledge base plus automation hub that never produces intelligence for you (library analogy); features — context not lists (an indicator record explained field by field), API lookups (a REST query and JSON response explained), associations across events, sharing; requirements — indicators vs malware configurations and arbitrary fields, bulk entry, correlation, sharing, volume, with a weighted selection worksheet; defanging conventions, link-preview OPSEC risk and a refang/defang helper explained line by line; the TIP workflow end to end — ISAC indicator → SIEM → Zeek dns.log and Sysmon event 22 → alert → SOAR enrichment → case → sighting back (T1071.001); TIP products and TIP vs intel vendor; feeds judged on relevance, contents, speed and accuracy vs completeness, with an ES\|QL feed scorecard; ISACs and ISAOs; 2026 view (bundled TIPs, consolidation, MISP 2.5/3.0 preview, OpenCTI 7, AI extraction, CISA 2015 extensions, MS-ISAC funding, ATT&CK v19); practice questions |
| 3 | [MISP — Events, Attributes, Tags, Taxonomies and Galaxies, Correlation, Sharing, and the Analyst and Automated Workflows](misp.md) | Why MISP — features and what each means for a SOC (correlation incl. CIDR and fuzzy hashes, objects, sync, free-text import, IDS exports, warninglists, PyMISP, taxonomies, galaxies, sightings, TheHive integration); vocabulary — events, attributes (type, category, comment, IDS flag), objects, sightings, tags, taxonomies, galaxies, with an event JSON explained field by field; analyst and automated workflows; correlation illustrated (two phishing events tied by one hash, attribution reused; warninglists); sharing illustrated — distribution levels 0–5, publishing, and why a TLP tag is not access control; worked example — creating an event, tlp:clear/PAP/ATT&CK galaxy tags (T1566.002, T1204.002, T1053.005), free-text import with category and IDS corrections, correlation against an OSINT feed, the events list; restSearch and PyMISP lookups, sightings, a Suricata export rule and eve.json alert explained token by token; TIP + IMS summary; 2026 view (MISP 2.5 and 3.0 preview, analyst data, workflows, misp-stix, TLP 2.0, ATT&CK v19 galaxies, AI modules, FlowIntel); practice questions |

!!! success "Section complete"
    The threat intelligence platforms section is complete. Next in the foundations part: [**SIEM, Use Cases & SOAR**](../siem-tools/index.md) — what a SIEM does and which features matter, SIEM products, writing and testing use cases, searching with Kibana and KQL, and automation and orchestration with SOAR.

## Things to remember { #must-know }

1. CTI is analysed threat information that gives defenders an advantage and drives decisions — not a list of bad IPs.
2. Intelligence = outside information, analysed against a requirement, producing an assessment that changes a decision.
3. Threat = intent + capability + opportunity; remove one and the threat collapses. Opportunity is the part defenders control.
4. CTI = how adversaries use the cyber domain to reach their goals; its analysis exists to support operations.
5. An indicator is an observable plus context: description, role and ATT&CK, first/last seen, expiry, source and confidence, sightings, related observables, handling and recommended action.
6. A TIP without a description for each indicator is just an observable aggregator.
7. MISP's core model: events contain attributes (type, category, comment, IDS flag); tags, taxonomies and galaxies classify; sightings show what is live; correlation links events.
8. Distribution controls where MISP data goes; a TLP tag only says how to handle it. Publish deliberately.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Incident Management & Playbooks](../incident-management/index.md) — the previous section: cases, observables and closures
- [Mental Models](../mental-models/index.md) — threat-intelligence levels, the intelligence cycle, F3EAD, the Pyramid of Pain and ATT&CK, in the analysis part
- [Analysis OPSEC](../analysis-opsec/index.md) — TLP, PAP and safe handling of shared intelligence
