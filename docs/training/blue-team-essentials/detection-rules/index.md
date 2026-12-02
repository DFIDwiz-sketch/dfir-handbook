---
title: Analytic Design & Sigma
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - sigma
---

# Analytic Design & Sigma { #detection-rules }

!!! abstract "In one line"
    The third section of the **operations improvement part**. The previous section was about getting rich, parsed, enriched fields into your logs; this section is about turning those fields into good detections. It covers the two families of rules (exact list matches and patterns, thresholds and metadata), threat-intel matching as a self-running loop, combining attributes with positive and negative features, regular expressions read and tested token by token, ranking the features of a real-looking infection to find rule candidates, what machine-learning analytics really do, then the rule logic types (lists, thresholds, new-term and sequence rules, and why simple atomic rules beat long chains) and finally how to share analytics with Sigma.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Alerting on Log Attributes — Threat-Intel Matching, Multi-Attribute Rules, Metadata and Pattern Analytics, Regular Expressions, Feature Ranking and Machine Learning](alerting-methods-regex.md) | The two rule families and the guard analogy; "the list is the problem" with three feeds compared by precision; the TIP → SIEM → case → TIP loop and one proxy log checked against three lists; indicator expiry; positive vs negative features with the CryptoAPI user-agent rule (T1071.001) and why exclusions are blind spots; metadata thresholds (URI length table); pattern vs exact match; a regex primer and the bracket-comma correction; three patterns (landing URI, naked-IP Host, numeric POST) tested with real `grep -P` output; a drive-by → exploit → stealer chain read by stage (T1189, T1203, T1105, T1071.001, T1555.003, T1041); feature ranking into normal / semi-unique / potentially unique and a 30-day history check; testing in regex testers and flavour traps (PCRE, RE2, Lucene), catastrophic backtracking; machine learning as features plus a boundary, with a sample decision tree; 2026 view (exploit kits faded, built-in intel matching, AI-written rules, encryption); practice questions |
| 2 | [Rule Logic Types — Deny and Allow Lists, Spike, Flatline and Frequency Thresholds, New-Term, Cardinality and Sequence Rules, and Why Simple Wins](rule-logic-types.md) | The trigger shapes in one table; deny lists and their built-in limit; allow lists for unknown bad, the domain-admin logon rule with 4624 and 4672 (T1078.002); cardinality and which fields an allow list can cover; antivirus (Defender 1116/1117) plus application control (AppLocker 8003/8004, App Control 3076/3077) for coverage (T1204.002); spike rules with three reference points on a weekend-exfiltration table (T1041, T1567); flatline rules for silent sources and cleared logs (1102, T1562.002, T1070.001); frequency rules for brute force with 4625 and its SubStatus codes (T1110.001), tunnelling, SQL injection, scanning and 4740; password spraying and distinct-count rules (T1110.003); new-term rules with a week of 7045 service alerts (T1543.003, T1569.002) and their weaknesses; changed-value and cardinality rules; sequence rules in pseudo-logic and EQL, pros and cons; "detect the links, not the chain", risk-based alerting; an over-specified incident rule broken by six easy variations; 2026 view (named rule types, RBA, Sigma correlations, automatic baselines, cloud identity); practice questions |
| 3 | [Sharing Analytics with Sigma — Why Log Rules Don't Travel, the Rule Format, Detections and Conditions, Converting Rules to SIEM Queries, and Automated Sharing](sigma-sharing.md) | Why Snort/Suricata and YARA rules travel but log rules did not (field names, formats, no common language, vendor lock-in) with 5140 shown at three organisations (T1021.002); the kitchen-recipe analogy; Sigma's purpose and side effects (less tribal knowledge, day-one productivity, countable ATT&CK coverage); a complete rule read line by line (metadata, status and level values, logsource category/product/service, detection and condition) tested against four events; the building blocks table (lists, AND/OR, modifiers, keywords, `1 of`, `all of`); antivirus hacktool keywords (T1003) and PsExec service rules with 7045, 7036 and Sysmon 1 (T1569.002, T1543.003); the two conversion layers (backend and processing pipeline), real sigma-cli conversions to Splunk and Elastic Lucene, a custom field-mapping pipeline, a brute-force correlation rule (4625, T1110) with its SPL explained; testing before trusting; MISP Sigma objects and a detection-as-code CI flow; section summary; 2026 view (sigmac retired, specification 2 with correlations and filters, native support, AI-drafted rules); practice questions |

!!! success "Section complete"
    The analytic design and Sigma section is complete. Next: **Alert Tuning** — how many alerts a SOC should see, the volume-versus-fidelity picture, alert generation versus triage rate, taming alerts and tuning down from defaults or up from zero, the types of poor alerts and how to fix each, and Pareto-based tuning with automation fast lanes.

## Things to remember { #must-know }

1. Rules are either exact matches against a list or tests of a pattern, threshold or measurement. ML anomaly rules are the second kind at scale.
2. For list rules, judge the list: who built it, with what tolerance for false positives, and how old its entries are. Use sensitive lists as features, not verdicts.
3. Make intel matching a loop: feeds and your own incidents into a TIP, lists exported to the SIEM, new indicators from cases fed back, indicators expired.
4. Prefer positive features to negative ones; every exclusion is a blind spot, and wildcards make it wider.
5. Metadata thresholds trade false positives for false negatives; combine measurements with other features rather than hunting for one perfect number.
6. Regex patterns catch structure, so they survive infrastructure changes. Read them token by token and test them on both bad and normal data, in the flavour your SIEM uses.
7. Rank features (normal, semi-unique, potentially unique) and check every candidate against weeks of your own history before enabling it.
8. Pick the trigger shape on purpose: deny lists for the known, allow lists or new-term rules for the unknown on low-cardinality fields, relative thresholds for volumes, flatline rules for silent sources, and many simple "link" rules rather than one fragile chain.

## Related { #related }

- [Detection Fidelity & Enrichment](../detection-fidelity/index.md) — the section before: detection outcomes, log features and enrichment
- [Improving SOC Life](../soc-life/index.md)
- [Log Pipeline & SIEM](../log-pipeline/index.md)
- [HTTP(S) Analysis & Attacks](../http-analysis/index.md)
- [Alert Triage](../alert-triage/index.md)
