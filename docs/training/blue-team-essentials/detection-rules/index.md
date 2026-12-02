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

!!! info "Coming next"
    Rule logic types: deny and allow lists, combining them for coverage, spike, flatline and frequency thresholds, new-term and cardinality rules, sequence rules, keeping it simple and the danger of over-specification. Then sharing analytics with Sigma: the rule format, detection and conditions, converting rules to queries, and automating analytic sharing.

## Things to remember { #must-know }

1. Rules are either exact matches against a list or tests of a pattern, threshold or measurement. ML anomaly rules are the second kind at scale.
2. For list rules, judge the list: who built it, with what tolerance for false positives, and how old its entries are. Use sensitive lists as features, not verdicts.
3. Make intel matching a loop: feeds and your own incidents into a TIP, lists exported to the SIEM, new indicators from cases fed back, indicators expired.
4. Prefer positive features to negative ones; every exclusion is a blind spot, and wildcards make it wider.
5. Metadata thresholds trade false positives for false negatives; combine measurements with other features rather than hunting for one perfect number.
6. Regex patterns catch structure, so they survive infrastructure changes. Read them token by token and test them on both bad and normal data, in the flavour your SIEM uses.
7. Rank features (normal, semi-unique, potentially unique) and check every candidate against weeks of your own history before enabling it.

## Related { #related }

- [Detection Fidelity & Enrichment](../detection-fidelity/index.md) — the section before: detection outcomes, log features and enrichment
- [Improving SOC Life](../soc-life/index.md)
- [Log Pipeline & SIEM](../log-pipeline/index.md)
- [HTTP(S) Analysis & Attacks](../http-analysis/index.md)
- [Alert Triage](../alert-triage/index.md)
