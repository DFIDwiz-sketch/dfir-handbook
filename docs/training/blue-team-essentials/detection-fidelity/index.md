---
title: Detection Fidelity & Enrichment
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - enrichment
---

# Detection Fidelity & Enrichment { #detection-fidelity }

!!! abstract "In one line"
    The second section of the **operations improvement part**. The previous section showed that noisy, low-value alerts are one of the biggest drivers of SOC burnout; this section explains where that noise comes from and how to reduce it without going blind. It covers the four detection outcomes and why false positives and false negatives are linked, sensitivity and specificity (informally and as numbers you can calculate), why a blocking IPS must accept misses, and how adding information — richer log features, better formats and enrichment — rearranges the problem so rules can be both sensitive and specific.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Detection Outcomes, Sensitivity and Specificity — Where to Draw the Line, Why Zero False Positives Means Misses, and How Enrichment Breaks the Trade-off](sensitivity-specificity.md) | The confusion matrix (TP, FP, FN, TN) with the smoke-alarm analogy, why FN is the most dangerous and how FP fatigue creates human misses, why the two errors are linked through separability; informal vs statistical sensitivity and specificity, false-positive rate and precision, a full four-version confusion-matrix calculation (100%/98% → 98%/99.997%) and the base-rate problem; the new-domain-admin rule in four versions with 4720, 4728, 4732 and 4756 explained, a 4728 read field by field, estimated alerts and misses per version (T1136.002, T1098.007), indirect routes (5136); the line drawn at three positions; the IPS "zero false positive" mindset with a Suricata `drop`/`alert` pair explained token by token and an `eve.json` alert read field by field (T1071.004); enrichment as rearranging the space, AppLocker 8004 before and after enrichment (620 → 11 alerts, T1204.002); the five steps to fidelity applied to process-execution data; measuring false negatives; 2026 view (risk-based alerting, built-in enrichment, continuous detection testing, AI triage, App Control for Business, native Sysmon in testing); practice questions |
| 2 | [Log Features — What a Field Is Worth, High- vs Low-Feature Logs, Choosing Tools That See More, and Picking the Most Parseable Format](log-features.md) | Fields, attributes and features as the same thing, every analytic as a test on fields, "more security-relevant features = more potential fidelity" and why that is not a licence to over-specify (two-feature vs eight-feature rule); the same malicious download as a Zeek HTTP log read field by field (T1105, T1071.001) and as a DNS log; a feature comparison of firewall, Windows 5156, Zeek conn/dns/ssl/http, proxy and Sysmon 1/3/22; encryption stripping features; Snort 2-style vs current Suricata HTTP rules explained token by token; defaults that hide fields (4688 command line, 4104, Sysmon config, proxy, Windows DNS); the Windows DNS debug log taken apart with its regex and failing samples vs the analytical channel (events 256–261); silent parser failure and how to monitor it; 2026 view (Snort 2 end of life, encryption, common schemas, parse-health monitoring); practice questions |
| 3 | [Log Enrichment — Turning Low-Feature Logs into High-Feature Ones, What to Add, How SIEMs Add It, and Asset, User and Domain Context](log-enrichment.md) | Enrichment as a core SIEM job, an unknown domain before and after; the enrichment menu (rank, category, creation date, first seen, reputation, GeoIP, ASN, randomness, vulnerability, user, file, length, prevalence) with how each misleads; Shannon entropy calculated by hand and with a short Python script (why long readable names score high, T1568.002); a points-based combination of weak signals; SIEM mechanisms (lookups, filter plugins, reference sets, map files, watchlists) and a Logstash `geoip`/`translate` pipeline explained line by line; asset and user enrichment on an RDP 4624 type 10 before and after (T1078, T1021.001); the two flagged domains example (T1583.001) and CDN IP-reputation noise; pitfalls (stale data, shared hosting, leaking lookups, empty fields, rate limits); the whole fidelity chain and the "one missing piece" question; 2026 view (Alexa gone, WHOIS to RDAP, SIEM ownership changes, built-in and AI enrichment, newly observed domains); practice questions |

!!! success "Section complete"
    The detection fidelity and enrichment section is complete. Next: **Analytic Design & Sigma** — methods for alerting on log attributes (threat-intel matching, multiple attributes, metadata and pattern-based analytics, regular expressions, feature ranking, machine learning), rule logic types (lists, thresholds, new-term and sequence rules, keeping it simple), and sharing analytics with Sigma.

## Things to remember { #must-know }

1. Four outcomes: TP, FP (annoying), FN (most dangerous), TN. With the same data, cutting one error raises the other.
2. Sensitivity = TP ÷ (TP + FN); specificity = TN ÷ (TN + FP); precision = TP ÷ (TP + FP). Analysts feel precision; only sensitivity shows the misses.
3. Attacks are rare, so even very high specificity can mean a queue that is mostly false. Judge rules by precision and hours per true positive too.
4. Target the exact condition (e.g. any change to privileged groups), not imagined attacker habits. Every "attacker would only…" condition is a potential false negative.
5. Blocking (IPS) rules must be near-zero false positive and therefore accept misses; keep broader signatures detect-only.
6. The real fix is more separating information: better tools, fuller logging, structured formats, enrichment — then analytics.
7. More security-relevant fields mean more potential fidelity, not a licence to over-specify. Check what your tools can log versus what you receive, and prefer structured formats; a broken parser silently switches rules off.
8. Enrichment turns low-feature logs into high-feature ones (age, rank, prevalence, ASN, asset, user). No single enrichment decides; combine them, and ask "what one piece of information would let me tell true from false?"

## Related { #related }

- [Improving SOC Life](../soc-life/index.md) — the section before: burnout, the human capital loop, automation and metrics
- [Log Pipeline & SIEM](../log-pipeline/index.md)
- [Alert Triage](../alert-triage/index.md)
- [Important Events](../important-events/index.md)
