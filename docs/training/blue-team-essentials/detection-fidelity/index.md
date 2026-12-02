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

!!! info "Coming next"
    **Log features** — what a log "feature" (field, attribute) is, high-feature versus low-feature logs compared field by field (Zeek, proxy, firewall, Sysmon), which tools produce the most security-relevant data, and which output formats are most parseable. Then **log enrichment** — GeoIP, ASN, asset and user context, domain age, and how SIEMs add them — which closes the section.

## Things to remember { #must-know }

1. Four outcomes: TP, FP (annoying), FN (most dangerous), TN. With the same data, cutting one error raises the other.
2. Sensitivity = TP ÷ (TP + FN); specificity = TN ÷ (TN + FP); precision = TP ÷ (TP + FP). Analysts feel precision; only sensitivity shows the misses.
3. Attacks are rare, so even very high specificity can mean a queue that is mostly false. Judge rules by precision and hours per true positive too.
4. Target the exact condition (e.g. any change to privileged groups), not imagined attacker habits. Every "attacker would only…" condition is a potential false negative.
5. Blocking (IPS) rules must be near-zero false positive and therefore accept misses; keep broader signatures detect-only.
6. The real fix is more separating information: better tools, fuller logging, structured formats, enrichment — then analytics.

## Related { #related }

- [Improving SOC Life](../soc-life/index.md) — the section before: burnout, the human capital loop, automation and metrics
- [Log Pipeline & SIEM](../log-pipeline/index.md)
- [Alert Triage](../alert-triage/index.md)
- [Important Events](../important-events/index.md)
