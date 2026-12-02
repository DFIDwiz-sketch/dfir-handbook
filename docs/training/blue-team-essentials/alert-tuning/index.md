---
title: Alert Tuning
tags:
  - training
  - blue-team
  - soc
  - alert-tuning
  - soc-operations
---

# Alert Tuning { #alert-tuning }

!!! abstract "In one line"
    The fourth section of the **operations improvement part**. The earlier sections showed how to make detections accurate (fidelity and enrichment) and how to write and share them (analytic design and Sigma); this section is about keeping the resulting alert queue workable without going blind. It covers how many alerts a SOC should really see, the volume–fidelity map and the levers that move it, alert generation versus triage rate and what to fix when you cannot keep up, how alert fatigue feeds itself, the choice between tuning vendor rule sets down from default or up from zero, the types of poor alerts (low fidelity, low priority, non-actionable, high volume) and how to fix each, and Pareto-based tuning with automation fast lanes.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Alert Volume and Tuning Strategy — How Many Alerts Is Right, the Volume–Fidelity Map, Generation vs Triage Rate, Taming Alert Fatigue, and Tuning Down from Default or Up from Zero](alert-volume-strategy.md) | The right alert count (all real bad plus a little noise) with a typical-to-ideal table showing why progress can raise volume while the false-positive share falls; the volume × fidelity map (SOC hell, SOC heaven, needs improvement, open environment); six levers (visibility, active rules, sensitivity, prevention, tuning, enrichment) and why you never compensate by disabling rules or lowering sensitivity, with a correction (lower sensitivity means misses); the queue as generation versus triage rate with a two-week backlog worked day by day; fix order prevent → remove false positives → automate → hire with Saltbush numbers; what triage must mean; the alert-fatigue loop and cherry-picking; the three prongs (disable, policy, field analysis); tune down from default versus up from zero compared, a Suricata `disable.conf` and `suricata-update` output read line by line, the record-only hybrid; 2026 view (AI triage agents, risk-based alerting, log-only vendor content, detection as code); practice questions |

!!! info "Coming next"
    The types of poor alerts — low fidelity, low priority, non-actionable and high volume — and how to fix each one, including using policy to raise fidelity; then Pareto analysis of the remaining alerts (by rule and by field values), Pareto tuning and automation fast lanes, which close the section.

## Things to remember { #must-know }

1. The right alert count is set by what happens in your environment: every real bad event plus a small amount of noise. It is not set by team size.
2. Judge progress by precision, coverage and queue age, not by "fewer alerts"; better visibility often raises volume.
3. Know where you are on the volume × fidelity map and which levers moved you there.
4. When a good change raises volume, compensate with prevention, tuning or enrichment — never by disabling rules or lowering sensitivity.
5. If generation exceeds triage, the backlog grows every day; watch backlog size and the age of the oldest open alert.
6. Find what is overloading the queue: false positives call for tuning and automation, true positives for prevention, and only then for more people.
7. Alert fatigue is a loop; break it with protected, tracked tuning time.
8. For vendor rule sets, disable what clearly does not apply, run the rest record-only, and promote rules to paging alerts after measuring them.

## Related { #related }

- [Analytic Design & Sigma](../detection-rules/index.md) — the section before: alerting methods, rule logic types and Sigma
- [Detection Fidelity & Enrichment](../detection-fidelity/index.md)
- [Improving SOC Life](../soc-life/index.md) — burnout, the human capital model and metrics
- [Alert Triage](../alert-triage/index.md)
- [Log Pipeline & SIEM](../log-pipeline/index.md)
