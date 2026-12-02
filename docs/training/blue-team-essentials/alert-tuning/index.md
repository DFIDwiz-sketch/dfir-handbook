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
| 2 | [Types of Poor Alerts — Low Fidelity, Low Priority, Non-Actionable and High Volume, How to Fix Each, and Using Policy to Raise Fidelity](poor-alert-types.md) | The four types (low fidelity, low priority, non-actionable, high volume) with root-cause fixes and safe band-aids; the three causes of low fidelity (poor rule, policy gap, missing context) with an IDS-plus-asset-inventory correlation; a noisy executable-download proxy rule rewritten from a field breakdown (0.24% → ~5% precision) and a `certutil` rule fixed with the parent process (4688/Sysmon 1); low-priority routing (auto-remediate, notify, weekly report) with a playbook and report; the three questions for non-actionable rules, disabling at the source, and a 90-day rule-health table built from closure codes; a 4625 login-failure rule (3,050/day) fixed with a service-account repair plus distinct-account threshold and failure-then-success sequence rules; policy as a fidelity tool — protocols and where, domain-admin logon locations (4624/4672), jump boxes, application control (8003/8004, 3076/3077), internal firewalls (5157) with before/after numbers; 2026 view (enterprise access model, App Control for Business, ATT&CK renames); practice questions |
| 3 | [Pareto Tuning and Fast Lanes — Field Analysis of the Alerts That Remain, the 80/20 Rule for Rules and Field Values, Safe Exclusions, Automating by Minutes × Volume, and Fast-Lane Processing](pareto-fast-lanes.md) | The four-step field-analysis routine (count by rule, filter, chart every field, verify and add a condition) with an SPL example explained for beginners; the Pareto principle across rules (4 of 48 rules make 81% of a month's 6,000 alerts) and inside one rule (one lab NAS behind 96% of outbound-SMB hits); verifying the cause and fixing it before excluding; a Suricata `threshold.config` suppression and a Sigma filter read line by line; safe-exclusion rules (lopsided is not benign, keep it narrow, beware country/cloud/user-agent exclusions, owner and expiry, measure before and after); choosing automation by minutes saved × alerts per day; an evidence-based fast lane with entry, exit and sampling rules; section summary; 2026 view (AI agents as fast lanes, exclusions as code, Sigma filters and correlations); practice questions |

!!! success "Section complete"
    The alert tuning section is complete. Next: **Automation & SOAR** — automation and the human capital model, automation versus orchestration, deciding whether to automate, what SOAR is and how to choose it, use-case categories (enrichment, blocking, sample gathering, case management), tools from Kansa and Node-RED to DIY scripts, and the paradox of automation.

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
