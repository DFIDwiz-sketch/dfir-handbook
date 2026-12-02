---
title: Automation & SOAR
tags:
  - training
  - blue-team
  - soc
  - automation
  - soar
  - soc-operations
---

# Automation & SOAR { #automation }

!!! abstract "In one line"
    The fifth section of the **operations improvement part**. The alert tuning section removed the alerts nobody needs and ended with "automate the rest"; this section is about doing that safely. It covers where automation sits in the SOC human capital loop, the difference between automation (one task) and orchestration (a coordinated multi-step process), how to decide whether a task should be automated at all, what a SOAR platform really is and how to choose one, a playbook walked step by step with its human approval gate, the main use-case categories (enrichment and enumeration, blocking, sample and information gathering, alert and case management), tools from Kansa and Node-RED to your own scripts, and the paradox of automation — why the more you automate, the more the human overseeing it matters.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Automation, Orchestration and SOAR — Where Automation Fits the Human Capital Loop, Automation vs Orchestration, Deciding Whether to Automate, What SOAR Is, Choosing a Platform, and the Use-Case Categories](automation-vs-orchestration-soar.md) | Automation as the step that turns reflection into operational efficiency (and why it needs protected time); automation versus orchestration with the same IP handled both ways and a six-step block-and-notify orchestration; the three questions before automating (better by human? risk without one? am I sure about every input and output?) with a decision table for six SOC tasks; guard checks for a blocking action written as pseudo-logic (valid, not private, not ours, critical allowlist, circuit breaker, confidence); undo-log-notify; SOAR as integration code plus a GUI; a downloaded-executable playbook walked step by step with proxy log, lookup and sandbox JSON, the 48-hour recheck, the failed-lookup branch and an approval prompt with prevalence (T1204.002, T1105); product-selection criteria with red flags and a weighted scorecard; the use-case categories mapped by risk; 2026 view (SOAR folded into SIEM/XDR platforms, agentic playbooks, TheHive licensing); practice questions |

!!! info "Coming next"
    The use cases in depth — enrichment and enumeration (with TheHive/Cortex-style analyzers), blocking actions with four-eyes rules and traceability, live sample and information gathering, Kansa and its alternatives, alert and case management driven by closure codes, Node-RED, and DIY scripting; then the paradox of automation and where security automation is heading, which close the section.

## Things to remember { #must-know }

1. Automation turns reflection into efficiency, but it only happens if someone has protected time to build it.
2. Automation is one task with little or no human touch; orchestration coordinates several automated systems into a process — and must handle partial failure.
3. Before automating ask: would a human do it better, could something go wrong without one, and do I know and check every input and output?
4. Automation does the wrong thing as fast as the right thing; give every changing action guard checks, a rate limit, an undo and a log.
5. Human in the loop is not manual work: automate everything around the decision and keep one approval click.
6. SOAR is pre-built integration code plus a GUI to chain it into playbooks; scripts can do the same.
7. Choose a platform by integrations (input and output) first, then human-in-the-loop handling, editor, scaling cost and community.
8. Enrichment, sample gathering and case management are usually safe to fully automate; blocking and cleanup usually need approval.

## Related { #related }

- [Alert Tuning](../alert-tuning/index.md) — the section before: alert volume, poor alerts, Pareto tuning and fast lanes
- [Improving SOC Life](../soc-life/index.md) — the human capital model, automation preconditions and metrics
- [Detection Fidelity & Enrichment](../detection-fidelity/index.md)
- [Analysis OPSEC](../analysis-opsec/index.md)
- [Reacting to Intrusions](../intrusion-response/index.md)
