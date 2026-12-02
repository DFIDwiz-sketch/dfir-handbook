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
| 2 | [SOAR Use Cases and Tools — Enrichment and Enumeration, Blocking Actions with Four-Eyes and Traceability, Live Sample and Information Gathering, Kansa, Alert and Case Management, Node-RED, and DIY Scripting](use-cases-tools.md) | One IDS alert enriched in parallel across nine modules (reputation, threat intel, passive DNS, domain age, asset, vulnerabilities, EDR, SIEM) revealing a second host, with the minutes saved; the observable/analyzer model (TheHive with Cortex) and the OPSEC side of lookups; blocking pairs mapped to ATT&CK (T1071, T1095, T1566, T1021, T1078) with 4725/4740 as proof of containment (and T1531); change control versus speed, four-eyes, traceability, reasons, expiry, a block-request JSON and a block ledger; volatile sample and information gathering with `Get-NetTCPConnection` and `Get-DnsClientCache` output read line by line; Kansa modules, command line and output layout, the PowerShell-remoting requirement and CimSweep, and the footprint collection leaves (4624 type 3, 4688 `wsmprovhost.exe`, 4104, WinRM 91, T1021.006); case management on input, during investigation and on closure codes with a repeated-false-positive counter; Node-RED with a one-line Docker start and a validated enrichment flow; DIY scripting with a complete Python enrichment script explained line by line; 2026 view (EDR live response and Velociraptor, Node-RED 5, AI summaries, TheHive licence); practice questions |
| 3 | [The Paradox of Automation and the Future of SOC Automation — Why the Human Matters More, When Not to Fully Automate, Toil, Service Level Objectives and Protected Engineering Time](paradox-future.md) | The paradox of automation (rarer but more critical human moments, the airliner analogy) and its two failure shapes, runaway and silent; the ironies of automation, automation bias and deskilling; a runaway IDS auto-block that cuts off a payroll SaaS (14 CDN addresses in 20 minutes) read line by line, and the same playbook with shadow mode, critical allowlist, circuit breaker, prevalence and expiry; a silent reputation-API change (`get(key, 0)`) that auto-closed ~357 extra alerts in three days, the loud-failure fix and health metrics; when not to fully automate (blocking/response, targeted attacks, new processes) with a decision table; the staged-autonomy ladder and kill switch; attackers driving automation (spoofed blocks, lockouts via T1110.003 with a T1531 effect, report-driven purges, poisoned feeds, prompt injection); SRE lessons — 100% is the wrong target, SOC SLOs with error-budget arithmetic, the 50% ops cap and a 52-week compounding model, toil's six attributes scored against SOC tasks and the doubling test; section summary with and without SOAR; 2026 view (AI SOC agents on the hype peak, Gartner forecasts, prompt injection, WALKOFF inactive, Shuffle and Tracecat); practice questions |

!!! success "Section complete"
    The automation and SOAR section is complete. Next: **Workflow Efficiency** — micro-automation for the small, repetitive tasks SOAR doesn't cover: browser form filling, email templates, smart keywords for one-step lookups, form-content caching, page modification with user scripts, and Windows automation with AutoIt.

## Things to remember { #must-know }

1. Automation turns reflection into efficiency, but it only happens if someone has protected time to build it.
2. Automation is one task with little or no human touch; orchestration coordinates several automated systems into a process — and must handle partial failure.
3. Before automating ask: would a human do it better, could something go wrong without one, and do I know and check every input and output?
4. Automation does the wrong thing as fast as the right thing; give every changing action guard checks, a rate limit, an undo and a log.
5. Human in the loop is not manual work: automate everything around the decision and keep one approval click.
6. SOAR is pre-built integration code plus a GUI to chain it into playbooks; scripts can do the same.
7. Choose a platform by integrations (input and output) first, then human-in-the-loop handling, editor, scaling cost and community.
8. Enrichment, sample gathering and case management are usually safe to fully automate; blocking and cleanup usually need approval.
9. The paradox of automation: the more you automate, the more the overseeing human matters — build automation that fails loudly, with circuit breakers and a kill switch.
10. Protect engineering time and agree SLOs; toil that grows with alert volume is the work to remove first.

## Related { #related }

- [Alert Tuning](../alert-tuning/index.md) — the section before: alert volume, poor alerts, Pareto tuning and fast lanes
- [Improving SOC Life](../soc-life/index.md) — the human capital model, automation preconditions and metrics
- [Detection Fidelity & Enrichment](../detection-fidelity/index.md)
- [Analysis OPSEC](../analysis-opsec/index.md)
- [Reacting to Intrusions](../intrusion-response/index.md)
- [Workflow Efficiency](../micro-automation/index.md) — the next section: micro-automation in the browser, email and desktop
