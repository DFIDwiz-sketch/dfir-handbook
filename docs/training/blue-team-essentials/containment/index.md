---
title: Containing Intrusions
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - soc-operations
---

# Containing Intrusions { #containment }

!!! abstract "In one line"
    The seventh section of the **operations improvement part**. The earlier sections made the SOC faster at finding and handling alerts; this one is about the moment it matters most — **after an intrusion is confirmed**, stopping it from spreading. It covers the containment decision (short- versus long-term, host- versus network-based, the risk of each block type and how to layer them), the people problem behind slow containment and how to earn the trust to act, and then the technical options layer by layer: physical and Layer 2 (switch ports, VLAN quarantine), Layer 3 (IP blocks, routing), Layer 4 and host firewalls (including PowerShell), DNS response policy zones, SMTP blocks, proxies, IPS and next-generation firewalls, web application firewalls, and host- and file-based containment.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Containment and the Trust to Act — Host- vs Network-Based Containment, Choosing and Layering Blocks, the Empowerment Trap, and Strategies for Building Trust](containment-trust.md) | Containment vs eradication vs recovery (ship's bulkheads), short- and long-term containment, the six things to understand before acting; host- vs network-based (the laptop that goes home, the three other recipients) compared; a phishing-to-loader case scored across seven actions (EDR isolation, IP, DNS, proxy, mail purge, hash block, identity actions) and turned into an 8-minute layered plan (T1566.002, T1204.002, T1071.001, T1539, T1555.003); events 4725 and 4946 as proof (T1531, T1562.004); risk by block type; containment vs empowerment and the empowerment trap, with before/after numbers; building trust — senior analysts first, a 30-day detect-only (shadow) run, four-eyes, a mandatory historical check as pseudo-logic, legal objections and peer comparison, documenting the cost of delay and automating the request; 2026 view (NIST SP 800-61r3, XDR automatic attack disruption, identity-first containment, 29-minute average breakout, AI agents); practice questions |

!!! info "Coming next"
    Checking every network layer and physical isolation, then Layer 2 containment — shutting switch ports and moving hosts to a quarantine VLAN, including preemptive Layer 2 controls — and Layer 3 containment with IP blocks and routing.

## Things to remember { #must-know }

1. Containment stops spread and further damage; eradication removes the attacker; recovery returns to normal. Short-term containment buys time, long-term containment holds while you clean up.
2. Before acting, know your tools, host- vs network-based options, how to use each, how to choose, when each fails and what each risks.
3. Network blocks protect everyone behind them but not a laptop at home; host-based actions follow the device but protect only that device.
4. Layer containment: the known victim (host), everyone else (network and mail), the stolen identity (sessions, tokens, passwords) — then hunt to confirm the scope.
5. Prefer the narrowest effective block: URL or name over IP, subdomain over parent domain.
6. Record proof of each step (for example 4725 for an account disable, 4946 for a firewall rule).
7. Lack of empowerment makes attacks last longer; the empowerment trap must be broken deliberately.
8. Build trust with safeguards: senior analysts first, detect-only mode, four-eyes, mandatory historical checks, peer comparison for legal questions, and a delay log when all else fails.

## Related { #related }

- [Workflow Efficiency](../micro-automation/index.md) — the section before
- [Reacting to Intrusions](../intrusion-response/index.md) — choosing a response pattern before you contain
- [Automation & SOAR](../automation/index.md) — automated blocking with approval and traceability
- [Improving SOC Life](../soc-life/index.md) — empowerment and the human capital model
- [DNS](../dns/index.md) and [SMTP & Email](../email/index.md) — the protocols behind DNS and mail blocks
