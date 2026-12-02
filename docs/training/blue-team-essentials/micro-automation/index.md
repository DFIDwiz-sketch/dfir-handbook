---
title: Workflow Efficiency
tags:
  - training
  - blue-team
  - soc
  - automation
  - micro-automation
  - soc-operations
---

# Workflow Efficiency { #micro-automation }

!!! abstract "In one line"
    The sixth section of the **operations improvement part**. The automation section ended on a point about scale: SOAR and scripts handle the big processes, but much of an analyst's day is lost to small, repetitive interactions that no playbook will ever touch. This section is about those — **micro-automation**: finding the repeated actions worth fixing by counting them, browser form-fill profiles per incident type, email templates, text expanders, smart keywords that turn any lookup into one word in the address bar, right-click lookups, form-content caching, modifying awkward web pages with user scripts, and automating desktop work with AutoIt — together with the trust and OPSEC questions every browser extension and lookup raises.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Micro-Automation in the Browser and Mailbox — Form-Fill Profiles, Email Templates, Smart Keywords, Right-Click Lookups and Form-Content Caching](forms-keywords.md) | What micro-automation is (hand tools next to the SOAR conveyor belt) and its families; a keystroke-and-minutes inventory (≈5 team-hours a day from five small actions); form-fill profiles for three incident types with ugly placeholders, closure codes and why extensions must use manual fill; text expanders with dynamic UTC timestamps; Outlook Quick Parts step by step with a re-image notification template, and My Templates in the new Outlook; smart keywords in Firefox (bookmark keywords, custom search engines, `%s` vs `%S` encoding) and Chrome/Edge site search shortcuts, a SOC keyword set with an external `x` prefix, and the mistyped-keyword leak; right-click lookups and a two-file Manifest V3 extension with only the `contextMenus` permission explained line by line; form-content caching and the data it reads (T1555.003, T1539); 2026 view (MV2 removal, Firefox 140 custom engines, new Outlook, AI drafting, the December 2024 extension compromises, T1176.001); practice questions |
| 2 | [Fixing Web Pages and the Desktop — User Scripts with Tampermonkey and Greasemonkey, Windows Automation with AutoIt, and Choosing the Right Small Tool](javascript-autoit.md) | User scripts as a clear sheet over someone else's form; managers (Tampermonkey, Greasemonkey, Violentmonkey) and the metadata block line by line (narrow `@match`, `@grant none`); an "expand all notes" button explained line by line (click the real toggle); lookup links beside every IP with the regex broken down token by token and tested (including false matches), and why `innerHTML` on alert text can run attacker code in your session (T1539); a placeholder guard on the closure form (a convenience, not a control); managing scripts as team code; AutoIt basics and `Send` key notation; a CSV-to-desktop shift-log import with `ControlSetText`/`ControlClick` and waits, and its weak points; controls and waits vs keystrokes and sleeps; attackers' AutoIt (T1059.010) and two 4688 events compared field by field; choosing the right small tool (closer to the data = sturdier); section summary; 2026 view (Chrome 138 Allow User Scripts toggle, T1059.010, Power Automate for desktop, AutoHotkey v2, AI agents); practice questions |

!!! success "Section complete"
    The workflow efficiency section is complete. Next: **containing intrusions** — choosing between host- and network-based containment, earning the trust to act, and containment at every layer from switch ports to DNS, email, proxies and hosts.

## Things to remember { #must-know }

1. Micro-automation fixes the small repetitive actions SOAR never touches; seconds per use add up to hours per day across a team.
2. Count before you build: seconds saved × uses per day × people.
3. Form-fill profiles and templates use obvious placeholders and are chosen after the analyst decides — they never replace triage.
4. Set form fillers to manual fill; automatic filling can overwrite case records.
5. Smart keywords turn REST-style URLs into one-word lookups with `%s`; keep internal and external keywords clearly apart.
6. A mistyped keyword, or address-bar suggestions, sends text to your search engine.
7. Every extension that reads pages or forms reads sensitive data: vet it, limit it, deploy it through managed policy.
8. User scripts fix web tools you can't change; scope them narrowly and never build HTML from alert text.
9. AutoIt drives desktop programs; use controls and waits, an approved path, and remember attackers use it too (T1059.010).
10. Choose the sturdiest tool available: API first, GUI automation last.

## Related { #related }

- [Automation & SOAR](../automation/index.md) — the section before: automation, orchestration, SOAR and the paradox of automation
- [Improving SOC Life](../soc-life/index.md) — toil, operational efficiency and the human capital model
- [Analysis OPSEC](../analysis-opsec/index.md) — what every lookup discloses
