---
title: Know Your Enemy
tags:
  - training
  - blue-team
  - soc
  - threat-actors
  - threat-intel
---

# Know Your Enemy { #know-your-enemy }

!!! abstract "In one line"
    The seventh and last section of the **foundations part**. The SOC now has its mission, its data, its alerts, its case system, its intelligence platform, its SIEM and its automation; this section turns to the other side — the attackers. It covers who attacks organisations and why (government-backed groups, organised crime and ransomware, hacktivists, hackers-for-hire and insiders), the difference between opportunistic and targeted attacks and why it drives priority, how vendors name threat groups and how to track their aliases, and then real case studies of both kinds of attack mapped to MITRE ATT&CK.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Who Attacks Us and How — Nation-States, Ransomware Crews, Hacktivists, Hackers-for-Hire and Insiders, Opportunistic vs Targeted Attacks, and Threat Group Naming](attacker-types.md) | Know your enemy (the coach watching match recordings); five attacker types compared by motive, capability, volume, ATT&CK techniques and what the SOC sees; nation-state groups and the APT1 report (2013, not 2012); double extortion and an invented ransomware-affiliate timeline (T1133/T1078 → T1003.001 → T1021.001 → T1567.002 → T1490 → T1486); what happened to REvil, Conti, DarkSide, Clop, NetWalker and Magecart; hacktivist goals (T1498/T1499, T1491.002, leaks, doxing) and a campaign announcement read line by line; access brokers, RaaS and an access listing; insiders, DLP and UEBA with an invented alert, legal limits, and North Korean fake IT workers; opportunistic vs targeted with two phishing e-mails compared; botnet uses and Zeek/proxy lines for scanning and fake updates; APT tactics (spear-phishing, watering holes, USB, zero-days, supply chain T1195/T1199) and clues of targeting; vendor naming schemes (Microsoft weather, Mandiant/Google APT/UNC/FIN and 2026 two-word names, CrowdStrike animals, Kaspersky, ATT&CK G-IDs), an alias table and a MISP synonyms entry; an invented threat profile; 2026 view; practice questions |
| 2 | [Case Studies — Mirai, the Colonial Pipeline Ransomware Attack and the Leaked Conti Playbook](mirai-colonial-conti.md) | Case studies as air-crash reports; Mirai: default passwords, Telnet 23/2323 scanning, loader, later exploits and Log4Shell (T1595, T1110.001, T1078.001, T1190), botnet uses (scanning, mass exploitation, DDoS T1498/T1499, spam, residential proxies), firewall and Zeek lines from outside and from an infected DVR inside, a KQL fan-out hunt and IoT response; Colonial Pipeline (2021, not 2020): corrected timeline, 75 BTC paid and 63.7 recovered, IT/OT dependency and panic, a dormant VPN account login with NPS 6272 and 4624 explained and detection pseudo-logic; the leaked Conti playbook (August 2021, not the 2022 chat leak): eight steps mapped to ATT&CK, AdFind/Seatbelt/SharpView/SharpChrome/GMER/Armitage/Cobalt Strike/AnyDesk/Atera/SMBAutoBrute, 4688/Sysmon 1, 4769 RC4 Kerberoasting and 7045 lines read, KQL hunts for renamed tools; 2026 view (Aisuru, IoT laws, DarkSide and Conti successors, criminal leaks, RMM abuse); practice questions |
| 3 | [SolarWinds/SUNBURST, Thinking About Attackers, and the Foundations Part in Review](solarwinds-summary.md) | Supply-chain attacks (the poisoned factory; T1195.002); the SolarWinds timeline from September 2019 to the April 2021 attribution, with the discovery dates corrected; SUNSPOT build implant, SUNBURST dormancy and security-tool checks (T1497.003, T1518.001), DNS and disguised HTTPS C2 (T1071.004, T1071.001) with Zeek DNS lines read, TEARDROP/RAINDROP and per-victim infrastructure (T1620, T1070); Golden SAML as a stolen passport stamp (T1606.002, T1552.004), app credentials and mail access (T1098.001, T1114.002); detections: first-seen egress from servers, cloud sign-ins with no AD FS 1200/1202, 4662 on the key container, app-credential and MFA-registration audit entries; names (SUNBURST/Solorigate, UNC2452/Nobelium → APT29/Midnight Blizzard, ATT&CK C0024); the four know-your-enemy questions as a worksheet for three adversaries; the foundations part in review — the SOC's goal, what each section gave, where the track goes next; 2026 view (SEC case dropped, Midnight Blizzard 2024, 3CX, XZ Utils, npm worms, SaaS OAuth theft, SBOM/SLSA, identity-first defence); practice questions |

!!! success "Section complete"
    The know-your-enemy section is complete, and with it the whole **foundations part** (SOC foundations, defensible networks and data sources, events and alerts, incident management, threat intelligence platforms, SIEM and SOAR, know your enemy). Next: the network part, starting with [**DNS**](../dns/index.md) — how DNS works, how attackers abuse it, and how to collect and investigate DNS logs.

## Things to remember { #must-know }

1. Know your enemy: a written threat profile tells the SOC which use cases, intelligence and exercises come first.
2. Nation-state groups are the most capable and stealthiest; expect living off the land, edge-device exploitation and patience.
3. Ransomware crews steal data before encrypting; catch the middle of the chain (new VPN logins, discovery, credential dumping, large uploads), not the encryption.
4. Hacktivists often announce targets; watch their channels if you could attract ideological attackers.
5. Access brokers sell footholds; an "opportunistic" info-stealer can be the first step of a ransomware attack — reset credentials and sessions.
6. Insiders already have access; DLP and UEBA need tuning, HR context and legal review.
7. Always ask: opportunistic or targeted? Any attack aimed at halting the business or ransoming data is top priority.
8. One group, many names: keep every alias in the TIP, treat mappings as approximate, and say whether you mean the malware or the group.
9. Case studies teach patterns: Mirai (mass IoT compromise), Colonial Pipeline (one leaked password, no MFA, huge impact), Conti (ordinary tools, detailed playbook), SolarWinds (trusted signed software, per-victim infrastructure, Golden SAML).
10. For any attacker ask: who, what they want (and can they and will they hurt us), how they will get it, and how best to defend and monitor.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [SIEM, Use Cases & SOAR](../siem-tools/index.md) — the previous section: the SIEM, use cases, KQL and SOAR
- [Threat Intelligence Platforms](../cti-platforms/index.md) — CTI, TIPs and MISP, where actor intelligence lives
- [Reacting to Intrusions](../intrusion-response/index.md) — attacker motivation and opportunistic vs targeted response, in the analysis part
- [Mental Models](../mental-models/index.md) — kill chain, Diamond Model and ATT&CK, in the analysis part
- [DNS](../dns/index.md) — the next part: the network, starting with DNS
