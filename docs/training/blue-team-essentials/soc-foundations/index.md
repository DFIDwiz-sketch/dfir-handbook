---
title: SOC Foundations
tags:
  - training
  - blue-team
  - soc
  - soc-operations
---

# SOC Foundations { #soc-foundations }

!!! abstract "In one line"
    The first section of the **foundations part**, which comes before the network part. Before any packets or logs, it asks what a security operations team is for and how it is set up: the state of the field and why SOC work can be hard, why organisations are attacked, dwell time and how fast is fast enough, what security operations and a SOC are, and the modern defence mindset — then the SOC's mission and its fit with the organisation (people, process and technology, the four core questions, the charter and steering committee, risk appetite and accepting risk), how SOCs are organised (tiered and tierless), and the information, documents and metrics a SOC runs on.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [The State of SOC Work — Why Defenders Are Needed, Why the Job Is Hard, Dwell Time, and the Modern Defence Mindset](state-of-soc-work.md) | People, process and technology mapped to the track; the workforce gap and its shift to a skills gap (ISC2 2025); six complaints about SOC work with causes and fixes, and one alert in a struggling vs a healthy SOC; motives (DBIR 2026: 88% financial, 13% espionage, ransomware in ~48% of breaches) and an invented threat profile scored likelihood × impact; dwell time defined and calculated from a case timeline (events 4688, 4624 type 3, 7045 explained), the M-Trends trend (14 days in 2026), how ransomware flatters the median (6 vs 77.5 days), breakout time and hand-offs, a ransomware timeline mapped to ATT&CK (T1566.001, T1204.002, T1071.001, T1087.002, T1018, T1003.001, T1021.002, T1569.002, T1490, T1486); security operations defined; SOC and its other names (CSIRT, SIRT, CERT, DART, CDC, PSIRT); the six principles of the modern defence mindset and the clean-up cost curve; the one-sentence mission taken apart, with a materiality exercise and SEC Item 1.05; track goals mapped to sections; 2026 view (dwell time back up, 29-minute breakout, 22-second hand-off, skills gap, AI on both sides, identity and cloud, ATT&CK v19/v20); practice questions |
| 2 | [The SOC Mission and Risk Appetite — People, Process and Technology, Four Core Questions, the Charter, Risk Appetite and Accepting Risk](mission-risk-appetite.md) | People, process and technology as a three-legged stool, technology as a force multiplier, and one phishing process split by leg; the four core questions answered vaguely and usefully for an invented company (T1078, T1021.002, events 4624 and 7045); the SOC charter section by section and a filled-in charter skeleton read line by line (constituency, out of scope, authority, review); the steering committee — members and a quarterly agenda; risk appetite on the no-security-to-tight-security spectrum, a risk appetite statement read like an analyst, appetite vs tolerance vs capacity (NIST CSF 2.0 GV.RM-02); meeting the appetite — controls by criticality, invisible vs visible security; a risk register with inherent and residual scores and an SLE/ARO/ALE calculation; the unpatchable Windows XP production PC — compensating-control design, a zone firewall rule set line by line (FTP helper, T1210), and a Zeek `conn.log` S0 line read field by field (T1021.002); accepting risk with a filled-in risk acceptance record; blue team truths #1 (two outcomes) and #2 (loss prevention, the shop analogy); 2026 view (CSF 2.0 Govern, IR 8286, SP 800-61r3, SEC Item 1.05, Australia's ransomware payment reporting, SOC-CMM, AI and SOAR in the stool, Windows 10 end of support, cyber insurance, SP 800-63B); practice questions |
| 3 | [How a SOC Is Organised — Org Charts, Tiered and Tierless SOCs, the Five-Step Pipeline, Inputs and Outputs, and Core vs Specialty Functions](soc-structure.md) | The functional org chart (SOC lead, analysts, detection engineering, incident response, engineering and infrastructure, SOC-adjacent functions) and what each box gives and needs; why no org chart is "right" and when to change reporting lines; tiered SOCs (Tier 1/2/3 duties, trust-based restrictions, the revolving door) and tierless SOCs (queue ownership, knowing your limits), compared and walked through with one password-spraying alert in both models (events 4625 and 4624, T1110.003); a shift hand-over note read line by line (event 4688, T1204.002, T1059.001, known log gaps); the five-step pipeline (collection, detection, triage, investigation, incident response) with continuous improvement and an upstream-failure review (4624 type 10, T1021.001); thinking in input/process/output boxes — an IDS as a box and a Suricata `eve.json` alert read field by field (T1105), other SOC tools as boxes; the whole SOC as a box, garbage in garbage out, the visibility and knowledge levers, and a red-team gap diagnosis (T1003.001, T1071.004, T1053.005 with event 4698, T1078.004); core vs specialty functions and who does what in a small and a large organisation; 2026 view (AI flattening tiers, engineers outnumbering analysts by 2028 forecast, detection engineering, endpoint-led detection, MDR and co-managed SOCs, SP 800-61r3, exposure management); practice questions |
| 4 | [What a SOC Runs On — the SOC as One System, Critical Information, the Document Hierarchy and Good Metrics](soc-info-docs-metrics.md) | The SOC as one system — core functions plus threat intelligence, red teaming and forensics — traced through one case (T1566.001, T1204.002, T1218.011, T1555.003, event 4688); the critical information table; "would we have seen that traffic?" with a visibility map and matrix, a branch-office blind spot (T1567.002) and why no logs is not no attack (event 1102, T1070.001); a log-flow diagram read like an analyst; a critical-asset list and a communication plan with out-of-band channels; policies, standards, procedures, guidelines, baselines and use cases/playbooks, all six written for security logging (events 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 1102, 7045 explained; `gpupdate` and `auditpol` output; a CIS-style baseline; a new-service use case, T1543.003, T1569.002); good metrics (top-down, actionable, repeatable, automatic) and the "did security get better?" test; Goal–Question–Metric; MTTD, time to contain and dwell time calculated from five incidents, mean vs median and the hidden outlier; metrics that backfire and how to push back; section summary; 2026 view (ASD-led joint logging guidance, SP 800-61r3, CAASM, cloud and identity visibility, outcome metrics, SEC/Australian/CIRCIA reporting); practice questions |

!!! success "Section complete"
    The SOC foundations section is complete. Next in the foundations part: [**Defensible Networks and Data Sources**](../defensible-network/index.md) — what makes a network defensible, the two sides of monitoring (network and endpoint), network security monitoring, endpoint and application monitoring, the cloud, and how all that data reaches the SIEM.

## Things to remember { #must-know }

1. A SOC is whoever performs security operations — a large 24×7 team or one person. The name (SOC, CSIRT, CDC) matters less than owning the functions.
2. Most attacks are about money; build your priorities on a threat profile for your own organisation, not on headlines.
3. Dwell time = detection time minus first compromise time, measured in hindsight. Ask who detected the incidents before trusting a median.
4. Attackers can go from first access to ransomware in hours; days to detect is too slow.
5. Modern defence: presume compromise, detect, hunt, focus on post-exploitation, respond fast, spend by risk.
6. The mission: reduce the probability of material impact to the organisation from a cyber event.
7. People, process and technology are the three legs of the stool; technology should make analysts better, not replace them.
8. Define the mission with four specific answers — what we protect, the threats, how we detect, how we respond — and get it approved in a charter with clear authority.
9. Work within the organisation's risk appetite; use invisible controls first, compensating controls for what can't change, and leave risk acceptance to a named owner with an expiry date.
10. There is no single right org chart or tier model — judge each function by how well it works with the others. When something is missed, find the pipeline step (collection, detection, triage, investigation, response) and the input (visibility or knowledge) that failed.
11. Know where you can and can't see: no logs is not no attack. Keep diagrams, the critical-asset list and the communication plan current, know the document hierarchy, and judge every metric by whether security actually got better when it improved.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Mental models](../mental-models/index.md) — OODA, Kill Chain, NIST CSF and ATT&CK
- [Reacting to intrusions](../intrusion-response/index.md) — dwell time and motive in a live case
- [Improving SOC life](../soc-life/index.md) — burnout, the human capital model and metrics
- [DNS](../dns/index.md) — the start of the network part
