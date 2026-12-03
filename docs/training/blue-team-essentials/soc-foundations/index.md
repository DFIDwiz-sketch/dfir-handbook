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

!!! info "Coming next"
    The SOC mission and risk appetite (people, process and technology; the four core questions; the SOC charter and steering committee; finding and meeting the risk appetite; a legacy machine that can't be patched; accepting risk; two blue-team truths), then SOC structure (tiered and tierless SOCs, inputs and core functions) and the information, documents and metrics a SOC runs on.

## Things to remember { #must-know }

1. A SOC is whoever performs security operations — a large 24×7 team or one person. The name (SOC, CSIRT, CDC) matters less than owning the functions.
2. Most attacks are about money; build your priorities on a threat profile for your own organisation, not on headlines.
3. Dwell time = detection time minus first compromise time, measured in hindsight. Ask who detected the incidents before trusting a median.
4. Attackers can go from first access to ransomware in hours; days to detect is too slow.
5. Modern defence: presume compromise, detect, hunt, focus on post-exploitation, respond fast, spend by risk.
6. The mission: reduce the probability of material impact to the organisation from a cyber event.

## Related { #related }

- [Blue Team Essentials](../index.md) — the whole track
- [Mental models](../mental-models/index.md) — OODA, Kill Chain, NIST CSF and ATT&CK
- [Reacting to intrusions](../intrusion-response/index.md) — dwell time and motive in a live case
- [Improving SOC life](../soc-life/index.md) — burnout, the human capital model and metrics
- [DNS](../dns/index.md) — the start of the network part
