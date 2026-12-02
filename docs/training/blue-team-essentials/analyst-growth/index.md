---
title: Analyst Growth
tags:
  - training
  - blue-team
  - soc
  - career
  - soc-operations
---

# Analyst Growth { #analyst-growth }

!!! abstract "In one line"
    The eighth and last section of the **operations improvement part**. The earlier sections improved the SOC as a system — better detections, fewer bad alerts, automation, faster containment. This one is about the person in the chair: how an analyst keeps growing after onboarding. It covers the two development areas (technical and "soft" skills) as a self-assessment you can fill in, learning from the community through conferences, CTF competitions and podcasts, a starter home lab that imitates a segmented company network, then soft skills, impostor syndrome, prioritising with the Eisenhower matrix, deliberate practice and how long mastery really takes.

## Reading order { #reading-order }

| # | Page | Key points |
| --- | --- | --- |
| 1 | [Growing Beyond the Queue — Development Areas, Conferences, CTF Competitions, Podcasts and a Starter Home Lab](community-homelab.md) | Two development axes (technical: stay current, practise continuously, learn fast, prioritise; soft: communicate, persuade, present) and a filled-in self-assessment; conferences by size and type (mega, regional, BSides, summits) and how to get value from one; CTFs — jeopardy vs attack-defence, live vs continuous, offensive vs defensive, realistic vs exotic, where to find them, and a defender-style PCAP challenge solved with `tshark` step by step (User-Agent change, Base64 flag; T1204.002, T1059.007, T1071.001); podcasts by type and a weekly listening routine; a starter home lab — parts list, the three kinds of switch, backup internet, RAM budget, VLAN and addressing plan, mirror-port settings, a first exercise generating and finding T1053.005 (events 4688, 4698, Sysmon 1) and a Zeek `conn.log` line, cloud labs; 2026 view (ESXi free edition withdrawn and back, Proxmox VE 9, OPNsense/pfSense CE, defender platforms and DownUnderCTF, Kawaiicon, AI-assisted learning, ISC2 2025 skills gap); practice questions |

!!! info "Coming next"
    Soft skills and mastery: public speaking and security writing, impostor syndrome and the Dunning–Kruger effect, the Eisenhower matrix filled with SOC tasks, guaranteed progress on what matters, how long mastery takes and what the 10,000-hour rule gets wrong, the four parts of deliberate practice — and a summary of the whole track.

## Things to remember { #must-know }

1. Grow on two axes: technical skill gets you in the door, communication and persuasion decide whether your findings change anything.
2. Turn vague goals into a scored self-assessment with evidence, and pick one technical and one soft area per quarter.
3. Local community conferences (BSides and regional events) are the cheapest, friendliest way into the community — and the best place for a first talk.
4. CTFs are safe practice on data you're allowed to break; choose defender-style challenges as well as offensive ones, and value both realistic and exotic puzzles.
5. A short daily news podcast keeps you current in minutes; write down one thing to check.
6. A home lab needs RAM, disks, hardware virtualisation, a smart switch with VLANs and a mirror port, and strict isolation from home and work networks.
7. Use the lab as a loop: do a technique, find its traces, write a detection, repeat.

## Related { #related }

- [Containing Intrusions](../containment/index.md) — the section before
- [Improving SOC Life](../soc-life/index.md) — the human capital model that growth feeds
- [Quality & Case Review](../quality-review/index.md) — peer review as a feedback source
- [Training resources](../../../learning/resources.md) and [roadmap](../../../learning/roadmap.md) — study paths beyond this track
