---
title: Training
---

# Training

Notes from courses and training I've taken, re-worked into my own reference and cross-linked back to the sections that hold the underlying artifacts and queries (Adversary, Windows, Network, Splunk), so a course note can jump straight to the mechanics.

## Providers

<div class="grid cards" markdown>

-   :material-robot-angry-outline:{ .lg .middle } **SOC Defence Against AI-Accelerated Attacks**

    ---

    A five-module course on how AI speeds up attacks and how SOC analysts move to behaviour, telemetry and automation-based defence. Starts with the course overview; Module 1 covers rapid N-day weaponisation and JA3/JA4-based recon detection, Module 2 covers AiTM and device code phishing and token replay detection, Module 3 covers behaviour-based detection of AI polymorphic malware and LotL, Module 4 covers lateral movement, C2 beaconing and exfiltration detection, and Module 5 covers AI-augmented SOC and SOAR design and defending the SOC's own AI against prompt injection, each with a local lab.

    [:octicons-arrow-right-24: AI-Accelerated SOC](ai-accelerated-soc/index.md)

-   :material-shield-account:{ .lg .middle } **Antisyphon Training**

    ---

    John Strand / Black Hills Information Security (BHIS) "Pay-What-You-Can" training. Focused on the defensive controls that actually stopped real pentests and real intrusions.

    [:octicons-arrow-right-24: Antisyphon](antisyphon/index.md)

-   :material-shield-half-full:{ .lg .middle } **Blue Team Essentials**

    ---

    Blue-team / SOC fundamentals as study notes, with 2026 corrections and additions. First topic: DNS.

    [:octicons-arrow-right-24: Blue Team Essentials](blue-team-essentials/index.md)

-   :material-lan:{ .lg .middle } **Network Forensics**

    ---

    A Korean-first lecture series (with English translation) on network forensics: proxy logs, pcap and capture, core protocols and log aggregation, NetFlow and file-access protocols, analysis tools, wireless, full-packet hunting, encryption, protocol reversing, OPSEC and intel — with hands-on lab guides and review questions.

    [:octicons-arrow-right-24: Network Forensics](network-forensics/index.md)

-   :material-certificate:{ .lg .middle } **OffSec OSCP+ (PEN-200)**

    ---

    OSCP+ exam prep hub — exam format, Active Directory, pivoting, privesc, web, reporting, practice labs and exam-day strategy.

    [:octicons-arrow-right-24: OSCP+](oscp/index.md)

-   :material-file-search-outline:{ .lg .middle } **PCAP Incident Response Labs**

    ---

    Eight hands-on PCAP investigations merged into one method: identifying hosts and devices, extracting and hashing downloads safely, Zeek UID correlation, delivery and C2, spread to the DC over SMB, and writing Snort rules — each step in tshark, Zeek and Wireshark, with a lab-by-lab guide and English answer templates.

    [:octicons-arrow-right-24: PCAP IR Labs](pcap-ir-labs/index.md)

-   :material-console:{ .lg .middle } **Silver C2**

    ---

    A Practical Introduction with Silver — Lessons 1–16 in English and Korean, covering C2, evidence, permissions, pivoting, SSH logs, network inspection, Armory, BOF/COFF/OBJ, execution mechanisms, Windows tokens and privileges, and service permissions and diagnostic findings. Includes virtual-lab commands, diagrams, and detailed answers to follow-up questions.

    [:octicons-arrow-right-24: Silver C2](silver-c2/index.md)

</div>

!!! note "About these pages"
    These are personal study notes, not official guidance of any organisation. **💡 Note (added)** marks my own additions beyond the lecture; **(reconstructed)** marks commands the instructor only showed on screen, written out in a generic form — match them to the actual lab handout.

