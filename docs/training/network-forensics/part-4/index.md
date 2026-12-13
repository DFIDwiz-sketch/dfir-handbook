---
title: "Part 4 — Analysis Tools, Wireless & Full-Packet Hunting"
tags:
  - training
  - network-forensics
---

# Part 4 — Analysis Tools, Wireless & Full-Packet Hunting { #part-4 }

!!! abstract "What Part 4 covers"
    It starts with **email (SMTP)**, the last leg of almost every phishing attack. After learning how to read the path a message takes and its headers, the SMTP dialogue, attachments (MIME), authentication and encryption, you'll use tools that automatically pull files and messages out of a capture to hunt down phishing mail. Next comes **wireless networking** (802.11): its structure, its frames and the traces attacks leave. Then you'll use command-line tools to slice up big captures and recover files. Finally, you'll index full packets with **Arkime** and hunt through them, and process lots of pcap files in one go with a script.

## Lessons { #lessons }

| Lesson | Topic | Status |
| --- | --- | --- |
| [4.1](email-path-and-headers.md) | How email gets delivered: MUA, MSA, MTA, MX, MDA, and reading Received headers | Published |
| [4.2](smtp-dialogue.md) | Reading the SMTP dialogue: commands and replies, MIME attachments, authentication, STARTTLS | Published |
| [4.3](networkminer-caploader.md) | Automated extraction tools: NetworkMiner and CapLoader | Published |
| [4.4](lab-phishing-smtp.md) | Lab guide: finding phishing mail and risky attachments in a mail capture | Published |
| [4.5](wireless-basics.md) | Wireless basics: BSS, ESS, IBSS, monitor mode and capture hardware | Published |
| [4.6](wireless-frames.md) | Reading 802.11 frames: management, control and data frames, four addresses and ToDS/FromDS | Published |
| [4.7](wireless-attacks.md) | Wireless attacks and their traces: deauthentication, rogue APs, key reinstallation and detection | Published |
| [4.8](cli-tools.md) | A command-line toolkit: editcap, ngrep, tcpflow, foremost, tcpstat, scapy | Published |
| [4.9](cli-intrusion-lab.md) | Lab guide: analysing an intrusion pcap with command-line tools | Published |
| [4.10](arkime.md) | Arkime: architecture, loading pcaps, query syntax, Hunt and Connections | Published |
| [4.11](arkime-lab.md) | Lab: rebuilding an intrusion from two sensors with Arkime | Published |
| [4.12](batch-processing-lab.md) | Lab: batch-processing many pcap files at once | Published |

## Back to the series { #back }

[Network Forensics home](../index.md)
