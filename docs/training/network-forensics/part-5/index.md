---
title: "Part 5 — Encryption, Protocol Reversing, OPSEC & Intel"
tags:
  - training
  - network-forensics
---

# Part 5 — Encryption, Protocol Reversing, OPSEC & Intel { #part-5 }

!!! abstract "What Part 5 covers"
    Most traffic these days is **encrypted**. Part 5 starts with the basics of encoding and encryption, then shows how to find leads in **TLS** traffic you can't read, using the handshake, certificates and client fingerprints, and how to decrypt it when the conditions are right. After that come **meddler-in-the-middle attacks** and enterprise TLS inspection, taking apart **malware protocols** that have no documentation, **OPSEC** so investigators don't tip off the attacker, and **threat intelligence** for sharing what you find. It wraps up with a comprehensive lab that uses the methods from Parts 1–5 on a single case.

## Lessons { #lessons }

| Lesson | Topic | Status |
| --- | --- | --- |
| [5.1](encoding-and-encryption.md) | Encoding and encryption: Base64, XOR, symmetric and asymmetric ciphers, Diffie-Hellman and forward secrecy | Published |
| [5.2](tls-handshake.md) | Reading the TLS handshake: Client and Server Hello, SNI, certificates, TLS 1.3 and ECH | Published |
| [5.3](tls-profiling.md) | Profiling encrypted traffic: JA3/JA3S and JA4, size and timing, certificate logging | Published |
| [5.4](tls-decryption.md) | Decrypting TLS: server private keys, key log files, Wireshark and tshark, HTTP/2 | Published |
| [5.5](lab-tls-profiling.md) | Lab: profiling HTTPS traffic with client fingerprints | Published |
| [5.6](mitm.md) | Meddler-in-the-middle attacks and their traces: ARP spoofing, port stealing, first-response-wins UDP | Published |
| [5.7](tls-inspection.md) | Enterprise TLS inspection: intercepting proxies, certificate pinning, Certificate Transparency | Published |
| [5.8](protocol-reversing.md) | Analysing undocumented protocols: odd HTTP headers, XOR, binary protocols | Published |
| [5.9](lab-protocol-reversing.md) | Lab: pulling indicators and a command list out of malware traffic | Published |
| [5.10](investigator-opsec.md) | Investigator OPSEC: investigation traces the attacker can see, blocking too early | Published |
| [5.11](threat-intel-sharing.md) | Sharing threat intelligence: ISACs and ISAOs, TLP 2.0, STIX, TAXII and MISP | Published |
| 5.12 | [Comprehensive lab: rebuilding an incident from NetFlow, web logs, pcaps and TLS decryption](lab-comprehensive.md) | Published |

## Back to the series { #back }

[Network Forensics home](../index.md)
