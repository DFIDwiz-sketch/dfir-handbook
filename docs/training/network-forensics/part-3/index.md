---
title: "Part 3 — NetFlow & File-Access Protocols"
tags:
  - training
  - network-forensics
---

# Part 3 — NetFlow & File-Access Protocols { #part-3 }

!!! abstract "What Part 3 covers"
    It starts with **flow records**, which survive long after full packets are gone. After learning what NetFlow and IPFIX record and what they miss, and how to design collection, you'll collect and query flows with nfcapd and nfdump, skim them visually in the Elastic Stack, and track lateral movement. The second half reads the protocols used to move files, FTP and SMB in a Windows domain, plus Exchange/Outlook traffic, through an investigator's eyes, and recovers files from SMB sessions.

## Lessons { #lessons }

All ten lessons are now published. Reading the flow lessons (3.1–3.6) first and then moving on to the file-access protocol lessons (3.7–3.10) is recommended.

| Lesson | Topic | Status |
| --- | --- | --- |
| [3.1](netflow-concepts.md) | What NetFlow is: the structure and versions of flow records (v5, v9, IPFIX) | Published |
| [3.2](netflow-collection-and-limits.md) | Designing NetFlow collection, and the limits of flow analysis | Published |
| [3.3](nfcapd-nfdump.md) | nfcapd and nfdump: reading and querying flow files | Published |
| [3.4](lab-visual-flow-analysis.md) | Lab guide: loading a week of flows into Elasticsearch and skimming them visually | Published |
| [3.5](lab-lateral-movement.md) | Lab guide: tracking lateral movement with NetFlow | Published |
| [3.6](lab-merge-and-reduce.md) | Lab guide: merging and reducing nfcapd data | Published |
| [3.7](ftp.md) | FTP: two connections, active and passive modes, FTPS and SFTP | Published |
| [3.8](windows-domain-exchange.md) | Windows domain traffic and Exchange/Outlook | Published |
| [3.9](smb.md) | SMB: versions, commands and the flow of a session | Published |
| [3.10](lab-smb-file-recovery.md) | Lab guide: SMB session analysis and file recovery | Published |

## Wrapping up Part 3 { #wrap-up }

After Part 3 you should be able to:

- Know what flow records contain and what they miss, and interpret them allowing for the way timeouts and direction turn one connection into several records (lesson 3.1).
- Know how collection points and device settings (sampling, timeouts, export direction) shape the records, allow for duplicates, gaps and the quirks of cloud flow logs, and never read "not there" as "didn't happen" (lesson 3.2).
- Interpret nfcapd file names and time zones correctly, use nfdump's time windows, filters, aggregation and statistics to go broad and then narrow, and don't misread how the tool behaves (`-t`, `-c`, record direction) (lesson 3.3).
- Load a week of flows into a search engine, reconcile record and byte counts with the source, then use daily and hourly charts to learn the normal shape and spot what departs from it (new peers, large transfers in the middle of the night, connections at regular intervals), writing those up as leads for the next step (lesson 3.4).
- Starting from a single lead, follow lateral movement by layering timing, novelty, direction, chains and connection shape; tell "who opened the connection" apart from "which way the data flowed"; and record in the report any gaps left by where collection happens (lesson 3.5).
- When merging flows from several collection points, set a provenance rule based on what each point sees so no connection is counted twice, and hand over files reduced by filtering, complete with hashes and notes (lesson 3.6).
- FTP keeps control and data on separate connections, so link the data connections through the `PASV`/`PORT` exchanges on the control connection, and catch missed transfers by checking the number of files a tool exports against the `RETR`/`STOR` commands and 226 replies. For FTPS and SFTP, infer from timing, order and size (lesson 3.7).
- Know a domain's normal conversations (DNS SRV, CLDAP, Kerberos, SMB, LDAP), find anomalies within the same ports using Kerberos account and service names, error codes and ticket encryption types (RC4) and NTLM user and computer names, then confirm them with the domain controller's events. Tell Exchange's various ways in apart using the URL paths in server logs (lesson 3.8).
- Read an SMB session as a chain of negotiation (version, signing, encryption) → session setup (account) → tree connect (share) → CREATE (file name), pick out deletes (Delete On Close) and renames (SET_INFO), and fill whatever encryption hides with the server's 4624, 5140 and 5145 (lesson 3.9).
- Extract files from an SMB capture with tshark and Zeek, check the count against a reference table built from the logs (`smb_files.log`, `files.log`), keep each file's source per connection, and link one leg to the next by hash. Record capture gaps and tool limits (out-of-order segments, extraction limits, encryption) in the report (lesson 3.10).

Each lesson's outputs were produced with the tool versions stated in that lesson; changes are marked **[Changed]** and corrections **[Correction]**.

## Back to the series { #back }

[Network Forensics home](../index.md)
