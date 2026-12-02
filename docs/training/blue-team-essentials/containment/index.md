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
| 2 | [Physical, Layer 2 and Layer 3 Containment — Finding the Device, Switch Ports and Quarantine VLANs, Preemptive Segmentation, and IP Blocks and Blackhole Routes](layer2-layer3.md) | Checking every layer (building analogy, layer table); physical isolation and the IP → MAC → port → jack trace with DHCP audit ID 10, `show mac address-table` and CDP output; don't shut down (hibernate, memory first); air gaps as slow links (T1091); Layer 2 — port shutdown, quarantine VLAN with an ACL explained line by line, DHCP reservation, NAC and CoA; preemptive — segmentation (a VLAN filters nothing; WannaCry/NotPetya, T1210, T1570), one dirty VLAN per legacy device, private VLANs, 802.1X/NAC/MACsec (T1200), port security against CAM flooding (T1557.002), management/control/data planes; Layer 3 — host vs destination firewall blocks (fast flux T1568.001), host vs network firewall (4946/4948, T1562.004), router ACLs and the implicit deny, null routes and RTBH; a worked incident on an un-agentable Windows 7 lab PC; 2026 view (EDR contain device/IP, NAC CoA, CISA microsegmentation guidance, MAC randomisation, cloud security groups, IPv6); practice questions |
| 3 | [Layer 4 and Host-Firewall Containment — Port and Protocol Blocks, Default Outbound Deny, and Surgical PowerShell Firewall Rules](layer4-firewall.md) | Layer 4 handles (protocol, port, ICMP type) and the numbered-door analogy; when port blocks work (4444, 6667, T1571, T1095) and when they can't (80/443, T1071.001); network firewall rules and router ACLs; host firewalls that travel but can be undone (T1562.004); default outbound deny with a before/after egress policy and the deny log it produces; protocol enforcement (T1572); filtering in three places; host-firewall logging; `New-NetFirewallRule` parameter by parameter with its output, `-Program` for injected processes (T1055), `-CimSession`, verifying with `Get-NetFirewallPortFilter` and `AllowLocalFirewallRules`, removal; poor man's isolation with default block; nftables equivalent; events 4946/4947/4948/4950/5157 with a 5157 read field by field; a worked payroll-server incident; 2026 view (SSE egress, QUIC, NGFW app-ID, nftables, central firewall management); practice questions |
| 4 | [Application-Protocol Blocks and DNS Firewalls — What You Can Block in DNS, SMTP and HTTP, Response Policy Zones for Bad Domains, Bad IPs and Bad Nameservers, and Dynamic DNS](dns-rpz.md) | The handle map for DNS, SMTP and HTTP(S) and how slippery each is; DGA (T1568.002) and fast flux (T1568.001); RPZ as the switchboard operator's sticky note; the three situations — QNAME, response IP and NSDNAME/NSIP triggers — and the shared-IP trap; actions (NXDOMAIN, NODATA, drop, `0.0.0.0`, walled-garden sinkhole, passthru); a full BIND policy zone line by line (reversed `rpz-ip` encoding, wildcards vs the parent name, exceptions); `response-policy` and `qname-wait-recurse`; `dig` before and after (the policy SOA as proof); the RPZ log field by field and the forwarder trap; Sysmon event 22 with QueryStatus 9003; dynamic DNS — why attackers love it, wildcard block, exceptions and a proxy splash page; a worked loader incident caught by an NSDNAME hit; 2026 view (protective DNS incl. AUPDNS and CISA, SSE/EDR DNS filtering, DoH and the canary domain, ECH, Windows DNS policies); practice questions |
| 5 | [Email, Web and Host Containment — SMTP Blocks and Response Options, Proxy/IPS/NGFW Blocking, Web Application Firewalls, Host- and File-Based Blocks, and Containment Across Every Layer](smtp-proxy-waf-host.md) | Email handles (IP, domain, sender, headers, content, attachments, language, country) and why content beats network indicators (T1566.001/.002); the action ladder (header, subject prefix, junk, quarantine, forward to SOC, delete); a Postfix `header_checks` file line by line with `WARN` as the test run; an Exchange Online `New-TransportRule` in `-Mode Audit` parameter by parameter; response habits (block at delivery, growing block lists, feedback and rewards for reporters, bulk vs malicious, search before purge); proxy/IPS/NGFW handles from Layer 3 to metadata and a Squid ACL set line by line with its access-log line; WAFs for inbound HTTP (T1190) — a virtual-patch allow-list and a honeytoken response rule explained line by line; host and file blocks — hash vs publisher/path/parent/command line, an AppLocker deny rule (and the implicit-deny trap), events 8003/8004 and 3076/3077, EDR indicators, hosts file and blackhole routes; containment across every layer; a phishing wave contained at email, web, DNS and host; 2026 view (cloud email security and auto-removal, built-in Report button, ECH, ModSecurity to OWASP and Coraza, CRS v4, App Control for Business); practice questions |

!!! success "Section complete"
    The containing intrusions section is complete. Next: **analyst growth** — the last section of the operations improvement part: development areas, conferences, CTF competitions, podcasts and a starter home lab, then soft skills, prioritising with the Eisenhower matrix, deliberate practice and how long mastery really takes.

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
