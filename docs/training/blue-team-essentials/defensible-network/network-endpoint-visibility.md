---
title: "Defensible Networks and the Two Sides of Monitoring — What Makes a Network Defensible, Network Security Monitoring, Endpoint and Application Monitoring, and the Cloud"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - nsm
  - logging
  - cloud
---

# Defensible Networks and the Two Sides of Monitoring — What Makes a Network Defensible, Network Security Monitoring, Endpoint and Application Monitoring, and the Cloud { #network-endpoint-visibility }

!!! abstract "What this page covers"
    The previous section said the SOC is a system whose most important input is **events** — records of what happened. This page asks where those events come from and whether you have enough of them. First, **what makes a network defensible**: eight properties (monitored, inventoried, controlled, claimed, minimised, assessed, current, measured), why they come roughly in that order, and an invented company scored against them. Second, the **two sides of monitoring**: network monitoring ("data in motion") and endpoint and application monitoring ("data at rest"), and why the split is a thinking aid rather than a law. Third, **network security monitoring (NSM)**: the seven questions to ask about your network visibility, one connection seen five ways (NetFlow, firewall, Zeek `conn.log`, Zeek `ssl.log`, proxy) and read field by field, what NSM catches (exploit delivery, file transfers, internal reconnaissance, command and control, exfiltration, protocol misuse) with a Zeek internal-scan example, and where sensors belong — including remote workers and Sysmon event 3. Fourth, **endpoint and application monitoring** (continuous security monitoring): the seven endpoint questions mapped to the Windows events and Sysmon events that answer them (4688, 4624, 4697, 7045, 4698, 4104, Sysmon 1, 11, 13 explained), a Sysmon event 1 read field by field, and the two collection paths (log agent to the SIEM, or EDR to its own console). Fifth, **the cloud**: what to log at each level of abstraction (IaaS, PaaS, SaaS, FaaS) and in the management plane, with a CloudTrail record of a leaked access key starting a GPU instance read line by line. The 2026 view covers built-in Sysmon in Windows 11, Zeek 9 and Suricata 8, encrypted traffic and JA4, expanded Microsoft 365 audit logging, and identity-centred monitoring.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), account IDs, access keys, times and scores are invented for illustration. Public tools, cloud services and frameworks are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. A **defensible network** is monitored, inventoried, controlled, claimed, minimised, assessed, current and measured. Without these properties defence is very hard; with them you at least have a chance to resist intrusion. **Monitoring comes first** because it is the quickest win and it feeds all the other steps.
2. Monitoring has **two sides**: **network monitoring** looks at traffic and protocol logs ("data in motion"); **endpoint and application monitoring** looks at what happens on hosts and inside applications ("data at rest"). The split is not exact — what matters is that the security-relevant logs are collected, not which box they belong to.
3. **Network security monitoring (NSM)** means collecting and analysing network data — flows, protocol logs (DNS, HTTP(S), SMB, RDP, SSH, …), alerts and packets — to find exploit delivery, suspicious file transfers, internal reconnaissance and pivoting, command and control, exfiltration and protocol misuse.
4. The same connection looks very different in different network sources. **NetFlow** says who talked to whom and how much; a **firewall** says allowed or denied; **Zeek** describes the protocol; a **proxy** adds the user and URL; **full packet capture** has everything. Know which questions each can answer.
5. The real question is **"where aren't we monitoring?"** — every subnet (perimeter, servers, users), internal east-west traffic, the cloud, and remote workers who never touch the office network.
6. **Endpoint and application monitoring**, also called **continuous security monitoring (CSM)**, covers processes, services, autoruns, file and registry changes, configuration and vulnerabilities, authentication and application audit logs — ideally in near real time, not as an occasional check.
7. Endpoint data reaches the SOC by two paths: a **log agent** forwarding to the SIEM, or a **security product such as EDR** collecting into its own console. Analysts must know which data lives where.
8. In the cloud, what you can log depends on the **level of abstraction**: host logs for IaaS, platform logs for PaaS, application logs for SaaS (whatever the vendor gives you), execution logs for FaaS — and always the **management plane** (who logged in to the cloud account and what they created, changed or deleted).

## Why this matters in a SOC { #why }

Every alert you triage and every question you answer during an investigation is limited by one thing: **what was recorded**. Detection rules can only fire on data that exists; an investigation can only reconstruct what some sensor or log saw. On the previous page we saw the trap of searching, finding nothing because the data was never collected, and concluding "no compromise". This page is about avoiding that trap from the other end — by knowing the data types a SOC should have, what each one can and cannot tell you, and where the gaps usually are.

It also changes how you work day to day. An analyst who knows the data sources well can look at a question — "did this laptop download anything after visiting that site?" — and immediately know: proxy logs for the URL, Zeek `files.log` or the proxy for the download, EDR for what happened to the file afterwards. An analyst who doesn't will search the wrong place, or search everywhere slowly. Understanding where your data comes from is the first step in orienting yourself in a new SOC.

## What makes a network defensible? { #defensible }

Think about a house you want to protect. Before buying a fancy lock, you would want cameras (to see what happens), a list of what is inside (to know what could be stolen), locks on the doors (to control who gets in), someone responsible for each room, fewer windows left open, someone checking whether the locks actually work, repairs when something breaks, and a way to tell whether all of that is getting better. A network is the same. A well-known definition from the network security monitoring community — written in 2008 and still accurate — describes a **defensible network architecture** with eight properties:

| # | Property | What it means | Example evidence that you have it |
| --- | --- | --- | --- |
| 1 | **Monitored** | Network and host data is captured and centralised | Sensors on internet and internal links; endpoint logs in the SIEM |
| 2 | **Inventoried** | You know what is on your network | An asset list that matches what the sensors actually see |
| 3 | **Controlled** | Traffic in and out, and access to the network, is restricted to what is authorised | Ingress and egress filtering, network access control, forced proxy |
| 4 | **Claimed** | Every asset and service has a known owner, and its operation is planned | An owner and a support contact for each server and application |
| 5 | **Minimised** | The attack surface is reduced | Unneeded services, ports, software and accounts removed |
| 6 | **Assessed** | Weaknesses are identified and defences tested | Vulnerability scans, penetration tests, adversary emulation |
| 7 | **Current** | Systems are patched and configured against known vulnerabilities | Patch compliance figures, configuration baselines enforced |
| 8 | **Measured** | The SOC and IT measure progress on all of the above | Metrics and a regular review that feeds back into steps 1–7 |

### Why roughly this order? { #order }

The order is a practical path, not a strict rule, and the reasons behind it are worth understanding:

- **Monitored first.** It is the easiest and cheapest place to start on a network that already exists. A small central team can deploy network sensors that record session data (who talked to whom) at minimum, full content (packets) if possible, and statistics, then add logs from firewalls, routers, DNS, proxies and IPS. Harder data — sources that need many systems reconfigured or huge databases — can come later. Monitoring is a quick win, and it gives you visibility for everything else.
- **Inventoried next**, because once you monitor, you can learn a lot about what exists **passively**: which IPs are active, which services they offer, which software versions announce themselves.
- **Controlled** comes when you know what normal looks like: now you can move from "anything goes" to "only what is authorised in advance". This is usually the first step where people outside security start complaining.
- **Claimed** means finding the owner of every asset and agreeing how it is run. It can swap places with "controlled", but it is a prerequisite for incident response: you can *detect* an intrusion with monitoring alone, but you can only *respond* properly if you know who owns the system and how it can be contained and recovered.
- **Minimised** is the first step that changes the configuration of assets themselves — removing services, software and access. You need owners (claimed) before you can negotiate this.
- **Assessed** checks whether all this has made any difference: vulnerability assessment and, ideally, an adversary simulation that tests the whole security operation. Some teams assess earlier, because you may not know what is running until you scan.
- **Current** — patching and configuration — is placed late because, while disabling things nobody needs is easy, upgrades can break applications.
- **Measured** closes the loop: security and IT measure their own progress against the steps above and keep improving.

### Worked example: scoring a network { #scorecard }

The invented freight company Corvel Logistics (`corvel.example`, about 1,200 staff, one data centre, 30 depots, a growing cloud footprint) scores itself 0–3 on each property:

| Property | Score | Evidence | Next action |
| --- | --- | --- | --- |
| Monitored | 2 | Zeek and Suricata at the internet edge; Windows logs from servers in the SIEM; **no sensor on depot links**, Sysmon on 20% of laptops | Sensor or SD-WAN flow export for depots; extend endpoint logging |
| Inventoried | 1 | CMDB lists 2,900 assets; Zeek saw 3,450 distinct internal IPs last month | Reconcile: what are the 550 unknown devices? |
| Controlled | 2 | Egress through proxy only; **depot Wi-Fi bridges to the user VLAN** | Separate depot guest and scanner Wi-Fi |
| Claimed | 1 | 40% of servers have no named owner | Steering committee to assign owners by quarter end |
| Minimised | 1 | SMBv1 still enabled on 120 hosts; local admin rights for all staff | Remove SMBv1; remove standing local admin |
| Assessed | 2 | Monthly vulnerability scans; one pen test a year; no adversary emulation | Add a purple-team exercise for top-5 threat techniques |
| Current | 2 | 85% of laptops patched within 14 days; servers 60% | Server patch windows agreed with owners |
| Measured | 1 | Numbers exist but nobody reviews them | Quarterly review with the steering committee |

Look at how the steps feed each other. The 550 unknown IPs were only discovered **because** of monitoring. The SMBv1 removal stalls **because** 40% of servers have no owner to approve it. And the low "measured" score means nobody would notice if things got worse.

**[Supplement] Passive inventory from network data.** Zeek can log assets and services it observes without scanning anything. These logs come from policy scripts that many deployments load by default:

```text
#fields  ts                 host          port_num  port_proto  service
1795161600.112  10.30.8.41    445       tcp         SMB
1795161603.590  10.30.8.41    3389      tcp         -
```

This is a `known_services.log` excerpt (columns shortened). Line by line: `ts` is the time the service was first seen (Unix epoch seconds); `host` is the internal server, `10.30.8.41`; `port_num` and `port_proto` say it accepts connections on TCP 445 and 3389; `service` is what Zeek's protocol detection identified — `SMB` on 445, and `-` (not identified) on 3389. If `10.30.8.41` is not in the CMDB, you have just found an unclaimed Windows-like host offering file sharing and possibly remote desktop: exactly what "inventoried" and "claimed" are about.

## The two sides of monitoring { #two-sides }

The rest of this page focuses on property number one, **monitored**. It is convenient to split monitoring into two areas:

- **Network monitoring** — finding questionable activity through network sensors and network protocol logs. This is "data in motion": things travelling between systems.
- **Endpoint and application monitoring** — seeing what runs and happens on hosts, and inside the applications on them (or only the application, for cloud SaaS). This is "data at rest" in the sense that it is recorded on and about the system itself.

The split is **not exact**, and you should not argue about it. A cloud DNS service is an application running on someone's server, but for you it is a service that logs a network protocol. An EDR agent is endpoint software, but it records the host's network connections. Firewall logs come from a box (an endpoint of sorts) but describe traffic. The only question that matters is: **is this log security-relevant, and are we collecting it?** The two-sided view is just a checklist so that you don't forget a whole category.

## What can you see on your network? { #network-questions }

Step back and ask honest questions about your network visibility. Each question needs a particular kind of data:

| Question | Data that answers it | Notes |
| --- | --- | --- |
| Can you see bandwidth statistics and traffic flow between any two addresses? | **Flow records** (NetFlow, IPFIX, sFlow, cloud VPC flow logs) | Cheap, long retention; no content |
| Which ports are actually in use? | Flow records, Zeek `conn.log`, firewall logs | Ports in use ≠ ports allowed by policy |
| Which protocols are really being used on those ports? | **Protocol identification** — Zeek's `service` field, IDS, next-generation firewall application ID | Catches SSH on port 443, HTTP on 8443, IRC on 80 |
| Which applications are being accessed? | Proxy logs, NGFW application ID, HTTP `Host` and TLS SNI | "Which SaaS file-sharing services do we use?" |
| Which domains are being visited, and by whom? | **DNS logs** plus DHCP or proxy authentication to tie an IP to a person | DNS alone gives an IP, not a user |
| Can you retrieve the full packet data of a transaction? | **Full packet capture (PCAP)** | Expensive; usually days, not months |
| Can you detect suspicious encrypted traffic? | TLS metadata (Zeek `ssl.log`, `x509.log`), certificate details, client fingerprints, or TLS inspection at a proxy | Most traffic is encrypted; metadata still tells a lot |

If you can answer every question for every part of your network, you are in an unusually good position. Most SOCs can answer some of them for some segments.

### Worked example: one connection, five views { #five-views }

A laptop at Corvel, `10.10.4.23` (user `t.okafor`), connects to `files.quarry-share.example` at `203.0.113.80` over HTTPS at 09:14:05 and uploads about 48 MB. Here is the same connection in five sources.

**1. A flow record** (exported by a router, shown in a typical text form):

```text
Date first seen          Duration Proto  Src IP Addr:Port     Dst IP Addr:Port    Packets  Bytes  Flows
2026-12-03 09:14:05.210    41.882 TCP    10.10.4.23:52114  ->  203.0.113.80:443     36210   49.8 M     1
```

Field by field: start time and **duration** (41.9 s); protocol **TCP**; source and destination IP and port; **packets** and **bytes** — 49.8 MB in total; and the number of aggregated flows. What it cannot tell you: the domain name, the user, the URL, whether it was really HTTPS, or which direction most bytes went (many flow formats record each direction separately — check yours). But it is cheap enough to keep for months, which makes it excellent for "did this host ever talk to that IP?".

**2. A firewall log** (generic syslog form):

```text
Dec  3 09:14:46 fw-edge-01 action=allow rule=Users-Web-Out src=10.10.4.23 sport=52114 dst=203.0.113.80 dport=443 proto=tcp sent=49712004 rcvd=402118 app=ssl
```

- `action=allow` and `rule=Users-Web-Out` — the policy decision and which rule made it. Useful for "would this have been blocked?".
- `src`, `sport`, `dst`, `dport`, `proto` — the same 5-tuple as the flow.
- `sent=49712004 rcvd=402118` — this firewall reports **direction**: about 49.7 MB out, 0.4 MB in. An upload, not a download.
- `app=ssl` — a next-generation firewall's guess at the application, by inspecting the traffic rather than trusting the port.

**3. Zeek `conn.log`** (JSON, some fields removed):

```json
{"ts":1796289245.21,"uid":"CmX3a1hJ9p","id.orig_h":"10.10.4.23","id.orig_p":52114,
 "id.resp_h":"203.0.113.80","id.resp_p":443,"proto":"tcp","service":"ssl",
 "duration":41.88,"orig_bytes":49711420,"resp_bytes":401990,"conn_state":"SF",
 "history":"ShADadfF"}
```

- `uid` — a unique ID that links this connection to every other Zeek log about it (`ssl.log`, `files.log`, …). This is how you pivot.
- `id.orig_h` / `id.resp_h` — originator (who started the connection) and responder. Zeek always records who initiated, which flow records sometimes don't make obvious.
- `service":"ssl"` — Zeek identified TLS **by its content**, not by the port number.
- `orig_bytes` / `resp_bytes` — payload bytes each way; again, clearly an upload.
- `conn_state":"SF"` — normal establishment and normal termination. `history` — a compact record of what each side did, upper case for the originator and lower case for the responder: `S` SYN, `h` SYN-ACK, `A`/`a` ACK, `D`/`d` data, `F`/`f` FIN. `ShADadfF` is an ordinary, complete session with data both ways.

**4. Zeek `ssl.log`** (same `uid`):

```json
{"ts":1796289245.24,"uid":"CmX3a1hJ9p","version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256",
 "server_name":"files.quarry-share.example","established":true,"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}
```

- `server_name` — the **SNI**: the name the client asked for in plain text at the start of the TLS handshake. Even without decryption, you now know the destination domain.
- `version` and `cipher` — TLS 1.3. With TLS 1.3 the server certificate is encrypted, so you can no longer read it from the wire; the SNI and fingerprints become more important.
- `ja4` — a **client fingerprint** built from the TLS ClientHello (available through a Zeek package). Common browsers have well-known fingerprints; an unusual one from a "browser" can point to malware or a scripted tool.

**5. A proxy log** (fields simplified):

```text
2026-12-03T09:14:46Z 10.10.4.23 user=CORVEL\t.okafor method=CONNECT host=files.quarry-share.example:443 status=200 bytes_out=49712100 bytes_in=402200 category=file-sharing action=allowed tls_inspect=no
```

The proxy adds what the network sources lack: **the user** (`CORVEL\t.okafor`, from proxy authentication), a **category** (`file-sharing`), and the method `CONNECT` (the browser asking the proxy to open a tunnel for HTTPS). `tls_inspect=no` tells you the proxy did not decrypt this traffic, so it has no URL path or file name. With TLS inspection, the log would show the full URL, the upload request (`POST` or `PUT`) and perhaps the file name.

**Putting the five together:** the flow proves the volume, the firewall gives direction and policy, Zeek identifies the protocol and the domain without decryption and gives a pivot ID, and the proxy names the person. None of them shows **which file** was uploaded or **which program** did it — that needs either decrypted traffic or the endpoint. Keep that thought: it is the theme of the next page.

## Network security monitoring { #nsm }

**Network security monitoring (NSM)** is the practice of collecting and analysing network data — "data in motion" — to detect and investigate intrusions. It covers recording interactions between machines, analysing the logs of network services (DNS, HTTP(S), SMB, RDP, FTP, SSH, Kerberos and others), and identifying suspicious behaviour from that data. The data may be produced by a dedicated **network sensor** watching traffic, or by the **service itself** — a DNS server logging queries, a web server logging requests.

NSM is usually built from appliances or servers that watch traffic and either record everything they see or pick out suspicious activity. They get the traffic from **network taps** (hardware that copies traffic from a link), **switch mirror (SPAN) ports** (the switch sends a copy of selected traffic to a monitoring port), or more complex packet brokers. Taps are more reliable — a busy switch may drop mirrored packets — while SPAN ports are cheap and quick to set up.

What NSM data helps you find, with the ATT&CK techniques involved:

| Activity | What it looks like in network data | ATT&CK |
| --- | --- | --- |
| **Exploit delivery** | A request to a public-facing app containing an exploit; a user's browser loading an exploit page | T1190 Exploit Public-Facing Application; T1189 Drive-by Compromise |
| **Suspicious file transfers** | An executable or script downloaded right after a phishing click | T1105 Ingress Tool Transfer |
| **Internal reconnaissance** | One internal host touching many hosts or ports | T1046 Network Service Discovery |
| **Pivoting / lateral movement** | A workstation opening SMB, RDP or WinRM sessions to other workstations | T1021 Remote Services |
| **Command and control** | Regular, small connections to the same rare domain (beaconing) | T1071.001 Application Layer Protocol: Web Protocols |
| **Exfiltration** | Large outbound transfers, often to cloud storage or the C2 server | T1041 Exfiltration Over C2 Channel; T1567.002 Exfiltration to Cloud Storage |
| **Protocol misuse** | DNS queries with long random subdomains; SSH inside HTTPS | T1071.004 DNS; T1572 Protocol Tunneling |

### Worked example: internal reconnaissance in `conn.log` { #recon-example }

Zeek on the server VLAN's mirror port records these lines (tab-separated, columns reduced):

```text
#fields  ts              id.orig_h    id.resp_h     id.resp_p  proto  conn_state  history
1796293201.01  10.10.7.55   10.20.1.10    22         tcp    REJ         Sr
1796293201.01  10.10.7.55   10.20.1.10    445        tcp    S0          S
1796293201.02  10.10.7.55   10.20.1.10    1433       tcp    REJ         Sr
1796293201.02  10.10.7.55   10.20.1.11    22         tcp    REJ         Sr
1796293201.03  10.10.7.55   10.20.1.11    445        tcp    SF          ShADadfF
1796293201.03  10.10.7.55   10.20.1.11    3389       tcp    S0          S
...  (1,912 more lines in 40 seconds)
```

How to read it:

- One originator, `10.10.7.55` — a **user** laptop (the 10.10.x.x range is the user VLAN at Corvel) — is contacting many **servers** on a handful of service ports (22 SSH, 445 SMB, 1433 SQL Server, 3389 RDP) within milliseconds of each other. People don't do that; scanners do.
- `REJ` with history `Sr` — the laptop sent a SYN (`S`) and the server answered with a reset (`r`): port closed.
- `S0` with history `S` — a SYN with no answer at all: filtered by a firewall, or no host there.
- `SF` with full history — a port that answered and completed a session: what the scanner was looking for.
- Nearly 2,000 connections in 40 seconds from a laptop is classic **network service discovery (T1046)**. The next step is the endpoint: which process on `10.10.7.55` made these connections? That is a question network data cannot answer.

## Where are we monitoring? { #where }

The better question is **where aren't we monitoring?** Ideally there are NSM sensors in every subnet and endpoint collection on every endpoint inside them — and also outside the walls:

```text
                     Internet
                        |
                  [Border router] -------- flow export
                        |
                  [Border firewall] ------ allow/deny logs
                        |   \__ [TAP] --> NSM sensor (Zeek + Suricata, PCAP)
         +--------------+---------------+
         |              |               |
  Perimeter (DMZ)   Internal servers   User subnets
  web, mail, VPN    AD, DB, file       laptops, desktops
  [SPAN] sensor     [SPAN] sensor      switch flow export
  host logs         host logs          EDR / Sysmon on each device
         |
  Remote workers ----> VPN or cloud-delivered proxy; EDR on the laptop
  Cloud (IaaS VPCs) -> VPC flow logs, traffic mirroring, cloud firewall logs
  SaaS -------------> vendor audit and sign-in logs
```

- **On premises**, every piece of equipment can help: firewalls, routers and switches can send logs and flow records; taps and SPAN ports can feed sensors and full packet capture.
- **In the cloud**, providers still offer network visibility: flow logs for virtual networks and **traffic mirroring** (a virtual tap that copies traffic from a chosen interface).
- **Remote workers** — a large part of many networks since 2020 — may never pass a corporate sensor. Here you rely on whatever runs on or follows the device: VPN logs, a cloud-delivered proxy, the EDR agent, or a host-based tool that records network activity.

### Network data from the endpoint: Sysmon event 3 { #sysmon-3 }

**Sysmon** (System Monitor) is a free Microsoft Sysinternals tool that writes detailed security events into the Windows event log (channel `Microsoft-Windows-Sysmon/Operational`); a Linux version exists too. Its **event ID 3, "Network connection detected"**, records a TCP or UDP connection *together with the process that made it* — something no network sensor can do. It fires when a process opens a connection that the Sysmon configuration has not filtered out (most configurations filter noisy, known-good processes). Attackers care because it ties their C2 or lateral movement to their tool, and because it still works when the laptop is on a home network.

```text
Event ID 3 - Network connection detected:
UtcTime: 2026-12-03 09:14:05.198
ProcessGuid: {5f2a1c3e-0b7d-674e-6a03-000000000a00}
ProcessId: 7412
Image: C:\Users\t.okafor\AppData\Local\Programs\QuarryShare\qshare.exe
User: CORVEL\t.okafor
Protocol: tcp
Initiated: true
SourceIp: 10.10.4.23
SourcePort: 52114
DestinationIp: 203.0.113.80
DestinationHostname: files.quarry-share.example
DestinationPort: 443
```

Line by line: `UtcTime` — when (always UTC in Sysmon); `ProcessGuid` and `ProcessId` — which process instance, with the GUID linking to its process-creation event (event 1); `Image` — the program on disk, here a sync client in the user's profile rather than a browser; `User` — the account; `Initiated: true` — this host opened the connection (outbound); source and destination IP and port — the same 5-tuple as in the five views above; `DestinationHostname` — a name Sysmon resolved for the destination IP (useful but not always reliable). Now the upload has a **program** attached to it. Whether `qshare.exe` is an approved tool is a question for the software inventory — another reason "inventoried" matters.

## What can you see on your endpoints? { #endpoint-questions }

Network monitoring is crucial, but the **endpoints hold the data most attackers are after**, and they are where attackers' code actually runs. Endpoint visibility is at least as important as network visibility, and many organisations have a decent view of the network but a poor view of their hosts. Ask the same kind of honest questions:

| Question | Typical data source (Windows) | What the event is, and why attackers care |
| --- | --- | --- |
| What is running, and with which command-line arguments? | Security **4688**; Sysmon **1**; EDR process telemetry | 4688 "A new process has been created" fires for every process start (command line only if a separate policy is on). Nearly every attack has to run something. |
| Has anyone installed unauthorised programs? | Software inventory; Application log **11707** (Windows Installer: product installed); EDR | Attackers install remote-access tools and their own utilities; users install shadow IT. |
| Which scripts have been running? | PowerShell **4104** (script block logging); Sysmon 1 for `wscript`/`cscript`/`mshta` | 4104 records the PowerShell code that ran, even after de-obfuscation — a huge help against encoded commands (T1059.001). |
| What vulnerabilities does the system have? | Vulnerability scanner results; patch inventory | Tells you which exploits could have worked and which hosts to prioritise. |
| Have critical system files or configurations changed? | File integrity monitoring; Sysmon **11** (file created), **13** (registry value set) | Attackers drop tools into system folders and change settings to weaken defences. |
| Are there suspicious startup items? | Security **4698** (scheduled task created), **4697** / System **7045** (service installed), Sysmon 13 on Run keys, autoruns snapshots | Persistence (T1053.005, T1543.003, T1547.001): the attacker's way back in after reboot. |
| Who has been logging in, and how? | Security **4624** (logon success, with logon type), **4625** (failure), **4648** (explicit credentials) | Stolen credentials (T1078) look like normal logons; the logon type (2 interactive, 3 network, 10 remote desktop) shows *how*. |

If you can answer all of these from your hosts, you are ahead of most. If you can't, you do not necessarily need an expensive commercial product to start: Sysmon is free for Windows and Linux, the built-in Windows audit policy covers a lot, and Linux has `auditd`. The host part of this track covers these logs in depth.

## Endpoint and application monitoring (continuous security monitoring) { #csm }

The host side of monitoring is sometimes called **continuous security monitoring (CSM)** — a vaguer name than NSM, but useful. CSM covers the information recorded **from and about the endpoints**:

- configuration and baseline monitoring ("is this host still configured the way the standard says?");
- vulnerability scanning and tracking;
- file and registry integrity monitoring;
- running processes and services;
- autorun (startup) items;
- application logs, access and authentication logs, activity audit logs, and any other security-relevant activity.

The word **continuous** matters. It is not a periodic "let's check once a quarter whether things still look the same". Ideally, the moment something unexpected happens — a malicious executable runs, a new service appears — the SOC knows in near real time. That is usually achieved with a strong audit and logging policy plus centralisation into a SIEM, often combined with an EDR product. **[Supplement]** In US federal language, the same idea is called *information security continuous monitoring (ISCM)*, described in NIST SP 800-137; it includes the broader programme (asset and configuration status, vulnerability management, metrics) as well as the logs.

### Worked example: reading a Sysmon event 1 { #sysmon-1 }

**Sysmon event ID 1, "Process creation"**, fires every time a process starts (unless filtered). It is the richer cousin of 4688: it adds hashes, the parent's command line and a unique process GUID. Here is one from the scan we saw in `conn.log`:

```text
Event ID 1 - Process Create:
UtcTime: 2026-12-03 10:20:00.874
ProcessGuid: {5f2a1c3e-1c40-674e-a104-000000000a00}
ProcessId: 9180
Image: C:\ProgramData\svc\nmp.exe
OriginalFileName: nmap.exe
CommandLine: nmp.exe -sS -Pn -p 22,445,1433,3389 10.20.1.0/24 -oG C:\ProgramData\svc\o.txt
CurrentDirectory: C:\ProgramData\svc\
User: CORVEL\j.marsh
IntegrityLevel: High
Hashes: SHA256=6F1C0D...E27A
ParentImage: C:\Windows\System32\cmd.exe
ParentCommandLine: cmd.exe /c C:\ProgramData\svc\run.bat
```

- `Image: C:\ProgramData\svc\nmp.exe` — a program running from a shared data folder, not from `Program Files`: unusual for legitimate software.
- `OriginalFileName: nmap.exe` — the name compiled into the file's version information. The file was **renamed** to `nmp.exe`, a common trick (T1036.003, Masquerading: Rename Legitimate Utilities). The original name can also be faked, but a mismatch is a strong lead.
- `CommandLine` — `-sS` (TCP SYN scan), `-Pn` (don't ping first), `-p 22,445,1433,3389` (the ports we saw), target `10.20.1.0/24` (the server subnet), `-oG …\o.txt` (save results to a file). This is the scan.
- `User: CORVEL\j.marsh` with `IntegrityLevel: High` — running elevated as a user who is not on the IT team at Corvel. Stolen or misused credentials?
- `Hashes` — lets you check the file's reputation without touching the host.
- `ParentImage`/`ParentCommandLine` — started from a batch file in the same folder. Next question: what created `run.bat`, and when? (Sysmon event 11, file created, would tell you.)

Compare this with what the network gave us: `conn.log` said "10.10.7.55 is scanning"; Sysmon says **which file, which user, which options, and what launched it**.

### Endpoint collection sources { #endpoint-sources }

Endpoint data comes from two families:

| Family | Examples | Typical path to the SOC |
| --- | --- | --- |
| **Security suite logging** | EDR / XDR, endpoint protection suites, antivirus, host IDS/IPS, vulnerability scanner agents, file integrity monitoring, application control | Usually the **product's own console**, with alerts (and sometimes raw telemetry) forwarded to the SIEM by API or connector |
| **Operating system and application logs** | Authentication logs, service and process logging, autorun changes, application access and audit logs | A **log agent** on the host (or Windows Event Forwarding) collects and forwards to the SIEM |

```text
   +-------------------- Endpoint --------------------+
   |  OS logs (Security, System, Sysmon, auditd)      |---- log agent ----> SIEM
   |  App logs (IIS, SQL, custom app audit)           |---- log agent ----> SIEM
   |  EDR sensor --------------------------------------|---- vendor cloud --> EDR console
   +---------------------------------------------------+                         |
                                                                alerts via API --+--> SIEM
```

Endpoint (CSM) data is mostly **log-file oriented**, so the engineering problem is reliable and complete collection: every host, every required channel, no silent gaps. And as an analyst you must know **which data lives where** — for example, if only EDR *alerts* reach the SIEM, the full process history is in the EDR console, not the SIEM.

## What about the cloud? { #cloud }

Cloud services raise the obvious question: are their logs network or endpoint logs? Again, don't get stuck on the label. What you can log depends on **how much of the stack you control** — the level of abstraction:

| Level | You control | What to log | Example |
| --- | --- | --- | --- |
| **IaaS** (infrastructure as a service) | The OS and everything above | Same as any server you own: OS logs, EDR, log agent — plus the provider's agent if you like | A Linux VM; the provider's image may include a logging agent that ships host logs to the provider's log service |
| **PaaS** (platform as a service) | The application or data, not the OS | The platform's security logs: logins, queries, admin actions, errors | A managed database: database audit logs, without OS-level logs |
| **SaaS** (software as a service) | Only your use of the application | Who logs in; what they do inside (audit); access and input/output where possible | HR, email, file-sharing, CRM — **only the logs the vendor chooses to provide** |
| **FaaS** (function as a service, "serverless") | Only your code | Invocation metrics (how often, how long, how much it costs) and logs your own code writes | A function that processes uploads; log input, result and actions taken |
| **Management plane** | Your cloud account(s) | Who signed in to the cloud console or API, and what they created, changed or deleted — including credentials | AWS CloudTrail, Azure Activity Log and Entra ID sign-in/audit logs, Google Cloud Audit Logs |

Two points deserve emphasis:

- **SaaS:** ask "what can go wrong?" Unauthorised people log in; authorised people do bad things inside the application; someone sends exploit attempts through input fields. So you want sign-in logs, in-app audit logs, and access logs. But it is the vendor's application, and **the vendor decides which logs you get** — sometimes only on a more expensive licence. Check this *before* you buy.
- **Management plane:** forgetting it is a classic mistake. Organisations that don't log their cloud control plane discover too late that leaked credentials let someone sign in and start expensive GPU instances for cryptocurrency mining — on their bill — until somebody notices the invoice.

### Worked example: a leaked key in the management plane { #cloudtrail }

An AWS access key belonging to a build pipeline was accidentally committed to a public code repository. Here is a simplified **CloudTrail** record of what happened next:

```json
{
  "eventTime": "2026-12-03T02:41:17Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "RunInstances",
  "awsRegion": "ap-southeast-4",
  "sourceIPAddress": "198.51.100.77",
  "userAgent": "aws-cli/2.x Python/3.x Linux",
  "userIdentity": {
    "type": "IAMUser",
    "userName": "svc-build-pipeline",
    "accessKeyId": "AKIAEXAMPLEKEY000001"
  },
  "requestParameters": {
    "instanceType": "p4d.24xlarge",
    "minCount": 8,
    "maxCount": 8
  },
  "responseElements": { "instancesSet": { "items": [ { "instanceId": "i-0example1" } ] } }
}
```

Read it like an analyst:

- `eventSource` and `eventName` — the API that was called: EC2 `RunInstances`, i.e. "start virtual machines".
- `awsRegion` — a region Corvel never uses. Attackers often pick unused regions hoping nobody looks there.
- `sourceIPAddress` — an IP outside Corvel's build environment; `userAgent` — the command-line tool, not the pipeline's usual SDK.
- `userIdentity` — the **service account** `svc-build-pipeline` and the exact access key used. A pipeline account starting machines at 02:41 from an unknown IP is the anomaly.
- `requestParameters` — eight large GPU instances: the typical shape of cryptomining.
- In ATT&CK: **T1078.004** (Valid Accounts: Cloud Accounts) for using the leaked key, **T1496.001** (Resource Hijacking: Compute Hijacking) for the mining, and the leak itself would fall under unsecured credentials (T1552.001, Credentials in Files) on the attacker's side.

Response: disable the key, terminate the instances, check CloudTrail in **all regions** for anything else the key did (new users, new keys — the attacker's persistence), and set an alert for `RunInstances` in unused regions. Without management-plane logging, none of this would be visible until the invoice arrived.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The eight properties of a defensible network are still a sound checklist, and "monitor first" is still the fastest way to improve an existing network. The split into network and endpoint monitoring is still a useful way to check you haven't missed a category, and the seven network and seven endpoint questions still describe what a SOC needs to answer. Zeek, Suricata, flow records, proxy logs and Sysmon remain the standard building blocks; the cloud abstraction levels and the importance of management-plane logs are unchanged.

!!! info "[Changed] What has changed"
    - **Sysmon is now built into Windows.** Microsoft announced native Sysmon in late 2025, and by 2026 it is documented as an optional Windows feature on Windows 11 and Windows Server 2025 (`Enable-WindowsOptionalFeature -Online -FeatureName Sysmon`, then `sysmon -i` with a configuration). It is off by default, cannot run alongside the standalone version, and still needs a tuned configuration and log forwarding — it records, it does not alert.
    - **The open-source NSM tools moved on.** Zeek 8 (2025) and Zeek 9 (a long-term support release, September 2026) and Suricata 8 (2025) are current; JA4-family fingerprints have largely replaced JA3 for TLS client fingerprinting.
    - **Encryption keeps shrinking what the wire shows.** TLS 1.3 hides the server certificate; Encrypted Client Hello (ECH), where deployed, also hides the SNI; DNS over HTTPS hides queries from network DNS logs; QUIC (HTTP/3) runs over UDP. Network data is still valuable for who, when, how much and how often — but content increasingly has to come from the endpoint or an inspecting proxy.
    - **Cloud and identity logs have become first-class sources.** After the 2023 Storm-0558 intrusion, Microsoft expanded the audit logs included in standard Microsoft 365 licences (for example mailbox item access events) and lengthened default retention. For many modern intrusions — token theft, MFA fatigue, OAuth consent abuse — the identity provider's sign-in and audit logs are the most important "sensor".
    - **"Remote workers" is now the default case.** Secure service edge (SSE) products — cloud-delivered proxies, zero-trust network access — and EDR are often the only network visibility for laptops that never touch the office.
    - **EDR and XDR have become standard** in medium and large organisations, and many SOCs now detect primarily from endpoint telemetry. The next page explains why that is not a reason to drop network data.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't assume a perimeter sensor sees everything.** Depot or branch internet breakouts, remote workers, cloud-to-cloud traffic and east-west traffic inside the data centre all bypass it.
    - **Don't treat flow logs as content.** NetFlow and VPC flow logs show that a connection happened and its size, not what was in it.
    - **Don't rely on SPAN ports for evidence-grade capture** on busy links; they can drop packets silently. Use taps or packet brokers where completeness matters.
    - **Don't deploy Sysmon (built-in or standalone) without a tested configuration.** Too broad and it floods the SIEM; too narrow and it misses what you needed.
    - **Don't forget SaaS logging in procurement.** If the contract doesn't give you sign-in and audit logs with enough retention, you can't monitor the application.
    - **Don't log the cloud management plane in one region only.** Attackers choose regions you don't watch.

## Practice questions { #quiz }

### Question 1

A colleague says: "We have Zeek at the internet edge and NetFlow from the core switch, so we can see everything on the network." Give at least four realistic situations in which this is not true, and say what data source would fill each gap.

??? success "Answer and explanation"
    Examples: (1) **Remote workers** on home networks never pass the edge sensor — use EDR network events (or Sysmon event 3), VPN logs, or a cloud-delivered proxy. (2) **Branch or depot internet breakout** through local SD-WAN bypasses HQ — export flows or logs from the SD-WAN devices, or place sensors there. (3) **East-west traffic** between servers in the same VLAN may never cross the core switch's flow-exporting interface — add SPAN/tap sensors on server segments, or host firewall logs. (4) **Cloud workloads and SaaS** — use VPC flow logs, traffic mirroring, and the SaaS vendor's audit logs. (5) **Encrypted content** — Zeek sees TLS metadata (SNI, fingerprints, sizes) but not URLs or files; use a TLS-inspecting proxy or endpoint data. (6) **NetFlow is not content** and may be sampled — it shows that hosts talked, not what was said. The point: "we have sensors" is not the same as "we have coverage"; map coverage per segment.

### Question 2

For each question, name the best data source and explain briefly: (a) Which user visited `portal.lumen-pay.example` yesterday? (b) Did any internal host ever connect to `198.51.100.23` in the last six months? (c) What PowerShell code ran on `WS-114` at 03:12? (d) Is SSH being run on TCP 443 anywhere? (e) Who started 20 virtual machines in our cloud account last night?

??? success "Answer and explanation"
    (a) **Proxy logs** with authentication (they record user and domain), or **DNS logs plus DHCP/authentication logs** to map the querying IP to a device and a person. DNS alone gives only an IP. (b) **Flow records** — they are cheap enough to keep for months; firewall logs may also work if retained that long. Full PCAP would not be kept that long. (c) **PowerShell event 4104** (script block logging), which records the code itself, plus Sysmon event 1 or 4688 for the process and command line. (d) **Zeek `conn.log`/`ssh.log`** — Zeek identifies the protocol from content, so a `service` of `ssh` on port 443 stands out — or a next-generation firewall's application ID. Port-based logs cannot tell. (e) **Management-plane logs** — CloudTrail, Azure Activity Log or Google Cloud Audit Logs — which record the API call, the identity, the source IP and the parameters.

### Question 3

Corvel's CISO wants to buy a new SaaS HR platform this quarter and asks the SOC "what do we need from a security monitoring point of view?" Using the abstraction table, list what you would ask the vendor for and why.

??? success "Answer and explanation"
    With SaaS you control only your use of the application, so everything depends on what the vendor exposes. Ask for: (1) **Sign-in logs** — successes and failures, source IP, MFA result, client — to catch unauthorised logins (T1078). (2) **In-application audit logs** — who viewed, exported, changed or deleted which records (bank details, salaries), and admin actions such as role changes or new API tokens. (3) **Access logs with request details** where possible, to spot exploit attempts through input fields. (4) **A way to get the logs out** — an API or streaming export your SIEM can collect — and the **retention** period and whether any of this costs extra. (5) **Integration with your identity provider** (single sign-on) so that most authentication is logged centrally anyway. (6) Notification terms: will the vendor tell you about incidents on their side, and how fast? If the vendor can't provide sign-in and audit logs, the SOC must report this as a risk for the business to accept or reject — the risk appetite discussion from the previous section.

## Related { #related }

- [Defensible Networks and Data Sources — section overview](index.md)
- [Network vs endpoint data and centralising it](data-sources-centralisation.md) — the next page: do we need both, when each fails, and getting data into the SIEM
- [What a SOC runs on](../soc-foundations/soc-info-docs-metrics.md) — visibility maps and "would we have seen that traffic?"
- [Collecting DNS logs](../dns/collection-and-investigation.md) — DNS as a network data source
- [Analysing network events](../investigation/analysing-network-events.md) — reading network data layer by layer
- [Process creation events](../important-events/process-creation.md) — 4688 and Sysmon event 1 in depth
- [Important events — logins](../important-events/logins.md) — 4624, 4625 and logon types
- [Endpoint defence: EDR, DLP and UEBA](../endpoint-defense/paw-edr-dlp-ueba.md) — the endpoint security suite
- [Log collection methods](../log-pipeline/collection-methods.md) — agents, WEF and getting logs to the SIEM
- [Lateral movement, collection and exfiltration](../endpoint-attacks/lateral-collection-exfil.md) — what pivoting and exfiltration look like
