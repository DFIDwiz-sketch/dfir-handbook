---
title: "Module 4: Detecting Autonomous Lateral Movement and High-Speed Data Exfiltration"
tags:
  - training
  - blue-team
  - soc
  - ai
  - active-directory
  - zeek
  - exfiltration
---

# Module 4. Detecting Autonomous Lateral Movement and High-Speed Data Exfiltration { #lateral-exfil }

**Duration:** 90 minutes (55 theory + 35 lab)

| Item | Detail |
|---|---|
| Audience | Security beginners to junior SOC analysts |
| MITRE ATT&CK tactics | `TA0006 (Credential Access)`, `TA0007 (Discovery)`, `TA0008 (Lateral Movement)`, `TA0011 (Command and Control)`, `TA0010 (Exfiltration)` |
| Techniques | `T1558.003 (Kerberoasting)`, `T1550.002 (Pass the Hash)`, `T1550.003 (Pass the Ticket)`, `T1021.002 (SMB/Windows Admin Shares)`, `T1021.006 (WinRM)`, `T1071.001 (Web Protocols)`, `T1567.002 (Exfiltration to Cloud Storage)`, `T1048 (Exfiltration Over Alternative Protocol)` |
| Key telemetry | Windows Security 4769, 4624, 4648, 7045; Zeek `conn.log`, `ssl.log`, `dns.log`; database audit logs |
| Course overview | [SOC Defence Against AI-Accelerated Attacks](index.md) · Previous: [Module 3](module-3.md) |

## 0. Before you start { #before-you-start }

### 0.1. What you'll be able to do after this lesson { #learning-goals }

1. Explain **the path an attacker takes from one staff PC to the customer database**, and how AI finds that path so quickly.
2. Explain how **Kerberoasting and Pass-the-Hash** work and the traces they leave in Windows logs (4769, 4624).
3. Find **C2 beaconing** using the coefficient of variation (CV), and know how not to miss AI adaptive beacons that only talk during business hours.
4. Use **PCR (the ratio of bytes sent to bytes received)** to find bulk exfiltration even in encrypted traffic.
5. Know **what to block first and what to check to support a notification decision** when exfiltration is suspected, and carry out first response.

### 0.2. Terms to know first { #terms }

| Term | Plain explanation | Analogy |
|---|---|---|
| **Active Directory (AD)** | The Windows system that manages a company's accounts, PCs and permissions in one place | The building's master access register |
| **Domain controller (DC)** | The server that actually runs AD and checks sign-ins | The security office |
| **Kerberos** | The sign-in method AD uses. Instead of passwords, it passes "tickets" around | A theme park entry pass |
| **TGT / TGS** | The basic ticket you get at sign-in / a pass for a specific service | An unlimited-rides wristband / a ticket for one ride |
| **SPN and service accounts** | A dedicated account that runs a service such as a database or backup, and that service's unique name tag | The name badge of the staff member running a ride |
| **NTLM hash** | The value Windows stores after transforming a password. Sometimes this alone is enough to sign in | The magnetic stripe inside a key card |
| **lsass.exe** | The Windows process that holds signed-in users' credentials in memory | The key cabinet |
| **Lateral movement** | Moving from the first compromised PC to other PCs and servers | Moving from the lobby to other floors |
| **C2 / beaconing** | The attacker's remote-control server / the regular "any orders?" signal an infected PC sends | Regular radio check-ins |
| **Jitter** | Random variation deliberately added to beacon intervals | Shifting check-in times slightly |
| **Zeek `conn.log`** | A summary record of each network connection (who, where to, how much was exchanged) | A phone bill's call list |
| **`orig_bytes` / `resp_bytes`** | Bytes sent by the side that started the connection / bytes the other side sent back | How much I said / how much they said |
| **Staging** | Gathering data to be stolen in one place, compressed and encrypted | Boxing things up before loading the truck |
| **Egress** | Traffic leaving the organisation | The building exit |

---

## 1. Overview: protecting the "crown jewels" once attackers are inside { #overview }

### 1.1. Analogy: a lobby intruder vs an autonomous internal agent { #analogy }

Modules 1–3 covered the attacker getting through the outer wall (edge devices) or front door (phishing and identity) and **setting foot in the ground-floor lobby (an ordinary staff PC)**. Module 4 is what happens next: **the intruder in the lobby finds the vault three floors underground (the customer database, core trade secrets), loads up the gold and drives out**.

| | The old manual hacker | An AI autonomous lateral movement agent |
|---|---|---|
| Finding the way | Searches the building map by hand and tries keys one by one. Days to weeks | As soon as it's in, it **computes permission relationships as a graph** and finds the shortest path: "whose account gets me DB admin rights in two hops?" |
| Getting it out | One big transfer → easily spotted | A little at a time during the guards' shift change (business-hours traffic), hidden in delivery boxes (legitimate cloud traffic) |
| Time the defender gets | Plenty of time to notice something's wrong | Very little |

### 1.2. Breakout time in numbers { #breakout-time }

**Breakout time** is how long it takes an attacker, after compromising the first PC, **to start moving to other systems**. For defenders it's the golden window that decides whether the damage stays on one machine or spreads across the organisation.

According to CrowdStrike's 2026 Global Threat Report, **average eCrime breakout time in 2025 was 29 minutes**, 65% faster than the year before, and **the fastest case was 27 seconds**. In one intrusion, data exfiltration began **four minutes after initial access**. The same report says activity by AI-enabled adversaries rose 89% year on year.

Twenty-nine minutes can be over in the time it takes a person to see an alert, open a ticket and ask a senior. So the detections in this module aim to **cut the attack off during lateral movement and staging — not to notice after the data is gone**.

### 1.3. Linking to recent Australian breaches { #australian-context }

The December 2026 Woolworths (about 14 million records) and Australia Post (about 5 million customers and about 335,000 current and former staff) incidents show **how large the damage gets once an attacker reaches a large customer data store** (see [Module 1](module-1.md#australian-cases)).

!!! warning "Fixes to the original"
    The original said the key lesson of these incidents was that "the time from initial access to reaching the database and bulk extraction was extremely short". But as of December 2026, **neither company has disclosed how the attackers got in or how fast they moved internally**. Australia Post has only said customer data was accessed through a third-party supplier. So the breakout-time figures here come from CrowdStrike's industry statistics, and the Australian cases are used only to show "the scale of damage once a database is reached".

---

## 2. How AI drives lateral movement and covert exfiltration { #attack-mechanics }

### 2.1. Autonomous internal recon and shortest attack paths { #attack-path }

Straight after getting in, the attack agent collects AD and Entra ID accounts, groups, permissions and sign-in sessions and builds a **graph (a map of dots and lines) of "who can reach what"**. The best-known tool here, **BloodHound**, is an open-source tool originally used by defenders and penetration testers to find risky permission paths — and attackers use it in exactly the same way. Add an LLM decision-making agent, and path calculation flows straight into choosing the next move.

![Attack path. Once the Tier 2 staff PC FIN-WS-042 is compromised, ① Kerberoasting and offline cracking yield the Tier 1 svc_mssql_prod password, and ② that service account logs straight in to the Tier 0 customer database CUST-DB-01. The dashed line is another route to the domain controller through Pass-the-Hash or reused admin credentials. AI agents compute paths like this in seconds, so the ① and ② arrows themselves need to be cut.](figures/attack-path-tiers.svg)

!!! tip "Defenders should draw the same map"
    The paths attackers compute in seconds, we can compute in advance and **remove**. Regularly checking for paths from "ordinary user → Tier 0" with a tool like BloodHound, and cutting the shortest ones first, is an effective prevention.

#### Stealing and reusing credentials { #credential-techniques }

**① Kerberoasting (`T1558.003`)**

| Step | What happens | Why it's possible |
|---|---|---|
| 1 | Using an ordinary staff account, the attacker asks the DC for a pass (TGS): "I'll be using the database service" | By AD's design, **any signed-in user** can request a service ticket |
| 2 | The DC issues the TGS. This ticket is encrypted with **a key made from that service account's password** | The normal design, so the service can open the ticket |
| 3 | The attacker collects tickets for many services at once and takes them to **a GPU server outside the organisation** | A ticket is just data, so it can be copied |
| 4 | Tries candidate passwords to see if the ticket opens (offline cracking) | **No failed sign-in records** are left on the company network |
| 5 | Once it opens, the service account password is known → database access | Service accounts often have weak passwords that rarely change |

When the ticket is encrypted with the old **RC4 method (`0x17`)**, it cracks much faster than AES, so attack tools deliberately ask for RC4 tickets.

**② Pass-the-Hash / Pass-the-Ticket (`T1550.002` / `.003`)**

It's like opening the room next door without knowing the shape of the hotel master key (the plain-text password) — just by copying the magnetic stripe data inside the key card (the NTLM hash or Kerberos ticket). The attacker signs in to other servers using only hashes and tickets pulled from the compromised PC's `lsass.exe` memory. That's why one habit — **admins signing in to ordinary PCs** — can put the whole organisation at risk (the tiered model in section 3.1).

**③ Abusing legitimate remote admin features (`T1021`)**

No separate hacking tools: the attacker crosses to neighbouring servers using the Windows remote features admins use every day (the same idea as LotL in Module 3).

| Feature | Port | Legitimate use | Traces left |
|---|---|---|---|
| **SMB** (file sharing, remote service creation) | 445 | File sharing, remote admin | 4624 Logon Type 3 on the target; remote service install 7045 (PsExec-style) |
| **WinRM** (remote PowerShell) | 5985 / 5986 | Remote admin automation | `wsmprovhost.exe` process on the target; 4624 Type 3 |
| **RDP** (remote desktop) | 3389 | Remote access | 4624 Logon Type 10 on the target; RDP connection logs |

### 2.2. The evolution of smart C2 beaconing { #beaconing }

Malicious agents inside the network regularly send short signals to the attacker's external server (C2) to get their next orders. This is **beaconing**.

![Three shapes of C2 beaconing on a 24-hour axis. A fixed interval sends exactly every 60 seconds, with ruler-straight gaps, so it's caught at once. Jitter sends every 60 seconds ± 20% at random; it looks irregular but runs 24/7, so the coefficient of variation catches it. AI adaptive beaconing only talks during business hours, 09:00 to 18:00, and sleeps at night; the overnight gap fools a naive coefficient of variation, so the gaps need to be dropped first.](figures/beaconing-patterns.svg)

**What sets AI adaptive beaconing apart**

1. **Synchronised with business hours:** it talks between 9 am and 6 pm, when internal web traffic is heavy, and goes completely silent (sleeps) for hours overnight when traffic dries up — dodging **night-time anomaly detection**.
2. **Disguised as legitimate traffic (Malleable C2):** headers, URI paths and data structures are made to look like Microsoft Teams, Slack or CDN update traffic. C2 whose appearance can be changed through a config file like this is called **Malleable C2**.

!!! example "A trap you'll see in the lab"
    Because AI adaptive beacons go quiet for nearly 15 hours overnight, calculating the CV over all intervals makes the value jump, and it gets **misread as "irregular = human"**. When you calculate it in [Lab 4](#lab-4), the naive CV is 6.698 — but **dropping gaps longer than one hour gives 0.147**, revealing the machine-like rhythm.

### 2.3. High-speed, covert exfiltration { #exfiltration }

Sending hundreds of gigabytes of customer database over FTP in one go trips firewall bandwidth alerts immediately. So attackers **gather (stage), shrink (compress), hide (encrypt) and split** before sending.

![Two roads out for a customer database. Data dumped from the core customer DB server is gathered on a staging or jump host, compressed and encrypted, then sent out. Road A abuses legitimate cloud APIs such as S3, OneDrive, GitHub and Dropbox, disguised as HTTPS 443 uploads; detect it by PCR near +1 and large uploads to buckets or tenants you don't own. Road B uses DNS or HTTPS tunnelling, hiding thousands of small pieces in queries and headers and sending them slowly; detect it by unusually long subdomains and heavy queries to one domain.](figures/exfil-paths.svg)

| Technique | How it works | Why it's hard to spot | ATT&CK |
|---|---|---|---|
| **Staging and compression** | Creates `SELECT * INTO OUTFILE` output or backup files (`.bak`, `.sql.gz`) from the database, gathers them on one host, compresses and encrypts them | It's internal movement, invisible to edge devices | T1074, T1560 |
| **Via cloud storage** | Uploads to **attacker-owned** buckets or accounts through the official APIs of AWS S3, Azure Blob, OneDrive, Google Drive or GitHub | Every destination IP looks like a "legitimate Amazon/Microsoft IP" | T1567.002 |
| **Split transfers** | Breaks data into tens of MB at a time, mixed in with business-hours web traffic | Each transfer looks ordinary | T1030 |
| **DNS tunnelling** | Chops data into pieces and sends them as subdomain queries like `aGVsbG8.attacker-domain.example` | DNS is allowed almost everywhere | T1048, T1071.004 |

### 2.4. MITRE ATT&CK mapping { #attack-mapping }

| Tactic | Technique ID | Technique | Behaviour in this module |
|---|---|---|---|
| **Discovery** | `T1087.002` / `T1069.002` / `T1482` | Domain Account / Domain Groups / Domain Trust Discovery | Collecting AD accounts, groups and trusts to build an attack graph |
| **Credential Access** | `T1558.003` | Kerberoasting | Requesting service account TGS tickets in bulk for offline cracking |
| **Credential Access** | `T1003.001` | OS Credential Dumping: LSASS Memory | Extracting hashes and tickets from a compromised PC's memory |
| **Lateral Movement** | `T1021.002` / `.006` / `.001` | Remote Services: SMB / WinRM / RDP | Running commands on or connecting to neighbouring servers with stolen accounts |
| **Lateral Movement** | `T1550.002` / `.003` | Pass the Hash / Pass the Ticket | Reusing hashes and tickets without the plain-text password |
| **Collection** | `T1074` / `T1560` | Data Staged / Archive Collected Data | Gathering dumps in one place, compressed and encrypted |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Adaptive jitter beaconing disguised as HTTPS |
| **Exfiltration** | `T1567.002` | Exfiltration to Cloud Storage | Bulk exfiltration through legitimate cloud APIs such as S3 and OneDrive |
| **Exfiltration** | `T1048` / `T1030` | Alternative Protocol / Data Transfer Size Limits | DNS tunnelling, sending data in pieces |

---

## 3. Blue team preventive architecture and detection { #defence }

### 3.1. Prevention: in the lobby, but the vault door won't open { #prevention }

**① Micro-segmentation**

Block admin ports (SMB 445, RDP 3389, WinRM 5985/5986, SSH 22) **and database ports (MSSQL 1433, PostgreSQL 5432, MySQL 3306, etc.)** from the staff PC range (User VLAN) to the database server range and domain controllers, at both the firewall and the host firewall. Force all admin access through an approved **jump server (bastion) or PAM**. Most organisations don't need SMB or RDP between staff PCs either, so block that too.

**② Tiered administration model**

| Tier | What's in it | Rule |
|---|---|---|
| **Tier 0** | Domain controllers, Entra Connect, PKI, core customer databases | Tier 0 admin accounts only sign in to Tier 0 systems |
| **Tier 1** | Web, app and application servers | Tier 1 admin accounts only sign in to Tier 1 |
| **Tier 2** | Staff PCs | PC support accounts only sign in to Tier 2 |

**The golden rule:** higher-tier admin accounts **never sign in to lower-tier PCs**. That way, even if a staff PC is compromised, no Tier 0 credentials are left in its memory (`lsass.exe`), and the Pass-the-Hash road to the vault is cut.

**③ Credential protection**

| Control | What it stops |
|---|---|
| **Windows LAPS** | Gives each PC a different, automatically rotated local admin password → one machine's hash won't open others |
| **Credential Guard** | Isolates `lsass` secrets with virtualisation → makes extracting hashes and tickets from memory harder |
| **Protected Users group** | Stops admin accounts using NTLM or RC4 and reduces credential caching |
| **Reducing NTLM use** | Shrinks the NTLM authentication that Pass-the-Hash depends on |

**④ Defending against Kerberoasting: harden service accounts and retire RC4**

- **Move to gMSA (Group Managed Service Accounts):** Windows generates a long random password no one needs to remember and rotates it automatically. Offline cracking becomes practically impossible.
- For accounts that can't move to gMSA, use **random passwords of 25+ characters** and remove SPNs that aren't needed.
- **Retire RC4:** Microsoft is phasing RC4 out of Kerberos. The January 2026 update added audit events on DCs that flag RC4 use (KDCSVC 201–209), and **from the April 2026 update, DCs default to AES only for accounts without an explicitly configured encryption type** (audit mode ends in July 2026). Older accounts explicitly allowed to use RC4 may still exist, so check for them.

!!! note "Even AES falls to a weak password"
    Blocking RC4 makes cracking much slower, but AES-encrypted tickets with **weak passwords** still crack eventually. Retiring RC4 and using gMSA or long passwords go hand in hand.

**⑤ Cloud egress control and DLP**

- **By default, block database and back-end servers from reaching the internet directly.** Open only the updates and APIs they genuinely need, using a destination allowlist.
- **Block uploads to cloud storage the organisation doesn't own:** use your proxy, SWG or CASB to block uploads to personal Dropbox, personal Google Drive and S3 buckets the organisation doesn't own. For Microsoft 365, **Tenant Restrictions v2** can block sign-in to OneDrive and SharePoint outside your own tenant.

!!! info "Fix to the original: what Tenant Restrictions covers"
    The original said Tenant Restrictions would block S3, Dropbox and personal Google Drive too, but Microsoft's Tenant Restrictions **only applies to Microsoft Entra and Microsoft 365 tenants**. AWS S3 needs to be handled separately with proxy policy (by bucket name or account) or VPC endpoint policy, and other cloud storage with SWG or CASB policy.

### 3.2. Core SOC detection: cross-hunting network, authentication and database logs { #detection }

#### ① Finding exfiltration in Zeek `conn.log`: PCR (Producer/Consumer Ratio) { #pcr }

HTTPS is encrypted, so you can't see the content — but you can see **how much was sent and how much was received (direction and volume)**. PCR turns that into one number.

```text
PCR = (orig_bytes - resp_bytes) / (orig_bytes + resp_bytes)
```

![PCR scale. PCR is bytes sent minus bytes received, divided by their sum: −1 means only receiving, 0 means balanced, +1 means only sending. Values calculated in Lab 4: browsing and downloads −0.9953, update check −0.52, C2 beacon +0.40, 650 MB exfiltration +0.9999; a video call, as a conceptual example, is near 0.](figures/pcr-scale.svg)

| PCR value | Meaning | Examples |
|---|---|---|
| **Close to −1** | Only receiving (download-shaped) | Web browsing, video, file downloads |
| **Around 0** | Similar amounts both ways | Video calls, chat |
| **Close to +1** | Only sending (upload-shaped) | **Bulk exfiltration**, backup transfers, large uploads |

!!! warning "Things to watch when using PCR"
    - **Legitimate uploads are +1 too.** Backups, developers' `git push` and video uploads all have high PCR. So read PCR together with **"how much + from where + to where"** (tuning in section 4.6).
    - **`conn.log` is written when the connection ends.** An upload that's been running for hours may not show until it finishes, so look at settings or packages that log long connections part-way through.
    - **Beacons have positive PCR as well.** In Lab 4, the beacon was +0.40, because it sends small requests and gets even smaller responses. Don't call it "exfiltration" on PCR alone — check the total volume.
    - **Chunked uploads make each connection look ordinary.** Send 20 MB fifty times and no single connection stands out, so work out PCR and volume from the **total** within a time window (SPL ① in section 4.2).

#### ② Statistical hunting for C2 beacons { #beacon-stats }

Even with jitter, **grouping tens to hundreds of connections statistically** gives the beacon away.

| Indicator | How to calculate it | What a beacon looks like |
|---|---|---|
| **Connection frequency** | Number of connections from the same source (`id.orig_h`) to the same destination (`id.resp_h`) | Tens to thousands a day |
| **Coefficient of variation (CV) of intervals** | `standard deviation ÷ mean` of the gaps between connections | Low (e.g. under 0.25). Human browsing is usually around 1 or higher |
| **Payload size consistency** | Mean and standard deviation of `orig_bytes` | Nearly the same small size every time |
| **Time-of-day distribution** | Connections per hour | Fixed and jitter beacons: steady 24/7 / adaptive: business hours only, same shape every day |

!!! tip "Catching AI adaptive beacons"
    1. When calculating intervals, **drop gaps of an hour or more** (split into sessions) before working out CV. Lab 4 and SPL ② below do exactly this.
    2. Look at the pattern of **starting and stopping at the same times every day** in itself. People don't start at exactly 9:00 and stop at exactly 18:00 every day.
    3. The open-source tool **RITA** (Active Countermeasures) scores beaconing automatically from Zeek logs, so it's worth trying before you build your own queries.

#### ③ Authentication logs: credential theft and lateral movement { #auth-logs }

| Event | Where | Suspicious pattern |
|---|---|---|
| **4769** (Kerberos service ticket requested) | Domain controller | One account or IP requests tickets for **many service accounts** in a short time (e.g. five minutes), especially with `TicketEncryptionType` = **`0x17` (RC4)** |
| **4624** (successful sign-in) | Target servers and PCs | **Logon Type 3 (network) or 10 (remote desktop)** from the staff PC range to several other staff PCs or servers. Pass-the-Hash often shows as Type 3 with `AuthenticationPackageName` = `NTLM` |
| **4648** (sign-in with explicit credentials) | Source PC | Attempts to connect to remote servers under a different account name |
| **7045** (new service installed, System log) | Target server | Temporary services created by PsExec-style remote execution tools |
| **Sysmon 3** | Source PC | A staff PC connecting to several internal hosts on 445, 5985 or 3389 |
| **KDCSVC 201–209** (System log) | Domain controller | Accounts and devices that depend on RC4 (from the January 2026 update) — for **RC4 retirement checks** more than attack detection |

!!! info "What RC4 tickets mean after April 2026"
    Now that DCs default to AES, `0x17` tickets drop sharply in a healthy environment. That makes **any remaining `0x17` requests a stronger signal**. On the other hand, if attackers Kerberoast with AES tickets, the encryption type won't show it, so also use a volume test: **"how many different service tickets did one account request in a short time?"**

#### ④ Database audit logs { #db-audit }

Web application service accounts normally query **one row at a time**, like `WHERE customer_id = ?`. These are signs of breaking that pattern:

- Bulk queries with no conditions: `SELECT * FROM customers`, with rows returned (`RowsReturned`) thousands of times the usual
- Dump and backup commands: `pg_dump`, `mysqldump`, `BACKUP DATABASE`, `bcp`
- **An unusual source:** the service account connecting from the **staff PC range** rather than the application server
- Unusual times: overnight, weekends

!!! abstract "Sections 1–3 key takeaway"
    AI **computes the shortest path to the vault in seconds**, **hides in business-hours traffic** and **disguises exfiltration as legitimate cloud traffic**. So cut the paths themselves (segmentation, tiering, gMSA), and cross-check **authentication (4769, 4624), network (PCR, CV) and database audit** logs.

---

## 4. Telemetry and detection rule artefacts { #artifacts }

### 4.1. Mock chained compromise logs (Kerberoasting → bulk DB query → S3 exfiltration) { #log-sample }

The attacker **① takes over the database service account through Kerberoasting → ② queries the production database directly from a staff PC in bulk → ③ uploads 1.2 GB to an external S3 bucket**. (IPs are from reserved documentation ranges, and only the key fields are kept for clarity.)

```json
[
  {
    "Timestamp": "2026-12-11T04:10:02Z",
    "LogSource": "WinEventLog:Security",
    "EventID": 4769,
    "Computer": "DC01.corp.local",
    "TargetUserName": "alex.kim@CORP.LOCAL",
    "ServiceName": "svc_mssql_prod",
    "IpAddress": "::ffff:10.10.20.45",
    "TicketEncryptionType": "0x17",
    "Status": "0x0"
  },
  {
    "Timestamp": "2026-12-11T04:28:15Z",
    "LogSource": "DB_Audit_Log",
    "Hostname": "CUST-DB-01.corp.local",
    "DbUser": "svc_mssql_prod",
    "ClientIP": "10.10.20.45",
    "Query": "SELECT customer_id, full_name, email, phone, address, dob FROM prod_crm.customers;",
    "RowsReturned": 4850000
  },
  {
    "Timestamp": "2026-12-11T04:35:40Z",
    "LogSource": "Zeek:conn",
    "uid": "C9zP4m1K8nQ2wR5v",
    "id.orig_h": "10.10.20.45",
    "id.resp_h": "198.51.100.210",
    "id.resp_p": 443,
    "proto": "tcp",
    "service": "ssl",
    "duration": 142.8,
    "orig_bytes": 1288490188,
    "resp_bytes": 48210,
    "conn_state": "SF"
  },
  {
    "Timestamp": "2026-12-11T04:35:40Z",
    "LogSource": "Zeek:ssl",
    "uid": "C9zP4m1K8nQ2wR5v",
    "server_name": "attacker-drop-bucket-2026.s3.ap-southeast-2.amazonaws.com"
  }
]
```

**How to read it: four logs, one story**

| Time | Log | Clue | What it means |
|---|---|---|---|
| 04:10 | 4769 | An ordinary staff account requests a ticket for `svc_mssql_prod` with **RC4 (`0x17`)** | Kerberoasting fingerprint |
| 04:28 | DB audit | 18 minutes later, **the same IP (10.10.20.45)** connects as `svc_mssql_prod` and queries **4.85 million rows** with no conditions | Cracked → connecting straight from a staff PC to the production database (no segmentation) |
| 04:35 | Zeek conn | The same PC **sends about 1.2 GB and receives 48 KB** → PCR **+0.9999** | Bulk upload |
| 04:35 | Zeek ssl | The SNI for the same `uid` is **an S3 bucket the organisation doesn't own** | Even if the destination is a legitimate Amazon domain, the key question is "whose bucket?" |

!!! info "Fixes to the original logs"
    - **4769's `ServiceName`** records the **service account name** (`svc_mssql_prod`), not the SPN (`MSSQLSvc/CUST-DB-01…:1433`). So detection rules key on the account name too.
    - **`server_name` (SNI) is a field in Zeek's `ssl.log`, not `conn.log`.** The two logs are joined on `uid` (see SPL ① below).

### 4.2. Splunk SPL ① — PCR-based bulk exfiltration hunting { #spl-pcr }

!!! info "How this query was fixed"
    - The first original pulled `server_name` straight from `conn.log`, but that field lives in `ssl.log`, so it was always empty. The query now joins the two logs into one row per `uid`.
    - **This page's previous query** kept only connections that sent more than 50 MB each. As the revised original points out, that means <strong>chunked exfiltration (T1030)</strong> — 1 GB sent as 50 pieces of 20 MB — never gets through the first filter. The query now **adds up the totals first** and only then applies PCR and the thresholds. Host `10.10.20.52` in Lab 4 is exactly this case.
    - The revised original totals by source and **destination IP**; here we group by source and **SNI** instead. Cloud storage such as S3 can answer the same bucket from a different IP on each connection, so grouping by IP splits the total back into small pieces (Lab 4, homework 3).

```spl
index=zeek (sourcetype="zeek:conn" OR sourcetype="zeek:ssl") earliest=-1h
| eval orig_bytes=tonumber(orig_bytes), resp_bytes=tonumber(resp_bytes)
| stats values(id.orig_h) as src_ip, values(id.resp_h) as dst_ip, values(proto) as proto,
        max(orig_bytes) as orig_bytes, max(resp_bytes) as resp_bytes,
        values(server_name) as sni by uid
| where proto="tcp" AND isnotnull(orig_bytes) AND isnotnull(resp_bytes)
| fillnull value="(no SNI)" sni
| stats count as sessions, dc(dst_ip) as dst_ips, max(orig_bytes) as largest_conn,
        sum(orig_bytes) as total_orig, sum(resp_bytes) as total_resp by src_ip, sni
| eval pcr = round((total_orig - total_resp) / (total_orig + total_resp), 4)
| eval upload_mb = round(total_orig / 1048576, 2), largest_mb = round(largest_conn / 1048576, 2)
| where upload_mb > 100 AND pcr > 0.85
| sort - upload_mb
| table src_ip, sni, sessions, dst_ips, largest_mb, upload_mb, pcr
```

| Lines | What they do |
|---|---|
| 1 | Pull `conn` and `ssl` logs together, for the last hour only |
| 2 | Turn the `-` Zeek writes when it couldn't measure a value into a number (empty if it can't be converted) |
| 3–5 | Merge into **one row per `uid`**: addresses and bytes from `conn`, SNI from `ssl` |
| 6 | Keep only TCP connections that have byte values |
| 7 | Label connections without an SNI so they aren't dropped (`stats … by` drops rows where the group-by value is empty) |
| 8–9 | Per **source + SNI**: connection count, number of destination IPs, the largest single connection, and **total** bytes each way |
| 10–12 | Work out PCR from the totals and keep anything over 100 MB sent with PCR above 0.85 |

Lots of `sessions` with a small `largest_mb` means chunked exfiltration; several `dst_ips` means the uploads were spread across destination IPs.

!!! tip "Use two time windows"
    A one-hour window catches fast bulk exfiltration. For low-and-slow exfiltration spread across a day, run the same query with `earliest=-24h` and a separate threshold (say 500 MB). And remember that `conn.log` is written **when the connection ends** (section 3.2).

### 4.3. Splunk SPL ② — C2 beaconing (regular repeated connections) { #spl-beacon }

```spl
index=zeek sourcetype="zeek:conn" proto="tcp" id.resp_p IN (80, 443, 8080, 8443) earliest=-24h
| sort 0 id.orig_h, id.resp_h, _time
| streamstats current=f last(_time) as prev_time by id.orig_h, id.resp_h
| eval delta = _time - prev_time
| where isnotnull(delta) AND delta > 5 AND delta < 3600
| stats count as beacon_count, avg(delta) as avg_interval, stdev(delta) as stdev_interval,
        avg(orig_bytes) as avg_sent_bytes by id.orig_h, id.resp_h
| eval cv = round(stdev_interval / avg_interval, 3)
| where beacon_count >= 30 AND cv < 0.25 AND avg_sent_bytes < 5000
| sort cv
```

| Lines | What they do |
|---|---|
| 2–4 | Sort each source–destination pair by time and work out the gap (`delta`) since the previous connection |
| 5 | Drop gaps under 5 seconds (back-to-back requests from one page) and **an hour or more (overnight gaps)** → adaptive beacons get caught too |
| 6–8 | Calculate CV from the mean and standard deviation of the gaps |
| 9 | 30+ connections, CV under 0.25, average sent under 5 KB → small, regular, repeated traffic |

!!! note "Should you add `conn_state=\"SF\"`?"
    The revised original adds a condition to look only at connections that closed normally (`conn_state="SF"`). That cuts noise from scans and failed connections, but it also drops C2 that tears connections down with a reset (`RSTO`, `RSTR` and so on). Run it without the condition first, compare the results, then decide.

### 4.4. Splunk SPL ③ — remote sign-ins spreading from one staff PC to many { #spl-lateral }

```spl
index=windows source="WinEventLog:Security" EventCode=4624 Logon_Type IN (3, 10) earliest=-1h
| where cidrmatch("10.10.20.0/24", Source_Network_Address)
| stats dc(host) as dest_hosts, values(host) as hosts, values(Authentication_Package) as auth
        by Source_Network_Address, Account_Name
| where dest_hosts >= 3
| sort - dest_hosts
```

This finds accounts with network or remote desktop sign-ins to **three or more machines** within an hour from the staff PC range (`10.10.20.0/24` in this example). If `auth` shows `NTLM`, check for Pass-the-Hash as well. Separate IT support accounts and admin tool servers into a baseline, as in section 4.6.

!!! warning "Field names vary by environment"
    Sourcetypes and field names (`Logon_Type` vs `LogonType`, etc.) depend on which add-ons you use to collect Zeek and Windows logs. Check the real names with `| head 5` first, then adjust.

### 4.5. Sigma rule — suspicious RC4 ticket requests (Kerberoasting) { #sigma }

!!! info "Fixes to the original rule"
    `status` is now `experimental` rather than `production` (it hasn't been validated in a real environment), and the date and tags use current formats. A condition excluding tickets **requested by** computer accounts has been added, and the "many in a short time" idea from the original description — which a single-event rule can't express — has been moved into the correlation rule below.

```yaml
title: Kerberos Service Ticket Requested with RC4 Encryption
id: 9c1e5b3a-7d2f-4e8b-a1c6-3f9d2e7b4a8c
status: experimental
description: |
    Detects Kerberos service ticket requests (Event ID 4769) that use RC4-HMAC
    (0x17) for a user service account. Attack tools request RC4 on purpose
    because it is much faster to crack offline (Kerberoasting).
references:
    - https://attack.mitre.org/techniques/T1558/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.credential-access
    - attack.t1558.003
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
        Status: '0x0'
    filter_machine_service:
        ServiceName|endswith: '$'
    filter_krbtgt:
        ServiceName: 'krbtgt'
    filter_machine_requester:
        TargetUserName|contains: '$@'
    condition: selection and not 1 of filter_*
falsepositives:
    - Legacy applications or service accounts explicitly configured to allow only RC4
level: medium
```

**A correlation rule that raises severity only when requests cluster (Sigma 2.0)**

```yaml
title: Many Distinct Service Tickets Requested with RC4 from One Source
correlation:
    type: value_count
    rules:
        - 9c1e5b3a-7d2f-4e8b-a1c6-3f9d2e7b4a8c
    group-by:
        - IpAddress
    timespan: 5m
    condition:
        field: ServiceName
        gte: 5
level: high
```

→ "If one IP requests RC4 tickets for **five or more different service accounts** within five minutes, alert at high." To cover Kerberoasting with AES as well, apply the same correlation to all 4769 events without the `TicketEncryptionType` condition, with a higher threshold (e.g. 20 or more).

### 4.6. False positive tuning tips { #fp-tuning }

| Cause | Why it trips | How to tune |
|---|---|---|
| **Official backup servers and cloud sync** | Overnight backups to S3 or Azure show PCR of +0.95 or more | Allowlist only the backup server IPs and **buckets/tenants the organisation owns** (e.g. a `corp-official-backup` bucket), and keep large uploads **straight from the staff PC range or database servers** to external cloud as high-severity, no exceptions |
| **Developers' `git push`, design team uploads** | Legitimate uploads for work | Baseline by user group and destination (the company GitHub organisation, company cloud), with different volume thresholds per group |
| **Windows Update, antivirus, Teams/Slack keep-alives** | Legitimate traffic on a steady cycle → looks like beaconing | Exclude verified vendor domains and ASNs from the baseline (Lab 4's allowlist). Instead, weight **newly registered domains (under 30 days old)** and **direct connections to IPs with no SNI** |
| **Old applications that only support RC4** | 4769 `0x17` fires every day for the same service | Keep a list of those service accounts and push them to AES; until then, exclude only **that account + that request source** combination |
| **IT support remote access** | Trips SPL ③ every day | Baseline IT support accounts and jump servers, but keep alerting on **out-of-hours access and never-before-seen targets** |

---

## 5. Lab guide (Lab 4): hunting C2 beaconing and PCR exfiltration with Python { #lab-4 }

!!! danger "Safety rules"
    This lab sends nothing over the network. You'll build **mock `conn.log` data** on your own PC and use statistics to find the hidden beaconing and exfiltration hosts — a blue team hunting exercise. All you need is Python 3.

### Lab goal { #lab-goal }

Tell the following apart in two days of mock network records.

| Source → destination | What it is | What you need to find |
|---|---|---|
| 10.10.20.11 → 192.0.2.50 | Normal web browsing | Passes with no false positive |
| 10.10.20.30 → 192.0.2.80 | Normal update check (every 15 minutes) | Periodic, but filtered out by the **allowlist** |
| 10.10.20.45 → 198.51.100.88 | Classic jitter beacon (60 s ± 20%) | Detected as a beacon |
| 10.10.20.77 → 198.51.100.99 | **AI adaptive beacon** (business hours only) | Missed by naive CV, caught once gaps are dropped |
| 10.10.20.45 → 203.0.113.99 | 650 MB exfiltration | Detected by PCR |
| 10.10.20.52 → 203.0.113.120 | <strong>Chunked exfiltration</strong> (20 MB × 33) | Each connection is small, but caught on the **total** |

### Step 1: write the script (`lab4_beacon_exfil_hunt.py`) { #lab-step-1 }

```python
"""Lab 4: hunt C2 beaconing and bulk exfiltration in mock Zeek conn.log data (benign, offline)."""
import random
import statistics
from collections import defaultdict

random.seed(42)  # same "random" data every run, so your output matches the guide
HOUR, DAY = 3600, 86400
logs = []


def conn(src, dst, ts, orig_bytes, resp_bytes, sni):
    logs.append({"orig_h": src, "resp_h": dst, "ts": ts,
                 "orig_bytes": orig_bytes, "resp_bytes": resp_bytes, "sni": sni})


# 1. Build two days of mock conn.log records (RFC 5737 documentation IPs)
for day in range(2):
    base = day * DAY
    # [Normal] staff web browsing during business hours: irregular, big downloads
    t = base + 9 * HOUR
    while t < base + 17 * HOUR:
        conn("10.10.20.11", "192.0.2.50", t, random.randint(600, 2000),
             random.randint(200_000, 900_000), "news.example.com")
        t += random.expovariate(1 / 600)          # people click at random moments

    # [Normal, periodic] software update check every 15 min, all day (false-positive trap)
    t = base
    while t < base + DAY:
        conn("10.10.20.30", "192.0.2.80", t, 380, 1_200, "update.vendor.example")
        t += 900 + random.uniform(-15, 15)

    # [Threat 1] classic jitter beacon: every 60 s +/- 20 %, around the clock
    t = base
    while t < base + DAY:
        conn("10.10.20.45", "198.51.100.88", t, random.randint(410, 430), 180,
             "cdn-sync-check.example.net")
        t += 60 * random.uniform(0.8, 1.2)

    # [Threat 2] AI adaptive beacon: business hours only (09:00-18:00), silent overnight
    t = base + 9 * HOUR
    while t < base + 18 * HOUR:
        conn("10.10.20.77", "198.51.100.99", t, random.randint(500, 540), 220,
             "teams-presence.example.org")
        t += 300 * random.uniform(0.75, 1.25)

# [Threat 3] bulk exfiltration: 650 MB upload to an external bucket
conn("10.10.20.45", "203.0.113.99", DAY + 4 * HOUR, 681_574_400, 32_400, "exfil-bucket.s3.example.org")

# [Threat 4] chunked exfiltration (T1030): 33 uploads of 20 MB each, a few minutes apart
t = DAY + 13 * HOUR
for _ in range(33):
    conn("10.10.20.52", "203.0.113.120", t, 20 * 1024 * 1024, random.randint(9_000, 12_000),
         "staging-sync.s3.example.org")
    t += random.uniform(120, 300)

ALLOWLIST_SNI = {"update.vendor.example"}   # verified vendor service (tuning)

# 2. Group by (source, destination)
flows = defaultdict(list)
for row in logs:
    flows[(row["orig_h"], row["resp_h"])].append(row)


def cv(values):
    """Coefficient of variation: stdev / mean. Lower = more machine-like."""
    return statistics.stdev(values) / statistics.mean(values)


print(f"{'source -> destination':<30} {'conns':>5} {'PCR':>8} {'CV(all)':>8} {'CV(<1h)':>8}  verdict")
for (src, dst), recs in sorted(flows.items()):
    recs.sort(key=lambda r: r["ts"])
    sent = sum(r["orig_bytes"] for r in recs)
    recv = sum(r["resp_bytes"] for r in recs)
    pcr = (sent - recv) / (sent + recv)
    sni = recs[0]["sni"]

    verdicts = []
    # Detection A: bulk exfiltration (>= 100 MB sent and PCR > 0.85)
    if sent > 100 * 1024 * 1024 and pcr > 0.85:
        verdicts.append(f"CRITICAL exfil {sent / 1048576:.0f} MB")
        biggest = max(r["orig_bytes"] for r in recs)
        if biggest < 50 * 1024 * 1024:   # a per-connection 50 MB filter would never see this
            verdicts.append(f"chunked: largest single conn {biggest / 1048576:.0f} MB")

    cv_all = cv_session = None
    if len(recs) >= 30:
        deltas = [b["ts"] - a["ts"] for a, b in zip(recs, recs[1:])]
        cv_all = cv(deltas)                                   # naive: every gap
        cv_session = cv([d for d in deltas if 5 < d < HOUR])  # drop overnight gaps
        small = statistics.mean(r["orig_bytes"] for r in recs) < 5000
        # Detection B: regular, small, repeated connections
        if cv_session < 0.25 and small:
            if sni in ALLOWLIST_SNI:
                verdicts.append("periodic, but allowlisted vendor")
            else:
                note = " (missed by naive CV)" if cv_all >= 0.25 else ""
                verdicts.append("HIGH beacon" + note)

    fmt = lambda x: f"{x:8.3f}" if x is not None else f"{'-':>8}"
    print(f"{src + ' -> ' + dst:<30} {len(recs):>5} {pcr:+8.4f} {fmt(cv_all)} {fmt(cv_session)}  "
          f"{'; '.join(verdicts) or 'ok'}")
```

**How the code is laid out**

| Part | What it does | In a real SOC |
|---|---|---|
| `random.seed(42)` | Generates the same "random" data every run so you can compare results | — |
| The `conn(...)` calls | Build two days of connection records | Zeek `conn.log` |
| Grouping into `flows` | Collects records per source–destination pair | SPL's `by id.orig_h, id.resp_h` |
| Detection A | More than 100 MB sent **in total** across the flow and PCR > 0.85; flags "chunked" if the largest single connection is under 50 MB | SPL ① |
| `cv_all` vs `cv_session` | CV over every gap vs CV **after dropping gaps over an hour** | SPL ②'s `delta < 3600` |
| `ALLOWLIST_SNI` | Excludes verified vendor services | Tuning in section 4.6 |

### Step 2: run it { #lab-step-2 }

```bash
python3 lab4_beacon_exfil_hunt.py
```

### Step 3: output and analysis { #lab-step-3 }

When you run it, you'll get this output:

```text
source -> destination          conns      PCR  CV(all)  CV(<1h)  verdict
10.10.20.11 -> 192.0.2.50        112  -0.9953    5.325    0.931  ok
10.10.20.30 -> 192.0.2.80        193  -0.5190    0.065    0.065  periodic, but allowlisted vendor
10.10.20.45 -> 198.51.100.88    2882  +0.4002    0.115    0.115  HIGH beacon
10.10.20.45 -> 203.0.113.99        1  +0.9999        -        -  CRITICAL exfil 650 MB
10.10.20.52 -> 203.0.113.120      33  +0.9990    0.275    0.275  CRITICAL exfil 660 MB; chunked: largest single conn 20 MB
10.10.20.77 -> 198.51.100.99     218  +0.4057    6.698    0.147  HIGH beacon (missed by naive CV)
```

| Line | What it tells you |
|---|---|
| Web browsing | PCR −0.9953 (only receiving), CV 0.931 even after dropping gaps (irregular, like a person) → normal |
| Update check | CV 0.065 — more regular than the beacons — but it's on the **allowlist**, so it's noted instead of alerted → a false positive without tuning |
| Jitter beacon | Despite 60 s ± 20%, CV is 0.115 → adding randomness still looks like a "machine" statistically |
| 650 MB exfil | PCR +0.9999 in a single connection → bulk upload |
| **Chunked exfil** | 33 uploads of 20 MB, 660 MB in total, PCR +0.9990 → caught. The largest connection is 20 MB, so **a 50 MB per-connection filter applied first would catch none of it** |
| **AI adaptive beacon** | CV over every gap is **6.698** (because of the overnight gap), so it's missed. **Drop gaps over an hour and it's 0.147** → caught |

!!! info "Fixes to the original lab"
    With the original script's beacon data (intervals of 55, 66, 58, 63 and 56 seconds), the actual CV is **0.079**, not the 0.095 stated in the original. The original also said the normal browsing PCR would be printed, but the script had no such output. The script above prints PCR and CV for every flow, and adds an **adaptive beacon** and **periodic legitimate traffic (a false-positive trap)** that the original didn't have. Following the revised original, we've also added a **chunked exfiltration** flow (the revised original's lab uses 3 × 40 MB; we've matched the 20 MB pieces in its quiz).

### Step 4: try changing it (homework) { #lab-step-4 }

1. Change `ALLOWLIST_SNI` to an empty set (`set()`) and run it again. How is the update check flow judged now? Think about the problems a SOC would have without an allowlist.
2. Widen the adaptive beacon's interval to `300 * random.uniform(0.25, 1.75)`. Once CV goes over 0.25, it gets missed. Add code that catches it by its time pattern instead: **"starts and stops at the same times every day"**.
3. Spread the chunked exfiltration across 10 destination IPs, one per connection (`conn("10.10.20.52", f"203.0.113.{120 + _ % 10}", t, …`). This is what happens when one S3 bucket answers from several IPs. Grouped by source and destination IP, each IP only gets 60–80 MB, so every row comes out `ok`. Then change the `flows` grouping key to `(row["orig_h"], row["sni"])` and check it's caught again. That's why SPL ① groups by SNI rather than IP.

---

## 6. SOC first-response playbook for a confirmed compromise { #response }

When there are signs of lateral movement and exfiltration, **stopping further exfiltration (egress block)** comes first.

| Step | Action | In practice | Why |
|---|---|---|---|
| 1 | **Isolate and block the way out** (target: within minutes) | Isolate the compromised host (`10.10.20.45`) through the EDR. At the same time, block the C2 IP (`198.51.100.88`) and the exfiltration destination (bucket domain) **organisation-wide** at the perimeter firewall and proxy | Also cuts off any other infected PCs using the same C2 |
| 2 | **Preserve evidence** | Capture memory and process evidence before and after isolation (Module 3); extend retention for Zeek, firewall and database audit logs | The basis for scoping and the notification decision |
| 3 | **Invalidate credentials** | Change the passwords of the stolen service account (`svc_mssql_prod`) and user accounts, and restart the service with the new password. **Move to gMSA** where possible | So the cracked password and existing tickets can't be used |
| 3-2 | **If Tier 0 compromise is suspected** | If the attacker reached domain admin rights, reset the `krbtgt` account password **twice**: confirm the first reset has replicated to every DC, then wait **at least the maximum ticket lifetime (10 hours by default)** before the second | Also invalidates forged TGTs (golden tickets) |
| 4 | **Trace the lateral movement** | Use SMB (445), WinRM (5985) and RDP (3389) connections from the compromised host, plus 4624 and 7045 logs, to list **every server it passed through**, and check them | Removes footholds the attacker left elsewhere |
| 5 | **Scope the exfiltration** | Compare the database audit log's queries, rows returned and columns (names, addresses, dates of birth, driver licence, passport or Medicare numbers, card details) with the actual bytes sent in Zeek and firewall logs | Establishes "what, how many records, and whose data" left |
| 6 | **Decide on notification** | Australia: under the Notifiable Data Breaches (NDB) scheme, complete the **assessment within 30 days**, and if it's an eligible data breach likely to cause serious harm, notify the OAIC and affected individuals **as soon as practicable**. Korea: check the notification and reporting deadline (72 hours) under the Personal Information Protection Act | A legal obligation. Step 5's scoping is the key evidence |

!!! info "Fix to the original: 'change the password twice'"
    The original said changing the service account password "twice in a row is standard practice", but **the double reset is the rule for the `krbtgt` account**. Because domain controllers remember `krbtgt`'s previous password, it has to be changed twice to fully invalidate forged tickets. An ordinary service account just needs **one reset and a restart of the service with the new password** — and moving it to gMSA is the more fundamental fix.

!!! warning "Why you wait before the second `krbtgt` reset"
    Domain controllers check tickets against `krbtgt`'s current and previous passwords. Do the second reset straight after the first and every still-valid legitimate ticket is invalidated at once, so users and services can start failing authentication across the board. That's why Microsoft's forest recovery guidance says to leave at least the default maximum ticket lifetime — **10 hours**, or longer if your policy extends it — between the two resets. If an attacker is actively using forged tickets and has to be cut off immediately, two resets in quick succession are an option, but you have to accept organisation-wide re-authentication and service restarts, so plan and decide that in advance.

!!! note "Notification timeframes under discussion in Australia"
    After the Woolworths and Australia Post incidents, the Australian Government said it was proposing privacy law changes that would shorten the time organisations have to report data breaches. Check the current requirement with the OAIC when you teach.

!!! abstract "Sections 4–6 key takeaway"
    Link **4769 → database audit → conn and ssl** by IP and time. Find beacons with **CV after dropping gaps**, and exfiltration with **PCR + total volume + who owns the destination**. Response: **block the way out → preserve evidence → credentials → trace the path → scope → notify**.

---

## 7. Wrap-up: scenario quiz { #quiz }

**Q1. A session from an internal database jump server to an external cloud IP has a PCR of `+0.995`. What does this mean?**

- A) A large security update was downloaded from the external server.
- B) The internal host sent (uploaded) far more than it received, so bulk exfiltration is suspected.
- C) It's a normal internal messaging voice call.
- D) The firewall blocked every packet and the connection failed.

**Q2. An ordinary user account is requesting TGS tickets for several service accounts with RC4 (`0x17`) in a short time (4769). What attack is this, and what's the most fundamental prevention?**

- A) SQL injection; reboot the web application firewall.
- B) Kerberoasting; move service accounts to gMSA or use random passwords of 25+ characters, and retire RC4.
- C) DDoS; double the internet bandwidth.
- D) DNS spoofing; clear every staff member's browser cache.

**Q3. An AI-driven C2 agent communicates with random jitter instead of a fixed interval. What's the most effective way to find it in network metadata?**

- A) Eyeball the size of a single packet.
- B) Work out the coefficient of variation (CV) of connection intervals for the same source–destination pair, and hunt statistically for repeated small payloads.
- C) Permanently block port 443 across the organisation.
- D) Add the IP address to the file hash blocklist.

**Q4. A beaconing query shows one PC's traffic as "irregular", with a CV of 6.7. But this PC starts communicating at exactly 9 am every day and stops at 6 pm. What's the best call?**

- A) The CV is high, so it's normal human traffic.
- B) The long overnight gap may have inflated the CV. Recalculate CV after dropping gaps of an hour or more, and suspect an AI adaptive beacon given the same start and stop times every day.
- C) CV is useless, so exclude this PC from analysis.
- D) There's no traffic after 6 pm, so it's safe.

**Q5. A service account has been confirmed stolen through Kerberoasting. A junior analyst says "I'll change the service account password twice and leave krbtgt alone." What's the correct explanation?**

- A) That's right. Service accounts should always be changed twice.
- B) A service account needs one reset and a restart of the service with the new password (move it to gMSA if possible). The double reset is the rule for `krbtgt` when the attacker has reached Tier 0.
- C) No need to change passwords — just reimage the PC.
- D) Changing krbtgt once fixes everything.

**Q6. In Zeek, you want to see both how much was uploaded over encrypted HTTPS and which domain (SNI) it went to. How do you do it?**

- A) Join `dns.log` and `ftp.log` on MAC address.
- B) Bytes are in `conn.log` and the SNI (`server_name`) is in `ssl.log`, so join the two logs on the unique connection ID `uid`.
- C) Join `http.log` and `dhcp.log` on `user_agent`.
- D) Look up `server_name` directly in `conn.log` alone.

**Q7. An attacker uploaded a 1 GB database dump to an external S3 bucket as 50 pieces of 20 MB. Which query design won't miss it?**

- A) Filter first on a single connection's `orig_bytes` being over 50 MB.
- B) Within a time window, **add up** bytes sent and received per source (ideally per source + SNI) **first**, then apply PCR and a total-volume threshold.
- C) Look only at connections with PCR of −0.9 or below.
- D) Exclude port 443 from the query.

??? success "Answers and explanations (expand)"
    **Q1 answer: B**
    The closer PCR is to +1, the more sending dominates. Legitimate uploads such as backups are high too, so check the source (a jump server), the destination (owned by the organisation or not) and the total volume.
    *Why not the others:* A is a download, so PCR would be near −1. C is near 0. D would have almost no bytes exchanged.

    **Q2 answer: B**
    Kerberoasting cracks tickets obtained with ordinary rights outside the network, so the fundamental fix is passwords too strong to crack (gMSA) and retiring RC4.
    *Why not the others:* A, C and D are different attacks with mismatched fixes.

    **Q3 answer: B**
    Even with jitter, the CV of tens or more intervals comes out low (in Lab 4, 60 s ± 20% had a CV of 0.115).
    *Why not the others:* A isn't statistics. C would stop the business. D confuses hashes with IPs.

    **Q4 answer: B**
    As Lab 4 showed, the overnight gap pushes an adaptive beacon's naive CV up to 6.698, but dropping the gaps gives 0.147 and reveals the machine rhythm.
    *Why not the others:* A falls straight into that trap. C and D miss the threat without justification.

    **Q5 answer: B**
    The double reset is for `krbtgt`, whose previous password the DC remembers. A service account just needs one change and a restart.
    *Why not the others:* A misapplies the rule. C leaves the stolen password in place. D leaves the stolen service account in place.

    **Q6 answer: B**
    Zeek writes a connection's byte counts to `conn.log` and the TLS SNI to `ssl.log`, and both entries for the same connection carry the same `uid` (the log in section 4.1).
    *Why not the others:* A and C use the wrong logs and fields. D: `conn.log` has no `server_name` field.

    **Q7 answer: B**
    Each 20 MB connection looks ordinary; only the total reveals the 1 GB (SPL ①, host `10.10.20.52` in Lab 4). S3 can change IP from one connection to the next, so grouping by SNI beats grouping by destination IP.
    *Why not the others:* A catches none of the chunks. C is a condition for finding downloads. D throws away the exfiltration path entirely.

## Appendix A. Glossary { #glossary }

| Term | Plain explanation |
|---|---|
| **Active Directory (AD)** | The Windows system that manages a company's accounts, PCs and permissions |
| **BloodHound** | An open-source tool that graphs AD permission relationships and shows attack paths |
| **C2 (Command & Control)** | The server and channel an attacker uses to control infected PCs remotely |
| **CV (coefficient of variation)** | Standard deviation divided by the mean. Lower means more regular |
| **DLP** | Technology and policy that stops sensitive data leaving the organisation |
| **gMSA** | A service account whose long password Windows generates and rotates automatically |
| **Kerberoasting** | Obtaining service tickets and cracking service account passwords offline |
| **krbtgt** | The special AD account that signs every basic Kerberos ticket (TGT) |
| **LAPS** | A Windows feature that automatically manages a different local admin password on each PC |
| **Malleable C2** | C2 whose traffic shape can be changed through settings to look like a legitimate service |
| **Micro-segmentation** | Dividing the network into small zones and allowing only the traffic that's needed |
| **NDB scheme** | Australia's Notifiable Data Breaches scheme |
| **Pass-the-Hash / Ticket** | Signing in by reusing hashes or tickets instead of passwords |
| **PCR** | A value from −1 to +1 showing the balance of bytes sent and received |
| **RITA** | An open-source tool that finds beaconing in Zeek logs |
| **SNI** | The value that names the domain being visited at the start of an HTTPS connection (Zeek `ssl.log`'s `server_name`) |
| **Staging** | The step of gathering data to be stolen in one place, compressed and encrypted |
| **Tiered administration model** | The principle of separating admin accounts into Tiers 0, 1 and 2 so they never mix |
| **Breakout time** | The time from taking over the first PC to moving on to other systems |

## Appendix B. Instructor guide (90 minutes) { #instructor-guide }

| Time | Content | Notes |
|---|---|---|
| 0–10 min | Section 0 terms, section 1 analogy and breakout time | Ask: "What can our SOC actually do in 29 minutes?" |
| 10–25 min | 2.1 attack path figure, Kerberoasting step table, PtH | Read the step table together using the theme park analogy |
| 25–35 min | 2.2 beaconing figure, 2.3 exfiltration figure | Stress the adaptive beacon's "overnight gap" |
| 35–50 min | Section 3 prevention (segmentation, tiering, gMSA and RC4, egress) and detection (PCR, CV, 4769 and 4624, database audit) | Re-check the RC4 retirement timeline as of the day you teach |
| 50–55 min | Read the four logs in 4.1 together as a table | How to join conn and ssl on `uid` |
| 55–80 min | Lab 4 (Steps 1–3), part of Step 4 | Use homework item 2 (time patterns) for discussion |
| 80–90 min | Section 6 response order, quiz | Use Q4 and Q5 to revisit the traps |

## References { #references }

- [CrowdStrike — 2026 Global Threat Report press release (24 Feb 2026)](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
- [Microsoft Windows Server Blog — Beyond RC4 for Windows authentication (3 Dec 2025)](https://www.microsoft.com/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/)
- [Microsoft Support — How to manage Kerberos KDC usage of RC4 (CVE-2026-20833, KB5073381)](https://support.microsoft.com/help/5073381)
- [MITRE ATT&CK T1558.003 — Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [MITRE ATT&CK T1567.002 — Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/)
- [Microsoft Learn — Group Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)
- [Microsoft Learn — Tenant restrictions v2](https://learn.microsoft.com/en-us/entra/external-id/tenant-restrictions-v2)
- [Zeek — conn.log documentation](https://docs.zeek.org/en/master/logs/conn.html)
- [Active Countermeasures — RITA](https://github.com/activecm/rita)
- [OAIC — Notifiable data breaches](https://www.oaic.gov.au/privacy/notifiable-data-breaches)
- [Mediaweek — Aus Post hacked as Woolies goes dark (Dec 2026)](https://www.mediaweek.com.au/australia-post-data-breach-woolworths-online-shutdown)
- [ChannelNews — Woolworths, Australia Post cyber attacks expose 19 million records (Dec 2026)](https://www.channelnews.com.au/woolworths-australia-post-cyber-attacks-expose-19-million-records-which-retailer-will-be-next/)
