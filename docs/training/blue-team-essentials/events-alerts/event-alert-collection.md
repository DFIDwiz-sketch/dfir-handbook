---
title: "Events, Alerts and Incidents — The Three Definitions, How Much to Collect, Event and Alert Log Flow, Triage, and Where to Triage"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - siem
  - triage
  - logging
---

# Events, Alerts and Incidents — The Three Definitions, How Much to Collect, Event and Alert Log Flow, Triage, and Where to Triage { #event-alert-collection }

!!! abstract "What this page covers"
    The previous section asked where a SOC's data comes from. This page asks **what the SOC does with it**, starting with three words that every analyst uses every day and that tools use inconsistently: **event**, **alert** and **incident**. You will see the standard definitions (and how the newest incident-response guidance words them), a funnel with invented numbers that shows how billions of events shrink to a handful of incidents, and one story followed from a single failed logon (event 4625) through a threshold rule (alert) to a confirmed RDP intrusion (incident), with events 4624 and 4688 explained. Then **event collection**: five everyday event logs — Sysmon network connection, Linux `pam_unix`, Squid proxy, Apache access and BIND query — read field by field, and the question **"how much should I collect?"** worked through as a collection worksheet with volumes and costs (including why 5156 and 4663 are classic volume traps). Then the **event log flow** through the SIEM, **alert logs** that arrive already "alerting" (a Suricata `fast.log` line, the same alert as EVE JSON, and a next-generation firewall threat log, all read field by field), **alert triage** and what a successful triage queue looks like (with a ranked queue and the scoring logic behind it), and finally the long-running argument about **where to triage**: in each tool's own console, or in one master queue. The 2026 view covers NIST SP 800-61r3, vendors' different meanings of "incident", Security Onion 3, tiered log storage, ATT&CK's split of Defense Evasion and AI triage agents.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), rule IDs, volumes, times and costs are invented for illustration. Public tools, products, standards and companies are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. An **event** is any observable occurrence in a system or network — a logon, a web request, a DNS query. Almost everything you collect is events, and almost all of them are harmless.
2. An **alert** is an event (or a group of events) that something has flagged as *possibly* unwanted or unauthorised, so a person should look. An alert is a question, not an answer.
3. An **incident** is a confirmed violation, or imminent threat of violation, of security policy, acceptable-use policy or standard security practice — usually something that affects confidentiality, integrity or availability. An alert verified as a true positive becomes an incident.
4. Think of the three as a **funnel**: billions of events → thousands of alerts → a few incidents. Each step is a filter, and each filter can be wrong in both directions.
5. **Tools use these words differently.** A product's "incident" may just mean "a group of related alerts". Translate every tool's vocabulary into these three definitions in your head.
6. **Don't "collect it all".** More volume means more cost, slower searches and more noise. Collect **security-relevant** logs — and most SOCs collect too much of what they don't need and too little of what they do.
7. Event logs become alerts **in the SIEM** (parse → enrich → analytic rules); alert logs arrive **already alerting** from security tools (IDS, EDR, firewall threat logs) and must be handled differently.
8. Triage turns "all alerts" into "the most important alert first". Its keys are **prioritisation, context and speed** — which is why many SOCs pull every alert into **one queue** with SIEM context, while keeping a one-click link back to each tool's own console.

## Why this matters in a SOC { #why }

These definitions look like vocabulary, but they decide real things. They decide **what gets a ticket** and what is closed in the queue; **what gets reported** to management, regulators or customers (a legal "incident" can start a reporting clock); and **what gets measured** — a SOC that counts every alert as an "incident" will report frightening numbers that mean nothing, and one that never declares incidents will look calm while it is being breached.

The flow of events and alerts matters just as much. Every analyst eventually asks: "Why did this fire? Where did this log come from? Why can't I see the packet? Why are there two copies of this alert?" The answers are in how events are collected, how they become alerts, and which console you are supposed to triage in. Knowing the plumbing is what lets you trust — or rightly distrust — what your queue shows you.

## Understanding your tools: the job in one picture { #understanding-tools }

Strip away the product names and a SOC's tooling does one job: **record security-relevant events, flag the suspicious ones as alerts, and work the confirmed ones as incidents.**

```text
 Endpoints, servers, network, cloud
            |  every observable occurrence
            v
   [ EVENTS ]  -- collected, centralised, parsed, enriched (SIEM)
            |  analytic rules, threat-intel matches, security tools
            v
   [ ALERTS ]  -- triage queue(s): "which one first?"
            |  analyst investigation: true positive?
            v
   [ INCIDENTS ] -- incident management system: scope, contain, eradicate, recover
```

The rest of this page walks down that picture, one arrow at a time.

## Events, alerts and incidents defined { #definitions }

The definitions used here follow the long-standing NIST incident-handling guide (SP 800-61); other frameworks, such as ITIL for IT service management, define the words differently, and your tools may too.

| Term | Definition (in plain words) | Everyday examples |
| --- | --- | --- |
| **Event** | Any observable occurrence in a system or network | A user logs on; someone opens a website; a DNS query is made; a service starts |
| **Alert** | An event of interest that may be unwanted or unauthorised — interesting enough that the SOC should be told | An IDS says it saw malware command-and-control traffic; ten failed logons in two minutes; a known-bad domain was resolved |
| **Incident** | A violation, or imminent threat of violation, of computer security policies, acceptable-use policies or standard security practices | A confirmed malware infection; an attacker logged on with stolen credentials; an employee copying customer data to a personal cloud drive |

A few things the table hides:

- **"Alert" is not a NIST term.** The incident-handling guide talks about events and incidents (and "precursors" and "indicators"); "alert" is the practical middle layer every SOC needs: the events a rule, a tool or a person has flagged for attention.
- **An incident is a judgement, not a log line.** No log says "incident". A human (or, increasingly, an automated process a human trusts) decides, after looking at the evidence, that policy was violated or is about to be.
- **"Imminent threat" matters.** A phishing email that reached 40 inboxes but that nobody has clicked yet can still be an incident: the violation hasn't happened, but it is about to unless you act.
- **Incidents usually touch the CIA triad** — confidentiality (data seen by the wrong people), integrity (data or systems changed without authority) or availability (systems or data unavailable).

### The funnel, with numbers { #funnel }

An analogy: a large airport's security. Every passenger walking through the terminal is an **event** — tens of thousands a day, nearly all of them harmless. The scanner beeps for a few hundred of them: those are **alerts** — belt buckles, laptops left in bags, the odd pocket knife. A few beeps turn out to be something that actually breaks the rules and needs action: those are **incidents**. Nobody would staff the airport by investigating every passenger, and nobody would ignore the beeps.

Here is the same funnel at the invented company Corvel Logistics (4,000 staff), for one average week:

| Stage | Count per week | What happened at this step |
| --- | --- | --- |
| Events collected in the SIEM | ~12,600,000,000 | Every logon, process, connection, DNS query, proxy request, cloud API call |
| Alerts generated | ~16,800 | Analytic rules, IDS signatures, EDR detections, threat-intel matches |
| Alerts reaching an analyst's queue | ~2,100 | After automatic de-duplication and suppression of known-benign patterns |
| Alerts escalated to a case | ~95 | An analyst thought it needed real investigation |
| Confirmed incidents | ~6 | 3 commodity malware, 1 phishing credential theft, 1 policy violation (data copied to personal storage), 1 exposed test server |

Two lessons hide in those numbers. First, **each step throws away almost everything** — about 1 alert per 750,000 events, and about 1 incident per 2,800 alerts — so every filter has to be good. Second, **every filter can fail both ways**: a rule that is too sensitive floods the queue (false positives), and a rule that is too strict, or a log you never collected, lets an incident slip through as an un-alerted event (false negatives). Those two failure modes are the subject of the detection-fidelity and alert-tuning sections later in the track.

### Worked example: one story from event to incident { #story }

Follow a single thread at Corvel through all three stages.

**1. Events.** The remote desktop gateway `RDG-01` is reachable from the internet. Overnight, its Security log records many lines like this (shown as key fields):

```text
EventID: 4625   TimeCreated: 2026-12-02T02:14:07Z   Computer: RDG-01.corvel.example
TargetUserName: s.whitlock   TargetDomainName: CORVEL
Status: 0xC000006D   SubStatus: 0xC000006A
LogonType: 10   IpAddress: 203.0.113.58   IpPort: 0
```

Line by line:

- **`EventID: 4625`** — "An account failed to log on". Windows writes it on the machine that tried to authenticate the user, every time a logon fails. Attackers care because guessing passwords produces 4625s, and defenders use them to spot brute-force and password-spraying attacks.
- **`TargetUserName: s.whitlock`** — the account someone tried to log on as.
- **`Status` / `SubStatus`** — why it failed. `0xC000006A` means "the user name is correct but the password is wrong"; `0xC0000064` would mean "no such user". A stream of `0xC000006A` for real user names tells you the attacker already knows valid accounts.
- **`LogonType: 10`** — RemoteInteractive, i.e. a Remote Desktop logon.
- **`IpAddress: 203.0.113.58`** — where the attempt came from: an external address.

On its own, **each of these lines is just an event** — people mistype passwords all day.

**2. Alert.** The SIEM has an analytic rule: "**more than 20 failed logons from one source IP against more than 5 different accounts within 10 minutes**". Between 02:10 and 02:20, `203.0.113.58` produced 212 failures across 37 accounts — so the rule fires and creates **an alert**: "Possible password spraying against RDG-01 from 203.0.113.58". ATT&CK **T1110.003** (Brute Force: Password Spraying) — trying a few common passwords against many accounts, to stay under lockout limits.

The alert is still only a *question*: is this an attack, and did it work? (A misconfigured service trying an old password could also generate failures — though not against 37 different accounts.)

**3. Investigation.** The analyst searches the same source IP for *successful* logons:

```text
EventID: 4624   TimeCreated: 2026-12-02T02:31:55Z   Computer: RDG-01.corvel.example
TargetUserName: k.baptiste   LogonType: 10   IpAddress: 203.0.113.58
AuthenticationPackageName: Negotiate   ElevatedToken: %%1843
```

**4624** is "An account was successfully logged on" — written on the machine being logged on to. `LogonType: 10` again means RDP; `ElevatedToken: %%1843` means "No" (not an elevated token). Attackers care about 4624 because every use of stolen credentials produces one; defenders use it to see **who logged on, where, how and from where**. Here, one of the sprayed accounts succeeded from the attacker's IP: ATT&CK **T1078** (Valid Accounts) and **T1021.001** (Remote Services: Remote Desktop Protocol).

Then the process creation events from that session:

```text
EventID: 4688   TimeCreated: 2026-12-02T02:33:10Z   Computer: RDG-01.corvel.example
SubjectUserName: k.baptiste   NewProcessName: C:\Windows\System32\whoami.exe
CommandLine: whoami /groups              ParentProcessName: C:\Windows\System32\cmd.exe

EventID: 4688   TimeCreated: 2026-12-02T02:33:41Z
SubjectUserName: k.baptiste   NewProcessName: C:\Windows\System32\net.exe
CommandLine: net group "Domain Admins" /domain
```

**4688** is "A new process has been created"; with command-line auditing enabled it records the full command. Attackers can't avoid it, because whatever they do must run as a process. Here a payroll clerk's account, at 2:33 a.m., from an external IP, runs `whoami /groups` (**T1033**, System Owner/User Discovery) and lists the Domain Admins group (**T1069.002**, Permission Groups Discovery: Domain Groups) — classic first steps of an intruder working out where they are and whom to target next.

**4. Incident.** Policy has been violated: an unauthorised party is logged on with a staff member's credentials (confidentiality and integrity at risk). The analyst **declares an incident**, opens a case in the incident management system and moves to containment: disable the account and reset its password, end the session, block the IP, check every other account that the spray targeted for successful logons, and look for anything the intruder did after 02:33.

Notice what changed at each step: the **same kind of log** (Windows Security events) was an event, then part of an alert, then evidence in an incident. The difference is not the log — it is **what we know about it**.

## Event collection { #event-collection }

Most logs you collect are **events**: records that something happened, with no built-in judgement about whether it was bad. Here are five ordinary ones from Corvel, each read field by field.

**Sysmon event 3 — network connection (Windows endpoint):**

```text
Network connection detected:
UtcTime: 2026-12-02 16:16:16.054
ProcessId: 8012
Image: C:\Users\m.oduya\AppData\Local\Programs\chatapp\chatapp.exe
User: CORVEL\m.oduya
Protocol: tcp
SourceIp: 10.10.14.61
SourceHostname: WS-OPS-061.corvel.example
SourcePort: 60201
DestinationIp: 198.51.100.120
DestinationPort: 443
DestinationPortName: https
```

Sysmon event 3 fires when a process makes a network connection (if the Sysmon configuration includes it). `Image` is the program, `User` the account running it, `SourceIp`/`SourcePort` the local end, `DestinationIp`/`DestinationPort` the remote end. Here a chat application makes an HTTPS connection — completely normal. The value is that if a *strange* program ever makes a connection, the same event tells you which one.

**Linux authentication (`/var/log/auth.log`):**

```text
Dec  2 08:54:56 web-lnx-03 CRON[16355]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
```

Timestamp; host `web-lnx-03`; the program and process ID (`CRON[16355]`); the authentication module (`pam_unix`) and the service using it (`cron:session`); the message — a session was opened for `root`. This is the cron scheduler starting a scheduled job as root, which happens every few minutes on most servers.

**Squid proxy (`access.log`, native format):**

```text
1796228096.315    315 10.10.14.61 TCP_MISS/301 412 GET http://www.news-portal.example/story/4471 - HIER_DIRECT/198.51.100.20 text/html
```

Fields in order: Unix timestamp with milliseconds; elapsed time (315 ms); client IP; cache result and HTTP status (`TCP_MISS` = not in cache, `301` = moved permanently); bytes sent to the client (412); method (`GET`); URL; user name (`-` = not authenticated); how it was fetched (`HIER_DIRECT` = straight from the origin server) and that server's IP; content type. Someone read a news story.

**Apache web server (`access.log`, combined format):**

```text
198.51.100.77 - - [02/Dec/2026:02:35:54 +0000] "GET / HTTP/1.1" 200 34374 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
```

Client IP; two dashes for the old `identd` identity and the authenticated user (neither used); time with time-zone offset; the request line (method, path, protocol); status `200` (OK); response size in bytes; the `Referer` (`-` = none); the `User-Agent` (a Firefox browser on Windows). A visitor loaded the home page.

**BIND DNS server (query log):**

```text
02-Dec-2026 15:12:28.104 queries: info: client @0x7f3a2c 10.10.14.61#38595 (portal.corvel.example): query: portal.corvel.example IN A +E(0)K (10.20.0.53)
```

Time; log category (`queries`) and severity (`info`); the client IP and source port (`10.10.14.61#38595`); the name asked about; the class and type (`IN A` = an IPv4 address); flags (`+` = recursion desired, `E(0)` = EDNS version 0 used, `K` = a DNS cookie was sent); and the server address that received the query. A workstation looked up the intranet portal.

None of these five is interesting by itself. They become interesting **once they are centralised and processed**: parsed into fields, enriched (Is the IP on a threat list? Is this host a server? Has this user ever done this before?), correlated with other logs, and checked against analytic rules. That is the SIEM's job — and it is where some events get **upgraded to alerts**.

## How much should I collect? { #how-much }

If more data helps detection, why not collect everything? Because "collect it all" has three costs:

1. **Money.** Most SIEMs charge by volume ingested or stored, or need hardware that grows with it.
2. **Speed.** Every search has to read more data, so it takes longer — during an incident, that hurts.
3. **Noise.** Default logging settings on many sources produce huge volumes of low-value records. Finding the needle gets harder, slower and more expensive as the haystack grows.

So the goal is to collect **security-relevant** logs — anything that helps you detect or investigate a security issue — and, if you can show a subset gives no value, cut it. In practice, most teams manage to **collect too much of what they don't need and not enough of what they do**. Getting it right needs three kinds of knowledge: how logging works, what is available to collect, and which attacks you are likely to face and what evidence they leave (which comes from threat intelligence). It is a moving target: attacks and logging capabilities keep changing.

### Worked example: a collection worksheet { #worksheet }

Corvel's SIEM licence allows about 600 GB per day, and it is running at 720 GB. Instead of cutting at random, the SOC lists each big source, its volume, what it is used for, and a decision (cost assumed at an invented $0.90 per GB in the hot search tier, $0.05 per GB in a cheap archive tier):

| Source | GB/day | Security value | Decision |
| --- | --- | --- | --- |
| Windows **5156** (Filtering Platform permitted a connection) from all 4,200 workstations | 165 | Low: says a connection was allowed, but Sysmon 3 already gives the connection *plus the process* for the traffic we care about | **Drop on workstations**, keep on domain controllers |
| Windows **4663** (an attempt was made to access an object) on file servers | 95 | Medium: useful only for sensitive shares | **Keep only for the 6 shares with auditing rules (SACLs) on confidential data** |
| Internal firewall "allow" logs (east-west) | 180 | Medium: needed for investigations, rarely for alerts | **Route to archive tier**; keep NetFlow summaries in hot tier |
| Application debug logs from the transport-planning system | 55 | Low | **Drop**; keep its audit log (2 GB) |
| Windows **4688** with command line | 7 | High: every process start | Keep |
| PowerShell **4104** script block logging | 3 | High: the code that actually ran | Keep |
| Zeek `conn`, `dns`, `http`, `ssl` logs | 70 | High | Keep |
| Proxy logs | 40 | High | Keep |
| EDR alerts and selected telemetry | 25 | High | Keep |
| Microsoft Entra ID sign-in and audit logs | 0 (not collected!) | High: cloud identity is a top attack path | **Add** (about 4 GB) |
| Linux `auditd` on internet-facing servers | 0 (not collected!) | High: command execution on exposed servers | **Add** (about 6 GB) |

What the two Windows "volume traps" are:

- **5156** — "The Windows Filtering Platform has permitted a connection". Written for every allowed network connection when "Filtering Platform Connection" auditing is on. It shows source, destination, ports and the application, which sounds great, but on a busy workstation it can be tens of thousands of events per hour. Attackers rarely worry about it, because defenders who turn it on usually can't afford to keep it.
- **4663** — "An attempt was made to access an object". Written when someone accesses a file, folder or registry key that has an auditing rule (a SACL) on it. It is valuable for tracking who read the payroll folder — and drowns you if auditing is applied to whole drives.

Result: hot-tier volume drops from 720 to about 335 GB per day, the archive tier holds 180 GB per day cheaply, and two **high-value sources that were missing** are added. The lesson is not "collect less"; it is **"collect deliberately"**: cut what has no detection or investigation value, move bulky-but-useful data to cheaper storage, and fill the gaps that matter.

**[Supplement]** Before dropping a source, check two things: whether any analytic rule or dashboard uses it (search your rule set for its index or event code), and whether investigations in the last 6–12 months needed it (search your case notes). "Nobody alerts on it" is not the same as "nobody needs it".

## Event log flow { #event-log-flow }

Here is how an ordinary event travels:

```text
 Network events (Zeek, firewall, proxy, DNS)  --\
                                                  >-->  SIEM  --> [ enrichment + analytic rules ] --> ALERT --> triage queue --> incident management system
 Endpoint events (Windows, Sysmon, Linux, EDR) --/       (parse, normalise, store, search)
```

1. **Something happens** on an endpoint or crosses the network, and a tool records it as a log.
2. The log is **collected and centralised** (agents, syslog, collectors, API connectors) into the SIEM.
3. The SIEM **parses** it into fields, **normalises** the field names, and **enriches** it — adds context such as asset owner and criticality, user department, geolocation of an IP, threat-intelligence matches.
4. **Analytic rules** — conditions of interest written by the detection team — run over the stream (or on a schedule). Most events match nothing and are simply stored for searching.
5. When an event (or a pattern of events) matches, the SIEM **raises an alert**: the matching log, plus the extra information that made it look suspicious (which rule, which threat-intel entry, which threshold), is sent to a **triage queue**.
6. An analyst inspects it and, if it is real, sends it on to the **incident management system** as a case.

## Alert collection: logs that are already alerts { #alert-collection }

Keep two things separate in your head: **the log** and **what the log represents**. Many logs represent events — but logs from **security appliances** such as an IDS, an EDR or a firewall's threat-prevention engine often represent **alerts**: the tool has *already* matched the traffic or file against its list of known-bad activity.

**A Suricata alert in `fast.log` (the one-line format Snort also uses):**

```text
12/02/2026-06:22:52.879193  [**] [1:1000123:2] LOCAL MALWARE Fake browser update payload request [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 10.10.14.61:51046 -> 203.0.113.47:80
```

- `12/02/2026-06:22:52.879193` — when the packet was seen (month/day/year, microseconds).
- `[1:1000123:2]` — **generator ID : signature ID : revision**. Generator 1 is the normal rule engine; `1000123` is the rule's unique number (numbers from 1,000,000 up are reserved for locally written rules); `2` means the rule's second version.
- `LOCAL MALWARE Fake browser update payload request` — the rule's message: what its author says it detects. Public rule sets use prefixes such as `ET MALWARE` or `ET POLICY` to group rules.
- `[Classification: A Network Trojan was detected]` and `[Priority: 1]` — the rule's category and its priority (1 is the most severe).
- `{TCP} 10.10.14.61:51046 -> 203.0.113.47:80` — protocol, source IP and port, destination IP and port. The internal host `10.10.14.61` made the request.

**The same alert as Suricata EVE JSON** — the format most SOCs send to the SIEM, because it carries much more context:

```json
{"timestamp":"2026-12-02T06:22:52.879193+0000","flow_id":1499012873345612,"in_iface":"ens5",
 "event_type":"alert","src_ip":"10.10.14.61","src_port":51046,"dest_ip":"203.0.113.47","dest_port":80,"proto":"TCP",
 "alert":{"action":"allowed","gid":1,"signature_id":1000123,"rev":2,
          "signature":"LOCAL MALWARE Fake browser update payload request",
          "category":"A Network Trojan was detected","severity":1},
 "http":{"hostname":"update-check.velvet-cdn.example","url":"/chrome/update.zip",
         "http_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64)","http_method":"GET"}}
```

New pieces: `flow_id` (links this alert to the matching `flow` and `http` records for the same connection), `in_iface` (the sensor interface that saw it), `event_type: alert` (EVE also writes `dns`, `http`, `tls`, `flow` and other non-alert events to the same file), `alert.action: allowed` (an IDS only watches; an IPS that blocked it would say `blocked`), and the `http` block with the host name and URL — the "why" behind the rule match. ATT&CK for what the rule suspects: **T1189** (Drive-by Compromise) leading to **T1204.002** (User Execution: Malicious File) if the user runs the "update".

**A next-generation firewall threat log (simplified key=value form):**

```text
Dec  2 09:50:48 fw-edge-01 type=THREAT subtype=url src=10.10.22.40 dst=198.51.100.84 dport=80 user=CORVEL\j.ferreira app=web-browsing action=block-url url="get-update.velvet-cdn.example/install/ws.zip" category=malware severity=informational direction=client-to-server
```

`type=THREAT subtype=url` — this record came from the firewall's URL-filtering engine, not from its ordinary traffic log; `src`/`dst`/`dport` — who connected where; `user` — the firewall knows the user (via its directory integration); `app=web-browsing` — the application it identified; `action=block-url` — the firewall **blocked** it; `url` and `category=malware` — the URL matched the vendor's malware category. Note `severity=informational`: the vendor rates a successful block as low severity — but your triage still wants to know *why* `10.10.22.40` was trying to download a zip from a malware site.

Both event logs and alert logs go to the SIEM, but they need different handling, because alert logs have **already** been matched against a list of malicious activity. A SOC must decide: Do analysts triage these alerts in the IDS's own console first and forward only the confirmed ones? Send every alert log straight to the SIEM? Push some directly into a ticketing system to start a response? There are several valid answers, discussed below.

## Alert triage { #alert-triage }

Every generated alert — from the SIEM's own rules or from a security tool — ends up in **a queue for triage**. A typical triage view lists recently fired alerts with how many times each fired, where it came from, its assessed severity and more:

```text
 Status   Count  Severity  Rule / alert name                                     Source        First seen   Last seen
 NEW        212  high      Possible password spraying against RDG-01              SIEM rule     02:10        02:20
 NEW          1  critical  Credential dumping tool detected on SRV-FS-02          EDR           03:47        03:47
 NEW         58  medium    LOCAL MALWARE Fake browser update payload request      Suricata      06:22        08:41
 NEW          9  low       ET POLICY curl User-Agent outbound                     Suricata      05:02        09:15
 NEW          3  medium    Login from new country for c.marsh                     SIEM rule     07:12        07:19
 NEW          1  info      URL blocked: malware category (10.10.22.40)            Firewall      09:50        09:50
```

A good queue does more than list: it **helps the analyst see the most important situation first**, so they can always pick up and work the highest-priority item. Three keys make triage succeed:

- **Prioritisation** — the queue (and the analyst) must rank alerts by how dangerous they are, not by arrival order.
- **Context** — the information needed to judge each alert (asset, user, history, related alerts) must be at hand, not five consoles away.
- **Speed** — the time from "alert fired" to "a human looked at it" must be short, especially for the alerts that matter.

Some SOCs centralise every alert into a single queue; others run several queues that must each be worked.

## What successful triage looks like { #successful-triage }

Treat triage as a small system with an input, an output and a goal:

- **Input:** alerts from all sources.
- **Output:** ranked alerts — the highest-priority item on top.
- **Goal:** make the most important alerts, or the most dangerous attacks (on high-priority systems, data and users), easy to identify — and keep the queue at a manageable size.

This is where a typical SOC analyst's job begins. The analyst sorts through all the possibly malicious activity that was detected and decides which is most pressing **right now**. The decision usually rests on:

1. **How far the attack may already have progressed** — a successful logon after a spray is further along than the spray; data leaving is further along than a phishing email arriving.
2. **How critical the system under attack is** — a domain controller or payroll server outranks a kiosk.
3. **How privileged the account involved is** — an administrator's account outranks a guest's.
4. **Whether it looks unique or targeted** — a one-off, hand-crafted attack outranks a scan that hits everyone on the internet.

Effective analysts rank using their knowledge of how attacks typically progress, where an attacker might go next in *their* environment, and the tactics, techniques and procedures (TTPs) attackers use. Once the alerts are ranked, the top one is picked for investigation and validation.

### Worked example: ranking the queue above { #ranking }

Corvel's SIEM adds a simple priority score to help (pseudo-logic, not a real product's language):

```text
priority = rule_severity            # info 0, low 1, medium 2, high 3, critical 4
         + asset_criticality        # 0 workstation/kiosk, 1 server, 2 crown jewel (DC, payroll, file server with confidential data)
         + account_privilege        # 0 none/standard, 1 privileged, 2 domain/global admin
         + progression_bonus        # +2 if a related alert shows success (logon, execution, exfiltration)
         + uniqueness_bonus         # +1 if the rule has fired fewer than 3 times this month across the estate
```

Applied to the six alerts (with what the SIEM's enrichment knows):

| Alert | Severity | Asset | Account | Progression | Unique | Score | Rank |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Credential dumping on `SRV-FS-02` | 4 | 2 (file server, confidential data) | 1 (service admin) | +2 (tool executed) | +1 | **10** | 1 |
| Password spraying against `RDG-01` | 3 | 1 | 0 | +2 (a 4624 success from the same IP) | 0 | **6** | 2 |
| Fake browser update (58 hits) | 2 | 0 | 0 | 0 (no download completed yet) | +1 | **3** | 3 |
| Login from new country for `c.marsh` | 2 | 0 | 0 | 0 | 0 | **2** | 4 |
| curl User-Agent outbound | 1 | 1 | 0 | 0 | 0 | **2** | 5 |
| URL blocked: malware category | 0 | 0 | 0 | 0 | +1 | **1** | 6 |

Read the result critically. The credential-dumping alert rightly goes first: a tool that extracts passwords has *already run* on a server holding confidential data. The spraying alert rises from "noise every internet-facing service gets" to second place only because the enrichment linked it to a **successful** logon — the story told earlier. The score is a helper, not a verdict: an analyst who notices that `c.marsh` is the finance director, and that her "new country" logon came minutes after the spray, would move that alert up at once. The alert triage section of the analysis part goes much deeper into ranking.

## Where do you triage? Alert log flow options { #alert-flow-options }

Alerts are generated in **two common places**:

1. **Point-product security tools** — IDS, EDR, email security, firewall threat engines. Each generates its own alerts and usually has its **own console and queue**, where analysts can log in and work alerts directly. These tools *should* also send their alerts to the SIEM for correlation and long-term records — but that is a separate question from **where analysts actually look at and triage them**.
2. **The SIEM itself** — from analytic rules over events. Many failed logons on a Windows host are each just events; the SIEM recognises the pattern and generates the alert, and that alert lives in the SIEM.

```text
   Monitoring tools with their own alert consoles            Events
   (IDS, EDR, email security, NGFW)                             |
         |  security tool alerts                                v
         +-----------------------------------------------> SIEM + analytic rules
                                                              |  SIEM-generated alerts
                                                              v
                                    All alerts (in the SIEM, or further downstream in SOAR / incident management)

   Where do you triage?   1. Each point product separately, plus the SIEM?
                          2. Everything in the SIEM?
                          3. Everything in another tool (SOAR, incident management)?
```

### The two options compared { #options-compared }

| | Option 1: triage in each point product's console | Option 2: one master queue (SIEM, SOAR or incident management) |
| --- | --- | --- |
| **Analysis interface** | Purpose-built: e.g. a packet-capture tool shows packet contents and extracts files; an EDR shows the process tree | Generic: the SIEM can't show packets or a process tree the same way |
| **Seeing priorities** | Hard: four queues to keep in your head; you can't easily tell which of them holds the most dangerous item | Easy: one place to compare and rank everything |
| **Context** | Only what that tool knows | Everything the SIEM knows: other data sources, asset and user enrichment, threat intel |
| **Fidelity** | Each tool's alert stands alone | Alerts can be **combined** into one higher-fidelity alert (an IDS hit + an endpoint event + a threat-intel match on the same host) |
| **Automation** | Per-tool, if at all | Alerts pushed into a SOAR platform can trigger automated enrichment and response |
| **Main downside** | Several queues; priorities get missed | No custom interface for each alert type |

Most teams choose **option 2**, for two reasons: a **single place to judge priorities** (which is the whole point of triage), and **context and fidelity** — the SIEM can join what the IDS said with what the endpoint recorded and turn two medium alerts into one high-fidelity one. The downside — losing each tool's specialised interface — is usually solved with a **deep link**: every alert in the master queue carries a link that opens the same alert in the point product's console, so pivoting when you need packets or a process tree is one click.

### Worked example: correlation in the master queue { #correlation }

At 06:22 Suricata raised "Fake browser update payload request" for `10.10.14.61`. Alone, it's a medium-severity network alert: did the user actually download and run anything? In the SIEM, a correlation rule joins it with endpoint events from the same host within 15 minutes:

```text
06:22:52  Suricata alert     10.10.14.61 -> update-check.velvet-cdn.example /chrome/update.zip
06:23:30  Sysmon 11          WS-OPS-061  C:\Users\m.oduya\Downloads\update.zip created by chrome.exe
06:24:02  Sysmon 1 / 4688    WS-OPS-061  wscript.exe "C:\Users\m.oduya\Downloads\update\Update.js"   parent: explorer.exe
06:24:05  Sysmon 3           WS-OPS-061  wscript.exe -> 203.0.113.47:443
```

The combined alert reads: "**Network IDS hit followed by script execution from a download and an outbound connection by `wscript.exe`**". Sysmon 11 ("File created") shows the zip landing in `Downloads`; Sysmon 1 / event 4688 (process creation) shows the Windows Script Host running a JavaScript file from the unpacked zip — a common fake-update technique, ATT&CK **T1059.007** (Command and Scripting Interpreter: JavaScript) after **T1204.002** (User Execution); Sysmon 3 shows the script itself talking to the internet. Neither the IDS console nor the EDR console alone tells this story as quickly. That is the argument for the master queue — with deep links back to Suricata (for the packets) and to the EDR (for the full process tree).

**[Supplement]** Whichever option you choose, write it down. A real failure pattern: the SOC decides to triage "everything in the SIEM", but one tool's alerts are never forwarded (a broken integration, or a new product nobody connected), and its console fills up unseen for months. Add a check: for every security tool, confirm that its alert count in its own console matches the count arriving in your queue.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The event → alert → incident funnel is still the backbone of SOC work, and the definitions still hold: events are observable occurrences, alerts are the subset flagged for attention, incidents are confirmed (or imminent) policy violations that a human decides on. "Collect security-relevant data deliberately" is still the right rule, and it matters more as data volumes and SIEM costs grow. The SIEM is still where events become alerts through parsing, enrichment and analytic rules; security tools still produce alerts of their own; and most SOCs still choose one master queue with deep links back to each tool. Prioritisation, context and speed are still the keys to triage.

!!! info "[Changed] What has changed"
    - **NIST replaced its incident-handling guide.** SP 800-61 Revision 3 (April 2025) supersedes the 2012 Revision 2 and is now a CSF 2.0 Community Profile: it describes incident response through the six CSF 2.0 Functions (Govern, Identify, Protect, Detect, Respond, Recover) and maps the old four-phase life cycle onto them. It still defines an event as any observable occurrence involving computing assets, focuses on *adverse* events (those with a negative consequence), and takes its incident definition from US federal law (FISMA): an occurrence that actually or imminently jeopardises the confidentiality, integrity or availability of information or systems, or a violation or imminent threat of violation of law, security policies or acceptable-use policies. The idea of this page is unchanged; the wording is broader.
    - **Vendors' "incident" often means "correlated alerts".** In Microsoft Defender XDR and Microsoft Sentinel, an "incident" is a container that groups related alerts for investigation — created automatically, before anyone has confirmed anything. Other XDR and SIEM products do the same with "cases" or "attack stories". In your reports, keep a separate status (for example "confirmed incident") rather than counting the product's incidents.
    - **Tiered storage made "how much to collect" more nuanced.** Most SIEMs now offer a cheap archive or data-lake tier next to the expensive hot search tier (for example Microsoft's Sentinel data lake), and security data pipeline tools filter and route data before ingestion. The decision is now "which tier", not just "keep or drop".
    - **Open-source triage platforms moved on.** Security Onion 3.0 (released March 2026) brought a new interface, moved full packet capture into Suricata (replacing Stenographer) and runs only on Oracle Linux 9; version 2.4 reached end of life on 1 October 2026. Its Alerts and Detections views remain a good free place to practise exactly the queue described here.
    - **MITRE ATT&CK reorganised a tactic.** Version 19 (April 2026) split Defense Evasion into two tactics, **Stealth** and **Defense Impairment**, and replaced some technique IDs (for example Impair Defenses T1562 was revoked in favour of new techniques such as T1685, Disable or Modify Tools). The current release is v20 (October 2026). If your alerts or rules carry ATT&CK tags, check them against the current version. The techniques used on this page (T1110.003, T1078, T1021.001, T1033, T1069.002, T1189, T1204.002, T1059.007) are not affected.
    - **AI triage agents arrived in the queue.** Many SIEM, XDR and SOAR products now offer AI assistants or "agents" that summarise, enrich and propose a verdict for alerts. Gartner's 2026 guidance predicts that by 2028 70% of large SOCs will pilot AI agents for tier 1 and tier 2 work, but that only about 15% will see measurable improvement without structured evaluation.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't count alerts, or vendor "incidents", as incidents** in metrics or reports. Count confirmed incidents separately; otherwise your numbers mislead management and can trigger (or miss) legal reporting duties.
    - **Don't "collect it all" — and don't cut blindly either.** Check rules, dashboards and past investigations before dropping a source, and look for high-value sources that are missing (cloud identity logs are the classic gap).
    - **Don't leave a point-product console as an unwatched second queue.** If you triage centrally, verify that every tool's alerts actually arrive.
    - **Don't treat a vendor's severity as your priority.** A blocked download rated "informational" can be the first sign of a compromised host; rank by asset, account, progression and uniqueness.
    - **Don't accept an AI triage verdict without the evidence behind it.** Use AI to collect context and draft the summary, but keep a human decision — and sampling of closed alerts — for what gets declared, or dismissed, as an incident.

## Practice questions { #quiz }

### Question 1

Classify each item as an event, an alert or an incident, and say why: (a) a 4624 logon by `j.ferreira` at 09:01 on her own laptop; (b) a SIEM rule firing for "10 failed logons for one account in 2 minutes"; (c) an analyst confirming that ransomware encrypted a file share; (d) an EDR product's "Incident #4471: 3 related alerts on WS-OPS-061" that nobody has opened yet.

??? success "Answer and explanation"
    (a) **Event** — an observable occurrence with nothing to suggest it is unwanted; it is recorded and searchable, nothing more. (b) **Alert** — a rule flagged events that *may* be unwanted (brute force, or just a user with Caps Lock on); it needs triage. (c) **Incident** — a confirmed violation affecting availability (and possibly confidentiality, if data was stolen first); it goes to the incident management system. (d) Still an **alert** (or a group of alerts) in this page's terms, even though the product calls it an "incident": nobody has verified that anything malicious happened. Translate the tool's vocabulary into the three definitions; it becomes an incident only after an analyst confirms it.

### Question 2

Your SIEM is over its licence. A colleague proposes switching off Windows 4688 on workstations "because it's the biggest Windows source". Using the collection worksheet approach, what would you check, and what would you propose instead?

??? success "Answer and explanation"
    First check the facts: 4688 with command line is usually *not* the biggest source — 5156 (Filtering Platform permitted a connection) and broad 4663 object-access auditing are the classic volume traps, along with firewall allow logs and debug logs. Measure GB/day per source and event ID. Then check value: 4688 records every process start with its command line, which most endpoint detections and nearly every investigation depend on (attackers cannot run anything without creating a process), so dropping it would blind you. Check which rules and dashboards use each candidate source and whether recent cases needed it. Propose instead: drop 5156 on workstations (Sysmon 3 gives connections with the process), limit 4663 to SACLs on sensitive folders, move bulky-but-useful data such as internal firewall allows to a cheaper archive tier, drop debug logs — and use part of the savings to add missing high-value sources such as cloud identity sign-in logs.

### Question 3

Your SOC triages IDS alerts in the IDS console, EDR alerts in the EDR console and SIEM alerts in the SIEM. Give two problems this causes, using the "fake browser update" example, and describe the setup you would recommend.

??? success "Answer and explanation"
    Problems: (1) **Priorities are hard to see** — with three queues, nobody can easily tell which holds the most dangerous item; the analyst watching the IDS queue sees a medium alert while a critical EDR alert waits in another console. (2) **Context and fidelity are lost** — the IDS alert ("fake update request") and the endpoint events (zip created, `wscript.exe` running `Update.js`, outbound connection) live in different consoles, so nobody joins them into the single high-fidelity story "download → script execution → command-and-control". There is also the risk that one console goes unwatched. Recommendation: forward every tool's alerts into one master queue (the SIEM, or a SOAR or incident-management platform fed by it), correlate them there with endpoint, network and identity data and enrichment, rank them in one place, and add a deep link on each alert back to the originating console for packet or process-tree detail. Check regularly that each tool's alert counts match what arrives in the queue.

## Related { #related }

- [Signature and anomaly alerts](signatures-anomalies-workflow.md) — the next page: the two types of alert and the workflow around them
- [Events, Alerts and Incidents — section overview](index.md)
- [Network vs endpoint data and centralising it](../defensible-network/data-sources-centralisation.md) — the previous section: how data reaches the SIEM
- [Logon events](../important-events/logins.md) — 4624, 4625 and logon types in depth
- [Process creation events](../important-events/process-creation.md) — 4688 and Sysmon 1
- [Firewall and object access events](../important-events/firewall-object-access.md) — 5156 and 4663
- [Log enrichment, normalisation and storage](../log-pipeline/enrichment-normalization-storage.md) — what the SIEM does to each event
- [Triage and defining "dangerous"](../alert-triage/defining-dangerous.md) — ranking alerts in depth
- [Prioritising alerts](../alert-triage/prioritising-alerts.md) — IDS queues and what can wait
- [Log enrichment for detection](../detection-fidelity/log-enrichment.md) — turning low-fidelity alerts into high-fidelity ones
- [Alert volume strategy](../alert-tuning/alert-volume-strategy.md) — keeping the queue a manageable size
