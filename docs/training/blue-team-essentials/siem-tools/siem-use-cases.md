---
title: "SIEM and Use Cases — What a SIEM Does, the Features That Matter, Choosing a Product, and Writing, Testing and Tracking Use Cases"
tags:
  - training
  - blue-team
  - soc
  - siem
  - detection-engineering
  - use-cases
---

# SIEM and Use Cases — What a SIEM Does, the Features That Matter, Choosing a Product, and Writing, Testing and Tracking Use Cases { #siem-use-cases }

!!! abstract "What this page covers"
    The last two sections gave the SOC a home for its cases (the incident management system) and a home for its intelligence (the threat intelligence platform). This section covers the two remaining core tools: the **SIEM**, the central store for every log and the main place a SOC searches, alerts and reports, and **automation**, usually through a SOAR platform. This page is about the SIEM. It starts with the **SIEM's job** as a system — logs in; aggregation, parsing, filtering, enrichment and indexing inside; search results, visualisations, alerts and reports out — and follows **one firewall log line through every stage**, field by field. Then the **features that matter**, which ones decide whether analysts are happy with a SIEM for years, and how to **test them in a trial** instead of trusting a datasheet; the **SIEM product landscape** and a weighted **proof-of-value scorecard**. The second half is about **use cases**: what a use case is (and why "10 failed logons → alert" is only one part of one), the **five steps to craft and test** a new use case, walked through completely for "member added to a privileged group" — Windows events **4728**, **4732** and **4756** explained, a safe lab simulation, a Sigma rule read line by line, a 30-day back-test with false-positive analysis — then **periodic re-testing** (manual, purple team, continuous validation) with a re-test log that catches a silently broken rule, the **documentation fields** of a use case filled in for the example, and the **use case database** that lets you answer coverage questions. The 2026 view covers SIEM market consolidation, cloud-native and data-lake SIEMs, AI agents, detection-as-code, exposure validation and ATT&CK v19/v20.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Harbourline Logistics), hostnames, accounts, group membership changes, ticket numbers, IP addresses (documentation and private ranges), rule IDs, counts, scores and all figures are invented for illustration. Products are named only to describe the market; no endorsement is implied.

## The 8 key points { #key-points }

1. A **SIEM** (Security Information and Event Management) is the SOC's **central log store and analysis engine**. Its duties: **receive** all log data, **parse** it correctly, **filter** what you don't want, **enrich** what you keep, **index** it into a database, and then offer **fast search**, **visualisation and dashboards**, **analytics and correlation for alerting**, and **reports**.
2. Seen as a system, the SIEM's **inputs are logs** (and sometimes flow data) and its **outputs are search results, visualisations, alerts and reports**. Almost all the hard work — and almost all the ways it fails — sits in the middle: parsing, filtering, enrichment and storage.
3. The features that decide long-term happiness are **fast search**, an **easy and expressive query language**, **easy parsing of any log format**, and **flexible alerting**. Also look for good visualisations, a usable interface, enrichment and correlation, an API, documentation and support, a good collection agent, high-throughput ingestion and a modular app system.
4. Choose a SIEM by **hands-on trial with your own data**, not by datasheet: ingest real logs, deploy an agent, write searches, build an alert, and ask vendors what their customers complain about. Features that look identical on paper behave very differently in practice.
5. A **use case** answers "what is the SIEM doing for us?" It is a **documented, actionable output** — an alert, report or dashboard — that includes not just the rule but the **reason** for it, the **expected response**, its **data sources**, and its link to a business, compliance or threat requirement.
6. Crafting a use case takes five steps: **define the condition**, **identify data sources** that can see it, **test that it fires on true positives**, **test against historical data that it doesn't flood you with false positives**, and **document it** in the use case database.
7. Testing is not one-off. Configuration drift, software updates and logging changes silently break rules, so **re-test periodically** — manually, through **purple team** exercises, or continuously with **security validation** tools.
8. A **use case database** (ticketing system, spreadsheet, wiki or a git repository) holds every use case with the same fields. It tells analysts what to do when a rule fires and tells the SOC lead **what is covered** — by which tool, against which ATT&CK techniques, for which requirements — and how analytics have **changed over time**.

## Why this matters in a SOC { #why }

The SIEM is where a SOC analyst spends most of the day. Almost every alert either comes from it or is checked in it; every investigation question ("did any other host talk to this IP?", "when did this user last log on?") is a SIEM search. If you understand what happens to a log between the device that wrote it and the result on your screen, you know when to trust a search and when an empty result just means the data never arrived or was parsed wrongly.

Use cases are how the SOC turns that store of logs into protection. Without them a SIEM is an expensive archive. With badly documented ones, analysts receive alerts they don't understand, close them inconsistently, and nobody can say which attacks the SOC would actually notice. A well-run use case process is the difference between "we have 600 rules" and "we can detect these 140 techniques, each tested last month, and here is what to do when each fires".

## SIEM and automation: the last two core tools { #siem-and-automation }

Picture the SOC's tool set as a workshop. The incident management system is the job board, the threat intelligence platform is the reference library, and the **SIEM is the workbench where all the material arrives and is examined**. **Automation** (often a SOAR platform) is the set of power tools that do repetitive jobs faster and the same way every time. This page covers the workbench; the last page of this section covers the power tools.

A SIEM can look like a complicated appliance with hundreds of menus. The way to understand it is to strip it down to its core functions and look at it as a system with inputs, processes and outputs.

## A SIEM's job { #siem-job }

### The systems view { #systems-view }

```text
 Endpoint logs ─┐                                                     ┌─► Search results
 Network logs  ─┼─► Aggregation ─► Parsing ─► Filtering ─► Enrichment ─► Indexing & storage ─┼─► Visualisations & dashboards
 Cloud / SaaS  ─┤                                                     ├─► Alerts
 Flow data     ─┘                                                     └─► Reports
```

Reading it left to right:

- **Inputs.** Logs from endpoints (Windows event logs, Sysmon, Linux auth logs, EDR telemetry), network devices and sensors (firewalls, proxies, DNS servers, Zeek, IDS), cloud and SaaS platforms (identity provider sign-ins, cloud audit trails), and, if the SIEM supports it, flow data such as NetFlow/IPFIX.
- **Aggregation.** Everything is received in one place — over syslog, from agents, through cloud APIs or from a message queue. This is where logs from hundreds of sources and formats meet.
- **Parsing.** Each raw line is split into named fields (`source.ip`, `destination.port`, `user.name`...). A log that is not parsed can only be searched as a blob of text; a log parsed wrongly is worse, because searches on its fields return wrong answers with confidence.
- **Filtering.** Events you have decided you don't need (debug noise, health checks, duplicates) are dropped or routed to cheaper storage. Filtering saves money and speeds up search, but anything dropped here is gone for every future investigation, so filter deliberately.
- **Enrichment.** Context is added to each event: the asset owner and criticality for an IP, the department for a user, GeoIP and ASN for an external address, a threat-intel match for a domain.
- **Indexing and storage.** Events are written into a database built for fast search over time ranges, usually with hot, warm and cold tiers so recent data is fast and old data is cheap.
- **Outputs.** Analysts **search**; the SOC builds **visualisations and dashboards**; the analytics engine raises **alerts** when events match rules or correlations; and **reports** go to stakeholders on a schedule.

The inputs and outputs are what people see. The processes in the middle are where the engineering effort — and most of the failures — live.

### One log line through every stage { #log-walkthrough }

Here is a firewall at Harbourline Logistics sending one syslog line. Follow it through.

**1. Raw input (aggregation).** The SIEM's collector receives this over syslog:

```text
<134>Nov 18 02:14:07 fw-edge-01 action=allow proto=tcp src=10.20.4.37 spt=51522 dst=203.0.113.80 dpt=443 bytes_out=48211904 bytes_in=21877 rule=Outbound-Web
```

- `<134>` — the syslog priority: facility 16 (local0) × 8 + severity 6 (informational). Most analysts never need it, but it tells you this is a routine information message.
- `Nov 18 02:14:07` — the device's own timestamp. Note: no year and no time zone. The SIEM must decide both, which is a classic source of events landing at the wrong time.
- `fw-edge-01` — the reporting device.
- The rest is a list of `key=value` pairs: the action, protocol, source IP and port, destination IP and port, bytes sent out and in, and the firewall rule that matched.

**2. Parsing.** The parser turns it into a structured document (shown in a common schema, Elastic Common Schema style):

```json
{
  "@timestamp": "2026-11-18T02:14:07.000Z",
  "observer.name": "fw-edge-01",
  "event.action": "allow",
  "network.transport": "tcp",
  "source.ip": "10.20.4.37",
  "source.port": 51522,
  "destination.ip": "203.0.113.80",
  "destination.port": 443,
  "source.bytes": 48211904,
  "destination.bytes": 21877,
  "rule.name": "Outbound-Web"
}
```

- `@timestamp` — now a full date and time in UTC. The parser added the year and converted the time zone; if the firewall's clock is set to local time and nobody told the parser, every event from it is shifted by hours.
- `source.bytes` — 48,211,904 bytes (about 46 MB) sent **out** in one connection, while only about 21 KB came back. Being a number, not text, is what later lets you search `source.bytes > 10000000`.

**3. Filtering.** Harbourline's filter drops firewall `allow` events to its own update servers and keeps everything else. This event goes to an external address, so it is kept.

**4. Enrichment.** Lookups add context:

```json
{
  "source.ip": "10.20.4.37",
  "host.name": "fin-ws-022",
  "user.name": "k.osei",
  "host.department": "Finance",
  "host.criticality": "medium",
  "destination.ip": "203.0.113.80",
  "destination.as.organization.name": "Example Hosting Ltd",
  "destination.geo.country_iso_code": "NL",
  "threat.indicator.matched": false
}
```

- `host.name`, `user.name` — from DHCP and logon data: which machine had 10.20.4.37 at 02:14, and who was logged on. Without this, an analyst would have to correlate by hand.
- `destination.as.organization.name` and `destination.geo.country_iso_code` — who owns the destination network and where it is.
- `threat.indicator.matched: false` — the destination is not in the TIP. Absence of a match is not evidence of innocence; it just means nobody has reported it.

**5. Indexing.** The enriched document is written to the hot tier of a firewall index for the day, so it can be searched within seconds.

**6. Outputs.** The same event now serves all four outputs:

- **Search.** An analyst hunting for large uploads finds it with a query on `source.bytes`.
- **Visualisation.** It adds a spike to the "outbound bytes per host" dashboard.
- **Alert.** A use case "more than 25 MB uploaded to a single external destination outside business hours by a workstation" matches: it is 02:14, the host is a workstation, 46 MB went out. An alert is raised (this maps to ATT&CK **T1048** Exfiltration Over Alternative Protocol or **T1567** Exfiltration Over Web Service, depending on what the destination turns out to be).
- **Report.** It is counted in the monthly "data leaving the network" report.

The lesson: an analyst who sees the alert is relying on every stage. If the parser had stored `bytes_out` as text, the threshold would never match. If the time zone were wrong, "outside business hours" would be wrong. If DHCP enrichment were missing, the alert would say only `10.20.4.37`. When a search or alert looks odd, ask which stage could have changed the data.

## The features that matter { #features }

Many SIEMs are on the market, and some are much more pleasant to live with than others. Here is what to look for, with why each matters and how to test it during a trial.

| Feature | Why it matters | How to test it in a trial |
| --- | --- | --- |
| **Fast search** | Investigations are dozens of searches in a row; waiting minutes for each kills momentum | Search 30 days of your busiest source for one IP; time it |
| **Easy, expressive query language** | Every analyst writes queries every day; a clumsy language means fewer questions get asked | Have a junior analyst write five typical hunting queries without help |
| **Easy parsing of any format** | New sources arrive constantly; if each needs weeks of parser work, coverage lags | Onboard a custom application log you have never parsed |
| **Flexible alerting** | Real use cases need thresholds, sequences, new-term rules, suppression and grouping | Build a threshold rule with grouping and suppression; build a sequence rule |
| Multiple visualisation types | Dashboards and patterns (spikes, rare values) are seen, not read | Build a top-talkers chart and a timeline in under 15 minutes |
| A well-designed interface | Analysts click thousands of times a day | Watch analysts pivot from an alert to raw events and back |
| Enrichment and correlation | Context in the event saves lookups in every investigation | Add an asset-owner lookup and a GeoIP enrichment |
| API for integration | SOAR, ticketing and TIP integration depend on it | Run a search and fetch results through the API |
| Documentation and vendor support | You will hit edge cases | Raise a real support question during the trial |
| High-performance collection agent | Agents run on every endpoint; a heavy one is resisted by system owners | Measure CPU and memory on a busy server |
| Multi-format compatibility | JSON, syslog, CSV, XML, key-value, Windows XML | Feed one of each |
| High-throughput ingestion and indexing | Peak volume (incidents, patch day) is when you need the data most | Replay a burst at three times normal volume; check lag |
| Frequent updates and modular apps | New sources, parsers and content without waiting for a major release | Check the content and integration catalogue and release history |

The first four rows are the ones that most decide whether a team is still happy after three years. In short: you should be able to get logs in from anything, define parsing without pain, and then search, visualise and alert on the result quickly and flexibly.

## SIEM products and how to choose { #products }

The market has three broad kinds of product. **Long-established SIEMs** — Splunk, IBM QRadar, LogRhythm, ArcSight and others — have been around for many years. **Cloud-native SIEMs** such as Microsoft Sentinel and Google Security Operations run only as a service. And **open-source and search-engine-based platforms** — the Elastic Stack (Elastic Security), OpenSearch, Wazuh, Graylog — range from do-it-yourself to fully supported commercial offerings. Alongside these are many smaller and niche products aimed at managed security providers and small and mid-size businesses. The 2026 view below covers how much this landscape has changed through acquisitions since these categories were first drawn.

How to choose: get **hands-on use with your own data**. Ingest your logs, install the agent, write your searches, build a sample alert and a dashboard. On paper, products list the same features; in practice the implementation can be completely different — the devil is in the details. Treat vendor promises with healthy scepticism: vendors rarely volunteer weak points, so ask directly how they compare with competitors, and what their current customers complain about or wish worked better. Ask to speak to a reference customer of your size.

### A worked proof-of-value scorecard { #scorecard }

Harbourline trialled three products for four weeks with the same data. Each criterion is weighted by importance (1–5) and scored by the analysts (1–5). Weighted score = weight × score.

| Criterion | Weight | Product A | Product B | Product C |
| --- | --- | --- | --- | --- |
| Search speed on 30 days of firewall data | 5 | 4 (20) | 5 (25) | 3 (15) |
| Query language usability (junior analyst test) | 5 | 3 (15) | 4 (20) | 4 (20) |
| Parsing a new custom log | 4 | 2 (8) | 4 (16) | 4 (16) |
| Alerting flexibility (threshold, sequence, suppression) | 5 | 5 (25) | 4 (20) | 3 (15) |
| Agent footprint on busy server | 3 | 4 (12) | 3 (9) | 4 (12) |
| API and SOAR integration | 4 | 4 (16) | 4 (16) | 3 (12) |
| Support response during trial | 2 | 3 (6) | 4 (8) | 2 (4) |
| **Total (max 140)** | | **102** | **114** | **94** |
| Estimated 3-year cost at expected volume | | high | medium | low |

How to read it: Product B wins on weighted score. Product C is cheapest but scored lowest on alerting, which Harbourline weighted at 5 — saving money on a SIEM that can't express your use cases is a false economy. Product A has the best alerting engine but was painful to parse with, which would slow every new data source. The scorecard does not make the decision for you; it makes the trade-offs visible so the decision can be argued about with numbers. **[Supplement]** Always add the **cost model** (per GB ingested, per event, per host, or per compute) and model it at next year's volume, not today's — data volume only grows.

## SIEM use cases { #use-cases }

### What a use case is { #what-is-use-case }

A **use case** answers the question "what is the SIEM doing for us?" It is a **documented, actionable output** the SIEM produces — an alert, a report, a dashboard — for a defined reason. Common examples you will hear named:

- brute-force logon attempted;
- suspicious volume of upload traffic from a user;
- potentially malicious download;
- user added to an administrator group;
- credentials submitted to a phishing site.

Analogy: a fire alarm system. The smoke detector's trigger threshold is the **rule**. The **use case** is the whole design: why there is a detector in this room (a kitchen, so heat detector, not smoke), which sensor feeds it, what happens when it goes off (evacuate, call the brigade), who tests it and when, and which building code requires it. Back in the SOC, the same is true.

### A rule is not a use case { #rule-vs-use-case }

Every SOC has an analytic like "if a failed logon occurs 10 or more times, alert". That rule is only **part** of a use case. Here it is as a bare rule:

```text
event.code:4625  |  count by user.name over 10 minutes  |  alert if count >= 10
```

Windows event **4625** ("An account failed to log on") is written to the Security log of the machine the logon was **attempted against** — a server, a workstation, or a domain controller for logons to the DC itself. (When a domain account's password is checked at the DC on behalf of another machine, the DC also records **4771**, Kerberos pre-authentication failed, or **4776**, NTLM credential validation, so a complete brute-force use case watches those too.) It records the account name, the source workstation and IP, the logon type (3 = network, such as SMB; 10 = remote interactive, RDP) and a status code (`0xC000006A` bad password, `0xC0000064` no such user, `0xC0000234` account locked). Attackers care because guessing passwords (**T1110.001** Password Guessing) and spraying one password across many accounts (**T1110.003** Password Spraying) leave exactly these traces — and defenders care because a spray against 300 accounts with 2 tries each never crosses a "10 per user" threshold.

That last point is why the bare rule is not enough. The **use case** adds what the rule can't say: *why* it exists (detect credential attacks against Internet-facing services and internally), *what it should catch and miss* (per-user guessing yes; spraying needs a second analytic counting distinct users per source), *what the analyst does* (check the source IP, whether any 4624 success followed from the same source, whether the account is privileged), *how to reduce false positives* (exclude a known service account with an expired password after confirming it), and *which requirement it serves*. The analysts who meet the alert at 3 a.m. need all of that.

## Crafting and testing a new use case { #crafting }

Five steps:

1. **Clearly define the condition** you want to identify.
2. **Define the data sources** that can see that condition, and confirm they contain the fields you need.
3. **Test that it matches true positives** — simulate the activity and confirm the analytic fires.
4. **Test that it won't match false positives** — run it against historical data and look at everything it would have raised.
5. **Document** the details in the use case database.

Step 4 is the one teams skip, and it is the one that stops a new rule from exploding the alert queue on its first day.

### Worked example: "member added to a privileged group" { #worked-example }

**Step 1 — Define the condition.** "Alert when any account is added to a group that grants administrative control of the domain or of servers — Domain Admins, Enterprise Admins, Schema Admins, the built-in Administrators group, Backup Operators, Account Operators — unless the change came through the approved identity-management process." Writing the exceptions down now forces the question "what does normal look like?" before you write any logic.

Why attackers do this: once they have a foothold and some credentials, adding an account they control to a privileged group gives them lasting administrative access that survives password resets of the original victim. ATT&CK maps it to **T1098.007** Account Manipulation: Additional Local or Domain Groups (tactics: Persistence and Privilege Escalation).

**Step 2 — Data sources.** Which logs can see a group membership change?

| Source | Event | What it records | Where it fires |
| --- | --- | --- | --- |
| Windows Security | **4728** | A member was added to a security-enabled **global** group (e.g. Domain Admins) | Domain controller that made the change |
| Windows Security | **4732** | A member was added to a security-enabled **local** group (e.g. Administrators on a server; domain-local groups on a DC, including built-in Administrators) | The machine whose local group changed, or the DC |
| Windows Security | **4756** | A member was added to a security-enabled **universal** group (e.g. Enterprise Admins, Schema Admins) | Domain controller |
| Cloud identity audit log | "Add member to role" / "Add member to group" | Role or group changes in the cloud directory | The identity provider's audit log |
| EDR process telemetry | `net.exe group ... /add`, `Add-ADGroupMember` | The command that made the change | The host where the command ran |

The three Windows events are only written if the **Audit Security Group Management** subcategory is enabled (success) on domain controllers and servers — check this before you rely on them. The primary source is the DC Security log; the cloud audit log and EDR command lines are secondary sources that add the "how" and cover cloud-only roles.

**Step 3 — Test on true positives.** In a lab domain (never production), simulate both a domain and a local change:

```bat
net group "Domain Admins" uc-test01 /add /domain
net localgroup Administrators uc-test02 /add
```

- Line 1: `net group` manages domain groups; `"Domain Admins"` is the group (quoted because of the space); `uc-test01` is a test account; `/add` adds it; `/domain` sends the request to a domain controller. Expected output: `The command completed successfully.` — and a **4728** on the DC.
- Line 2: `net localgroup` manages the local groups of the machine it runs on; this adds `uc-test02` to its local Administrators group. Expected: the same success message and a **4732** on that machine.

The 4728 that should appear on the DC, shown with its key fields:

```xml
<EventID>4728</EventID>
<Computer>dc01.corp.harbourline.example</Computer>
<Data Name="MemberName">CN=uc-test01,OU=Test,DC=corp,DC=harbourline,DC=example</Data>
<Data Name="MemberSid">S-1-5-21-1111111111-2222222222-3333333333-4412</Data>
<Data Name="TargetUserName">Domain Admins</Data>
<Data Name="TargetDomainName">HARBOURLINE</Data>
<Data Name="TargetSid">S-1-5-21-1111111111-2222222222-3333333333-512</Data>
<Data Name="SubjectUserName">adm.lab</Data>
<Data Name="SubjectLogonId">0x3A7F12</Data>
```

- `MemberName` / `MemberSid` — **who was added**. The distinguished name shows the account and its OU.
- `TargetUserName` — confusingly named: it is the **group** that changed, not a user. `TargetSid` ending in `-512` is the well-known relative ID of Domain Admins (`-519` Enterprise Admins, `-518` Schema Admins; built-in Administrators is `S-1-5-32-544`). Matching on SIDs survives group renames and non-English group names.
- `SubjectUserName` / `SubjectLogonId` — **who made the change**, and the logon session, which you can join to a 4624 to find where that admin logged on from.

Now write the analytic. In Sigma (a vendor-neutral rule format covered in the analytic design section):

```yaml
title: Member Added to a Privileged Group
id: 3f6c2a10-8d4e-4b1a-9c7e-0a1b2c3d4e5f
status: test
description: Detects an account being added to a domain or local group with administrative rights
logsource:
  product: windows
  service: security
detection:
  selection_event:
    EventID:
      - 4728
      - 4732
      - 4756
  selection_group:
    TargetSid|endswith:
      - '-512'
      - '-518'
      - '-519'
  selection_builtin:
    TargetSid:
      - 'S-1-5-32-544'
      - 'S-1-5-32-548'
      - 'S-1-5-32-551'
  filter_iam:
    SubjectUserName: 'svc-iam-sync'
  condition: selection_event and (selection_group or selection_builtin) and not filter_iam
level: high
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1098.007
```

- `title`, `id`, `status`, `description` — what the rule is; the `id` is a unique UUID so the rule can be tracked across versions; `status: test` means not yet fully trusted.
- `logsource` — which logs to run against: Windows Security events. The Sigma converter maps this to the right index in your SIEM.
- `selection_event` — the event must be 4728, 4732 or 4756 (a list means "any of").
- `selection_group` — the group SID ends in `-512`, `-518` or `-519` (Domain, Schema, Enterprise Admins); `|endswith` is a modifier.
- `selection_builtin` — or the group is built-in Administrators (`-544`), Account Operators (`-548`) or Backup Operators (`-551`).
- `filter_iam` — changes made by the identity-management service account are excluded (we'll revisit this in step 4).
- `condition` — the logic tying the pieces together.
- `level` and `tags` — severity, plus the ATT&CK tactics and technique for coverage tracking.

Run the lab test: both simulated changes produce alerts within a minute. The true-positive test passes. **[Supplement]** Also test the case you excluded: make the change as `svc-iam-sync` and confirm the filter works — and that it only works for that exact account.

**Step 4 — Test against historical data.** Run the analytic (without alerting) over the last 30 days of production logs:

| Result | Count | What it was | Decision |
| --- | --- | --- | --- |
| All 4728/4732/4756 events | 412 | Every group change in the domain | (not alerts — context) |
| Matched privileged groups, before filter | 21 | | |
| — made by `svc-iam-sync` | 14 | Approved joiner/mover requests from the identity system, each with a ticket | Excluded by filter — but see below |
| — made by `helpdesk-build` on new laptops | 4 | Build script adds the local support group to local Administrators | Exclude: `MemberName` is the support group **and** `SubjectUserName` is the build account |
| — made by named admins | 2 | Planned changes with change tickets CHG-4471 and CHG-4490 | Keep alerting; analyst confirms the ticket |
| — unexplained | 1 | `j.marsh` added `svc-backup2` to Backup Operators at 23:40 on a Saturday | Investigated: a real but unapproved change by an admin — exactly what the use case is for |

Result after tuning: about 3 alerts a month, each worth looking at. **[Caution]** Look hard at the `svc-iam-sync` exclusion. An attacker who compromises that service account can add members without any alert. A better design is to keep alerting on it but have automation check the identity system for a matching approved request and auto-close only if one exists — the exclusion becomes an enrichment rather than a blind spot.

**Step 5 — Document it.** See the full record [below](#documentation-fields).

### Periodic re-testing { #retesting }

A use case that worked in March can be silently broken in September. Causes: **configuration drift** (a new DC built without the audit policy), **software updates** (a parser change renames a field), **logging pipeline changes** (a filter added to save money drops the events), or **environmental change** (groups renamed). The rule doesn't error; it simply never fires again.

So re-test on a schedule, in one of three ways:

- **Manual verification** — an engineer re-runs the simulation and checks the alert.
- **Purple team testing** — red and blue work together, the red side running techniques while the blue side checks each detection fires, fixing gaps on the spot.
- **Continuous security validation** — commercial tools (and open-source frameworks such as Atomic Red Team or MITRE Caldera driven on a schedule) automatically run safe simulations of techniques and check whether the expected alerts appeared.

Harbourline's re-test log for this use case:

| Date | Method | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| 2026-06-02 | Manual | 2 alerts | 2 alerts | Pass |
| 2026-07-01 | Validation tool | 3 alerts (4728, 4732, 4756) | 3 alerts | Pass |
| 2026-08-01 | Validation tool | 3 alerts | **1 alert** (4732 only) | **Fail** |
| 2026-08-03 | Manual after fix | 3 alerts | 3 alerts | Pass |

The August failure: two new domain controllers had been built from a template without **Audit Security Group Management**, and the simulation happened to hit them. 4728 and 4756 were never written, so the rule had nothing to match. The fix was in the audit policy, not the rule — which is why **data-source health checks** (for example, a flatline alert when a DC sends zero 47xx events for 7 days) belong in the use case too.

## Use case documentation fields { #documentation-fields }

Well-written use cases track the same fields every time. Here is the example filled in:

| Field | Content |
| --- | --- |
| **Name** | UC-ID-007 Member added to a privileged group |
| **Description** | Alerts when an account is added to a domain or local group granting administrative control |
| **Problem statement** | Attackers who obtain admin credentials add accounts they control to privileged groups to keep access; unapproved admin changes also break change control |
| **Goals** | Detect every privileged-group addition within 5 minutes; confirm or close within 30 minutes |
| **Requirements** | Audit Security Group Management (success) on all DCs and servers; DC Security logs in the SIEM within 2 minutes; identity-system API for request lookup |
| **Primary data source** | Windows Security log on domain controllers (4728, 4732, 4756) |
| **Secondary data sources** | Server Security logs (4732), cloud directory audit log, EDR process events (`net.exe`, `Add-ADGroupMember`), identity-system request records |
| **Analytic logic** | Sigma rule 3f6c2a10… (above); SID-based group match; build-account exclusion |
| **References** | ATT&CK T1098.007; internal AD tiering standard; change-management policy |
| **Suggested analysis steps** | 1. Who was added, to which group, by whom? 2. Is there an approved request or change ticket? 3. Where did `SubjectUserName` log on from (join `SubjectLogonId` to 4624)? 4. Is the added account new (4720 recently)? 5. Any use of the new rights since? |
| **False-positive reduction steps** | Auto-check identity-system requests; known build-script pattern excluded by both account and member; review exclusions quarterly |
| **Categories / frameworks** | ATT&CK: Persistence, Privilege Escalation, T1098.007 · VERIS: action Misuse (privilege abuse) or Hacking (use of stolen creds), attribute Integrity · Compliance: access-control monitoring requirements · Threat groups: technique widely used by ransomware affiliates |
| **Owner / review date** | Detection engineering — next review 2027-02-01 |
| **Change history** | v1 2026-05-20 created · v2 2026-06-10 SID matching added · v3 2026-08-03 DC audit-policy health check added |

This helps in two ways. First, and most important, any analyst who meets the alert — new or experienced — knows why the rule exists, what to do, and how to rule out false positives, so responses are consistent. Second, the SOC can track **coverage** across tools and data sources and answer "which tool provides most of our detection?" and "how well do we cover the ATT&CK techniques that matter to us?" — frameworks covered in more depth in the mental models section.

## Use case databases { #use-case-database }

Where do all these records live? In a **use case database**. Any of these work, as long as everyone uses it:

- a **ticketing or case system** (each use case a record, changes as comments);
- a **spreadsheet** (simple, filterable, but weak on history);
- a **wiki** (readable, linkable from alerts);
- **text files in a git repository** — **[Supplement]** increasingly common: each use case is a YAML or Markdown file next to its rule, changes go through pull requests, and the history is the change log ("detection as code").

What should be standard is the **data** tracked per use case — the fields above — plus alignment to business and compliance requirements and to ATT&CK or other frameworks, and **changes over time**. With that in place, simple queries over the database answer management questions. Harbourline's coverage summary:

| ATT&CK tactic | Use cases | SIEM (logs) | EDR | Network IDS | Tested in last 90 days |
| --- | --- | --- | --- | --- | --- |
| Initial Access | 12 | 5 | 2 | 5 | 10 |
| Execution | 18 | 6 | 12 | 0 | 15 |
| Persistence | 15 | 9 | 6 | 0 | 11 |
| Privilege Escalation | 9 | 7 | 2 | 0 | 6 |
| Credential Access | 11 | 6 | 4 | 1 | 9 |
| Lateral Movement | 8 | 5 | 1 | 2 | 4 |
| Exfiltration | 4 | 3 | 0 | 1 | 2 |

What it tells the SOC lead: most execution coverage lives in the EDR (if the EDR contract changes, that coverage goes with it); exfiltration has only four use cases and half are untested; lateral movement testing is behind. Those are concrete, defensible priorities for next quarter.

For further reading on use case structure, well-known practitioner books and conference talks on SOC and SIEM use case development offer detailed templates; pick one format and apply it consistently rather than inventing fields per rule.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The SIEM's job — collect, parse, filter, enrich, index, then search, visualise, alert and report — is unchanged, and so is the list of features that decide long-term satisfaction (fast search, a good query language, easy parsing, flexible alerting). "Trial it with your own data" is still the right way to choose. The definition of a use case, the five crafting steps, back-testing against historical data, periodic re-testing and a consistent documentation template are all current best practice; detection engineering teams formalise exactly these steps.

!!! info "[Changed] What has changed"
    - **Market consolidation.** Cisco completed its acquisition of Splunk in March 2024. Palo Alto Networks bought IBM's QRadar SaaS business (closed September 2024) and moves those customers to Cortex XSIAM, while IBM keeps QRadar's on-premises product. Exabeam and LogRhythm merged in 2024. ArcSight is now an OpenText product. Several names in older product lists have changed owner or direction.
    - **Cloud-native and data-lake SIEMs.** Cloud-delivered SIEMs (Microsoft Sentinel, Google Security Operations, Elastic Cloud, Splunk Cloud, XSIAM and others) are now the default for new deployments. Many separate cheap long-term storage (a security data lake) from fast analytics, and federated search lets you query data where it sits. Microsoft is moving Sentinel management into the Defender portal; management in the Azure portal is scheduled to end on 31 March 2027 (pushed back from July 2026).
    - **SIEM inside XDR platforms.** Vendors increasingly sell the SIEM as part of an XDR or "SecOps platform" bundle with SOAR, UEBA and case management built in, blurring the old tool boundaries this section describes.
    - **AI agents and copilots.** Since 2025, major SIEM vendors (Splunk Enterprise Security 8 with agentic features, Microsoft Security Copilot agents, Google's and Palo Alto's AI triage) ship AI assistants that write queries from natural language, summarise alerts and propose detection rules. They help with drafting but do not remove the need to test against true and false positives.
    - **Detection as code.** Use cases increasingly live in git as Sigma or vendor rule files with automated tests and CI pipelines, which makes the "use case database" and change history a by-product of the workflow.
    - **Security validation has a new name.** Breach-and-attack simulation and automated penetration testing are now grouped by analysts as **adversarial exposure validation**; the purpose — continuously proving detections still work — is the same.
    - **ATT&CK keeps moving.** ATT&CK v19 (April 2026) split Defense Evasion into **Stealth** and **Defense Impairment**, and v20 (October 2026) added further techniques. Use case mappings and coverage tables need re-mapping when versions change.
    - **Common schemas.** Normalising to a shared schema (Elastic Common Schema merging into OpenTelemetry semantic conventions, OCSF, vendor models) is now expected, which makes rules more portable.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't buy on the datasheet.** Features that look identical behave very differently; insist on a trial with your own data and price it at next year's volume.
    - **Don't deploy a rule without a back-test.** A rule that has never been run against 30 days of history is a guess, and the first day it floods the queue it teaches analysts to ignore it.
    - **Don't make exclusions into blind spots.** Excluding a service account or a group by name is an invitation; prefer enrichment and automated checks, and review every exclusion on a schedule.
    - **Don't assume silence means safety.** A rule that has not fired for months may be broken (missing audit policy, renamed field, dropped by a filter). Pair important use cases with data-source health alerts and continuous validation.
    - **Don't trust AI-generated rules untested.** An AI-drafted query can use wrong field names or logic that never matches; it must pass the same true-positive and false-positive tests as any other.
    - **Don't filter at ingest to save cost without asking the investigators.** Data dropped in the pipeline is gone for every future investigation; route it to cheap storage instead where possible.

## Practice questions { #quiz }

### Question 1

An alert "more than 25 MB uploaded outside business hours" fires for a host, but when you search the raw firewall data for that host you see the connection happened at 14:14 local time, in the middle of the working day. Which stage of the SIEM pipeline most likely caused this, and how would you confirm it?

??? success "Answer and explanation"
    Most likely **parsing** (timestamp handling). Many devices send syslog timestamps with **no year and no time zone**; if the device logs in local time but the parser assumes UTC (or the reverse), every event is shifted by the time-zone offset, so a 14:14 local event can appear as 02:14 — or the other way round — and "outside business hours" logic evaluates the wrong time. Confirm by comparing the raw message text (the device's own timestamp) with the parsed `@timestamp` for several events, checking the device's clock and time-zone setting, and checking the parser configuration. Then fix the parser and check other rules that depend on time of day, because all of them are affected.

### Question 2

A colleague says: "We already have the use case for brute force — there's a rule that alerts on 10 failed logons for a user in 10 minutes." What is missing, and what attack would this rule miss entirely?

??? success "Answer and explanation"
    That is a **rule**, not a use case. Missing: the documented **problem statement and goals**, the **data sources** and their requirements (are all DCs and Internet-facing servers sending 4625?), **suggested analysis steps** (check the source, whether a 4624 success followed, whether the account is privileged), **false-positive reduction** (service accounts with stale passwords), framework mapping (**T1110.001**, **T1110.003**), an owner and **test history**. The rule would miss **password spraying** (T1110.003): one or two attempts per account across hundreds of accounts never reaches 10 per user. The use case should include a second analytic, for example many distinct usernames failing from one source in a short window, and the documentation should say which variant each analytic covers.

### Question 3

Your "member added to a privileged group" use case hasn't fired in four months. The SOC lead says "Great, nobody's tampering with admin groups." What should you check before agreeing?

??? success "Answer and explanation"
    Silence may mean the rule is **broken**, not that nothing happened. Check: (1) that the data still arrives — are **4728/4732/4756** events from every DC present in the SIEM at all (count any 47xx group-change events in the last week; normal admin work produces some)? (2) that **Audit Security Group Management** is enabled on all DCs, including any built recently; (3) that parsing hasn't changed field names the rule uses (`TargetSid`, `SubjectUserName`); (4) that no new **filter** in the pipeline drops these events; (5) that exclusions haven't grown to cover real changes. Then **re-test** with a lab simulation or a validation tool and record the result. Only if the test fires and the data is complete is "no alerts" good news — and adding a data-source health alert would catch the problem automatically next time.

## Related { #related }

- [SIEM, Use Cases & SOAR — section overview](index.md)
- [Data sources and centralisation](../defensible-network/data-sources-centralisation.md) — how data gets to the SIEM in the first place
- [Event and alert collection](../events-alerts/event-alert-collection.md) — events, alerts and where triage happens
- [Log collection methods](../log-pipeline/collection-methods.md) — agents, forwarding and the logging pipeline in depth
- [Enrichment, normalisation and storage](../log-pipeline/enrichment-normalization-storage.md) — the middle of the SIEM pipeline
- [Account, group and Defender events](../important-events/accounts-defender-powershell.md) — 4720, 4728, 4732, 4756 in detail
- [Login events](../important-events/logins.md) — 4624 and 4625 explained
- [Rule logic types](../detection-rules/rule-logic-types.md) — thresholds, new-term and sequence rules
- [Sigma and sharing detections](../detection-rules/sigma-sharing.md) — the rule format used above
- [Alert volume strategy](../alert-tuning/alert-volume-strategy.md) — keeping the queue manageable
