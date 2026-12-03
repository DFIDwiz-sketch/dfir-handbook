---
title: "SOAR and the SOC Tool Map — Automation vs Orchestration, SOAR Platforms and Value-Adds, How SIEM, TIP, IMS and SOAR Fit Together, and the Knowledge Base"
tags:
  - training
  - blue-team
  - soc
  - soar
  - automation
  - knowledge-management
---

# SOAR and the SOC Tool Map — Automation vs Orchestration, SOAR Platforms and Value-Adds, How SIEM, TIP, IMS and SOAR Fit Together, and the Knowledge Base { #soar-tool-map }

!!! abstract "What this page covers"
    The last page of the SIEM section and the last tool in the SOC's core set. It starts with the difference between **automation** (one task done by software instead of a person) and **orchestration** (automated tasks chained into a workflow with conditions) — shown with a small action library and a workflow read line by line — and the six **benefits** a SOC gets, with an invented before-and-after table. Then the **SOAR platform** landscape: security-specific products, platforms where SOAR is now built into a SIEM or XDR, and the free general-purpose workflow tools (Node-RED, StackStorm, n8n, Huginn, Airflow) plus Cortex for TheHive — with each product's 2026 status. The middle of the page is the **SOAR value-adds**: seven common playbook steps (spam-wave scoping, domain blocking, C2 enrichment, isolating an infected host, forcing a password reset, passive DNS/WHOIS/GeoIP lookups, sending a rebuild request) each broken into input, action, output and guardrail, followed by **one complete enrichment flow** for a command-and-control alert, from the alert JSON to the note written into the case, with the timeline and every decision. Next comes the **SOC tool map**: how the SIEM, the incident management system, the threat intelligence platform and the SOAR platform pass data to each other ("what to look for" and "what was seen"), followed for one indicator all the way round the loop. Then the tool that is easy to forget: the **knowledge base and code repository** — wikis, OneNote, SharePoint, Confluence and git — with the seven keys to success, an example wiki layout, a repository layout and a short commit history. The section summary ties the four tools together. The 2026 view covers SOAR folding into SIEM/XDR, agentic AI SOC platforms, the D3, Google, Splunk and Palo Alto product changes, n8n's growth, and docs-as-code.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Harbourline Logistics), hostnames, accounts, alert and case numbers, API endpoints, JSON fields, domains (`.example`), IP addresses (documentation and private ranges), timings, counts and all figures are invented for illustration. Products are named only to describe the market; no endorsement is implied.

## The 8 key points { #key-points }

1. **Automation** means one specific task that a person used to do by hand is now done by a script or software — "look up this IP's reputation", "disable this account". **Orchestration** is one level higher: it **chains automated tasks into a workflow** with conditional logic ("if the reputation is bad and the host is a workstation, isolate it; otherwise open a ticket"). The simplest way to think of it: **the SOAR runs your playbook for you**.
2. The benefits are concrete: **standardised response** (the playbook is executed the same way every time), **immediate response time**, **more alert capacity with less fatigue**, **faster onboarding** of new analysts, **effort focused on what matters**, and **happier analysts** who no longer do the same copy-and-paste work fifty times a day.
3. **SOAR** stands for **Security Orchestration, Automation and Response**. It is integration code (connectors to your tools' APIs) plus a workflow engine plus, usually, a case view. Products range from dedicated SOAR platforms to SOAR built into SIEM and XDR suites; free general workflow tools (Node-RED, StackStorm, n8n, Huginn, Airflow) do the same orchestration without the ready-made security integrations, and **Cortex** gives TheHive one-click enrichment.
4. SOAR's biggest value is automating the **first investigation steps** of common playbooks: scoping a spam wave, blocking a domain, enriching a C2 domain, isolating an infected machine, forcing a password reset after phishing, looking up passive DNS, WHOIS and GeoIP, and sending a rebuild request to the help desk. Each is "pull a field out of the alert, call an API, act on the answer".
5. SOAR platforms make this **low-code or no-code**: each step is a box in a visual workflow with inputs, outputs and conditions, and built-in actions replace most custom code — which matters because most analysts are not programmers.
6. The SOC's four core tools form one system. The **SIEM** collects and searches logs and alerts; the **TIP** tells the SIEM **what to look for** and receives **what was seen**; alerts become **cases in the IMS** (or SIRP), assigned to analysts who follow playbooks; and the **SOAR** connects to all of them through **APIs**, enriching and acting so that context is already there when a human opens the case.
7. The SOC also needs a home for **everything else**: a **knowledge base** for unstructured and semi-structured information (onboarding material, training, meeting notes, how-tos) and a **version-controlled code repository** (git) for scripts, rules and playbook code.
8. The best knowledge tool is the one the team **actually uses**. Look for real-time collaborative editing, easy search, version history and comments, automatic syncing, a gentle learning curve, rich text and images, and alerts when documents change. If it is even slightly painful, people stop writing things down.

## Why this matters in a SOC { #why }

A SOC never has enough people. Alert volume grows every year, attackers move faster, and every analyst hour spent copying an IP address from one browser tab into four others is an hour not spent thinking. Automation is how a SOC buys back that time; orchestration is how it makes sure the boring steps of a playbook happen **every time, in the same order, within seconds** — including at 03:00 on a Sunday.

Understanding how the SIEM, TIP, IMS and SOAR connect matters just as much. Many SOCs own all four tools but run them as islands: indicators sit in the TIP but never reach the SIEM, alerts are re-typed into the case system by hand, enrichment is done manually in a browser. The tools only pay for themselves when the data flows between them. And when a new analyst joins, the knowledge base is what lets them learn "how we do things here" without interrupting a senior colleague every ten minutes.

## Automation and orchestration { #automation-orchestration }

### The kitchen analogy — and the technical reality { #kitchen }

Think of a busy restaurant kitchen. A food processor, a rice cooker and a dishwasher each do **one job** that a cook used to do by hand. That is **automation**. Now imagine a head chef — or a recipe card the whole kitchen follows — that says: "start the rice; when the rice is done, plate it; if table 7 ordered it spicy, add chilli; then send it out." The individual machines haven't changed; what's new is the **sequence and the decisions** that join them. That is **orchestration**.

Back to the SOC. Automation is a single API call wrapped in a reusable action. Orchestration is a workflow that runs several of those actions in order, passes the output of one into the next, and branches on the results.

### A small action library { #action-library }

Here are five automated actions at Harbourline Logistics. Each one is a small piece of integration code the SOAR provides or the team wrote once:

```text
lookup_domain_reputation(domain)      -> {verdict, score, first_seen}
lookup_passive_dns(domain)            -> [{ip, first_seen, last_seen}, ...]
get_asset_info(hostname)              -> {owner, department, criticality, os}
isolate_host(hostname, reason)        -> {status, edr_action_id}
create_ticket(queue, summary, body)   -> {ticket_id}
```

Line by line:

- `lookup_domain_reputation(domain)` — takes a domain and asks a reputation service; returns a verdict (`malicious`, `suspicious`, `unknown`, `clean`), a score and when the domain was first seen. On its own this saves an analyst opening a web page and pasting a domain.
- `lookup_passive_dns(domain)` — returns the IP addresses the domain has pointed to over time, so you can see whether it moves around.
- `get_asset_info(hostname)` — queries the asset inventory (or CMDB) for who owns the machine, which department, how critical it is and its operating system.
- `isolate_host(hostname, reason)` — tells the EDR to cut the host off from the network except for the EDR's own management channel. This is a **response action**: it changes the environment.
- `create_ticket(queue, summary, body)` — opens a ticket in another team's queue, for example the help desk.

Each of these is automation. None of them decides anything.

### The same actions orchestrated { #orchestrated-workflow }

Now the orchestration — a workflow for the alert type "possible command-and-control (C2) beacon", written in a simple YAML-like form similar to what many SOAR platforms store behind their visual editors:

```yaml
workflow: c2-beacon-triage
trigger: siem.alert.rule_name == "Possible C2 beacon"
steps:
  - rep   = lookup_domain_reputation(alert.destination.domain)
  - pdns  = lookup_passive_dns(alert.destination.domain)
  - asset = get_asset_info(alert.host.name)
  - add_note(case, rep, pdns, asset)
  - if rep.verdict == "malicious" and asset.criticality != "high":
      - approval = request_approval(role: "tier2", timeout: 15m)
      - if approval == "approved":
          - isolate_host(alert.host.name, reason: case.id)
  - else:
      - set_case_priority(case, "medium")
```

Reading it line by line:

- `workflow:` — the name, so analysts and logs can refer to it.
- `trigger:` — what starts it: a SIEM alert whose rule name is "Possible C2 beacon". The workflow starts the instant the alert arrives.
- `rep = ...` — first action: domain reputation, result saved in a variable called `rep`.
- `pdns = ...` — second action: passive DNS for the same domain.
- `asset = ...` — third action: who owns the source host and how critical it is.
- `add_note(...)` — writes all three results into the case, so the analyst sees them the moment they open it.
- `if rep.verdict == "malicious" and asset.criticality != "high":` — the **decision**. Only if the domain is known-bad **and** the host isn't a critical server (isolating a critical server needs a person to weigh the business impact) does the workflow go further.
- `request_approval(role: "tier2", timeout: 15m)` — a **human gate**: the workflow pauses and asks a tier 2 analyst to approve. If nobody answers in 15 minutes, it does not isolate.
- `isolate_host(...)` — runs only after approval, and records the case ID as the reason, so the EDR's own log points back to the case.
- `else: set_case_priority(case, "medium")` — any other combination simply sets a priority and leaves the case for a person.

That is what "the SOAR runs your playbook for you" means: the first several steps of the C2 playbook — the ones that are pure lookups — happen before a human looks, and the risky step waits for a human decision.

### The six benefits, made concrete { #benefits }

| Benefit | What it means | Harbourline example (invented) |
| --- | --- | --- |
| Standardised response | The playbook runs the same steps in the same order every time | Before: 3 of 10 phishing cases skipped the "who else received it?" search. After: 10 of 10 include it |
| Immediate response time | Steps start the second the alert arrives | Enrichment ready in 40 s instead of 9 min average manual lookup time |
| Higher capacity, less fatigue | More alerts handled per analyst without burning out | Phishing reports per analyst per shift: 18 → 45 |
| Faster onboarding | New analysts follow a guided case with context already filled in | New starter closes phishing cases on their own after 2 weeks instead of 5 |
| Focused effort | People spend time on judgement, not lookups | Share of shift spent copying data between tools: ~35% → ~10% |
| Happier analysts | Less repetitive work, more interesting work | Fewer requests to leave the triage rota (internal survey) |

Why these benefits are real and not marketing: the work removed is the work that is **identical every time** — the same lookups, the same search, the same ticket fields. Humans are bad at identical repetition (they skip steps when tired, they make typos in IP addresses), and computers are good at it. What is left for humans is the part that needs judgement, which is the part analysts want to do.

!!! tip "[Supplement] What not to automate first"
    Start with **read-only** actions (lookups, searches, enrichment, notes). They can't break anything, and they deliver most of the time savings. Add **write** actions (block, isolate, disable, delete) only once the inputs are validated and there is an approval gate or a strong allow-list. A blocking action fed by a bad alert can take down a business system faster than any attacker.

## SOAR platforms { #soar-platforms }

As demand for automation grew, the SOAR product category appeared. New companies were founded around it, existing security vendors raced to add it — some by white-labelling another company's SOAR, some by buying a SOAR vendor outright — and today almost every large security platform includes some orchestration.

### The landscape, with 2026 status { #landscape }

| Product (as often listed around 2022) | What it is | 2026 status (verify before buying) |
| --- | --- | --- |
| Splunk SOAR (formerly Phantom) | Security-specific SOAR | Part of Cisco since the 2024 Splunk acquisition; sold alongside Splunk Enterprise Security |
| Palo Alto Networks Cortex XSOAR (formerly Demisto) | Security-specific SOAR | Palo Alto presents **Cortex AgentiX** as the agentic evolution of XSOAR; automation also built into Cortex XSIAM |
| Siemplify | Security-specific SOAR | Acquired by Google in 2022; now the SOAR part of **Google Security Operations** |
| Swimlane | Security-specific, low-code automation | Still independent; markets an AI automation platform |
| FortiSOAR | Fortinet's SOAR | Still sold as part of the Fortinet Security Fabric |
| NetWitness Orchestrator | SOAR offered with the NetWitness platform | NetWitness still exists as a vendor; check current packaging |
| D3 XGEN SOAR | Security-specific SOAR | D3 Security now leads with an AI SOC platform (Morpheus) |
| Rapid7 Komand | Security-specific SOAR | Became **Rapid7 InsightConnect** |
| IBM Node-RED | Free flow-based programming tool (not security-specific) | Open source, OpenJS Foundation project |
| StackStorm | Free event-driven automation ("IFTTT for ops") | Open source, Linux Foundation project |
| n8n | Workflow automation, self-hostable (fair-code licence) | Widely adopted, including for AI-agent workflows |
| Huginn | Free self-hosted agents that watch and act | Open source, community-maintained |
| Apache Airflow | Free workflow scheduler (data pipelines) | Open source, very active; built for batch pipelines, not real-time alert response |
| Cortex (for TheHive) | Free analyzer/responder engine | Open source; plugs into TheHive and MISP |

Two things to take from the table. First, names and owners change fast — a product list from a few years ago will contain several products that have been renamed, merged or rebuilt. Second, the split between "security SOAR" and "general workflow tool" matters: a security SOAR ships **hundreds of ready-made connectors** (EDR, firewall, email gateway, TIP, IMS) and security-specific features such as case views and evidence handling. A general tool like Node-RED or n8n gives you the same workflow engine, but you write or configure the connectors yourself — fine for a home lab or a small team with a developer, harder for a SOC of analysts.

### Node-RED as a learning tool { #node-red }

Node-RED is a good way to understand what every SOAR does under the hood. A flow is a set of **nodes** joined by wires. A message object (`msg`) travels along the wires, and each node reads or changes `msg.payload`. A minimal enrichment flow looks like this when exported:

```text
[http in: POST /alert] -> [function: extract domain] -> [http request: GET reputation API]
      -> [switch: payload.verdict] --"malicious"--> [http request: POST case note]
                                    --other-------> [debug]
```

- `http in` — Node-RED listens for the SIEM to POST an alert to `/alert`.
- `function: extract domain` — three lines of JavaScript set `msg.domain = msg.payload.destination.domain`.
- `http request` — calls the reputation API with that domain.
- `switch` — branches on the verdict: the conditional logic of orchestration.
- The malicious branch posts a note to the case system; everything else just goes to a debug log.

A commercial SOAR replaces the `http request` and `function` boxes with named, pre-built actions ("VirusTotal: Domain Reputation", "TheHive: Add Task Log") and adds credentials management, audit logs and a case view — but the shape is identical.

### Cortex and TheHive { #cortex }

If your case system is TheHive, its companion **Cortex** gives you automation without a full SOAR. **Analyzers** take an observable (an IP, domain, hash, URL, e-mail address) and return a report — reputation, WHOIS, passive DNS, sandbox results. **Responders** take an action — block a domain, send a notification. In TheHive the analyst clicks an observable, chooses "Run analyzers", and the results attach to the observable with a short summary tag such as `VT:Score=0/94`. It is "automation at the click of a button" rather than fully triggered orchestration, but it removes most manual lookups. TheHive itself is covered earlier in the foundations part, in the incident management section.

## SOAR value-adds { #value-adds }

Take any playbook and ask of each step: does this truly need a human, or is it "read a field from the alert, call an API, act on the answer"? A surprising number of steps are the second kind. Here are seven, each broken down the same way.

### 1. Spam — check logs for the extent of the e-mail wave { #va-spam }

- **Input from the alert:** sender address `billing@invoice-portal.example`, subject `Overdue invoice 4471`, message ID.
- **Action:** search the e-mail gateway logs (or the SIEM) for every message from that sender or with that subject in the last 24 hours.
- **Output:** "37 recipients, 35 delivered, 2 quarantined; 4 users clicked the link (from proxy logs)". The case now has its scope.
- **Guardrail:** read-only — safe to run automatically. Follow-up actions (purging the messages from mailboxes) should be approved.
- **ATT&CK:** Phishing, T1566 (.001 attachment, .002 link).

### 2. Web exploit — automated domain blocking { #va-block }

- **Input:** the domain that served an exploit, from an IDS or proxy alert.
- **Action:** add the domain to the proxy or DNS-firewall block list through its API.
- **Output:** block ID and expiry time, written to the case.
- **Guardrail:** this is a **write** action. Check the domain against an allow-list of business-critical domains and the organisation's own domains; never block a whole shared hosting or CDN domain; set an expiry; log who or what approved it.
- **ATT&CK:** Drive-by Compromise, T1189; Exploit Public-Facing Application, T1190 (for server-side exploits).

### 3. Command and control — enrich the domain { #va-c2 }

- **Input:** the destination domain of a suspected beacon.
- **Action:** query reputation services (VirusTotal or similar), the TIP, passive DNS and WHOIS.
- **Output:** verdict, first-seen date, registrar and registration age, related IPs, any TIP matches with their context.
- **Guardrail:** read-only, but **never submit internal data** (internal hostnames, files, e-mails) to a public service; look up hashes and domains, not files.
- **ATT&CK:** Application Layer Protocol, T1071 (.001 web protocols).

### 4. Virus detection — isolate from the network { #va-isolate }

- **Input:** hostname from the antivirus or EDR alert.
- **Action:** EDR network isolation.
- **Output:** isolation confirmed, action ID; a message to the user explaining what happened.
- **Guardrail:** never auto-isolate servers or critical assets without approval; check the host is still the same device (DHCP and hostname reuse); rate-limit (if 50 hosts are about to be isolated in a minute, stop and page a human — it is more likely a bad rule than 50 infections).

### 5. Phishing — force a password reset { #va-reset }

- **Input:** the user who entered credentials on a phishing page (from proxy logs showing a POST to the phishing URL, or the user's own report).
- **Action:** expire the password and revoke active sessions and refresh tokens in the identity provider.
- **Output:** reset time, sessions revoked; the user is told to set a new password and expect a re-prompt for MFA.
- **Guardrail:** confirm the account isn't a break-glass or service account; tell the help desk so the call they're about to get makes sense.
- **ATT&CK:** Valid Accounts, T1078 — what the attacker would do next with the stolen password.

!!! tip "[Supplement] Password reset is not enough on its own any more"
    With modern cloud identity, a stolen **session cookie or token** keeps working after a password change unless sessions are revoked as well. Adversary-in-the-middle phishing kits steal exactly those tokens (ATT&CK Steal Web Session Cookie, T1539). A 2026 phishing playbook should revoke sessions, check for new MFA methods or inbox rules the attacker added, and review recent sign-ins — all automatable.

### 6. Enrichment — passive DNS, IP address, WHOIS and GeoIP { #va-enrich }

- **Input:** any external IP or domain in the alert.
- **Action:** a bundle of lookups: passive DNS (history of resolutions), WHOIS/RDAP (registrant, registrar, creation date), ASN (which network owns the IP), GeoIP (approximate location).
- **Output:** a small context table in the case — for example "domain created 3 days ago, registrar X, hosted on ASN 64500 (a hosting provider), IP geolocates to another country".
- **Guardrail:** treat GeoIP as approximate (VPNs and cloud hosting make it easy to fake); treat WHOIS as partly hidden (privacy services are normal).

### 7. Remediation — craft and send a rebuild request { #va-rebuild }

- **Input:** a confirmed infected host from the case.
- **Action:** create a ticket in the help desk system with the hostname, owner, case reference and the standard "reimage and restore" instructions.
- **Output:** ticket number linked to the case; the case waits for the ticket to close.
- **Guardrail:** make sure evidence (memory, disk image if needed) is collected **before** the rebuild request is sent — a rebuilt machine has no evidence left.

### How the platform makes this low-code { #low-code }

In a SOAR's visual editor, each of these steps is a **box**. You set its inputs (for example, "domain = the alert's `destination.domain` field"), name its output (`rep`), and connect boxes with arrows. A **condition box** reads the output of an earlier box and chooses a branch. Most boxes are **pre-built actions** shipped by the vendor or community — you choose "Domain Reputation", pick the configured connection, map the input field, and you're done. Custom code is only needed for the gaps. This is why SOAR lowered the bar: analysts who could never write a Python script can still build a working enrichment flow.

## Worked example: one C2 alert enriched end to end { #worked-example }

Harbourline's SIEM raises this alert at 02:13:41 on a Tuesday:

```json
{
  "alert_id": "SIEM-2026-118204",
  "rule_name": "Possible C2 beacon",
  "@timestamp": "2026-11-17T02:13:41Z",
  "host": { "name": "WS-FIN-0217", "ip": "10.20.6.44" },
  "user": { "name": "hli.tran" },
  "destination": { "domain": "cdn-sync.update-check.example", "ip": "203.0.113.57", "port": 443 },
  "beacon": { "connections": 288, "interval_seconds": 300, "jitter_pct": 4 }
}
```

Field by field:

- `alert_id` — the SIEM's ID; it will be copied into the case so either system can find the other.
- `rule_name` — the trigger for the workflow.
- `@timestamp` — when the rule fired, in UTC.
- `host.name`, `host.ip` — the internal workstation; `WS-FIN` suggests the finance department.
- `user.name` — who was logged on.
- `destination.*` — the external domain, its IP (documentation range) and port 443 (HTTPS).
- `beacon.connections: 288`, `interval_seconds: 300`, `jitter_pct: 4` — 288 connections at roughly every 5 minutes (288 × 5 min = 24 hours) with only 4% variation. Very regular, around-the-clock traffic is typical of malware checking in with its controller (ATT&CK Application Layer Protocol: Web Protocols, T1071.001). Real users don't browse every 5 minutes for 24 hours.

The workflow from the section above runs. The SOAR's execution log:

```text
02:13:42  trigger matched   workflow=c2-beacon-triage  case=HL-CASE-3391 created
02:13:43  step rep          lookup_domain_reputation  -> verdict=malicious score=87 first_seen=2026-11-12
02:13:44  step pdns         lookup_passive_dns        -> 203.0.113.57 (2026-11-12..now), 198.51.100.23 (2026-11-12)
02:13:44  step asset        get_asset_info            -> owner=hli.tran dept=Finance criticality=medium os=Windows 11
02:13:45  step whois        lookup_whois              -> created=2026-11-11 registrar=Example Registrar privacy=yes
02:13:45  step tip          tip_search                -> 1 match: event "Loader campaign targeting logistics" (confidence 70)
02:13:46  step note         add_note                  -> note added to HL-CASE-3391
02:13:46  decision          verdict=malicious AND criticality!=high -> request approval
02:13:46  step approval     request_approval(tier2)   -> paged: on-call tier 2
02:19:10  step approval     -> approved by k.osei
02:19:12  step isolate      isolate_host(WS-FIN-0217) -> status=isolated edr_action_id=EDR-77120
02:19:13  step notify       send_user_message         -> hli.tran notified
02:19:14  workflow end      duration=5m32s (human wait 5m24s)
```

Reading the log:

- **02:13:42** — one second after the alert, the case exists. Nobody typed anything.
- **02:13:43–45** — five lookups in three seconds. Doing these by hand — open the reputation site, passive DNS tool, CMDB, WHOIS, TIP; copy and paste each time — is typically several minutes per alert.
- The answers tell a clear story: the domain was **registered six days ago**, first seen five days ago, has already moved between two IPs, and matches a TIP event about a loader campaign against logistics companies. The host is a normal finance workstation.
- **02:13:46** — the note is in the case, and the decision rule says "malicious and not critical", so the workflow asks for approval instead of acting alone.
- **02:19:10** — the on-call analyst read the note on their phone and approved. The only human time in the whole chain is about five minutes of reading and deciding.
- **02:19:12** — the EDR isolates the host; the action ID goes into the case.
- **02:19:14** — total 5 min 32 s from alert to containment, of which 8 seconds were machine time.

What the analyst sees when they open HL-CASE-3391 the next morning:

```text
[SOAR enrichment] destination cdn-sync.update-check.example
  Reputation: MALICIOUS (87/100), first seen 2026-11-12
  WHOIS: created 2026-11-11 (6 days), privacy-protected
  Passive DNS: 203.0.113.57 (current), 198.51.100.23 (2026-11-12)
  TIP: matches "Loader campaign targeting logistics" (confidence 70)
Asset: WS-FIN-0217, owner hli.tran, Finance, criticality medium
Action: isolated 02:19 UTC by SOAR after approval (k.osei), EDR-77120
Next playbook steps (manual): collect triage package, find initial access, search for other hosts contacting 203.0.113.57 / 198.51.100.23
```

The case is half-worked before a person starts. The remaining steps — find how the loader got in, look for other victims, decide on eradication — are the ones that need judgement. And notice the last line: the workflow also writes the **next manual steps** of the playbook into the case, so a new analyst knows what to do.

## Putting all the SOC tools together { #tool-map }

Over this part of the track we've met four tools. Here is how they fit together:

```text
                        ┌──────────────────────────────────────────┐
                        │                  SOAR                    │
                        │  (connects to everything through APIs:   │
                        │   enrichment, actions, case updates)     │
                        └───▲──────────────▲──────────────▲────────┘
                            │ API          │ API          │ API
   logs & alerts       ┌────┴────┐   alerts/incidents  ┌──┴──────┐
 ───────────────────►  │  SIEM   │ ──────────────────► │   IMS   │
 (endpoints, network,  │         │   for triage        │ (SIRP)  │
  cloud, security      └──▲───┬──┘                     └──▲──────┘
  tools)                  │   │                           │
          "what to look   │   │ "what was seen"           │ indicators from
           for" (IOCs,    │   │ (sightings)               │ closed cases
           watch lists)   │   ▼                           │
                       ┌──┴──────┐ ◄──────────────────────┘
                       │   TIP   │
                       └─────────┘
```

Each arrow explained:

- **Logs and alerts → SIEM.** Every data source — endpoints, network sensors, cloud services, and the alerts from security tools — lands in the SIEM, where it is searched, correlated and alerted on.
- **TIP → SIEM: "what to look for".** The TIP pushes indicators and watch lists (domains, IPs, hashes, with context and expiry) to the SIEM, which matches them against incoming and historical logs.
- **SIEM → TIP: "what was seen".** When an indicator matches, the SIEM (or SOAR) records a **sighting** back in the TIP — so the TIP knows which indicators are live in your environment, not just in someone else's report.
- **SIEM → IMS: alerts and incidents for triage.** Alerts that need a human become cases (if triage happens in the IMS) with the alert data attached. Some SOCs triage in the SIEM and only promote real incidents.
- **IMS → TIP.** Indicators confirmed in closed cases go into the TIP, so the next attack using them is caught automatically.
- **SOAR ↔ all of them.** The SOAR reads alerts from the SIEM, searches the SIEM, queries and updates the TIP, creates and updates cases in the IMS, and calls security tools (EDR, firewall, e-mail gateway, identity provider) to act. That is the **event enrichment** in the middle of the picture — context gathered automatically and placed where the analyst works.

### One indicator round the loop { #indicator-loop }

Follow the domain from the worked example:

1. **TIP → SIEM.** On 15 November the TIP receives a shared event "Loader campaign targeting logistics" with `update-check.example` subdomains as indicators. It pushes them to the SIEM watch list with a 30-day expiry.
2. **SIEM.** On 17 November at 02:13 the C2 rule fires for WS-FIN-0217; the watch-list match raises the alert's severity.
3. **SIEM → IMS.** The alert becomes case HL-CASE-3391.
4. **SOAR.** Enrichment, approval, isolation (as above).
5. **SIEM → TIP.** The SOAR adds a sighting to the TIP indicator: "seen at Harbourline, 2026-11-17, 1 host".
6. **IMS → TIP.** When the case closes, the analyst adds the second IP from passive DNS (`198.51.100.23`) and the loader's file hash as new attributes, with context, and shares them back to the community at the agreed TLP.
7. **TIP → SIEM.** The new indicators flow back to the SIEM — and to every partner who receives the shared event.

That loop is the whole point of having four tools: intelligence makes detection better, detection produces cases, cases produce intelligence, and automation keeps the loop turning without humans copying data by hand.

!!! tip "[Supplement] The tool map in 2026 platforms"
    In many 2026 products, three or four of these boxes are one platform: a SIEM with built-in case management, threat intelligence and automation (often branded XDR or "SecOps platform"). The **functions and data flows** in the diagram are still the right way to think — they just happen inside one product instead of over APIs between four. When you evaluate such a platform, check each arrow: can it ingest external intelligence, record sightings, export indicators, and call your other tools?

## The knowledge base and code repository { #knowledge-base }

The SIEM, TIP, IMS and SOAR each hold **structured** data — events, indicators, cases, workflows. But a SOC also produces a lot of information that doesn't fit any of them: onboarding guides, training material, "how we query the proxy logs", meeting notes, network quirks, presentations, post-incident lessons. And it produces **code** — scripts, parsers, detection rules, playbook code — that must be tracked over time.

### Two kinds of store { #two-stores }

| Need | Typical tools | Why this kind of tool |
| --- | --- | --- |
| Unstructured or semi-structured text — guides, notes, training, how-tos | OneNote, SharePoint, wikis (Confluence, MediaWiki, Wiki.js), Markdown tools (HackMD and similar) | Easy writing and editing, rich text and images, search |
| Code and anything that needs strict versioning — scripts, rules, parsers, playbook exports | Git (GitHub, GitLab, Bitbucket, or a self-hosted server) | Every change recorded with who, when and why; review before merge; roll back to any version |

Most SOCs end up with some combination: a collaborative notes tool or wiki for text, and git (or SharePoint with versioning) for code and files that need tight version control.

### The seven keys to success { #keys }

1. **Real-time collaborative editing** — several analysts can write in the same page during an incident or a meeting and see each other's changes.
2. **Easy search** — if an analyst can't find "how do we pull mailbox audit logs?" in ten seconds, they'll ask a colleague instead, and the knowledge base dies.
3. **Version control and comments** — you can see who changed a procedure and why, and roll back a bad edit.
4. **Automatic syncing** — everyone sees the same, current version; no "my copy" vs "your copy".
5. **Easy learning curve** — nobody should need training to add a page.
6. **Rich text and pictures** — screenshots of a console, diagrams, tables.
7. **Alerts for document changes** — people who own or follow a procedure are told when it changes.

The rule above all of these: **the tool must be simple enough that people want to use it**. If adding a page takes ten clicks and a template nobody understands, analysts stop recording what they learn, and the whole point is lost. That is why OneNote is popular (meeting notes sync instantly to everyone in the meeting, no infrastructure to run) and why Markdown wikis are popular with technical teams (fast to write, easy to format, easy to keep in git).

### Example: a SOC wiki layout { #wiki-layout }

```text
SOC Wiki
├── 00-Start-Here
│   ├── New analyst checklist (accounts, tools, first-week reading)
│   └── Who to call (escalation contacts, on-call rota link)
├── Environment
│   ├── Network overview (diagram, segments, egress points)
│   ├── Log sources (what we collect, retention, known gaps)
│   └── Crown-jewel systems (owners, normal behaviour)
├── How-To
│   ├── Searching proxy logs in the SIEM
│   ├── Pulling a triage package with the EDR
│   └── Submitting a sample to the internal sandbox
├── Playbook notes (links to IMS playbooks + lessons learned)
├── Training (recorded sessions, lab guides)
└── Meetings (weekly SOC sync, post-incident reviews)
```

Why this shape: the first folder answers a new starter's first-day questions, "Environment" answers "what's normal here?", "How-To" holds procedures that don't belong in a playbook, and lessons learned live next to the playbooks they should improve. The asset inventory, network diagrams and escalation contacts themselves are covered in the SOC foundations section, on the documents analysts must know.

### Example: a code repository { #repo-layout }

```text
soc-code/
├── detections/          # SIEM rules and Sigma files, one file per use case
├── parsers/             # custom log parsing configs
├── soar/                # exported SOAR workflows (YAML/JSON)
├── scripts/             # helper scripts (triage collection, IOC extraction)
├── tests/               # sample events used to test detections
└── README.md            # how to contribute, review rules
```

And a short history from `git log --oneline`:

```text
a41c9e2 detections: c2-beacon - raise jitter threshold to 10% after FP review (HL-CASE-3307)
7d02b18 soar: c2-beacon-triage - add WHOIS step and tier2 approval gate
3e9f5a0 parsers: fw-edge - fix time zone (device logs local time, not UTC)
c18b7d4 scripts: ioc-extract - defang output by default
```

Line by line:

- `a41c9e2` — the short commit ID; then the area (`detections`), the item (`c2-beacon`), what changed, and **why** — including the case that prompted it. Months later, anyone can see why the threshold is 10%.
- `7d02b18` — the SOAR workflow change from this page's example is itself version-controlled; if the new approval gate causes trouble, it can be reviewed or rolled back.
- `3e9f5a0` — a parser fix, recorded with its reason, which explains why older events looked an hour off.
- `c18b7d4` — a script change that makes the safe behaviour (defanged indicators) the default.

That history is something a shared drive full of `rule_final_v3_REALLYFINAL.txt` files can never give you.

## SIEM and automation: section summary { #section-summary }

| Tool | What it holds | Its job in the SOC | Key connections |
| --- | --- | --- | --- |
| SIEM | Logs and alerts from every source | Search, visualise and alert; you must know what data is there and how to read it | Gets watch lists from the TIP; sends alerts to the IMS; queried by SOAR |
| TIP | Threat information with context | Holds indicators and intelligence; tells the SIEM what to look for | SIEM and IMS query it and add to it (sightings, new indicators) |
| IMS / SIRP | Cases | Alerts become tracked incidents, assigned to analysts who follow playbooks | Receives alerts from the SIEM; enriched and updated by SOAR |
| SOAR | Workflows and integrations | Automation that cuts response time: immediate context gathering and enrichment, approved actions | Connects to all of the above and to security tools through APIs |
| Knowledge base and git | Text, procedures, code | Keeps what the team knows and what it has built | Linked from playbooks and cases |

If your SOC has these tools but they don't talk to each other, the biggest gain is often not a new tool but **better data flow between the ones you have** — that is where response time and day-to-day quality of life improve.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The difference between automation (one task) and orchestration (tasks chained with logic), the benefits list, and "start with read-only enrichment, gate the risky actions" are exactly how SOAR is designed and sold today. The seven value-add scenarios are still the most common automations in real SOCs, with phishing triage and enrichment at the top. The four-tool data flow — TIP feeds the SIEM, the SIEM feeds the case system, sightings flow back, SOAR connects everything through APIs — is still the right mental model, and a knowledge base plus git is still how good teams keep what they know.

!!! info "[Changed] What has changed"
    - **SOAR is folding into bigger platforms.** Industry analysts increasingly treat SOAR as a capability inside SIEM, XDR and "SecOps platform" products rather than a separate category. Splunk SOAR is part of Cisco's portfolio since the 2024 acquisition; the former Siemplify is the SOAR inside Google Security Operations; Microsoft Sentinel uses automation rules and Logic Apps playbooks and is moving into the unified Defender portal (Azure-portal management scheduled to end 31 March 2027).
    - **Agentic AI SOC platforms.** Since 2025 vendors have added AI agents that plan and run investigation steps themselves rather than following a fixed flowchart. Palo Alto Networks launched **Cortex AgentiX** in late 2025 as the agentic successor to Cortex XSOAR; D3 Security now leads with its AI SOC platform (Morpheus); several start-ups sell "AI SOC analysts" for tier 1 triage. Fixed, deterministic playbooks remain for actions that must be predictable and auditable.
    - **No-code and general automation grew.** Low-code security automation platforms (Tines, Torq, Swimlane and others) compete with the big suites, and general tools such as n8n became popular for building AI-agent workflows — the same "workflow engine plus connectors" idea, now with language models as steps.
    - **TheHive and Cortex licensing.** TheHive 5 is a commercial product from StrangeBee with a free Community edition for non-commercial use; Cortex remains open source. Check licence terms before building a production SOC on a "free" tool.
    - **Knowledge bases became docs-as-code and AI-searchable.** Many teams keep procedures in Markdown in git (reviewed like code) and connect wikis to AI assistants so analysts can ask questions in plain language. That makes **accuracy and currency** of the wiki more important — an AI assistant will confidently repeat an outdated procedure.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't automate a write action without guardrails.** Blocking, isolating, disabling or deleting needs input validation, an allow-list, a rate limit, an approval gate for high-impact assets, and an undo path. One bad alert or poisoned feed can otherwise cause an outage.
    - **Don't let an AI agent act without the same limits.** An agent that can call "isolate host" is a SOAR action with less predictable inputs. Scope its permissions, log every action, and keep humans approving the risky ones.
    - **Don't treat a failed lookup as "clean".** A timeout or rate-limit error must route to a retry or a person, never into the benign branch of a workflow.
    - **Don't send internal data to public services automatically.** Look up hashes and domains, not files or e-mails, unless the service is private and approved.
    - **Don't give automation accounts broad, permanent rights.** A SOAR service account that can change firewalls and EDR is a prime target: least privilege, secrets in a vault, and every action logged.
    - **Don't password-reset and walk away.** Revoke sessions and tokens too, and check for attacker-added MFA methods and mailbox rules.
    - **Don't keep credentials or sensitive case data in the wiki.** Knowledge bases are widely shared and often indexed by AI tools; put secrets in a vault and case evidence in the case system.

## Practice questions { #quiz }

### Question 1

A colleague says: "We automated phishing — the SOAR checks the sender's reputation." Is that automation or orchestration? What would turn it into orchestration, and which step should keep a human in the loop?

??? success "Answer and explanation"
    A single reputation lookup is **automation**: one task, done by software instead of a person. It becomes **orchestration** when several automated tasks are **chained into a workflow with conditional logic** — for example: extract sender, subject and URLs → search the mail logs for every recipient (scope the wave) → check URL and sender reputation → check proxy logs for who clicked → **if** someone clicked and submitted credentials, revoke sessions and force a password reset → write everything into the case. The read-only steps can run automatically. The **write** steps — purging messages from all mailboxes, resetting passwords, blocking a domain — should have validation and, for high-impact cases (executives, many users, a shared or business-critical domain), a **human approval gate**.

### Question 2

Your TIP holds 4,000 indicators and your SIEM has a watch list, but in the last year the TIP has recorded zero sightings, and analysts paste indicators from closed cases into a spreadsheet. Using the SOC tool map, what is broken and what would you fix first?

??? success "Answer and explanation"
    The data flows between the tools are broken. Zero sightings means either the SIEM never matched anything (possible, but unlikely over a year) or, more likely, **matches are never written back to the TIP** — the "what was seen" arrow is missing, so the TIP can't tell which indicators are live in your environment. The spreadsheet means the **IMS → TIP** arrow is missing too: indicators confirmed in cases never reach the TIP, so they never reach the SIEM watch list, and the next attack with the same infrastructure isn't caught automatically. Fix first: (1) check the TIP → SIEM push actually works (are the indicators present, current, and expiring?); (2) add an automated sighting write-back from SIEM matches (a SOAR step or a native integration); (3) add a case-closure step that sends confirmed indicators, with context, into the TIP. The aim is the full loop shown on this page, without humans copying data.

### Question 3

A new SOC lead wants to replace the team's OneNote notebooks with a powerful document management system that requires every page to use a 14-field template and approval before publishing. What risk does this create, and what would you suggest instead?

??? success "Answer and explanation"
    The risk is that the knowledge base stops being used. The most important property of a knowledge tool is that it is **simple enough that people want to use it**; if adding a page is slow and bureaucratic, analysts stop writing down what they learn and go back to asking colleagues, and knowledge leaves when people leave. Suggest keeping a low-friction tool for unstructured notes (real-time collaborative editing, easy search, automatic sync, rich text and images, gentle learning curve), adding **version history and change alerts** so edits are visible, and putting only things that truly need control — scripts, detection rules, SOAR workflow exports, formal procedures — into **git**, where review before merge gives control without slowing down everyday notes.

## Related { #related }

- [SIEM, Use Cases & SOAR — section overview](index.md)
- [SIEM and use cases](siem-use-cases.md) — what the SIEM does and how use cases are written and tested
- [Searching with Kibana and KQL](kibana-kql.md) — hands-on SIEM searching
- [Incident management systems and playbooks](../incident-management/ims-playbooks.md) — the playbooks SOAR executes
- [TheHive](../incident-management/thehive.md) — cases, observables and Cortex analyzers
- [TIP features, workflow and feeds](../cti-platforms/tip-features-feeds.md) — the "what to look for / what was seen" loop from the TIP side
- [MISP](../cti-platforms/misp.md) — events, attributes, sightings and sharing
- [Automation vs orchestration and SOAR](../automation/automation-vs-orchestration-soar.md) — deciding what to automate, in the operations-improvement part
- [Automation use cases and tools](../automation/use-cases-tools.md) — enrichment, blocking and the four-eyes principle in depth
- [SOC documents and metrics](../soc-foundations/soc-info-docs-metrics.md) — the documents a knowledge base should hold
