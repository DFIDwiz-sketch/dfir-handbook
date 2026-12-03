---
title: "Incident Management Systems and Playbooks — Organising SOC Data, Choosing an IMS, the Systems View, the Features That Matter, and Writing Playbooks That Work"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - playbooks
---

# Incident Management Systems and Playbooks — Organising SOC Data, Choosing an IMS, the Systems View, the Features That Matter, and Writing Playbooks That Work { #ims-playbooks }

!!! abstract "What this page covers"
    The previous section ended with "if an alert is an attack, make a case and investigate". This page is about **where that case lives and how it gets worked**. It starts with the six kinds of data a SOC must organise and the tools that hold them — the **incident management system (IMS)**, threat intelligence platform, SIEM, SOAR, and knowledge base and code repositories — with one phishing case traced across all of them. Then the **IMS** itself: the three places teams get one from (general ticketing, built into a SIEM, or security-specific), why the choice matters so much, and a weighted trial scorecard with hands-on test scenarios; the **systems view** — alerts in, a case built field by field from an alert, links to the TIP and SOAR, observables tied across cases over time, and closed cases and metrics out; and the **features** that look minor but decide whether analysts enjoy or hate the tool. The second half is about **playbooks**: what a SOC means by the word, a malicious-email-wave playbook written out step by step with mandatory and optional steps (including a proxy search in KQL, an Exchange Online purge command and event 4724 explained), and a five-step method for **creating playbooks that work**, worked through for an endpoint-malware playbook and revised with measured step times. The 2026 view covers case management moving into XDR and SIEM consoles, TheHive's licence changes, the CACAO playbook standard, CISA's playbooks, NIST SP 800-61r3 and AI in the case.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), case numbers, scores, times and counts are invented for illustration. Public tools, products, standards and companies are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. A SOC must organise six kinds of data: **alert queues and incident tracking**, **threat intelligence**, **log data** (search, correlation, alerting), **automation of investigative actions**, **code**, and **unstructured knowledge**. Each usually has its own tool — IMS, TIP, SIEM, SOAR, code repository, knowledge base — though many products combine several.
2. The **incident management system** (also called a security incident response platform, SIRP) is where incidents are recorded, investigated and worked to closure: the SOC's case file.
3. Teams get an IMS from **general ticketing software**, a **SIEM's built-in case feature**, or a **security-specific product** (commercial or open source). Security-specific tools usually fit best, because they understand observables, threat intel and playbooks.
4. Choosing the IMS is a **very important decision**: analysts live in it all day. Test candidates hands-on with real scenarios; don't let vendor promises or the price tag decide.
5. In the **systems view**, alerts flow in (from the SIEM or security tools), become cases built from their fields, are enriched by **SOAR** and linked to the **TIP**, and flow out as a library of **closed, categorised cases and metrics**. Observables tie cases together across time.
6. Features that matter more than they look: **playbook-driven workflow**, automation integration, rich-text notes with screenshots and tables, **TIP integration**, keyboard-friendly entry, a built-in knowledge base, workflow customisation and **mass actions**.
7. A **playbook** is a set of expected actions for responding to one type of alert or case. It guides every analyst — new or experienced — to a complete, consistent response; it has mandatory and optional steps, and the case closes when the mandatory ones are done.
8. Good playbooks are **planned** (what are we trying to achieve?), **selected and ordered** (containment early, not over-detailed), split into **mandatory and optional** steps, **entered into the IMS or SOAR**, and **revised continuously** based on how cases actually go.

## Why this matters in a SOC { #why }

Detection tools are not the end of the story. Once an alert becomes a case, everything the SOC does — who works it, what they found, what they blocked, when, and why they closed it — has to be recorded somewhere. If that "somewhere" is scattered across chat messages, personal notes and email, nobody can pick up a case when the analyst goes off shift, nobody can tell whether the same domain appeared in a case three months ago, and nobody can produce the metrics that show management how the SOC is doing. The IMS is that somewhere — the SOC's memory.

Playbooks solve a different problem: **consistency**. Two analysts handling the same phishing wave should not produce two different responses, one of which forgot to check whether anyone clicked. A playbook turns the team's best practice into a checklist inside the case, so that the response doesn't depend on who happened to pick it up. That lifts the whole team — especially new analysts — to the same standard.

## SOC data organisation { #data-organisation }

Running a SOC takes a great deal of data storage and organisation. A common security operations group needs solutions for:

1. **Alert queueing and active incident tracking and management**
2. **Collecting, organising and updating threat intelligence**
3. **Log data management** — visualisation, correlation, search and alerting
4. **Automation of investigative actions**
5. **Code repositories**
6. **Unstructured data storage** — everything else the team knows

An analogy: a hospital. **Patient records** follow each patient from admission to discharge (the IMS). The **laboratory database** knows which results mean which disease, built up from thousands of past cases (the TIP). The **monitors on the ward** watch every patient all the time and beep when something crosses a line (the SIEM). **Automated lab machines** run the routine tests the moment a sample arrives (SOAR). **Clinical protocols** say what to do for chest pain or a suspected stroke (playbooks, in the knowledge base). Each holds a different kind of information; together they let a doctor treat a patient well.

### The tools that hold the data { #tools }

| Tool | Also called | What it holds and does |
| --- | --- | --- |
| **Incident management system (IMS)** | Security incident response platform (SIRP), case management | Tracks alerts that became cases, incident status, who is working what, the notes and actions taken, and the indicators linked to each case |
| **Threat intelligence platform (TIP)** | — | Indicators of compromise (IPs, domains, hashes) *and* higher-level intelligence: who the adversaries are, what they do, how and why |
| **SIEM** | Security information and event management | Log collection, indexing, search, correlation and alerting across all sources; produces no data itself, but is often the single best source of information because it sees everything |
| **SOAR** | Security orchestration, automation and response | Automates common tasks and orchestrates workflows across tools — for example, when antivirus flags a host, automatically collect data from it and run checks |
| **Knowledge base and code repositories** | Wiki, documentation site, Git | Everything that fits nowhere else: onboarding documents, case studies, playbooks, use cases, scripts and custom programs |

**[Correction]** These are *functions*, not necessarily separate products. Many products combine several of them — a SIEM with built-in case management, a SOAR platform that is also the IMS, an XDR console that does alerting, cases and automation. Thinking of them as separate boxes helps you understand what each job needs; in your SOC, two or three boxes may be the same screen.

### Worked example: one case across all six { #case-across-tools }

A phishing email reaches 40 inboxes at Corvel Logistics. Here is where each piece of information ends up:

| Information | Where it lives | Why there |
| --- | --- | --- |
| The alert "User-reported phishing: 'Invoice overdue' from `billing@velvet-cdn.example`" and the analyst's decision to open a case | **IMS**, case `2026-1187` | The case is the record of what happened and what was done |
| Sender address, link domain `login-portal.velvet-cdn.example`, IP `203.0.113.88`, attachment hash | **IMS** as observables of the case, **and** the **TIP** as indicators | The case needs them for this investigation; the TIP keeps them for the next one and shares them |
| Mail logs (who received it), proxy logs (who clicked), sign-in logs (did anyone's account get used) | **SIEM** | That's where the searchable logs are |
| Automatic lookups of the domain's age and reputation; automatic search of who received the email | **SOAR**, results written back into the case | Mechanical steps a machine can do in seconds |
| The script that bulk-purges a message from all mailboxes | **Code repository** | Versioned, reviewed, reusable |
| The phishing playbook, and a note "how to tell our real invoicing platform's emails from lookalikes" | **Knowledge base** | Reference material for every analyst |

## Incident management systems { #ims }

The IMS is where the Blue Team records the investigation and actions taken when an incident has occurred. Teams usually get one from one of three places:

| Option | Examples of the kind | Strengths | Weaknesses |
| --- | --- | --- | --- |
| **1. General ticketing software** | The ticketing system the IT help desk uses | Already licensed; IT knows it; easy hand-offs to IT teams | No idea what an observable, an IOC or a playbook is; security data may be visible to too many people |
| **2. Built into a SIEM (or XDR)** | The SIEM's "cases" or "incidents" feature | Alerts flow in directly with full context; one screen | Tied to that SIEM; may be weak on notes, tasks and metrics; data outside the SIEM fits awkwardly |
| **3. Security-specific IMS** | Commercial SIRP/SOAR products; open-source tools such as TheHive or DFIR-IRIS | Designed for security work: observables, IOC export to the TIP, playbook tasks, integrations | Another tool to run and pay for; quality varies a lot |

Dedicated security systems are **usually the best fit**: they have the normal ticketing features plus the ones security teams need, such as recording IOCs against a case and integrating with the TIP. Commercial options have many choices — pick based on your preferred workflow, integrations and requirements; open-source options are fewer, but some are good choices for teams with little budget.

### Why the choice matters so much { #choice }

Ask a room of security people what they think of their IMS and the answers are rarely enthusiastic. No system is perfect, but some are clearly better at specific tasks and much nicer to use. Analysts use the IMS **all day, every day**, so a poor choice means years of pain. And **commercial is not automatically better than open source** — both columns contain tools with painful interfaces or serious limitations. Two rules follow:

- **Test extensively.** Put every candidate through its paces with your own scenarios. Many problems only show up in a real test drive.
- **Don't let management be swayed by vendors promising everything.** A demo shows the happy path; your analysts will live on all the other paths.

### Worked example: a trial scorecard { #scorecard }

Corvel trials three candidates for two weeks each, with three analysts running the same test scenarios. Each criterion is scored 1–5 and weighted by importance:

| Criterion | Weight | A: IT help-desk ticketing | B: SIEM built-in cases | C: Security IMS |
| --- | --- | --- | --- | --- |
| Speed of daily case work (keyboard entry, navigation) | 5 | 3 | 3 | 4 |
| Playbook / task workflow | 4 | 2 | 2 | 5 |
| Observables and TIP integration | 4 | 1 | 3 | 5 |
| Notes: rich text, screenshots, tables | 3 | 4 | 2 | 4 |
| Automation (SOAR / API) integration | 3 | 2 | 4 | 4 |
| Metrics and categorisation | 3 | 3 | 2 | 4 |
| Mass actions | 2 | 3 | 4 | 4 |
| Access control (keep security cases away from general IT) | 3 | 1 | 4 | 5 |
| Cost and effort to run | 2 | 5 | 4 | 2 |
| **Weighted total** (sum of weight × score, out of 145) | | **72** | **92** | **125** |

The test scenarios that produced those scores — each one something real analysts do:

1. **The bad rule:** a careless rule opens 120 cases in ten minutes. Close them all with one reason, in one action. (A needed a database script; B and C did it from the screen.)
2. **The busy case:** paste 35 indicators from a report into a case, have them recognised as IP/domain/hash, and see which appeared in earlier cases.
3. **Keyboard only:** create a case, fill every field and add a task without touching the mouse — and time it.
4. **The hand-over:** analyst 1 works a case halfway; analyst 2 on the next shift must understand where it stands in under two minutes.
5. **The screenshot:** paste a screenshot of a process tree into a note, highlight one line, and check it still displays well a month later.
6. **The report:** produce last month's cases by category and median time to close.
7. **The privacy test:** confirm that an IT help-desk user cannot see a case about an insider investigation.

Note what the scorecard does: it turns "the demo looked nice" into evidence that can be defended to management, and it weights the criteria by how often analysts will feel them.

## The systems view { #systems-view }

Looked at as one system, the IMS sits in the middle of the SOC's tools:

```text
   SIEM / security tools                                   Threat Intelligence Platform
   (alerts triaged in the SIEM,                              ^            |
    or sent to the IMS for triage)                     IOCs  |            | known context,
            |                                                |            v earlier sightings
            v                                     +-----------------------------+
      alert fields  --------------------------->  |  INCIDENT MANAGEMENT SYSTEM |  ------> closed cases
                                                  |  case -> tasks -> notes     |          and metrics
                       automated actions and      |  observables across time    |
            SOAR  <------- context --------------> +-----------------------------+
```

- **Input:** alert logs, either directly from a security tool or from the SIEM. Their fields become the first details of a **case** (or "ticket", or whatever your SOC calls one incident).
- **Assignment:** cases are assigned to analysts, either as a whole or **by sub-task / playbook step** (some tools let different analysts own different steps of the same case).
- **Integrations:** observables from the case (for example a malicious domain) are **sent to the TIP**; the **SOAR** platform pulls them to gather enrichment and extra context and writes results back into the case.
- **Working the case:** the analyst works every task in the playbook, decides whether incident response is needed, and records detailed notes of what was done.
- **Output:** a library of **closed cases** with their categories and **metrics**.
- **Across time:** the IMS associates **observables with cases across time** — the same domain, hash or user in different cases is linked, so patterns become visible.

### Worked example: from alert to case, field by field { #alert-to-case }

The SIEM raises this alert (simplified JSON):

```json
{"rule.name":"Fake browser update: script execution after IDS hit",
 "rule.severity":"high","@timestamp":"2026-12-02T06:24:05Z",
 "host.name":"WS-OPS-061","user.name":"m.oduya","source.ip":"10.10.14.61",
 "destination.ip":"203.0.113.47","url.domain":"update-check.velvet-cdn.example",
 "file.hash.sha256":"5d1e...a07c","process.name":"wscript.exe",
 "threat.technique.id":["T1189","T1204.002","T1059.007"],
 "alert.link":"https://siem.corvel.example/alerts/8841203"}
```

The IMS (directly, or via SOAR) turns it into a case:

```text
Case 2026-1192   "Fake browser update: script execution on WS-OPS-061"
  Severity:      High                      (from rule.severity)
  Created:       2026-12-02 06:24 UTC      (from @timestamp)
  Template:      Endpoint malware          (chosen by rule name -> playbook tasks added automatically)
  Assignee:      unassigned -> j.okoro (tier 1, took it at 06:31)
  Tags:          T1189, T1204.002, T1059.007, fake-update
  Source link:   https://siem.corvel.example/alerts/8841203
  Observables:   hostname  WS-OPS-061                       (ioc: no)
                 user      m.oduya                          (ioc: no)
                 ip        203.0.113.47                     (ioc: yes, seen in 1 other case: 2026-0981)
                 domain    update-check.velvet-cdn.example  (ioc: yes, new)
                 hash      5d1e...a07c                      (ioc: yes, new)
  Tasks:         from the "Endpoint malware" playbook (see below)
```

Read the mapping: each alert field fills a case field, the rule name selects a **case template** that adds the right playbook tasks, and the observables are typed (host name, user, IP, domain, hash) and **flagged as IOCs or not** — internal host and user names are observables (useful for searching) but not indicators to share. The line `seen in 1 other case: 2026-0981` is the "observables across time" feature at work: the same IP appeared in a case in October, which the analyst should now open. Finally, the IOCs flagged `yes` are pushed to the TIP when the analyst confirms them.

## IMS features that matter { #features }

Incident management systems vary greatly, and this will be one of your main tools — so you must actually enjoy using it. Some features don't look important on a vendor's slide but make a large difference day to day:

| Feature | Why it matters |
| --- | --- |
| **Playbook-oriented workflow** | Keeps analysts — especially new ones — on a guided path, so the right actions happen in a logical order |
| **Automation integration** (or being part of an automation platform) | Gets the easily automated playbook steps out of the way before a person even opens the case |
| **Rich-text notes, inline pictures and tables** | Notes are far easier to write and read than plain text; an inline screenshot with one line highlighted is invaluable to whoever reads the analysis later |
| **Indicator database / TIP integration** | A must-have: without it, tying a domain or hash to a case, or finding its earlier sightings, is complicated or impossible |
| **Quick keyboard navigation** | Tabbing from field to field without the mouse sounds minor; over thousands of cases it saves a huge amount of time |
| **Built-in knowledge base / wiki** | Puts reference information exactly where analysts need it — inside the case |
| **Workflow customisation** | The tool should bend to your statuses and process, not dictate them |
| **Mass close / open / edit** | When a rule misfires and opens 100 cases, nothing is more painful than closing each one by hand |

**[Supplement]** Add three more to your list: **access control by case** (insider and HR cases must be visible only to a few people), **audit history** (who changed what and when — cases can become legal evidence), and **a reliable API** (so your SOAR, scripts and reporting can read and write cases).

## Playbooks { #playbooks }

"Playbook" means different things in different SOCs — some use it for a whole incident-response plan, some for an automated SOAR workflow. Here it means **a set of expected actions for responding to a type of alert or case**. Playbooks are often implemented in the IMS or SOAR platform, and they:

- contain **required and optional steps** for analysis and closure;
- guide analysts toward **standardised, complete analysis** — even an analyst new to the team (or to security) is led down the necessary path, whether or not they could have produced the steps themselves;
- are **unique for each type of case** — a phishing playbook differs from a malware playbook.

When an analyst assigns themselves a case in the IMS, they are effectively assigning themselves the **set of atomic steps** that make up its playbook. Not every step fits every situation, so steps are labelled mandatory or optional; once every mandatory step is complete, the case can be closed. (Some tools, TheHive among them, let different analysts take individual steps of the same case.)

An analogy: an airline pilot's **checklist**. Pilots are experts, yet they still read the before-take-off checklist every time — not because they don't know the steps, but because under pressure and fatigue even experts skip things. A playbook is the SOC's checklist.

### Worked example: the malicious email wave playbook { #email-playbook }

The simplest form of the phishing playbook has four actions after the trigger: **block all URLs → check proxy logs for clicks → reset passwords for victims → delete the email from inboxes**. Written out fully as Corvel's playbook definition (a readable structure; most IMS and SOAR tools store something similar):

```yaml
playbook: Malicious email wave
applies_to: case template "Phishing - multiple recipients"
attack_mapping: [T1566.001, T1566.002]
steps:
  - id: 1
    name: Collect indicators from the email
    mandatory: true
    detail: sender, reply-to, subject, sending IP, every URL and domain, attachment names and SHA-256
  - id: 2
    name: Block all URLs and domains
    mandatory: true
    detail: proxy / DNS block list; record the block reference in the case
  - id: 3
    name: Find all recipients
    mandatory: true
    detail: message trace by sender + subject + time window; attach the list
  - id: 4
    name: Check proxy logs for clicks
    mandatory: true
    detail: search proxy and DNS logs for the domains from step 1, from first delivery time onwards
  - id: 5
    name: Check for credential submission or execution
    mandatory: true
    detail: POST requests to the phishing site; sign-ins after the click; process creation after attachment open
  - id: 6
    name: Reset passwords and revoke sessions for victims
    mandatory: true
    condition: any user who clicked and submitted, or whose account shows suspicious sign-in
  - id: 7
    name: Delete the email from all inboxes
    mandatory: true
  - id: 8
    name: Submit attachment to sandbox
    mandatory: false
  - id: 9
    name: Notify users who reported it and thank them
    mandatory: false
  - id: 10
    name: Push confirmed IOCs to the TIP
    mandatory: true
```

Line by line, the parts that matter:

- **`applies_to`** — the case template that loads this playbook automatically.
- **`attack_mapping`** — ATT&CK **T1566.001** (Phishing: Spearphishing Attachment) and **T1566.002** (Phishing: Spearphishing Link), so cases using this playbook can be counted by technique.
- **The order** — blocking (step 2) comes before hunting for clicks (step 4). Containment early: every minute the link stays open is another chance for someone to click.
- **`mandatory` vs optional** — the sandbox submission (step 8) is optional because the case may have no attachment; thanking reporters (step 9) is good practice but shouldn't block closure.
- **`condition`** on step 6 — the step only applies to users who meet the condition; the analyst records "not applicable: nobody clicked" when that is the case.

Two steps made concrete. **Step 4**, the proxy search, in Kibana Query Language:

```text
event.dataset : "proxy" and url.domain : ("login-portal.velvet-cdn.example" or "velvet-cdn.example")
```

Token by token: `event.dataset : "proxy"` limits the search to proxy logs; `and` requires both conditions; `url.domain : (... or ...)` matches either domain. Run it with the time range starting at the first delivery. A result looks like:

```text
@timestamp            user.name   source.ip     http.request.method  url.full                                                    http.response.status_code
2026-12-02 09:14:22   t.okafor    10.10.6.71    GET                  https://login-portal.velvet-cdn.example/inv/7731            200
2026-12-02 09:15:03   t.okafor    10.10.6.71    POST                 https://login-portal.velvet-cdn.example/inv/7731/verify     302
2026-12-02 09:41:50   r.vance     10.10.4.23    GET                  https://login-portal.velvet-cdn.example/inv/7731            200
```

Two users clicked. `t.okafor` also sent a **POST** to `/verify` and got a redirect (302) — the classic pattern of a submitted login form — so step 6 applies to him. `r.vance` only loaded the page.

**Step 7**, deleting the email, in Exchange Online (Microsoft Purview) PowerShell:

```powershell
New-ComplianceSearch -Name "Case2026-1187" -ExchangeLocation All `
  -ContentMatchQuery 'from:billing@velvet-cdn.example AND subject:"Invoice overdue" AND received>=2026-12-02'
Start-ComplianceSearch -Identity "Case2026-1187"
New-ComplianceSearchAction -SearchName "Case2026-1187" -Purge -PurgeType SoftDelete
```

Line by line: `New-ComplianceSearch` defines a search named after the case, across every mailbox (`-ExchangeLocation All`), matching the sender, subject and date; `Start-ComplianceSearch` runs it (check its result count — it should match the recipient list from step 3 — before purging); `New-ComplianceSearchAction ... -Purge -PurgeType SoftDelete` removes the matching messages from the mailboxes (soft delete keeps them recoverable for a period, which is safer if the query was wrong). Many email security products offer the same action as a button; the playbook should name whichever your SOC uses.

**Step 6** leaves a trace you can verify. On-premises, a password reset by an administrator or help desk writes event **4724** ("An attempt was made to reset an account's password") on the domain controller: it records who reset (`Subject`) whose password (`Target`). Defenders use it to confirm the reset happened — and to watch for attackers, who reset passwords of accounts they want to take over (ATT&CK **T1098**, Account Manipulation). In a cloud directory the same action appears in the identity provider's audit log. A password reset alone is not enough if the attacker already has a session: revoke sessions and refresh tokens too.

## Creating successful playbooks { #creating-playbooks }

A five-step method:

1. **Careful planning.** Before writing any steps, slow down and break the problem apart: *for this type of issue, what actions might we take?* Brainstorm widely. Catalogues of response actions help here — for example the open-source RE&CT framework, which lists response actions by stage (preparation, identification, containment, eradication, recovery, lessons learned).
2. **Choose the best steps and their order** — with the team's input. You want not just *an* answer but the fastest or best way to the outcome. Put quick containment before deep analysis. Give enough detail to point people in the right direction, but **don't over-define**: a playbook so micro-detailed that it can't fit real situations becomes unmanageable and gets ignored.
3. **Decide which steps are mandatory and which optional.** Every situation differs, so even mandatory steps sometimes won't apply — but the labels encourage good evidence gathering and analysis.
4. **Enter the steps into your IMS or SOAR platform.** They are now draft playbooks the team can test.
5. **Run, measure and revise continuously.** Use the playbook on real cases and measure it: How quickly are steps worked? Should one step be several, or several one? Was anything forgotten? Keep asking: *is this still serving the team in the best possible way?*

### Worked example: building an endpoint-malware playbook { #malware-playbook }

**Step 1 — brainstorm.** The team lists every action it might take when EDR or antivirus flags malware on a workstation:

```text
isolate host via EDR | check if file was quarantined | get process tree | hash lookup in TIP
sandbox the sample | identify initial delivery (email? web? USB?) | search for hash on other hosts
search for C2 domain/IP in proxy & DNS | check user's recent sign-ins | reset user password
collect memory image | full disk image | re-image host | notify user's manager
block hash in EDR | block C2 domain | check persistence (services, tasks, run keys)
write IOCs to TIP | report to vendor
```

**Steps 2 and 3 — choose, order, label.** The team merges, drops and orders:

| # | Step | Mandatory? | Why here |
| --- | --- | --- | --- |
| 1 | Check EDR verdict: blocked/quarantined, or executed? | Yes | Decides how serious the case is |
| 2 | If executed: **isolate host** via EDR | Yes (if executed) | Containment first |
| 3 | Get process tree and parent: how did it arrive? | Yes | Finds the delivery vector (email, web, USB) |
| 4 | Block hash in EDR; block C2 domains/IPs at proxy/DNS | Yes | Stops spread and callbacks |
| 5 | Search hash and C2 indicators across all hosts and logs | Yes | Scoping: is it one host or many? |
| 6 | Check persistence (services 7045, scheduled tasks 4698, run keys) | Yes (if executed) | Decides clean-up vs re-image |
| 7 | Sandbox the sample | No | Useful when the process tree is unclear |
| 8 | Memory image | No | Only for suspected targeted attacks |
| 9 | Re-image host, reset user password if credentials may be exposed | Yes (if executed) | Recovery |
| 10 | Push IOCs to TIP; categorise case | Yes | Feeds future cases and metrics |

Dropped: "full disk image" (only for legal cases — that gets its own playbook), "notify manager" (moved to the communication plan), "report to vendor" (optional note in step 10).

**Step 4 — enter into the IMS** as the "Endpoint malware" case template — the one case `2026-1192` above used.

**Step 5 — measure and revise.** After 20 cases, the median minutes per step:

| Step | Median minutes | Skipped as "not applicable" | Observation |
| --- | --- | --- | --- |
| 1 Check verdict | 2 | 0/20 | Fine |
| 3 Process tree | 9 | 0/20 | Fine |
| 4 Block | 6 | 0/20 | Analysts copy indicators by hand — **automate in SOAR** |
| 5 Scope across hosts | 21 | 0/20 | Slowest step; four different searches — **merge into one saved search** |
| 6 Persistence | 14 | 13/20 | Mostly skipped because the malware was blocked before running — fine, keep conditional |
| 7 Sandbox | 11 | 16/20 | Rarely used — keep optional |
| — | — | — | **Missing:** 3 cases needed "check whether the user's browser saved passwords were exposed" — **add as optional step** |

Version 2 of the playbook automates step 4, merges step 5 into one saved search, and adds the missing step. That's the living-document loop in action.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The six kinds of SOC data and the jobs of the IMS, TIP, SIEM, SOAR and knowledge base are unchanged, and the IMS is still the SOC's memory: alerts in, cases worked through tasks, closed and categorised cases and metrics out, with observables linking cases across time. The advice on choosing one — analysts live in it, test it hands-on, don't buy the demo — is as true as ever. Playbooks as sets of expected actions with mandatory and optional steps, built by planning, ordering, labelling, implementing and revising, are still how SOCs make response consistent.

!!! info "[Changed] What has changed"
    - **Case management moved into SIEM and XDR consoles.** Many SOCs now work cases in the incident queue of their XDR or SIEM (for example Microsoft Defender XDR with Microsoft Sentinel, or the case features of other XDR and "autonomous SOC" platforms), where alerts are grouped into incidents automatically. Stand-alone SIRPs remain common where SOCs use several vendors or need strict separation of case data.
    - **TheHive changed its licensing.** TheHive 4 was open source; TheHive 5 and later are developed by StrangeBee with licence tiers. The free Community edition is for non-commercial use (learning, research, home labs) and must be requested and activated; commercial use needs a paid Gold, Platinum or (from version 6) ONE licence, the last including the TheHive Flow automation feature. Open-source alternatives such as DFIR-IRIS are popular with small teams. The [TheHive page](thehive.md) of this section covers it in detail.
    - **Playbooks got a standard format.** OASIS CACAO Security Playbooks version 2.0 (Committee Specification, November 2023) defines a machine-readable way to describe, share and run playbooks across tools. Adoption is still limited, but it is the direction for sharing playbooks between organisations and products.
    - **Public playbooks exist.** CISA publishes federal incident and vulnerability response playbooks, a useful starting point for planning; NIST SP 800-61 Revision 3 (April 2025) frames incident response around the CSF 2.0 functions and expects organisations to maintain procedures like these.
    - **AI joined the case.** Most case-management and SOAR products now generate case summaries, suggest next steps and draft reports with AI, and some run playbook steps through AI agents. It speeds up writing, but the case record still needs a human who checks what was actually done.
    - **RE&CT is a catalogue, not a living standard.** The RE&CT response-action catalogue is still useful for brainstorming, but its update activity is uncertain; check it against current tools before copying steps.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't run security cases in IT's general ticketing system without access control.** Insider, HR and executive cases — and the details of an intrusion — must not be readable by everyone who can read help-desk tickets, including an attacker who has compromised an IT account.
    - **Don't let automated playbook steps take disruptive actions without approval rules.** Isolating a server, disabling an executive's account or purging mail across the company should need a human approval step (four-eyes) unless the trigger is very high fidelity.
    - **Don't write over-detailed playbooks.** Thirty-step playbooks get skipped; keep steps outcome-focused and link to how-to pages in the knowledge base.
    - **Don't treat "playbook complete" as "case understood".** A checklist guarantees the minimum, not the thinking. Analysts must still ask what the steps don't cover.
    - **Don't purge mail before you have counted what the search matches.** Check the search results against the recipient list first; a too-broad query can delete legitimate mail company-wide.
    - **Don't paste live malicious links into case notes.** Defang them (for example `hxxps://login-portal[.]velvet-cdn[.]example`) so nobody clicks them by accident; the threat intelligence section covers this.

## Practice questions { #quiz }

### Question 1

Your manager wants to save money by working security cases in the IT help desk's ticketing system. List four things you would test or check before agreeing, and explain why each matters.

??? success "Answer and explanation"
    (1) **Access control** — can security cases (especially insider and HR cases, or details of an ongoing intrusion) be hidden from help-desk staff and from general IT accounts that an attacker might compromise? (2) **Observables and TIP integration** — can it store IPs, domains and hashes as typed fields, find earlier cases with the same indicator and send confirmed IOCs to the TIP? Without this, linking cases over time is nearly impossible. (3) **Playbook / task workflow** — can a case template add mandatory and optional tasks, and can cases close only when mandatory tasks are done? (4) **Mass actions and keyboard speed** — run the "bad rule" scenario (close 120 cases in one action) and the keyboard-only test; analysts will feel these every day. Others worth testing: rich-text notes with screenshots, an API for SOAR, metrics and categorisation, and audit history. Score the results against the alternatives rather than deciding from a demo or price alone.

### Question 2

In the malicious email wave playbook, why does "block all URLs and domains" come before "check proxy logs for clicks"? And why is "reset passwords" conditional?

??? success "Answer and explanation"
    Blocking first is **containment before analysis**: while you search for clicks, more recipients may be opening the email; every minute the link stays reachable is another chance for a credential to be stolen. The block is quick, reversible and low-risk, so it goes first. The click search then tells you who was exposed *before* the block. Password reset is **conditional** because it only makes sense for users who clicked and submitted credentials (for example a POST to the phishing site followed by a redirect) or whose accounts show suspicious sign-ins afterwards; resetting all 40 recipients' passwords would cause disruption without benefit. When the condition is met, reset the password **and** revoke sessions and tokens, and verify the reset (for example event 4724 or the identity provider's audit log).

### Question 3

After 20 cases, your endpoint-malware playbook shows: step 5 (scoping) takes a median 21 minutes; step 7 (sandbox) is skipped in 16 of 20 cases; three cases needed a step that isn't in the playbook. What would you change, and what would you *not* change?

??? success "Answer and explanation"
    Change: **speed up step 5** — find out why it's slow (here, four separate searches) and merge them into one saved search or automate it in SOAR, so scoping across hosts takes minutes; **add the missing step** as an optional step (it was needed in only 3 of 20 cases), with a short how-to link. Don't change: **step 7 stays optional** — being skipped 16 times is exactly what "optional" means, and it is still valuable when the process tree is unclear; don't delete it, and don't make it mandatory either. Also check whether any mandatory step is routinely marked "not applicable" — if so, make it conditional. Record the changes as a new playbook version so cases can be compared before and after.

## Related { #related }

- [Incident Management & Playbooks — section overview](index.md)
- [Incident categorisation](categorisation.md) — the next page: VERIS, the federal scheme and what to measure
- [Signature and anomaly alerts](../events-alerts/signatures-anomalies-workflow.md) — the previous section: when an alert becomes a case
- [What a SOC runs on](../soc-foundations/soc-info-docs-metrics.md) — the SOC as a system, its documents and metrics
- [Automation, orchestration and SOAR](../automation/automation-vs-orchestration-soar.md) — automating playbook steps
- [SOAR use cases and tools](../automation/use-cases-tools.md) — enrichment, blocking with four-eyes, and traceability
- [Closing a case well](../quality-review/documentation-classification.md) — documentation and classification at closure
- [Choosing a response](../intrusion-response/choosing-response.md) — from ignore to rebuild
- [Email, web and host containment](../containment/smtp-proxy-waf-host.md) — the blocks a phishing playbook uses
- [Email attacks and assessing links](../investigation/email-links-phishing.md) — investigating the phishing itself
