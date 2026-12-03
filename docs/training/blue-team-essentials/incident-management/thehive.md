---
title: "TheHive — How a Case Flows, Assigning Cases and Tasks, Case Templates, Observables and Cortex, Closing a Case, and What to Demand from Any IMS"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - playbooks
  - thehive
---

# TheHive — How a Case Flows, Assigning Cases and Tasks, Case Templates, Observables and Cortex, Closing a Case, and What to Demand from Any IMS { #thehive }

!!! abstract "What this page covers"
    The first page of this section described what an incident management system (IMS) must do; the second described how to categorise what it holds. This page makes both concrete with one real, widely used tool: **TheHive**, a security incident response platform. You will see its building blocks — **alerts**, **cases**, **case templates** (playbooks), **tasks** with their **task logs**, **observables**, and the companion engine **Cortex** with its **analyzers** and **responders** — and follow one invented phishing-wave case through all of them: a SIEM alert sent to TheHive through its API (the request read line by line), triage in the alert queue, a case built from a template whose tasks are grouped by kill-chain stage, **tasks split between a newer and a senior analyst** and handed over at shift change, **observables** entered in bulk with the *IOC* and *sighted* flags set for stated reasons, Cortex reports read taxonomy by taxonomy, and finally **closure** with a resolution, an impact status, categorisation fields and a closing summary — plus how a month of closures turns into metrics. Even if your SOC uses a different IMS, every concept maps across; a mapping table shows how. The page ends with the checklist every IMS should pass, and the 2026 view covers TheHive 5.x and 6, the licence editions, TheHive Flow, the MCP server and Cortex 4.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The company (Corvel), hostnames, usernames, analysts, domains (all under `.example`), IP addresses (documentation ranges), hashes, case numbers, times and counts are invented for illustration. TheHive, Cortex and StrangeBee are real products and a real company, described in our own words; API fields and screens change between versions, so check the documentation for the version you run.

## The 8 key points { #key-points }

1. **TheHive** is a security-focused IMS that is popular for learning and widely used in practice. Its model is typical of security IMSs, so learning it teaches you the shape of almost any IMS.
2. Its entities: **alerts** arrive in a queue (from a SIEM, email, a TIP); an analyst **ignores** them, **imports** them as a **case**, or **merges** them into an existing case. A **case template** (the playbook) fills the case with **tasks**; each task has a **task log** (worklog) for notes.
3. **Observables** are the interesting pieces of data in a case — IPs, domains, URLs, hashes, filenames, usernames, hostnames. Each can be flagged **IOC** (we believe it indicates compromise) and **sighted** (it was actually seen in our environment). They are not all malicious by definition.
4. **Cortex**, a companion engine, runs **analyzers** on observables (enrichment: reputation, WHOIS, passive DNS, sandbox) and **responders** on cases, tasks or observables (actions: send an email, block a domain, start collection). Enrichment becomes a button click.
5. **Both cases and tasks can be assigned.** Not every IMS allows task-level assignment. It lets several people work one case in parallel, suits **tierless** SOCs, lets newer analysts learn from senior analysts' task logs, balances load, and makes **shift changeover** easier.
6. A good case template mirrors the **investigative questions and response actions** for one case type, and can group tasks by stage (for example **delivery, exploitation, installation, command and control, actions on objectives**).
7. **Closing** a case means recording whether it was a **true or false positive**, its **categories** and **impact**, and a short **summary** of what happened and how it was resolved. Aggregated over time, closures are the organisation's best source of threat intelligence about itself and the evidence for spending decisions.
8. Choose your IMS with great care: **test the interface**, create cases from **validated** alerts, **parse alert context into fields**, let **playbooks drive tasks**, enter observables **as they are found (ideally automatically)**, **close with categorisations**, and **use the metrics** to improve.

## Why this matters in a SOC { #why }

Analysts spend more hours in the IMS than in any other tool. When it fits the workflow, it disappears: you open a case, the steps are there, enrichment is a click, and the next analyst can pick up exactly where you stopped. When it doesn't fit — extra clicks, workarounds, fields copied by hand from the SIEM — every case costs a few extra minutes and a little morale, multiplied by thousands of cases a year.

Knowing one real IMS in depth also gives you a **reference model**. When you meet a different product (a commercial SIRP, a SOAR's case module, an XDR console's incident view, or a help-desk tool adapted for security), you can ask precise questions: Where are my observables? Can I assign a single task? Where does the playbook come from? What must be filled in to close? How do closures become metrics? TheHive answers each of those clearly, which is why it makes a good teacher.

## TheHive in one picture { #model }

An analogy first: a busy restaurant kitchen. **Orders** come in from the dining room (alerts from the SIEM). The head chef looks at each order and either rejects it (a duplicate or mistaken order), opens a **ticket** for it (a case), or adds it to a table's existing ticket (merging). Each dish has a **recipe card** (case template) listing the steps; each step goes to a **station** (a task) that a particular cook can own, and cooks scribble notes on the ticket as they work (task logs). The **ingredients** used are recorded (observables), and some go to the **food-safety lab** for testing (Cortex analyzers). When the last step is done the ticket is closed with a note — and at the end of the month, the tickets tell the owner what sold, what went wrong and where to invest.

Back to the technical reality — TheHive's entities and how they relate:

```text
 SIEM / EDR / email / TIP                        Cortex
          |                                (analyzers, responders)
          v                                        ^
   [ Alert queue ]  -- ignore --> (closed alert)   | run on observables / case / task
          |
     import / merge
          v
      [ Case ] <---- case template (playbook): title prefix, severity, TLP/PAP, tags, tasks
       |   |   \
       |   |    +--> TTPs (ATT&CK techniques), pages, attachments, timeline
       |   +-------> Observables  (type, value, IOC flag, sighted flag, tags, TLP)
       +-----------> Tasks (group, order, assignee, mandatory)  --> task logs (notes, files)
```

Line by line: alerts arrive in a **queue** from any connected source; an analyst either **ignores** an alert (false positive or noise), **imports** it as a new case, or **merges** it into an existing case (the same incident seen again). Importing can apply a **case template**, which sets the title prefix, severity, **TLP** (Traffic Light Protocol — who may see it) and **PAP** (Permissible Actions Protocol — what you may do with it), tags and the **task list**. The case then accumulates **tasks** (each with its own log), **observables**, ATT&CK **TTPs**, pages of free-form notes, attachments and an automatic **timeline**. Cortex sits beside TheHive and runs analyzers and responders on request (or automatically).

| TheHive term | Generic IMS term | What it holds |
| --- | --- | --- |
| Alert | Alert, event, notable, detection | One signal from a tool, not yet confirmed |
| Case | Case, incident, ticket | One investigation, from creation to closure |
| Case template | Playbook, runbook, workflow | The default tasks and settings for a case type |
| Task | Playbook step, sub-task, activity | One unit of work with an owner and a status |
| Task log | Worklog, work notes, activity notes | What was done and found, with evidence |
| Observable | Artifact, indicator, entity, evidence | Typed data points; some flagged as IOCs |
| Cortex analyzer | Enrichment, integration action | Look up an observable in an internal or external source |
| Cortex responder | Response action, playbook action | Do something: notify, block, collect |

## The workflow, end to end: one phishing wave { #workflow }

### Step 1 — the SIEM sees something and sends an alert { #step-alert }

On 3 December at 09:31, Corvel's SIEM rule *Office application spawned a script interpreter* fires on workstation `CORV-WS-0412`. The evidence behind it is a process-creation event. On Windows, two sources can record it:

- **Windows Security event 4688** (*A new process has been created*) — written by Windows when process-creation auditing is enabled (and, for the full command line, when the policy to include command lines is on). It records the new process, its parent and the user. Attackers care because it exposes exactly what they run, including encoded PowerShell; that is why they try to blend in with legitimate tools.
- **Sysmon event ID 1** (*Process creation*) — from Microsoft's free Sysmon tool, with richer fields: hashes of the image, the parent's full command line, and a process GUID that links related events. Sysmon **event 3** (network connection) and **event 22** (DNS query) add which hosts the new process contacted.

The relevant Sysmon event, simplified:

```text
EventID: 1
UtcTime: 2026-12-03 09:31:07.412
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -nop -w hidden -enc SQBFAFgA...
ParentImage: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ParentCommandLine: "WINWORD.EXE" /n "C:\Users\m.alvarez\Downloads\Invoice_88231.docm"
User: CORVEL\m.alvarez
Hashes: SHA256=7A3F0C9E51D2B84F06E3A9C1D5B7E2F40819C6A3D5E7B9F1024C6E8A0B2D4F61
```

Field by field: **`Image`** is the new process (PowerShell); **`CommandLine`** shows `-nop` (no profile), `-w hidden` (hidden window) and `-enc` (a Base64-encoded command, truncated here) — a classic pattern for hiding what runs; **`ParentImage`** is Word, which should almost never start PowerShell; **`ParentCommandLine`** names a **macro-enabled** document (`.docm`) in the Downloads folder; **`User`** tells us whose session; **`Hashes`** is the hash of `powershell.exe` itself (a legitimate binary — useful to confirm it isn't a renamed impostor, not an IOC). In ATT&CK terms this is **T1204.002** (User Execution: Malicious File) leading to **T1059.005** (Command and Scripting Interpreter: Visual Basic, the macro) and **T1059.001** (PowerShell), after delivery by **T1566.001** (Phishing: Spearphishing Attachment).

The SIEM (or a SOAR between the SIEM and TheHive) creates the alert through TheHive's REST API:

```bash
curl -s -X POST "https://thehive.corvel.example/api/v1/alert" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" \
  -H "Content-Type: application/json" \
  -d @alert-0142.json
```

Line by line: `-X POST` to `/api/v1/alert` asks TheHive to **create an alert** (version 1 of the API); the `Authorization` header carries an **API key** belonging to a service account (kept in an environment variable, never in the script); `Content-Type` says the body is JSON; `-d @alert-0142.json` sends the body from a file. The file:

```json
{
  "type": "siem-rule",
  "source": "corvel-siem",
  "sourceRef": "R0142-20261203T093107-CORV-WS-0412",
  "title": "Office application spawned PowerShell on CORV-WS-0412",
  "description": "WINWORD.EXE started powershell.exe with -enc. Document: Invoice_88231.docm. User: m.alvarez. Rule R0142.",
  "severity": 3,
  "tlp": 2,
  "pap": 2,
  "tags": ["rule:R0142", "attack:T1204.002", "attack:T1059.001"],
  "observables": [
    {"dataType": "hostname", "data": "CORV-WS-0412"},
    {"dataType": "other",    "data": "m.alvarez", "message": "user account"},
    {"dataType": "filename", "data": "Invoice_88231.docm", "ioc": true}
  ]
}
```

Line by line: **`type`** and **`source`** say what produced the alert; **`sourceRef`** must be **unique per source** — TheHive uses `type` + `source` + `sourceRef` to refuse duplicates, so the SIEM can safely retry; **`title`** and **`description`** carry the context the analyst needs without opening the SIEM; **`severity`** is 1 (low) to 4 (critical), here 3 (high); **`tlp`** 2 means AMBER (share only inside the organisation and with those who need to know) and **`pap`** 2 means AMBER (passive or limited active actions only — this decides later which Cortex analyzers may run); **`tags`** carry the rule and ATT&CK IDs for searching and metrics; **`observables`** pre-parse the key fields so nobody copies them by hand — this is the "parse context into fields" requirement in practice.

TheHive answers with the created alert, roughly:

```json
{"_id": "~40968312", "_type": "Alert", "title": "Office application spawned PowerShell on CORV-WS-0412",
 "status": "New", "severity": 3, "observableCount": 3, "createdAt": 1796290268000}
```

`_id` is TheHive's internal ID; `status: New` puts it in the queue; `createdAt` is a timestamp in milliseconds. Within ten minutes, two similar alerts arrive for `CORV-WS-0377` and `CORV-LT-1102`, with the same document name.

### Step 2 — triage in the alert queue { #step-triage }

Analyst **a.nguyen** (eight months in the SOC) opens the queue. TheHive marks the three alerts as **similar** because they share the observable `Invoice_88231.docm`. She checks the first: Word starting hidden, encoded PowerShell is not something Corvel's software does, and the mail gateway confirms 14 deliveries of an email with that attachment. It is a **validated** alert — only now does it become a case. She **imports** the first alert with the case template *Phishing wave – attachments* and **merges** the other two alerts into the same case, because they are the same incident seen on more machines. TheHive creates case **#2026-1214**, titled `[Phish-Attach] Office application spawned PowerShell on CORV-WS-0412`, with the template's severity, TLP, tags and tasks.

### Step 3 — the case template lays out the work { #step-template }

The case template is the playbook. Corvel's template, as it would be exported (simplified):

```json
{
  "name": "phishing-wave-attachments",
  "displayName": "Phishing wave – attachments",
  "titlePrefix": "[Phish-Attach]",
  "severity": 3, "tlp": 2, "pap": 2,
  "tags": ["phishing", "attachment"],
  "tasks": [
    {"order": 0, "group": "1 Delivery",      "title": "Scope the wave: all recipients, senders, subjects, attachment hashes", "mandatory": true},
    {"order": 1, "group": "1 Delivery",      "title": "Purge the message from all mailboxes and block the sender",           "mandatory": true},
    {"order": 2, "group": "2 Exploitation",  "title": "Find who opened the attachment and whether macros ran",               "mandatory": true},
    {"order": 3, "group": "3 Installation",  "title": "Analyse the document and the dropped payload (sandbox or static)",    "mandatory": false},
    {"order": 4, "group": "3 Installation",  "title": "Check persistence on affected hosts (scheduled tasks, run keys)",     "mandatory": true},
    {"order": 5, "group": "4 C2",            "title": "Identify C2 domains/IPs; search all hosts for contact; block",        "mandatory": true},
    {"order": 6, "group": "5 Actions",       "title": "Look for credential theft, lateral movement or data access",          "mandatory": true},
    {"order": 7, "group": "6 Response",      "title": "Isolate and reimage affected hosts; reset affected users' passwords",  "mandatory": true},
    {"order": 8, "group": "6 Response",      "title": "Share IOCs with the TIP and notify users who received the email",     "mandatory": false}
  ]
}
```

Line by line: **`name`/`displayName`** identify the template; **`titlePrefix`** marks every case built from it, so the queue shows the case type at a glance; **`severity`, `tlp`, `pap`, `tags`** are defaults the analyst can change; each **task** has an **`order`**, a **`group`** — here the stages of the cyber kill chain (delivery, exploitation, installation, command and control, actions on objectives) plus a response group — a **`title`** that states the investigative question or action, and a **`mandatory`** flag. The groups help analysts see **where in the attack** each question sits, and help reviewers notice when a stage was skipped. Mandatory tasks must be completed (or explicitly closed) before the case can be closed; optional ones such as deep malware analysis are done when they add value.

### Step 4 — assigning cases and tasks { #step-assign }

TheHive lets you assign the **case** to an owner *and* each **task** to someone, possibly different. Many IMSs only allow assignment at case level — whoever takes the case must do every step, and if they don't know how to do one, the case stalls. Task-level assignment changes that:

| Task | Assignee | Why |
| --- | --- | --- |
| Case owner | a.nguyen | She validated the alert and coordinates |
| 1. Scope the wave | a.nguyen | Mail-gateway searches — she does these daily |
| 2. Purge and block | a.nguyen | Routine, playbook-scripted |
| 3. Who opened it / macros ran? | a.nguyen | SIEM searches on process events |
| 4. Analyse document and payload | **r.patel** | Senior analyst; malware analysis is new to a.nguyen |
| 5. Persistence check | a.nguyen | With r.patel's indicators from task 4 |
| 6. C2 identification and search | **r.patel** → a.nguyen | r.patel extracts C2 from the payload; a.nguyen runs the fleet-wide search |
| 7. Credential theft, lateral movement | **r.patel** | Needs experience with authentication logs |
| 8. Isolate, reimage, reset | a.nguyen | Requests via IT; tracked in the task |
| 9. Share IOCs, notify users | a.nguyen | Optional; done |

Both work **in parallel**: while r.patel detonates the document in a sandbox, a.nguyen purges the email and finds who opened it. The benefits are concrete:

- **Learning on the job.** a.nguyen reads r.patel's task log for task 4. Over a few cases, those logs become step-by-step instructions, and next month she takes task 4 herself with r.patel reviewing. This is how a **tierless** SOC grows people without a separate tier for "hard" work.
- **Load balancing.** The team lead sees open tasks per person, not just cases per person, and can move one task rather than a whole case.
- **Shift changeover.** At 17:00 a.nguyen hands over. Because work is split into tasks with owners and logs, the hand-over is precise:

```text
Case #2026-1214 [Phish-Attach] – handover 17:00 a.nguyen -> j.kowalski (night shift)
Done:     T1 scope (14 recipients, 3 opened), T2 purge + block, T3 openers confirmed (3 hosts)
          T4 r.patel: payload = downloader; C2 domains in observables (IOC, sighted)
In prog:  T5 persistence: CORV-WS-0412 done (task found + removed), 0377 and LT-1102 pending -> reassigned to j.kowalski
          T8 reimage: ticket IT-55821 raised, 0412 isolated; 0377 and LT-1102 isolation approved, not yet done
Waiting:  T7 r.patel back 08:00 – no lateral movement found so far (see task log)
Watch:    proxy/DNS for the 3 C2 domains – search saved as "case-2026-1214-c2"
```

Line by line: each line names tasks by number, so the night analyst opens exactly those tasks and reads their logs; **Done** lists what not to repeat; **In progress** shows what was reassigned (the task, not the whole case); **Waiting** names who and when; **Watch** points to a saved search.

### Step 5 — observables: entering, flagging and correlating { #step-observables }

Observables are the interesting snippets found during the investigation. TheHive has built-in types (`ip`, `domain`, `fqdn`, `url`, `hash`, `filename`, `mail`, `mail-subject`, `hostname`, `user-agent`, `registry`, `other` and more) and you can add your own. Several values of the same type can be pasted **one per line** to create them in one go — very handy when a sandbox report lists a dozen domains.

Two flags carry meaning:

- **IOC** — we believe this value indicates malicious activity. Not every observable is an IOC: the victim's hostname and username are important *data* in the case, but not indicators of compromise.
- **Sighted** — this value was **actually seen in our environment** (a host resolved the domain, a mailbox received the email). An IOC from a threat report that never appeared at Corvel is an IOC but not sighted.

Case #2026-1214's observables after the analysis task:

| Type | Value | IOC | Sighted | Why |
| --- | --- | --- | --- | --- |
| mail | `billing@supplier-payments.example` | ✔ | ✔ | Sender of all 14 emails |
| mail-subject | `Overdue invoice 88231 – action required` | ✔ | ✔ | Subject of the wave |
| filename | `Invoice_88231.docm` | ✔ | ✔ | Attachment |
| hash | `C41E7B09A8D3F2650B1E9C4D7A2F8E3B60C5D1A9F7E2B4C08D3A6F1E5B9C2D70` | ✔ | ✔ | SHA-256 of the attachment (invented) |
| domain | `docs-invoice-portal.example` | ✔ | ✔ | Macro downloaded the payload from here (3 hosts) |
| domain | `cdn-sync-updates.example` | ✔ | ✔ | C2, contacted by 2 hosts |
| domain | `telemetry-stat.example` | ✔ | ✔ | Backup C2, contacted by 1 host |
| ip | `203.0.113.45` | ✔ | ✔ | Resolved address of the first C2 domain |
| hostname | `CORV-WS-0412`, `CORV-WS-0377`, `CORV-LT-1102` | — | ✔ | Affected hosts (data, not IOCs) |
| other | `m.alvarez`, `d.osei`, `k.lindqvist` | — | ✔ | Users who opened the document |

The three domains were pasted in one box, one per line, with **IOC** and **sighted** switched on: the macro would have contacted them, and DNS logs show it did — they are part of an **active compromise attempt in our environment**, not just names from a report. Had a.nguyen been entering domains from an external report about a campaign not yet seen at Corvel, she would leave **sighted** off.

To fill the *sighted* column honestly, she searched DNS logs for the three domains across all hosts. In Kibana Query Language (KQL) over Zeek DNS data:

```text
event.dataset : "zeek.dns" and dns.question.name : ("docs-invoice-portal.example" or "cdn-sync-updates.example" or "telemetry-stat.example")
```

Token by token: `event.dataset : "zeek.dns"` keeps only Zeek's DNS log records; `and` requires both conditions; `dns.question.name : ( ... or ... )` matches any of the three names in the queried name field. The result, as a table:

```text
@timestamp               source.ip      dns.question.name             dns.answers.data
2026-12-03 09:31:09.884  10.20.4.112    docs-invoice-portal.example   198.51.100.23
2026-12-03 09:31:14.120  10.20.4.112    cdn-sync-updates.example      203.0.113.45
2026-12-03 09:38:52.301  10.20.4.77     docs-invoice-portal.example   198.51.100.23
2026-12-03 09:39:01.947  10.20.4.77     cdn-sync-updates.example      203.0.113.45
2026-12-03 09:44:30.512  10.20.9.15     docs-invoice-portal.example   198.51.100.23
2026-12-03 09:44:36.003  10.20.9.15     telemetry-stat.example        203.0.113.88
```

Three internal addresses (the three affected hosts) each fetched the payload domain within seconds of opening the document, then contacted a C2 domain — sighted, with times that also feed the timeline. (KQL itself is taught properly in the SIEM section of this foundations part.)

**Correlation across cases** is the long-term payoff. Because observables are typed and stored, TheHive shows when the same value appears in **other cases or alerts**. Three weeks later, a new alert includes `cdn-sync-updates.example`; TheHive links it to case #2026-1214 immediately, and the analyst starts with everything already learned. Observables flagged as IOCs can also be **exported to a threat intelligence platform** such as MISP — covered in the threat intelligence platforms section.

### Step 6 — Cortex: analyzers and responders { #step-cortex }

**Cortex** is a separate engine that TheHive calls. It has two kinds of modules:

- **Analyzers** take an observable and return information: reputation services, WHOIS and passive DNS, geolocation, sandbox detonation, internal lookups (is this user in the VIP list? which asset owner?), and your own TIP. Results come back as a full report plus short **taxonomies** — one-line summaries shown as coloured labels next to the observable.
- **Responders** take a case, task, alert or observable and **do** something: send a notification email, add a domain to a proxy block list, open a ticket for IT, start an evidence-collection job on an endpoint.

a.nguyen selects the three domains and runs the analyzers enabled for `domain`. The labels that come back look like this:

```text
docs-invoice-portal.example   [CorvelTIP:Match="no"]  [Whois:Age="4 days"]  [Reputation:Score="malicious 9/72"]
cdn-sync-updates.example      [CorvelTIP:Match="no"]  [Whois:Age="4 days"]  [PassiveDNS:IPs="203.0.113.45"]
telemetry-stat.example        [CorvelTIP:Match="no"]  [Whois:Age="11 days"] [Reputation:Score="unknown 0/72"]
```

Each label is a **taxonomy**: `namespace:predicate="value"`, coloured by level — **info** (blue), **safe** (green), **suspicious** (orange), **malicious** (red). Read across the first line: our own TIP has never seen it; the domain was **registered four days ago** (a strong suspicion signal for a "supplier portal"); one reputation service scores it malicious. The third domain is **unknown** everywhere — absence of reputation is not innocence, and the DNS evidence above outweighs it.

Then she runs the **responder** that adds domains to the proxy block list, and another that emails the 14 recipients a warning. Each run is recorded in the case, so the timeline shows who blocked what, and when.

**[Caution]** Analyzers that query **external** services reveal what you are looking at. Cortex lets administrators give each analyzer a **maximum TLP and PAP**: an observable marked TLP:RED or PAP:RED is not sent to an outside service. Set those limits deliberately — the analysis OPSEC section of this track explains why a lookup can tip off an attacker.

### Step 7 — closing the case { #step-close }

The case is done when all **mandatory** tasks are complete. Closure in TheHive asks for:

- a **resolution status** — *True positive*, *False positive*, *Indeterminate*, *Duplicated* or *Other*;
- an **impact status** — *With impact*, *No impact* or *Not applicable*;
- a **summary** — the short story of the case.

Corvel also requires the **custom fields** from its categorisation scheme (described on the previous page): outcome, initial access, ATT&CK initial technique, actor type, attributes affected and detection source. The closing note:

```text
Resolution: True positive          Impact: With impact
Initial access: Email/phishing     ATT&CK initial: T1566.001
Actor type: External               Attributes: Integrity (code executed), Confidentiality (none confirmed)
Detection source: SIEM rule R0142 (Office -> PowerShell)

Summary:
14 users received "Overdue invoice 88231" from billing@supplier-payments.example with a macro-enabled
Word attachment. 3 users opened it and enabled macros (CORV-WS-0412, CORV-WS-0377, CORV-LT-1102).
The macro ran encoded PowerShell that downloaded a downloader from docs-invoice-portal.example and
created a scheduled task for persistence (T1053.005); 2 hosts reached C2 at cdn-sync-updates.example,
1 at telemetry-stat.example. No credential theft or lateral movement found. Emails purged (14/14),
sender and 3 domains blocked, 3 hosts isolated and reimaged, 3 passwords reset. Time from first alert
to containment of all hosts: 3 h 52 min. Recommendation: block macros in documents from the internet
for the finance group (currently exempt).
```

Line by line: the first block records the **classification** — true positive with impact, how it got in, who, what was affected, how we found out; the summary gives the **delivery vector**, the **detection method**, the **impact** and the **systems affected**, then what was done and how long it took, and ends with a recommendation. Someone reading only this note in a year's time understands the incident.

The same closure can be done through the API, for example by a SOAR once the last task completes:

```bash
curl -s -X PATCH "https://thehive.corvel.example/api/v1/case/~8237064" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" -H "Content-Type: application/json" \
  -d '{"status": "TruePositive", "impactStatus": "WithImpact", "summary": "14 users received ..."}'
```

`PATCH` updates only the fields given; `status` set to a closed value closes the case; `impactStatus` and `summary` complete the closure.

### Step 8 — closures become metrics { #step-metrics }

Don't underestimate classification at closure. Over months it becomes the organisation's **best threat intelligence about itself**: which attacks are common, which cause impact, which controls catch them. Corvel's November closures, counted from the fields above:

| Case template | Cases | True positive | With impact | Median time to contain | Top initial access |
| --- | --- | --- | --- | --- | --- |
| Phishing wave – attachments | 9 | 6 | 2 | 3.5 h | Email (macro document) |
| Phishing – credential harvest | 14 | 11 | 3 | 1.2 h | Email (link) |
| Endpoint malware | 22 | 9 | 4 | 5.1 h | Removable media 3, web download 6 |
| Suspicious sign-in | 31 | 5 | 1 | 0.8 h | Valid account (stolen creds) |

Reading it: macro documents caused two impactful incidents and both came from the finance group, which is exempt from Corvel's macro-blocking policy — the evidence for removing the exemption. Endpoint malware takes longest to contain, which points at the isolation approval step in that playbook. And these figures go back to the **threat intelligence team** as feedback: what actually reaches Corvel, as opposed to what reports say is out there.

## What to demand from any IMS { #ims-checklist }

TheHive is one choice among many. Whatever you use, it should pass these tests:

| Requirement | Test it like this |
| --- | --- |
| **Usable interface** | Have two analysts work five real past cases in a trial. Count clicks and minutes. If the interface makes people miserable, nothing else matters. |
| **Cases come from validated alerts** | Alerts queue separately from cases; ignore/import/merge is one step each. |
| **Alert context parsed into fields** | A SIEM alert arrives with host, user, rule and indicators already in fields and observables — no copying. |
| **Playbooks drive tasks** | Choosing a case type creates its tasks automatically; tasks can be mandatory or optional and grouped. |
| **Task-level assignment** | One case, two owners, parallel work, clean hand-over. |
| **Observables, entered as found — ideally automatically** | Bulk entry, typed values, IOC/sighted flags, correlation with other cases, export to the TIP. |
| **Close with categorisations** | Required closure fields that match your categorisation scheme. |
| **Metrics out** | Dashboards or an API good enough to produce the monthly report without spreadsheets. |

At minimum, the IMS should allow **customised workflows**, **custom metrics** and **playbooks broken into steps** that analysts can follow and annotate. If there is one SOC tool worth spending extra time and money choosing, it is this one: a good IMS becomes a natural extension of the team's process.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    TheHive is actively developed and still a common choice for learning and for real SOCs, and its model — alerts, cases built from templates, tasks with logs, typed observables with IOC and sighted flags, enrichment and response through Cortex, and categorised closure — is still the standard shape of a security IMS. Task-level assignment, parsing alert context into fields and closing with categorisation are still the habits that separate a good IMS setup from a frustrating one.

!!! info "[Changed] What has changed"
    - **The licensing model.** TheHive 4 was open source and is no longer maintained. TheHive 5 and later are developed by **StrangeBee** under licence. The free **Community** edition is for non-commercial use (learning, academic research, home labs) and needs a requested, activated licence key (without one, a 5.3+ instance becomes read-only); paid editions are **Gold** (smaller internal teams), **Platinum** (larger, distributed teams, clustering, more integrations) and **ONE** (Platinum plus automation). A first installation gets a 14-day Platinum trial. Licences have quotas for users, organisations, Cortex servers and MISP servers.
    - **TheHive 6 and TheHive Flow (October 2026).** TheHive 6 added **TheHive Flow**, a built-in low-code orchestration engine for triaging alerts, enriching observables and escalating cases, with an Automation tab recording every run — available in the ONE edition. Before that, the 5.x line kept adding SOC features: **5.6** (February 2026) brought a portal, global search, shared views and filters; **5.7** (April 2026) added MFA enforcement, case-insensitive observable types, a *time to handle* KPI for tasks and responders run on many observables at once; **5.8** (September 2026) added native **SLA tracking** for alerts, cases and tasks.
    - **AI connections.** StrangeBee released a **TheHive MCP server** (generally available July 2026) so AI assistants and agents can read and act on cases through the Model Context Protocol, and the ONE edition advertises built-in AI capabilities. Treat AI-written case summaries as drafts that an analyst checks.
    - **Cortex 4** (November 2025) supports Elasticsearch 8; the analyzer and responder catalogue keeps growing (for example Microsoft Entra ID lookups). The old v0 API of TheHive is deprecated; scripts should use API v1 (the Python client thehive4py 2.0 targets it).
    - **Many SOCs now work cases inside XDR or SIEM consoles** that group alerts into incidents automatically, and use a standalone IMS mainly for cross-tool cases, regulated record-keeping or multi-tenant work (MSSPs). The concepts on this page apply to both. Open-source alternatives such as DFIR-IRIS remain popular with small teams.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't deploy the Community edition for a business SOC.** It is licensed for non-commercial use; production use in a company needs a paid licence. Plan the cost before you build processes around the tool.
    - **Don't run TheHive 4 or old Cortex versions.** They are unmaintained; unsupported case systems full of incident data are an attractive target. Patch TheHive 5.x/6 regularly — the 2026 release notes include several security fixes.
    - **Don't let analyzers leak.** Set a maximum TLP/PAP on every external analyzer, and never submit sensitive internal files to public sandboxes.
    - **Don't skip MFA and role design.** The IMS holds the most sensitive record of your weaknesses; enforce MFA (now built in) and give least-privilege roles and service-account API keys with narrow permissions.
    - **Don't close without the closure fields.** A "closed – done" case teaches nothing. Required fields, a real summary and categorisation are what turn cases into metrics.

## Practice questions { #quiz }

### Question 1

During a phishing investigation you add five observables: the recipient's hostname, the sender address, two domains taken from a vendor's report on the campaign (no Corvel host has resolved them), and one domain that your DNS logs show three hosts contacted. How should the **IOC** and **sighted** flags be set for each, and why does it matter?

??? success "Answer and explanation"
    **Recipient hostname:** IOC off (it is the victim, not an indicator), sighted on (it is in our environment). **Sender address:** IOC on, sighted on (the email reached our mailboxes). **Two domains from the vendor report:** IOC on, sighted **off** — they are believed malicious but have not been seen at Corvel. **Domain contacted by three hosts:** IOC on, sighted on. It matters because the flags drive later decisions: what gets exported to the TIP as indicators (IOC), and what shows **actual exposure** in our environment (sighted) — for metrics, for reporting, and for the next analyst who sees the value in a new alert and needs to know whether we were really hit.

### Question 2

Your SOC uses an IMS that only allows assignment at case level. A newer analyst takes a malware case but has never analysed a payload; the case sits untouched for three hours. Using what you know about TheHive's model, explain the problem and two ways to fix it (with or without changing tools).

??? success "Answer and explanation"
    The problem: with case-level assignment, whoever owns the case must complete every step, so a single unfamiliar step blocks the whole case — slower containment, and no structured way for the newer analyst to learn. **Fix 1 (tool):** use an IMS that supports **task-level assignment**, so the payload-analysis task goes to a senior analyst while the newer analyst continues the other tasks in parallel, then reads the senior's task log to learn the step. **Fix 2 (process, same tool):** split hard steps into **linked sub-cases or child tickets** owned by specialists, or set an escalation rule ("any blocked task over 30 minutes is posted in the team channel"), and make sure playbook steps link to written how-tos. Either way, make hand-overs task-specific so work does not stall at shift change.

### Question 3

A colleague proposes closing all cases with only a resolution status ("TP"/"FP") to save time. Argue for or against, using what closures are for.

??? success "Answer and explanation"
    Against. A resolution status alone tells you how many alerts were real, but not **what** happened, **how** attackers got in, **what was affected**, **how it was detected** or **how long containment took**. Those closure fields and the summary are what produce the monthly metrics (for example, the finding that macro documents caused impactful incidents only in the macro-exempt finance group), justify spending on defences, and feed the threat intelligence team with what actually reaches the organisation. To keep closure fast, make the fields short picklists, fill some automatically (times, detection source, template), and pre-fill the summary from task logs for the analyst to correct — but don't drop them.

## Related { #related }

- [Incident Management & Playbooks — section overview](index.md)
- [Incident management systems and playbooks](ims-playbooks.md) — choosing an IMS and writing playbooks
- [Incident categorisation](categorisation.md) — the closure fields used on this page
- [Tiered and tierless SOCs](../soc-foundations/soc-structure.md) — why task-level assignment suits tierless teams
- [Analysis OPSEC, TLP and PAP](../analysis-opsec/opsec-tlp-pap.md) — what your lookups reveal and how TLP/PAP limit them
- [Automation vs orchestration and SOAR](../automation/automation-vs-orchestration-soar.md) — automating enrichment and response
- [Closing a case well](../quality-review/documentation-classification.md) — documentation and classification at closure
- [Phishing delivery](../../../adversary/phishing-delivery.md) — how phishing attachments and links work
