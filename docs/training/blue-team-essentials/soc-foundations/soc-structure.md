---
title: "How a SOC Is Organised — Org Charts, Tiered and Tierless SOCs, the Five-Step Pipeline, Inputs and Outputs, and Core vs Specialty Functions"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
---

# How a SOC Is Organised — Org Charts, Tiered and Tierless SOCs, the Five-Step Pipeline, Inputs and Outputs, and Core vs Specialty Functions { #soc-structure }

!!! abstract "What this page covers"
    The previous page gave the SOC a mission and a mandate. This page looks at **how the work is organised** to carry that mission out. It starts with a typical **functional org chart** for a larger security operations team — analysts, detection engineering, incident response, engineering and infrastructure, and the "SOC-adjacent" functions (threat intelligence, forensics, vulnerability management, penetration testing and red teams) — and why there is no single right place for each box. Then the two main ways to organise analysts: **tiered** SOCs (Tier 1, 2 and 3, with their duties, strengths and the "revolving door" risk) and **tierless** SOCs (everyone works everything, with the discipline that requires), compared side by side and walked through with the same alert flowing through each, plus a real shift hand-over note. Next is the SOC as a **five-step pipeline** — collection, detection, triage, investigation and incident response, with continuous improvement feeding back — and why a weakness upstream always shows up downstream. Then a thinking tool used throughout this track: **abstracting each system into inputs, internal process and outputs**, shown on an IDS (with a real-looking alert read field by field) and then on the whole SOC ("garbage in, garbage out" and the two levers you can pull). Finally, the split between **core SOC functions** and **specialty/auxiliary capabilities**, with who does what in a small and a large organisation. The 2026 view covers AI agents flattening tiers, the shift towards engineers, MDR and co-managed models, and NIST SP 800-61 Rev. 3.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), headcounts, times and dates are invented for illustration. Public products, frameworks and organisations are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. Running a SOC takes much more than analysts doing triage: **detection engineering, incident response, engineering and infrastructure, and system administration** are all needed, plus **SOC-adjacent functions** (threat intelligence, forensics, vulnerability management, penetration testing and red teams) that may sit inside or outside the SOC.
2. There is **no one-size-fits-all org chart.** Judge each function by whether it performs well and works closely with the others; change reporting lines only when the org chart itself is getting in the way.
3. A **tiered SOC** gives Tier 1 initial triage and ticket creation, Tier 2 scoping, deeper analysis and remediation support, and Tier 3 deep analysis, method development, hunting and strategic support. It is structured, repeatable and has a clear promotion path.
4. Tiers can go wrong: overly restricted Tier 1 roles, repetitive work and slow promotion cause frustration and a **"revolving door" SOC** where people leave as soon as they are trained.
5. A **tierless SOC** lets every analyst use all the data and tools and share all the work. It keeps people engaged and learning fast, but needs careful alert management, strong teamwork and analysts who **know their limits and ask for help**. Career growth comes through senior and lead titles. Neither model is "right" — each optimises for different things.
6. The SOC's work runs as a pipeline: **collection → detection → triage → investigation → incident response**, with **continuous improvement** feeding lessons back into every step. New analysts mostly live in steps 3–5, but the best ones understand steps 1–2 too.
7. Any system can be understood as **inputs → internal process → outputs.** An IDS turns traffic plus signatures into alerts; the whole SOC turns "what happened" plus "what attacks look like" into identified, minimised and remediated incidents. **Garbage in, garbage out**: better output needs more visibility or better knowledge of attacks.
8. **Core SOC functions** are data collection, detection, triage and investigation, and incident response. **Specialty functions** are threat intelligence, forensics and self-assessment (inventory, configuration monitoring, vulnerability assessment, penetration testing, red teaming). Small organisations often outsource the specialties.

## Why this matters in a SOC { #why }

On your first day in a SOC you will be told "escalate that to Tier 2", "raise it with detection engineering", "ask the IR lead" or "vuln management owns that". If you don't know what each group does and what it needs from you, you will escalate to the wrong place, hand over too little information, or sit on something you should have passed on. Knowing the structure is how you move work quickly to the person who can finish it.

The pipeline and the input/output view matter even more. When an incident slips through, someone will ask "why didn't we catch it?" The honest answer is nearly always in a specific box: the data was never **collected**, the data was there but no rule **detected** it, the alert fired but was **triaged** too low, the investigation **stopped too early**, or the response was **too slow**. An analyst who can say which box failed — and which input to that box was missing — is the one who gets the problem fixed instead of just closing the ticket.

## How are we organised? { #org-chart }

Here is a common **functional** org chart for a larger security operations team. "Functional" means it shows the jobs that need doing, not necessarily who reports to whom.

```text
                                   SOC Lead
                                       |
     +-------------------+-------------+-------------+-------------------------+
     |                   |                           |                         |
  Analysts        Detection engineering       Incident response      Engineering & infrastructure
  - Tier 1        (rules, tuning, content,    - Incident lead         - System administration
  - Tier 2 & 3 /   use cases, testing)        - Responders            (SIEM, sensors, EDR,
    subject-matter                                                     log pipeline, SOAR)
    experts

  - - - - - - - - - - - - - SOC-adjacent functions - - - - - - - - - - - - - - - -
   Threat intelligence | Forensics | Vulnerability management | Pen testing / red team
```

What each box does, in one line:

| Function | What it does | What the analyst gets from it / gives to it |
| --- | --- | --- |
| **SOC lead** | Sets priorities, owns the charter and metrics, talks to the steering committee | Direction, authority, backing when a decision is challenged |
| **Analysts (Tier 1, 2, 3 / SMEs)** | Triage alerts, investigate, escalate, write up cases | — |
| **Detection engineering** | Writes, tests and tunes detection rules and use cases | You give it false-positive feedback and missed-detection reports; it gives you better alerts |
| **Incident response (incident lead)** | Takes confirmed incidents through containment, eradication and recovery; coordinates with IT, legal, management | You give it a well-scoped case; it gives you the conclusion and lessons learnt |
| **Engineering & infrastructure / sysadmins** | Keeps the SIEM, sensors, EDR, log pipeline and SOAR running and scaled | You report missing logs and broken parsers; it keeps your data flowing |
| **Threat intelligence** | Studies attacker groups, tools and infrastructure relevant to the organisation | Context for alerts, indicators, hunting leads; you feed it what you see |
| **Forensics** | Deep analysis of disks, memory and malware | Answers "what exactly happened on this host?" |
| **Vulnerability management** | Finds and tracks weaknesses, drives patching | Tells you which hosts are exposed; you tell it what attackers are actually exploiting |
| **Pen testing / red team** | Simulates attackers to test prevention, detection and response | Tells you what you missed; you tell it what you saw |

**Larger SOCs need more than analysts.** Running a highly technical capability in a big organisation also needs dedicated people for detection engineering, threat hunting, platform engineering and administration. A SOC that is "just analysts" ends up with analysts doing all of this part-time, badly, between alerts.

### Where should each box sit? { #where-boxes-sit }

People often ask whether threat intelligence, forensics or vulnerability management should report to the SOC manager. There is **no one-size-fits-all answer**: it depends on the organisation's size, mission and scope — and on the people involved. A better way to decide:

1. For each function, describe what a **well-functioning** team looks like and how you would **measure** it (for example: "detection engineering ships tested rules within two weeks of a request, and false-positive feedback is answered within five days").
2. If the team is hitting those marks, **wherever it sits on the org chart is probably fine.**
3. If there is a breakdown — requests ignored, two teams blaming each other, information not shared — then putting both teams under one manager may be the fix, and **reporting lines are worth reconsidering**.

Everyone in all of these groups has to work closely together. If the org chart is the thing stopping that from happening, it's time to change the org chart — not to accept poor co-operation.

**Analogy:** a hospital emergency department. Triage nurses, emergency doctors, surgeons, radiology, the pathology lab and the hospital engineers who keep the oxygen flowing don't all report to the head of emergency. What matters is that a patient moves from triage to scan to surgery without anything falling between the cracks. In the SOC, the "patient" is the case: the question is always whether a case moves smoothly from alert to closure, not which manager signs whose leave forms.

## Tiered SOCs { #tiered }

Many SOCs organise analysts into **tiers**. Tier 1 is the entry-level role; as analysts gain experience they move up.

| Tier | Typical duties | Typical freedom and restrictions |
| --- | --- | --- |
| **Tier 1 — learning the ropes** | Initial triage and analysis of alerts, following defined procedures; creating and enriching tickets; closing clear false positives; escalating everything else | Highly defined process; may be limited to certain tools and data (for example, the SIEM and case system, but not raw packet capture or malware sandboxes) |
| **Tier 2 — increasing capability** | Scoping attacks (how many hosts, accounts, how long?); deeper analysis; tactical support during incidents; helping with remediation | More tools and data; can handle more sensitive cases |
| **Tier 3 — highly complex tasks** | Deep analysis (malware reverse engineering, memory forensics); developing methods and playbooks; threat hunting; strategic support to management | Most freedom; trusted with live malware and the most sensitive incidents and data |

The freedom grows with the tier because it reflects **trust**: an analyst who has proven themselves can be trusted with dangerous files (live malware) and sensitive incidents (an executive under investigation, a suspected insider).

**Arguments for tiers:**

- A restricted Tier 1 role **focuses learning**. New analysts learn the SOC's rules and data one piece at a time, without being tempted into data they can't yet interpret (which can confuse an investigation).
- **Controlled process** means a repeatable workflow: everyone knows exactly what is expected and hand-offs are efficient.
- A **clear promotion path** is a strong motivator — when promotions actually happen.

**Arguments against tiers:**

- At the extreme, Tier 1 analysts may **not be allowed** to use more in-depth tools, even when they have the skill, and quickly become frustrated.
- Tier 1 work can be **highly repetitive** — the same alert types, the same closure notes, day after day.
- If promotion is slower than people expect, they leave. Retention is already a problem in many SOCs; an overly restrictive Tier 1 creates a **"revolving door" SOC** in which you spend months training people who leave as soon as they are useful. Nobody wants to run that SOC.

So if you run a tiered model, think carefully about what you restrict at Tier 1 and why. Restrict what is **dangerous** (live malware handling, containment actions on servers, access to HR-sensitive cases), not what is merely **advanced** (viewing packet captures, running a query in the EDR console).

## Tierless SOCs { #tierless }

Many analysts become frustrated with tiers — usually because of repetitive work or feeling held back despite being ready for harder tasks. A **tierless** model is the alternative, and in practice many teams describe themselves as closer to tierless than tiered, especially small and medium-sized SOCs.

In a tierless SOC:

- **Everyone works together to get everything done.** There is no "Tier 1 queue" and "Tier 2 queue" — there is the team's queue.
- **Even new analysts can use all the data and tools** — no artificial restrictions.
- People **stay engaged and learn quickly**, because they see complex cases and techniques early and take on harder work as soon as they are ready, without waiting for a promotion slot.
- Analysts are **more self-guided**, so **teamwork is crucial**.
- **Career progression** comes through titles like *senior analyst* and *lead analyst* rather than tier numbers.

Tierless does **not** mean chaotic. It still has to be dependable and repeatable:

- **Alerts must be managed carefully.** Without tiers routing work, you need clear rules for who picks up what (for example, a rotating "queue owner" per shift, and severity-based SLAs) so that nothing sits unclaimed.
- **Everyone must know their own limits** and be comfortable asking for help. A new analyst who can see the memory-forensics tool should still pull in a senior before drawing conclusions from it.
- **Everyone shares responsibility** and is expected to contribute at the level they are capable of.

Tierless teams may be slightly less efficient on paper, but anecdotally their analysts are happier, and better retention lets the SOC build and keep the talent needed for complex work.

### Side by side { #tiered-vs-tierless }

| | Tiered | Tierless |
| --- | --- | --- |
| Roles | Defined; clear promotion path | Shared; progression by senior/lead titles |
| Process | More structured; efficient hand-offs | Must be carefully designed so nothing is dropped |
| Tool and data access | Often restricted for new analysts | Everyone can use everything (within safety rules) |
| Learning | Slower, step by step; less room to explore | Fast; exposed to complex work early |
| Risks | Repetition and slow promotion → retention problems | Analysts overreach without asking for help; uneven workload |
| Fits best | Large SOCs, MSSPs, high alert volume, strict compliance | Small and mid-sized SOCs, teams that value retention and depth |

**Neither is "right"** — each is optimised for different things. Many real SOCs are **hybrids**: a tierless core team with a structured on-boarding period, or a tiered MSSP with rotations that let Tier 1 analysts spend one week a month hunting.

### Worked example: the same alert in both models { #same-alert }

At the invented company Larkspur Health (`larkspur-health.example`), the SIEM raises: *"Password spraying: 1 source, 47 accounts, 4625 failures in 10 minutes."* Event **4625** is Windows' "an account failed to log on" event; it is written on the machine that checked the password (here the domain controllers, for network logons). Attackers care because spraying one common password across many accounts (ATT&CK **T1110.003**, Password Spraying) avoids per-account lockouts. The question that matters is whether any attempt **succeeded** — which shows up as event **4624**, "an account was successfully logged on", from the same source.

**Tiered SOC (Larkspur's 24×7 team):**

```text
09:02  T1 (Mia)   Picks alert from T1 queue. Runs playbook PB-07 "Password spraying".
09:06  T1         Source 203.0.113.77, external, via VPN portal. 47 accounts, 4625 x 212.
09:08  T1         Playbook step 4: search for 4624 from same source -> 1 hit: j.osei, 09:01.
09:09  T1         Playbook says: any success -> escalate to T2, severity High. Ticket INC-3381.
09:15  T2 (Raj)   Takes INC-3381. Scopes: j.osei VPN session active since 09:01,
                  mailbox rules created 09:04, no MFA on legacy VPN profile.
09:22  T2         Disables j.osei, kills VPN session, blocks 203.0.113.77. Notifies IR lead.
09:40  IR lead    Opens incident; T3 (Ana) asked to hunt for same source across 30 days.
```

**Tierless SOC (Larkspur's smaller sister company):**

```text
09:02  Queue owner (Sam, 8 months in)  Picks alert. Runs the same playbook.
09:08  Sam        Finds 4624 for j.osei from same source. Checks VPN and mailbox logs himself:
                  session active, new inbox rule. Severity High.
09:10  Sam        Posts in team channel: "Probable account takeover j.osei, containing - Lee can
                  you check the inbox rule and other 46 accounts while I do VPN?"
09:14  Sam        Disables account, kills session, blocks source (pre-approved actions).
09:15  Lee (senior) Reviews inbox rule; finds forwarding to an external address; hunts 30 days.
09:30  Sam        Asks Lee to sanity-check his scoping before opening the incident.
```

What to notice:

- In the **tiered** version, Mia did exactly what the playbook said and handed over cleanly — but the case changed hands twice before containment, and Mia never saw how the story ended (a learning opportunity lost unless someone closes the loop with her).
- In the **tierless** version, Sam contained the account faster and learnt more — but only because he **knew his limits** (asked Lee to check the scope) and the actions he took were **pre-approved** in the charter.
- Both models worked because both had a **playbook**, clear **authority** and a **ticket** that recorded everything.

### Worked example: a shift hand-over note { #handover }

Whatever the model, most 24×7 SOCs work in shifts, and the **hand-over** is where cases get lost. A good hand-over note is short, specific and lists what is **open**, not what was done:

```text
SHIFT HANDOVER  2026-06-11  Day -> Night   (from: R. Patel  to: K. Ng)

OPEN - needs action
  INC-3381  High    j.osei account takeover via VPN spray. Account disabled, session killed,
                    203.0.113.77 blocked. WAITING: IR lead decision on resetting all 47
                    targeted accounts. Check with IR lead by 20:00.
  INC-3390  Medium  EDR: powershell -enc on WS-ACC-114 (4688 logged, parent excel.exe).
                    Host isolated. Sandbox result pending - review when it lands.

WATCH
  - VPN portal: 2 more spray sources at low rate (198.51.100.23, 198.51.100.40). Not blocked
    yet - rule tuned to alert at 20 failures/10 min.
  - Log gap: DC-02 Security log not arriving in SIEM since 15:40. Ticket ENG-0912 with
    platform team. Until fixed, check DC-02 directly for 4624/4625.

CLOSED this shift: 31 alerts (27 FP, 3 benign true positive, 1 escalated -> INC-3381)
```

Line by line:

- **OPEN — needs action** comes first, with each case's current state, **what it is waiting for** and **by when**. The night analyst should be able to act without opening every ticket.
- In INC-3390, event **4688** is Windows' "a new process has been created" event. With command-line logging turned on, it records the full command line and the parent process. `excel.exe` launching `powershell -enc` (an encoded command) is a classic sign of a malicious macro (ATT&CK **T1059.001**, PowerShell, after **T1204.002**, Malicious File) — attackers like encoded commands because they hide the real script from a casual look.
- **WATCH** lists things that aren't cases yet but might become one, and — critically — **known blind spots**. "DC-02 logs not arriving" tells the night analyst that a search showing no failed logons on DC-02 means *nothing*, not *safe*.
- **CLOSED** is one summary line. Nobody needs the details of 27 false positives at hand-over.

## The SOC at a high level: a five-step pipeline { #pipeline }

Now a chronological view of how security operations does its work, broken into smaller pieces:

```text
  1. Collection --> 2. Detection --> 3. Triage --> 4. Investigation --> 5. Incident response
        ^                ^              ^                ^                      |
        |                |              |                |                      |
        +----------------+--------------+----------------+---- feedback --------+
                          Continuous improvement
```

| Step | What happens | What decides how well it works |
| --- | --- | --- |
| **1. Collection** | The SOC receives security-relevant data that shows what is happening in the environment: network traffic records, endpoint events, application and cloud logs | Which sources are collected, from where, how completely, and how reliably |
| **2. Detection** | Out of everything collected, suspicious items are picked out. Anything that crosses a threshold of "likely an attack" becomes an **alert** and goes into the triage queue | The tools, threat intelligence, knowledge of attacker tactics and techniques, and the quality of rules |
| **3. Triage** | There is almost always more than one alert waiting. Triage picks the most dangerous or important first | Knowledge of attack stages, risk scoring, enrichment (asset criticality, user role, reputation), experience with the environment |
| **4. Investigation** | Dig into the chosen alert: is it really malicious (true or false positive)? If so, **what happened** — how far, which hosts and accounts, since when? Pass to incident response if required | Rigorous method, freedom from cognitive bias, access to data, training and experience |
| **5. Incident response** | Contain the problem, eradicate the attacker, recover to normal; document the conclusions and find improvements | Authority, playbooks, co-operation with IT and the business, speed |

Around all of it runs **continuous improvement**: the outcome of each investigation feeds back into every earlier step. A false positive leads to a tuned rule (step 2). A missed attack found during an investigation leads to a new data source (step 1) or a new detection (step 2). A slow containment leads to a new pre-approved action (step 5).

Incident response is sometimes done by the SOC itself, sometimes by a separate group (often called the CIRT or CSIRT). Either way, it belongs in the pipeline, because the SOC's mission isn't finished when an alert is confirmed — it is finished when the damage is minimised.

### Each step depends on the one before { #upstream-downstream }

A weakness in any step causes problems **downstream**. Think of it as a water pipe: a blockage near the source starves every tap after it, and no amount of polishing the taps fixes that.

A worked example. In a post-incident review at the invented company Orrin Logistics, the team asks why an attacker who used Remote Desktop between servers for nine days was not caught:

| Step | Question | Finding |
| --- | --- | --- |
| 1. Collection | Did we have the data? | Server Security logs were collected, but **only from domain controllers** — not from the file servers the attacker moved between. |
| 2. Detection | Would a rule have fired? | A rule for "RDP logon (4624 logon type 10) from a workstation that has never used RDP before" existed — but it had no data from the file servers to run on. |
| 3. Triage | — | Nothing reached the queue. |
| 4. Investigation | — | — |
| 5. Response | — | Started on day 9, when ransomware notes appeared. |

Event **4624 with logon type 10** means a successful logon through Remote Desktop (RemoteInteractive). Attackers use RDP with stolen credentials to move between servers (ATT&CK **T1021.001**, Remote Desktop Protocol), because it looks like normal administration. The fix is clearly in **step 1**, not in analyst training or a better triage process. Without the pipeline view, teams often "fix" the wrong step — for example, by sending analysts on another course.

### Where analysts live — and why the best ones look upstream { #where-analysts-live }

Day to day, especially early in a career, analysts live in **steps 3 to 5**: choosing alerts, triaging them and investigating. These are big subjects in their own right — they need knowledge of how attacks progress and what techniques look like — and much of this track is about them.

But the best analysts also deeply understand **steps 1 and 2**, which are usually owned by other roles (detection, content or data engineers). Knowing **why you see the data you see**, how it is collected, how your tools decide something is malicious, and how it all reaches your screen makes you better at steps 3 to 5: you spot when a log is missing, when a rule is mis-firing, and when "no results" means "no data" rather than "no attack".

## Thinking in boxes: inputs, process, outputs { #io-boxes }

A SOC is a complicated web of tools and processes, and new analysts often struggle to see how data flows between them. A powerful way to make sense of it — used throughout this track — is to **abstract each system into a box** with:

- **inputs** — what goes in,
- an **internal process** — what it does to the inputs,
- **outputs** — what comes out.

```text
   Input 1 ---->+---------------------+
                |  internal process   |----> Output
   Input 2 ---->+---------------------+
```

You don't need to know every detail of how the box works to understand its role. You need to know that **the output is a function of the inputs**. Once each piece is understood that way, you can recombine the boxes and see the bigger picture — and when something isn't working, you can see which input or which box to look at.

### Worked example: an IDS as a box { #ids-box }

A network intrusion detection system (IDS) is a complicated piece of software, but as a box it is simple:

```text
   Network traffic it can see  ---->+-------------------------------+
   (from a tap or SPAN port)        |  match traffic against each   |----> Alerts
                                    |  active signature             |      (to the SOC queue)
   Active signatures (rules)   ---->+-------------------------------+
```

So the alerts you get depend on exactly two things: **which traffic the IDS can see**, and **how many and which signatures are active**. Here is what one output looks like — an alert from Suricata (a widely used open-source IDS) in its JSON `eve.json` format, slightly shortened:

```json
{"timestamp":"2026-06-11T14:22:31.118+0000","event_type":"alert","src_ip":"10.40.3.27","src_port":51544,"dest_ip":"198.51.100.61","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":9100231,"signature":"LOCAL Possible loader download - PowerShell user agent fetching .bin","category":"A Network Trojan was detected","severity":1},"http":{"hostname":"cdn-update.example","url":"/assets/u.bin","http_user_agent":"Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1","status":200,"length":482304}}
```

Field by field:

- `timestamp` — when the matching traffic was seen (UTC).
- `event_type: "alert"` — this record is an alert, not one of the other record types Suricata writes (flows, DNS, HTTP metadata and so on).
- `src_ip` / `src_port` — the internal host `10.40.3.27` started the connection from an ephemeral port.
- `dest_ip` / `dest_port` — an external server on port 80, plain HTTP. Because it is unencrypted, the IDS can see the URL and headers. (If the traffic had been HTTPS, this signature could never have matched — an **input** limit, not a rule problem.)
- `alert.action: "allowed"` — the IDS only watched; it did not block. That's normal for an IDS (as opposed to an IPS).
- `alert.signature_id` and `alert.signature` — which rule matched. The `LOCAL` prefix shows it is the SOC's own rule, written by detection engineering. If this rule were disabled, this output would disappear — the other **input**.
- `alert.category` and `alert.severity` — how the rule author classified it; severity 1 is the highest in Suricata. Triage starts from here.
- `http.http_user_agent` — `WindowsPowerShell/5.1` means PowerShell itself downloaded the file — a common way to fetch a second stage (ATT&CK **T1105**, Ingress Tool Transfer).
- `http.status: 200` and `length: 482304` — the download **succeeded**, about 470 KB. That moves this from "attempt" to "file probably on disk".

The box view tells you what to do when the IDS **misses** something. Either the traffic was never an input (encrypted, on a network segment without a sensor, or the sensor was dropping packets) or no active signature described it. Those are the only two levers.

### Worked example: other SOC tools as boxes { #more-boxes }

| System | Inputs | Internal process | Outputs |
| --- | --- | --- | --- |
| **IDS** | Visible network traffic; active signatures | Pattern matching on packets and protocol fields | Alerts; often protocol metadata too |
| **EDR agent and console** | Process, file, registry and network activity on each endpoint; vendor and custom detection logic | Behaviour rules and models, local blocking | Alerts, telemetry for hunting, response actions |
| **SIEM** | Logs from many sources; correlation rules and use cases; enrichment data (assets, users) | Parsing, normalising, storing, searching, correlating | Alerts, dashboards, searchable history |
| **Case management system** | Alerts; analysts' notes and evidence | Workflow, assignment, tracking | Cases, metrics, records of decisions |
| **Threat intelligence platform** | Feeds, reports, sharing communities, the SOC's own findings | Deduplicating, scoring, correlating indicators | Indicator lists to detection tools; context for analysts |

Later sections of this track open many of these boxes one by one: what goes in, what happens inside, and what comes out.

## The whole SOC as one box { #soc-abstracted }

Now zoom all the way out and treat the **entire SOC** as one box:

```text
   Things that happened                ---->+-----------+
   (network traffic, endpoint events,       |           |----> Identified, minimised and
    application and cloud logs)             |    SOC    |      remediated incidents
                                            |           |
   What attacks look like              ---->+-----------+
   (threat intel: high-level tactics
    and low-level signatures)
```

The two inputs are **what has happened in the environment** and **what attacks look like**. The output is **incidents that have been identified, minimised and remediated**. Of course, the "SOC" box hides an enormous amount of complexity, but at its most basic that is what we do — and those are the main variables that control it.

Like any system, **better output requires better input**: "garbage in, garbage out". For a SOC that means you can pull one of two levers:

1. **More (or better) visibility** — more of what happened, from more places, more reliably.
2. **Better knowledge of what attacks look like** — threat intelligence, attacker techniques, better detections.

People, process and technology inside the box matter too, of course — but even a brilliant team can't find an attack it can't see or doesn't recognise.

**Worked example — diagnosing with the box.** The invented company Tamsin Foods reports: "We detected only 2 of the 9 techniques the red team used last quarter." For each miss, ask which lever failed:

| Missed technique | Was it in the data? | Did we know what it looks like? | Lever to pull |
| --- | --- | --- | --- |
| LSASS memory dump (T1003.001) | Yes — EDR recorded the access | No rule for it | Knowledge (new detection) |
| DNS tunnelling (T1071.004) | No — DNS logs not collected | Yes | Visibility (collect resolver logs) |
| Scheduled task persistence (T1053.005) | Partly — event 4698 not enabled on servers | Yes | Visibility (enable auditing) |
| Cloud console logon from new country (T1078.004) | Yes — cloud sign-in logs in the SIEM | Rule existed but was disabled after noise | Knowledge and tuning |

Event **4698** is "a scheduled task was created"; it is only written if *Audit Other Object Access Events* is enabled — a good example of a visibility gap hidden in a configuration setting. The table turns a vague "we're bad at detection" into a precise work list.

## Core SOC functions and specialty capabilities { #functions }

Taking the pipeline steps and the SOC-adjacent groups together, security team duties split into two groups.

### Core SOC activities { #core }

These are usually done by SOC analysts or people working very closely with them. In a small team, the same people may do all of them.

- **Data collection** — the technology and processes that tell you what is happening on the network and the endpoints. It breaks down into **network monitoring** and **endpoint and application monitoring** (covered in the next section of this foundations part).
- **Detection** — watching the collected data and accurately identifying possible compromises: network and host IDS, antivirus and EDR, SIEM analytics, and anything else that watches everyday events and outputs alerts.
- **Triage and investigation** — where all the alerts go to be prioritised and verified. Nearly every SOC has many possibly malicious events, so sorting them by criticality and confirming whether an attack really happened is the **primary job of the SOC analyst**.
- **Incident response** — reacting to verified problems and minimising their impact. In smaller SOCs analysts do this; in others a separate CIRT/CSIRT does. Either way it is a core blue team function.

### Specialty and auxiliary capabilities { #specialty }

These need skill sets different enough that ideally a dedicated person does each. Large organisations may have whole teams; smaller ones often **outsource** them for cost efficiency.

- **Threat intelligence** — collecting detailed high-level and low-level information on the attack groups interested in the organisation, to give the blue team a tactical and strategic advantage. If you can anticipate an attacker's goals, moves and infrastructure, their mission becomes much harder.
- **Forensics** — determining exactly what happened in a breach: traditional disk forensics, memory analysis, malware reverse engineering, or even eDiscovery (finding and preserving electronic records for legal cases).
- **Self-assessment** — an umbrella for functions that may or may not sit in the SOC: **inventory**, **configuration monitoring**, **vulnerability assessment**, **penetration testing** and **red teaming**. They help the blue team either by watching for potential weaknesses (vulnerability management) or by testing how it reacts to simulated threats (penetration tests and red teams). Wherever it sits on the org chart, it is a critical piece of the puzzle.

### Worked example: who does what, small vs large { #who-does-what }

| Function | Orrin Logistics (1,200 staff, SOC of 4) | Larkspur Health (25,000 staff, SOC of 45) |
| --- | --- | --- |
| Data collection | SOC analysts + one IT engineer part-time | Dedicated SOC platform engineering team (5) |
| Detection | SOC analysts write and tune rules; vendor content | Detection engineering team (6), detection-as-code pipeline |
| Triage and investigation | SOC analysts (tierless); MDR provider overnight | Tier 1 (14), Tier 2 (8), Tier 3/hunt (4), 24×7 shifts |
| Incident response | SOC lead + analysts; IR retainer with an outside firm for major incidents | In-house CSIRT (4) with incident leads |
| Threat intelligence | Free and vendor feeds; industry sharing group membership | CTI team (3) |
| Forensics | Outsourced via the IR retainer | In-house (2) plus retainer for surge |
| Self-assessment | IT runs vulnerability scans; annual outsourced pen test | Vulnerability management team (in IT security); internal red team (3) |

Neither column is "wrong". Orrin buys specialties when it needs them; Larkspur's size and threat profile justify full teams. What matters for the analyst is knowing **where each function lives** in your organisation — including outside providers and how to reach them at 3 a.m.

How these core and specialty functions connect into one system — and the information, documents and metrics the SOC needs to run them — is the subject of the next page in this section (the SOC's information, documents and metrics).

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The functional picture — analysts, detection engineering, incident response, platform engineering, plus threat intelligence, forensics, vulnerability management and offensive testing around them — is still how security operations is organised, and there is still no single correct org chart. The five-step pipeline with a feedback loop, the "garbage in, garbage out" view and the split between core and specialty functions are all still valid and useful. Outsourcing specialties (forensics via IR retainers, threat intelligence via vendors, overnight monitoring via MDR) remains normal for small and mid-sized organisations.

!!! info "[Changed] What has changed"
    - **AI is flattening the tiers.** AI triage assistants and "AI SOC agents" now do much of the repetitive enrichment and first-pass triage that used to be Tier 1's job. Gartner's 2026 research on roles in the AI-enabled SOC describes the end of alert processing as the SOC's main function, analysts moving to end-to-end case ownership, and predicts that by 2028 SOC teams will have about 50% more engineers than analysts — while stating that SOC headcount will not shrink by 2030. Treat these as forecasts, not facts, but the direction is clear.
    - **Detection engineering has become a mainstream role** (detection-as-code, version control, automated testing of rules), and in AI-enabled SOCs it is widening into "SOC engineering": building and testing automated workflows and checking AI output.
    - **Endpoint tools lead detection.** Industry surveys in 2025 found that most SOCs name endpoint security alerts, not the SIEM, as their main trigger for response — which fits the input/output view: EDR sees the richest input.
    - **Managed and co-managed models are common.** MDR providers and co-managed SIEM/XDR arrangements mean that "the SOC" often includes an outside team; the org chart has to show where the hand-off is.
    - **Incident response guidance moved.** NIST SP 800-61 Rev. 3 (April 2025) replaced the old four-phase lifecycle model with recommendations organised around the six CSF 2.0 functions (Govern, Identify, Protect, Detect, Respond, Recover), stressing that response is part of overall risk management and continuous improvement — close to the pipeline-with-feedback idea on this page.
    - **Exposure management** (continuous discovery and prioritisation of weaknesses) is increasingly treated as a standing function close to the SOC, rather than a separate yearly scan.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't remove Tier 1 work without replacing the learning.** If AI takes over the repetitive triage, new analysts lose the practice that built judgement. Give them other routes: reviewing AI-built investigations, owning low-risk cases end to end, and hunting with a mentor.
    - **Don't trust AI-built case summaries without checking them.** They are an input to the analyst's decision, not the decision.
    - **Don't run a restrictive Tier 1 "because that's how SOCs work".** Restrict what is dangerous, not what is advanced, or you will build a revolving door.
    - **Don't let "tierless" mean "nobody owns the queue".** Assign a queue owner per shift and severity-based response targets.
    - **Don't fix the wrong box.** When something is missed, check collection and detection before blaming triage or the analyst.

## Practice questions { #quiz }

### Question 1

A SOC manager wants to move the threat intelligence team out of the SOC and under the CISO's risk office "because that's best practice". The threat intelligence team currently produces weekly reports nobody in the SOC reads, and analysts never send it what they see. What would you tell the manager?

??? success "Answer and explanation"
    There is no "best practice" location: what matters is whether the function performs well and works closely with the others. The real problem here is a **breakdown of co-operation in both directions** — reports analysts don't use, and no feedback from analysts. Moving the team further away from the SOC is likely to make that worse. Start by defining what a well-functioning intelligence function looks like for this SOC (for example: indicators and context attached to relevant alerts, monthly briefings on the threats in the threat profile, hunting leads, a channel where analysts send sightings) and measure it. If the two teams still don't work together, reporting lines can be reconsidered — possibly bringing intelligence **closer** to the SOC. Change the org chart only when it is the thing blocking collaboration.

### Question 2

A tiered SOC has lost 6 of its 10 Tier 1 analysts in 14 months. Exit interviews say "boring", "not allowed to use the EDR console" and "no idea when I'd be promoted". Suggest three changes, and explain how you would keep the benefits of tiers.

??? success "Answer and explanation"
    This is the classic **revolving door**. Possible changes: (1) **Restrict what is dangerous, not what is advanced** — give Tier 1 read access to the EDR console and packet data, but keep containment of servers and live-malware handling at higher tiers. (2) **Cut the repetition** — automate enrichment and auto-close the clearest false positives so Tier 1 time goes on real analysis; add rotations (for example one week a month on hunting or detection tuning). (3) **Make progression visible** — publish the skills and evidence needed to move to Tier 2, review them every six months, and allow people to move when ready rather than waiting for a vacancy; or introduce senior/lead titles inside a more tierless model. To keep the benefits of tiers, keep the defined Tier 1 playbooks and clean hand-offs, and keep the trust-based restrictions on risky actions — repeatability and safety don't depend on keeping people bored.

### Question 3

The red team reports that its command-and-control traffic over HTTPS to a newly registered domain went undetected for two weeks. Using the input/output view of the IDS and of the whole SOC, list the possible reasons and what you would check for each.

??? success "Answer and explanation"
    For the **IDS box**, the output (no alert) depends on two inputs. *Traffic*: was the traffic visible at all? Check whether a sensor sits on that path, whether it was dropping packets, and — since it is HTTPS — whether the IDS could see anything beyond the TLS handshake (server name, certificate, JA3/JA4-style fingerprints) without decryption. *Signatures*: was any active rule able to describe this traffic (for example, newly registered domains, unusual certificates, beaconing intervals)? For the **whole-SOC box**, the inputs are "what happened" and "what attacks look like". Visibility: were DNS logs, proxy logs and endpoint network telemetry collected — any of them would show the domain and the process making the connections. Knowledge: did threat intelligence or detection engineering have a use case for newly registered domains or regular beaconing (ATT&CK T1071.001, Web Protocols; T1573, Encrypted Channel)? Then check the later boxes too: maybe an alert **did** fire but was triaged low. The result is a specific list — for example "collect resolver logs" or "build a newly-registered-domain rule" — rather than "detection is bad".

## Related { #related }

- [SOC Foundations — section overview](index.md)
- [The SOC mission and risk appetite](mission-risk-appetite.md) — the previous page: people, process and technology, the four questions and the charter
- [The state of SOC work](state-of-soc-work.md) — why SOC work is hard, and the names SOC, CSIRT, CDC
- [Prioritising alerts](../alert-triage/prioritising-alerts.md) — step 3 of the pipeline in depth
- [Investigation questions and data](../investigation/questions-and-data.md) — step 4 in depth
- [Log collection methods](../log-pipeline/collection-methods.md) — step 1: how data reaches the SIEM
- [Automation versus orchestration and SOAR](../automation/automation-vs-orchestration-soar.md) — taking repetitive work away from analysts
- [Burnout and the human capital model](../soc-life/burnout-human-capital.md) — retention, tiers and why analysts leave
- [Growth, skills and empowerment](../soc-life/growth-skills-empowerment.md) — career progression for analysts
