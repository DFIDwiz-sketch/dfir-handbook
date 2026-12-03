---
title: "The State of SOC Work — Why Defenders Are Needed, Why the Job Is Hard, Dwell Time, and the Modern Defence Mindset"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - dwell-time
---

# The State of SOC Work — Why Defenders Are Needed, Why the Job Is Hard, Dwell Time, and the Modern Defence Mindset { #state-of-soc-work }

!!! abstract "What this page covers"
    This page opens the **foundations part** of the track: before looking at packets, logs and alerts, it asks what a security operations team is *for*. It starts with the **state of the field** — how many defenders there are, why hiring and keeping them is hard, and why the shortage is now described as a shortage of *skills* more than of *people*. Then it is honest about **why SOC work can be miserable** (high barrier to entry, repetitive ticket work, narrow tiers, rigid workflows, endless clicking, a revolving door of co-workers) and what fixes each problem. Next comes **why organisations are attacked** — motives, and why most attacks are about money rather than spies — with an invented threat profile that shows how motive should steer the budget. The centre of the page is **dwell time**: what it measures, how to calculate it from a case timeline, why the median fell and then rose again, why ransomware makes the number look better than it is, and why "days" is still far too slow when ransomware can run end to end in hours (a timeline mapped to MITRE ATT&CK with Windows events 4624, 4688 and 7045 explained). Then the definitions: what **security operations** means, what a **SOC** is (and all its other names — CSIRT, SIRT, DART, ISOC), the six principles of the **modern defence mindset** (presume compromise, detection-oriented, proactive hunting, post-exploitation focus, response-driven, risk-informed), and the whole job in one sentence — **reduce the probability of material impact** — taken apart word by word. It ends with what the rest of the track teaches and how each part maps onto that mission.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), counts, costs and timings are invented for illustration. Public reports, frameworks and organisations are named only to describe what they are; check current figures before you quote them.

## The 8 key points { #key-points }

1. Defenders are in short supply, and the shortage has shifted: teams now report that missing **skills** (cloud, identity, AI, analysis) hurt more than missing headcount. That is good news for anyone willing to learn properly.
2. SOC work has a reputation for being repetitive and draining. The causes — false-positive floods, copy-paste data entry, over-rigid workflows, narrow tiers, bad metrics — are **process and tooling problems that can be fixed**, not facts of nature.
3. Most attacks are **financially motivated** (ransomware, extortion, fraud). Espionage is real but a distant second for most organisations. Spend your effort on the threats your organisation is actually likely to face.
4. **Dwell time** is the time from the attacker's first foothold to the defender's detection. The global median is now measured in **days to a couple of weeks** — but the median is flattered by ransomware, which announces itself.
5. "Days" is still too slow. Attackers can move from first access to domain-wide ransomware in **hours**, and hand-offs between criminal groups can happen in seconds. The target is to detect and act **faster than the attacker can complete the mission**.
6. **Security operations** means keeping systems doing what they should — through good design and configuration, continuous monitoring, detecting unwanted actions or states, and **minimising damage** when something goes wrong. It does not promise "no damage".
7. A **SOC** is whoever does that job — a 30-person 24×7 centre or one person with a SIEM. The **modern defence mindset**: presume compromise, build for detection, hunt proactively, focus on post-exploitation behaviour, be ready to respond fast, and spend according to risk.
8. The whole mission fits in one sentence: **reduce the probability of material impact to the organisation from a cyber event.** Every alert you triage and every rule you write should trace back to it.

## Why this matters in a SOC { #why }

A new analyst usually meets the SOC from the bottom up: an alert queue, a ticketing tool, a SIEM search bar. It is easy to spend months closing tickets without ever asking *why* this queue exists, *which* threats it is meant to catch, or *how fast* is fast enough. The answers to those questions decide almost everything else — which logs are worth collecting, which alerts deserve a page at 3 a.m., when to escalate, and when to accept a risk and move on.

Knowing the mission also protects you. When a manager asks "why did this take two days?", or a business owner asks "why do you need EDR on the production line?", an analyst who can say "because our median time to detect is 40 hours and ransomware in our sector completes in 6" is having a different conversation from one who says "because security is important". The rest of this foundations part — mission and risk appetite, SOC structure, data sources, events and alerts, incident management, threat intelligence, SIEM and SOAR, and knowing your enemy — builds on the ideas on this page.

## Welcome to the blue team { #welcome }

In security, the **red team** plays the attacker and the **blue team** (블루팀 in Korean) is the defender. "Blue team" is used loosely: it can mean a formal Security Operations Center, a two-person security team in a medium-sized company, or one IT administrator who also watches the firewall logs. Throughout this track, "the SOC" and "the blue team" mean the same thing: **whoever is responsible for spotting and stopping attacks** in an organisation.

For a long time, defenders were a step behind. New attack tools appeared faster than new ways to see them, and defensive tooling was clumsy. That has changed. Endpoint detection and response (EDR), cheap log storage, open detection formats such as Sigma, and shared knowledge bases like **MITRE ATT&CK** (a public catalogue of attacker behaviours, each with an ID such as `T1566` for phishing) have let defenders catch up. Defence is now a field with as much room for creativity as offence — writing a detection that catches a whole family of techniques is as satisfying as finding a new exploit.

Success in a SOC rests on three things, and this track covers all three:

| Ingredient | What it covers | Where it shows up in this track |
| --- | --- | --- |
| **People** | Mindset, mental models, analysis skills, career growth, burnout | [Mental models](../mental-models/index.md), [perception and memory](../analyst-cognition/index.md), [improving SOC life](../soc-life/index.md), [analyst growth](../analyst-growth/index.md) |
| **Process** | Triage, investigation, data flow, case handling, continuous improvement | [Alert triage](../alert-triage/index.md), [investigation questions](../investigation/index.md), [quality and case review](../quality-review/index.md) |
| **Technology** | Network and host monitoring, protocols, logs, SIEM, automation | The network part (starting with [DNS](../dns/index.md)), the host part, [log pipeline and SIEM](../log-pipeline/index.md), [automation and SOAR](../automation/index.md) |

The next page in this section looks at these three ingredients in more detail, as the "three-legged stool" a SOC stands on.

## The state of the field { #state-of-industry }

### How big is the gap? { #workforce-gap }

For years, the best-known yardstick for the defender shortage was the annual workforce study by **ISC2** (the non-profit behind the CISSP certification). In the early 2020s it estimated a global workforce of a little over four million and a **gap** of roughly 2.7 million unfilled roles, with the worst shortages in exactly the jobs this track is about: analysing, protecting and defending. Later editions put the gap even higher, at around four to five million.

**[Changed]** The picture has since shifted. In its 2025 study (more than 16,000 respondents), ISC2 **stopped publishing a single headline gap number**, because respondents said the real problem was missing *skills*, not missing *bodies*: 59% reported critical or significant skills shortages on their teams (up from 44% a year earlier), with **AI** the most-cited gap, and nearly half reported exhaustion from their workload. Budget and staff cuts in some organisations have also made entry-level hiring tighter than the "everyone is hiring" headlines of 2021 suggested.

What this means for you in practice:

| Then (early 2020s) | Now (mid-2020s) |
| --- | --- |
| "There are millions of open jobs — anyone can get in." | Entry-level roles are more competitive; teams want people who can *do* triage and analysis on day one. |
| Shortage = not enough people | Shortage = not enough people with **cloud, identity, detection engineering, automation and AI** skills |
| Salaries rising fast; employees can job-hop easily | Still well paid, but retention depends more on growth, workload and team culture |
| Managers struggle to hire | Managers struggle to **keep** skilled people and to avoid burnout |

The lesson is the same as it always was, only sharper: **depth beats certificates**. An analyst who truly understands DNS, Windows logon events and how to run an investigation is still hard to find.

### Why SOC work can be hard { #difficulty }

SOC jobs have a mixed reputation. Some teams are places where everyone is learning, trusted and engaged; others are described as "a revolving door where nobody knows what they're doing". The difference is rarely the people — it is the environment the people work in. Here are the usual complaints, what causes them, and where this track deals with each one:

| Complaint | What causes it | What fixes it | Covered in |
| --- | --- | --- | --- |
| **High barrier to entry** | You need networking, operating systems, protocols, logs and attacker techniques all at once | A structured path that teaches the foundations in order (this track) and good onboarding | This whole track |
| **Repetitive ticket and alert work** | Too many low-value alerts; the same false positives every day | Tuning, better detection logic, automation of the boring parts | [Alert tuning](../alert-tuning/index.md), [detection fidelity](../detection-fidelity/index.md) |
| **Tiers that limit what you see** | Junior analysts only ever see the first five minutes of an incident; the interesting part is handed upwards | Rotations, shared case ownership, tierless or hybrid models | Next pages in this section (SOC structure) |
| **Over-prescribed workflow** | Every step scripted, no room for judgement | Playbooks for the routine, freedom and time for the non-routine | Incident management section (coming later in this part) |
| **Repetitive clicking and form-filling** | Copying the same IP into five tools, re-typing case details | SOAR enrichment, templates, micro-automation | [Automation and SOAR](../automation/index.md), [workflow efficiency](../micro-automation/index.md) |
| **High turnover** | Burnout, no growth path, bad metrics that reward speed over quality | The human capital model: skills, empowerment, creativity, growth | [Improving SOC life](../soc-life/index.md) |

#### Worked example: the same alert in two SOCs { #two-socs }

A user reports a suspicious email. Here is what the next 40 minutes look like in two invented SOCs.

| Step | SOC A (struggling) | SOC B (healthy) |
| --- | --- | --- |
| Alert arrives | Analyst has 214 alerts in the queue; 190 of them are the same noisy rule | Queue has 31 alerts; the noisy rule was tuned last month |
| Enrichment | Analyst copies sender IP `203.0.113.45` into four websites by hand (8 minutes) | SOAR has already attached reputation, WHOIS and "who else got this email" to the case (0 minutes) |
| Scope | Has no access to the mail platform; raises a ticket to the email team and waits | Can search all mailboxes for the same subject and sender and see 6 recipients, 1 click |
| Decision | Not allowed to purge mail; escalates to Tier 2, who are in a meeting | Purges the 6 copies under a documented playbook, then notifies the team lead |
| Documentation | Re-types the same facts into the ticket and a spreadsheet for the weekly metric | Case notes are auto-filled; analyst writes a three-line summary |
| How the analyst feels at the end of the shift | Tired, bored, nothing learnt | Had time to look at *why* the email bypassed the filter, and suggested a new rule |

Same people, same attack, very different outcomes. Almost everything that makes SOC A miserable is fixable with the topics this track covers.

## Why are organisations attacked? { #why-attacked }

### Motive drives everything { #motives }

To defend sensibly, you need to know **who is likely to attack you and why**. That question is the seed of **threat intelligence** — information about attackers that helps you make better decisions. You can't protect everything equally, so knowing the most likely attackers tells you where to put your money and time first.

The most widely cited source on this is Verizon's annual **Data Breach Investigations Report (DBIR)**, which analyses tens of thousands of real incidents from many contributing organisations. Year after year, it shows the same shape:

| Motive | Typical attacker | What they want | Share of breaches (rough, recent DBIRs) |
| --- | --- | --- | --- |
| **Financial** | Organised crime, ransomware groups, fraudsters | Money: ransom, extortion, stolen card or bank details, payment fraud | The large majority (roughly 85–90%) |
| **Espionage** | State-backed groups (often labelled "APT") | Secrets, intellectual property, political or military intelligence | A distant second (roughly 10–15% in recent editions, higher in some sectors) |
| **Grudge / ideology** | Disgruntled insiders, hacktivists | Revenge, embarrassment, a political message | Small |
| **Fun / curiosity / other** | Individuals testing their skills | Bragging rights | Small |

The scary headline attacks — zero-days, nation-states, "advanced persistent threats" — mostly sit in the espionage row. They deserve attention, but for most organisations the attacker who actually turns up is a criminal group running ransomware or business email compromise. The 2026 DBIR, for example, found ransomware involved in about **48% of breaches** and financial gain the motive in **88%**.

### Worked example: a threat profile that changes the budget { #threat-profile }

An invented logistics company, **Kestrel Freight** (`kestrel-freight.example`, 1,200 staff), asks its small SOC where to focus next year. The team writes a simple threat profile:

| Likely attacker | Why they'd come here | How likely (1–5) | Impact if successful (1–5) | Score (L × I) |
| --- | --- | --- | --- | --- |
| Ransomware group | Logistics can't stop shipping; high pressure to pay | 4 | 5 | **20** |
| Business email compromise (fake invoices) | Many supplier payments every day | 5 | 3 | **15** |
| Credential-stuffing on the customer portal | Large customer base, password reuse | 4 | 2 | 8 |
| Insider stealing customer lists | Sales staff leave for competitors | 2 | 3 | 6 |
| State espionage | Kestrel moves some defence-related cargo | 1 | 4 | 4 |

The **current** plan, written by a previous manager after reading a news story, spent most of the new budget on "advanced threat hunting for nation-state actors". The threat profile says something different: the two highest scores are ransomware and invoice fraud. A better plan puts the money into the things that stop those: EDR with ransomware behaviour detection on every server, monitoring of remote access and admin logons, offline backups, and email controls plus payment-change verification. Hunting for state actors still has a place — but after the basics that address scores 20 and 15.

This "likelihood × impact" scoring is the simplest form of risk analysis; the [next page](mission-risk-appetite.md) builds on it with risk appetite and a risk register.

## Dwell time: how long until we notice? { #dwell-time }

### What dwell time measures { #dwell-definition }

**Dwell time** (체류 시간) is the time between an attacker's **first foothold** in your environment and the moment **the defender detects** them. Think of a burglar who gets into a large office building on Friday night and hides in a storeroom. Dwell time is how long they live in that storeroom — wandering the corridors, copying keys, reading files — before a guard notices.

Technically, it is calculated per incident as:

```text
dwell_time = time_of_detection - time_of_initial_compromise
```

Line by line:

- `time_of_initial_compromise` — the earliest attacker activity you can prove, for example the first malicious process on the first victim, or the first logon with stolen credentials. You usually find it **only after** the investigation, by working backwards through logs.
- `time_of_detection` — when your team (or someone else) first noticed something was wrong.
- The result is a number of days. Reports then take the **median** across all incidents — the middle value when you sort them — because a few huge cases (an attacker who stayed for three years) would wreck an average.

#### Worked example: calculating dwell time from a case timeline { #dwell-calc }

An invented case at Kestrel Freight, rebuilt after the investigation:

| Time (UTC) | What happened | Evidence |
| --- | --- | --- |
| 2026-03-02 08:14 | User `j.morgan` opens a malicious attachment on `KF-WS-0231` | EDR process tree; Windows event 4688 |
| 2026-03-02 08:15 | Loader beacons to `cdn-update.example` (`198.51.100.23`) | Proxy log, DNS log |
| 2026-03-05 22:40 | Attacker logs on to file server `KF-FS-02` with a stolen admin account | Event 4624, logon type 3 |
| 2026-03-11 01:12 | New service installed on three servers | Event 7045 |
| 2026-03-11 06:55 | SOC alert: "service installed from remote admin share on multiple servers" | SIEM alert |

- Initial compromise: **2026-03-02 08:14**
- Detection: **2026-03-11 06:55**
- Dwell time: **8 days, 22 hours, 41 minutes** — about **9 days**.

Notice that the SOC only learnt the first timestamp *after* it detected the attack on day 9 and worked backwards. Dwell time is always measured in hindsight.

The Windows events in that timeline appear constantly in SOC work, so here is what each one means:

- **Event 4688 — "A new process has been created."** Written to the Security log every time a program starts, if process-creation auditing is enabled (and with the command line, if that extra setting is on). It records the new process, its parent and the user. Attackers care because almost every attack *runs something* — a loader, PowerShell, a credential dumper — and 4688 is often the first trace. Without it, you can only guess what ran.
- **Event 4624 — "An account was successfully logged on."** Written on the machine that was logged *on to*. The **logon type** field tells you how: type 2 is someone at the keyboard, type 3 is a **network** logon (for example connecting to a file share or running a remote command), type 10 is Remote Desktop. Attackers care because once they have stolen credentials, they "log on" like a normal user; a type 3 logon by an admin account at 22:40 from a workstation that never normally talks to the file server is how lateral movement looks in the logs.
- **Event 7045 — "A service was installed in the system."** Written to the **System** log (not Security) when a new Windows service is created. Attackers care because creating a service is an easy way to run their code as SYSTEM on a remote machine and to survive reboots — many remote-execution tools work exactly this way. A burst of 7045 events with random-looking service names on several servers at 01:00 is a classic warning sign.

### What the reports say — and why the number is tricky { #dwell-trend }

The best-known public figure comes from Mandiant's annual **M-Trends** report, based on the incidents Mandiant investigates. The global median dwell time was measured in **months** a decade ago, fell to **about three weeks** at the start of the 2020s, reached about **10–11 days** in the 2024 and 2025 editions, and then **rose to 14 days** in the M-Trends 2026 report (covering 2025). The same report found that 52% of incidents were first detected **internally** — by the victim's own team — up from 43% a year earlier. Internally detected incidents have consistently had much shorter dwell times than incidents where an outsider (law enforcement, a partner, or the attacker's own ransom note) told the victim.

**[Correction]** It is tempting to read a falling median as "defenders are getting better". Partly true — but there is a catch. **Ransomware announces itself.** A ransomware attack ends with a ransom note, so the victim "detects" it within days. As ransomware became more common, it pulled the median down, even though nobody actually caught it — the attacker simply chose to reveal themselves.

#### Worked example: how ransomware flatters the median { #median-skew }

An invented MSSP looks at nine incidents it handled last year (dwell time in days):

| Incident | Type | Dwell time (days) |
| --- | --- | --- |
| 1 | Ransomware | 2 |
| 2 | Ransomware | 3 |
| 3 | Ransomware | 4 |
| 4 | Ransomware | 5 |
| 5 | Ransomware | 6 |
| 6 | Data theft (detected by SOC) | 41 |
| 7 | Business email compromise | 60 |
| 8 | Data theft (told by a partner) | 95 |
| 9 | Espionage (told by law enforcement) | 210 |

Sorted, the nine values are `2, 3, 4, 5, 6, 41, 60, 95, 210`. The median is the 5th value: **6 days**. Looks excellent.

Now remove the ransomware cases, where the attacker *chose* to be found. The remaining four are `41, 60, 95, 210`; the median is the average of the middle two, (60 + 95) / 2 = **77.5 days**. That is the dwell time for the attackers who did **not** want to be found — and it is the number that measures your detection ability. When you see a dwell-time figure, always ask: **"Who detected these incidents — us, or the attacker?"**

### How fast is fast enough? { #fast-enough }

One way to answer that is to compare your speed with the attacker's. In the [OODA loop](../mental-models/encapsulation-ooda.md#ooda) (observe, orient, decide, act), the side that cycles faster wins; we want to finish our loop before the attacker finishes theirs.

Public incident write-ups have repeatedly shown human-operated ransomware going from the first phishing email to domain-wide encryption in **less than a day** — sometimes in a handful of hours, usually helped by an unpatched critical vulnerability or a reused admin password. CrowdStrike's 2026 threat report measured an average **breakout time** (first access to the first lateral move) of **29 minutes** for criminal intrusions, with the fastest at 27 seconds. Mandiant's M-Trends 2026 found that the median time for one criminal group to **hand off** access to another (for example from an initial-access broker to a ransomware crew) had shrunk from more than 8 hours in 2022 to **22 seconds** in 2025.

#### Worked example: a ransomware timeline against the clock { #ransomware-timeline }

An invented intrusion, mapped to MITRE ATT&CK techniques:

| Clock | Attacker action | ATT&CK technique | What the SOC could see |
| --- | --- | --- | --- |
| 00:00 | User opens a malicious attachment | T1566.001 Spearphishing Attachment, T1204.002 Malicious File | Mail gateway log; 4688 with `WINWORD.EXE` spawning a script host |
| 00:02 | Loader connects out over HTTPS | T1071.001 Web Protocols | Proxy/DNS logs to a newly registered domain |
| 00:45 | Lists domain admins and servers | T1087.002 Domain Account, T1018 Remote System Discovery | 4688 with `net group "Domain Admins" /domain` |
| 01:30 | Dumps credentials from memory | T1003.001 LSASS Memory | EDR alert on access to `lsass.exe` |
| 02:10 | Moves to servers over admin shares | T1021.002 SMB/Windows Admin Shares, T1569.002 Service Execution | 4624 type 3 from a workstation to servers; 7045 on each server |
| 03:20 | Deletes shadow copies and backups | T1490 Inhibit System Recovery | 4688 with `vssadmin delete shadows` |
| 03:40 | Encrypts files across the domain | T1486 Data Encrypted for Impact | Mass file renames; ransom note |

If the SOC's **median time to detect** is 9 days, the attack has finished 8 days and 20 hours before anyone looks. If the SOC detects at 00:45 (the discovery commands) and isolates the host by 01:00, the attack stops before credentials are stolen — a few hours of clean-up instead of weeks of recovery. That gap is what the whole track is about.

## The cure: what security operations actually is { #security-operations }

A good working definition of **cyber security operations** (in our own words): *keeping an organisation's information systems confidential, correct and available, by designing and configuring them well, watching their state continuously, detecting actions or states that shouldn't be happening, and keeping the damage as small as possible when something does go wrong.*

Each part of that sentence is a real job:

| Part of the definition | What it means | What it looks like in a SOC |
| --- | --- | --- |
| Confidentiality, integrity, availability | The classic three security goals: only the right people see data, data isn't tampered with, systems are up when needed | Every alert ultimately asks: is one of these three at risk? |
| Proactive design and configuration | Prevent problems by building things securely in the first place | Hardening advice, logging standards, reviewing new projects |
| Ongoing monitoring of system state | Watch continuously, not once a year | SIEM, EDR, network sensors, log collection |
| Detecting unintended actions or undesirable state | Spot what shouldn't be happening | Detection rules, triage, threat hunting |
| Minimising damage from unwanted effects | Limit the blast radius | Incident response, containment, recovery |

Notice what the definition does **not** promise: "no damage". It quietly admits that **no network is invincible**. The question is never "will something get in?" but "when it does, is our team and technology ready to keep the damage small?"

## What is a SOC? { #what-is-soc }

Take the name apart word by word:

- **Cyber** — related to information systems: computers, networks, cloud services, data.
- **Security** — making sure those systems are used only as intended.
- **Operations** — ongoing, day-after-day work, not a one-off project.
- **Center** — a hub where that activity comes together. It can be a physical room with big screens, or a team spread across home offices and time zones sharing the same tools.

So a SOC is the **people, process and technology that make security operations happen**, in one place (physical or virtual). Different organisations call it different things:

| Name | Stands for | Usual emphasis |
| --- | --- | --- |
| **SOC** | Security Operations Center | Continuous monitoring and triage |
| **ISOC** | Information Security Operations Center | Same as SOC; older or government naming |
| **CSIRT** | Computer Security Incident Response Team | Incident response; often a team that is called in rather than watching 24×7 |
| **SIRT** | Security Incident Response Team | Same idea as CSIRT |
| **CERT** | Computer Emergency Response Team | Historically national or sector teams; also a registered term in some countries |
| **DART** | Detection and Response Team (or similar) | Combined detection and response |
| **CDC** | Cyber Defence Centre | Common in Europe and in some defence organisations |
| **PSIRT** | Product Security Incident Response Team | Vulnerabilities in a vendor's own products — not usually an internal SOC |

The label doesn't matter much. What matters is that **someone** owns these functions: monitoring and hunting, incident response, threat intelligence and forensics. In a large company that may be dozens of people in several teams; in a small one it may be one person who also manages the firewall. Either way, everything in this track applies — a one-person "SOC" needs the same mindset, just with more automation and stricter priorities.

## The modern defence mindset { #modern-defence }

An old-fashioned defence is a castle: build a tall wall, assume everything inside is safe. A modern defence is more like an airport: there is screening at the entrance, but there are also cameras, staff watching behaviour inside, locked doors to sensitive areas and a team that can respond within minutes — because everyone accepts that something will eventually get past the screening. Six principles describe that mindset:

| Principle | What it means | A concrete example |
| --- | --- | --- |
| **Presumption of compromise** | Assume an attacker is already inside, or will be | Plan detections for "what would an attacker do *after* phishing worked?" |
| **Detection-oriented defence** | Prevention controls are necessary, but you must be able to *see* what gets past them | Log process creation and logons on every server, not just on the firewall |
| **Proactive detection (hunting)** | Don't wait for alerts; search the data for signs of what slipped through | Weekly hunt: "new services installed on servers outside change windows" |
| **Post-exploitation focus** | Attackers can enter a thousand ways, but what they do next is far more predictable | Detect credential dumping, admin-share lateral movement and backup deletion — almost every intrusion does one of these |
| **Response-driven** | Detection without response is useless; be ready to act fast | Pre-approved actions: isolate a host, disable an account, purge an email |
| **Risk-informed strategy** | You can't protect everything evenly; protect the most valuable things most | Extra monitoring on the payroll servers, domain controllers and the finance team's laptops |

A short way to remember it: **prevention is ideal, but detection is a must** — and detection is only worth something if response follows.

### Why speed matters: the cost of clean-up grows { #cost-curve }

The later you catch an attack, the more it costs. An invented but realistic cost curve for a mid-sized organisation:

| Where the attack is stopped | What you have to do | Rough effort |
| --- | --- | --- |
| Email blocked at the gateway | Nothing; maybe tune a rule | Minutes |
| One workstation infected, caught within the hour | Isolate and re-image one laptop, reset one password | Half a day |
| Credentials stolen, attacker on a few servers | Investigate several hosts, reset many accounts, check for persistence | Several days |
| Domain admin compromised | Rebuild trust in Active Directory, reset every privileged account (often twice), hunt across the estate | Weeks |
| Ransomware detonated across the domain | Restore from backups (if they survived), rebuild servers, legal and regulator notifications, lost business | Weeks to months; often millions |

This is why "catch it early" is not just a slogan. Each row down the table is roughly an order of magnitude more expensive than the one above.

## The mission in one sentence { #mission }

Rick Howard, a long-time security chief and author of a book on cybersecurity "first principles", argues that the whole job boils down to one idea: **reduce the probability of material impact to your organisation due to a cyber event.** Each part of that is deliberate:

| Phrase | Why it is worded that way |
| --- | --- |
| **Reduce the probability** | We can't make it zero. We are lowering the odds, not promising perfection. |
| **of material impact** | Not every bad thing matters equally. A blocked phishing email isn't material; a week-long outage of the warehouse system is. Focus on the significant. |
| **to my organisation** | Our job is scoped to *our* organisation, not the whole internet. |
| **due to a cyber event** | We aren't responsible for every risk (floods, bad sales quarters) — only the cyber ones. |

### Worked example: is it material? { #materiality-example }

Three events at Kestrel Freight in one week:

1. **Commodity malware** on a reception PC, caught by antivirus, no network spread. → Real, but **not material**. Close it quickly and look for a pattern.
2. **Phishing** captured an accountant's password; the attacker set up an inbox rule to hide supplier emails and tried to change a supplier's bank details. → **Potentially material** (fraud of a large payment). Investigate fully; check every payment change in the last month.
3. **An admin account** logged on to all six warehouse servers at 02:00 from a workstation in marketing. → **Potentially very material** (it could be the hours before ransomware stops shipping). Wake people up.

Your job is to spend your limited time in proportion to that materiality. That is the theme the [alert triage](../alert-triage/index.md) section develops in depth.

**[Supplement]** "Material" is also a legal word in some places. For example, US-listed companies must disclose cybersecurity incidents they judge to be **material** on a Form 8-K (Item 1.05) within four business days of making that determination. When your organisation is subject to such rules, the SOC's evidence feeds a decision with legal consequences — another reason to document clearly.

What does that mean for you, day to day? Be ready to recognise the signs of compromise quickly, and to stop an incident before it progresses. That needs a well-monitored network and set of endpoints, alerts that fire on the right things, and fast, accurate triage. It is not easy: techniques change constantly, and you will always be working with **imperfect information**. Understanding protocols, reading logs well, analysing carefully and knowing how data *should* flow goes a long way — and that is what the rest of this track teaches.

## What this track sets out to teach { #track-goals }

From the business's point of view, the SOC's job could be summarised as: *"Make sure a cyber problem is never the thing that stops us from operating — and keep the cost of doing so reasonable."* Turning that high-level goal into concrete tools, data and processes is where the complexity lies. The track is organised around seven goals:

| Goal | What it means | Where to find it |
| --- | --- | --- |
| **Tools** | SIEM, threat intelligence platforms, incident management systems | This foundations part (later sections on incident management, threat intelligence platforms and SIEM), plus [log pipeline and SIEM](../log-pipeline/index.md) |
| **Data** | Network, endpoint and application logs | The network part from [DNS](../dns/index.md); [Windows logging](../windows-logging/index.md), [Linux logging](../linux-logging/index.md), [important events](../important-events/index.md) |
| **Triage** | Finding the most important issues fast and accurately | [Alert triage](../alert-triage/index.md) |
| **Analysis** | High-quality investigations | [Structured analysis](../structured-analysis/index.md), [investigation questions](../investigation/index.md) |
| **Automation** | Deciding what to automate to make life easier | [Automation and SOAR](../automation/index.md), [workflow efficiency](../micro-automation/index.md) |
| **Mindset** | Mental models for modern defence | [Mental models](../mental-models/index.md), [perception and memory](../analyst-cognition/index.md) |
| **Continuous improvement** | Finding and making improvements | [Detection fidelity](../detection-fidelity/index.md), [alert tuning](../alert-tuning/index.md), [quality and case review](../quality-review/index.md) |

Most of the track is about what happens *inside* the SOC. But never lose sight of how the team fits into the organisation as a whole — the next page is all about that.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The core ideas on this page are unchanged: most attacks are financially motivated, compromise will happen, detection and fast response matter as much as prevention, and the mission is to reduce the probability of material impact. The six principles of the modern defence mindset are now mainstream — "assume breach" is built into zero-trust architectures and into guidance from NIST and national cyber agencies. The 2026 DBIR (over 22,000 breaches analysed) again found financial gain the main motive (88%) and espionage far behind (13%), with ransomware in about 48% of breaches. Dwell time is still measured in days, and it is still lowest when the victim's own team detects the attack.

!!! info "[Changed] What has changed"
    - **Dwell time went back up.** After years of decline, M-Trends 2026 reported a global median of **14 days** (up from 11), with 52% of incidents first detected internally. Espionage-style intrusions and North Korean IT-worker schemes showed much longer dwell times (a median of 122 days in that group), a reminder that the attackers who don't want to be found are still hard to find.
    - **Attackers got faster.** Average criminal breakout time fell to **29 minutes** (CrowdStrike 2026), and access hand-offs between criminal groups to **22 seconds** (M-Trends 2026). Vulnerability exploitation is now the top way in (31% in the 2026 DBIR; exploits at 32% in M-Trends 2026), with **voice phishing** (help-desk social engineering) rising sharply.
    - **The workforce story shifted** from "millions of open jobs" to "a skills gap": ISC2 stopped publishing a headline gap figure in its 2025 study and highlighted AI, cloud and burnout instead.
    - **AI on both sides.** Attackers use AI to scale phishing and reconnaissance (MITRE ATT&CK v19 added techniques for using public AI services and generating content). Defenders use AI assistants and agents to summarise alerts, write queries and triage. The DBIR found AI-written malware so far mostly reproduces known techniques.
    - **Identity and cloud are now the centre.** A large share of intrusions use stolen credentials, tokens or help-desk resets rather than malware, so modern SOCs watch identity providers and cloud control planes as closely as endpoints.
    - **ATT&CK itself moved on.** Version 19 (April 2026) split the old "Defense Evasion" tactic into **Stealth** and **Defense Impairment**, and some technique IDs changed; v20 followed in October 2026. Re-check IDs in older notes and detections against the current matrix.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't quote a single dwell-time number as proof of success.** Always ask who detected the incidents (you or the attacker) and whether ransomware dominates the sample. Report your own median time to detect **for attacks that didn't announce themselves**.
    - **Don't build your plan around the scariest headline.** A threat profile based on your own sector and data beats a budget built around nation-state news stories.
    - **Don't treat "days" as acceptable.** With breakout in minutes, the parts of your process that need a human to wake up, find a password or get approval are where attacks win. Pre-approve the first containment steps.
    - **Don't hand your judgement to AI tools.** AI triage helps with volume, but it can be confidently wrong and can be manipulated by attacker-controlled text in logs or emails. Verify against the raw data, and never paste sensitive case data into tools your organisation hasn't approved.

## Practice questions { #quiz }

### Question 1

Your manager proudly reports that the SOC's median dwell time fell from 30 days to 5 days this year. Last year you had 4 ransomware incidents out of 20; this year you had 16 out of 22. What question should you ask, and what would you calculate before celebrating?

??? success "Answer and explanation"
    Ask **who detected the incidents** — the SOC, or the attacker (a ransom note)? Ransomware reveals itself within days, so a sample dominated by ransomware will have a low median even if the SOC caught nothing. Calculate the median dwell time **separately for incidents the SOC detected itself** (or at least excluding ransomware discovered through the ransom note), for both years. If that number didn't improve, the drop from 30 to 5 says more about the mix of attacks than about the SOC's detection. A rise from 4 to 16 ransomware cases is itself bad news: it suggests attackers are completing their missions. A better headline metric: "time from first malicious activity to SOC detection, for incidents detected internally", plus "how many attacks were stopped *before* impact".

### Question 2

A colleague says: "Our job is to stop every attack. If anything gets through, we've failed." Using the definition of security operations and the one-sentence mission, explain what is wrong with this, and what the team's goal should be instead.

??? success "Answer and explanation"
    Both the definition of security operations and the mission sentence deliberately avoid promising zero damage. Security operations includes **minimising damage** when unwanted things happen, and the mission is to **reduce the probability of material impact** — because compromise *will* happen to some degree. Treating every intrusion as failure leads to two problems: the team hides or downplays incidents, and it over-invests in prevention while neglecting detection and response. The modern defence mindset (presume compromise, detection-oriented, post-exploitation focus, response-driven) says the real measure of success is **how far an attack gets**: a phishing email that leads to one infected laptop, caught and cleaned in an hour, is a *win*. The goal: catch attacks as early as possible, when clean-up is cheap, and stop them before they reach material impact.

### Question 3

A small company has one security person who also manages the firewall. The CEO says: "We're too small to have a SOC, so none of this applies to us." Is that right? Which parts of this page apply, and what would you prioritise?

??? success "Answer and explanation"
    Not right. A "SOC" is **whoever performs security operations**, not a room with big screens. The functions — monitoring, detection, incident response, some threat intelligence — still need an owner. For a one-person team, what applies most: a **threat profile** (for most small companies, ransomware and business email compromise score highest), the **risk-informed** principle (protect the few most valuable systems and accounts first), **detection over pure prevention** (turn on and centralise key logs — logons, process creation, service installs, email and identity provider logs — or use a managed EDR/MDR service), **response readiness** (pre-agreed steps: isolate a host, disable an account, call the backup provider), and **automation**, because one person can't triage thousands of alerts. Many small organisations outsource 24×7 monitoring to an MDR provider; even then, someone inside must own decisions and the response.

## Related { #related }

- [SOC Foundations — section overview](index.md)
- [The SOC mission and risk appetite](mission-risk-appetite.md) — the next page: people, process and technology, the four core questions, the charter and risk appetite
- [Reacting to intrusions — dwell time, intrusion type and motivation](../intrusion-response/dwell-type-motivation.md) — estimating dwell time inside a live case
- [Encapsulation and the OODA loop](../mental-models/encapsulation-ooda.md#ooda) — why the faster cycle wins
- [Cyber Kill Chain, defence in depth and NIST CSF](../mental-models/kill-chain-did-nist-ir.md) — the frameworks behind the modern defence mindset
- [Burnout and the SOC human capital model](../soc-life/burnout-human-capital.md) — why SOC work can be draining and how to fix it
- [Defining "dangerous" in alert triage](../alert-triage/defining-dangerous.md) — materiality in daily triage
- [Important events](../important-events/index.md) — 4624, 4688, 7045 and other events in depth
