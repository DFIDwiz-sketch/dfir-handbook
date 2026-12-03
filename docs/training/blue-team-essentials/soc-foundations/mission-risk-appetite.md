---
title: "The SOC Mission and Risk Appetite — People, Process and Technology, Four Core Questions, the Charter, Risk Appetite and Accepting Risk"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - risk-management
---

# The SOC Mission and Risk Appetite — People, Process and Technology, Four Core Questions, the Charter, Risk Appetite and Accepting Risk { #mission-risk-appetite }

!!! abstract "What this page covers"
    The previous page asked what security operations is for. This page asks how a SOC turns that general mission into **its own** mission — one that fits the organisation it protects. It starts with the three ingredients every SOC needs — **people, process and technology** — and why technology should make analysts better rather than replace them. Then the **four core questions** that define a SOC's mission (what are we protecting, what are the threats, how do we detect them, how do we respond), answered first vaguely and then properly for an invented company. Next is how the SOC is tied to the business: the **SOC charter** (constituency, services, scope, mission, structure, authority — with a filled-in skeleton) and the **steering committee** that keeps it current (members, cadence and a sample agenda). The second half is about **risk appetite**: what it is, how it differs from risk tolerance and capacity, how it varies from a defence organisation to a start-up, how to find it (a risk appetite statement), and how to meet it — "what's the worst that could happen?", visible versus invisible security, and a worked **risk register** with likelihood, impact, inherent and residual risk and a simple annual-loss calculation. A real-world dilemma follows: a **legacy Windows XP machine** that runs a vaccine production line, can't be patched or changed, and needs FTP out and a web page in — secured with compensating controls (segmentation, a firewall rule set read line by line, a reverse proxy, monitoring and a Zeek log line that should trigger an alert). Then **accepting risk** properly, with a filled-in risk acceptance record, and two **blue team truths**: compromise will happen, and the organisation does not exist to be secure. The 2026 view covers NIST CSF 2.0's Govern function, risk appetite in current guidance, SOC capability models, the end of Windows 10 support and new reporting laws.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), money figures, scores and dates are invented for illustration. Public frameworks, laws and organisations are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. A SOC stands on three legs: **people** (who analyse and design the work), **process** (the defined steps to reach a goal) and **technology** (the tools that make the work possible at scale). Remove one leg and the stool falls. Technology is a **force multiplier** for people, not a replacement.
2. Four questions define a SOC's mission: **What are we protecting? What are the threats? How do we detect them? How do we respond?** The more specific the answers, the better — and they must be reviewed regularly, because all four change.
3. A **SOC charter**, approved by management, gives the SOC its authority and says whom it serves, what services it provides, its scope, mission and structure. Without it, the SOC's right to act is always up for debate.
4. A **steering committee** — a regular meeting with key stakeholders — keeps the charter and the SOC's priorities aligned with what the business actually needs.
5. **Risk appetite** is how much risk the organisation is willing to accept in pursuit of its goals. A defence organisation has a low appetite and accepts intrusive controls; a start-up may accept much more risk to move fast. The SOC works within it — and speaks up when it has been misjudged.
6. Aim for as much security as possible **without hindering the business**: use every "invisible" control first, and choose "visible" (inconvenient) controls carefully.
7. When a system can't be changed (a legacy machine on a production line), the answer is rarely "switch it off". It is **compensating controls** around it — segmentation, strict firewall rules, protocol-aware filtering — plus monitoring tuned to it.
8. Two truths: **compromise will happen** (so detect early and limit damage), and **the organisation does not exist to be secure** (so security is a loss-prevention function that must balance protection with productivity). Inform the risk decisions; don't expect to make them all.

## Why this matters in a SOC { #why }

Analysts sometimes see business decisions as obstacles: "Why won't they let us block this?", "Why is that ancient server still on the network?", "Why did they ignore our recommendation?" Most of these frustrations come from not knowing the organisation's **risk appetite** — or from the SOC never having had a clear mission and mandate in the first place.

Understanding this page changes how you work. Triage priorities follow from "what are we protecting?". Detection gaps follow from "how do we detect them?". When you recommend a containment action or a new control, you can phrase it in terms of the risk the business has already said it won't accept. And when the business decides to accept a risk you disagree with, you know how to document it so that the decision — and its owner — is clear. These are the conversations that separate an analyst who closes tickets from one who shapes the organisation's security.

## Starting with a strong foundation { #foundation }

This page and the next two cover the building blocks of a SOC in this order: the core components and the mission (this page), how SOCs are organised and what their core functions are (next page), and the information, documents and metrics that keep a SOC running (the page after). Whether you are building a SOC from nothing or joining one that has existed for years, these are the questions to ask to check that the foundation is solid and that the SOC is moving in the same direction as the organisation.

## People, process and technology { #ppt }

Think of a three-legged stool. Each leg is necessary; none can make up for a missing one.

| Leg | What it is | What goes wrong without it |
| --- | --- | --- |
| **People** | Analysts, engineers, responders and managers who investigate, decide, design and improve the work | Expensive tools nobody understands; alerts nobody reads; no judgement in grey areas |
| **Process** | The defined sequence of steps to reach a goal: how an alert is triaged, how an incident is escalated, how a rule is deployed | Every analyst does it differently; things are forgotten at 3 a.m.; quality depends on who is on shift |
| **Technology** | Hardware and software that collect, store, search, alert and automate: sensors, SIEM, EDR, case management, SOAR | People drown in manual work; you can't see enough of the environment to detect anything |

**People come first.** An engaged, well-trained team that communicates well can do remarkable things with modest tools; a dysfunctional, untrained or unhappy team will fail with the best tools money can buy. The choice of people can make or break a SOC.

**Process** decides what those people spend their time on and how. Good process design means picking the tasks that really matter and engineering the best way to do them — and, just as important, deciding what *not* to do.

**Technology** is the enabler. It lets a small team watch millions of events a day. But the key idea is this: **if you are doing defence right, technology does not replace analysts — it makes them better.** If an analyst's job can be replaced by a tool, that analyst was doing repetitive work that should have been automated anyway, instead of the work analysts should do: **analysis** — judgement, investigation and decisions.

### Worked example: one process, three legs { #ppt-example }

Here is the "user reports a phishing email" process at the invented company Kestrel Freight, broken down by leg:

| Step | People | Process | Technology |
| --- | --- | --- | --- |
| 1. Report arrives | — | All reports go to one queue, never to personal inboxes | "Report phishing" button in the mail client creates a case |
| 2. Enrich | — | Standard enrichment for every report | SOAR pulls sender reputation, URL verdict, attachment hash lookup, recipient list |
| 3. Decide | Tier 1 analyst reads the enriched case and decides: malicious, spam or safe | Decision criteria written in a playbook, with examples | Case management system records the decision |
| 4. Contain | Analyst approves the purge | Pre-approved: purge from all mailboxes if malicious, notify team lead | Mail platform API removes all copies |
| 5. Learn | Analyst checks *why* it got through; proposes a filter rule | Weekly review of missed phishing | Detection rule repository |
| 6. Feedback | — | Reporter always gets a thank-you and the verdict | Automatic email to the reporter |

Notice where the people are: steps 3, 4 and 5 — the decisions and the learning. Everything repetitive is process plus technology. That is the balance to aim for.

## The four core questions { #four-questions }

People, process and technology are ingredients. What are we cooking? To turn them into a mission, a widely used set of four questions (popularised by the book *Crafting the InfoSec Playbook*) helps any team define what it should do and how it will know it is succeeding:

1. **What are we trying to protect?**
2. **What are the threats?**
3. **How do we detect them?**
4. **How do we respond?**

If you are building a SOC, these are the best place to start. If you already have one, try answering them and compare the answers with what the team actually does every day — the gaps are often surprising.

### Vague answers versus useful answers { #vague-vs-useful }

The quality of the answers is everything. "We protect company data from APTs" is a start, but which data? Where does it live? Who can reach it? Which attackers? How would they get in? Here are the four questions answered twice for Kestrel Freight:

| Question | Vague answer | Useful answer |
| --- | --- | --- |
| **What are we protecting?** | "Company data and systems." | (1) The **shipment management system** (`KF-SMS-01..04`) — if it stops, trucks stop within 4 hours. (2) **Supplier payments** — about 900 a month through the finance team. (3) **Customer personal data** in the CRM (about 300,000 records). (4) **Active Directory**, because it controls access to all of the above. |
| **What are the threats?** | "Hackers and APTs." | (1) Ransomware crews entering through exposed VPN or remote-access services, or phishing, then moving to servers with stolen admin credentials. (2) Business email compromise changing supplier bank details. (3) Credential stuffing against the customer portal. |
| **How do we detect them?** | "We have a SIEM." | Ransomware path: EDR on all servers; alerts on remote service creation (event 7045) and admin logons from unusual workstations (event 4624, type 3/10); shadow-copy deletion. BEC: alerts on new inbox forwarding rules and on payment-detail changes. Portal: failed-logon rate per source IP. Coverage reviewed against MITRE ATT&CK every quarter. |
| **How do we respond?** | "We investigate." | Playbooks for each scenario; SOC may isolate any workstation and disable any non-service account without approval; server isolation needs the on-call IT manager (target: 15 minutes); finance must call the supplier on a known number before any bank-detail change. |

The useful answers do three things the vague ones don't: they name **specific assets and owners**, they describe **how** the attacker would act (which tells you what to log and alert on), and they set **measurable** response expectations. Notice how question 2's answer maps straight to detections in question 3 — for example "moving to servers with stolen admin credentials" is the behaviour behind ATT&CK techniques **T1078** (Valid Accounts) and **T1021.002** (SMB/Windows Admin Shares), and the evidence is events 4624 and 7045.

The answers will change as threats, the team and the organisation change: a new cloud ERP system changes question 1, a new ransomware technique changes questions 2 and 3, a new MDR contract changes question 4. Put a recurring review in the calendar — at least once a year and after any major change.

## Aligning the SOC with the organisation { #alignment }

### The SOC charter { #charter }

Once you can answer the four questions, combine them with your requirements, budget and team capabilities, and you have the material for a **SOC charter**. Whether or not it is called that, every SOC needs a document, **approved by management**, that sets out what it is and what it may do. A charter **legitimises** the SOC: it gives the team the authority to do the things needed to defend the environment, and it tells everyone — inside and outside the team — what to expect.

Think of it like a police force's founding law: it defines the area it covers, what it is allowed to do, and to whom it answers. Without it, every action ("why did you isolate my laptop?") becomes an argument about whether you had the right.

A charter typically contains:

| Section | What it answers |
| --- | --- |
| **Constituency served** | Whom do we protect? Which business units, subsidiaries, cloud tenants, countries? |
| **Services delivered** | What do we do? Monitoring, incident response, threat intelligence, forensics, vulnerability management, awareness? |
| **Scope of work** | What is in and what is out? (Physical security? Fraud? OT networks? Third-party systems?) |
| **Mission statement and goals** | Why do we exist, in a sentence or two, and what are our measurable goals? |
| **Organisational structure** | Whom does the SOC report to? How is it organised? |
| **Concept of operations** | Hours of coverage, how work flows, escalation, relations with IT, legal, HR and outside providers |
| **Authority** | What may the SOC do without asking (isolate, disable, block, collect evidence)? |

#### Worked example: a charter skeleton { #charter-example }

```text
KESTREL FREIGHT SECURITY OPERATIONS CHARTER  (v2.1, approved by CEO and CIO, 2026-02-10)

1. Mission
   Reduce the probability of material impact to Kestrel Freight from cyber
   events, by detecting, investigating and responding to threats against
   Kestrel systems and data.

2. Constituency
   All Kestrel Freight entities in AU and NZ, the corporate M365 tenant,
   the AWS production account, and contractor devices on the corporate network.

3. Services
   24x7 monitoring (with MDR partner overnight), incident response,
   threat intelligence, forensic support to Legal and HR, phishing triage.

4. Out of scope
   Physical security, fraud investigations without a cyber element,
   vulnerability scanning (owned by IT Operations; SOC consumes results).

5. Authority
   The SOC may, without prior approval:
     - isolate any workstation or laptop
     - disable any user account except service accounts
     - block domains, URLs and IPs at the proxy and DNS layer
     - collect forensic evidence from any company-owned device
   The SOC requires on-call IT manager approval to isolate a server.

6. Reporting line
   SOC Manager reports to the CISO. Monthly report to the steering committee.

7. Review
   Reviewed annually and after any major incident or reorganisation.
```

Line by line, the parts that matter most in practice:

- The **version and approval line** (`v2.1, approved by CEO and CIO`) proves that management signed off. When someone challenges the SOC, this is what you point to.
- **Constituency** stops arguments such as "the NZ office isn't yours" or "contractor laptops aren't our problem" in the middle of an incident.
- **Out of scope** is as important as scope. It tells people where to go for things the SOC doesn't do, and stops the SOC from being dragged into everything.
- **Authority** is the line analysts will use most. It turns "can I isolate this laptop?" from a debate into a yes. It also draws a clear boundary (servers need approval), which protects analysts from blame.
- **Review** makes it a living document. Technology and organisations change quickly; a charter written for an on-premises company is wrong once half the systems are in the cloud.

### The steering committee { #steering-committee }

A charter written once and left alone goes stale. The fix is a **steering committee**: a regular meeting between the SOC and its most important stakeholders. It keeps communication open, checks that the SOC is meeting the business's needs and focusing on the right risks, and — importantly — is where the business tells the SOC what it is worried about, instead of the SOC guessing.

| Member | Why they are there |
| --- | --- |
| CISO (chair) | Owns the security programme |
| SOC manager | Reports on performance, gaps and needs |
| CIO / head of IT operations | Owns the systems the SOC watches and the changes it asks for |
| Heads of key business units (operations, finance) | Say what matters most and what downtime costs |
| Legal / privacy / risk | Regulatory duties, risk appetite, evidence handling |
| HR (as needed) | Insider cases, staffing |

A sample quarterly agenda:

1. Incidents this quarter and lessons learnt (10 minutes)
2. Metrics: time to detect and respond, coverage of the top threats (10 minutes)
3. **Business changes**: new systems, acquisitions, new suppliers, new regulations (15 minutes)
4. **Risk concerns from the business**: what worries each leader most right now (15 minutes)
5. Decisions needed: budget, authority changes, risks to accept (10 minutes)

Item 3 and item 4 are why the committee exists. It is how the SOC hears that the company is about to acquire a competitor (new networks to monitor) or move payroll to a cloud provider (new logs to collect) **before** the change, not after the first incident.

## Risk appetite { #risk-appetite }

### Organisations don't exist to be secure { #big-picture }

Keep the big picture in view: organisations exist to make products, deliver services, protect a country or serve customers. Security is one concern among many. Where it sits on the priority list depends on the organisation:

```text
No security <---------------------------------------------> Tight security
   ^                       ^                                      ^
 new start-up        typical company                  government / military
 (speed first)   (reasonable security)              (security first)
```

- A **military or government** organisation handling classified information usually has the lowest appetite for risk and will accept intrusive controls (locked-down devices, no personal USB, separate networks) to keep breaches to a minimum.
- A **new start-up** may see security as something to do at a minimum level so that it can move as fast as possible.
- Most companies sit somewhere in between.

**Risk appetite** (위험 성향) is the amount and type of risk an organisation is willing to accept in pursuit of its goals. The SOC's job is to understand it, **work within it**, and tell management when it seems to have been misjudged — for example, when the business is accepting a risk it doesn't fully understand. It changes over time: as the organisation matures, after a major incident, when regulations change and when leadership changes. Keeping a finger on the pulse of current thinking is part of the blue team's job.

### Finding the risk appetite { #finding-appetite }

Some organisations write a formal **risk appetite statement**. If yours has one, read it — it is the clearest view you will get of how senior management thinks. If not, the steering committee is where you ask. A short invented example:

```text
Kestrel Freight — Information risk appetite (extract)

- Availability of shipment operations: LOW appetite.
  We will not accept risks that could stop shipment operations for more
  than 4 hours. We will invest to prevent and recover from such events.

- Customer personal data: LOW appetite.
  We will not accept risks that could expose customer data in bulk.

- Productivity of office staff: MODERATE appetite.
  We accept some friction (MFA, restricted admin rights, email link
  rewriting) where it materially reduces the risks above.

- New technology adoption: HIGH appetite.
  We accept the risks of early adoption of cloud and AI tools, provided
  the SOC can monitor them and data classification rules are followed.
```

Read it like an analyst: "4 hours" for shipments tells you which alerts must wake people at night; "high appetite for new technology" tells you the SOC must plan to monitor new cloud and AI tools quickly rather than try to block them.

**[Supplement]** Three related words are often mixed up:

| Term | Meaning | Kestrel example |
| --- | --- | --- |
| **Risk appetite** | The broad amount of risk the organisation is *willing* to pursue or accept | "Low appetite for shipment downtime" |
| **Risk tolerance** | The acceptable **variation** around that appetite for a specific objective — often a measurable threshold | "No more than 4 hours of shipment downtime per incident" |
| **Risk capacity** | The most risk the organisation **could** absorb before it fails (financially, legally) | "More than 3 days of downtime would breach major contracts" |

NIST's guidance on linking cyber risk to enterprise risk management uses appetite and tolerance in this way, and the NIST Cybersecurity Framework 2.0 now expects organisations to establish, communicate and maintain both (outcome GV.RM-02).

### Meeting the risk appetite { #meeting-appetite }

Ideally, the risk appetite is handed down from above. Often you have to work it out. Start with the bluntest question: **"What's the worst that could happen?"** Is it a data breach? A production line stopping? Critical infrastructure you run going offline? Then ask how likely that is, what access an attacker would need to cause it, and which controls stand in the way.

The answer shapes the controls:

| How critical is security here? | Typical controls |
| --- | --- |
| **Highly critical** (defence, critical infrastructure, pharmaceuticals, banks) | Application control (allow-listing), EDR/XDR everywhere, zero-trust network design, isolated or air-gapped systems, strict email and internet policies, privileged access workstations |
| **Moderately critical** (most companies) | EDR, MFA, centralised logging and a SIEM, email filtering, patch management, segmentation of key systems |
| **Less critical** (small, low-value targets) | Built-in OS antivirus, default vendor logging, basic email spam and malware filtering, MFA on email |

Your goal as a blue team member: **turn security up as high as you can without hindering the business.** Two tactics help:

- Apply **every appropriate "invisible" control first** — security users never notice.
- Make **smart choices about "visible" controls** — the ones that slow people down — and spend that goodwill only where it buys real risk reduction.

| Invisible (users don't notice) | Visible (users notice) |
| --- | --- |
| EDR on every endpoint | Blocking all USB storage |
| Centralised logging and detection | MFA prompts on every login |
| Protective DNS filtering | Removing local admin rights from developers |
| Email link rewriting and sandboxing | Blocking all personal webmail and file-sharing sites |
| Network segmentation of servers | Forced password changes every 30 days (now discouraged anyway) |
| Phishing-resistant MFA that works with a fingerprint | Application allow-listing that blocks new software until approved |

### Worked example: a risk register { #risk-register }

A **risk register** is a table that turns risk appetite into decisions. Each risk gets a likelihood and an impact score (here 1–5 each), giving an **inherent** risk score before controls, and a **residual** risk score after controls. The appetite sets a threshold: at Kestrel, any residual score above 8 needs treatment or a formal acceptance.

| ID | Risk | L | I | Inherent | Controls in place or planned | Residual (L × I) | Owner | Decision |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R-01 | Ransomware stops shipment servers | 4 | 5 | 20 | EDR on servers, offline backups, admin-logon alerts, 15-minute isolation | 2 × 5 = **10** | COO | Treat further: add immutable backups (target residual 2 × 4 = 8) |
| R-02 | BEC changes supplier bank details | 5 | 3 | 15 | Call-back verification, inbox-rule alerts | 2 × 3 = **6** | CFO | Accept (within appetite) |
| R-03 | Bulk leak of customer data from CRM | 3 | 5 | 15 | DLP, MFA, CRM export alerts | 2 × 4 = **8** | CDO | Accept, review in 6 months |
| R-04 | Legacy line-control PC compromised (see below) | 4 | 4 | 16 | Segmentation, firewall allow-list, monitoring | 2 × 4 = **8** | Plant manager | Accept with conditions, replace by 2027 |
| R-05 | Credential stuffing on customer portal | 4 | 2 | 8 | Rate limiting, bot detection | 2 × 2 = **4** | Head of digital | Accept |

How to read a row, using R-01: without controls, ransomware is likely (4) and catastrophic (5) — a score of 20. EDR, backups and fast isolation bring the likelihood down to 2, but impact stays at 5 because if it does happen it is still severe. The residual 10 is above the appetite threshold of 8, so the decision is "treat further" — immutable backups reduce the impact of a successful attack to 4. Notice that controls usually lower **likelihood**; only recovery and containment measures lower **impact**.

**[Supplement]** Some organisations put money on it. A simple quantitative method is the **annualised loss expectancy**:

```text
SLE = asset value x exposure factor        (single loss expectancy)
ALE = SLE x ARO                            (annualised rate of occurrence)
```

For R-01: a 3-day shipment outage costs about $2,400,000 (SLE). If the team estimates a serious ransomware event once every 8 years without the new control (ARO = 0.125), ALE = 2,400,000 × 0.125 = **$300,000 a year**. If immutable backups cut the outage to 1 day (SLE $800,000), ALE becomes 800,000 × 0.125 = **$100,000**. A control that costs $60,000 a year saves about $200,000 a year of expected loss — an easy case to make to the steering committee. (These numbers are rough estimates; more rigorous methods such as FAIR use ranges and simulations instead of single values.)

## Risk appetite meets reality: the legacy production PC { #legacy-pc }

Here is a situation you may well meet. You work at an invented vaccine manufacturer, **Corvid Biologics** (`corvid-bio.example`). One step of the production line is controlled by a PC supplied by a vendor:

- It is a **validated, locked-down build**: any change needs a formal re-qualification, which takes months. No extra security software — not even antivirus — may be installed.
- It runs **Windows XP**, which has had no security updates for well over a decade. The vendor went out of business, so there is no newer version.
- It must send production data **out over FTP** (unencrypted) to a data server.
- It serves a **status web page** from an old built-in web server, viewed by line supervisors.
- The line it controls produces product worth a great deal of money per hour.

It looks like a contradiction: the business has a low risk appetite, yet this machine breaks every rule. The tempting answer — "this is far too dangerous; stop using it" — will be rejected instantly ("absolutely not — find another way"), and you will lose credibility for the next conversation.

The constraint is that you **can't touch the inside of the machine**. So the answer is to build protection **around** it — **compensating controls** — and to watch it closely.

### Designing the compensating controls { #compensating-controls }

```text
                    Corporate network                      Line-control zone (VLAN 310)
   +--------------------+        +------------------+        +------------------------+
   | Supervisors' PCs   | -----> | Reverse proxy    | -----> | LINE-PC-07 (WinXP)     |
   | 10.20.0.0/16       | HTTPS  | + WAF            |  HTTP  | 10.31.0.10             |
   +--------------------+        | 10.30.0.5        |        +-----------+------------+
                                 +------------------+                    |
                                                                         | FTP (only)
                                 +------------------+                    v
                                 | Data server      | <------------------+
                                 | 10.30.0.20       |   via zone firewall, logged,
                                 +------------------+   network IDS watching
```

1. **Put it in its own zone.** Move `LINE-PC-07` to a dedicated VLAN (here 310) where it is the only device, with all traffic forced through a firewall. Nothing else on the network can talk to it directly.
2. **Allow only what it strictly needs.** Two flows, both to named hosts.
3. **Protect the web page with a reverse proxy and web application firewall.** Supervisors reach a modern HTTPS proxy; only the proxy talks to the old web server. The WAF blocks requests that don't look like normal status-page requests.
4. **Inspect the FTP transfer.** A network IDS (and, if the firewall supports it, antivirus scanning of FTP content) watches the flow. The data server is hardened and itself monitored, because it receives files from an untrusted machine.
5. **Block everything else, and log it.** Including internet access, SMB, RDP and DNS to the outside.
6. **Physical and removable media controls.** Lock USB ports physically; keep the machine in a controlled area.
7. **Plan the exit.** Record the risk in the register (R-04 above) with an owner and a replacement date.

Here is the zone firewall rule set, written as a simple ordered table (most firewalls evaluate rules top-down and stop at the first match):

| # | Source | Destination | Protocol/port | Action | Log |
| --- | --- | --- | --- | --- | --- |
| 1 | `10.31.0.10` (LINE-PC-07) | `10.30.0.20` (data server) | TCP 21 (FTP control) + FTP data via helper | Allow | Yes |
| 2 | `10.30.0.5` (reverse proxy) | `10.31.0.10` | TCP 80 | Allow | Yes |
| 3 | `10.31.0.0/24` | any | any | Deny | Yes |
| 4 | any | `10.31.0.0/24` | any | Deny | Yes |

Line by line:

- **Rule 1** lets the PC start FTP sessions to exactly one server. FTP uses a control connection on TCP 21 and separate data connections on other ports, so the firewall's **FTP helper** (protocol inspection) must open the data connection only for that session — you do not open a range of ports by hand.
- **Rule 2** lets only the reverse proxy reach the status page. Supervisors never connect directly, so an attacker on a supervisor's PC can't reach the old web server either.
- **Rule 3** denies everything else **from** the zone — no internet, no DNS, no SMB to file servers. If malware ever ran on the PC, it would have nowhere to go.
- **Rule 4** denies everything else **to** the zone, which stops an attacker inside the corporate network from exploiting the many unpatched Windows XP network services (for example over SMB — ATT&CK **T1210**, Exploitation of Remote Services).
- **Logging on the deny rules** turns the firewall into a sensor: on a machine this predictable, any denied connection is suspicious.

### Monitoring it { #legacy-monitoring }

Because this machine's normal behaviour is so narrow, monitoring is unusually easy — **any** new connection is a strong signal. A Zeek `conn.log` entry (shown as JSON) that should create an alert:

```json
{"ts":"2026-05-14T02:13:07.412Z","uid":"CkD1sW3x9pQ0aZ7b1","id.orig_h":"10.31.0.10","id.orig_p":1047,"id.resp_h":"10.30.0.41","id.resp_p":445,"proto":"tcp","conn_state":"S0","duration":null,"orig_bytes":0,"resp_bytes":0,"history":"S"}
```

Field by field:

- `ts` — when the connection was seen: 02:13 UTC, outside any production shift pattern.
- `id.orig_h` / `id.orig_p` — the source: `10.31.0.10`, our Windows XP line PC, from source port 1047 (old Windows versions used low ephemeral ports like this).
- `id.resp_h` / `id.resp_p` — the destination: `10.30.0.41` on port **445**, which is **SMB**. The PC should only ever talk to `10.30.0.20` on port 21.
- `proto` — TCP.
- `conn_state: "S0"` — Zeek saw the connection attempt (a SYN) but **no reply**: the firewall dropped it (rule 3). Good — the control worked.
- `history: "S"` — only a SYN from the originator was seen, confirming the attempt never got further.
- `orig_bytes` / `resp_bytes` — zero; nothing was transferred.

The control held, but the attempt itself is serious: something on a machine that can't run new software is trying to reach SMB on another host — the behaviour of a worm or of an attacker trying to move laterally (**T1021.002**, SMB/Windows Admin Shares). The response is to investigate how the PC was changed (removable media? the FTP path? a vendor laptop?), not to shrug because the firewall blocked it. A simple detection rule for this zone: *alert on any connection from `10.31.0.0/24` that is not to `10.30.0.20:21`, and on any connection to `10.31.0.0/24` that is not from `10.30.0.5:any → :80`.*

This is the kind of real situation a blue team member faces: accept the business constraint, address the risk with what you **can** control, propose a solution, and then interpret the data that setup produces in order to spot a compromise.

## Accepting the risk { #accepting-risk }

"We've accepted the risk" is a running joke in information security — often said about something that later becomes an incident. But it is also a legitimate decision. Security may be your whole world; to the people running the organisation it is one factor among many (cost, deadlines, customers, regulation). Often, the organisation will knowingly accept a risk you have identified.

The best you can do is give management **accurate, complete and understandable** information so they can do their job — keeping the organisation running. If you disagree with a decision, you can try to explain the risk more effectively (in business terms: money, downtime, legal exposure), and you should **document the advice you gave**. Then move on with your day; it isn't a personal defeat.

### Worked example: a risk acceptance record { #risk-acceptance }

```text
RISK ACCEPTANCE  RA-2026-014

Risk ID / title:      R-04  Legacy line-control PC (LINE-PC-07) compromised
Description:          Windows XP, unpatchable, no endpoint agent permitted.
                      Compromise could stop Line 3 and corrupt batch records.
SOC recommendation:   Replace the PC; until then, isolate per design SEC-ARCH-31.
Compensating controls: Zone firewall allow-list, reverse proxy + WAF,
                      IDS on FTP flow, USB ports locked, zone alerts in SIEM.
Residual risk:        Likelihood 2, Impact 4 = 8 (at appetite threshold)
Decision:             ACCEPTED with conditions
Risk owner:           Plant Manager, Site 2 (signature, 2026-03-01)
Conditions:           Controls verified quarterly by SOC; replacement project
                      funded in FY2027 budget.
Expiry / review:      2027-03-01, or immediately if a zone alert is confirmed
                      as malicious.
```

The important fields:

- **SOC recommendation** records what the SOC advised, in one line. If something goes wrong later, the record shows the advice was given.
- **Risk owner** is a business leader with the authority to accept the risk — **not** the SOC. Analysts inform risk decisions; they don't make them on the business's behalf.
- **Conditions** and **expiry** stop "accepted" from meaning "forgotten". An acceptance without an end date quietly becomes permanent.

## Blue team truth #1: compromise will happen { #truth-1 }

However hard you try, some compromise will happen. No defence works perfectly forever. That doesn't mean every attack is a disaster — the blue team decides **how far an attack gets** and how much damage it does. It does that by informing the business about real risks, driving good policy and configuration (which prevents many attacks), and by being trained, equipped and fast when something gets through.

There are two possible outcomes after an attacker gets a foothold:

| | Outcome 1: detected early | Outcome 2: not detected |
| --- | --- | --- |
| Day 0 | Phishing email opened; loader runs on a laptop | Same |
| Day 0, +40 min | EDR alert on discovery commands; SOC isolates the laptop | Attacker lists domain admins and file servers |
| Day 1 | Password reset, laptop re-imaged, other recipients checked | Attacker dumps credentials and moves to servers |
| Weeks 2–10 | — | Quietly copies research data and customer records |
| Week 11 | — | Data posted on a leak site; ransomware deployed; regulators and media involved |
| Total impact | One laptop, half a day of work | Months of recovery, legal action, lost customers |

The high-impact attacks — extortion, destroying data, leaking critical information — are **multi-stage**. They can't happen in one step with one exploit. A phishing click or one infected laptop is not the end of the story; it is the beginning. That gives defenders many chances to notice. The blue team's goal is to **catch attacks as early as possible**, when clean-up is easy, and remove the attacker before they reach their goal — and, better still, to prevent the attack altogether where possible.

## Blue team truth #2: the organisation doesn't exist to be secure { #truth-2 }

Truth #1 makes it tempting to lock everything down. Truth #2 is the counterweight: **your organisation does not exist solely to be secure.** It exists to create value. Cybersecurity is best seen as a **loss-prevention** function — like the security guards in a shop who watch for shoplifters.

Imagine a shop owner who makes every customer go through an airport-style search on the way in and out. Shoplifting losses fall to 0% — and the shop goes out of business, because nobody wants to shop there. The opposite is also true: a shop with no guards, no cameras and no tags loses so much stock that it also fails. **Organisations only stay in business if they manage risk effectively.** So neither "perfect security" (nobody can afford it, and nobody wants to pay for it) nor "no security" works.

The balance point is set by the organisation's leadership, not by the SOC. That can be frustrating, but it doesn't mean you can't influence it. The blue team's job is to:

- help the business **understand the real risks** it faces, clearly and accurately;
- **lock things down as much as possible with minimal or no productivity cost** — which is where the art of designing secure systems lies;
- propose **clever trade-offs** when a control would slow the business: protect the one risky workflow instead of blocking the whole tool; use a reverse proxy instead of switching off a legacy machine; use phishing-resistant MFA that is faster than a password.

And to inform risk decisions well, you need a deep understanding of your craft — protocols, logs, attacker behaviour and analysis. That is what the rest of this track builds.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    People, process and technology are still the three legs of any SOC, and the four core questions remain one of the best ways to define a SOC's mission. Charters, steering committees, risk appetite statements, risk registers and documented risk acceptance are standard practice, and are increasingly expected by regulators, auditors and insurers. Legacy systems that can't be patched — on factory floors, in laboratories and hospitals — are still common, and compensating controls (segmentation, strict allow-listing, protocol-aware inspection and focused monitoring) are still the right answer. The two blue team truths are unchanged.

!!! info "[Changed] What has changed"
    - **Risk appetite is now in the framework.** NIST Cybersecurity Framework 2.0 (February 2024) added a sixth function, **Govern**, which expects organisations to set, communicate and maintain cyber risk appetite and tolerance statements (GV.RM-02) and to define roles and oversight. NIST's guidance on integrating cyber risk into enterprise risk management (the IR 8286 series) has been updated in the same direction, and NIST SP 800-61 Rev. 3 (April 2025) now frames incident response as part of overall risk management under CSF 2.0.
    - **Boards and regulators ask harder questions.** Listed US companies must disclose material cyber incidents within four business days of determining materiality (SEC Form 8-K Item 1.05, since December 2023). In Australia, many businesses must report ransomware or extortion payments within 72 hours of paying (Cyber Security Act 2024, in force since 30 May 2025), alongside existing critical-infrastructure reporting duties. These rules make documented risk decisions and clear ownership far more important.
    - **SOC capability models** such as SOC-CMM, and frameworks like the CSF 2.0 profiles, are now widely used to assess whether the people, process and technology legs are mature — useful inputs for the steering committee.
    - **Technology changed the balance of the stool.** XDR platforms, cloud-native SIEMs, SOAR built into SIEM/XDR, and AI assistants and agents now take over much of the repetitive enrichment and first-pass triage. That makes the "technology makes people better, not redundant" principle more important: teams that automated the toil now spend analyst time on investigation, hunting and detection engineering.
    - **The legacy problem has a new generation.** Windows 10 reached end of support in October 2025; organisations that can't upgrade machines (often in OT, labs and medical devices) now rely on paid Extended Security Updates or the same compensating controls once used for XP and Windows 7. Passive OT monitoring tools and microsegmentation have made those controls easier to apply.
    - **Cyber insurance** increasingly shapes appetite in practice: insurers commonly require MFA, EDR, tested offline backups and privileged-access controls before they will cover an organisation.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't let the SOC accept risks on the business's behalf.** Acceptance must come from a named risk owner with the authority to accept it, in writing, with conditions and an expiry date.
    - **Don't treat a risk register as a one-off document.** Scores without owners, dates and reviews become fiction within a year.
    - **Don't rely on legacy-device segmentation you haven't tested.** Verify the firewall rules with real traffic tests, and alert on denied connections — a silent deny hides the signal that something on the device has changed.
    - **Don't recommend "switch it off" as your opening move** for a business-critical system. Start with compensating controls and a replacement plan; escalate only if the risk remains above appetite.
    - **Don't skip the human leg.** Buying more tools (including AI) doesn't fix an untrained, overloaded or unhappy team; it usually makes it worse.
    - **Password expiry every 30 days** is no longer recommended practice (NIST SP 800-63B advises against routine forced changes); don't spend your "visible security" budget on it.

## Practice questions { #quiz }

### Question 1

A new SOC manager is asked "What is your SOC's mission?" and answers: "To protect the company from cyber threats using our SIEM." Using the four core questions, explain what is missing and write a better version of the answers for one asset.

??? success "Answer and explanation"
    The answer names a tool, not a mission. It doesn't say **what** is being protected, **which** threats matter, **how** they would be detected (a SIEM is a place to search, not a detection), or **how** the SOC would respond. A better version, for one asset: (1) *Protect* the payroll system and the HR database (about 4,000 employee records, including bank details). (2) *Threats*: BEC-style fraud changing employees' bank details; ransomware reaching the HR server through stolen admin credentials; insiders exporting the database. (3) *Detect*: alerts on bank-detail changes outside the normal process, on admin logons to the HR server from unusual workstations (event 4624 type 3/10), on new services on that server (7045) and on large exports from the HR database. (4) *Respond*: playbooks for each; the SOC may disable the account and isolate the workstation immediately; payroll changes are frozen pending call-back verification. Specific answers like these tell the team what to log, what to alert on and what "success" means.

### Question 2

A business owner refuses to remove local administrator rights from 40 engineers because "it would slow them down", despite your recommendation. Your residual risk score for this is 12; the organisation's threshold is 8. What do you do next?

??? success "Answer and explanation"
    First, try to **explain the risk better** in business terms: what an attacker could do with local admin on those machines (credential dumping, disabling security tools, installing persistence), the likely cost, and examples from your threat profile. Then **offer trade-offs** that cut the risk with little productivity cost: a just-in-time elevation tool, admin rights only on a separate admin account, application control for the riskiest tools, extra EDR alerting on those 40 machines. If the owner still declines, the risk is above appetite, so it can't just be ignored: it needs a **formal risk acceptance** by someone with the authority to accept a risk of that size (perhaps above the business owner, as set by the organisation's risk process), with the SOC's recommendation recorded, compensating controls listed and an expiry date. Then add focused monitoring for those machines and move on. The SOC informs the decision; it doesn't own it.

### Question 3

On the legacy Windows XP line PC described on this page, Zeek shows a new connection from the PC to an internet address on TCP 443, with `conn_state` `SF` and 2 MB sent. What does this tell you about your controls and about the PC, and what do you do?

??? success "Answer and explanation"
    `SF` means the connection was **established and closed normally**, and 2 MB was sent — so the traffic **got through**. That means the compensating controls have failed: rule 3 (deny everything else from the zone) is missing, misordered or bypassed (for example, someone added a temporary "allow any" rule for a vendor). It also means something on a machine that can't install new software is talking to the internet over HTTPS — a strong sign of compromise and possible data exfiltration (for example ATT&CK T1041, Exfiltration Over C2 Channel, or T1567, Exfiltration Over Web Service). Actions: treat it as an incident; block the destination and restore the deny rule immediately (with the plant's agreement, since the line is critical); capture traffic and preserve firewall logs; investigate how the PC was changed (USB, vendor access, the FTP path); check the data server and anything else the PC could reach; and review the firewall change history and the risk acceptance, which should now be re-examined because a condition was breached.

## Related { #related }

- [SOC Foundations — section overview](index.md)
- [The state of SOC work](state-of-soc-work.md) — the previous page: why defenders are needed, dwell time and the modern defence mindset
- [Cyber Kill Chain, defence in depth and NIST CSF](../mental-models/kill-chain-did-nist-ir.md#nist-csf) — NIST CSF 2.0 and the Govern function
- [Reacting to intrusions — choosing a response](../intrusion-response/choosing-response.md) — business risk in a live incident
- [Containment and the trust to act](../containment/containment-trust.md) — turning the charter's authority into fast action
- [Layer 2 and Layer 3 containment](../containment/layer2-layer3.md) — segmentation and dirty VLANs for legacy devices
- [Endpoint defence](../endpoint-defense/index.md) — application control, EDR and the "highly critical" controls
- [Improving SOC life](../soc-life/index.md) — the people leg: burnout, empowerment and growth
