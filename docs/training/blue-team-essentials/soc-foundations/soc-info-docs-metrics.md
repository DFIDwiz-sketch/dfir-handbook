---
title: "What a SOC Runs On — the SOC as One System, Critical Information, the Document Hierarchy and Good Metrics"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - metrics
---

# What a SOC Runs On — the SOC as One System, Critical Information, the Document Hierarchy and Good Metrics { #soc-info-docs-metrics }

!!! abstract "What this page covers"
    The previous page split the SOC into functions and treated each one as a box with inputs and outputs. This page puts the boxes back together and asks what the whole system **needs to run**. First, **the SOC as one system**: events and signatures flow through detection, triage and investigation and incident response, while threat intelligence, red teaming and forensics sharpen each step — traced with one real-looking case. Second, the **critical information** every analyst needs at hand: a simplified network diagram, the points of visibility (taps, SPAN ports, full packet capture), data-flow and log-flow diagrams, the incident response and communication plans, the list of critical assets and contacts, and disaster recovery and business continuity plans — with filled-in examples and a "would we have seen that traffic?" exercise showing why **no logs is not the same as no attack** (Windows event 1102, Zeek and proxy log lines read field by field). Third, the **document hierarchy**: policies, standards, procedures, guidelines, baselines, and the SOC's own use cases and playbooks — all six written out for one theme (security logging) so the differences are concrete. Fourth, **metrics**: what makes a good one (top-down, actionable, well-defined, automatic), the Goal–Question–Metric method, MTTD, MTTR and dwell time calculated from invented incidents, metrics that backfire, and how to push back on a bad one. The page ends with a summary of the whole section. The 2026 view covers ASD's joint logging guidance, NIST SP 800-61 Rev. 3, CIS Benchmarks today, asset inventory tools, outcome-based and AI-era metrics, and incident reporting rules.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), phone numbers, metric values, times and dates are invented for illustration. Public frameworks, benchmarks, laws and organisations are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. The SOC is **one system**: events and signatures go in; detection, triage and investigation, and incident response turn them into remediated issues. **Threat intelligence** sharpens detection, **red teaming** tests detection and response, and **forensics** deepens the understanding of incidents.
2. In almost every incident someone asks **"would we have seen that traffic?"** You can only answer it with a current picture of how data flows across the network and where the SOC can see it: network, visibility, data-flow and log-flow diagrams.
3. **No logs does not mean no attack.** An analyst who searches, finds nothing because the data was never collected, and concludes "not compromised" has made one of the most dangerous mistakes in the job. Know your blind spots.
4. Have the response information ready **before** you need it: the **incident response plan**, the **communication plan** (who to tell, when and how), the **critical assets and their contacts**, and the **disaster recovery and business continuity plans**.
5. **Policies** say *what* must be done (high level, mandatory). **Standards** say *how* or *how much* (mandatory). **Procedures** give step-by-step instructions. **Guidelines** are recommendations (not mandatory). **Baselines** are detailed settings checklists such as CIS Benchmarks.
6. **Use cases and playbooks** are the SOC's own documents: the reason and conditional logic for a detection, and the steps to handle or hunt for something. Their definitions vary between organisations — follow your local convention.
7. You will be **judged by your metrics.** Good metrics are derived **top-down** from a goal, **actionable** (a threshold that triggers a response), **well-defined and repeatable** (two people get the same number), and **updated frequently and automatically**.
8. The test for any metric: **"If this number moves in the good-looking direction, did security actually get better?"** If not, the metric is unmoored from reality — speak up and propose a better one.

## Why this matters in a SOC { #why }

The functions on the previous page only work if they have the right **information** to work with. An analyst who doesn't know where the sensors are can't say whether an attack would have been visible. A responder who has to hunt for the server owner's phone number at 2 a.m. loses the hour that mattered. A team without clear documents argues about whether a rule is "mandatory" or "a suggestion" in the middle of an incident.

Metrics matter for a different reason: they are how everyone outside the SOC decides whether the SOC is doing its job — and how the SOC's budget is justified. A bad metric can make a SOC look good while security gets worse, or make a good SOC look bad. Analysts are the people who know first when a metric is pushing them to do the wrong thing, so they need to understand how good metrics are built.

## Inside the SOC system { #inside-system }

On the previous page we treated the whole SOC as one box: "what happened" and "what attacks look like" in, remediated incidents out. Now we open the box and put the functions inside it:

```text
                        +------------------------------- SOC --------------------------------+
                        |                                                                    |
   Events  ------------>|  +-----------+     +----------------+     +-------------------+    |
   (what happened)      |  | Detection |---->| Triage /       |---->| Incident response |----+--> Remediated
                        |  +-----------+     | investigation  |     +-------------------+    |    issues
   Signatures --------->|        ^           +----------------+          ^        ^          |
   (what attacks        |        :                   ^                   :        :          |
    look like)          |  [Threat intel]            :.......[Red team / pen testing]        |
                        |                                                [Forensics]         |
                        +--------------------------------------------------------------------+
     solid boxes = core functions      [bracketed] = functions that enhance the core
```

- The **solid boxes** are the core of the SOC: collection (the events coming in), detection, triage and investigation, and incident response.
- The **bracketed** functions make the core better:
    - **Threat intelligence** sharpens **detection** by telling it what to expect from adversaries, at a high level (their goals and tactics) and a low level (indicators and signatures).
    - **Red teaming and penetration testing** test **detection and response** by simulating real adversary activity and tactics — the only way to know whether the system works before a real attacker checks it for you.
    - **Forensics** helps **incident response** understand an incident in depth: what really happened on an affected endpoint, what the malware can do, what data was taken.

Later sections of this track take each box in turn — what goes in, what happens inside, what comes out — and show the tools that perform it. The goal is to understand not just how each system works, but how they connect into the picture above.

### Worked example: one case through the system { #case-through-system }

At the invented company Halden Mutual (`halden-mutual.example`), a single case touches every box:

| Time | Box | What happened |
| --- | --- | --- |
| Mon 08:10 | **Threat intel** | An industry sharing group reports a loader delivered via fake invoice emails, using `rundll32.exe` to run a DLL from the user's `AppData` folder. Intel turns it into a detection request. |
| Mon 15:00 | **Detection** | Detection engineering adds a rule: `rundll32.exe` loading a DLL from `\AppData\` with no command-line export name typical of legitimate use. |
| Wed 09:41 | **Events → detection** | An EDR process event (and Windows event 4688) on `WS-CLM-031` matches. Alert raised. |
| Wed 09:47 | **Triage / investigation** | Analyst confirms: user opened `Invoice_0612.zip` from email at 09:38; the DLL made outbound HTTPS connections every 60 s. True positive. |
| Wed 10:05 | **Incident response** | Host isolated, user's password reset, sender blocked, other recipients' mailboxes purged. |
| Wed–Thu | **Forensics** | Memory image of `WS-CLM-031` shows the loader also tried to steal browser-saved passwords. IR widens the reset to the user's other accounts. |
| Next month | **Red team** | Red team replays the technique with a renamed `rundll32.exe` copy. The rule misses it (it matched on the file name). Detection engineering changes the rule to match on the original file name recorded in the binary's metadata. |

The case shows the system working as a loop, not a line: intelligence created the detection, forensics changed the response, and the red team found the rule's weakness before a real attacker did. In ATT&CK terms the technique is **T1218.011** (System Binary Proxy Execution: Rundll32), after **T1566.001** (Spearphishing Attachment) and **T1204.002** (Malicious File); the forensic finding is **T1555.003** (Credentials from Web Browsers).

## Critical SOC information { #critical-info }

To perform these functions, the SOC needs certain information on hand **before** anything goes wrong. Think of it like a fire brigade's pre-incident plan for a large building: floor plans, where the hydrants and gas shut-offs are, who holds the keys, and which floors hold dangerous chemicals. Nobody wants to draw that up while the building is burning.

| Information | What it answers | Example question during an incident |
| --- | --- | --- |
| **Network diagram (simplified)** | How is the network laid out? | "Which segments can reach the finance servers?" |
| **Points of visibility** | Where can the SOC see traffic — taps, SPAN ports, full packet capture, flow logs? | "Did any sensor see traffic between these two hosts?" |
| **Data-flow diagram** | How does traffic reach the internet, partners and the cloud? | "Would an upload to a file-sharing site go through the proxy?" |
| **Log-flow diagram** | Where do logs come from, where do they go, how long are they kept? | "Are this server's logs in the SIEM, and since when?" |
| **Incident response plan** | What to do when things go wrong, and who decides | "Who can authorise taking the payment system offline?" |
| **Communication plan** | Who to inform, when, and how (including out-of-band channels) | "When do we tell legal? Regulators? Customers?" |
| **Critical assets and points of contact** | Which systems and data matter most, and who owns them | "Does this server hold customer data? Who do I call about it?" |
| **Disaster recovery / business continuity plans** | How the business keeps running and recovers | "If we isolate this data centre, what fails over and how long does it take?" |
| **Other policies, standards, procedures, guidelines** | The rules that apply | "Are we allowed to image this employee's phone?" |

### "Would we have seen that traffic?" { #would-we-have-seen }

This question comes up in nearly every investigation, and without a firm grasp of how data flows and where it can be seen, it causes confusion and slows everything down. Ideally the SOC knows how both **internet** traffic and **internal** traffic flow, and where it has flow logs, full packet capture, or logs from devices that would report suspicious activity.

Here is a simplified visibility map for Halden Mutual:

```text
   Internet
      |
  [FW-EDGE] ---- logs --> SIEM          (allow/deny for all internet traffic)
      |
  [TAP-1] ----> Zeek + Suricata sensor  (all internet traffic, metadata + alerts; full PCAP kept 3 days)
      |
  [PROXY] ---- logs --> SIEM            (all user web traffic; HTTPS inspected except banking/health)
      |
  Core switch --+-- User VLANs 10.10.0.0/16   (EDR on all laptops)
                |
                +-- Server VLAN 10.20.0.0/16  (EDR on all servers; Windows Security logs to SIEM)
                |       \__ [SPAN-2] --> Zeek sensor (east-west server traffic, metadata only)
                |
                +-- Branch offices via SD-WAN  (NO sensor; branch internet breaks out locally!)
                |
                +-- Cloud (VPN to cloud VPCs)  (VPC flow logs to SIEM; no packet capture)
```

And the same information as a visibility matrix — the version analysts actually consult:

| Segment | Firewall logs | Proxy | Zeek metadata | Full PCAP | EDR | Host logs in SIEM |
| --- | --- | --- | --- | --- | --- | --- |
| HQ users → internet | Yes | Yes | Yes | 3 days | Yes | Partial (Sysmon on 30%) |
| Servers (east-west) | No | n/a | Yes | No | Yes | Yes |
| Branch users → internet | **No** (local breakout) | **No** | **No** | **No** | Yes | Partial |
| Cloud workloads | Cloud firewall | No | No | No | Yes (agents) | Yes (cloud audit + flow logs) |

Now the exercise. An alert says a laptop in the **Dunmore branch** uploaded 3 GB to a file-sharing site. The analyst searches the proxy logs for that host — **nothing**. Zeek — **nothing**. Is the alert false?

No. The matrix shows branch internet traffic **breaks out locally**: it never passes the HQ proxy or sensors, so those searches *could not* return anything. The real evidence lives in the **EDR** network events on the laptop and in the branch SD-WAN device's logs. Had the analyst not known this, they would have closed a possible exfiltration (ATT&CK **T1567.002**, Exfiltration to Cloud Storage) as a false positive.

This is the trap to avoid: **an analyst searches for logs, doesn't find them because they don't exist, and wrongly concludes that a compromise didn't happen.** Knowing where you do and don't have coverage is the defence.

**[Supplement] Missing logs can also be evidence.** If logs that *should* exist stop, that is itself a signal. On Windows, event **1102** ("The audit log was cleared") is written to the Security log when someone clears it; attackers clear logs to hide their tracks (ATT&CK **T1070.001**, Clear Windows Event Logs). A log-flow diagram that tells you which hosts **should** be sending logs lets you alert when one goes quiet.

### Worked example: a log-flow diagram { #log-flow }

```text
  Windows DCs, servers ---(Windows Event Forwarding)--> WEC collector ---\
  Laptops (EDR) ----------------(vendor cloud)--> EDR console -- API ---+--> SIEM (hot 90 days,
  Firewalls, proxy, VPN -------(syslog over TLS)--> log collector -------+    archive 1 year)
  Zeek sensors ----------------(JSON files, agent)----------------------+
  Cloud audit + flow logs ------(native connector)----------------------/
```

Read it like an analyst:

- **Every arrow is a place logs can stop.** If the WEC collector fails, all Windows server logs stop at once — so the platform team should alert on "no events from source X for N minutes".
- **Retention** ("hot 90 days, archive 1 year") tells you how far back you can search quickly. An incident with 120 days of dwell time means part of the evidence is in the slower archive — plan for that.
- **The EDR data lives in the vendor's console**, with only alerts copied into the SIEM via API. For raw process history, you search the EDR console, not the SIEM.

### Worked example: critical assets and a communication plan { #assets-comms }

A critical asset list should leave no question whether a server holds important data:

| Asset | Hosts | Data / function | Classification | Business owner | Technical contact (24×7) |
| --- | --- | --- | --- | --- | --- |
| Policy admin system | `HM-PAS-01..03` | Customer policies, payments | Restricted | Head of Operations | Platform on-call +61 2 5550 0101 |
| Claims database | `HM-SQL-07` | Claims, medical notes | Restricted (health) | Head of Claims | DBA on-call +61 2 5550 0102 |
| Active Directory | `HM-DC-01..04` | Identity for everything | Critical infrastructure | CIO | Identity on-call +61 2 5550 0103 |
| Public website | `www.halden-mutual.example` | Marketing | Public | Head of Marketing | Web vendor (contract HM-112) |

And a communication plan, so no time is wasted looking up who to contact and how:

| Trigger | Who to tell | When | How |
| --- | --- | --- | --- |
| Any confirmed incident, severity High or above | SOC manager, IR lead | Immediately | Phone, then case system |
| Restricted data possibly accessed | + Legal, privacy officer | Within 1 hour | Phone; out-of-band chat if email may be compromised |
| Business-critical service affected | + Business owner, CIO | Within 1 hour | Phone bridge |
| Possible notifiable breach | + Executive team, regulator liaison | As set by Legal | Per legal advice |
| Ransomware or extortion | + CEO, insurer, external IR retainer | Immediately | Phone; pre-agreed out-of-band channel |

Note the **out-of-band** channel: if the attacker may be reading email or chat, the response team must not coordinate there.

## Documents analysts must know { #documents }

Newcomers often find the many kinds of documents confusing — the names sound similar, but each has a distinct job. Think of them as a ladder from broad and mandatory to specific and practical:

```text
        /\          Policies      - WHAT must be done (broad, mandatory)
       /  \         Standards     - HOW or HOW MUCH (specific, mandatory)
      /    \        Procedures    - step by step (most detailed)
     /      \       Guidelines    - recommended practice (NOT mandatory)
    /________\      Baselines     - itemised settings checklists
                    + SOC-specific: use cases and playbooks
```

| Type | What it is | Mandatory? | Typical author |
| --- | --- | --- | --- |
| **Policy** | High-level, broad, direction-setting. Answers *what* must be done, not how | Yes | Security leadership, approved by executives |
| **Standard** | More specific: *how* something is done or *how much* is applied | Yes | Security architecture / engineering |
| **Procedure** | Step-by-step instructions for a specific task — the most detailed level | Usually (as the approved method) | The team that does the task |
| **Guideline** | Suggestions and recommended practice, used where no standard or procedure exists | No | Subject-matter experts |
| **Baseline** | A highly specific, itemised checklist of settings | Yes, once adopted | Engineering, often based on an external benchmark |
| **Use case / playbook** | SOC-specific: the reason and logic for a detection; the steps to respond to or hunt for something | Per SOC rules | SOC, detection engineering |

**Baselines** are often built from external benchmarks. The best-known are the **CIS Benchmarks** from the Center for Internet Security: free, consensus-based hardening checklists for operating systems, cloud platforms and applications, with each setting explained and given a recommended value.

**Use cases and playbooks** are the least well-defined documents. In general, a **use case** is a fully documented reason plus the conditional logic you can implement in a tool — usually a SIEM — such as "detect brute-force logins" or "user attempting to access an unauthorised resource". **Playbook** is sometimes used as a synonym, and sometimes means something closer to a procedure specific to incident response or threat hunting — a "play" that brings potential evil to light — or the logic and data flow implemented in an automation (SOAR) platform. Follow whatever convention your organisation uses, and make sure everyone in the team uses the words the same way.

### Worked example: one theme, six documents { #six-documents }

The differences become clear when all six are written for the same theme. Here is **security logging** at Halden Mutual:

**Policy** (what):

```text
POL-SEC-09  Security Monitoring Policy  (approved by the Executive Committee)
3.1  All systems that store or process company information must generate security
     event logs and send them to the central security monitoring platform.
3.2  Security logs must be protected from alteration and retained for at least
     12 months.
```

**Standard** (how / how much):

```text
STD-LOG-02  Windows Server Logging Standard
- Enable "Audit Process Creation" (Success) and include command lines in events.
- Required Security events: 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 1102.
- Required System event: 7045.
- Security log size: at least 1 GB, overwrite as needed (forwarded in near real time).
- Retention in SIEM: 90 days searchable, 12 months archive.
```

What these event IDs are and why attackers care: **4624**/**4625** are successful and failed logons (stolen credentials, password guessing); **4648** is a logon with explicitly supplied credentials (often seen with `runas` and some lateral movement); **4672** marks a logon with admin-level privileges (who just became powerful?); **4688** is process creation (what ran, and with which command line); **4697** and **7045** record a new service being installed (a favourite way to run code remotely and to persist); **4698** is a new scheduled task (persistence); **4720** is a new user account and **4732** a member added to a security-enabled local group such as Administrators (backdoor accounts); **1102** is the audit log being cleared (covering tracks).

**Procedure** (step by step):

```text
PRC-LOG-05  Onboarding a new Windows server to security monitoring
1. Confirm the server is in the "Servers-Tier1" OU so the logging GPO applies.
2. Run gpupdate /force, then auditpol /get /category:* and compare with STD-LOG-02.
3. Add the server to the WEC subscription "SRV-Security".
4. In the SIEM, search for events from the host in the last 15 minutes; confirm 4624 and 4688 appear.
5. Add the host to the "expected log sources" list so a silence alert is created.
6. Record completion in the change ticket.
```

Two commands appear in step 2. `gpupdate /force` makes Windows re-apply Group Policy immediately instead of waiting for the next refresh. `auditpol /get /category:*` prints the effective audit policy; a line in its output looks like this:

```text
Detailed Tracking
  Process Creation                        Success
  Process Termination                     No Auditing
```

`Process Creation  Success` means event 4688 will be written for every new process — what the standard requires. If it said `No Auditing`, step 4 would fail and the server would be invisible to process-based detections.

**Guideline** (recommended, not mandatory):

```text
GDL-LOG-01  Logging good practice
- Where possible, also deploy Sysmon with the team's tested configuration for
  richer process, network and file telemetry.
- Prefer forwarding over periodic collection so logs survive if the host is wiped.
```

**Baseline** (itemised settings, here in the style of a hardening benchmark):

```text
BSL-WIN2022-SRV  (adapted from the CIS Benchmark for Windows Server 2022)
17.3.2  Audit Process Creation ............................ Success
17.5.1  Audit Account Lockout ............................. Failure
17.6.2  Audit Other Object Access Events .................. Success and Failure
18.9.3.1 Include command line in process creation events .. Enabled
```

(The numbering imitates the benchmark's structure; the real benchmark contains hundreds of such items.)

**Use case** and **playbook** (SOC-specific):

```text
UC-031  New service installed on a server
Why:     Attackers install services to run code remotely and to persist (T1543.003,
         T1569.002). Admins rarely add services outside change windows.
Logic:   Event 7045 OR 4697 on hosts in "Servers-*"
         AND service image path NOT in approved list
         AND time NOT within an approved change window
Output:  Alert, severity Medium; High if the image path is in a user-writable folder.
Playbook: PB-031 (verify with change ticket and system owner; check parent logon
          event 4624 type 3 for the installing account; isolate if unexplained).
```

Read across the six: the **policy** creates the obligation, the **standard** makes it measurable, the **procedure** tells someone exactly how to comply, the **guideline** suggests doing better, the **baseline** pins down each setting, and the **use case and playbook** turn the resulting data into detection and response. ATT&CK **T1543.003** is Create or Modify System Process: Windows Service; **T1569.002** is System Services: Service Execution.

## Measuring and communicating your activity: SOC metrics { #metrics }

**You will be judged by the metrics you produce.** Outward-facing metrics are the yardstick that management, the steering committee and auditors use to decide whether the SOC is doing its job. But just because a number *can* be tracked doesn't mean it is a good measure. Good metrics:

| Property | Question to ask | Bad example → better example |
| --- | --- | --- |
| **Derived top-down** | Which specific goal or requirement does this metric help track? | "Number of SIEM rules" (no goal) → "% of our top-10 threat techniques with a tested detection" (goal: detect our priority threats) |
| **Actionable** | Is there a threshold that is too high or too low? What will we do when it is hit? | "Alerts per day" on a chart → "Alerts per analyst per shift > 60 triggers a tuning review" |
| **Well-defined and repeatable** | If two people gather it, will they get the same number? | "Time to respond" (from when? to what?) → "Minutes from alert creation to containment action recorded in the case" |
| **Updated frequently and automatically** | Does producing it cost hours of manual work? Is it fresh enough to react to? | Monthly spreadsheet built by hand → dashboard computed from case-system timestamps |

And the most important test of all: **"If this metric moves in a good-looking direction, did security actually get better?"**

### Goal → Question → Metric { #gqm }

A simple way to build metrics top-down is the **Goal–Question–Metric (GQM)** method, originally designed for software engineering but just as useful here: start with a **goal**, ask the **questions** that would show whether you are meeting it, and only then choose **metrics** that answer the questions.

```text
GOAL      Limit the damage from intrusions into Halden Mutual's environment.
  Q1      How quickly do we notice an intrusion?
            M1  Mean/median time to detect (MTTD)
            M2  % of incidents detected internally (vs told by a third party)
  Q2      How quickly do we stop it once we notice?
            M3  Mean/median time to contain (often reported as MTTR)
  Q3      Could we detect the attacks we are most worried about?
            M4  % of top-10 threat-profile techniques with a detection tested in the last 6 months
  Q4      Are we still seeing what we think we see?
            M5  % of expected log sources that sent data in the last 24 hours
```

Every metric now has a reason to exist, and anyone can see what it is for.

### Worked example: calculating MTTD, MTTR and dwell time { #metrics-calc }

The terms are used loosely across the industry, so **define them in writing**. At Halden Mutual:

- **Time to detect** = alert created − first malicious activity (established afterwards by the investigation). This is the same idea as **dwell time** up to detection.
- **Time to respond (contain)** = containment action recorded − alert created.

Five incidents from one quarter:

| Incident | First malicious activity | Alert created | Contained | Time to detect | Time to contain |
| --- | --- | --- | --- | --- | --- |
| INC-401 | 02-03 09:10 | 02-03 09:25 | 02-03 10:05 | 15 min | 40 min |
| INC-417 | 02-11 14:00 | 02-11 16:00 | 02-11 16:30 | 2 h | 30 min |
| INC-422 | 02-20 08:00 | 02-21 08:00 | 02-21 11:00 | 24 h | 3 h |
| INC-436 | 03-02 22:15 | 03-03 07:15 | 03-03 07:45 | 9 h | 30 min |
| INC-449 | 01-05 10:00 | 03-19 10:00 | 03-20 10:00 | 73 days | 24 h |

Step by step:

1. Convert everything to one unit (hours): detect = 0.25, 2, 24, 9, 1,752 (73 × 24).
2. **Mean** time to detect = (0.25 + 2 + 24 + 9 + 1,752) / 5 = 1,787.25 / 5 ≈ **357 hours (about 15 days)**.
3. **Median** time to detect = the middle value when sorted (0.25, 2, **9**, 24, 1,752) = **9 hours**.
4. Time to contain in hours: 0.67, 0.5, 3, 0.5, 24 → mean = 28.67 / 5 ≈ **5.7 hours**; median = **0.67 hours (40 minutes)**.

What the numbers say: one long-hidden intrusion (INC-449) drags the **mean** to 15 days, while the **median** says the typical incident is found in 9 hours. Report **both**, and report INC-449 separately — it is the most important story of the quarter (73 days unseen; how was it finally found?). A single average would hide it.

Other common metrics, with what they are good and bad for:

| Metric | Useful for | Watch out for |
| --- | --- | --- |
| Alerts per analyst per shift | Spotting overload and the need for tuning or automation | Not a productivity score — never reward "more alerts handled" |
| False-positive rate per rule | Finding rules that need tuning | A rule with 0 alerts has a 0% false-positive rate and may be useless |
| % of incidents detected internally | How good your own detection is | Small numbers swing wildly — show the count too |
| Detection coverage of priority ATT&CK techniques | Whether you can see the threats that matter | Count only **tested** detections, not "we have a rule called that" |
| % of expected log sources reporting | Visibility health | Requires an up-to-date expected-sources list |

### Metrics that backfire { #bad-metrics }

| Metric | What it rewards | What actually happens |
| --- | --- | --- |
| Tickets closed per analyst | Closing fast | Shallow investigations; hard cases avoided or closed too early |
| Mean time to close alerts | Speed | Auto-closing and "no logs found, closing" — security gets worse while the chart improves |
| Number of attacks blocked | Big numbers | Counts internet background noise; says nothing about the attacks that weren't blocked |
| Number of detection rules | Volume | Noisy, untested rules; more alerts, less signal |

Each fails the key test: the number can get better while the situation on the ground doesn't improve — or gets worse.

### When you disagree with a metric { #pushing-back }

**Analysts:** if you are being judged by a metric you think pushes you to act in ways that don't improve security, raise it with your manager. Managers are often under pressure from people above them who don't fully understand the SOC's work, and they need a clear argument. Explain *what behaviour the metric rewards*, *why that hurts security*, and **propose a better alternative** — for example, replace "tickets closed per analyst" with "% of closed cases passing peer review" plus "time to contain for confirmed incidents".

**Managers:** ask your team regularly whether they agree with the metrics you collect, and how they would improve them. The people doing the work see the side effects first.

As the saying goes, "what gets measured gets done." Measuring the right things not only helps the SOC improve — it tells the story of how the investment in the blue team is paying off.

## Section summary: the SOC overview { #summary }

This section built a high-level understanding of the SOC, starting with how its mission is defined:

- **The mission:** identify and reduce breaches — reduce the probability of material impact to the organisation from cyber events. Security exists to reduce risk to the business; keep that true goal in view.
- **The charter** gives the SOC the power to pursue the mission; **the steering committee** guides it and helps decide which controls are deployed.
- **The SOC is a complex set of systems** — people, process and technology with inputs and outputs — covering collection, detection, triage, investigation, incident response, threat intelligence, self-assessment and forensics.
- **Org charts vary**: there is no single best setup, and tiered and tierless models each optimise for different things. Choose based on the company's needs, the steering committee and the people in the team.
- **Systems thinking** — breaking each process into inputs, internal processes and outputs, and looking at the interfaces between them — makes the complexity manageable and shows where to improve.
- **Critical information must be gathered, kept current and understood**, and **metrics** are one of the main ways the SOC's work is planned and communicated.

This completes the SOC foundations section. The next section of the foundations part, *Defensible Networks and Data Sources*, looks at what makes a network defensible and at the two sides of monitoring — network and endpoint — that feed the "events" input of the SOC.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The SOC still works as a system of core functions improved by threat intelligence, offensive testing and forensics. "Would we have seen that traffic?" is still asked in every investigation, and "no logs is not no attack" is still one of the most important lessons for analysts. The policy–standard–procedure–guideline–baseline hierarchy is unchanged and widely used in audits and frameworks; CIS Benchmarks are still the best-known source of baselines. The properties of good metrics, the GQM method and the "did security actually get better?" test are all still valid.

!!! info "[Changed] What has changed"
    - **Logging has authoritative guidance.** In August 2024 the Australian Signals Directorate's ACSC led a joint publication with the US, UK, Canadian, New Zealand and other partners, *Best practices for event logging and threat detection*, covering an enterprise logging policy, centralised collection, secure storage, retention and detection strategy — a good reference when writing logging policies and standards like the ones above.
    - **Incident response guidance is now risk-management guidance.** NIST SP 800-61 Rev. 3 (April 2025) organises incident response recommendations around the CSF 2.0 functions, and puts preparation — plans, roles, communication and the information on this page — under Govern, Identify and Protect.
    - **Asset inventories are increasingly automated.** Cyber asset attack surface management (CAASM) and exposure management tools build asset and ownership lists from many sources (EDR, cloud APIs, identity, CMDB), which helps keep the critical-asset list current — but business criticality and owners still need a human decision.
    - **Cloud changed the diagrams.** Data-flow and visibility maps now have to include SaaS, cloud control-plane logs, VPC/VNet flow logs, and identity provider logs; for many attacks, the identity logs are the most important "point of visibility".
    - **Metrics are moving from volume to outcomes.** Industry surveys in 2025 found that most SOCs still produce metrics manually and track technical volume rather than outcomes, and Gartner's 2026 research on AI-enabled SOCs advises measuring cases and decisions rather than alert counts, closure rates or even MTTD alone. With AI agents handling triage, "alerts closed per analyst" is becoming meaningless.
    - **Reporting deadlines make the communication plan legal, not just practical.** Examples: US SEC Form 8-K Item 1.05 (four business days after determining materiality); Australia's ransomware payment reporting (72 hours) and critical-infrastructure reporting duties; and the US CIRCIA rules for critical infrastructure, whose final rule was still pending in 2026 — check the current status.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't close an alert because a search returned nothing** until you have confirmed the data source covers that host, that time and that path.
    - **Don't keep diagrams that nobody updates.** A visibility map from before the move to SD-WAN or the cloud is worse than none: it gives false confidence. Review it after every major network change.
    - **Don't coordinate a serious incident over the systems the attacker may control.** The communication plan needs an out-of-band channel.
    - **Don't report a single mean.** Report median and mean (or percentiles) and call out outliers; one long intrusion can hide in an average.
    - **Don't use "tickets closed" or "time to close" as performance targets for analysts.** They reward shallow work.
    - **Don't apply a benchmark baseline blindly.** Test settings before rolling them out; some hardening items break applications, and some audit settings generate huge log volumes.

## Practice questions { #quiz }

### Question 1

During an investigation, a colleague searches the SIEM for DNS queries from a suspicious server over the last 30 days, gets zero results, and writes "server made no DNS lookups to the suspicious domain — no compromise". What should you check before accepting this conclusion, and which documents help?

??? success "Answer and explanation"
    Zero results only mean "nothing in the SIEM matches", not "nothing happened". Check: (1) **Does the data exist?** Use the **log-flow diagram** and expected-sources list: are DNS logs from that server's resolver collected at all? Many organisations collect only firewall logs, or only HQ resolvers. (2) **For that period?** Check **retention** and whether the source was healthy during those 30 days (gaps, a collector failure, or event 1102 if logs were cleared). (3) **On that path?** Use the **visibility map / data-flow diagram**: could the server resolve through a different resolver, DNS over HTTPS, or a cloud resolver that isn't logged? (4) Then look for other evidence — EDR network events, Zeek `dns.log` from a sensor, firewall connections to the domain's IPs. Only after confirming coverage is "no lookups" a meaningful finding.

### Question 2

Classify each of the following as policy, standard, procedure, guideline, baseline or use case: (a) "Laptops must have full-disk encryption." (b) "Full-disk encryption must use XTS-AES 256 and recovery keys must be escrowed in the directory." (c) "Steps to enable encryption on a new laptop and verify key escrow." (d) "Consider enabling a pre-boot PIN for staff who travel to high-risk countries." (e) "Setting: 'Choose drive encryption method' = XTS-AES 256; 'Require additional authentication at startup' = Enabled." (f) "Alert when a laptop's encryption status changes to off outside an IT maintenance ticket."

??? success "Answer and explanation"
    (a) **Policy** — what must be done, broad and mandatory. (b) **Standard** — how / how much, specific and mandatory. (c) **Procedure** — step-by-step instructions for a task. (d) **Guideline** — a recommendation, not mandatory ("consider"). (e) **Baseline** — itemised settings with exact values, the kind of thing found in a hardening benchmark. (f) **Use case** — a SOC detection with a reason (encryption being switched off could precede data theft or tampering) and conditional logic (status change AND no maintenance ticket). Note how each document is more specific than the one before, and only (d) is optional.

### Question 3

Your manager proposes a new monthly target: "average time to close alerts under 10 minutes". Using the properties of good metrics, explain the problem and propose a better metric set using the Goal–Question–Metric method.

??? success "Answer and explanation"
    The metric is not **top-down** (which goal does fast closing serve?), and it fails the key test: it can improve while security gets worse — analysts can hit it by closing alerts without investigating, auto-closing anything without obvious evidence, or avoiding hard cases. It is also poorly **defined** (does a 3-day investigation count? are auto-closed alerts included?), and an average hides outliers. A GQM alternative: **Goal**: limit damage from intrusions. **Q1**: How fast do we contain confirmed incidents? → M: median and 90th-percentile time from alert to containment for true positives. **Q2**: Are our closures correct? → M: % of closed alerts passing a weekly peer-review sample. **Q3**: Is the queue sustainable? → M: alerts per analyst per shift, with a threshold (for example above 60) that triggers tuning or automation work. **Q4**: Do we see the threats we care about? → M: % of priority ATT&CK techniques with a tested detection. Each metric has a purpose, a threshold or trend to act on, and a clear definition, and each can be computed automatically from the case system.

## Related { #related }

- [SOC Foundations — section overview](index.md)
- [How a SOC is organised](soc-structure.md) — the previous page: functions, tiers, the pipeline and input/output boxes
- [The SOC mission and risk appetite](mission-risk-appetite.md) — the charter and steering committee that metrics report to
- [Log collection methods](../log-pipeline/collection-methods.md) — how logs travel to the SIEM (the log-flow diagram in practice)
- [Windows logging](../windows-logging/index.md) — audit policy and the event IDs in the logging standard
- [Important events — logins](../important-events/logins.md) — 4624, 4625 and logon types in depth
- [Documentation and classification](../quality-review/documentation-classification.md) — writing up cases and classifying incidents
- [SOC automation, metrics and common issues](../soc-life/automation-metrics-issues.md) — metrics from the operations-improvement part
- [Analytic design and Sigma](../detection-rules/index.md) — turning use cases into rules
