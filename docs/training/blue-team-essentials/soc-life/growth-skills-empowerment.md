---
title: "Growth, Skills, Empowerment and Creativity — Pushing the Human Capital Loop the Right Way, and the Three Outside Factors"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - burnout
  - purple-team
---

# Growth, Skills, Empowerment and Creativity — Pushing the Human Capital Loop the Right Way, and the Three Outside Factors { #growth-skills-empowerment }

!!! abstract "What this page covers"
    The previous page introduced the SOC human capital loop: **skills → empowerment → creativity → growth → skills**, a loop that amplifies whatever push it gets. This page takes each factor in turn and turns it into things a SOC can actually do. **Growth**: what it means (handling a widening variety of incident types), why stagnation drives burnout, and how to make growth visible with an incident-variety matrix and mentoring. **Skills**: the four kinds of training (formal, peer-led, purple/red teaming, tabletop exercises), what each builds, why missing training becomes missing confidence and then frustration, and a full worked **purple-team exercise** on scheduled-task persistence (ATT&CK T1053.005) with Windows events **4698** and **4688** read field by field and the detection gap turned into a new analytic, plus a short tabletop script. **Empowerment**: why responsibility without access is the purest form of bad stress, what analysts concretely need (endpoint access, log access, blocking, writing detections), and a **staged empowerment ladder** with criteria and safeguards, with before/after time-to-block numbers. **Creativity**: deviating from the playbook safely (deviate, document, feed back), with an invented phishing case where following the playbook would have missed the real path, and how to protect creative time. Finally the **three outside factors** the research says decide whether burnout is mitigated — **automation, operational efficiency and metrics** — how each interacts with the loop, and a good-vs-toxic metrics comparison. The 2026 view and practice questions at the end.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, task names and figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. **Growth** is an analyst's increasing capacity to handle a **wider variety** of incidents over time. It comes from on-the-job learning, new incident types, mentors and feedback — and it stalls when work is repetitive.
2. Growth sits between **creativity** (which feeds it) and **skills** (which it feeds). Seeing yourself solve something new for the first time is a major source of morale.
3. **Skills** need periodic training of several kinds: **formal** (courses, conferences, online), **peer-led on the job**, **purple/red teaming** ("train like you fight") and **tabletop exercises**. Missing training → low confidence → frustration → a feeling of no control → burnout.
4. **Purple teaming** — running a known attack technique and checking whether and how your tools see it — is one of the most effective ways to learn detection, and every gap it finds becomes a concrete improvement.
5. **Empowerment** means analysts have the access and authority to do the job they're held accountable for: **efficient endpoint access, permission to see logs, permission to block, freedom to write detections**. Accountability without that access is a classic case of bad stress.
6. Empowerment is earned by **skill**, so grant it **in stages** with safeguards (logging, rollback, peer approval) rather than all-or-nothing. Least privilege still applies; zero privilege doesn't work.
7. **Creativity** is the freedom and ability to handle new situations in new ways: deviating from the playbook when needed, improving process, building automation. Without empowerment, analysts can only "do what they're told" and get stuck when the playbook runs out.
8. Three **outside factors** interact with the loop: **automation** (removing repetitive work), **operational efficiency** (using every resource well for detection and response) and **metrics** (telling management the SOC's value). Get them right and they push the loop into a virtuous cycle; get metrics wrong and they can push it the other way.

## Why this matters in a SOC { #why }

Knowing the loop exists is only useful if you can push it. Every SOC manager and every senior analyst makes small decisions daily that push one of these four factors up or down: who gets to work the interesting case, whether the junior is allowed to block the domain, whether Friday afternoon is reserved for building a script or eaten by the queue, whether a new detection idea is welcomed or told to "raise a ticket with engineering". None of these decisions feels important on its own. Together they decide whether the SOC improves or slides.

This page also links straight to day-to-day detection quality. A purple-team exercise that finds your EDR doesn't alert on a common persistence technique is a **skills** activity, an **empowerment** test (can you write the rule?), a **creativity** outlet and a **growth** event — and it closes a real detection gap. The human capital loop isn't a "soft" topic beside the technical work; it is the engine that produces the technical work.

## Growth { #growth }

### What growth means { #growth-definition }

Nobody likes the feeling of standing still, and analysts are no exception. In the research model, **growth** is the increase in an analyst's **intellectual capacity**, shown by learning to handle an **increasing variety** of security incidents over time. It is not years of service and not the number of tickets closed — someone who has closed 20,000 identical adware alerts has not grown much.

Growth comes from:

- **learning on the job** — real cases, not just courses;
- **taking on new incident types** over time (phishing → malware → lateral movement → cloud identity abuse → insider cases);
- **mentors and role models**, inside and outside work;
- **systematic feedback** on how your analysis technique is progressing (the peer review from the [quality and case review section](../quality-review/index.md) is exactly this);
- **non-repetitive tasks** that force creative thinking.

Where it sits in the loop: **creativity feeds growth** (solving a new problem in a new way stretches you), and **growth feeds skills** (what you stretched into becomes something you can do reliably). When it works, the sense of accomplishment lifts morale and the next challenge feels like good stress. When it stalls — no creative outlet, nothing new for months — analysts feel stagnant, and that is one of the most reliable routes to burnout.

### Worked example: making growth visible { #growth-matrix }

Growth is invisible unless you track it. A simple tool is an **incident-variety matrix**: rows are analysts, columns are incident categories, and each cell shows how the analyst has handled that type (none, assisted, led). Invented example for four Saltbush Freight analysts at the end of a year:

| Analyst | Phishing | Commodity malware | Web app attack | Lateral movement | Cloud identity abuse | Data exfiltration | Insider | Categories led |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `a.nguyen` (2 yrs) | Led | Led | Led | Led | Assisted | Led | Assisted | 5 |
| `b.okafor` (1 yr) | Led | Led | Assisted | Assisted | — | — | — | 2 |
| `c.walsh` (3 yrs) | Led | Led | — | — | — | — | — | 2 |
| `d.reyes` (6 mo) | Led | Assisted | — | Assisted | — | — | — | 1 |

How to read it:

1. `a.nguyen` is growing well — five categories led, two in progress.
2. `b.okafor` is on track for one year in: two led, two assisted.
3. **`c.walsh` is the warning sign.** Three years in, still only phishing and commodity malware. This is often not the analyst's fault: they may be the "reliable one" who always gets the queue while others get the interesting cases. That is stagnation — and, per the model, a burnout risk.
4. `d.reyes` has already assisted on lateral movement after six months — good use of pairing.

Decisions that follow: route the next web-app and cloud cases to `c.walsh` with `a.nguyen` as mentor; give `d.reyes` a commodity malware case to lead with review. The matrix is a **planning** tool for growth, not a performance ranking.

!!! tip "[Supplement] Growth needs a written path"
    Analysts stall when they can't see what "next" looks like. A one-page skills ladder ("to lead lateral-movement cases you should be able to read 4624/4625 logon types, 4769 service tickets and SMB/RDP network evidence, and have assisted on two cases") turns growth from luck into a plan. It also removes the "false ceiling" stressor from the previous page.

## Skills { #skills }

### Why training is part of the loop, not a perk { #skills-why }

Training is one thing analysts constantly want more of and often don't get — budgets, staffing and "we can't spare you from the queue". But it is not optional, for two reasons.

**The practical reason:** attackers create new techniques daily, and tools change every year. Without training, the team's knowledge decays while the threat moves on.

**The human capital reason:** mastery of a subject is one of the main motivations of people in security. Without it the chain runs:

```text
no training  ->  low confidence  ->  hesitation, won't push the envelope
             ->  frustration     ->  feeling of no control  ->  burnout
```

And in the other direction: training → skill → management trust → **empowerment** → an easier, more interesting job. Skills are the entry point of the loop, which is why the cheap-hiring vicious cycle on the previous page starts here.

### The four kinds of training { #training-types }

| Type | Examples | What it builds best | Cost | Watch out for |
| --- | --- | --- | --- | --- |
| **Formal** | In-person or online courses, certifications, conferences, recorded conference talks | Broad foundations, new domains (cloud, malware analysis) | Money and time away | Knowledge that never gets applied fades fast — pair it with a task back at work |
| **Peer-led, on the job** | Pairing, lunch-and-learns, walkthroughs of closed cases, "show me how you found that" | Local knowledge: your network, your tools, your quirks | Senior analysts' time | Must be scheduled, or the queue eats it |
| **Purple / red teaming** | Running known techniques in a controlled way and checking detection; realistic red-team scenarios | Detection skill on *your* tools; confidence | Planning and coordination | Needs clear scope, approval and safety rules |
| **Tabletop exercises** | Talking through a scenario step by step with injects | Process, roles, communication, decisions under pressure | Low — a room and a facilitator | Can become theatre if nobody writes down the gaps |

Not all good training needs travel or a big budget. Online courses, capture-the-flag events and recorded conference talks can be accessed from anywhere, and many cities have low-cost community conferences (such as BSides events) that also connect you with local defenders. Later in this part, the analyst growth section covers these sources in detail.

### Purple teaming: "train like you fight" { #purple-team }

**Red teaming** means an authorised team plays a realistic attacker against you to test whether the organisation detects and responds. **Purple teaming** is the cooperative version: attackers and defenders sit together, the attacker runs a technique, and the defenders immediately check *did we see it, where, and how well?* Because you **know** an attack is happening and what it is, you learn exactly how it looks in your own tools — which is the best possible preparation for catching the real thing. Red teaming takes it further by staging a whole likely incident, so the team has already "lived" it before it happens for real. If your mind has rehearsed the motions several times, you won't be scrambling on the day.

### Worked example: a purple-team exercise on scheduled-task persistence { #purple-example }

**Goal.** Check whether Saltbush Freight's SOC detects an attacker creating a scheduled task for persistence — ATT&CK **T1053.005 Scheduled Task/Job: Scheduled Task** — a technique used constantly by both commodity malware and hands-on attackers.

**Scope and safety.** Lab workstation `SBF-LAB-WS07` (domain `SBF`), test account `SBF\pt.redteam`, a written approval from the SOC manager, a fixed time window (14:00–15:00 UTC), and a harmless payload (it writes a text file). The SOC knows the window but not the exact time.

**Step 1 — the "red" action.** At 14:12 the red side runs, from a normal (non-elevated) command prompt:

```text
schtasks /create /tn "OneDriveSyncHelper" /tr "C:\Users\Public\sync.cmd" /sc onlogon /f
```

Line by line:

- `schtasks /create` — create a scheduled task with the built-in Windows tool.
- `/tn "OneDriveSyncHelper"` — the task name, deliberately chosen to look like a legitimate Microsoft component (masquerading).
- `/tr "C:\Users\Public\sync.cmd"` — what the task runs: a script in `C:\Users\Public`, a world-writable folder attackers love.
- `/sc onlogon` — trigger at every logon: that's what makes it **persistence**.
- `/f` — force: overwrite a task with the same name without asking.

What the operator sees:

```text
SUCCESS: The scheduled task "OneDriveSyncHelper" has successfully been created.
```

**Step 2 — the "blue" check: did the logs see it?** Two Windows Security events are expected.

**Event 4688 — a new process has been created.** It fires every time a process starts, *if* "Audit Process Creation" is enabled; the command line is included only if "Include command line in process creation events" is also enabled. Attackers care because it records exactly what they ran. Here it shows `schtasks.exe` starting:

```text
EventID:              4688
Computer:             SBF-LAB-WS07.sbf.example
SubjectUserName:      pt.redteam
SubjectDomainName:    SBF
NewProcessName:       C:\Windows\System32\schtasks.exe
ParentProcessName:    C:\Windows\System32\cmd.exe
CommandLine:          schtasks  /create /tn "OneDriveSyncHelper" /tr "C:\Users\Public\sync.cmd" /sc onlogon /f
TokenElevationType:   %%1938
```

Field by field: `SubjectUserName`/`SubjectDomainName` — who ran it; `NewProcessName` — the program started; `ParentProcessName` — what started it (`cmd.exe`, an interactive shell); `CommandLine` — the full arguments, the most valuable field here; `TokenElevationType` `%%1938` means a **limited** (non-elevated) token — so the user didn't even need admin rights to create a per-user logon task.

**Event 4698 — a scheduled task was created.** It fires when a task is registered with the Task Scheduler, *if* the "Audit Other Object Access Events" subcategory is enabled (it often isn't by default). Attackers care because scheduled tasks give both persistence and execution, often as SYSTEM. The event includes the whole task definition as XML:

```text
EventID:              4698
Computer:             SBF-LAB-WS07.sbf.example
SubjectUserName:      pt.redteam
SubjectDomainName:    SBF
TaskName:             \OneDriveSyncHelper
TaskContent:          <Task ...>
                        <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
                        <Actions Context="Author"><Exec>
                          <Command>C:\Users\Public\sync.cmd</Command>
                        </Exec></Actions>
                      </Task>
```

Field by field: `TaskName` — the path in the Task Scheduler library (a task in the root `\` with a Microsoft-like name is suspicious; real OneDrive tasks have different, user-SID-based names); `TaskContent` — the XML definition: `LogonTrigger` (persistence), and `<Command>` pointing into `C:\Users\Public`.

**Step 3 — the results table.** The blue side records what actually happened in each layer:

| Layer | Expected | Observed | Gap |
| --- | --- | --- | --- |
| 4688 in SIEM | Yes, with command line | Yes, but **command line empty** | Command-line auditing GPO not applied to the lab OU |
| 4698 in SIEM | Yes | **No event** | "Audit Other Object Access Events" not enabled |
| EDR telemetry | Process + task creation | Both present | — |
| EDR alert | Alert on persistence | **No alert** | Vendor rule only fires for tasks running as SYSTEM |
| SIEM alert | Any alert | **None** | No analytic for new scheduled tasks |

**Step 4 — turn every gap into an action.** Fix the audit policy (both settings); then write an analytic, in plain pseudo-logic:

```text
WHEN event.id == 4698
 AND ( task.command CONTAINS "\Users\Public\"
    OR task.command CONTAINS "\AppData\"
    OR task.command CONTAINS "\Temp\" )
 AND task.trigger IN ("LogonTrigger", "BootTrigger")
THEN alert "Persistence: logon/boot scheduled task running from user-writable path"
     severity = medium
```

Read it line by line: only look at task-creation events; only where the command lives in a user-writable folder (where legitimate software rarely installs); only where the trigger is logon or boot (persistence); then raise a medium alert. Re-run the exercise the next week to confirm it fires. The analytic design section later in this part shows how to write this properly and share it as a Sigma rule.

What the SOC gained in one hour: two logging fixes, one vendor gap documented, one new detection — and an analyst who now *knows* what scheduled-task persistence looks like in four tools. That is skills, empowerment, creativity and growth in a single exercise.

### A short tabletop script { #tabletop }

A tabletop exercise needs only a facilitator, a scenario and a few **injects** (new pieces of information released over time). Example, 45 minutes:

```text
T+0   "02:10 Saturday. EDR alert: mass file renames (*.locked) on file server SBF-FS02."
      Q: Who is on call? What can they do without waking anyone?
T+10  "SBF-FS02 hosts finance shares. The backup console shows a login
       from 10.20.4.33 (help-desk PC) at 01:55 using svc_backup."
      Q: Isolate FS02? The backup server? Who decides? How do you reach them?
T+20  "The email system is also behaving oddly."
      Q: How do you communicate if email and chat may be compromised?
T+35  "Legal asks whether data left the network."
      Q: Which logs answer that? Do we have them for the last 30 days?
T+45  Hot wash: list every 'we don't know' and 'we can't' as an action item.
```

The value is in the last line: every gap ("on-call can't isolate a server", "no out-of-band contact list", "firewall logs kept only 7 days") becomes a fix — and often an **empowerment** fix.

## Empowerment { #empowerment }

### Accountability without access { #empowerment-why }

The most common complaint after "too many alerts" is lack of **empowerment**: anything that stands between an analyst and getting the assigned job done. Few things are more stressful than being held responsible for doing a job at a certain speed while being denied the access and resources to do it. That is precisely the "no control" bad stress from the previous page. Even a process that is merely *perceived* as pointlessly slow is enough to cause it.

Concretely, analysts need:

- **efficient access to endpoints** — to pull a process list, a file, or isolate a host, without a three-team relay;
- **permission to see the logs** related to their alerts — all of them, not just the SIEM subset;
- **permission to enact or quickly request blocking** — domains, IPs, hashes, accounts;
- **the ability to write new detection analytics** — not just file a wish with another team.

### The skills–empowerment tension { #tension }

The hard part is the link to the previous factor. Without skill, it is hard to justify handing someone power that could cause mistakes or outages — blocking the payroll provider's domain at month end is a real risk. **Least privilege** is a sound principle. But least privilege means *the least needed to do the job*, and analysts genuinely need some powerful access to operate efficiently. Highly skilled analysts are less likely to make simple mistakes, and the effect of disempowerment on morale is large and shouldn't be ignored.

The practical answer is a **phased approach aligned with skill**, with safeguards that make mistakes cheap.

### Worked example: a staged empowerment ladder { #ladder }

| Level | Who | Allowed without asking | Safeguards | How you move up |
| --- | --- | --- | --- | --- |
| 0 | First weeks | Read all SOC logs and EDR telemetry; run read-only queries | Everything logged | Complete onboarding; shadow 20 cases |
| 1 | Junior | Block single **file hashes**; quarantine single **emails**; collect files from endpoints | Logged; auto-expiry of blocks after 30 days unless confirmed; daily review by a senior | 30 reviewed cases with no material errors; passed purple-team session |
| 2 | Analyst | **Isolate** a workstation in EDR; block a **domain/IP** on the proxy/DNS from a curated feed or with evidence attached; disable a standard user account | Pre-approved allow-list (never block: payroll, identity provider, cloud tenant domains); one-click rollback; notify on-call manager automatically | 6 months at level 1; leads cases in 3+ categories |
| 3 | Senior | Isolate **servers** with on-call manager notified; deploy new detection rules to production; change tuning | Peer review of rules (two-person rule); change log; rollback plan documented | Demonstrated judgement; trains others |

Why this works: management gets **predictability** (clear rules, logging, rollback), analysts get **control** proportional to skill, and each step up is a visible sign of **growth** — the loop turning the right way.

Before and after, with invented numbers from Saltbush Freight:

| Measure | Before (all blocks via change ticket) | After (ladder in place) |
| --- | --- | --- |
| Median time from "confirmed malicious domain" to block | 2 days 3 hours | 11 minutes |
| Hosts that contacted the domain after confirmation (per case, median) | 6 | 0 |
| Wrong blocks in 6 months | — | 2 (both rolled back in < 15 min via allow-list review) |
| Analysts reporting "I can't do my job properly" in the quarterly pulse survey | 6 of 8 | 1 of 8 |

The two wrong blocks are the honest cost; the safeguards made them cheap. Compare that with six more infected hosts per case.

!!! tip "[Supplement] Ask for empowerment in management's language"
    "Let us block things" will be refused. "Here is a ladder with criteria, an allow-list of things we will never block, automatic logging and a one-click rollback; in the last quarter the two-day delay let an average of six more hosts connect to confirmed malicious domains" is a proposal a manager can approve.

## Creativity { #creativity }

### What creativity means here { #creativity-definition }

In the model, **creativity** is the **capability and freedom to handle new, novel scenarios in inventive ways**. In daily SOC terms:

- **deviating from the process or playbook** when the case doesn't fit it;
- **exploring new processes** and improvements;
- **developing automation** for the team.

Creativity depends directly on **empowerment**. An analyst who is only allowed to "do what you're told" has no creative outlet — and gets stuck the moment something isn't in the playbook. An empowered analyst is trusted to do the right thing. Variation in tasks and the freedom to try new solutions then feed **growth**, completing the loop.

### Deviate, document, feed back { #deviate }

"Deviate from the playbook" doesn't mean "ignore the playbook". A safe rule of thumb is **deviate, document, feed back**: deviate when the evidence demands it, write down what you did differently and why, and afterwards propose a playbook change so the next analyst doesn't need to improvise.

**Invented example.** Saltbush Freight's phishing playbook says: (1) check sender and links, (2) block sender domain, (3) purge the message from all mailboxes, (4) check proxy logs for clicks, (5) close. A report arrives about an email whose PDF attachment contains only a **QR code** "to re-validate your mail account". An analyst following the playbook strictly would find no link in the email body, see no proxy clicks, purge and close.

The creative analyst notices the obvious problem: a QR code is scanned with a **phone**, and phones on mobile data don't go through the corporate proxy. So they deviate:

- decode the QR code in a safe tool → a URL on `login-sbf.example`;
- search the **identity provider sign-in logs**, not the proxy, for sign-ins from unusual IPs shortly after the email arrived;
- find one user with a successful sign-in from `198.51.100.77` (an IP never seen for that user) eight minutes after delivery, followed by a new inbox rule;
- reset the user's credentials, revoke sessions, remove the inbox rule.

Mapped to ATT&CK: phishing with a malicious attachment (**T1566.001**), valid cloud accounts (**T1078.004**) and an email forwarding/inbox rule for collection (**T1114.003**). Then they **document** the deviation in the case and **feed back** a playbook change: "if the lure is a QR code, check identity-provider sign-ins, not just proxy logs". That one act of creativity found a real compromise, improved the process for everyone, and grew the analyst.

### Protecting creative time { #creative-time }

Creativity needs **time**, and a queue that never empties takes it all. Practical ways SOCs protect it:

- a fixed share of each analyst's week (for example a half-day) for automation, detection engineering or hunting, scheduled so the queue is still covered;
- rotating one analyst per shift off the queue onto an improvement task;
- a visible backlog of improvement ideas that anyone can add to and pick up;
- celebrating shipped improvements ("this script saved 6 analyst-hours a week") as loudly as closed incidents.

## Mitigating burnout: the three outside factors { #outside-factors }

The research found that, to mitigate burnout, a SOC must pay special attention to how human capital interacts with **three other factors**:

```text
                 +-------------------------------+
                 |  HUMAN CAPITAL LOOP           |
                 |  skills -> empowerment ->     |
                 |  creativity -> growth         |
                 +-------------------------------+
                    ^            ^            ^
                    |            |            |
            AUTOMATION   OPERATIONAL      METRICS
          (removes the   EFFICIENCY    (tells management
           repetitive    (uses all      the SOC's value;
           work)         resources      shapes budget and
                         well)          trust)
```

**1. Automation** — every tool that makes detection, triage and investigation faster and easier, from the SIEM down to a ten-line script. Its biggest benefit is removing **repetitive** work and handing it to a computer, which is better at it anyway. Unnecessary repetition kills creativity and morale, so automating everything sensible frees analysts for work that suits humans better and is more interesting. Building that automation is itself a creative, growth-producing task — so automation feeds the loop twice.

**2. Operational efficiency** — the ability to use **all available resources** to detect and respond quickly. Because humans make the decisions, efficiency both **affects and is affected by** human capital: skilled, creative analysts find ways to make operations more efficient (given automation tools and the freedom to use them), and an efficient operation leaves them time and energy to keep improving. Automation directly raises efficiency by doing tasks faster and more accurately than manual work. Another virtuous cycle.

**3. Metrics** — the most complicated factor. Metrics are the **link between analysts and management**. They should show what the SOC achieves — what attacks it sees and stops — so the business understands the value. If the story is told badly, or worse, if the metrics tell the **wrong** story, the SOC can end up with less budget and less empowerment. Less budget means less training; less training plus less empowerment pushes the loop into the vicious direction, which is hard to recover from. Overbearing metric tracking can also hurt efficiency and morale directly, which drags creativity down.

### Worked example: good vs toxic metrics { #metrics }

Invented figures for one quarter at Saltbush Freight, presented two ways:

| Toxic version (what's easy to count) | Why it's toxic | Better version (what matters) | Q3 value |
| --- | --- | --- | --- |
| Alerts closed per analyst per hour (league table) | Rewards skimming; punishes careful work; individual ranking | Median time to detect (MTTD) and to contain (MTTC) confirmed incidents, team-level | MTTD 3.1 h, MTTC 1.4 h (was 9.8 h / 26 h) |
| Total alerts processed (bigger = better) | More noise looks like more value | Share of alerts that were true positives (signal-to-noise) | 7% (was 2%) after tuning |
| Tickets closed within SLA | Encourages closing without finishing | Confirmed incidents by kill-chain stage at detection | 71% caught before actions on objectives (was 52%) |
| — | — | Detection coverage: ATT&CK techniques tested by purple team / with a working analytic | 34 tested, 27 detected (79%) |
| — | — | Analyst-hours returned by automation | ~40 h per month |

The left column tells management "we're busy". The right column tells them "we catch attackers earlier, with less noise, and here's where we're still blind" — a story that earns budget and trust, which flow straight back into skills and empowerment. A later page in this section covers choosing metrics in more detail.

Together, these factors form a delicate balance: easy to disturb, hard to repair. The rest of this part goes deeper into the biggest levers — **alert design and tuning, automation and containment** — so you can start reversing a burnout cycle and pushing the SOC back into continuous improvement.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The four factors and the three outside factors remain a sound way to think about SOC health. Training of several kinds, staged trust, protected time for improvement work and honest metrics are still what separates thriving teams from revolving doors. Purple teaming in particular has become mainstream practice, and **4688** (with command line) and **4698** are still the core Windows events for process execution and scheduled-task persistence; T1053.005, T1566.001, T1078.004 and T1114.003 are current ATT&CK IDs.

!!! info "[Changed] What has changed"
    - **Skills gaps over headcount.** The 2025 ISC2 Cybersecurity Workforce Study found 95% of respondents reporting at least one skills need and 59% reporting critical or significant needs (up from 44%), with **AI** (41%) and **cloud security** (36%) at the top. Training plans now need cloud identity and AI-related content, not just endpoint and network.
    - **Open purple-team tooling is standard.** Open-source projects such as Atomic Red Team (small, ATT&CK-mapped test cases) and MITRE Caldera (automated adversary emulation) make the exercise above routine, and many EDR/XDR products now include built-in attack simulation or detection validation. Commercial breach-and-attack-simulation platforms run continuously.
    - **Empowerment is easier to engineer.** One-click EDR isolation with automatic rollback, pre-approved SOAR actions and **detection-as-code** (rules in version control with peer review and automated tests) let SOCs grant real power with built-in safeguards — the ladder above, implemented in tooling.
    - **AI as both creativity aid and deskilling risk.** AI assistants can draft queries, decode lures and suggest hypotheses, which helps creativity and speeds growth. But if juniors only approve AI verdicts, the "new incident types handled" that defines growth never happens. The skills ladder should require analysts to investigate cases themselves, with AI as a helper, not a substitute.
    - **Metrics have matured.** Detection coverage against ATT&CK, time-to-contain and automation hours saved are now common board-level SOC metrics, replacing raw alert counts in mature teams.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't run purple-team exercises without written approval, scope and a time window.** Unannounced "tests" on production cause real incidents and real outages, and in regulated or defence environments they may breach policy.
    - **Don't run real attack tools or untested payloads in the exercise.** Use harmless, well-understood test actions in a lab or isolated scope.
    - **Don't hand out empowerment all at once, or never.** All-or-nothing produces either outages or the vicious cycle; stage it with logging, allow-lists and rollback.
    - **Don't let "deviate from the playbook" become "no playbook".** Deviate, document, feed back — otherwise you lose consistency and the quality standard.
    - **Don't keep individual league tables** of closure speed. They are the classic toxic metric and a known driver of burnout.

## Practice questions { #quiz }

### Question 1

During a purple-team exercise the red side creates a logon-triggered scheduled task. Your SIEM shows a 4688 for `schtasks.exe` with an empty command line and no 4698 at all. What two configuration problems does this reveal, and why does each matter to an attacker-focused SOC?

??? success "Answer and explanation"
    **1. Command-line auditing is off.** 4688 ("a new process has been created") only includes the command line if the "Include command line in process creation events" policy is enabled. Without it you know `schtasks.exe` ran but not what it created — the task name, the program it launches and its trigger, i.e. the evidence of persistence.

    **2. "Audit Other Object Access Events" is off.** That subcategory produces **4698** ("a scheduled task was created"), which contains the full task XML (trigger, command, run-as context). Attackers use scheduled tasks for persistence and execution (ATT&CK T1053.005) precisely because many environments don't log their creation.

    Fix both, then add an analytic (e.g. 4698 with a logon/boot trigger and a command in a user-writable path) and re-run the exercise to confirm it fires.

### Question 2

A manager says: "Juniors make mistakes, so only the SOC lead may block anything — that's least privilege." Using the human capital model, explain what this policy is likely to cause, and propose an alternative that still respects least privilege.

??? success "Answer and explanation"
    The policy cuts **empowerment** for everyone except one person. In the model, low empowerment leads to low **creativity** (analysts can only follow instructions and get stuck when the playbook runs out), then low **growth** and stagnant **skills**, which "justifies" keeping empowerment low — the vicious cycle. Operationally it also creates a bottleneck: blocks wait for one person, so attackers keep access longer, and analysts carry responsibility without control, the classic bad stress.

    Least privilege means the least access **needed for the job**, not none. An alternative is a **staged empowerment ladder**: juniors block hashes and quarantine emails with auto-expiry and daily review; analysts isolate workstations and block domains from an allow-list-protected path with one-click rollback and automatic manager notification; seniors isolate servers and deploy rules with peer review. Movement up is based on demonstrated skill. Mistakes are logged and cheap to undo, and the time to contain drops.

### Question 3

Name the three outside factors that interact with the human capital loop, and explain how a badly chosen metric can push the whole loop into a vicious cycle.

??? success "Answer and explanation"
    The three factors are **automation** (removing repetitive work), **operational efficiency** (using all resources well for detection and response) and **metrics** (communicating the SOC's value to management).

    A badly chosen metric — say, "alerts closed per analyst per hour" — tells the wrong story in two ways. To management it suggests the SOC's value is volume, so investment in tuning, training or automation looks like lost output; budget and trust (empowerment) shrink. To analysts it rewards skimming and punishes careful or creative work, lowering morale and creativity. Less training lowers **skills**, less trust lowers **empowerment**, less room for careful and inventive work lowers **creativity** and **growth** — and because the loop amplifies change, the decline accelerates. Better metrics (time to detect/contain, true-positive rate, detection coverage, automation hours saved) tell the story that earns investment back into the loop.

## Related { #related }

- [Burnout and the SOC Human Capital Model](burnout-human-capital.md) — the previous page: the loop itself
- [Process creation events (4688)](../important-events/process-creation.md) · [Services, tasks and USB (4698)](../important-events/services-tasks-usb.md)
- [Execution, persistence and discovery](../endpoint-attacks/execution-persistence-discovery.md) — scheduled tasks from the attacker's side
- [Email links and phishing](../investigation/email-links-phishing.md)
- [Quality & Case Review](../quality-review/index.md) — peer review as a growth engine
- [Adversary techniques](../../../adversary/index.md)
