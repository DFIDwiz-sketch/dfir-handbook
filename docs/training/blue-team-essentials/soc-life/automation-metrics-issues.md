---
title: "Automation Preconditions, Operational Efficiency and Metrics — Reflection Time, Tool Co-Creation, Measuring What Matters, and Other SOC Problems"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - burnout
  - metrics
  - automation
---

# Automation Preconditions, Operational Efficiency and Metrics — Reflection Time, Tool Co-Creation, Measuring What Matters, and Other SOC Problems { #automation-metrics-issues }

!!! abstract "What this page covers"
    The previous page named the three outside factors that steer the human capital loop: **automation, operational efficiency and metrics**. This page goes into each one properly and closes the section. **Automation preconditions**: why automation only happens when analysts have **time to reflect**, why they must be empowered and rewarded for using it, structured brainstorming and procedure review to find the right targets, and a worked **toil inventory** with payback arithmetic that shows why a short-term dip in throughput is worth it. **Automation benefits and process**: writing your own tools, and **analyst–developer tool co-creation** when you can't, with a complete requirements sheet as the worked example. **Operational efficiency**: what it means, why it flows both ways between people and tools, and a phishing triage timed step by step before and after (46 minutes → 9). **Metrics**: what they are for (showing value, finding bottlenecks, tuning sensors), internal versus external metrics, the hidden cost of measuring, why automated metrics can mislead, and worked tables for **MTTD/MTTR** (mean versus median and the outlier that matters most), **false-positive rate and precision per rule**, and **alerts per analyst**. **Finding the right metrics**: the "did security actually get better?" test, a 15-minute-per-ticket mandate taken apart, Goodhart's law, and a measurement chain (care → detect → amount → measure) applied to a business stakeholder. Finally the **other common SOC problems** practitioners report, mapped to the factor each one belongs to and a first fix, and a summary of where the rest of this part goes. The 2026 view and practice questions at the end.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, rule names and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. The goal of automation is to remove **operational bottlenecks**. It only happens if analysts get **time for reflection** — a team that spends 100% of its day firefighting never automates anything and stays stuck with repetitive work.
2. Analysts must be **empowered and incentivised** to automate, and management must back them even if throughput dips for a while. Repetitive action is a creativity killer; removing it pays back many times over.
3. If you can write your own tools, you should. If your environment doesn't allow it, use **analyst–developer tool co-creation**: the analyst writes down the process and the requirements, a developer builds it, the analyst tests it.
4. Automation's benefits: no more soul-crushing repetitive tasks, **faster and more accurate** response, more time for interesting work, and a creative outlet in building the tools.
5. **Operational efficiency** — using every available resource to detect and respond quickly — is fed mainly by automation, but it flows **both ways**: skilled, engaged analysts work more efficiently, and an efficient SOC grows its people.
6. **Metrics** exist to show value, find bottlenecks and tune sensors. **External** metrics tell the organisation what the SOC is worth; **internal** metrics are the SOC's own feedback loop. Measuring has a cost in analyst time, and automatically derived metrics can blur what really happened.
7. Test every performance metric with one question: **"If this number moves the 'good' way, did security actually get better?"** A metric that can improve while security gets worse (such as "all tickets closed in 15 minutes") drives the wrong behaviour.
8. Hard-to-express goals can still be measured: **if you care about it, you can detect it; if you can detect it, you can detect it in an amount; if you can detect it in an amount, you can measure it.** Most other SOC complaints (silos, overly detailed procedures, poor context, metrics driving the workflow) fall under the factors already covered, so improving those factors improves them too.

## Why this matters in a SOC { #why }

Every SOC says it wants automation and good metrics. Few get them, and the reason is rarely the technology. Automation needs someone with enough breathing room to notice "I do this exact thing forty times a day" and enough permission to fix it. Metrics need someone to ask whether the number on the dashboard is telling the truth. Both are **human capital** problems wearing a technical costume.

They also decide whether the rest of the loop gets fed. Automation gives back the time that creativity and growth need. Metrics are how management decides budget, headcount, training and trust — so a SOC with the wrong metrics can do excellent work and still be starved of the resources it needs, while a SOC with honest, well-chosen metrics can earn the investment that keeps analysts improving. If you ever have to argue for a new tool, a tuning sprint or a training budget, the material on this page is what wins that argument.

## Automation preconditions { #preconditions }

### The goal: find the bottlenecks { #bottlenecks }

Think of the SOC as a factory line. Alerts come in at one end and closed cases go out at the other. Somewhere along that line there is a station where work piles up — a manual lookup, a slow approval, a report that is retyped by hand. That pile-up is a **bottleneck**, and the goal of automation is to remove it. Speeding up a station that isn't the bottleneck changes nothing for the line as a whole, which is why the first job is not "automate something" but "find out where the time goes".

### Reflection: the step everyone skips { #reflection }

You can't find a bottleneck while you are standing in it. The field research behind the human capital model found that **effective automation only happens if analysts have time for reflection**: time to step back, look at their own workflow, and decide where effort would pay off most. If 100% of every shift goes on clearing the queue, that reflection never happens, no automation is built, and the analysts face years of the same repetitive work — which is precisely the stagnation that drives burnout.

The loop picture from the earlier pages gains two extra boxes:

```text
   skills -> empowerment -> creativity -> growth -> skills
                               |
                               v
                         REFLECTION  ->  AUTOMATION
                         (time to         (bottleneck
                          step back)       removed)
                               ^               |
                               |               v
                               +---- time handed back ----+
```

Read it as: creativity needs reflection time; reflection produces automation; automation hands time back, which buys more reflection. It is another positive feedback loop — and, like all of them, it also runs backwards. No time → no reflection → no automation → still no time.

### Empowered and incentivised { #incentives }

Time alone isn't enough. Analysts must be **empowered** to change the workflow (access to the APIs, a place to run scripts, permission to change a procedure) and **incentivised** to do it (it counts at review time; it isn't treated as "not real work"). Without that, the reflection time quietly turns back into queue time.

Two practical ways to surface the right targets:

- **Structured brainstorming as a group.** Everyone writes their biggest time-wasters silently first (so the loudest person doesn't set the agenda), then the group clusters them, then votes. The output is a shared, agreed list of what hurts most and the best ways to fix it.
- **Periodic procedure review.** Walk through each playbook once a quarter and ask at every step: "Does a human need to do this? Does anyone use this output?" Steps that are pure copy-and-paste are automation candidates; steps whose output nobody reads are deletion candidates.

### The short-term cost, and management's job { #short-term-cost }

Giving people time to build automation means fewer people on the queue for a while. Management has to **back that decision**, accepting a small, temporary backlog in exchange for a permanent saving. The long-term payback of turning a manual, creativity-killing process into an automated one far outweighs a few days of slightly slower triage.

In the worst case, where management won't grant the time, some analysts build the first version in their own time to prove the return. That can work, but it should never become the expected model — and if you do it, make sure it is **visible at performance review time**. Unpaid heroics that nobody sees are a burnout route of their own.

### Worked example: a toil inventory with payback arithmetic { #toil-inventory }

Saltbush Freight's eight-analyst SOC spends one week logging every repetitive task (task, minutes each, times per day across the team). The result, sorted by daily cost:

| # | Repetitive task | Min each | Times/day (team) | Team min/day | Automatable? |
| --- | --- | --- | --- | --- | --- |
| 1 | Look up an IP or domain on four reputation sites and paste the results into the ticket | 5 | 60 | 300 | Yes — API enrichment |
| 2 | Fill 15 mandatory ticket fields on every closed alert | 4 | 70 | 280 | Mostly — prefill 10 fields from the alert |
| 3 | Search mail logs for other recipients of a reported phish | 7 | 18 | 126 | Yes — one query, parameterised |
| 4 | Write the daily shift handover email from the open-case list | 25 | 3 | 75 | Partly — generate the list, human adds notes |
| 5 | Ask the network team by email to block a domain | 3 (+ hours waiting) | 6 | 18 analyst min, but ~2 h delay each | Empowerment fix, not a script |

Step by step:

1. **Total daily toil** in rows 1–4: 300 + 280 + 126 + 75 = **781 minutes ≈ 13 hours a day** — the equivalent of more than one and a half full-time analysts doing copy-and-paste.
2. **Pick the biggest, simplest target first: row 1.** An analyst estimates **3 days (24 hours)** to build an enrichment script that queries the reputation APIs and writes a summary into the ticket, plus about **2 hours a month** of upkeep.
3. **Payback period:** saving 300 minutes = 5 hours a day, the 24-hour build pays for itself in 24 ÷ 5 ≈ **5 working days**.
4. **First year:** about 230 working days × 5 h = 1,150 h saved, minus 24 h build and 24 h upkeep ≈ **1,100 analyst-hours** returned. That is more than half of one analyst's working year.
5. **The short-term cost:** while the builder is off the queue for 3 days, the team falls behind by roughly 40 low-priority alerts, cleared within a day afterwards. That is the "operational dip" management has to accept — tiny compared with step 4.
6. **Row 5 is a different kind of problem.** It costs little analyst time but adds hours of exposure per case. It is fixed by **empowerment** (a staged blocking permission, as on the previous page), not by a script.

!!! tip "[Supplement] Measure before and after"
    Log the same tasks for a week after the automation goes live. "Row 1 dropped from 300 to 20 minutes a day" is a far stronger case for the next automation project than "the script seems to help". This is the metrics factor feeding the automation factor.

## Automation benefits and process suggestions { #benefits }

### Write your own tools — or co-create them { #co-creation }

The clear message from the research is that **if you can write your own tools, you should**. Every analyst who can script a little can remove some of their own pain. If there is a part of your job you hate, ask to fix it — that request is itself a sign of a healthy SOC.

Some environments don't allow analysts to write or run code (strict change control, classified networks, separation of duties). For those, the researchers describe **analyst–developer tool co-creation**:

1. the **analyst** writes the current process down in detail, step by step;
2. the analyst drafts a **requirements list** — what the tool must take in, do and produce;
3. a **software developer** builds the first version;
4. the analyst **tests** it against real cases and asks for changes;
5. repeat until it fits.

The analyst gets a creative outlet without being pulled off operations, and the developer gets requirements from the person who actually does the work.

### Worked example: a co-creation requirements sheet { #requirements }

For row 3 of the toil inventory (finding other recipients of a reported phish), the analyst hands the developer this:

```text
TOOL:    phish-scope
OWNER:   SOC (requester: b.okafor), built by Internal Tools team

CURRENT PROCESS (manual, ~7 min):
  1. Open the reported email, copy the Message-ID, sender address,
     subject and any URLs.
  2. In the mail gateway search, query each of these separately for the
     last 7 days.
  3. Copy every matching recipient into the ticket, de-duplicated.
  4. Note whether each recipient clicked (search proxy logs per URL).

INPUTS:
  - Reported email as .eml (from the "Report phish" mailbox)

MUST:
  R1  Extract sender, subject, Message-ID, URLs, attachment SHA-256.
  R2  Search the mail gateway (API) for any message in the last 7 days
      matching sender OR subject OR attachment hash OR any URL.
  R3  For each URL, search proxy logs for requests in the same window.
  R4  Write to the ticket: recipient list (de-duplicated), delivered vs
      blocked, which recipients clicked and when (UTC).
  R5  Finish within 60 seconds for a typical email.
  R6  Read-only: the tool never deletes or blocks anything.

ACCEPTANCE TESTS:
  T1  Known test email sent to 3 lab mailboxes -> lists exactly 3.
  T2  Email with no URLs -> runs, reports "no URLs", still lists recipients.
  T3  Gateway API down -> fails loudly in the ticket, not silently empty.
```

Why each part is there: the **current process** gives the developer the analyst's real steps; **R6** keeps the first version safe (blocking can come later, with approval); **T3** guards against the most dangerous automation bug — a tool that silently returns "nothing found" when it actually failed.

### What automation buys you { #benefits-list }

- **No more soul-crushing repetitive tasks.** The work that makes people question why they joined a SOC is done instantly by software instead.
- **Faster and more accurate response.** A script does the same lookup the same way every time, at 3 a.m. as well as at 10 a.m.
- **More time for interesting, challenging work** — investigation, hunting, detection engineering — which feeds the human capital loop positively instead of negatively.
- **A creative outlet.** Building or co-building the tool is itself creative, growth-producing work.

## Operational efficiency { #efficiency }

**Operational efficiency** is the state where **all available resources** — people, tools, data, time — are used to investigate and respond to incidents quickly. It is the end goal the other factors serve, and the important point is **keeping** it high, because it feeds back into human capital.

The research found it is **not a one-way street**:

- **Automation → efficiency.** Reflection and automation are the main feeders: tasks done faster and more accurately by software.
- **People → efficiency.** Highly skilled, empowered and motivated analysts simply work more efficiently because they are engaged.
- **Efficiency → people.** An efficient SOC leaves time and energy for learning and improving, so it keeps accumulating happy, skilled analysts — who become self-motivated to make it even more efficient.

Human capital, automation and operational efficiency therefore form one bigger virtuous cycle — or, if neglected, one bigger vicious one.

### Worked example: a phishing report, timed before and after { #phish-timing }

Saltbush Freight times one analyst handling a user-reported phishing email, step by step:

| Step | Before (minutes) | After (minutes) | What changed |
| --- | --- | --- | --- |
| Open the report, read the email | 1 | 1 | — |
| Extract headers, URLs, attachment hash | 6 | 0 | `phish-scope` extracts automatically |
| Check reputation of URLs and sender domain | 8 | 0 | API enrichment writes results into the ticket |
| Find other recipients | 7 | 0 | `phish-scope` R2 |
| Check for clicks in proxy logs | 6 | 0 | `phish-scope` R3 |
| Review the enriched ticket and decide | — | 6 | The human part: judgement |
| Fill ticket fields | 8 | 1 | 10 of 15 fields prefilled; 3 fields dropped after review |
| Request purge and block (email to other teams) | 10 | 1 | Level-2 analysts purge and block from a pre-approved path |
| **Total analyst time** | **46** | **9** | |

Reading the table: the "after" column didn't remove the analyst — it removed everything **except** the judgement step, which actually got **more** time (6 minutes of focused review instead of a decision squeezed in between copy-and-paste). At 18 reports a day, the team gets back (46 − 9) × 18 = **666 minutes ≈ 11 hours a day**. Some of that goes to the queue; some must be deliberately given back as reflection time, or the cycle stops.

## Metrics { #metrics }

### What metrics are for { #metrics-goals }

SOC metrics are one of the most discussed topics in security precisely because they are so hard to get right. Their goal is **self-measurement**:

- **demonstrate value** — to the organisation that pays for the SOC;
- **identify bottlenecks** — where the time goes, where cases stall;
- **measure and tune sensors** — which detections work, which are noise.

They are commonly split into two groups:

| | External metrics | Internal metrics |
| --- | --- | --- |
| Audience | Management, the board, other departments | The SOC itself |
| Purpose | Show the value the SOC brings and the threats the organisation faces | Feedback for continuous improvement: tune detections, find bottlenecks |
| Examples | Incidents detected and contained, time to contain, attacks stopped by type, detection coverage | False-positive rate per rule, minutes per alert type, queue age, automation hours saved |
| Danger | Telling the wrong story → less budget and trust | Becoming a surveillance tool or a league table |

### The cost of measuring { #metrics-cost }

Measurement isn't free. The classic failure is a ticketing system with a long list of mandatory fields on every alert — each one a few seconds of mindless typing that adds up to hours a day (row 2 of the toil inventory: 280 team-minutes a day). That slows analysts down and fills their day with exactly the repetitive work that kills morale.

The obvious answer is to derive metrics **automatically** from the tools. That helps, but it has its own trap: automatic metrics don't handle the nuance of real cases. A case closed as "false positive" by an auto-classifier may really have been a benign true positive; the "detected" timestamp may be when the alert was generated rather than when a human actually understood it. Because metrics are the SOC's face to management, analysts are right to care that the story is **correct** and that the sampling is **accurate**.

### How metrics feed or starve the loop { #metrics-loop }

Metrics sit between the SOC and management, and they connect to budget and perception:

```text
   SOC work --> METRICS --> management perception --> budget, trust
     ^                                                     |
     |                                                     v
     +--------- training, tools, empowerment <-------------+
```

A good story props the SOC up: more funding, more training, more trust. A metric that tells the wrong story frustrates or confuses management until funding or empowerment is taken away — and the loop turns vicious. Overbearing measurement also hurts efficiency and morale directly.

So the practical stance for an analyst is: accept metrics as a necessary part of the job, but **push back** when they become over-burdensome, inaccurate, or start driving behaviour **"for the metric"** instead of doing what is right. When you see that happening, raise it early with management, in concrete terms, before it turns into a team-wide grievance. Metrics are a powerful tool, and like any powerful tool they can be used well or badly.

### Worked example: MTTD and MTTR, mean versus median { #mttd-mttr }

First, define the timestamps precisely, or the numbers mean nothing:

- **T0 — first malicious activity** (established afterwards from the evidence);
- **T1 — detected**: an analyst confirmed it as a real incident (not just "alert generated");
- **T2 — contained**: the attacker can no longer act (host isolated, account disabled).

**MTTD** (mean time to detect) = average of T1 − T0. **MTTR** is ambiguous — "respond", "recover" and "resolve" are all used — so this SOC defines it as **mean time to contain**, T2 − T1, and writes that definition on the dashboard.

Six confirmed incidents from one quarter (invented):

| Incident | Type | T1 − T0 (detect, h) | T2 − T1 (contain, h) | Found by |
| --- | --- | --- | --- | --- |
| INC-0412 | Phishing, credentials entered | 2.0 | 1.5 | User report |
| INC-0418 | Commodity malware on laptop | 0.5 | 1.0 | EDR alert |
| INC-0431 | Password spraying, one account hit | 1.0 | 2.0 | SIEM rule |
| INC-0447 | Lateral movement from a contractor VPN account | **46.0** | 6.0 | Threat hunt |
| INC-0452 | Malicious browser extension | 1.5 | 0.5 | Proxy alert |
| INC-0460 | Exposed test web server exploited | 3.0 | 3.0 | WAF alert |

Calculating:

1. **Detect, mean:** (2 + 0.5 + 1 + 46 + 1.5 + 3) ÷ 6 = 54 ÷ 6 = **9.0 h**.
2. **Detect, median:** sorted 0.5, 1, 1.5, 2, 3, 46 → middle two are 1.5 and 2 → **1.75 h**.
3. **Contain, mean:** (1.5 + 1 + 2 + 6 + 0.5 + 3) ÷ 6 = 14 ÷ 6 ≈ **2.3 h**.
4. **Contain, median:** sorted 0.5, 1, 1.5, 2, 3, 6 → **1.75 h**.

What it tells you:

- The **mean** detection time (9 h) is dragged up by one incident. Report it alone and management thinks "we usually take 9 hours", which is false; report only the median (1.75 h) and you hide the most important event of the quarter.
- **INC-0447 is the story.** Lateral movement went unseen for almost two days and was only found by a hunt, not by any alert. That is the internal metric that should trigger work: why did no detection fire on the contractor account's unusual logons? (In ATT&CK terms the access was valid accounts, **T1078**, and the movement likely remote services, **T1021**.)
- A good report shows **median plus the outliers listed by name**, and the trend across quarters, with small sample sizes stated honestly (six incidents is not enough for confident percentages).

### Worked example: false-positive rate and precision per rule { #fp-rate }

One month of four detection rules (invented):

| Rule | Fired | True positives | False positives | Precision (TP ÷ fired) | Avg analyst min/alert | Analyst hours | Hours per true positive |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R-101 Office app spawns script host | 120 | 9 | 111 | 7.5% | 6 | 12.0 | 1.3 |
| R-214 Impossible travel sign-in | 300 | 6 | 294 | 2.0% | 4 | 20.0 | 3.3 |
| R-305 LSASS memory read by unsigned process | 15 | 5 | 10 | 33% | 25 | 6.25 | 1.25 |
| R-412 Member added to Domain Admins | 4 | 0 | 0 (4 expected changes) | — | 5 | 0.3 | — |

Step by step:

1. **Precision** = true positives ÷ alerts fired. R-214: 6 ÷ 300 = 2%. In this page's sense, "false-positive rate" usually means the share of alerts that were false: 294 ÷ 300 = 98%. (The next section introduces sensitivity and specificity, which define "rates" more strictly; keep the definitions written down.)
2. **Hours** = fired × minutes ÷ 60. R-214: 300 × 4 ÷ 60 = 20 h.
3. **Hours per true positive** is the most useful single number for tuning: R-214 costs 3.3 analyst-hours for every real finding, R-305 only 1.25 even though each alert takes much longer.
4. **R-412 is not a "bad" rule.** All four were approved administrator changes — benign true positives. The rule did exactly what it should. Counting them as "false positives" would push someone to delete the rule that would catch an attacker adding themselves to Domain Admins (event **4728**, "a member was added to a security-enabled global group", fires on the domain controller whenever that happens; attackers care because Domain Admins membership is the keys to the domain, ATT&CK **T1098.007** Additional Local or Domain Groups).
5. **Decision:** tune R-214 first (biggest hours, lowest precision), add a "benign — expected change" closure code so R-412 isn't misread, and leave R-305 alone.

### Worked example: alerts per analyst { #alerts-per-analyst }

| Quantity | Value |
| --- | --- |
| Alerts reaching humans per month | 4,800 |
| Analysts on the queue | 8 |
| Working days per month | 21 |
| Alerts per analyst per day | 4,800 ÷ 8 ÷ 21 ≈ **28.6** |
| Average handling time | 7 min |
| Queue time per analyst per day | 28.6 × 7 ≈ **200 min ≈ 3.3 h** |

Used internally, this is a capacity number: 3.3 hours of an 8-hour shift on the queue leaves room for investigation, reflection and improvement. If it creeps towards 6–7 hours, there's no room left and the vicious cycle is near. Used as an individual target ("each analyst must close 30 a day"), the same number becomes toxic. The figure is identical; the use is what makes it healthy or harmful.

## Finding the right metrics { #right-metrics }

### The one-question test { #test }

For every **externally facing performance metric**, ask:

> If this number moves in the direction that looks good, did security actually get better?

**Worked case: the 15-minute mandate.** Management decides every ticket must be finished within 15 minutes and tracks "% of tickets closed within 15 minutes". Suppose the team hits 100% in March and 82% in April. Was March the better month?

- Almost certainly not. Some investigations genuinely need hours: the lateral-movement case INC-0447 above would have been closed at minute 15 with "no further activity found".
- An arbitrary time limit guarantees that quality is compromised somewhere.
- It is worse than that: management is **praised** for hitting the time goal, so the pressure grows, and the problem feeds itself.

This is a classic case of **Goodhart's law** **[Supplement]**: when a measure becomes a target, it stops being a good measure. People optimise the number, not the outcome behind it.

A better design keeps a time expectation for **triage** (e.g. "first look within 15 minutes for high-severity alerts") but measures **investigations** by outcome and quality — peer-review scores, reopened cases, incidents caught before damage — not by a stopwatch.

### Measuring things that feel unmeasurable { #measurement-chain }

Security teams often get stuck on how to express something vague like "better security". A useful chain of reasoning, popularised in a well-known book on measuring cybersecurity risk by Douglas Hubbard and Richard Seiersen, goes like this (in our own words):

1. **If you care about something, you can detect it.** It would be strange to care about something whose presence or absence you could never notice.
2. **If you can detect it, you can usually detect more or less of it.** More or less of a good or bad thing is usually clear.
3. **If you can detect it in an amount, you can measure it.**

### Worked example: metrics for a business stakeholder { #stakeholder }

Ask the head of the Saltbush Freight dispatch platform what they want from security, and the honest answer is roughly: "I don't want my service going down because of a security problem, and I want you to stay out of my way." Run that through the chain:

| They care about | Can we detect it? | In an amount? | Metric |
| --- | --- | --- | --- |
| Service not going down for security reasons | Yes — outage records with a cause field | Hours and cost | Security-related downtime: **0 h this quarter** (was 14 h the same quarter last year, from one ransomware-contained server) |
| Security not getting in the way | Yes — time spent on security steps, complaints | Minutes per user per week; complaint count | MFA prompts: about 2 per user per week; 3 complaints this quarter (was 11 before number-matching push was replaced with passkeys) |
| Was the hassle worth it? | Yes — attacks the controls stopped | Count | **41** sign-ins with valid but leaked passwords blocked by MFA (credential stuffing, ATT&CK **T1110.004**, against valid accounts, **T1078.004**) |

Now the conversation is easy: "MFA costs your team about two prompts a week. This quarter it stopped 41 sign-ins with real, leaked passwords, and your service had zero security downtime." It is hard to call a security team ineffective with evidence of attacks stopped and a stakeholder whose service ran smoothly. Back these up with internal metrics (what the team did, improvement over time) — otherwise a quiet quarter can be misread as "nobody ever attacked us, so why pay for this?"

## Other SOC issues practitioners report { #other-issues }

The embedded researchers coded many pages of field notes into themes, and the same complaints come up across SOCs. Seeing them listed is oddly reassuring: your SOC is not uniquely broken. Most of them sit under a factor already covered, so improving that factor tends to improve them too:

| Reported issue | What it looks like | Factor | A first practical fix |
| --- | --- | --- | --- |
| More work without more pay | New duties added, salary unchanged | Empowerment / metrics | Make added work visible in metrics and reviews; negotiate scope |
| Overly detailed procedures | 40-step playbooks for simple alerts | Creativity | Procedure review: keep the decision points, drop the busywork |
| Imposed tasks | Work delegated without consultation | Empowerment | Involve analysts in designing procedures and tools |
| Feeling under-paid | Pay perceived as below market | Human capital (retention) | Use honest market data; tie growth to visible progression |
| No time for process improvement | Queue takes every hour | Automation / reflection | Protected improvement time; toil inventory |
| Poor cooperation between groups | Network, IT and SOC don't talk | Operational efficiency | Named contacts, shared channels, joint exercises |
| Poor threat intelligence quality | Feeds full of stale or unexplained indicators | Operational efficiency | Measure hit-rate per feed; drop feeds that only produce noise |
| Inadequate context | Alerts with an IP and nothing else | Skills / efficiency | Enrichment (next section) |
| Unclear procedures | Two analysts handle the same alert differently | Skills | Written standards and peer review |
| Team silos | Shifts or tiers that don't share knowledge | Growth | Shift handover notes, case walkthroughs, rotation |
| Superficial briefings | Handover that says "all quiet" | Skills / efficiency | A structured handover template |
| Alert cherry-picking | Analysts take the easy alerts to hit numbers | Metrics | Remove individual count targets; assign by rotation |
| Metrics giving the wrong perception | Busy-looking numbers, no story of value | Metrics | The one-question test; outcome metrics |
| Metrics driving tools and workflow | Ticket fields exist only to feed a chart | Metrics | Drop fields nobody uses; derive the rest automatically |

### What practitioners say — and why it's fixable { #practitioner-voices }

Read any public forum where SOC analysts talk about their jobs and the same tone appears: "it's just ticket-closing", "I spend my day copying IPs into websites", "we're not allowed to touch anything", "management only cares about the SLA chart". The bitterness is real. But look at the fix ingredients hidden in those complaints: **a few scripts** (the toil inventory), **a few process changes** (procedure review, fewer ticket fields), **a little empowerment** (the staged ladder) and **one honest metric** (the one-question test). None of that needs a new product or a reorganisation. Every job has something to grumble about, but a SOC can almost always be made much better with a little ingenuity and an understanding of what drives the problem.

## Section summary: where the rest of this part goes { #summary }

This section showed that SOC misery is mostly a systems problem — a feedback loop of skills, empowerment, creativity and growth, steered by automation, efficiency and metrics — and that it can be pushed the right way. The rest of the operations improvement part turns that into concrete technique, each piece aimed at one of the factors:

| Coming section | What it gives you | Factor it feeds |
| --- | --- | --- |
| Detection fidelity & enrichment | Why rules trade false positives for false negatives, and how richer logs break the trade-off | Efficiency, skills |
| Analytic design & Sigma | Writing your own detections and sharing them | Empowerment, creativity |
| Alert tuning | Cutting the noise that fills the queue | Efficiency, reflection time |
| Automation & SOAR | Taking repetitive work off people | Automation |
| Workflow efficiency | Small personal automations that save minutes many times a day | Automation, creativity |
| Containing intrusions | Being trusted to act, and doing it safely | Empowerment |
| Analyst growth | Learning paths, community, deliberate practice | Growth, skills |

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Reflection time as the precondition for automation, co-creation when analysts can't code in production, the two-way link between people and efficiency, and the "did security actually get better?" test are all still sound. Goodhart's law is as true for SOC dashboards as it ever was. The measurement chain is still taught: the book it comes from was republished in a second edition in 2023. Event **4728** and ATT&CK **T1078**, **T1078.004**, **T1021**, **T1110.004** and **T1098.007** are current.

!!! info "[Changed] What has changed"
    - **AI SOC agents change what "toil" is.** Since 2024–2025 many SOCs use AI assistants or agents for first-pass triage, enrichment summaries and ticket write-ups, and industry surveys through 2025 consistently report alert overload as the main driver for adopting them. The toil inventory is still the right first step — it just has a new kind of tool to point at.
    - **New metrics for automated work.** Teams now track the share of alerts closed without a human, how often an automated or AI verdict was later overturned, and analyst time per alert *after* automation. The last two matter most: they show whether the automation is right, not just fast.
    - **Low-code workflow tools are everywhere.** Most SIEM/XDR platforms now include built-in playbook builders, so "write your own tools" often means building a workflow rather than a standalone script — co-creation is easier, but the requirements sheet above is still needed.
    - **Mature SOC metric frameworks exist.** Public guidance such as MITRE's *11 Strategies of a World-Class Cybersecurity Operations Center* (2022) covers SOC metrics in depth, and detection coverage against ATT&CK is now a common board-level metric.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't report an AI agent's "alerts auto-closed" count as a success metric on its own.** Pair it with a sampled quality check (how many auto-closed alerts a human would have escalated). A rising auto-close rate with no quality check is the 15-minute mandate in a new form.
    - **Don't build automation that fails silently.** A tool that returns "nothing found" when an API is down is worse than no tool (test T3 above).
    - **Don't make unpaid out-of-hours automation the norm.** It can prove a point once; as a model, it is a burnout route and in many workplaces a policy problem.
    - **Don't report means alone for MTTD/MTTR**, or compare them across organisations without matching definitions of T0, T1 and T2.
    - **Don't turn capacity numbers into individual targets.** "Alerts per analyst" is a planning figure; as a quota it drives cherry-picking and skimming.

## Practice questions { #quiz }

### Question 1

Your SOC manager agrees automation would help but says: "We can't take anyone off the queue — the backlog will grow." Using the human capital model and some simple arithmetic, make the case for protected reflection time.

??? success "Answer and explanation"
    The model says effective automation needs **reflection time**: if 100% of the day is firefighting, nobody can step back to find the bottleneck, so the repetitive work never goes away and the team stays in the stagnation that drives burnout. It is a feedback loop — no time → no automation → still no time — and it only breaks if someone deliberately invests time first.

    The arithmetic makes the trade concrete. Take one task: 5 minutes × 60 times a day = 5 hours of team time daily. Building an enrichment script takes about 3 days (24 h). The build pays back in about 24 ÷ 5 ≈ 5 working days and returns roughly 1,100 analyst-hours in the first year. The cost is a backlog of a few dozen low-priority alerts for a few days. Management's job is to accept that short dip; measuring the task before and after proves the return.

### Question 2

Leadership proposes a new KPI: "100% of tickets closed within 15 minutes". Apply the one-question test, explain the likely consequences, and propose a better pair of metrics.

??? success "Answer and explanation"
    Test: if the percentage goes up, did security get better? No — it can go up precisely because analysts close complex investigations early (a lateral-movement case closed at minute 15 as "nothing more found"). An arbitrary time limit guarantees quality loss, and because management is praised for hitting the number, pressure grows and the problem feeds itself (Goodhart's law). Analysts also learn to cherry-pick easy alerts.

    Better: keep a time target only for **triage** of high-severity alerts (e.g. first look within 15 minutes), and measure investigations by **outcome and quality** — median time to detect and to contain confirmed incidents (with outliers listed), the share of incidents caught before the attacker reached their goal, and peer-review or reopened-case rates.

### Question 3

Last quarter's six incidents had detection times of 2, 0.5, 1, 46, 1.5 and 3 hours. Calculate the mean and median, explain why neither should be reported alone, and say what the 46-hour incident should trigger internally.

??? success "Answer and explanation"
    Mean = 54 ÷ 6 = **9.0 hours**. Median: sorted 0.5, 1, 1.5, 2, 3, 46 → (1.5 + 2) ÷ 2 = **1.75 hours**.

    The mean alone overstates the typical case (most incidents were found in under 3 hours) because one outlier drags it up. The median alone hides that outlier, which is the most important event of the quarter. Report the median, list outliers by name with a one-line reason, show the trend, and state that six incidents is a small sample.

    Internally, the 46-hour incident should trigger a detection-gap review: what did the attacker do during those two days, which logs recorded it (for example unusual logons by the contractor account), why no rule fired, and what new or tuned analytic would have caught it — then test that analytic, ideally in a purple-team exercise.

## Related { #related }

- [Growth, Skills, Empowerment and Creativity](growth-skills-empowerment.md) — the previous page: the four factors and the empowerment ladder
- [Burnout and the SOC Human Capital Model](burnout-human-capital.md) — the loop itself
- [Closing a Case Well](../quality-review/documentation-classification.md) — classification fields and the four key times behind these metrics
- [Prioritising alerts](../alert-triage/prioritising-alerts.md)
- [Log Pipeline & SIEM](../log-pipeline/index.md)
- [Accounts, Defender and PowerShell events (4728)](../important-events/accounts-defender-powershell.md)
