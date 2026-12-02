---
title: "Burnout and the SOC Human Capital Model — Expectations vs Reality, Good and Bad Stress, and the Feedback Loop"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - burnout
---

# Burnout and the SOC Human Capital Model — Expectations vs Reality, Good and Bad Stress, and the Feedback Loop { #burnout-human-capital }

!!! abstract "What this page covers"
    The start of the **operations improvement part**: everything before this was about reading data and analysing alerts; from here on the question is **how to make the SOC itself work better** — for the organisation and for the people in it. We start with the gap between what a new analyst expects a SOC to be (tuned process, full visibility, an empty queue) and what many SOCs really are (false positives, poor tools, repetitive work, data silos, toxic metrics), and why that gap is worth closing rather than escaping. Then **burnout**: what it looks like, how it shows up in ticket data before anyone says a word, and why turnover makes it **snowball** (with the capacity arithmetic worked out). Then **stress**: why some stress is good, why "bad" stress is mostly about **lack of control**, why stress depends on **perception**, and the two ways to reduce it — with a SOC stressor inventory sorted into good/bad and controllable/uncontrollable. Finally the **SOC human capital model** from field research inside a real SOC: what "human capital" means, the four factors (**skills, empowerment, creativity, growth**), why they form a **positive feedback loop** in the engineering sense (a ball on a hilltop, not in a bowl), a small numerical simulation of a vicious and a virtuous cycle, and the classic vicious cycle of hiring cheap, untrained analysts. The 2026 view and practice questions at the end.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), team sizes, ticket numbers, scores and survey-style figures in the worked examples are invented for illustration; published research and surveys are described in my own words.

## The 8 key points { #key-points }

1. Many SOCs are **not** the tidy, tuned, empty-queue operations new analysts imagine. Common reality: false positives, tools that don't integrate, repetitive mindless work, data silos, mountains of alerts, little trust, and metrics that reward the wrong things.
2. That reality is **fixable**, but mostly by analysts themselves: scripting, learning the data flow, reading the tool documentation and APIs, tuning alerts, automating — with management backing where possible.
3. **Burnout** looks like lost interest, exhaustion, cynicism, disillusionment, inefficiency and poor concentration. It causes poor judgement and incomplete work, which in a SOC means **missed intrusions**.
4. Burnout **snowballs**: people leave, the rest carry more load and never form a cohesive team, so more people leave. A "revolving door" SOC is a self-feeding problem.
5. **Good stress** is a challenge you believe you can handle (a hard case, a new skill). **Bad stress** is persistent or overwhelming, and in a SOC it nearly always comes from **lack of control**: no visibility, no authority, no cooperation, no time to improve anything.
6. Stress depends on **perception**: it is the gap you perceive between a situation and your resources to deal with it. So there are two fixes — **change the situation** or **change the resources** (skills, access, authority, time) so the gap closes.
7. Field research inside a working SOC modelled analysts as **human capital** — knowledge, skills, experience and judgement that need continuous investment — and found four linked factors: **skills → empowerment → creativity → growth → skills**.
8. Those four factors form a **positive feedback loop** (engineering sense: it amplifies change). A small push in either direction tends to **run away** — into a virtuous cycle of improvement or a vicious cycle of burnout. Push only in the right direction, and watch for disturbances (new policy, new tool, budget cuts, cheap hiring).

## Why this matters in a SOC { #why }

Every earlier section assumed a capable, alert, motivated analyst sitting in front of the data. This section deals with the uncomfortable fact that this analyst is **a resource that wears out**. A tired, cynical analyst closes the beaconing alert as "probably the update service" without opening the proxy logs. A team that loses half its people every year never builds the shared memory ("that host always does that", "that user is a developer") that makes triage fast and accurate. No SIEM rule compensates for that.

There is also a plain business argument. Hiring and training an analyst takes months; losing one throws that investment away and puts extra load on everyone else. If you ever need to persuade a manager to fund tuning, automation or training time, the strongest argument is not "the analysts are unhappy" but "**our detection capacity is leaking out of the door**, and here is the arithmetic". This page gives you the vocabulary and a model to make that argument, and the rest of the part — detection fidelity, alert tuning, automation, workflow efficiency, containment and analyst growth — is the toolkit for actually fixing it.

## Expectations vs reality { #expectations-reality }

Think of how SOCs appear in films, vendor videos and conference photos: a dark room, a wall of screens, every analyst with several monitors, clean dashboards, and a team that seems to know everything happening on the network. A new analyst arrives with reasonable expectations:

- a **finely tuned process** — everyone knows what to do with each alert type;
- **full network visibility** — every important segment and host is logged;
- **good tools** that detect accurately and **integrate** into a "single pane of glass";
- the **boring tasks automated**;
- the **alert queue at or near zero**;
- **network diagrams that match reality**.

The best SOCs really are like this. They run like a well-made watch: the right amount of data (not too much, not too little), tools that pass information to each other, a queue that stays manageable, and analysts who stay engaged and keep learning. But it takes years for a SOC to mature to that point, and from the outside you can't tell which kind you are joining.

The other kind looks like this:

| Expectation | Possible reality | What it looks like in your day |
| --- | --- | --- |
| Tuned process | Inefficient, undocumented or contradictory process | Two analysts handle the same alert type in two different ways; nobody knows which is right |
| Accurate detection | **Too many false positives** | 80–95% of alerts close as false positive; you stop reading the alert body |
| Single pane of glass | **Poor tools and UIs**, appliances that don't talk to each other | Copying an IP from the SIEM into the EDR console, then into a threat-intel portal, then into the ticket — by hand, 60 times a day |
| Automated mundane tasks | **Repetitive, mindless activity** | Every phishing report needs the same 14 manual steps |
| Full visibility | **Data restrictions and silos** | The network team won't share firewall logs; cloud logs live in another team's tool |
| Queue = 0 | **Mountains of alerts** | 2,000 open alerts; the oldest is three weeks old |
| Trust and cooperation | **Lack of empowerment** | You can see the malware but need a change ticket and two days to block its domain |
| Meaningful measurement | **Toxic metrics** | You are ranked on tickets closed per hour, so careful work looks like poor performance |
| Career | **"Revolving door"** | The SOC is seen as a place you do a stint in before escaping to a "real" job |

Even a mature SOC usually has **one** tool or workflow everyone hates. The point is not that SOCs are bad places — compared with many jobs, a good SOC is comfortable, intellectually demanding and full of learning. The point is that **when the negatives start to bury those benefits, something must change**, and waiting for it to change by itself rarely works.

!!! tip "[Supplement] Turn the gap into a list, not a complaint"
    Take the middle column of the table and, for your own SOC, write one line of evidence per row ("Phishing triage: 14 manual steps, ~12 minutes each, 35 per day ≈ 7 analyst-hours/day"). A complaint ("the tools are bad") gets sympathy; a measured list gets budget. That list is also the backlog for the rest of this part.

## Making things better: whose job is it? { #making-better }

The honest answer is: **mostly yours**, with management support if you can get it. The pain points above do not disappear on their own. Fixing them usually takes work that is not in your job description:

- learning to **script** (Python, PowerShell) so repetitive steps become one command;
- understanding **how your data flows** — which logs arrive, from where, with what delay and what fields (see the [log pipeline section](../log-pipeline/index.md));
- understanding **how your tools work**, which really does mean reading the product manual and the **API documentation**;
- digging into what your **automation and orchestration** tools can actually do.

It also needs something from management: **trust** — letting analysts try creative fixes, change rules and automate. You will see shortly why that trust is not a favour but a key part of the model.

Why bother? Because the analyst who fixes the worst part of the job becomes the **resident expert**, learns more than any course would teach, increases their own value to the organisation, and — not least — makes every colleague's day better. The topics that follow are the main levers: **alert tuning**, **automation and orchestration**, **analyst empowerment**, **containment**, and **enabling creativity and growth**.

## Burnout { #burnout }

### What it looks like { #burnout-signs }

You may recognise some of these, in yourself or a colleague:

- **Diminished interest** in the work — cases that used to be interesting are now just tickets.
- **Exhaustion** — tired before the shift starts, not recovered after days off.
- **Cynicism** — "nothing we do matters", "it's always a false positive".
- **Disillusionment** — the job is not what you signed up for and you can't see it changing.
- **Inefficiency** — everything takes longer, more context switching, less finishing.
- **Lack of concentration** — reading the same log line three times.

!!! info "[Supplement] What burnout is, formally"
    The World Health Organization describes burn-out in ICD-11 (code QD85) as an **occupational phenomenon** — not a medical condition — resulting from chronic workplace stress that has not been successfully managed. It has three dimensions: **energy depletion or exhaustion**; **increased mental distance from the job**, or negativism and cynicism about it; and **reduced professional efficacy**. Notice how neatly the list above falls into those three groups. It is a description of a work problem, which is why the fixes are mostly changes to work.

Burnout matters operationally because of what it does to judgement. A burned-out analyst makes **poor judgements**, does **incomplete work** and works **inefficiently** — exactly the conditions under which the one real alert in the pile gets closed as noise. An industry report in the mid-2010s found that security analysts commonly stayed only about **one to three years** in the role before moving on, and burnout was a major reason.

### How burnout shows up in data before anyone says it { #burnout-in-data }

People rarely announce burnout. But team-level ticket data often shows the drift months earlier. Here is an invented example from the Saltbush Freight SOC (eight analysts), looking at **team-level** figures by quarter:

| Quarter | Alerts per analyst per shift | Median minutes per alert | Cases closed with no query or evidence attached | Closed cases later reopened | Overtime hours (team) | Leavers |
| --- | --- | --- | --- | --- | --- | --- |
| Q1 | 38 | 9.5 | 6% | 1.2% | 40 | 0 |
| Q2 | 46 | 8.1 | 11% | 1.9% | 95 | 1 |
| Q3 | 61 | 6.0 | 24% | 3.8% | 180 | 2 |
| Q4 | 72 | 4.2 | 37% | 6.5% | 260 | 2 |

How to read it, step by step:

1. **Load is rising** (38 → 72 alerts per analyst per shift). Some of that is more alerts, some is fewer people (leavers).
2. **Time per alert is falling** (9.5 → 4.2 minutes). On a "closed per hour" dashboard this looks like **improving productivity**. It isn't — it is people skimming to survive.
3. **Evidence quality is collapsing**: more than a third of cases are now closed with nothing attached to show *why* — the documentation standard from the [quality and case review section](../quality-review/index.md) has quietly died.
4. **Reopen rate** has more than quintupled — closures are increasingly wrong.
5. **Overtime and leavers** rise together — the snowball described next.

!!! warning "[Caution] Use this for the team, not against individuals"
    These signals are for spotting a **system** problem — load, tooling, process. Using them to rank or police individual analysts is itself one of the "toxic metrics" that cause burnout, and it will teach people to game the numbers. Look at team trends, ask people, and fix the work.

### The snowball: why turnover feeds itself { #snowball }

Burnout is contagious in a very mechanical way. When colleagues burn out and leave:

- the remaining analysts absorb their **workload**;
- new people arrive who need **months of ramp-up**, during which they also consume senior analysts' time;
- the team never stays together long enough to **bond and form a cohesive group** — and cohesion is one of the things that protects people against burnout in the first place.

So the problem doesn't just persist; it **feeds on itself**. A worked example with invented numbers:

- Saltbush Freight's SOC has **10 analyst positions**, so **120 analyst-months** of capacity per year.
- Suppose **4 analysts leave** in a year (40% turnover).
- Each leaver means about **3 months of vacancy** (recruiting) and then about **4 months of ramp-up** in which the new person works at roughly **50%** of full capacity: lost capacity ≈ 3 + (4 × 0.5) = **5 analyst-months** per leaver.
- On top of that, a senior analyst spends roughly **20% of their time for those 4 months** coaching each newcomer: 4 × 0.2 = **0.8 analyst-months** per leaver.
- Total: 4 × 5.8 ≈ **23 analyst-months lost**, about **19% of the team's capacity**.

The alerts don't drop by 19%, so each remaining analyst carries roughly **1 / 0.81 ≈ 1.24×** the load — a 24% increase. More load means more bad stress, which means more leavers next year. That is the snowball, in numbers you can put in front of a manager.

!!! tip "[Supplement] The same arithmetic works for improvements"
    Run it the other way: if tuning and automation remove 20% of the alert load, the team gains about the capacity of two analysts — capacity that can go into training, threat hunting and better detection, which (as we'll see) are exactly the things that keep people.

The message is simple: a SOC must be **designed** to avoid burnout, because once the snowball starts it is very hard to stop. Ideally management leads this. If it doesn't, analysts can still change a lot themselves — by taking alert design and tuning, automation and containment into their own hands, which is what the rest of this part teaches.

## Burnout and the two kinds of stress { #stress-types }

### Stress isn't automatically bad { #good-bad-stress }

"Stress" is usually used as a bad word, but stress is not an emotion; it is the body's **reaction to a stressor** — adrenaline, alertness, some anxiety. In the right dose that reaction is useful: it gets the report finished by the deadline and makes you sharp during an incident.

- **Good stress** (sometimes called eustress) is stress you perceive as a **challenge you can take on**. It is usually **temporary** and feels manageable. In a SOC: an unfamiliar malware family, a hard investigation, learning a new tool, being trusted with a new responsibility. A **happy SOC** has a healthy dose of this — interesting problems, creative problem-solving, constant learning, being pushed a bit beyond your limits with support to get there.
- **Bad stress** is stress that **won't go away** or is so severe it **paralyses you**. The constant background sense of a situation you can't control is the classic form, and it is what wears people down into burnout.

In a SOC, bad stress nearly always traces back to **lack of control** — the "SOC poison":

- **poor cooperation** with other groups (you find the problem but can't get anyone to act);
- **no visibility** (you're asked to clear a host but have no logs from it);
- **no trust or empowerment** to fix things yourself;
- **no time for reflection** — the queue never stops long enough to improve anything;
- **false ceilings** — no visible path to grow beyond the current role.

The goal, then, is not "no stress". It is **healthy amounts of good stress and as little bad stress as possible**.

### Stress depends on perception { #perception }

A useful working definition from psychology: stress is a **perceived** mismatch between a situation and your **resources** to deal with it — a threat, real or imagined, that taxes what you have. The key word is *perceived*. The stressor doesn't need to be objectively dangerous; if you perceive it as more than you can handle, your body reacts as if it were.

Picture two analysts given the same ransomware alert at 02:00. The one who has rehearsed this in a tabletop exercise, has authority to isolate the host and has a playbook feels a jolt of adrenaline and gets to work — good stress. The one who has never seen it, can't isolate anything without waking a manager, and doesn't know who owns the server feels dread — bad stress. Same alert; different **resources**, different **perception of control**.

That gives exactly **two ways** to reduce stress:

1. **Change the situation** so the stressor doesn't happen, or happens less (tune the noisy rule, automate the 14-step process, fix the data gap) — or remove yourself from it.
2. **Change your resources, and so your view of your ability to handle it** (training, rehearsal, access, authority, a clear escalation path, a buddy on shift).

### Worked example: a stressor inventory { #stressor-inventory }

Here is how a team at Saltbush Freight might sort its stressors in a one-hour retrospective. "Control" asks: *can the SOC itself change this, or does it need someone else?*

| Stressor | Good or bad? | Control | Fix route | First concrete step |
| --- | --- | --- | --- | --- |
| Unfamiliar malware in a real incident | Good (challenge), *if* supported | High | Resources | Pair a junior with a senior; 30-minute debrief afterwards |
| Rule "Suspicious PowerShell" fires 900×/day, ~99% FP | Bad (persistent, pointless) | High | Change situation | Tune it (the alert tuning section later in this part) — exclude the signed management agent's command lines |
| Phishing reports: 14 manual steps each | Bad (repetitive) | High | Change situation | Script header extraction and URL lookups; later a SOAR playbook |
| Need a change ticket and 2 days to block a domain | Bad (no control) | Low → negotiable | Change situation + trust | Propose a pre-approved fast path for blocking known-bad domains with a rollback plan |
| No logs from the cloud tenant | Bad (no visibility) | Low | Change situation | Write a one-page risk note for management with a concrete example of a missed alert |
| First solo on-call shift | Good if prepared, bad if not | Medium | Resources | Tabletop the three most likely 02:00 alerts before the first shift |
| "Tickets closed per hour" leaderboard | Bad (toxic metric) | Low → negotiable | Change situation | Propose replacing it with team-level quality and coverage metrics |
| No path beyond Tier 1 | Bad (false ceiling) | Low | Change situation | Ask for a written skills ladder and rotation into detection engineering |

Notice the pattern: most of the **bad** stressors are **lack of control**, and many that look uncontrollable become negotiable once you write down the cost and propose a safe alternative. That pattern is exactly what the human capital model below explains.

## The SOC and human capital theory { #human-capital }

### What "human capital" means { #what-human-capital }

**Human capital** is an economics idea popularised by the Nobel-winning economist **Gary Becker** at the University of Chicago. It describes the productive capacity people carry with them: all the knowledge, talents, skills, abilities, experience, intelligence, training, judgement and wisdom that individuals hold, alone and together. Like physical capital (machines, buildings), it produces value — and like physical capital, it **depreciates** if you don't keep investing in it.

Apply that to a SOC and the analysts **are** the human capital. The SIEM, EDR and network sensors are physical capital; on their own they produce nothing but alerts. The value — deciding which alert is an intrusion and what to do about it — comes from the people. So a SOC needs **continuous investment** in those people to keep running well, just as you would budget maintenance for a server fleet.

### The research behind the model { #research }

The model on this page comes from an unusual long-term study. A research team (Kansas State University researchers, with funding from US government research bodies including the National Science Foundation, the Department of Homeland Security and the Air Force Research Laboratory) used **anthropology** to study SOC culture. Instead of sending surveys, they **embedded a researcher in a working SOC** as an analyst, taking detailed daily field notes for months. They analysed those notes with **grounded theory** — a qualitative method in which you don't start with a hypothesis; you code observations, group them into concepts, and let the theory emerge from the data.

They published the result at the 2015 USENIX Symposium on Usable Privacy and Security (SOUPS) as *A Human Capital Model for Mitigating Security Analyst Burnout*. Their central conclusion: **burnout is a human capital management problem**, produced by the **cyclic interaction of human, technical and managerial factors**. In other words, it is not that analysts are weak or the work is inherently awful; it is that the way skills, authority, tools and management decisions interact can push a SOC into a spiral.

None of the conclusions will surprise someone who has worked a queue. The value of the study is that it gives a **model** — a way to break the problem into named parts and talk about it outside your own head, which (as the [structured analysis section](../structured-analysis/index.md) argued about any hard problem) is how you start fixing it.

## The SOC human capital model { #model }

### The four factors { #four-factors }

The researchers identified four factors that create and maintain human capital in a SOC. Each one feeds the next, in a cycle:

```text
        +-------------+         +----------------+
        |   SKILLS    | ------> |  EMPOWERMENT   |
        +-------------+         +----------------+
              ^                          |
              |                          v
        +-------------+         +----------------+
        |   GROWTH    | <------ |   CREATIVITY   |
        +-------------+         +----------------+

  Each arrow: "more of this tends to produce more of the next"
  (and less tends to produce less)
```

- **Skills → Empowerment.** Skilled analysts earn trust, so they are given access and authority (to see logs, to block, to write detections).
- **Empowerment → Creativity.** Analysts who are allowed to deviate from the playbook and try new things can solve new problems creatively.
- **Creativity → Growth.** Solving new kinds of problems in new ways increases an analyst's intellectual capacity and range.
- **Growth → Skills.** That growth turns into new, durable skills — which earn more empowerment, and the loop goes round again.

The next page takes each factor in detail. Here the important thing is the **shape** of the loop.

### A positive feedback loop — in the engineering sense { #positive-feedback }

"Positive feedback" here does **not** mean "good feedback" (praise). It is the control-theory term: a loop in which a change in one part produces more of the **same** change, so the system **amplifies** disturbances.

Two pictures make the difference clear:

- **Negative feedback = a ball in the bottom of a bowl.** Nudge it and it rolls back to the middle. A thermostat works this way: too warm → heating off → cooler. Disturbances die out; the system is **stable**.
- **Positive feedback = a ball balanced on top of a hill.** Nudge it and it rolls away faster and faster. The squeal when a microphone is held near its own speaker works this way: sound → louder sound → even louder. Disturbances grow; the system is **unstable** and **runs away**.

The SOC human capital cycle is the hill, not the bowl. If things are going well, they **tend to get better**; if they are going badly, they **tend to get worse**. Problems magnify themselves. That is why small decisions — a new policy, a new tool, a budget cut, a hiring choice — can send a SOC either into a **virtuous cycle** of continuous improvement or a **vicious cycle** of burnout and inefficiency.

### Worked example: a small simulation { #simulation }

To make "runaway" concrete, here is a deliberately simple toy model (invented, not from the research). Each factor is scored 0–10, with 5 as "neutral". Every quarter, each factor moves by 60% of how far **the factor feeding it** is from 5:

```text
next[Empowerment] = Empowerment + 0.6 * (Skills      - 5)
next[Creativity]  = Creativity  + 0.6 * (Empowerment - 5)
next[Growth]      = Growth      + 0.6 * (Creativity  - 5)
next[Skills]      = Skills      + 0.6 * (Growth      - 5)
(scores capped at 0 and 10)
```

Read it line by line: empowerment next quarter is this quarter's empowerment, pushed up if skills are above neutral and down if they're below; creativity follows empowerment; growth follows creativity; and skills follow growth, closing the loop.

**Scenario A — a small push down.** Everything starts at 5, except skills, which drop to 4 (say, several experienced analysts were replaced by untrained hires):

| Quarter | Skills | Empowerment | Creativity | Growth |
| --- | --- | --- | --- | --- |
| 0 | 4.0 | 5.0 | 5.0 | 5.0 |
| 1 | 4.0 | 4.4 | 5.0 | 5.0 |
| 2 | 4.0 | 3.8 | 4.6 | 5.0 |
| 3 | 4.0 | 3.2 | 3.9 | 4.8 |
| 4 | 3.9 | 2.6 | 2.8 | 4.1 |
| 5 | 3.4 | 1.9 | 1.4 | 2.8 |
| 6 | 2.1 | 0.9 | 0.0 | 0.7 |

**Scenario B — the same-sized push up.** Skills rise to 6 instead (say, a real training budget and a mentoring scheme):

| Quarter | Skills | Empowerment | Creativity | Growth |
| --- | --- | --- | --- | --- |
| 0 | 6.0 | 5.0 | 5.0 | 5.0 |
| 1 | 6.0 | 5.6 | 5.0 | 5.0 |
| 2 | 6.0 | 6.2 | 5.4 | 5.0 |
| 3 | 6.0 | 6.8 | 6.1 | 5.2 |
| 4 | 6.1 | 7.4 | 7.2 | 5.9 |
| 5 | 6.6 | 8.1 | 8.6 | 7.2 |
| 6 | 7.9 | 9.1 | 10.0 | 9.3 |

What to notice:

1. **Nothing much happens at first.** For two or three quarters the change creeps around the loop. This is why SOC decline (or improvement) is so easy to miss — and why management often blames the wrong recent event.
2. **Then it accelerates.** Once the change has gone fully round the loop once, every factor is pushing the next one, and the numbers move faster each quarter.
3. **The direction is set by the first push.** A one-point difference at the start produces opposite outcomes 18 months later.

Real SOCs are not this mechanical — people leave, managers intervene, other factors (automation, efficiency, metrics — covered on the next pages) push in too. But the toy shows why the model says: **know these four factors and keep them under control**, and act early, while the change is still small.

### The classic vicious cycle: cheap, untrained hiring { #vicious-cycle }

The researchers gave a concrete example of how a vicious cycle starts, and it is worth walking through because it is so common:

1. **Budget pressure** → management hires **entry-level, under-trained** analysts.
2. **Low skills** → managers don't trust them → **low empowerment** (no blocking rights, no rule-writing, strict playbooks only).
3. **Low empowerment** → no room to try anything new → **low creativity**.
4. **Low creativity** → same tasks every day → **no growth**.
5. **No growth** → **skills stay low** → which justifies keeping empowerment low → round again.
6. Eventually analysts feel they are **accomplishing nothing**; the repetition exhausts them → **burnout** → they leave → management hires more cheap, untrained analysts → step 1.

The cruel part is that each management decision in that chain is **locally reasonable**. Not giving blocking rights to someone who isn't trained yet is sensible. The problem only appears when you see the loop as a whole — which is the main reason to have the model.

How you break it is the subject of the next page, but the outline follows from the loop: invest deliberately in **skills**, grant **empowerment in stages** as skills are shown, protect time for **creative work** (automation, new detections, hunting), and make **growth** visible.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The core diagnosis has aged well. Bad stress from **lack of control**, the **turnover snowball**, and the four-factor **skills → empowerment → creativity → growth** loop still describe why SOC teams decline or thrive. Recent large surveys keep finding the same picture: the 2025 ISC2 Cybersecurity Workforce Study (about 16,000 respondents) found **48%** of professionals exhausted from keeping up with threats and new technology and **47%** often overwhelmed by workload, and a 2025 Sophos survey of 5,000 IT and security professionals found **76%** reporting fatigue or burnout at least occasionally in the previous year. The tools have changed; the human loop hasn't.

!!! info "[Changed] What has changed"
    - **Burnout has a formal definition.** WHO's ICD-11 (in effect since 2022) defines burn-out as an occupational phenomenon with three dimensions — exhaustion, mental distance/cynicism and reduced efficacy — which gives teams and managers shared language that isn't a medical diagnosis.
    - **Psychosocial risk is now a legal duty in Australia.** The Commonwealth Work Health and Safety regulations were amended (in force from April 2023) so that persons conducting a business must manage **psychosocial hazards** — including excessive job demands, low job control, poor support and poor organisational change management — like any other workplace hazard. Comcare regulates this for Commonwealth workplaces. Several items in the stressor inventory above (low control, chronic overload) are exactly these hazards.
    - **Budget and headcount pressure.** The 2025 ISC2 study also reported cybersecurity layoffs at about a quarter of organisations, budget cuts at about a third and hiring freezes at nearly 40%, with "skills over headcount" as the new emphasis — fewer people expected to do more, which is the snowball's fuel.
    - **AI is changing what "repetitive" means.** Vendors now ship AI triage agents and copilots that summarise alerts, enrich them and propose verdicts. Done well, that removes the mindless part of Tier 1 work — a direct lift to creativity and growth. Done badly, it turns analysts into reviewers of machine verdicts, removes the entry-level work through which juniors used to build **skills**, and adds a new bad stressor: being accountable for decisions you can't see inside.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't treat burnout as a personal resilience problem only.** Yoga sessions and pizza do not fix a 900-alert-a-day rule. The research says it is a **management and system** problem; fix the work first.
    - **Don't read falling "minutes per alert" as rising productivity** without checking evidence quality and reopen rates.
    - **Don't monitor individuals for "burnout signals".** Use team-level data and conversation; individual surveillance is itself a stressor and a likely privacy and workplace-relations problem.
    - **Don't freeze juniors out of real work because AI does Tier 1.** Without a deliberate path to build skills (shadowing, reviewed investigations, purple-team exercises), you recreate the cheap-hiring vicious cycle with a machine in the middle.
    - **Don't diagnose.** If a colleague seems seriously unwell, the right step is a private, supportive conversation and pointing to the organisation's support services, not an amateur assessment.

## Practice questions { #quiz }

### Question 1

Your manager shows a dashboard: median minutes per alert fell from 9 to 4 over a year and "alerts closed per analyst" doubled. They call it a productivity success. What else would you check, and why might it be a warning sign instead?

??? success "Answer and explanation"
    Check **quality and sustainability** measures alongside speed: the share of cases closed with no query or evidence attached, the reopen rate (or cases later found to be real incidents), alerts per analyst per shift (load), overtime, and leavers. If load rose and time per alert fell while evidence and reopen rates got worse, analysts are **skimming to survive** — a sign of overload heading towards burnout, and a direct risk of missed intrusions. "Closed per hour" measured alone is a toxic metric: it rewards exactly the behaviour that lets a real alert slip through. The right next step is to look at team-level trends and talk to the analysts, not to rank individuals.

### Question 2

Explain, using the definition of stress as a *perceived* gap between a situation and your resources, two different ways to reduce bad stress for an analyst who dreads ransomware alerts on night shift. Give one concrete action for each.

??? success "Answer and explanation"
    Because stress is the **perceived** mismatch between the situation and the resources to handle it, you can shrink the gap from either side.

    **Change the situation:** reduce how often or how badly the stressor happens — e.g. pre-approve automatic EDR isolation for high-confidence ransomware detections so the analyst isn't facing the decision alone, or tune out the noisy pseudo-ransomware rules so the real ones stand out.

    **Change the resources (and so the perception of control):** e.g. run a tabletop exercise of the 02:00 ransomware scenario, give the analyst the authority to isolate a host without waking a manager, and write a one-page playbook with the escalation contacts. The same alert then feels like a **challenge they can handle** (good stress) rather than a threat they can't control (bad stress).

### Question 3

A colleague says: "The human capital model is a positive feedback loop, so it's a good thing — positive means improvement." Correct them, and use the cheap-hiring example to show why the distinction matters.

??? success "Answer and explanation"
    "Positive feedback" is the **control-theory** meaning: a change in one part produces more of the same change, so the loop **amplifies** disturbances in **either** direction — like a ball balanced on a hilltop, or a microphone squealing near its speaker. It is the opposite of a stable negative-feedback loop (a ball in a bowl, a thermostat).

    That's why the direction of the first push matters so much. Hiring under-trained analysts lowers **skills**; managers then withhold **empowerment**; without empowerment there is no **creativity**; without creativity no **growth**; without growth skills stay low — and each turn of the loop makes it worse until analysts burn out and leave, prompting more cheap hiring. The same loop, pushed the other way by training and staged trust, would accelerate improvement. So "positive feedback" here means "unstable and self-reinforcing", not "good".

## Related { #related }

- [Quality & Case Review](../quality-review/index.md) — the documentation standard that silently dies under overload
- [Alert Triage](../alert-triage/index.md) — why exhausted triage misses the one alert that matters
- [Perception & Memory](../analyst-cognition/index.md) — how fatigue and pressure feed premature closure
- [Structured Analysis](../structured-analysis/index.md) — decomposing and externalising a problem
- [Log Pipeline & SIEM](../log-pipeline/index.md) — knowing your data flow, the first step to fixing it
