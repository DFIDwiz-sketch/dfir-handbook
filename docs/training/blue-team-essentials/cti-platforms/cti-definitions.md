---
title: "What Cyber Threat Intelligence Is — Intelligence, Threat and CTI Defined, Intent, Capability and Opportunity, and Good vs Bad CTI"
tags:
  - training
  - blue-team
  - soc
  - threat-intel
  - cti
---

# What Cyber Threat Intelligence Is — Intelligence, Threat and CTI Defined, Intent, Capability and Opportunity, and Good vs Bad CTI { #cti-definitions }

!!! abstract "What this page covers"
    Before looking at threat intelligence **platforms**, we need to agree on what threat intelligence **is** — because many SOCs buy a "threat intel feed", receive a list of bad IP addresses, and wonder why their alerts on it are useless. This page builds the definition in three nested rings: **intelligence** (outside information, analysed against a requirement, producing an assessment that changes a decision — shown with the weather and traffic reports and a worked SOC requirement), **threat** (an actor with the **intent**, the **capability** and the **opportunity** to harm you — scored in a worked threat matrix for an invented company, showing why opportunity is the part defenders control), and **cyber threat intelligence** (how adversaries use the cyber domain to reach their goals — and the difference between CTI *operations* and CTI *analysis*). It then turns to the practical question every analyst meets: what separates **good CTI from bad CTI**. A context-free indicator and a context-rich report on the same campaign are compared side by side, mapped to ATT&CK, and used to triage the same SIEM alert twice — once blind, once informed — including the scheduled-task event (4698) and a KQL hunt the context makes possible. The rule of thumb: **an indicator is an observable plus context**, and a platform with no place for that context is just an observable aggregator. The 2026 view covers what still holds, the CTI capability maturity model, market consolidation, AI in CTI work, and the traps to avoid.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The company (Corvel), campaign and malware names, hostnames, usernames, domains (all under `.example`, written defanged where they are indicators), IP addresses (documentation and private ranges), hashes, scores, times and counts are invented for illustration. Published definitions by practitioners and authors are described in our own words.

## The 8 key points { #key-points }

1. **Cyber threat intelligence (CTI) is not just a list of bad domains and IP addresses.** It is analysed threat information that gives defenders a strategic and tactical **advantage** over the adversary — helping decide where to spend limited defensive effort. "Offence informs defence": what attackers do should shape how we prepare.
2. The concept nests in three rings: **intelligence** ⊃ **threat intelligence** ⊃ **cyber threat intelligence**. Each ring adds one restriction.
3. **Intelligence** = taking in outside information from several sources, **analysing** it **against a requirement**, and producing an **assessment** that affects a **decision**. A weather report (do I need a coat?) and a traffic report (when must I leave?) are everyday intelligence.
4. **Threat** = an actor with **intent** (the desire to target you), **capability** (the means — tools, malware, skills) and **opportunity** (an opening — a vulnerability in software, hardware, configuration or people). Remove any one and there is no real threat. Defenders rarely change intent or capability, but they **can remove opportunity**.
5. **Threat intelligence** = intelligence about adversaries: their capabilities, motivations and goals. **Cyber threat intelligence** = how adversaries use the **cyber domain** to accomplish those goals — their tactics, techniques and procedures (TTPs).
6. Common themes across definitions: **human analysis** is required; the product identifies the **TTPs and goals** of the threat actor; and the **output drives decisions** in a form suited to its audience.
7. **Bad CTI has no context** ("this domain was linked to a Trojan campaign in June"). **Good CTI has context**: who sent what, when, how it was delivered, what it does when it runs, how it persists and communicates, mapped to ATT&CK, with hashes, confidence and handling. **An indicator = an observable + context.**
8. When you record intelligence, include as much detail as you would want to see when the alert fires at 3 a.m. A threat intelligence platform without a **description** for each indicator isn't really a TIP — it's an **observable aggregator**.

## Why this matters in a SOC { #why }

Picture the most common threat-intel alert in the world: *"Host 10.20.4.112 communicated with known-bad IP 203.0.113.45 (threat feed: GenericBlocklist)."* The analyst asks the obvious questions — bad *why*? Since when? Bad for everyone, or a shared hosting address that also serves a hundred legitimate sites? Is this C2, a phishing page, a scanner? The feed doesn't say. So the analyst either closes the alert on a hunch or spends twenty minutes reconstructing context that someone, somewhere, already had and threw away.

That is the difference this page is about. The SOC is the biggest **consumer** of threat intelligence — matched in the SIEM and IDS, used in triage, enrichment and hunting — and also a big **producer**, because every closed case teaches something about who attacks *this* organisation and how (the previous section ended on exactly that point). Knowing what good intelligence looks like lets you demand it from feeds and vendors, record it properly in your own platform, and use it to decide quickly instead of guessing.

## Three nested rings { #rings }

A helpful picture, popularised by a well-known book on intelligence-driven incident response, is three nested circles:

```text
+-----------------------------------------------------------------+
|  Intelligence                                                   |
|  outside information -> analysed against a requirement ->      |
|  assessment that affects a decision                             |
|   +---------------------------------------------------------+   |
|   |  Threat intelligence                                    |   |
|   |  ... about adversaries: capabilities, motives, goals    |   |
|   |   +-------------------------------------------------+   |   |
|   |   |  Cyber threat intelligence                      |   |   |
|   |   |  ... about how adversaries use the cyber domain |   |   |
|   |   |  to reach those goals (TTPs, infrastructure)    |   |   |
|   |   +-------------------------------------------------+   |   |
|   +---------------------------------------------------------+   |
+-----------------------------------------------------------------+
```

Read from the outside in: everything inside the big circle is **intelligence** in general; the middle circle narrows it to intelligence about **threats**; the inner circle narrows it again to threats acting **through computers and networks**. Each ring inherits the rules of the ring around it — so CTI must still be analysed, tied to a requirement and useful for a decision.

## Intelligence: analysed, against a requirement, for a decision { #intelligence }

A compact way to define intelligence: **collect outside information from several sources, analyse it against existing requirements, and produce an assessment that affects decision-making.** Three ingredients matter:

- **Analysis** — someone (or something) has turned raw data into meaning. A spreadsheet of temperatures is data; "it will rain heavily after 15:00" is analysis.
- **A requirement** — a question someone actually needs answered. Without one, a team just collects.
- **A decision** — the product changes what someone does. If nobody's choices change, it was interesting, not intelligence.

The everyday examples make it obvious. A **weather report** takes measurements from many stations, analyses them against your requirement ("Do I need a coat today?") and gives an assessment ("70% chance of rain after 15:00") that drives a decision (take the coat). A **traffic report** takes sensor and incident data against the requirement "How long will it take me to get to work?" and leads you to leave earlier or take another route.

Another well-known definition, from a CTI practitioner, comes at it more academically: intelligence is the collecting and processing of information about threats and their agents that an organisation needs for its policy and security — and CTI is simply the **application of intelligence principles and tradecraft to information security**. The wording differs; the three ingredients stay the same.

### Worked example: from data to intelligence in a SOC { #data-to-intel }

Corvel, an invented logistics and payments company, has a standing requirement from its CISO:

```text
PIR-03  Which criminal groups are currently getting into companies like ours
        (APAC logistics / payments, 2,000 staff, Microsoft 365, internet-facing VPN),
        how do they get in, and what should the SOC detect or block first?
        Consumer: SOC lead, IT security architect.  Review: monthly.
```

Line by line: **PIR** stands for *priority intelligence requirement* — a numbered, written question; the scope (sector, size, technology) keeps collection focused; "how do they get in" and "what should the SOC detect or block first" make the answer **actionable**; **consumer** names who decides; **review** says how often it is re-answered.

Now the same raw material at three stages:

| Stage | Example | Why it is (not yet) intelligence |
| --- | --- | --- |
| **Data** | 412 IP addresses, 96 domains and 38 hashes from four feeds this week | Unanalysed; no link to PIR-03; nobody can act on 546 values |
| **Information** | 31 of those domains belong to a phishing campaign using fake supplier invoices with macro documents; it hit two logistics firms in the region | Processed and related, but still no assessment for Corvel |
| **Intelligence** | "The invoice campaign is *likely* (moderate confidence) to target Corvel's finance team within weeks: same sector, same region, and our finance group is exempt from macro blocking. Recommend removing the exemption and deploying detection for Office spawning script interpreters. Indicators attached with 30-day expiry." | Analysed against PIR-03, judged for *this* organisation, with confidence and a decision |

Only the last row answers the requirement — and notice that it contains the indicators *and* the context.

## Threat: intent, capability and opportunity { #threat }

What turns "an attacker exists" into "a threat **to us**"? A widely used definition, from an industrial-security practitioner, says a threat is the **combination of intent, capability and opportunity**:

- **Intent** — the actor's desire to target *your* organisation (or organisations like yours). Financial criminals want anyone who pays; an espionage group wants the specific data you hold; a hacktivist wants a cause-related target.
- **Capability** — the means to act: malware, exploits, infrastructure, skills, money, time.
- **Opportunity** — the opening they need: a vulnerability in software or hardware, a misconfiguration, an exposed service, a person who can be tricked.

If any element is missing, the adversary either **can't** attack successfully or has **no reason** to. Using this, the same practitioner describes threat intelligence as the process and product of turning raw data into information that **meets a requirement** about adversaries that have the intent, opportunity and capability to do harm — the same "analysed, against a requirement" idea as before.

An analogy: a burglar (intent — wants to steal), with lock-picking tools and skill (capability), and your back door left unlocked (opportunity). You can't change the burglar's wishes or confiscate his tools, but you can lock the door. Back to cyber: **opportunity is the element defenders control most** — patching, configuration, MFA, training and segmentation all remove openings.

### Worked example: a threat matrix for Corvel { #threat-matrix }

Corvel's intelligence analyst scores four actor types from 0 (absent) to 3 (strong) on each element, using the sector reporting and Corvel's own exposure:

| Actor (invented label) | Intent | Capability | Opportunity at Corvel | Assessment |
| --- | --- | --- | --- | --- |
| **Ransomware affiliate group "Copper Lantern"** | 2 — opportunistic, financial; hits logistics often | 3 — buys access, uses common remote tools, encrypts virtual servers | 3 — VPN appliance two versions behind, a public exploit exists (T1190) | **High** — all three present |
| **Invoice-fraud phishing crew** | 3 — targets finance teams in the region | 2 — macro documents, look-alike domains | 2 — finance group exempt from macro blocking (T1566.001) | **High** |
| **Hacktivist group** | 1 — Corvel isn't tied to their cause | 1 — web defacement, small DDoS | 2 — marketing site on an unpatched content system | **Low** — weak intent |
| **State espionage group interested in defence supply chains** | 0 — Corvel has no defence contracts | 3 — custom tools, zero-days | 1 — normal exposure | **Negligible now** — no intent; review if Corvel wins a defence contract |

Reading it: the two **High** rows are where the SOC's detections, the patching backlog and the next awareness campaign should go. Notice the cheapest move in the whole table: **patching the VPN and removing the macro exemption reduce opportunity from 3 and 2 to 0 or 1**, which drops both top threats sharply — Corvel can't touch the ransomware group's intent or skill. The state group shows why intent matters: enormous capability, but no reason to come — until the business changes, which is why the matrix has a review trigger.

**[Caution]** Scores like these are judgements, not measurements. Write down the evidence for each score and the date, and re-score when the evidence changes (a new exploit for the VPN, a new contract, a sector campaign).

## Cyber threat intelligence { #cti }

Add the cyber domain and you arrive at the inner ring. A clean way to say it: **threat intelligence is the analysis of adversaries — their capabilities, motivations and goals — and cyber threat intelligence is the analysis of how adversaries use the cyber domain to accomplish their goals.** "Cyber" here simply means relating to computers, information technology and networks.

A co-author of the original cyber kill chain paper adds a useful split:

- **CTI operations** — the actions taken in cyberspace to compromise, or to defend, information and capabilities (what attackers and defenders actually do).
- **CTI analysis** — the study of those actions and of the actors, tools and techniques behind them, **in order to support operations**.
- The **CTI domain** is the union of the two.

For a SOC this is a practical reminder: the analysis exists **to support operations** — detections, triage, hunting, response — not to produce reports for their own sake.

Across all the definitions, the same themes keep appearing:

1. **Human analysis is required.** A feed can deliver data; turning it into an assessment needs judgement.
2. The product identifies the **TTPs and goals** of the threat actor — how they work and what they want — not just their current infrastructure.
3. The **output drives decisions** — formatted for its audience (a detection engineer needs a rule and test data; an executive needs a risk statement) and produced against stated requirements.

**[Supplement]** Those audiences are the **three levels** of intelligence — tactical, operational and strategic — and producing intelligence follows the **intelligence cycle**; both are covered in the mental-models section of the analysis part of this track.

## Good vs bad CTI: an indicator is an observable plus context { #good-vs-bad }

Here is the practical heart of this page. Have you ever received a threat-intel match alert and wondered "what am I supposed to do with this?" Almost always the cause is the same: you were given a **list of bad things** with no explanation of **why** they were marked bad.

Indicators in reports are usually **defanged** — written so they can't be clicked or resolved by accident: `hxxp` instead of `http`, `[.]` instead of `.`, `[@]` instead of `@`. (Defanging is covered properly on the next page; just read `[.]` as a dot.)

| Poor CTI — no context | Good CTI — with context |
| --- | --- |
| The indicator `hxxp://cdn-sync-updates[.]example` was associated with a *LanternLoader* campaign in October 2026. | On 2026-11-18 a spoofed sender `billing[@]supplier-payments[.]example` sent invoice-themed emails with a link to `hxxp://docs-invoice-portal[.]example/inv/88231.docm` (SHA-256 `C41E7B09…2D70`) — **T1566.002**. The document is detected by several engines as *LanternLoader*. When the user opens it and enables macros (**T1204.002**, **T1059.005**), it downloads `synchelper.exe` (SHA-256 `5B90D1E4…A3C8`), creates a scheduled task named `SyncHelperTask` that runs every 30 minutes (**T1053.005**) and beacons over HTTPS on port 443 to `hxxps://cdn-sync-updates[.]example/api/v2/ping` (**T1071.001**). Confidence: high (seen in two incidents at sector peers). First seen 2026-11-18, last seen 2026-11-29. Valid until 2026-12-29. TLP:AMBER. Recommended: block the domains, hunt for the task name and the parent–child process pattern. |

The left column gives you an **observable** — a value you can match on. The right column gives you the **context** — the supporting data that explains it. Together they make an **indicator** you can act on.

### Worked example: the same alert, triaged twice { #triage-twice }

The SIEM raises: *Threat intel match — `CORV-LT-0988` (10.20.6.41) resolved `cdn-sync-updates.example`*.

**With only the poor CTI**, the analyst knows the domain was "associated with a campaign". Is it C2? A download site? Is a single DNS lookup bad, or could a browser prefetch have done it? There is nothing to check next, so the realistic outcomes are an unjustified close or a slow, blind investigation.

**With the good CTI**, the context tells the analyst exactly what to verify — this domain is **C2**, contacted every 30 minutes by `synchelper.exe`, which is launched by a scheduled task called `SyncHelperTask`, after a macro document from an invoice email. Each of those is a check:

1. **Is there a beacon?** Look at the DNS and proxy logs for the host: one lookup, or a lookup roughly every 30 minutes?
2. **Is the scheduled task there?** Search for task-creation events.
3. **Which process made the connection?** Sysmon network events (event 3) or EDR telemetry for `synchelper.exe`.
4. **Did the delivery happen?** Mail logs for the sender or subject; process events for Word starting a script interpreter.

For step 2, the relevant Windows event is **4698** (*A scheduled task was created*). It is written to the Security log when "Audit Other Object Access Events" is enabled, and it records who created the task, the task name and the full task definition in XML (what it runs and when). Attackers care because scheduled tasks are one of the most common ways to **survive a reboot** (persistence, T1053.005) and to run code as SYSTEM — so a 4698 for an unfamiliar task, especially one running from a user's profile folder, is a strong lead. A KQL search over the Windows Security data:

```text
event.code : "4698" and winlog.event_data.TaskName : *SyncHelper*
```

Token by token: `event.code : "4698"` keeps only task-creation events; `and` requires the next condition as well; `winlog.event_data.TaskName : *SyncHelper*` matches any task name containing `SyncHelper` (the `*` wildcards allow the leading backslash and any suffix). A result:

```text
@timestamp               host.name     winlog.event_data.SubjectUserName  winlog.event_data.TaskName
2026-12-02 14:07:53.118  CORV-LT-0988  p.mendes                           \SyncHelperTask
```

And the task definition inside that event (simplified):

```xml
<Triggers><TimeTrigger><Repetition><Interval>PT30M</Interval></Repetition></TimeTrigger></Triggers>
<Actions><Exec><Command>C:\Users\p.mendes\AppData\Roaming\SyncHelper\synchelper.exe</Command></Exec></Actions>
```

`PT30M` is an ISO 8601 duration — **every 30 minutes**, exactly the beacon interval in the report; `Command` points to an executable in the user's roaming profile, a classic place for user-level malware. The DNS log then shows lookups for the C2 domain every 30 minutes since 14:08. Three checks, three confirmations, and a decision (isolate the laptop, open a case from the phishing template) in under ten minutes — because the intelligence came with its context.

Without context, the same analyst would never have known to look for a scheduled task at all.

### What "context" should include { #context-fields }

When you record an indicator — in a TIP, a case or a report — include as much detail as you would want to see yourself:

| Context field | Question it answers | Example from above |
| --- | --- | --- |
| **Description** | Why is this bad, in a sentence or two? | HTTPS C2 for LanternLoader, contacted every 30 min |
| **Role / kill-chain phase / ATT&CK** | How is it used in the attack? | Command and control — T1071.001 |
| **First seen / last seen** | Is it still active? | 2026-11-18 / 2026-11-29 |
| **Valid until** | When should we stop matching on it? | 2026-12-29 |
| **Source and confidence** | Who says so, and how sure are they? | Two peer incidents; high |
| **Sightings** | Has it been seen *here*? | Yes — `CORV-LT-0988`, 2026-12-02 |
| **Related observables** | What else travels with it? | Sender, document hash, payload hash, task name |
| **Handling** | Who may see it, what may we do? | TLP:AMBER, PAP:AMBER |
| **Recommended action** | What should the SOC do on a match? | Block; hunt task name and Office → script process pattern |

**[Supplement]** This is why practitioners say that if a threat intelligence platform **has no description attribute for its indicators, it isn't really a TIP — it's an observable aggregator**. Threat intelligence can't be just a list of atomic observables: at best that wastes analysts' time, at worst it is worthless (or harmful, when stale values block legitimate services). The next page looks at what a real TIP must store and do.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The definitions on this page are still the standard ones: intelligence must be analysed against a requirement and support a decision; a threat needs intent, capability and opportunity; CTI is about how adversaries use the cyber domain to reach their goals; and context-free indicator lists are still the most common complaint about threat-intel feeds. "An indicator is an observable plus context" remains good practice, and machine-readable formats such as STIX 2.1 have fields for exactly that context (description, kill-chain phases, validity period, confidence).

!!! info "[Changed] What has changed"
    - **CTI programmes now have a maturity model.** The **Cyber Threat Intelligence Capability Maturity Model (CTI-CMM)**, released in August 2024 by a volunteer group of practitioners from many companies, describes ten domains aligned with the C2M2 cybersecurity maturity model and ties CTI to the business functions it serves. It is a free, vendor-neutral way to check whether your "intelligence" is driven by requirements or just by feeds.
    - **The vendor market consolidated.** Large platforms now bundle intelligence with other products — for example Google combined Mandiant's intelligence and VirusTotal into Google Threat Intelligence (2024), and Mastercard acquired Recorded Future (completed December 2024). Many SOCs now receive CTI inside their SIEM, XDR or email-security console rather than as a separate feed — convenient, but check whether the context comes with it.
    - **AI is part of CTI work.** Language models are used to summarise reports, extract indicators and ATT&CK techniques, and draft context. They speed up processing but also produce invented details, wrong technique mappings and mixed-up actor names; every extracted indicator and mapping must be checked against the source.
    - **Attackers rotate faster.** Short-lived infrastructure and AI-assisted lure and tool generation make atomic indicators (hashes, domains) spoil quickly — which raises the value of context about behaviour (the scheduled task, the parent–child process pattern) over the values themselves.
    - **Sharing labels and IDs changed.** TLP 2.0 replaced TLP:WHITE with TLP:CLEAR and added TLP:AMBER+STRICT. ATT&CK v19 (April 2026) split the old Defense Evasion tactic into Stealth and Defense Impairment, and v20 (October 2026) added further techniques; the IDs used on this page (T1566, T1204, T1059, T1053.005, T1071.001, T1190) are unchanged, but state the ATT&CK version in any product you share.
    - **National sharing programmes matter.** In Australia, ASD's ACSC shares machine-readable intelligence with partners through its Cyber Threat Intelligence Sharing (CTIS) platform; in the US, CISA publishes joint advisories that include TTPs mapped to ATT&CK as well as indicators.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't buy or load feeds without context and expiry.** Context-free, never-expiring indicators end up blocking shared hosting, CDNs and re-registered domains, and train analysts to ignore threat-intel alerts.
    - **Don't treat "known bad" as a verdict.** A match means "check this", not "confirmed compromise". Use the context to decide what to verify.
    - **Don't confuse capability with threat.** A highly capable group with no intent toward you is not your top priority; an average group with intent and an open door is.
    - **Don't forget opportunity is yours to shrink.** Intelligence that ends in "monitor closely" when the real answer is "patch the VPN" has missed the point.
    - **Don't let AI write context you haven't checked.** An invented ATT&CK mapping or a wrong attribution, pasted into a TIP, spreads to every consumer of it.

## Practice questions { #quiz }

### Question 1

Your manager says: "We have threat intelligence — we subscribe to three IP blocklists." Using the definition of intelligence, explain what is missing, and give one example of what real intelligence for your SOC would look like.

??? success "Answer and explanation"
    The blocklists are **data** (at best information): nobody has **analysed** them **against a requirement** of the organisation, and they don't produce an **assessment that affects a decision**. There's no answer to "bad why, since when, how used, how confident, relevant to us?". Real intelligence starts from a question — for example, "Which groups are getting into companies like ours, how, and what should we block or detect first?" — and ends in an assessment for *this* organisation: "Ransomware affiliates are exploiting our VPN model; ours is unpatched; likelihood high; patch within 48 hours and deploy these detections; indicators attached with 30-day expiry." The feeds can be one input to that analysis; they are not the intelligence.

### Question 2

Score these three for intent, capability and opportunity and say which is the bigger threat to a regional hospital: (a) a nation-state group with advanced zero-day exploits that targets foreign ministries; (b) a ransomware group that regularly attacks healthcare and is exploiting a remote-access product the hospital runs, unpatched. What one action changes the picture most?

??? success "Answer and explanation"
    **(a)** Intent low (the hospital isn't its target set), capability very high, opportunity normal → low threat **to this hospital** today. **(b)** Intent high (healthcare pays and is targeted repeatedly), capability adequate, opportunity high (an unpatched, exposed remote-access product) → high threat. So (b) is the bigger threat despite lower capability. The action that changes the picture most is **removing the opportunity**: patch or take the remote-access product offline (and add MFA and monitoring). Defenders can rarely change intent or capability, but they can close the door.

### Question 3

A colleague adds this to your TIP: "`198.51.100.77` — malicious." Rewrite it as good CTI by listing the context fields you would add, and explain what the SOC can do with your version that it couldn't do with the original.

??? success "Answer and explanation"
    Add: a **description** (e.g. "Cobalt-Strike-style HTTPS C2 used by the invoice-fraud crew after macro delivery"); **role / ATT&CK** (command and control, T1071.001); **first seen / last seen**; **valid until** (e.g. 30 days); **source and confidence** (which report or incident, how sure); **sightings** (seen here? which hosts, when); **related observables** (domains that resolved to it, payload hashes, beacon interval, user-agent); **handling** (TLP/PAP); **recommended action** (block at the proxy; hunt for the beacon pattern and the parent process). With that, a match can be **triaged** (is this the beacon pattern or a one-off connection to a shared host?), **expanded** (hunt related observables and behaviours), **prioritised** (confidence and recency) and **retired** on time (expiry) — none of which is possible with "malicious".

## Related { #related }

- [Threat Intelligence Platforms — section overview](index.md)
- [Threat intelligence levels, the intelligence cycle and F3EAD](../mental-models/threat-intel-cycles.md) — tactical, operational and strategic intelligence and how it is produced
- [Pyramid of Pain and ATT&CK](../mental-models/pyramid-attack-summary.md) — why behaviour outlasts indicators; IOCs vs IOAs
- [Analysis OPSEC, TLP and PAP](../analysis-opsec/opsec-tlp-pap.md) — handling and acting on shared intelligence
- [TheHive](../incident-management/thehive.md) — observables, IOC and sighted flags, and closures as intelligence about yourself
- [Persistence techniques](../../../adversary/persistence.md) — scheduled tasks and other ways attackers survive reboots
- [Threat intelligence](../../../threat-intel/index.md) — actor profiles on this site
