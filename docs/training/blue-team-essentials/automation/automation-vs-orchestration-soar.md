---
title: "Automation, Orchestration and SOAR — Where Automation Fits the Human Capital Loop, Automation vs Orchestration, Deciding Whether to Automate, What SOAR Is, Choosing a Platform, and the Use-Case Categories"
tags:
  - training
  - blue-team
  - soc
  - automation
  - soar
  - soc-operations
---

# Automation, Orchestration and SOAR — Where Automation Fits the Human Capital Loop, Automation vs Orchestration, Deciding Whether to Automate, What SOAR Is, Choosing a Platform, and the Use-Case Categories { #automation-vs-orchestration-soar }

!!! abstract "What this page covers"
    The alert tuning section ended with "remove what you can, then automate the rest." This page starts the automation section by giving that sentence a precise meaning. It places automation back in the **SOC human capital loop** (why reflection time turns into automation, and automation into time for creativity). It separates **automation** (one task done with little or no human touch) from **orchestration** (several automated systems coordinated to finish a larger process), with a worked example of each. It gives a three-question test for **whether** a task should be automated at all — and why "am I sure?" really means "do I know every input and output, and do I check for bad ones?" — with a decision table for real SOC tasks and the input checks a blocking action needs. It explains what a **SOAR** (Security Orchestration, Automation and Response) platform really is under the GUI, walks a complete **playbook** for a downloaded executable step by step with the data each step produces, and shows where the human approval gate belongs. It lists the **criteria for choosing a platform** with a weighted scorecard, and finishes with the **use-case categories** (enrichment and enumeration, response actions, alert and case management) that the next page explores in depth. The 2026 view covers SOAR being absorbed into SIEM/XDR platforms and AI agents.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, domains, IPs, hashes, product names in the scorecard, timings and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. In the SOC human capital loop, **automation is the step that turns reflection into operational efficiency**: analysts with time to think about their work automate the boring parts, which frees more time for creativity and growth. A SOC with no time to reflect never automates and slides into the vicious cycle.
2. **Automation** = one task reduced to minimal or zero human interaction (look up an IP's reputation). **Orchestration** = several automated systems arranged and coordinated to complete a multi-step process (take confirmed-bad IPs, record them in the threat intel platform, push firewall blocks, notify the firewall team).
3. Before automating, ask: **Would a human do this measurably better? Could something go wrong without a human (unexpected blocks, OPSEC leaks)? Am I sure — do I know every possible input and output, and do I check for errors and unexpected input?**
4. Automation does the wrong thing **as fast and as efficiently** as the right thing. A false-positive detection feeding an automatic block, or automatic submission of a sample to a public service, can cause an outage or tip off an attacker.
5. **Human in the loop does not mean manual.** You can automate everything around a decision and keep only the decision — one "approve" click — with a person.
6. A **SOAR** platform is, at heart, **pre-built API integration code plus a GUI to run and chain it**. Each chain of steps is a **playbook** (or runbook). Nothing in it is magic; mature teams were doing the same with scripts before the product category existed.
7. Choose a platform on **input/parsing and integrations, output formats and integrations, the playbook editor and code options, how it handles human-in-the-loop steps (approvals, risky actions, errors), scaling architecture and cost, and the strength of its community and support**. Integration coverage matters most.
8. Most SOAR use cases fall into three groups: **enumeration and enrichment** (from internal tools, external data, or lookups the platform does itself), **response** (blocking, sample gathering, cleanup), and **alert and case management** (moving and formatting data so analysts don't copy and paste).

## Why this matters in a SOC { #why }

Every SOC hits the point where tuning alone can't keep up: the noise is down, the remaining alerts are real enough to look at, and each one still takes ten minutes of copying an IP into five browser tabs. Automation is the obvious answer, and vendors will happily sell it. But automation is also the one SOC tool that can turn a single bad detection into a company-wide outage in seconds, or quietly tell an attacker that you've found their malware.

So two skills matter equally. The first is **seeing the work clearly enough to automate it**: splitting a process into single tasks, knowing which are safe to run unattended, and wiring them together. The second is **judgement about where automation must stop**: which step needs a human decision, what inputs could break a playbook, and what the playbook does when an API is down. This page builds both. It also takes some of the mystery out of SOAR products, so you can evaluate them, or build the same thing yourself when there's no budget.

## Automation and the human capital model { #human-capital }

In the [SOC human capital model](../soc-life/burnout-human-capital.md#model), four factors — **skills, empowerment, creativity and growth** — feed each other in a loop. Around that loop sit three activities that keep it turning: **reflection** (stepping back to ask "why do we do it this way?"), **automation** (turning the answer into a tool), and **operational efficiency** (the time and accuracy the tool buys back).

Read the loop as a chain of cause and effect:

- **Automation increases time for creativity.** Every minute a script spends copying fields is a minute an analyst can spend thinking about an odd alert or writing a better rule.
- **It reduces repetitive action.** Repetition is where both boredom and mistakes live; a tired analyst mistypes a hash at 3 a.m., a script doesn't.
- **It improves operational efficiency**: faster, more consistent handling of the same alert volume.
- **It requires time to develop.** This is the catch. Somebody needs protected hours to write and test the automation. A SOC that is 100% busy triaging can never find those hours, so it never automates, so it stays 100% busy.
- **It directly feeds the virtuous cycle.** Time saved by automation can be spent on reflection, which finds the next thing to automate.

An analogy: a farmer who spends every daylight hour carrying water by bucket never has time to dig the irrigation channel that would save those hours. The channel only gets dug if someone deliberately takes a day off carrying buckets. In a SOC, that "day off" is protected engineering time, and giving it is a management decision ([automation preconditions](../soc-life/automation-metrics-issues.md#preconditions) covers how to make the case with a toil inventory and payback arithmetic).

## Automation vs orchestration { #automation-vs-orchestration }

The two words are often used interchangeably. They shouldn't be, because they carry different risks and need different design.

- **Automation**: setting up **a single task** to run with minimum human interaction. One input, one action, one output.
- **Orchestration**: the automated **arrangement, coordination and management** of several computer systems or software to complete a **multi-step process**. Several automated tasks, plus the logic deciding which runs when, what data passes between them, and what happens if one fails.

Think of a kitchen. A food processor that chops onions is automation: one job, done the same way every time. A head chef calling "two steaks, one salad, fire table six!" so that grill, salad station and pass finish at the same moment is orchestration. Each station may be automated, but the value is in the coordination — and so is the danger, because a mistake in the call goes to every station at once.

**Worked example — the same IP at Saltbush Freight, handled both ways.**

*Automation.* An analyst adds the IP `203.0.113.77` as an observable in a case. The case tool automatically sends it to a reputation service and writes the answer back into the case:

```text
[2026-11-18 09:14:02] observable added: ip 203.0.113.77 (by a.nguyen)
[2026-11-18 09:14:03] analyzer ip-reputation started
[2026-11-18 09:14:04] analyzer ip-reputation finished: score=92/100, tags=[c2, botnet], first_seen=2026-10-30
```

One task — "look up this IP" — done with zero clicks. The analyst still decides what to do with the answer. Nothing downstream happens on its own.

*Orchestration.* Saltbush's malware sandbox confirms that three samples were malicious and extracts the IPs they called back to. A playbook then runs a whole process:

| Step | System | What happens | Output passed on |
| --- | --- | --- | --- |
| 1 | Sandbox | Reports confirmed-malicious verdicts with contacted IPs | `203.0.113.77`, `198.51.100.23`, `192.0.2.140` + sample hashes |
| 2 | Playbook logic | Removes private, reserved and allowlisted addresses; de-duplicates | Same three IPs (all pass) |
| 3 | Threat intel platform | Creates indicators with source "internal sandbox", case ID, confidence, 90-day expiry | Indicator IDs |
| 4 | Firewall manager | Adds the IPs to the `soc-blocklist` address group, outbound deny | Change ID `FW-CHG-55120` |
| 5 | Email | Sends the firewall team a summary: what was blocked, why, which case, how to undo | Message ID |
| 6 | Case | Adds a note with every step's result and links | Case updated |

Each row is a small automation; the playbook is the orchestration. Notice the new questions orchestration raises that single-task automation doesn't: what if step 3 succeeds but step 4 fails (indicators claim an IP is blocked when it isn't)? What if step 2's allowlist is out of date? What if the sandbox is wrong? Those questions are the rest of this page.

## Should I use automation? { #should-i-automate }

Almost anything *can* be automated, fully or partly. The first question is whether it *should* be. Three questions sort it out.

1. **Would the task be done in a measurably better way if a human did it?** Copying an IP into a lookup tool — no, a human adds nothing. Deciding whether an executive's odd login is an attack — yes, judgement and context matter.
2. **Is there a risk of something going wrong if no human is involved?** The classic two: an **unexpected block** (blocking a business-critical service because of a false positive) and an **OPSEC failure** (automatically uploading a targeted sample to a public analysis site, where the attacker watches for their own files to appear — see [public IOC submission](../analysis-opsec/passive-osint-failures.md#failure-submission)).
3. **Am I sure?** In particular:
    - **Do you know every possible input and output?** What does the playbook get if the alert has no destination IP? Two? An IPv6 address? A domain instead of an IP? What does the lookup API return when it's rate-limited, down, or has never seen the value?
    - **Do you check for errors and unexpected input?** A script that assumes the field is always a valid public IP will one day receive `10.0.0.1`, `0.0.0.0`, an empty string, or your own DNS server, and act on it.

The core danger, in one line: **automation does the wrong thing as quickly and efficiently as it does the right thing.** A human who blocks one wrong IP notices; a playbook can block fifty before anyone looks.

But a "no" to full automation is not a "yes" to manual work. **If a human decision is needed, keep the decision with the human and automate everything around it.** The playbook gathers the evidence, prepares the block, and shows a single "approve / reject" prompt; when the analyst approves, the playbook carries out the action and records it. The human spends five seconds, not five minutes.

**Worked example — Saltbush's decision table.** The SOC lead runs six common tasks through the three questions:

| Task | Better by human? | Risk without human? | Inputs/outputs known and checked? | Decision |
| --- | --- | --- | --- | --- |
| Reputation lookup of an IP/domain/hash from an alert | No | Low (lookup only; use services that don't share queries publicly) | Yes — validate type, handle "not found" and timeouts | **Fully automate** |
| Pull user's department, manager and recent logins into the case | No | None | Yes | **Fully automate** |
| Collect netstat, DNS cache, processes from a host after an EDR malware alert | No | Low (read-only, little disturbance) | Mostly — host may be offline; retry and report | **Fully automate**, with failure notice |
| Submit an unknown file to an analysis sandbox | No | **Yes, if public** — sample may be targeted | Yes | Automate to a **private** sandbox; public submission needs approval |
| Block a domain on the web proxy | Partly — business impact needs judgement | **Yes** — false positive could block a business site | Partly | **Automate preparation + human approval**, then automate the push |
| Isolate a server from the network | Yes — context about the service | **High** — production outage | No — dependencies unknown | **Human decides and acts**; automation only gathers context |

### What "checking inputs" looks like for a blocking action { #input-checks }

Here's the kind of guard a playbook should run before it blocks an IP, written as pseudo-logic:

```text
function safe_to_block(ip):
    if not is_valid_ip(ip):                     return REJECT("not an IP address")
    if is_private(ip) or is_reserved(ip):       return REJECT("private/reserved range")   # 10/8, 172.16/12, 192.168/16, 127/8, 0.0.0.0 ...
    if ip in org_public_ranges:                 return REJECT("our own address space")
    if ip in critical_allowlist:                return REJECT("critical service")          # DNS resolvers, mail relays, update/CDN, partners
    if count(blocks_by_this_playbook, last=1h) > 20:
                                                return PAUSE("rate limit hit - possible runaway")
    if detection_confidence(ip) < HIGH:         return ASK_HUMAN("confidence below auto-block threshold")
    return ALLOW
```

Line by line: the first check catches garbage input (an empty field, a hostname in an IP field). The second refuses addresses that can't be internet attackers and would break internal traffic if blocked. The third stops you blocking yourself. The fourth is the **allowlist of things you must never block**: your DNS resolvers, mail relays, software update servers, key partners. The fifth is a **circuit breaker**: if this playbook suddenly wants to block far more than usual, something upstream is broken (a bad rule, a poisoned feed), so it stops and calls a human. The last check sends anything below high confidence to a person. Only an address that passes every check is blocked automatically.

!!! tip "[Supplement] Every automated action needs an undo and a log"
    Before turning on any playbook that changes something (a block, a disabled account, an isolated host), write down three things: **how to reverse it**, **where the record of who/what/why is kept**, and **who gets told**. If you can't answer all three, the playbook isn't ready.

## What is SOAR? { #what-is-soar }

**SOAR** stands for **Security Orchestration, Automation and Response**. It became a product category in the late 2010s, built around one promise: make SOC workflows run as quickly and accurately as possible, and keep humans out of the steps that don't need them.

Strip away the marketing and a SOAR platform is two things:

1. **Pre-built API integration code**: hundreds of ready-made "actions" such as *look up hash in threat intel*, *add IP to firewall group*, *isolate host in EDR*, *create ticket*. Each is a small piece of code someone wrote against a vendor's API.
2. **A GUI to run and chain that code**: a canvas where you drag actions into a flow, connect them with arrows, add decisions ("if score > 80"), loops and approvals, and press run — or let an alert trigger it.

Each chain is called a **playbook** (some products say **runbook**). Analysts dislike repetitive work, so the category caught on fast. The honest history: the most mature SOCs were already doing these integrations with custom scripts. SOAR's contribution was a friendly front end and a library of pre-written code, so that **any** SOC could connect its tools, whether or not it had a programmer.

### A playbook walked step by step { #playbook-walkthrough }

Here is a classic playbook for an executable downloaded from the web:

```text
 [Executable downloaded]
          |
          v
 [Hash lookup in threat intel]
          |
          v
     < Malicious? >---- No ----> [Send sample to sandbox] ---> [Recheck 48 hours later]
          |                                                          |
         Yes  <------------------- (if now malicious) ---------------+
          |
          +--> [Open incident]
          |
          +--> [Block hash with EDR]   <-- risky step: human approval gate
```

Let's run a real-looking event through it at Saltbush Freight.

**Trigger.** The web proxy logs a download, and a SIEM rule ("executable downloaded from uncategorised site") fires:

```text
2026-11-18T10:02:41Z proxy01 user=SALTBUSH\j.harlow src=10.20.4.61 host=wks-fin-061.saltbush.example
  method=GET url=http://files.cdn-invoices.example/inv/invoice_2291.exe status=200
  content_type=application/x-msdownload bytes=482304 category=uncategorised
  sha256=3f9c...e1a7 (computed by proxy AV engine)
```

The playbook pulls out the fields it needs: user `j.harlow`, host `wks-fin-061`, URL, domain `files.cdn-invoices.example`, and the file's SHA-256 hash. (This matters for ATT&CK: a user downloading and running a disguised file is **T1204.002** User Execution: Malicious File, and the download itself fits **T1105** Ingress Tool Transfer.)

**Step 1 — hash lookup in threat intel.** The playbook asks the threat intel platform and a reputation service about the hash. Two possible answers:

```json
{"sha256": "3f9c...e1a7", "known": false, "verdict": null}
```

or

```json
{"sha256": "3f9c...e1a7", "known": true, "verdict": "malicious", "family": "loader", "confidence": 90}
```

**Step 2 — decision "Malicious?"** A simple rule: `known == true and verdict == "malicious" and confidence >= 80`. Note the playbook must also handle a **third** case the diagram doesn't show: the lookup failed (timeout, rate limit). A good design treats that as "unknown, retry, and tell an analyst", never as "not malicious".

**Step 3a — "No / unknown" path: sandbox, then recheck.** The file goes to Saltbush's **private** sandbox. Many brand-new samples aren't known to anyone yet, so the playbook schedules a **recheck in 48 hours**: by then the sandbox has finished, and threat intel feeds may have caught up. If the recheck says malicious, the flow jumps back to the "Yes" path. The sandbox result might look like:

```json
{"sample": "invoice_2291.exe", "score": 88, "verdict": "malicious",
 "behaviour": ["creates run key HKCU\\...\\Run", "contacts 203.0.113.77:443", "injects into explorer.exe"]}
```

**Step 3b — "Yes" path, part 1: open an incident.** The playbook creates a case pre-filled with user, host, URL, hash, verdict and links. This is safe: creating a ticket can't hurt anyone.

**Step 3c — "Yes" path, part 2: block the hash with EDR.** This is the step to stop and think about. Blocking a hash on every endpoint sounds harmless — who needs malware? — but if the upstream verdict was a **false positive** (a new version of a legitimate finance tool, wrongly flagged), the block stops that tool across the company. So, as the question "is this a candidate for full, unattended automation?" suggests: the lookups, sandbox and incident are benign and can run unattended; **the block should go through a human approval gate**, at least until the playbook has a long record of accurate verdicts. The approval prompt can be one line:

```text
APPROVAL NEEDED (case IR-4471): Block SHA-256 3f9c...e1a7 on all endpoints?
  Evidence: TI verdict malicious (90), sandbox score 88, 1 host affected (wks-fin-061)
  Prevalence in org: seen on 1 host in 30 days  |  Signed: no
  [Approve]  [Reject]  [Approve + isolate host]
```

Notice the **prevalence** line: if a "malicious" hash were present on 400 machines, that's a hint it may be a legitimate business tool, and the approver should look twice.

**What the analyst sees at the end.** Instead of an alert they must research from scratch, a case that already contains the lookups, the sandbox report, the decision taken and who approved it. The minutes saved per alert, multiplied by volume, are the efficiency the human capital loop needed.

## SOAR product considerations { #product-considerations }

What separates one automation and orchestration platform from another? These criteria, roughly in order of importance:

| Criterion | What to ask | Red flag |
| --- | --- | --- |
| **Data input, parsing and integrations** | Can it take in alerts from every tool we use (syslog, JSON, CSV, key-value, webhooks, email)? Are there ready-made integrations for *our* SIEM, EDR, firewall, proxy, mail, identity and ticketing? | "We can build that integration for you" for half your stack |
| **Data output formatting and integrations** | Can it push data back to those tools in the exact format each needs? | Only outputs to its own case tool |
| **Playbook editor and code options** | Is it easy to diagram a simple playbook? Can you drop into real code (Python, etc.) when the blocks run out? | Pure drag-and-drop with no code escape hatch, or pure code with no visual view |
| **Human-in-the-loop handling** | How does it prompt analysts for approvals, risky actions and error conditions? Does that fit how analysts already work (chat, case tool, mobile)? | Approvals only in a separate console nobody watches |
| **Architecture and cost of scaling** | Many playbooks running in parallel can max out one server. How do you add capacity, and what does it cost (per action, per playbook run, per node)? | Per-action pricing that punishes automation you succeed with |
| **Community and support** | Is there a healthy library of community-written integrations? Can you pay the vendor to write custom modules, and can you afford it if you can't write them in-house? | Small community and expensive professional services |

The first two rows matter most, because the whole point of SOAR is lowering the bar for automation. A platform that can't take in data from all your tools and push it back in the format they need isn't useful, however pretty its editor is.

**Worked example — a weighted scorecard.** Saltbush compares two invented products. Each criterion gets a weight (how much it matters to Saltbush, total 100) and a score from 1 to 5 after a two-week trial with three real playbooks:

| Criterion | Weight | Product "Kestrel" score | Weighted | Product "Brolga" score | Weighted |
| --- | --- | --- | --- | --- | --- |
| Input and integrations | 30 | 5 | 150 | 3 | 90 |
| Output and integrations | 20 | 4 | 80 | 3 | 60 |
| Editor and code options | 15 | 3 | 45 | 5 | 75 |
| Human-in-the-loop | 15 | 4 | 60 | 3 | 45 |
| Scaling and cost | 10 | 2 | 20 | 4 | 40 |
| Community and support | 10 | 4 | 40 | 3 | 30 |
| **Total (max 500)** | 100 | | **395** | | **340** |

How to read it: multiply each score by its weight and add up. Brolga has the nicer editor and cheaper scaling, but Kestrel already integrates with Saltbush's proxy, EDR and ticketing, and that row carries the most weight. The lesson isn't the numbers, it's the method: **decide the weights before the demos**, so that a slick interface doesn't decide for you, and **test with your own playbooks and data**.

## Automation and orchestration use-case categories { #use-cases }

Most SOAR work falls into a small set of categories. The next page goes through each with worked examples; here is the map.

**1. Enumeration and enrichment (IP, hostname, hash, user...).** The platform takes data it already has and looks up more. Where the lookup goes splits three ways:

- **Internal tool APIs**: asset inventory, identity directory, vulnerability scanner, EDR, SIEM search.
- **External data**: reputation services, threat intel feeds, passive DNS, WHOIS, sandboxes.
- **Resolved by the SOAR framework itself**: things the platform can answer directly, such as a DNS lookup or a NetBIOS name query inside the network.

**2. Incident response.**

- **Blocking actions**: push a domain to the proxy, an IP to the firewall, a hash to EDR, a sender to the mail gateway.
- **Sample gathering**: collect the file, a memory image, running processes, network connections and other volatile data from an affected host.
- **Cleanup**: remove a malicious email from every mailbox, delete a persistence entry, reset credentials, trigger a re-image ticket.

**3. Alert and case management.** "Moving text around and auto-filling fields so analysts don't have to": creating cases with every field correctly filled, adding observables, raising tickets for other teams on their own systems, and acting on closure codes. Some SOAR platforms include their own alert and case management; either way the test is the same — automate wherever an analyst asks, "**why do I have to do this by hand?**"

| Category | Typical trigger | Typical action | Risk if wrong | Usually safe to fully automate? |
| --- | --- | --- | --- | --- |
| Enrichment | New alert or observable | Lookups, write results to case | Low (watch OPSEC of external lookups) | Yes |
| Blocking | Confirmed or high-confidence bad indicator | Change a control | **High** (outage) | Usually with approval |
| Sample gathering | Malware detection | Read-only collection | Low | Yes |
| Cleanup | Confirmed incident | Delete/reset/re-image | Medium–high | Often with approval |
| Case management | Alert created / case closed | Fill fields, route, notify | Low | Yes |

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The distinction between automation and orchestration, the three questions before automating, keeping a human approval gate on risky steps, and the definition of SOAR as integration code plus a workflow engine all hold today. So do the use-case categories: enrichment is still the most common automation in every SOC, and the product-selection criteria — integrations first — are exactly what buyers' guides still list. Automating "around" a human decision rather than replacing it is now standard design in every major platform.

!!! info "[Changed] What has changed"
    - **SOAR has largely stopped being a separate product.** Industry analysts increasingly treat SOAR as a capability inside SIEM, XDR and "SecOps platform" products rather than a standalone category, and most large vendors now bundle it: Google Security Operations includes the former Siemplify SOAR, Microsoft Sentinel uses automation rules and Logic Apps playbooks (and is moving to the unified Microsoft Defender portal, with the Azure-portal experience scheduled to retire by 31 March 2027), Splunk SOAR is part of Cisco's security portfolio, and Palo Alto Networks presented Cortex AgentiX in early 2026 as the evolution of Cortex XSOAR. Stand-alone, often "no-code" automation platforms (for example Tines, Torq, Swimlane) still exist and compete on flexibility.
    - **AI agents are being added to playbooks.** "Agentic" playbooks and AI SOC agents now draft investigations, enrich, and propose verdicts for high-volume alert types (phishing triage is the most common). They don't remove the questions on this page — they make them more urgent: what inputs can the agent receive, what actions can it take on its own, and where is the approval gate?
    - **Licensing changed for some free tools.** TheHive (case management, with the Cortex analyzer engine) moved to a commercial model from version 5; its free Community licence is now described as for non-commercial use (learning, research, home labs), while Cortex remains open source. Check licence terms before building a production SOC on a "free" tool.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't let a playbook (or an AI agent) block, isolate or delete without guard checks, a rate limit and an undo path.** Runaway automation fed by one bad rule or poisoned feed is a real outage risk.
    - **Don't auto-submit samples to public analysis services.** Use a private sandbox by default, and hash lookups before file uploads.
    - **Don't treat "lookup failed" as "clean".** Timeouts and rate limits must route to a human or a retry, never to the benign branch.
    - **Don't buy a platform on its demo.** Weight your criteria first and trial it with your own data and playbooks; check the pricing model against the volume you hope to automate.
    - **Don't give automation accounts broad, permanent admin rights.** A SOAR or agent service account that can change firewalls and EDR is a prime target; scope its permissions, store its API keys in a secrets vault, and log every action it takes.

## Practice questions { #quiz }

### Question 1

Classify each as **automation** or **orchestration**, and explain: (a) when an analyst adds a domain to a case, its WHOIS creation date is fetched automatically; (b) when the mail gateway quarantines a phishing message, a flow extracts its URLs, checks them, searches every mailbox for the same message, removes the copies, blocks the sender domain at the gateway, and posts a summary to the case.

??? success "Answer and explanation"
    (a) is **automation**: one task (look up WHOIS for one domain) done with no human interaction, and nothing further happens on its own. (b) is **orchestration**: several automated tasks across different systems — mail gateway, URL reputation, mailbox search, mailbox deletion, gateway block, case tool — arranged in order, passing data between them, with logic about what happens next. The difference matters because (b) needs design for partial failure (what if removal works but the block fails?), input checks (what if the "sender domain" is a big public mail provider? blocking it would stop legitimate mail) and probably an approval gate on the blocking step.

### Question 2

A colleague wants a playbook that automatically blocks, on the perimeter firewall, every destination IP in every IDS alert rated "high". Use the three "should I automate?" questions to evaluate it, and redesign it safely.

??? success "Answer and explanation"
    **Would a human do it better?** Partly — deciding whether an IP is safe to block needs context (is it a CDN, a partner, a cloud service shared by thousands of sites?). **Risk without a human?** High: IDS signatures produce false positives, and one bad signature could block a major cloud provider or your own mail relay; a broad block also tells an attacker you've seen them. **Am I sure about inputs and outputs?** No: alerts can carry private addresses, your own public range, internal DNS servers, or many IPs at once. **Redesign:** automate enrichment (reputation, prevalence, asset owner, how many internal hosts talk to it) and preparation of the block; run guard checks (valid public IP, not ours, not on a critical allowlist, rate limit/circuit breaker); require **human approval** unless the indicator is high-confidence from a trusted source and passes all checks; make every block traceable (who, case, reason) and give it an expiry and an undo. Only after a long, measured record of accuracy should the auto-approve threshold be widened.

### Question 3

Your manager asks for a one-sentence definition of SOAR and wants to know whether the SOC "can't automate anything without buying one". What do you answer, and which three criteria would you check first if you did evaluate a product?

??? success "Answer and explanation"
    **SOAR is pre-built integration code for security tools plus a workflow engine and GUI to chain that code into playbooks**, with human approval steps where needed. It is not required: anything a SOAR does can be done with scripts (Python, PowerShell) calling the same APIs; SOAR makes it faster and easier, especially without in-house programmers, and adds a visual editor, logging and approval handling. If evaluating, check first **(1) input and integrations** (does it take data from and connect to our actual SIEM, EDR, firewall, proxy, mail, identity and ticketing tools?), **(2) output and integrations** (can it push data back in the format each tool needs?) and **(3) human-in-the-loop handling** (how approvals, risky actions and errors reach analysts), then scaling cost and community/support. Decide weights before the demos and trial with your own playbooks.

## Related { #related }

- [Pareto Tuning and Fast Lanes](../alert-tuning/pareto-fast-lanes.md) — the section before: what to automate first by minutes × volume
- [Automation Preconditions, Efficiency and Metrics](../soc-life/automation-metrics-issues.md) — reflection, toil inventories and payback arithmetic
- [Burnout and the SOC Human Capital Model](../soc-life/burnout-human-capital.md) — the loop automation feeds
- [Researching Safely — Passive Sources and Common OPSEC Failures](../analysis-opsec/passive-osint-failures.md) — why automatic public submission and premature blocks are dangerous
- [Choosing a Response](../intrusion-response/choosing-response.md) — search before you block
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — the context enrichment playbooks add
- [Blue Team playbooks and investigations](../../../blueteam/index.md)
