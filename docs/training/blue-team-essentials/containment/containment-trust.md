---
title: "Containment and the Trust to Act — Host- vs Network-Based Containment, Choosing and Layering Blocks, the Empowerment Trap, and Strategies for Building Trust"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - soc-operations
---

# Containment and the Trust to Act — Host- vs Network-Based Containment, Choosing and Layering Blocks, the Empowerment Trap, and Strategies for Building Trust { #containment-trust }

!!! abstract "What this page covers"
    This page opens a new section on **containing intrusions**: what you actually do in the minutes after an alert becomes a confirmed true positive. It covers what **containment** is and how it differs from eradication, short-term versus long-term containment, and the six things you need to understand before you choose a block — your tools, **host-based versus network-based** options, how each is used, how to pick the best one, when each fails and what risk each carries. A worked phishing case is taken through seven possible containment actions, scored for coverage (this host on and off the network, the other recipients, the attacker's workarounds), business risk and reversibility, and turned into a layered plan with Windows **event 4725** and **4946** as proof that the steps happened. The second half is about the people problem behind slow containment: the **empowerment trap** (not trusted → not empowered → can't grow skills → "not skilled enough to be trusted"), why it costs more during an incident than anywhere else, and practical strategies to break it — start with senior analysts, prove it in **detect-only (shadow) mode**, four-eyes rules, mandatory **historical checks** before any block, handling legal objections by comparing with peers, and, when all else fails, **documenting the cost** of a slow process and automating the request path. The 2026 view covers NIST SP 800-61 Rev. 3, automatic containment in XDR platforms, identity-first containment, current breakout times and AI agents that propose blocks.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, case numbers, domains, IPs, counts and all timings are invented for illustration (`.example`, documentation and private IPs). Public tools, frameworks and reports are named only to describe what they do or say.

## The 8 key points { #key-points }

1. **Containment** is the step after a true positive is confirmed: stop the attack from **spreading or doing more damage**, before you remove it (eradication) and rebuild (recovery). It can be **short-term** (a quick block that buys time) or **long-term** (sustained measures that hold while you clean up).
2. Choosing well needs six kinds of understanding: the **tools** you have, **host-based versus network-based** options, **how** to use each, **how to pick** the best, **when each fails**, and the **risk** each carries.
3. **Network-based** blocks (firewall, DNS, proxy, mail gateway) protect **everyone behind them** — including the colleagues who haven't opened the same email yet — but stop working the moment a laptop leaves the network.
4. **Host-based** containment (EDR isolation, host firewall, hash block, account actions) follows the device or the user **anywhere**, but protects only the hosts or accounts you apply it to.
5. Good containment is usually **layered**: one host-based action for the known victim, network-based actions for everyone else, an identity action for the stolen account, and a check for what each one misses.
6. Containment needs **empowerment**. An analyst who can't act — or must wait two days for another team — leaves the attack running longer, and the frustration feeds the burnout loop.
7. The **empowerment trap** is a vicious circle: analysts aren't trusted, so they aren't empowered, so they can't grow their skills, so they're still "not skilled enough to be trusted". It must be broken deliberately.
8. Trust is built with **safeguards that make mistakes cheap and visible**: senior analysts first, detect-only mode, four-eyes rules, mandatory historical checks before blocking, peer comparison for legal objections — and, if all else fails, documenting the cost of the slow process and automating the request.

## Why this matters in a SOC { #why }

Detection and triage find the problem; containment is where the SOC actually **changes the outcome**. Every minute between "confirmed" and "contained" is a minute in which the attacker can move to another machine, steal another password or encrypt another file share — and modern attackers are fast. Industry reporting for 2025 put the average time for criminal intruders to move from their first foothold to other systems (the "breakout time") at under half an hour, and the fastest cases at well under a minute. A containment process that takes a change ticket and a two-day approval is not a containment process for that kind of attacker.

Containment is also one of the most **consequential** decisions an analyst makes. A block in the wrong place doesn't work; a block that's too broad stops the business; a block that's too early can warn a careful attacker. That is why containment needs both skill and power — and why the people side (who is allowed to do what, and who trusts whom) matters as much as the technical side. This page covers both; the rest of the section goes layer by layer through the technical options.

## What containment is { #what }

An analogy: a ship's hull is divided into watertight compartments. When one is holed, the crew closes the bulkhead doors. That doesn't fix the hole — it stops the water reaching the rest of the ship while they work on the repair. Containment is closing the bulkhead doors. Eradication is patching the hole. Recovery is pumping the water out and sailing on.

In incident-response terms:

| Step | Goal | Typical actions |
| --- | --- | --- |
| **Containment** | Stop spread and further damage | Isolate a host, block a C2 domain, purge an email, disable an account |
| **Eradication** | Remove the attacker's presence | Delete malware and persistence, close the hole they came in through |
| **Recovery** | Return to normal, safely | Rebuild or restore systems, reset credentials, watch for return |

These are the classic phases of the [incident-response cycle](../mental-models/index.md). In practice they overlap: a password reset can be both containment and eradication, and you may contain in several rounds as you learn more.

Containment itself has two speeds:

- **Short-term containment** buys time **now**: isolate the infected laptop, block the C2 domain, pull the phishing email from every mailbox. Fast, often blunt, and meant to be replaced.
- **Long-term containment** holds **while you clean up**, which for a serious intrusion can take days or weeks: move affected servers to a restricted network segment, put compensating rules on the firewall, require reauthentication for a whole group, rotate service-account passwords on a schedule, add extra monitoring. It must be sustainable for the business, because people will have to live with it for a while.

### What you need to understand before you act { #six-things }

Making a good containment decision means understanding six things:

1. **The tools at your disposal** — what can you block with, and where? EDR, host firewall, network firewall, switch, DNS, web proxy, mail gateway, identity provider, WAF.
2. **Host-based versus network-based** — does the control live on the endpoint (and travel with it) or in the network (and protect everyone behind it)?
3. **The ways to use each tool** — a firewall can block one IP, a range, a port or a whole country; DNS can block one name or a whole domain; EDR can isolate, kill a process, quarantine a file or block a hash.
4. **How to determine the best option** — which action, or combination, stops this attack with the least collateral damage?
5. **Situations where that choice might fail** — the laptop leaves the office; the attacker switches IP; the malware uses DNS-over-HTTPS; the user reads mail on a phone.
6. **The risk associated with each block type** — what breaks if you're wrong, how many people does it affect, and how fast can you undo it?

The rest of this section goes through the tools layer by layer: physical and Layer 2 (switch ports, VLANs), Layer 3 (IP blocks and routing), Layer 4 (ports and host firewalls), application protocols (DNS response policy zones, SMTP, proxies, IPS, WAF) and host- and file-based containment. This page sets up the decision.

## Host-based versus network-based containment { #host-vs-network }

Two common situations show why neither is enough on its own.

**The laptop that goes home.** You block a C2 server's IP address on the perimeter firewall. The infected laptop can no longer reach it — while it's in the office. At 17:30 the employee takes the laptop home and connects through their home internet. If the laptop doesn't use an always-on VPN that routes everything back through your network, your perimeter block no longer applies, and the malware calls home happily.

**The three other recipients.** You isolate the infected laptop with EDR. It's now safe wherever it goes. But the same phishing email reached three other people, and one of them is about to double-click the attachment. Your host-based action on the first laptop does nothing for them.

| | Network-based containment | Host-based containment |
| --- | --- | --- |
| Where it lives | Firewall, switch, DNS resolver, proxy, mail gateway, IPS | EDR agent, host firewall, OS settings, identity provider (for the user) |
| Protects | **Everyone** whose traffic passes through that point | **Only** the hosts or accounts you apply it to |
| Follows a device off the network | ❌ No (unless traffic is forced back through, e.g. always-on VPN or a cloud-delivered proxy/DNS agent) | ✅ Yes |
| Protects the next victim | ✅ Yes, if their traffic passes through it | ❌ No, unless you apply it everywhere (e.g. an organisation-wide hash block) |
| Attacker workarounds | Change IP/domain, use another protocol, encrypt (DoH, tunnelling), use a trusted cloud service | Kill or tamper with the agent (needs admin rights), use a different account or device |
| Typical risk | Broad: a wrong block affects many users | Narrow: a wrong isolation affects one host — but that may be a critical server |

So the real question is never "host or network?" but "**which combination covers this attack's paths**, for the known victim and for everyone else?"

### Worked example — choosing and layering the blocks { #worked-example }

**The situation.** At 09:02 UTC on a Tuesday, Saltbush Freight's SOC confirms an intrusion (case IR-4620):

- Four employees received an email with a link to an "invoice" (Phishing: Spearphishing Link, **T1566.002**). One, `k.wong` on laptop `LT-OPS-14`, clicked it and ran the downloaded file (User Execution: Malicious File, **T1204.002**).
- The loader on `LT-OPS-14` beacons every 60 seconds over HTTPS to `update-check.cdn-relay.example`, which resolves to `203.0.113.77` (Application Layer Protocol: Web Protocols, **T1071.001**).
- The browser on `LT-OPS-14` held `k.wong`'s session to the company's cloud mail and file service; the loader is a known infostealer family, so the session token and saved passwords must be assumed stolen (**T1539**, **T1555.003**).
- `LT-OPS-14` is a laptop. `k.wong` works from home two days a week.
- The other three recipients haven't clicked yet — as far as you know.

**The options.** The analyst lists every action available and scores it:

| # | Action | Type | Stops this host (office) | Stops this host (home) | Protects the other 3 | Attacker workaround | Business risk if wrong | Undo |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | EDR **isolate** `LT-OPS-14` | Host | ✅ | ✅ | ❌ | Tamper with the agent (needs admin) | One user can't work | One click |
| 2 | Firewall block `203.0.113.77` | Network | ✅ | ❌ | ✅ (in office) | Move to a new IP; it's a shared cloud IP | Other sites on that IP blocked | Minutes |
| 3 | DNS block `cdn-relay.example` (resolver policy / protective DNS) | Network | ✅ | Only if the laptop uses the company resolver off-network | ✅ | Hard-coded IP; DNS-over-HTTPS to an outside resolver | Low if the domain is unused (check history) | Minutes |
| 4 | Web proxy block of the domain | Network | ✅ (if proxied) | Only with a cloud proxy agent | ✅ | Direct connections if the firewall allows them | Low | Minutes |
| 5 | **Purge** the phishing email from all mailboxes; block the sender and link | Network (mail) | — | — | ✅ — removes the trigger | New email from a new sender | Very low | Restore from purge |
| 6 | EDR organisation-wide **hash block** of the downloaded file | Host (everywhere) | ✅ | ✅ | ✅ — the file won't run | Repack the file (new hash) | Very low (confirm hash isn't a legitimate tool) | One click |
| 7 | **Disable** `k.wong`, **revoke** sessions and tokens, reset password and MFA | Identity | — | — | — | Use other stolen credentials | One user locked out (already isolated) | Re-enable |

How the analyst reads it:

- **No single row covers everything.** Row 1 alone leaves the other recipients exposed; rows 2–4 alone fail as soon as `k.wong` goes home; nothing on the network stops a stolen session token being used from the attacker's own machine.
- **Row 2 is the weakest choice.** `203.0.113.77` belongs to a large hosting provider; the attacker can change it in minutes, and other, legitimate sites may share it. The **name** is a better handle than the IP here (and a later page covers when IP blocks are the right tool).
- **Rows 5 and 6 remove the trigger for the other three people**, which no amount of blocking C2 does: if they never run the file, there is nothing to call home.
- **Row 7 is the one people forget.** Isolating the laptop does nothing to a session token that has already been copied to the attacker's machine; only revoking sessions at the identity provider does.

**The plan, in order**, with the reason for each step:

| Time (UTC) | Action | Why now |
| --- | --- | --- |
| 09:04 | Isolate `LT-OPS-14` in EDR (1) | Stops the active beacon and any lateral movement immediately, wherever the laptop is |
| 09:05 | Historical check, then DNS + proxy block of `cdn-relay.example` (3, 4) | Covers every other device on the network; the 30-day check showed no other host had ever resolved the domain |
| 09:07 | Purge the email from the other three mailboxes, block sender and URL (5) | Removes the trigger before anyone else clicks |
| 09:08 | Organisation-wide hash block of the loader (6) | A safety net if a copy was already downloaded elsewhere |
| 09:10 | Disable `k.wong`, revoke all sessions and refresh tokens, reset password and MFA methods (7) | Stolen sessions and passwords are usable from anywhere; the user is already offline, so there's no extra business cost |
| 09:15 | Hunt: did any other host contact `cdn-relay.example` or `203.0.113.77`, or run the hash, in the last 30 days? | Confirms the containment **scope** — the most common containment failure is a second victim nobody looked for |

Eight minutes from confirmation to a layered containment — possible only because the analyst on shift was **allowed** to do steps 1, 3–7 directly, with a second analyst approving the network and identity steps. Eradication (rebuild `LT-OPS-14`) and recovery (new laptop, `k.wong` back to work, monitoring for reuse of the stolen credentials) follow later and are tracked in the same case.

### Proof that the step happened { #proof }

Write evidence of each containment action into the case. Two Windows events are especially useful:

- **Event 4725 — "A user account was disabled."** Written on the domain controller when an Active Directory account is disabled. It records who disabled it (`SubjectUserName`) and which account (`TargetUserName`). It is your proof that step 7 happened on-premises — and attackers who have taken an administrator account sometimes disable defenders' or victims' accounts themselves (Account Access Removal, **T1531**), so a 4725 that no case or ticket explains is worth an alert. (Disabling a cloud identity is recorded in the identity provider's audit log instead.)
- **Event 4946 — "A change has been made to Windows Firewall exception list. A rule was added."** Written on a host when a Windows Firewall rule is added (if "Audit MPSSVC Rule-Level Policy Change" is enabled), with the rule's name. If you contain a host with a local firewall rule rather than EDR isolation, it is your proof; and because attackers add rules to open ports or remove them to quiet security tools (Impair Defenses: Disable or Modify System Firewall, **T1562.004**), firewall rule changes on hosts where nobody planned one deserve a look. The companion events **4947** (rule modified) and **4948** (rule deleted) complete the picture; the later page on host firewall containment uses them in detail.

```text
EventID:          4725
TimeCreated:      2026-12-01T09:10:12Z
Computer:         DC02.corp.saltbush.example
SubjectUserName:  svc-soar
SubjectDomainName: SALTBUSH
TargetUserName:   k.wong
TargetDomainName: SALTBUSH
```

Field by field: `TimeCreated` matches the plan's 09:10; `SubjectUserName: svc-soar` shows the SOAR service account carried out the disable (so the case must record which analyst triggered and approved it); `TargetUserName: k.wong` is the right account. Paste the event ID and time into the case next to the step.

### The risk of each block type { #risk }

Every containment action is a bet: you trade a certain, small business cost now against a probable, larger security cost later. Knowing the typical risk of each block type lets you bet sensibly:

| Block type | Typical collateral damage if wrong | How to reduce the risk |
| --- | --- | --- |
| IP address | Shared hosting, CDNs and cloud IPs carry many unrelated sites; IPs are reassigned | Prefer names or URLs; check what else is hosted; set an expiry |
| Domain | Blocking a whole parent domain (`example.com`) instead of one subdomain; supplier or partner domains | Block the narrowest name; check 30 days of DNS/proxy history |
| URL path | Low; affects only that page | Good choice for compromised legitimate sites |
| File hash | Very low — unless the "malicious" hash is a dual-use admin tool your IT team uses | Check the hash against your software inventory and EDR prevalence |
| Email sender / domain | Blocking a real partner whose account was compromised | Block the message and URL, warn the partner, rather than their whole domain |
| Host isolation — workstation | One user can't work | Tell the user and service desk; provide a loan device |
| Host isolation — server | An application, a factory line or a hospital ward stops | Check with the owner first unless the server is actively harming others; consider narrower blocks |
| Account disable | Service accounts break scheduled jobs and applications | Know which accounts are service accounts; rotate rather than disable where needed |

## Containment versus analyst empowerment { #empowerment }

Every network is different, which is why understanding your network architecture matters. But almost every environment has **some** tools that can disrupt an attack — a firewall, a DNS resolver, a proxy, EDR. The catch is that the analysts must be **empowered to use them**, either directly or through an agreed, fast path to the team that controls them. Without that, the best detection in the world ends with a ticket in someone else's queue.

The complaint "analysts are not empowered to respond" is one of the most common in SOCs. It means analysts **can't do their job efficiently**: they can see the attack, they know what to do, and they wait. In the [human capital model](../soc-life/burnout-human-capital.md), lack of empowerment leads to lack of creativity and a downward spiral of morale. During an incident, the damage is multiplied: lack of empowerment also means **the attack goes on longer than it needs to**, which nobody — analyst, manager or business — enjoys.

### The empowerment trap { #trap }

Of course, nobody should hand out the power to cause a business outage blindly. But every organisation already trusts **some** small group with that power — network engineers, system administrators, the identity team. If the SOC, whose whole job is responding to attacks, isn't one of those groups, something has gone wrong.

SOCs that have never been given the chance to prove themselves often end up in a vicious circle:

```text
     "Analysts aren't skilled enough to be trusted"
                 ▲                        │
                 │                        ▼
   Analysts can't grow skills  ◄──  Analysts not empowered
   (never practise containment)     (all actions via other teams)
```

Management won't trust the SOC with preventive power because something **might** go wrong. So the SOC never gets the chance to show it can handle it — and never gets to practise and learn how to take on those procedures safely. So management's doubt is never disproved, and the circle keeps turning. If this describes your SOC, treat it as one of the **core** problems to fix, not a fact of life.

### What the trap costs — worked numbers { #trap-cost }

Saltbush compared two quarters of phishing-to-loader cases like IR-4620: one before the SOC had any containment rights, one after a staged set of rights was introduced (invented numbers):

| Measure (median per case) | Before: all actions via other teams | After: SOC acts directly, with safeguards |
| --- | --- | --- |
| Confirmation → infected host isolated | 3 h 40 min (desktop team queue) | 4 min |
| Confirmation → C2 domain blocked | 1 day 6 h (network change ticket) | 6 min |
| Confirmation → phishing email purged | 2 h 15 min (messaging team) | 5 min |
| Additional hosts that contacted C2 after confirmation | 3 | 0 |
| Cases where a second user ran the attachment after confirmation | 4 of 19 | 0 of 22 |
| Wrong or over-broad blocks | — | 1 (rolled back in 9 min) |

How to read it: the attacker's breakout time is measured in minutes; the "before" process was measured in hours and days. In four cases, someone else opened the same attachment **after** the SOC already knew it was malicious — damage caused purely by waiting. The one wrong block is the honest cost of empowerment, and the safeguards made it cheap.

## Strategies for building trust { #building-trust }

Many SOCs sit in organisations that **have** the tools to block attacks. Their problem isn't technical; it's people and politics — sometimes jokingly called **layers 8 and 9** of the network stack (above the seven OSI layers: the user, and the organisation). Perhaps a past mistake left a bad impression; perhaps a team is reluctant to share control of devices it administers. Those concerns can be legitimate. You won't know until you persuade them to try. These strategies have worked:

### 1. Start with senior analysts { #seniors-first }

You don't need permission for everyone at once. Ask for containment rights for the two or three most senior analysts first, prove that it goes well, then extend down the team as people meet clear criteria. The [staged empowerment ladder](../soc-life/growth-skills-empowerment.md#ladder) is a ready-made structure for this.

### 2. Prove it in detect-only mode first { #shadow-mode }

The same way you roll out application control — in audit mode before enforcement — you can run **containment in detect-only (shadow) mode**. The SOC records every block it **would** have made, the tool logs what it **would** have stopped, and after a few weeks you show the results. Many controls support this directly: proxy and protective-DNS policies with a "monitor" or "log only" action, firewall rules that log instead of drop, mail rules that tag instead of quarantine.

**Worked example — a 30-day shadow run.** Saltbush's network team agrees to a 30-day trial: SOC analysts may add domains to a **log-only** category on the proxy and DNS filter; nothing is actually blocked. Each proposed block is recorded:

```json
{
  "shadow_id": "SHD-0213",
  "value": "update-check.cdn-relay.example",
  "type": "domain",
  "case": "IR-4620",
  "proposed_by": "a.nguyen",
  "approved_by": "r.patel",
  "history_check": {"days": 30, "internal_hosts": 1, "requests": 412},
  "would_have_blocked": {"hosts": 1, "requests": 386},
  "business_impact": "none — only LT-OPS-14 (infected)"
}
```

Field by field: `value`, `type` and `case` say what the SOC wanted to block and why; `proposed_by`/`approved_by` show the four-eyes rule in action; `history_check` records that the analyst looked at 30 days of history before proposing; `would_have_blocked` is what the log-only rule actually matched afterwards; `business_impact` is the reviewer's verdict. At the end of the trial:

| Result over 30 days | Count |
| --- | --- |
| Shadow blocks proposed | 46 |
| Matched only malicious or unwanted traffic | 44 |
| Would have affected legitimate business traffic | 2 (one supplier CDN subdomain, one marketing tool) |
| Of those 2, caught by the historical check if it had been done properly | 2 |
| Median time from confirmation to proposed block | 7 min |
| Median time the same block took via change ticket in the previous quarter | 1 day 6 h |

This is the conversation-changer. Management sees real numbers: 44 of 46 right, both mistakes found and explained, and a fix (enforce the historical check) that would have prevented them. The trial ends with the SOC getting enforcement rights for domain blocks — with the historical check made mandatory.

### 3. Four-eyes rules { #four-eyes }

A single person can't push a block without at least one other person agreeing that it's a good idea. In practice that's a second analyst or the shift lead, and a SOAR approval step makes it one extra click. The structure of a block request, with traceability, a reason, guard checks and an expiry, is shown in the [SOAR blocking example](../automation/use-cases-tools.md#four-eyes).

### 4. Mandatory historical checks before enforcement { #history-check }

Before blocking anything, search your logs for it. In theory, a site that is critical for operations shows up in the logs **constantly** — a strong hint to the analyst that blocking it is a bad idea. Make this a mandatory, recorded step. As pseudo-logic:

```text
BEFORE BLOCK value V of type T:
  hosts    = count distinct internal hosts that contacted V   (last 30 days)
  requests = count all requests to V                          (last 30 days)
  regular  = V seen on at least 20 of the last 30 working days?
  owners   = asset owners / departments of those hosts

  IF hosts == 0                            -> safe to block (nothing uses it)
  IF hosts are only known-infected hosts   -> safe to block
  IF hosts <= 5 and not regular            -> check each host, then decide
  IF hosts > 20 OR regular                 -> STOP: likely business use;
                                              contact owners; consider a
                                              narrower block (URL path, subdomain)
  record hosts, requests, regular, decision in the case
```

Line by line: `hosts` is the most important number — how many of **your** machines would notice the block; `requests` shows how heavily it's used; `regular` catches business systems that are used every day even by a few hosts (a payroll site used by three people is still critical); `owners` tells you whom to call. The thresholds are a starting point for your environment, not a law. The [search-before-you-block example](../intrusion-response/choosing-response.md#search-first) shows the check run on real-looking proxy logs, where it saved a company from blocking its main supplier.

### 5. Legal objections: compare with peers and find the difference { #legal }

Some refusals are about data rather than devices: "the SOC can't see that data — privacy", "decrypting TLS is not allowed", "lawyers say no". Lawyers often disagree with each other about what employees and security staff may see. What helps:

- **Explain carefully what you need, why, and what it tells you.** Not "we want all proxy logs", but "we need the destination domain, time and source host of web connections, kept for 90 days, to find infected machines; we don't need page content, and we'll exclude banking and health categories from TLS inspection."
- **Compare with peer organisations in your country and industry.** If similar organisations, under the same law, give their SOCs this access, ask how they did it — what policy, what notice to staff, what safeguards. Then find the **difference** between their situation and yours. Often the difference is a missing policy document, not a legal barrier.
- **Compare with other groups inside your own organisation.** If the network team can see the same data for troubleshooting, the question is not whether it may be seen, but under what controls.

As TLS encryption has become the norm on almost every website, these conversations have become more important, not less: without some agreed visibility, the SOC sees only IPs and server names.

### 6. If you're still blocked: document the cost, and automate the request { #document-cost }

Sometimes, after all of this, you still can't get the right to act or to see the data you need. Two things still help.

**Document the cost of the poor process.** Keep a simple log of every case where waiting for permission or another team mattered:

| Case | Needed | Requested (UTC) | Done (UTC) | Waiting time | What happened while waiting |
| --- | --- | --- | --- | --- | --- |
| IR-4421 | Block C2 domain | 11-03 10:12 | 11-04 15:40 | 29 h 28 min | 2 more hosts beaconed |
| IR-4455 | Isolate server `FS-02` | 11-09 02:31 | 11-09 08:05 | 5 h 34 min | Attacker reached `FS-03` via SMB |
| IR-4478 | Purge phishing email | 11-14 13:00 | 11-14 15:20 | 2 h 20 min | 1 more user entered credentials |

After a quarter, the totals make the case for you, in the business's own language: hours of exposure, extra machines, extra credentials, extra clean-up cost.

**Stick to the process — but automate and optimise it.** If the rule is "every block needs a request to the network team", make the request instant and complete: a SOAR step or form that fills in the value, case, evidence, historical check and suggested expiry, and drops it straight into their queue with an agreed response time. Follow the process to the letter, as fast as you can — even if that means the other team receives many requests. Seeing the volume and the urgency first-hand is often what makes a slow approval step look as absurd as it is, and leads to a better arrangement.

### Why it's worth the effort { #why-worth }

If your analysts lack empowerment, put it near the top of the to-do list. Without the ability to respond quickly and decisively, an organisation is relying on luck not to be hit by the next fast-spreading attack — the kind of self-propagating malware that, in 2017, crippled organisations worldwide within hours (WannaCry and NotPetya). It takes relationship building, but most people understand how frustrating it is to be unable to do your job. Inviting the other team to sit with the SOC during an incident and watch the wait happen is often the quickest way to a shared understanding.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The core ideas are unchanged: understand your tools and their failure modes, combine host-based and network-based containment, choose the narrowest effective block, check history before blocking, record proof, and build the trust that lets analysts act in minutes. The empowerment trap and the strategies for breaking it — senior analysts first, detect-only mode, four-eyes rules, historical checks, documenting the cost of delay — are as relevant as ever.

!!! info "[Changed] What has changed"
    - **NIST SP 800-61 Rev. 3** (April 2025) replaced the 2012 Rev. 2 guide. It no longer presents incident response as a separate four-phase lifecycle; it maps incident-response recommendations onto the **NIST Cybersecurity Framework 2.0** functions, where containment sits under Respond (incident mitigation). The containment thinking on this page still applies; the vocabulary in policies and audits has moved.
    - **Containment is now often one click — or automatic.** EDR platforms isolate hosts while keeping their own management channel open, and XDR platforms can act on their own: Microsoft Defender XDR's automatic attack disruption, for example, can contain devices and users, disable accounts, revoke sessions and more, with every action reversible and with exclusions for critical assets. The trust question has shifted from "may the SOC act?" to "**which automatic actions do we allow, on which assets, and who reviews them?**" — and the same strategies (start narrow, run in report mode, exclusions, review) apply.
    - **Identity-first containment.** With laptops off the corporate network and data in cloud services, network blocks cover less than they used to. Revoking sessions and refresh tokens, resetting MFA methods and suspending risky users at the identity provider are now standard containment steps, not afterthoughts.
    - **Attackers are faster.** CrowdStrike's 2026 Global Threat Report put the average eCrime breakout time in 2025 at **29 minutes**, with the fastest observed at **27 seconds**. Containment that waits for a change window can't keep up; pre-approved playbooks for common cases are the answer.
    - **AI agents propose (and sometimes take) containment actions.** AI SOC assistants now triage alerts and recommend or trigger isolation and blocks. They need exactly the trust-building this page describes: shadow mode first, four-eyes approval for anything broad, historical checks, and a log of every action and its reason.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't rely on perimeter blocks alone.** Remote workers, cloud-delivered services and encrypted DNS route around them. Pair them with host-based and identity-based actions.
    - **Don't assume isolating a host contains a stolen identity.** Session tokens and passwords copied off the machine keep working until you revoke and reset them at the identity provider.
    - **Don't contain blindly against a careful attacker.** Against a targeted intruder, a partial, visible containment can warn them and push them to other footholds; plan and scope first, as covered in [choosing a response](../intrusion-response/choosing-response.md).
    - **Don't let automatic containment touch critical servers without thought.** Configure exclusions or approval steps for domain controllers, production servers and safety-related systems, and test what "isolated" means for each.
    - **Don't skip the historical check because a tool or AI recommended the block.** The check exists precisely because confident recommendations are sometimes wrong.
    - **Don't treat peer comparison as legal clearance.** It is a way to find workable models; get your own legal and privacy sign-off in writing.

## Practice questions { #quiz }

### Question 1

A user's laptop is confirmed infected with a loader that beacons to `beacon.ledger-sync.example`. The same email went to 12 people; two others clicked the link but you don't know if they ran the file. A colleague proposes one action: "block the domain on the firewall and we're done." What would you add, and why?

??? success "Answer and explanation"
    A firewall (network) block only protects devices while their traffic passes through it — the infected laptop calls home again as soon as it's used outside the office without a forced VPN, and if the domain changes IP or the malware has a fallback, the block fails. It also does nothing about the trigger or the stolen identity. Add: **EDR isolation** of the confirmed laptop (host-based, works anywhere); a **DNS/proxy block of the name** after a historical check (better than an IP); **purging** the email from all 12 mailboxes and blocking the sender and URL so nobody else runs it; an organisation-wide **hash block** of the downloaded file; **checking the two other clickers' hosts** (EDR telemetry, process creation and connections to the domain) and isolating them if they ran it; and **identity actions** for the infected user — revoke sessions and tokens, reset password and MFA — because a loader often steals credentials and sessions. Finally, hunt for any other host that contacted the domain in the last 30 days to confirm the scope.

### Question 2

Your SOC manager says: "Management won't let us block anything because they think we'll break the business, and honestly we've never done it, so maybe they're right." Explain the trap they're describing and propose a concrete plan to get out of it.

??? success "Answer and explanation"
    This is the **empowerment trap**: analysts aren't trusted, so they aren't empowered, so they never practise containment and can't build the skill, so they remain "not skilled enough to be trusted" — a circle that never breaks on its own, while attacks run longer than they need to. A plan: (1) start with the **two or three most senior analysts** and a narrow scope (for example, domain blocks on the proxy and DNS, and isolating workstations, not servers); (2) run a **detect-only trial** for 30 days — log every block the SOC would have made and what it would have hit; (3) apply a **four-eyes rule** and a **mandatory historical check** to every proposed block, with a never-block allow-list for critical services; (4) report the results to management in numbers: how many proposals, how many correct, what the mistakes were and how the safeguards would catch them, and how much faster containment would have been than the current process; (5) meanwhile, keep a **delay log** of real cases where waiting cost something; (6) expand rights step by step as analysts meet clear criteria. Managers get predictability and evidence; analysts get control and growth.

### Question 3

Before blocking `files.sharepoint-docs.example`, an analyst runs the historical check: over 30 days, 47 internal hosts from four departments made 12,600 requests to it, on 29 of 30 working days. The threat feed that flagged it rates it "high confidence malicious". What should the analyst do?

??? success "Answer and explanation"
    **Stop before blocking.** 47 hosts across four departments, used almost every working day, is the signature of a business service — the check says a block would very likely break something. That doesn't mean the feed is wrong; it may be a legitimate service that was compromised, a shared platform where one tenant is malicious, or a false positive in the feed. Next steps: find out what the service is from the asset owners and the URL paths requested (which paths, which hosts, how the traffic looks before and after the feed's date); look for a **narrower** block — a specific subdomain or URL path the feed actually points to; check whether any host shows signs of the malicious behaviour (new processes, downloads, beacons); involve the service owner; and record the history check, the decision and the reason in the case. If there is clear evidence of active harm and no narrower option, escalate the decision with the business owner rather than blocking silently. This is exactly the mistake the historical check exists to prevent.

## Related { #related }

- [Choosing a Response](../intrusion-response/choosing-response.md) — response patterns, opportunistic vs targeted attacks, search before you block
- [SOAR Use Cases and Tools](../automation/use-cases-tools.md#blocking) — automated blocking with four-eyes approval and a block ledger
- [Growth, Skills, Empowerment and Creativity](../soc-life/growth-skills-empowerment.md) — the empowerment ladder
- [Burnout and the SOC Human Capital Model](../soc-life/burnout-human-capital.md) — why disempowerment drains a SOC
- [Mental Models](../mental-models/index.md) — the incident-response cycle
- [Endpoint Defense](../endpoint-defense/index.md) — EDR and host firewalls as containment tools
