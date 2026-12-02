---
title: "Detection Outcomes, Sensitivity and Specificity — Where to Draw the Line, Why Zero False Positives Means Misses, and How Enrichment Breaks the Trade-off"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - alert-tuning
  - false-positives
---

# Detection Outcomes, Sensitivity and Specificity — Where to Draw the Line, Why Zero False Positives Means Misses, and How Enrichment Breaks the Trade-off { #sensitivity-specificity }

!!! abstract "What this page covers"
    Every detection rule makes a yes/no decision about every event, and that decision can be wrong in two ways. This page builds the vocabulary and the intuition behind that. **The four outcomes**: true positive, false positive, false negative and true negative — why the false negative is the most dangerous and the false positive the most annoying, and why pushing one to zero drags the other up. **Sensitivity and specificity**: the everyday SOC meaning ("how easily does it fire" vs "how many conditions must be true") and the precise statistical meaning, with a full **confusion-matrix** example computing sensitivity, specificity, precision and false-positive rate for four versions of the same rule, and why rare attacks make even a "99.8% specific" rule mostly noise (the base-rate problem). **Drawing the line**: a worked rule for illegitimate new domain admins in four versions — from "alert on everything" to "overly specific" — with Windows events **4720, 4728, 4732 and 4756** explained, expected monthly alert counts and the attack each version would miss. **The three line positions** (medium, zero false negatives, zero false positives) drawn as pictures, and why a blocking IPS must live at "zero false positives" — with a Suricata `drop`/`alert` rule pair explained line by line and the alert output read field by field. **The better fix: enrichment** — adding data rearranges the problem so the line can separate good from bad, shown with an AppLocker block event (**8004**) before and after enrichment (620 alerts a month → 11). Finally the **five steps to give analytics the best chance at fidelity**, and how to measure false negatives you can't see. The 2026 view and practice questions at the end.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, hashes, rule IDs and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. Every alert decision has four possible outcomes: **true positive** (evil, alert fired), **false positive** (not evil, alert fired — annoying), **false negative** (evil, no alert — the most dangerous) and **true negative** (not evil, no alert).
2. False positives and false negatives are **linked**. With the same data, pushing one down almost always pushes the other up. How tightly they are linked depends on how well the data **separates** good from bad.
3. Most SOCs deliberately tune towards **more false positives** to avoid false negatives — but too many false positives cause fatigue, and fatigue causes missed true positives.
4. In SOC language, **sensitivity** is "how easily does the rule fire" and **specificity** is "how many conditions must be true for it to fire". More conditions = more specific = less sensitive. Statistically, sensitivity = TP ÷ (TP + FN) and specificity = TN ÷ (TN + FP).
5. Because real attacks are **rare**, even a rule with very high specificity can produce alerts that are mostly false. Precision (TP ÷ all alerts) is what the analyst actually feels.
6. The best rule sits where it catches the condition you care about with a tolerable number of false positives — for new domain admins, "any change to privileged groups" beats both "any new account" and "privileged change at night from an odd PC with no ticket".
7. An **IPS** must run at "zero false positives", because a wrong block is a self-inflicted outage. That means accepting false negatives, which is why environments need **both** blocking and detect-only signatures.
8. The real fix is not just moving the line but **rearranging the data**: enrichment, better log features and correlation increase separability, so a rule can be both sensitive and specific. Give analytics the best chance: choose tools with rich fields, turn up logging, use structured formats, enrich, **then** apply analytics.

## Why this matters in a SOC { #why }

Every complaint about a noisy SIEM and every post-incident "why didn't we alert on that?" is the same problem seen from two sides. A SOC that doesn't understand the trade-off swings back and forth: a breach is missed, so rules are loosened and the queue floods; the queue floods, so rules are tightened and the next breach is missed. A SOC that does understand it asks a better question: **"what extra data would let this rule tell the difference?"**

This vocabulary also lets you talk precisely with engineers, vendors and management. "This rule has 2% precision and costs 20 analyst-hours a month" or "we chose this IPS signature set for zero false positives, so these three techniques are detect-only" are statements people can act on. "The SIEM is noisy" is not.

## The four detection outcomes { #outcomes }

A detection rule is a question asked about every event: **"Is this evil?"** The rule answers yes (alert) or no (silence). Reality is also yes or no. Put the two side by side and you get four boxes — a **confusion matrix**:

| | **Alert fired** | **No alert** |
| --- | --- | --- |
| **Actually evil** | **True positive (TP)** — the rule did its job | **False negative (FN)** — evil slipped through silently. **Most dangerous.** |
| **Actually benign** | **False positive (FP)** — analyst time wasted. **Annoying.** | **True negative (TN)** — correctly ignored |

Think of a smoke alarm. Burnt toast setting it off is a **false positive**: irritating, and if it happens every morning someone eventually takes the battery out. A real fire that doesn't set it off is a **false negative**: you don't even know you should be worried. Nobody notices the thousands of quiet, correct **true negatives**, and the occasional real alarm for a real fire is the **true positive** that justifies the whole system.

Back to the SOC:

- **True negatives and true positives** are where you want everything to land. In reality, they never all do.
- **False positives** are the visible pain: every one costs analyst minutes, and a steady flood of them causes **alert fatigue** — analysts start skimming, and skimming eventually closes a real true positive as "same old noise". So false positives aren't harmless; at scale they **create** false negatives in human judgement.
- **False negatives** are the invisible pain. Nothing tells you they happened. You find out weeks later from a threat hunt, a third party or the attacker's ransom note. That is why they are the worst error.

### Why you can't have zero of both { #linked }

If you design a detection strategy in the real world, you will aim for as many true positives and true negatives as possible, and when you must choose, you will usually accept **more false positives to avoid false negatives**. Why not just design for zero of both? Because, for a given set of data, the two errors are **intrinsically linked**: making the rule stricter removes false positives *and* some true positives (which become false negatives); making it looser catches more evil *and* more benign look-alikes.

How tightly they are linked depends on one thing: **how much information you have to separate the evil condition from the benign one.** If the only thing you know about a process is its name, `powershell.exe` run by an admin and `powershell.exe` run by an attacker look identical — the errors are tightly linked. If you also know the command line, the parent process, the user's role and whether the script has ever been seen before, the two cases pull apart — the errors loosen. Hold on to that idea; it is the key to the end of this page.

## Sensitivity and specificity { #sens-spec }

### The everyday SOC meaning { #informal }

In day-to-day detection work the two words are used loosely:

- **Sensitivity** — *how easy is it to trigger the rule?* A rule with one broad condition is highly sensitive.
- **Specificity** — *how many conditions must be true for it to trigger?* A rule with many conditions is highly specific.

In this sense they are **inversely related**: every condition you add makes the rule more specific and necessarily less sensitive, because a more particular situation is needed to set it off.

### [Correction] The precise meaning { #formal }

The terms come from statistics and medical testing, where they have exact definitions. It is worth knowing them, because vendors, data scientists and detection-engineering papers use them this way:

```text
Sensitivity (true positive rate, "recall")  = TP / (TP + FN)
    "Of all the evil that happened, what share did we alert on?"

Specificity (true negative rate)            = TN / (TN + FP)
    "Of all the benign activity, what share did we correctly ignore?"

False positive rate                         = FP / (FP + TN) = 1 - specificity
    "Of all the benign activity, what share did we wrongly alert on?"

Precision (positive predictive value)       = TP / (TP + FP)
    "Of all the alerts we raised, what share were real?"
```

Read each line slowly. Sensitivity and specificity look at **reality** (all evil, all benign) and ask how the rule treated it. Precision looks at **the alert queue** and asks how much of it is real. Analysts live in the queue, so precision is what they feel every day; but precision alone hides the false negatives, which only sensitivity shows.

Note the overlap with the informal meaning: adding conditions does tend to raise specificity and lower sensitivity. The difference is that the formal versions are **numbers you can calculate**, which is far more useful in a tuning discussion.

### Worked example: one rule, four versions, a full confusion matrix { #confusion-matrix }

Saltbush Freight's endpoints produce about **1,000,000 process-creation events a day**. On one test day, a purple-team exercise and a real intrusion together produced **50** malicious events among them (so 999,950 were benign). The detection team tests four versions of a rule for suspicious PowerShell:

| Version | Logic (simplified) | TP | FN | FP | TN |
| --- | --- | --- | --- | --- | --- |
| A — broad | any `powershell.exe` with an `-enc` or `-e` argument | 50 | 0 | 20,000 | 979,950 |
| B — medium | A, and parent is not a known management agent | 40 | 10 | 2,000 | 997,950 |
| C — strict | B, and network connection within 5 s, and outside business hours | 25 | 25 | 5 | 999,945 |
| D — enriched | B, and (script content never seen in the org before **or** user not in IT group **or** host is a server outside the admin tiers) | 49 | 1 | 30 | 999,920 |

Now calculate, step by step, for each version:

| Version | Sensitivity TP÷(TP+FN) | Specificity TN÷(TN+FP) | False positive rate | Precision TP÷(TP+FP) | Alerts per day |
| --- | --- | --- | --- | --- | --- |
| A | 50 ÷ 50 = **100%** | 979,950 ÷ 999,950 ≈ **98.0%** | 2.0% | 50 ÷ 20,050 ≈ **0.25%** | 20,050 |
| B | 40 ÷ 50 = **80%** | 997,950 ÷ 999,950 ≈ **99.80%** | 0.20% | 40 ÷ 2,040 ≈ **1.96%** | 2,040 |
| C | 25 ÷ 50 = **50%** | 999,945 ÷ 999,950 ≈ **99.9995%** | 0.0005% | 25 ÷ 30 ≈ **83.3%** | 30 |
| D | 49 ÷ 50 = **98%** | 999,920 ÷ 999,950 ≈ **99.997%** | 0.003% | 49 ÷ 79 ≈ **62.0%** | 79 |

What the numbers say:

1. **Version A** catches everything and is useless: 20,050 alerts a day, of which one in four hundred is real. Nobody can work that queue.
2. **Version B** looks excellent on paper — 99.8% specificity! — and still produces 2,040 alerts a day where 98% are false. This is the **base-rate problem**: when evil is only 50 events in a million (0.005%), even a tiny false-positive *rate* applied to a huge benign population makes a big false-positive *count*. Never judge a rule by specificity alone.
3. **Version C** is the analyst's dream queue (83% precision, 30 alerts) and the defender's nightmare: it **misses half** the attacks. Attackers who run their PowerShell during business hours, or wait before connecting out, walk straight past it.
4. **Version D** is different in kind, not just degree. It didn't just move the line; it **added information** (script prevalence, user role, host tier) that separates the cases. It nearly matches A's sensitivity with a queue almost as small as C's. The rest of this page explains why that is the real answer.

!!! tip "[Supplement] Where do the false-negative counts come from?"
    In production you can't count false negatives directly — by definition, nothing alerted. The FN column above is only known because the malicious events were **planted** (purple team) or **found later** (investigation). That is why detection testing matters: it is the only way to put a number on sensitivity. See [measuring the misses](#measuring-fn) below.

## Drawing the line: the new domain admin example { #domain-admin }

Suppose you want a rule that catches attackers creating **illegitimate new domain admins** — one of the best rules any Windows environment can have, because an attacker who controls Domain Admins controls the domain. In ATT&CK terms the behaviours are **T1136.002** (Create Account: Domain Account) and **T1098.007** (Account Manipulation: Additional Local or Domain Groups).

### The Windows events involved { #events }

All of these are written to the Security log of the **domain controller** that processed the change, provided "Audit Security Group Management" / "Audit User Account Management" are enabled (they are in most domain controller baselines):

- **4720 — A user account was created.** Fires whenever a new user account is created (on a DC, for domain accounts). Attackers care because a quiet new account is a durable backdoor that survives password resets of existing accounts.
- **4728 — A member was added to a security-enabled global group.** Fires when a user or group is added to a *global* group. **Domain Admins** is a global group, so this is the key event. Attackers care because this one action grants full control of the domain.
- **4732 — A member was added to a security-enabled local group.** On a DC this covers domain-local groups such as the built-in **Administrators** group, which also gives control of the DCs.
- **4756 — A member was added to a security-enabled universal group.** **Enterprise Admins** and **Schema Admins** are universal groups, so additions to them land here.

A simplified 4728 as it reaches the SIEM:

```text
EventID:            4728
Computer:           SBF-DC01.sbf.example
SubjectUserName:    adm.jlee
SubjectDomainName:  SBF
MemberName:         CN=svc_reporting,OU=Service Accounts,DC=sbf,DC=example
TargetUserName:     Domain Admins
TargetDomainName:   SBF
```

Field by field: `Subject*` — **who made the change** (`adm.jlee`); `MemberName` — **who was added** (a service account, which should almost never be a domain admin); `TargetUserName` — **which group** (Domain Admins); `Computer` — the DC that recorded it.

### Four versions of the rule { #four-options }

Saltbush Freight has about 2,000 users, roughly 60 joiners a month, and 3 approved changes to privileged groups a month. Four ways to write the rule:

```text
OPTION 1 - "alert on any log"
  WHEN any event
  THEN alert

OPTION 2 - "alert on any new account"
  WHEN event.id == 4720
  THEN alert

OPTION 3 - "alert on any change to privileged groups"
  WHEN event.id IN (4728, 4732, 4756)
   AND group.name IN ("Domain Admins", "Enterprise Admins",
                      "Schema Admins", "Administrators")
  THEN alert severity = high

OPTION 4 - "the zero-false-positive rule"
  WHEN option 3 matches
   AND time NOT BETWEEN 07:00 AND 19:00
   AND source_host NOT IN privileged_admin_workstations
   AND no open change ticket references member.name
  THEN alert
```

| Option | Sensitivity (catches the condition?) | Specificity | Alerts per month (est.) | What it misses |
| --- | --- | --- | --- | --- |
| 1 | Catches everything | Terrible | ~90 million (every event) | Nothing — and the real alert is invisible in the flood |
| 2 | Partial | Poor | ~60 (every joiner) | Every attacker who adds an **existing** account (like `svc_reporting` above) to Domain Admins — no 4720 at all |
| 3 | Catches every direct addition | Good | ~3 (the approved changes) | Indirect routes (see the tip below), but the condition itself is covered |
| 4 | Poor | Extreme | ~0 | An attacker who acts at 10:30 on a Tuesday from a compromised admin's own workstation — exactly what a careful attacker does |

How to read it:

- **Option 1** is the absurd extreme of sensitivity. You will never miss a domain admin creation, but you will never find it either.
- **Option 2** is more specific and still mostly noise — and it hides a nasty sensitivity gap: you only care about domain admins, not every new hire, and the most common attacker move (promoting an account that already exists) never creates a 4720 at all.
- **Option 3** is probably the best choice. It targets the exact condition — membership change of the most powerful groups — and because legitimate changes are rare, the handful of alerts each month are cheap to verify against change records. Legitimate admins will be added occasionally, so it isn't "perfect", but it is specific **and** sensitive.
- **Option 4** comes from thinking "an attacker would only do this at night, from an unusual PC, without a ticket". Each condition sounds reasonable and each one cuts sensitivity. The result is the "zero false positive" rule — and a rule that produces false negatives against anyone who doesn't match your imagined attacker.

Why is it so hard to write the perfect rule? Because you never have **perfect knowledge** of the environment and of each situation's context. The perfect rule is usually unattainable, so you choose where to set the bar between accepting false positives and accepting false negatives — and you make that choice deliberately, writing down what the rule is known to miss.

!!! tip "[Supplement] Option 3's blind spots, and how to cover them"
    Option 3 covers direct membership changes. Attackers can also reach domain-admin power indirectly: nesting a group they control inside a privileged group (still a 4728/4732/4756, but `MemberName` is a group — make sure the rule doesn't filter it out), changing permissions on the AdminSDHolder object or the domain root (directory-service change events, **5136**), or abusing delegation. These are separate rules. "Option 3 plus a few targeted companions" beats "Option 4".

## Picturing the trade-off { #picture }

Imagine every event in the environment laid out along one axis — "how suspicious does it look to our rule?" — with benign events as `o` and attacks as `x`. A rule can only draw **one vertical line**: everything to the right alerts, everything to the left doesn't. The restriction to a single straight line represents our incomplete knowledge: we can't hand-pick each event.

```text
   less suspicious  ------------------------------------------>  more suspicious

        o  o o  o oo o o  o x o o  o  x o  x  o x  x x  x x x
```

Some `x` sit among the `o` — attacks that genuinely look like normal activity with the data we have. Now try three positions for the line.

**Medium sensitivity and specificity:**

```text
        o  o o  o oo o o  o x o o  o  x o | x  o x  x x  x x x
                            ^          ^  |    ^
                     false negatives      |   false positive
              (x left of the line: missed)|   (o right of the line)
                      NO ALERT            |   ALERT FIRES
```

Both kinds of error. The false negatives are the problem: those are breaches nobody sees until it is too late. So move the line left…

**Zero false negatives (100% of evil detected):**

```text
        o  o o  o oo o o  o | x o o  o  x o  x  o x  x x  x x x
             NO ALERT       |  ALERT FIRES
                            |  every x caught, but look at all the o
                            |  that now alert too: false positives
```

Every attack is caught — at the price of many more false positives. You can't move the marks themselves without changing the data, so to reach complete detection you have to make the rule oversensitive.

**Zero false positives ("IPS mode"):**

```text
        o  o o  o oo o o  o x o o  o  x o  x  o x | x x  x x x
             NO ALERT                              | ALERT FIRES
             x x x  x x  <- all missed             | no o here:
                                                   | zero false positives
```

Now nothing benign alerts — and every attack "in the grey area" is missed. This is the mythical land of zero false positives: without perfect knowledge, the only way to get there is to blind yourself to everything near the edge.

## Zero false positives: the IPS mindset { #ips }

The last picture is exactly how an **IPS** (intrusion prevention system — inline, it can drop traffic) must work, as opposed to an **IDS** (intrusion detection system — it only alerts). If an IDS signature is wrong, an analyst wastes a few minutes. If an IPS signature is wrong, it **blocks legitimate business traffic**: a self-inflicted denial of service. So blocking signatures must sit at the "zero false positive" end, and that inherently means accepting false negatives.

That is why a mature environment runs **both**:

- **blocking** signatures for things that are unambiguously bad (exact known-malicious domains, exploit patterns that can't occur in legitimate traffic);
- **detect-only** signatures for broader, more sensitive patterns, which feed analysts who can apply context.

### Worked example: a drop/alert rule pair in Suricata { #suricata }

Saltbush Freight runs Suricata inline. Two rules for DNS:

```text
drop dns $HOME_NET any -> any any (msg:"SBF block: known C2 domain update-check.bad.example"; dns.query; content:"update-check.bad.example"; nocase; startswith; endswith; classtype:trojan-activity; sid:1000001; rev:1;)

alert dns $HOME_NET any -> any any (msg:"SBF detect: lookup of a .zip top-level domain"; dns.query; content:".zip"; nocase; endswith; classtype:policy-violation; sid:1000002; rev:1;)
```

The first rule, piece by piece:

- `drop` — the **action**: in inline (IPS) mode, discard the packet and raise an alert. In IDS mode it behaves like `alert`.
- `dns $HOME_NET any -> any any` — the protocol (`dns`) and direction: from any port on our networks to anywhere.
- `msg:"..."` — the human-readable alert title.
- `dns.query;` — a **sticky buffer**: the following `content` match is applied only to the DNS query name, not the whole packet.
- `content:"update-check.bad.example"; nocase;` — the text to match, case-insensitively (DNS names are case-insensitive, and attackers know it).
- `startswith; endswith;` — the match must start at the beginning **and** end at the end of the query name, i.e. an **exact** match. Without them, `update-check.bad.example.saltbush.example` or `xupdate-check.bad.example` would match too — a false positive in a rule that blocks.
- `classtype`, `sid`, `rev` — category, unique rule ID (local rules use 1,000,000+), and revision.

This rule is extremely **specific**: one exact name, confirmed malicious by an investigation. False positives are practically impossible, so blocking is safe. It is also not **sensitive**: if the attacker moves to `update-check2.bad.example`, it misses entirely.

The second rule is **sensitive**: any lookup ending in `.zip` (a real top-level domain whose names are easily confused with file names). Some lookups will be legitimate, so it is `alert`, not `drop` — an analyst decides with context.

What the alert from the first rule looks like in Suricata's JSON output (`eve.json`, simplified):

```text
{"timestamp":"2026-11-18T03:12:44.201+0000","event_type":"alert",
 "src_ip":"10.20.4.33","src_port":53122,"dest_ip":"198.51.100.53","dest_port":53,
 "proto":"UDP",
 "alert":{"action":"blocked","signature_id":1000001,"rev":1,
          "signature":"SBF block: known C2 domain update-check.bad.example",
          "category":"A Network Trojan was detected","severity":1},
 "dns":{"query":[{"rrname":"update-check.bad.example","rrtype":"A"}]}}
```

Field by field: `event_type` `alert` — a rule matched; `src_ip` `10.20.4.33` — the internal host that tried the lookup (the host to investigate); `dest_ip` — the DNS server it asked; `alert.action` **`blocked`** — the packet was dropped (in IDS mode, or for the second rule, this would read `allowed`); `signature_id` — which rule; `category`/`severity` — from the classtype; `dns.query.rrname` — the exact name requested. The analyst's question changes from "is this bad?" (already decided) to "why is `10.20.4.33` looking it up?" — a likely infected host (ATT&CK **T1071.004**, application layer protocol: DNS, if the malware uses DNS for C2).

## The better fix: enrichment { #enrichment }

What beats optimising where you draw the line? **Rearranging the items so the line is easy to draw.** When you add visibility, information and enrichment to your logs, or use tools that can correlate across multiple events, you are effectively moving the `o` and `x` apart:

```text
 BEFORE (one feature):
        o  o o  o oo o o  o x o o  o  x o  x  o x  x x  x x x
                    no single line separates them

 AFTER (more features: the space is rearranged):
        o o o o o o o o o o o o o o o o   |   x x x x x x x x x
               NO ALERT                   |   ALERT FIRES
        no false negatives, no false positives
```

Real data is never quite that clean, but it moves in that direction. This is version D from the confusion-matrix example: same events, more information, far better separation.

### Worked example: an application allow-list block, before and after enrichment { #applocker }

Saltbush Freight uses AppLocker in enforce mode on workstations. When it blocks a program, it writes **event 8004** to `Microsoft-Windows-AppLocker/EXE and DLL`. 8004 means "this file was **prevented** from running"; its audit-mode sibling **8003** means "allowed, but would have been prevented if the policy were enforced". Attackers care because user-writable folders (`Downloads`, `AppData`, `Temp`) are where their payloads land, and an allow-list block is often the first and only sign that someone tried to run one (ATT&CK **T1204.002**, User Execution: Malicious File).

**Before: the raw event.**

```text
EventID:     8004
Channel:     Microsoft-Windows-AppLocker/EXE and DLL
Computer:    SBF-WS-0412.sbf.example
TargetUser:  SBF\m.chen
PolicyName:  EXE
FilePath:    %OSDRIVE%\USERS\M.CHEN\DOWNLOADS\INVOICE_0423.EXE
FileHash:    3F9A6C0E...D41B   (SHA-256, shortened)
Fqbn:        -
```

With only these fields, the rule can only be "alert on every 8004". At Saltbush Freight that is about **620 alerts a month**: portable tools, browser updaters running from the profile, a game launcher, a PDF converter — and, somewhere in there, about 4 real malicious files a month. Too sensitive: analysts start bulk-closing them.

**After: the same event, enriched by the SIEM at ingest.**

```text
EventID:                   8004
Computer:                  SBF-WS-0412.sbf.example
TargetUser:                SBF\m.chen
FilePath:                  ...\DOWNLOADS\INVOICE_0423.EXE
FileHash:                  3F9A6C0E...D41B
-- enrichment --
file.signer:               (none)                      <- from EDR file inventory
file.org_prevalence:       1 device                    <- how many of our hosts have seen this hash
file.org_first_seen:       2026-11-18T02:58:10Z        <- 14 minutes ago
file.reputation.malicious: 38 of 70 engines            <- from a multi-engine reputation service
file.edr_verdict:          suspicious
user.department:           Finance
host.criticality:          standard workstation
```

Each added field answers a question an analyst would otherwise answer by hand: *Is it signed? Is it common here? Is it new? Do others think it's bad? Who is the user?*

Now the rule can separate the cases:

```text
WHEN event.id == 8004
 AND (    file.reputation.malicious >= 3
       OR file.edr_verdict IN ("malicious", "suspicious")
       OR (    file.org_prevalence <= 2
           AND file.org_first_seen within last 7 days
           AND file.signer == none ) )
THEN alert severity = high
ELSE record only (searchable, feeds weekly allow-list review)
```

Line by line: only look at blocks; alert if outside opinion says bad (`>= 3` engines, a small threshold to absorb single-engine noise); **or** if our own EDR thinks it's suspicious; **or** if it is rare here, brand new and unsigned — the classic profile of a fresh payload that reputation services haven't seen yet. Everything else is recorded, not alerted, and reviewed in bulk for allow-list improvements.

Result over the next month: **11 alerts** instead of 620, containing all **4** malicious files plus 7 that were worth a look (unsigned, brand-new tools users downloaded). Specificity rose sharply without creating the false negatives that a blunt "only alert at night" condition would have. The takeaway: **the solution to false positives is tuning plus enrichment.** The more relevant data the alert decision can use, the better.

!!! tip "[Supplement] Enrichment has its own failure modes"
    A reputation score of "0 of 70" doesn't mean safe — new and targeted malware is often unknown. That is why the rule above has the "rare, new, unsigned" branch that doesn't depend on outside opinion. Also, if the enrichment source is down, the field is empty: decide whether an empty field means "alert" (safer) or "don't alert" (quieter), and monitor the enrichment pipeline itself.

## Giving yourself the best chance at fidelity { #best-chance }

Analytics downstream can only decide as well as the detail in the logs allows. So the effort starts **upstream**, at log generation and collection, in this order:

1. **Tools** — choose tools that generate the most useful fields. Some tools simply record more than others.
2. **Logging** — configure the tool to produce every meaningful field it can. Don't settle for defaults; they often leave out exactly the security-relevant data.
3. **Formats** — choose the most parseable, dependable output format: structured (JSON, key-value, XML) over free text that needs fragile regular expressions. You want "set it and forget it", not parsers that break on the next software update.
4. **Enrich** — use the SIEM, SOAR or pipeline to add context to the fields you have (reputation, prevalence, asset and user information, geography) and to correlate events.
5. **Analytics last** — only now apply the rules. They have the most complete data they can get, so they have the best chance of a high-fidelity decision.

### Worked example: the five steps for process-execution data { #five-steps-example }

| Step | Weak choice | Strong choice | Why it matters for rules |
| --- | --- | --- | --- |
| 1. Tool | Security log 4688 with defaults | Sysmon event ID 1 (process create) alongside 4688, or EDR telemetry | Sysmon/EDR can add hashes, parent command line and more context than 4688 |
| 2. Logging | 4688 without command line | Command-line auditing on; Sysmon configured to record hashes (SHA-256) | No command line = no way to tell admin PowerShell from attacker PowerShell |
| 3. Format | Forwarded as flat syslog text, parsed by regex | Windows Event Forwarding or an agent sending structured events (XML/JSON) with named fields | A broken parser silently empties fields, and empty fields silently disable rules |
| 4. Enrich | Nothing added | Hash prevalence and first-seen, signer, user department, host tier | Turns "PowerShell ran" into "rare script, non-IT user, on a server" |
| 5. Analytics | Rule on process name only | Rule using command line + parent + enrichment (version D above) | High sensitivity **and** high precision |

The following pages in this section go through each of these steps in detail: which logs carry the most features, how to choose formats, and how enrichment works in practice.

## Measuring the misses { #measuring-fn }

**[Supplement]** Because false negatives are invisible, SOCs that only measure what alerted only ever improve precision — and quietly lose sensitivity. Ways to measure the side you can't see:

| Method | What it tells you about false negatives |
| --- | --- |
| **Purple-team / detection tests** (run a known technique, check if it alerts) | Direct sensitivity per technique: "we tested 34 techniques, 27 alerted" |
| **Retro-hunting** (after a new indicator or technique is learned, search past data) | How many past events a rule should have caught but didn't |
| **Incident reviews** ("which rule should have fired?") | The real-world misses, like the 46-hour incident on the previous section's metrics page |
| **Tuning change review** (before suppressing, check what the suppression would have hidden) | Whether a tuning change is about to create new false negatives |

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The four outcomes, the linked trade-off between false positives and false negatives, the domain-admin rule logic, the IDS-versus-IPS mindset and "enrich before you tighten" are all fundamental and unchanged. Events **4720, 4728, 4732, 4756, 5136**, AppLocker **8003/8004** and Sysmon event ID 1 are current, and so are ATT&CK **T1136.002**, **T1098.007**, **T1204.002** and **T1071.004**. Suricata's `drop`/`alert` actions and the `dns.query`, `startswith` and `endswith` keywords work in current releases.

!!! info "[Changed] What has changed"
    - **Risk-based alerting is mainstream.** Many SIEMs now let rules add *risk points* to a user or host instead of raising an alert each time, and alert only when the accumulated risk crosses a threshold. It is the "rearrange the space" idea in product form: many weak, sensitive signals combine into one specific alert.
    - **Enrichment is mostly built in.** Modern SIEM/XDR platforms enrich at ingest with threat intelligence, asset and identity context, and file prevalence, so version D-style rules are now normal rather than advanced.
    - **Detection testing is continuous.** Open-source test libraries and commercial breach-and-attack simulation make measuring sensitivity a routine, scheduled activity rather than an occasional exercise.
    - **AI triage changes where the line sits.** Some teams now set rules deliberately more sensitive and let an AI triage step (with human review of its verdicts) absorb the extra false positives. That only works if the AI step's own false-negative rate is measured.
    - **Windows tooling names.** Microsoft renamed Windows Defender Application Control (WDAC) to **App Control for Business**; AppLocker still exists and still writes 8003/8004. Microsoft announced in late 2025 that Sysmon functionality would be built into Windows and began testing it in Windows 11 Insider builds in early 2026; check its general-availability status before planning around it.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't chase "zero false positives" on detect-only rules.** It is the right goal for blocking signatures and the wrong goal for detection; it buys a quiet queue with silent misses.
    - **Don't judge a rule by specificity or false-positive rate alone.** With rare attacks, 99.8% specificity can still mean 98% of alerts are false. Look at precision and analyst hours per true positive.
    - **Don't tune by adding "attacker would only…" conditions** (time of day, unusual PC, no ticket) without testing what they make you miss. Every such condition is an assumption the attacker can violate.
    - **Don't put broad patterns in IPS `drop` mode.** A blocking rule needs exact, confirmed matches (`startswith`/`endswith` for names, not loose substrings), or you will cause an outage.
    - **Don't let a failed enrichment silently suppress alerts.** Monitor the enrichment sources and decide deliberately how empty fields are treated.

## Practice questions { #quiz }

### Question 1

A rule for malicious scripts was tested over a day with 1,000,000 benign events and 20 planted malicious ones. It alerted on 16 of the malicious events and 400 benign ones. Calculate sensitivity, specificity, false-positive rate and precision, and explain what an analyst working the queue would experience.

??? success "Answer and explanation"
    TP = 16, FN = 20 − 16 = 4, FP = 400, TN = 1,000,000 − 400 = 999,600.

    - **Sensitivity** = 16 ÷ (16 + 4) = **80%** — one in five attacks is missed.
    - **Specificity** = 999,600 ÷ 1,000,000 = **99.96%**.
    - **False-positive rate** = 400 ÷ 1,000,000 = **0.04%**.
    - **Precision** = 16 ÷ (16 + 400) ≈ **3.8%**.

    The specificity sounds superb, but the analyst sees 416 alerts and only about 1 in 26 is real. That is the base-rate problem: attacks are so rare that a tiny false-positive rate across a huge benign population still dominates the queue. Fatigue sets in, and fatigue turns some of those 16 true positives into human misses. The fix is not just tightening (which would cut the 80% sensitivity further) but adding information that separates the cases — enrichment and better features.

### Question 2

A colleague proposes this rule for new domain admins: "4728 for Domain Admins, only between 22:00 and 06:00, only if the source PC is not a privileged admin workstation, only if there is no change ticket." Explain what the rule gains and loses, and propose a better design.

??? success "Answer and explanation"
    It gains specificity: almost no false positives. It loses sensitivity badly. Every added condition is an assumption about the attacker, and each is easy to violate: attackers work in business hours to blend in, operate from a compromised admin's own workstation (which *is* a privileged workstation), and a missing ticket check can't help if the attacker acts during an unrelated change window. It is the "zero false positive" rule, which produces false negatives.

    Better: alert on **every** membership change (4728, 4732, 4756) to the privileged groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators) — about three alerts a month, each quickly checked against change records. Use the time, source host and ticket information as **enrichment that raises severity**, not as conditions that suppress the alert. Add companion rules for indirect routes (nested groups, AdminSDHolder or domain-root permission changes via 5136).

### Question 3

Your manager asks why the IPS can't simply block everything the IDS alerts on. Explain using sensitivity and specificity, and describe how the two systems should divide the work.

??? success "Answer and explanation"
    IDS alerts are tuned towards sensitivity: they accept false positives because an analyst reviews each one with context, and a wrong alert costs only minutes. An IPS acts without a human, so a false positive is a **blocked legitimate connection** — a self-inflicted outage. Blocking signatures therefore have to sit at the "zero false positive" end of the line, which necessarily means accepting false negatives.

    Divide the work: the IPS blocks only exact, confirmed, unambiguous matches (for example an exact known-malicious domain with `startswith; endswith;`, exploit patterns that can't appear in legitimate traffic). Broader, more sensitive signatures run in detect-only (`alert`) mode and feed analysts, who confirm, enrich and — when something is confirmed — promote the specific indicator to a blocking rule. Both are needed because no single line position gives both zero false positives and zero false negatives.

## Related { #related }

- [Automation Preconditions, Operational Efficiency and Metrics](../soc-life/automation-metrics-issues.md) — the previous section: precision and hours per true positive as SOC metrics
- [Enrichment, normalisation and storage](../log-pipeline/enrichment-normalization-storage.md) · [Log formats and structure](../log-pipeline/formats-structure.md)
- [Accounts, Defender and PowerShell events (4720, 4728, 4732, 4756)](../important-events/accounts-defender-powershell.md)
- [Application control, FIM and persistence (AppLocker 8003/8004)](../endpoint-defense/appcontrol-fim-persistence.md)
- [Prioritising alerts](../alert-triage/prioritising-alerts.md)
- [DNS abuse](../dns/dns-abuse.md)
