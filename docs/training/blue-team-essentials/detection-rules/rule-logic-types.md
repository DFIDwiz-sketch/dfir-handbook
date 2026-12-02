---
title: "Rule Logic Types — Deny and Allow Lists, Spike, Flatline and Frequency Thresholds, New-Term, Cardinality and Sequence Rules, and Why Simple Wins"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - siem
---

# Rule Logic Types — Deny and Allow Lists, Spike, Flatline and Frequency Thresholds, New-Term, Cardinality and Sequence Rules, and Why Simple Wins { #rule-logic-types }

!!! abstract "What this page covers"
    The previous page was about *what* to test in a log: exact values, several attributes together, measurements and regex patterns. This page is about the **trigger logic** that wraps those tests — the handful of rule shapes almost every SIEM offers. It covers **deny lists** (enumerate known bad) and **allow lists** (enumerate known good), why allow lists catch the unknown and why they only work on **low-cardinality** fields; how the two **combine for coverage**, shown with antivirus plus application control; **threshold rules** in their three forms — **spike** (too much), **flatline** (too little) and **frequency** (X events in Y time) — with worked numbers showing why the reference point matters; **new-term** ("first contact") rules as a self-maintaining allow list, plus **changed-value** and **cardinality** rules; **sequence rules** (A followed by B), their high precision and their false negatives; and the guiding principle that the best analytics are the **simplest**: detect each link of an attack rather than the whole chain, and avoid **over-specification**. Windows events **4625**, **4624**, **4672**, **7045**, **1102** and application-control events are explained where they appear, with ATT&CK mappings. Then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, service names, IPs, counts and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. Most SIEM analytics use one of a few trigger shapes: **lists** (deny/allow), **thresholds** (spike, flatline, frequency), **field-value changes** (new term, changed value, changed count) and **sequences** (event A then event B).
2. **Deny lists** enumerate known bad (intel, AV signatures, forbidden actions). They are precise but only ever find what someone already knows.
3. **Allow lists** enumerate known good and alert on everything else, so they catch **unknown** bad. They are only manageable on **low-cardinality** fields — a hundred hostnames, yes; every URL on the internet, never.
4. Deny and allow lists cover each other's blind spots: antivirus (deny) plus application control (allow) is the classic pair.
5. **Threshold rules** need a reference point. An absolute number ignores natural daily and weekly swings; a comparison with the previous window or with the same time last week usually works better. **Frequency** rules (X in Y minutes) are the standard way to catch brute force, tunnelling and scanning.
6. **New-term rules** learn the values seen over a history window and alert on anything new — an allow list that maintains itself. **Cardinality** rules count distinct values instead of listing them.
7. **Sequence rules** are very precise when they fire but depend on predicting the attack exactly; any variation becomes a false negative.
8. Keep it simple: write many small rules that each catch **one link** of the attack chain, not one giant rule for the whole chain. Over-specified rules look impressive and miss the next variant.

## Why this matters in a SOC { #why }

When you open an alert, the first useful question is "what kind of rule fired?" — because each shape fails in its own typical way. A deny-list alert is usually right about the indicator but tells you nothing new. An allow-list alert is often an inventory gap rather than an attack. A threshold alert may simply mean it is month-end. A new-term alert on day one of a rule may be a baseline that was never learned. A sequence alert that fires is probably real — but the quiet sequence rule may be missing the attacks that took a slightly different path.

Knowing the shapes also tells you which tool to reach for when you write or tune a detection. Most bad tuning decisions come from using the wrong shape: a deny list where an allow list belonged, an absolute threshold on data that swings with business hours, or a long sequence where a single atomic event would have been enough.

## The common trigger conditions { #overview }

| Shape | Question it asks | Example |
| --- | --- | --- |
| **Deny list** | Is this value on the "never" list? | Domain is on the threat-intel list |
| **Allow list** | Is this value **not** on the "expected" list? | Domain admin logged on to a host that is not a domain controller |
| **Spike** | Is there suddenly too much? | POST requests to the web server up 10× |
| **Flatline** | Is there suddenly too little or nothing? | Log count from a domain controller dropped to zero |
| **Frequency** | Did X events happen within Y time? | 10 failed logons in 5 minutes |
| **New term** | Have we ever seen this value before? | A service name never seen in the last 30 days |
| **Changed value / count** | Did a value or the number of distinct values change? | A sixth host appeared in a five-host cluster |
| **Sequence** | Did event A happen, then event B? | 10 failed logons, then a successful one |

## Lists { #lists }

### Deny lists: enumerate known bad { #deny }

A deny list is the simplest rule there is: a list of things we never want to see, and an alert when one of them appears. A huge share of security detection is built this way: hashes compared to known-bad programs, IPs and domains compared to known-bad infrastructure, antivirus signatures, and policy lists such as "these accounts must never log on outside business hours" or "nobody may open this folder".

Its weakness is built in. Enumerating **all** bad is impossible, because what is bad changes every day. A deny list only finds what someone has already identified — and the most capable attackers are exactly the ones using infrastructure and tools nobody has listed yet. That does not make deny lists useless (antivirus and threat intel catch a great deal); it means they cannot be your only kind of rule.

### Allow lists: enumerate known good { #allow }

An allow list turns the question around: every value that appears must be on the list of expected values, and anything else raises an alert. Enumerating known good is far easier than enumerating all possible bad in almost every situation — you know which programs you run, which hosts talk to which, and which accounts should log on where. Because the rule says "anything not expected", it catches **unknown** bad: new malware, zero-days, an attacker's own tools. This is also why an inventory of hardware and software sits at the very top of well-known control frameworks (the first two CIS Controls): without knowing what is normal, you cannot write this kind of rule at all.

**Worked example — where may domain admins log on?** At Saltbush Freight, members of Domain Admins should only ever log on to the three domain controllers and two privileged access workstations. Everything else is suspicious: an attacker who steals a domain admin credential (**T1078.002**, Valid Accounts: Domain Accounts) almost always uses it somewhere it does not belong.

Two Windows events help here. **4624** ("An account was successfully logged on") is written on the computer that *received* the logon, with fields such as `TargetUserName`, `LogonType` and `IpAddress`. **4672** ("Special privileges assigned to new logon") is written right after a 4624 when the new session holds powerful privileges such as `SeDebugPrivilege` or `SeTakeOwnershipPrivilege` — in practice, an administrator-level logon. Attackers care because every privileged logon they make leaves this pair on the destination, so it is one of the most useful places to catch credential misuse and lateral movement.

The rule as pseudo-logic:

```text
allowed_admin_hosts = [SBF-DC01, SBF-DC02, SBF-DC03, SBF-PAW01, SBF-PAW02]
domain_admins       = members of group "Domain Admins"   (refreshed hourly from the directory)

FOR EACH event WHERE EventID = 4624
    AND TargetUserName IN domain_admins
    AND Computer NOT IN allowed_admin_hosts
  -> ALERT "Domain admin logon outside approved hosts"
```

Line by line: the first list is the five approved hosts; the second is the current membership of the Domain Admins group, refreshed from the directory so it stays correct; then, for every successful logon (4624) by one of those accounts on a computer **not** on the approved list, raise an alert. Example hit:

```text
ALERT  Domain admin logon outside approved hosts
  EventID=4624  Computer=SBF-WS-0213.sbf.example  TargetUserName=adm.kowalski
  LogonType=3   IpAddress=10.20.1.25
```

A domain admin making a network logon (type 3) to an ordinary workstation is either a policy breach to fix or an attacker moving with stolen credentials. Either way it deserves attention, and no threat-intel feed could have produced it.

### Cardinality: why allow lists only work on some fields { #cardinality }

**Cardinality** means "how many different values can this field have?" It decides whether an allow list is realistic.

| Field | Approximate cardinality at Saltbush Freight | Allow list feasible? |
| --- | --- | --- |
| Domain controller hostnames | 3 | Easily |
| Workstation hostnames | 1,100 | Yes, from the asset inventory |
| Approved admin tools (file hash or signer) | ~60 | Yes |
| Service names on servers | ~400 | Yes, but needs maintenance — or a new-term rule (below) |
| External domains visited | Hundreds of thousands, changing daily | No |
| Full URLs | Effectively infinite | Never |

Low-cardinality fields with a stable set of values are where allow lists shine. On high-cardinality fields, use deny lists, enrichment (rank, age, prevalence) or new-term logic instead.

## Combining approaches for full coverage { #combining }

Deny lists and allow lists are not rivals; each covers what the other cannot.

```text
        +-----------------------------+-----------------------------+
        |   Bad things you KNOW       |   Bad things you DON'T know |
        |   about                     |   about                     |
        |                             |                             |
        |   caught by DENY lists      |   caught by ALLOW lists     |
        |   e.g. antivirus, intel     |   e.g. application control  |
        +-----------------------------+-----------------------------+
                  together: much better detection coverage
```

The classic real-world pair is **antivirus plus application control**. Antivirus is a deny list: it compares files and running programs with a database of known-malicious samples, and it is very good at the known. Application control (AppLocker, or the newer App Control for Business, formerly WDAC) is an allow list: only programs approved in advance may run, so unknown malware is stopped even if no antivirus engine has seen it.

In the SOC the two produce alerts of very different meaning:

| Alert | Event examples | What it usually means |
| --- | --- | --- |
| Antivirus detection | Defender **1116** (malware detected), **1117** (action taken) | Something known-malicious was (almost) run. A near-certain true positive about the file — then ask how it got there |
| Application-control block | AppLocker **8004** (EXE/DLL blocked; **8003** is the audit-mode "would have been blocked"); App Control **3077** (blocked; **3076** audit) | Something not on the allow list tried to run. Could be unknown malware — or software you forgot to approve. Will catch practically every new executable, known or not |

Execution of a malicious file by a user is **T1204.002** (User Execution: Malicious File); both controls are aimed squarely at it.

If a full allow list feels too noisy or too much work, the **new-term** rule below is a useful middle ground between the two.

## Thresholds { #thresholds }

Threshold rules look at **how much** rather than **what**. There are three forms.

### Spike: too much { #spike }

A spike rule looks for an unexpected jump in a count or a volume. The key design choice is the **reference point** you compare against:

1. **An absolute value** — "more than 5 GB outbound per hour".
2. **Relative to the moment before** — "5× more in the last hour than in the hour before".
3. **Relative to the norm for this time** — "10× more than the same hour last week" (or yesterday).

**Worked example — weekend exfiltration from a file server.** SBF-FS01 normally sends about 3 GB per hour out during weekday working hours and around 0.05 GB per hour on weekend nights. An attacker copies data out on Saturday from 01:00 to 05:00 at a steady 0.8 GB per hour, slow enough to look unremarkable (exfiltration over a web or cloud channel would be **T1041** or **T1567**).

| Saturday hour | Outbound GB | Same hour last Saturday | Rule 1: > 5 GB/h | Rule 2: > 5× previous hour | Rule 3: > 10× same hour last week |
| --- | --- | --- | --- | --- | --- |
| 00:00 | 0.05 | 0.06 | – | – | – |
| 01:00 | 0.80 | 0.05 | – | **fires** (16×) | **fires** (16×) |
| 02:00 | 0.82 | 0.04 | – | – (1.0×) | **fires** (20×) |
| 03:00 | 0.79 | 0.05 | – | – | **fires** (16×) |
| 04:00 | 0.81 | 0.06 | – | – | **fires** (13×) |
| 05:00 | 0.06 | 0.05 | – | – | – |

Reading the table: the **absolute** rule never fires — the attacker simply stays under 5 GB per hour, which is easy when nobody else is using the network. The **previous-hour** rule fires once, on the step up, then goes quiet because 0.8 compared with 0.8 is not a spike. The **same-time-last-week** rule fires every hour of the theft, because it knows what a normal Saturday night looks like. Its weakness: it will also fire on the weekend when a large patch or backup job runs for the first time. That is why rule 3 works best with enrichment such as "is there a change ticket?" or "is the destination our backup provider?"

Keeping track of "normal for this hour on this weekday" by hand is tedious; this is exactly where statistical baselines and machine learning in the SIEM help. Absolute numbers and simple multipliers can still be set by analysts after a look at historical data.

### Flatline: not enough { #flatline }

A flatline rule is the mirror image: alert when a count drops by some factor, or to zero, compared with a reference point. Classic uses:

- **A log source goes silent.** The domain controller that normally sends 40,000 events an hour sends none. Causes include a broken agent or pipeline (very common) — or an attacker stopping logging (**T1562.002**, Impair Defenses: Disable Windows Event Logging).
- **The security log is cleared.** Event **1102** ("The audit log was cleared") is written to the Security log when someone clears it; attackers do it to remove their tracks (**T1070.001**, Indicator Removal: Clear Windows Event Logs). A flatline right after a 1102 is a strong combination.
- **A security control stops reporting.** EDR heartbeats, antivirus updates or firewall logs disappearing from one host.

Flatline rules are among the most valuable and most forgotten: a SOC is blind exactly where data stopped arriving, and nobody notices an absence unless a rule looks for it.

### Frequency: X events in Y time { #frequency }

Frequency rules count events within a time window and alert when the count reaches a threshold. They are simple to set up and excellent at catching anything done at high volume from one source.

The classic case is password guessing (**T1110.001**, Brute Force: Password Guessing). Windows event **4625** ("An account failed to log on") is written on the computer that rejected the logon. Useful fields: `TargetUserName` (the account tried), `IpAddress` and `WorkstationName` (where it came from), `LogonType`, and `Status`/`SubStatus`, which say why it failed — `0xC000006A` means a wrong password for an existing account and `0xC0000064` means the username does not exist (a sign of guessing names). Attackers care because every wrong guess leaves one 4625, so guessing at speed produces a burst.

```text
RULE brute_force_single_account
  COUNT events WHERE EventID = 4625
  GROUP BY IpAddress, TargetUserName
  WINDOW 5 minutes
  ALERT WHEN count >= 10
```

Line by line: count failed logons; keep a separate count for each pair of source address and target account; use a sliding five-minute window; alert when one pair reaches ten.

```text
ALERT  brute_force_single_account
  IpAddress=10.20.9.77  TargetUserName=j.ferris  count=37  window=10:41:00-10:46:00
  SubStatus breakdown: 0xC000006A x 37
```

Thirty-seven wrong passwords for one real account from one address in five minutes is not a forgetful user.

The same shape covers many attacks:

| Attack | What to count | Example threshold |
| --- | --- | --- |
| DNS tunnelling (**T1071.004**, exfiltration **T1048**) | Queries from one host to subdomains of one registered domain | > 300 in 10 minutes |
| SQL injection attempts (**T1190**) | Requests with error responses from one source to one web app | > 50 in 5 minutes |
| Network scanning (**T1046**) | Distinct destination ports or hosts contacted by one source | > 100 in 1 minute |
| Account lockouts | Event **4740** (account locked out) across the domain | > 20 in 15 minutes |

!!! tip "[Supplement] Spraying slips under per-account counts"
    **Password spraying** (**T1110.003**) tries one or two common passwords against hundreds of accounts, so no single account ever reaches ten failures in five minutes. The `GROUP BY IpAddress, TargetUserName` rule above stays silent. The fix is a second rule that counts **distinct accounts per source**: "one `IpAddress` with failed logons for more than 25 different `TargetUserName` values in 30 minutes". That is a cardinality-style rule — the next section.

## Field-value rules: new term, changed value, cardinality { #field-value }

### New-term ("first contact") rules { #new-term }

A new-term rule asks one question: **have we ever seen this value in this field before?** It is one of the most useful and underused rule types, because it gives you most of the benefit of an allow list with almost none of the maintenance.

How it works:

1. Search all values seen in a field over a **history window** (for example 30 days).
2. Load them into an internal "seen before" list — effectively an allow list built from the past.
3. Alert whenever a value appears that is not on the list.
4. Add the new value to the list so it does not alert again.

Instead of deciding in advance what is good, you assume that what happened recently was normal and that the set should not change much. Good candidates: new program hashes on servers, new **service names**, new autorun entries, new antivirus detection names, new parent-child process pairs, new countries for an account's logons, new admin tools.

**Worked example — new services on servers.** Event **7045** ("A service was installed in the system", in the **System** log) records the service name, the program path (`ImagePath`), the start type and the account. Attackers install services for persistence and to run code as SYSTEM (**T1543.003**, Create or Modify System Process: Windows Service), and remote-execution tools create short-lived services on their targets (**T1569.002**, System Services: Service Execution). Because servers rarely gain new services, a new-term rule on `ServiceName` is a quiet, sharp detector.

```text
RULE new_service_on_server
  FIELD      ServiceName  (EventID = 7045, host role = server)
  HISTORY    30 days
  ALERT WHEN value not seen in history
  THEN       add value to history
```

What a week looks like at Saltbush Freight:

| Day | New service names | Alert? | Outcome |
| --- | --- | --- | --- |
| Mon | `VendorBackupAgent` on 40 servers | 1 alert (grouped) | Planned backup rollout — closed with the change ticket, now in history |
| Tue | none | – | – |
| Wed | `VendorBackupAgent` on 2 more servers | – | Already in history: silent |
| Thu | `wsvc_7f3a1c` on SBF-APP07, `ImagePath=C:\Windows\Temp\wsvc.exe` | **1 alert** | Random-looking name, program in a temp folder: attacker's remote execution. True positive |
| Fri | none | – | – |

Over the same week, 7045 events occurred more than 900 times (updates restarting and re-registering existing services). The new-term rule turned 900 events into two alerts, one of them a real intrusion.

!!! warning "[Caution] Know the weaknesses of new-term rules"
    - **The baseline may already be poisoned.** If the attacker was in the environment during the history window, their service or tool is "normal" to the rule. Review the initial baseline once before trusting it.
    - **Day one is noisy.** A new rule (or a new data source) with too short a history fires on everything. Use a long enough window and expect a short settling period.
    - **"Seen once" is not "approved".** After the first alert the value goes quiet forever, so that first alert must be properly worked, not bulk-closed.
    - **High-cardinality fields stay noisy.** New-term on external domains or URLs fires constantly; restrict it to fields with a fairly stable set of values, or scope it (for example new domains for servers only).

### Changed value and changed count (cardinality) rules { #cardinality-rules }

Two close relatives:

- **Changed value** — alert when a field that should stay constant changes: the parent process of a long-running service, the account a scheduled task runs as, the certificate a server presents.
- **Changed count / cardinality** — alert when the **number of distinct values** in a set changes, without caring which values they are. For a company of 10 employees, the cardinality of `username` is 10. Suppose one network segment always has exactly five systems online, but which five changes as they rotate. You cannot list them, but you can alert if the distinct count of active hosts drops to four (one went offline) or rises to six (someone added a machine).

The password-spraying rule above is a cardinality rule too: it does not care which accounts were tried, only **how many different ones** one source tried.

```text
RULE password_spray_from_one_source
  COUNT DISTINCT TargetUserName WHERE EventID = 4625
  GROUP BY IpAddress
  WINDOW 30 minutes
  ALERT WHEN distinct_count > 25
```

## Sequence-based rules { #sequence }

A sequence rule fires only when events happen **in a defined order**, usually tied together by a shared field (same host, same user) and within a time limit.

```text
Event A  --->  Event B  --->  (Event C)  --->  ALERT
```

Two examples, as pseudo-logic:

```text
RULE guess_then_success
  SEQUENCE BY IpAddress, TargetUserName  WITHIN 10 minutes
    STEP 1: at least 10 x EventID 4625
    STEP 2: 1 x EventID 4624
  -> ALERT "Successful logon after repeated failures"

RULE bad_domain_then_executable
  SEQUENCE BY source.ip  WITHIN 2 minutes
    STEP 1: DNS query for a domain with reputation = poor (or age < 7 days)
    STEP 2: proxy download with mime = application/x-msdownload from the same domain
  -> ALERT "Executable downloaded from poor-reputation domain"
```

In the first rule, the same source and account produce ten or more failures, then a success, all within ten minutes: the guessing worked. Whether that is a user who finally remembered their password or an attacker who found it, it is worth a look — and it is much rarer than either event alone. The second rule links a lookup of a poorly rated or newly registered domain to an executable download from it two minutes later.

Most SIEMs have a native way to express this. In Elastic's EQL, for example, a two-step version of the first rule looks like this:

```text
sequence by source.ip, user.name with maxspan=10m
  [authentication where event.outcome == "failure"]
  [authentication where event.outcome == "success"]
```

`sequence by source.ip, user.name` — the steps must share the same source address and user; `with maxspan=10m` — all steps within ten minutes; each bracketed line is one step, in order. Counting "at least ten failures" in step 1 is done with the platform's repeat or threshold features, or by combining a frequency rule with the sequence.

Pros and cons:

- **Pro:** when a well-chosen sequence fires, it is very likely a true positive, because the combination is so specific. Some attacks can only be detected with high fidelity this way.
- **Con:** you are betting that the attack will happen in exactly that order, with exactly those events, inside exactly that window. Any difference — eleven minutes instead of ten, a Kerberos failure instead of an NTLM one, a download through a different domain — produces a **false negative**, silently. Sequence rules are easy to **over-tune**.

## Keep it simple { #keep-it-simple }

With all these options, what should guide you? A SIEM will happily let you write a rule that says "brute-force attempt, then an IDS alert for the same host, then an unknown program running, then a large upload". It looks like the perfect detection. It is usually a bad idea.

Think of a burglar alarm. You could design one that only sounds if the back door is forced **and then** the hallway sensor trips **and then** the safe is opened. It would almost never give a false alarm — and it would miss the burglar who climbed in through a window. Real alarms put a simple sensor on each door, each window and each room, and any one of them going off gets attention.

Detection works the same way. Each step of a real attack is chosen from a grab bag of options: the attacker can phish or exploit, can run PowerShell or a compiled tool, can exfiltrate over the web or over DNS. A rule that demands one particular combination will miss most of the others. The better approach is to write **many simple rules, each catching one link of the chain in the easiest reliable way** — a malicious attachment, an exploitation attempt, a new service, an admin logon in the wrong place, an unusual upload — all independent of each other. The phrase people use for this is: **detect the links, not the chain.**

Why it works:

- **The attack is more likely to trip something**, because no rule depends on the others.
- **Simple rules are easy to understand**, so analysts know what an alert means and what to check.
- **Simple rules are easy to maintain** when log formats, tools or attacker habits change.
- **You do not need the whole story at the start** — one reliable hint is enough. Once you have it, the investigation (and your other data) reconstructs the rest.

!!! tip "[Supplement] Getting the benefits of a chain without its fragility"
    Many SOCs now let the atomic rules write low-severity **risk events** against a user or host instead of each alerting on its own, and raise a single alert when one entity collects enough risk from different rules in a period (risk-based alerting). That gives you the "several things happened to the same host" signal a sequence rule promises — without demanding a particular order or a particular set of steps. Sigma's correlation rules (covered with Sigma in the next page) express event-count, value-count and temporal combinations of simple rules in the same spirit.

## Over-specification { #over-specification }

Sequence rules make it particularly easy to slide into **too specific**. Here is a rule Saltbush Freight once had, written after an incident:

```text
RULE apt_chain_2025_incident
  SEQUENCE BY host  WITHIN 30 minutes
    STEP 1: email attachment opened, file name ends with ".iso"
    STEP 2: process "powershell.exe" with "-enc" in command line, parent "explorer.exe"
    STEP 3: EventID 7045 with ServiceName starting "upd"
    STEP 4: outbound connection to TCP 8443
```

It describes the incident perfectly. Now look at what happens with small variations an attacker could make without trying:

| Variation | Which step breaks | Result |
| --- | --- | --- |
| Attachment is `.img` or `.zip` instead of `.iso` | Step 1 | Missed |
| Uses `pwsh.exe`, or `-EncodedCommand`, or a script file | Step 2 | Missed |
| Uses a scheduled task instead of a service | Step 3 | Missed |
| Service named `WinTelemetry` | Step 3 | Missed |
| C2 on port 443 | Step 4 | Missed |
| Steps spread over 2 hours | Window | Missed |

Six easy changes, six misses. The rule only catches **that exact incident replayed**. Compare it with four independent simple rules: "disk image or archive attachment opened", "encoded PowerShell launched by a user's shell", "new service on a workstation (new-term)", "first-time outbound connection on an unusual port from a workstation". Each one would catch most of the variants above.

Some SIEM rule wizards let you stack conditions almost without limit. Before using that power, ask whether a simple search, a deny list, a frequency rule or a new-term rule would catch the same thing. Keep a sequence rule only when the condition you need really is a sequence — and back it up with simple rules on the individual events in the chain.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The trigger shapes (deny, allow, spike, flatline, frequency, new term, changed value, cardinality, sequence), the low-cardinality rule for allow lists, deny-plus-allow coverage, the importance of the reference point for thresholds, and "detect the links, not the chain" are all fundamental and unchanged. Windows events **4624**, **4625** (with `SubStatus` `0xC000006A`/`0xC0000064`), **4672**, **4740**, **7045**, **1102**, AppLocker **8003**/**8004** and App Control **3076**/**3077** behave as described. ATT&CK **T1078.002**, **T1110.001**, **T1110.003**, **T1543.003**, **T1569.002**, **T1562.002**, **T1070.001**, **T1204.002**, **T1071.004**, **T1048**, **T1190**, **T1046**, **T1041** and **T1567** are current. Inventory of enterprise assets and of software are still the first two CIS Controls (v8.1).

!!! info "[Changed] What has changed"
    - **These shapes are named rule types now.** Elastic Security has built-in threshold, new-terms (with a configurable history window), EQL sequence and ES|QL rule types; Microsoft Sentinel has scheduled analytics with anomaly functions and UEBA; Splunk's security product line offers risk-based alerting. You configure many of the patterns on this page instead of hand-building them.
    - **Risk-based and entity-centred alerting** has become a mainstream way to combine many simple rules without writing fragile chains.
    - **Sigma correlation rules** (part of the Sigma specification since version 2) let vendor-neutral rules express event counts, distinct-value counts and temporal or ordered combinations of other rules.
    - **Baselines are increasingly automatic.** UEBA and ML features learn "normal for this hour" per user and host, which makes relative spike and flatline rules much easier than in the past.
    - **Identity has moved to the cloud.** Brute force and spraying increasingly target cloud sign-in logs (Entra ID, other identity providers) rather than on-premises 4625 events; the same frequency and cardinality logic applies to those fields.
    - **Application control has been renamed.** Windows Defender Application Control is now App Control for Business; AppLocker still exists.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't set absolute thresholds on data that swings** with business hours, weekends or month-end; compare with a sensible reference period.
    - **Don't count only per account** for logon failures; add a distinct-accounts-per-source rule or spraying goes unseen.
    - **Don't trust a new-term baseline you never reviewed**, and don't bulk-close first-time alerts.
    - **Don't forget flatline rules for your own log sources.** A silent sensor looks exactly like a quiet day.
    - **Don't replace simple rules with an incident-shaped sequence.** Keep sequences as a supplement, with atomic rules underneath.

## Practice questions { #quiz }

### Question 1

You want to know whenever a new piece of software runs on your 40 production servers, but you cannot maintain a full allow list of every approved executable. Which rule type would you use, how would you set it up, and what are its two biggest weaknesses?

??? success "Answer and explanation"
    A **new-term** ("first contact") rule on the executable's hash (or path plus signer) from process-creation events (Sysmon 1 or 4688) for hosts with the server role. Set it up by learning all values seen over a history window (for example 30 days), alerting whenever a value not in that history appears, and adding each new value to the history after it alerts. It behaves like an allow list that maintains itself.

    Weaknesses: **(1) a poisoned baseline** — if an attacker's tool was already running during the history window, it is treated as normal; review the initial baseline. **(2) First alerts are the only alerts** — after one alert the value is silent forever, so the first alert must be worked properly; and the rule is noisy on day one or after big software changes (patching can add new hashes, so hash plus signer or path often works better than hash alone). It also only works because the server software set is fairly stable (low cardinality); on user laptops it would be much noisier.

### Question 2

A rule alerts when more than 5 GB leaves the network per hour. During an investigation you find that an attacker exfiltrated 3 GB on a Sunday night over four hours and the rule never fired. Explain why, and design a better spike rule.

??? success "Answer and explanation"
    The rule uses an **absolute** threshold. Network volume swings naturally (high on weekdays, very low at night and at weekends), so a limit high enough to stay quiet on a busy Tuesday is far above anything that happens on a Sunday night. The attacker stayed under it (about 0.75 GB per hour) without effort.

    Better: compare each hour with a **relative reference point**, ideally the **same hour on the same weekday** in previous weeks (for example alert at more than 10× the median of the last four Sundays at that hour), possibly per host or per server group. Add enrichment to cut false positives: exclude or down-grade known backup and update destinations, check for change tickets, and raise severity for crown-jewel sources or destinations in unusual ASNs. A comparison with the previous hour also helps catch the first step up, but alone it goes quiet once the transfer rate is steady.

### Question 3

A colleague proposes one rule: "phishing email with a link, followed within 15 minutes by a download of a `.js` file, followed by `wscript.exe` starting PowerShell, followed by a new scheduled task". Give two reasons it is a poor main detection, and say what you would write instead.

??? success "Answer and explanation"
    It is **over-specified**: it only fires when every step happens exactly as imagined, in that order and inside 15 minutes. Any variation — an attachment instead of a link, an `.hta` or `.lnk` instead of `.js`, `mshta.exe` or `cmd.exe` instead of `wscript.exe`, a service or Run key instead of a scheduled task, or a delay of an hour — is a silent false negative. It is also harder to understand and maintain, and it gives you nothing at all if one data source in the chain is missing.

    Instead, **detect the links**: separate simple rules for script files downloaded or opened from email, script hosts (`wscript.exe`, `cscript.exe`, `mshta.exe`) spawning PowerShell, encoded or download-cradle PowerShell, and new scheduled tasks or services on workstations (new-term). Each catches many variants. If you also want the "several things on one host" signal, let them feed risk scores per host or user, or keep the sequence only as an extra high-confidence rule on top of the simple ones.

## Related { #related }

- [Alerting on Log Attributes](alerting-methods-regex.md) — the previous page: what to test inside a rule
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — the context that makes thresholds and lists smarter
- [Login Events (4624, 4625)](../important-events/logins.md)
- [Services, Tasks and USB](../important-events/services-tasks-usb.md) — 7045 and friends
- [Application Control, FIM and Persistence](../endpoint-defense/appcontrol-fim-persistence.md)
- [Inventory, Vulnerabilities and Patching](../endpoint-defense/inventory-vulns-patching.md)
- [DNS Abuse](../dns/dns-abuse.md) — tunnelling volumes
- [Persistence techniques](../../../adversary/persistence.md) · [PsExec and SMB](../../../adversary/psexec-smb.md)
