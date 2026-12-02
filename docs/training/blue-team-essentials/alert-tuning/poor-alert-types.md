---
title: "Types of Poor Alerts — Low Fidelity, Low Priority, Non-Actionable and High Volume, How to Fix Each, and Using Policy to Raise Fidelity"
tags:
  - training
  - blue-team
  - soc
  - alert-tuning
  - soc-operations
---

# Types of Poor Alerts — Low Fidelity, Low Priority, Non-Actionable and High Volume, How to Fix Each, and Using Policy to Raise Fidelity { #poor-alert-types }

!!! abstract "What this page covers"
    The previous page gave the big picture: how many alerts is right, where a SOC sits on the volume–fidelity map, and why generation rate must not outrun triage rate. This page gets specific. It sorts the alerts analysts hate into **four types** — **low fidelity**, **low priority**, **non-actionable** and **high volume** — and gives each one a diagnosis and a fix that goes after the **root cause**, keeping "band-aids" for when the cause truly cannot be fixed. For low fidelity it separates the **three causes** (a badly written rule, a policy gap that makes normal behaviour look like an attack, and a rule that simply lacks context) and works through rewriting a noisy executable-download rule using fields we already have, with before-and-after numbers. For low priority it shows **automated cleanup, user notification and auto-categorise-to-report** routes. For non-actionable alerts it gives the **three questions** to ask and a **rule-health table** built from closure codes that tells you which rules to switch off at the source. For high volume it reworks a failed-logon rule (Windows **4625**) into a threshold-and-sequence rule and fixes the underlying service-account problem. The last part shows the strongest fidelity tool that is not a rule at all — **policy**: approved protocols and where they may go, where admin accounts may log on, jump boxes, application control and internal firewalls, each turned into a near-zero-noise detection. Then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, rule names, IPs, counts and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. Poor alerts come in **four types**: **low fidelity** (cannot pick out the condition cleanly), **low priority** (accurate but not worth an analyst's time), **non-actionable** (no clear reason to care or nothing to do) and **high volume** (overwhelming, whether right or wrong). One alert can belong to several types.
2. Fix the **root cause** first. Suppressions, auto-closes and "just ignore it" are **band-aids** for when the cause truly cannot be fixed — and they should be written down with a reason and a review date.
3. Low fidelity has **three causes**: a **poorly constructed rule** (fix the logic), a **policy gap** where the detected thing is allowed and common (define a policy or add conditions), or a rule that is as good as its source allows but **lacks context** (enrich and correlate in the SIEM).
4. Most poor rules are **too sensitive**, not too strict. To fix them, look at the data **in aggregate** and use every field you have: source and destination, asset and user groups, HTTP headers, reputation, parent process, file path, signature, command line.
5. **Low-priority** alerts are not wrong, they are just never worth a human. Automate the response, notify the user automatically, or auto-categorise them into a **weekly report** — but do not let them rot in the queue.
6. **Non-actionable** alerts fail three questions: is there a clear action, do we truly care, and do we even run the targeted software? If not, **disable at the source**, not only in the SIEM. Track **closure codes per rule** to find them.
7. **High-volume** alerts are usually the least useful: you are not really being seriously attacked hundreds of times a day. Add positive or negative conditions, find a better detection method, fix the underlying issue — or switch them off. Good alerts are **rare and nearly always right**.
8. **Policy** raises fidelity more than any rule tweak: when the allowed behaviour is narrow (which protocols, which admin logons where, logons only via a jump box, only approved software, controlled internal traffic), **any violation is itself a high-fidelity signal**.

## Why this matters in a SOC { #why }

Every analyst can name "that rule" — the one that fires all day and is never anything. A queue full of such alerts does three kinds of damage. It wastes triage time that real attacks need. It trains people to stop looking carefully, which is how real attacks get closed as false positives. And it erodes morale, because closing the same nothing a hundred times a day is the opposite of the meaningful work that keeps analysts in the job (see [burnout and the human capital model](../soc-life/burnout-human-capital.md)).

The value of a four-type vocabulary is that each type has a **different fix**. If you treat everything as "noise" you reach for one tool — switching rules off or suppressing them — and you will sometimes blind yourself. If you can say "this one is low fidelity because the rule has no context; enrichment will fix it", or "this one is accurate but low priority; it belongs in a weekly report", or "this one is non-actionable; we don't even run that software", you can fix the right thing and explain the decision to your lead.

## The four types of poor alerts { #four-types }

Think of a smoke alarm again. A **low-fidelity** alarm goes off when you make toast — it is detecting something smoke-like but cannot tell toast from fire. A **low-priority** alarm is accurate but about something that does not matter much — a "battery at 80%" chirp. A **non-actionable** alarm tells you something you cannot do anything about and do not care about — "a car drove past". A **high-volume** alarm, right or wrong, goes off so often that everyone in the house learns to ignore it, which is the most dangerous outcome of all.

| Type | What it looks like | Typical examples | Root-cause fix | Band-aid if the cause cannot be fixed |
| --- | --- | --- | --- | --- |
| **Low fidelity** | Detects the right idea but fires on lots of benign activity | "Executable downloaded", "PowerShell with encoded command", "Rare outbound port" | Better logic, a policy, or enrichment/correlation | Lower severity, feed a risk score instead of paging |
| **Low priority** | Accurate, but the activity is not worth an analyst's time | Adware/toolbars, in-browser crypto-mining scripts, file-sharing or social-media policy violations | Automate the response, notify the user, roll into a report | Auto-categorise and close, keep the record |
| **Non-actionable** | No clear action, or a condition you do not care about | Out-of-order TCP handshakes, "Christmas tree" scans, exploit attempts against software you do not run, compliance-only alerts | Disable **at the source** | Route to a log-only index, not the queue |
| **High volume** | Fires constantly, right or wrong — usually also one of the above | Firewall denies, login failures, large transfers, perimeter exploit attempts | Add conditions, use a better method, fix the underlying issue, or turn off | Aggregate (one alert per host per day), throttle |

Two points follow from this table.

First, **high volume is usually a multiplier on another type**, not a type of its own. A low-fidelity rule that fires twice a week is a nuisance; the same rule firing 400 times a day is a crisis. So when you work on a high-volume rule, also ask which of the other three it is — that tells you the real fix.

Second, think about what a **high-volume, high-fidelity** rule would mean: it is right, and it fires all the time. That means you are being successfully compromised all the time. If that is really true, the fix is not tuning; it is prevention (see the [levers on the previous page](alert-volume-strategy.md#levers)). In practice, high-volume rules that claim to be high fidelity usually turn out to be less accurate than people think — measure them.

!!! tip "[Supplement] What counts as a band-aid, and how to apply one safely"
    A band-aid hides the symptom without changing why the alert is bad: a blanket suppression on a host, an auto-close by rule name, dropping severity to "informational" so nobody looks. Sometimes that is the right call (the noisy system belongs to a vendor and cannot be changed this quarter). When you use one, record **what** is suppressed, **why**, **who** approved it, and **when it expires**. A suppression without an expiry date becomes a permanent blind spot that nobody remembers creating — and attackers love long-standing exceptions, because "that host always alerts" is the perfect place to hide.

## Low-fidelity alerts — three different causes { #low-fidelity }

Low fidelity means the rule cannot uniquely identify the condition it is meant to find, so it produces too many false positives. The fix depends entirely on **why**, and there are three common reasons.

### Cause 1 — a poorly constructed rule { #cause-poor-rule }

The author did not understand the best trigger condition, or wrote the rule in a hurry, or tested it on too little data. The logic is too broad. This happens with vendor content as often as with home-made rules. Rules written under time pressure ("just get something in for this new threat by tonight") are the classic source. The fix is to find where the logic went wrong and correct the trigger conditions — worked through in detail [below](#fixing-low-fidelity).

### Cause 2 — a policy gap: the thing you detect is allowed and common { #cause-policy-gap }

Some activity is a strong sign of attack **only if it is not normally allowed**. Take "an executable file was downloaded from the internet". In an organisation where users may not download executables (software comes from a managed portal), that alert is close to high fidelity: almost every hit is either malware or someone breaking policy, and both are worth knowing. In an organisation where everyone may download anything, the same rule fires every time someone installs a browser plugin, a driver or a conference app. The rule did not change; the **environment** made it low fidelity.

You cannot tune your way out of this with clever logic alone, because the malicious downloads and the benign ones look the same at this level. The fixes are:

- **Define a policy** that narrows what is allowed (for example, executables only from a managed software portal or from a list of approved vendor domains), and enforce it where you can. Now the rule detects policy violations, which are rare and worth a look. More on this in [using policy to raise fidelity](#policy).
- **Add conditions** so the rule only fires in the risky subset: unsigned files, uncategorised or newly registered domains, downloads over plain HTTP from a bare IP address, and so on.

### Cause 3 — the rule is as good as it can be, but lacks context { #cause-context }

Sometimes the rule is well written for the data its source can see, but the source simply does not have enough information to tell good from bad. A network IDS sees an exploit attempt for a web-server flaw heading to `10.20.4.15`. Is that dangerous? The sensor cannot know: it does not know what software `10.20.4.15` runs, whether it is patched, or whether the server answered with an error or with data.

This is where **enrichment and correlation** come in, and they usually happen in the SIEM after the sensor forwards the event (see [log enrichment](../detection-fidelity/log-enrichment.md)). Instead of paging straight from the IDS:

```text
IF  ids.signature_category == "web-application-attack"
AND asset_inventory[dest_ip].software CONTAINS ids.targeted_product     # enrichment: is the target even vulnerable?
AND http.response_status IN (200, 500)                                 # correlation: did the server process it?
THEN alert severity=high
ELSE record only (no page)
```

Line by line: the first line is the original IDS detection. The second line looks up the destination IP in the asset inventory and only continues if the server really runs the product the exploit targets — an Apache exploit against an IIS server is noise. The third line correlates with the web-server or proxy response: a `404` means the vulnerable path does not exist, while a `200` or `500` means the server did something with the request. Only when all three are true does an analyst get paged; everything else is still stored for hunting and context. The same raw signal has become a far better alert without changing the signature itself.

### Fixing low fidelity — use every field you already have { #fixing-low-fidelity }

Most poor rules are **too sensitive** rather than too strict — it is rare for a rule that fires all day to be missing attacks because it is too narrow. To fix one, you look at its hits **in aggregate** (dozens or hundreds at a time, not one by one) and find a pattern that separates the bad from the benign. Fields worth checking every time:

- **Source and destination IP** — internal or external, which network zone, a known scanner or update server?
- **Asset or user groups** — server or workstation, developer or finance, privileged or standard user?
- **HTTP headers** — user agent, host header, referrer, content type.
- **File and URL reputation** — known good vendor, known bad, or never seen before?
- **Parent process** — what launched the thing? `explorer.exe`, a browser, an Office application, a service?
- **File paths** — `C:\Program Files\` or a user's `AppData\Local\Temp\`?
- **File signatures** — signed by a trusted vendor, signed by an unknown publisher, unsigned?
- **Command-line parameters** — what arguments, and do they look like administration or like an attack?

Do not stop at the standard list. You never know when a field specific to your environment — a cost-centre tag, a build-server naming scheme, a VPN pool — turns out to be the one that separates good from bad.

**Worked example — rewriting a noisy executable-download rule.** Saltbush has a proxy-log rule called `PROXY-EXE-DOWNLOAD`:

```text
IF proxy.response_content_type == "application/x-msdownload"
THEN alert
```

In one week it fired **1,240 times**. Analysts triaged all of them; **3 were malicious** (two droppers from a lookalike invoice site and one remote-access tool downloaded by a phished user). Precision: 3 ÷ 1,240 ≈ **0.24%**.

Instead of looking at the alerts one at a time, the analyst breaks the week's hits down by fields:

| Field | Value | Hits | Malicious among them |
| --- | --- | --- | --- |
| `dest_domain` category | software vendor / update | 912 | 0 |
| | business tools (conferencing, drivers) | 241 | 0 |
| | **uncategorised or newly registered** | **61** | **3** |
| | other | 26 | 0 |
| `file_signed` | signed, trusted publisher | 1,118 | 0 |
| | **unsigned or untrusted publisher** | **122** | **3** |
| `user_agent` | normal browser | 1,207 | 3 |
| | package manager / updater | 33 | 0 |
| `dest` is a bare IP (no hostname) | yes | 9 | 1 |

The pattern is clear: every malicious download came from an uncategorised or new domain **and** was unsigned. The rewritten rule:

```text
IF  proxy.response_content_type IN ("application/x-msdownload", "application/x-dosexec", "application/octet-stream")
AND file.extension IN ("exe", "dll", "msi", "scr")
AND ( url.category IN ("uncategorised", "newly-registered") OR url.host IS ip_address )
AND file.signature_status != "signed-trusted"
THEN alert severity=high
```

Line by line: the first two lines broaden the file-type check slightly (malware is often served as `application/octet-stream`, so a content-type-only rule could even miss it — the rewrite fixes a sensitivity gap at the same time). The third line keeps only risky destinations: uncategorised, newly registered, or a bare IP address with no hostname. The fourth line drops anything signed by a trusted publisher. File signature status needs a lookup the proxy may not do itself — the SIEM can add it from the EDR's file event or a hash-reputation service — which is the enrichment idea again.

Testing on the same week of data gives roughly **58 alerts, 3 malicious** — about 5% precision, twenty times better, and no known attack missed. That is still not perfect, but 58 alerts a week is a workload a team can handle carefully, while 1,240 is a workload a team will skim. Before promoting the new rule, also check that it would have caught the malicious downloads from the previous months; one week of data is a small sample.

**Worked example — a process rule that needs the parent.** A host rule fires on every use of `certutil.exe` with `-urlcache` (a built-in Windows tool often abused to download files, ATT&CK **T1105** Ingress Tool Transfer). The data comes from Windows Security event **4688** (a new process was created — it fires every time a program starts, if process-creation auditing is on, and includes the command line only if that extra policy is enabled) or Sysmon event **1** (process creation, which always includes the command line, hashes and parent process). Attackers care about these events because they record exactly what they ran; defenders care because the command line and parent process reveal intent. The rule fires 70 times a week, almost all from a nightly certificate-revocation script. The parent-process field shows the benign runs all come from `svc-pki-sync` via the Task Scheduler, while the one malicious run came from `winword.exe` → `cmd.exe` → `certutil.exe`. Adding "parent chain does not start from the known scheduled task" — **with that exception tied to the exact account, host and script path, not just the account name** — brings the rule to near zero false positives.

## Low-priority alerts — accurate but not worth a human { #low-priority }

Low-priority alerts are not wrong. They detect things that are genuinely undesirable — **potentially unwanted programs (PUPs)** such as adware and browser toolbars, crypto-mining scripts on web pages, visits to file-sharing or social-media sites against policy — but none of them will ever outrank a real threat in the queue. The problem is that they never get handled. They pile up, nobody wants them, and they make the queue look permanently behind.

Look at the lowest-priority alerts your team currently **does** act on and, for each, pick one of these routes:

- **Automate the response.** If the clean-up is simple and low risk — removing a known adware package or toolbar — have the endpoint-management tool or EDR run a clean-up script automatically and record the result. The SOC stays hands-off unless the clean-up fails.
- **Notify the user automatically.** For policy violations, an automatic email tells the user what was seen and that it will be recorded. That alone often makes people stop or uninstall the software themselves.
- **Auto-categorise and close into a report.** For things you want to know about but cannot act on now — for example, file-sharing site visits, where it is not the SOC's job to discipline users and the team that does may also not want each one — tag the alert, close it automatically, and roll it into a **weekly report** that can be pulled up later if evidence is needed.
- **Bulk-process.** Instead of one-by-one triage, an analyst reviews the week's low-priority report in one 20-minute sitting, looking only for patterns (the same host every day, a sudden jump).

**Worked example — Saltbush's low-priority routing.**

```text
rule: PUP-ADWARE-TOOLBAR
  on alert:
    1. edr.run_script(host, "remove-known-pup.ps1", package=alert.package_name)
    2. if script.exit_code == 0 and rescan.clean:
         case.close(code="AUTO-REMEDIATED", note=script.output)
       else:
         queue.add(alert, severity="low")            # a human looks only if clean-up failed
    3. report.append("weekly-pup", host, user, package_name, result)
```

Step 1 runs a pre-approved clean-up script for that specific package on the host. Step 2 closes the alert with a clear closure code only if the clean-up worked and a re-scan is clean; otherwise it goes to the queue at low severity, because a PUP that resists removal deserves a look. Step 3 keeps a record so nothing is lost.

The weekly report might look like this:

| Week 47 | Category | Count | Auto-remediated | Escalated | Notes |
| --- | --- | --- | --- | --- | --- |
| | Adware / toolbars | 31 | 29 | 2 | Both on `FIN-LT-0218` — check for a bundled installer |
| | In-browser crypto-mining script | 12 | n/a (blocked at proxy) | 0 | Same ad network every time — consider blocking its domain |
| | File-sharing site (policy) | 48 | n/a (user notified) | 0 | One user with 19 visits → passed to HR/IT policy owner |

Notice the "Escalated" and "Notes" columns: auto-handling does not mean nobody looks. A low-priority alert can become interesting through **repetition** (the same host every day), **location** (a PUP on a domain controller is not low priority) or **combination** (a file-sharing upload on the same day as a big internal file access — see [exfiltration](../alert-triage/exfil-destruction-sensitive.md)). Write those exceptions into the routing.

## Non-actionable alerts — ask whether you truly care { #non-actionable }

IDS and other detection products ship with hundreds or thousands of rules. Some are clearly useful; some detect conditions nobody can do anything about. While you triage, ask three questions of every rule:

1. **"Is there a clear action to take when this fires?"** If an analyst cannot say what they would do next, the alert is not actionable.
2. **"Do I truly care when this condition is detected?"** Something within policy, or too vague to investigate, fails this test.
3. **"Do we even run the software this rule detects attacks against?"** An exploit attempt against a WordPress plugin is interesting trivia if your public web servers do not run WordPress — but it is not something you can act on.

Classic non-actionable examples:

- **A TCP SYN/ACK with no preceding SYN**, or other out-of-order handshakes. These come from asymmetric routing, sensor packet loss, load balancers and long-lived connections much more often than from attacks, and there is no clear investigation path.
- **"Christmas tree" scans** (packets with many TCP flags set at once) and similar 1990s-era stealth-scan tricks. Modern stacks and firewalls handle them; seeing one tells you someone on the internet is scanning, which is always true. Scanning is ATT&CK **T1595** Active Scanning — useful for context, rarely worth a page.
- **Exploit attempts against products you do not run** — as above.
- **Compliance-mandated alerting** that exists because a checklist asked for "alerting on X", with no defined response. Keep the logs to satisfy the requirement; do not put the events in the triage queue.

For anything that fails the three questions, **disable it at the source** — on the IDS, the EDR policy or the firewall — not just hide it in the SIEM. Two reasons. First, every enabled rule costs the sensor processing time; on a busy network IDS, useless rules can push the sensor into dropping packets, which means you miss things the useful rules would have caught. Second, a rule hidden only in the SIEM still generates data that someone has to store, parse and pay for. (This is where [tuning up from zero](alert-volume-strategy.md#default-vs-zero) pays off: a rule set built up from zero rarely contains rules like these in the first place.)

### Finding useless rules with closure codes { #closure-codes }

You do not have to guess which rules are non-actionable. If every alert is closed with a **closure code** — for example `TP-INCIDENT`, `TP-BENIGN` (it detected exactly what it says, but it was authorised or harmless), `FP` (the rule was wrong), `DUPLICATE` — you can chart, per rule, how often each rule leads anywhere. Also chart which rule spawned each **incident**: rules that never lead to an incident over months are candidates for review.

**Worked example — Saltbush's 90-day rule-health table.**

| Rule | Fired | TP-INCIDENT | TP-BENIGN | FP | Incidents spawned | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `NET-TCP-SYNACK-NO-SYN` | 2,410 | 0 | 0 | 2,410 | 0 | **Disable at sensor** — no action path |
| `WEB-WORDPRESS-PLUGIN-EXPLOIT` | 1,166 | 0 | 0 | 1,166 | 0 | **Disable** — no WordPress anywhere in the asset inventory |
| `NET-XMAS-SCAN` | 388 | 0 | 388 | 0 | 0 | **Disable** — accurate but non-actionable; scanning is visible in firewall logs anyway |
| `COMPLIANCE-USB-INSERT` | 5,120 | 0 | 5,120 | 0 | 0 | **Move to report** — required for audit, not for triage |
| `PROXY-EXE-DOWNLOAD` (old) | 15,900 | 39 | 1,020 | 14,841 | 6 | **Rewrite** — low fidelity but finds real incidents ([above](#fixing-low-fidelity)) |
| `EDR-LSASS-ACCESS` | 14 | 2 | 9 | 3 | 2 | **Keep** — rare, high value |
| `DNS-NEW-DOMAIN-BEACON` | 0 | 0 | 0 | 0 | 0 | **Investigate** — never fired: is the data still arriving? |

Reading the table: the top four rules together produced over 9,000 alerts and not one incident. Three are disabled at the source; the compliance one keeps its data but leaves the queue. `PROXY-EXE-DOWNLOAD` is noisy but it found six real incidents, so it gets **fixed, not disabled** — this is exactly the difference between non-actionable and low fidelity. `EDR-LSASS-ACCESS` is what a good alert looks like. And the last row is a warning: a rule that **never fires** is not automatically a quiet success — check that its data source is still feeding the SIEM and that the rule would fire on a test event (see [quality review](../quality-review/index.md)).

!!! tip "[Correction] “It fires a lot” does not make an alert non-actionable"
    Non-actionable is about **what you can do and whether you care**, not about volume. A rule that fires a lot but finds real incidents (like the old executable-download rule) is low fidelity — fix it. A rule that fires rarely but has no response path is still non-actionable. Mixing these up is how SOCs disable the rule that was finding their intrusions.

## High-volume alerts — infrequent and nearly always right { #high-volume }

There are alerts in every environment — you know which ones yours are — that go off all day and almost never amount to anything. As a general rule, the things that happen most often are the least likely to be interesting, and alerts are no exception. You are not seeing serious, targeted attacks hundreds of times a day. If a rule fires hundreds of times a day, most of what it sees must be ordinary life.

Typical high-volume rules: excessive firewall denies, login failures, large file transfers, exploit attempts against perimeter systems, and policy violations. They are often technically correct, but what they detect is easily confused with everyday errors or is simply not interesting. They waste time, cause alert fatigue and complacency, and make analysts dislike their job.

These are often the hardest alerts to feel comfortable changing — "what if the one real attack is in there?" — but think it through: if a rule finds nothing useful 99.9% of the time, takes the team's time, and teaches everyone to skim, it is probably **hurting** your chance of catching that one real attack. The four fixes, in order of preference:

1. **Add positive or negative conditions** so the rule fires only in the risky subset.
2. **Find a better way** to detect the same condition (a threshold, a sequence, a different data source).
3. **Solve the underlying issue** that makes it fire (a misconfiguration, a broken script, a stale password).
4. **Turn it off** if none of the above work and it is not finding anything.

**Worked example — the login-failure rule.** Saltbush has a rule that alerts on every Windows Security event **4625** ("An account failed to log on"). Event 4625 is written on the computer where the logon was attempted — the workstation or server the user (or attacker) tried to log on to — every time a logon fails. (Domain controllers record their side of a failed domain authentication separately, as **4771** for Kerberos pre-authentication failures and **4776** for NTLM credential validation.) Its key fields are the target account, the **logon type** (2 = interactive at the keyboard, 3 = network, for example SMB, 10 = remote interactive, i.e. RDP), the source workstation and IP, and the **status / sub-status** codes that say why it failed — for example `0xC000006A` (wrong password for an existing account), `0xC0000064` (the account does not exist) and `0xC0000234` (the account is locked out). Attackers care about 4625 because password guessing and password spraying (ATT&CK **T1110.001** and **T1110.003**) generate them in bulk; defenders care because the pattern of failures — many accounts from one source, or many failures then a success — is how guessing shows up. (More in [login events](../important-events/logins.md).)

The rule produced **3,050 alerts a day**. A field breakdown of one day:

| `TargetUserName` | `IpAddress` | `SubStatus` | Count | What it is |
| --- | --- | --- | --- | --- |
| `svc-backup` | `10.30.1.40` | `0xC000006A` | 2,880 | Backup service still using an old password, retrying every 30 seconds |
| various (41 users) | various internal | `0xC000006A` | 152 | Typos, Monday-morning forgotten passwords |
| `administrator`, `admin`, `test`, … (37 names) | `203.0.113.77` | `0xC0000064` / `0xC000006A` | 18 | Someone trying common names against the internet-facing RD Gateway |

One account produced 94% of the volume, and that was not a security event at all — it was a broken service. The 152 typos are normal life. The 18 guesses from one external IP are the only interesting thing, and the "one alert per failure" design buried them.

Fixes, applying the list above:

- **Solve the underlying issue:** the server team updates `svc-backup`'s stored password. 2,880 alerts a day disappear, and the backup starts working again — tuning often fixes IT problems too.
- **Find a better way:** replace "every failure" with two rules:

```text
RULE A  (spraying / guessing)
  count(distinct TargetUserName) of 4625 events
    grouped by IpAddress, over 10 minutes
  >= 10
  -> alert severity=medium

RULE B  (guess then success)
  sequence by TargetUserName within 30 minutes:
    [ 4625 count >= 5 ]
    then [ 4624 with same TargetUserName, LogonType IN (3, 10) ]
  -> alert severity=high
```

Rule A is a **threshold** rule: it counts how many *different* account names failed from the same source address in ten minutes. One user mistyping their own password five times gives a distinct count of 1 and never fires; a sprayer trying 37 names fires on the first window. Rule B is a **sequence** rule: several failures for one account followed by a **successful** logon (event **4624**, "An account was successfully logged on") of the same account over the network or RDP — that is the moment guessing turns into access, which is exactly what you want to be woken up for. (Threshold and sequence rules are covered in [rule logic types](../detection-rules/rule-logic-types.md).)

After the change: from 3,050 alerts a day to about **one or two alerts a week**, and the external guessing that was invisible in the noise now raises a clean, explainable alert.

## Using policy to raise fidelity { #policy }

One of the most effective ways to raise alert fidelity has **nothing to do with the alerts**. It is having — and enforcing — a policy about what is allowed, ideally in an **allow-list** style ("only these protocols, from these places; only these admin logons, on these machines").

Why does this work so well? Anomaly detection needs a "normal" to compare against. In a free-for-all environment where any user can use any protocol to any destination, run any software and log in anywhere with any account, nothing is abnormal, so nothing stands out. A narrow, written policy turns "normal" into something precise, and then **any violation is itself the anomaly**. Think of an airport: in the public hall, a person walking quickly with a bag is completely normal. In the airside area, where everyone must wear a badge, a person **without** a badge is an immediate, unambiguous alarm — no cleverness required. The policy created the signal.

Attackers do not know your internal rules. They will use the protocol that works, log on wherever the stolen credentials let them, and run the tools they brought. If your policy narrows legitimate behaviour, it is very hard for them to operate for long without breaking one of those rules and tripping a high-fidelity alert.

Here are five policy areas, each with the detection it enables.

**1. Approved protocols — and where they may go.** It is not just *which* protocols are allowed (may anyone use SSH, FTP, VNC?), but **from where to where**. An unapproved remote-control protocol such as VNC appearing anywhere is already a good sign that someone installed a remote backdoor (ATT&CK **T1219** Remote Access Tools; **T1021.005** for VNC used to move laterally). With a "where" rule you go further: only the two file-exchange servers are on the "FTP to internet allowed" list, so:

```text
IF  firewall.dest_port IN (20, 21, 989, 990)
AND firewall.direction == "outbound"
AND src_ip NOT IN list("ftp-allowed-hosts")      # 10.40.2.10, 10.40.2.11
THEN alert severity=high   # possible exfiltration over an alternative protocol (T1048)
```

A database server suddenly talking FTP to the internet is no longer "one of thousands of FTP connections" — it is a violation, and very likely something bad.

**2. Where administrative accounts may be used.** Privileged accounts must be protected above everything else, and one of the strongest protections is never using them anywhere except the systems they exist to administer. Domain admins log on **only** to domain controllers (and dedicated admin workstations), never to ordinary desktops or servers. This does two things. It protects the password: credentials are not left in memory on a normal workstation where a tool like Mimikatz could take them (see [credential dumping](../endpoint-attacks/credential-dumping-mimikatz.md)). And it turns any out-of-place use into a high-fidelity alert — attackers love using a stolen domain-admin account (ATT&CK **T1078.002** Valid Accounts: Domain Accounts):

```text
IF  event_id == 4624
AND TargetUserName IN group("Domain Admins")
AND Computer NOT IN list("domain-controllers") + list("admin-workstations")
THEN alert severity=critical
```

Event 4624 is written by the computer that was logged on to, so the `Computer` field says *where* the admin logged on. Pair it with event **4672** ("Special privileges assigned to new logon"), which fires when a logon receives admin-level rights, to catch other highly privileged accounts that are not in the group you listed.

**3. Jump boxes.** A policy that all logons to a set of servers must come through a **jump box** (a hardened intermediate server) first. Attackers who do not know about the jump box, or cannot reach it, will try to log on directly — and reveal themselves:

```text
IF  event_id == 4624
AND LogonType IN (3, 10)
AND Computer IN list("payment-servers")
AND IpAddress NOT IN ("10.50.0.5")              # jmp-01.saltbush.example
THEN alert severity=high
```

That is the whole rule: "every logon to these servers that did not come from the jump box".

**4. Software — application control.** If application control is enforced, an attempt to run an unknown executable — especially one with no reputation and no valid signature — becomes an immediate, high-fidelity alert. Without the policy, "an unknown program ran" happens hundreds of times a day and is useless. With it, it happens almost never. The block events are the signal: AppLocker writes **8004** when it blocks an EXE or DLL (and **8003** in audit mode, meaning "would have been blocked"); Windows code-integrity-based App Control writes **3077** when it blocks a file (and **3076** in audit mode). See [application control](../endpoint-defense/appcontrol-fim-persistence.md) for how these policies are built and bypassed.

**5. Internal firewalls.** Firewalls between internal segments give you visibility and control where a flat network gives you none. They can log which protocols cross from one subnet to another, and a deny rule doubles as a detection. They are also simply a good idea for limiting lateral movement. A workstation trying SMB or RDP to another workstation (when workstation-to-workstation traffic is denied by policy) is a classic lateral-movement signal (ATT&CK **T1021.002** SMB/Windows Admin Shares, **T1021.001** Remote Desktop Protocol). On a Windows host firewall, the matching event is **5157** ("The Windows Filtering Platform has blocked a connection"), if that auditing is enabled — see [firewall and object-access events](../important-events/firewall-object-access.md).

**Before and after.** Saltbush measured its "admin logon on an unusual host" detection before and after introducing the domain-admin logon policy:

| | Before policy (anomaly model) | After policy (rule above) |
| --- | --- | --- |
| Alerts per month | 140 | 2 |
| True positives | 1 | 2 (one red-team test, one admin breaking policy) |
| Precision | ~0.7% | 100% |
| Analyst minutes per month | ~1,700 | ~30 |

The detection did not get cleverer. The environment got narrower.

!!! tip "[Supplement] Policy needs owners and exceptions — or it turns into noise again"
    A policy that nobody enforces becomes a source of new false positives: if admins routinely ignore the jump-box rule, the jump-box detection fires all day. Agree the policy with the people it affects, put the technical enforcement in place where possible (logon restrictions, firewall rules, application control in enforce mode), and keep a short, owned exception list with expiry dates. Each exception you add makes the related alert less sharp, so treat them as a cost.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The four types and their root-cause fixes are as true now as ever: rewrite poorly built rules using the data you have, close policy gaps, enrich and correlate rules that lack context, automate or report low-priority alerts, disable non-actionable rules at the source, and treat high volume as a multiplier on another problem. Policy-based detection — admin-logon restrictions, jump hosts, allow-listed software, segmented networks — remains one of the highest-value, lowest-noise detection strategies available, and it is central to current zero-trust and privileged-access guidance.

!!! info "[Changed] What has changed"
    - **Privileged-access guidance has moved on.** Microsoft's older Active Directory tier model and "red forest" approach have been superseded by its **enterprise access model** and privileged-access strategy (privileged access workstations, intermediaries such as jump servers and PAM brokers, and cloud identity in scope). The detection idea — privileged accounts only from approved devices and paths — is the same, but in 2026 it also has to cover cloud admin roles and conditional-access sign-in logs, not just Windows 4624 events.
    - **Application control is renamed and easier to deploy.** Windows Defender Application Control is now called **App Control for Business**, and managed deployment through Intune and similar tools has made allow-list policies more realistic than they were a few years ago.
    - **ATT&CK names change.** For example, T1219 is now named **Remote Access Tools**, with sub-techniques, and Resource Hijacking (crypto-mining, T1496) has been split into sub-techniques. Check the current ATT&CK version when tagging rules.
    - **Closure codes feed automation and AI.** Rule-health metrics built from closure codes are now commonly used to drive detection-as-code reviews and to tell AI triage assistants which rules are historically noisy — which makes consistent closure codes more valuable than ever.
    - **Risk-based alerting** gives low-fidelity detections a home other than the queue: they add risk to a user or host and only page when several combine.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Do not disable a low-fidelity rule that is finding real incidents** just because it is noisy — fix it. Check closure codes before switching anything off.
    - **Do not write broad exceptions** ("ignore account `svc-pki-sync` everywhere"). Tie each exception to the exact host, account, path and parent process, and give it an expiry date — attackers look for and abuse long-standing exclusions.
    - **Do not let auto-close discard data.** Auto-categorised alerts must still be stored and reportable, and the routing must escalate on repetition, sensitive assets or combination with other signals.
    - **Do not alert on every single failed logon.** Use distinct-account thresholds and failure-then-success sequences, and fix the broken service accounts that create the bulk.
    - **Do not assume a rule that never fires is fine.** Test it and check its data source.

## Practice questions { #quiz }

### Question 1

A rule alerts on "PowerShell launched with an encoded command" (`-EncodedCommand`). It fires about 300 times a week and almost every hit comes from your software-deployment agent, but last quarter it also caught one real intrusion. A colleague wants to disable it. Which type of poor alert is this, what should you do instead, and which fields would you look at?

??? success "Answer and explanation"
    It is **low fidelity** (and high volume) — **not** non-actionable, because it has a clear action path and has found a real intrusion. So it should be **fixed, not disabled**. Look at the hits in aggregate and use the fields you have: **parent process** (the deployment agent's service versus Office, a browser or `cmd.exe`), **user/account** (the agent's service account versus interactive users), **host group**, the **file path** and **signature** of the parent, and the **decoded command line** (what the encoded script actually does). Add a narrow exception — exact parent image path, signer and service account for the deployment agent — rather than "ignore this account everywhere", and give it a review date. Then confirm the rewritten rule would still have caught last quarter's intrusion.

### Question 2

Your IDS raises around 1,100 alerts a month for "Apache Struts exploit attempt" against your internet-facing web servers. The asset inventory says all of them run IIS and .NET. A separate rule, "TCP SYN/ACK without SYN", raises 800 a month. What would you do with each, and where exactly would you make the change?

??? success "Answer and explanation"
    Both are **non-actionable**. The Struts rule detects attacks against software you **do not run** — there is no action to take. The SYN/ACK rule has **no clear investigation path** (it is usually asymmetric routing, packet loss or a load balancer). Disable both **at the source** — on the IDS sensor's rule configuration — not just hide them in the SIEM, so the sensor saves processing for useful rules and you stop storing useless events. Record the reason (for example "no Struts in asset inventory, reviewed on date X") so the decision can be revisited if a Struts application is ever deployed. If you want to keep some awareness of attacks against your perimeter, a periodic summary report or the firewall logs give that without the queue.

### Question 3

Saltbush has no rules about where domain-admin accounts may log on. Admins use them from their normal laptops, from servers and from home over VPN. The SOC's "unusual admin logon" anomaly model produces 150 alerts a month with very few real findings. Propose a policy-based fix and write the detection it enables in pseudo-logic, naming the Windows event IDs involved.

??? success "Answer and explanation"
    Introduce a policy that domain-admin accounts may **only** log on to domain controllers and dedicated admin workstations (or via an approved jump host), with day-to-day work done under normal accounts. Enforce it technically where possible (logon-rights restrictions, admin workstations). This protects the credentials from theft on ordinary machines and narrows "normal" so that any other use is a violation. The detection:

    ```text
    IF  event_id == 4624
    AND TargetUserName IN group("Domain Admins")
    AND Computer NOT IN list("domain-controllers") + list("admin-workstations")
    THEN alert severity=critical
    ```

    **4624** is a successful logon, written on the computer that was logged on to, so `Computer` tells you where the account was used. Add **4672** (special privileges assigned to a new logon) to catch other privileged accounts that are not in the listed group. Attackers who steal an admin credential will use it wherever it gets them access, so they will break this rule almost immediately — giving a near-zero-false-positive alert in place of 150 vague anomalies. Keep a short, owned exception list with expiry dates.

## Related { #related }

- [Alert Volume and Tuning Strategy](alert-volume-strategy.md) — the previous page: how many alerts is right, levers, tune down versus up
- [Sensitivity and Specificity](../detection-fidelity/sensitivity-specificity.md) — why most poor rules are over-sensitive
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — adding the context a sensor does not have
- [Rule Logic Types](../detection-rules/rule-logic-types.md) — thresholds, new-term and sequence rules, over-specification
- [Login Events — 4624/4625 and Logon Types](../important-events/logins.md)
- [Firewall and Object-Access Events](../important-events/firewall-object-access.md)
- [Application Control, FIM and Persistence](../endpoint-defense/appcontrol-fim-persistence.md)
- [PAWs, EDR, DLP and UEBA](../endpoint-defense/paw-edr-dlp-ueba.md) — privileged access workstations
- [Credential Dumping and Mimikatz](../endpoint-attacks/credential-dumping-mimikatz.md)
- [Exfiltration, Destruction and Sensitive Data](../alert-triage/exfil-destruction-sensitive.md)
