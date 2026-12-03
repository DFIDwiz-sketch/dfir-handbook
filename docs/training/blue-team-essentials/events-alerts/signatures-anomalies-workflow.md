---
title: "Signature and Anomaly Alerts — What Each Type Is Saying, Why Anomalies Produce More False Positives, Designing the Workflow Around Both, and the Event-to-Case Workflow"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - detection
  - triage
  - ids
---

# Signature and Anomaly Alerts — What Each Type Is Saying, Why Anomalies Produce More False Positives, Designing the Workflow Around Both, and the Event-to-Case Workflow { #signatures-anomalies-workflow }

!!! abstract "What this page covers"
    The previous page followed events down the funnel into a triage queue. This page asks the first question an analyst should ask about any alert in that queue: **"What type of alert am I looking at?"** There are two broad kinds. A **known-bad signature** alert says "something happened that looks like a known attack" — your job is to check whether the detection was right. An **anomaly-based** alert says "something unusual happened here, but it is not necessarily bad" — your job is twice as big: check that it really is unusual, *and* whether it is malicious. You will see a Suricata signature written and explained line by line, two anomaly rules written as pseudo-logic with a baseline and invented numbers, why anomaly rules produce more false positives (the anomaly-versus-maliciousness picture and a month of invented outcome counts), why they are still worth running (zero-days and attackers with no signature), and how enrichment and correlation lift an anomaly into high-fidelity territory. Then **designing the workflow** around the two types — priority order, a separate or aggregated path for anomalies, and risk-based alerting with a worked risk score — followed by an exercise sorting ten IDS rule names into the two camps (with Log4Shell, JA3/JA4, curl user agents and IRC explained), the **high-level workflow** from event to case including tracking every alert for tuning, and the summary of the section. The 2026 view covers built-in UEBA and risk-based alerting, Sigma correlation rules, JA3 losing value, ML and AI anomaly detection, and ATT&CK v19/v20.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), rule names and IDs, malware family names, volumes, times and counts are invented for illustration. Public tools, products, standards, vulnerabilities and companies are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. Before working any alert, ask **"what type of alert is this?"** — a known-bad signature match, or an anomaly. The answer changes what you have to prove.
2. A **signature** alert matches traffic, URLs, IPs, domains, files or behaviour already known to belong to attacks. Read it as "*this looks like a known attack*". Your job: **verify the detection was correct** (true positive) or not (false positive).
3. An **anomaly** alert fires on something that is, or should be, unusual in *your* environment — a new logon location, an unusual protocol, a large upload. Read it as "*something unusual happened, but not necessarily bad*". Your job: **verify the anomaly, then decide whether it is malicious**.
4. Signature alerts are, in general, **more likely to be true positives**; anomaly alerts **produce more false positives**, because many unusual things are harmless.
5. Anomaly detection still earns its place: nearly all malicious activity is unusual *in some way*, so anomalies are a useful filter on the sea of events — and for zero-days, new malware and attackers using valid accounts, **an anomaly may be the only evidence**.
6. The best way to raise an anomaly alert's fidelity is **enrichment and correlation**: add context (who, what asset, what history) and join it with other activity from the same host or user.
7. Design the workflow around the two types: **known-bad first** in most cases; lower-fidelity anomalies in a separate path or **aggregated** (for example per user or host) until they cross a threshold; enriched, correlated anomalies go down the normal path.
8. The overall workflow: events → alerts → high-fidelity alerts straight to a case, lower-fidelity ones through enrichment and correlation first — and **track every alert that fires**, so noisy rules can be found and tuned regularly.

## Why this matters in a SOC { #why }

Two analysts look at the alert "User logged in from a new country". One closes it in thirty seconds because the IP belongs to a hotel and the user is on a business trip; the other spends forty minutes building a timeline. Both are reasonable — if they know what kind of alert it is. An anomaly alert that is *correctly* firing on a harmless anomaly is not a broken rule, and treating it like one (or like a signature hit that "must" be bad) wastes time or, worse, leads to the wrong conclusion.

Knowing the type also shapes how a SOC designs its queues. If anomaly alerts are mixed in with signature alerts and ranked the same way, they swamp the queue with low-fidelity items and the confirmed malware alert waits behind forty "unusual" ones. If anomalies are thrown into a separate queue that nobody reads, the one sign of a capable intruder is lost. The workflow has to fit the alert.

## Two types of alert { #two-types }

An analogy first. A police force works from two kinds of information. **Wanted posters** show specific people known to have committed crimes: if an officer is sure the person in front of them matches the poster, something is definitely wrong. **Neighbourhood watch calls** say "there's a van I've never seen parked outside number 12 at 3 a.m." — genuinely unusual, but it might be a plumber on an emergency call-out. Wanted posters are signatures; watch calls are anomalies. The officer's job differs: for a poster, *confirm it's really them*; for a call, *confirm the van is really unusual, then find out why it's there*.

| | Known-bad signature alert | Anomaly-based alert |
| --- | --- | --- |
| **Built from** | A list or description of things known to be malicious: content patterns in traffic, URLs, IPs, domains, file hashes, known behaviours | A model of what is normal, or should be normal, in your environment |
| **Examples** | Known malware download; known malicious domain contacted; a request matching an exploit for a specific vulnerability | User logs in from a new PC or an unexpected location; non-standard protocol on a port; executable moved somewhere unexpected; large file upload |
| **What it is saying** | "Something happened that looks like a known attack" | "Something unusual happened here — but it's not necessarily bad" |
| **Analyst action** | **Verify** whether the detection was correct or a false positive | **Investigate**: verify the anomaly *and* decide whether it is malicious |
| **Typical fidelity** | Higher | Lower, unless enriched or correlated |
| **Blind spot** | Anything new: no signature, no alert | Attacks that look normal; noisy environments |

### What a signature looks like: a Suricata rule, line by line { #signature-rule }

Corvel's threat intelligence team has a report on an invented loader family, "GreyFinch", whose infected hosts check in to their command-and-control server with a very particular HTTP request. The detection engineer writes this rule (shown over several lines for reading; in the rules file it is one line):

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (
    msg:"LOCAL MALWARE GreyFinch loader C2 check-in";
    flow:established,to_server;
    http.method; content:"POST";
    http.uri; content:"/gate/v2/checkin.php"; endswith;
    http.user_agent; content:"GFUpdater/"; startswith;
    classtype:trojan-activity;
    reference:url,intel.corvel.example/reports/2026-118;
    sid:1000231; rev:1;
    metadata:created_at 2026_11_30, confidence high;
)
```

Line by line:

- **`alert http $HOME_NET any -> $EXTERNAL_NET any`** — the rule header. `alert` is the action (raise an alert; an IPS could use `drop`). `http` means the rule runs on traffic Suricata has identified as HTTP, on any port. `$HOME_NET any -> $EXTERNAL_NET any` means "from any port on our network to any port outside" — variables set in the Suricata configuration, so the rule only fires for *our* hosts talking *out*.
- **`msg:"LOCAL MALWARE GreyFinch loader C2 check-in";`** — the text that appears in the alert. Good messages name the family and the stage, so the analyst reading the queue knows what is claimed.
- **`flow:established,to_server;`** — only look at an established TCP connection, in the client-to-server direction. This avoids matching on half-open scans or server responses.
- **`http.method; content:"POST";`** — a *sticky buffer* (`http.method`) tells Suricata where to look, and `content` gives the bytes to find: the method must be `POST`.
- **`http.uri; content:"/gate/v2/checkin.php"; endswith;`** — the URI must end with this path.
- **`http.user_agent; content:"GFUpdater/"; startswith;`** — the `User-Agent` header must start with `GFUpdater/`. Requiring three things together (method, path, user agent) is what makes the rule **specific**: a random website is very unlikely to match all three.
- **`classtype:trojan-activity;`** — the category; it sets the default priority shown in the alert.
- **`reference:url,...;`** — where the analyst can read why the rule exists.
- **`sid:1000231; rev:1;`** — unique signature ID (local range) and revision.
- **`metadata:...;`** — free-form tags; many SOCs record creation date, confidence and ATT&CK mapping here.

When it fires, the alert in EVE JSON looks like this (key fields):

```json
{"timestamp":"2026-12-03T10:41:07.311204+0000","event_type":"alert",
 "src_ip":"10.10.18.27","src_port":50122,"dest_ip":"203.0.113.211","dest_port":80,
 "alert":{"signature_id":1000231,"rev":1,"signature":"LOCAL MALWARE GreyFinch loader C2 check-in",
          "category":"A Network Trojan was detected","severity":1},
 "http":{"hostname":"cdn-sync.tallow-media.example","url":"/gate/v2/checkin.php",
         "http_user_agent":"GFUpdater/3.1","http_method":"POST","status":200,"length":64}}
```

The analyst's job for a **signature** alert is *verification*: did the rule match what it was written for? Check the `http` block (all three conditions really there?), the response (`status: 200`, a 64-byte reply — the server answered), and the host (`10.10.18.27`: is there an endpoint process making these requests?). If yes, this is a true positive: an infected host talking to its controller, ATT&CK **T1071.001** (Application Layer Protocol: Web Protocols). If, say, the "match" came from a security vendor's sandbox replaying samples, or from a researcher's lab VLAN, it's a false positive for *this* environment — and the rule or the `$HOME_NET` definition may need a tweak.

### What an anomaly looks like: two rules as pseudo-logic { #anomaly-rules }

Anomaly rules don't describe the attack; they describe **normal**, and alert on departures from it. Two classic shapes, written as pseudo-logic (not any product's language):

**Anomaly 1 — first logon from a new country (a "new-term" rule):**

```text
for each successful sign-in (cloud identity log or VPN):
    countries_seen = distinct(geo.country) for this user over the last 90 days
    if geo.country not in countries_seen:
        alert "First sign-in from new country" (user, country, IP, device, MFA result)
```

Line by line: for every successful sign-in, look up which countries this user has signed in from over the last 90 days (the **baseline**); if today's country is not in that set, alert. The alert carries the context the analyst will need: user, country, IP, device and whether multi-factor authentication was passed.

**Anomaly 2 — unusual upload volume from a host (a statistical threshold):**

```text
for each internal host, every hour:
    baseline_mean, baseline_sd = mean and standard deviation of hourly outbound bytes
                                 for this host, same hour of day, over the last 30 days
    threshold = baseline_mean + 3 * baseline_sd
    if outbound_bytes_this_hour > threshold and outbound_bytes_this_hour > 200 MB:
        alert "Unusual outbound volume" (host, bytes, top destinations)
```

Worked numbers for the file server `SRV-FS-02` at 14:00–15:00:

| | Value |
| --- | --- |
| Baseline mean (14:00 hours, last 30 days) | 180 MB |
| Baseline standard deviation | 60 MB |
| Threshold = 180 + 3 × 60 | 360 MB |
| Observed outbound this hour | 2.4 GB |
| Alert? | Yes — about 13 times the mean |

"Three standard deviations above the mean" is a common rule of thumb: for well-behaved data, only a small fraction of normal hours exceed it. The extra condition `> 200 MB` stops the rule firing on hosts whose baseline is nearly zero (where a 5 MB upload would be "40 standard deviations" but meaningless).

Now the important part: **the rule is right either way**. The host really did send 2.4 GB — the anomaly is real. Whether it is *malicious* is a separate question:

- **Benign outcome:** the backup team moved `SRV-FS-02`'s offsite backup window from 02:00 to 14:00 this week; the destination is the backup provider's known IP range; there's a change ticket. True anomaly, not an attack. (The rule was right; the *baseline* is now out of date.)
- **Malicious outcome:** the destination is a cloud storage service nobody at Corvel uses, the upload was made by `rclone.exe` launched from a service account at an odd hour, and an hour earlier the EDR flagged credential dumping on this server. That's exfiltration — ATT&CK **T1567.002** (Exfiltration Over Web Service: Exfiltration to Cloud Storage).

That is the double job of an anomaly alert: **(1) verify the anomaly** (is the measurement real, is the baseline sensible?) and **(2) decide whether it is malicious** (what explains it?).

## Anomalies vs signatures: why anomalies produce more false positives { #anomaly-vs-signature }

Picture every event in your environment placed on a chart: across the bottom, how **anomalous** it is; up the side, how **malicious** it is.

```text
  Maliciousness
       ^
  high |   [ evil but normal-looking ]   |   [ evil AND anomalous ]
       |     (should be ~empty — but     |     the target: true positives
       |      only if you can see the    |
       |      right data)                |
       +---------------------------------+----------------------------------
  low  |   [ neither ]                   |   [ anomalous but harmless ]
       |     the vast majority of        |     false positives for
       |     events                      |     anomaly rules
       +---------------------------------+----------------------------------> Anomaly score
                    normal                               unusual
                                         ^
                                         anomaly rules alert on everything to the right of this line
```

An anomaly rule alerts on **everything to the right** of its threshold — both the top-right (evil and anomalous: what you want) and the bottom-right (unusual but harmless: backups, new employees, people travelling, a new application). Because the bottom-right box is usually much bigger than the top-right, anomaly rules produce more false positives.

Why use them then? Because of an assumption that mostly holds: **malicious activity is unusual in some way.** An intruder logs on at odd times, from odd places, runs commands that user never ran, talks to destinations nobody else talks to. So the top-left box — evil but perfectly normal-looking — should be close to empty. Statistically, anomalousness and maliciousness are **weakly correlated**: knowing an event is unusual raises the chance that it is bad, even though most unusual events are fine. Anomaly detection is therefore a **noise reducer**: it doesn't find attacks directly, it shrinks billions of events to the few thousand most worth a look.

**[Correction]** "All malicious activity is anomalous" is true only **if you can see the dimension in which it is anomalous**. An attacker using a stolen account, from a VPN exit in the user's home city, during working hours, with built-in tools (living off the land), may look normal in every data source you collect — and anomalous only in one you don't (for example the user's own calendar, or the fact that the account authenticated from two devices at once). The top-left box is empty in theory; in practice it holds the attacks you lack the data, or the baseline, to see.

### A month of outcomes, with numbers { #outcomes }

Corvel tracks how its rules turned out over November (invented numbers):

| Rule | Type | Alerts | True positives | False positives | Precision (TP ÷ alerts) |
| --- | --- | --- | --- | --- | --- |
| GreyFinch C2 check-in | Signature | 14 | 12 | 2 (sandbox VLAN) | 86% |
| Known-bad domain resolved (threat-intel list) | Signature | 96 | 41 | 55 (stale list entries, shared hosting) | 43% |
| First sign-in from new country | Anomaly | 410 | 3 | 407 (travel, mobile roaming, VPN exits) | 0.7% |
| Unusual outbound volume | Anomaly | 62 | 1 | 61 (backups, video uploads, patching) | 1.6% |
| New country **and** MFA push denied twice **and** new inbox rule within 1 h | Correlated anomaly | 3 | 3 | 0 | 100% |

Three things stand out. First, **signatures are not automatically clean**: a threat-intel list with stale entries can be noisier than a good behavioural rule. Second, plain anomaly rules have very low precision — 3 real incidents in 410 alerts — but those 3 were **account takeovers that no signature caught**. Third, the last row: the same "new country" anomaly, **correlated** with other unusual events for the same user, became perfectly precise.

## Raising anomaly fidelity: enrichment and correlation { #fidelity }

The best way to improve an anomaly alert is to add context or join it with other activity from the same host or user, until the combined picture is unlikely to be innocent.

Worked example — the alert "First sign-in from new country" for `c.marsh` (finance director):

```text
Alert:       First sign-in from new country   user=c.marsh   country=NL   ip=198.51.100.230
Enrichment:  ip=198.51.100.230 -> hosting provider ASN, not a residential or mobile network
             HR/travel calendar: c.marsh in office (Brisbane) today
             device: "Unknown browser on Linux" (user normally uses a managed Windows laptop)
Correlation: 07:05 MFA push denied   07:07 MFA push denied   07:12 MFA push approved   (same user)
             07:31 new inbox rule "Archive" -> move messages containing "invoice", "payment" to RSS Feeds folder
```

Read it step by step. The anomaly alone (a new country) is weak. **Enrichment** adds: the IP is in a hosting provider's range (attackers rent servers and proxies; real travellers mostly appear on hotel, mobile or home networks); she is in the office on another continent; the device is unknown. **Correlation** adds: two MFA pushes denied and then one approved — a sign of MFA fatigue (ATT&CK **T1621**, Multi-Factor Authentication Request Generation); then a mailbox rule that hides payment-related email (**T1564.008**, Hide Artifacts: Email Hiding Rules) — the classic preparation for business email compromise. Together: a high-fidelity account-takeover alert (**T1078.004**, Valid Accounts: Cloud Accounts). The anomaly opened the door; context and correlation proved it.

## Designing the workflow around the two types { #workflow-design }

Triage is about handling the most dangerous items first. The two alert types fit that like this:

```text
   Malicious-activity signature alerts  -->  more likely to be dangerous: addressed first in most cases
   Anomaly-based alerts                 -->  lower fidelity, more time per alert — but may catch unknown attack types
```

Practical designs SOCs use:

1. **Priority by type.** Known-bad signature hits (especially on important assets) are worked first; plain anomalies come after, unless enriched into high fidelity.
2. **A separate path for low-fidelity anomalies.** Put them in their own queue with its own time target (for example "reviewed by end of shift") so they don't jam the main queue. The danger: a separate queue that no one owns is a queue no one reads. Give it an owner and measure it.
3. **Aggregate before alerting.** Don't send each anomaly to a person; record it, and only alert when enough anomalies pile up for one entity (user, host) — "address them once a threshold of activity has been reached". This is the idea behind **risk-based alerting**.
4. **Enriched or correlated anomalies join the normal path.** Once an anomaly carries enough context to be high fidelity (like the `c.marsh` example), it is treated like a signature hit.

### Worked example: risk-based aggregation { #risk-based }

Each anomaly rule, instead of alerting, adds a **risk score** to the user or host it is about. A single alert fires when an entity's total in a rolling 24-hour window crosses a threshold (here 100). The scores are invented and would be tuned over time:

```text
on anomaly_event(entity, rule, base_score):
    score = base_score
    if entity.is_privileged:          score = score * 1.5
    if entity.asset_criticality == 2: score = score * 1.5
    add (entity, rule, score, time) to risk_index
    total = sum(score) for entity in risk_index over the last 24 hours
    distinct_rules = count(distinct rule) for entity over the last 24 hours
    if total >= 100 and distinct_rules >= 3:
        alert "Risk threshold exceeded" (entity, total, contributing events)
```

Line by line: each anomaly gets a base score; privileged accounts and crown-jewel assets multiply it; every contribution is stored; the rule sums the last 24 hours for that entity; it alerts only if the total crosses 100 **and** at least three *different* rules contributed (so one noisy rule repeating itself can't trigger it alone).

Risk events for the service account `svc-backup` on 3 December:

| Time | Rule (anomaly) | Base | Multipliers | Score | Running total |
| --- | --- | --- | --- | --- | --- |
| 03:12 | Interactive logon by a service account (4624, LogonType 10) | 20 | ×1.5 privileged | 30 | 30 |
| 03:15 | First-seen process for this account: `rclone.exe` | 20 | ×1.5 | 30 | 60 |
| 03:40 | Unusual outbound volume from `SRV-FS-02` | 25 | ×1.5 crown jewel | 37.5 | 97.5 |
| 03:41 | Connection to never-before-seen cloud storage domain | 15 | — | 15 | **112.5 → alert** |

None of these four would have been worth a person's time alone — service accounts sometimes log on interactively during maintenance; new tools get installed; backups are big. Together, in 30 minutes, for one privileged account, on a crown-jewel server, they tell a coherent story: interactive use of a service account (**T1078.002**, Valid Accounts: Domain Accounts), a data-transfer tool, a large upload to cloud storage (**T1567.002**). One high-fidelity alert replaces four low-fidelity ones.

## Exercise: signature or anomaly? Sorting IDS rule names { #rule-names }

IDS rule names often tell you which camp a rule is in. Public rule sets group rules by category prefixes — for example `MALWARE`, `EXPLOIT`, `PHISHING` (usually known-bad) and `POLICY`, `INFO`, `CHAT` (usually "this thing is present", i.e. anomaly or policy). Here are ten rule names in that style. Before reading on, decide for each: known-bad or anomaly? Which would you work first?

| # | Rule name |
| --- | --- |
| 1 | `EXPLOIT Apache Log4j JNDI lookup in HTTP header (CVE-2021-44228)` |
| 2 | `POLICY ZIP archive containing Windows executable in transit` |
| 3 | `POLICY curl User-Agent outbound` |
| 4 | `PHISHING Credential form posting to newly registered domain matching brand list` |
| 5 | `MALWARE JA4 fingerprint associated with known C2 framework default profile` |
| 6 | `POLICY TLS server certificate exchange on unusual port` |
| 7 | `MALWARE Known C2 framework HTTP response matching cloud-mail malleable profile` |
| 8 | `CHAT IRC JOIN command` |
| 9 | `POLICY PDF file containing JavaScript` |
| 10 | `MALWARE GreyFinch loader C2 check-in` |

Answer and reasoning:

- **Known-bad signatures: 1, 4, 5, 7, 10.** Each describes a specific known attack or tool. **1** — Log4Shell: the Log4j logging library, when it logged attacker-controlled text such as `${jndi:ldap://...}`, would fetch and run code from the attacker's server; the rule looks for that lookup string in HTTP headers (ATT&CK **T1190**, Exploit Public-Facing Application). Note what it proves: an *attempt* — internet-wide scanning still sends these strings years later; whether it *succeeded* depends on whether the target ran a vulnerable Log4j and made an outbound LDAP/RMI connection afterwards. **4** — a credential-harvesting page imitating a known brand (**T1566.002**, Phishing: Spearphishing Link, leading to credential capture). **5** — a TLS client fingerprint (JA4, the successor to JA3, summarises how a client starts a TLS connection) matching a C2 framework's default profile: known-bad, but **lower fidelity** than it sounds, because legitimate software can share a fingerprint. **7** — a response pattern used by a C2 framework disguising itself as cloud-mail traffic (**T1071.001**, **T1001.003** Data Obfuscation: Protocol or Service Impersonation). **10** — our own GreyFinch rule.
- **Anomalies / policy: 2, 3, 6, 8, 9.** Each says "this thing is here", not "this is an attack". **2** — executables inside ZIPs are a common malware delivery method, but software updates do it too. **3** — `curl` is used by administrators and scripts every day; attackers also use it to download tools (**T1105**, Ingress Tool Transfer). **6** — TLS on a non-standard port can be C2 (**T1571**, Non-Standard Port) or a badly configured application. **8** — IRC is rare in most companies and was once the classic botnet channel, so it's unusual — but the rule only says "IRC is here". **9** — JavaScript in a PDF can be an exploit, or a form with a date picker.

Which first? The known-bad ones, ordered by what they show about **progress**: **10** and **7** (an infected host already talking to its controller), then **1** if there is any sign of success (an outbound LDAP connection from the web server would make it critical), then **4** (has anyone submitted credentials?), then **5**. The policy alerts come after — unless enrichment pushes them up: `curl` downloading an executable from a newly registered domain on a server that never runs `curl` is a very different alert from `curl` on a developer's laptop.

## The high-level workflow { #high-level-workflow }

Putting the section together:

```text
            EVENTS
              |  analytic rules, signatures, anomaly models, security tools
              v
            ALERTS  ------------------------------------------------------------+
              |                                                                 |  every alert that fires is
     +--------+---------------------+                                           |  counted per rule:
     | high fidelity?               | low fidelity (most anomalies)             |  volume, TP rate, time to close
     | (strong signature, or        |                                           v
     |  enriched + correlated)      v                                    [ rule tracking ]
     |                    enrichment + correlation (context,                   -> regular tuning of
     |                    same host/user, risk aggregation)                       over-active rules
     |                              |
     |                     still suspicious? ----- no ---> close with a reason
     |                              | yes
     v                              v
   CASE in the incident management system  ->  investigate, scope, contain ("if it's an attack, make a case and investigate")
```

1. Some events generate alerts.
2. **High-fidelity alerts** — strong signatures, or anomalies already enriched and correlated — may be good enough to **create incident cases directly** (manually or automatically).
3. **Lower-fidelity alerts**, such as most anomaly rules, go through **additional context and correlation** first, to confirm they are legitimate. This keeps false positives from travelling further down the process, where they cost more effort to clear out (a wrongly opened case means notes, notifications and a formal closure).
4. If an alert is an attack: **make a case and investigate.**
5. Throughout, **track every alert that fires** — per rule: how many, how many true positives, how long to close — so over-active rules can be identified and tuned. This is a regular job, not a one-off.

### Worked example: the tuning view { #tuning-view }

Corvel's monthly rule report (invented):

| Rule | Fired | TP | Median minutes to close | Action |
| --- | --- | --- | --- | --- |
| First sign-in from new country | 410 | 3 | 6 | **Stop alerting directly; feed risk score** (base 25); keep correlated version as an alert |
| Known-bad domain resolved | 96 | 41 | 9 | **Expire threat-intel entries older than 90 days; exclude shared-hosting IP matches** |
| Unusual outbound volume | 62 | 1 | 14 | **Add change-calendar enrichment for backup windows; raise floor to 500 MB for backup servers** |
| GreyFinch C2 check-in | 14 | 12 | 22 | **Exclude sandbox VLAN from `$HOME_NET`** |
| `POLICY curl User-Agent outbound` | 1,850 | 0 | 1 | **Disable as an alert; keep as a risk event for servers only** |

The tuning view is how the funnel from the previous page stays healthy: each change shrinks false positives without throwing away the true ones. The alert tuning section later in the track goes into this in depth.

## Section summary { #summary }

This section separated three things analysts often blur — **events, alerts and incidents** — and followed data between them:

- **Events vs alerts vs incidents:** observable occurrences; the subset flagged for attention; confirmed or imminent policy violations decided by a person. Tools may use the words differently.
- **Alert flow between tools:** event logs become alerts in the SIEM through parsing, enrichment and analytic rules; alert logs arrive from security tools already alerting; most SOCs triage in one master queue with links back to each tool.
- **Alert types:** **signature / known-bad list based** (verify the detection) and **anomaly based** (verify the anomaly, then decide if it's malicious) — and how to approach each.
- **Enrichment and correlation** eliminate needless work, by lifting good anomalies to high fidelity and stopping false positives early.
- **If an alert is an attack, make a case and investigate.**

With these definitions and the flow of events and alerts understood, the foundations part moves on to the tools that manage this information and the incidents it produces: **incident management systems and playbooks**.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    Signature versus anomaly is still the most useful first question about an alert, and the analyst's two jobs (verify the detection; verify the anomaly and then judge maliciousness) are unchanged. Signatures still tend to be higher fidelity and blind to the new; anomalies still catch what has no signature — account takeover, living-off-the-land activity and novel malware — at the cost of more false positives. Enrichment and correlation are still the main ways to lift anomaly fidelity, and "known-bad first, anomalies aggregated or in their own path" is still a sound default. Tracking every rule's volume and true-positive rate is still the basis of tuning.

!!! info "[Changed] What has changed"
    - **Anomaly detection is now built into the platforms.** User and entity behaviour analytics (UEBA) and machine-learning anomaly jobs ship inside major SIEM and XDR products (for example Microsoft Sentinel's UEBA and Elastic's ML jobs), and identity platforms flag "risky sign-ins" themselves. Fewer SOCs build anomaly baselines by hand; more need to understand — and question — what a vendor's model calls unusual.
    - **Risk-based alerting went mainstream.** Aggregating low-fidelity detections into per-entity risk scores and alerting on the total (as in Splunk's risk-based alerting and Elastic's entity risk scoring) is now a standard way to handle anomaly volume, exactly the "aggregate until a threshold" design above.
    - **Sigma gained correlation rules.** The Sigma specification (version 2, 2024) added correlation rules — event counts, value counts and temporal sequences across multiple rules — so aggregated and correlated detections like the `c.marsh` example can be shared in a vendor-neutral format.
    - **JA3 lost much of its value.** Since major browsers began randomising the order of TLS extensions (Chrome from 2023), JA3 fingerprints became unstable; JA4 (and the JA4+ family) sorts what it hashes and is now the more common fingerprint in tools such as Zeek, Suricata and Security Onion. Treat fingerprint matches as medium-fidelity signatures either way.
    - **AI changed both sides.** Vendors market AI and "agentic" detection that promises fewer false positives; attackers use AI to produce more varied phishing and to vary tooling, which weakens exact-match signatures. Neither removes the need to know which type of alert you are looking at.
    - **ATT&CK keeps moving.** Version 19 (April 2026) split Defense Evasion into Stealth and Defense Impairment and replaced some technique IDs; v20 (October 2026) is current. Rule metadata that stores ATT&CK IDs needs periodic review. The techniques named on this page are unaffected.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't treat a signature match as a confirmed compromise.** A Log4Shell signature proves an attempt, not success; threat-intel lists go stale. Verify every signature hit against what actually happened.
    - **Don't treat an anomaly as a broken rule** because it was benign. A correctly-firing anomaly on harmless activity is expected; tune the baseline or add enrichment, don't simply delete the rule that will one day catch an account takeover.
    - **Don't send anomalies to a queue nobody owns.** If you separate or aggregate them, give the path an owner, a time target and a metric.
    - **Don't trust baselines blindly.** A baseline learned while an intruder was already present treats their activity as normal; baselines also drift after reorganisations, new applications and changed backup windows.
    - **Don't accept vendor ML or AI anomaly scores as a black box.** Ask what features the model uses, check its false-positive rate in your environment, and keep the underlying events available for verification.

## Practice questions { #quiz }

### Question 1

For each alert, say whether it is a signature or an anomaly alert and what you must prove before closing or escalating it: (a) "Known GreyFinch C2 check-in from 10.10.18.27"; (b) "Service account `svc-sql` logged on interactively for the first time"; (c) "`EXPLOIT Log4j JNDI lookup in HTTP header`" against your public web server.

??? success "Answer and explanation"
    (a) **Signature.** Prove the detection is correct: the request really matches all the rule's conditions (method, path, user agent), the server responded, and an endpoint process on `10.10.18.27` made it; rule out a sandbox or lab host. If correct, it is a true positive — make a case. (b) **Anomaly** (a first-seen behaviour). Prove two things: that the anomaly is real (the logon really was interactive — 4624 with LogonType 2 or 10 — and really the first in the baseline period), then whether it is malicious (was there planned maintenance by an administrator, from an admin workstation, with a change ticket — or did it come from an unusual host followed by unusual commands?). (c) **Signature**, but it proves an **attempt**: you must check whether the server runs a vulnerable Log4j version and whether the server made an outbound LDAP/RMI/DNS connection to the attacker-supplied address after the request, or spawned unusual child processes. No vulnerable component and no callback → an unsuccessful attempt (record it, perhaps block the source); a callback → a likely successful T1190 exploitation and a critical case.

### Question 2

Your "unusual outbound volume" rule produced 62 alerts last month with one true positive, and analysts want it disabled. Explain why disabling it may be a mistake, and propose two design changes that keep its value while cutting the noise.

??? success "Answer and explanation"
    Its one true positive may have been the most important catch of the month — exfiltration has no signature, so an anomaly is often the only evidence; and the rule is not "wrong" when it fires on backups (the anomaly is real). Disabling it removes visibility of data theft. Better designs: (1) **Enrichment** — join the alert with the change calendar and known backup destinations, and suppress or downgrade alerts whose destination is a known backup provider during a scheduled window; raise the minimum volume for backup servers; add the process name (from endpoint data) so `rclone.exe` or an unknown tool stands out. (2) **Aggregation / correlation** — stop alerting on the volume anomaly alone; make it a **risk event** for the host and the account, and alert when it combines with other anomalies (new process, interactive service-account logon, new cloud-storage destination, prior EDR alert) within a time window. Then track the new version's precision to confirm the change worked.

### Question 3

Explain the "anomaly versus maliciousness" picture in your own words. Why should the "evil but normal-looking" box be nearly empty, and why isn't it in practice? Give one example of an attack that would sit there.

??? success "Answer and explanation"
    Put every event on two axes: how unusual it is, and how malicious it is. Most events are normal and harmless; anomaly rules alert on the unusual side, catching both the evil-and-unusual events (true positives) and the harmless-but-unusual ones (false positives — usually far more numerous), which is why anomaly rules are noisier. The "evil but normal-looking" box should be nearly empty because attackers almost always do *something* the legitimate user or system wouldn't: different times, places, tools, destinations or sequences. In practice it isn't empty because you can only see anomalies in the dimensions you collect and baseline. Example: an attacker with a stolen session token for a finance user, operating through a residential proxy in the user's own city, during office hours, reading the mailbox in the browser like the user does — normal in sign-in location, time and device. It becomes anomalous only with data you might not have (two concurrent sessions from different networks, an unusual volume of mailbox reads, a token replayed from a new device fingerprint). The lesson: anomaly detection is only as good as the data and baselines behind it.

## Related { #related }

- [Events, Alerts and Incidents — section overview](index.md)
- [Events, alerts and incidents: definitions, collection and triage](event-alert-collection.md) — the previous page
- [Detection outcomes, sensitivity and specificity](../detection-fidelity/sensitivity-specificity.md) — true and false positives and where to draw the line
- [Rule logic types](../detection-rules/rule-logic-types.md) — deny lists, thresholds, new-term and sequence rules in depth
- [Alerting on log attributes](../detection-rules/alerting-methods-regex.md) — threat-intel matching, metadata analytics and machine learning
- [Sharing analytics with Sigma](../detection-rules/sigma-sharing.md) — writing rules in a vendor-neutral format
- [Types of poor alerts](../alert-tuning/poor-alert-types.md) — low-fidelity, low-priority and non-actionable alerts and how to fix them
- [TLS fingerprints and TLS 1.3](../http-analysis/tls-fingerprints-tls13.md) — JA3 and JA4 in depth
- [Log enrichment](../detection-fidelity/log-enrichment.md) — the context that lifts anomaly fidelity
