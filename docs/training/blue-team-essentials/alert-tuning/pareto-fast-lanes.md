---
title: "Pareto Tuning and Fast Lanes — Field Analysis of the Alerts That Remain, the 80/20 Rule for Rules and Field Values, Safe Exclusions, Automating by Minutes × Volume, and Fast-Lane Processing"
tags:
  - training
  - blue-team
  - soc
  - alert-tuning
  - soc-operations
---

# Pareto Tuning and Fast Lanes — Field Analysis of the Alerts That Remain, the 80/20 Rule for Rules and Field Values, Safe Exclusions, Automating by Minutes × Volume, and Fast-Lane Processing { #pareto-fast-lanes }

!!! abstract "What this page covers"
    The previous pages chose a tuning strategy and sorted bad alerts into four types. This last page of the section is the hands-on routine for the alerts that are **still left** after that clean-up. It walks through **tuning by log field analysis** in four steps — group all alerts by rule, filter to the noisiest rule, chart **every field at once**, and write a positive or negative condition — using a month of invented alerts at Saltbush Freight. It explains the **Pareto principle** ("most of the effect comes from a small share of the causes") and shows it twice: once across **rule names** (a handful of rules make most of the queue) and again across **field values inside one rule** (one IP, one URL, one host, one user or one country makes most of that rule's hits). It turns the finding into real exclusions — a Suricata `threshold.config` suppression and a Sigma filter — read line by line, and spends time on **how to exclude safely** (verify first, keep it narrow, give it an owner and expiry, and never exclude the thing attackers can easily become). Then it deals with what remains: choosing what to automate by **minutes saved × alerts per day**, and building a **fast lane** for alerts that have proven themselves consistently low risk, with the guardrails that stop it becoming a blind spot. A short summary closes the alert-tuning section, followed by the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, rule names and signature IDs, IPs, counts and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. **Tuning by field analysis** is a four-step loop: (1) count all alerts **by rule** and find the top one, (2) filter to **that rule only**, (3) chart the values of **every field** in those alerts and look for a single value behind most of them, (4) **verify** that value is benign, then write a positive or negative condition for it.
2. The **Pareto principle** says that for many things, roughly **80% of the effect comes from about 20% of the causes**. The exact numbers do not matter; the lopsided shape does. In a SOC it means a few rules make most of the alerts — so start with the biggest one.
3. The same lopsided shape appears **inside a rule**: most of one rule's hits usually come from one source or destination IP, one URL that accidentally matches a pattern, one hostname or username, or one country.
4. Look at **all fields at once**, not only the ones you expect. The value that explains the noise is often in a field nobody thought to check.
5. **Verify before you exclude.** A single value behind most hits may be a benign misconfiguration — or a persistent attacker. Check what it is, who owns it and whether it is supposed to behave like that.
6. Make exclusions **as narrow as possible** (this rule, this exact value, this direction), write down **why**, give each one an **owner and expiry date**, and prefer fixing the cause over excluding it. Be very careful with exclusions an attacker can step into, such as a whole country or a broad network range.
7. For what is left, automate where **minutes saved × alerts per day** is biggest: shaving 10 minutes off an alert you see 10 times a day saves more than saving an hour on one you see once.
8. A **fast lane** — a lighter, quicker or batched process — is fine for alerts that have **proven** to be low priority and low risk, as long as you accept the slightly higher risk knowingly and keep guardrails: clear entry rules, exit triggers, sampling and periodic review.

## Why this matters in a SOC { #why }

Once the obvious clean-up is done — irrelevant rules disabled, low-priority alerts routed to reports, a policy or two in place — most SOCs still have a queue that is bigger than they want. At that point the question is no longer "what is wrong with our rules in general?" but "**where exactly** is the remaining noise coming from, and what is the **smallest** change that removes the most of it?"

Without a method, people tune whatever annoyed them most recently, or whatever rule they happen to understand. That is slow and often aimed at the wrong target. Field analysis plus the Pareto principle turns tuning into a short, repeatable routine with predictable payoff: an hour spent on the right rule can remove a third of the queue. The same thinking, applied to the time analysts spend rather than the number of alerts, tells you where automation and fast lanes will buy the most time back. And because the routine leaves a written trail (what was excluded, why, by whom, until when), it keeps tuning honest and reviewable.

## Tuning by log field analysis — the four steps { #field-analysis }

After a rule set has been running for a month or so, you will have a good idea which rules are the loudest. Field analysis is how you tune those rules using the data they have already produced. The four steps:

1. **Group all alerts by rule and find the most common.** Load every alert from the last *x* days (two to four weeks is a good start) into your SIEM or another analysis tool, group by rule name or signature ID, and sort by count.
2. **Filter to one rule only.** For example `sid=2900417`. Now you are looking only at that rule's alerts and the data that came with them.
3. **Chart the values of every field.** Make a table, chart or "top values" view for every field recorded in those alerts — source IP, destination IP, ports, URL, user agent, hostname, username, country, process, and so on. Look for a value that accounts for a large share of the alerts.
4. **Confirm and exclude.** Check that the alerts involving that value are not of concern. Once confirmed, write a new **positive condition** (the rule must also match X) or **negative condition** (the rule must not match Y) so that the value no longer triggers the alert.

The hint that makes step 3 work: **most false positives are produced by one source or destination IP, one username, one hostname or one URL**. Benign noise is usually one misbehaving thing repeating itself, not many unrelated things.

!!! tip "[Supplement] What this looks like in a query language"
    Every SIEM can do steps 1–3; only the syntax differs. Here is step 1 written in Splunk's search language (SPL) as an example, for readers who have never used it:

    ```text
    index=ids_alerts earliest=-30d
    | stats count by signature
    | sort -count
    | head 10
    ```

    `index=ids_alerts earliest=-30d` — fetch events from the index (storage area) called `ids_alerts`, from the last 30 days. The `|` (pipe) passes the results to the next command, like an assembly line. `stats count by signature` — count the events and produce one row per distinct `signature` value with its count. `sort -count` — sort those rows by `count`, with the minus sign meaning largest first. `head 10` — keep only the first ten rows. For step 2 you would add `signature="..."` to the first line, and for step 3 you would run `stats count by src_ip`, `stats count by url` and so on for each field — or use the SIEM's built-in "field summary" or "top values" panel, which shows all fields at once. Elastic, Microsoft Sentinel (KQL) and others have the same building blocks: filter, group by, count, sort.

## The Pareto principle — start with the biggest { #pareto }

The **Pareto principle** (also called the 80/20 rule) is the observation that for many events, roughly **80% of the effects come from 20% of the causes**. It is named after an economist who noticed that a small share of people held most of the land, and it shows up everywhere: a few customers produce most of the complaints, a few bugs cause most of the crashes, a few roads carry most of the traffic. The numbers are not a law — it might be 70/30 or 95/5 — but the **shape** is reliable: a long tail of small causes and a few huge ones.

Translated to the SOC: if you count your alerts by rule, you will almost certainly find one or two rules standing far above the rest. That is good news. It means you can make a large difference with little effort, **if** you pick the right target. Tuning the highest-volume rule first gives the most reduction per hour of work.

**Worked example — Saltbush's month of alerts, step 1.** 30 days, 6,000 alerts in total, grouped by rule:

| Rank | Rule (signature ID) | Alerts | Share | Cumulative share |
| --- | --- | --- | --- | --- |
| 1 | `ET-STYLE POLICY Outbound SMB to external` (2900417) | 2,460 | 41.0% | 41.0% |
| 2 | `WEB-ATTACK SQLi keyword in URI` (2900893) | 1,380 | 23.0% | 64.0% |
| 3 | `PROXY Suspicious user agent` (local 9100021) | 690 | 11.5% | 75.5% |
| 4 | `DNS Query to dynamic DNS provider` (2900144) | 330 | 5.5% | 81.0% |
| 5–48 | 44 other rules | 1,140 | 19.0% | 100% |

Read it as a chart: 4 of 48 rules (about 8%) produce 81% of the alerts. Drawn as bars sorted from biggest to smallest with a cumulative line on top — a **Pareto chart** — the line climbs steeply over the first few bars and then flattens across the long tail:

```text
alerts
2,460 |████████████████████████  (41%)
1,380 |█████████████             (64%)
  690 |██████                    (75.5%)
  330 |███                       (81%)
   ~26|▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏▏  (44 rules, 19% together)
```

So the first tuning target is obvious: rule 2900417. If tuning it removes most of its noise, a third or more of the whole queue disappears in one change.

One caution before moving on: **volume is a guide to where noise lives, not to what is unimportant**. A rule in the long tail that fires twice a month might be your best detection. Pareto tells you where to *start* tuning, not which rules to keep.

## Pareto inside a rule — one value behind most hits { #pareto-fields }

The lopsided shape does not stop at rule names. Inside one rule's alerts, the field values are usually lopsided too: most of the hits come from a small number of systems, people or destinations. Typical findings:

- 80% of the alerts involve **one source or destination IP**.
- Most hits are requests for **a single URL** that accidentally matches the rule's pattern.
- They come from **one hostname or one username**.
- They are sourced from **one country**.

Find that cause, confirm it is benign, and remove it with a positive or negative condition — and a large part of that rule's noise goes away. The key to success is to look at **all fields at once**. If you only check the fields you expected to matter, you will miss the one that actually explains the noise.

**Worked example — step 2 and 3 for rule 2900417 ("Outbound SMB to external").** The rule fires when TCP port 445 traffic leaves for the internet. SMB to the internet is rarely legitimate and can mean data theft or a worm, so the rule is worth keeping — but 2,460 alerts a month is too many. Filtering to this rule and showing the top values of every field:

| Field | Top value | Count | Share of this rule |
| --- | --- | --- | --- |
| `src_ip` | `10.60.8.25` | 2,371 | 96.4% |
| `src_host` | `lab-nas-02.saltbush.example` | 2,371 | 96.4% |
| `dest_ip` | `198.51.100.40` | 2,365 | 96.1% |
| `dest_port` | `445` | 2,460 | 100% |
| `dest_country` | (country of the cloud provider) | 2,402 | 97.6% |
| `bytes_out` | under 1 KB | 2,371 | 96.4% |
| `hour_of_day` | every hour, evenly | — | — |

Line by line, the story the fields tell: almost every hit comes from one internal host, `lab-nas-02`; almost every hit goes to one external address; the traffic is tiny (under 1 KB) and perfectly regular, every hour. That looks like an automated job, not a person and not bulk data theft. The `dest_country` field is also lopsided, but only because the destination IP happens to be hosted there — it is a side-effect of the IP, not a separate cause.

**Step 4 — confirm before excluding.** The analyst checks the asset inventory: `lab-nas-02` belongs to the engineering lab team. The lab lead confirms that its backup software was configured, years ago, to "test reachability" of an old offsite storage service at `198.51.100.40` every hour over SMB. The storage contract ended long ago; the setting was never removed. So the cause is a stale configuration, and the 89 remaining alerts (2,460 − 2,371) come from other hosts and are reviewed separately — two of them turn out to be a user's laptop trying to map a home NAS drive over the internet, which is worth a conversation.

Now there are two possible fixes, and the order matters:

1. **Fix the cause** — the lab team removes the reachability test from the backup software (and the perimeter firewall should block outbound 445 anyway, which turns this into prevention). This is best: no exclusion needed, and an exposed SMB attempt disappears.
2. **If the cause cannot be fixed straight away, exclude narrowly** — only this rule, only this source and destination pair — with an expiry date.

### Writing the exclusion — two examples read line by line { #exclusions }

**Option A — a Suricata suppression.** Suricata (and Snort) read a `threshold.config` file where you can suppress a signature for specific addresses without disabling it for everyone:

```text
# /etc/suricata/threshold.config
# CHG-2291: lab-nas-02 hourly SMB reachability test to retired offsite store.
# Owner: lab-infra team. Review by 2027-03-01. Remove once backup config fixed.
suppress gen_id 1, sig_id 2900417, track by_src, ip 10.60.8.25
```

The three `#` lines are comments, and they are the most important part: the change ticket, the reason, the owner and the review date. Without them, in a year nobody will know why this host is silent. The last line does the work: `suppress` means "do not raise an alert" (the rule still runs); `gen_id 1` is the generator ID for normal text rules; `sig_id 2900417` limits the suppression to this one rule — every other rule still alerts on this host; `track by_src` says the address that follows is matched against the **source** of the traffic; `ip 10.60.8.25` is the one host being suppressed. After reloading the rules, this host's outbound SMB stops alerting for this rule — but if `lab-nas-02` starts sending SMB to any other rule's pattern, or if any other host does what it did, alerts still fire.

Could it be narrower? Yes — this suppression ignores `lab-nas-02` sending SMB to **any** external address, including a new one an attacker might use. A safer version adds the destination as a condition in the rule itself (a negative condition: "and destination is not `198.51.100.40`"), or handles the exclusion downstream in the SIEM where both source and destination can be checked.

**Option B — the same exclusion as a Sigma filter.** If the detection lives in the SIEM as a Sigma rule (see [sharing analytics with Sigma](../detection-rules/sigma-sharing.md)), the exclusion becomes part of the rule's logic and goes through review like any other code:

```yaml
detection:
  selection:
    dst_port: 445
    network_direction: outbound
  filter_lab_nas_retired_store:      # CHG-2291, owner lab-infra, review 2027-03-01
    src_ip: 10.60.8.25
    dst_ip: 198.51.100.40
  condition: selection and not filter_lab_nas_retired_store
```

`selection` is the original detection: outbound traffic to port 445. `filter_lab_nas_retired_store` is a named block that matches only when **both** the source is `10.60.8.25` **and** the destination is `198.51.100.40` — inside one Sigma block, separate fields are joined with AND. The comment records the reason, owner and review date. `condition: selection and not filter_...` means "alert on the selection, except when the filter also matches". This is narrower than Option A: if `lab-nas-02` ever sends SMB to a different external address, it still alerts.

**Result.** After the exclusion (or the fix), rule 2900417 drops from 2,460 to 89 alerts a month, and the whole queue drops from 6,000 to about 3,630 — a 40% cut from one carefully verified change. Repeating the routine on rule 2 (where most SQL-injection hits turn out to be one internal search page whose URLs legitimately contain the word `select`) removes another large slice.

### Excluding safely — what Pareto does not tell you { #safe-exclusions }

Pareto tells you where the noise is. It does not tell you whether that noise is safe to ignore. A few rules keep exclusions from turning into holes:

- **Lopsided does not mean benign.** A single source IP behind 90% of a rule's hits might be a misconfigured server — or an attacker who has been beaconing for weeks. Persistence and regularity are also what command-and-control looks like (ATT&CK **T1071** Application Layer Protocol, often with regular **T1029** Scheduled Transfer). Always identify the system, its owner and its expected behaviour before excluding.
- **Prefer fixing the cause.** Stale configurations, broken scripts and forgotten jobs are IT problems as much as alert problems; fixing them removes the noise and the risk.
- **Keep it narrow.** One rule, one value — and if possible the whole pair (source **and** destination, host **and** process path, user **and** host). Avoid excluding a whole subnet or a whole user group.
- **Be very careful with exclusions an attacker can "step into".** Excluding a country, a cloud provider's range, a popular user agent, or a commonly used tool name is easy for an attacker to match deliberately: they can rent a server in the excluded country or copy the excluded user agent. The original example of "almost all alerts come from one country — can you block it?" is a fair question, but the safe answers are usually **prevention** (block or challenge that traffic at the edge if you truly have no business there), or a **lower severity**, rather than "never alert on that country". Geography is also unreliable: VPNs, cloud hosting and travelling employees blur it.
- **Write it down and give it an expiry.** Ticket, reason, owner, review date. Review exclusions on a schedule; delete ones whose cause has been fixed.
- **Measure before and after.** Record the rule's alert count and true positives before the change and check them a few weeks later. If true positives dropped, the exclusion was too wide.

!!! tip "[Correction] “80/20” is a pattern to look for, not a number to hit"
    People sometimes treat the Pareto principle as a law ("exactly 20% of rules make 80% of alerts") or as a target ("we must cut 80% of the queue"). It is neither. It is a reason to expect a lopsided distribution and therefore to **measure first** and **start at the top**. In some environments the top rule is 90% of the noise; in a well-tuned one the distribution is flatter, and that flatness is itself a sign that the easy wins are done.

## When you are still flooded — automate by minutes × volume { #automation-by-volume }

Suppose you have removed everything you reasonably can and the queue is still heavy. The next question is how to handle what is left as efficiently as possible, and the same Pareto thinking applies — but now to **analyst minutes**, not alert counts.

It is tempting to automate the alert that is most painful to handle: the rare, complicated one that takes an hour each time. Usually that is the wrong first choice. What matters is **minutes saved per alert × alerts per day**. An alert you see 10 times a day where automation saves 10 minutes each time saves **100 minutes a day**. Saving a full **60 minutes** on an alert you see once a day saves 60. Small improvements on high-volume alerts add up fastest.

**Worked example — choosing what to automate at Saltbush.**

| Alert type | Per day | Current minutes each | Minutes saved by automation | Daily minutes saved | Main thing automated |
| --- | --- | --- | --- | --- | --- |
| Phishing reported by user | 25 | 14 | 8 | **200** | Extract URLs/attachments, check reputation and sandbox verdict, find other recipients |
| Suspicious sign-in (new country) | 12 | 12 | 7 | **84** | Add user's travel/VPN history, device, MFA result, recent password reset |
| Dynamic-DNS query | 11 | 9 | 6 | **66** | Look up domain age, category, first-seen in our environment, process that made the query |
| Malware on server (EDR) | 1 | 90 | 45 | 45 | Collect triage package, pull process tree |
| Rare ransomware precursor | 0.1 | 120 | 60 | 6 | (Keep human-led) |

The most "interesting" automation — the server malware investigation — saves 45 minutes a day. Automating the boring enrichment on reported phishing saves 200. Start at the top of the "daily minutes saved" column. (The mechanics of automation and SOAR playbooks come in the next section.)

## Fast lanes for proven low-risk alerts { #fast-lanes }

Another option is a **fast lane**: a separate, lighter process for alerts that have **proven over time** to be consistently low priority and low risk. Think of a supermarket express checkout. The same cashiers and the same rules apply, but customers with a few items go through a quicker queue, so the big trolleys do not hold everyone up — and nobody pretends the express lane needs no checking at all.

Fast lanes can take different forms:

- **A shorter checklist.** Instead of the full investigation (pivoting across host, network and identity data), the analyst does three fixed checks and closes or escalates.
- **Batch processing.** Alerts of that type are collected and reviewed together once a day or once a week, looking for patterns rather than examining each one in depth.
- **Automatic handling with sampling.** Automation closes them with a clear closure code, and a person reviews a random sample.

The honest part: a fast lane **accepts a little more risk** because the data gets less scrutiny. That is a decision the SOC lead should make knowingly and write down, not something that happens by drift.

**Worked example — Saltbush's fast lane for "dynamic-DNS query" alerts.** Over 90 days, 980 of these alerts were closed; 976 were benign (game launchers, home-camera apps, a few IT tools) and 4 were worth escalating. All 4 had at least one of: a process running from a user-writable folder, a domain first seen in the last 7 days, or a host in a sensitive group.

```text
FAST LANE: DNS-DYNDNS-QUERY
  entry (all must be true):
    - process.signature_status == "signed-trusted"
    - domain.first_seen_in_org > 30 days ago
    - host.group NOT IN ("servers", "domain-controllers", "finance", "executives")
  handling:
    - auto-enrich (domain category, process, host owner)
    - batch review once per day by one analyst, ~10 min
  exit to normal queue (any one is enough):
    - process path under \AppData\, \Temp\, \Downloads\
    - domain first seen < 7 days, or no category
    - same host in fast lane > 3 days in a row
    - any other alert on the same host within 24 h
  quality:
    - 5% random sample re-triaged in full every week
    - review fast-lane entry rules every quarter
```

Read it block by block. **Entry** defines exactly which alerts qualify — all three conditions must hold — and every condition comes from the 90 days of evidence: the 4 real cases would have failed at least one. **Handling** says what the lighter process is: automatic enrichment and one short daily batch review instead of individual triage. **Exit** is the safety valve: any single risky sign moves the alert back to the normal queue, and so does repetition or a second alert on the same host, because combinations are where low-risk alerts become interesting. **Quality** keeps the lane honest: a random sample gets full triage so you would notice if the lane started hiding real cases, and the entry rules get a scheduled review because environments change.

Result: about 11 alerts a day leave individual triage, costing roughly 10 minutes of batch review instead of about 100 minutes of one-by-one work — while the 4-in-980 cases that mattered would still have reached a human.

!!! tip "[Supplement] Fast lane is not the same as auto-close"
    Auto-close with no review and no sampling is a band-aid that can quietly hide attacks (see [what triage must mean](alert-volume-strategy.md#keep-up)). A fast lane is still triage — just lighter, evidence-based, with exits and quality checks. If you cannot write down the entry and exit rules and the evidence behind them, the alert is not ready for a fast lane.

## Section summary — tuning and false-positive reduction { #summary }

Alert fatigue is one of the biggest problems in many SOCs. False positives lower morale; cherry-picking leads to avoidance and a growing backlog; and the noisy alerts nobody wants become the place where real attacks wait the longest. The key message of this section is that **this is controllable** — and that the SOC has to control it.

The tools, in the order this section introduced them:

- **Disable what is not needed** — non-actionable rules, at the source ([types of poor alerts](poor-alert-types.md#non-actionable)).
- **Automate or batch-process low-priority items** ([low-priority routing](poor-alert-types.md#low-priority)).
- **Raise fidelity with enrichment, analysis and policy** ([low fidelity](poor-alert-types.md#low-fidelity), [policy](poor-alert-types.md#policy)).
- **Use Pareto field analysis** to find the few rules and values behind most of the remaining noise, and exclude them carefully.
- **Automate the rest**, starting where minutes × volume is largest, and use fast lanes for proven low-risk alerts.

The goal is to eliminate as many needless alerts as possible, then automate what remains. As fidelity goes up, wasted time comes down. It takes time and effort — reading through rule logic is not easy — but it does not have to be done all at once. Start with the most frequent false positives and work down; because of the Pareto shape, the first few fixes give the biggest gains. Leaving poor alerts in place is simply not an option. Protect some time outside the fast-paced operational hours for tuning work (the [alert-fatigue loop](alert-volume-strategy.md#fatigue-loop) explains why it never happens otherwise). A well-tuned rule set pays back many times over in team efficiency and morale.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The field-analysis routine (count by rule → filter → chart every field → verify → narrow condition), the Pareto shape of alert noise, the minutes-saved × volume rule for choosing automation, and evidence-based fast lanes are all standard practice today. Every major SIEM and XDR console now has built-in "top values" or field-statistics views that make steps 1–3 a few clicks, and the Pareto pattern in alert data is as reliable as ever.

!!! info "[Changed] What has changed"
    - **AI triage agents act as an automated fast lane.** Many SOCs now let AI SOC agents or copilots enrich, pre-investigate and propose a verdict for high-volume, well-understood alert types. In effect this is a fast lane run by software, and it needs the same guardrails: defined entry criteria, escalation triggers, logged reasoning, and humans sampling the closed alerts.
    - **Exclusions are managed as code.** In detection-as-code pipelines, suppressions and filters live in version control next to the rules (for example as Sigma filter blocks or SIEM exception lists), with review, comments and expiry dates — making the "write it down and give it an expiry" advice enforceable.
    - **Sigma added dedicated filter and correlation features.** Recent versions of the Sigma specification introduced separate filter rules (so environment-specific exclusions can be kept apart from shared detection logic) and correlation rules for thresholds and sequences; check that your converter and backend support them before relying on them.
    - **Built-in auto-close and automation rules** in cloud SIEMs (for example incident automation rules that close or re-route by condition) make fast lanes easy to build — and equally easy to over-extend.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Do not exclude a value just because it is lopsided.** Regular, persistent traffic from one host is also what beaconing looks like. Identify the host and its owner first.
    - **Do not tune by excluding whole countries, cloud ranges or popular user agents.** Attackers can rent infrastructure in the excluded place or copy the excluded string. If you have no business with a region, block or challenge it at the edge (prevention) rather than going blind to it.
    - **Do not let exclusions live forever.** Every one needs a reason, an owner and a review date.
    - **Do not let a fast lane (or an AI agent) close alerts without exits and sampling.** Measure how many real cases the lane would have missed.
    - **Do not treat "80/20" as a target.** Use it as a reason to measure and start at the top.

## Practice questions { #quiz }

### Question 1

Rule `WEB-ATTACK SQLi keyword in URI` produced 1,380 alerts last month. Describe the four steps you would take to tune it with field analysis, and give an example of what you might find in step 3 and the narrowest sensible fix.

??? success "Answer and explanation"
    (1) Count all alerts by rule over the period and confirm this rule is among the top producers. (2) Filter to this rule only. (3) Show the top values of **every** field — `src_ip`, `dest_ip`, `dest_host`, `url_path`, `http_method`, `user_agent`, `status`, user, country — and look for one value behind most hits. A typical finding: 1,250 of the 1,380 hits are `GET` requests to `/search` on the internal `intranet.saltbush.example`, from many internal users, because the search page legitimately puts words like `select` and `union` in the query string (users searching for "select committee", etc.), and the server answers `200` with normal-size pages. (4) Verify with the application owner that this is expected, then add a narrow negative condition: this rule, this host **and** this exact path (and perhaps only internal sources). Do not exclude the whole host or all `GET` requests — real SQL injection against other paths on that server must still alert. Record the reason, owner and review date, and check a few weeks later that the remaining alerts still include any true positives.

### Question 2

An analyst wants to automate the handling of a complex "domain controller suspicious replication" alert that takes 90 minutes but appears about once a month. Another option is to automate enrichment for "user-reported phishing", which arrives 25 times a day and where automation would save about 8 minutes each. Which should come first, and why? Show the arithmetic.

??? success "Answer and explanation"
    Compare **minutes saved × frequency**. Phishing: 8 min × 25/day = **200 minutes a day** (roughly 4,000 minutes a month across 20 working days). Replication alert: even if automation saved the full 90 minutes, that is 90 minutes **a month**. Phishing enrichment saves over 40 times more analyst time, so it comes first. The domain-controller alert is rare and high-stakes; it is better kept human-led with a good playbook, perhaps with small helper automation (collecting data) later. The lesson: small improvements on high-volume alerts add up much faster than big improvements on rare ones.

### Question 3

Your team proposes a fast lane for "new-country sign-in" alerts because almost all of them turn out to be travelling staff. What would you require before agreeing, and what would the entry, exit and quality rules look like?

??? success "Answer and explanation"
    Require **evidence**: a review of the last few months of these alerts showing how many were real compromises and what they had in common (for example no MFA, a new device, sign-in from an anonymising VPN or hosting provider, a password reset shortly before, impossible travel from the user's last location). Then define the lane in writing. **Entry** (all true): MFA was satisfied with a registered device, the device is managed/known, the user is not in a high-risk group (executives, admins, finance), and no impossible-travel or hosting-provider flag. **Handling**: automatic enrichment and a daily batch review. **Exit** (any one): MFA not used or newly registered method, unmanaged device, sign-in from a hosting/anonymiser network, a mailbox rule or OAuth consent created soon after, or any other alert on the user within 24 hours (the classic signs of account takeover, ATT&CK **T1078** Valid Accounts). **Quality**: a random sample fully re-triaged each week, and the rules reviewed quarterly. The SOC lead should accept the residual risk in writing. Without these, the "fast lane" is just an auto-close, and identity compromise is exactly what it would hide.

## Related { #related }

- [Types of Poor Alerts](poor-alert-types.md) — the previous page: four types, root-cause fixes and policy
- [Alert Volume and Tuning Strategy](alert-volume-strategy.md) — the first page of this section
- [Sharing Analytics with Sigma](../detection-rules/sigma-sharing.md) — Sigma rules, filters and conversion
- [Rule Logic Types](../detection-rules/rule-logic-types.md) — thresholds, sequences and over-specification
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — the context automation adds
- [Automation Preconditions, Efficiency and Metrics](../soc-life/automation-metrics-issues.md) — when automation helps and how to measure it
- [Prioritising Alerts](../alert-triage/prioritising-alerts.md)
- [Blue Team playbooks and investigations](../../../blueteam/index.md)
