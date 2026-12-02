---
title: "Sharing Analytics with Sigma — Why Log Rules Don't Travel, the Rule Format, Detections and Conditions, Converting Rules to SIEM Queries, and Automated Sharing"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - sigma
  - siem
---

# Sharing Analytics with Sigma — Why Log Rules Don't Travel, the Rule Format, Detections and Conditions, Converting Rules to SIEM Queries, and Automated Sharing { #sigma-sharing }

!!! abstract "What this page covers"
    The last two pages were about writing a good detection: what to test and which trigger shape to use. This page is about what happens **after** you have a good rule — or when someone else has one you want. It explains why network signatures (Snort/Suricata) and file signatures (YARA) are shared every day while log detections almost never were: **different field names, different data sources and formats, and no common language**. It then introduces **Sigma**, the open, vendor-neutral rule format for log events, and walks through a complete rule **line by line**: metadata, **log source** (category, product, service), **detection** (selections, lists, modifiers) and **condition** logic. Three worked detections — administrative-share access (Windows **5140**), antivirus signature keywords, and PsExec-style service creation (**7045**, **7036**, Sysmon **1**) — are tested against sample events. You then see **real conversions** with today's tooling (sigma-cli and pySigma) into Splunk and Elasticsearch queries, how a **processing pipeline** maps generic field names to your own, a **correlation rule** for brute force, and how rule sharing can be automated through a threat-intelligence platform and a detection-as-code pipeline. The page closes the section with a summary of analytic design, then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, index and field names, IDs and all figures are invented for illustration (`.example`, documentation and private IPs). The converted queries shown were produced with sigma-cli 3.x; exact formatting can differ slightly between versions.

## The 8 key points { #key-points }

1. Network and file detections travel easily because everyone sees the same thing: a packet is a packet and a file is a file. Log detections did not travel, because the **same event** arrives with **different field names**, through **different agents and formats**, into **different SIEMs** with their own query languages.
2. **Sigma** is an open, generic rule format for log events — doing for logs what Snort/Suricata rules do for traffic and YARA rules do for files. You write the logic once; a converter turns it into each tool's query.
3. A Sigma rule is a plain-text **YAML** file with four parts: **metadata** (title, id, status, description, author, tags, level…), **logsource** (category / product / service), **detection** (named selections of field values) and **condition** (the logic combining them).
4. Inside a selection, different fields are **AND**ed and the values in a list are **OR**ed. **Modifiers** such as `|contains`, `|endswith`, `|re` and `|cidr` change how a value matches. Conditions use `and`, `or`, `not`, parentheses, `1 of …` and `all of …`.
5. Conversion has two layers: a **backend** turns the logic into a query language (Splunk SPL, Elasticsearch Lucene/EQL/ES|QL, and many more), and a **processing pipeline** maps Sigma's generic field names and log sources onto **your** field names and indexes. The pipeline is the part only your SOC can write.
6. The old converter **sigmac** is retired; today you use **pySigma** (a Python library) and **sigma-cli** (`sigma convert -t <target> -p <pipeline> rule.yml`).
7. Sigma's side effects matter as much as sharing: it removes **tribal knowledge** about field names, lets analysts write rules on day one, makes **ATT&CK coverage** countable from tags, and fits naturally into Git, code review and testing (**detection as code**).
8. Shared rules can arrive automatically (for example as Sigma objects in a threat-intelligence platform such as MISP), but every rule still needs **review, field-mapping checks and a historical test** in your data before it is allowed to alert.

## Why this matters in a SOC { #why }

Every SOC writes detections for the same attacker behaviours: PsExec-style lateral movement, credential dumping, suspicious PowerShell, cleared logs. Without a shared language, each team reinvents each rule, makes its own mistakes, and the knowledge stays locked in one SIEM, in one person's head. When that person leaves, or the SIEM is replaced, the rules have to be rebuilt.

Sigma changes three practical things for you as an analyst. First, there is a large public library of rules you can read to learn how experienced engineers detect a technique, and adapt to your environment. Second, a threat report that includes Sigma rules can be turned into working searches in minutes rather than days. Third, your own rules become portable, reviewable text files: they survive a SIEM migration, they can be tested automatically, and you can answer questions like "how many of our rules cover lateral movement?" with a single command instead of a week of spreadsheet work.

## Why log analytics are hard to share { #why-hard }

### Packets and files are the same everywhere; logs are not { #same-everywhere }

When a researcher publishes a Suricata rule, every sensor in the world reads the same packet bytes, so the rule works anywhere. A YARA rule works on any copy of a file because the bytes are identical. A log event is different: it is a **description** of something that happened, and each product, agent and SIEM describes it in its own words.

Think of a recipe. "Brown 200 g of onions" works in any kitchen, because onions are onions — that is like a packet or file signature. Now imagine a recipe that says "take the third jar from the left on the second shelf". It only works in the kitchen where it was written. Many SIEM rules are written like that: they refer to index names, field names and parsing choices that only exist in one deployment.

### Obstacle 1 — field names differ, even in the same SIEM { #field-names }

Here is the **same** Windows event — **5140**, "A network share object was accessed", written on a file server when someone connects to a share — as it might look at three organisations. 5140 records the share name, the account and the source address; attackers care because connecting to `ADMIN$` or `C$` is the first step of many remote-execution tools and of copying payloads to another machine (**T1021.002**, Remote Services: SMB/Windows Admin Shares).

| Meaning | Company A (Splunk, Windows add-on) | Company B (Elastic, Winlogbeat → ECS) | Company C (syslog via an agent, custom parsing) |
| --- | --- | --- | --- |
| Event ID | `EventCode=5140` | `event.code: 5140` | `evt_id=5140` |
| Share name | `ShareName` | `winlog.event_data.ShareName` | `share` |
| Account | `SubjectUserName` / `user` | `user.name` | `user` |
| Source IP | `IpAddress` / `src` | `source.ip` | `src_ip` |
| Where it lives | `source="WinEventLog:Security"` | `winlog.channel: Security` | `index=wineventlog` |

A rule written for Company A refers to `EventCode` and `ShareName`. Pasted into Company B's search bar, it is not even valid syntax; translated by hand, it may silently use the wrong field and never match.

### Obstacle 2 — data sources and formats differ { #formats }

Even before the SIEM, the event may be collected as XML (native Windows Event Forwarding), JSON (Winlogbeat, many cloud agents) or flattened into a syslog line (NXLog and similar agents). The collector decides which fields are parsed, what they are called, whether values like `%%1537` are translated into words, and whether a nested field becomes `EventData.ShareName` or just `ShareName`. Some organisations do not collect 5140 at all because it is noisy, so a rule that depends on it can never fire there.

### Obstacle 3 — no common language, and no incentive { #no-language }

Every SIEM has its own query language and its own rule export format, and importing one vendor's rule into another product simply does not work. Vendors have little reason to fix this: rules that move freely between products also make it easy for customers to move. The result, for years, was that detection logic for logs was shared as prose ("look for 7045 with service name PSEXESVC") and everyone re-typed it.

## Sigma: a common language for log detections { #sigma }

**Sigma** is an open-source project, started by Florian Roth and Thomas Patzke and now maintained by the SigmaHQ community on GitHub. Its own short description is that it aims to be for log files what Snort is for network traffic and YARA is for files. It defines:

- a **rule format** — a generic, human-readable way to say "in this kind of log, match events where these fields have these values";
- **conversion tooling** that turns a rule into a query for a specific SIEM or tool; and
- a **public rule repository** with thousands of community-reviewed rules, organised by log source and tagged with ATT&CK techniques.

Back to the kitchen: Sigma writes recipes in terms of ingredients ("onions", "the Security log's share name"), and gives each kitchen a translation card ("in this kitchen, onions are in jar 3"). The cook (analyst) writes the recipe once; the translation card (processing pipeline) is written once per kitchen by whoever knows where the jars are.

What this buys you:

- **Reuse and sharing.** One rule can be converted for any supported SIEM and shared with other organisations, in threat reports, or through threat-intelligence platforms.
- **Less tribal knowledge.** Today, writing a useful rule in a SIEM often requires knowing exactly which index, sourcetype and field name holds each value — knowledge that sits with one or two engineers. With Sigma, one person maintains the field mapping and everyone else writes rules in the generic language.
- **Day-one productivity.** An analyst who knows Sigma can write rules in a new job immediately, because the environment-specific details live in the pipeline.
- **Vendor and intel distribution.** Security vendors and researchers can publish rules that anyone can convert, rather than screenshots of their own SIEM.
- **Measurable coverage.** Because every rule carries ATT&CK tags, counting your coverage per tactic or technique becomes a simple query over text files.

## The Sigma rule format { #rule-format }

A Sigma rule is a **YAML** file — plain indented text, easy to read, diff and keep in Git. It has four logical parts: metadata, log source, detection and condition. Here is a complete rule Saltbush Freight uses, followed by a line-by-line explanation.

```yaml
title: Admin Share Access by a User Account
id: 0b6a3c5e-4f1d-4a7e-9c2b-7d1e8f9a0c11
status: experimental
description: Detects a user account (not a computer account) connecting to the ADMIN$ or C$ administrative share
references:
    - https://wiki.saltbush.example/detections/admin-share
author: Saltbush Freight SOC
date: 2026-11-30
tags:
    - attack.lateral-movement
    - attack.t1021.002
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 5140
        ShareName|endswith:
            - '\ADMIN$'
            - '\C$'
    filter_computer_accounts:
        SubjectUserName|endswith: '$'
    condition: selection and not filter_computer_accounts
falsepositives:
    - Administrators using remote management tools from approved admin workstations
level: medium
```

### Part 1 — metadata { #metadata }

| Line | What it does |
| --- | --- |
| `title:` | Short human name. This becomes the alert name in most SIEMs, so make it say what happened. |
| `id:` | A random UUID that identifies the rule forever, even if the title changes. Other rules (correlations, filters, newer versions) refer to it. |
| `status:` | How mature the rule is. Current values: `stable`, `test`, `experimental`, `deprecated`, `unsupported`. Many SOCs deploy `experimental` rules only as low-severity or hunting searches first. |
| `description:` | One or two sentences: what it detects and why it matters. |
| `references:` | Where the idea came from — a report, a blog, your own wiki page. |
| `author:` / `date:` | Who wrote it and when (`modified:` is added when it changes). |
| `tags:` | Classification. `attack.lateral-movement` is the ATT&CK tactic; `attack.t1021.002` is the technique. This is what makes "how many rules cover lateral movement?" answerable. |
| `falsepositives:` | Known benign causes — a gift to the analyst triaging the alert. |
| `level:` | Severity: `informational`, `low`, `medium`, `high`, `critical`. |

### Part 2 — log source { #logsource }

The `logsource` block says **which logs** the rule applies to, at three levels of detail:

| Key | Meaning | Examples |
| --- | --- | --- |
| `category` | A **kind** of log, regardless of product | `process_creation`, `firewall`, `proxy`, `dns`, `antivirus`, `webserver` |
| `product` | All logs from one **product or platform** | `windows`, `linux`, `aws`, `azure`, `zeek` |
| `service` | A **subset** of that product's logs | `security`, `system`, `sysmon`, `powershell` (Windows), `sshd`, `auditd` |

`product: windows` + `service: security` means "the Windows Security event log". This is not just a label: the converter uses it to decide **where to search** — for example, adding `source="WinEventLog:Security"` in Splunk or `winlog.channel: Security` in Elastic. A `category` such as `process_creation` is deliberately generic: the pipeline decides whether that means Sysmon event 1, Windows event 4688, or an EDR's process table. That is how Sigma lets one rule work across different tools.

### Parts 3 and 4 — detection and condition { #detection-part }

The `detection` block contains **named search identifiers** (here `selection` and `filter_computer_accounts` — the names are yours to choose) and one `condition` that combines them.

- `selection` matches Security events with `EventID` 5140 **and** a `ShareName` that ends with `\ADMIN$` **or** `\C$`. The two fields are ANDed; the two values in the list are ORed.
- `filter_computer_accounts` matches any event whose `SubjectUserName` ends with `$`. In Active Directory, computer accounts end with a dollar sign (`SBF-FS01$`); machines touch admin shares constantly for legitimate reasons, so they are excluded.
- `condition: selection and not filter_computer_accounts` — alert on the selection, except where the filter matches. In plain words: **a person (not a machine) connected to an administrative share.**

Check it against four events:

| # | Event | `ShareName` | `SubjectUserName` | Matches? | Why |
| --- | --- | --- | --- | --- | --- |
| 1 | 5140 on SBF-FS01 from 10.20.4.37 | `\\*\ADMIN$` | `j.okafor` | **Yes** | Selection true, filter false |
| 2 | 5140 on SBF-FS01 from 10.20.0.11 | `\\*\C$` | `SBF-BKP01$` | No | Filter removes computer accounts |
| 3 | 5140 on SBF-FS01 | `\\*\Finance` | `j.okafor` | No | Ordinary share, selection false |
| 4 | 5145 on SBF-FS01 | `\\*\ADMIN$` | `j.okafor` | No | Wrong event ID (5145 is the detailed per-file check) |

Event 1 is exactly what remote execution tools do before copying a service binary across, so it deserves a look — especially if the source is an ordinary workstation rather than an admin jump host.

!!! tip "[Supplement] Why the filter is a named block, not part of the selection"
    Keeping exclusions in their own clearly named block (`filter_…`) makes them visible to reviewers. Every filter is a blind spot (an attacker using a stolen computer account would not be seen here), so it should be easy to find, justify and revisit. Sigma 2 also supports separate **filter rules** that add exclusions to existing rules without editing them — useful when you consume community rules and need local tuning.

## Detection and condition patterns { #conditions }

### Building blocks { #building-blocks }

| You write | It means |
| --- | --- |
| `Field: value` | Field equals value (case-insensitive by default) |
| `Field: [a, b, c]` (a list) | Field equals a **or** b **or** c |
| Two fields in the same selection | Both must match (**and**) |
| `Field|contains: x` | Value contains x anywhere |
| `Field|startswith:` / `|endswith:` | Value starts / ends with x |
| `Field|contains|all: [a, b]` | Value contains a **and** b |
| `Field|re: '…'` | Regular-expression match |
| `Field|cidr: 10.0.0.0/8` | IP inside the range |
| `Field|windash: ' -enc '` | Matches both `-enc` and `/enc` (and similar dash variants) |
| `Field|exists: true` | The field is present at all |
| A plain list (no field name) | **Keywords**: any of these strings anywhere in the event |
| `condition: a and not b` | Boolean logic with `and`, `or`, `not`, parentheses |
| `condition: 1 of selection_*` | At least one block whose name starts with `selection_` |
| `condition: all of them` | Every block must match |

The `*` wildcard can also appear inside values (`'*\psexesvc.exe'`), and modifiers are usually clearer than wildcards.

### Example 1 — selection minus a filter (5140) { #ex-5140 }

That is the rule above: a selection and an exclusion, joined by `and not`. It is the most common shape in the public repository.

### Example 2 — keyword OR match on antivirus signatures { #ex-av }

```yaml
title: Hacktool Signature Name in Antivirus Alert
status: test
logsource:
    category: antivirus
detection:
    selection:
        Signature|contains:
            - 'Mimikatz'
            - 'Rubeus'
            - 'Cobalt'
            - 'Impacket'
            - 'PowerSploit'
    condition: selection
level: high
```

Line by line: the log source is any antivirus product (`category: antivirus`), so the pipeline will point it at whatever AV/EDR logs you collect. The selection asks whether the `Signature` field (the detection name the AV engine assigned) contains any of five offensive-tool names. Because they are a list, **any one** is enough. Why bother when the AV already blocked it? Because a hacktool detection — unlike a random adware hit — usually means a person is already on the machine and trying to steal credentials (**T1003**, OS Credential Dumping) or move laterally. The block is a clue, not the end of the story.

| Signature value from the AV log | Matches? |
| --- | --- |
| `HackTool:Win64/Mimikatz.D` | Yes — contains `Mimikatz` |
| `Trojan:Win32/Impacket.A!dha` | Yes — contains `Impacket` |
| `PUA:Win32/Toolbar.Example` | No |

### Example 3 — `1 of` several ways to see the same thing (PsExec) { #ex-psexec }

PsExec-style tools copy a service binary over `ADMIN$`, create a service on the target and start it (**T1569.002**, System Services: Service Execution; **T1021.002** for the share). The classic PsExec service is named `PSEXESVC`. Two System-log events record it:

- **7045** — "A service was installed in the system." Written by the Service Control Manager when a new service is created, with `ServiceName`, `ImagePath`, `ServiceType`, `StartType` and `AccountName`. Attackers care because creating a service is a quick way to run code as SYSTEM on a remote machine, and for persistence (**T1543.003**).
- **7036** — "The *X* service entered the *running/stopped* state." Very common for every service; useful here only combined with a specific name. `param1` holds the service name.

```yaml
title: PsExec-Style Service Installation
status: test
logsource:
    product: windows
    service: system
detection:
    service_installation:
        EventID: 7045
        ServiceName: 'PSEXESVC'
        ImagePath|endswith: '\PSEXESVC.exe'
    service_running:
        EventID: 7036
        param1: 'PSEXESVC'
    condition: 1 of service_*
level: high
```

`1 of service_*` means "either block matches". If the 7045 was missed (log rolled over, or the service already existed), the 7036 still catches the start.

A third way to see the same activity is **Sysmon event 1** (process creation: `Image`, `CommandLine`, `ParentImage`, hashes…) showing `PSEXESVC.exe` started by `services.exe`. In modern Sigma **one rule has one log source**, so that becomes a separate rule:

```yaml
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\services.exe'
        Image|endswith: '\PSEXESVC.exe'
    condition: selection
```

Because it uses `category: process_creation`, the same rule can run on Sysmon 1, on Windows 4688 (with command-line auditing) or on EDR process data — whichever the pipeline maps it to. Note that renamed copies (`-r` option, or clones like `PAExec` and Impacket's `smbexec`) would slip past exact names; a companion rule on "any new service whose binary sits in `C:\Windows\` and was written over `ADMIN$`" or a new-term rule on service names (see [Rule Logic Types](rule-logic-types.md#new-term)) covers that gap.

## Converting a rule into an alert query { #conversion }

### The two conversion layers { #layers }

```text
  Sigma rule (written once, generic)
          |
          v
  [ processing pipeline ]   <- YOUR field names, indexes, log source mapping
          |                    (written once per environment, by the SOC)
          v
  [ backend ]               <- target query language: Splunk SPL, Lucene,
          |                    EQL, ES|QL, KQL, grep... (written by the community)
          v
  Ready-to-run query  -->  saved as a scheduled search / detection rule  -->  alerts
```

The **backend** knows the syntax of a query language: how to write AND, OR, wildcards and escaped backslashes. The **processing pipeline** knows your environment: that `EventID` is called `EventCode` in your Splunk, that the Security log is `source="WinEventLog:Security"`, that `process_creation` means Sysmon 1. Community pipelines exist for common setups (Splunk Windows add-on, Splunk CIM, Elastic ECS, Sysmon); anything custom you write yourself in a small YAML file.

In 2022 most tutorials used **sigmac**, a single converter script with YAML config files. It has been retired in favour of **pySigma** (the conversion library) and **sigma-cli** (its command-line front end), with backends and pipelines installed as plugins.

### Worked conversion with sigma-cli { #sigma-cli }

Install the tool and the plugins you need (a Python environment with internet access to the package index):

```bash
pip install sigma-cli
sigma plugin install splunk
sigma plugin install elasticsearch
sigma list targets
sigma list pipelines
```

Line by line: install the CLI; install the Splunk backend (which also brings Splunk pipelines); install the Elasticsearch backend (Lucene, EQL, ES|QL and others); list the available targets (query languages); list the available pipelines. Part of the `sigma list pipelines` output looks like this:

```text
| Identifier     | Priority | Processing Pipeline                                   | Backends                    |
| ecs_windows    | 20       | Elastic Common Schema (ECS) Windows log mappings ... | elasticsearch, eql, lucene  |
| splunk_windows | 20       | Splunk Windows log source conditions                  | splunk_spl2, splunk         |
| splunk_cim     | 20       | Splunk CIM Data Model Mapping                         | splunk_spl2, splunk         |
| sysmon         | 10       | Generic Log Sources to Sysmon Transformation          | all                         |
```

**Convert the admin-share rule for Splunk:**

```bash
sigma convert -t splunk -p splunk_windows admin_share.yml
```

- `sigma convert` — run a conversion.
- `-t splunk` — target (backend): Splunk SPL.
- `-p splunk_windows` — pipeline: add the right `source=` for each Windows log and rename `EventID` to `EventCode`.
- `admin_share.yml` — the rule (a folder of rules also works).

Output:

```text
Parsing Sigma rules
source="WinEventLog:Security" EventCode=5140 ShareName IN ("*\\ADMIN$", "*\\C$") NOT SubjectUserName="*$"
```

Read it piece by piece: `source="WinEventLog:Security"` came from the log source plus pipeline; `EventCode=5140` is `EventID: 5140` renamed; `ShareName IN ("*\\ADMIN$", "*\\C$")` is the list with `|endswith` turned into a leading `*` (and the backslash escaped for SPL); `NOT SubjectUserName="*$"` is the filter. This is a valid search you can paste into Splunk and then save as a scheduled alert. (`-f savedsearches` instead writes it in Splunk's `savedsearches.conf` format, ready to deploy.)

**The PsExec rule for Splunk:**

```text
source="WinEventLog:System" (EventCode=7045 ServiceName="PSEXESVC" ImagePath="*\\PSEXESVC.exe") OR (EventCode=7036 param1="PSEXESVC")
```

`1 of service_*` became the `OR` between the two bracketed groups; inside each group the fields are ANDed.

**The admin-share rule for Elasticsearch (Lucene, ECS field names):**

```bash
sigma convert -t lucene -p ecs_windows admin_share.yml
```

```text
winlog.channel:Security AND ((event.code:5140 AND (winlog.event_data.ShareName:(*\\ADMIN$ OR *\\C$))) AND (NOT user.name:*$))
```

Same logic, different world: the pipeline mapped the log source to `winlog.channel:Security`, `EventID` to `event.code`, `ShareName` to `winlog.event_data.ShareName` and `SubjectUserName` to the ECS field `user.name`. Nobody had to remember any of those names.

**Your own field names (a custom pipeline).** Saltbush Freight's older Windows data comes through a syslog agent into an index called `wineventlog` with short field names. One small file describes that:

```yaml
name: Saltbush Freight Windows field names
priority: 30
transformations:
  - id: saltbush_index
    type: add_condition
    conditions:
      index: wineventlog
    rule_conditions:
      - type: logsource
        product: windows
  - id: saltbush_fields
    type: field_name_mapping
    mapping:
      EventID: evt_id
      ShareName: share
      SubjectUserName: user
```

Line by line: a name and a `priority` (pipelines run in priority order, lowest first); the first transformation **adds a condition** `index=wineventlog` to every rule whose log source is Windows; the second **renames fields** from Sigma's names to Saltbush's names. Then:

```bash
sigma convert -t splunk -p saltbush_pipeline.yml admin_share.yml
```

```text
index="wineventlog" evt_id=5140 share IN ("*\\ADMIN$", "*\\C$") NOT user="*$"
```

This is the "translation card" from the kitchen analogy. One detection engineer maintains it; every community rule and every analyst-written rule then converts correctly for this environment.

### A correlation rule: brute force in Sigma { #correlation }

Since version 2 of the specification, Sigma can express the threshold and sequence shapes from [Rule Logic Types](rule-logic-types.md) as **correlation rules** that refer to other rules by `name`:

```yaml
title: Failed Logon
name: failed_logon
status: test
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
level: low
---
title: Many Failed Logons from One Source
status: test
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - IpAddress
    timespan: 5m
    condition:
        gte: 20
level: medium
```

The first document is an ordinary rule for **4625** ("An account failed to log on" — written on the system that rejected the logon, with `TargetUserName`, `IpAddress`, `LogonType` and failure codes; attackers generate floods of it when guessing passwords, **T1110**). `name: failed_logon` lets other rules refer to it. The `---` starts a second YAML document, the correlation: `type: event_count` (count events), `rules` (which base rule), `group-by: IpAddress` (count per source address), `timespan: 5m` (in five-minute windows), `condition: gte: 20` (20 or more). Other types include `value_count` (distinct values — the password-spraying shape) and `temporal` / `temporal_ordered` (several rules firing together, or in order). Converted for Splunk:

```text
source="WinEventLog:Security" EventCode=4625

| bin _time span=5m
| stats count as event_count by _time IpAddress

| search event_count >= 20
```

For a complete SPL beginner: the first line finds all 4625 events; `bin _time span=5m` rounds each event's time down to its five-minute bucket; `stats count as event_count by _time IpAddress` counts events per bucket per source IP and calls the number `event_count`; `search event_count >= 20` keeps only the rows at or above the threshold. A result row looks like:

```text
_time                 IpAddress      event_count
2026-11-30 02:15:00   198.51.100.23  147
```

### Test before you trust { #testing }

A converted query that runs is not yet a good detection. Before enabling any rule — your own or a community one:

1. **Check the field mapping.** Run the query over a period where you **know** a matching event exists (or create one in a lab). Zero results on a known-positive means a mapping or collection gap, not a quiet network.
2. **Run it over 30 days of history.** As earlier pages showed, this is how you avoid an alert explosion: count hits, read a sample, add justified filters.
3. **Lint it.** `sigma check` validates syntax and conventions (it downloads ATT&CK data to validate tags, so it needs internet access).
4. **Decide the severity locally.** A community `high` may be a `low` in your environment, or the other way round.

## Automating analytic sharing { #automation }

If rules are just text, they can travel through any channel that carries text: GitHub repositories, threat reports, and **threat-intelligence platforms (TIPs)**. MISP, the widely used open-source TIP, has a dedicated **Sigma object** type so a rule can be attached to the same event as the indicators and report it belongs to. Anyone subscribed to that feed receives the rule along with the intel.

A realistic flow at Saltbush Freight:

```text
 Partner CERT publishes MISP event  ──>  SOC's MISP syncs it (with a Sigma object)
                                                   |
                                                   v
                     script pulls new Sigma objects via the MISP API
                                                   |
                                                   v
             Git pull request into the detections repo  (rule + source + intel link)
                                                   |
                    CI pipeline: sigma check → sigma convert (Saltbush pipeline)
                                 → run against 30 days of history → report hit count
                                                   |
                                                   v
           Detection engineer reviews, tunes filters, sets level → merge → deploy to SIEM
```

What is automated: transport, conversion, linting and the historical test. What stays human: deciding whether the rule makes sense here, reviewing its false-positive load and approving deployment. Automatically deploying rules received from outside, without review, would let a mistake — or a malicious or deliberately noisy rule — land straight in your alert queue.

!!! tip "[Supplement] Detection as code"
    Keeping rules in Git with automatic checks is usually called **detection as code**. Each rule gets history (who changed what and why), peer review through pull requests, automated tests (a sample bad event that must match, a sample benign event that must not), and repeatable deployment. Sigma is a natural fit because the rule, its metadata and its tests are all text.

## Section summary: analytic design, testing and sharing { #summary }

This page closes the analytic design section. The main ideas across its three pages:

- **Specificity is a dial.** Analytics can be written more or less specifically; too loose gives false positives, too tight gives false negatives.
- **List matching** (threat intel, one-off indicators, allow and deny lists) is precise but only as good as the list.
- **Patterns** (regular expressions) catch structure and survive infrastructure changes.
- **Metadata** — frequencies, spikes, flatlines, new terms and sequences — catches behaviour rather than values.
- **Statistics and machine learning** are strong for anomaly detection, as long as someone understands the features.
- **Historical searches before enabling** are what stop new rules from flooding the queue.
- **Sigma** lets you generalise, document and share all of the above.

Underneath all of it: false positives are the norm, not a sign of failure, so your best tools are enrichment and enough time to develop rules properly. And once a rule works, **document it** — its purpose, its data, its known false positives — so the knowledge does not live only in one analyst's head.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The problem Sigma solves is unchanged: field names, formats and query languages still differ between products, and log detections still need translation to travel. The four-part rule structure (metadata, logsource, detection, condition), selections with AND between fields and OR within lists, `1 of` / `all of` conditions, and the two-layer conversion (backend plus field mapping) are exactly how Sigma works today. Windows events **5140**, **5145**, **7045**, **7036**, **4625** and Sysmon **1** behave as described. ATT&CK **T1021.002**, **T1569.002**, **T1543.003**, **T1003** and **T1110** are current. MISP still supports Sigma objects.

!!! info "[Changed] What has changed"
    - **sigmac is gone.** Conversion is done with **pySigma** and **sigma-cli**, with backends and pipelines as separately versioned plugins (Splunk SPL and SPL2, Elasticsearch Lucene/EQL/ES|QL, Microsoft Sentinel/Defender KQL, and many more via community backends). Old sigmac config files and command lines in tutorials no longer apply.
    - **Specification version 2** (released in 2024) added **correlation rules** (event count, value count, temporal and ordered), **filter rules** for local exclusions, and conventions such as hyphenated tactic tags (`attack.lateral-movement`).
    - **Native Sigma support has spread.** Several SIEM, data-lake and EDR products can import or run Sigma rules directly, and detection-as-code pipelines built around Sigma are common.
    - **AI assistance.** LLM copilots are now often used to draft Sigma rules from a report or to translate between Sigma and native queries. They are useful for drafts, but they confidently invent field names and modifiers; every AI-written rule needs the same review and historical test.
    - **Cloud and identity logs** (Entra ID, AWS CloudTrail, Okta, Microsoft 365) now have large rule sets in the public repository, reflecting where attacks have moved.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't follow sigmac-era instructions** (`sigmac -t splunk -c config.yml`); use sigma-cli with a pipeline.
    - **Don't assume a converted query works because it runs.** A wrong field mapping produces a valid query that never matches — the most dangerous kind of false negative. Test with a known-positive event.
    - **Don't auto-deploy shared rules.** Review, convert with your pipeline, test on history, then enable — ideally through Git and CI.
    - **Don't treat `status: experimental` or a community `level` as a verdict** for your environment.
    - **Don't put several log sources in one rule.** Write one rule per log source and link them with tags or correlations.

## Practice questions { #quiz }

### Question 1

A partner organisation sends you a Splunk search they use to detect PsExec: `index=win sourcetype=wineventlog EventCode=7045 Service_Name=PSEXESVC`. Your SOC uses Elastic. Give three reasons the search will not simply work for you, and explain how Sigma would have helped.

??? success "Answer and explanation"
    (1) **Query language**: SPL syntax (`index=`, `sourcetype=`) is not valid in Elastic. (2) **Field names**: their `EventCode` and `Service_Name` are your `event.code` and `winlog.event_data.ServiceName` (with Winlogbeat/ECS), or something else again in a custom setup. (3) **Data source and parsing**: their index, sourcetype and agent choices do not exist in your environment; you might not even collect the System log in the same place. Possibly also (4) their logic depends on parsing choices (for example underscores in field names) you do not share.

    With Sigma they would send a generic rule (`logsource: product: windows, service: system`, `EventID: 7045`, `ServiceName: PSEXESVC`). You would convert it with `sigma convert -t lucene -p ecs_windows` (or your own pipeline), and the backend and pipeline would produce a correct Elastic query with your field names — then you test it on a known event and on 30 days of history.

### Question 2

Read this rule and say in plain words what it detects, which events below would match, and one blind spot it has.

```yaml
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\winword.exe'
            - '\excel.exe'
    selection_child:
        Image|endswith:
            - '\powershell.exe'
            - '\cmd.exe'
    condition: all of selection_*
```

Events: (a) `winword.exe` → `powershell.exe`; (b) `excel.exe` → `splwow64.exe`; (c) `explorer.exe` → `cmd.exe`; (d) `excel.exe` → `cmd.exe`.

??? success "Answer and explanation"
    It detects **Word or Excel starting PowerShell or cmd** — a classic sign of a malicious macro or document exploit (**T1204.002**, User Execution: Malicious File, followed by **T1059.001** / **T1059.003**). `all of selection_*` means both blocks must match: the parent is Word **or** Excel, **and** the child is PowerShell **or** cmd.

    Matches: **(a)** and **(d)**. Not (b) (child is the print helper, not in the list) or (c) (parent is Explorer). Blind spots: other Office apps (`powerpnt.exe`, `outlook.exe`), other children (`wscript.exe`, `mshta.exe`, `rundll32.exe`, `pwsh.exe`), and indirect chains (Office → `wmiprvse.exe` via WMI, or a scheduled task) are not covered; renamed binaries would also escape `Image|endswith` (checking `OriginalFileName` helps).

### Question 3

Your manager wants to subscribe to a MISP feed that includes Sigma rules and "have them go live automatically so we're always protected". What do you recommend, and why?

??? success "Answer and explanation"
    Automate **transport, conversion and testing**, but not **deployment**. A good design: pull new Sigma objects via the MISP API into a Git branch; CI runs `sigma check`, converts with your own processing pipeline, and runs the query over 30 days of history, reporting hit counts and sample events; a detection engineer reviews the logic, the field mapping (ideally with a known-positive test event), the false-positive load and the severity, then merges and deploys.

    Reasons: a shared rule may use fields or log sources you do not collect (silent false negative); it may be far too noisy for your environment (queue flood and alert fatigue); its severity may not fit your risk; and auto-deploying outside content means a mistaken or malicious rule could disrupt operations. Review keeps quality and trust, while automation still saves most of the effort.

## Related { #related }

- [Rule Logic Types](rule-logic-types.md) — the previous page: lists, thresholds, new-term and sequence rules
- [Alerting on Log Attributes](alerting-methods-regex.md) — what to test inside a rule, and regex
- [Log Formats and Structure](../log-pipeline/formats-structure.md) — why the same event looks different in XML, JSON and syslog
- [Enrichment, Normalisation and Storage](../log-pipeline/enrichment-normalization-storage.md) — common field models
- [Firewall and Object Access Events](../important-events/firewall-object-access.md) — object and share access
- [Services, Tasks and USB](../important-events/services-tasks-usb.md) — 7045 and 7036
- [Detection Fidelity & Enrichment](../detection-fidelity/index.md)
- [PsExec and SMB](../../../adversary/psexec-smb.md) · [Threat Intelligence](../../../threat-intel/index.md)
