---
title: "Searching with Kibana and KQL — the Elastic Stack as a SIEM, the Discover View, the Kibana Query Language Step by Step, and Lucene and ES|QL Compared"
tags:
  - training
  - blue-team
  - soc
  - siem
  - kibana
  - kql
  - elastic
---

# Searching with Kibana and KQL — the Elastic Stack as a SIEM, the Discover View, the Kibana Query Language Step by Step, and Lucene and ES|QL Compared { #kibana-kql }

!!! abstract "What this page covers"
    The previous page described what any SIEM does. This page puts your hands on one: the **Elastic Stack**, used here as a lab SIEM and widely used in real SOCs. It starts with the **architecture** — agents and Beats collect, Logstash (or ingest pipelines) parses and enriches, **Elasticsearch** stores every log as a JSON **document** in an **index**, and **Kibana** is the web front end — and why the way each field is **mapped** (keyword, text, number, IP, date) decides what your queries can match. Then the **Discover** view piece by piece: time picker, data view, search bar, field list with top values, histogram and document table, with a short session showing what the screen looks like. The core of the page is the **Kibana Query Language (KQL)**, taught from zero with invented Zeek, Sysmon and Windows data: free text, field matches, ranges, `and`/`or`/`not` and precedence, value lists, phrases, wildcards, "field exists", escaping and nested fields — each query broken down token by token with the results it returns. A worked **investigation** then chains nine KQL queries from one alert (encoded PowerShell on a finance workstation) through DNS, connection, HTTP and TLS data. Finally KQL is compared with **Lucene** (regex, fuzzy and range syntax) and **ES|QL** (a piped language for counting, grouping and joining), with the same question answered in all three, and the name clash with Microsoft's Kusto Query Language explained. The 2026 view covers Kibana 9, ES|QL's growth, AI assistants and what still trips analysts up.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Harbourline Logistics), hostnames, usernames, domains (all under `.example`), IP addresses (documentation and private ranges), process names, hashes, counts and times are invented for illustration. Field names follow the Elastic Common Schema (ECS) as Elastic's integrations generally use it; your own pipeline may name fields differently, so always check the field list. Kibana's menus are described as they generally appear; labels vary slightly between versions.

## The 8 key points { #key-points }

1. The **Elastic Stack** works like any SIEM: **collectors** (Elastic Agent, Beats, syslog) send logs; **Logstash or ingest pipelines** parse, filter and enrich; **Elasticsearch** stores each log as a JSON **document** in an **index** (roughly, a table); **Kibana** searches and visualises.
2. A **data view** (called an **index pattern** in older versions) tells Kibana which indices to search, such as `logs-zeek*` or `*`. Pick the right one and the right **time range** before anything else — most "no results" moments are one of these two.
3. **Discover** is the main search screen: time picker, data view, search bar, **field list** (click a field for its top 5 values, add it as a column), **histogram** (drag to zoom in time) and the **document table** (expand a row to see every field).
4. **KQL basics:** `term` searches all default fields; `field:value` searches one field; `field > 1024` is a range; `and`, `or`, `not` combine; `field:(a or b)` is a short list; quotes make a **phrase**; `*` is a wildcard; `field:*` means "the field exists".
5. **`and` binds tighter than `or`.** `a or b and c` means `a or (b and c)`. Use parentheses whenever you mix them.
6. What a query matches depends on the **field mapping**: **keyword** fields match the whole exact value (often case-sensitive), **text** fields match individual words, **numbers, IPs and dates** support ranges (and IPs support CIDR such as `10.20.0.0/16`). When a query returns nothing, check the mapping before concluding nothing happened.
7. KQL has **no regular expressions** and no fuzzy matching — switch the search bar to **Lucene** for `/regex/` and `~`. For counting, grouping, statistics and joins, use **ES|QL**, a piped query language now built into Discover.
8. The KQL in Kibana is **not** Microsoft's **Kusto Query Language** (also called KQL, used in Sentinel and Defender). Same three letters, completely different languages.

## Why this matters in a SOC { #why }

Every triage decision rests on a search. "Is this alert real?" becomes "what else did this host do in the ten minutes before?" and "has any other host contacted that domain?" — and each of those is a query. An analyst who writes queries quickly and correctly answers in minutes; one who doesn't either waits for help or, worse, trusts a query that silently matched nothing because of a wrong field name, a case mismatch or an `or` without parentheses.

The Elastic Stack is one of the most widely used SIEM platforms, both as Elastic Security and as the engine underneath other products, and KQL is the first query language many analysts learn. Even if your SOC uses a different SIEM, the habits taught here — pick the data and time first, match on fields not free text, know the field types, group boolean logic explicitly, check what a zero result really means — transfer to every query language.

## The Elastic Stack as a SIEM { #elastic-stack }

### The pieces { #pieces }

```text
 Endpoints / servers ──► Elastic Agent / Beats ─┐
 Zeek, firewall, DNS ──► syslog / files ────────┼─► Logstash or ingest pipelines ─► Elasticsearch ◄─► Kibana ◄── analyst
 Cloud services ───────► API integrations ──────┘     (parse, filter, enrich)        (store, index)    (search, visualise, alert)
```

- **Collection.** **Elastic Agent** (the current single agent, centrally managed through Fleet) or the older lightweight **Beats** (Winlogbeat for Windows event logs, Filebeat for log files, Packetbeat for network data) run on hosts and ship events. Network devices often send syslog instead.
- **Processing.** **Logstash** is a separate processing server that receives logs, parses them (splitting text into fields), filters out what you don't want and enriches the rest (GeoIP, asset lookups). Many modern deployments do the same work in Elasticsearch **ingest pipelines** instead. This is the "aggregation, parsing, filtering, enrichment" middle of the SIEM from the previous page.
- **Storage.** **Elasticsearch** is a distributed search engine. It does not store rows and columns like a traditional database: it stores every log as a JSON **document** in an **index**. An index is roughly like a table; modern deployments use **data streams**, which automatically roll over into a new backing index by time or size.
- **Front end.** **Kibana** is the web interface analysts use: Discover for searching, dashboards and visualisations, and Elastic Security's alerts, rules, timelines and cases.

Analogy: a library. Collectors are the delivery vans, Logstash is the cataloguing room where each book gets a label and a shelf mark, Elasticsearch is the shelving with a giant card index that can find any word instantly, and Kibana is the reading room's search terminal. You will mostly sit at the terminal — but when a book can't be found, it helps to know whether it was never delivered, mis-catalogued, or shelved under another name.

### What a document looks like { #document }

Here is one Zeek DNS log record as it sits in Elasticsearch after parsing:

```json
{
  "@timestamp": "2026-11-18T02:11:43.512Z",
  "event.dataset": "zeek.dns",
  "source.ip": "10.20.4.37",
  "source.port": 61230,
  "destination.ip": "10.20.0.10",
  "destination.port": 53,
  "network.transport": "udp",
  "dns.question.name": "cdn-sync.tallowmere.example",
  "dns.question.type": "A",
  "dns.response_code": "NOERROR",
  "dns.resolved_ip": ["198.51.100.23"],
  "host.name": "fin-ws-022",
  "zeek.session_id": "CjX4t21pQm8Hr0aB7"
}
```

- `@timestamp` — when the query happened, in UTC.
- `event.dataset` — which kind of log this is. Filtering on it (`event.dataset: zeek.dns`) is the fastest way to restrict a search to one log type when a data view covers many.
- `source.*` / `destination.*` — the client asking (the workstation) and the server answering (the internal resolver on port 53).
- `dns.question.name` and `dns.question.type` — the name asked for and the record type (`A` = IPv4 address).
- `dns.response_code` — `NOERROR` means the name exists; `NXDOMAIN` would mean it doesn't.
- `dns.resolved_ip` — the answer. It is a list: one field can hold several values, and a query matches if **any** value matches.
- `zeek.session_id` — Zeek's unique ID (`uid` in the raw Zeek log) for this transaction; the same ID ties DNS, connection, HTTP and SSL records for one connection together.

### Field types decide what matches { #field-types }

When Elasticsearch stores a field it gives it a **type** (the **mapping**). The type changes how queries behave:

| Type | Example fields | How a query matches | Watch out for |
| --- | --- | --- | --- |
| `keyword` | `host.name`, `user.name`, `event.dataset`, `dns.question.name` | The **whole exact value** | Usually case-sensitive: `FIN-WS-022` ≠ `fin-ws-022`; `cdn` alone won't match `cdn-sync.tallowmere.example` |
| `text` | `message`, often `*.text` sub-fields | **Individual words** after analysis (lower-cased, split on spaces and punctuation) | Case-insensitive, but "words" are decided by the analyser; good for prose, poor for exact values |
| `wildcard` | often `process.command_line`, `url.original` | Whole value, but efficient `*` anywhere in the string | Matching is case-sensitive |
| `long` / `integer` / `float` | `destination.port`, `source.bytes`, `http.response.status_code` | Exact numbers and ranges | A number stored as text breaks ranges |
| `ip` | `source.ip`, `destination.ip` | Exact IPs, ranges and **CIDR** (`10.20.0.0/16`) | Only if mapped as `ip`, not `keyword` |
| `date` | `@timestamp` | Ranges and date math | Time zones — Kibana shows your browser's zone by default |

The field list in Discover shows each field's type with a small icon (for example `t` for text/keyword, `#` for numbers, a globe or IP icon for addresses, a clock for dates). Glance at it before writing a query on an unfamiliar field.

## The Discover view { #discover }

### The parts of the screen { #discover-parts }

```text
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ [Data view: logs-zeek* ▼]  [ KQL ▸ event.dataset: zeek.dns            ]  [Last 24 hours ▼] [Refresh] │
├────────────────────┬─────────────────────────────────────────────────────────────────┤
│ Field list         │  4,812 hits                                                     │
│  Selected fields   │  ▁▁▂▂▁▁▁▁▂▃▅▃▂▂▁▁▁▁▁▂▂▂▁▁   (histogram, one bar per 30 minutes)  │
│   host.name        │ ─────────────────────────────────────────────────────────────── │
│   dns.question.name│  > Nov 18, 2026 @ 02:11:43.512  fin-ws-022  cdn-sync.tallowmere… │
│  Available fields  │  > Nov 18, 2026 @ 02:11:40.077  fin-ws-022  login.harbourline…   │
│   @timestamp       │  > Nov 18, 2026 @ 02:10:58.903  hr-ws-008   www.example…         │
│   source.ip        │  ...                                                            │
│   ...              │                                                                 │
└────────────────────┴─────────────────────────────────────────────────────────────────┘
```

- **Time picker** (top right). Choose the time range first. Everything — hit count, histogram, table — is limited to it. Quick options ("Last 24 hours") or absolute start and end times.
- **Data view** (top left). Which indices to search. Typically one per data type (Windows, Zeek, firewall, antivirus); `*` or a broad pattern searches everything, more slowly.
- **Search bar.** Where KQL (or Lucene) goes. A language toggle next to it switches between them; an ES|QL mode replaces the bar with a query editor.
- **Field list** (left). Every field found in the matching documents. Click a field to see its **top 5 values** in the current results and add (`+`) it as a column; click a value's magnifier icons to add a filter "is this value" or "is not this value" without typing.
- **Histogram.** How many documents match over time. Drag across a range of bars to zoom the time picker into that window — the quickest way to look at a spike.
- **Document table.** One row per document. Without chosen columns, each row shows the whole document with field names highlighted; with columns, only those fields. The small arrow at the left of a row expands it to show every field, as a table or as raw JSON.
- **Filters** (pills below the search bar). Added by clicking values or with "Add filter". They are combined with the query using AND, and can be pinned, disabled or negated. **[Supplement]** Filters are easy to forget: if a search returns oddly few results, check for an old filter pill.

### A short session { #discover-session }

You are asked: "Which internal hosts looked up `tallowmere.example` names in the last 24 hours?"

1. Time picker → **Last 24 hours**. Data view → `logs-zeek*`.
2. Search bar: `dns.question.name: *.tallowmere.example` → press Enter. The hit count shows **37 hits**; the histogram shows the bars clustered between 02:00 and 03:00.
3. Click `source.ip` in the field list. The top values pop up:

    ```text
    Top 5 values in 37 records
    10.20.4.37     91.9%
    10.20.6.112     8.1%
    ```

4. Add `source.ip`, `host.name` and `dns.question.name` as columns. The table now reads like a report: 34 lookups by `fin-ws-022` and 3 by `hr-ws-008`.
5. Drag across the 02:00–03:00 bars to zoom in and read the sequence.

Five actions, and you have both the answer and the next question (what is `hr-ws-008`'s connection to this?).

## The Kibana Query Language, step by step { #kql }

The examples below run against Harbourline's data: Zeek logs (`event.dataset` values `zeek.conn`, `zeek.dns`, `zeek.http`, `zeek.ssl`), Sysmon events and Windows Security events. Each shows the query, what each part does, and what comes back.

### 1. Free-text search { #kql-free-text }

```text
powershell
```

- One bare word with no field name searches the **default fields** — by default, all fields that can be searched.
- Returns: every document with the word `powershell` in any searchable text field — process events, script block logs, maybe a proxy log for a download page with "powershell" in its title.
- When to use: a first sniff at something unfamiliar. When not to: almost everything else. It is slower, matches in fields you didn't intend, and on keyword fields it only matches if the **whole value** is `powershell`, so `process.name: powershell.exe` would **not** be found this way. Get into the habit of naming the field.

### 2. Field and value { #kql-field }

```text
event.code: 1
```

- `event.code` — the field; `:` — "matches"; `1` — the value.
- On Sysmon data, event code **1** is **Process Create**: Sysmon writes it every time a process starts, with the image path, full command line, parent process, user, hashes and a process GUID. Attackers care because almost every action they take on a host — running a script, a tool, a living-off-the-land binary — starts a process, so this is the event most host investigations start from.
- Returns: every process-creation event in the time range — on a busy network, millions. Add more conditions.

```text
host.name: fin-ws-022 and process.name: powershell.exe
```

- Two field matches joined by `and`: both must be true.
- Returns: PowerShell process events on one workstation — say **6 hits**.

### 3. Ranges { #kql-ranges }

```text
destination.port > 1024
```

- `>` — greater than. Also `>=`, `<`, `<=`. Works on numbers, IPs and dates.
- Returns: connections to high ports (ephemeral and non-standard services).

```text
event.dataset: zeek.conn and source.bytes >= 10000000
```

- Zeek connection records where the originator sent at least 10 MB. (In Zeek's raw `conn.log` this is `orig_bytes`; Elastic's integration maps it to `source.bytes`.)
- Returns, for example:

    | @timestamp | source.ip | destination.ip | destination.port | source.bytes |
    | --- | --- | --- | --- | --- |
    | 02:14:07 | 10.20.4.37 | 203.0.113.80 | 443 | 48,211,904 |
    | 11:02:51 | 10.20.9.15 | 10.20.0.40 | 445 | 22,901,773 |

    The second row is a workstation copying to an internal file server over SMB — normal. The first is the 46 MB upload from the previous page.

```text
@timestamp >= "2026-11-18T02:00:00" and @timestamp < "2026-11-18T03:00:00"
```

- A time range written into the query. Usually the time picker is easier; this is useful in saved queries or rules. Quote date values.

### 4. Combining with and, or, not { #kql-boolean }

```text
event.code: 4625 and not user.name: svc-scanner
```

- Windows event **4625** is a **failed logon**; `not` excludes the vulnerability scanner's account, which fails logons by design.
- Returns: failed logons by everyone else.

```text
event.code: 4625 or event.code: 4624 and source.ip: 198.51.100.45
```

- **Trap.** `and` binds more tightly than `or`, so this means `event.code: 4625 or (event.code: 4624 and source.ip: 198.51.100.45)` — **every** failed logon from anywhere, plus successes from one IP. Thousands of hits instead of the handful you wanted.

```text
(event.code: 4625 or event.code: 4624) and source.ip: 198.51.100.45
```

- With parentheses: failures **and** successes, but only from 198.51.100.45. Windows event **4624** is a successful logon. The question this answers — "did this external address fail many times and then succeed?" — is the classic sign of a password-guessing attack that worked (**T1110.001**), so look at the sequence of results:

    | @timestamp | event.code | user.name | source.ip | winlog.event_data.LogonType |
    | --- | --- | --- | --- | --- |
    | 01:52:10 | 4625 | m.tran | 198.51.100.45 | 10 |
    | 01:52:13 | 4625 | m.tran | 198.51.100.45 | 10 |
    | ... (41 more failures) | | | | |
    | 01:54:58 | 4624 | m.tran | 198.51.100.45 | 10 |

    Logon type **10** is RemoteInteractive (RDP). Many failures followed by a success from the same external address over RDP is an incident, not an alert to close.

- **[Supplement]** KQL keywords are not case-sensitive: `and`, `AND` and `And` all work. Lucene requires uppercase.

### 5. A list of values for one field { #kql-lists }

```text
http.response.status_code: (200 or 404)
```

- Short for `http.response.status_code: 200 or http.response.status_code: 404`.
- Returns: successful requests and not-found responses in the HTTP logs.

```text
event.code: (4728 or 4732 or 4756)
```

- The three "member added to a security group" events from the previous page (global, local and universal groups).

```text
destination.port: (4444 or 8443 or 1337) and not destination.ip: 10.0.0.0/8
```

- A watch-list of ports, outbound only. `10.0.0.0/8` is CIDR notation, which works because `destination.ip` is mapped as an `ip` field.

### 6. Phrases and quotes { #kql-phrases }

```text
message: "failed password for invalid user"
```

- Quotes make a **phrase**: on a text field, the words must appear **together, in that order**. Without quotes, `message: failed password for invalid user` matches documents containing any of those words, which on Linux auth logs is nearly everything.
- Returns: SSH attempts against usernames that don't exist on the server — a typical sign of scanning and guessing.

```text
user_agent.original: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
```

- On a keyword field, quotes simply let the value contain spaces and special characters such as `(`, `)`, `;` and `:` without escaping. The whole value must still match exactly, so this only matches a user agent that is exactly this string — real browser strings are longer. Use wildcards (next) for partial matches.

### 7. Wildcards { #kql-wildcards }

```text
dns.question.name: *.tallowmere.example
```

- `*` matches any number of characters. Returns lookups for any subdomain of `tallowmere.example`.

```text
process.command_line: *-enc* or process.command_line: *-Enc* or process.command_line: *-EncodedCommand*
```

- PowerShell accepts abbreviated parameters (`-e`, `-enc`, `-EncodedCommand`, in any letter case) to run a Base64-encoded command, a common way to hide what is executed (**T1059.001** PowerShell, **T1027.010** Command Obfuscation). Because command-line matching is usually case-sensitive, one pattern is not enough — this lists the common spellings. Even this misses `-ENC` and `-e`; for a robust hunt, use a Lucene regex or an ES|QL `TO_LOWER` (below), or rely on a field your pipeline lower-cases.
- **[Caution]** Wildcards **inside quotes** are taken literally: `"*-enc*"` searches for an asterisk. Leading wildcards (`*.tallowmere.example`) are allowed by default but are slower on large keyword fields.

### 8. Does a field exist? { #kql-exists }

```text
event.dataset: zeek.ssl and not tls.client.server_name: *
```

- `field: *` matches documents where the field exists with any value; `not field: *` where it is missing.
- Returns: TLS sessions with **no server name (SNI)** — clients that connected to an IP address directly. Most browsers always send SNI, so this short list is worth a look for malware talking straight to an IP (**T1071.001** Web Protocols, over HTTPS).

### 9. Escaping special characters { #kql-escaping }

KQL treats these characters as syntax: `\ ( ) : < > " *` and whitespace. To use them literally in an unquoted value, put a backslash in front; or put the value in quotes (where only `"` and `\` need escaping).

```text
process.executable: "C:\\Users\\Public\\svchost.exe"
```

- In quotes, each backslash in the Windows path is written as `\\`.
- Returns: any process running as `svchost.exe` from `C:\Users\Public\` — a classic masquerade (**T1036.005** Match Legitimate Resource Name or Location), because the real `svchost.exe` lives in `C:\Windows\System32\`.

### 10. Nested fields { #kql-nested }

```text
user.names: { first: "Kofi" and last: "Osei" }
```

- For fields mapped as **nested** objects (lists of objects), curly braces require both conditions to be true **inside the same object**. ECS log data rarely uses nested mappings, so you will meet this mostly in custom indices; it is here so the syntax doesn't surprise you.

### KQL cheat sheet { #kql-cheatsheet }

| You want | KQL |
| --- | --- |
| A word anywhere | `mimikatz` |
| Field equals value | `host.name: fin-ws-022` |
| Value with spaces or symbols | `user_agent.original: "curl/8.5.0"` |
| Number range | `source.bytes >= 10000000` |
| CIDR | `source.ip: 10.20.4.0/24` |
| Any of several values | `event.code: (4624 or 4625)` |
| Both conditions | `a and b` |
| Either condition | `(a or b)` — always bracket when mixed with `and` |
| Exclude | `not user.name: svc-scanner` |
| Wildcard | `dns.question.name: *.tallowmere.example` |
| Field exists / missing | `tls.client.server_name: *` / `not tls.client.server_name: *` |
| Literal backslash path | `process.executable: "C:\\Users\\Public\\svchost.exe"` |

## Worked investigation: one alert, nine queries { #investigation }

The alert: "Encoded PowerShell command line on `fin-ws-022`" at 02:10:52 on 18 November. Data views: `logs-windows*` for host data, `logs-zeek*` for network data. Time picker: 01:30–03:30.

**Q1 — Confirm the alert.**

```text
host.name: fin-ws-022 and event.code: 1 and process.name: powershell.exe
```

Returns one event at 02:10:52. Expanded, the key fields:

```text
process.command_line: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi...
process.parent.name:  WINWORD.EXE
user.name:            k.osei
process.entity_id:    {6a1f3c22-9b0e-6743-1a02-000000001f00}
```

- `-nop` (no profile), `-w hidden` (hidden window) and `-enc` (encoded command) together are a strong malicious pattern. The parent is **Word**: a document launched PowerShell — the shape of a malicious macro (**T1566.001** Spearphishing Attachment → **T1204.002** Malicious File → **T1059.001** PowerShell).

**Q2 — What else did that PowerShell start?**

```text
host.name: fin-ws-022 and event.code: 1 and process.parent.entity_id: "{6a1f3c22-9b0e-6743-1a02-000000001f00}"
```

- Children are found by matching the parent's unique process ID (Sysmon's ProcessGuid), which is safer than matching by name. Returns two events: `cmd.exe /c whoami /groups` and `rundll32.exe C:\Users\k.osei\AppData\Local\Temp\ws32.dll,Start` — discovery (**T1033** System Owner/User Discovery) and execution of a dropped DLL (**T1218.011** Rundll32).

**Q3 — Did the host resolve anything unusual right after?**

```text
event.dataset: zeek.dns and source.ip: 10.20.4.37 and not dns.question.name: (*.harbourline.example or *.microsoft.com or *.windowsupdate.com)
```

- Removes internal and common update traffic. Returns, among a few normal names, `cdn-sync.tallowmere.example` → `198.51.100.23`, first seen at 02:11:43.

**Q4 — Who else asked for that name?**

```text
event.dataset: zeek.dns and dns.question.name: *.tallowmere.example
```

- From the Discover session above: `fin-ws-022` (34 lookups) and `hr-ws-008` (3). A second host to check.

**Q5 — Connections to the resolved address.**

```text
event.dataset: zeek.conn and destination.ip: 198.51.100.23
```

- Returns connections every 60 seconds from 10.20.4.37 to port 443, each a few hundred bytes — a regular **beacon** pattern (**T1071.001** Web Protocols).

**Q6 — What does the TLS look like?**

```text
event.dataset: zeek.ssl and destination.ip: 198.51.100.23
```

- `tls.client.server_name: cdn-sync.tallowmere.example`, a certificate issued a day earlier. Recently issued certificates on a never-before-seen domain are another weak-but-useful signal.

**Q7 — Any plain HTTP to it (for example, the DLL download)?**

```text
event.dataset: zeek.http and destination.ip: 198.51.100.23
```

- One `GET /s/ws32.png` at 02:10:58 with `http.response.status_code: 200`, response body about 180 KB, MIME type detected as `application/x-dosexec` — an executable disguised with a `.png` name (**T1105** Ingress Tool Transfer).

**Q8 — Did `hr-ws-008` also run something?**

```text
host.name: hr-ws-008 and event.code: 1 and process.parent.name: (WINWORD.EXE or EXCEL.EXE or OUTLOOK.EXE)
```

- Office programs starting child processes. Returns nothing between 01:30 and 03:30; widen the time picker to 7 days and one event appears from two days earlier — PowerShell from Excel. The incident is bigger and older than the alert suggested.

**Q9 — Large uploads from either host.**

```text
event.dataset: zeek.conn and source.ip: (10.20.4.37 or 10.20.6.112) and source.bytes > 10000000
```

- Returns the 46 MB upload from `fin-ws-022` to 203.0.113.80 at 02:14:07 — possible exfiltration (**T1041** Exfiltration Over C2 Channel or **T1567**, depending on the destination).

Nine short queries took an alert from "one odd command line" to a two-host intrusion with delivery, execution, a C2 domain and IP, a downloaded payload and a likely data upload — each step a pivot on a value found in the previous result. That is the everyday rhythm of SIEM work.

## KQL, Lucene and ES|QL compared { #compare }

### Lucene query syntax { #lucene }

Kibana's search bar can be switched to **Lucene**, the older syntax underneath Elasticsearch's `query_string`. It looks similar but differs in ways that matter:

| Need | KQL | Lucene |
| --- | --- | --- |
| Boolean operators | `and`, `or`, `not` (any case) | `AND`, `OR`, `NOT` (uppercase) or `+` / `-` |
| Exclude a value | `not user.name: svc-scanner` | `-user.name:svc-scanner` |
| Range | `destination.port >= 1024 and destination.port <= 2048` | `destination.port:[1024 TO 2048]` |
| Open range | `source.bytes > 10000000` | `source.bytes:>10000000` or `source.bytes:{10000000 TO *]` |
| Regular expression | not supported | `dns.question.name:/[a-z0-9]{20,}\.tallowmere\.example/` |
| Fuzzy match | not supported | `user.name:k.oseii~1` |
| Field exists | `field: *` | `_exists_:field` |

The Lucene regular expression above, piece by piece: `/.../` marks a regex; `[a-z0-9]{20,}` means 20 or more lower-case letters or digits in a row — the shape of algorithmically generated or tunnelling subdomains; `\.tallowmere\.example` is the parent domain with dots escaped. **[Caution]** Lucene regexes must match the **whole** value (they are anchored), and regexes over large keyword fields are expensive; narrow the time range and data view first.

### ES|QL { #esql }

**ES|QL** (Elasticsearch Query Language) is a **piped** language: a source, then commands each transforming the result of the previous one, like a production line. It does what KQL can't: counting, grouping, calculating, sorting, and joining with lookup data. The question "which hosts made the most DNS lookups to `tallowmere.example`, and when did each start?":

```text
FROM logs-zeek*
| WHERE event.dataset == "zeek.dns" AND dns.question.name LIKE "*.tallowmere.example"
| STATS lookups = COUNT(*), first_seen = MIN(@timestamp) BY host.name
| SORT lookups DESC
| LIMIT 10
```

- `FROM logs-zeek*` — the source indices (like choosing the data view).
- `| WHERE ...` — keep only matching rows. Note `==` for equality, `AND` for combining, and `LIKE` with `*` as the wildcard.
- `| STATS ... BY host.name` — group the rows by host; for each, count rows (`COUNT(*)`) and find the earliest timestamp (`MIN(@timestamp)`); name the results `lookups` and `first_seen`.
- `| SORT lookups DESC` — biggest first.
- `| LIMIT 10` — at most 10 rows.

Result table in Discover:

| lookups | first_seen | host.name |
| --- | --- | --- |
| 34 | 2026-11-18T02:11:43.512Z | fin-ws-022 |
| 3 | 2026-11-16T09:47:02.118Z | hr-ws-008 |

Notice the `first_seen` for `hr-ws-008`: two days **before** the alert host — the same clue Q8 found the slow way.

And the case-insensitive encoded-PowerShell hunt that KQL struggled with:

```text
FROM logs-windows*
| WHERE event.code == "1" AND process.name == "powershell.exe"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd LIKE "* -e *" OR cmd LIKE "* -enc*" OR cmd LIKE "*-encodedcommand*"
| STATS runs = COUNT(*) BY host.name, process.parent.name
```

- `EVAL cmd = TO_LOWER(...)` creates a new lower-cased column, so one set of patterns covers every letter case.
- The final `STATS` gives a table of hosts and parent processes — at a glance, which parents (Word? a management agent?) launch encoded PowerShell, and on how many hosts.

### Which to use when { #which }

| Situation | Best fit |
| --- | --- |
| Quick filtering in Discover, dashboards, most detection rule queries | **KQL** |
| Need a regex, fuzzy match or `_exists_` in an old saved search | **Lucene** |
| Counting, top-N, first/last seen, statistics, joins with lookup indices, building tables for a report | **ES\|QL** |
| Ordered sequences of events (A then B on the same host) in Elastic Security | **EQL** (Event Query Language) — mentioned for completeness |

### The other KQL { #kusto }

**[Correction]** "KQL" is ambiguous. Microsoft Sentinel, Defender XDR advanced hunting and Azure Data Explorer use the **Kusto Query Language**, also abbreviated KQL. It is a piped language much closer to ES|QL than to Kibana's KQL:

```text
SecurityEvent
| where EventID == 4625
| summarize failures = count() by TargetAccount, IpAddress
| order by failures desc
```

When a job advert, a colleague or a blog says "KQL", check which one they mean. Skills transfer — thinking in fields, filters and grouping — but the syntax does not.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    Kibana's Discover view and the Kibana Query Language still work as described: time picker, data view, field list with top values, histogram and expandable documents; `field:value`, ranges, `and`/`or`/`not`, value lists, wildcards and `field: *`. KQL remains the default query language in the search bar, in dashboards and in many Elastic Security detection rules, and the Elastic Stack's architecture — collectors, processing, Elasticsearch storage, Kibana front end — is unchanged in principle.

!!! info "[Changed] What has changed"
    - **Index patterns became data views** (Kibana 8.0). Older guides and screenshots say "index pattern"; it is the same idea.
    - **Elastic Agent and integrations** have largely replaced individual Beats plus Logstash modules for new deployments, and **ingest pipelines** do much of the parsing Logstash used to do. Data is stored in **data streams** such as `logs-zeek.dns-default`.
    - **ES|QL is now a first-class language.** It became generally available in 2024, Discover has an ES|QL mode, and ES|QL can drive detection rules and visualisations. **LOOKUP JOIN** (enriching results from a lookup index) became generally available in versions 8.19 and 9.1 in 2025, and 9.2 added multi-field and more flexible join conditions. For hunting with counts and groupings, ES|QL is now the natural choice.
    - **Kibana 9.x** (from April 2025) is the current major version line, with a redesigned navigation in parts of the interface; menu names in older material may differ.
    - **AI assistants.** Elastic's AI Assistant and similar tools in other SIEMs can turn a natural-language question into a KQL or ES|QL query and explain results. They speed up drafting but can invent field names — always check the query against the field list.
    - **Schemas are converging.** ECS is being merged into OpenTelemetry semantic conventions, so expect some field names to evolve over time.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't trust a zero.** "No results" can mean a wrong data view, a short time range, a forgotten filter pill, a field name that differs in your pipeline, or a case mismatch on a keyword field. Test the query on a value you know exists before concluding something did not happen.
    - **Don't mix `and` and `or` without brackets.** The precedence trap silently returns far more (or fewer) results than intended.
    - **Don't rely on free-text search for important hunts.** It is slow and misses exact-value keyword fields; name the field.
    - **Don't assume case-insensitivity.** Keyword and wildcard fields are usually case-sensitive; attackers vary case on purpose (`PoWeRsHeLl -EnC`). Use ES|QL `TO_LOWER`, Lucene regex, or a normalised field.
    - **Don't run unbounded regex or leading-wildcard searches over months of data** in production during an incident; narrow time and data view first, or you may slow the SIEM for everyone.
    - **Don't confuse the two KQLs.** A Kusto query pasted into Kibana (or the reverse) will fail or, worse, partly parse as something else.

## Practice questions { #quiz }

### Question 1

A colleague runs `event.code: 4625 or event.code: 4624 and user.name: m.tran` to see one user's failed and successful logons, and gets 18,000 results. Explain why and write the correct query.

??? success "Answer and explanation"
    In KQL, **`and` binds more tightly than `or`**, so the query means `event.code: 4625 or (event.code: 4624 and user.name: m.tran)`: **every failed logon by anyone** (event 4625) plus m.tran's successful logons (event 4624). That's why there are thousands of hits. Correct query: `(event.code: 4625 or event.code: 4624) and user.name: m.tran`, or more compactly `event.code: (4624 or 4625) and user.name: m.tran`. Then read the results in time order: a run of 4625 failures followed by a 4624 success, especially from an unusual source IP or with logon type 10 (RDP) or 3 (network), suggests a password-guessing attack that succeeded (T1110.001).

### Question 2

You search `process.name: PowerShell.exe` on Sysmon data for the last 7 days and get zero results, but you know PowerShell runs on every machine. Give three possible reasons and how you would check each.

??? success "Answer and explanation"
    (1) **Case and exact match:** `process.name` is a **keyword** field, so it matches the whole value exactly and usually case-sensitively — the stored value is probably `powershell.exe`. Check by clicking `process.name` in the field list to see the top values as stored, or use `process.name: powershell.exe`. (2) **Wrong data view or field name:** the data view might not include Sysmon indices, or your pipeline might store the name in a different field (for example only `process.executable` or `winlog.event_data.Image`). Check the data view selection and search for a known value with free text to see which field contains it. (3) **Time or filters:** the time picker might be on a different range than you think, or a pinned filter pill (such as `host.name: dc01`) is still applied. Check the time picker and the filter bar. Also consider (4) the data isn't arriving — check a broad query like `event.code: 1` for any results in that period.

### Question 3

You need to answer: "For the last 30 days, which ten workstations made the most connections to destination port 4444, and when did each first do so?" Which query language is best suited, and what would the query look like?

??? success "Answer and explanation"
    **ES|QL**, because the question needs **grouping, counting, a minimum and sorting** — things KQL can only filter for, not compute. With the time picker on the last 30 days:

    ```text
    FROM logs-zeek*
    | WHERE event.dataset == "zeek.conn" AND destination.port == 4444
    | STATS connections = COUNT(*), first_seen = MIN(@timestamp) BY source.ip
    | SORT connections DESC
    | LIMIT 10
    ```

    `WHERE` keeps Zeek connection records to port 4444; `STATS ... BY source.ip` gives one row per internal host with its count and earliest time; `SORT` and `LIMIT` give the top ten. (If you need host names rather than IPs, group by `host.name` where the pipeline enriches it, or use a lookup join to an asset index.) KQL would be the right first step to **find** the events (`event.dataset: zeek.conn and destination.port: 4444`), but the table itself is an ES|QL job. Port 4444 is a common default for some remote-access and exploitation frameworks, so any hits deserve a look.

## Related { #related }

- [SIEM, Use Cases & SOAR — section overview](index.md)
- [SIEM and use cases](siem-use-cases.md) — what a SIEM does and how use cases are built and tested
- [Data sources and centralisation](../defensible-network/data-sources-centralisation.md) — how data reaches the SIEM
- [Log formats and structure](../log-pipeline/formats-structure.md) — JSON, syslog and why structure matters for searching
- [Enrichment, normalisation and storage](../log-pipeline/enrichment-normalization-storage.md) — common schemas and field normalisation
- [Process creation events](../important-events/process-creation.md) — Sysmon event 1 and Windows 4688 in depth
- [Login events](../important-events/logins.md) — 4624 and 4625 explained
- [DNS log collection and investigation](../dns/collection-and-investigation.md) — reading Zeek DNS logs
- [Alerting methods and regex](../detection-rules/alerting-methods-regex.md) — regular expressions for detection
