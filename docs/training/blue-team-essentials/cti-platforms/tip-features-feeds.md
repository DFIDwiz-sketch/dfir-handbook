---
title: "Threat Intelligence Platforms — Producers and Consumers, Features and Requirements, Defanged Indicators, the TIP Workflow, Products and Threat-Intel Feeds"
tags:
  - training
  - blue-team
  - soc
  - threat-intel
  - cti
  - tip
---

# Threat Intelligence Platforms — Producers and Consumers, Features and Requirements, Defanged Indicators, the TIP Workflow, Products and Threat-Intel Feeds { #tip-features-feeds }

!!! abstract "What this page covers"
    The previous page ended on a warning: a platform with no place for context is just an observable aggregator. This page looks at what a real **threat intelligence platform (TIP)** is and does. It starts with the two sides of intelligence work — **producers** (often a CTI team) and **consumers** (mostly SOC analysts) — and the one thing a TIP will never do for you: produce intelligence. It then covers the **features** a TIP needs (storage with context, fast API lookups, associations across events, sharing), how to turn your own needs into **requirements** (indicators only, or malware configurations and arbitrary fields? how much bulk entry, correlation, sharing and volume?) with a worked selection matrix, and the everyday safety habit of **defanged indicators** — why `hxxp` and `[.]` exist, how link previews can touch attacker infrastructure, and a small refang/defang script explained line by line. The **TIP workflow** is followed end to end: a feed indicator travels to the SIEM, matches a Zeek DNS log and a Sysmon event 22, becomes an alert, gets enriched, becomes a case, and comes back to the TIP as a sighting. Finally, **TIP products** (free and commercial, with what changed since) and **threat-intel feeds**: how to judge relevance, contents, speed and accuracy versus completeness, a worked feed scorecard computed with ES|QL, and why joining an **ISAC/ISAO** is one of the best first steps. The 2026 view covers market changes, MISP and OpenCTI today, AI in TIPs, the US information-sharing law and funding changes, and the traps to avoid.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The company (Corvel), feed names, campaign and malware names, hostnames, usernames, domains (all under `.example`, written defanged where they are indicators), IP addresses (documentation and private ranges), tokens, scores, times and counts are invented for illustration. Products and organisations named are real and are described in our own words.

## The 8 key points { #key-points }

1. Intelligence has **producers** and **consumers**. In many SOCs a dedicated **threat intelligence team produces** and **analysts consume** — but analysts also produce, because every closed case adds what was learned.
2. Analysts use threat data, information and intelligence every day: to **validate alerts**, to **hunt** and to **investigate incidents**. A TIP is the tool that makes that fast.
3. A **TIP** is (a) a **knowledge base** of your threat data, information and intelligence and (b) an **automation hub** that exchanges and answers queries from your other tools. It **does not produce intelligence for you** — that still takes analysts.
4. Core features: store **indicators with context** (not just a list), answer **automated lookups via API**, **find associations** across events, and **share** with other organisations. A TIP your SIEM and case system can't talk to is of little use.
5. Choose a TIP from **requirements**: almost any TIP stores IPs, domains, hashes, URLs and filenames; differences show up with **bulk entry**, **malware configurations and non-standard fields**, **correlation**, **sharing** and **volume**.
6. **Defang** indicators in anything humans read — `hxxp`, `[.]`, `[@]` — so they can't be clicked, auto-linked or fetched by link previews. Store real ("fanged") values in machine fields so matching still works.
7. A **TIP vendor** sells the storage-and-sharing platform; a **threat intelligence vendor** sells analysts' reports and feeds. They are different purchases.
8. Judge feeds on **relevance**, **fields/contents**, **speed** and **accuracy vs completeness**, and measure them: "when feed X alerts, how often is it a true positive?" Join your sector's **ISAC/ISAO** — and **share back**.

## Why this matters in a SOC { #why }

Almost every SOC has some alerting driven by **indicator lists**: known bad IPs, domains, hashes and URLs matched against proxy, DNS, firewall and endpoint logs. Those lists have to live somewhere. In a weak SOC they live in a spreadsheet, a text file on a share and three different vendor consoles; nobody knows which value came from where, why it was added or whether it still matters, and every match starts a scavenger hunt. In a strong SOC they live in a **TIP**, each value carries its context, the SIEM pulls fresh lists automatically, and when an analyst asks "have we seen this before?" the answer comes back in seconds — together with who saw it, when, and what it meant.

The TIP is also where the SOC's own learning accumulates. Cases close, but the indicators, behaviours and attributions they uncovered should not disappear into closed tickets. Over months, that store becomes a picture of who attacks *this* organisation and how — exactly the intelligence the previous page said feeds alone can't give.

## Producers and consumers { #producers-consumers }

Threat intelligence has two sides of the same coin:

- **Producers** collect, analyse and write intelligence — reports, assessments, enriched indicator sets, detection ideas. In larger organisations this is usually a **threat intelligence group** inside or beside the SOC.
- **Consumers** use it to make decisions. SOC analysts are the biggest consumers: they check alerts against it, hunt with it and lean on it during investigations.

An analogy: the CTI team is like the **authors and editors** of a reference library, the analysts are its **readers**, and the TIP is the **library itself** — the catalogue, shelves and lending desk. A good library makes the right book easy to find; it doesn't write the books.

The line isn't absolute, though. The analyst who closes a phishing case and records the sender, the payload hash and the C2 domain *with context* has just produced intelligence. In small SOCs without a CTI team, analysts are both producers and consumers.

Where analysts consume intelligence in a normal week:

| Activity | Typical question to the TIP | What good context lets you do |
| --- | --- | --- |
| **Validating an alert** | "Is `cdn-sync-updates[.]example` known? As what?" | Decide in minutes whether a match is C2, a phishing page or a stale shared-hosting address |
| **Hunting** | "What behaviours and indicators does the invoice-fraud crew use?" | Search for the task name, process pattern and infrastructure in your own logs |
| **Investigating an incident** | "Which other cases share this hash or this sender?" | Link incidents into a campaign and reuse earlier analysis instead of repeating it |
| **Writing detections** | "Which of our indicators expired? Which behaviours keep recurring?" | Retire stale matches; turn recurring behaviour into durable rules |

## What a TIP is — and what it is not { #what-tip }

A threat intelligence platform has two jobs:

1. **Knowledge base** — store your threat data, information and intelligence in a structured, searchable way, with a user-friendly interface that makes correlating across events easy for a human.
2. **Automation hub** — exchange data with other security tools: the SIEM pulls indicator lists and asks "is this known?", the case system pushes observables from closed cases, the SOAR platform asks for enrichment, feeds push new data in.

And one thing it is **not**: a TIP does **not** produce intelligence. It stores, links, scores and moves what you and others have created. Buying one without analysts to feed and curate it gives you a fast, well-organised pile of unanalysed data — the observable aggregator again.

## TIP features: context, lookups, associations, sharing { #features }

### Store context, not just a list { #feature-context }

Compare two ways of storing the same value:

```text
# A list
203.0.113.45

# An indicator with context
value:        203.0.113.45
type:         ip-dst
description:  Resolved from cdn-sync-updates[.]example; served LanternLoader second stage over HTTPS
first_seen:   2026-11-18T09:12:00Z
last_seen:    2026-11-29T22:40:00Z
valid_until:  2026-12-29
role:         command-and-control (ATT&CK T1071.001)
confidence:   high (two peer incidents, one internal)
source:       Corvel case 2026-1142; sector partner report
handling:     TLP:AMBER
```

Line by line: `value` and `type` are what machines match on; `description` says **why** it is bad in one sentence; `first_seen`/`last_seen` show whether it is still active; `valid_until` tells the SIEM when to stop matching (IP addresses get reassigned); `role` says how it is used in the attack, mapped to ATT&CK; `confidence` and `source` say who claims it and how sure they are; `handling` says who may see it. With the first version, a match tells you "something matched". With the second, it tells you "this laptop probably talked to LanternLoader's C2 within the last month — check for the beacon".

### Fast, automated lookups via API { #feature-api }

People search the TIP by hand during investigations, but most lookups are done by machines. A typical REST query from a script or SOAR playbook (generic example — every product's paths differ):

```bash
curl -s \
  -H "Authorization: Bearer ${TIP_TOKEN}" \
  -H "Accept: application/json" \
  "https://tip.corvel.example/api/v1/indicators?value=203.0.113.45"
```

- `curl -s` — make an HTTP request quietly (no progress bar).
- `-H "Authorization: Bearer ${TIP_TOKEN}"` — authenticate with an API token kept in an environment variable, never typed into the script.
- `-H "Accept: application/json"` — ask for machine-readable JSON.
- The URL asks the `indicators` endpoint for any record whose `value` equals the IP.

A response might look like this:

```json
{
  "count": 1,
  "results": [{
    "value": "203.0.113.45",
    "type": "ip-dst",
    "description": "Resolved from cdn-sync-updates[.]example; served LanternLoader second stage",
    "tags": ["tlp:amber", "malware:lanternloader", "attack:T1071.001"],
    "confidence": 85,
    "first_seen": "2026-11-18T09:12:00Z",
    "last_seen": "2026-11-29T22:40:00Z",
    "valid_until": "2026-12-29",
    "sightings": 3,
    "related_events": [1142, 1150]
  }]
}
```

`count: 1` means one match. `confidence: 85` is the platform's score out of 100. `sightings: 3` means the value has been seen three times in real traffic (by you or partners). `related_events` lists the events or cases that contain the same value — the jumping-off point for the next feature. A SOAR playbook reads exactly these fields to decide whether to raise the alert's priority.

### Find associations across events { #feature-associations }

The biggest payoff of storing everything in one place is **correlation**: when you enter a value that already exists elsewhere, the TIP shows you. If case 1150 (a phishing email with a different subject and sender) contains the same payload hash as case 1142, you have probably found two waves of the **same campaign**, and the classification work done for 1142 applies to 1150 without repeating it. The next page shows this in MISP step by step.

### Share with other organisations { #feature-sharing }

Intelligence is better with friends: what hit a sector peer yesterday may hit you tomorrow. A TIP should export and import standard formats (for example STIX 2.1 or MISP's JSON format), apply handling markings such as TLP automatically, and let you choose what to share with whom.

**[Supplement] Integration is a requirement, not a nice-to-have.** Intelligence locked in a proprietary system that your SIEM, case system and SOAR can't query is of minimal use. Before buying, ask for the API documentation and test the two calls you will make most often: "look up this value" and "give me all active indicators of type X changed since yesterday".

## TIP requirements: indicators or deep detail? { #requirements }

Almost every TIP handles the common indicators — IP addresses, domains, URLs, hashes, filenames — with ease. If that is all you need, the choice can be driven mostly by **integration** and **bulk entry** (pasting 300 indicators from a report should take seconds, not an afternoon). Differences appear when you need more:

- **Malware configurations and non-standard fields.** If your analysts extract configurations from samples, can the TIP store arbitrary structured fields — and search them?
- **Correlation.** Exact matches only, or also CIDR ranges and fuzzy hashes (similar files)?
- **Sharing.** Do you need to exchange data with partners, an ISAC or a national CERT? With what formats and handling rules?
- **Volume.** How many indicators will you store and how many lookups per second will the SIEM make?

What "arbitrary fields" means in practice — an invented, harmless configuration extracted from a LanternLoader sample:

```json
{
  "family": "LanternLoader",
  "build_id": "LL-2026-11-a",
  "c2_hosts": ["cdn-sync-updates[.]example", "203.0.113.45"],
  "c2_path": "/api/v2/ping",
  "sleep_seconds": 1800,
  "jitter_percent": 10,
  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SyncClient/2.1",
  "persistence": "scheduled_task:SyncHelperTask"
}
```

A list-oriented TIP can store `c2_hosts` as two indicators and the rest as a free-text comment. A TIP with flexible objects stores every field as a searchable value, so a later question like "which builds use a 1,800-second sleep or this user-agent?" can be answered — and the user-agent becomes a proxy-log hunt.

### Worked example: a requirements worksheet { #requirements-worksheet }

Corvel's SOC lead lists needs, weights each from 1 (nice) to 3 (essential) and scores three invented options from 0 to 3:

| Requirement | Weight | Option A: self-hosted open source | Option B: commercial cloud TIP | Option C: TIP module bundled with the SIEM |
| --- | --- | --- | --- | --- |
| REST API for SIEM/SOAR lookups | 3 | 3 | 3 | 2 (only inside the vendor's stack) |
| Bulk and free-text import | 3 | 3 | 3 | 1 |
| Context fields, expiry, confidence | 3 | 3 | 3 | 2 |
| Flexible objects (malware configs) | 2 | 3 | 2 | 0 |
| Sharing with ISAC/partners (STIX, sync) | 2 | 3 | 2 | 1 |
| Volume: 2 million indicators, 50 lookups/s | 2 | 2 | 3 | 3 |
| Staff to run and patch it | 3 | 1 | 3 | 3 |
| **Weighted total** (max 54) | | **46** | **50** | **32** |

How the totals are computed: multiply each score by its weight and add. Option A: 3×3 + 3×3 + 3×3 + 2×3 + 2×3 + 2×2 + 3×1 = 9 + 9 + 9 + 6 + 6 + 4 + 3 = **46**. Option B: 9 + 9 + 9 + 4 + 4 + 6 + 9 = **50**. Option C: 6 + 3 + 6 + 0 + 2 + 6 + 9 = **32**. The maximum is 54 because the weights add up to 18 and the top score is 3. Let a spreadsheet do this arithmetic — hand-added scoring tables are a classic source of quiet errors. The result is a conversation, not a verdict: B wins mainly because Corvel has no spare engineers; if it had, A would cost far less for nearly the same capability.

**[Caution]** The volume line matters more than it looks. Four open-source feeds can add tens of thousands of indicators a week. Without **expiry**, the store only grows, SIEM lookup tables slow down, and old values (reassigned cloud IPs, re-registered domains) cause false positives. Plan retention when you plan the TIP.

## Storing and sharing safely: defanged indicators { #defang }

Indicators are dangerous text. Email clients, chat tools, wikis, ticket systems and spreadsheets turn anything that looks like a URL or domain into a **live link**. One careless click on `http://…/inv/88231.docm` and the analyst has downloaded the malware they were investigating. Worse, many chat tools **fetch a preview** of every link posted — so simply pasting a live C2 URL into a team channel can make your company's servers contact the attacker's infrastructure, telling them someone is looking (an OPSEC leak, covered in the analysis OPSEC section).

**Defanging** ("removing the fangs") changes the text just enough that no tool recognises it as a link, while any human still reads it correctly:

| Original | Defanged | What changed |
| --- | --- | --- |
| `http://docs-invoice-portal.example/inv/88231.docm` | `hxxp://docs-invoice-portal[.]example/inv/88231.docm` | `http` → `hxxp`; dot before the TLD in brackets |
| `https://cdn-sync-updates.example/api/v2/ping` | `hxxps[:]//cdn-sync-updates[.]example/api/v2/ping` | scheme altered; `:` bracketed too (some tools use only one of these) |
| `203.0.113.45` | `203.0.113[.]45` or `203[.]0[.]113[.]45` | dots bracketed so it is no longer a valid IP |
| `billing@supplier-payments.example` | `billing[@]supplier-payments[.]example` | `@` and dot bracketed so mail clients don't make a mailto link |

A report table written the safe way:

| Indicator | Details |
| --- | --- |
| `hxxp://docs-invoice-portal[.]example/inv/88231.docm` | LanternLoader delivery URL |
| `cdn-sync-updates[.]example` | LanternLoader C2 |
| `203.0.113[.]45` | Actor infrastructure (C2 resolution) |
| `198.51.100[.]77` | Actor infrastructure (staging) |

### Worked example: a tiny refang/defang helper { #refang-script }

Analysts constantly convert between the two forms: defang to paste into a report, refang to put a value into a search. A minimal Python helper (pure text handling — it never contacts anything):

```python
import re

def defang(text):
    text = re.sub(r'(?i)\bhttp', 'hxxp', text)
    text = text.replace('://', '[:]//')
    text = text.replace('@', '[@]')
    return re.sub(r'\.(?=[A-Za-z0-9-]+(?:\b|/))', '[.]', text)

def refang(text):
    text = re.sub(r'(?i)\bhxxp', 'http', text)
    for a, b in (('[:]', ':'), ('[.]', '.'), ('(.)', '.'), ('[@]', '@')):
        text = text.replace(a, b)
    return text

print(defang("https://cdn-sync-updates.example/api/v2/ping"))
print(refang("billing[@]supplier-payments[.]example"))
```

Line by line:

- `import re` — load Python's regular-expression module.
- `defang`: the first `re.sub` replaces `http` (case-insensitive, `(?i)`, at a word start, `\b`) with `hxxp`, so `https` becomes `hxxps`; the next line brackets the colon in `://`; the next brackets `@`; the last `re.sub` replaces every dot that is followed by more host or path characters with `[.]` (a simple rule — good enough for reports, not a full URL parser).
- `refang` does the reverse: `hxxp` → `http`, then a loop over pairs replaces each bracketed form with the real character, including the less common `(.)`.
- The two `print` lines show the results:

```text
hxxps[:]//cdn-sync-updates[.]example/api/v2/ping
billing@supplier-payments.example
```

Two more test strings show its behaviour: `203.0.113.45` becomes `203[.]0[.]113[.]45`, and `HTTP://a.example/x.docm` becomes `hxxp[:]//a[.]example/x[.]docm` — the uppercase scheme is caught, and the dot in the filename is bracketed too (harmless, and arguably safer). Testing your helper on a handful of awkward strings before trusting it is the real lesson: a defang script that misses a case (an IP with no scheme, an uppercase `HTTP`, a URL inside parentheses) leaves live links in reports. Ready-made options exist — CyberChef has "Defang URL" and "Defang IP Addresses" operations, and many TIPs (MISP's free-text import among them) refang automatically on import.

**[Caution]** Defang only what **humans** read. The TIP and the SIEM must hold the **real** value in the indicator field — a lookup table full of `[.]` matches nothing. Good TIPs store fanged values and defang on display or export.

## The TIP workflow { #workflow }

Seen as a system, almost everything flowing in and out of a TIP is either **indicators and threat information being pushed in** or **queries being sent to it**:

```text
   External sources (feeds, ISAC, partners, vendor intel)
                    |  push / pull
                    v
 Analyst reports ->  +------------------------------+  <- Detailed analysis
 (manual events)     |  Threat intelligence platform |     (malware configs,
                     +------------------------------+      campaign notes)
                       ^        ^          ^
   automated lookup /  |        |          |
   submission (API)    |        |          |
                     SIEM      SOAR   Incident management system
```

- **External sources** — open and commercial feeds, your ISAC, partner organisations — arrive automatically.
- **Analyst reports** and **detailed analysis** are entered by people: a new event for a report, a malware configuration from reverse engineering.
- **SIEM, SOAR and IMS** talk to the TIP through the API in both directions: the SIEM pulls lists and asks about values; the SOAR asks for enrichment; the IMS pushes observables from cases and pulls context into them.

The more relevant sources feed it (ideally tailored to your sector and environment), the more likely you are to catch attackers in your own network — as long as each source is measured (see feeds, below).

### Worked example: one indicator, end to end { #workflow-example }

**1. In.** On 2026-12-01 at 06:00 the sector ISAC shares an event: LanternLoader C2 `cdn-sync-updates[.]example`, TLP:AMBER, confidence high, valid 30 days. Corvel's TIP pulls it at 06:05.

**2. To the SIEM.** At 06:15 the SIEM's scheduled job asks the TIP for "all active domain indicators changed in the last hour" and updates its lookup list.

**3. Match.** On 2026-12-02 at 14:08 a laptop resolves the domain. Corvel collects DNS in two places. The network sensor's Zeek `dns.log` (tab-separated, shown here with headers):

```text
ts                 uid                id.orig_h    id.orig_p  id.resp_h    id.resp_p  proto  query                       qtype_name  rcode_name  answers
1796220480.118220  CkL0wd2Xq8n4  10.20.6.41   55102      10.20.0.53   53         udp    cdn-sync-updates.example    A           NOERROR     203.0.113.45
```

Field by field: `ts` is the time in Unix epoch seconds (2026-12-02 14:08:00 UTC); `uid` is Zeek's connection ID, used to join this record to other Zeek logs; `id.orig_h`/`id.orig_p` are the asking host and its source port (the laptop, 10.20.6.41); `id.resp_h`/`id.resp_p` are the internal DNS server on port 53; `proto` is `udp`; `query` is the domain asked for (real, fanged — this is a log); `qtype_name` `A` means an IPv4 address was requested; `rcode_name` `NOERROR` means the name resolved; `answers` holds the IP returned, 203.0.113.45 — itself in the TIP.

On the endpoint, Sysmon records **event ID 22 (DNSEvent — DNS query)**. Sysmon is Microsoft's free system-monitoring driver; event 22 fires when a process makes a DNS query through the Windows DNS client, and it records **which process** asked. That is what network logs can't tell you, and why attackers care: their implants must resolve C2 names, and event 22 ties the lookup to the program.

```text
EventID: 22   UtcTime: 2026-12-02 14:08:00.117   Image: C:\Users\p.mendes\AppData\Roaming\SyncHelper\synchelper.exe
QueryName: cdn-sync-updates.example   QueryStatus: 0   QueryResults: ::ffff:203.0.113.45;   User: CORVEL\p.mendes
```

`Image` is the process — a program running from a user's roaming profile, not a browser; `QueryStatus: 0` means success; `QueryResults` shows the answer (in IPv4-mapped IPv6 form); `User` shows whose session it ran in.

**4. Alert.** The SIEM raises *TI match — domain — cdn-sync-updates.example — CORV-LT-0988*, attaching the TIP context (description, confidence, ATT&CK T1071.001).

**5. Enrich.** A SOAR playbook queries the TIP for related values (payload hash, task name `SyncHelperTask`), checks the EDR for those on the host, and raises the priority because the context says "C2, high confidence, seen in peer incidents".

**6. Case.** The IMS opens a case with the domain, IP, host and process as observables. The analyst confirms the beacon (a lookup every 30 minutes) and contains the laptop.

**7. Back to the TIP.** On closure the IMS pushes a **sighting** ("seen at Corvel, 2026-12-02") and two **new** observables found during the investigation: a second C2 domain and the payload hash. If the ISAC event allows sharing back, Corvel's sighting tells every other member that this campaign is active in the sector. The loop is closed — consumer has become producer.

## TIP products { #products }

TIPs come as free self-hosted software and as commercial products, often cloud-hosted. A snapshot of well-known options (2026 status in brief; check vendors' current offerings before deciding):

| Product | Type | Notes |
| --- | --- | --- |
| **MISP** | Free, open source, self-hosted | The most widely used open-source TIP, especially for sharing between CERTs, ISACs and companies. Covered in detail on the [next page](misp.md). |
| **OpenCTI** (Filigran) | Open source core, with paid enterprise edition and SaaS | Knowledge-graph TIP built on STIX 2.1; was "new and promising" a few years ago, now widely adopted; major version 7 arrived in 2026. |
| **ThreatConnect** | Commercial | TIP plus risk quantification and analyst tooling. |
| **Anomali ThreatStream** | Commercial | Long-standing TIP; Anomali now markets it as part of a broader security-operations platform. |
| **Recorded Future** | Commercial (intel + platform) | Large intelligence vendor; acquired by Mastercard (completed December 2024). |
| **Google Threat Intelligence** | Commercial (intel + platform) | Combines Mandiant intelligence and VirusTotal (2024). |
| **CrowdStrike Falcon Intelligence** | Commercial (intel + platform) | Formerly Falcon X; tightly integrated with the Falcon EDR/XDR platform. |
| **IBM X-Force Exchange** | Free tier and commercial | Community threat-sharing and lookup portal. |
| **Palo Alto Networks Cortex XSOAR Threat Intel Management** | Commercial | TIP module of the XSOAR SOAR platform, increasingly used within the wider Cortex XSIAM platform. |
| **LevelBlue OTX** (formerly AlienVault OTX) | Free community platform | Open community "pulses" of indicators; AT&T's security business became LevelBlue in 2024. |

**[Correction] A TIP is not an intelligence vendor.** A TIP lets you store, query and share the intelligence you create or obtain. A **threat intelligence vendor** sells the reports and feeds its own analysts write. Several companies sell both, which blurs the line — so be clear which one a contract buys. A TIP with no sources is empty; a feed with no TIP is a file nobody can search.

## Threat-intel feeds { #feeds }

**Threat feeds** are the most common way to populate a TIP: a stream of indicators (and sometimes context) delivered automatically. The goal is information that is **automated, relevant and up to date**. A few principles:

- **Use both closed and open sources** — commercial and community feeds, your ISAC, national CERTs, partner exchanges.
- **Categorise feeds by content** — phishing URLs, C2 infrastructure, malware hashes, scanning IPs, vulnerability exploitation — so analysts know where to look and the SIEM can treat each category differently (a scanner IP is a log-and-count, a C2 domain is a page-someone).
- **Don't just take — share.** Sharing is what keeps communities alive, and sightings you share back make everyone's data better.

No single feed can be recommended to every SOC: each organisation has different threats, tools and budgets. What *can* be shared is how to **evaluate** a feed:

| Criterion | Question to ask | Why it matters |
| --- | --- | --- |
| **Relevance** | Does it cover threats to our sector, region and technology? | The most important one; a perfect feed about threats you don't face is noise |
| **Fields / contents** | Hashes, URLs and domains only — or context (description, first/last seen, confidence, ATT&CK)? | Decides whether a match can be triaged quickly, and where analysts look |
| **Speed** | How long between a threat becoming known and it appearing in the feed? | A feed that adds indicators a week after a campaign mostly helps retrospective hunting |
| **Accuracy vs completeness** | Does the publisher add "anything that might be bad" or only confirmed items? | Trade-off between false positives and false negatives — know their philosophy |

Accuracy versus completeness deserves a second look. A feed of only 100% confirmed items sounds best, but it **misses** things (false negatives) — and a missed intrusion usually costs more than a wasted triage. A "safe rather than sorry" feed catches more but floods analysts. Neither is wrong; what matters is knowing which kind you have so you can route it: confirmed, high-confidence items can block or page; broad, lower-confidence items can enrich or feed hunting.

### Worked example: a feed scorecard { #feed-scorecard }

The question that decides a feed's worth is simple: **"When an alert fires on feed X, how often is it a true positive?"** If the SIEM records each threat-intel alert's feed (ECS field `threat.feed.name`) and the analyst's triage outcome (here a custom field `labels.triage_outcome`), an ES|QL query in Kibana computes it:

```text
FROM alerts-ti-*
| WHERE @timestamp >= NOW() - 90 days AND threat.feed.name IS NOT NULL
| EVAL is_tp = CASE(labels.triage_outcome == "true_positive", 1, 0)
| STATS alerts = COUNT(*), true_pos = SUM(is_tp) BY threat.feed.name
| EVAL tp_rate_pct = ROUND(100.0 * true_pos / alerts, 1)
| SORT tp_rate_pct DESC
```

Line by line: `FROM alerts-ti-*` reads the threat-intel alert indices; `WHERE` keeps the last 90 days and only alerts that carry a feed name; `EVAL is_tp = CASE(...)` adds a column that is 1 for a true positive and 0 otherwise; `STATS ... BY threat.feed.name` groups by feed, counting all alerts and summing the 1s; the second `EVAL` turns that into a percentage rounded to one decimal; `SORT` puts the best feed first. (KQL, the simpler Kibana query language, can only filter; counting and grouping need ES|QL or a visualisation.)

The result, combined with each feed's measured publication lag:

```text
threat.feed.name      alerts  true_pos  tp_rate_pct   median lag (from IMS notes)
ISAC-Sector-AMBER         38        17        44.7   6 h
Vendor-C2-Premium        212        41        19.3   2 h
Community-Phish-URLs     604        22         3.6   30 min
Open-Blocklist-IPs     1,940         9         0.5   unknown
```

Reading it: the **ISAC feed** is small but nearly half its alerts are real — route it to high priority. The **vendor C2 feed** is fast and decent — keep it alerting. The **community phishing feed** is fast but noisy — use it for enrichment and for blocking in the mail gateway rather than paging analysts. The **open IP blocklist** produced 1,940 alerts for nine true positives (about one in 215): each true positive cost roughly 215 triages. Unless those nine were critical and found nowhere else, demote it to enrichment only, or drop it. This is the measurement that turns "we subscribe to four feeds" into a defensible decision.

### Join an ISAC or ISAO { #isac }

An **Information Sharing and Analysis Center (ISAC)** is a sector-based, member-driven group for sharing threat information; an **Information Sharing and Analysis Organization (ISAO)** is a broader US term for any such sharing group, sector-based or not. Joining is one of the best first steps toward high-value, relevant intelligence: members see what is hitting organisations like theirs, often days before public reporting. Examples include Health-ISAC, FS-ISAC (financial services), IT-ISAC, Aviation ISAC, REN-ISAC (research and education), the Retail & Hospitality ISAC, Maritime Transportation System ISAC, Oil and Natural Gas ISAC, Downstream Natural Gas ISAC, WaterISAC, Space ISAC, and, for US state and local government, MS-ISAC and EI-ISAC (elections). Several of these have international members; outside the US, national programmes play a similar role (in Australia, ASD's ACSC partnership programme and its CTIS platform).

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The basic model is unchanged: producers and consumers, a TIP as knowledge base plus automation hub, context over lists, API integration as a hard requirement, defanging for anything humans read, and measuring feeds by true-positive rate, speed and relevance. MISP and OpenCTI remain the two main open-source TIPs, and both are far more mature than a few years ago. ISACs remain one of the most valuable sources for most organisations.

!!! info "[Changed] What has changed"
    - **The TIP is often no longer a separate box.** Intelligence and TIP functions are increasingly bundled into SIEM, XDR and SOAR platforms (for example Palo Alto's Cortex line, Google Security Operations with Google Threat Intelligence, Microsoft's Defender Threat Intelligence features inside Defender and Sentinel). Convenient — but check that you can still export your own intelligence and share it with partners in a standard format.
    - **Vendor consolidation.** Mastercard bought Recorded Future (2024); Google merged Mandiant intelligence and VirusTotal (2024); LogRhythm merged with Exabeam (2024), so its older stand-alone threat-intel tooling is no longer a separate choice; AT&T's security unit, owner of AlienVault OTX, became LevelBlue (2024).
    - **Open-source TIPs moved fast.** MISP's 2.5 branch (from 2024) brought a large interface and performance overhaul and kept releasing through 2026; the project also announced an early-access preview of MISP 3.0 in October 2026 with a new interface, while keeping the data model, API and synchronisation compatible. OpenCTI (Filigran) reached major version 7 in early 2026, with a long-term-support line and a browser extension for enrichment.
    - **AI in TIPs.** Platforms now use language models to extract indicators and ATT&CK techniques from reports, summarise events and suggest relationships (MISP added its first AI-assisted analysis integration in 2026; commercial TIPs advertise agentic features). Treat AI-extracted indicators as unverified until a human has checked them against the source.
    - **Sharing rules and funding changed in the US.** The Cybersecurity Information Sharing Act of 2015, which gives companies legal protection when sharing threat indicators, lapsed briefly in late 2025 and has since been kept alive by short extensions — most recently to 11 December 2026, with long-term reauthorisation still unresolved at the time of writing. Federal funding for MS-ISAC ended in September 2025 and for EI-ISAC earlier in 2025; MS-ISAC moved to a paid membership model.
    - **Labels and formats.** TLP 2.0 replaced TLP:WHITE with TLP:CLEAR; STIX 2.1 is the common exchange format; ATT&CK v19 (April 2026) split the old Defense Evasion tactic, so check that your TIP's ATT&CK galaxy or mapping has been updated.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't turn every feed straight into blocking or paging.** Measure true-positive rate first; route low-precision feeds to enrichment.
    - **Don't load indicators without expiry.** IPs and cloud addresses get reassigned and domains get re-registered; stale values cause false positives and slow lookups.
    - **Don't paste live indicators into chat, tickets or email.** Link previews can contact attacker infrastructure and accidental clicks can infect analysts. Defang — and check your defang tool actually works.
    - **Don't defang inside machine fields.** A SIEM lookup list of `[.]` values silently matches nothing.
    - **Don't assume a TIP gives you intelligence.** Without analysts curating, scoring and retiring data, a TIP is an expensive aggregator.
    - **Don't break sharing rules.** Respect TLP and PAP on everything you re-share, and check what your ISAC's terms allow before pushing their data into other tools or vendors' clouds.

## Practice questions { #quiz }

### Question 1

Your SOC is about to buy a TIP. The sales demo shows a beautiful dashboard of 4 million indicators. List the three questions you would ask first, and explain why each matters more than the dashboard.

??? success "Answer and explanation"
    Good first questions: **(1) Integration** — "Show me the API call our SIEM and SOAR would make to look up a value, and to pull all active indicators changed since yesterday." Intelligence the other tools can't reach is of minimal use. **(2) Context and lifecycle** — "Where do I record description, confidence, first/last seen, expiry and handling for each indicator, and what happens when an indicator expires?" Without context and expiry the 4 million values are an observable aggregator that produces stale false positives. **(3) Requirements fit** — "Can it store our malware configurations as searchable fields, correlate across events (including CIDR or fuzzy hashes), and share with our ISAC in STIX or MISP format, at our volume?" The dashboard shows how much data is in it; these questions show whether analysts can actually use it.

### Question 2

A colleague posts `https://cdn-sync-updates.example/api/v2/ping` in the team's chat channel to ask if anyone has seen it. Explain two risks, and show how it should have been written.

??? success "Answer and explanation"
    **Risk 1 — accidental clicks:** the chat tool turns the URL into a live link; anyone clicking it connects to attacker infrastructure and may download malware. **Risk 2 — link previews and OPSEC:** many chat tools automatically fetch a preview of posted links, so the company's (or the chat vendor's) servers contact the C2 server, possibly tipping off the attacker that the organisation is investigating. It should be written defanged: `hxxps[:]//cdn-sync-updates[.]example/api/v2/ping` (at least `hxxps` and `[.]`). The real value should still be stored "fanged" in the TIP or SIEM field used for matching.

### Question 3

Over 90 days, Feed A produced 1,200 alerts with 12 true positives and Feed B produced 60 alerts with 24 true positives. Feed A is cheaper and faster. Which do you keep for alerting, and what do you do with the other?

??? success "Answer and explanation"
    Feed A's true-positive rate is 12 / 1,200 = **1%** (about 100 triages per real finding); Feed B's is 24 / 60 = **40%**. Keep **Feed B for alerting** — its matches deserve an analyst's time. Feed A shouldn't page anyone, but don't throw it away blindly: check whether its 12 true positives were serious and found **only** by Feed A (completeness). If so, route it to **enrichment** (show the context when an analyst is already looking at that host) and **hunting**, or alert only on its high-confidence subset; if its finds were also caught by other feeds, drop it. Speed and price don't help if nearly every alert is noise.

## Related { #related }

- [Threat Intelligence Platforms — section overview](index.md)
- [What cyber threat intelligence is](cti-definitions.md) — why an indicator is an observable plus context
- [MISP](misp.md) — the open-source TIP in practice: events, attributes, correlation and sharing
- [TheHive](../incident-management/thehive.md) — observables and the case system that pushes to and pulls from the TIP
- [Enrichment, normalisation and storage](../log-pipeline/enrichment-normalization-storage.md) — how lookups add context to logs in the SIEM
- [SOAR use cases and tools](../automation/use-cases-tools.md) — enrichment playbooks that query a TIP
- [Sigma and sharing detections](../detection-rules/sigma-sharing.md) — sharing rules, not just indicators, through a TIP
- [Analysis OPSEC, TLP and PAP](../analysis-opsec/opsec-tlp-pap.md) — handling, link previews and not tipping off the attacker
- [Threat intelligence](../../../threat-intel/index.md) — actor profiles on this site
