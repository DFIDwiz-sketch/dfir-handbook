---
title: "MISP — Events, Attributes, Tags, Taxonomies and Galaxies, Correlation, Sharing, and the Analyst and Automated Workflows"
tags:
  - training
  - blue-team
  - soc
  - threat-intel
  - cti
  - misp
---

# MISP — Events, Attributes, Tags, Taxonomies and Galaxies, Correlation, Sharing, and the Analyst and Automated Workflows { #misp }

!!! abstract "What this page covers"
    The previous page described what any threat intelligence platform must do. This page shows one doing it: **MISP**, the free, open-source TIP that has become the de facto standard for sharing between CERTs, ISACs and companies. It starts with **why MISP** — high-volume indicator storage, a web interface and REST API, classification and sharing, a flexible data model, easy import and export, and integration with TheHive — and what each feature means for a SOC. Then the **vocabulary** you must know: **events**, **attributes** (with category, type, comment and the IDS flag), **objects**, **sightings**, **tags**, **taxonomies** and **galaxies**, shown in a real-looking event in JSON and explained field by field. Next, the two **workflows** — the analyst creating and publishing an event, and the SIEM, SOAR and case system using the API while subscribed feeds flow in — and two illustrations: **correlation** (two phishing events tied together by one shared hash, so the attribution done once applies twice) and **sharing** between organisations, including distribution levels and why a TLP tag is not access control. A full worked example then **creates an event** from an invented partner report, tags it, adds attributes with the **free-text import** (defanged input, automatic type detection, category corrections), looks at the **correlation** view against an external OSINT feed and the **events list**, queries it with **restSearch** and PyMISP, records a **sighting**, and exports a **Suricata** rule explained line by line. A short summary ties the TIP and the incident management system together. The 2026 view covers MISP 2.5 and the 3.0 preview, analyst data, workflows, STIX 2.1 conversion, TLP:CLEAR and ATT&CK galaxies, and the traps to avoid.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The company (Corvel), partner organisations, campaign and malware names, hostnames, usernames, domains (all under `.example`, written defanged where they are indicators outside logs and machine fields), IP addresses (documentation and private ranges), hashes (shortened or obviously fake), event IDs, API keys, times and counts are invented for illustration. MISP's menus and field names are described as they generally appear; exact labels vary slightly between versions.

## The 8 key points { #key-points }

1. **MISP** is a free, open-source threat intelligence platform built for **storing and sharing** indicators and threat information. It offers high-volume storage, a web interface, a full **REST API** (plus the **PyMISP** Python library), classification, sharing, flexible data models, easy import/export and integration with **TheHive**.
2. An **event** is the container for contextually linked information — one report, one malware analysis, one incident. Everything in MISP hangs off an event.
3. An **attribute** is a single piece of data in an event — a hash, filename, URL, domain, IP, a link to a report, a note or a file. Each has a **category** (what role it plays), a **type** (md5, sha256, domain, link, text…), a **comment**, and an **IDS flag** that says whether it is safe to use for detection.
4. **Classification**: **tags** add context to events and attributes; **taxonomies** are families of ready-made tags (TLP, PAP, kill chain, confidence); **galaxies** attach **clusters** — threat actors, malware, tools, ATT&CK techniques; **sightings** count how often an attribute was seen, or flagged as a false positive.
5. Analyst workflow: **create an event → add attributes → tag and classify (galaxies) → review and publish**. Automated workflow: SIEM, SOAR and the case system **look up and push** attributes through the API; **subscribed feeds** download external events; any match in live traffic becomes an alert.
6. **Correlation** is MISP's superpower: when the same value appears in two events, MISP links them — so work done on one (attribution, classification) is reused on the other, and new infrastructure can be tied to a known actor.
7. **Sharing**: each organisation runs its own MISP and synchronises chosen events with others. The **distribution** setting controls who receives data; a **TLP tag** only tells people how to handle it.
8. Together, the **TIP** (indicators and intelligence) and the **incident management system** (cases) let a SOC connect incidents over time and see what threatens it — and where to spend its defences.

## Why this matters in a SOC { #why }

Even if your organisation has a separate threat intelligence team, you will almost certainly put indicators into a TIP at some point — and you will query one every week. MISP is what you are most likely to meet: national CERTs, ISACs and many companies run it, and much of the world's shared indicator data moves between MISP instances. Knowing its vocabulary lets you read a partner's event correctly ("is this attribute safe to block?"), add your own findings in a form others can use, and wire it into your SIEM and case system so that matches arrive with context instead of as bare values.

There is a second reason: MISP shows clearly what good TIP design looks like. Its data model forces you to separate **the value** (attribute), **its role** (category), **its context** (comment, tags, galaxies), **its safety for detection** (IDS flag), **who may receive it** (distribution) and **whether it is still seen** (sightings). Once you think in those terms, you'll judge every other TIP — and every feed — more sharply.

## Why MISP: the features that matter { #features }

MISP's own description of itself is long; here is what the main capabilities mean in practice:

| Capability | What it does | Why a SOC cares |
| --- | --- | --- |
| **Indicator database** | Stores technical and non-technical information about malware samples, incidents, attackers and intelligence, at high volume | One place to ask "have we, or anyone we share with, seen this?" |
| **Automatic correlation** | Links identical attributes across events; can also match **CIDR blocks** and **fuzzy hashes** (for example ssdeep — "similar" files); correlation can be turned off per attribute | Campaigns emerge from separate cases; similar malware builds are linked |
| **Flexible data model (objects)** | Groups related attributes into templated **objects** (a "file" object with name, size and hashes; an "email" object with sender, subject, attachments) and links objects together | Store malware configurations and complex structures, not just flat lists |
| **Built-in sharing** | Synchronises events between MISP instances with several distribution models, sharing groups and per-attribute distribution | Exchange with ISACs, CERTs and partners automatically |
| **Web interface** | Create, edit and collaborate on events; graph view of correlations; filters and **warninglists** | Analysts can work without the API; warninglists flag values that are almost certainly benign |
| **Import** | Bulk import, batch import, **free-text import** (paste a report, MISP detects types), OpenIOC, CSV, STIX, MISP JSON | Turning a 20-page report into structured attributes takes minutes |
| **Export** | IDS rules (Suricata, Snort, Zeek), CSV, plain text, STIX 1/2, MISP JSON, and more | Feed sensors and the SIEM directly |
| **Proposals** | Users can propose changes to attributes in events they don't own | Peer correction without editing someone else's data |
| **Feeds** | Import MISP-format feeds and other OSINT/third-party feeds; several are included by default | Fill the TIP and get correlations against outside data |
| **Delegated publishing** | Ask another organisation to publish an event on your behalf, pseudo-anonymously | Share sensitive findings without naming yourself |
| **API and PyMISP** | Full REST API; PyMISP Python library to fetch, add and update events and attributes, handle samples, search | Automate everything the SIEM, SOAR and scripts need |
| **Taxonomies** | Local or shared classification schemes; many standard ones built in (TLP, PAP, ENISA, Europol, CSIRT case classification, confidence scales) | Consistent labels everyone can filter on |
| **Galaxies** | Vocabularies of threat actors, malware families, RATs, ransomware, tools and **MITRE ATT&CK**, attached as clusters | Link an event to "what" and "who" in shared terms |
| **Expansion modules** | Python modules that enrich attributes (passive DNS, WHOIS, sandboxes, reputation services) or import/export new formats | Enrichment in place, with your own modules if needed |
| **Sightings** | Record that an attribute was seen; also **false-positive** sightings and **expiration** sightings | Tells consumers whether an indicator is live, noisy or retired |
| **Signed and encrypted notifications** | Email notifications protected with PGP and/or S/MIME | Alerts about new shared events don't leak in transit |
| **TheHive integration** | TheHive can import MISP events as alerts and export cases to MISP as events | The case system and the TIP feed each other |

Analogy: if the previous page's TIP was a library, MISP is a library that also runs an **inter-library loan network** — each member library keeps its own collection, but they swap selected books automatically and stamp each one with who may borrow it.

## MISP vocabulary { #terminology }

### Events { #events }

The **event** is the object everything in MISP centres on. For every report you read, malware sample you analyse or incident you want to track, you create an event. Each has a unique numeric **ID** (local to your instance) and a **UUID** (global, so it keeps its identity when shared). An event holds:

- **Date** — the date of the *activity or report*, not the day you typed it in.
- **Info** — a one-line title; by convention, the title of the source report.
- **Threat level** — High, Medium, Low or Undefined.
- **Analysis** — Initial, Ongoing or Completed.
- **Distribution** — who may receive the event (covered under sharing).
- **Org / creator org** — who owns it and who originally created it.
- **Published** — whether it has been released for synchronisation and notifications.

### Attributes { #attributes }

**Attributes** are the individual pieces of data tracked in an event: the normal indicator-like values (hash, filename, URL, domain, IP), but also links to outside articles, explanatory text and attached files. Each attribute has:

- a **type** — the data format: `md5`, `sha1`, `sha256`, `filename`, `domain`, `hostname`, `ip-src`, `ip-dst`, `url`, `user-agent`, `email-src`, `email-subject`, `mime-type`, `link`, `text`, and many more (composite types such as `filename|sha256` hold two values at once);
- a **category** — the role the value plays: `Payload delivery`, `Payload installation`, `Network activity`, `Artifacts dropped`, `Persistence mechanism`, `External analysis`, `Attribution` and others;
- a **comment** — short free text with the context ("C2 used after macro execution");
- an **IDS flag** (`to_ids`) — "this value is suitable for automated detection". A malware hash: yes. A link to a news article about it: no.
- its own **distribution**, which can be narrower than the event's.

**Identical attributes across events are highlighted for correlation** — the feature behind most of MISP's value.

**Objects** group attributes that belong together using templates: a `file` object (filename, size, md5, sha256), a `domain-ip` object, an `email` object, a `url` object. Objects let you say "*this* filename has *this* hash" rather than leaving them as unrelated values.

### Classification: sightings, tags, taxonomies, galaxies { #classification }

- **Sightings** — a way to count how often an attribute has been seen, and to mark it as a **false positive** or **expired**. Ten organisations recording "seen it" last week tells you far more than the original event did.
- **Tags** — labels that add context to events (and attributes): `tlp:amber`, `PAP:GREEN`, `malware:lanternloader`, or any local tag.
- **Taxonomies** — families of pre-made tags with defined meanings, so everyone uses the same words: `tlp`, `PAP`, `kill-chain`, `admiralty-scale` (source reliability and information credibility), `estimative-language` (likelihood and confidence), sector-specific case classifications and more.
- **Galaxies** — larger knowledge bases whose entries (**clusters**) can be attached to events: threat actors, malware families, tools, ransomware, and **MITRE ATT&CK** techniques. A cluster carries its own description, synonyms (other vendors' names for the same actor) and references.

Analogy: an **event** is a case folder; **attributes** are the evidence items inside; **objects** are evidence bags holding items that belong together; **tags** are coloured stickers on the folder; **taxonomies** are the official sticker sets; **galaxies** are cross-references to encyclopedia entries ("see: phishing link, T1566.002"); **sightings** are the visitor log of who has seen each item since.

### What an event looks like underneath { #event-json }

A trimmed export of an invented event in MISP's JSON format:

```json
{
  "Event": {
    "id": "412",
    "uuid": "5f0c1d2e-0a41-4f3b-9c6e-0b7f2e3a9d41",
    "date": "2026-11-18",
    "info": "LanternLoader invoice campaign targets logistics firms",
    "threat_level_id": "2",
    "analysis": "2",
    "distribution": "1",
    "published": true,
    "Orgc": { "name": "Northgate-Freight-CERT" },
    "Tag": [
      { "name": "tlp:green" },
      { "name": "misp-galaxy:mitre-attack-pattern=\"Spearphishing Link - T1566.002\"" }
    ],
    "Attribute": [
      { "type": "url", "category": "Payload delivery",
        "value": "http://docs-invoice-portal.example/inv/88231.docm",
        "to_ids": true, "comment": "Link in invoice-themed email" },
      { "type": "sha256", "category": "Payload installation",
        "value": "5b90d1e4…a3c8", "to_ids": true, "comment": "synchelper.exe second stage" },
      { "type": "domain", "category": "Network activity",
        "value": "cdn-sync-updates.example", "to_ids": true, "comment": "HTTPS C2, 30-minute beacon" },
      { "type": "link", "category": "External analysis",
        "value": "https://blog.northgate-freight.example/lanternloader-analysis",
        "to_ids": false, "comment": "Source report" }
    ]
  }
}
```

Field by field: `id` 412 is the local number, `uuid` the global identity; `date` is the campaign date; `info` is the report title; `threat_level_id` 2 means **Medium** (1 High, 2 Medium, 3 Low, 4 Undefined); `analysis` 2 means **Completed** (0 Initial, 1 Ongoing); `distribution` 1 means **This community only** (explained under sharing); `published: true` means it has been released; `Orgc` is the **creator** organisation. Under `Tag`, the event is marked TLP:GREEN and linked to the ATT&CK technique cluster for spearphishing links. Each `Attribute` shows the type/category pair doing different jobs: the URL is `Payload delivery`, the hash is `Payload installation`, the domain is `Network activity`, and the report link is `External analysis` with `to_ids: false` — you would never want a sensor to alert on the partner's blog. Note the values inside the JSON are **fanged** (real) — this is a machine format; MISP defangs them only where you choose to on export or display.

## The MISP workflow { #workflow }

There are two main ways you will use MISP as an analyst.

**Manually (analyst usage):**

1. Create a new event.
2. Add all indicators, links, files and notes as attributes.
3. Apply tags and other classifications (galaxies).
4. Review the event and publish it to other organisations, if desired.

**Indirectly, through other SOC tools (automated usage):**

- The **SIEM, SOAR and case system** use the API to look up attributes or push new ones into events. For example, when an analyst closes a case in TheHive, TheHive can create a MISP event and populate its attributes from the case's observables.
- **Subscribed feeds** automatically download external events and attributes.
- Any of those values seen in **live traffic** becomes an alert — the SIEM matches against attributes flagged `to_ids`.

```text
    Analyst ──create/tag/publish──►  ┌────────────┐  ◄──sync──►  Partner / ISAC MISP
    Feeds ──────scheduled fetch────► │    MISP    │
    TheHive ◄──alerts / ──export───► │  (events,  │ ──IDS export──► Suricata / Zeek
    SOAR ───────lookup / sighting──► │ attributes)│ ──restSearch──► SIEM lookup lists
                                     └────────────┘
```

## Correlation illustrated { #correlation-illustrated }

Two phishing events entered weeks apart (invented):

```text
Event 1  (2026-10-21)                          Event 2  (2026-11-18)
 Attributes:                                    Attributes:
  ip-src    192.0.2.61                           ip-src    198.51.100.23
  domain    shipments-notify[.]example           domain    docs-invoice-portal[.]example
  filename  shipment_received.xls                filename  invoice_88231.docm
  sha256    9e4c…71ad   <────── same value ─────► sha256    9e4c…71ad
 Classifications:                               Classifications:
  Tags:     kill-chain:Delivery, trojan          Tags:     kill-chain:Delivery
  Galaxy:   threat actor "Copper Lantern"
```

Each event has its own sender IP, domain and filename — nothing looks related. But one attribute, the **file hash**, is identical. As event 2's attributes are entered, MISP highlights that the hash already exists in event 1. That lets the analyst tie the events together and conclude they are **likely part of the same campaign from the same actor**, even though the filenames and sources differ.

The payoff: event 1 was already classified as a trojan delivery attributed to "Copper Lantern". The analyst entering event 2 doesn't need to repeat that work — and can immediately **attribute the new infrastructure** (`docs-invoice-portal[.]example`, `198.51.100.23`) to the same group, adding those values to blocking and hunting.

**[Caution] Correlation is a lead, not proof.** Check *what* matched. A hash of the malicious document is strong evidence. A shared value that many unrelated events contain — a public DNS resolver, a cloud provider's IP, the hash of a legitimate installer that malware happened to bundle, a generic filename like `invoice.pdf` — is not. MISP's **warninglists** (lists of known-benign values such as top domains, public resolvers and cloud ranges) flag these, and correlation can be disabled for attributes that would only create noise.

## Sharing illustrated { #sharing-illustrated }

MISP is designed for sharing, and threat intelligence is better with friends. Each organisation runs its own MISP instance, decides which events it is willing to share, and links its instance to others. Synchronisation can then run in both directions:

```text
  ┌──────────────┐        shared events         ┌──────────────┐
  │  Org-1 MISP  │  ◄──────── push / pull ────►  │  Org-2 MISP  │
  │  local-only  │                               │  local-only  │
  │  events stay │                               │  events stay │
  └──────────────┘                               └──────────────┘
```

Who receives an event or attribute is set by its **distribution** level:

| Level | Name | Who receives it |
| --- | --- | --- |
| 0 | Your organisation only | Nobody else; never leaves your org |
| 1 | This community only | Organisations on your MISP instance |
| 2 | Connected communities | Your instance's organisations, plus organisations on instances directly connected to yours |
| 3 | All communities | Spreads through the whole connected network of instances |
| 4 | Sharing group | A named, defined list of organisations and instances |
| 5 | Inherit event | (attributes only) Same as the event |

Two important details. First, an event only travels once it is **published** — creating it is not sharing it. Second, and often misunderstood:

**[Correction] A TLP tag does not control distribution.** Tagging an event `tlp:red` tells *people* how to handle it; it does not stop MISP from synchronising it. **Distribution** decides where the data goes. An event marked TLP:RED with distribution "All communities" will spread everywhere — set both deliberately. (Some sites add filtering rules on sync so that, for example, `tlp:red` events are never pushed; that is a configuration you must check, not a default you can assume.)

## Worked example: creating an event { #create-event }

Corvel's analyst reads an invented partner report, *"LanternLoader invoice campaign targets logistics firms"*, published by Northgate Freight's CERT on 2026-11-18 as TLP:CLEAR. She records it in Corvel's MISP.

### Step 1 — Add the event { #step-event }

From **Event Actions → Add Event**, she fills in:

```text
Date:          2026-11-18          (the report's date, not today's)
Distribution:  This community only (start narrow; widen later if wanted)
Threat Level:  Medium
Analysis:      Completed           (the partner's analysis is finished)
Event Info:    LanternLoader invoice campaign targets logistics firms
```

Why each choice: the **date** anchors the timeline — events dated "today" make old campaigns look new; **distribution** starts narrow because it is easy to widen and impossible to un-share; **threat level** reflects the risk to Corvel (logistics sector, finance team targeted); the **title** follows the convention of using the source report's title so others can find it.

### Step 2 — Tag it { #step-tags }

In the event's metadata she clicks **+** next to **Tags**, chooses the **tlp** taxonomy library and picks **tlp:clear** (open-source information; older MISP versions and guides call this `tlp:white`). The tag appears in the colour defined in the taxonomy's configuration. She also adds `PAP:GREEN` (active, non-intrusive actions allowed — for example, blocking) from the PAP taxonomy, and from **Galaxies** the ATT&CK clusters for **Spearphishing Link (T1566.002)**, **User Execution: Malicious File (T1204.002)** and **Scheduled Task (T1053.005)**.

### Step 3 — Add attributes with the free-text import { #step-freetext }

The report contains several indicators of different types, so rather than adding them one by one she uses the **free-text import tool** (Event Actions → Populate from… → Freetext Import). One item per line — pasted exactly as the report printed them, defanged:

```text
hxxp://docs-invoice-portal[.]example/inv/88231.docm
cdn-sync-updates[.]example
203.0.113[.]45
5b90d1e4c2a7f03e9b18d6a44f0e2c7b91d35a6e0f8c4b27d1e9a03f6c5ba3c8
SyncHelperTask
https://blog.northgate-freight.example/lanternloader-analysis
```

After **Submit**, MISP refangs the values and proposes a type and category for each line. The review screen (simplified), with the analyst's corrections:

| Value (as stored) | Detected type | Proposed category | Corrected category | IDS | Comment added |
| --- | --- | --- | --- | --- | --- |
| `http://docs-invoice-portal.example/inv/88231.docm` | url | Network activity | **Payload delivery** | ✔ | Link in invoice email |
| `cdn-sync-updates.example` | domain | Network activity | Network activity | ✔ | HTTPS C2, 30-min beacon |
| `203.0.113.45` | ip-dst | Network activity | Network activity | ✔ | C2 resolution |
| `5b90…a3c8` | sha256 | Payload delivery | **Payload installation** | ✔ | synchelper.exe |
| `SyncHelperTask` | text | Other | **Persistence mechanism** | ✘ | Scheduled task name |
| `https://blog.northgate-freight.example/…` | link | External analysis | External analysis | ✘ | Source report |

Line by line, why the corrections: the URL delivers the malicious document, so its role is **payload delivery**, not generic network activity; the hash is the **installed** second stage, not the delivered document; the task name is a **persistence mechanism** — useful for hunting, but stored as text with IDS off because a free-text string isn't a safe automatic-detection value; the report link is **external analysis** with IDS off so no sensor ever alerts on the partner's blog. Then **Submit attributes** makes them final, and **correlation** runs immediately.

### Step 4 — Review the correlation { #step-correlation }

Corvel's MISP is subscribed to an external OSINT feed (CIRCL, Luxembourg's national CERT, publishes a well-known free one, and several others are bundled with MISP). Subscribing downloads hundreds of events with their attributes. On event 412's page, the correlation column and the **correlation graph** now show:

```text
Event 412  LanternLoader invoice campaign targets logistics firms
 ├─ sha256 5b90…a3c8      ── also in ──► Event 184 (OSINT feed)   "LanternLoader loader analysis"
 │                         ── also in ──► Event 149 (OSINT feed)   "Q4 commodity loaders roundup"
 ├─ domain cdn-sync-updates.example ──► Event 703 (Corvel)          "Case 2026-1142 phishing — finance"
 └─ ip-dst 203.0.113.45   ── also in ──► Event 244 (OSINT feed)   "Copper Lantern infrastructure, Oct 2026"
```

Four other events share values with this one — three from the feed (shown with a different icon in the graph) and one of Corvel's own closed cases. The analyst pivots into each: event 244 attributes the IP to the "Copper Lantern" cluster; event 703 shows the domain already hit Corvel's finance team in case 2026-1142. In two minutes she has linked a partner's report, a public analysis and an internal incident — none of which mentioned each other.

### Step 5 — The events list { #events-list }

The main **events list** shows the new event among those pulled from feeds (simplified):

```text
Published  Org                    ID   Clusters                       Tags                 #Attr  Date        Info
   ✔       Corvel                 412  T1566.002, T1204.002, T1053.005 tlp:clear PAP:GREEN    6   2026-11-18  LanternLoader invoice campaign targets logistics firms
   ✔       CIRCL OSINT feed       244  Copper Lantern                  tlp:clear             41   2026-10-30  Copper Lantern infrastructure, Oct 2026
   ✔       CIRCL OSINT feed       184  LanternLoader                   tlp:clear osint       17   2026-10-12  LanternLoader loader analysis
   ✘       Corvel                 703  —                               tlp:amber              9   2026-11-21  Case 2026-1142 phishing — finance
```

Reading the columns: **Org** shows the source of the information (here the feed or Corvel); **Clusters** shows galaxy classifications; **Tags** shows taxonomy and other labels; **#Attr** counts attributes; the **Published** mark shows event 703 is still internal and unpublished — correct for a TLP:AMBER case write-up.

## Worked example: using MISP from other tools { #api }

### Looking up a value with restSearch { #restsearch }

The SIEM or SOAR asks "is this value known?" with the **restSearch** endpoint:

```bash
curl -s -X POST "https://misp.corvel.example/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"returnFormat": "json", "value": "203.0.113.45", "to_ids": 1, "includeEventTags": 1}'
```

- `-X POST …/attributes/restSearch` — search **attributes** (not whole events).
- `Authorization: ${MISP_KEY}` — MISP takes the API key directly in this header (no "Bearer"); keep the key in an environment variable or a secrets store.
- `Accept` / `Content-Type` — send and receive JSON.
- The body: `returnFormat` json; `value` the value to look for; `to_ids: 1` only attributes flagged for detection; `includeEventTags: 1` adds the parent event's tags, so the answer carries TLP and galaxy context.

A trimmed response:

```json
{ "response": { "Attribute": [
  { "id": "90812", "event_id": "412", "type": "ip-dst", "category": "Network activity",
    "value": "203.0.113.45", "to_ids": true, "comment": "C2 resolution",
    "Event": { "info": "LanternLoader invoice campaign targets logistics firms", "org_id": "1" },
    "Tag": [ { "name": "tlp:clear" }, { "name": "PAP:GREEN" } ] },
  { "id": "55120", "event_id": "244", "type": "ip-dst", "category": "Network activity",
    "value": "203.0.113.45", "to_ids": true, "comment": "Copper Lantern C2 node" } ] } }
```

Two hits, in two events — the SOAR playbook can attach both event titles, the comments and the handling tags to the alert.

The same search from Python with PyMISP:

```python
import os
from pymisp import PyMISP

misp = PyMISP("https://misp.corvel.example", os.environ["MISP_KEY"], ssl=True)
hits = misp.search(controller="attributes", value="203.0.113.45", to_ids=True, pythonify=True)
for a in hits:
    print(a.event_id, a.type, a.category, a.value, a.comment)
```

`PyMISP(...)` connects with the URL and key and verifies the TLS certificate (`ssl=True`); `search(controller="attributes", …)` is the restSearch call; `pythonify=True` returns Python objects instead of raw JSON; the loop prints one line per hit:

```text
412 ip-dst Network activity 203.0.113.45 C2 resolution
244 ip-dst Network activity 203.0.113.45 Copper Lantern C2 node
```

### Recording a sighting { #sighting }

When Corvel's SIEM confirms the IP in live traffic, the SOAR records a sighting:

```bash
curl -s -X POST "https://misp.corvel.example/sightings/add" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"value": "203.0.113.45", "type": "0", "source": "corvel-siem"}'
```

`type` `"0"` is a normal sighting ("seen"); `"1"` would record a **false positive**; `"2"` an **expiration**. The attribute's sighting counter goes up, and — if sightings are shared — partners see that the indicator is live.

### Exporting detection rules { #ids-export }

MISP can turn `to_ids` attributes into IDS rules — for example with `"returnFormat": "suricata"` on restSearch. A rule for the C2 domain, simplified but in the same shape MISP produces:

```text
alert dns any any -> any any (msg:"MISP e412 Domain: cdn-sync-updates.example"; dns.query; content:"cdn-sync-updates.example"; nocase; endswith; classtype:trojan-activity; sid:4000412; rev:1; reference:url,misp.corvel.example/events/view/412;)
```

Token by token:

- `alert dns any any -> any any` — raise an alert on DNS traffic from any address and port to any address and port.
- `msg:"MISP e412 Domain: …"` — the alert text, naming the MISP event so the analyst can pivot straight to its context.
- `dns.query;` — inspect the queried name in the DNS request (a Suricata "sticky buffer").
- `content:"cdn-sync-updates.example"; nocase;` — the name must contain this string, ignoring case.
- `endswith;` — and end with it, so `cdn-sync-updates.example.other.example` doesn't match by accident.
- `classtype:trojan-activity;` — category used for priority.
- `sid:4000412; rev:1;` — unique rule ID and revision (MISP generates them from a configurable base).
- `reference:url,…` — a link back to the event.

When it fires, Suricata writes an alert to its `eve.json` log, for example:

```json
{"timestamp":"2026-12-02T14:08:00.118+0000","event_type":"alert","src_ip":"10.20.6.41","dest_ip":"10.20.0.53","proto":"UDP",
 "alert":{"signature_id":4000412,"signature":"MISP e412 Domain: cdn-sync-updates.example","category":"A Network Trojan was detected"},
 "dns":{"query":[{"rrname":"cdn-sync-updates.example","rrtype":"A"}]}}
```

`src_ip` is the laptop, `dest_ip` the internal resolver (the alert sees the query on its way out), `alert.signature` carries the MISP event number, and `dns.query.rrname` shows the name asked for. The detection was written by nobody at Corvel by hand — it came from a partner's event, flagged `to_ids`, exported automatically. That is exactly why the IDS flag and categories must be right: a report link left with IDS on would have generated a rule for the partner's blog.

**[Supplement]** Indicator-based rules catch infrastructure until it changes. The same event's behavioural content — the scheduled task, Office spawning a script interpreter — belongs in detections that outlive it (the detection-rules section of the analysis part covers Sigma rules shared through MISP).

## Summary: TIP and IMS together { #summary }

Across this section and the previous one, two tools organise a SOC's data:

- **Indicators and intelligence live in the TIP.** Most indicators should arrive and leave **automatically** through API integration with other tools; **manual events** are created from individual analyses and reports.
- **Incidents live in the incident management system** (IMS, sometimes called a security incident response platform). Every high-fidelity or triaged alert becomes a case, cases go into a queue and are assigned to analysts. Analysts spend a lot of time in it — choose it carefully — and ideally it **integrates with automation and the TIP**.

Together they let the SOC keep track of every incident and correlate details across them for a higher-level picture. Over time, that picture shows the types of threats you face, the tactics and techniques they use, and therefore **where to prioritise defensive spending**.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    MISP remains the most widely used open-source TIP and the common language of CERT, ISAC and partner sharing. The core model — events, attributes with category, type and IDS flag, objects, tags and taxonomies, galaxies, sightings, distribution levels, synchronisation and the REST API with PyMISP — is unchanged, and the analyst workflow (create, add, classify, publish) and correlation behaviour work as described. TheHive and MISP still integrate in both directions.

!!! info "[Changed] What has changed"
    - **MISP 2.5 and the 3.0 preview.** The 2.5 branch (from 2024) brought a large interface and background-processing overhaul and has been updated frequently through 2026 (2.5.50 in October 2026), including a new dashboard and a modernised theme. In October 2026 the project announced an early-access **MISP 3.0** with a new interface, a page per value and shareable graphs, while keeping the data model, API and sync compatible. Expect screenshots and menu names in older guides to differ.
    - **Analyst data.** Since 2024, analysts can attach **notes, opinions and relationships** to any element (event, attribute, object), so disagreement ("this IP is shared hosting — low confidence") travels with the data instead of being lost.
    - **Workflows.** MISP has a built-in workflow engine that can run actions when events or attributes are created, edited or published (for example, block publishing of events missing a TLP tag, or send a webhook to the SOAR).
    - **STIX 2.1 conversion matured.** The misp-stix library converts both ways and, from late 2026, uses formal STIX extensions for MISP-specific content, improving round trips with OpenCTI and other STIX-based tools.
    - **TLP 2.0.** The MISP tlp taxonomy includes `tlp:clear` and `tlp:amber+strict`; use them instead of `tlp:white` in new events.
    - **ATT&CK galaxy updates.** ATT&CK v19 (April 2026) split Defense Evasion into Stealth and Defense Impairment; update your galaxies so new events use current clusters.
    - **AI assistance arrives.** MISP added its first AI-assisted analysis integration in 2026, and the misp-modules collection keeps growing (enrichment, LLM-based helpers). Treat AI-suggested attributes and classifications as proposals until checked.
    - **Case management alternatives.** Alongside TheHive (now licensed by StrangeBee), CIRCL's open-source **FlowIntel** case-management tool integrates with MISP (FlowIntel 3.0, 2026).

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't rely on TLP tags to stop sharing.** Distribution and sharing groups control where data goes; check both before publishing.
    - **Don't leave the IDS flag on context.** Links to reports, text notes, legitimate services and shared infrastructure with `to_ids` on become IDS rules and SIEM matches that fire on harmless traffic.
    - **Don't trust every correlation.** Use warninglists, check *what* matched, and disable correlation on values that only create noise.
    - **Don't date events by the day you typed them.** Use the activity or report date, or timelines and expiry logic go wrong.
    - **Don't publish internal case details by accident.** Keep case write-ups at "Your organisation only" (or in the IMS) and share a sanitised event; usernames, internal hostnames and victim details don't belong in community events.
    - **Don't run an unpatched MISP on the internet.** MISP releases regularly include security fixes; an exposed, outdated TIP full of partner TLP:AMBER data is a serious breach waiting to happen. Restrict access, use MFA, and patch.
    - **Don't forget expiry.** Use decaying/expiration features or sightings so old indicators stop driving alerts.

## Practice questions { #quiz }

### Question 1

You enter a new phishing event and MISP shows that its attachment hash also appears in an event, already attributed to an actor cluster, that a partner shared last month. What can you conclude, what should you check before relying on it, and what do you gain?

??? success "Answer and explanation"
    You can conclude that the two events are **likely part of the same campaign** — a shared hash of a malicious document is strong evidence — and that the partner's attribution and classification probably apply to yours. Before relying on it, check **what** matched (is it really the malicious document's hash, not a legitimate file or a generic value? is it on a warninglist?), the **confidence and date** of the partner's event, and whether other values or behaviours also line up. The gain: you **reuse** the partner's analysis instead of repeating it, you can **attribute your new infrastructure** (sender IP, domain) to that actor and add it to blocking and hunting, and you can record a **sighting** so the partner knows the campaign is still active.

### Question 2

A colleague creates an event from an internal incident, tags it `tlp:red`, sets distribution to "All communities" and publishes it. What happens, and how should it have been set up?

??? success "Answer and explanation"
    The **TLP tag does not stop synchronisation** — distribution does. With "All communities" and the event published, MISP will push it to connected instances and it can spread across the whole sharing network, including internal details. (Only if your instance has sync filters that block `tlp:red` would it stay local, and you can't assume that.) It should have been created with distribution **"Your organisation only"** (or a tightly defined **sharing group** if a few named partners must see it), left **unpublished** until reviewed, and — if something is to be shared widely — a **separate, sanitised** event created with only the indicators and context partners need, tagged with an appropriate TLP such as `tlp:amber` or `tlp:green`.

### Question 3

The free-text import proposes these: a URL to a security vendor's analysis blog (category External analysis), a domain the malware uses for C2, and a scheduled-task name. For each, choose the category and whether to set the IDS flag, and explain what would happen if you got the IDS flag wrong.

??? success "Answer and explanation"
    **Vendor blog URL:** type `link`, category **External analysis**, **IDS off** — it is context, not an indicator. With IDS on, an exported Suricata rule or SIEM list would alert whenever anyone read that blog. **C2 domain:** type `domain`, category **Network activity**, **IDS on** — it is exactly what sensors should match (with an expiry and comment). With IDS off, the SIEM and IDS exports would skip it and real beacons would go unnoticed. **Scheduled-task name:** type `text` (or part of a suitable object), category **Persistence mechanism**, **IDS off** for automated network/indicator matching — it is a hunting lead for host data — Windows event **4698** ("a scheduled task was created", written to the Security log when object-access auditing is enabled, recording who created which task and what it runs; attackers love tasks because they survive reboots) and EDR task telemetry — not a value an IDS can match on; flagging it for IDS export would produce meaningless or noisy rules.

## Related { #related }

- [Threat Intelligence Platforms — section overview](index.md)
- [What cyber threat intelligence is](cti-definitions.md) — an indicator is an observable plus context
- [Threat intelligence platforms, features and feeds](tip-features-feeds.md) — what any TIP must do, defanging and measuring feeds
- [TheHive](../incident-management/thehive.md) — the case system that imports MISP events as alerts and exports cases
- [Analysis OPSEC, TLP and PAP](../analysis-opsec/opsec-tlp-pap.md) — handling shared MISP data and acting on PAP
- [Sigma and sharing detections](../detection-rules/sigma-sharing.md) — sharing behavioural rules through MISP
- [Pyramid of Pain and ATT&CK](../mental-models/pyramid-attack-summary.md) — why behaviours outlast indicators
- [Threat intelligence](../../../threat-intel/index.md) — actor profiles on this site
