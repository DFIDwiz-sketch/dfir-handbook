---
title: "Log Enrichment — Turning Low-Feature Logs into High-Feature Ones, What to Add, How SIEMs Add It, and Asset, User and Domain Context"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - enrichment
  - siem
---

# Log Enrichment — Turning Low-Feature Logs into High-Feature Ones, What to Add, How SIEMs Add It, and Asset, User and Domain Context { #log-enrichment }

!!! abstract "What this page covers"
    The previous page showed that some logs (HTTP, EDR) arrive full of useful fields and others (DNS, firewall) arrive almost empty. This page is about the fix: **enrichment** — the SIEM or pipeline taking the fields a log already has and looking up more about them, so one field becomes many. It covers **why enrichment is one of the most important SIEM jobs** and what an unknown domain looks like before and after; the **menu of enrichments** for detection — domain rank, category, creation date, first-seen-here, reputation, GeoIP, ASN, randomness, vulnerability data, user context, file name and hash, field length and "how many of our hosts go there" — each with what it adds and how it can mislead; a **randomness (entropy) calculation done by hand** and as a short Python script explained line by line, including the surprise that a normal long name can score higher than a random one; why **no single enrichment is enough** and a worked points-based example combining them; **how SIEMs do it** (lookups, pipeline filter plugins, reference sets, map files, watchlists, enrich processors, REST calls) with a pipeline configuration explained line by line; **asset and user enrichment** from vulnerability scanners, asset inventories and the directory, shown on an RDP logon event (**4624**) before and after; the classic **two flagged domains** example where enrichment answers the question instantly; and the pitfalls (stale data, shared hosting, leaking lookups, empty fields). It closes the section with the whole fidelity chain in one view, then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, hashes, scores and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. **Enrichment** is the SIEM (or the pipeline in front of it) adding information to a log based on fields it already has. It turns a **low-feature log into a high-feature log** and makes high-fidelity analytics much easier to write.
2. It is one of the main reasons to have a SIEM at all. A SIEM that stores logs exactly as they arrived is a very expensive search box.
3. Typical detection enrichments: **domain rank, category, creation date, first seen in our environment, reputation (domain/IP/file), GeoIP, ASN, randomness, vulnerability data, user context, file name and hash, field length, number of internal sources visiting the same destination.**
4. **No single enrichment decides anything.** A new domain, a foreign IP or a random-looking name is common in normal traffic. Their value is in **combination**, and in giving rules more conditions to separate true from false positives.
5. Every SIEM can enrich, under different names — lookups, filter plugins, reference sets, map files, watchlists, enrich processors. Where nothing built in fits, a lookup table, a small REST service or a script will do.
6. **Asset and user context** is as important as threat context: host criticality, owner, OS, last vulnerability scan and open CVEs; user groups, role, location and account type. It changes triage priority immediately.
7. Enrichment can mislead: stale data, shared hosting and CDNs, VPN-shifted GeoIP, popular sites that host malicious content, and empty fields when a source fails. Treat it as evidence, not verdict.
8. When you struggle to write a good rule, ask **"what single piece of information, if it were in this log, would let me tell true from false positive?"** — then find a way to add it as an enrichment.

## Why this matters in a SOC { #why }

Without enrichment, every alert starts with the same chores: look up the domain, check its age, check the IP's owner and country, find out whose laptop `10.20.4.33` is, check whether the user is an admin, look at the last vulnerability scan. Each takes a minute or two and a different tool. Multiply by a queue of fifty alerts and enrichment is the difference between an analyst who triages and an analyst who copies and pastes.

Enrichment also changes what **rules** can do, not just how fast humans work. A rule can only test fields that exist. "DNS lookup of a domain created in the last 7 days, visited by only one internal host, that is not in the top-million list" is impossible to write on raw DNS logs and easy to write on enriched ones. That is why the previous pages kept saying "enrich, then write the analytic".

## What enrichment is { #what }

Picture a phone call that shows only a number on the screen: `+61 2 5550 1234`. You can answer or not, but you know almost nothing. Now picture the same call with caller ID that says "Bayside Medical — your GP — called you 4 times this year", or alternatively "Unknown business, number first seen yesterday, reported as scam by 312 people". The number did not change. What changed is that something **looked the number up** and added facts about it. The second version lets you decide in a second.

Enrichment is exactly that for logs. The SIEM takes the **parsed fields** of an event and runs extra steps — lookups against tables, databases and services — then stores the answers as new fields on the event (or shows them alongside it). One feature becomes many.

Take a DNS lookup of a site nobody at Saltbush Freight has heard of.

**Before enrichment:**

```text
ts        = 2026-11-20T09:14:03Z
src_ip    = 10.20.6.18
query     = unknownsite-4471.example
qtype     = A
answer    = 198.51.100.77
```

You know who asked, what name and what IP came back. Deciding whether it is bad needs five or six manual lookups.

**After enrichment:**

```text
ts                       = 2026-11-20T09:14:03Z
src_ip                   = 10.20.6.18
query                    = unknownsite-4471.example
qtype                    = A
answer                   = 198.51.100.77
-- enrichment --
src.host                 = SBF-WS-0577            <- DHCP / asset inventory
src.user                 = SBF\t.nguyen           <- logon correlation
src.user.department      = Logistics              <- directory
domain.rank              = unranked               <- top-sites list
domain.category          = Uncategorized          <- web-filter category feed
domain.created           = 2026-11-18 (2 days)    <- registration data (RDAP)
domain.first_seen_org    = 2026-11-20T09:14:03Z   <- our own DNS history: this is the first time
domain.org_clients_30d   = 1                      <- how many internal hosts looked it up
domain.label_entropy     = 3.58                   <- computed randomness
domain.ti_match          = none                   <- threat-intel lists
answer.geo.country       = (country code)          <- GeoIP database
answer.as.number         = 64500                  <- ASN database
answer.as.org            = Example Budget Hosting <- ASN database
```

Now a rule — or a person — can see at a glance: brand-new domain, never seen here, one client, unranked, uncategorised, budget hosting. No single item proves anything, but together they say "look at this one now". You might even be able to call it malicious immediately — and those extra fields can be used *inside* analytics, not only by people.

## The enrichment menu { #menu }

Here is what each common detection enrichment adds, where it usually comes from, and how it can fool you.

| Enrichment | Typical source | Example value | Why it helps | How it misleads |
| --- | --- | --- | --- | --- |
| **Domain rank** | Public top-sites lists (e.g. Tranco, Cloudflare Radar rankings, resolver-based lists) | `rank = 48` / `unranked` | Very popular domains are rarely attacker-registered; unranked is more interesting | Popular platforms (file sharing, code hosting, cloud storage, URL shorteners) are ranked *and* abused |
| **Domain category** | Proxy / secure web gateway, web-filter feeds | `Entertainment`, `Newly Registered`, `Malicious` | Category alone can drive policy and rules ("uncategorised" + executable download) | Categories lag behind new sites and can be wrong |
| **Domain creation date** | Registration data via RDAP, commercial domain intel | `created = 2 days ago` | Many phishing and C2 domains are used within days of registration | Legitimate new marketing sites, product launches; some attackers "age" domains for months |
| **Seen before?** | Your own DNS/proxy history | `first_seen_org = today` | "Never seen here" is one of the strongest generic signals | First visit to any new legitimate site also looks like this |
| **Reputation (domain/IP/file)** | Threat-intel feeds, multi-engine scanners, vendor clouds | `38/70 engines`, `risk = high` | Fast verdict on known-bad items | Unknown ≠ safe; new malware has no reputation yet; false listings happen |
| **GeoIP** | GeoIP databases | country, city, coordinates | Unexpected countries for logons or admin traffic | VPNs, cloud regions and mobile carriers put people "somewhere else"; databases are approximate |
| **ASN** (Autonomous System Number) | ASN databases | `AS64500 Example Budget Hosting` | Tells you *who* owns the IP: a big cloud, a residential ISP, a bulletproof host | Large clouds host both your vendors and attackers |
| **Randomness measure** | Computed (entropy, digit ratio, n-gram scores) | `entropy = 3.58` | Algorithmically generated domains (DGA) look random | Short names score low; long human names can score high (see below) |
| **Vulnerability information** | Vulnerability scanner | `CVE-xxxx-yyyy open, last scan 3 days ago` | An exploit attempt against a host that *has* the bug is urgent; against one that doesn't, much less | Stale scans; scanners miss things |
| **User context** | Directory, HR system | department, title, groups, manager | "Finance user running admin tools" is very different from "IT admin running admin tools" | Group membership changes; shared and service accounts |
| **File name and hash** | EDR, file inventory, sandbox | `invoice.pdf.exe`, SHA-256, signer, prevalence | Turns a path into "unsigned, seen on one device, 14 minutes old" | Hashes change with every rebuild; renamed legitimate tools |
| **Field length** | Computed | `query_length = 63`, `uri_length = 2048` | Very long names/URIs suggest tunnelling or encoded data | CDNs and tracking URLs are long too |
| **Sources visiting same destination** | Your own logs, aggregated | `org_clients_30d = 1` | Rare destinations deserve attention; destinations everyone visits are probably business | A targeted attack on one person looks "rare" — but so does one person's hobby site |

The pattern in the last column is the key lesson: **every single enrichment has normal explanations.** Their power comes from combining them with each other and with something already suspicious.

### Worked example: measuring randomness by hand { #entropy }

Malware that uses a **domain generation algorithm** (DGA) creates many random-looking names (ATT&CK **T1568.002**, Dynamic Resolution: Domain Generation Algorithms), so "how random is this name?" is a popular enrichment. The usual measure is **Shannon entropy** — on average, how many bits of surprise each character carries.

```text
H = - sum over each distinct character c of  p(c) * log2(p(c))
    where p(c) = (times c appears) / (length of the string)
```

In plain words: for every different character, take its share of the string, multiply by the log (base 2) of that share, add them up and flip the sign. A string made of the same letter repeated has entropy 0; a string where every character is different has entropy log2(length).

Three labels (the part before `.example`), step by step:

**`mail`** — four characters, all different. Each has p = 1/4.
H = −4 × (1/4 × log2(1/4)) = −4 × (0.25 × −2) = **2.00**.

**`streamhall`** — ten characters: `s t r e a m h a l l`. `a` and `l` appear twice; `s t r e m h` once each.
- six characters with p = 0.1: each contributes −0.1 × log2(0.1) = 0.1 × 3.32 = 0.332 → 6 × 0.332 = 1.993
- two characters with p = 0.2: each contributes −0.2 × log2(0.2) = 0.2 × 2.32 = 0.464 → 2 × 0.464 = 0.929
- H = 1.993 + 0.929 = **2.92**

**`xk7q9vz2mf`** — ten characters, all different. H = log2(10) = **3.32**.

So far so good: the random name scores higher. Now the catch. **`mediacheck-update`** (17 characters, a human-readable name) scores **3.45** — *higher* than the random ten-character name — simply because it is longer and uses many different letters. Entropy grows with length. That is why randomness checks are combined with length, digit ratio and dictionary or n-gram measures ("does this look like real words?"), and why a raw entropy threshold on its own produces false positives.

### The same calculation as a small script { #script }

When a SIEM has no built-in randomness function, a tiny script — run as a scheduled lookup, a pipeline step or a REST service — can add the fields.

```python
import math
import sys
from collections import Counter

def shannon_entropy(text):
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())

def features(domain):
    label = domain.split(".")[0]
    digits = sum(ch.isdigit() for ch in label)
    return {
        "domain": domain,
        "label_length": len(label),
        "entropy": round(shannon_entropy(label), 2),
        "digit_ratio": round(digits / len(label), 2),
    }

for name in sys.argv[1:]:
    print(features(name))
```

Line by line:

- `import math`, `import sys`, `from collections import Counter` — the logarithm function, access to command-line arguments, and a helper that counts how often each item appears.
- `def shannon_entropy(text):` — defines the entropy function.
- `counts = Counter(text)` — counts each character: for `mail`, `{'m':1,'a':1,'i':1,'l':1}`.
- `total = len(text)` — string length.
- `return -sum((n / total) * math.log2(n / total) for n in counts.values())` — the formula above: for each count `n`, share × log2(share), summed, sign flipped.
- `def features(domain):` — builds the enrichment fields for one domain.
- `label = domain.split(".")[0]` — takes the first label (`xk7q9vz2mf` from `xk7q9vz2mf.example`). A real tool would use a public-suffix library to find the registrable name properly.
- `digits = sum(ch.isdigit() for ch in label)` — counts digits.
- The `return { ... }` block — the new fields: length, entropy rounded to two decimals, and the share of digits.
- `for name in sys.argv[1:]: print(features(name))` — runs it for every domain given on the command line.

Running it:

```text
$ python3 domain_features.py mail.example streamhall.example xk7q9vz2mf.example q3v8h2kz7w1p9t4x.example mediacheck-update.example
{'domain': 'mail.example', 'label_length': 4, 'entropy': 2.0, 'digit_ratio': 0.0}
{'domain': 'streamhall.example', 'label_length': 10, 'entropy': 2.92, 'digit_ratio': 0.0}
{'domain': 'xk7q9vz2mf.example', 'label_length': 10, 'entropy': 3.32, 'digit_ratio': 0.3}
{'domain': 'q3v8h2kz7w1p9t4x.example', 'label_length': 16, 'entropy': 4.0, 'digit_ratio': 0.44}
{'domain': 'mediacheck-update.example', 'label_length': 17, 'entropy': 3.45, 'digit_ratio': 0.0}
```

Reading the output: `mediacheck-update` has higher entropy than `xk7q9vz2mf`, but its digit ratio is 0. The genuinely random-looking names have both high entropy *and* a high digit ratio. Two weak features together separate better than either alone — the theme of this whole section.

### No single item is enough: combining enrichments { #combining }

A simple way to combine enrichments is a points system: each signal adds points, and the rule fires (or raises severity) above a threshold. Saltbush Freight uses this for DNS lookups:

| Signal (from enrichment) | Points |
| --- | --- |
| Domain created in the last 30 days | +3 |
| Domain unranked in the top-million list | +1 |
| First time any internal host looked it up | +2 |
| Only 1 internal host in 30 days | +1 |
| Category "Uncategorized" or "Newly Registered" | +1 |
| Label entropy ≥ 3.5 **and** digit ratio ≥ 0.25 | +2 |
| Any threat-intel match | +5 |
| Domain on the internal allow list | −10 |

Rule: alert at **≥ 7**; record as "notable" (no alert, visible in investigations) at 4–6.

Three lookups that morning:

| Domain | Signals | Score | Outcome |
| --- | --- | --- | --- |
| `unknownsite-4471.example` | new (+3), unranked (+1), first seen (+2), one host (+1), uncategorised (+1); entropy 3.58 and digit ratio 0.25 (+2) | **10** | Alert |
| `springsale-bayside.example` (a supplier's new promotion site) | new (+3), unranked (+1), first seen (+2); 40 hosts after an all-staff email, categorised "Shopping" | **6** | Notable only |
| `streamhall.example` (a huge foreign video site) | ranked 48, created 2004, seen weekly, categorised | **0** | Nothing |

No single signal would have been a good rule: "new domain" alone fires on the supplier site; "unranked" alone fires on thousands; "random-looking" alone fires on `mediacheck-update`. Together they put the right domain at the top. This is also the idea behind **risk-based alerting** in modern SIEMs.

## SIEM enrichment capabilities { #siem }

Every SIEM can enrich, though each names it differently. Some common mechanisms:

| Platform / tool | Name of the mechanism | What it is |
| --- | --- | --- |
| Splunk | Lookups (CSV, KV store, external scripts), plus the asset and identity framework in its security app | Match a field against a table or script output and add columns |
| Logstash / Elastic | Filter plugins (`geoip`, `translate`, `dns`, `elasticsearch`, `http`, `jdbc_streaming`…), Elasticsearch enrich processor | Add fields at ingest from databases, dictionaries, other indices or web services |
| QRadar | Reference sets / maps / tables | Lists and key-value tables that rules and searches can test against |
| ArcSight | Map files, active lists | Tables loaded on the connector or the manager to add or test values |
| McAfee (now Trellix) ESM | Data enrichment sources | Scheduled pulls from databases, files or web sources into lookups |
| AlienVault (now LevelBlue) USM | Plugins and built-in threat-intel integration | Parsing plus enrichment for supported sources |
| Microsoft Sentinel | Watchlists, threat-intelligence tables, `externaldata` | Tables joined into analytics rules at query time |

When nothing built in fits, there is almost always a way: load the data into a **lookup table** on a schedule, have the pipeline call a small **REST API** you wrote (in Python, say), or have the SIEM run a **command** or script. Where there is a will, there is a way.

### Worked example: a pipeline that enriches at ingest { #pipeline }

Saltbush Freight sends firewall and DNS logs through Logstash before they reach the search cluster. This filter block adds GeoIP, ASN and asset criticality:

```text
filter {
  geoip {
    source => "[destination][ip]"
    target => "destination"
  }
  geoip {
    source                => "[destination][ip]"
    target                => "destination"
    default_database_type => "ASN"
  }
  translate {
    source          => "[source][ip]"
    target          => "[source][asset][criticality]"
    dictionary_path => "/etc/logstash/lookups/asset_criticality.yml"
    fallback        => "unknown"
    refresh_interval => 3600
  }
}
```

Line by line:

- `filter { ... }` — the stage of a Logstash pipeline where events are changed (between `input` and `output`).
- `geoip {` — the GeoIP filter plugin.
- `source => "[destination][ip]"` — which field holds the IP to look up (Elastic Common Schema field `destination.ip`).
- `target => "destination"` — where to put the results; with ECS this fills `destination.geo.country_iso_code`, `destination.geo.city_name`, `destination.geo.location` and so on.
- The second `geoip` block with `default_database_type => "ASN"` — the same IP looked up in the ASN database, which fills `destination.as.number` and `destination.as.organization.name`.
- `translate {` — the dictionary-lookup plugin.
- `source => "[source][ip]"` — the internal IP to look up.
- `target => "[source][asset][criticality]"` — the new field to create.
- `dictionary_path => ".../asset_criticality.yml"` — a file of `ip: value` pairs, exported nightly from the asset inventory, for example `"10.20.1.10": "crown-jewel"`.
- `fallback => "unknown"` — what to write if the IP is not in the dictionary. Choosing an explicit `unknown` (rather than leaving the field empty) means rules can treat "unknown asset" deliberately, often as suspicious in itself.
- `refresh_interval => 3600` — reload the file every hour, so the inventory export is picked up without restarting.

A firewall event leaving the pipeline then looks like:

```text
source.ip                          = 10.20.1.10
source.asset.criticality           = crown-jewel
destination.ip                     = 203.0.113.80
destination.port                   = 443
destination.geo.country_iso_code   = (country code)
destination.as.number              = 64511
destination.as.organization.name   = Example Residential Broadband
event.action                       = allow
```

A rule can now say "crown-jewel server making an allowed outbound connection to a residential broadband ASN" — something that was impossible on the raw line with two IPs and a port. (A server talking to a home internet connection is a classic sign of a reverse shell or data theft to an attacker's own machine.)

!!! tip "[Supplement] Ingest time or search time?"
    Enriching **at ingest** records what was true *at the time of the event* (who owned that IP, which user had that laptop, what the domain's category was) and makes rules fast. Enriching **at search time** always uses the latest data and costs no storage, but can rewrite history: next year, last year's event will show next year's laptop owner. A common split is: identity, asset and GeoIP at ingest; fast-changing threat-intel at search time (or both). The [log pipeline section](../log-pipeline/enrichment-normalization-storage.md) covers this choice in more depth.

## Asset and user enrichment { #asset-user }

Whether this data lives *in* the SIEM or is looked up on demand, the SIEM should attach facts about **your own assets and users** to events. It is great to know a username was involved in a compromise; it is far better to know which groups that person is in, where they sit, what kind of host it was, what the last vulnerability scan found, and how important the system is to the business.

Three main sources:

- **Vulnerability scanners** — known vulnerabilities, open ports, last scan date, CVE numbers and details.
- **Asset inventory / CMDB** — hostname, MAC address, criticality, OS, device type, owner, location.
- **Directory (Active Directory / cloud identity)** — user and host properties, group memberships, title, department, manager, physical location, account type (person, service, admin).

### Worked example: an RDP logon before and after { #rdp-example }

Windows event **4624** ("An account was successfully logged on") is written on the computer that was logged *into*, every time a logon succeeds. Its `LogonType` says how: **2** interactive at the keyboard, **3** network (file shares and similar), **10** RemoteInteractive (Remote Desktop). Attackers care because once they hold valid credentials (ATT&CK **T1078**, Valid Accounts), RDP is one of their favourite ways to move between machines (**T1021.001**, Remote Services: Remote Desktop Protocol), and every hop leaves a 4624 type 10 on the destination.

**Before enrichment** (simplified):

```text
EventID:            4624
Computer:           SBF-SQL02.sbf.example
TargetUserName:     p.osei
TargetDomainName:   SBF
LogonType:          10
IpAddress:          10.20.7.41
WorkstationName:    SBF-WS-0921
```

Field by field: `Computer` — the machine logged into. `TargetUserName`/`TargetDomainName` — the account that logged on. `LogonType` 10 — Remote Desktop. `IpAddress` and `WorkstationName` — where the connection came from.

A user RDP-ing to a server. Fine? Impossible to say.

**After enrichment:**

```text
EventID:                         4624
Computer:                        SBF-SQL02.sbf.example
TargetUserName:                  p.osei
LogonType:                       10
IpAddress:                       10.20.7.41
-- asset enrichment (destination) --
dest.asset.role:                 Production database (payroll)
dest.asset.criticality:          crown-jewel
dest.asset.owner:                Database Team
dest.vuln.last_scan:             2026-11-17
dest.vuln.critical_open:         1  (remote code execution in an unpatched service)
-- asset enrichment (source) --
src.asset.hostname:              SBF-WS-0921
src.asset.type:                  Standard laptop
src.asset.assigned_user:         p.osei
-- user enrichment --
user.title:                      Payroll Officer
user.department:                 Finance
user.groups:                     Finance-Users, Payroll-App-Users
user.admin_groups:               none
user.rdp_to_this_host_90d:       0
```

Now the analyst (and a rule) can see: a Finance user with **no admin rights and no history** of RDP to this host just logged in interactively to the **crown-jewel payroll database server**, which also has an open critical vulnerability. Payroll staff use the payroll *application*, not RDP to its database server. This goes straight to the top of the queue, and the first questions write themselves: is `p.osei` really at SBF-WS-0921 right now, and what has that laptop been doing?

Compare it with the same event where `user.groups` includes `DB-Admins`, `user.rdp_to_this_host_90d` is 23 and there is an open change ticket — almost certainly routine. **Same raw event, opposite priority**, decided entirely by enrichment.

## A simple domain and IP example { #domain-example }

The classic illustration of why enrichment matters. Two DNS lookups were flagged because the IP each resolved to was marked "malicious" in one of your threat-intel feeds — a very common situation. Without enrichment, all you have is this:

| | Lookup A | Lookup B |
| --- | --- | --- |
| Domain | `streamhall.example` | `mediacheck-update.example` |
| IP | `198.51.100.23` | `203.0.113.142` |

…and the fact that someone, somewhere, called both IPs evil for reasons you can't see. Which one would you investigate first? There is no way to tell. Now add enrichment:

| | Lookup A | Lookup B |
| --- | --- | --- |
| Domain | `streamhall.example` | `mediacheck-update.example` |
| IP | `198.51.100.23` | `203.0.113.142` |
| Created | 2004-10-21 | 1 day ago |
| Top-sites rank | 48 | unranked |
| Category | Entertainment / video | Malicious / potentially unwanted |
| Risk | Minimal | High |
| ASN | Large content-delivery network | Small virtual-server host |
| Internal hosts, 30 days | 212 | 1 |

The answer is immediate: **B**. Lookup A is one of the most visited video sites in the world, popular in a country most of your analysts have never lived in, so without enrichment its name meant nothing to them. Its IP sits on a shared content-delivery network where one bad tenant can get a whole address range listed, which is why the feed flagged it. Lookup B is a day old, unranked, categorised as malicious and visited by a single host — consistent with a newly registered malware delivery or C2 domain (registering it is ATT&CK **T1583.001**, Acquire Infrastructure: Domains). Enrichment gave the answer straight from two low-feature log lines that would otherwise have needed several minutes of manual lookups each.

Note also what the enrichment says about the **feed**: an IP-reputation hit on a big CDN address is weak evidence. A good tuning outcome from this example is a rule that lowers severity for IP-only threat-intel matches on large CDN/cloud ASNs, unless something else is also suspicious.

## Pitfalls { #pitfalls }

- **Stale data.** An asset inventory last exported in March, a vulnerability scan from last quarter, a GeoIP database never updated. Wrong enrichment is worse than none, because people trust it. Record the "as of" date with enrichment fields where you can.
- **Shared infrastructure.** CDNs, large clouds and shared hosting put thousands of unrelated sites on the same IPs. IP reputation and GeoIP mean much less there; domain-level enrichment matters more.
- **Popular is not safe.** Top-ranked domains include file sharing, code repositories, form builders and cloud storage that attackers abuse every day. "Ranked" lowers suspicion for *registration-based* threats, not for content hosted on big platforms.
- **Leaking your lookups.** Sending every internal domain, hash or IP to an external service can tell outsiders (including the attacker, if they watch their own infrastructure) what you are investigating, and can leak internal names. Prefer local copies of feeds and services that do not share submissions — see [Analysis OPSEC](../analysis-opsec/opsec-tlp-pap.md).
- **Empty fields.** When an enrichment source fails, fields go blank. Decide explicitly whether a blank means "alert" (safer) or "don't alert" (quieter), and monitor the enrichment sources themselves.
- **Cost and rate limits.** Paid APIs often limit lookups per minute; enriching every DNS query externally can be expensive and slow. Enrich locally (cached lists, databases) at volume and call external services only for the small set of events that are already interesting.

## The detection fidelity chain in one view { #summary }

This page closes the section, so here is the whole chain:

```text
 1. TOOL       pick the sensor that sees the most security-relevant fields
 2. LOGGING    turn on every useful field (command lines, script blocks, full URLs)
 3. FORMAT     choose structured output so parsing is reliable; monitor parse health
 4. ENRICH     add context: threat (reputation, age, rank), environment (asset, user,
               vulnerability), computed (entropy, length, prevalence)
 5. ANALYTIC   now write the rule - on field-rich, parsed, enriched data -
               with as few conditions as the separation allows
```

The takeaways:

- Logs with more fields are easier to write good analytics for.
- Parsing is of the utmost importance — an unparsed field is an untestable field.
- Enrichment adds data and context to what you already have, and nearly every log, high- or low-feature, benefits from some.
- Analytics applied to field-rich, parsed, enriched data give you the best chance at high-fidelity detection.

### The one question to ask { #the-question }

When a rule is noisy or you cannot see how to write it, ask: **"What one piece of information, if it were inside this log, would let me tell a true positive from a false positive?"** Then find a way to produce it as an enrichment. Three examples from Saltbush Freight:

| Rule that struggles | The missing piece | Enrichment that supplies it |
| --- | --- | --- |
| "Outbound SSH from servers" fires on backup jobs | "Is this destination one of our own backup targets?" | Lookup table of approved SSH destinations per server role |
| "Logon from a new country" fires on travelling staff | "Is this person known to be travelling?" | Travel-booking feed or HR flag joined on user |
| "Executable download" fires on software updates | "Is this a signed file from a vendor we use?" | File signer and prevalence from EDR / file inventory |

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Enrichment as a core SIEM job, the menu of enrichments, "no single item decides", asset and user context in triage, ingest- versus search-time trade-offs and the "what would let me tell true from false?" question are all fundamental and unchanged. Windows **4624** with logon types 2/3/10 and ATT&CK **T1078**, **T1021.001**, **T1568.002** and **T1583.001** are current. Logstash's `geoip` and `translate` filters work as shown in current 8.x releases with ECS field names.

!!! info "[Changed] What has changed"
    - **Alexa rankings are gone.** Alexa's top-sites service was shut down in May 2022. Detection teams now use alternatives such as the research-oriented **Tranco** list or **Cloudflare Radar** domain rankings, or resolver-based popularity data from their DNS provider. Old rules or scripts that call an Alexa API simply fail.
    - **WHOIS has largely given way to RDAP.** ICANN ended the requirement for generic top-level-domain registries and registrars to run the old port-43 WHOIS service in January 2025; registration data now comes through **RDAP** (structured JSON over HTTPS). Privacy redaction means owner details are usually hidden, but creation dates remain the useful field. Update any enrichment that parses WHOIS text.
    - **SIEM products have changed hands.** IBM sold the QRadar SaaS business to Palo Alto Networks in 2024 (customers are being moved to Cortex XSIAM), ArcSight is now part of OpenText, McAfee's ESM continues as Trellix ESM, and AlienVault USM sits with LevelBlue. The enrichment *mechanisms* still exist, but check current product names and roadmaps.
    - **Enrichment is mostly built in.** Modern SIEM/XDR platforms ship threat-intel, identity, asset and file-prevalence enrichment out of the box, and entity-centric views (everything known about this user/host) have replaced many hand-built lookups.
    - **AI assistants do on-the-fly enrichment.** SOC copilots and triage agents now gather context (reputation, ownership, related alerts) and summarise it in the case. Useful, but their sources must be visible and checkable, and they inherit every pitfall above.
    - **"Newly observed domain" feeds** from DNS security providers are now a common, cheap enrichment, and **protective DNS** services increasingly block brand-new domains by policy.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't alert on a single enrichment** ("domain < 30 days old", "IP in country X", "entropy > 3.5"). Each has many normal explanations; combine them.
    - **Don't treat an IP-reputation hit on CDN or big-cloud addresses as strong evidence.** Check the domain and the ASN.
    - **Don't send internal data to public lookup services blindly.** Internal domain names, hashes of internal files and investigation targets can leak.
    - **Don't let enrichment failures pass silently.** Monitor sources and decide how blank fields are handled.
    - **Don't rely on retired services** (Alexa API, WHOIS text parsing); move to current ranking lists and RDAP.

## Practice questions { #quiz }

### Question 1

A DNS rule alerts whenever the queried domain's label entropy is above 3.4. After a week, most alerts are long, readable marketing and software-update names. Explain why, and redesign the rule using enrichment.

??? success "Answer and explanation"
    Shannon entropy grows with string length and the number of different characters, so a long, human-readable name like `mediacheck-update` (3.45) scores higher than a short random one like `xk7q9vz2mf` (3.32). An entropy threshold alone is therefore biased against long legitimate names — a classic single-enrichment rule.

    A better design combines several weak signals: entropy **and** a high digit ratio (or a low dictionary/n-gram score), **and** the domain is unranked, **and** it was first seen in the environment recently or by only one host, optionally **and** the domain is newly registered. Use a points system or risk score so no single item fires the alert, and add an allow list for known update/CDN domains. The goal is several features that each have normal explanations, but rarely all at once.

### Question 2

An analyst receives a 4624 event: `LogonType 10`, user `j.wallace`, destination `SBF-HR01`, source `10.20.9.12`. List the asset and user enrichments you would want, and describe one combination that would make this urgent and one that would make it routine.

??? success "Answer and explanation"
    4624 is a successful logon on the destination; type 10 is Remote Desktop, a common lateral-movement method (T1021.001) once an attacker has valid credentials (T1078).

    Useful enrichment: **destination** — role, criticality, owner, OS, last vulnerability scan and open critical issues; **source** — hostname, device type, assigned user, whether it is a privileged admin workstation; **user** — title, department, group memberships (especially admin groups), account type (person/service/admin), manager, location, and history ("RDP to this host in the last 90 days").

    **Urgent**: the user is in Marketing with no admin groups, has never RDP-ed to any server, the source is a laptop assigned to someone else, and SBF-HR01 holds HR records and is marked crown-jewel. **Routine**: the user is in the HR-Systems-Admins group, RDPs to this host several times a week from their own admin workstation, and there is an open change ticket for maintenance. Same raw event; enrichment decides the priority.

### Question 3

Your threat-intel feed flags 300 DNS lookups a day because the resolved IP is "malicious". Nearly all turn out to be popular websites. Using enrichment, explain what is probably happening and how you would make this detection useful.

??? success "Answer and explanation"
    The flagged IPs are most likely **shared infrastructure** — large content-delivery networks, cloud platforms or shared hosting — where one bad tenant gets an address listed and thousands of unrelated, popular domains resolve to the same IP. IP reputation alone cannot separate them.

    Make it useful by enriching each hit with the **ASN** (is it a big CDN/cloud?), the **domain rank, age and category**, and **how many internal hosts** visit the domain. Then: treat IP-only matches on large CDN/cloud ASNs as low severity unless combined with other signals; raise severity when the domain itself is new, unranked, uncategorised or flagged; prefer domain- and URL-level indicators over IP indicators for shared infrastructure; and feed the analysis back to the intel source or adjust the feed's weighting. This is exactly the two-domain example: enrichment answers "which one matters" immediately.

## Related { #related }

- [Log Features](log-features.md) — the previous page: which logs carry which fields
- [Detection Outcomes, Sensitivity and Specificity](sensitivity-specificity.md) — why separating information is the real fix
- [Enrichment, Normalisation and Storage](../log-pipeline/enrichment-normalization-storage.md) — ingest- vs search-time enrichment and common schemas
- [Domain Signals](../dns/domain-signals.md) · [DNS Abuse](../dns/dns-abuse.md)
- [Evil HTTP and Reputation](../http-analysis/evil-http-and-reputation.md)
- [Logins (4624, 4625)](../important-events/logins.md)
- [Analysis OPSEC, TLP and PAP](../analysis-opsec/opsec-tlp-pap.md)
- [Inventory, Vulnerabilities and Patching](../endpoint-defense/inventory-vulns-patching.md)
