---
title: "SOAR Use Cases and Tools — Enrichment and Enumeration, Blocking Actions with Four-Eyes and Traceability, Live Sample and Information Gathering, Kansa, Alert and Case Management, Node-RED, and DIY Scripting"
tags:
  - training
  - blue-team
  - soc
  - automation
  - soar
  - incident-response
  - soc-operations
---

# SOAR Use Cases and Tools — Enrichment and Enumeration, Blocking Actions with Four-Eyes and Traceability, Live Sample and Information Gathering, Kansa, Alert and Case Management, Node-RED, and DIY Scripting { #use-cases-tools }

!!! abstract "What this page covers"
    The previous page mapped the SOAR use-case categories; this page goes through each one with worked examples and then looks at the tools you can use, from free frameworks to your own scripts. **Enrichment and enumeration**: an IDS alert's IP fanned out to every data source at once, the results written back into the case, the minutes saved, and how an observable/analyzer model (as in TheHive with Cortex) works. **Blocking actions**: C2 domain → proxy block, callback IP → firewall block, infection → host isolation and account lock, spam wave → mail rule; why change control pushes back, how **four-eyes rules** and **traceability** let a SOC keep this power, with a block-request record and a block ledger. **Sample and information gathering**: why volatile host data must be grabbed fast, which collections are safe to orchestrate after any malware detection, and what the output of `Get-NetTCPConnection` and `Get-DnsClientCache` looks like line by line. **Kansa**: the PowerShell live-response framework, its module list and command line, its PowerShell-remoting requirement, the CIM/WMI alternative, and the log footprint your own collection leaves (4624 type 3, 4688, 4104, WinRM). **Alert and case management**: clean field mapping on input, analyzer-driven enrichment during the investigation, and actions driven by **closure codes** on output (re-image tickets, indicator down-grading, deny-list clean-up). **Node-RED**: a flow-based tool you can stand up with one Docker command, with a small enrichment flow. **DIY scripting**: why SOAR is "scripting with a GUI", and a complete Python enrichment script explained line by line with its output. The 2026 view covers EDR live response and Velociraptor, Node-RED 5, AI agents and API-key hygiene.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, domains, IPs, hashes, ticket numbers, API endpoints, timings and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. **Enrichment** is the most common and safest SOAR use: take an atomic observable (IP, domain, URL, hash, user, host) from the case and look it up **everywhere at once** — reputation, threat intel matches, sandbox, user directory, asset and vulnerability data, SIEM — then write the answers back into the case.
2. An enrichment button inside a case tool (an analyzer run on an observable) is **automation, not necessarily orchestration**: it saves clicks, but the analyst still decides.
3. **Blocking actions** are the most valuable and the most dangerous use. They make containment fast, but a false positive becomes an outage. Organisations differ on whether the SOC may block directly.
4. Keep blocking power safe with **four-eyes rules** (two people agree before the push), **traceability** (every block tied to a person, a case and a written reason) and **expiry/review**, so the block list stays maintainable for years.
5. **Volatile data** on an infected host (network connections, DNS cache, running processes, open files, memory) disappears quickly. Collecting it is read-only and rarely disturbs the machine, so it can usually be **orchestrated automatically after any malware detection**.
6. **Kansa** is a modular PowerShell live-response framework that collects netstat, autoruns, DNS cache, ARP, processes, services, prefetch, UserAssist, WMI data and more from many hosts over **PowerShell remoting**, with CSV or JSON output. Your collection leaves logs, and attackers abuse the same remoting.
7. In **case management**, automation should fill every structured field on **input**, offer enrichment and parallel steps during the **investigation**, and act on **closure codes** at **output** (re-image ticket, mark an indicator low-fidelity after repeated false positives, propose deny-list removal).
8. **SOAR has no monopoly on automation.** It is scripting with a GUI and pre-written integrations. Free flow tools such as **Node-RED**, or **Python and PowerShell** scripts, can do the same jobs; learning them also lets you read and adapt the many security tools written in them.

## Why this matters in a SOC { #why }

The categories on the previous page are abstract until you see the minutes they save and the mistakes they can cause. An analyst who triages forty alerts a day and spends six minutes on lookups for each loses four hours a day to copy-and-paste. A playbook that grabs a host's network connections thirty seconds after an EDR detection saves an investigation that would otherwise need packet captures and reverse engineering. And a blocking button with no traceability produces, three years later, a firewall group of 4,000 addresses nobody dares remove.

Knowing the use cases at this level lets you do three things: pick the automation with the best payoff, design the guard rails before the first incident (not after), and — if there's no SOAR budget — build the most useful parts yourself with free tools.

## Enrichment and enumeration { #enrichment }

Enrichment is nearly always the first thing a SOC automates, because the case for it is obvious: why copy an IP into five reputation sites by hand when every one of them has an API? In this mode, the platform takes **atomic observables** of various types, parses them out of an input (usually an alert or an observable entered in the incident management system), runs them through each module it has, and puts the answers back.

What enrichment typically covers:

- **Reputation checks**: IP, domain, URL, file hash.
- **Threat intelligence matches**: is this value in our threat intel platform, with which campaign, source and confidence?
- **Sandbox**: send the file sample, pull back the verdict and behaviour.
- **User attribute resolution**: full name, job title, department, manager, group memberships, whether the account is privileged.
- **Device information**: owner, role, criticality, OS, last network scan, open vulnerabilities.
- **SIEM search**: has anyone else in the organisation talked to this value? When did we first see it?

**Worked example — one IDS alert, enriched in parallel.** At Saltbush Freight a network IDS raises an alert that an exploit kit landing page was served to an internal host:

```text
2026-11-19T08:41:12Z ids02 alert sid=2901551 rev=3 "EXPLOIT-KIT landing page pattern"
  src_ip=203.0.113.88 src_port=80 dest_ip=10.20.7.33 dest_port=51544 proto=TCP
  http_host=promo.weekly-deals.example http_uri=/l/7f2a.php
```

An analyst accepts the alert into the case tool. The playbook pulls out the observables — `203.0.113.88` (IP), `promo.weekly-deals.example` (domain), `10.20.7.33` (internal host) — and sends each to every module that accepts its type, **all at the same time**. A few seconds later this note appears in the case:

```text
ENRICHMENT  case IR-4502  (completed in 6.4 s, 9 modules, 0 errors)
-- 203.0.113.88 (external IP) --
  reputation:        malicious (87/100), tags: exploit-kit, malvertising
  threat intel:      match - campaign "WEEKLY-DEALS EK", source: ISAC feed, confidence 70, added 2026-11-12
  passive DNS:       9 domains in last 14 days, all *.weekly-deals.example / *.deal-promo.example
  geo/ASN:           AS64500 "Example Hosting" (hosting provider)
-- promo.weekly-deals.example (domain) --
  registered:        2026-11-10 (9 days old)   registrar: example-registrar
  web category:      uncategorised
-- 10.20.7.33 (internal host) --
  asset:             wks-ops-033.saltbush.example, owner: m.cole (Operations), criticality: medium
  vulnerabilities:   2 open - browser 3 versions behind (high), PDF reader (medium)
  EDR:               online, no detections in last 24 h
-- SIEM: who else talked to 203.0.113.88 in 7 days? --
  2 hosts: wks-ops-033 (08:41 today), wks-hr-012 (yesterday 16:20)
```

Read it as the analyst would. The IP has bad reputation **and** matches a known campaign in threat intel, its domains are days old, and it sits at a hosting provider: the alert is probably real. The internal host's browser is three versions behind, which explains why an exploit kit might work (an exploit kit targets the browser — ATT&CK **T1189** Drive-by Compromise leading to **T1203** Exploitation for Client Execution). EDR shows nothing yet, so the next question is whether the exploit failed or succeeded silently. And the SIEM line is the most important: **a second host**, `wks-hr-012`, hit the same IP yesterday — which no one would have found without asking. The analyst now spends their time on judgement (check both hosts), not on lookups.

The arithmetic: done by hand, these nine lookups take Saltbush analysts about six minutes. At 35 alerts a day that need them, that's **210 minutes a day** back.

### The observable/analyzer model { #analyzers }

Some case management tools have enrichment built in. TheHive, paired with its Cortex engine, is the classic example of the model. An analyst adds an **observable** (an IP, domain, hash...) to a case, and can run one or more **analyzers** on it. Each analyzer is a small program that submits the value to one service (a reputation site, a sandbox, a WHOIS lookup) and returns the result as **JSON**, which the tool renders as a short report and can turn into tags or new observables. That's **automation**, not necessarily orchestration: each analyzer does one job when asked, and nothing else follows on its own.

!!! tip "[Supplement] Enrichment has an OPSEC side"
    Every external lookup sends your observable to someone else. A domain-reputation query is usually harmless; uploading a file, fetching the attacker's URL from your corporate IP, or querying a service that shares submissions publicly can tip off a targeted attacker. Configure each analyzer knowingly (hash lookup before upload, private sandbox by default, fetches through an unattributed connection) — see [analysis OPSEC](../analysis-opsec/passive-osint-failures.md#failure-submission).

## Response: blocking actions { #blocking }

One of the best uses of SOAR is letting analysts take **fast, decisive action** in the containment stage. Typical pairs:

| Detection | Automated response | ATT&CK behaviour it interrupts |
| --- | --- | --- |
| Host beaconing to a malicious domain (C2) | Push a block for the domain to the web proxy / DNS filter | **T1071.001** Web Protocols, **T1071.004** DNS |
| Callback to a malicious IP | Push a block to the host firewall or network firewall | **T1071** Application Layer Protocol, **T1095** Non-Application Layer Protocol |
| Malware infection on an endpoint | Isolate the host via EDR; disable or lock the user account; force password reset | Stops **T1021** lateral movement and use of stolen **T1078** Valid Accounts |
| Wave of spam or phishing | Push a rule to the mail gateway blocking sender, subject pattern or URL | **T1566** Phishing |

When the playbook disables the user's Active Directory account, the domain controller records **event 4725** ("A user account was disabled"), and a forced lockout or failed-attempt lockout appears as **4740** ("A user account was locked out"). Those IDs matter in two ways: they're your **proof** the containment step happened (write them into the case), and attackers who have taken over an admin account sometimes disable defenders' or victims' accounts themselves (**T1531** Account Access Removal), so a 4725 that no SOC playbook or ticket explains is itself worth an alert.

### Why the business pushes back — and how to keep the power { #four-eyes }

Many organisations put blocks under **change control**: a request, an approval, a scheduled window. From the security side, that looks too slow — an hour of beaconing is an hour of data leaving. From the business side, an accidental block of a business-critical service can cost more than the attack, and they aren't wrong. Each organisation has to decide whether the SOC may push blocks directly. Earning that trust is worth the effort, because response speed matters, and a few SOC-side policies make it safe:

- **Four-eyes rule**: two people (an analyst and a second analyst or the shift lead) agree that the block won't cause a problem before the button is pressed. SOAR approval steps make this one extra click.
- **Traceability**: every block is tied to **the person who pushed it** and **the incident** behind it. Without that, nobody can maintain the list later or reconstruct blocking history.
- **A written reason at the time**: the analyst adds a comment explaining why. "C2 for IR-4471, sandbox-confirmed" will mean something in two years; "bad IP" won't.
- **Expiry and review**: IPs especially get reused by innocent tenants; a block should expire or be reviewed.
- **Guard checks**: valid, public, not ours, not on the critical allowlist, rate-limited (see [input checks](automation-vs-orchestration-soar.md#input-checks)).

**Worked example — a block request, then the ledger.** The playbook prepares this record and asks for a second approver:

```json
{
  "request_id": "BLK-2026-1187",
  "type": "domain",
  "value": "promo.weekly-deals.example",
  "targets": ["web-proxy", "dns-filter"],
  "case": "IR-4502",
  "requested_by": "a.nguyen",
  "reason": "Exploit-kit landing domain; TI campaign match (conf 70); 2 internal hosts reached it",
  "guard_checks": {"valid": true, "own_domain": false, "critical_allowlist": false, "blocks_last_hour": 3},
  "expires": "2027-02-17",
  "approved_by": "r.patel",
  "approved_at": "2026-11-19T08:52:30Z"
}
```

Field by field: `request_id` gives the block its own identity; `type`/`value`/`targets` say exactly what is blocked and where; `case` and `requested_by` are the traceability; `reason` is the comment that will still make sense later; `guard_checks` records that the safety checks ran and passed; `expires` builds in the review; `approved_by` is the second pair of eyes. The SOAR then pushes the block and stores the record. Months later, the SOC can view the **block ledger**:

| Request | Value | Case | By / approved | Expires | Status |
| --- | --- | --- | --- | --- | --- |
| BLK-2026-1187 | `promo.weekly-deals.example` | IR-4502 | a.nguyen / r.patel | 2027-02-17 | active |
| BLK-2026-1120 | `198.51.100.23` | IR-4471 | j.okafor / a.nguyen | 2027-01-30 | active |
| BLK-2026-0954 | `192.0.2.140` | IR-4310 | r.patel / s.tran | 2026-11-01 | **expired — removed** |

When a user calls to say a site is blocked, the help desk can find the row, the case and the reason in seconds.

## Response: sample and information gathering { #sample-gathering }

SOAR can also kick off **live incident response** tasks. Information on an infected machine is **volatile**: connections close, the DNS cache expires, malicious processes exit, files are deleted. Grabbing the machine's state in the first minutes can be the difference between understanding the problem immediately and spending days reverse engineering malware and searching packet captures.

The playbook can run custom scripts, or call the EDR or other agents already on the device, and send the results back to the SOC. Typical collections:

- File samples and hash lookups
- Running processes and services
- Network connections (netstat equivalent)
- DNS cache
- Autoruns (persistence locations)
- Open files and handles
- Registry snapshots
- Memory image
- Windows event log download

Because collection **reads** rather than changes, it is **unlikely to disturb the machine** — so this is a process you can usually orchestrate to run **after any malware detection**, with minimal risk of unintended consequences. (A full memory image is the exception to "light": it is large and can slow a busy server, so it may deserve a size limit or an approval for production servers.)

**Worked example — what two collections look like.** An EDR alert fires on `wks-ops-033` at 09:03. Thirty seconds later the playbook has run two built-in PowerShell commands on the host and attached the output. First, network connections:

```text
PS> Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess

LocalAddress LocalPort RemoteAddress  RemotePort OwningProcess
------------ --------- -------------  ---------- -------------
10.20.7.33       51602 10.20.0.10            445           4
10.20.7.33       51611 10.20.0.20            443        6120
10.20.7.33       51644 203.0.113.91          443        7788
```

`Get-NetTCPConnection` lists TCP connections; `-State Established` keeps only live ones; `Select-Object` picks the columns. Line by line: the first is SMB (port 445) to an internal file server, owned by PID 4 (the System process — normal for SMB). The second is HTTPS to an internal server from PID 6120. The third is HTTPS to an **external** address in the same hosting range as yesterday's exploit-kit IP, from PID **7788**. That PID is the lead: the next collection (processes) shows what it is.

Second, the DNS cache:

```text
PS> Get-DnsClientCache | Select-Object Entry,Data,TimeToLive

Entry                           Data          TimeToLive
-----                           ----          ----------
fileserver01.saltbush.example   10.20.0.10          1102
promo.weekly-deals.example      203.0.113.88          41
upd.cdn-sync.example            203.0.113.91         287
```

`Get-DnsClientCache` shows names the host recently resolved, what they resolved to (`Data`) and how many seconds each entry has left (`TimeToLive`). The second line confirms the host resolved the exploit-kit domain; the third reveals a **new** domain, `upd.cdn-sync.example`, resolving to the address PID 7788 is talking to — very likely the second-stage C2. Note the TTL of 41 seconds on the exploit-kit entry: a minute later that evidence would have been gone from the cache. That is why this collection is automated.

## Kansa { #kansa }

If your SOAR platform can't collect what you need, there are free projects that can. A long-standing, often-cited one is **Kansa**, a **modular incident response framework written entirely in PowerShell**. A SOAR engine (or an analyst) runs it against one or many hosts; each module collects one kind of data and returns well-formatted PowerShell objects, which Kansa writes to files.

What its modules cover: netstat, autoruns, DNS cache, ARP, processes, services, local users, prefetch listings, UserAssist, WMI recent-app data, handles, event logs, and other advanced artefacts. A configuration file (`Modules\Modules.conf`) lists which modules run and in what order — roughly the **order of volatility**, with long-running jobs last.

A typical run from an analysis workstation:

```powershell
.\kansa.ps1 -TargetList .\hosts.txt -ModulePath .\Modules\ -OutputFormat json -ThrottleLimit 20 -Verbose
```

- `.\kansa.ps1` — the main script, run from the Kansa folder.
- `-TargetList .\hosts.txt` — a text file with one hostname per line (use `-Target wks-ops-033` for a single host).
- `-ModulePath .\Modules\` — where the modules and `Modules.conf` live.
- `-OutputFormat json` — write results as JSON instead of the default CSV, so they can be pulled straight into a SIEM or a case.
- `-ThrottleLimit 20` — how many hosts to collect from in parallel.
- `-Verbose` — print progress.

The results land in a new timestamped folder, one sub-folder per module, one file per host:

```text
Output_20261119090412\
    Netstat\     wks-ops-033-Netstat.json   wks-hr-012-Netstat.json
    DNSCache\    wks-ops-033-DNSCache.json  wks-hr-012-DNSCache.json
    ProcsWMI\    wks-ops-033-ProcsWMI.json  ...
    PrefetchListing\ ...
```

Because each host's data sits in the same shape, stacking it is easy: "which process names appear on only one of 200 hosts?" is a quick query over the `ProcsWMI` folder.

**The requirement and the alternative.** Kansa needs **PowerShell remoting** (WinRM, TCP 5985 for HTTP or 5986 for HTTPS) enabled on targets, and an account allowed to use it. Where remoting isn't available, the **CimSweep** project does similar collection through **WMI/CIM** calls instead.

### Your collection leaves tracks — and attackers use the same road { #footprint }

Remote collection is a remote logon followed by remote code execution, so it shows up in the target's logs exactly as an attacker's would:

| Event | What it means here | Why attackers care |
| --- | --- | --- |
| **4624** logon type **3** (network) | The collection account logged on over the network | Attackers moving laterally create the same event (**T1021.006** Windows Remote Management) |
| **4688** / Sysmon **1**, process `wsmprovhost.exe` | The WinRM host process started to run your PowerShell | `wsmprovhost.exe` spawning tools is a classic lateral-movement hunt |
| PowerShell **4104** (script block logging) | The module code that ran is logged in full | Attackers try to evade it; defenders hunt with it |
| WinRM Operational log, e.g. event **91** | A remote shell session was created | Same evidence for an intruder's session |

Two practical consequences: **use a dedicated, documented collection account** (and tag its activity in the SIEM), so your hunts can tell your collection from an intruder's; and **never** let the collection account be a standing domain admin — if it's stolen, it's a ready-made lateral-movement tool.

## Alert and case management { #case-management }

SOAR can make work in the incident management system (IMS) much smoother. Details depend on the tool, but almost every IMS benefits in three phases.

**Input — when an alert arrives.** Alerts come from the SIEM in many forms (syslog, CSV, key-value pairs, JSON). The requirement: every field lands in the **right structured field** of the case, not as a lump of text in the description. Before and after:

```text
BEFORE  description: "ALERT sid=2901551 src=203.0.113.88:80 dst=10.20.7.33:51544 host=promo.weekly-deals.example
                      uri=/l/7f2a.php user=? asset=?"

AFTER   rule: EXPLOIT-KIT landing page pattern (2901551)   severity: high
        src_ip: 203.0.113.88    dest_ip: 10.20.7.33    dest_host: wks-ops-033
        user: m.cole (Operations)    asset_criticality: medium
        observables: [ip 203.0.113.88] [domain promo.weekly-deals.example] [host wks-ops-033]
```

Structured fields can be searched, counted, enriched and fed to metrics; text in a box can't.

**Investigation — while the analyst works.** Analysts should be able to push **new observables** they find (a C2 domain discovered in the DNS cache, say) to automation for enrichment without leaving the case — the analyzer model above. And since IMS playbooks often have **parallel paths**, any path that can be automated should be: if a phishing playbook has three paths (analyse the message, find other recipients, check who clicked) and two can be scripted, script them, and let the analyst work the third.

**Output — when the case closes.** The **closure code** can drive action:

| Closure code | Automated follow-up |
| --- | --- |
| True positive — host compromised | Extract host details and raise a re-image request in the help-desk system; schedule credential reset for the user |
| True positive — contained, no impact | Close linked child alerts; add indicators to threat intel with case reference |
| False positive — benign indicator | Tag the indicator in threat intel as lower-fidelity, so future alerts on it start lower |
| False positive — repeated | If the same domain/hash/IP has caused ≥ N false positives in 30 days, open a task for the team to **remove it from the deny list** or tune the rule |

**Worked example — the repeated false-positive counter.** Saltbush's playbook keeps a simple count:

```text
on case_closed(case):
    if case.closure_code == "false_positive":
        for ind in case.indicators:
            ind.fp_count_30d += 1
            ind.confidence = max(ind.confidence - 10, 10)
            if ind.fp_count_30d >= 5:
                open_task(team="detection", title="Review " + ind.value + ": 5 FPs in 30 days",
                          suggestion="remove from deny list or add context to rule")
```

Each false-positive closure lowers the indicator's confidence a little (never below 10), and the fifth in 30 days creates a task for a human to decide. It **suggests** removal; it doesn't remove automatically — because five false positives might also mean five missed true positives that were closed too quickly.

## Node-RED { #node-red }

Another free option that works surprisingly well for SOAR-style tasks is **Node-RED**, a **flow-based programming** tool originally created at IBM and now an open-source project under the OpenJS Foundation. It describes itself as a way of wiring together hardware devices, APIs and online services. It was built with IoT in mind, not security, but its built-in and third-party nodes cover most of what a SOC needs: HTTP and API calls, email, SSH/SFTP, files, JSON handling and scheduling. Messages pass between nodes as **JSON**.

It's easy to try. With Docker on a Linux machine:

```bash
docker run -it -p 1880:1880 -v node_red_data:/data --name mynodered nodered/node-red
```

- `docker run -it` — start a container interactively, so you see its log in the terminal.
- `-p 1880:1880` — publish the editor's web port; you then open `http://localhost:1880` in a browser.
- `-v node_red_data:/data` — keep flows and settings in a named volume so they survive restarts.
- `--name mynodered` — a name for the container.
- `nodered/node-red` — the official image.

A minimal enrichment flow, node by node:

```text
[http in: POST /enrich] -> [function: validate + build request] -> [http request: GET reputation API]
      -> [switch: msg.payload.score >= 80 ?] --yes--> [email: SOC on-call] --> [http response]
                                             --no---> [http response]
```

The **function** node is a few lines of JavaScript:

```javascript
const ip = (msg.payload && msg.payload.ip) || "";
const ok = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && !/^(10\.|192\.168\.|127\.)/.test(ip);
if (!ok) { msg.statusCode = 400; msg.payload = {error: "invalid or private IP"}; return [null, msg]; }
msg.url = "https://rep.example/api/v1/ip/" + ip;
return [msg, null];
```

Line 1 reads the `ip` field from the incoming JSON (or an empty string if missing). Line 2 checks it looks like an IPv4 address and isn't private (a simplified version of the guard checks; a real flow would also cover 172.16/12, our own ranges and IPv6). Line 3: if invalid, set an HTTP 400 answer and send it out of the **second** output (straight to the response), stopping the flow. Line 4 builds the reputation API URL; line 5 sends the message out of the **first** output to the HTTP request node. The **switch** node then routes high scores to an email and everything back to the caller.

!!! tip "[Supplement] Lock down the editor"
    A Node-RED editor exposed without a password is remote code execution for anyone who reaches it (function nodes run code). Enable `adminAuth` in its settings, put it behind TLS, keep it off the internet, and store API keys as credentials or environment variables, not in flow text.

## DIY scripting { #diy }

Remember: **SOAR tools have no monopoly on automation.** SOAR is not a revolution in technology; it takes what people have done for years and makes it easier for the average team. Under the GUI, a SOAR runs code with logic deciding when to run which function. The value it added was **pre-written atomic functions** for common vendors' devices and a **canvas** to connect them with easy flow control. That GUI plus pre-built functions **lowers the bar** for custom scripting — but anything a SOAR does can be done in scripts.

**PowerShell** and **Python** are the most useful for analysts. Both have a learning curve, but they're friendly, have huge libraries, and countless examples on code-sharing sites; many common scenarios can be assembled from existing snippets. And because so many security tools are written in them (Kansa is pure PowerShell), learning them also lets you **understand and modify** those tools.

**Worked example — a small Python enrichment script.** It takes an IP, validates it, looks it up in Saltbush's asset inventory export and a reputation API, and prints a case-ready summary.

```python
#!/usr/bin/env python3
import csv, ipaddress, json, os, sys, urllib.request

API = "https://rep.example/api/v1/ip/"
KEY = os.environ.get("REP_API_KEY")

def check_ip(text):
    ip = ipaddress.ip_address(text)
    if ip.is_private or ip.is_reserved or ip.is_loopback:
        return ip, "internal"
    return ip, "external"

def asset_lookup(ip, path="assets.csv"):
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if row["ip"] == str(ip):
                return row
    return None

def reputation(ip):
    req = urllib.request.Request(API + str(ip), headers={"X-API-Key": KEY})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)
    except Exception as e:
        return {"error": str(e)}

if __name__ == "__main__":
    try:
        ip, scope = check_ip(sys.argv[1])
    except (IndexError, ValueError):
        sys.exit("usage: enrich.py <ip-address>")
    result = {"ip": str(ip), "scope": scope}
    if scope == "internal":
        result["asset"] = asset_lookup(ip) or "not in inventory"
    else:
        result["reputation"] = reputation(ip)
    print(json.dumps(result, indent=2))
```

Walking through it:

- `import ...` — only standard-library modules: `csv` to read the inventory, `ipaddress` to validate, `json` for input/output, `os` for the environment, `sys` for arguments, `urllib.request` for HTTP. Nothing to install.
- `API` and `KEY` — the (invented) reputation endpoint, and the API key read from an **environment variable**, so it's never written in the script.
- `check_ip` — `ipaddress.ip_address(text)` raises `ValueError` for anything that isn't a valid IPv4/IPv6 address, which is our input check. Private, reserved and loopback addresses are labelled `internal`; everything else `external`.
- `asset_lookup` — opens the inventory CSV, reads each row as a dictionary (`DictReader`), and returns the row whose `ip` column matches; `None` if not found.
- `reputation` — builds a request with the key in a header, waits at most 5 seconds (`timeout=5`), and parses the JSON answer. **Any** failure (timeout, HTTP error, bad JSON) returns an `error` entry instead of crashing — so a failed lookup is visible as "error", never silently treated as "clean".
- The main block — reads the first argument; missing or invalid input prints a usage message and exits. Internal IPs get an asset lookup (no point asking an internet reputation service about `10.x`, and it would leak internal addressing); external IPs get a reputation lookup. The result is printed as indented JSON, ready to paste into — or be posted to — a case.

Running it:

```text
$ export REP_API_KEY=...redacted...
$ python3 enrich.py 203.0.113.88
{
  "ip": "203.0.113.88",
  "scope": "external",
  "reputation": {
    "score": 87,
    "tags": ["exploit-kit", "malvertising"],
    "first_seen": "2026-11-09"
  }
}
$ python3 enrich.py 10.20.7.33
{
  "ip": "10.20.7.33",
  "scope": "internal",
  "asset": {"ip": "10.20.7.33", "hostname": "wks-ops-033", "owner": "m.cole", "criticality": "medium"}
}
$ python3 enrich.py 10.20.7
usage: enrich.py <ip-address>
```

Thirty lines give you the core of an enrichment playbook. Wrap it in a scheduled job or call it from a case tool's webhook, and you've built the first SOAR use case with no licence at all.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Enrichment remains the first and safest thing to automate; blocking with four-eyes approval, traceability and expiry is still best practice; automated volatile-data collection after a malware detection is standard; closure codes driving follow-up actions are built into modern case tools; and the point that SOAR is scripting with a GUI — so Python and PowerShell skills let you automate without a platform — is truer than ever, since most platforms now let you drop into Python inside playbooks.

!!! info "[Changed] What has changed"
    - **EDR live response has largely replaced home-grown remote collection.** Most EDR/XDR products now offer one-click or API-driven host isolation, process kill, file retrieval, and live-response shells, so SOAR playbooks usually call the EDR rather than PowerShell remoting. For open, scalable collection across many hosts, **Velociraptor** is now the common free choice. **Kansa** still works and is a good learning tool, but its repository has seen little change in recent years (its latest commits date from 2022), and it was written for much older PowerShell versions — test it before relying on it.
    - **Node-RED 5.0** was released in June 2026 (redesigned editor with a dark theme, more TLS options); it needs Node.js 22.9 or later, and its Docker images are based on Node.js 24, so very old Raspberry Pi hardware is no longer supported.
    - **AI agents now do much of the enrichment summarising.** Rather than a wall of module output, many platforms produce a short narrative ("IP matches a known campaign; second host contacted it yesterday") with links to the raw results. Keep the raw results attached: the summary can be wrong.
    - **TheHive's free licence is non-commercial.** The observable/analyzer model is unchanged and Cortex is still open source, but check the licence before using TheHive in a production SOC.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't hard-code API keys in scripts, flows or playbooks**, and don't run automation under a standing domain-admin account. Use a secrets store or environment variables, and scope every service account to only the actions it performs.
    - **Don't leave PowerShell remoting open to everyone** just so collection works. Restrict WinRM to collection hosts and accounts, prefer HTTPS (5986) or Kerberos, and log it — the same channel is a favourite lateral-movement path (T1021.006).
    - **Don't let an automated block go in without a person, case and reason attached** — the block list becomes unmaintainable within a year.
    - **Don't auto-remove deny-list entries because of false positives.** Count them and raise a task; a human decides.
    - **Don't expose Node-RED or any automation editor to the internet without authentication.** It is a code-execution surface.

## Practice questions { #quiz }

### Question 1

An analyst says enrichment "only saves a few clicks" and isn't worth automating. Using the IDS example on this page, give two reasons enrichment is worth more than the clicks it saves.

??? success "Answer and explanation"
    First, **time at scale**: nine lookups at about six minutes per alert, times 35 alerts a day, is 210 analyst-minutes a day — more than three hours — returned to judgement work. Second, **it finds things people wouldn't think to look for**: the automatic SIEM search revealed a second host (`wks-hr-012`) that had contacted the same IP the day before. A busy analyst checking reputation by hand often stops at "IP is bad" and never asks who else talked to it. Enrichment also makes triage **consistent** (every alert gets the same checks, regardless of who is on shift or how tired they are) and puts structured results into the case where metrics and later searches can use them.

### Question 2

Your SOC has been given permission to push domain and IP blocks directly through SOAR. List the controls you'd put in place so that, three years from now, the block list is still accurate and the permission hasn't been taken away.

??? success "Answer and explanation"
    **Four-eyes approval** before each push (analyst plus a second analyst or shift lead). **Guard checks** in the playbook (valid public value, not our own, not on a critical allowlist, rate limit/circuit breaker). **Traceability**: every block record holds the requester, approver, case number and timestamp. **A written reason** entered at the time. **Expiry** dates (shorter for IPs, which are reused) and a **regular review** of active blocks. A **ledger** the help desk can search when users report a blocked site, and a documented **undo** path. Optionally, a monthly report to the business of how many blocks were made and how many were reversed as mistakes — evidence that keeps the trust that granted the permission.

### Question 3

An EDR alert fires on a laptop. Which collections would you orchestrate automatically, which would you hold for approval, and what will the collection itself leave in the laptop's logs?

??? success "Answer and explanation"
    **Automatic** (read-only, low disturbance, volatile): network connections, DNS cache, running processes and services with command lines, autoruns/persistence locations, the detected file sample and its hash, recent relevant event logs. Collect them in roughly order of volatility (connections and DNS cache first). **Hold for approval or limit**: a full memory image on a busy production server (size and performance), and anything that **changes** the host — isolation, killing processes, deleting files — which are response actions, not collection. **Footprint**: a network logon (**4624** type 3) by the collection account, process creation (**4688**/Sysmon 1) of `wsmprovhost.exe` if PowerShell remoting is used, PowerShell **4104** script-block events containing the module code, and WinRM operational events such as **91**; with an EDR live-response feature, the EDR's own audit log instead. Use a dedicated, documented collection account so these events can be told apart from an attacker's lateral movement (T1021.006).

## Related { #related }

- [Automation, Orchestration and SOAR](automation-vs-orchestration-soar.md) — the previous page: definitions, the three questions, a playbook walkthrough and platform selection
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — what enrichment adds and where
- [Researching Safely — Passive Sources and Common OPSEC Failures](../analysis-opsec/passive-osint-failures.md) — the OPSEC side of lookups and submissions
- [Choosing a Response](../intrusion-response/choosing-response.md) — when to block, and searching before blocking
- [Login Events](../important-events/logins.md) — 4624 logon types and related events
- [Pareto Tuning and Fast Lanes](../alert-tuning/pareto-fast-lanes.md) — choosing automation by minutes × volume
- [Blue Team playbooks and investigations](../../../blueteam/index.md)
