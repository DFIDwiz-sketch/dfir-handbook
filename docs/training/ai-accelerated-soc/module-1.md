---
title: "Module 1: The AI Threat Landscape and an Accelerated Kill Chain"
tags:
  - training
  - blue-team
  - soc
  - ai
  - ja3
---

# Module 1. The AI Threat Landscape and an Accelerated Kill Chain: Responding to Autonomous Recon and Rapid Weaponisation { #ai-threat-landscape }

**Duration:** 60 minutes (40 theory + 20 lab) · the extension lab (Lab 1-B) is for homework or an advanced session

| Item | Detail |
|---|---|
| Audience | Security beginners to junior SOC analysts |
| MITRE ATT&CK | `TA0043 (Reconnaissance)`, `T1595.002 (Vulnerability Scanning)`, `T1190 (Exploit Public-Facing Application)` |
| Course overview | [SOC Defence Against AI-Accelerated Attacks](index.md) |

## 0. Before you start { #before-you-start }

### 0.1. What you'll be able to do after this lesson { #learning-goals }

1. Explain how AI has changed the speed of attacks, and why "patch fast" has become the most important defence.
2. Explain **N-day vulnerabilities**, **patch diffing** and **low-and-slow distributed scanning** in your own words.
3. Understand why a mismatch between the **User-Agent** and the **TLS fingerprint (JA3/JA4)** is suspicious.
4. Pick out which fields in a sample log matter for detection.
5. See for yourself, in a local lab, how traffic from a normal browser differs from an automated script.

### 0.2. Handy to know (but fine if you don't) { #prerequisites }

| Concept | In one line |
|---|---|
| IP address | A computer's "street address" on the internet |
| Port | The "room number" inside that address. Web traffic usually uses 80 (HTTP) and 443 (HTTPS) |
| HTTP request/response | The browser asks "can I have this page?", and the server answers "here you go (200)" or "doesn't exist (404)" |
| Log | A system's "diary": who asked for what, and when |
| SIEM | A system that pulls logs from many devices into one place for searching and analysis (e.g. Splunk) |

You'll meet a lot of new terms. They're all collected in [Appendix A. Glossary](#glossary) at the end — flip there whenever you get stuck.

## 1. Introduction: why is "AI hacking" a game changer right now? { #intro }

### 1.1. An analogy: the lone locksmith vs a swarm of autonomous drones { #drone-analogy }

Cyber attacks used to look like a **manual break-in**: a skilled burglar (the hacker) circling a building for days, checking windows one by one. There was only so much ground one burglar could cover in a day.

AI-era attacks are more like launching a **swarm of thousands of autonomous drones**.

- The drones read the building plans (public source code, API docs) almost instantly.
- They cut a master key on the spot for a newly discovered lock flaw (an N-day vulnerability).
- Each drone moves slowly to stay off the guards' (security tools') radar, but together they hit everywhere at once.

The key point isn't so much "the burglar got smarter" as **"the burglar never gets tired and can be in thousands of places at once"**. The techniques aren't necessarily new — what's changed is **speed and scale**.

### 1.2. First, a concept: what's the kill chain? { #kill-chain }

The **Cyber Kill Chain** is a model that lays out, in order, the stages an attack usually goes through (proposed by Lockheed Martin).

| Stage | Name | In plain terms | How AI affects it |
|---|---|---|---|
| 1 | Reconnaissance | Case the target | Much faster (focus of this lesson) |
| 2 | Weaponisation | Build the attack tool | Much faster (focus of this lesson) |
| 3 | Delivery | Send the attack tool | Phishing reads more naturally |
| 4 | Exploitation | Actually hit the vulnerability | Mass attempts through automation |
| 5 | Installation | Plant malware | |
| 6 | Command and control (C2) | Set up a remote-control channel | |
| 7 | Actions on objectives | Steal data, take services down, etc. | |

An **"accelerated kill chain"** means the time stages 1–2 (recon and weaponisation) used to take is shrinking sharply thanks to AI. There's good news for defenders too: **break any single link** and the attack fails. This lesson focuses on **catching reconnaissance early**, at the very front of the chain.

!!! info "How MITRE ATT&CK fits in"
    If the kill chain is the big picture, MITRE ATT&CK is a numbered dictionary of the specific techniques attackers use at each stage. For example, `T1595.002` is the ID for "Vulnerability Scanning". SOCs tag detection rules with these IDs to track which techniques they can actually detect.

### 1.3. N-day vs 0-day { #n-day-vs-0-day }

| Type | Meaning | Analogy |
|---|---|---|
| **0-day** | A flaw the vendor doesn't know about yet, with no patch | A secret back door nobody knows exists |
| **N-day** | A flaw that's been disclosed and patched, but some systems still haven't applied the patch | A car with a recall notice that hasn't been taken in for repair |

Plenty of people think "hacking = 0-days", but many big incidents actually come from **N-days** — places where a fix existed but hadn't been applied. AI is dangerous precisely because it shrinks **the gap between "patch released" and "real attack"**.

### 1.4. Recent trends: the collapse of Time-to-Exploit { #time-to-exploit }

**Time-to-Exploit (TTE)** is the time between a vulnerability being disclosed and attackers having working exploit code.

![Before, it took days to weeks from patch release to a working exploit, so defenders had a wide window to patch. Now it's hours to days, so that window is much narrower. ASD's December 2026 Information Security Manual says to mitigate within one hour and remediate within 24 hours once exploitation is detected.](figures/time-to-exploit.svg)

The Australian Signals Directorate (ASD) has advised for years that once a vulnerability in an internet-facing service is public, malicious code can appear **within 48 hours, sometimes within 24** ([ASD patching guidance](https://www.cyber.gov.au/sites/default/files/2026-10/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf)). Then, on 3 December 2026, ASD's ACSC published an advisory warning that **AI-enabled attack tools are being used against Australian organisations, often faster than those organisations can detect or respond**. The Information Security Manual (ISM) update released the same day redefined patching deadlines in hours. The headline change: if exploitation is detected, **apply a temporary mitigation within one hour** (see section 3.1).

#### Case study: NemesIIS — found by AI, exploited within hours { #nemesiis }

**NemesIIS** (CVE-2026-142748) — a play on "Nemesis" and "IIS" — is a **code injection** flaw in the way classic ASP.NET (.NET Framework) compiles pages at run time. It lets an unauthenticated attacker run code on an IIS server with **a single HTTP request** (CVSS 9.8). A default IIS install with ASP.NET switched on is enough, and products such as Exchange OWA, RD Web Access and WSUS are exposed too. Modern ASP.NET Core isn't affected.

| Date (December 2026) | What happened |
|---|---|
| 2nd | Searchlight Cyber reports it to Microsoft together with OpenAI. It was **found with AI tools**, and security researcher Kevin Beaumont called it "the first real and impactful AI-assisted" vulnerability |
| 8th | Microsoft ships .NET Framework security updates and publishes the flaw |
| 9th | Exploitation in the wild begins **within hours** of disclosure. US CISA adds it to its Known Exploited Vulnerabilities (KEV) catalogue, and the ACSC alerts Australian organisations |
| 9th–10th | Bitdefender: AI agent frameworks joined the attacks within hours, with suspected agentic activity at about one in seven victim organisations it analysed. Huntress: exploitation seen on about 3,200 servers across roughly 2,900 organisations |

This one case shows the whole trend the course warns about: **AI brings vulnerability discovery forward, disclosure-to-exploitation shrinks to hours, and the attacks themselves are automated by AI agents.** It also shows why the "temporary mitigation within one hour" baseline in section 3.1 exists. The response: install the update and **reboot**, patch internet-facing IIS first, and — because patching doesn't remove an attacker who's already in — go back through the logs. The traces left on a server after exploitation are covered in [Module 3](module-3.md#nemesiis-lineage).

!!! warning "Note for instructors: don't present NemesIIS as the cause of any specific breach"
    Bitdefender told Guardian Australia it had high confidence that **some** recent Australian attacks exploited NemesIIS using AI tools, and estimated that 31% of attacks on Australian businesses are now AI-driven. But the same reporting said it wasn't clear whether any of the breaches disclosed that week used this flaw. The timeline doesn't fit either: Woolworths disclosed its first breach on 4 December, before NemesIIS was published on 8 December.

#### Recent Australian cases (public reporting as of 11 Dec 2026) { #australian-cases }

| Organisation | What happened |
|---|---|
| **Woolworths** | On 4 December, disclosed a breach of a database holding about 14 million member and customer records. Hit by a second attack within a week, and shut down online shopping from 8 December ([Al Jazeera](https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount)) |
| **Australia Post** | Detected on 4 December, disclosed on 8 December. Data on about 5 million customers (names, addresses, contact details, including delivery instructions) and about 335,000 current and former staff (including salary details) was taken. Customer data was accessed **through a third-party supplier** ([ABC](https://www.abc.net.au/news/2026-12-08/australia-post-hack-exposes-data-of-5-million-australians/107477284), [BleepingComputer](https://www.bleepingcomputer.com/news/security/australia-post-discloses-data-breach-affecting-5-million-customers/)) |
| **Megaport** | Entered a trading halt on 8 December. Its 9 December ASX announcement said 20 servers at its AI compute subsidiary Latitude.sh had been accessed, five of them compromised. Its core network wasn't affected ([Reuters via WHTC](https://whtc.com/2026/12/08/australias-megaport-says-20-servers-accessed-in-cybersecurity-incident/)) |
| Others | Dan Murphy's, Coles, Monash IVF, Flight Centre and others also disclosed incidents around the same time |

The government's response was unusually blunt. Home Affairs Minister Tony Burke said attackers were using AI tools to find and exploit vulnerabilities far beyond what they could before, and that businesses should expect to keep being attacked "at a rate of knots". ([Yahoo News](https://www.yahoo.com/news/world/articles/australia-warns-era-cyberattacks-11-063913567.html))

**Watch the supply chain.** Australia Post was breached through a third-party supplier, and Megaport through infrastructure at a subsidiary it had acquired. ASD's 3 December advisory also describes an Australian case where an attacker used an AI tool to **first compromise separate third-party services the target relied on (a hosted learning platform, web hosting)** to find a way in. That's why the OSINT recon in 2.2 and the attack surface management in 3.1 have to cover **suppliers and subsidiaries**, not just your own servers.

!!! warning "Note for instructors: don't state 'it was AI' as fact"
    The government and ASD have warned about AI-enabled attacks in general, but none of the breached companies has itself attributed its incident to AI. Former ASD director-general Rachel Noble also pointed out that no forensic detail confirming AI involvement had come from Woolworths. In class, keep the two apart: "official warnings that AI is increasing the speed and scale of attacks" versus "**the causes of individual incidents are still under investigation**". These investigations are ongoing, so check for updates right before you teach.

### 1.5. The core challenge for blue teams { #blue-team-challenge }

Defenders can no longer get by on **"blocking known-bad IPs"** alone, because attackers rotate through hundreds of them. Instead, we need to spot them early by **how they behave** and **what tool they connected with (fingerprint)**.

Put another way: a face (the IP) can be swapped with a mask, but a **gait (behaviour pattern)** and **fingerprints (TLS fingerprint)** are much harder to change.

!!! abstract "Key takeaway"
    AI has made attacks **faster and bigger** more than it's made them *new* — so defenders need to watch behaviour and fingerprints, not IPs.

## 2. Anatomy of the attack: how is AI changing recon and initial access? { #attack-strategy }

!!! note
    This section explains concepts so defenders understand how the adversary operates. It doesn't teach how to carry out attacks.

### 2.1. Rapid weaponisation of N-day vulnerabilities (Automated Patch Diffing) { #patch-diffing }

#### What is patch diffing? { #what-is-patch-diffing }

When a vendor ships a security patch, both the **"before" code** and the **"after" code** now exist. Put them side by side and look at **what changed (the diff)**, and you can work backwards to **where the weakness was**. Here's a very simplified example.

```python
# Before patch (vulnerable)
def get_file(filename):
    return open("/var/www/files/" + filename).read()

# After patch (fixed)
def get_file(filename):
    if ".." in filename or filename.startswith("/"):   # ← newly added check
        raise ValueError("Path not allowed")
    return open("/var/www/files/" + filename).read()
```

That one new line tells you "before, you could use `..` to climb out into parent folders (a path traversal flaw)". Finding differences like this across thousands of lines used to take a skilled analyst a long time; LLMs can cut that down dramatically.

#### How an AI agent automates the process { #automation-flow }

1. **Patch monitoring:** the agent watches security advisories and GitHub commits from major vendors (VPNs, firewalls, web servers, CMSs, etc.) in real time.
2. **Diff analysis:** it feeds the before-and-after code to an LLM to work out which input wasn't being validated (e.g. SQL injection, authentication bypass, remote code execution).
3. **Automated PoC generation and testing:** the AI writes test exploit code, checks it works in its own test environment (a Docker container, say), and then puts it to use.

#### Lessons for defenders { #defender-lessons }

- The moment a patch is published, **the attacker has the answer sheet too**.
- So "let's patch this weekend" is a much riskier call than it used to be.
- **Devices directly exposed to the internet** — VPNs, firewalls, remote access gateways — get targeted first.

### 2.2. Autonomous context-aware reconnaissance { #context-aware-recon }

| | Traditional scanners (Nmap, Masscan, etc.) | AI recon agent |
|---|---|---|
| Analogy | Ringing every doorbell in the street 100 times a second | Researching who lives in a house first, then quietly checking one back door |
| Speed | Very fast and noisy | Deliberately slow and quiet |
| Targets | Indiscriminate (every port, every path) | Tailored (only the likeliest openings) |
| How hard to detect | Easy (WAF/IPS catches it straight away) | Hard (looks like a normal user) |

#### ① Combining open-source intelligence (OSINT) { #osint }

**OSINT** means collecting and analysing information anyone can see. An AI agent combines things like:

- **GitHub repos:** config files uploaded by mistake, internal API addresses
- **Job ads:** "Experience with Spring Boot 2.x and Jenkins preferred" → reveals what software the company runs
- **Public API docs:** a map of which endpoints exist

It then uses all this to precisely target **the specific endpoints most likely to give way**.

!!! tip "Defensive tip"
    Read your organisation's job ads, GitHub and tech blog **through an attacker's eyes**. Tidying up version numbers or internal system names you don't need to publish is a defence in itself.

#### ② Low-and-slow distributed scanning { #low-and-slow }

Many security tools use **threshold rules** such as "block an IP that sends more than 60 requests a minute". AI agents get around this with simple maths.

![A traditional scan sends 6,000 requests a minute from one IP, blows past the 60-per-IP threshold and is blocked straight away. A low-and-slow distributed scan uses 300 IPs at 2 requests a minute each, stays under the threshold and gets through — yet the total is still 600 requests a minute.](figures/distributed-scan.svg)

Overall it's knocking 600 times a minute, but **look at any single IP** and it seems like an ordinary visitor. That's why detection that "counts per IP" misses it. The fix is to **group by something other than IP (such as the TLS fingerprint)** — and that's the heart of section 3.

!!! abstract "Key takeaway"
    Attackers use patches as an answer sheet and split themselves across many IPs to pass as ordinary visitors.

## 3. Blue team / SOC defence and detection { #defence }

### 3.1. Preventive controls { #preventive-controls }

#### ① Attack Surface Management (ASM) { #asm }

The **attack surface** is every point that can be attacked from outside. For a house, that's the front door, windows, garage door — even the dog flap. ASM is the work of **listing all of these without gaps and closing the ones you don't need**.

"Forgotten doors" that turn up all the time:

- Test servers developers spun up and never removed (`test.company.com.au`, `dev-api.company.com.au`)
- Old APIs that were retired but are still live (`/api/v1/...`)
- Admin ports that should never be open to the internet (RDP 3389, databases on 3306, etc.)

**An ASM checklist beginners can start with**

- [ ] List your domain's subdomains (search for your domain in a certificate transparency search service such as crt.sh)
- [ ] Confirm who owns each subdomain and whether it's still needed
- [ ] Compare the externally open ports with the reason each one needs to be open
- [ ] Do this **regularly (e.g. weekly)**, not just once

#### ② Emergency patch prioritisation (ASD baseline) { #essential-eight-patching }

The **Essential Eight** are eight core mitigation strategies ASD has recommended since 2017, and they've been the security baseline for Australian businesses and agencies. They are: application control, patch applications, configure Microsoft Office macro settings, user application hardening, restrict administrative privileges, patch operating systems, multi-factor authentication, and regular backups. The Essential Eight asked for critical vulnerabilities in internet-facing services to be patched **within 48 hours**.

!!! info "Two things that changed in 2026"
    - **ASD Essentials:** on 15 October 2026, ASD released **ASD Essentials**, the successor framework to the Essential Eight (with chapters for enterprise IT, OT and cloud). During the transition, Essential Eight obligations still apply until your regulator changes them.
    - **December 2026 ISM:** the Information Security Manual update released on 3 December rescinded 17 older patching controls and replaced them with **response timeframes measured in hours**.

**Vulnerability response timeframes in the December 2026 ISM**

| Situation | Assets | Temporary mitigation | Permanent remediation (patch) |
|---|---|---|---|
| **Exploitation against your organisation detected or strongly suspected** | Any | **1 hour** | 24 hours |
| Working exploit available | Internet-exposed | **4 hours** | 24 hours |
| Working exploit available | Other | 24 hours | 48 hours |
| No known working exploit, critical | Internet-exposed | **4 hours** | 48 hours |
| No known working exploit, critical | Other | — | 7 days |
| No known working exploit, not critical | Internet-exposed | — | 7 days |
| No known working exploit, not critical | Other | — | 2 weeks |

Where exploitation is detected or suspected, affected systems must also be **investigated for indicators of compromise (IoCs)**. (Source: [ASD ISM December 2026 changes](https://www.cyber.gov.au/sites/default/files/2026-11/ISM%20December%202026%20changes%20(December%202026).pdf); table summarised by [Streamline](https://streamline.business/ism-december-2026-patching-timeframes/))

!!! question "Why have the deadlines got so short?"
    Because, as the .NET case in 1.4 shows, exploitation is really starting within hours of a patch. The old "48-hour rule" is now the **permanent remediation** deadline for internet-exposed assets, and the new baseline is to put a **temporary mitigation in place within hours** before that.

!!! tip "What's a temporary mitigation?"
    Something that blocks the attack path even if you can't patch straight away — for example ① disable the affected feature, ② add a temporary WAF blocking rule, or ③ move external access behind a VPN. To hit one-hour and four-hour deadlines, you need to agree **in advance who applies mitigations and how they're approved**.

### 3.2. Key SOC detection points (Detection Engineering) { #detection-engineering }

Even when an AI agent spreads across IPs and slows down, **automation tools leave telltale traces in HTTP and in the TLS handshake**.

#### ① TLS fingerprint (JA3/JA4) anomaly detection { #tls-fingerprint }

**First, what's a TLS handshake?** Before a browser and server start talking over HTTPS, they exchange a greeting to agree **how they'll encrypt the conversation**. That's the **TLS handshake**, and the first message the client sends is the **Client Hello**. It includes the supported TLS version, the list of cipher suites (and their **order**), the list of extensions, the supported elliptic curves, and so on.

**The key point is that this combination differs from program to program.** Chrome sends Chrome's combination, Python `requests` sends Python's, and `curl` sends curl's — a bit like everyone having their own handshake grip and number of shakes.

**JA3** joins this combination into one line and turns it into an MD5 hash (a 32-character string): a **"TLS fingerprint"**.

![Five values are taken from the Client Hello: TLS version, cipher suites, extensions, curves and point formats. They're joined into one string with commas and hyphens, then MD5-hashed into a 32-character JA3 fingerprint.](figures/ja3-fingerprint.svg)

**Why spoofing the User-Agent gets caught**

- The **User-Agent** is a **self-introduction** inside the HTTP request: "I'm Chrome 131 running on Windows". It's **a single line of text**, so anyone can change it.
- The **TLS fingerprint**, on the other hand, is produced by the actual program (library) in use, so editing the User-Agent text doesn't change it.

![In the same request, the HTTP-layer User-Agent says "I'm Chrome 131", but the TLS-layer JA3/JA4 shows the fingerprint of python-requests. A mismatch is a detection point; combine it with behaviour to keep false positives down.](figures/ua-ja3-mismatch.svg)

It's like a name badge that says "Doctor" while the hospital's fingerprint scanner says "visitor".

**Why JA4?** From around 2023, Chrome started **shuffling the order of its TLS extensions on every connection**. That makes JA3 change every time, so a perfectly normal Chrome user can look like an "unknown fingerprint". **JA4** fixes this by **sorting** the lists before fingerprinting, and uses a human-readable format (e.g. `t13d1516h2_...`). If you're building something new, **consider JA4 first**.

!!! warning "Know the limits"
    - If an attacker uses a library that **mimics a browser's TLS fingerprint**, JA3/JA4 alone won't tell them apart.
    - Conversely, legitimate internal scripts and monitoring tools also have Python/Go fingerprints.
    - So treat the TLS fingerprint as **one signal among several, not proof on its own**. Always use it **together with** the behavioural analysis in ② below.

#### ② Correlating abnormal API/URI error rates { #error-rate }

**HTTP status code basics**

| Code | Meaning | In plain terms |
|---|---|---|
| 200 | OK | "Here it is" (success) |
| 301/302 | Redirect | "Go over there" |
| 401 | Unauthorized | "Sign in first" |
| 403 | Forbidden | "It's here, but you can't see it" |
| 404 | Not Found | "No such thing" |
| 429 | Too Many Requests | "You're coming in a bit often" (rate limit) |
| 500 | Server Error | "The server's broken" |

**Normal users vs automated recon**

- Normal users move around by **clicking links** on screen, so they rarely request non-existent (404) or forbidden (403) addresses back to back.
- Browsers also fetch **supporting files** — CSS, JavaScript, images, favicon — whenever they open a page.
- Recon tools skip the supporting files and **poke straight at sensitive paths** like `/admin`, `/.env` and `/api/v1/debug`, so 4xx errors come in clusters.

**Rule of thumb:** even if requests come from many IPs, if clients sharing **the same JA3/JA4 fingerprint** show **a high 401/403/404 rate** against admin or sensitive file paths, suspect a distributed AI scan.

!!! danger "A particularly bad sign"
    If a **200 (success)** shows up among the 4xx errors, the recon tool may have **found something**. Raise the priority immediately.

### 3.3. Telemetry and detection rule artefacts { #artifacts }

!!! note "A practical caveat first"
    HTTPS traffic is encrypted, so a Zeek sensor watching packets in the middle of the network **can see the TLS fingerprint (`ssl.log`) but not the URL, User-Agent or status code inside (`http.log`)**. To see both, you need something like ① collection behind the point where TLS is decrypted (reverse proxy, load balancer, WAF), or ② WAF/CDN logs that record the TLS fingerprint alongside HTTP details. The example below **assumes that enrichment is already in place**.

#### ① Mock log sample (Zeek `http.log` + `ssl.log` joined, JSON) { #log-sample }

A Python-based automation agent, with its `User-Agent` spoofed as a current Chrome, probes a sensitive API path and triggers a `403`.

```json
{
  "ts": "2026-12-10T14:22:05.112Z",
  "uid": "C8xK9p2L1mN4qR7t",
  "id.orig_h": "185.220.101.44",
  "id.resp_h": "10.0.10.25",
  "id.resp_p": 443,
  "method": "GET",
  "host": "api.target-corp.com.au",
  "uri": "/api/v2/internal/config.json",
  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "status_code": 403,
  "ja3": "b32309a26951912be7dba376398abc3b",
  "ja3_known_client": "python-requests"
}
```

**How to read each field**

| Field | Meaning | What stands out here |
|---|---|---|
| `ts` | Event time (UTC) | Add 10/11 hours for Sydney time |
| `uid` | Unique ID Zeek assigns to each connection | **The key that joins** `http.log` and `ssl.log` |
| `id.orig_h` | Source IP (the requester) | A range often reported as Tor exit nodes → check its reputation |
| `id.resp_h` / `id.resp_p` | Destination IP / port | Internal server 10.0.10.25 on 443 (HTTPS) |
| `host` | Domain being requested | Public-facing API server |
| `uri` | Path requested | `/internal/config.json` — **internal by name**; no outsider should know it |
| `user_agent` | Self-introduction | Claims to be Chrome |
| `status_code` | Server response | 403 — exists but blocked (leaks that the path is real) |
| `ja3` | TLS fingerprint | Python-family fingerprint |
| `ja3_known_client` | Result of matching the fingerprint against a known list | **Doesn't match the User-Agent (Chrome)** ← the key evidence |

!!! example "An analyst's train of thought"
    "Says it's Chrome, but the fingerprint is Python → it went straight for an internal config file → 403 means the file exists → were there other requests with the same fingerprint?"

#### ② Splunk SPL detection query { #spl-query }

This query aggregates by **JA3 hash** rather than single IP, to catch distributed AI scanning.

!!! info "Fixes to the original query"
    The original grouped `by uid, host`, but `ssl.log` events have no `host` field, so HTTP and SSL events ended up in different groups and almost nothing matched. Adding up per-connection (uid) IP counts with `sum` also double-counted the same IPs. The version below fixes both.

```spl
index=zeek (sourcetype=zeek:http OR sourcetype=zeek:ssl) earliest=-1h
| eventstats values(ja3) as conn_ja3 by uid
| search sourcetype=zeek:http
| where isnotnull(conn_ja3)
| where match(user_agent, "Chrome/|Edg/|Firefox/|Safari/")
| lookup automation_ja3_list ja3 as conn_ja3 OUTPUT client_name
| where isnotnull(client_name)
| eval is_4xx = if(status_code>=400 AND status_code<500, 1, 0)
| stats count as total_requests, sum(is_4xx) as total_4xx, dc(id.orig_h) as src_ip_count, values(client_name) as client, values(uri) as sample_uris by conn_ja3, host
| eval error_ratio = round((total_4xx / total_requests) * 100, 2)
| where error_ratio > 60 AND total_requests > 15
| sort - error_ratio
| table host, conn_ja3, client, src_ip_count, total_requests, total_4xx, error_ratio, sample_uris
```

**Line by line**

| Line | What it does |
|---|---|
| 1 | Pull Zeek HTTP and SSL logs from the last hour. |
| 2 | Copy the JA3 from SSL events onto HTTP events in the same connection (uid). (The key step that joins the two logs.) |
| 3 | Now that JA3 is attached, keep only the HTTP events. |
| 4 | Drop connections with no JA3 (plain HTTP, etc.). |
| 5 | Keep only requests whose User-Agent claims to be a browser. |
| 6 | Match against the team's **list of automation-tool JA3s** (a CSV lookup) and attach the tool name. |
| 7 | Keep only fingerprints on that list → what's left is "claims to be a browser, fingerprint says automation tool". |
| 8 | Mark 4xx as 1, anything else as 0. |
| 9 | Group by **JA3 + target host** and count total requests, 4xx responses and distinct source IPs. |
| 10 | Work out the 4xx rate (%). |
| 11 | Alert only on an error rate above 60% with more than 15 requests. |
| 12–13 | Sort by error rate, highest first, and show a table. |

!!! tip "Why use a lookup table?"
    Hard-coding hashes into the query means editing the query every time a new tool appears. Keep a separate file such as `automation_ja3_list.csv` (columns: `ja3`, `client_name`) and you only update the list, not the query.

!!! tip "Why `src_ip_count` matters"
    A high value (say 50+) is strong evidence that **the same tool came in spread across many IPs** — a **distributed scan**. It's a number per-IP thresholds can never show you.

#### ③ Sigma rule (YAML) — for any SIEM { #sigma-rule }

**Sigma** is a standard for writing detection rules in a common format (YAML) that isn't tied to one SIEM. Write a rule once and converters turn it into Splunk, Elastic, Microsoft Sentinel and other queries — think of it as **a common language for detection rules**.

!!! info "Fixes to the original rule"
    In Sigma's `proxy` log category, the standard field names are `c-useragent` (User-Agent), `sc-status` (status code) and `cs-host` (host). The original's `user_agent` and `status_code` have been changed to the standard names, and the date now uses the current `YYYY-MM-DD` format. `ja3` isn't a standard field, so you'll need to map it for your environment.

```yaml
title: Potential Automated AI Recon via User-Agent and TLS JA3 Mismatch
id: 7a9f3c1e-4b2d-4e8a-9c5f-1d2e3f4a5b6c
status: experimental
description: |
    Detects HTTP requests that claim to be a mainstream browser in the User-Agent
    while presenting a TLS JA3 fingerprint of a scripting library, combined with
    4xx client error responses. Requires logs enriched with the JA3 field.
references:
    - https://github.com/salesforce/ja3
    - https://github.com/FoxIO-LLC/ja4
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.reconnaissance
    - attack.t1595.002
logsource:
    category: proxy
    # Note: 'ja3' is not a standard proxy field.
    # Requires a TLS-terminating reverse proxy/WAF that logs JA3,
    # or Zeek http.log + ssl.log joined on uid.
detection:
    selection_browser_ua:
        c-useragent|contains:
            - 'Chrome/'
            - 'Edg/'
    selection_automation_ja3:
        ja3:
            - 'b32309a26951912be7dba376398abc3b' # course example: Python requests family
            - 'e7d705a3286e19ea42f587b344ee6865' # course example: Go net/http family
    selection_client_error:
        sc-status:
            - 401
            - 403
            - 404
    condition: all of selection_*
falsepositives:
    - Legitimate internal monitoring scripts or synthetic uptime checkers
    - Authorized vulnerability scanners (e.g., Qualys, Tenable)
level: medium
```

**How to read the structure**

| Key | Meaning |
|---|---|
| `title` / `description` | What the rule detects |
| `id` | The rule's unique ID (UUID), for version tracking |
| `status: experimental` | Still being validated → test thoroughly before production |
| `logsource` | Which kind of log it applies to |
| `detection` | The conditions; each `selection_*` is a group of conditions |
| `condition: all of selection_*` | Alerts only when **all three** match (browser UA + automation JA3 + 4xx) |
| `falsepositives` | Legitimate activity that might trigger it (tuning hints) |
| `level` | Severity |

!!! warning "A word on the hash values"
    The JA3 values above are **course examples**. Real JA3s for Python `requests` or Go clients **vary with the Python/OpenSSL/Go version**. In production, replace them with values you've collected in your own environment (see [Lab 1-B](#lab-1b)) or with trusted threat intelligence.

**Going further: counting with a Sigma correlation rule.** The basic rule above looks at **one request at a time**. What we really want to catch is errors happening **many times** under the same fingerprint. A Sigma 2.0 **correlation rule** can express that kind of aggregation.

```yaml
title: Repeated Browser-UA / Automation-JA3 Mismatch Errors per Host
correlation:
    type: event_count
    rules:
        - 7a9f3c1e-4b2d-4e8a-9c5f-1d2e3f4a5b6c
    group-by:
        - ja3
        - cs-host
    timespan: 1h
    condition:
        gte: 15
level: high
```

→ "If the rule above fires 15 or more times within an hour for the same JA3 + host, raise a high-severity alert."

#### ④ False positive tuning tips { #fp-tuning }

A **false positive** is legitimate activity wrongly flagged as an attack. Too many and analysts start tuning alerts out (alert fatigue) — and then miss the real thing.

- **Excluding internal health checks and monitoring bots:** a Python service-check script written by your DevOps team can trip this rule. Exclude it using **both** the monitoring server's **fixed IP range** and a **dedicated custom header** (e.g. `X-Internal-HealthCheck`). Excluding on the header alone lets an attacker copy the header.
- **Filtering search engine crawlers:** verify Googlebot, Bingbot and the like with a **reverse DNS (rDNS) lookup** before excluding them. Don't trust a User-Agent just because it says "Googlebot" — that's also a line of text anyone can fake.
- **Authorised vulnerability scanners:** for scanners your organisation contracts (Qualys, Tenable, etc.), get the **scan schedule and source IPs** in advance and add them to the exclusion list.

**A tuning workflow for beginners**

1. Run the rule in **log-only mode (no alerts)** for one to two weeks.
2. Sort the hits into "genuinely suspicious / internal legitimate / external legitimate".
3. Exclude the legitimate ones using **the narrowest conditions possible**. (e.g. "exclude anything Python" ❌ → "exclude only the monitoring server IP + dedicated header + specific path" ✅)
4. **Document** why and when each exclusion was added, and review them regularly so an exclusion never becomes an attacker's way in.

### 3.4. When the alert fires: a triage checklist { #triage }

| Step | What to check | Why |
|---|---|---|
| 1 | Reputation of the source IPs (AbuseIPDB, VirusTotal, Tor exit node lists, etc.) | Are they already known to be malicious? |
| 2 | Is the JA3/JA4 on your internal asset and tool list? | If it's an internal script, it's a false positive |
| 3 | Review the requested paths (`sample_uris`) | Mostly sensitive paths → recon is more likely |
| 4 | Are there **2xx (successes)** among the 4xx? | If so, something may be exposed → **escalate immediately** |
| 5 | Is the same fingerprint hitting **other hosts** too? | Check whether it's sweeping the whole organisation |
| 6 | Recommend action: block or challenge (CAPTCHA) the fingerprint at the WAF, and ask for the exposed paths to be reviewed | Break the kill chain at the recon stage |
| 7 | Record the evidence (queries, screenshots, time range) in the ticket and escalate to a senior analyst | So the next analyst can pick it up |

!!! abstract "Key takeaway"
    First priority is shrinking exposure (ASM) and blocking and fixing fast (mitigate within hours, then patch). After that, catch connections that **"say they're a browser but shake hands like a script"** by combining fingerprint and behaviour.

## 4. Lab guide (Lab 1): comparing normal traffic with automated recon fingerprints { #lab-1 }

!!! danger "Warning"
    Run every lab **only in your own local virtual environment (localhost / an isolated Docker network)**, never against the internet. Sending scans to systems you're not authorised to test can be illegal.

**Lab goal:** Start a local test web server, then use `tshark` (Wireshark's command-line version) to capture and compare traffic from ① a normal browser and ② a Python automated recon script with a spoofed User-Agent (a harmless simulation).

### What you need { #lab-prereqs }

| Tool | Purpose | Check it's installed |
|---|---|---|
| Docker | Run the test web server | `docker --version` |
| tshark (Wireshark) | Packet capture | `tshark --version` |
| Python 3 + requests | Recon simulation | `python3 -c "import requests; print(requests.__version__)"` |
| Web browser | Generate normal traffic | — |

```bash
# Ubuntu/Debian example
sudo apt install -y tshark
pip install requests
```

| OS | Loopback interface name |
|---|---|
| Linux | `lo` |
| macOS | `lo0` |
| Windows | Run the lab inside WSL2 (Ubuntu) |

!!! info "What's loopback?"
    A virtual path for traffic your computer sends to itself. Every request to `127.0.0.1` (= localhost) goes through it.

### Step 1: start a local test web server (Docker) { #lab-step-1 }

```bash
docker run -d --name lab1-web -p 8080:80 nginx:alpine
```

- `-d`: run in the background
- `--name lab1-web`: name the container (used when removing it later)
- `-p 8080:80`: map port 8080 on your machine to port 80 in the container

**Check:** open `http://localhost:8080` in a browser. If you see "Welcome to nginx!", you're set.

### Step 2: start capturing (in a separate terminal) { #lab-step-2 }

Open a **new terminal** and watch HTTP requests and response codes on the loopback interface in real time. (On macOS use `-i lo0`.)

```bash
tshark -i lo -f "tcp port 8080" -Y "http" -T fields -e ip.src -e http.request.method -e http.request.uri -e http.user_agent -e http.response.code
```

| Option | Meaning |
|---|---|
| `-i lo` | Capture on the loopback interface |
| `-f "tcp port 8080"` | **Capture filter**: collect only port 8080 traffic |
| `-Y "http"` | **Display filter**: show only HTTP messages |
| `-T fields -e ...` | Print only the columns you want (source IP, method, path, User-Agent, response code) |

If you get "permission denied", run it with `sudo tshark ...` or add your user to the `wireshark` group.

### Step 3-A: generate normal browser traffic { #lab-step-3a }

Hard-refresh `http://localhost:8080` in your browser (++ctrl+shift+r++ / ++cmd+shift+r++). You should see something like this in tshark:

```text
127.0.0.1   GET   /              Mozilla/5.0 ... Chrome/1xx.0.0.0 ...
127.0.0.1                                                              200
127.0.0.1   GET   /favicon.ico   Mozilla/5.0 ... Chrome/1xx.0.0.0 ...
127.0.0.1                                                              404
```

**What to notice:** when it opens the page, the browser **automatically requests `/favicon.ico` (the tab icon) as well**. On a real site, CSS, JS and image requests would follow too. That's what a natural "person visiting in a browser" looks like.

### Step 3-B: run the harmless automated recon simulation { #lab-step-3b }

Save the code below as `recon_sim.py` and run it. It pretends to be Chrome and probes sensitive paths that don't exist. **Keep the target as your own machine (127.0.0.1) only.**

```python
import requests
import time

# Lab target: your own machine (localhost) only!
target = "http://127.0.0.1:8080"

# Spoofed browser header (only the self-description text says Chrome)
headers = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"
}

# Sensitive paths attackers commonly probe
paths = ["/", "/admin", "/.env", "/api/v1/users", "/backup.zip", "/config.json"]

print("[*] Starting automated recon simulation...")
for path in paths:
    resp = requests.get(f"{target}{path}", headers=headers, timeout=5)
    print(f"Path: {path:<15} | Status: {resp.status_code}")
    time.sleep(0.5)  # mimic a slow scan (0.5 s between requests)
```

```bash
python3 recon_sim.py
```

| Path | What attackers are after |
|---|---|
| `/admin` | Admin login page |
| `/.env` | Environment config uploaded by mistake (often contains database passwords, API keys, etc.) |
| `/api/v1/users` | An old API that returns a user list without authentication |
| `/backup.zip` | A backup file left lying around on the server |
| `/config.json` | A config file |

### Step 4: expected output and what to look for { #lab-step-4 }

```text
127.0.0.1   GET   /             Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          200
127.0.0.1   GET   /admin        Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          404
127.0.0.1   GET   /.env         Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          404
...
```

Requests and responses appear on separate lines because tshark prints one line per packet. The request line has an empty response-code column, and the response line has empty method and path columns.

**Normal vs automated (fill this in yourself)**

| What you observe | Normal browser (3-A) | Recon script (3-B) |
|---|---|---|
| User-Agent | Chrome | Chrome (spoofed) |
| Supporting resources (favicon, CSS, etc.) | Yes | **No** |
| Request timing | Irregular (a person clicking) | **A steady 0.5 s** |
| Kind of paths requested | Linked from the page | **Mostly sensitive paths** |
| 4xx rate | Low | **High (5 of 6)** |

**Check your analysis:** going by the `User-Agent` alone, both are Chrome. But the behaviour gives it away: the recon script requests no supporting resources, runs at a steady interval, calls only sensitive paths directly, and triggers a run of `404`s. This lab uses plain HTTP so there's no TLS fingerprint to see, but over HTTPS you'd also have a **JA3/JA4 mismatch** as evidence. Seeing that for yourself is what Lab 1-B is for.

### Step 5: clean up { #lab-step-5 }

```bash
docker rm -f lab1-web
```

Stop tshark with ++ctrl+c++.

### Lab 1-B (advanced / homework): comparing TLS fingerprints over HTTPS { #lab-1b }

**Goal:** see for yourself that even with the same User-Agent, a browser, `curl` and Python have **different TLS fingerprints**. This is exactly the "collect hash values in your own environment" step from section 3.3.

!!! note "Recommended setup"
    Wireshark/tshark **4.2 or later** (for the JA4 field). Older versions may only show JA3.

**① Create a test certificate and start an HTTPS server**

```bash
mkdir -p ~/lab1-tls && cd ~/lab1-tls
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 1 -subj "/CN=localhost"
openssl s_server -accept 8443 -cert cert.pem -key key.pem -www
```

The `-www` option starts a test HTTPS server that returns a simple status page.

**② In another terminal, capture only Client Hello messages** (on macOS use `-i lo0`)

```bash
tshark -i lo -f "tcp port 8443" -Y "tls.handshake.type == 1" -T fields -e frame.time_relative -e tls.handshake.ja3 -e tls.handshake.ja4
```

`tls.handshake.type == 1` means "Client Hello messages only".

**③ Connect two or three times with each of the three clients**

```bash
# (1) Browser: open https://localhost:8443 → accept the certificate warning (Advanced → Proceed)

# (2) curl (User-Agent spoofed as Chrome)
curl -sk -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" https://localhost:8443/ -o /dev/null

# (3) Python requests (User-Agent spoofed as Chrome)
python3 -c "import requests, urllib3; urllib3.disable_warnings(); requests.get('https://localhost:8443/', headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36'}, verify=False)"
```

`-k` and `verify=False` are lab-only options that trust the certificate you just made. Never use them on real services.

**④ Record your results**

| Client | JA3 (same on every connection?) | JA4 (same on every connection?) |
|---|---|---|
| Browser (Chrome/Edge) | | |
| curl | | |
| Python requests | | |

**What you're likely to see**

- All three claim to be Chrome in the User-Agent, but **curl's and Python's fingerprints differ from the browser's**.
- Chrome/Edge will most likely show **a different JA3 each time but the same JA4** — first-hand proof of the extension shuffling and the reason JA4 exists (section 3.2).
- curl and Python give **the same value every time** for a given version. Those values are the starting point for your environment's **"automation tool fingerprint list"**.

**⑤ Clean up:** press ++ctrl+c++ in the server terminal, and `rm -rf ~/lab1-tls` if you like.

### Troubleshooting { #troubleshooting }

| Symptom | Cause / fix |
|---|---|
| Nothing shows up in tshark | Check the interface name (`tshark -D` lists them); on macOS it's `lo0` |
| `permission denied` | Use `sudo`, or add yourself to the `wireshark` group and log back in |
| `port is already allocated` | Something else is using 8080 → switch to `-p 8081:80` and update the script |
| `ModuleNotFoundError: requests` | `pip install requests` |
| JA4 column is empty | Wireshark is too old → update to 4.2 or later |
| Browser hits don't appear | The browser is reusing an old connection → try again in a private window |

## 5. Wrap-up: scenario quiz { #quiz }

**Q1. Which recon approach do AI-driven attackers mainly use to get around a WAF's "requests per minute per IP" rate limit?**

- A) A SYN flood of 10,000 packets a second from one powerful server
- B) Tailored path probing spread low-and-slow across many proxy/cloud IPs
- C) Spoofing the source IP of every packet as `127.0.0.1`
- D) Scanning only plain-text Telnet

**Q2. While reviewing Zeek logs, a SOC analyst sees a `User-Agent` for the latest Edge browser, but the JA3 hash in `ssl.log` is identified as the `python-requests` library. What does this most likely mean?**

- A) The user's Windows hasn't been updated.
- B) It's normal internal browser traffic.
- C) An automated script or AI agent has probably spoofed the HTTP header to avoid detection.
- D) The web server's SSL certificate has expired.

**Q3. What's the most effective preventive strategy for a blue team facing the shrinking Time-to-Exploit cited in recent major breaches?**

- A) Make every employee change their password weekly.
- B) Minimise internet-exposed assets (ASM), mitigate critical vulnerabilities within hours and patch them within 48 hours.
- C) Reduce firewall log retention to one day.
- D) Standardise desktop wallpapers on internal PCs.

**Q4. A legitimate Chrome user's JA3 hash keeps changing on every connection. What's the best interpretation and response?**

- A) The user has been hacked, so lock the account immediately.
- B) Chrome shuffles its TLS extension order, so consider JA4, which sorts the extensions before hashing.
- C) The network gear is faulty, so replace it.
- D) JA3 is useless, so stop TLS fingerprinting altogether.

**Q5. A newly deployed rule fires every morning on the DevOps team's Python health-check script. What's the most appropriate fix?**

- A) Disable the rule.
- B) Exclude anything with "health" in the User-Agent.
- C) Add a narrow exclusion that requires both the monitoring server's fixed IP range and a dedicated custom header, and document why.
- D) Ban the DevOps team from using scripts.

??? success "Answers and explanations (expand)"
    **Q1 answer: B**
    AI agents spread requests across hundreds of IPs so each one stays under the threshold. That's why you need to group by TLS fingerprint (JA3/JA4) or behaviour rather than by IP.
    *Why not the others:* A is so noisy it gets blocked straight away. With C, spoofing the source as 127.0.0.1 means no responses come back, so there's no recon. D has nothing to do with getting around rate limits.

    **Q2 answer: C**
    A User-Agent is one line of text and easy to fake, but the fingerprint produced during the TLS handshake (JA3) reveals the program actually being used. The mismatch itself is evidence of disguise.
    *Why not the others:* A and D are unrelated to a fingerprint mismatch. B is wrong because a genuine Edge browser would show a browser fingerprint. (That said, confirm it isn't an internal script — step 2 of the section 3.4 checklist.)

    **Q3 answer: B**
    Exploit code follows quickly once a patch is out, so the first line of defence is cutting unnecessary exposure (ASM) and mitigating critical flaws on internet-facing systems within hours and patching them within 48 hours (the December 2026 ASD ISM baseline).
    *Why not the others:* A has little to do with Time-to-Exploit. C would make incident investigation impossible. D has nothing to do with security.

    **Q4 answer: B**
    Chrome shuffles its TLS extension order to stop its fingerprint becoming fixed. JA4 sorts the lists before hashing, so the same browser gives a stable value.
    *Why not the others:* A mistakes normal behaviour for an attack. D is an overreaction — JA3 is still useful for things like identifying automation tools, as long as you know its limits and compensate for them.

    **Q5 answer: C**
    Exclusions should be as narrow as possible to leave attackers less room. Requiring both the IP and the header, and recording why, means you can review the exclusion later.
    *Why not the others:* A means missing real attacks too. B lets an attacker through just by putting "health" in the User-Agent. D blocks legitimate work and isn't realistic.

## Appendix A. Glossary { #glossary }

| Term | Plain explanation |
|---|---|
| **0-day** | A flaw the vendor doesn't know about, with no patch |
| **4xx error** | A response saying the request failed because of a client-side problem (401, 403, 404, etc.) |
| **ASD** | Australian Signals Directorate — Australia's lead cyber security agency |
| **ASM** | Attack Surface Management — finding and managing every externally exposed asset |
| **C2 (Command & Control)** | The channel an attacker uses to remotely control compromised systems |
| **Diff** | A view showing only what changed between two versions of code |
| **Essential Eight** | The eight core mitigation strategies ASD has recommended since 2017; succeeded by ASD Essentials in October 2026 |
| **ASD Essentials** | The successor framework to the Essential Eight, released October 2026 (enterprise IT, OT, cloud) |
| **ISM** | Information Security Manual — ASD's regularly updated set of security controls |
| **JA3** | A client fingerprint made by MD5-hashing TLS Client Hello details |
| **JA4** | JA3's successor; sorts lists before hashing and uses a human-readable format |
| **LLM** | Large Language Model |
| **MITRE ATT&CK** | A globally shared, numbered dictionary of attacker techniques |
| **N-day** | A flaw that's public and patched, but still unpatched in some places |
| **OSINT** | Open Source Intelligence — collecting and analysing publicly available information |
| **PoC** | Proof of Concept — test code showing a vulnerability really works |
| **Rate limiting** | Capping the number of requests allowed in a time window |
| **rDNS** | Reverse DNS — looking up a domain name from an IP address |
| **Sigma** | A common detection rule format that works across SIEMs |
| **SIEM** | A system that collects logs from many devices to search, analyse and alert on |
| **SOC** | Security Operations Centre |
| **SPL** | Splunk Processing Language — Splunk's search language |
| **TLS handshake** | The "greeting" that agrees how to encrypt before encrypted communication starts |
| **Time-to-Exploit** | The time from a vulnerability being disclosed to working exploit code appearing |
| **User-Agent** | The "I'm such-and-such browser" self-introduction in an HTTP request |
| **WAF** | Web Application Firewall — a firewall that blocks web attacks |
| **Zeek** | An open-source tool that analyses network traffic and writes logs by type (`http.log`, `ssl.log`, etc.) |
| **False positive** | Legitimate activity wrongly flagged as an attack |
| **Threshold** | The cut-off value above which an alert fires |
| **Kill chain** | A model laying out the stages of an attack in order |
| **Patch diffing** | Comparing pre- and post-patch code to work out the original vulnerability |

## Appendix B. Instructor guide (60 minutes) { #instructor-guide }

| Time | Content | Notes |
|---|---|---|
| 0–5 min | Section 0 learning goals, 1.1 drone analogy | Open by asking "what hacking news have you heard lately?" |
| 5–15 min | 1.2 kill chain, 1.3 N-day, 1.4 Time-to-Exploit and Australian cases | Re-check the latest reporting right before class; keep "AI warnings" separate from "causes of individual incidents" |
| 15–25 min | Section 2 attack strategy (patch diffing example, distributed scan figure) | Work through the distributed scan numbers on the whiteboard |
| 25–40 min | Section 3 defence and detection (ISM response timeframes, JA3/JA4, reading logs, SPL/Sigma overview) | Focus on the flow of the queries rather than every line |
| 40–55 min | Lab 1 (Steps 1–5) | Pre-pull the Docker image (`docker pull nginx:alpine`) |
| 55–60 min | Quiz Q1–Q5, Q&A | Set Lab 1-B as homework |

## References { #references }

- [ASD — Information Security Manual December 2026 changes](https://www.cyber.gov.au/sites/default/files/2026-11/ISM%20December%202026%20changes%20(December%202026).pdf)
- [Streamline — The December 2026 ISM vulnerability timeframes, in one table](https://streamline.business/ism-december-2026-patching-timeframes/)
- [Microsoft Source Asia — Security fundamentals are now on AI time (covers the 3 Dec ASD warning)](https://news.microsoft.com/source/asia/2026/12/10/security-fundamentals-are-now-on-ai-time/)
- [iTWire — ASD statement on active exploitation of a .NET vulnerability](https://itwire.com/business-it-news/security/asds-acsc-the-patch-now-people-has-issued-a-new-statement-as-hackers-hit-australian-net-servers)
- [ABC News — Australia Post hack exposes data of 5 million Australians (8 Dec 2026)](https://www.abc.net.au/news/2026-12-08/australia-post-hack-exposes-data-of-5-million-australians/107477284)
- [BleepingComputer — Australia Post discloses data breach affecting 5 million customers](https://www.bleepingcomputer.com/news/security/australia-post-discloses-data-breach-affecting-5-million-customers/)
- [Reuters via WHTC — Australia's Megaport says 5 of 20 servers compromised (9 Dec 2026)](https://whtc.com/2026/12/08/australias-megaport-says-20-servers-accessed-in-cybersecurity-incident/)
- [Al Jazeera — Cyberattacks hit Australia's top grocer as AI-enabled hacks mount (9 Dec 2026)](https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount)
- [Yahoo News — Australia warns of 'new era' in cyberattacks (10 Dec 2026)](https://www.yahoo.com/news/world/articles/australia-warns-era-cyberattacks-11-063913567.html)
- [ASD — Essential Eight maturity model and ISM mapping](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model-ism-mapping)
- [ASD — Patching applications and operating systems](https://www.cyber.gov.au/sites/default/files/2026-10/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf)
- [JA3 (Salesforce)](https://github.com/salesforce/ja3)
- [JA4+ (FoxIO)](https://github.com/FoxIO-LLC/ja4)
- [MITRE ATT&CK T1595.002 — Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [Woolworths Group — cyber incident updates](https://woolworthsgroup.com.au/au/en/cyber-incident.html)
- [BleepingComputer — Woolworths discloses data breach affecting up to 14 million Australians (4 Dec 2026)](https://bleepingcomputer.com/news/security/woolworths-discloses-data-breach-affecting-14-million-australians)
- [The New Daily — Woolies, Dan's, Monash IVF: Can Aussie businesses protect customer data? (7 Dec 2026)](https://www.thenewdaily.com.au/themoneyedition/ai-and-technology/2026/12/07/wooloworths-dan-murphys-monash-ivf-can-aussie-businesses-protect-customer-data)
- [Huntress — Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Tenable — CVE-2026-142748 (NemesIIS) FAQ](https://securityboulevard.com/2026/12/cve-2026-142748-nemesiis-frequently-asked-questions-about-remote-code-execution-in-microsoft-iis-and-asp-net-framework/)
