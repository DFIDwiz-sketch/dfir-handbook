---
title: "Who Attacks Us and How — Nation-States, Ransomware Crews, Hacktivists, Hackers-for-Hire and Insiders, Opportunistic vs Targeted Attacks, and Threat Group Naming"
tags:
  - training
  - blue-team
  - soc
  - threat-actors
  - threat-intelligence
  - attack
---

# Who Attacks Us and How — Nation-States, Ransomware Crews, Hacktivists, Hackers-for-Hire and Insiders, Opportunistic vs Targeted Attacks, and Threat Group Naming { #attacker-types }

!!! abstract "What this page covers"
    The first page of the last foundations section. A SOC can't defend well against an opponent it doesn't understand, so this page looks at **who** attacks organisations, **why**, and **how** their attacks differ. First the five kinds of attacker: **government-backed groups** (the most capable and stealthy), **organised crime and ransomware crews** (double extortion and the ransomware-as-a-service business), **hacktivists** (DDoS, defacement, leaks, doxing), **hackers-for-hire and access brokers**, and **malicious insiders** — each with motives, capability, typical techniques mapped to MITRE ATT&CK, and what they look like in a SOC's data, including a ransomware affiliate's attack chain, a hacktivist campaign announcement, an access-broker listing and a UEBA alert, all invented. Then the most useful split for daily triage: **opportunistic** attacks (high volume, any victim, usually one user or machine) versus **targeted** attacks (aimed at *you*, can halt the whole organisation), with two phishing e-mails compared side by side, botnet uses, proxy and Zeek log lines for opportunistic activity, and the clues that an incident is targeted. Last, **threat group naming**: why one group has five names, how Microsoft, Mandiant/Google, CrowdStrike, Kaspersky and MITRE name groups, a cross-reference table for real well-known groups, and how to track aliases in a TIP. The 2026 view covers Microsoft's weather taxonomy, the 2025 vendor alias-mapping collaboration, Google's 2026 renaming, ransomware fragmentation and data-theft-only extortion, North Korean fake IT workers as an insider threat, state-linked "hacktivist" personas and AI-assisted attacks.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Harbourline Logistics), hostnames, users, domains (`.example`), IP addresses (documentation and private ranges), forum posts, prices, alert data and all figures are invented for illustration. Real threat groups, malware families and incidents are named only where they are publicly documented, and described in general terms.

## The 8 key points { #key-points }

1. **Know your enemy.** Defence is much stronger when you understand who is likely to attack you, what they want, and how they usually operate. This is the practical side of threat intelligence: it turns "something bad might happen" into "these kinds of attackers, using these techniques, against these assets".
2. **Government-backed groups** are not the most numerous attackers, but they are generally the **most capable, stealthiest and most damaging**: zero-days, rootkits, supply-chain attacks and long, patient intrusions. Many countries have been publicly accused of state hacking, and the list keeps growing.
3. **Organised crime** has shifted heavily to **ransomware with double extortion**: encrypt the data *and* threaten to publish stolen data unless paid. Groups appear, rebrand and disappear as members are arrested or fall out, but the business model continues.
4. **Hacktivists** attack for ideological or political reasons: **DDoS, website defacement, data theft and leaks, doxing and reputation damage**. They are loosely organised, can strike without warning, and are often tracked by watching their forums, chat channels and social media, where they sometimes announce targets.
5. **Hackers-for-hire** sell services — **access to compromised organisations**, **ransomware-as-a-service**, **exploit-as-a-service** — and work with any other type of attacker. **Malicious insiders** steal money or intellectual property or damage the organisation; they are rare but can be devastating, and the tools that watch for them (DLP, UEBA) are noisy until tuned and have legal implications.
6. The most useful split in daily work is **opportunistic vs targeted**. Opportunistic attacks (botnets, mass phishing, drive-bys, adware) take any victim and usually affect **one user or machine**. Targeted attacks (nation-states, double-extortion ransomware, BEC/CEO fraud, hacktivists) are aimed at **your organisation** and can **halt the business** — they are the highest priority.
7. **Opportunistic** attackers collect large numbers of infected machines (botnets) through malicious e-mail, drive-by downloads, web scanning and exploitation, and browser social engineering, then use or sell them. **Targeted** attackers (APTs) tailor everything to you: spear-phishing, watering holes, physical and social engineering, targeted exploits and zero-days, supply-chain compromise and double extortion. Signs that an attack was **unusually well crafted for your organisation** should raise your level of concern immediately.
8. **Every vendor names threat groups differently** (Microsoft weather terms, Mandiant/Google APT/UNC/FIN numbers, CrowdStrike adjective-plus-animal, Kaspersky case by case), and malware often shares a name with the group behind it. Track all the aliases of a group you care about — your TIP should let you tag and link them.

## Why this matters in a SOC { #why }

Every alert raises the same hidden question: **who is probably behind this, and what will they do next?** A coin-miner on a single laptop and a hands-on-keyboard intruder preparing ransomware can begin with similar-looking alerts, but they demand completely different responses — one is a reimage ticket, the other is "wake the incident manager now". Knowing the attacker types and their habits is what lets an analyst make that call quickly.

It also shapes everything before the alert. Which logs you collect, which use cases you build, which intelligence feeds you buy and which tabletop exercises you run all depend on which attackers are realistic for your organisation. A regional logistics company and a defence contractor face overlapping but different enemies. And when a news story says "Group X is attacking your sector", you can only act on it if you know that Group X is the same actor your vendor calls by a different name.

## Know your enemy { #know-your-enemy }

The old military idea is simple: if you understand both yourself and your opponent, you can win; if you understand only yourself, you'll win some and lose some; if you understand neither, you'll lose. The defensive SOC already spends a lot of effort "knowing itself" — the asset inventory, the network diagram, the data sources and use cases covered earlier in this part. This section covers the other half.

Think of it like a football coach watching recordings of the next opponent. The coach doesn't know exactly what will happen on match day, but knowing that this team always attacks down the left, presses high and tires in the last twenty minutes changes how the defence is set up. In the SOC the "recordings" are threat intelligence reports, ATT&CK group pages and your own past incidents; the "match plan" is your detection coverage and response playbooks.

The rest of this page goes through the **who**, the **why** and the **style of attack** of the opponents a SOC meets over time.

## Who's attacking us? { #who }

| Attacker type | Main motive | Capability | Volume | Typical techniques (ATT&CK) | What it looks like to a SOC |
| --- | --- | --- | --- | --- | --- |
| Government-backed groups | Espionage, pre-positioning, disruption | Highest | Low | Spear-phishing T1566, exploiting edge devices T1190, supply chain T1195, valid accounts T1078, living off the land | Quiet, slow, few alerts; unusual admin activity; edge-device anomalies |
| Organised crime / ransomware | Money | Medium to high | High | Valid accounts and remote services T1078/T1133, credential dumping T1003, exfiltration T1567, encryption T1486, inhibit recovery T1490 | Fast, noisy at the end: tooling, mass file changes, backup deletion |
| Hacktivists | Ideology, publicity | Low to medium (varies widely) | Bursts | Network DoS T1498, defacement T1491.002, data theft and leak | Traffic floods, changed web pages, leaks posted online |
| Hackers-for-hire / brokers | Money (selling services) | Varies | High | Phishing, info-stealers, exploiting public apps, selling access | Commodity malware, stolen sessions, logins from new places |
| Malicious insiders | Money, revenge, IP theft | Legitimate access | Very low | Data from repositories T1213, exfiltration to cloud T1567.002, misuse of valid accounts | Normal logins doing abnormal things: bulk downloads, odd hours |

### Government-backed groups { #nation-state }

Nation-state attackers are not the biggest group by number of attacks, but they are generally the most capable. They have budgets, staff, time, and sometimes legal protection at home. That shows in their tools: **zero-day exploits** (vulnerabilities nobody else knows about yet), **rootkits** and firmware implants, compromise of **software supply chains**, and a willingness to sit quietly in a network for months or years.

Countries publicly accused of offensive cyber operations include Russia, China, Iran and North Korea most often, and over the years also the USA, the UK, France, Israel, India, Vietnam, Syria and others. Being on such a list doesn't make every report about that country true or every country's activity similar in scale, but it is a reminder that "nation-state" is not one actor.

**[Correction]** The watershed moment for publicly attributing attacks to a state is often said to be "the APT1 report in 2012". The report — Mandiant's detailed tracing of a Chinese military-linked group — was published in **February 2013**. Since then, security vendors and governments routinely publish attributions, and MITRE ATT&CK's **Groups** pages collect well over a hundred named groups with the techniques each has been seen using.

What it looks like in your data: very little, which is the point. Typical traces are an edge device (VPN, firewall, mail gateway) behaving oddly, an admin account logging in at an unusual time from an internal jump host, scheduled tasks or WMI subscriptions created on a server nobody touches, and small, regular outbound connections. This is why "living off the land" (using built-in tools such as PowerShell, WMI and `netsh`) and stealth are central to these groups, and why baselines and anomaly detection matter so much against them.

### Organised crime and ransomware { #ransomware }

Cybercrime changed sharply around the pandemic years towards **ransomware** and especially **double extortion**:

1. **Steal** a large amount of data first (exfiltration).
2. **Encrypt** files and systems so the business stops.
3. Demand payment for the decryption key **and** to not publish the stolen data on a leak site.

Some groups add more pressure ("triple extortion": DDoS against the victim, or contacting the victim's customers and partners). The logic is that a good backup solves encryption, but no backup un-leaks data.

Groups come and go. Members get arrested, fall out, or "rebrand" to escape sanctions and attention — but the skills and code move on to the next name. The 2022 list of prominent names illustrates this well:

| Name | What it was | What happened (public reporting) |
| --- | --- | --- |
| REvil (Sodinokibi) | Ransomware-as-a-service, major supply-chain extortion in 2021 | Russian authorities announced arrests of alleged members in January 2022; several were later convicted in Russia |
| Conti | One of the most prolific ransomware operations of 2020–22 | Internal chats and playbooks leaked in 2022; the brand shut down in 2022 and members spread to other groups (covered in a later page of this section) |
| DarkSide | RaaS behind the 2021 Colonial Pipeline attack | Shut down in 2021; widely reported to have reappeared under new names |
| Clop (Cl0p) | Ransomware and extortion crew | Known for mass exploitation of file-transfer products to steal data from hundreds of organisations at once, often without encrypting anything |
| NetWalker | RaaS | Disrupted by an international law-enforcement operation in January 2021 |
| Magecart | Umbrella name for many groups that inject card-skimming code into online shop checkout pages | Web skimming continues under many names |

How a ransomware affiliate attack typically unfolds, with ATT&CK IDs (an invented timeline at Harbourline):

```text
Day 0   09:12  Login to VPN as j.ellis from 198.51.100.77 (password bought from a stealer log)   T1133, T1078
Day 0   09:40  AD discovery with built-in tools on WS-OPS-031                                     T1087.002, T1482
Day 1   02:05  LSASS memory dumped on file server FS-02                                           T1003.001
Day 1   02:30  RDP to backup server BK-01 with a domain admin account                             T1021.001
Day 2   01:10  420 GB uploaded to a cloud storage service via rclone                              T1567.002
Day 3   03:00  Shadow copies deleted, backup jobs disabled                                         T1490
Day 3   03:15  Ransomware pushed to 300 hosts by group policy, files encrypted                     T1484.001, T1486
Day 3   07:30  Ransom note on screens; leak-site entry with a 7-day countdown                     (extortion)
```

Reading it: the attacker spends **three days** inside before the visible damage. Every line before Day 3 03:00 is a detection opportunity — a VPN login from a new place, discovery commands from a workstation, an LSASS dump, a large upload at 01:10. That is why the SOC's job against ransomware is to catch the **middle** of the chain, not the encryption at the end.

### Hacktivism { #hacktivism }

On the other side of the coin are **hacktivists** — individuals or loose groups hacking to make an ideological or political point. Anonymous and LulzSec are the best-known examples from the 2010s; after Russia's 2022 invasion of Ukraine, volunteer groups on both sides launched waves of attacks. In 2021 a hacktivist collective broke into the security-camera company Verkada, gaining access to live feeds from customer cameras, as a protest against mass surveillance.

Their common goals, and what each looks like:

- **DDoS** (Network Denial of Service, T1498; Endpoint DoS, T1499) — flooding a website or service until it stops responding. To the SOC: huge spikes in connections or HTTP requests from many sources; the CDN or DDoS-protection provider raises alerts.
- **Site defacement** (External Defacement, T1491.002) — replacing a web page with a message. To the SOC: file-integrity alerts on the web server, unexpected changes in the CMS, or a customer screenshot on social media.
- **Data theft and release** — stealing data and posting it online to embarrass the victim.
- **Doxing** — publishing personal information about employees or executives (home addresses, phone numbers) to intimidate them.
- **Reputation damage** — the real aim behind most of the above: headlines.

Because they are loosely organised, hacktivists are hard to predict, but they often **talk first**. Intelligence teams watch their forums, encrypted chat channels and social media, where targets are sometimes announced days in advance. An invented example of what such a post looks like and how to read it:

```text
[channel: @op_freight_justice]  2026-03-02 18:04
Tomorrow 10:00 UTC: #OpPortWatch. Targets: harbourline-logistics.example, portal.harbourline-logistics.example,
two other freight firms. Tool: our botnet + volunteer stresser. Bring friends. Leak drop if they don't apologise.
```

- **Time and date** — gives the SOC a window to prepare: alert the DDoS-protection provider, scale up, put the web team on standby.
- **Targets** — the public website and the customer portal, so check that the portal is behind the same protection.
- **Tool** — "botnet + volunteer stresser" suggests volumetric and HTTP floods, not a sophisticated intrusion.
- **"Leak drop"** — a threat to publish data. Is it real (do they already have data?) or a bluff? Check for recent unusual access to the portal.

If your organisation could plausibly attract ideological attackers (energy, defence, government, controversial industries, organisations in the news), it is worth having someone, or a provider, watch these spaces.

### Hackers-for-hire and access brokers { #hackers-for-hire }

"Hackers-for-hire" is less a defined group than a catch-all for individuals and crews who run cybercrime as **business-to-business services**:

- **Initial access brokers** — run large phishing or info-stealer campaigns, collect logins and footholds in as many organisations as possible, and **sell access** to the highest bidder, often a ransomware affiliate.
- **Ransomware-as-a-service (RaaS)** — developers build the ransomware, leak site and payment system and rent it to **affiliates**, who do the intrusions and share the ransom.
- **Exploit-as-a-service** — selling or renting working exploits, or running them for a customer.
- Botnet operators, bulletproof hosting, money launderers, negotiators — each a specialist service.

An invented listing of the kind access brokers post:

```text
[SELL] EU/AU logistics co, revenue ~$300M, 1,200 staff
Access: VPN (FortiGate-style), domain user, no MFA on VPN
EDR: present (name on request)   Price: 2.5 BTC   Escrow: yes
```

- **Victim profile** (sector, revenue, staff) — buyers pick victims by how much ransom they can pay.
- **Access type** — a VPN account with **no MFA**: exactly what a stolen password from an info-stealer gives.
- **EDR present** — buyers want to know what defences they'll face.
- **Price and escrow** — a normal market.

For a defender, the lesson is that the person who first gets in is often **not** the person who later deploys ransomware. Days or weeks can pass between the broker's access and the affiliate's attack — a window in which a "low-priority" info-stealer alert or a VPN login from a new country is actually the start of a ransomware case.

### Malicious insiders { #insiders }

Insiders are the biggest wild card. An employee or contractor who is disgruntled, bribed or in financial trouble already has **legitimate access**, so many controls never see anything wrong. Motives:

- **Making money** — fraud, selling data, or diverting payments.
- **Stealing intellectual property** — taking designs, customer lists or source code to a competitor or a new job.
- **Hurting the organisation** — sabotage or leaks on the way out.

A well-known example: in 2018 India's Punjab National Bank found that employees had misused the SWIFT interbank messaging system over several years to issue fraudulent guarantees, leading to losses of around **US$1.8 billion**. Events like this are sometimes called **black swans** — rare, hard to predict, and very damaging.

The tools that watch for insiders are mainly **data loss prevention (DLP)** — detecting sensitive data leaving by e-mail, web upload or USB — and **user and entity behaviour analytics (UEBA)** — learning each user's normal behaviour and flagging departures from it. Because most UEBA alerts are **anomaly-based**, they produce many false positives until tuned. An invented UEBA alert:

```text
UEBA risk score: 86 (baseline 12)   user: m.duarte   dept: Engineering   status: resignation submitted 2026-05-02
- SharePoint downloads: 3,410 files in 2 h (user's 90-day daily average: 22)          T1213.002
- Upload to personal cloud storage: 6.1 GB from WS-ENG-114 at 21:40                   T1567.002
- First access to "Bids-2026" library in 12 months
```

How to read it: one signal alone (a big download) has many innocent explanations, but **several unusual signals together**, combined with **context** from HR (a resignation), make a strong case. Notice that this needs HR data in the SOC's tools — which is exactly where legal and privacy questions begin. Depending on the country, monitoring employees may require notice, consultation or legal approval; review insider-threat monitoring with lawyers and HR before you build it.

!!! tip "[Supplement] The insider who was never who they said they were"
    Since about 2022, governments and vendors have reported thousands of **North Korean IT workers** getting remote jobs at foreign companies under stolen or fake identities, using "laptop farms" run by helpers in the employer's country. They earn salaries for the regime and sometimes steal data or extort the employer after being discovered. US authorities announced coordinated actions against these schemes in 2025 and 2026. For a SOC this is an insider threat that starts at **hiring**: watch for company laptops connecting through remote-access tools or VPNs to unexpected countries, one residential IP serving several "different" employees, and new staff accessing far more than their role needs.

## Two general types of attack: targeted and opportunistic { #two-types }

Whatever group is behind an attack, the most useful question during triage is: **what is the intended target and scope?**

| | Opportunistic | Targeted |
| --- | --- | --- |
| Typical examples | Botnets, Trojans, spam, adware, mass phishing, coin-miners | Nation-state intrusions, double-extortion ransomware, BEC/CEO fraud, hacktivist campaigns |
| Who's the victim | Anyone the attack happens to fool | Your organisation specifically |
| Typical scope | A single user or machine | The whole company |
| Typical impact | Smaller, less expensive, unlikely to halt the business | Disruptive and expensive: stopped operations, mass data exposure, possible danger to people |
| Attacker persistence | Moves on if blocked | Comes back with a different method |
| Priority | Normal | **Highest** |

The line is not perfectly sharp — groups change behaviour, and an opportunistic infection can be **sold** to a targeted attacker, as the access-broker example showed. But the rule is: **any attacker trying to halt your company or ransom your data is a top-tier threat**, whatever kind of group they are. The moment you see a reason to believe an incident might be targeted, your attitude should switch to "this is serious, we act now" — and you should keep re-asking the question as an incident develops.

### Two phishing e-mails, side by side { #two-phish }

```text
E-mail A
From:    "Parcel Service" <notify@track-parcel-update.example>
To:      undisclosed-recipients
Subject: Your package could not be delivered
Body:    Dear Customer, pay the $1.99 redelivery fee here: hxxps://track-parcel-update[.]example/pay

E-mail B
From:    "Sarah Kim" <sarah.kim@harbourline-logistlcs.example>
To:      p.nguyen@harbourline-logistics.example
Subject: RE: Q3 freight rates — Port of Brisbane contract
Body:    Hi Phuong, following up from Tuesday's call with Mark — updated rate card attached as discussed.
         Can you confirm before the board pack goes out Friday? Thanks, Sarah
Attachment: Q3_Rate_Card_Brisbane.xlsm
```

What the details tell you:

- **A** goes to "undisclosed recipients", uses a generic greeting and a generic lure (missed parcel), and wants a small card payment. It would work on anyone. **Opportunistic** — handle it with the standard phishing playbook: block, purge, check who clicked.
- **B** is addressed to one named person, refers to a real-sounding internal meeting and colleague, a real business topic and deadline, comes from a **look-alike domain** (`logistlcs` with an "l" for the "i"), is styled as a reply, and carries a **macro-enabled** spreadsheet (T1566.001, then User Execution T1204.002). Someone spent time researching this company. **Likely targeted** — raise the priority, find out who else received similar messages, check whether the attachment was opened, look for follow-on activity, and consider who might want access to freight-contract information.

## Opportunistic attackers { #opportunistic }

- **Goal:** compromise as many machines or accounts as possible, without caring whose.
- **Strategy:** collect infected computers, control them as a **botnet**, and use the sheer number of devices to reach the goal.
- **Tactics:** malicious and scam e-mail (Phishing, T1566), web drive-by downloads (Drive-by Compromise, T1189), scanning the internet for vulnerable services and exploiting them (Active Scanning, T1595; Exploit Public-Facing Application, T1190), and browser-based social engineering such as fake antivirus pop-ups, fake browser updates and "verify you are human" pages that trick the user into running a command (User Execution, T1204).

Organised crime (sometimes) and hackers-for-hire work this way. Why collect so many machines? Uses include:

- **Selling access** — an infection that happens to land inside a hard-to-reach company is worth far more than a home PC.
- **Hosting** malicious sites, or running **DNS infrastructure** for them (fast-flux networks that keep changing IPs).
- **Sending spam** from thousands of IP addresses so blocklists can't keep up.
- **DDoS** using the combined bandwidth of all the bots (Mirai, covered in the next page, is the famous example).
- **Stealing** saved passwords, cookies and card details from each machine, and **mining** cryptocurrency (Resource Hijacking, T1496).

What opportunistic activity looks like in logs — a web server being scanned, as seen in a Zeek `http.log` line (tab-separated, simplified):

```text
ts=2026-03-04T03:17:22Z  id.orig_h=203.0.113.200  id.resp_h=192.0.2.10  method=GET  host=192.0.2.10
uri=/cgi-bin/luci/;stok=/locale  user_agent=Mozila/5.0  status_code=404
```

- `id.orig_h=203.0.113.200` — an external scanner.
- `host=192.0.2.10` — requested by **IP address**, not by your domain name: the scanner is sweeping IP ranges, not looking for you.
- `uri=/cgi-bin/luci/...` — a path for a router web interface your server doesn't even run; the scanner tries the same exploit everywhere.
- `user_agent=Mozila/5.0` — a misspelled user agent, typical of cheap scanning tools.
- `status_code=404` — not found: it didn't work here.

This is background noise. The SOC's job is to make sure such scans **fail** (patching, attack-surface management) and to notice the rare case where one **succeeds** (a `200` response to an exploit path, followed by new outbound connections from the server).

And a drive-by or fake-update chain in a proxy log:

```text
2026-03-04T10:02:11Z WS-SAL-008 GET https://news-portal.example/article/88213        200 text/html
2026-03-04T10:02:12Z WS-SAL-008 GET https://cdn-assets.example/js/upd.js            200 application/javascript
2026-03-04T10:02:19Z WS-SAL-008 GET https://browser-update.example/Chrome_Update.zip 200 application/zip
```

A normal news page loads a script from an unfamiliar domain, and seven seconds later the browser downloads a "browser update" ZIP from a third domain. Chrome never updates by downloading a ZIP from a random site; this is a fake-update lure. Opportunistic, but if the user runs it, the machine may soon be sold on — so it still needs prompt containment.

## Targeted attackers (APTs) { #targeted }

- **Goal:** specific people or organisations — get specific information, access specific systems, or disrupt **your** business.
- **Strategy:** attacks tailored to you: your staff, your software, your network.
- **Tactics:**
    - **Spear-phishing** — a researched e-mail to a chosen person (T1566.001 attachment, T1566.002 link, T1566.003 via a service such as LinkedIn).
    - **Watering holes** (strategic web compromise) — compromising a website your staff are known to visit, such as an industry association site, and serving exploits only to visitors from your IP ranges (Drive-by Compromise, T1189).
    - **People and physical attacks** — phone pretexting, impersonating IT support, dropping USB devices (Replication Through Removable Media, T1091).
    - **Targeted server-side exploitation and zero-days** — exploits for the exact software and version you run (T1190), including vulnerabilities not yet public.
    - **Supply-chain compromise** — getting in through a software vendor, managed service provider or update mechanism you trust (T1195, Trusted Relationship T1199).
    - **Double extortion** — ransomware crews also research their victims, and their final stage is aimed at stopping your whole business.

"APT" means **advanced persistent threat**. The important word for the SOC is **persistent**: because they have decided that *you* have something they want, they are much more determined than an opportunist. If one door is shut, they try another. That changes response: cleaning one infected machine is not the end of a targeted incident, and alerting the attacker that you've noticed them before you understand their access can push them to hide better or act faster (response choices for this are covered in the analysis part, in the section on reacting to intrusions).

### Clues that an incident may be targeted { #targeting-clues }

Look back at past incidents and ask whether any were **suspiciously well put together**:

- The lure mentioned real internal names, projects, suppliers or events.
- The sender domain imitated yours or a real partner's closely.
- The malware or exploit matched your exact software, or was not detected by any public scanner.
- The attacker went straight for specific data or systems instead of grabbing whatever was available.
- The activity came back after cleanup, or appeared on several unrelated machines.
- Timing matched a business event (a merger, a contract bid, a product launch).

Any one of these is a reason to escalate the incident's priority and widen the investigation.

## Threat group naming { #naming }

How are attack groups named? Inconsistently. Each vendor sees a different slice of activity, clusters it its own way, and gives it its own name, and that is unlikely to change. To make things worse, malware is often called by the same name as the group behind it (or a different group uses it), so "we saw Conti" could mean the ransomware, the crew, or just someone using leaked Conti code. Always be clear which you mean.

### How the main vendors name groups { #vendor-schemes }

| Naming source | Scheme | Examples |
| --- | --- | --- |
| Microsoft (since 2023) | **Weather** terms by origin or motive: Typhoon = China, Blizzard = Russia, Sandstorm = Iran, Sleet = North Korea, Tempest = financially motivated, Tsunami = private-sector offensive actors, Flood = influence operations; **Storm-####** for groups still being developed. (Before 2023: chemical elements for nation-states, volcanoes for criminals, trees for private-sector actors, DEV-#### for unknown) | Forest Blizzard, Volt Typhoon, Octo Tempest, Storm-0558 |
| Mandiant / Google Threat Intelligence Group | **APT##** for assessed nation-state groups, **FIN##** for financially motivated, **UNC####** for uncategorised clusters still under investigation; older **TEMP.** names for in-progress work. In 2026 Google began moving to two-word names: group word + category word (CASTLE = China, RELIC = Russia, ION = Iran, NEPTUNE = North Korea, COMET = cybercrime) | APT28, APT29, FIN7, UNC3944; SANDWORM RELIC (formerly APT44) |
| CrowdStrike | **Adjective + animal**, animal by origin or type: PANDA = China, BEAR = Russia, KITTEN = Iran, CHOLLIMA = North Korea, SPIDER = eCrime, JACKAL = hacktivist | FANCY BEAR, COZY BEAR, SCATTERED SPIDER, VANGUARD PANDA |
| Kaspersky | No formal pattern; chosen by the researchers | Sofacy, Lazarus, Equation |
| MITRE ATT&CK | **G####** ID per group, with an alias list drawn from vendor reports | G0007 (APT28), G0016 (APT29), G0034 (Sandworm Team) |
| Self-chosen names | The name a group uses for itself or its malware | LockBit, Conti, REvil |

### One actor, many names { #alias-table }

| ATT&CK | Mandiant / Google | Microsoft | CrowdStrike | Other common names |
| --- | --- | --- | --- | --- |
| G0007 | APT28 | Forest Blizzard (formerly Strontium) | FANCY BEAR | Sofacy, Sednit |
| G0016 | APT29 | Midnight Blizzard (formerly Nobelium) | COZY BEAR | The Dukes |
| G0034 | APT44 / SANDWORM RELIC | Seashell Blizzard (formerly Iridium) | VOODOO BEAR | Sandworm Team |
| G1017 | — | Volt Typhoon | VANGUARD PANDA | — |
| G1015 | UNC3944 | Octo Tempest | SCATTERED SPIDER | 0ktapus (partly overlapping) |

Aliases between vendors are **approximate**: each vendor's cluster may include slightly different activity, so "X = Y" really means "mostly overlapping". Check the vendor's own mapping before merging intelligence.

What this means in practice: if Harbourline had been attacked by APT28 and wanted to follow anything new about it, the team would need to watch for reports mentioning Forest Blizzard, Strontium, Fancy Bear, Sofacy and Sednit too. In the TIP, that means one actor entry with all aliases attached, so that a report tagged with any of the names lands in the same place. In MISP, for example, the threat-actor **galaxy** stores a synonyms list for each actor:

```json
{
  "value": "APT28",
  "meta": {
    "synonyms": ["Fancy Bear", "Forest Blizzard", "Strontium", "Sofacy", "Sednit", "G0007"],
    "country": "RU"
  }
}
```

- `value` — the name your team has chosen as the primary label.
- `synonyms` — every other name; searches and tags on any of them resolve to the same cluster.
- `country` — the assessed origin, which should be treated as an assessment, not a fact.

## Putting it to work: a simple threat profile { #threat-profile }

All of this becomes useful when it is written down for your organisation. An invented threat profile for Harbourline Logistics:

| Attacker type | Likelihood | Impact | Why | Top techniques to cover |
| --- | --- | --- | --- | --- |
| Ransomware affiliates | High | Very high | Logistics firms pay to restart operations quickly; peers attacked last year | T1133/T1078 VPN logins, T1003.001, T1021.001, T1567.002, T1490, T1486 |
| Opportunistic malware / info-stealers | Very high | Medium | Large mobile and office workforce; stolen logins feed brokers | T1566, T1189, T1204, T1539 |
| BEC / payment fraud | High | High | Big invoices and many suppliers | Look-alike domains, mailbox rules, T1114 e-mail collection |
| Nation-state | Medium | High | Port and supply-chain data of interest; possible pre-positioning in critical infrastructure | T1190 edge devices, T1078, living off the land |
| Hacktivists | Low to medium | Medium | Occasionally in the news over port disputes | T1498, T1491.002 |
| Insiders | Low | High | Access to customer pricing and contracts | T1213, T1567.002 |

The SOC uses this table to decide which use cases to build first, which intelligence to collect, and which scenarios to practise. It is reviewed when the business or the threat landscape changes.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The five attacker types, their motives and the opportunistic-versus-targeted split are still the backbone of threat profiling and triage. Nation-state groups remain the most capable; ransomware with data-theft extortion remains the most common disruptive threat to ordinary organisations; hacktivists still announce campaigns publicly; access brokers and RaaS still divide the criminal work. "Track every alias of a group" is still necessary, and ATT&CK Groups remains the common reference point.

!!! info "[Changed] What has changed"
    - **Microsoft's naming changed in 2023.** The elements/volcanoes/trees scheme was replaced by the weather taxonomy (Typhoon, Blizzard, Sandstorm, Sleet, Tempest, Tsunami, Flood; Storm-#### for developing groups, replacing DEV-####). Strontium is now Forest Blizzard, Nobelium is Midnight Blizzard.
    - **Vendors started mapping names to each other.** In June 2025 Microsoft and CrowdStrike announced a joint effort to deconflict actor names and publish an alias mapping, and Google/Mandiant and Palo Alto Networks Unit 42 said they would contribute. It doesn't create one name, but it makes alias tracking easier.
    - **Google began renaming groups in 2026.** Google Threat Intelligence Group introduced two-word names (group word + category word such as RELIC for Russia or COMET for cybercrime) for its most active groups, keeping old names searchable and keeping UNC for early clusters. Expect "APT44" and "SANDWORM RELIC" to appear for the same actor.
    - **Ransomware fragmented and shifted to data theft.** After takedowns such as Operation Cronos against LockBit (2024) and the collapse or exit of other big brands, the ecosystem split into many smaller groups. Record numbers of victims appear on leak sites while payments have fallen, and more crews steal data without encrypting it at all, often by mass-exploiting file-transfer or business software.
    - **Social engineering of help desks and identity.** Groups such as Scattered Spider (several members arrested in 2024–25) showed that phoning the help desk to reset MFA can beat technical controls. Identity is now the main battleground for both crime and espionage.
    - **North Korean fake IT workers** became a major insider-threat category, with coordinated law-enforcement actions in 2025–26.
    - **"Hacktivists" are often state-linked.** Several personas that look like volunteer hacktivists have been assessed as fronts for state services, and pro-Russian DDoS groups such as NoName057(16) were targeted by an international operation (Eastwood) in July 2025. Treat hacktivist claims with care: they exaggerate, and some are cover for state activity.
    - **AI on both sides.** Attackers use generative AI to write better phishing lures in any language, research targets, and speed up tooling; defenders use it to summarise reports and map them to ATT&CK. Well-written, personalised phishing is no longer a reliable sign of a targeted attacker on its own.
    - **ATT&CK keeps changing.** Group pages and technique IDs are updated in each release (v19 in April 2026 split Defense Evasion into Stealth and Defense Impairment); check current IDs when you map.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't treat "opportunistic" as "unimportant".** An info-stealer infection or a sold VPN login is the first step of many ransomware cases. Contain it quickly and reset the credentials and sessions it exposed.
    - **Don't rely on spelling mistakes or clumsy English to spot phishing.** AI-written lures are fluent; use technical signals (domains, authentication results, attachment types) and context.
    - **Don't merge vendor aliases blindly.** Name mappings are approximate; one vendor's cluster can include activity another vendor attributes elsewhere.
    - **Don't base response on attribution.** Who did it matters for strategy and intelligence, but containment decisions should follow evidence of scope and access, not a guessed group name — and public attribution is a job for specialists and governments, not a SOC ticket.
    - **Don't start insider monitoring without legal and HR review.** Employee monitoring laws differ by country and state; DLP and UEBA need clear policies, notice and access controls on who can see the results.
    - **Don't take hacktivist or ransomware claims at face value.** Leak-site and channel claims are pressure tactics; verify with your own data before you announce anything.

## Practice questions { #quiz }

### Question 1

An analyst closes an alert as "opportunistic, low priority": a sales laptop ran an info-stealer from a fake browser update, the EDR deleted the file, and the user's laptop was reimaged. Two weeks later the company is hit by ransomware that started with a VPN login under that user's name. What did the analyst miss, and what should the playbook for info-stealers include?

??? success "Answer and explanation"
    The analyst treated the infection as a single-machine problem, but an info-stealer's job is to **steal saved passwords, cookies and session tokens** and send them to the attacker — and those credentials are commonly **sold by access brokers** to ransomware affiliates. Reimaging the laptop removes the malware but not the stolen credentials. The info-stealer playbook should include: identify what the stealer could access (browser-saved passwords, SSO and VPN accounts, cookies); **reset all exposed passwords and revoke sessions and tokens**; check for new MFA methods; review recent sign-ins (VPN, cloud) for that user from new locations; and add a watch for the user's accounts for some weeks. This is the classic case of an opportunistic infection becoming the start of a targeted attack (ATT&CK T1078 and T1133 for the later VPN login, T1539 for stolen cookies).

### Question 2

Your TIP has an actor entry "APT29" with 40 linked reports. A colleague imports a new report about "Midnight Blizzard" and another about "COZY BEAR"; both end up as new, separate actors. What went wrong, how should the TIP be set up, and what caution applies?

??? success "Answer and explanation"
    Vendors use different names for (roughly) the same group: Mandiant/Google **APT29**, Microsoft **Midnight Blizzard** (formerly Nobelium), CrowdStrike **COZY BEAR**, ATT&CK **G0016**. The TIP entry had no alias list, so the imports didn't match. The actor should be one entry (for example a MISP threat-actor galaxy cluster) with all **synonyms**, so that any report tagged with any of the names links to the same actor and the history stays together. The caution: alias mappings are **approximate** — each vendor's cluster may contain slightly different activity — so record the source of each mapping and check the vendors' published cross-references (such as the 2025 Microsoft–CrowdStrike mapping) rather than assuming two names are identical.

### Question 3

Two alerts arrive at the same time. Alert 1: 30 employees received a "parcel redelivery fee" e-mail; two clicked. Alert 2: one finance manager received a reply-style e-mail from a domain one letter different from a real supplier, referring to a real invoice dispute, with a macro-enabled attachment the manager opened. Which do you prioritise, and what extra steps does it need?

??? success "Answer and explanation"
    Alert 2 first. It shows clear signs of a **targeted** attack: one chosen recipient in finance, a **look-alike domain** of a real supplier, knowledge of a real business matter (possibly from a compromised supplier mailbox — Trusted Relationship T1199 or BEC), and a **macro attachment that was opened** (T1566.001, T1204.002), so code may already be running. Extra steps: isolate or closely watch the manager's machine and check EDR for child processes of Excel; search for other recipients of mail from that domain or with similar content; check the supplier relationship (warn the supplier, verify any payment-change requests by phone); review the manager's mailbox for new rules; and treat it as a possible wider intrusion. Alert 1 is **opportunistic** and still needs the standard phishing playbook (purge, block, check the two clickers' credentials), but it is unlikely to halt the business.

## Related { #related }

- [Know Your Enemy — section overview](index.md)
- [What cyber threat intelligence is](../cti-platforms/cti-definitions.md) — intent, capability and opportunity
- [MISP](../cti-platforms/misp.md) — galaxies, tags and how to track actors and aliases
- [SOAR and the SOC tool map](../siem-tools/soar-tool-map.md) — how intelligence flows into detection
- [Defining dangerous](../alert-triage/defining-dangerous.md) — what makes an alert worth escalating
- [Dwell time, intrusion type and attacker motivation](../intrusion-response/dwell-type-motivation.md) — the attacker's motive and its effect on response
- [Choosing a response](../intrusion-response/choosing-response.md) — opportunistic vs targeted when reacting to intrusions
- [Diamond Model and attack trees](../mental-models/diamond-attack-trees.md) — describing an adversary systematically
- [North Korea (DPRK) — groups and incidents](../../../threat-intel/dprk-overview.md) — a country-level actor profile
- [Phishing delivery and initial execution](../../../adversary/phishing-delivery.md) — the techniques behind both phishing examples
