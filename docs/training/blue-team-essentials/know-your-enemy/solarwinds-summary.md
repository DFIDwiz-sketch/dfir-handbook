---
title: "SolarWinds/SUNBURST, Thinking About Attackers, and the Foundations Part in Review"
tags:
  - training
  - blue-team
  - soc
  - threat-actors
  - supply-chain
  - identity
  - case-study
---

# SolarWinds/SUNBURST, Thinking About Attackers, and the Foundations Part in Review { #solarwinds-summary }

!!! abstract "What this page covers"
    The last page of the know-your-enemy section and of the whole **foundations part**. First the defining **targeted** attack of the period: the **SolarWinds Orion supply-chain compromise** discovered in December 2020. We walk through what a software supply-chain attack is, the timeline from the first break-in at the vendor (September 2019) to discovery, and each stage of the attack mapped to MITRE ATT&CK — the build-system implant (SUNSPOT), the signed backdoor that waited two weeks before calling home (SUNBURST), DNS-based command and control and traffic disguised as the product's own telemetry, memory-only second-stage loaders, unique infrastructure for every victim, and the pivot to the cloud by forging SAML tokens (**Golden SAML**). Invented Zeek DNS and connection lines, an AD FS/Entra sign-in comparison (AD FS events 1200 and 1202, directory event 4662) and an identity audit entry show what a SOC could look for, and why the attack was finally spotted through a **new MFA device registration**. Then a summary of how to think about any attacker — **who, what they want, how they'll get it, how to defend** — as a worksheet applied to three very different adversaries. Last, a review of the foundations part: the SOC's one-sentence goal, what each foundations section contributed, and how the network, host, analysis and operations-improvement parts build on it. The 2026 view covers the SEC case and its dismissal, APT29/Midnight Blizzard's later operations, later supply-chain attacks (3CX, XZ Utils, npm worms, SaaS OAuth token theft), SBOMs and secure-development rules, and identity-first defence.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Harbourline Logistics), hostnames, users, domains (`.example`), IP addresses (documentation and private ranges), log lines and figures are invented for illustration. The SolarWinds case is described from public reporting in general terms; no real malicious domains, hashes or working exploit code appear on this page.

## The 8 key points { #key-points }

1. A **software supply-chain attack** compromises a product **before** it reaches you, so the malicious code arrives through a channel you trust — a signed vendor update. Your controls are built to trust exactly that channel.
2. In the **SolarWinds** case the attackers entered the vendor's network in **September 2019**, tested their code injection, and from **February 2020** had a backdoor (**SUNBURST**) built into signed updates of the **Orion** IT-monitoring platform. Around **18,000** customers installed an affected version; a much smaller number — roughly a hundred companies and a handful of government agencies — were chosen for **hands-on** follow-up.
3. SUNBURST was built to stay hidden: it **waited about two weeks** before doing anything, **checked for security tools** and stopped if it found them, talked to its controllers through **DNS** and through HTTP made to look like **Orion's own telemetry**, and the operators used **unique domains, IPs and file names for every victim**, so shared indicators from one victim didn't match another.
4. The attackers then moved from the on-premises network to the **cloud** by stealing the **AD FS token-signing certificate** and **forging their own SAML tokens ("Golden SAML")**, giving them access to cloud services and mailboxes as any user, without passwords or MFA.
5. The intrusion became public in **December 2020** after a security company investigating its own breach noticed that an attacker had **registered a new MFA device** for an employee. Small identity events matter.
6. Lessons for a SOC: **restrict outbound internet from servers** (monitoring servers rarely need it), **baseline what management tools normally do**, **watch identity infrastructure** (AD FS, token-signing keys, app credentials, MFA registrations), and don't rely on **IOCs alone** against a careful attacker.
7. **Know your enemy**, in four questions: **Who** might attack us? **What** do they want, and can and will they hurt us? **How** would they get it (attack paths)? **What** defences and monitoring best fit that enemy? Ask "opportunistic or targeted?" on every incident, and read threat reports regularly.
8. The foundations part in one sentence: the SOC exists to **reduce the chance that a cyber event causes material harm to the organisation**. That takes a clear mission and priorities, knowledge of the enemy, the right data, tools that work together and automate fast reactions, and good analysis and response — which the rest of the track covers in depth.

## Why this matters in a SOC { #why }

SolarWinds is the case every SOC uses to test its assumptions. Most detection programmes assume that **signed software from a known vendor is safe**, that **indicators shared by others** will reveal a campaign, and that **identity in the cloud** can be trusted once someone has passed MFA. This attack broke all three. Asking "would we have seen any of this?" is one of the most useful exercises a SOC can do, and the honest answer usually reveals gaps: servers with unrestricted internet access, no baseline for what the monitoring platform normally does, no logs from the identity provider, nobody watching new MFA registrations.

The summary sections then close the loop on this whole part. Every alert you handle draws on the same foundations — the mission tells you what matters, the data tells you what happened, the tools help you move fast, and knowledge of the enemy tells you what probably comes next.

## Case study 4: the SolarWinds supply-chain compromise { #solarwinds }

### What a supply-chain attack is { #supply-chain }

Imagine poisoning a medicine not in a pharmacy, but **at the factory**, before the bottle is sealed. The tamper-evident seal is intact, the label is genuine, the pharmacist hands it over with confidence — every check people rely on says "safe", because every check was designed to detect tampering **after** the factory.

That is a software supply-chain attack (ATT&CK **T1195.002, Compromise Software Supply Chain**). The attacker compromises the vendor's development or build environment so that the vendor itself compiles, **signs** and distributes the malicious code. On the customer side, the update:

- comes from the vendor's real update server,
- carries the vendor's valid digital signature,
- is installed by the customer's own administrators, often on purpose and quickly ("keep everything patched"),
- runs inside a product that is **expected** to talk to many systems and to the internet.

The SolarWinds case was worse still, because the product was **Orion**, an IT-monitoring and management platform. Monitoring tools by design have **network access to almost everything** and often hold **administrator credentials** for routers, servers and cloud accounts. Compromise the monitoring platform, and you hold the keys it holds.

### Timeline { #solarwinds-timeline }

| Date | What happened | ATT&CK / notes |
| --- | --- | --- |
| 4 Sep 2019 | Earliest attacker activity found inside SolarWinds' internal systems | Initial access to the vendor (method not fully public) |
| Sep – Nov 2019 | **Test run**: harmless test code injected into an Orion build to check the method worked without being noticed | Rehearsal — a sign of a patient, well-resourced actor |
| 20 Feb 2020 | SUNBURST compiled into Orion builds and released in signed updates (affected versions were published from about March to June 2020) | T1195.002 |
| Mar 2020 onward | SUNBURST activates in customer networks after its dormancy period; operators **profile victims** from the data it returns and choose which to pursue | Victim selection |
| May – Dec 2020 | **Hands-on-keyboard** activity in selected victims: second-stage tools, credential theft, movement into cloud and e-mail | T1078, T1606.002, T1114.002 |
| 4 Jun 2020 | Attackers remove the injection tool from SolarWinds' build environment | Cleanup (T1070) |
| 8 Dec 2020 | A major security company announces it was breached by a highly capable actor and its red-team tools were stolen — its investigation leads to Orion | — |
| 12 Dec 2020 | SolarWinds is notified | — |
| 13–14 Dec 2020 | Public disclosure; US CISA issues an emergency directive ordering federal agencies to disconnect or power down affected Orion servers | — |
| Jan 2021 | Detailed public analyses of the second-stage loaders and the cloud techniques | — |
| 15 Apr 2021 | The US government formally attributes the campaign to Russia's foreign intelligence service (SVR), tracked as **APT29** | — |

**[Correction]** The intrusion is often described as "discovered on 12 December". That is when **SolarWinds** was told; the security company's own breach announcement was on 8 December, and the public disclosure of the Orion backdoor was 13–14 December. Also, the slow part was not discovery after release — it was the more than **a year** between the first break-in at the vendor and anyone noticing.

### How it worked, stage by stage { #solarwinds-stages }

**Stage 1 — Poison the build (SUNSPOT).** A small implant on SolarWinds' build server watched for the Orion solution being compiled. When it was, it swapped one source file for a version containing the backdoor, let the build finish, then put the original back. The developers' source code repository stayed clean; only the compiled, signed output was poisoned. ATT&CK: T1195.002.

**Stage 2 — Wait and check (SUNBURST).** The backdoor lived inside a legitimate Orion DLL. After installation it did nothing for roughly **12 to 14 days** (Time Based Evasion, T1497.003), so it didn't appear right after an update, when admins are watching. It then checked whether the machine was joined to a domain, whether the domain name looked like a test or a security company's lab, and whether **security tools** were running — a hard-coded list of process names, services and drivers of security products (Security Software Discovery, T1518.001). If it saw something it didn't like, it stayed silent or stopped for good.

**Stage 3 — Call home through DNS, then HTTP.** SUNBURST looked up sub-domains of an attacker-controlled domain. The **sub-domain label itself carried data**: an encoded identifier of the victim and **the victim's internal AD domain name**, split over several queries. The DNS answers told the backdoor whether to go dormant or to move to the next stage, so the operators could see **which organisations** they had reached and choose the interesting ones (Application Layer Protocol: DNS, T1071.004; the changing, generated-looking labels are why it is often described alongside Domain Generation Algorithms, T1568.002). Chosen victims were directed to an HTTPS command server, where the traffic was formatted to look like Orion's own product-improvement telemetry (Web Protocols, T1071.001; Masquerading, T1036).

An invented Zeek `dns.log` excerpt showing the pattern from Harbourline's monitoring server `ORION-01` (`10.10.5.20`):

```text
ts                    id.orig_h   query                                                         qtype  rcode    answers
2026-02-03T08:14:22Z  10.10.5.20  k4h2v9q0m1x7rb3s.eu-west-2.telemetry-cloudsvc.example         A      NOERROR  198.51.100.14
2026-02-03T09:02:51Z  10.10.5.20  j7c0w5n2f8yzt6qa.eu-west-2.telemetry-cloudsvc.example         A      NOERROR  198.51.100.14
2026-02-03T09:47:10Z  10.10.5.20  9qzr1m4k2d0v8hw5.us-east-1.telemetry-cloudsvc.example         CNAME  NOERROR  news-cdn-eu.example
```

- `id.orig_h=10.10.5.20` — the query comes from the monitoring server, not a user's PC.
- `query` — long, random-looking first labels that change every time, under one parent domain that pretends to be cloud telemetry. Random labels are where the backdoor hid its data.
- Region-like labels (`eu-west-2`, `us-east-1`) — chosen to look like ordinary cloud traffic at a glance.
- `qtype=CNAME` on the last line with an answer pointing to a different domain — the signal to move to the next stage and contact a new server.
- None of this is malicious on its face; it is the **combination** — a server that never needed this domain, high-entropy changing labels, a parent domain registered recently — that stands out.

**Stage 4 — Second-stage loaders and per-victim infrastructure.** For selected victims the operators deployed memory-only loaders (named **TEARDROP** and **RAINDROP** by researchers) that ran a customised **Cobalt Strike Beacon** (Reflective Code Loading, T1620). They were meticulous about **OPSEC**: unique C2 domains and IP addresses for every victim, often **hosted in the victim's own country**; hostnames on their own machines set to match the victim's naming style so VPN or remote logins didn't stand out; file names and paths chosen to look like real software; temporarily changing and then restoring scheduled tasks and settings (Indicator Removal, T1070). The result: an indicator from one victim was almost useless at another, and a quick look at logins didn't show a foreign-looking device name.

**Stage 5 — Pivot to identity and the cloud (Golden SAML).** Inside, the attackers stole credentials and went for the identity infrastructure. Many victims used **AD FS** (Active Directory Federation Services) to log users in to cloud services with **SAML**: AD FS checks the user, then issues a **signed token** saying "this is alice, she passed MFA"; the cloud service trusts any token signed with AD FS's **token-signing certificate**.

Analogy: AD FS is the passport office, the SAML token is a passport, and the token-signing key is the office's official stamp. Steal the stamp, and you can print passports for anyone, as often as you like, without visiting the office.

That is **Golden SAML** (Forge Web Credentials: SAML Tokens, **T1606.002**, after stealing the private key — Unsecured Credentials: Private Keys, T1552.004). With forged tokens the attackers could sign in to cloud services **as any user, including admins, with no password and no MFA prompt**. They also added their own credentials (secrets or certificates) to existing cloud applications and service principals (Additional Cloud Credentials, T1098.001) and used them to read **mailboxes** through APIs (Remote Email Collection, T1114.002). The technique had been described by security researchers in 2017, but this campaign is generally regarded as its first publicly known large-scale use by a real attacker.

### What a SOC could look for { #solarwinds-detection }

**1. Servers talking to new places.** Orion servers mostly need to talk **inward** to the devices they monitor, plus the vendor's update service. An invented Zeek `conn.log` line:

```text
ts=2026-02-14T11:20:05Z id.orig_h=10.10.5.20 id.resp_h=203.0.113.61 id.resp_p=443 proto=tcp service=ssl duration=3.4 orig_bytes=2210 resp_bytes=18450 conn_state=SF
```

- `id.orig_h=10.10.5.20` — the monitoring server **starts** an outbound connection.
- `id.resp_h=203.0.113.61` / `id.resp_p=443` — to an external address on HTTPS that this server has **never contacted before** (checked against 90 days of `conn.log`).
- `orig_bytes=2210 resp_bytes=18450` — a small request, a larger reply: consistent with fetching commands or tools.

A use case "server in a management tier connects to a first-seen external destination" is noisy at first (updates, licensing), but after a short tuning period it is quiet — and **egress filtering** (servers can only reach approved destinations through a proxy) turns this from detection into prevention. US government guidance after the incident specifically said to block internet access for Orion servers that didn't need it.

**2. Tokens the identity provider never issued.** With AD FS auditing enabled (AD FS 2016 and later), every token AD FS issues is logged in its Security log — event **1200** ("application token success": the Federation Service issued a valid token to a relying party) and event **1202** ("fresh credential success": a user's credentials were validated). These tell you when AD FS really authenticated someone. Attackers care because a **forged** token never passes through AD FS — so it leaves **no** 1200/1202 event. Detection idea: compare cloud sign-ins that used federated SAML with AD FS token events.

```text
Cloud sign-in log (federated)                          AD FS Security log (ADFS-01)
2026-02-20T03:12:44Z  user=it-admin@harbour.example     (no 1200 or 1202 for it-admin between 02:55 and 03:15)
                      app=Exchange Online  auth=SAML
                      ip=203.0.113.61  mfa=satisfied (claim in token)
```

- The cloud says the admin signed in with SAML at 03:12 and that **MFA was satisfied** — but that "MFA satisfied" is just a **claim inside the token**, and the token was signed by the stolen key.
- AD FS has no record of issuing a token to `it-admin` at that time. A sign-in without a matching issuance is the Golden SAML fingerprint.
- The source IP is the same external address the Orion server contacted — tying the two stages together.

The theft of the key itself may also be visible. AD FS protects its signing certificate with a key stored in an Active Directory container; reading that container can be audited on domain controllers with event **4662** ("An operation was performed on an object"), which is written when auditing is configured on that object and something reads or changes it. Attackers care because this event can reveal exactly the access they need for Golden SAML. Reads of that container by anything other than the AD FS service account deserve an immediate look.

**3. Cloud application credentials and MFA registrations.** An invented cloud identity audit entry:

```json
{
  "activityDateTime": "2026-02-20T03:20:11Z",
  "activityDisplayName": "Add service principal credentials",
  "initiatedBy": { "user": { "userPrincipalName": "it-admin@harbour.example", "ipAddress": "203.0.113.61" } },
  "targetResources": [ { "displayName": "Harbour-Mail-Archiver", "type": "ServicePrincipal" } ],
  "result": "success"
}
```

- `activityDisplayName` — a new secret or certificate was added to an existing application, giving whoever holds it a way to act as that app (T1098.001).
- `initiatedBy` — the admin account, from the same suspicious IP, at 03:20.
- `targetResources` — an app that already has permission to read mailboxes. Adding credentials to an app with high permissions is a classic cloud persistence move.

The same goes for **new MFA methods**: the campaign came to light because a security team noticed a **second phone registered** for an employee's MFA and asked the employee, who hadn't done it. An alert on "security info registered" for privileged accounts, or from unusual IPs, is cheap and valuable.

### Why this was a worst case, and what to take from it { #solarwinds-lessons }

| What made it hard | What a SOC can do |
| --- | --- |
| Code arrived **signed** through the vendor's real update channel | Don't treat "signed" as "safe"; watch what software **does** after an update, not only what it is |
| The compromised product was a **monitoring platform** with broad access and credentials | Inventory privileged third-party software; put it in a management tier; give it least privilege |
| **Two weeks of dormancy** and security-tool checks | Baseline behaviour over time; alert on first-seen destinations and processes, not only on update day |
| **DNS and HTTPS disguised** as the product's own traffic | Collect DNS logs; look for high-entropy, changing sub-domains; egress-filter servers through a proxy |
| **Unique indicators per victim** | Hunt for **behaviour and techniques** (ATT&CK), not just shared IOCs |
| **Cloud pivot by Golden SAML** | Collect identity-provider logs; protect and monitor token-signing keys (or move to cloud-native authentication); alert on app credential changes and MFA registrations |

**[Supplement]** Names: the backdoor is **SUNBURST** (Microsoft first called it **Solorigate**); the campaign was first tracked as **UNC2452** by Mandiant and **Nobelium** by Microsoft, and later merged into **APT29** / Microsoft's **Midnight Blizzard** — the alias problem from the previous page in action. ATT&CK documents it as the campaign "SolarWinds Compromise" (C0024).

## Know your enemy: a summary { #kye-summary }

Over a career you will meet the whole range of attackers — some easy to repel, some that show you things you've never seen. The case studies on this page and the previous one cover the spectrum: a mass botnet, a criminal crew exploiting one small mistake, a ransomware playbook, and a patient state operation. What ties them together is a short set of questions to ask about any attacker:

1. **Who is attacking us** (or could be)? Government-backed groups, organised crime, hacktivists, hackers-for-hire, insiders, script kiddies.
2. **What do they want, and are they a real threat to us?** Their **motivation** (money, espionage, ideology, revenge), whether they are **likely** to pick us, and whether they have the **capability** to do harm.
3. **How will they try to get it?** Their likely **attack paths**: phishing, exposed services, stolen credentials, suppliers, insiders.
4. **What are the best defences and monitoring for that enemy?**

A worked worksheet for Harbourline, using three adversaries like those in the case studies:

| Question | Mirai-type botnet | Ransomware affiliate (Conti-style) | State actor via a supplier (SUNBURST-style) |
| --- | --- | --- | --- |
| Who | Automated botnets run by criminals for hire | A RaaS affiliate, often buying access from a broker | A foreign intelligence service |
| Want | More bots, bandwidth, proxies | Money: ransom for decryption and for not leaking data | Long-term access to information (e.g. port and customer data, links to government customers) |
| Likely? | Certain — it hits everyone | High — logistics pays to restart quickly | Low to medium — only if we are a stepping stone or hold data they want |
| Capable? | Low skill, huge scale | Medium; follows playbooks; uses stolen credentials and public tools | Very high; patient; custom tools; cloud and identity expertise |
| Attack paths | Default passwords, unpatched internet-facing devices | VPN without MFA, info-stealer credentials, phishing; then discovery, Kerberoasting, rclone, GPO deployment | Trusted software or a managed service provider; then identity (AD FS, app credentials) and e-mail |
| Defence and monitoring | Remove exposure, change defaults, segment IoT; fan-out scan use case | MFA everywhere, dormant-account and discovery use cases, Kerberoasting and RMM alerts, egress alerts, tested offline backups | Egress filtering for servers, baselines for management tools, identity-provider and cloud audit logs, MFA-registration alerts, behaviour-based hunting |
| Priority if seen | Contain the device; usually opportunistic | **Highest** — targeted, can halt the business | **Highest** — targeted; careful, quiet response planning |

Two habits make this work in practice. During every incident, try to place the attacker at least as **opportunistic or targeted** and think about their motive — it decides how urgent the response is and how carefully you must act (for example, whether tipping off a targeted attacker is a risk). And outside incidents, **read threat reports** regularly: they show who is active, which techniques are in fashion, and how other organisations were hit — the "match recordings" from the previous page.

## The foundations part in review { #foundations-review }

### The goal in one sentence { #goal }

Everything in this part comes back to one aim: **lower the chance that something happening in cyberspace causes serious damage to the organisation**. Not "stop every attack" (impossible) and not "close every alert" (meaningless on its own) — but find and stop the events that could really hurt the business, quickly enough that they don't.

To do that, a SOC needs:

- a clear **mission** and a sense of what matters most to the organisation, so it can prioritise against high-impact events;
- knowledge of the **enemies** it faces, their motives and their techniques;
- the right **network, endpoint, application and cloud data** to detect and stop attacks;
- **tools that work together** and automate fast reactions;
- **high-quality analysis** and **quick response** to incidents.

### What each foundations section gave you { #section-recap }

| Section | What it covers | What you can now do |
| --- | --- | --- |
| [SOC Foundations](../soc-foundations/index.md) | Why SOC work is hard, dwell time, the mission, risk appetite, SOC structures, documents and metrics | Explain what the SOC is for, how it fits the business's risk appetite, and how its success is measured |
| [Defensible Networks & Data Sources](../defensible-network/index.md) | Defensible networks, network and endpoint monitoring, the cloud, data sources, centralising data | Say which data answers which question, and why both network and endpoint views are needed |
| [Events, Alerts & Incidents](../events-alerts/index.md) | Events vs alerts vs incidents, collection, triage, signature vs anomaly alerts, workflow | Move an alert through triage with the right expectations for each alert type |
| [Incident Management & Playbooks](../incident-management/index.md) | Incident management systems, playbooks, categorisation, TheHive | Record, categorise and work an incident consistently |
| [Threat Intelligence Platforms](../cti-platforms/index.md) | What CTI is, TIPs, feeds, defanged indicators, MISP | Store, share and use intelligence, including actor aliases |
| [SIEM, Use Cases & SOAR](../siem-tools/index.md) | SIEM jobs and products, use cases, Kibana and KQL, SOAR and the tool map | Search centralised data, turn ideas into tested use cases, and automate the repetitive parts |
| [Know Your Enemy](index.md) | Attacker types, opportunistic vs targeted, naming, case studies | Ask who, why, how and how to defend — and place an incident on the opportunistic–targeted scale |

### Where the track goes next { #next }

The rest of Blue Team Essentials goes deep on each requirement above:

- **The network part** — starting with [DNS](../dns/index.md), then HTTP, HTTPS analysis, e-mail and other protocols: what normal looks like, how attackers abuse each protocol, and how to read the logs.
- **The host part** — starting with [endpoint attacks](../endpoint-attacks/index.md): how attackers operate on Windows and Linux, endpoint defence, logging, the events that matter, log pipelines and file analysis.
- **The analysis part** — starting with [alert triage](../alert-triage/index.md): how analysts think, mental models such as the kill chain and ATT&CK, structured analysis, investigation, OPSEC and responding to intrusions.
- **The operations-improvement part** — starting with [improving SOC life](../soc-life/index.md): detection fidelity, analytic design and Sigma, tuning, automation, workflow efficiency, containment and analyst growth.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    SolarWinds remains the reference case for software supply-chain compromise and for identity-based pivoting to the cloud, and its lessons — egress control for servers, baselining management tools, monitoring identity providers and token-signing keys, alerting on MFA and app-credential changes, hunting by behaviour rather than IOCs — are standard advice. The four know-your-enemy questions are still how threat profiles are built, and the SOC's core goal and requirements have not changed.

!!! info "[Changed] What has changed"
    - **Legal aftermath.** In 2023 the US SEC sued SolarWinds and its CISO over its security disclosures — a case watched closely by security leaders. Most claims were dismissed by a court in 2024, and the SEC dropped the rest of the case in November 2025.
    - **Same actor, new operations.** APT29 / Midnight Blizzard kept targeting identity and the cloud: in January 2024 Microsoft disclosed that the group had password-sprayed a legacy test tenant without MFA, then abused OAuth applications to read corporate mailboxes, including senior leaders'. Identity is still its main path.
    - **Supply-chain attacks became a whole category.** Examples since: the 3CX desktop app compromise (2023), itself caused by an earlier supply-chain compromise of another vendor; the **XZ Utils** backdoor (2024), planted over years by a "maintainer" in an open-source compression library and found almost by chance; self-spreading worms in the **npm** package ecosystem (2025); and theft of **OAuth tokens from SaaS integrations** used to pull data out of many companies' CRM systems (2025). ATT&CK v20 (October 2026) extended compromised dependencies to cover IDE and AI coding-agent configuration files.
    - **Rules for software makers.** A US executive order in May 2021 drove software bills of materials (**SBOMs**) and secure-development attestations for government suppliers; frameworks such as **SLSA** describe how to protect build pipelines; the EU Cyber Resilience Act adds obligations for products sold in the EU. These help, but a SOC still needs its own detection.
    - **Identity-first defence.** Moving from on-premises federation to cloud-native authentication, phishing-resistant MFA, conditional access and identity threat detection (ITDR) became standard recommendations — partly because of Golden SAML. AI-assisted SOC tools now help summarise identity and cloud audit logs, but the logs still have to be collected.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't hunt for SUNBURST-style actors with IOCs alone.** Per-victim infrastructure means someone else's indicators won't match yours; use behaviour, baselines and ATT&CK techniques.
    - **Don't trust an MFA claim inside a federated token.** A forged token can say "MFA satisfied". Correlate with the identity provider's own logs.
    - **Don't give management and monitoring servers open internet access.** Allow only what they need, through a proxy, and alert on the rest.
    - **Don't assume a vendor's signature or a clean source repository means clean software.** The poisoning happened in the build.
    - **Don't publish or act on attribution yourself.** Use vendor and government attribution as context; base response on your own evidence.
    - **Don't treat the foundations as "theory" to skip.** Most real SOC failures come from foundation gaps — missing data, unclear priorities, no playbook, nobody owning identity logs — rather than from a lack of advanced techniques.

## Practice questions { #quiz }

### Question 1

After the SolarWinds disclosure, a colleague says: "We loaded every public IOC for the campaign into the SIEM and got zero hits, so we were never targeted." Explain why that conclusion is weak and what you would check instead.

??? success "Answer and explanation"
    The operators used **unique infrastructure for every victim** — different C2 domains, IP addresses and often file names — and only a small subset of the ~18,000 organisations with the backdoor were chosen for hands-on activity. Public IOCs came mostly from the victims that were analysed publicly, so **no hits proves little**. Better checks: (1) **Exposure** — did we run an affected Orion version, and when? (2) **Behaviour of the Orion server** — DNS queries to unusual domains with random-looking sub-domains, and **first-seen outbound connections** in `dns.log`/`conn.log` and proxy logs during the exposure window; (3) **second-stage signs** — unusual processes or Cobalt Strike-like activity on hosts the Orion server could reach; (4) **identity and cloud** — federated sign-ins without matching AD FS 1200/1202 events, reads of the AD FS key container (4662), new credentials added to applications, new MFA registrations, mailbox access through APIs. Hunting by **technique** (ATT&CK T1071.004, T1606.002, T1098.001, T1114.002) is what works against a careful attacker.

### Question 2

Explain Golden SAML to a new analyst using an analogy, then say which two log sources you would compare to detect it and what the mismatch looks like.

??? success "Answer and explanation"
    Analogy: AD FS is a **passport office**; it checks who you are and issues a **passport** (a signed SAML token) that cloud services accept. The **token-signing key** is the office's official **stamp**. Golden SAML is stealing the stamp: the attacker can now print valid-looking passports for **any** person — including administrators — whenever they like, without ever visiting the office, so no password or MFA check happens (T1606.002, after stealing the key, T1552.004). Detection: compare **cloud sign-in logs** (federated/SAML sign-ins) with the **AD FS Security log** (events **1200** token issued and **1202** credentials validated, with AD FS auditing enabled). A forged token shows up as a **cloud sign-in with no matching issuance** on AD FS around that time — often with "MFA satisfied" as a claim, which proves nothing because the attacker wrote it. Supporting signals: event **4662** showing reads of the AD FS key container in Active Directory by an unexpected account, and sign-ins from unusual IPs.

### Question 3

Use the four know-your-enemy questions to decide how to handle this: your TIP reports that a criminal group is exploiting a new vulnerability in a VPN appliance model your company uses; mass scanning for it started yesterday. Is this opportunistic or targeted, and what do you do?

??? success "Answer and explanation"
    **Who:** a criminal group (and, once exploit code spreads, many botnets and other crews). **What they want:** money — typically footholds to sell or to deploy ransomware; **likely** to reach us because we run the appliance and it is internet-facing; **capable** because they have a working exploit. **How:** exploiting the VPN appliance (T1190), then using it as a way in (T1133). The initial **scanning is opportunistic** (they hit every exposed appliance), but what follows a successful hit is often **targeted** ransomware activity — so treat it as high priority. **Defences and monitoring:** patch or apply the vendor's mitigation immediately (or take the interface off the internet); check the appliance for the vendor's indicators of compromise and for new admin accounts or config changes; review VPN logins and new sessions since the scanning started (and NPS 6272/4624 if applicable); hunt downstream for discovery, credential theft and RMM installs from VPN address ranges; and add the relevant intelligence to the TIP so related reports link up.

## Related { #related }

- [Know Your Enemy — section overview](index.md)
- [Who attacks us and how](attacker-types.md) — attacker types, opportunistic vs targeted, threat group naming
- [Case studies — Mirai, Colonial Pipeline and the Conti playbook](mirai-colonial-conti.md) — the opportunistic and ransomware cases
- [Blue Team Essentials](../index.md) — the whole track
- [DNS](../dns/index.md) — the next part: the network, starting with DNS
- [DNS abuse](../dns/dns-abuse.md) — tunnelling and data hidden in DNS queries
- [Containment and trust](../containment/containment-trust.md) — responding when identity and trust are compromised
- [Dwell time, intrusion type and attacker motivation](../intrusion-response/dwell-type-motivation.md) — targeted attackers and response choices
- [Golden and silver tickets](../../../adversary/golden-silver-tickets.md) — the on-premises cousin of forged tokens
- [MISP](../cti-platforms/misp.md) — tracking actors such as APT29 and their aliases
