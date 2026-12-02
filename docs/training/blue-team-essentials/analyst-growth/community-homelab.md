---
title: "Growing Beyond the Queue — Development Areas, Conferences, CTF Competitions, Podcasts and a Starter Home Lab"
tags:
  - training
  - blue-team
  - soc
  - career
  - home-lab
  - soc-operations
---

# Growing Beyond the Queue — Development Areas, Conferences, CTF Competitions, Podcasts and a Starter Home Lab { #community-homelab }

!!! abstract "What this page covers"
    This page opens the last section of the operations improvement part: how an analyst keeps getting better **after** the onboarding is over. It starts with the two **development areas** — the technical one (keeping up with new research, continuous learning and practice, learning fast with deliberate practice, choosing what to spend time on) and the "soft" one (communicating clearly, persuading, presenting) — and turns them into a self-assessment you can actually fill in. Then the three cheapest ways to learn from the wider community: **conferences** (from the huge ones to the local community events that matter most for a beginner), **capture-the-flag (CTF) competitions** (jeopardy versus attack-defence, live versus always-on, offence- versus defence-focused, realistic versus exotic) with a defender-style challenge solved step by step from a packet capture, and **podcasts** (daily news, technical, story and interview) built into a weekly routine. The second half is a **starter home lab** that imitates a small company network: one quiet server or refurbished workstation with a hypervisor, a firewall/router, a smart switch with VLANs and a mirror port, a wireless access point with several SSIDs, and containers to stretch the hardware — planned as a parts list, a RAM budget, a VLAN and addressing plan, and a first exercise that generates attack telemetry (Windows events 4688 and 4698, Sysmon, Zeek) and finds it again. The 2026 view covers the hypervisor licensing shake-up, newer CTF and practice platforms, AI-assisted learning, and what has disappeared since older lists were written.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The lab names, hostnames, usernames, domains (all under `.example`), IPs (documentation and private ranges), prices, counts and timings are invented for illustration. Public conferences, platforms, podcasts, products and projects are named only to describe what they are; check current details before you rely on them.

## The 8 key points { #key-points }

1. Growth has **two axes**. Technical skill gets you in the door; **communication, persuasion and presenting** decide whether your findings change anything. Security is a team sport — an unexplained detection idea is a detection that never ships.
2. On the technical side, four habits matter: **stay current** with new research, **learn and practise continuously**, learn **fast** with deliberate practice, and **prioritise** your limited time on purpose.
3. **Conferences** come in all sizes. The giant ones are famous, but local community events (BSides-style conferences and regional cons) are cheaper, friendlier, easier to speak at and connect you with the people you will actually work with.
4. **CTF competitions** let you practise outside work on data you are allowed to break. Most are **jeopardy style** (a set of puzzles, each with a flag); some are **attack-defence** (teams attack and defend live services). Pick ones with **defender-style** challenges — packet captures, logs, memory images — as well as offensive ones.
5. CTF puzzles range from "totally realistic" to "nobody would do this in real life" — both are useful. The exotic ones show you hiding and encoding tricks you would never have imagined, and one day one of them turns up in a real case.
6. **Podcasts** turn dead time (commute, exercise, chores) into learning. A short **daily news** show keeps you current in minutes; technical and story/interview shows go deeper. Try several and keep the ones whose style suits you.
7. A **home lab** is the fastest way to understand monitoring at company scale. One quiet machine with lots of RAM, several disks and hardware virtualisation, plus a firewall/router, a **smart switch** (VLANs and a mirror port) and an access point with **multiple SSIDs** is enough to imitate a segmented corporate network with full packet capture.
8. **Containers** stretch a small lab a long way; **cloud labs** trade a one-off hardware cost for an ongoing bill (shut them down when you finish). Either way, keep the lab **isolated** from your home and work networks, and keep a backup internet path if your router is a VM.

## Why this matters in a SOC { #why }

In the earlier sections you met the SOC human capital model: skills, empowerment, creativity and growth feed each other, and when growth stops, the loop runs backwards into boredom and burnout ([burnout and the human capital model](../soc-life/burnout-human-capital.md)). Most of that loop is the employer's job — training budgets, reflection time, empowerment. This page is the part **you** control.

It matters for practical reasons too. Attackers change their tools every few months; a detection you learnt two years ago may already be blind to the current version. The analyst who listens to five minutes of news a day hears about a new phishing technique the week it appears, not the month it reaches the queue. The analyst who has built a small lab can *try* a technique, watch which logs it leaves, and write a rule — instead of guessing. And the analyst who can explain a finding in two clear paragraphs gets the block approved, the rule deployed and, eventually, the promotion. Your growth is also your SOC's detection coverage.

## Development areas { #development-areas }

Think of your career as a vehicle with two wheels. The technical wheel is the obvious one. The other wheel — communicating, persuading, presenting — is easy to ignore while you are junior, and then suddenly it becomes the one that decides how far you go. You need both turning, or you drive in circles.

### The technical axis { #technical }

| Habit | What it means in practice | Why it matters |
| --- | --- | --- |
| **Stay current** | A short daily news source, a few vendor and researcher blogs, threat reports you actually read | New techniques reach the queue weeks after they are published; you want to recognise them on first sight |
| **Learn and practise continuously** | Small, regular sessions — an hour a few times a week beats a weekend once a quarter | Skills fade without use; knowledge without practice doesn't survive a real incident |
| **Learn fast (deliberate practice)** | Practise at the edge of your ability with a clear goal and quick feedback — covered in depth on the [next page](soft-skills-mastery.md#deliberate-practice) | Hours alone don't make experts; the *kind* of practice decides the speed |
| **Prioritise** | Decide on purpose what to learn next and protect time for it — the [Eisenhower matrix](soft-skills-mastery.md#eisenhower) helps | There is always more to learn than time; without a choice, urgent noise eats everything |

### The "soft skills" axis { #soft }

| Skill | Where you need it in a SOC |
| --- | --- |
| **Effective communication** | Case notes another analyst can follow, an escalation a manager understands in 30 seconds, a hand-over at shift change |
| **Persuasion** | Getting a block approved, getting a log source turned on, convincing a system owner that their server really is compromised |
| **Presenting and speaking** | Incident briefings to leadership, lessons-learned sessions, teaching a new detection to your team, a talk at a local conference |

These are covered in more detail on the [next page](soft-skills-mastery.md#soft-skills). For now, the key point: they are **skills**, not personality traits. They improve with practice and feedback exactly like reading a packet capture does.

### Worked example: a self-assessment you can fill in { #self-assessment }

A vague goal ("get better at security") is impossible to act on. Score yourself honestly from 1 (beginner) to 5 (could teach it), then pick **one** technical and **one** soft area for the next quarter. Here is an invented example for an analyst called Jae, eight months into a SOC role:

| Area | Score now | Evidence for the score | Goal for next quarter |
| --- | --- | --- | --- |
| Packet analysis (Zeek, Wireshark) | 2 | Can find HTTP downloads; gets lost in TLS and SMB | **3** — finish 10 traffic-analysis exercises with answers |
| Windows event logs | 3 | Triage 4624/4688 alerts alone; unsure about Kerberos events | 3 (maintain) |
| Detection writing (Sigma, queries) | 1 | Has never written a rule that went to production | 2 — later |
| Scripting (Python, PowerShell) | 2 | Small parsing scripts with help | 2 (maintain) |
| Written communication | 2 | Senior often rewrites the incident summary | **3** — every summary gets "bottom line first" and peer review |
| Presenting | 1 | Has never presented to the team | 2 — later |
| Staying current | 2 | Reads news "when there's time" (rarely) | 3 — daily news podcast on the commute |

Reading the table: Jae picked **packet analysis** and **written communication** — one each — because they cause the most pain in daily work. "Detection writing" scores lower, but it isn't the bottleneck yet. The "evidence" column stops the score being a feeling; the goal column is something you can check at the end of the quarter. This also gives Jae something concrete to bring to a growth conversation with a team lead ([making growth visible](../soc-life/growth-skills-empowerment.md#growth-matrix)).

## Conferences { #conferences }

### Why go at all { #why-conferences }

A conference compresses a year of other people's lessons into a few days. You hear how other SOCs solved the problem you are stuck on, you see new tools before they are popular, and — the part beginners underestimate — you meet the people in your region who do the same work. Many jobs, collaborations and "can I ask you a quick question?" relationships start in a hallway, not on a stage.

### Sizes and types { #conference-types }

| Type | Examples (2026) | Good for | Watch out for |
| --- | --- | --- | --- |
| **Mega conferences** | Black Hat USA, DEF CON (Las Vegas), RSAC Conference | Cutting-edge research, huge vendor halls, villages (hands-on areas) | Cost (travel, tickets), crowds, sales noise |
| **Regional community conferences** | Chaos Communication Congress (Germany), CanSecWest (Canada), Kawaiicon (New Zealand; the successor to Kiwicon), many US and European regional cons | Deep technical talks, a strong local community | May fill up fast; dates move year to year |
| **BSides events** | Security BSides in hundreds of cities, e.g. BSides Canberra, Melbourne, Brisbane, Perth, Adelaide | Cheap or free, friendly, often a CTF and workshops, the best place for a **first talk** | Quality varies; small events may not run every year |
| **Vendor/product events and summits** | Vendor user conferences, focused summits on a single topic (DFIR, threat intel, cloud) | Practical, topic-focused, recordings often free online | A vendor's view of the world |

**[Supplement]** You don't have to travel to benefit. Most conferences publish talk **recordings** on video platforms within weeks. A sensible routine: watch the two or three talks a month whose titles match your quarterly goal, and take one note from each.

### Getting value from a conference { #conference-value }

1. **Before:** read the agenda, mark talks that match your current goal, and note one or two people you'd like to meet.
2. **During:** go to some talks, but also the hands-on villages, workshops and the CTF. Talk to people at lunch — "what does your SOC do about …?" is a perfectly good opener.
3. **After:** write a half-page summary for your team (this also practises the communication skill), try one tool or technique in your lab, and follow up with the people you met.

## CTF competitions { #ctf }

### What a CTF is { #ctf-what }

A **capture the flag (CTF)** is a competition where each challenge hides a short secret string — the "flag", often in a format like `FLAG{...}` — that you prove you found by submitting it. Think of an escape room for security: you are given a locked situation and a set of clues, and the only way out is to actually understand what's going on.

| Dimension | Options | What it means for a defender |
| --- | --- | --- |
| **Format** | **Jeopardy** (a board of independent puzzles by category and points) vs **attack-defence** (teams run services, defend their own and attack others' live) | Jeopardy is easier to start with and lets you pick only forensics/network/log challenges |
| **Timing** | **Live** (a weekend event with a scoreboard) vs **continuous** (always-on platforms you can use any time) | Live events give pressure and a community; continuous platforms give regular practice |
| **Focus** | **Offensive** (exploit, crack, pwn) vs **defensive** (investigate a PCAP, logs, memory, a phishing email) | Both help: you defend better when you've done the attack yourself |
| **Realism** | "Totally realistic" vs "possible but nobody would do it" | Realistic ones build daily skill; exotic ones widen your idea of what attackers *can* do |

**[Supplement]** Where to find them (2026): **CTFtime** (`ctftime.org`) lists upcoming live CTFs worldwide with dates and difficulty ratings. Long-running live events include **picoCTF** (beginner-friendly, run by a university), **CSAW CTF**, **PlaidCTF**, **DEF CON CTF** (qualifiers and final), **DownUnderCTF** (Australian, beginner to hard) and **Flare-On** (Google's annual reverse-engineering challenge). For always-on practice: **OverTheWire** (Linux and wargames), **Hack The Box** and **TryHackMe** (both have defensive/SOC paths), **Root Me**, **CyberDefenders** and **Blue Team Labs Online** (blue-team investigations), and **LetsDefend** (a simulated SOC alert queue). Some sites on older lists have closed or changed — check before you sign up.

### Worked example: a defender-style jeopardy challenge { #ctf-example }

Here is an invented challenge of the kind you'll meet in a forensics category.

> **"Lunch Break" (150 points).** A user at Brolga Logistics says their PC "went weird" just after lunch. You get `lunchbreak.pcap`. Questions: (1) What is the IP of the infected host? (2) From which host name was the first suspicious file downloaded? (3) What is the flag hidden in the second-stage request?

**Step 1 — what is in the capture?** Start wide before going deep. `capinfos` summarises the file; `tshark -z conv,ip` shows who talked to whom.

```text
$ tshark -r lunchbreak.pcap -q -z conv,ip
================================================================================
IPv4 Conversations
                                   |       <-      | |       ->      | |     Total     |
                                   | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |
10.20.30.45     <-> 203.0.113.80    412   521 kB      198    18 kB      610   539 kB
10.20.30.45     <-> 10.20.30.2       96    11 kB       96     8 kB      192    19 kB
10.20.30.45     <-> 198.51.100.23    40    4 kB        52    9 kB       92    13 kB
================================================================================
```

- `-r lunchbreak.pcap` reads the file instead of capturing live.
- `-q` stays quiet (no per-packet output), and `-z conv,ip` prints the IP conversation statistics at the end.
- Every conversation includes `10.20.30.45`, so that's the only internal client that matters here — **answer 1 is probably `10.20.30.45`**. `10.20.30.2` is likely the internal DNS server (small, even traffic). The big download (521 kB *towards* the client) is from `203.0.113.80`.

**Step 2 — what was requested over HTTP?**

```text
$ tshark -r lunchbreak.pcap -Y 'http.request' \
    -T fields -e frame.time_relative -e ip.src -e http.host -e http.request.uri -e http.user_agent
12.41   10.20.30.45  cdn.menu-of-the-day.example   /images/lunch.png           Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...
13.02   10.20.30.45  cdn.menu-of-the-day.example   /files/menu_invoice.js      Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...
19.88   10.20.30.45  update.halfmoon-cdn.example   /gate.php?id=RkxBR3tsdW5jaF9...  Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)
```

- `-Y 'http.request'` is a **display filter**: keep only packets that are HTTP requests.
- `-T fields` with several `-e` options prints only the chosen fields as columns — here the time since the capture started, source IP, `Host` header, requested path and User-Agent.
- Reading the output: a picture, then a **`.js` file** called `menu_invoice.js` from the same host (a script pretending to be a document — the classic lure from the [file analysis](../file-analysis/index.md) section), then six seconds later a request to a **different** host with an **old-fashioned User-Agent** (`MSIE 7.0` on Windows 7 — not what this Windows 10/11 browser sent a moment earlier). That change of User-Agent is a strong sign the second request came from a script, not the browser. **Answer 2: `cdn.menu-of-the-day.example`.**

**Step 3 — decode the parameter.** The `id` value starts with `RkxBR3`, which is what `FLAG{` looks like in Base64 (a pattern worth memorising). Extract the full value and decode it:

```text
$ tshark -r lunchbreak.pcap -Y 'http.request.uri contains "gate.php"' -T fields -e http.request.uri \
    | sed 's/.*id=//' | base64 -d
FLAG{lunch_is_not_an_invoice}
```

- The display filter keeps only the request to `gate.php`; `sed 's/.*id=//'` deletes everything up to and including `id=`; `base64 -d` decodes the rest. **Answer 3: `FLAG{lunch_is_not_an_invoice}`.**

What this trained, in real SOC terms: start with conversations before packets (scope first), read HTTP requests as a story, notice a User-Agent change between two requests from one host, and recognise Base64. In ATT&CK terms the scenario is phishing leading to a user running a malicious script — **T1204.002** (User Execution: Malicious File) and **T1059.007** (Command and Scripting Interpreter: JavaScript) — followed by C2 over web protocols (**T1071.001**). The puzzle was artificial; the skills were not.

## Podcasts { #podcasts }

Podcasts are learning you can do with your hands busy: commuting, cleaning, exercising. They won't replace hands-on practice, but they keep you **current** and expose you to ideas, vocabulary and stories you wouldn't otherwise meet.

| Type | What you get | Examples (2026 — check they are still publishing) |
| --- | --- | --- |
| **Daily news** | The most important security news in 5–20 minutes | CyberWire Daily; a few community-run daily "storm" briefings from incident-handler communities |
| **Weekly news and analysis** | News with expert commentary | Risky Business (Australian, long-running), Security Now |
| **Technical / blue team** | Detection, hunting, IR and threat-intel deep dives | Vendor threat-research shows (e.g. Talos Takes), Enterprise Security Weekly, blue-team-focused interview series |
| **Story and interview** | How real incidents unfolded, careers, people | Darknet Diaries, Cyber Security Interviews |

**[Supplement] A weekly routine that actually sticks** (invented example for a 40-minute round-trip commute):

| Day | Morning commute (20 min) | Evening commute (20 min) |
| --- | --- | --- |
| Mon–Fri | Daily news show (5–10 min) + one note in a "things to check" list | Alternating: technical show / story show |
| Weekend | — | One conference talk recording that matches the quarterly goal |

The note-taking is the important part. "Heard about a new phishing kit that uses calendar invites" becomes, on Monday, a quick check of whether your mail logs would show it — which turns passive listening into a detection idea.

## Home labs { #home-lab }

### Why build one { #why-lab }

You can read about VLANs, SPAN ports, domain controllers and Sysmon forever and still not *see* how they fit. A home lab is a model railway of a company network: smaller and cheaper, but with real tracks, real signals and real trains, so you can watch exactly what happens when something goes wrong — and break it without hurting anyone. It takes surprisingly little hardware: one decently equipped machine and a few hundred dollars of network gear can imitate a multi-segment corporate network with VLANs, full traffic capture, several wireless networks and enterprise-grade virtualisation.

### A starter parts list { #parts }

| Component | What to look for | Why | Invented example |
| --- | --- | --- | --- |
| **Server or workstation** | Quiet, desktop form factor (no rack needed); a refurbished business workstation or small tower server is fine | Runs every VM; noise matters if it lives in your study | Refurbished workstation, 8 cores, 64 GB RAM |
| **CPU features** | Hardware virtualisation (**Intel VT-x / AMD-V**) and IOMMU (**Intel VT-d / AMD-Vi**) enabled in firmware | Required for hypervisors; IOMMU lets you pass a physical NIC straight to a sensor VM | Check the firmware settings before buying |
| **RAM and cores** | **Lots of RAM** first, then cores; clock speed matters less | Labs run many idle VMs; RAM runs out long before CPU | 64 GB is comfortable, 32 GB is workable with containers |
| **Disks** | Several drives with plenty of space; an SSD for VMs, a large HDD for snapshots, packet captures and logs | Snapshots and PCAP fill disks fast | 1 TB NVMe + 4 TB HDD |
| **Hypervisor** | A type-1 hypervisor (one that runs directly on the hardware) | Enterprise-style virtualisation, snapshots, virtual switches with VLANs | Proxmox VE, VMware ESXi, Hyper-V, XCP-ng — see the 2026 view |
| **Router/firewall** | A small "real" router, or a firewall distribution as a VM | Routing between VLANs, firewall rules and logs, DHCP, DNS | OPNsense or pfSense VM; or a small hardware router |
| **Switch** | A **smart** (web-managed) switch with **802.1Q VLAN tagging** and **port mirroring** | VLANs for segments; a mirror port feeds your sensor | 8-port smart switch, fanless |
| **Wireless** | An access point that supports **multiple SSIDs mapped to VLANs** | Separate "home", "lab" and "IoT" wireless networks | One business-style AP |

**[Supplement] Three kinds of switch.** *Unmanaged* switches can't do VLANs or mirroring — avoid them for a lab. *Smart* switches do VLANs and a mirror port through a web page and are usually fanless and cheap — the sweet spot. *Fully managed* switches do everything (CLI, SNMP, ACLs) but are pricier and often loud. Any smart switch that supports VLAN tagging and a mirror port is enough.

**[Supplement] Keep a backup internet path.** If your home router becomes a VM on the lab server, then a server crash, a bad update or a power cut while you are away also takes the household offline. Keep the ISP's router or a small spare router ready to swap in — and don't lab on the network that runs your home.

### A RAM budget for the first lab { #ram-budget }

| VM / container | Role | vCPU | RAM |
| --- | --- | --- | --- |
| `fw01` (OPNsense) | Router/firewall between VLANs, DHCP, DNS forwarder | 2 | 2 GB |
| `dc01` (Windows Server evaluation) | Domain controller, DNS for `lab.example` | 2 | 4 GB |
| `ws01`, `ws02` (Windows 11 evaluation) | Domain-joined "employee" PCs with Sysmon | 2 each | 6 GB each |
| `srv01` (Linux) | File/web server, syslog source | 1 | 2 GB |
| `sensor01` (NSM distribution with Zeek, Suricata and search) | Receives the mirror port; stores logs and PCAP | 4 | 24 GB |
| `atk01` (Linux attack VM) | Generates attack traffic, in the lab only | 2 | 4 GB |
| Containers (on `srv01` or a container host) | Small web apps, a mail catcher, a log shipper | — | 2 GB total |
| **Total** | | | **≈ 50 GB** |

Reading it: the sensor is the hungriest piece — full packet capture plus a search engine needs memory, and network security monitoring distributions publish minimums that are worth checking before you size the machine. Everything else is modest. On a 32 GB machine you'd shrink the sensor (Zeek and Suricata alone, logs shipped elsewhere) and run the small services as **containers**, which share one kernel and use a fraction of a full VM's RAM.

### A VLAN and addressing plan { #vlan-plan }

| VLAN | Name | Subnet | What lives there | Firewall policy (simplified) |
| --- | --- | --- | --- | --- |
| 10 | `MGMT` | `10.10.10.0/24` | Hypervisor, switch and AP management | Reachable only from your admin laptop |
| 20 | `CORP` | `10.10.20.0/24` | `ws01`, `ws02` | Out to the internet via the firewall; to `SERVERS` on needed ports |
| 30 | `SERVERS` | `10.10.30.0/24` | `dc01`, `srv01` | Inbound from `CORP` on AD/web ports only |
| 40 | `ATTACK` | `10.10.40.0/24` | `atk01` | To `CORP`/`SERVERS` only; **no internet** |
| 50 | `DIRTY` | `10.10.50.0/24` | Malware detonation VMs (later) | **No route anywhere**; fully isolated |
| 60 | `WIFI-IOT` | `10.10.60.0/24` | Test SSID for phones and gadgets | Internet only |

This mirrors the segmentation you met in [Layer 2 and Layer 3 containment](../containment/layer2-layer3.md): routing between VLANs happens only through the firewall, so every cross-segment connection produces a firewall log, and the attack and dirty VLANs can't reach your real home network or the internet.

**Feeding the sensor.** On the smart switch, set the port connected to the hypervisor's trunk as the mirror **source** (both directions) and the port connected to a spare NIC on the server as the mirror **destination**, then pass that NIC to `sensor01`. On a single-box lab you can mirror inside the virtual switch instead. A typical smart-switch web page boils down to settings like these:

```text
Port Mirroring:        Enabled
Destination port:      Port 8        # cable to the NIC passed through to sensor01
Source ports:          Port 1        # trunk to the hypervisor (VLANs 20,30,40 tagged)
Direction:             Both (ingress + egress)
```

- **Destination port** is where the copies come out; the sensor's capture interface should have no IP address so it only listens.
- **Source ports** are the ports whose traffic is copied; mirroring the trunk sees all inter-VLAN traffic in one place.
- **Both** directions, or you'll see only half of every conversation — which makes Zeek's connection states look broken.

### A first exercise: generate, then find { #first-exercise }

The point of the lab is a loop: **do** a technique, **find** its traces, **write** a detection, **repeat**. A good first loop is scheduled-task persistence (**T1053.005**, Scheduled Task/Job: Scheduled Task), because it shows up in several data sources at once.

1. **Prepare logging.** On `ws01`, enable process creation auditing with command lines (event **4688**) and *Audit Other Object Access Events* (needed for **4698**), and install Sysmon with a community configuration ([Windows logging](../windows-logging/index.md)).
2. **Do the technique** (on `ws01`, as a lab user):

    ```text
    C:\> schtasks /create /tn "OneDriveSyncCheck" /tr "C:\Users\Public\sync.exe" /sc onlogon /ru SYSTEM
    SUCCESS: The scheduled task "OneDriveSyncCheck" has successfully been created.
    ```

    - `/create` makes a task; `/tn` is its name — attackers like names that blend in, like `OneDriveSyncCheck`.
    - `/tr` is the program it runs (an executable in a public folder — a red flag on its own).
    - `/sc onlogon` runs it at every logon (persistence); `/ru SYSTEM` runs it with the highest local privileges.

3. **Find it.** The same action should now appear three times:

    | Source | What you should see | Meaning |
    | --- | --- | --- |
    | Security **4688** | `NewProcessName: C:\Windows\System32\schtasks.exe`, `CommandLine` with `/create ... /ru SYSTEM`, parent `cmd.exe` | **4688 = a new process was created.** It fires for every program start (when the audit policy is on) and, with command-line logging, shows exactly what was typed — attackers care because it records their tools and arguments, which is why they prefer living-off-the-land binaries that look normal |
    | Security **4698** | `TaskName: \OneDriveSyncCheck`, `TaskContent` XML containing `<Command>C:\Users\Public\sync.exe</Command>` and a `LogonTrigger` | **4698 = a scheduled task was created.** It fires when any task is registered and contains the full task definition — attackers care because scheduled tasks are one of the most common persistence and remote-execution methods, and this event exposes the payload path |
    | Sysmon **1** | Process create for `schtasks.exe` with hashes, parent process and the logon ID | The same start as 4688 but richer (hashes, parent command line) |

4. **Write the detection.** For example, in plain logic: *alert when a scheduled task is created whose action runs a program from a user-writable folder (`\Users\Public\`, `\AppData\`, `\Temp\`) or runs as SYSTEM from an interactive user's session.* Then turn it into a Sigma rule ([sharing analytics with Sigma](../detection-rules/sigma-sharing.md)) and check how noisy it is against a week of normal lab activity.
5. **Repeat** with the next technique. After a few months you have a personal library of "what this attack looks like in our logs" — exactly the mental representations the [next page](soft-skills-mastery.md#mastery) says experts are made of.

The same lab also shows the network side. A Zeek `conn.log` line from `sensor01` during a later C2 exercise might look like this:

```text
#fields ts  uid  id.orig_h  id.orig_p  id.resp_h  id.resp_p  proto  service  duration  orig_bytes  resp_bytes  conn_state
1764061265.10  CzL1aB3  10.10.20.21  50123  10.10.40.15  8443  tcp  ssl  0.41  517  1204  SF
```

- `id.orig_h 10.10.20.21` is `ws01`; `id.resp_h 10.10.40.15` is `atk01` acting as a C2 server on port `8443`.
- `service ssl` means Zeek recognised TLS on a non-standard port; `conn_state SF` means a normal, complete connection.
- Repeated every 60 seconds with similar byte counts, these lines are the beaconing pattern you learnt to spot in the network part — now you know exactly what produced them.

### Cloud labs { #cloud-labs }

If you don't want hardware at home, the same lab can be built in a cloud account. The trade-off is money: you swap a one-off hardware cost for an **ongoing** bill, which is fine as long as you **shut it down** when you finish. Set a billing alert, use auto-shutdown schedules, and never put a deliberately vulnerable VM on a public IP. Many cloud providers also forbid some kinds of testing or malware handling in their terms — read them before you detonate anything.

**[Supplement]** There is also a middle path: some free projects publish ready-made detection labs (a domain, Windows clients with Sysmon, a SIEM) that you deploy with scripts, and several training platforms offer browser-based SOC labs. They are a fast start; building your own teaches more about how the pieces connect.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    The two development axes, learning from conferences, CTFs and podcasts, and a home lab that imitates a segmented company network are all as valid as ever. Community events have grown rather than shrunk, defensive CTF and SOC-simulation platforms are far more plentiful than a few years ago, and "lots of RAM, several disks, VLAN-capable switch, mirror port, containers" is still the right recipe for a lab. Skills, not just headcount, are now the main gap teams report: the ISC2 2025 workforce study found 59% of respondents reporting critical or significant skills shortages (up from 44% the year before), with AI and cloud security the most-cited gaps — a good argument for owning your own growth.

!!! info "[Changed] What has changed"
    - **Hypervisor licensing changed.** After Broadcom bought VMware, the free ESXi edition was withdrawn in early 2024 and only came back quietly with ESXi 8.0 Update 3e in April 2025. Many home-labbers moved to **Proxmox VE** (open source; version 9.0 released August 2025), XCP-ng or Hyper-V in the meantime. Check the current licence terms before building on any one platform.
    - **Router/firewall choices.** pfSense is now split into a free Community Edition and a commercial Plus edition; **OPNsense** (a fork) is a popular fully open-source alternative. Hardware routers from older lists may be discontinued — the requirement (VLANs, firewall logging, DHCP/DNS) matters more than the brand.
    - **Lists date quickly.** Several CTF platforms and podcasts on lists from a few years ago have stopped or changed (for example, some vendor podcasts ended after company mergers, and Google Podcasts shut down in 2024, so use another podcast app). New defender-focused platforms (CyberDefenders, Blue Team Labs Online, LetsDefend, SOC paths on Hack The Box and TryHackMe) and **DownUnderCTF** for Australians have become standard starting points. Kiwicon was succeeded by **Kawaiicon**.
    - **Containers and infrastructure as code** are now the normal way to build labs: write the lab once (compose files, scripts, templates) and rebuild it from scratch in minutes. Snapshots stop being your only safety net.
    - **AI-assisted learning.** AI assistants can explain an unfamiliar log, generate practice data or quiz you, and many platforms now include AI tutors. Useful for speed — but check every answer against the data, and don't paste real case data into public AI tools.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Never let a lab touch your work network or your real home network.** Keep attack and malware VLANs with **no route out**, don't reuse real passwords, and never bring work data, work accounts or classified material into a personal lab. For anyone in government or defence roles, check your organisation's rules on personal labs, conference attendance and CTF participation (some events and platforms raise security-clearance or reporting questions).
    - **Don't detonate real malware until the isolation is proven.** Test with harmless traffic that the dirty VLAN really can't reach the internet or your other networks first.
    - **Don't trust old hardware blindly.** Older refurbished workstations may lack firmware updates or virtualisation features required by current hypervisors and Windows 11; check CPU support and firmware updates before buying.
    - **Don't leave cloud labs running.** A forgotten VM or a public IP on a vulnerable box is a bill and a security incident.
    - **Don't treat CTF tricks as the whole job.** CTFs reward finding the one flag; real triage rewards scoping, documentation and knowing when you're done. Balance puzzle practice with realistic, end-to-end investigations.

## Practice questions { #quiz }

### Question 1

A junior analyst says: "Soft skills are for managers. I just want to be the best technical analyst in the SOC." Give two concrete SOC situations where that view would hold them back, and say what to practise instead.

??? success "Answer and explanation"
    Technical findings only matter if they change something, and changing something nearly always needs another person. Examples: (1) **Getting a block or containment approved** — a business owner who can't follow a rambling explanation will say "wait until tomorrow"; a two-paragraph summary with the bottom line first, the evidence and the business impact gets a yes. (2) **Getting a new detection deployed or a log source turned on** — the engineering or platform team has other priorities; persuasion (the cost of *not* doing it, a small pilot) decides whether the idea ships. Others: a shift hand-over that loses a live lead; a leadership briefing during an incident. What to practise: writing every case summary "bottom line first" and asking for peer feedback, presenting one detection or lesson learned to the team each quarter, and later a short talk at a local community conference. These are skills that improve with practice and feedback, just like packet analysis.

### Question 2

You want to build a home lab to practise network security monitoring. You have one 32 GB machine and a budget of a few hundred dollars for networking. What would you buy, how would you segment the lab, and how would you get traffic to your sensor? Name one safety rule.

??? success "Answer and explanation"
    Buy a **smart switch** with 802.1Q VLAN tagging and **port mirroring** (avoid unmanaged switches), and an access point with **multiple SSIDs mapped to VLANs** if you want wireless; run the **router/firewall as a VM** (for example OPNsense) or buy a small hardware router. Make sure the machine has VT-x/AMD-V (and ideally VT-d/AMD-Vi) enabled. Segment into VLANs such as management, corporate clients, servers, an attack VLAN with no internet, and later an isolated "dirty" VLAN — with all routing between them through the firewall so every cross-segment connection is logged. Feed the sensor by mirroring the hypervisor trunk port (both directions) to a destination port cabled to a NIC passed through to the sensor VM, or mirror inside the virtual switch. With 32 GB, keep the sensor lean (Zeek and Suricata) and run small services as containers. Safety: the lab must not route to your home or work network, attack and malware segments get **no internet**, and keep a backup internet path in case the router VM goes down.

### Question 3

In a CTF packet capture, one internal host makes two HTTP requests six seconds apart. The first has a Windows 10/11 Chrome-style User-Agent; the second, to a different host name, has `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)` and a query string starting `id=RkxBR3`. What do these two details suggest, and how would you confirm?

??? success "Answer and explanation"
    The **User-Agent change** between two requests from the same host, seconds apart, suggests the second request was **not made by the browser** but by a script or a piece of malware with a hard-coded (and outdated) User-Agent — MSIE 7 on Windows 7 doesn't match the host's real browser or OS. The parameter starting `RkxBR3` is the **Base64 encoding of `FLAG{`** (in a real case, Base64 in a parameter often carries a host ID or stolen data). To confirm: list all HTTP requests in time order with `tshark -Y 'http.request' -T fields ...` to see what was downloaded just before (a script file like `.js` would explain the change), extract the parameter and decode it with `base64 -d`, and check whether the second host also appears in DNS queries and repeats over time (beaconing). In ATT&CK terms that sequence is user execution of a malicious file (T1204.002) running a script (T1059.007) that calls back over web protocols (T1071.001).

## Related { #related }

- [Analyst Growth — section overview](index.md)
- [Soft skills, prioritisation and deliberate practice](soft-skills-mastery.md) — the next page
- [Growth, skills, empowerment and creativity](../soc-life/growth-skills-empowerment.md) — growth in the human capital model, purple teaming and tabletop exercises
- [Burnout and the SOC human capital model](../soc-life/burnout-human-capital.md) — why growth keeps analysts in the job
- [Layer 2 and Layer 3 containment](../containment/layer2-layer3.md) — VLANs, segmentation and mirror ports in a real network
- [Windows logging](../windows-logging/index.md) and [important events](../important-events/index.md) — the events your lab exercises should produce
- [Training resources](../../../learning/resources.md) and [purple-team loop](../../../learning/purple-team-loop.md) — practice platforms and the lab loop
- [PCAP IR labs](../../pcap-ir-labs/index.md) — packet-capture investigations to practise on
