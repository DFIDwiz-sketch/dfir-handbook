---
title: "3.5 — Lab guide: tracking lateral movement with NetFlow"
tags:
  - training
  - network-forensics
  - netflow
  - lateral-movement
  - lab
---

# 3.5 — Lab guide: tracking lateral movement with NetFlow { #lab-lateral-movement }

!!! abstract "Scope of this lesson"
    - Starting from the lead found in lesson 3.4 (user PC `10.10.6.23`), use nfdump to follow **where it went next** inside the network
    - The five shapes lateral movement leaves in flows: never-before-seen pairs, direction that doesn't fit the role, out-of-hours timing, chains (hops) and the shape of the connection
    - [Caution] "Who opened the connection" and "which way the data flowed" are different questions. Reading both directions with `-B` and `%ibyt`/`%obyt` (tested)
    - Writing and using a short script (`hops.py`) to find chains
    - [Caution] What is **missing** from the core switch's flows: the sweep (scan) inside the user segment and PC-to-PC SMB. Filling the gap with sensor flows
    - Pulling it together as a timeline, and noting what flows alone can't tell you and what other evidence to fetch

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this working environment (Ubuntu 24.04) on 2026-12-09, using only nfdump 1.7.3 and the Python 3 standard library. The data is the week of flows (`flows/core`, `flows/user`) for the fictional company built in lesson 3.4, and the whole case is **(Hypothetical)**. Every command was run with `TZ=Asia/Seoul`, so times are shown in Korea Standard Time (KST).

## 0. Lab overview { #overview }

**Goal.** Lesson 3.4 handed us one lead: "user PC `10.10.6.23` has been calling out to the internet at regular intervals since Tuesday". Starting there, we use flows alone to sketch **which internal machines were reached through that PC, and in what order**. Then we separate what the sketch confirms from what is still a guess.

**Why it matters.** The first machine an attacker compromises is rarely the one they're after. The target is usually a database, a file server or a domain controller, and getting there means moving around inside the network. Miss that movement and you'll clean up one PC and close the case while the attacker still has a foothold somewhere else. Some machines will have had their endpoint logs wiped, or never kept them in the first place. That is where flows, which **show the connections between many machines in one place**, really earn their keep.

**Approach.** Look broadly, filter by time, compare against normal, read the direction, and link the chain. Finally, ask whether there's a part of the network the core switch can't see.

**Figure 1. How this lab runs**

```mermaid
flowchart TD
    A["Starting point<br/>lead from 3.4: 10.10.6.23"] --> B["Look broadly<br/>a week of internal peers"]
    B --> C["Filter by time<br/>admin ports, night by night"]
    C --> D["Compare with normal<br/>never-before-seen pairs"]
    D --> E["Read the direction<br/>who opened it, where the data went"]
    E --> F["Link the chain<br/>B→C while A→B is open"]
    F --> G{"Any segment the<br/>core switch can't see?"}
    G -- Yes --> H["Check sensor flows<br/>inside the user segment"]
    G -- No --> I["Timeline and interpretation"]
    H --> I
    I --> J["Confirm with other evidence<br/>logon and share-access records, packets"]
```

**What to look for:** steps B to F throw **different questions at the same data**. No single question gives you the answer. And don't skip the fork at G: nothing in the core switch's flows doesn't mean nothing happened. J at the bottom sits outside this lab, but it's there as a reminder that the picture you build from flows is **a hypothesis to test against other evidence**.

## 1. Preparation: the data from lesson 3.4, and time zones { #prepare }

If you finished lesson 3.4, its folder will have `flows/core` (what the core switch saw) and `flows/user` (what the sensor on the user segment `10.10.6.0/24` saw). If not, build them first with `mk34.py` and the `nfpcapd` commands in [lesson 3.4, section 1](lab-visual-flow-analysis.md#prepare). The same script gives the same data (the random seed is fixed).

**(Hypothetical)** A quick reminder of the company layout. The 20 user PCs are `10.10.6.11`–`.30`, the two admin PCs are `10.10.5.11` and `10.10.5.12`, and the servers are on `10.10.1.0/24` (domain controller `.10`, file server `.20`, intranet web `.40`, database `.50`). The backup server is `10.10.2.30` and the printer is `10.10.6.250`. The core switch handles traffic between segments and out to the internet; traffic within the same /24 never passes through it.

We'll start this lesson by getting the time zone right.

```bash
export TZ=Asia/Seoul
nfdump -R flows/core -q -t 2026/11/09.00:00:00-2026/11/09.00:10:00 -o 'fmt:%ts %sa %da %dp' | head -1
TZ=UTC nfdump -R flows/core -q -t 2026/11/09.00:00:00-2026/11/09.00:10:00 -o 'fmt:%ts %sa %da %dp' | head -1
```

- `export TZ=Asia/Seoul`: makes nfdump in this shell use Korean time. Every command in this lesson assumes it.
- Second line: the first flow in the ten minutes from midnight on 9 November. The time in `-t` and the times printed are **both interpreted as KST**.
- Third line: the same command, run once with `TZ=UTC` for comparison.

**(Actual output)**

```text
2026-11-09 00:00:00.000       10.10.1.10       192.0.2.53     53
2026-11-09 00:00:06.746       10.10.6.12       10.10.1.10     53
```

Same "midnight to ten past on 9 November", different answers. The first line is midnight KST: the domain controller forwarding DNS. The second is midnight UTC, which is **9 am KST**: a user PC making a DNS query as its owner arrives for work. nfdump interprets the times you give `-t` and the times it prints **in the time zone of the shell running it**. In an investigation like this one, where "night", "small hours" and "business hours" matter, that one line can change the conclusion. It's a separate matter from the collector having run in UTC (file names in UTC, [lesson 3.3, section 3.3](nfcapd-nfdump.md#time-zones)): here we're setting **the time zone of whoever is asking the questions** to match the site of the incident.

## 2. The shapes lateral movement leaves in flows { #shape }

**Situation.** Lesson 3.4 turned up one suspicious PC. The question now is "where did the attacker go from there?"

**Why do we need this?** As above, the target is usually somewhere else. The stage where an attacker moves from the machine they first got into on to other machines, widening their privileges and reach, is called **lateral movement**. MITRE ATT&CK treats it as its own tactic (TA0008). So why is it hard to find?

**Analogy: a building's access-card log.** Picture an office building where swiping through the front door and the door on each floor leaves a record. A single line such as "a third-floor staff member's card opened the fifth-floor plant room at 2 am" tells you a lot. Flows are similar: connections passing from one segment to another are recorded as "who, when, where to, how much". And just as walking from desk to desk on the same floor never goes through a door and leaves no record, the core switch never sees traffic within a single segment.

**Where the analogy breaks down.** Three ways. First, a card log has a person's name; a flow has **only addresses**. Flows can't tell you which account was used. Second, a card swipe is one line, but a long conversation is split into several flow records ([lesson 3.1, section 2.4](netflow-concepts.md#long-flows)) and each direction is recorded separately. Third, a swipe doesn't tell you what someone did in the room. Likewise, flows **have no content**: no file names, no commands.

**How it actually works.** So why is it hard to find? Because the routes attackers use are **the same routes administrators use**. Rather than bringing in some new malicious protocol, they use the management features already built into Windows. The table below lists the management connections you'll meet most often in flows.

| Used for | Protocol | Default port | Typical shape in flows |
| --- | --- | --- | --- |
| File sharing, admin shares (`C$`, `ADMIN$`) | SMB | TCP 445 | Several short connections; large in one direction when files move |
| Remote desktop | RDP | TCP 3389 (UDP 3389 too) | Minutes to hours, small packets both ways at a steady rate |
| Remote commands (PowerShell remoting etc.) | WinRM | TCP 5985 (HTTP), 5986 (HTTPS) | Short to medium, small volumes |
| Remote service and task management | RPC/DCOM | TCP 135, then a dynamic port | A short query to 135, then a new connection to a high port |
| Remote shell, file copy | SSH | TCP 22 | Long and small if interactive, large in one direction if copying |
| Account and group lookups | LDAP | TCP 389, 636 | Normally small; large responses for bulk queries |

Seeing port 445 or 3389 doesn't mean an attack. Administrators use those ports every day. So we look at **context, not ports**. This lab uses five kinds of context.

1. **Never-before-seen pairs.** Is this combination of source, destination and destination port new compared with normal?
2. **Direction that doesn't fit the role.** Is it a direction the machine's role doesn't explain, such as a user PC opening a connection to an admin PC?
3. **Timing.** Is it at a time when people aren't working? Can you tell it apart from automated jobs (backups and so on) that normally run then?
4. **Chains (hops).** While A was connected to B, did B open a new connection to C? That's the classic shape of an attacker using B as a **stepping stone**.
5. **Shape of the connection.** One packet each to many addresses (a sweep)? Long, small and steady (interactive)? Large in one direction (bulk transfer)? ([lesson 3.2, section 6.2](netflow-collection-and-limits.md#behaviour-shape))

Any one of these is weak on its own. A new pair might be a new starter or a new server; a night-time connection might be a scheduled job. Suspicion grows **when several kinds of context land in the same place**. From section 3 on, we apply the five in turn.

## 3. Start broad: a week of internal peers { #start-wide }

**Goal.** See at a glance **which internal machines** the starting PC talked to over the week.

```bash
nfdump -R flows/core -q -A srcip,dstip,dstport -O bytes -n 20 \
  -o 'fmt:%ts %te %sa %da %dp %fl %pkt %byt' 'src ip 10.10.6.23 and dst net 10.0.0.0/8'
```

- `-R flows/core`: reads the whole core switch flow folder, i.e. the full week.
- `-A srcip,dstip,dstport`: groups records with the same source, destination and destination port into one line, so each line means "who talked to which service on which machine".
- `-O bytes -n 20`: sorts by bytes and shows only the top 20 lines. That's `-n`, not `-c` ([lesson 3.3, section 8.3](nfcapd-nfdump.md#aggregate-b)).
- `-o 'fmt:…'`: prints first seen, last seen, addresses, port, number of records grouped (`%fl`), packets and bytes.
- `'src ip 10.10.6.23 and dst net 10.0.0.0/8'`: keeps only records the starting PC **sent** to internal destinations. Leaving out the response direction on purpose gets us close to "connections this PC opened".

**(Actual output)**

```text
2026-11-12 03:20:44.000 2026-11-12 03:28:01.988       10.10.6.23       10.10.5.12    445     5   174710    7.1 M
2026-11-09 09:24:50.656 2026-11-13 18:10:08.228       10.10.6.23       10.10.1.20    445   179    12203    3.3 M
2026-11-12 02:03:41.000 2026-11-12 03:35:41.003       10.10.6.23       10.10.5.12   3389    19     3670   512632
2026-11-09 09:20:01.587 2026-11-13 17:14:29.114       10.10.6.23       10.10.1.40    443    89     2326   246364
2026-11-09 08:48:31.269 2026-11-13 14:35:28.382       10.10.6.23       10.10.1.10    389    54      881    77907
2026-11-09 08:48:36.069 2026-11-13 18:10:36.488       10.10.6.23       10.10.1.10     53   770      770    49342
2026-11-09 08:48:31.569 2026-11-13 08:41:40.690       10.10.6.23       10.10.1.10    445     5       40    14100
2026-11-09 08:48:31.069 2026-11-13 08:41:39.940       10.10.6.23       10.10.1.10     88     5       30     8200
```

**Result.** Only eight peers. Six of the lines are ordinary work running from Monday morning to Friday evening: the file server (`.20:445`), the intranet web server (`.40:443`), and LDAP, DNS, SMB and Kerberos (88) on the domain controller. What stands out are the two lines to admin PC `10.10.5.12`. Both appear **only in the small hours of Thursday**.

**Interpretation.** A few things to point out.

- **The 3389 line has a `%fl` of 19.** A single RDP connection lasting 92 minutes, from 02:03:41 to 03:35:41, was cut into 19 pieces by the five-minute active timeout (lesson 3.1, section 2.4). Don't read record counts as connection counts.
- **The 7.1M "sent" on the 445 line is mostly ACKs, not requests.** 174,710 packets for 7.1 MB is about 41 bytes per packet: the size of a bare acknowledgement (ACK) with headers and no content. It means this PC **received a lot**, and the amount received sits in the opposite-direction records (section 6).
- **A week's totals bury Wednesday night.** As we'll see, the PC also connected to the domain controller and the file server at 9 pm on Wednesday. In the table above, though, those connections are merged into the same lines as weekday work and vanish. Looking broadly is only the start; next we need to **filter by time**.

## 4. Filter by time: the same question, night after night { #nights }

**Goal.** Night by night, look at connections between internal machines on **admin ports** after people have gone home (7 pm to 7 am the next day). We don't restrict this to the starting PC: if the attacker has already moved on, the next machine will be the source.

```bash
for d in 09 10 11 12 13 14 15; do
  n=$(printf '%02d' $((10#$d + 1)))
  echo "== night of 11/$d =="
  nfdump -R flows/core -q -t "2026/11/$d.19:00:00-2026/11/$n.07:00:00" \
    -A srcip,dstip,dstport -O tstart -o 'fmt:%ts %sa %da %dp %fl %byt' \
    'src net 10.0.0.0/8 and dst net 10.0.0.0/8 and dst port in [22 135 389 445 3389 5985 5986]'
done
```

- `for d in 09 … 15`: works through seven nights, 9 to 15 November.
- `n=$(printf '%02d' $((10#$d + 1)))`: builds the next day's date as two digits. `10#` is bash notation that stops `09` being misread as octal.
- `-t "…$d.19:00:00-…$n.07:00:00"`: 7 pm that day to 7 am the next. Because we set `TZ=Asia/Seoul` in section 1, that's night-time in KST.
- `-A srcip,dstip,dstport -O tstart`: one line per pair, sorted by first-seen time.
- The filter keeps only flows where both ends are internal and the destination port is one of the admin ports from the table in section 2.

**(Actual output)**

```text
== night of 11/09 ==
2026-11-10 01:00:03.000       10.10.1.20       10.10.2.30     22     1  161.2 M
== night of 11/10 ==
2026-11-11 01:00:03.000       10.10.1.20       10.10.2.30     22     1  158.7 M
== night of 11/11 ==
2026-11-11 21:05:11.000       10.10.6.23       10.10.1.10    389     6    29867
2026-11-11 21:06:28.141       10.10.6.23       10.10.1.20    445     1    11120
2026-11-12 01:00:03.000       10.10.1.20       10.10.2.30     22     1  159.3 M
2026-11-12 02:03:41.000       10.10.6.23       10.10.5.12   3389    19   512632
2026-11-12 02:11:02.000       10.10.5.12       10.10.1.10    445     1     8673
2026-11-12 02:11:10.169       10.10.5.12       10.10.1.20    445     1     6715
2026-11-12 02:11:22.069       10.10.5.12       10.10.1.40    445     1     6960
2026-11-12 02:11:37.226       10.10.5.12       10.10.1.50    445     1     9041
2026-11-12 02:15:30.000       10.10.5.12       10.10.1.50   3389    10   280174
2026-11-12 02:40:09.000       10.10.1.50       10.10.5.12    445     5  514.6 M
2026-11-12 03:20:44.000       10.10.6.23       10.10.5.12    445     5    7.1 M
== night of 11/12 ==
2026-11-13 01:00:03.000       10.10.1.20       10.10.2.30     22     1  145.0 M
== night of 11/13 ==
2026-11-14 01:00:03.000       10.10.1.20       10.10.2.30     22     1  161.4 M
== night of 11/14 ==
2026-11-15 01:00:03.000       10.10.1.20       10.10.2.30     22     1  150.2 M
== night of 11/15 ==
No matching flows
```

**Result.** Six nights show the same single line: at 1 am the file server sends about 150 MB to the backup server over SSH (22). That's the backup, and it's this company's **normal night-time shape**. The last night is empty because the data ends at midnight on the 16th, so that night's 1 am backup isn't included. And **only the night of the 11th (Wednesday)** has ten extra lines.

**Interpretation.** They fall into three groups.

- **Wednesday 21:05–21:06**: the starting PC connected six times to LDAP (389) on the domain controller and once to SMB on the file server. The PC talks to both servers every day (section 3), so **the pairs themselves are ordinary**. What's odd is the timing and the volume. We come back to this in section 9.
- **Thursday 02:03–03:35**: starting PC → admin PC (RDP) → admin PC to four servers over SMB → RDP to the database → the database sends about 515 MB to the admin PC over SMB → starting PC to the admin PC over SMB. You can already see a chain. Sections 5 to 8 check it piece by piece.
- **The 01:00 backup every night**: same time, similar size, on six of the seven nights. What repeats is probably normal, and you confirm that assumption against the backup job's own records.

[Caution] In nfdump 1.7.3, `-t` keeps only flows whose **start and end both fall inside the window** ([lesson 3.3, section 5](nfcapd-nfdump.md#time-window)). A connection that started at 18:58 and ended at 19:02 is missing from the results above. When the edges of a window matter, widen the window or check either side of the boundary separately.

## 5. Compare with normal: never-before-seen pairs { #new-pairs }

**Goal.** Take "normal" as a baseline and pick out internal connection pairs that **first appeared** after it. Section 4 filtered by time; this time we filter by **novelty**, whatever the time.

The baseline is Monday and Tuesday (9–10 November), compared with Wednesday to Sunday.

```bash
F='src net 10.0.0.0/8 and dst net 10.0.0.0/8 and dst port < 49152'
nfdump -R flows/core -q -t 2026/11/09.00:00:00-2026/11/11.00:00:00 -A srcip,dstip,dstport \
  -o 'fmt:%sa %da %dp' "$F" | awk '{print $1, $2, $3}' | sort -u > base.txt
nfdump -R flows/core -q -t 2026/11/11.00:00:00-2026/11/16.00:00:00 -A srcip,dstip,dstport \
  -o 'fmt:%sa %da %dp' "$F" | awk '{print $1, $2, $3}' | sort -u > after.txt
wc -l base.txt after.txt
comm -13 base.txt after.txt
```

- `F='…dst port < 49152'`: keeps internal-to-internal records whose destination port is below 49152. Response records have the client's ephemeral port (49152–65535 by default on Windows) as their destination port, so this drops most of them. The aim is to keep just "who connected to which service on which machine".
- First `nfdump … > base.txt`: extracts the (source, destination, port) combinations for the baseline, tidies the spacing with `awk`, de-duplicates and sorts with `sort -u`, and saves the result.
- Second `nfdump … > after.txt`: the same for the comparison period.
- `wc -l`: shows how big the two lists are.
- `comm -13 base.txt after.txt`: compares the two sorted lists and prints the **lines only in after**. `-1` hides lines only in base and `-3` hides lines in both.

**(Actual output)**

```text
 146 base.txt
 151 after.txt
 297 total
10.10.1.50 10.10.5.12 445
10.10.5.11 10.10.1.50 3389
10.10.5.11 10.10.1.50 445
10.10.6.23 10.10.5.12 3389
10.10.6.23 10.10.5.12 445
```

**Result.** Of 151 pairs, five are new. Three overlap with Thursday's small hours from section 4 (database → admin PC over SMB, starting PC → admin PC over RDP and SMB). The other two are the **other admin PC**, `10.10.5.11`, connecting to the database over SMB and RDP.

**Adding a condition: are those two new pairs really odd?** Let's check when the `10.10.5.11` lines happened.

```bash
nfdump -R flows/core -q -a -O tstart -t 2026/11/11.00:00:00-2026/11/16.00:00:00 \
  -o 'fmt:%ts %te %sa %da %dp %byt' 'src ip 10.10.5.11 and dst ip 10.10.1.50 and dst port in [445 3389]'
```

- `-a`: stitches pieces with the same 5-tuple back together so we see whole connections ([lesson 3.3, section 8.1](nfcapd-nfdump.md#aggregate-a)).
- The filter keeps only what that admin PC sent to ports 445 and 3389 on the database.

**(Actual output)**

```text
2026-11-12 12:29:00.000 2026-11-12 12:29:00.904       10.10.5.11       10.10.1.50    445    18891
2026-11-12 12:29:05.000 2026-11-12 12:34:05.003       10.10.5.11       10.10.1.50   3389    28732
```

At 12:29 on Thursday the admin PC made a brief SMB connection to the server and, five seconds later, opened a five-minute RDP session. An admin PC managing a server during business hours **fits its role**, and it may simply be that nobody needed to touch that server during the two baseline days. So these two lines are "new pairs" but low priority. Still, the date being Thursday is a bit too close for comfort, so we keep it as something to ask the administrator about.

**Interpretation: what this method missed.** `10.10.5.12 → 10.10.1.50:3389` (50 minutes from 02:15), which we saw in section 4, is **not** in the list above. That admin PC also used RDP to reach the database during weekday business hours in the baseline. The pair was normal; **only the timing** was different. Finding new pairs is good at "who went somewhere for the first time", but it misses an attacker who **uses the usual routes**. That's why you combine section 4's timing with section 5's novelty.

[Caution] The baseline is a period you're **assuming is clean**. If the attacker was already moving before Monday, those connections end up blended into "normal". Even in this data, the starting PC's outbound beacon began at 10:14 on Tuesday, inside the baseline (it's external, so it dropped out of the comparison above). In a real case, put the baseline well before the estimated start of the incident, and note in the report that it could still be contaminated.

## 6. Read the direction: who opened it, and where did the data go? { #direction }

**Goal.** Look at connections coming **into** admin PC `10.10.5.12`, and tell the side that opened the connection apart from the side the data flowed to.

### 6.1 Direction that doesn't fit the role { #role-direction }

An admin PC is normally a **client**. It connects to servers; other machines don't usually connect to it. So first, check whether anything connected into the admin segment on an admin port.

```bash
nfdump -R flows/core -q -A srcip,dstip,dstport -O tstart -o 'fmt:%ts %te %sa %da %dp %fl %pkt %byt' \
  'dst net 10.10.5.0/24 and src net 10.0.0.0/8 and dst port in [22 135 445 3389 5985 5986]'
```

- `-R flows/core`: the whole week this time, no time window.
- The filter: destination in the admin segment (`10.10.5.0/24`), internal source, admin destination port. In other words, "who connected to the management features on the admin PCs?"

**(Actual output)**

```text
2026-11-12 02:03:41.000 2026-11-12 03:35:41.003       10.10.6.23       10.10.5.12   3389    19     3670   512632
2026-11-12 02:40:09.000 2026-11-12 02:51:05.489       10.10.1.50       10.10.5.12    445     5   343869  514.6 M
2026-11-12 03:20:44.000 2026-11-12 03:28:01.988       10.10.6.23       10.10.5.12    445     5   174710    7.1 M
```

Just three lines in a week, all in Thursday's small hours. A user PC opened RDP and SMB connections to the admin PC, and **the database server** opened an SMB connection to the admin PC. A server connecting to a share on an admin PC is a direction that doesn't appear anywhere in this company's normal shape.

### 6.2 Both directions on one line: `-B` { #bidirectional }

But what does "the database to the admin PC, 514.6M" actually mean? Did the database **send** that, or **receive** it? Looking at one direction alone is confusing. Let's put both directions on one line.

```bash
nfdump -R flows/core -q -t '2026/11/12.02:00:00-2026/11/12.03:40:00' -B -O tstart \
  -o 'fmt:%ts %td %sa %da %dp %fl %ipkt %opkt %ibyt %obyt' \
  'src net 10.0.0.0/8 and dst net 10.0.0.0/8 and not port 53'
```

- `-t '…02:00:00-…03:40:00'`: narrows to the incident period in Thursday's small hours.
- `-B`: merges the request and response directions into one line and **guesses** which side is the client so it can put it on the left. The rule is simple: swap if the source port is below 1024 and the destination port is 1024 or above. It can't decide for service ports above 1024, such as 3389, so there's no guarantee the left-hand side is the client.
- `%td`: duration. `%fl`: number of records merged (two directions × number of pieces).
- `%ipkt %opkt %ibyt %obyt`: `%ipkt`/`%ibyt` are the packets and bytes **the left-hand address sent to the right-hand one**; `%opkt`/`%obyt` are the other direction. I checked this against the one-direction record in section 3 (starting PC → admin PC on 3389: 3,670 packets, 512,632 bytes).
- `not port 53`: DNS isn't relevant to this question, so it's left out.

**(Actual output)**

```text
2026-11-12 02:03:41.000     01:32:00.003       10.10.6.23       10.10.5.12   3389    38     3670     3668   512632    2.7 M
2026-11-12 02:11:02.000     00:00:00.782       10.10.5.12       10.10.1.10    445     2       22       30     8673    36552
2026-11-12 02:11:10.169     00:00:00.421       10.10.5.12       10.10.1.20    445     2       14       13     6715    13290
2026-11-12 02:11:22.069     00:00:00.554       10.10.5.12       10.10.1.40    445     2       15       15     6960    16041
2026-11-12 02:11:37.226     00:00:00.713       10.10.5.12       10.10.1.50    445     2       14       14     9041    13033
2026-11-12 02:15:30.000     00:50:00.003       10.10.5.12       10.10.1.50   3389    20     2012     2010   280174    1.5 M
2026-11-12 02:40:09.000     00:02:03.538       10.10.1.50       10.10.5.12    445     2    71970    36291  107.7 M    2.0 M
2026-11-12 02:42:20.256     00:02:19.606       10.10.1.50       10.10.5.12    445     2    66422    33464   99.4 M    1.8 M
2026-11-12 02:44:46.488     00:02:02.128       10.10.1.50       10.10.5.12    445     2    71203    35816  106.6 M    1.8 M
2026-11-12 02:46:56.140     00:01:49.725       10.10.1.50       10.10.5.12    445     2    68245    34286  102.2 M    1.7 M
2026-11-12 02:48:54.048     00:02:11.441       10.10.1.50       10.10.5.12    445     2    66029    33292   98.8 M    1.9 M
2026-11-12 03:20:44.000     00:01:01.679       10.10.6.23       10.10.5.12    445     2    34179    68313    1.4 M  102.4 M
2026-11-12 03:21:50.737     00:01:30.815       10.10.6.23       10.10.5.12    445     2    34458    68875    1.4 M  103.3 M
2026-11-12 03:23:29.270     00:01:38.161       10.10.6.23       10.10.5.12    445     2    35933    71834    1.5 M  107.7 M
2026-11-12 03:25:14.110     00:01:18.051       10.10.6.23       10.10.5.12    445     2    35100    70170    1.4 M  105.2 M
2026-11-12 03:26:36.095     00:01:25.893       10.10.6.23       10.10.5.12    445     2    35040    70036    1.4 M  105.0 M
```

**Result.** Now the direction is clear.

- **02:40–02:51, database → admin PC (445)**: the database opened the connections, and `%ibyt` (what the database sent) is about 100 MB each time, five times, 514,590,231 bytes in total. It looks like the database **wrote** to a share on the admin PC.
- **03:20–03:28, user PC → admin PC (445)**: the user PC opened the connections, but the admin PC did most of the sending (`%obyt`, 523,748,809 bytes in total). It looks like the user PC **pulled** from a share on the admin PC.
- **92 minutes from 02:03, user PC → admin PC (3389)**: 3,670 and 3,668 packets went each way, 0.5 MB from the client and 2.7 MB from the server. A small, steady flow of a little over one packet a second for 92 minutes: a classic **interactive** shape.
- **The four short SMB connections at 02:11**: the admin PC opened sub-second connections to four servers, one after another about 15 seconds apart. Only tens of KB went each way. That's not moving files; it looks more like **checking access or having a poke around**.

**Interpretation.** The side that opened a connection and the side the data flowed to can differ. On the same port 445, the database lines are **uploads** and the user PC lines are **downloads**. Write "the user PC sent 7.1 MB to the admin PC" from one direction alone and you've told the opposite story. In your report, record "who opened the connection" and "which way, and how much, the data flowed" separately.

[Caution] Check your units as well. nfdump's `M` is **10 to the power of 6**: the total printed with `-N` (514,590,231) matches `514.6 M`. Mix it with another tool's MiB (2 to the power of 20) and you'll be out by about 5%.

## 7. Link the chain: `hops.py` { #hops }

**Goal.** Automatically find the shape "while A was connected to B, B opened a connection to C". In section 6 we joined the dots by eye, but with hundreds of machines that gets hard.

**Why it matters.** The heart of lateral movement is the **stepping stone**. If a new connection leaves B for C while an attacker is logged in to B remotely, that connection may have been made by the attacker rather than B's owner. In terms of the access-card analogy: "a third-floor staff member went into the fifth-floor plant room, and then the plant room's card opened the server room".

First, extract just the internal admin connections into a file.

```bash
nfdump -R flows/core -q -N -a -O tstart -o 'fmt:%ts|%te|%sa|%da|%dp|%byt' \
  'src net 10.0.0.0/8 and dst net 10.0.0.0/8 and dst port in [22 135 445 3389 5985 5986]' > admin.txt
wc -l admin.txt
grep '10.10.2.30' admin.txt
```

- `-N`: prints bytes as plain numbers rather than shortening them to `1.1 G`, because a script has to read them. (I left it out the first time, and the script fell over trying to turn `1.1 G` into a number.)
- `-a`: stitches the five-minute pieces back into whole connections, so the 92-minute RDP session becomes one line.
- `-o 'fmt:%ts|%te|…'`: prints start, end, source, destination, destination port and bytes, separated by `|`.
- `wc -l`: shows how many lines there are.
- `grep '10.10.2.30'`: checks the lines involving the backup server. I'll explain why in the results.

**(Actual output)**

```text
3692 admin.txt
2026-11-09 01:00:03.000|2026-11-15 01:04:33.126|      10.10.1.20|      10.10.2.30|    22|1090619951
```

**A trap.** The backup is a connection of about five minutes each night, yet this line looks like **one connection that stayed open for six days, from 9 to 15 November**. The backup program always uses the same client port number, so the 5-tuple is identical every night and `-a` stitched all seven nights into one. So in `-a` output, start and end don't mean "how long the connection was open"; they mean **"when this 5-tuple was first and last seen"**. In an analysis that cares about "while it was open", like chain finding, a line like this can produce bogus chains, which is why we check for it up front. (In this data the backup server never opens connections elsewhere, so it caused no trouble.)

Now the script.

??? note "hops.py (chain-finding script)"
    ```python
    # Find "hops": a connection A -> B, then B opening its own connection to C
    # while the first one is still open (or within GAP seconds after it ends).
    # Input: nfdump lines in the form  start|end|src|dst|dport|bytes  (use -N for plain numbers)
    import sys
    from datetime import datetime
    GAP = float(sys.argv[2]) if len(sys.argv) > 2 else 600
    def ts(s): return datetime.strptime(s.strip(), '%Y-%m-%d %H:%M:%S.%f').timestamp()
    F = []
    for line in open(sys.argv[1]):
        p = [x.strip() for x in line.split('|')]
        if len(p) < 6: continue
        F.append((ts(p[0]), ts(p[1]), p[0][:19], p[2], p[3], p[4], int(p[5])))
    F.sort()
    for t1, e1, s1, a, b, port1, by1 in F:
        for t2, e2, s2, b2, c, port2, by2 in F:
            if b2 == b and t1 <= t2 <= e1 + GAP and (c, port2) != (a, port1):
                note = '  <- back to A' if c == a else ''
                print(f'{s1}  {a} -> {b}:{port1}   then  {s2}  {b} -> {c}:{port2}  (+{int(t2 - t1)}s, {by2} bytes){note}')
    ```

- `GAP`: how many seconds after the first connection ends still count as "carrying on". The default is 600 (ten minutes). An attacker might close their remote session just before a scheduled job fires on B, so we allow a little slack.
- `F.append(…)`: reads each line as (start, end, start as text, A, B, port, bytes).
- Outer loop: looks at every connection A → B.
- Inner loop: among connections whose source is B, finds B → C connections that started between the start of A → B and its end plus GAP.
- `(c, port2) != (a, port1)`: drops B connecting to A **on the same port**, which looks like the other side of the same conversation. But if B opens a new connection to a **different port** on A, it's kept and marked `<- back to A`, because a connection back to the origin is also a sign of a stepping stone.

```bash
python3 hops.py admin.txt 600
```

**(Actual output)**

```text
2026-11-12 02:03:41  10.10.6.23 -> 10.10.5.12:3389   then  2026-11-12 02:11:02  10.10.5.12 -> 10.10.1.10:445  (+441s, 8673 bytes)
2026-11-12 02:03:41  10.10.6.23 -> 10.10.5.12:3389   then  2026-11-12 02:11:10  10.10.5.12 -> 10.10.1.20:445  (+449s, 6715 bytes)
2026-11-12 02:03:41  10.10.6.23 -> 10.10.5.12:3389   then  2026-11-12 02:11:22  10.10.5.12 -> 10.10.1.40:445  (+461s, 6960 bytes)
2026-11-12 02:03:41  10.10.6.23 -> 10.10.5.12:3389   then  2026-11-12 02:11:37  10.10.5.12 -> 10.10.1.50:445  (+476s, 9041 bytes)
2026-11-12 02:03:41  10.10.6.23 -> 10.10.5.12:3389   then  2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389  (+709s, 280174 bytes)
2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389   then  2026-11-12 02:40:09  10.10.1.50 -> 10.10.5.12:445  (+1479s, 107650186 bytes)  <- back to A
2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389   then  2026-11-12 02:42:20  10.10.1.50 -> 10.10.5.12:445  (+1610s, 99381732 bytes)  <- back to A
2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389   then  2026-11-12 02:44:46  10.10.1.50 -> 10.10.5.12:445  (+1756s, 106589804 bytes)  <- back to A
2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389   then  2026-11-12 02:46:56  10.10.1.50 -> 10.10.5.12:445  (+1886s, 102200953 bytes)  <- back to A
2026-11-12 02:15:30  10.10.5.12 -> 10.10.1.50:3389   then  2026-11-12 02:48:54  10.10.1.50 -> 10.10.5.12:445  (+2004s, 98767556 bytes)  <- back to A
```

**Result.** Out of a week's 3,692 admin connections, the chains come to ten lines, all in Thursday's small hours. They read in two stages.

1. While the user PC was in the admin PC over RDP (7–12 minutes after it started), the admin PC made SMB connections to four servers and opened RDP to the database.
2. While the admin PC was in the database over RDP (25–33 minutes after it started), the database opened five SMB connections **back to the admin PC** and sent about 100 MB each time. Those are the lines marked `<- back to A`.

The hundreds of connections administrators made to servers during weekday business hours produced no chains at all. An admin PC connecting to a server was normal here, but **that server then opening an admin connection somewhere else** never happened in this company.

**Interpretation.** A chain is a strong lead, but not proof. In a real organisation servers talk to each other on admin ports all the time (domain controller replication, backup agents, monitoring servers, deployment tools). So the first run will throw up lots of legitimate chains, and you'll need to build up **a list of known chains to filter out**. Also, overlapping times don't mean cause and effect. Whether B → C started **inside** A's remote session is something you confirm from B's logon and process records. The script compares every connection with every other, so it slows down past a few hundred thousand lines. At that point, switch to grouping by source and scanning in time order, or use it alongside a tool that gives connection-level logs, such as [Zeek](../../../network/zeek/index.md).

## 8. Thursday's small hours on one page { #thursday }

Drawing the results of sections 6 and 7 in order gives this.

**Figure 2. Order of connections in Thursday's small hours (Hypothetical, core switch flows)**

```mermaid
sequenceDiagram
    participant X as User PC<br/>10.10.6.23
    participant A2 as Admin PC<br/>10.10.5.12
    participant S as Three servers<br/>DC, FS, WEB
    participant DB as Database<br/>10.10.1.50
    X->>A2: 02:03:41 RDP (3389) starts, lasts 92 min
    A2->>S: 02:11:02 to 02:11:22 three short SMB (445) connections
    A2->>DB: 02:11:37 short SMB (445) connection
    A2->>DB: 02:15:30 RDP (3389) starts, lasts 50 min
    DB->>A2: 02:40:09 to 02:51:05 five SMB (445) connections, about 515 MB from DB to A2
    X->>A2: 03:20:44 to 03:28:01 five SMB (445) connections, about 524 MB from A2 to X
    Note over X,A2: 03:35:41 X to A2 RDP ends
```

**What to look for:** the arrows show **the direction the connection was opened**; the direction the data flowed is written separately in the text. The last two arrows both point at port 445 on the admin PC, but the data went opposite ways. And the admin PC sits right in the middle of the picture. The database's data didn't go straight to the user PC; it went **via the admin PC**. The user PC never connected directly to the database (it isn't in the peer list in section 3).

Let's compare volumes too. The database sent 514,590,231 bytes and the user PC pulled 523,748,809 bytes. Flow byte counts include IP headers and SMB commands, so they won't match file sizes exactly, but they are **close enough to be consistent with moving the same bundle**. The outbound SSH transfer at 03:02 on Saturday, seen in lesson 3.4, was 529,485,984 bytes. All three figures are a little over 0.5 GB.

## 9. What the core switch didn't see: the user-segment sensor { #user-segment }

**Goal.** Return to Wednesday 21:05, which we parked in section 4. Compare the core switch's flows with the user-segment sensor's flows over **the same time window**.

```bash
W='2026/11/11.21:00:00-2026/11/11.21:15:00'
nfdump -R flows/core -q -t $W -A srcip,dstip,dstport -O tstart -o 'fmt:%ts %te %sa %da %dp %fl %pkt %byt' \
  'src ip 10.10.6.23 and not dst ip 203.0.113.99 and not port 53'
nfdump -R flows/user -q -t $W -A srcip,dstport -O flows -o 'fmt:%ts %te %sa %dp %fl %pkt %byt' \
  'src ip 10.10.6.23 and not dst ip 203.0.113.99 and not port 53'
```

- `W=…`: puts Wednesday 21:00–21:15 in a variable so both commands use exactly the same window.
- First command: what the starting PC sent, from the **core** flows. The beacon peer from lesson 3.4 (`203.0.113.99`) and DNS are excluded.
- Second command: the same question against the **user-segment sensor** flows. This time the destination address is left out and `-A srcip,dstport` groups by "how many records went to which port". `-O flows` sorts by record count.

**(Actual output)**

```text
2026-11-11 21:05:11.000 2026-11-11 21:05:32.651       10.10.6.23       10.10.1.10    389     6      545    29867
2026-11-11 21:06:28.141 2026-11-11 21:06:29.653       10.10.6.23       10.10.1.20    445     1       53    11120
```

```text
2026-11-11 21:05:35.491 2026-11-11 21:06:29.653       10.10.6.23    445   255      474    39960
2026-11-11 21:05:11.000 2026-11-11 21:05:32.651       10.10.6.23    389     6      545    29867
```

**Result.** The core has **one** record to port 445; the sensor has **255**. The difference of 254 is connections that never passed through the core switch: ones to PCs in the same user segment. It's also odd that 255 records hold only 474 packets. That means most of the records contain a single packet.

### 9.1 What a sweep looks like { #sweep }

Let's find out what those single-packet records are.

```bash
nfdump -R flows/user -q -t $W -A srcip,dstport -o 'fmt:%ts %te %sa %dp %fl %pkt %byt' \
  'src ip 10.10.6.23 and dst port 445 and flags 0x02'
nfdump -R flows/user -q -t $W -A dstip,srcport -o 'fmt:%ts %te %da %sp %fl %pkt %byt' \
  'dst ip 10.10.6.23 and src port 445 and flags S and flags A and packets 1'
nfdump -R flows/user -q -t $W -o 'fmt:%ts %sa %sp %da %dp %flg %pkt' \
  'dst ip 10.10.6.23 and src port 445 and flags R'
```

- First: records the starting PC sent to 445 with **only SYN set** (`flags 0x02`, lesson 3.3, section 6.1), so no ACK and no RST. `flags S and not flags A` gives the same 253 records in this data, but that condition also includes records with SYN and RST both set. In other words, it said "let's connect" and then sent nothing more.
- Second: the reverse, records from 445 back to the starting PC that **have SYN and ACK and a single packet**: hosts that replied with one SYN-ACK ("go ahead") and nothing else.
- Third: hosts that sent an RST (connection refused) from 445. `%flg` shows the TCP flags as letters.

**(Actual output)**

```text
2026-11-11 21:05:35.491 2026-11-11 21:05:48.091       10.10.6.23    445   253      253    10120
```

```text
2026-11-11 21:05:35.992 2026-11-11 21:05:36.892       10.10.6.23    445    19       19      760
```

```text
2026-11-11 21:05:47.892      10.10.6.250    445       10.10.6.23  60308 ...A.R..        1
```

**Result.** In 12.6 seconds the starting PC produced **253** records, each holding a single SYN. That's exactly the number of addresses in `10.10.6.0/24` once you leave out its own. Nineteen SYN-ACKs came back (the addresses show they're user PCs), the printer refused with an RST, and the remaining 233 got no answer at all (there may be no machine at those addresses, or a firewall dropped the probe). Even after getting a reply, the starting PC never sent an ACK. It wasn't trying to connect; it was **just checking which machines had 445 open**.

**Interpretation.** One source sending one packet to the same port on nearly every address in a segment in a short time is the shape of a **sweep**: the fifth kind of context from section 2. On its own, though, it isn't proof of an attack. Asset-management and vulnerability-scanning tools make exactly the same shape. You need to check whether that PC runs such a tool and whether a scan was scheduled at that time. In this case, the PC had been calling out to the internet at regular intervals since the day before, and it happened on a Wednesday night after hours.

### 9.2 What came after the sweep { #after-sweep }

Now the 445 connections that were actually made after the sweep.

```bash
nfdump -R flows/user -q -t $W -B -O tstart -o 'fmt:%ts %td %sa %da %dp %ipkt %opkt %ibyt %obyt' \
  'host 10.10.6.23 and port 445 and packets > 1'
nfdump -R flows/core -q 'host 10.10.6.15 and host 10.10.6.23'
```

- First: keeps only 445 records with more than one packet, dropping the single-packet sweep records, and merges both directions with `-B`.
- Second: checks the whole week of **core flows** for any record involving that peer (`10.10.6.15`).

**(Actual output)**

```text
2026-11-11 21:06:18.141     00:00:03.012       10.10.6.23       10.10.6.15    445      168      315    18720   462600
2026-11-11 21:06:28.141     00:00:01.512       10.10.6.23       10.10.1.20    445       53       88    11120   123520
```

```text
No matching flows
```

Thirty seconds after the sweep finished, the starting PC spent three seconds talking SMB to PC `10.10.6.15` on the same segment and **received** about 0.46 MB. Ten seconds later it received about 0.12 MB from the file server. And the conversation with `10.10.6.15` appears **nowhere in the week of core flows**.

Let's look at LDAP again too. Compare the size of the domain controller's responses to those six connections at 21:05 with normal.

```bash
nfdump -R flows/core -q -O tstart -o 'fmt:%ts %sa %da %dp %pkt %byt' 'src ip 10.10.1.10 and src port 389 and bytes > 50k'
nfdump -R flows/core -q -n 3 -O bytes -o 'fmt:%ts %da %byt' 'src ip 10.10.1.10 and src port 389 and not dst ip 10.10.6.23'
```

- First: searches the whole week for LDAP responses from the domain controller over 50 KB (nfdump's `k` is 1,000).
- Second: the three largest LDAP responses received by every machine except the starting PC, to see what a normal maximum looks like.

**(Actual output)**

```text
2026-11-11 21:05:11.004       10.10.1.10       10.10.6.23  59688      215   318725
2026-11-11 21:05:15.207       10.10.1.10       10.10.6.23  59692      236   349719
2026-11-11 21:05:19.710       10.10.1.10       10.10.6.23  59694      179   263163
2026-11-11 21:05:25.051       10.10.1.10       10.10.6.23  59696      184   272910
2026-11-11 21:05:28.301       10.10.1.10       10.10.6.23  59698      153   225666
2026-11-11 21:05:31.481       10.10.1.10       10.10.6.23  59701       71   101326
```

```text
2026-11-11 08:59:35.358       10.10.6.16     8318
2026-11-10 17:01:39.296       10.10.6.25     8317
2026-11-11 17:27:19.234       10.10.6.28     8307
```

**Result.** The only LDAP responses over 50 KB all week are the six at 21:05 on Wednesday, all received by the starting PC, at 100–350 KB each. The largest response any other machine received was a little over 8 KB. Same pair, same port, but **ten to forty times the volume**. That's the shape you get from pulling lists of users, groups and computers out of the directory in one go.

**Interpretation.** Put in order, Wednesday night runs "bulk directory query to the domain controller → sweep of the user segment → access to a neighbouring PC's share → access to the file server". That fits an attacker drawing a map (the query), finding the open doors (the sweep) and trying one (the access). And **the middle two steps would have vanished entirely if we'd only looked at the core switch's flows**. This is the collection-point limitation from lesson 3.2 actually changing the conclusion. Without a sensor inside the user segment, all you could write is "on Wednesday night there was an LDAP query and access to the file server". In that situation, the correct report **records the gap**: "movement within the same segment could not be checked".

## 10. Timeline and interpretation { #timeline }

Let's put the results together in time order. "Source" says which flows we saw it in; the last column lists **what flows can't tell you**.

| Time (KST) | Connection observed | Source | What flows can't tell you |
| --- | --- | --- | --- |
| Tue 11-10 from 10:14 | `10.10.6.23` → `203.0.113.99:443`, about every 60 s | Core and sensor (3.4) | Which program, and how it was first infected |
| Wed 11-11 21:05:11 | `10.10.6.23` → DC LDAP ×6, responses 100–350 KB | Core and sensor | What was queried, and under which account |
| Wed 21:05:35–48 | `10.10.6.23` → sweep of `10.10.6.0/24` on 445, 253 addresses | **Sensor only** | Which sweep tool |
| Wed 21:06:18 | `10.10.6.23` → `10.10.6.15:445`, received about 0.46 MB | **Sensor only** | What was read, and whether it logged on to that PC |
| Wed 21:06:28 | `10.10.6.23` → FS `445`, received about 0.12 MB | Core and sensor | Which share, which files |
| Thu 11-12 02:03:41 | `10.10.6.23` → `10.10.5.12:3389`, 92 min | Core and sensor | Which account logged on, and what happened on screen |
| Thu 02:11:02–37 | `10.10.5.12` → DC, FS, WEB, DB `445`, short connections | Core | What was being checked |
| Thu 02:15:30 | `10.10.5.12` → DB `3389`, 50 min | Core | Which account, and what was done |
| Thu 02:40:09–02:51:05 | DB → `10.10.5.12:445`, DB sent about 515 MB | Core | What the data was |
| Thu 03:20:44–03:28:01 | `10.10.6.23` → `10.10.5.12:445`, received about 524 MB | Core and sensor | Whether it was the same files |
| Sat 11-14 from 03:02:17 | `10.10.6.23` → `198.51.100.150:22`, 10 sessions, about 529 MB | Core and sensor (3.4) | What was sent, and who is at the other end |

**① Observed facts.** One user PC had been contacting an external address roughly every 60 seconds since Tuesday. On Wednesday night it received six LDAP responses from the domain controller, each more than ten times the normal maximum, sent one packet each to 253 addresses in its own segment on port 445, and received data from port 445 on a neighbouring PC and on the file server. In Thursday's small hours it connected to an admin PC over RDP, and while that connection was open the admin PC made short SMB connections to four servers and connected to the database over RDP. The database sent about 515 MB to port 445 on the admin PC, and about 30 minutes later the user PC received about 524 MB from port 445 on the admin PC. In the small hours of Saturday, the same user PC sent about 529 MB over SSH to an external address never seen before.

**② Hypothesis.** On Tuesday the user PC was infected with a remote-control implant. On Wednesday night the attacker queried the directory and swept the neighbourhood; in Thursday's small hours, with admin credentials obtained somehow, they got into the admin PC over remote desktop. Using the admin PC as a stepping stone, they got into the database, moved data to the admin PC, pulled it back to the user PC, and sent it out in the small hours of Saturday. They may have gone via the admin PC because the database doesn't talk directly to the user segment.

**③ Conclusions that need more evidence.** This hypothesis rests on circumstantial evidence: **the order of events, the direction of the connections and the volumes all line up**. Until the following have been checked, you can't write "an admin account was compromised and data was exfiltrated from the database".

- **Security log on admin PC `10.10.5.12`**: event ID 4624 (an account successfully logged on) around 02:03. Check whether the event's **logon type** is 10 (RemoteInteractive, i.e. logged on over Remote Desktop), which account it was, and whether the source address is `10.10.6.23`. The RDP connection is also recorded as event 1149 (Remote Desktop user authentication succeeded) in the `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` log.
- **Security log on the database server**: 4624 (logon type 10) around 02:15, and the process that made the **outbound** SMB connections after 02:40 (if an endpoint detection tool or Sysmon network-connection records exist).
- **Share-access records on the admin PC**: event ID 5140 (a network share object was accessed) records who connected to which share. It shows which share the database and the user PC connected to, and under which accounts. It's only written if file-share auditing is enabled.
- **`10.10.6.15` and the file server**: 4624 (logon type 3, network logon) and 5140 around 21:06 on Wednesday.
- **Packets**: if pcaps from the same period survive, the SMB sessions will show file names and content (section 11, lessons 3.9 and 3.10). If SMB 3 encryption was on, even the file names won't be visible.
- **Ask the administrators**: did anyone do remote work in Thursday's small hours, and what was the `10.10.5.11` work at 12:29 (section 5)?

For collecting and reading Windows event logs, see [lesson 2.11](../part-2/windows-event-logs.md).

## 11. From flows to packets: pulling out only what you need { #flow-to-pcap }

**Goal:** some of the "what flows can't tell you" column in section 10 can be answered if packets survive. But even if the company keeps a week of full packet capture, that can run to several terabytes. Use the flows as **an index that tells you what to pull from the packet store**. Here we pick out exactly the early-Thursday SMB connections and extract them into a small pcap.

**① Narrow the target with flows.** Pick only the **large records** between the three addresses in the chain.

```bash
W2='2026/11/12.02:00:00-2026/11/12.04:00:00'
nfdump -R flows/core -q -t $W2 -A srcip,dstip,dstport -O tstart -o 'fmt:%ts %te %sa %da %dp %fl %byt' \
  'host in [ 10.10.1.50 10.10.5.12 10.10.6.23 ] and bytes > 10000000'
```

- `host in [ … ]`: matches when any address in the list is either the source or the destination. With several addresses, you don't need a long `host A or host B or …`.
- `bytes > 10000000`: keeps only records where **a single record** exceeds 10 MB. It's a condition on each record, not on the pair's total, so a transfer split into thousands of small records won't match. In that case lower the threshold or look at the totals after grouping with `-A`.

**(Actual output)**

```text
2026-11-12 02:40:09.000 2026-11-12 02:51:05.489       10.10.1.50       10.10.5.12    445     5  514.6 M
2026-11-12 03:20:44.004 2026-11-12 03:21:45.677       10.10.5.12       10.10.6.23  64841     1  102.4 M
2026-11-12 03:21:50.741 2026-11-12 03:23:21.550       10.10.5.12       10.10.6.23  64844     1  103.3 M
2026-11-12 03:23:29.274 2026-11-12 03:25:07.429       10.10.5.12       10.10.6.23  64846     1  107.7 M
2026-11-12 03:25:14.114 2026-11-12 03:26:32.159       10.10.5.12       10.10.6.23  64848     1  105.2 M
2026-11-12 03:26:36.099 2026-11-12 03:28:01.986       10.10.5.12       10.10.6.23  64852     1  105.0 M
```

Out come the five connections from the database to the admin PC's port 445 (grouped into one line) and the five connections going down from the admin PC's port 445 to the user PC. Now we know **when** (02:40:09 to 03:28:02), **between whom** (the three addresses) and **which port** (TCP 445) to extract.

**② Leave a margin of time.** Make the extraction window **a few minutes wider on each side** than the flow times. There are three reasons. The device that made the flows and the device that captured the packets may have different clocks; the active timeout can split one connection into several records, so the first record may start later than the real connection did; and you'll want the packets around the connection (DNS lookups, authentication) as well. Here we added five minutes either side, giving 02:35 to 03:33.

**③ Cut by time, then filter by address and port.**

```bash
editcap -A "2026-11-12 02:35:00" -B "2026-11-12 03:33:00" core.pcap thu.pcap
capinfos -c -a -e thu.pcap
tcpdump -r thu.pcap -w smb-thu.pcap 'tcp port 445 and host 10.10.5.12 and (host 10.10.1.50 or host 10.10.6.23)'
capinfos -c -a -e smb-thu.pcap
tshark -r smb-thu.pcap -T fields -e tcp.stream | sort -u | wc -l
stat -c '%s %n' core.pcap thu.pcap smb-thu.pcap
```

- `editcap -A … -B …`: keeps only packets after (`-A`) and before (`-B`) those times. The times are read in **the running shell's time zone**. This lesson assumes `TZ=Asia/Seoul`, so they're written in KST.
- `tcpdump -r … -w … 'filter'`: reads a saved file and writes only the packets that match the BPF (capture filter, [lesson 1.7](../part-1/bpf.md)) to a new file. The filter is a straight translation of ①: packets with the admin PC on one side, the database or the user PC on the other, and port 445. On a huge store, cutting by time first is far faster, so keep that order.
- `tcp.stream`: the number tshark gives each TCP connection. The count of distinct numbers is the number of connections.

**(Actual output)** (last three lines of each `capinfos`; tcpdump's status messages left out)

```text
Number of packets:   1071 k
First packet time:   2026-11-12 02:35:00.154306
Last packet time:    2026-11-12 03:32:58.683831
Number of packets:   1040 k
First packet time:   2026-11-12 02:40:09.000000
Last packet time:    2026-11-12 03:28:01.988909
10
425212220 core.pcap
94324876 thu.pcap
72866944 smb-thu.pcap
```

**Result.** After cutting just over an hour out of the week of core pcap and filtering with the BPF, **exactly 10** connections are left, the same number as the flow records in ①. The first packet at 02:40:09 and the last at 03:28:01 also match the flow times. This practice pcap holds headers-only dummy packets, so the files are small, but at original size the week is about 6 GB (`capinfos -d` gives a data size of 5,966 MB), and a real company's would be orders of magnitude bigger. Read the small extracted file with the methods from lesson 3.9, and recover files from it with the methods from lesson 3.10.

**Things to watch.**

- **Leave the original alone and cut a copy.** For the extracted file, record which original it came from, with which time window and which filter, and keep a hash (evidence handling, lesson 2.4). Someone else should be able to produce the same file with the same commands.
- **A filter that's too narrow loses context.** This filter threw away the admin PC's other connections (the database RDP from 02:15, for instance). It's safer to extract broadly first, say `host 10.10.5.12`, and narrow down from there.
- **What isn't in the flows can't be picked from the packets either.** Movement within the same /24 isn't in the core switch's pcap any more than in its flows (section 9). Check first which point the packet store was captured at.

## 12. 2026 supplement { #updates-2026 }

- **[Supplement] Where this sits in MITRE ATT&CK** (checked: 2026-12-09). In the current release (v20.1), lateral movement is tactic TA0008, and the connections in this lab fall under the T1021 (Remote Services) sub-techniques T1021.001 (Remote Desktop Protocol) and T1021.002 (SMB/Windows Admin Shares). Moving data between machines overlaps with the description of T1570 (Lateral Tool Transfer), but that technique is about moving **tools**. When you tag a report with technique IDs, keep what flows confirmed (the connections) separate from what you inferred (the purpose). [TA0008](https://attack.mitre.org/tactics/TA0008/), [T1021](https://attack.mitre.org/techniques/T1021/), [T1570](https://attack.mitre.org/techniques/T1570/).
- **[Supplement] RDP uses UDP 3389 too** (checked: 2026-12-09). Microsoft's port guidance lists RDP's standard port as "TCP and UDP 3389", and UDP transport is used alongside TCP when network conditions allow. This lab's practice data only has TCP, but in a real investigation don't filter it away with `proto tcp`: **look at UDP 3389 as well**. [Ports used by Remote Desktop Services](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/ports-used-by-rds).
- **[Changed] SMB might not be on 445** (checked: 2026-12-09). In Windows Server 2025, SMB over QUIC is available in every edition (in Windows Server 2022 it was Azure Edition only). SMB over QUIC uses **UDP 443** by default and is fully encrypted with TLS 1.3, so in flows it looks like web (HTTP/3) traffic. The SMB client in Windows 11 24H2 and Windows Server 2025 can also connect on **alternative ports** for TCP, QUIC and RDMA (if the server is configured to listen on them). Filter only on `dst port 445`, as in this lab, and you'll miss SMB like this. If you see UDP 443 going to an internal server, don't wave it through as "just web". [SMB over QUIC](https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic), [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening).
- **[Changed] NetBIOS ports have left the default firewall rules** (checked: 2026-12-09). According to the same Microsoft document, the built-in SMB firewall rules in Windows 11 24H2 and Windows Server 2025 no longer include the NetBIOS ports. Those ports were only needed for SMB1, which isn't installed by default. If you see TCP 139 connections in an environment of current Windows machines, it means **someone has restored the old rules or there's an older device about**, and it's worth a second look.
- **[Supplement] SSH on Windows servers is more common** (checked: 2026-12-09). From Windows Server 2025, OpenSSH is installed by default and the `sshd` service can be switched on and off in Server Manager. TCP 22 between Windows servers is no longer as rare as it was, so don't decide "Linux admin" or "suspicious" from port 22 alone; read it with the context from sections 4 to 7. [Get started with OpenSSH for Windows](https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse).
- **[Caution] The `-b`/`-B` problem in 1.7.9** (checked: 2026-12-09). Version 1.7.9, released in September 2026, shipped with a known issue: built with gcc's default optimisation (`-O3`), bidirectional aggregation (`-b`/`-B`) **can silently give wrong results**. It was fixed in 1.7.10 the next day (clang builds aren't affected). If, as in section 6.2, you're drawing conclusions from the volumes in each direction, make sure you aren't on 1.7.9, and cross-check once against the totals from the one-direction records. [nfdump Releases](https://github.com/phaag/nfdump/releases).
- **[Supplement] Time conditions in newer nfdump** (checked: 2026-12-09). From 1.7.6, the `-t` used in sections 4 and 5 is classed as legacy, and `first seen`/`last seen` filters can express "flows overlapping the window" directly. Details are in [lesson 3.3, section 12](nfcapd-nfdump.md#updates-2026).

## 13. Summary { #summary }

- Lateral movement uses administrators' routes (SMB, RDP, WinRM, SSH), so you find it through **context**, not ports. Layer up never-before-seen pairs, direction that doesn't fit the role, out-of-hours timing, chains and the shape of the connection.
- Weekly totals bury short events. Asking **the same question night after night** puts the normal that repeats every day (the backup) right next to the one-off event. Use `TZ` to match the time zone of the incident.
- Looking for new pairs misses movement along the usual routes, and the baseline itself may be contaminated. Combine it with timing.
- Merging both directions with `-B` lets you read **who opened the connection** and **which way the data flowed** separately. The same 445 connection can be an upload or a download.
- A chain (B→C while A→B is open) is the trace of a stepping stone. Remember that `-a` can stitch the same 5-tuple together across several days.
- The core switch's flows can't see movement within a segment. Without a sensor, record that gap in the report.
- If packets survive, use the flows as an index and extract only the connections you need with a time window (plus a margin either side) and a BPF.
- Flows give you **who, when, where to and how much**. Which account and what was done are confirmed from logon records, share-access records and packets.

## Review questions { #review }

**Question 1. (Time zones)** What happens if you forget `export TZ=Asia/Seoul` from section 1 and run the loop in section 4? Assume this working environment defaults to UTC.

??? success "Answer and explanation"
    The "19:00 to 07:00" in `-t` is interpreted as **UTC**, which is 04:00 to 16:00 the next day in KST. You think you're looking at the night, but you're actually looking at 4 am to 4 pm, which is **most of the working day**. When I actually ran it with `TZ=UTC`, each "night" returned a little over 70 lines of ordinary work, and both Wednesday 21:05 and Thursday 02:03–03:35 fell outside the windows and disappeared (tested). The output times are printed in UTC as well, so you might also mistake a "04:00 connection" for a small-hours one. In any investigation that uses time windows, check the time zone before you run the command.

**Question 2. (Direction)** In the section 6.2 line `10.10.1.50 → 10.10.5.12 445 … %ibyt 107.7 M, %obyt 2.0 M`, which side opened the connection, and which side sent most of the data?

??? success "Answer and explanation"
    The destination port is the service port 445, and the database (`10.10.1.50`) is on the left using an ephemeral port, so **the database opened the connection**. The one-direction record in section 6.1 also had the database as the source and 445 as the destination port. `%ibyt` is what the left-hand side sent to the right, so **the database sent 107.7 MB**, and the admin PC sent back 2.0 MB (mostly ACKs). So the database **wrote** to a share on the admin PC. In the `10.10.6.23 → 10.10.5.12 445` lines from the same period, it's the other way round: `%obyt` is large, so the user PC that opened the connection is the side that **received** the data.

**Question 3. (New pairs)** Why was `10.10.5.12 → 10.10.1.50:3389` (50 minutes from 02:15 on Thursday) missing from the "never-before-seen pairs" in section 5, and how could it be found instead?

??? success "Answer and explanation"
    That admin PC had also connected to the database over RDP during business hours **in the baseline (Monday and Tuesday)**, so the pair itself was already part of "normal". Finding new pairs looks only at pairs, not at times. This connection was found by section 4's **same question night after night** (timing) and section 7's **chains** (it started inside the user PC's RDP session). If an attacker uses the usual routes, novelty alone won't catch them, so you layer several kinds of context.

**Question 4. (The `-a` trap)** In section 7's `admin.txt`, the `10.10.1.20 → 10.10.2.30:22` line started on 9 November and ended on 15 November. Why, and in what kind of analysis does it cause problems?

??? success "Answer and explanation"
    The backup program uses **the same client port every night**, so all seven nights' connections share one 5-tuple. `-a` merges records with the same 5-tuple into one line even when they're far apart in time. So that line's start and end aren't "how long the connection was open" but "when this 5-tuple was first and last seen". In chain finding, which asks "what did B do while the connection was open?", a fake six-day session can produce bogus chains. Run `-a` on day-sized time windows, or check for lines with implausibly long durations first.

**Question 5. (Sweeps)** Why use the condition `flags S and not flags A` to find the sweep in section 9.1? How does a normal connection's record differ?

??? success "Answer and explanation"
    In a normal TCP connection, the client-side record has the SYN followed by packets carrying ACK, so the record's combined flags show **S and A together**. A record where only the opening SYN was sent and nothing followed shows **S only**. Either the other end didn't answer, or it answered (SYN-ACK) and the sender deliberately didn't complete the connection. Lots of these from one source to many destinations in a short time is the shape of a sweep. Note that nfdump's flags are the **OR of all the packets' flags** in the flow, so S on its own means "not one packet in this record carried an ACK".

**Question 6. (Collection point)** If this company had no user-segment sensor, what should the report say about Wednesday night in section 9?

??? success "Answer and explanation"
    From the core switch's flows you can confirm only that "at 21:05 the PC received LDAP responses far larger than normal from the domain controller, and at 21:06 it received data from the file server". You also need to record the gap: **"connections within the same user segment (`10.10.6.0/24`) were not recorded because of where collection happens, and could not be checked."** Writing "there was no movement to other PCs" would be a false statement. To fill the gap, go looking in the user PCs' security logs (4624 logon type 3, 5140) or endpoint records.

**Question 7. (Strength of a conclusion)** A colleague says, "There was 92 minutes of RDP from the user PC to the admin PC, so the admin PC's been taken over." Where is that conclusion weak, and what else should you look at?

??? success "Answer and explanation"
    All the flows show is "a small, steady conversation over TCP 3389 for 92 minutes". They don't show whether the logon **succeeded**, which **account** was used, or **what was done** in the session. It could have sat at the logon screen and ended (that still produces an interactive shape on 3389). The admin PC opening new connections to servers while that session was open (the chain in section 7) strengthens the circumstantial case, but it isn't proof that those connections were made inside the remote session. Only after checking the admin PC's 4624 (logon type 10, source address `10.10.6.23`), event 1149 in the Remote Desktop operational log, and process records for the connections made after 02:11 can you use the words "taken over".

**Question 8. (2026 supplement)** At a company with a Windows Server 2025 file server, flows show a user PC exchanging hundreds of MB with that server on UDP 443 overnight. What's wrong with deciding "it's web traffic, move on"?

??? success "Answer and explanation"
    Windows Server 2025 supports SMB over QUIC in every edition, and its default port is **UDP 443**. So UDP 443 to an internal file server may well be **file sharing (SMB)**, not web. Filters that only look at 445 will miss SMB movement like this. Check whether SMB over QUIC is configured on that server, and if it is, treat the connection as SMB and apply the same context from sections 4 to 7 (timing, direction, volume, chains). The content is encrypted with TLS 1.3, so confirmation comes from the server's SMB and security logs.

## References { #references }

- Tools used in the working environment: nfdump 1.7.3, the Python 3 standard library and GNU coreutils (`sort`, `comm`, `wc`). Output was produced on 2026-12-09. For `-a`, `-b` and `-B` I referred to the [nfdump(1) v1.7.3 manual](https://github.com/phaag/nfdump/tree/v1.7.3/man). nfdump [Releases](https://github.com/phaag/nfdump/releases) (the `-b`/`-B` issue in 1.7.9, and 1.7.10). Checked: 2026-12-09.
- MITRE ATT&CK, [TA0008 Lateral Movement](https://attack.mitre.org/tactics/TA0008/), [T1021 Remote Services](https://attack.mitre.org/techniques/T1021/), [T1570 Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/). Checked: 2026-12-09 (ATT&CK v20.1).
- Microsoft, [Ports used by Remote Desktop Services](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/ports-used-by-rds). Checked: 2026-12-09.
- Microsoft, [SMB over QUIC](https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic), [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening). Checked: 2026-12-09.
- Microsoft, [Get started with OpenSSH for Windows](https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse). Checked: 2026-12-09.
- Microsoft, [4624(S): An account was successfully logged on](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) (logon type table), [Audit File Share](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-file-share) (5140). Checked: 2026-12-09.
- In this series: [lesson 3.1](netflow-concepts.md) (why long connections become several records), [lesson 3.2](netflow-collection-and-limits.md) (collection points and behavioural shapes), [lesson 3.3](nfcapd-nfdump.md) (`-t`, `-a`, `-b`), [lesson 3.4](lab-visual-flow-analysis.md) (practice data and leads), [lesson 2.11](../part-2/windows-event-logs.md) (Windows event logs).
- On this site: [Zeek](../../../network/zeek/index.md), [Beaconing and C2 detection](../../../network/beaconing-c2.md).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice data and scripts are my own, and the scenario and addresses are hypothetical.
