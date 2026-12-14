---
title: "2.14 — Lab Guide: Log Aggregation and Analysis"
tags:
  - training
  - network-forensics
  - logs
  - elastic
---

# 2.14 — Lab Guide: Log Aggregation and Analysis { #lab-log-aggregation }

!!! abstract "Scope of this lesson"
    - Gathering four different log sources (firewall syslog, Zeek `dns.log` and `conn.log`, and the central and local copies of a file server's `auth.log`) into one Elastic Stack and tying them into one incident
    - Counting that everything loaded arrived, and [Caution] aligning **logs without a time zone** with other logs
    - Pivoting on one suspicious address: DNS → connections → firewall → internal movement → server logs
    - Rhythm (beaconing), a large transfer, lateral movement, log tampering (central versus local copy), scoping
    - **Adding Windows endpoint logs**: the two times in a syslog-forwarded event (when it happened, when it was sent), a time-context pivot around a DNS lookup, an encoded command line, linking parent and child by process ID, what a reboot looks like, Startup folder persistence and look-alike names, and event IDs 4688, 4624, 7036, 7045, 1074, 6005 and 6006
    - Writing results up as facts, hypotheses, evidence needed and limits

!!! note "Lab environment and notation"
    **(Actual output)** came from the **Elasticsearch, Logstash and Kibana 9.4.3** started in lesson 2.13. The lab data is five files **I assembled** in Python to imitate **one day (2026-11-04, UTC)** in an office segment. The firewall writes **Korea Standard Time (UTC+9) without any time zone marker** in RFC 3164 shape; Zeek logs are JSON in UTC; the file server's `auth.log` uses RFC 3339 timestamps in UTC. Addresses are private or documentation addresses, domains are example domains, and attacker behaviour and account names are invented. Instead of the SOF-ELK VM, I loaded the data with my own Logstash configuration into the same Elastic Stack version, so the lab uses Kibana Discover and ES|QL rather than SOF-ELK's dashboards. Step 8 (Windows endpoint logs) was added later; its data and environment are described separately [at the start of section 9](#windows-endpoint). Step 7's firewall deny records (section 8.1) were also added later and analysed with shell tools.

## 1. The situation { #scenario }

**(Hypothetical)** The administrator of the finance team's file server `fs-01` (`10.10.0.30`) says "the server was briefly slow yesterday afternoon, and there's nothing odd in the logs". But the security team saw the outside address `203.0.113.66` appear on a threat intelligence list the same day. Here's what's at hand:

| Source | File | Format | Time |
| --- | --- | --- | --- |
| Perimeter firewall `fw-edge-01` | `fw/2026/fw-edge-01.log` | syslog (RFC 3164), key=value | **Local time (UTC+9), no time zone marker** |
| Zeek on an internal sensor | `zeek/dns.log`, `zeek/conn.log` | JSON | UTC (Unix time) |
| `fs-01`'s auth log as collected on the central log server | `auth/central/fs-01-auth.log` | syslog (RFC 3339 timestamps) | UTC |
| `fs-01`'s auth log copied directly from the server | `auth/local/fs-01-auth.log` | same | UTC |

The goal, in lesson 2.12's words, is to **put all the data in one place** and follow the whole incident from a single suspicious address.

**Figure 1-1. Order of this lab** (top to bottom)

```mermaid
flowchart TD
    A["Step 1 · Load and count<br/>original lines = documents?"] --> B["Step 2 · Align time<br/>firewall logs without a time zone"]
    B --> C["Step 3 · Pivot on the suspicious address<br/>DNS → connections → firewall"]
    C --> D["Step 4 · Rhythm and a large transfer"]
    D --> E["Step 5 · Internal movement and server logs"]
    E --> F["Step 6 · Central copy versus local copy"]
    F --> G["Step 7 · Scoping"]
    G --> W["Step 8 · Windows endpoint logs<br/>process chain and persistence"]
    W --> H["Facts · hypotheses · evidence needed · limits"]
```

**How to read it:** proceed top to bottom. Steps 1–2 check "are we ready to analyse?" Mistakes there undermine every later conclusion.

## 2. Step 1: load and count { #ingest }

Record the originals' hashes and line counts on receipt.

```bash
sha256sum fw/2026/*.log zeek/*.log auth/*/*.log
wc -l fw/2026/*.log zeek/*.log auth/*/*.log
```

**(Actual output; first 16 hex digits of each hash)**

```text
6f9526a8acc2b08d  fw/2026/fw-edge-01.log       677 lines
fd21ddc200aa18a7  zeek/dns.log                 485 lines
1d448214ede60f8c  zeek/conn.log                678 lines
71e794f8ef083805  auth/central/fs-01-auth.log    9 lines
9689ab5a2d490055  auth/local/fs-01-auth.log      3 lines
```

The key points of the Logstash configuration (shaped like lesson 2.13's):

- Firewall: strip the syslog prefix with grok, then split the remaining `SRC=… DST=… DPT=…` with the **`kv` filter** (key=value pairs into fields) into fields such as `fw.SRC` and `fw.DST`. Take the year from the path's `2026` (lesson 2.13, section 2.3).
- Zeek: read with the `json` codec and turn `ts` (Unix time) into `@timestamp`.
- `auth.log`: parse the timestamp with `TIMESTAMP_ISO8601` and extract the user and source address from SSH login lines. The central and local copies go into **different indices**.

Compare document counts per index with the originals.

```text
GET /_cat/indices/lab14-*?v&h=index,docs.count&s=index
```

**(Actual output)**

```text
index                docs.count
lab14-auth-central            9
lab14-auth-local              3
lab14-fw                    677
lab14-fw-assumed-utc        677
lab14-zeek-conn             678
lab14-zeek-dns              485
```

All match the original line counts. Why there are two firewall indices is explained in the next step.

!!! warning "[Caution] Two things I ran into while loading"
    - **The `clone` filter's marker has changed.** To load the firewall log under two time zone assumptions at once, I made copies with the `clone` filter and routed by `[type]`, but at first all 1,354 events went into one index. In Logstash 9's ECS compatibility mode, `clone` marks copies in **`tags`** rather than `type`. Changing the condition to `if "fw_kst" in [tags]` fixed it. As in lesson 2.13, section 2.2, reusing old configuration examples can silently skew results like this; the habit of counting documents caught it.
    - **You can't delete indices with a wildcard.** Sending `DELETE /lab14-*` to reload returned `Wildcard expressions or all indices are not allowed`: since Elasticsearch 8 the default setting (`action.destructive_requires_name`) blocks accidental mass deletion. I deleted by naming each index. A welcome default for an evidence store.

## 3. Step 2: align time { #time-alignment }

One firewall line:

```text
Nov  4 14:14:07 fw-edge-01 kernel: ACCEPT OUT IN=lan OUT=wan SRC=10.10.4.21 DST=203.0.113.66 PROTO=TCP SPT=… DPT=443
```

**Neither year nor time zone.** The path solved the year, but there's no way to tell the time zone from inside the log. So I loaded the same log under two assumptions: `lab14-fw-assumed-utc` ("assume UTC") and `lab14-fw` ("Korea Standard Time, `Asia/Seoul`, as the device documentation says"). Which is right is confirmed by comparing **the same event from another source**. I found the first `10.10.4.21` → `203.0.113.66` record in each.

```text
FROM lab14-fw-assumed-utc, lab14-fw METADATA _index
| WHERE fw.SRC == "10.10.4.21" AND fw.DST == "203.0.113.66"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY _index
```

**(Actual output)**

```text
       first_seen       |       n       |       _index
2026-11-04T14:14:07.000Z|114            |lab14-fw-assumed-utc
2026-11-04T05:14:07.000Z|114            |lab14-fw
```

The same query against Zeek `conn.log` gives the first connection at **2026-11-04T05:14:07Z** (step 3). The UTC assumption is off by **exactly nine hours**; the `Asia/Seoul` load matches to the second. The count (114) also equals Zeek's connection count. So the assumption that this firewall logs Korea Standard Time is **supported by comparing two independent sources**.

!!! tip "Reserved words in ES|QL"
    I first named the columns `first` and `last` and got a syntax error, `no viable alternative at input 'first ='` (actual output). In ES|QL, `first` and `last` are reserved, so use names such as `first_seen`.

**What this means for investigations:** for logs without a time zone, **always determine the zone by comparison with another source**, and state the grounds (which event, how many hours' difference) in the report. Loaded as UTC without comparison, this incident's firewall records would sit nine hours **late** — nothing like the "afternoon" the administrator described. If the difference is minutes rather than hours, it may be **device clock error** rather than a time zone, and should be recorded separately.

From here on, only `lab14-fw` (corrected to Korea Standard Time) is used.

## 4. Step 3: pivot on the suspicious address { #pivot }

Start from the threat intelligence address `203.0.113.66`. First, who connected to it?

```text
FROM lab14-zeek-conn | WHERE id.resp_h == "203.0.113.66"
| STATS conns = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), max_out = MAX(orig_bytes) BY id.orig_h
```

**(Actual output)**

```text
     conns     |       first_seen       |       last_seen        |    max_out    |   id.orig_h
114            |2026-11-04T05:14:07.000Z|2026-11-04T23:53:53.507Z|48211907       |10.10.4.21
98             |2026-11-04T07:40:02.000Z|2026-11-04T23:50:11.166Z|419            |10.10.5.17
```

Two PCs talked to it. How did they learn the address? DNS:

```text
FROM lab14-zeek-dns | WHERE query == "beacon.example.org"
| STATS n = COUNT(*), first_seen = MIN(@timestamp) BY id.orig_h
```

(Beforehand I searched for queries whose `answers` contained `203.0.113.66`; all 20 were for `beacon.example.org`.)

**(Actual output)**

```text
       n       |       first_seen       |   id.orig_h
19             |2026-11-04T05:14:06.600Z|10.10.4.21
1              |2026-11-04T07:40:01.700Z|10.10.5.17
```

Both PCs looked up `beacon.example.org` **0.3–0.4 seconds before** their first connection: name → address → connection, chained to the second. But `10.10.4.21` made 114 connections with only 19 lookups. With a 300-second TTL and a connection every ten minutes, it should have asked each time; it didn't, so the program seems to **remember the answer longer itself** (hypothesis). That's client-side behaviour, distinct from the resolver caching of lesson 2.6. Counting beacons from DNS records alone therefore undercounts.

I ran the same pivot in Kibana, with a data view on `lab14-*` (excluding the UTC-assumed firewall index) and one KQL query across the three sources' field names:

```text
fw.SRC:"10.10.4.21" or id.orig_h:"10.10.4.21" or ssh_src_ip:"10.10.4.21"
```

![Kibana Discover filtering three sources at once by 10.10.4.21; the firewall original's 13:00:00 (local time) sits on the 04:00 UTC line](../../../assets/network-forensics/kibana-lab14-pivot.png){ loading=lazy }

**Figure 4-1. Discover tying three sources together by one address (actual output).** Time range 2026-11-04 04:00–09:00 UTC, oldest first. At the same 04:00:00 sit Zeek's DNS (`answers 203.0.113.30`), the firewall (a line whose `event.original` reads local time `Nov 4 13:00:00`) and Zeek's connection — possible only because the time zone was corrected. The tall histogram bar around 06:00 is step 5's SSH attempts and login.

**What this means for investigations:** **the same meaning has different field names in each source** (`fw.SRC`, `id.orig_h`, `ssh_src_ip`). Filter on one and the others drop out. In a real environment, normalising during parsing to common names such as ECS's `source.ip` makes pivots like this much easier (lesson 2.13, section 2.2).

## 5. Step 4: rhythm and a large transfer { #beacon-exfil }

I computed the intervals between `10.10.4.21`'s small connections (under 1,000 bytes) to `203.0.113.66` (timestamps from ES|QL, arithmetic in Python).

**(Actual output)**

```text
n 113 mean 599.9 s, stdev 1.7 s, min 597.1, max 603.0
```

A mean of **600 seconds** with a standard deviation of 1.7 seconds: as in lesson 2.4, a program's **beacon** rhythm, not a person's. And one connection was a different size.

```text
FROM lab14-zeek-conn | WHERE id.orig_h == "10.10.4.21" AND id.resp_h == "203.0.113.66"
| SORT orig_bytes DESC | KEEP @timestamp, orig_bytes, resp_bytes, duration | LIMIT 3
```

**(Actual output)**

```text
       @timestamp       |  orig_bytes   |  resp_bytes   |     duration
2026-11-04T06:47:31.000Z|48211907       |5120           |412.0
2026-11-04T09:24:04.259Z|420            |218            |0.3824181854724884
2026-11-04T15:44:14.688Z|420            |231            |0.4622810482978821
```

At 06:47:31 UTC, `10.10.4.21` **sent about 46 MB** and received only 5 KB in a connection lasting 412 seconds — utterly unlike the usual ~400-byte beacons, a **large outbound** shape (the same idea as lesson 2.8, review question 4). It's HTTPS (443), so the content isn't visible.

## 6. Step 5: internal movement and server logs { #lateral }

Where did `10.10.4.21` connect **inside** the network, besides outside?

```text
FROM lab14-zeek-conn | WHERE id.orig_h == "10.10.4.21" AND id.resp_h != "203.0.113.66" AND id.resp_h LIKE "10.*"
| KEEP @timestamp, id.resp_h, id.resp_p, duration, orig_bytes, resp_bytes
```

**(Actual output)**

```text
       @timestamp       |   id.resp_h   |   id.resp_p   |   duration    |  orig_bytes   |  resp_bytes
2026-11-04T06:02:12.000Z|10.10.0.30     |22             |1520.0         |5120           |90311
```

At 06:02:12 it connected to **the file server `10.10.0.30` on SSH (22)** and stayed 1,520 seconds (about 25 minutes). Now the file server's auth log (central copy):

```text
FROM lab14-auth-central | KEEP @timestamp, syslog_msg | SORT @timestamp
```

**(Actual output)**

```text
2026-11-04T01:05:02.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 51022 ssh2
2026-11-04T02:30:40.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 51190 ssh2
2026-11-04T06:01:50.000Z|Failed password for svc_backup from 10.10.4.21 port 52200 ssh2
2026-11-04T06:01:54.000Z|Failed password for svc_backup from 10.10.4.21 port 52201 ssh2
2026-11-04T06:01:59.000Z|Failed password for svc_backup from 10.10.4.21 port 52202 ssh2
2026-11-04T06:02:12.400Z|Accepted password for svc_backup from 10.10.4.21 port 52203 ssh2
2026-11-04T06:09:03.000Z|svc_backup : TTY=pts/2 ; PWD=/srv/finance ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/.c.tgz /srv/finance
2026-11-04T06:27:40.000Z|Disconnected from user svc_backup 10.10.4.21 port 52203
2026-11-04T08:15:00.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 52011 ssh2
```

Network records and server logs interlock.

- 06:01:50–59: three failed passwords from `10.10.4.21` for **the backup service account `svc_backup`**, then **success** at 06:02:12.4, 0.4 seconds after Zeek's connection start (06:02:12.0).
- 06:09:03: that account became root via `sudo` and **archived `/srv/finance` into `/tmp/.c.tgz`** (a hidden file name starting with a dot).
- 06:27:40: disconnected. Zeek's start + 1,520 seconds = 06:27:32, within 8 seconds.
- Twenty minutes later, at 06:47:31, `10.10.4.21` sent 46 MB outside (step 4).

Against the usual administrative access (`admin_kim`, public key, from `10.10.1.12`), this login — by password, with a service account, from a never-seen PC — departs sharply from the baseline.

## 7. Step 6: central copy versus local copy { #central-vs-local }

The server administrator said "nothing odd in the logs". What they looked at was the server's **local** `auth.log`. Count both copies.

```text
FROM lab14-auth-central, lab14-auth-local METADATA _index | STATS n = COUNT(*) BY _index
```

**(Actual output)**

```text
       n       |      _index
3              |lab14-auth-local
9              |lab14-auth-central
```

Three lines locally, nine centrally. The three local lines are just `admin_kim`'s ordinary logins. Counting the lines missing from the local copy with KQL:

```text
FROM lab14-auth-central | WHERE KQL("ssh_src_ip:10.10.4.21 or syslog_msg:*svc_backup*") | STATS n = COUNT(*)
```

**(Actual output)** `6`

**Exactly the six lines** involving `10.10.4.21` and `svc_backup` are missing locally — the same pattern as lesson 2.12, section 3. That's why the administrator saw "nothing odd". The difference is itself evidence of what the attacker wanted to hide, and if the server is still running, the deleted original held open by the logging daemon (`/proc/<PID>/fd`, lesson 2.12, section 3.2) is worth checking too.

## 8. Step 7: scoping { #scoping }

Step 3 found **two** PCs talking to `203.0.113.66`. Look at `10.10.5.17`:

- 07:40:01.7 lookup of `beacon.example.org` → 07:40:02 first connection → 98 connections every ten minutes afterwards (step 3).
- Largest transfer 419 bytes: **no** large transfers.
- Connections to `10.10.0.30` or any other internal address: **zero** (actual output, rerunning step 5's query with `10.10.5.17`).

So `10.10.5.17` appears to be **a second infected PC that started the same beacon at 07:40**, with no sign of data leaving it within this data. It may still be in an "early stage", which makes it high priority: isolating it now might prevent what happened on `10.10.4.21` (internal movement, a large transfer).

### 8.1 A PC that shows up only in the deny records { #deny-only-host }

**(Hypothetical, continued)** As you wrap up scoping, the firewall administrator mentions that **dropped connections are logged to a separate file**. The `fw-edge-01.log` we've used so far held only allowed connections. You ask for the deny log, `fw/2026/fw-edge-01-deny.log`.

!!! note "Data and environment for this step"
    This file is also **assembled by me** in Python (397 lines), in the same RFC 3164 shape as the allow log, in **Korea Standard Time with no time zone marker**. This time I analysed it with shell tools (`grep`, `awk`, `sort`, `uniq`) instead of the Elastic Stack, and the **(actual output)** came from 2026-12-10. The wireless segment `10.10.8.0/24` is outside the internal Zeek sensor's view, and policy blocks it from connecting directly to port 443 outside.

Record the hash and line count on receipt (as in step 1), then start by splitting the drops by direction.

```bash
sha256sum fw/2026/fw-edge-01-deny.log
awk '{print $6, $7}' fw/2026/fw-edge-01-deny.log | sort | uniq -c
```

- `awk '{print $6, $7}'`: prints the 6th and 7th whitespace-separated fields, i.e. `DROP` and the direction (`IN`/`OUT`). The syslog date has two spaces in `Nov  4`, but `awk` treats a run of spaces as one separator, so the field numbers don't shift.

**(Actual output)**

```text
cd719a77430e9f26…  fw/2026/fw-edge-01-deny.log
    260 DROP IN
    137 DROP OUT
```

The 260 inbound drops (`DROP IN`) are scans from the Internet against the firewall's outside address — background noise every organisation has. Here we focus on **what tried to get out and was stopped** (`DROP OUT`). An internal PC being blocked on its way out means something on that PC wanted to reach the outside.

```bash
grep 'DROP OUT' fw/2026/fw-edge-01-deny.log | grep -oE 'SRC=\S+ DST=\S+ PROTO=\S+' | sort | uniq -c | sort -rn
```

**(Actual output)**

```text
    123 SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP
      7 SRC=10.10.3.23 DST=192.0.2.53 PROTO=UDP
      5 SRC=10.10.3.17 DST=192.0.2.53 PROTO=UDP
      2 SRC=10.10.2.30 DST=192.0.2.53 PROTO=UDP
```

The bottom three lines are office PCs trying to ask an outside DNS server (`192.0.2.53`) directly instead of the internal resolver and being blocked — lesson 2.9's "resolver bypass" caught by policy. Worth checking, but apparently separate from this incident. What stands out is the top line: **a never-seen address, `10.10.8.44`, blocked 123 times on its way to the C2 address `203.0.113.66`**.

**Why hasn't this PC shown up until now?** When step 3 searched Zeek `conn.log` for PCs connecting to `203.0.113.66`, there were only two: `10.10.4.21` and `10.10.5.17`. The wireless segment is outside the Zeek sensor, and since the firewall blocked the connections, they never appear in the allow log either. It left traces **only in the deny log**.

123 lines aren't 123 attempts. When a SYN gets no answer, TCP sends it again from the same source port (retransmission). Count attempts by **the number of source ports**.

```bash
grep 'SRC=10.10.8.44 DST=203.0.113.66' fw/2026/fw-edge-01-deny.log | grep -oE 'SPT=[0-9]+' | sort -u | wc -l
grep 'SRC=10.10.8.44' fw/2026/fw-edge-01-deny.log | head -3
```

**(Actual output)**

```text
41
Nov  4 16:55:03 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
Nov  4 16:55:04 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
Nov  4 16:55:06 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
```

There were 41 attempts, each leaving three lines at 0, 1 and 3 seconds (the first SYN and two retransmissions). Pick **only the first line** of each attempt and measure the gaps, and the rhythm appears.

```bash
grep 'SRC=10.10.8.44' fw/2026/fw-edge-01-deny.log | awk '{split($3,a,":"); s=a[1]*3600+a[2]*60+a[3];
  match($0,/SPT=[0-9]+/); p=substr($0,RSTART+4,RLENGTH-4);
  if(!(p in seen)){seen[p]=1; if(prev!=""){d=s-prev; n++; sum+=d; sq+=d*d; if(min==""||d<min)min=d; if(d>max)max=d} prev=s}}
  END{m=sum/n; printf "attempts %d  intervals %d  mean %.1f s  sd %.1f s  min %d  max %d\n", n+1, n, m, sqrt(sq/n-m*m), min, max}'
```

- `split($3,a,":")` and the sum after it: turn a time such as `16:55:03` into seconds since midnight (this data stays within one day, so the date can be ignored).
- `if(!(p in seen))`: only a source port seen for the first time — that is, **each attempt's first SYN** — goes into the calculation. Leave the retransmissions in and 1- and 2-second gaps blur the rhythm.

**(Actual output)**

```text
attempts 41  intervals 40  mean 600.0 s  sd 1.4 s  min 598  max 602
```

A mean of **600 seconds** with a standard deviation of 1.4 seconds: the same rhythm as `10.10.4.21`'s beacon in step 4 (mean 599.9 s, standard deviation 1.7 s). The times are Korea Standard Time (the same firewall whose time zone step 2 established), so in UTC this runs **from 07:55:03 to about 14:35**. The same malware is probably on **a third PC** (hypothesis).

**What this means for investigations:**

- **Blocked doesn't mean safe.** The block may have stopped data leaving, but the infection is still there, and the malware may be looking for another way out (the proxy, another C2 address, a DNS tunnel). If the wireless segment is meant to use a proxy, search the **proxy logs** for the same name or address.
- **Collecting only allowed connections misses PCs like this entirely.** Many devices log drops to a separate file or not at all by default, so check that your collection plan includes deny records (lesson 2.12: logs that are never sent don't exist).
- **The sensor's view isn't the scope of the infection.** It's the same lesson as lesson 2.9, section 11.5 (the resolver asking more). DNS too: the wireless segment's queries aren't in Zeek, so look in the resolver's own log for `10.10.8.44` asking for `beacon.example.org` to narrow down when it was infected.
- Next steps: DHCP records to find which device `10.10.8.44` is (on wireless it may be a personal device), the wireless controller's association records, and that device's endpoint evidence.

!!! info "[Supplement] What to look for in proxy logs: POSTs sent straight to an IP address (checked 2026-12-14)"
    Above I said to search the proxy logs for the same name or address. Even when you don't know the address, there's a pattern worth filtering for first: **requests that go straight to an IP address with no host name, especially POSTs**.

    - People's browsers nearly always reach sites by **name**. If the URL field holds an IP address, as in `http://203.0.113.66/...`, it's likely a program with the address hard-coded and no DNS lookup. It leaves nothing in DNS records either (lesson 2.9), so the proxy log is often the only trace.
    - Among these, a **POST** is a request that **sends** something, so it deserves a closer look. The same PC hitting the same address on a regular rhythm is likely a beacon.
    - Not all of them are bad. Printer and device firmware checks, some updaters and in-house management consoles also go by IP. So "went by IP" is a **way to narrow the list**, not a conclusion in itself.

    Below are eight lines of Squid native-format log (lesson 1.3) **made up** for this box. To tie in with section 8.1, I've **assumed** that `10.10.8.44`, blocked from going direct on 443, started going out through the proxy from 14:40 (UTC). There's no proxy log in the lab data.

    **(Illustrative output, made-up `access.log` lines)**

    ```text
    1793803200.412    188 10.10.8.44 TCP_MISS/200 412 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793803203.105     95 10.10.3.17 TCP_MISS/200 18342 GET http://news.example/today - HIER_DIRECT/198.51.100.20 text/html
    1793803241.770   5210 10.10.3.23 TCP_TUNNEL/200 6120 CONNECT mail.example.com:443 - HIER_DIRECT/198.51.100.40 -
    1793803322.006     61 10.10.2.30 TCP_MISS/200 931 GET http://192.0.2.10/firmware/check.xml - HIER_DIRECT/192.0.2.10 text/xml
    1793803800.398    201 10.10.8.44 TCP_MISS/200 412 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793804045.219     77 10.10.3.17 TCP_MISS/200 2210 POST http://forms.example/feedback - HIER_DIRECT/198.51.100.25 text/html
    1793804400.511    193 10.10.8.44 TCP_MISS/200 1874 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793804510.002  15022 10.10.8.44 TCP_TUNNEL/200 38211 CONNECT 203.0.113.66:443 - HIER_DIRECT/203.0.113.66 -
    ```

    ```bash
    grep -E ' [A-Z]+ ([a-z]+://)?[0-9]+(\.[0-9]+){3}[:/]' access.log | awk '{print $3, $6, $7}' | sort | uniq -c | sort -rn
    ```

    - `[A-Z]+ `: after the method in field 6 (`GET`, `POST`, `CONNECT`),
    - `([a-z]+://)?`: with `http://` (ordinary requests) or without it (`CONNECT` logs just `address:port`),
    - `[0-9]+(\.[0-9]+){3}[:/]`: an IPv4 address comes straight after, followed by `:` or `/`. Names with digits in them, such as `cdn2.example`, don't match.

    **(Actual output, run on the illustrative lines above)**

    ```text
          3 10.10.8.44 POST http://203.0.113.66/api/v2/sync
          1 10.10.8.44 CONNECT 203.0.113.66:443
          1 10.10.2.30 GET http://192.0.2.10/firmware/check.xml
    ```

    The three POSTs from `10.10.8.44` are exactly 600 seconds apart (14:40:00, 14:50:00 and 15:00:00 UTC), the same rhythm as the blocked attempts at the firewall, and only the last one got a larger reply (1,874 bytes). Then a `CONNECT` opened to the same address. What's inside a `CONNECT` is encrypted, but its size (38,211 bytes) and duration (15 seconds) are still logged. The firmware check from `10.10.2.30` is a GET to a device-management address; put it on the list to check, but at low priority.

## 9. Step 8: adding Windows endpoint logs { #windows-endpoint }

So far we've followed the incident using network records alone. But once you reach step 7, one question is always left over: **which program on `10.10.4.21` looked up `beacon.example.org`?** Network records tell you "which PC", not "what inside that PC". That answer lives in the endpoint logs.

**(Hypothetical, continued)** The security team checks and finds that the finance PCs have an agent that forwards Windows events as syslog, and a day's worth of those records is still on the central log server. The catch: it was installed **only on `10.10.4.21`** (not on `10.10.5.17`). In this step we load those records into the same Elastic Stack and use the times we found on the network as a lead to follow what happened inside the endpoint.

!!! note "Data and environment for this step"
    This step's data is also **assembled by me** in Python: two files, `win/fin-pc-21.log` (571 lines) and `dhcp/dhcp-leases.log` (3 lines). The Windows events use **a simplified format I defined, modelled loosely on agents like Snare** that flatten each event into one syslog line, so field order and names won't match any real product exactly. This time I parsed it with an **Elasticsearch ingest pipeline** instead of Logstash, and the **(actual output)** came from Elasticsearch 9.4.3 (official Docker image) on 2026-12-09. I couldn't bring Kibana up this time, so for the Kibana parts I **only describe the method** and show the same work actually run in ES|QL.

**Figure 9-1. Flow of step 8** (top to bottom)

```mermaid
flowchart TD
    A["9.1 · Load the agent logs<br/>event time and send time kept apart"] --> B["9.2 · Link PC name and IP<br/>DHCP records"]
    B --> C["9.3 · Time-context pivot<br/>30 seconds either side of the DNS lookup"]
    C --> D["9.4 · Decode the encoded command line"]
    D --> E["9.5 · Link parent and child by process ID<br/>reconnaissance commands"]
    E --> F["9.6 · Where service records cluster<br/>a reboot and late events"]
    F --> G["9.7 · Startup folder and look-alike names"]
    G --> H["9.8 · Timeline merged with firewall and Zeek"]
```

**How to read it:** 9.1 and 9.2 are preparation — "can we trust what we loaded and link it to other records?" We ask the endpoint logs the same questions we asked the firewall logs in steps 1–2.

### 9.1 Loading the agent logs: there are two times { #agent-ingest }

**Goal:** load Windows events forwarded over syslog into Elasticsearch and confirm everything arrived.

**Why it matters:** there are broadly three ways to get Windows events off Windows. **Windows Event Forwarding (WEF)**, from lesson 2.11, is the built-in way for Windows machines to collect from each other. Shippers like **Winlogbeat** (or Elastic Agent) send events straight to Elasticsearch as JSON with the structure intact. And **agents like Snare**, as in this data, flatten each event into a single syslog line. That last approach is common because any syslog receiver can take it, but you have to check for yourself what survives the flattening and what changes.

So, a question: how many timestamps are in this line?

```text
<14>Nov  4 14:13:42 FIN-PC-21 MSWinEventLog	1	Security	481420	Wed Nov 04 14:13:41.220 2026	4688	Microsoft-Windows-Security-Auditing	CORP\ywoo	N/A	Success Audit	FIN-PC-21	Process Creation	NewProcessId=0x2a18	NewProcessName=C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE	ParentProcessId=0x1c4c	…
```

The answer is **two**. `Nov  4 14:13:42` in the syslog header is **when the agent sent the line**, and `Wed Nov 04 14:13:41.220 2026` in the fifth tab-separated field is **when Windows recorded the event**. Normally they're less than a second apart and look like the same value, but they mean different things. Think of the **postmark** on an envelope versus the **date written at the top of the letter**. You usually post a letter straight after writing it, so they match — but leave it in a drawer for a few days and they drift apart. Where the analogy breaks: a letter writer can put any date they like, but the event time is whatever that PC's clock said, so **if the PC's clock is wrong, so is the event time** (event 4616 in lesson 2.11). The postmark (header) is also stamped by the agent, not verified by the receiver (lesson 2.10, section 3.4).

Neither timestamp **has a time zone marker**. Using the same method as step 2, I later (section 9.3) compared this PC's records with the nearest event from step 3's DNS lookup (05:14:06.6 UTC) and confirmed **Korea Standard Time**. So both times are parsed as `Asia/Seoul`.

**Approach:** create an ingest pipeline and send each line through it. Here are the key parts, line by line.

```json
{"dissect": {"field": "message",
  "pattern": "<%{syslog.pri}>%{hdr.mon->} %{hdr.day} %{hdr.time} %{host.name} MSWinEventLog\t%{win.criticality}\t%{win.channel}\t%{win.record_id}\t%{win.time_str}\t%{event.code}\t%{win.provider}\t%{user.name}\t%{win.sid_type}\t%{win.event_type}\t%{win.computer}\t%{win.category}\t%{win.eventdata_raw}"}},
{"kv": {"field": "win.eventdata_raw", "field_split": "\t", "value_split": "=", "target_field": "win.data"}},
{"date": {"field": "win.time_str", "formats": ["EEE MMM dd HH:mm:ss.SSS yyyy"], "timezone": "Asia/Seoul", "target_field": "@timestamp"}},
{"set": {"field": "hdr.full", "value": "2026 {{hdr.mon}} {{hdr.day}} {{hdr.time}}"}},
{"date": {"field": "hdr.full", "formats": ["yyyy MMM d HH:mm:ss"], "timezone": "Asia/Seoul", "target_field": "agent_sent"}}
```

- **`dissect`**: splits by "shape" rather than regular expressions. It's faster and simpler than grok (lesson 2.13, section 2.1) but fails if the shape differs even slightly. The `->` in `%{hdr.mon->}` means "treat any run of the following character as one". syslog headers pad single-digit days with an extra space (`Nov  4`), so without it every line from the 4th to the 9th would fail. The final `%{win.eventdata_raw}` takes the rest of the line.
- **`kv`**: splits the remaining `name=value` pairs on tabs (`\t`) into fields like `win.data.NewProcessId`. Command lines contain spaces, so space can't be the separator.
- **First `date`**: the event time becomes `@timestamp`. **This is the timeline's reference.**
- **`set` + second `date`**: the header has no year, so we prepend one and store it in a separate `agent_sent` field. Why keep it instead of throwing it away? Section 9.6 shows you.

**Result:** match original lines against documents.

```bash
wc -l win/fin-pc-21.log
```

```text
GET /_cat/indices/lab14-win?v&h=index,docs.count
```

**(Actual output)** `571` original lines, and `docs.count` for index `lab14-win` was also `571`, with zero pipeline errors. Counting by event type gives a feel for the day.

```text
FROM lab14-win | STATS n = COUNT(*) BY event.code, win.channel | SORT n DESC
```

**(Actual output)**

```text
       n       |  event.code   |  win.channel
---------------+---------------+---------------
484            |4688           |Security
79             |7036           |System
3              |4624           |Security
1              |6006           |System
1              |6009           |System
1              |6005           |System
1              |1074           |System
1              |7045           |System
```

What the event IDs in this lab mean:

| Event ID | Log | Meaning | What we look at here |
| --- | --- | --- | --- |
| 4688 | Security | A new process was created | Process name, command line, parent process |
| 4624 | Security | An account logged on successfully | Logon type (2 = at the keyboard, 7 = unlock) |
| 7036 | System | A service entered the running or stopped state | Moments when they cluster |
| 7045 | System | A new service was installed | Service name, executable path, account |
| 1074 | System | A process or user initiated a shutdown or restart | Who restarted, and why |
| 6006 / 6005 | System | The Event Log service stopped / started | Boundary of a clean shutdown and a boot |
| 6009 | System | OS version information logged at boot | A secondary boot marker |

!!! warning "[Caution] When 4688 has no command line"
    The command line in 4688 (`Process Command Line`) is **empty by default**. It's only filled in once the Group Policy setting *Include command line in process creation events* is on, and 4688 itself only appears if the *Audit Process Creation* audit policy is enabled. This lab assumes both. If a real case has empty command lines, first check whether it was "never recorded" before concluding "the attacker removed it". Also, the parent's **name** (`Creator Process Name`) only arrived with Windows 10 / Server 2016; older systems give the parent's ID only. In the real XML the parent ID field is called `ProcessId`; in this practice format I renamed it `ParentProcessId` to avoid confusion.

!!! info "[Supplement] Three kinds of agent compared (checked: 2026-12-09)"
    | | Snare-style syslog agent | Winlogbeat / Elastic Agent | WEF (+ shipping from the collector) |
    | --- | --- | --- | --- |
    | What it sends | One line of text | JSON with structure intact | Native Windows events |
    | Receiver | Any syslog server | Elasticsearch / Logstash | A Windows collector (Forwarded Events) |
    | Parsing effort | Receiver must split fields | Next to none | Must be shipped again from the collector |
    | Time | You must separate event time and send time yourself | `@timestamp` is event time; `event.created` is when the agent read it | `TimeCreated`; delivery delay in lesson 2.11, section 3.2 |

    Elastic's Common Schema (ECS) says that under normal conditions the order is **`@timestamp` < `event.created` < `event.ingested`**; if that order is reversed, it's grounds to suspect the clock or the parsing. When Winlogbeat restarts, it **resumes from the last event it successfully published** (`registry_file`). In other words, events from while the agent was stopped aren't lost — they can arrive **later, all at once**. Section 9.6 shows exactly that. Sources: [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event), [Winlogbeat configuration](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options).

### 9.2 Linking PC name and IP { #host-ip-mapping }

**Goal:** establish grounds that `FIN-PC-21` in the Windows logs and `10.10.4.21` in the network logs are the same machine.

**Why it matters:** in step 3 we saw that sources use different field names for the same thing. Endpoint logs bring a bigger difference: Windows events name machines by **hostname**, while Zeek and the firewall use **IP addresses**. Writing "this PC was that address" without anything linking them can point at the wrong PC in an environment where addresses change (DHCP).

**Command and result:**

```bash
grep -E "10\.10\.4\.21|10\.10\.5\.17" dhcp/dhcp-leases.log
```

**(Actual output)**

```text
2026-11-03T23:41:07Z lease ACK 10.10.4.21 to 00:50:56:9a:41:21 hostname=FIN-PC-21 duration=86400
2026-11-03T23:52:40Z lease ACK 10.10.5.17 to 00:50:56:9a:51:17 hostname=FIN-PC-17 duration=86400
```

- `lease ACK 10.10.4.21 to 00:50:56:9a:41:21`: the DHCP server confirmed it was leasing `10.10.4.21` to that MAC address.
- `hostname=FIN-PC-21`: the name the machine gave for itself.
- `2026-11-03T23:41:07Z` and `duration=86400`: valid for one day (86,400 seconds), so the address belongs to this machine **until 23:41:07 UTC on 11-04**.

**Interpretation:** the incident times (05:14–06:47) fall inside the lease, so we can set `FIN-PC-21` = `10.10.4.21`. But [Caution] whether the lease was renewed after 23:41 isn't in this file. There's no renewal record here, yet PCs usually ask to renew about halfway through a lease, so check whether **renewal records are missing**. When the 23:5x events at the end of this step (section 9.6) are attributed to `10.10.4.21`, note that limit. `hostname` is also just what the machine claimed; for firmer grounds, check against asset records (MAC address ↔ device).

### 9.3 Time-context pivot: 30 seconds either side of the DNS lookup { #time-context-pivot }

**Goal:** look at endpoint records around the first DNS lookup found in step 3 (05:14:06.6 UTC) and find which program started on the PC just before it.

**Why it matters:** the endpoint log has 571 lines for the day, 484 of them "a process started". To find something suspicious by name you'd need to know what to look for, and we don't yet. But we do know **when**. Dropping one time from the network into the endpoint log and looking at what's **around** it — let's call that a time-context pivot. It's like CCTV: if you know when the car left, you rewind a minute either side instead of watching the whole day. Where the analogy breaks: CCTV captures everything in frame, but logs only hold **what they were configured to record**. Nothing around a time doesn't mean nothing happened.

**How to do it in Kibana:** in Discover's classic mode, expand one DNS record and choose **View surrounding documents**; the documents before and after it appear in time order. One important point: according to Elastic's documentation, **only pinned filters stay active** in that view. So a condition like "only `FIN-PC-21` or `10.10.4.21`" must be made into a filter and pinned with **Pin across all apps** beforehand to apply to the surrounding documents. Pinned filters follow you between Discover, Lens and dashboards, but they disappear when you open a new tab or your session refreshes, and they aren't saved. This feature also **isn't available in ES|QL mode** (checked: 2026-12-09, [Discover documentation](https://www.elastic.co/docs/explore-analyze/discover/inspect-documents), [pinning filters](https://www.elastic.co/docs/explore-analyze/dashboards/using)).

**Doing the same in ES|QL:** put the time range in directly.

```text
FROM lab14-win
| WHERE @timestamp >= "2026-11-04T05:13:36.600Z" AND @timestamp <= "2026-11-04T05:14:36.600Z"
| SORT @timestamp
| KEEP @timestamp, win.data.NewProcessId, win.data.ParentProcessId, win.data.NewProcessName
```

- Line 1: from the endpoint index.
- Line 2: **30 seconds either side** of the 05:14:06.6 DNS lookup. Too narrow and you miss the cause; too wide and it drowns in noise. Start at 30 seconds and widen if needed.
- Line 3: time order.
- Line 4: only time, new process ID, parent process ID and new process path.

**(Actual output)**

```text
       @timestamp       |NewProcessId|ParentProcessId|                     NewProcessName
------------------------+------------+---------------+------------------------------------------------------------------
2026-11-04T05:13:41.220Z|0x2a18      |0x1c4c         |C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
2026-11-04T05:14:03.510Z|0x1f30      |0x2a18         |C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
2026-11-04T05:14:04.000Z|0x7e0       |0x221c         |C:\Windows\System32\conhost.exe
2026-11-04T05:14:05.930Z|0x2f84      |0x1f30         |C:\Users\ywoo\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe
2026-11-04T05:14:06.120Z|0x0d6c      |0x1f30         |C:\Windows\System32\cmd.exe
2026-11-04T05:14:06.140Z|0x23f0      |0x0d6c         |C:\Windows\System32\conhost.exe
2026-11-04T05:14:06.310Z|0x2b5c      |0x0d6c         |C:\Windows\System32\ipconfig.exe
2026-11-04T05:14:06.890Z|0x0f18      |0x0d6c         |C:\Windows\System32\whoami.exe
2026-11-04T05:14:07.400Z|0x2db8      |0x0d6c         |C:\Windows\System32\net.exe
2026-11-04T05:14:19.720Z|0x13a4      |0x0d6c         |C:\Windows\System32\ARP.EXE
```

(The `win.data.` prefix on field names is shortened.)

**Interpretation:** first, the time zone check. Parsed as Korea Standard Time, processes cluster right around the DNS lookup (05:14:06.6). Parsed as UTC, these lines would sit at 14:14, nine hours from the DNS lookup. That's the time zone check deferred from section 9.1.

And a flow appears. A question: which is **the strangest line** here? Excel opening (05:13:41) is ordinary — it also opened at 01:20 that day. What's strange is that **Excel is PowerShell's parent** (`powershell.exe`'s parent ID `0x2a18` = Excel's ID). People rarely launch PowerShell from inside Excel, which leads to the hypothesis that a macro in the document ran. Then 22 seconds later PowerShell launches two more things: **an executable inside the Startup folder**, and `cmd.exe`. The DNS lookup is 0.7 seconds after that.

The `conhost.exe` at 05:14:04 (parent `0x221c`) has a different parent from this chain, so it's **something else**. Don't tie things into one chain just because they're close in time. That's why the next section checks parent–child links.

[Caution] This table alone doesn't let you write "`MsEdgeUpdateHelper.exe` made the DNS lookup". 4688 records that a process **started**, not **what it did**. PowerShell, the new executable, `cmd` and `net view` were all alive at that moment. To see directly which process asked DNS, you need records like **Sysmon event 22 (DNS query)** or event 3 (network connection) (see the [Supplement] in section 9.8).

### 9.4 Decoding the encoded command line { #decode-encoded-command }

**Goal:** find out what command the long string after PowerShell's `-enc` is.

**Why it matters:** `-enc` (`-EncodedCommand`) is a legitimate option that takes a command **converted to UTF-16LE and then Base64-encoded**. Admin tools use it too, to pass quotes and special characters safely. But because it makes commands unreadable to humans, attack tools love it. So "`-enc` present = malicious" isn't right; you have to **decode and read it** to judge.

First, pull out the original command line.

```text
FROM lab14-win | WHERE win.data.CommandLine LIKE "*-enc*" | KEEP win.data.CommandLine
```

**(Actual output, middle shortened)**

```text
powershell.exe -NoP -W Hidden -enc JABkAD0AIgAkAGUAbgB2ADoAQQBQAFAARABBAFQAQQBcAE0AaQBjAHIAbwBz…
```

Read the options one at a time too. `-NoP` is short for `-NoProfile` (don't load the user's profile scripts) and `-W Hidden` for `-WindowStyle Hidden` (hide the window). PowerShell accepts option names abbreviated as far as they stay unambiguous. "Run an unreadable command with the window hidden" is already a suspicious combination.

Decoding takes two steps: undo the Base64, then read the result as UTF-16LE.

```bash
echo 'JABkAD0AIgAk…(full string)' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

- `base64 -d`: turns Base64 back into bytes.
- `iconv -f UTF-16LE -t UTF-8`: interprets those bytes as UTF-16LE and converts them to UTF-8 the terminal can show. Skip this and a null byte (`\x00`) sits between every character, so it looks like `$.d.=."...`. If an encoded string looks like `JAB`, `SQB`, `aQBl` — **an `A` every other character** — suspect UTF-16LE. The null byte after each Latin letter shows up in Base64 as `A`.

In CyberChef the same job is a recipe of *From Base64* followed by *Decode text* (UTF-16LE).

**(Actual output)** Split at `;` for readability.

```text
$d="$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup";
Copy-Item "$env:TEMP\~x81.tmp" "$d\MsEdgeUpdateHelper.exe";
Start-Process "$d\MsEdgeUpdateHelper.exe";
cmd.exe /c "ipconfig /all & whoami /all & net view & arp -a"
```

Line by line:

1. Put the path of **the current user's Startup folder** in `$d`. Programs in that folder run automatically every time the user logs on.
2. Copy `~x81.tmp` (a file hiding its real extension) from the temp folder into that folder **as `MsEdgeUpdateHelper.exe`**. This fits the hypothesis that the Excel macro dropped a temp file first.
3. Run the copied file straight away.
4. Run four reconnaissance commands in turn via `cmd.exe /c`. `&` means "when the previous command finishes, run the next".

**Interpretation:** the decoded command matches the 4688 order from section 9.3 exactly (executable starts → `cmd` starts) — two pieces of evidence backing each other up. And the command only uses methods that **need no administrator rights**, since the Startup folder is the user's own. That also explains why, in section 9.7, there's no attacker trace on the service installation (7045) side.

### 9.5 Linking parent and child by process ID { #process-tree }

**Goal:** confirm by process ID what `cmd.exe` actually ran.

**Why it matters:** in section 9.3 we saw that grouping by time alone can pull in something unrelated (`conhost.exe` `0x7e0`). 4688 carries both the new process's ID (`NewProcessId`) and its parent's ID, so linking them lets you follow **who spawned whom** regardless of timing. Both IDs are written in **hexadecimal**. Task Manager shows decimal, so convert when matching against a live system (`0x0d6c` = 3436).

But here's a question. Is a process ID **unique forever** on a PC?

```text
FROM lab14-win | WHERE win.data.NewProcessId == "0x1f30"
| KEEP @timestamp, win.data.NewProcessName, win.data.ParentProcessName
```

**(Actual output)**

```text
       @timestamp       |                 win.data.NewProcessName                 |               win.data.ParentProcessName
------------------------+---------------------------------------------------------+---------------------------------------------------------
2026-11-04T03:58:41.000Z|C:\Windows\System32\SearchProtocolHost.exe               |C:\Windows\System32\SearchIndexer.exe
2026-11-04T05:14:03.510Z|C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
```

No. Windows **reuses** the IDs of finished processes. The same `0x1f30` was a search indexing helper at 03:58 and PowerShell at 05:14. So searching only for "parent ID is `0x1f30`" can mix in children of two different processes. It's like the **order numbers at a café**: when number 7 leaves, the next customer gets number 7. To find "what number 7 ordered" you need the number and **when that customer was there**. Where the analogy breaks: order numbers go round in sequence, but process IDs can be any free number in any order.

So when looking for children, add **parent ID + after the parent started** together.

```text
FROM lab14-win
| WHERE win.data.ParentProcessId == "0x0d6c" AND @timestamp >= "2026-11-04T05:14:06.120Z"
| SORT @timestamp
| KEEP @timestamp, win.data.NewProcessId, win.data.CommandLine
```

- Line 2, first condition: the parent is `cmd.exe` (`0x0d6c`).
- Line 2, second condition: only after that `cmd.exe` started at 05:14:06.120. If process exits (4689) are logged, capping it at "before the exit time" is the most precise. This data has no 4689, so only the start is bounded.

**(Actual output)**

```text
       @timestamp       |NewProcessId|                 win.data.CommandLine
------------------------+------------+-------------------------------------------------------
2026-11-04T05:14:06.140Z|0x23f0      |\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
2026-11-04T05:14:06.310Z|0x2b5c      |ipconfig  /all
2026-11-04T05:14:06.890Z|0x0f18      |whoami  /all
2026-11-04T05:14:07.400Z|0x2db8      |net  view
2026-11-04T05:14:19.720Z|0x13a4      |arp  -a
```

`conhost.exe` is the console host that attaches whenever a console program (`cmd`) starts, so it's normal. The other four match the decoded command exactly. Notice the double spaces in the command lines (`ipconfig  /all`). That shape is commonly reported when `cmd` reassembles and runs commands it received via `/c`. This data imitates that shape, so in a real environment reproduce it on your own system once before relying on it as a clue.

So what does each of these reconnaissance commands tell the attacker?

- `ipconfig /all`: this PC's address, DNS servers and domain name. "Where am I?"
- `whoami /all`: the current account, its groups and privileges. "Who am I, and what can I do?"
- `net view`: computers sharing resources on the same network. "Who's next to me?"
- `arp -a`: recently contacted neighbour addresses. Frequently used servers like the file server `10.10.0.30` show up here.

`arp -a` running 12 seconds later than the rest looks like the preceding `net view` taking time to sweep the network (hypothesis).

**Figure 9-2. The chain linked by process ID** (parent → child, top to bottom)

```mermaid
flowchart TD
    X["explorer.exe 0x1c4c"] --> E["EXCEL.EXE 0x2a18<br/>05:13:41 budget_review_Q4.xlsm"]
    E --> P["powershell.exe 0x1f30<br/>05:14:03 -NoP -W Hidden -enc …"]
    P --> M["MsEdgeUpdateHelper.exe 0x2f84<br/>05:14:05 Startup folder"]
    P --> C["cmd.exe 0x0d6c<br/>05:14:06"]
    C --> I["ipconfig /all"]
    C --> W["whoami /all"]
    C --> N["net view"]
    C --> A["arp -a"]
    M -.->|"DNS lookup 0.7 s later<br/>(process not confirmed)"| D["beacon.example.org"]
```

**What to look at:** solid lines are links **confirmed** by 4688 parent–child relationships; the dotted line is an **inference** from timing alone. The top of the chain being the user's `explorer.exe` means "the user opened the document themselves", supporting the hypothesis of **infection through a document** rather than a remote intrusion.

### 9.6 Where service records cluster: a reboot and late events { #reboot-and-late-events }

**Goal:** find where records suddenly cluster in the day's timeline and interpret what it means, then separate out events the agent sent late.

**Why it matters:** spikes in a timeline catch the eye, but whether they're an attack or routine only shows in the content. Dozens of service state changes (7036) at once usually means **a boot**, since dozens of services start in a row. A reboot matters to the attacker too: whether persistence actually works only shows after a reboot.

**Reading a log-scale timeline:** counting the day in one-minute buckets gives 474 minutes with records, a median of 1 record per minute and a maximum of 32 (actual output). Draw that as a Kibana histogram or Lens bar chart on an ordinary (linear) scale and the 1–2 bars hug the floor beside the 32 bar. Switch the vertical axis to a **log scale** and 1, 10 and 100 sit at equal spacing, so differences between small bars show up. Here are the same numbers drawn both ways.

```text
FROM lab14-win
| WHERE (@timestamp >= "2026-11-04T05:10:00Z" AND @timestamp < "2026-11-04T05:20:00Z") OR @timestamp >= "2026-11-04T23:53:00Z"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS n = COUNT(*) BY minute | SORT minute
```

**(Actual output; bars drawn in Python from the same numbers)**

```text
minute(UTC)   n  linear                                    log
05:10      1  #                                         ########
05:12      1  #                                         ########
05:13      2  ##                                        #############
05:14     10  ############                              ###########################
05:15      1  #                                         ########
05:17      1  #                                         ########
05:18      1  #                                         ########
23:54     14  ##################                        ###############################
23:55      1  #                                         ########
23:56     32  ########################################  ########################################
23:57     13  ################                          ##############################
23:58      5  ######                                    ####################
23:59      1  #                                         ########
```

On the linear scale, 05:14 (the attack chain, 10 records) is a third the height of 23:56 (32) and easy to miss; on the log scale it shoots up almost as high as 23:56. On a PC that normally logs one record a minute, ten is **ten times** normal. [Caution] A log scale can't draw zero, so empty minutes show as gaps, and height differences look smaller than the real differences. Read the numbers alongside. In Lens, the scale type is in the vertical axis settings.

Now let's look at 23:5x.

```text
FROM lab14-win | WHERE @timestamp >= "2026-11-04T23:50:00Z"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS svc_starts = COUNT(*) WHERE event.code == 7036 AND win.data.param2 == "running",
        svc_stops  = COUNT(*) WHERE event.code == 7036 AND win.data.param2 == "stopped",
        other      = COUNT(*) WHERE event.code != 7036
  BY minute | SORT minute
```

- `STATS … COUNT(*) WHERE condition`: counts each condition separately in a single aggregation. 7036's `param2` is the service's new state (`running`/`stopped`). 7036's message has the form "The *%1* service entered the *%2* state", and `param1` is the service name.

**(Actual output)**

```text
  svc_starts   |   svc_stops   |     other     |         minute
---------------+---------------+---------------+------------------------
0              |0              |1              |2026-11-04T23:51:00.000Z
0              |12             |2              |2026-11-04T23:54:00.000Z
0              |0              |1              |2026-11-04T23:55:00.000Z
30             |0              |2              |2026-11-04T23:56:00.000Z
13             |0              |0              |2026-11-04T23:57:00.000Z
0              |0              |5              |2026-11-04T23:58:00.000Z
0              |0              |1              |2026-11-04T23:59:00.000Z
```

Twelve services stop at 23:54 and 43 start at 23:56–57 — the classic shape of a **reboot**. So how can we confirm it's a reboot, beyond 7036? Look at the non-7036 records (`other`).

```text
FROM lab14-win
| WHERE @timestamp >= "2026-11-04T23:54:00Z" AND @timestamp < "2026-11-04T23:58:00Z" AND event.code != 7036
| KEEP @timestamp, agent_sent, event.code | SORT @timestamp
```

**(Actual output)**

```text
       @timestamp       |       agent_sent       |  event.code
------------------------+------------------------+---------------
2026-11-04T23:54:05.000Z|2026-11-04T23:54:05.000Z|7045
2026-11-04T23:54:30.000Z|2026-11-04T23:54:30.000Z|1074
2026-11-04T23:55:02.000Z|2026-11-04T23:57:30.000Z|6006
2026-11-04T23:56:29.000Z|2026-11-04T23:57:30.000Z|6005
2026-11-04T23:56:29.500Z|2026-11-04T23:57:30.000Z|6009
```

A tidy sequence: 7045 (new service installed) → 1074 (restart initiated) → 6006 (Event Log service stopped = clean shutdown) → 6005 and 6009 (Event Log service started = boot). The 1074 says `C:\Windows\System32\msiexec.exe` initiated a `restart` on behalf of user `CORP\ywoo`, for `Application: Installation (Planned)` (actual output) — a planned reboot by an installer that needed one to finish. If instead you saw 6005 without a preceding 6006, plus 6008 ("the previous system shutdown was unexpected"), the power went off suddenly.

But the **`agent_sent` column** looks odd, doesn't it? 6006 happened at 23:55:02 but was sent at 23:57:30 — 2 minutes 28 seconds late. Why?

Because the agent is **one of the services** too. Events after the agent service stopped during shutdown (23:54:41) had nothing to send them. When the agent starts again after boot (23:57:28), it sends everything that piled up in the Windows log in one go. Let's measure how late.

```text
FROM lab14-win
| EVAL delay_s = DATE_DIFF("milliseconds", @timestamp, agent_sent) / 1000.0
| EVAL phase = CASE(agent_sent >= "2026-11-04T23:57:30Z" AND @timestamp < "2026-11-04T23:57:30Z", "backlog", "normal")
| STATS n = COUNT(*), min_delay = MIN(delay_s), max_delay = MAX(delay_s) BY phase
```

- Line 2: the gap from event time to send time, in seconds.
- Line 3: mark events that happened before the agent came back but were sent after it as `backlog`.
- Line 4: count and minimum/maximum delay for each group.

**(Actual output)**

```text
       n       |   min_delay   |   max_delay   |     phase
---------------+---------------+---------------+---------------
521            |-0.14          |1.7            |normal
50             |3.0            |167.395        |backlog
```

The normal 521 arrived within two seconds; the 50 in the backlog were 3 to **167 seconds** late. Notice the normal group's minimum is **negative (-0.14 s)**. Something can't be sent before it happens. The header time only goes **to the second** (14:13:42), so it can look up to almost a second earlier than an event time with a fractional part (14:13:41.220). Subtracting two times of different precision does that.

**[Caution] What happens if you sort by send time:** what if the receiver had been set up to keep only the header time? All 50 backlog events would cram into the two seconds 23:57:30–32, so shutdown (6006), boot (6005) and service starts would look like they happened **in the same second**, with no guaranteed order within that second. Take "6006 was at 23:57:30" at face value and you get the absurd reading "the system shut down after the agent started". That's why section 9.1 made the event time `@timestamp` and kept the send time separately. You need both to answer "when did it happen?" and "when could we know?". The latter matters for real-time detection: these 50 events weren't visible centrally until up to nearly three minutes after they happened.

### 9.7 The Startup folder and look-alike names { #startup-persistence }

**Goal:** confirm whether the executable in the Startup folder from section 9.4 actually ran again after the reboot, and tell it apart from a similarly named legitimate program.

**Why it matters:** attackers set up a way back in after a reboot — **persistence**. The Startup folder (`…\Start Menu\Programs\Startup`) is the oldest and simplest method. It needs no administrator rights, and `explorer.exe` runs whatever is in it every time the user logs on. To avoid notice, attackers give it **a name that looks like a legitimate program**. Here it imitates Microsoft Edge's updater.

Gather every execution with `EdgeUpdate` in its name.

```text
FROM lab14-win | WHERE win.data.NewProcessName LIKE "*EdgeUpdate*"
| STATS n = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
  BY win.data.NewProcessName, win.data.ParentProcessName
```

- `LIKE "*EdgeUpdate*"`: `EdgeUpdate` anywhere in the path. Catch broadly by part of the name and look at differences in the result.
- Two `BY` fields: count **each path–parent combination** separately. Similar names with a different combination are different things.

**(Actual output, paths shortened)**

```text
 n |       first_seen        |        last_seen        | NewProcessName                                                        | ParentProcessName
---+-------------------------+-------------------------+-----------------------------------------------------------------------+----------------
 9 | 2026-11-04T01:17:12.000Z| 2026-11-04T23:59:10.000Z| C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe  | …\svchost.exe
 1 | 2026-11-04T05:14:05.930Z| 2026-11-04T05:14:05.930Z| C:\Users\ywoo\…\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe   | …\powershell.exe
 1 | 2026-11-04T23:58:25.300Z| 2026-11-04T23:58:25.300Z| C:\Users\ywoo\…\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe   | …\explorer.exe
```

Compare the three rows one by one.

- The **legitimate updater** lives under `C:\Program Files (x86)\…`, a program folder **only administrators can write to**; its parent is `svchost.exe` (a scheduled task); and it runs **regularly**, every few hours, all day. It ran as `SYSTEM`.
- The **imitation** sits **inside the user profile**, in the Startup folder no less. The real Edge updater has no reason to be in a user's Startup folder. Its first run's parent was PowerShell (the `Start-Process` from section 9.4), and
- its **second run** came 15 seconds after the user logged on following the reboot at 23:58:10 (4624, logon type 2), with **`explorer.exe`** as parent — exactly how the Startup folder works. That's evidence **the persistence actually worked**.

Some habits for telling names apart: ① **Path**: a system program sitting in a user folder, a temp folder or an odd spot under `ProgramData` is suspicious. ② **Parent**: an updater whose parent is `explorer.exe` or `powershell.exe` is out of place. ③ **Spelling**: plausible additions like `MicrosoftEdgeUpdate` versus `MsEdgeUpdateHelper`, or one swapped character (`0` and `O`, `rn` and `m`). ④ **Rhythm**: a real updater runs on schedule; the imitation runs once just after logon. ⑤ In a real case, acquire the file from disk and check its **digital signature and hash**. Attackers can name a file anything; they can't fake the signature as easily.

So what about **7045 (new service installed)**? Exactly one for the day, 25 seconds before the reboot.

```text
FROM lab14-win | WHERE event.code == 7045
| KEEP @timestamp, win.data.ServiceName, win.data.ImagePath, win.data.StartType, win.data.AccountName
```

**(Actual output)**

```text
       @timestamp       |  win.data.ServiceName   |            win.data.ImagePath             |win.data.StartType|win.data.AccountName
------------------------+-------------------------+-------------------------------------------+------------------+--------------------
2026-11-04T23:54:05.000Z|ExampleVPN Tunnel Service|"C:\Program Files\ExampleVPN\tunnelsvc.exe"|auto start        |LocalSystem
```

Service installation is a favourite persistence and remote-execution method for attackers, so 7045 is always worth checking. But this one — ① a path in the admin-only program folder, ② followed straight away by `msiexec.exe`'s "planned restart for installation" (1074), ③ the service starting normally after the reboot at 23:57:41 (7036) — looks like **a software deployment** (hypothesis). Confirm it with IT's deployment records and the executable's signature. And as section 9.4 showed, this attack's command never used service installation, which needs admin rights anyway. Remember: not "no 7045, so no persistence", but **user-level persistence doesn't show up in 7045**.

### 9.8 Timeline merged with firewall and Zeek { #combined-timeline }

**Goal:** put what we found in the endpoint logs on one time axis with the network records from steps 3–7.

**Approach:** as in step 3, in Kibana you'd set the data view to `lab14-*` and OR all the fields together in KQL. This time there's one more name.

```text
fw.SRC:"10.10.4.21" or id.orig_h:"10.10.4.21" or ssh_src_ip:"10.10.4.21" or host.name:"FIN-PC-21"
```

The last condition is the PC name linked through section 9.2's grounds (the DHCP lease). Make it a filter and **pin** it, and it stays active in section 9.3's surrounding-documents view too.

The table below merges this step's **actual output** (Windows) with the earlier steps' **actual output** (DNS, connections, firewall, server logs) in time order. All times UTC.

| Time (UTC) | Source | Event |
| --- | --- | --- |
| 05:13:41.2 | Windows 4688 | `explorer.exe` → `EXCEL.EXE` opens `Downloads\budget_review_Q4.xlsm` |
| 05:14:03.5 | Windows 4688 | `EXCEL.EXE` → `powershell.exe -NoP -W Hidden -enc …` |
| 05:14:05.9 | Windows 4688 | `powershell.exe` → `MsEdgeUpdateHelper.exe` in the Startup folder |
| 05:14:06.1–19.7 | Windows 4688 | `powershell.exe` → `cmd.exe` → `ipconfig`, `whoami`, `net view`, `arp -a` |
| 05:14:06.6 | Zeek DNS | `10.10.4.21` looks up `beacon.example.org` → `203.0.113.66` |
| 05:14:07 | Zeek conn, firewall | First connection `10.10.4.21` → `203.0.113.66:443`; firewall allows (local time 14:14:07) |
| 05:14–23:53 | Zeek conn | Beacon at a 600-second rhythm |
| 06:01:50–06:27:40 | Server log, Zeek | SSH login to `fs-01` as `svc_backup`, `sudo tar` |
| 06:47:31 | Zeek conn | About 46 MB sent to `203.0.113.66` |
| 23:53:53 | Zeek conn | Last beacon in this data |
| 23:54:05–23:56:29 | Windows 7045, 1074, 6006, 6005 | Deployment install, planned restart, shutdown and boot |
| 23:58:10 | Windows 4624 | User logon (type 2) |
| 23:58:25.3 | Windows 4688 | `explorer.exe` → `MsEdgeUpdateHelper.exe` (persistence fires) |

**Interpretation:** with network records alone, the story was "a beacon started at 05:14". With endpoint logs added it becomes "**at 05:13:41 the user opened a downloaded Excel file; 22 seconds later what looks like a macro went through PowerShell to plant an executable in the Startup folder and run it, and within a second the beacon started**". And at the end of the day, that file ran again after the reboot.

Some things are still **not visible**. These are the observation limits.

- **No process for the 06:02 SSH.** There's no 4688 for `ssh.exe`, `plink.exe` or similar in that window. If an already-running program (say `MsEdgeUpdateHelper.exe`) connected **directly, without creating a new process**, 4688 records nothing. You need records that tie processes to connections (Sysmon event 3, or Windows Filtering Platform event 5156).
- **Nor the process behind the 46 MB at 06:47**, for the same reason.
- **The post-reboot beacon is outside the data.** Whether the file relaunched at 23:58:25 resumed beaconing isn't visible, because the Zeek data ends at 23:59:59 (UTC). If the beacon waits 600 seconds before its first connection, that would be around 00:08, so **request the next day's data**.
- **`10.10.5.17` (`FIN-PC-17`) had no agent.** The second infected PC's infection vector can't be determined from this data.

!!! info "[Supplement] Records that tie processes to the network (checked: 2026-12-09)"
    Sysinternals **Sysmon** records process creation (event 1, including command line and hashes), network connections (event 3, off by default), file creation (event 11) and **DNS queries (event 22: which process asked for which name)**. With Sysmon in this lab, section 9.3's "process that made the DNS lookup" could have been written as fact rather than inference, and event 11 would show the **moment the file was created** in the Startup folder. The latest version at the time of checking was v15.22 (2026-09-10); it's a separate download and install. Source: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

## 10. Writing it up { #report }

- **Observations (facts):** all times UTC.
    - At 05:14:06.6, `10.10.4.21` looked up `beacon.example.org` and received `203.0.113.66`, then connected to port 443 at that address 114 times from 05:14:07 to 23:53. Small connections were spaced at a mean of 599.9 s with a standard deviation of 1.7 s.
    - From 06:01:50 to 06:01:59, three failed passwords for the `svc_backup` account went from `10.10.4.21` to `fs-01`, followed by a successful login at 06:02:12 (central log and Zeek connection agree within 0.4 s). At 06:09:03 the account used `sudo` to archive `/srv/finance` into `/tmp/.c.tgz`; the connection ended at 06:27:40.
    - At 06:47:31, `10.10.4.21` had a 412-second connection to `203.0.113.66` sending 48,211,907 bytes and receiving 5,120.
    - `fs-01`'s local `auth.log` lacks the six SSH/sudo lines above, which are present in the central log server's copy.
    - `10.10.5.17` looked up the same name at 07:40:01.7 and made 98 connections at ten-minute intervals to the same address from 07:40:02. No large transfers.
    - The firewall's deny records show `10.10.8.44`, on the wireless segment, blocked 41 times (123 lines including retransmissions) trying to reach `203.0.113.66:443` from 07:55:03 to about 14:35. Attempts were spaced at a mean of 600.0 s with a standard deviation of 1.4 s. This address appears in neither the Zeek records nor the firewall's allow log.
    - The firewall logs Korea Standard Time; this interpretation was confirmed by comparison with Zeek connections (first connection matching to the second, identical counts).
    - DHCP records show `10.10.4.21` leased to `FIN-PC-21` (MAC `00:50:56:9a:41:21`) for one day from 23:41:07 on 11-03.
    - In `FIN-PC-21`'s Windows log (4688), `EXCEL.EXE` opened `budget_review_Q4.xlsm` at 05:13:41.2, and at 05:14:03.5 `powershell.exe -NoP -W Hidden -enc …` started with that Excel as parent. The decoded command copies a temp file into the user's Startup folder as `MsEdgeUpdateHelper.exe`, runs it, and runs `ipconfig /all`, `whoami /all`, `net view` and `arp -a`; the 4688 records linked by process ID match it.
    - At 23:54:05 the service `ExampleVPN Tunnel Service` was installed (7045); at 23:54:30 `msiexec.exe` initiated a planned restart (1074); clean shutdown at 23:55:02 (6006); boot at 23:56:29 (6005). Fifteen seconds after the user logged on at 23:58:10 (4624, type 2), `MsEdgeUpdateHelper.exe` ran again with `explorer.exe` as parent.
    - Fifty events from while the agent was stopped were sent 3–167 seconds late after the boot.
- **Interpretation (hypotheses):**
    - `10.10.4.21` was infected around 05:14 with malware using `203.0.113.66` as C2.
    - Via `10.10.4.21`, the attacker got `svc_backup`'s password right (success after three failures: a guess, or a password obtained elsewhere), entered the file server, archived finance data, and may have taken it via `10.10.4.21` and sent it outside (the 46 MB at 06:47). How the archive reached `10.10.4.21`, and whether the 46 MB is that archive, is not yet confirmed.
    - The attacker scrubbed their traces from `fs-01`'s local log.
    - `10.10.5.17` is a second infection by the same malware.
    - `10.10.8.44` is a third infection by the same malware, which may not have reached the C2 because direct 443 was blocked (whether it used another route is unconfirmed).
    - The infection vector was a macro document the user downloaded; the macro went through PowerShell to set up user-level persistence (the Startup folder). `MsEdgeUpdateHelper.exe` is the beaconing program (started 0.7 s before the DNS lookup; other candidates exist).
    - The single 7045 and the reboot came from a software deployment.
- **Evidence still needed:**
    - Whether `/tmp/.c.tgz` exists on `fs-01`, with size and hash; if the server is running, the logging daemon's open file handles (deleted original logs); shell history.
    - Endpoint evidence from `10.10.4.21` and `10.10.5.17`: infection vector, the process that looked up `beacon.example.org`, files received from `fs-01`.
    - Where the `svc_backup` password is used and stored (other servers, scripts, configuration files).
    - Proxy and TLS negotiation records (server name and certificate for the `203.0.113.66` connections), and logs from the days before and after (when the infection began).
    - The firewall's time zone configuration documentation (to confirm the conclusion reached by comparison).
    - From `FIN-PC-21`: `budget_review_Q4.xlsm`, `~x81.tmp` in the temp folder, and `MsEdgeUpdateHelper.exe` in the Startup folder (hash, signature, creation time), plus records tying processes to connections (Sysmon events 3 and 22, etc.). Where the document came from (email, proxy logs).
    - Zeek and firewall records for the next day (11-05 UTC): did the beacon resume after the reboot?
    - IT's software deployment records (to confirm the 7045 and the restart) and DHCP lease renewal records.
    - For `10.10.8.44`: DHCP and wireless controller records (which device is it?), the resolver's query log (first lookup of `beacon.example.org`), proxy logs (did it get out another way?), and endpoint evidence.
- **Observation limits:**
    - Traffic was on 443, so contents weren't seen; "46 MB = finance data" is an inference from timing and size.
    - Apart from the `sudo` line in the server log, what happened inside the SSH session (06:02–06:27) is unknown.
    - `fs-01`'s log source addresses and times are values as received by the central server; the reception time and sender address from lesson 2.10, section 3.4 aren't in this data.
    - The Windows log holds only 4688 (process start) and a few system events, so which process made the DNS lookup, the SSH connection and the 46 MB transfer isn't visible.
    - `10.10.5.17` (`FIN-PC-17`) had no agent, so there are no endpoint records for it.
    - This data was assembled for practice.

## 11. Summary { #summary }

- I gathered four sources into one Elastic Stack and first checked **that original line counts equal document counts**; that habit caught the `clone` filter's ECS behaviour change.
- The time-zone-less firewall log was loaded under two assumptions and compared with Zeek: **UTC was off by exactly nine hours; Korea Standard Time matched to the second**.
- From one suspicious address I linked DNS (name) → Zeek (connections) → firewall (allowed) → internal movement (SSH) → server log (login, `sudo tar`) → large transfer (46 MB), putting each source's differently named fields into one KQL query.
- I found a 600-second beacon, a password login with a service account from a never-seen PC, six lines missing only from the local copy, and a second infected PC starting at 07:40.
- Only in the firewall's **deny records**, I found a third PC (`10.10.8.44`) on the wireless segment outside the Zeek sensor's view, blocked while trying to reach the C2 on the same 600-second rhythm. I counted attempts (41) by source port, leaving out the retransmission lines.
- In step 8 I loaded syslog-forwarded Windows events through an ingest pipeline, keeping **the time it happened and the time it was sent apart**, and linked PC name to address with DHCP records. A time-context pivot 30 seconds either side of the DNS lookup found the chain Excel → PowerShell (encoded command) → `cmd` → reconnaissance commands, and I linked parent and child while watching for process ID reuse. I read a cluster of service records as a planned reboot, and confirmed 50 late-arriving events and the look-alike file in the Startup folder running again after the reboot.
- The results were written up as facts, hypotheses, evidence needed and limits.

## Review questions { #review }

**Question 1. (Basics)** What problem did step 1's check — "original lines equal documents?" — actually catch in this lab? And if you'd used SOF-ELK, what else should you suspect?

??? success "Answer and explanation"
    When splitting the firewall log across two time zone assumptions, counting revealed that all 1,354 events had gone into one index: in Logstash 9's ECS mode, the `clone` filter marks copies in `tags` rather than `type` (the [Caution] in section 2). Without counting, one index would have mixed the same records under two time zones and wrecked every time analysis. On SOF-ELK, also suspect Filebeat 9's rules (files under 1,024 bytes aren't read; files with identical first 1,024 bytes are skipped as duplicates; lesson 2.13, section 4.1). This lab's local `auth.log` (3 lines, 348 bytes), for example, might never have been loaded.

**Question 2. (Changed conditions)** If you had loaded the firewall log only under the UTC assumption (`lab14-fw-assumed-utc`) and analysed that, how would the incident timeline differ?

??? success "Answer and explanation"
    Firewall records would sit **nine hours late**. The first `10.10.4.21` → `203.0.113.66` record would show at 14:14 UTC rather than 05:14, out of line with Zeek (05:14) and DNS (05:14). That would ① invite wrong readings such as "the firewall only saw this traffic nine hours later" or "these are different communications"; ② place the firewall record for the 46 MB transfer (06:47) at 15:47, twisting its order relative to the SSH login (06:02); and ③ make every firewall-only event (periods without Zeek) wrong. Hence the need to determine the zone of time-zone-less sources by comparison, and record the grounds (section 3).

**Question 3. (Interpretation)** In step 3, `10.10.4.21` made 114 connections but only 19 DNS lookups. How do you interpret this, and how does it affect the investigation?

??? success "Answer and explanation"
    With a 300-second TTL and a connection every ten minutes, it didn't ask each time, so the program seems to **remember the answer longer itself** or use the address directly (hypothesis). Effects: ① counting beacons or activity periods from DNS alone underestimates them; ② if the attacker changes the name's address, this program may keep going to the old one for a while, so DNS sinkholing alone may not cut it off immediately; ③ so read DNS (names) and connection records (addresses) together, and block both names and addresses. Resolver caching (lesson 2.6) isn't the cause here, since this data observed traffic between client and resolver.

**Question 4. (Common misconception)** "There's nothing odd in `fs-01`'s local `auth.log`, so the file server wasn't compromised." Refute this with this lab's results.

??? success "Answer and explanation"
    In step 6, the local copy had three lines and the central copy nine, and the six missing lines were exactly those involving `10.10.4.21` and `svc_backup` (three failures, the success, `sudo tar`, the disconnect). The local log is clean **because someone scrubbed it**, and the difference is itself evidence of compromise and concealment (lesson 2.12, section 3). Zeek's connection record (06:02:12, port 22, 1,520 seconds) is **independent network evidence** telling the same story. Don't conclude from one server log; read the central copy and network records together.

**Question 5. (Application)** To confirm whether step 4's 46 MB transfer really was the archive of `/srv/finance`, what do you need beyond this data, and in what order would you look?

??? success "Answer and explanation"
    ① If `/tmp/.c.tgz` still exists on `fs-01`, its **size and hash** (around 46 MB?); if deleted, look for traces with disk forensics. ② How the file got from `fs-01` to `10.10.4.21`: the SSH connection's `resp_bytes` was only 90,311 bytes, so 46 MB didn't move over that session. Look for **another path** (another connection, SMB, SCP at another time) in Zeek `conn.log` between `10.10.0.30` and `10.10.4.21` from 06:09 to 06:47. In this data there were **zero** connections involving `10.10.0.30` in that window (actual output), so consider paths this sensor can't see (traffic within the same switch, another segment), or that the file may still be only on the server. ③ On `10.10.4.21`'s endpoint, the file or its traces and the process behind the 06:47 connection. ④ If proxy or TLS interception records exist, content or size information for the 06:47 connection. Until these pieces interlock, keep "46 MB = finance data" as a hypothesis.

**Question 6. (Interpretation)** If you had pivoted with only `fw.SRC:"10.10.4.21"` in KQL, what would be missing? How would you reduce this problem in a real environment?

??? success "Answer and explanation"
    Only firewall records would remain; the same PC's Zeek DNS and connections (`id.orig_h`) and the server log's source address (`ssh_src_ip`) would **all drop out**, because each source uses a different name for the same meaning (section 4). To reduce it: ① normalise during parsing (Logstash) to **common field names** such as ECS's `source.ip`, `destination.ip`, `destination.port`, `user.name`; ② failing that, OR all the fields when pivoting, or search by value without a field; ③ document which fields share meaning in each data view. As with lesson 2.13, review question 7's type conflict, also watch for fields with the same name but different meanings.

**Question 7. (Application)** The manager receiving this report asks, "Should we isolate both PCs now, or keep watching?" What decision grounds would you give from this lab's results?

??? success "Answer and explanation"
    Grounds: ① `10.10.4.21` talked to the C2 all day, entered the file server with a service account, archived data, and appears to have sent 46 MB outside — damage **already in progress**. ② `10.10.5.17` started the same beacon at 07:40 but shows no large transfers or internal movement in this data — **early stage**, so acting now may prevent greater damage. ③ The attacker knows the `svc_backup` account, so **change its password and review where it's used**. ④ But isolation may alert the attacker and lose endpoint memory evidence, so decide together whether to capture memory and disk evidence first and whether to isolate both at once (isolating one may warn the other). The decision is the manager's; the investigator's job is to convey the facts, hypotheses and risks clearly.

**Question 8. (Basics)** The line in section 9.1 held two times. What is each one, and which should be the timeline's reference (`@timestamp`)? Why wasn't the other thrown away?

??? success "Answer and explanation"
    `Nov  4 14:13:42` in the header is **when the agent sent the line**; `Wed Nov 04 14:13:41.220 2026` in the fifth field is **when Windows recorded the event**. A timeline has to show the order things happened, so the **event time** goes into `@timestamp`. The send time was kept as `agent_sent` because ① it picks out **late-arriving events**, as when the agent stops and restarts (the 50 events in section 9.6, up to 167 s), ② it answers "when could we know?" for real-time detection, and ③ an abnormal gap between the two (a large negative, or hours apart) is grounds to suspect clock tampering or a parsing error. Note that the header only goes to the second, so a sub-second negative gap (-0.14 s) is just a precision difference.

**Question 9. (Common misconception)** "Find every 4688 whose parent process ID is `0x1f30` and you'll see everything PowerShell ran." What's wrong with that?

??? success "Answer and explanation"
    Windows **reuses** the IDs of finished processes. In this data `0x1f30` was `SearchProtocolHost.exe` at 03:58 and `powershell.exe` at 05:14 (section 9.5). Searching on parent ID alone can mix in children of different processes. Add a time condition — **after the parent started** (and **before it exited**, if 4689 exit events exist) — and where possible check the parent's name (`ParentProcessName`) too. Records that give each process a unique GUID, like Sysmon's, avoid the problem.

**Question 10. (Changed conditions)** If the receiver had been set to keep only the syslog header time and drop the event time from the body, how would the 23:54–23:58 reboot have looked on the timeline? And would section 9.3's 05:14 analysis have been affected?

??? success "Answer and explanation"
    The reboot: all 50 events from while the agent was stopped would cram into **two seconds, 23:57:30–32**. Clean shutdown (6006, really 23:55:02), boot (6005, really 23:56:29) and 30-odd service starts would land in the same second with no guaranteed order inside it, inviting absurd readings like "shutdown and boot happened at once" or "the system shut down after the agent started". The 05:14 analysis: normal delay is under two seconds, so the order would mostly hold, but the header only goes **to the second**, so the sub-second order between 05:14:05.93 (the executable), 05:14:06.12 (`cmd`) and the DNS lookup (05:14:06.6) is lost. "Started 0.7 s before the DNS lookup" weakens to "around the same second".

**Question 11. (Interpretation)** This data has only one 7045, and it looked like a legitimate deployment. A colleague says, "No service installs, so the attacker didn't set up persistence." How would you reply?

??? success "Answer and explanation"
    7045 only appears when a **service** is installed, and installing a service needs administrator rights. As the decoded command shows (section 9.4), this attack used persistence that needs no rights at all: a file in **the user's own Startup folder**. The evidence is the 4688 in which `explorer.exe` ran `MsEdgeUpdateHelper.exe` again 15 seconds after logon following the reboot (section 9.7). Beyond the Startup folder there are Run registry keys, scheduled tasks, WMI subscriptions and more, each leaving different records. "A particular event is absent" only tells you "that method wasn't used (or wasn't recorded)".

**Question 12. (Common misconception)** "Everything from `10.10.8.44` was blocked at the firewall, so there's no harm done. We can take it off the response list." Refute this with section 8.1's results.

??? success "Answer and explanation"
    What was blocked was the **connection**, not the **infection**. The 600-second rhythm (mean 600.0 s, standard deviation 1.4 s) matches `10.10.4.21`'s beacon, so the same malware is probably running on that PC. Moreover, ① only direct 443 was blocked; it may have got out **another way** (the proxy, another C2 address, a DNS tunnel), so check the proxy and resolver logs; ② the wireless segment is outside the Zeek sensor, so any **internal movement** wouldn't show in the current data; and ③ if the attacker changes its configuration (to use the proxy, say), communication could open up at any time. Note too that without the deny records we wouldn't have known about this PC at all — a gap in the collection plan. Keep it on the response list, identify the device from DHCP and wireless controller records, and secure its endpoint evidence.

**Question 13. (Application)** As in the [Supplement] box in section 8.1, you filter the proxy logs for "POSTs straight to an IP address" and get thirty destinations. In what order would you narrow them down? And what does this filter **miss**?

??? success "Answer and explanation"
    One way to narrow them: ① group **by source PC**, starting with any PC that sent to one address many times; ② measure the **intervals** between those times (lesson 2.4, section 6) — a regular rhythm such as 600 seconds marks a beacon candidate; ③ check destinations against the asset list and set aside **in-house devices and known vendors** (printers, management consoles, update servers); ④ match what's left against the firewall deny records (section 8.1), DNS records and threat intelligence; ⑤ look at changes in reply size and `Content-Type` (an unusually large reply).

    What it misses: **IPv6 addresses** (written in brackets, as in `[2001:db8::1]`, so the regex doesn't match), names that resolve through a **hosts file rather than DNS**, traffic borrowing the names of legitimate services (cloud storage, messaging APIs), and **POSTs inside a tunnel opened with `CONNECT`** (it's TLS, so the method isn't visible; the filter only catches the `CONNECT address:443` line). And traffic that goes out directly, bypassing the proxy, never reaches the proxy log at all — `10.10.8.44` in section 8.1 is exactly that case.

## References { #references }

- Tools used in this environment: Elasticsearch, Logstash and Kibana 9.4.3 (official Docker images; `kv`, `clone`, `date` and `grok` filters; ES|QL), Playwright (screenshots), Python 3.13 (data assembly and interval arithmetic). Results obtained on 2026-11-05.
- Lab data: assembled by me. First 16 hex digits of SHA-256: `fw-edge-01.log` 6f9526a8acc2b08d, `dns.log` fd21ddc200aa18a7, `conn.log` 1d448214ede60f8c, central `fs-01-auth.log` 71e794f8ef083805, local `fs-01-auth.log` 9689ab5a2d490055.
- Elastic, [Logstash kv filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-kv), [clone filter](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-clone) (behaviour in ECS compatibility mode), [ES|QL](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql), [`action.destructive_requires_name`](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/index-management-settings).
- Step 8 (Windows endpoint logs): Elasticsearch 9.4.3 (official Docker image; ingest pipeline `dissect`, `kv` and `date` processors; ES|QL), Python 3 (data assembly, bar drawing), `base64` and `iconv` (decoding). Results obtained on 2026-12-09. First 16 hex digits of SHA-256 for the lab data: `fin-pc-21.log` a02e0d21b443f93a, `dhcp-leases.log` 57d47e72eced9a57.
- Step 7 deny records (section 8.1): Python 3 (data assembly), GNU `grep`, `awk`, `sort` and `uniq`. Results obtained on 2026-12-10. First 16 hex digits of SHA-256 for the lab data: `fw-edge-01-deny.log` cd719a77430e9f26.
- Microsoft, [event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) (fields and command-line setting), [command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing), [event 7036](https://learn.microsoft.com/en-us/archive/technet-wiki/1356.windows-server-2008-troubleshoot-event-id-7036-basic-service-operations), [service creation and 7045](https://learn.microsoft.com/en-us/archive/blogs/nathangau/using-scom-to-detect-service-creation), [event 6008](https://learn.microsoft.com/en-us/archive/blogs/yongrhee/how-to-troubleshoot-an-event-id-6008-the-previous-system-shutdown-at-time-on-date-was-unexpected), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Checked: 2026-12-09.
- Elastic, [viewing surrounding documents in Discover](https://www.elastic.co/docs/explore-analyze/discover/inspect-documents), [pinning filters](https://www.elastic.co/docs/explore-analyze/dashboards/using), [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event), [Winlogbeat configuration](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options), [dissect processor](https://www.elastic.co/docs/reference/enrich-processor/dissect-processor). Checked: 2026-12-09.
- This lab builds on lesson 2.4 (beacon rhythm), lessons 2.6–2.9 (DNS), lesson 2.8 (Zeek), lesson 2.10 (syslog timestamps), lesson 2.11 (Windows event logs), lesson 2.12 (central copies) and lesson 2.13 (the Elastic Stack).
- Proxy log box (section 8.1) and question 13: the illustrative log lines were made up; run with `grep -E`, `awk`, `sort` and `uniq` on 2026-12-14.

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The lab data and scenario are my own, and the scenarios are hypothetical.
