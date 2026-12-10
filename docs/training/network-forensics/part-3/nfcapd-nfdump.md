---
title: "3.3 — nfcapd and nfdump: Reading and Querying Flow Files"
tags:
  - training
  - network-forensics
  - netflow
  - nfdump
---

# 3.3 — nfcapd and nfdump: Reading and Querying Flow Files { #nfcapd-nfdump }

!!! abstract "Scope of this lesson"
    - The structure of the files nfcapd writes: directories, file names, five-minute rotation, and **what the time in a file name actually means**
    - [Caution] file names and nfdump output are stamped in **that computer's time zone** (tested directly)
    - Choosing which files nfdump reads (`-r`, `-R`, `-M`), time windows (`-t`), filters and output formats (`-o`)
    - [Caution] `-t` keeps only flows that **start and end inside the window** (tested directly)
    - Aggregation (`-a`, `-A`, `-b`) and top-N statistics (`-s`), and the difference between `-c` and `-n` (tested directly)
    - Tracing "the overnight bulk transfer" from start to finish in a day's worth of practice data
    - nfdump version differences as of 2026 (1.7.3 versus the latest, 1.7.10)

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this environment (Ubuntu 24.04) on 2026-12-09 with nfdump, nfcapd and nfpcapd **1.7.3** (the distribution package). The practice data is a pcap I generated with a Python script to represent one day of traffic at a hypothetical company (1,803,431 packets), converted to flow files with `nfpcapd` (the script is in the collapsible box in section 4.1). Only the headers of each packet are stored, but the IP total length is written as if the packet were full size, so the files are small while the flows' byte counts reflect realistic sizes (I confirmed that nfpcapd counts bytes from the IP total length). The whole scenario is **(Hypothetical)**, and the addresses are private and documentation ranges.

## 1. Situation: you've been handed a bundle of flow files { #situation }

**(Hypothetical)** The security lead at a company in Seoul gets in touch: "Can you check whether there was a large transfer out of the company in the early hours of 3 November? I'll zip up the whole flow collector directory from the core switch and send it over." Unpack the archive and it looks like this.

```bash
ls flows/2026/11/
ls flows/2026/11/02 | head -3
ls flows/2026/11/03 | tail -2
find flows -type f | wc -l
```

**(Actual output)**

```text
02
03
nfcapd.202611021500
nfcapd.202611021505
nfcapd.202611021510
nfcapd.202611031445
nfcapd.202611031455
227
```

Notice anything odd? You were asked about "3 November", but there are two directories, the 2nd and the 3rd, and the first file starts at **15:00**. And a day in five-minute slots is 288 slots, yet there are 227 files. Where do you start?

This lesson answers that question while working through the structure of nfcapd files and how to use nfdump. We'll look at the tools one at a time first (sections 2–9), then follow the investigation from start to finish in section 10.

## 2. Why nfdump? { #why-nfdump }

nfcapd files are in a binary format, so `cat` and `grep` can't read them. The tool that reads, filters, groups and ranks them is **nfdump**. From the same toolset (the nfdump suite), **nfcapd** is the collector that receives flows from devices and writes them to files, and **nfpcapd** builds flows from a pcap and writes them in the same format (lesson 3.1).

Think of an nfcapd directory as a library's **card catalogue drawers**, and nfdump as **the librarian** who searches them for you. A new drawer appears every five minutes, and you ask the librarian: "for this period, show me the cards matching these conditions, grouped like this, largest first". The analogy breaks down in two places. First, the date on a drawer is **when the card was filed**, not when the book went out. Second, one book (one connection) can have **several cards**: one per direction, plus another each time a timeout fires on a book that's been out for a long time (lesson 3.1). These two points cause most of the traps in this lesson.

nfdump is fast. It gets through the 13,337 flows in this practice data in 0.02 seconds. Real environments can pile up hundreds of millions a day, which is why an investigation goes **broad statistics first → narrow down to individual records**.

## 3. The structure of nfcapd files { #nfcapd-files }

### 3.1 Directories and file names { #file-names }

nfcapd usually keeps **one directory per device (exporter)**. Underneath it, the `-S` option can create date-based subdirectories. This data was created with `-S 1` (year/month/day), giving a structure like `flows/2026/11/02/`. Other layouts include `-S 2` (year/month/day/hour) and `-S 7` (year-month-day).

The file name `nfcapd.202611021500` is **the time the rotation interval started** (2026-11-02 15:00). The default interval is five minutes (`-t 300`), and if you set an interval shorter than 60 seconds, seconds are added to the name. The file the collector is currently writing has a different name. I ran a collector briefly to see.

```bash
nfcapd -w cur -p 9998 -b 127.0.0.1 -t 60 -S 1 &
find cur          # while running
# (after stopping the collector)
find cur -type f
```

**(Actual output)**

```text
cur
cur/nfcapd.current.15702
cur/2026/12/09/nfcapd.202612091445
```

While it's being written, the file sits in the top directory as `nfcapd.current.<process ID>`. When the interval ends (or the collector stops), it's moved into the date directory and given the name of the interval's start time. So if you copy a collector directory and there's an `nfcapd.current.*` file, that's **the last few minutes, not yet closed**. nfdump can read that file too, but note the time you made the copy.

So why are there only 227 of the 288 slots? A live nfcapd writes an **empty file** for every interval, even when there are no flows at all. Run it with a two-second interval for seven seconds and send it nothing:

**(Actual output)** (`nfcapd -w emp -t 2`, for seven seconds)

```text
-rw-r--r-- 1 root root  209 Dec  9 14:43 nfcapd.20261209144318
-rw-r--r-- 1 root root  209 Dec  9 14:43 nfcapd.20261209144320
-rw-r--r-- 1 root root  209 Dec  9 14:43 nfcapd.20261209144322
-rw-r--r-- 1 root root  209 Dec  9 14:43 nfcapd.20261209144324
```

A 209-byte file holding only a header appeared for each interval. But when **a pcap is converted with nfpcapd**, as with this data, files are only created for intervals that contain packets. Traffic was sparse overnight, so 61 slots were empty. If files are **missing** from a real collector directory, it means something else: the collector may have stopped, the disk may have filled up, or someone may have deleted them, so check the collector status records mentioned in lesson 3.2.

### 3.2 File time versus flow time { #file-vs-flow-time }

As we confirmed in lesson 3.1, a file contains the flows **exported (received)** during those five minutes, not the ones that **started** then. A two-hour connection is cut at every active timeout and spread across several files, and the last piece lands in a file after the connection ends. So if you're looking for "what happened at 02:10" and only open the `nfcapd.…0210` file, you can miss things. When choosing files, give yourself **at least the active timeout** of margin either side.

### 3.3 Time zones: same file, different times { #time-zones }

Now we can solve the puzzle from section 1. This collector server is set to **UTC**. Midnight on 3 November in Seoul (KST, UTC+9) is 15:00 UTC on 2 November. That's why "3 November" spans two UTC directories and the first file was 15:00.

```bash
date -u -d @1793631600
TZ=Asia/Seoul date -d @1793631600
```

- `date -d @number`: converts Unix time (seconds since 1970) to a date. `-u` shows it in UTC.
- `TZ=Asia/Seoul`: runs just that one command in the Seoul time zone.

**(Actual output)**

```text
Mon Nov  2 15:00:00 UTC 2026
Tue Nov  3 00:00:00 KST 2026
```

There's another important fact here. Times inside an nfcapd file are stored as Unix time (no time zone), but **file names and nfdump's output are stamped in the time zone of the computer running the program**. I read the same files in two time zones (the commands are explained in sections 5 and 9).

```bash
TZ=UTC        nfdump -R flows -t 2026/11/02.15:00:00-2026/11/02.21:00:00 -s srcip/bytes -n 5
TZ=Asia/Seoul nfdump -R flows -t 2026/11/03.00:00:00-2026/11/03.06:00:00 -s srcip/bytes -n 5
```

**(Actual output)** (first two lines of each)

```text
# TZ=UTC
2026-11-02 16:00:03.000     00:50:28.166 any          10.10.1.20       11( 3.3)   442265(42.1)  663.0 M(62.3)      146    1.8 M  1499
2026-11-02 16:32:07.000     01:40:35.443 any          10.10.6.17      136(40.5)   355699(33.9)  359.5 M(33.8)       58   476553  1010
# TZ=Asia/Seoul
2026-11-03 01:00:03.000     00:50:28.166 any          10.10.1.20       11( 3.3)   442265(42.1)  663.0 M(62.3)      146    1.8 M  1499
2026-11-03 01:32:07.000     01:40:35.443 any          10.10.6.17      136(40.5)   355699(33.9)  359.5 M(33.8)       58   476553  1010
```

The numbers are identical; only the times differ by nine hours. The window given with `-t` was also interpreted **in that time zone**. The danger is that the time zone isn't shown anywhere in the output. If a colleague sends you "01:32", you can't tell from the output alone whether it's UTC or KST. So set some rules.

- Do your analysis in a single time zone (usually UTC, or, as here, the time zone where the incident happened), and put `TZ=…` **explicitly** in front of your commands.
- Write the time zone next to every time in your report and notes.
- Get the collector server's time zone setting too. You need it to interpret the file names.

All the remaining output in this lesson was produced with `TZ=Asia/Seoul` (KST).

## 4. Choosing which files to read { #input }

### 4.1 Building the practice data { #practice-data }

If you'd like to follow along, the scripts below create the same data. `pcapw.py` is a small tool that quickly writes header-only packets, and `mk33.py` builds one day at a hypothetical company (12 user PCs, four servers).

??? note "pcapw.py and mk33.py (practice generator for a day's worth of pcap)"
    ```python
    # pcapw.py: pcap writer that stores only the Ethernet/IPv4/TCP|UDP headers but records the original length (orig_len) and IP total length at full size
    import struct, socket
    class W:
        def __init__(s, path):
            s.f = open(path, 'wb')
            s.f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        def pkt(s, t, src, dst, proto, sport, dport, flags=0, plen=0, ttl=64):
            if proto == 6:
                l4 = struct.pack('!HHIIBBHHH', sport, dport, 1, 1, 5 << 4, flags, 64240, 0, 0)
            elif proto == 17:
                l4 = struct.pack('!HHHH', sport, dport, 8 + plen, 0)
            else:
                l4 = b''
            tot = 20 + len(l4) + plen
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, tot, 0, 0x4000, ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
            eth = b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00'
            frame = eth + ip + l4
            orig = 14 + tot
            sec = int(t); us = int(round((t - sec) * 1e6))
            if us >= 1000000: sec += 1; us -= 1000000
            s.f.write(struct.pack('<IIII', sec, us, len(frame), orig) + frame)
        def close(s): s.f.close()
    ```

    ```python
    # mk33.py: one day, 2026-11-03 KST (= 2026-11-02 15:00 to 2026-11-03 15:00 UTC), as seen by a core switch (hypothetical)
    import sys, random
    from pcapw import W
    random.seed(33)
    out = sys.argv[1]
    D0 = 1793631600.0            # 2026-11-02 15:00:00 UTC = 2026-11-03 00:00 KST
    def kst(h, m=0, s=0.0): return D0 + h*3600 + m*60 + s
    P = []                       # (t, src, dst, proto, sport, dport, flags, plen)
    def add(t, *a): P.append((t,) + a)
    MSS = 1460
    def tcp(t, c, s, cp, sp, up=0, down=0, dur=0.2, rtt=0.004, close=True):
        """Handshake, then the client sends up bytes and the server down bytes over dur seconds, then FIN"""
        add(t, c, s, 6, cp, sp, 0x02, 0); add(t+rtt, s, c, 6, sp, cp, 0x12, 0); add(t+rtt*1.5, c, s, 6, cp, sp, 0x10, 0)
        t0 = t + rtt*2
        segs = []
        n_up = -(-up // MSS) if up else 0; n_dn = -(-down // MSS) if down else 0
        for i in range(n_up): segs.append(('c', MSS if i < n_up-1 else up - MSS*(n_up-1)))
        for i in range(n_dn): segs.append(('s', MSS if i < n_dn-1 else down - MSS*(n_dn-1)))
        k = max(len(segs), 1); step = dur / k
        acks = 0
        for i, (d, n) in enumerate(segs):
            tt = t0 + i*step
            if d == 'c':
                add(tt, c, s, 6, cp, sp, 0x18, n); acks += 1
                if acks % 2 == 0: add(tt + rtt/2, s, c, 6, sp, cp, 0x10, 0)
            else:
                add(tt, s, c, 6, sp, cp, 0x18, n); acks += 1
                if acks % 2 == 0: add(tt + rtt/2, c, s, 6, cp, sp, 0x10, 0)
        te = t0 + dur
        if close:
            add(te, c, s, 6, cp, sp, 0x11, 0); add(te+rtt/2, s, c, 6, sp, cp, 0x11, 0); add(te+rtt, c, s, 6, cp, sp, 0x10, 0)
        return te
    def dns(t, c, srv, cp):
        add(t, c, srv, 17, cp, 53, 0, random.randint(28, 45)); add(t+0.002, srv, c, 17, 53, cp, 0, random.randint(60, 220))
    PCS = ['10.10.6.%d' % i for i in range(11, 23)]
    DC, FS, BK, WEB = '10.10.1.10', '10.10.1.20', '10.10.1.30', '10.10.1.40'
    FWD, NTP, UPD = '192.0.2.53', '192.0.2.123', '203.0.113.200'
    SAAS = ['203.0.113.25', '203.0.113.60', '203.0.113.61'] + ['198.51.100.%d' % i for i in range(10, 31)]
    port = {pc: random.randint(49200, 52000) for pc in PCS}
    def eph(pc):
        port[pc] += random.randint(1, 4)
        if port[pc] > 65000: port[pc] = 49200
        return port[pc]
    # working hours: every PC
    for pc in PCS:
        start = kst(8, random.randint(40, 59), random.uniform(0, 59)); end = kst(18, random.randint(0, 40))
        tcp(start, pc, DC, eph(pc), 88, 1400, 1600, 0.05); tcp(start+0.2, pc, DC, eph(pc), 389, 900, 3200, 0.1)
        tcp(start+0.5, pc, DC, eph(pc), 445, 2500, 6000, 0.3)
        t = start + 5
        while t < end:
            if kst(12) < t < kst(13) and random.random() < 0.6: t += random.uniform(60, 300); continue   # lunch
            r = random.random()
            if r < 0.70:
                dst = random.choice(SAAS); dns(t, pc, DC, eph(pc))
                tcp(t+0.01, pc, dst, eph(pc), 443, random.randint(600, 4000), random.choice([random.randint(2000, 60000), random.randint(60000, 900000)]), random.uniform(0.2, 4))
            elif r < 0.85:
                tcp(t, pc, FS, eph(pc), 445, random.randint(800, 30000), random.randint(2000, 400000), random.uniform(0.1, 2))
            elif r < 0.95:
                tcp(t, pc, WEB, eph(pc), 443, random.randint(500, 3000), random.randint(3000, 120000), random.uniform(0.1, 1))
            else:
                tcp(t, pc, DC, eph(pc), 389, 700, random.randint(1000, 8000), 0.05)
            t += random.expovariate(1/120)
    # lookups the DC forwards to external DNS
    t = kst(0)
    while t < kst(24):
        dns(t, DC, FWD, random.randint(10000, 60000)); t += random.expovariate(1/(40 if kst(9) < t < kst(18) else 400))
    # DC time sync (hourly)
    for h in range(24):
        add(kst(h, 0, 5), DC, NTP, 17, 123, 123, 0, 48); add(kst(h, 0, 5.03), NTP, DC, 17, 123, 123, 0, 48)
    # all-day collaboration app connection (10.10.6.12), small keepalive every 30 s
    pc = '10.10.6.12'; cp = eph(pc); t0 = kst(9, 2, 11.0)
    add(t0, pc, '203.0.113.60', 6, cp, 443, 0x02, 0); add(t0+0.03, '203.0.113.60', pc, 6, 443, cp, 0x12, 0); add(t0+0.045, pc, '203.0.113.60', 6, cp, 443, 0x10, 0)
    t = t0 + 1
    while t < kst(17, 58):
        add(t, pc, '203.0.113.60', 6, cp, 443, 0x18, random.choice([41, 41, 120])); add(t+0.03, '203.0.113.60', pc, 6, 443, cp, 0x18, random.choice([41, 300, 1200]))
        t += 30
    add(t, pc, '203.0.113.60', 6, cp, 443, 0x11, 0); add(t+0.03, '203.0.113.60', pc, 6, 443, cp, 0x11, 0); add(t+0.045, pc, '203.0.113.60', 6, cp, 443, 0x10, 0)
    # 03:00-03:20 update checks from PCs left on
    for pc in PCS[:8]:
        t = kst(3, random.randint(0, 19), random.uniform(0, 59)); dns(t, pc, DC, eph(pc))
        tcp(t+0.02, pc, UPD, eph(pc), 443, 2200, random.randint(1_500_000, 6_000_000), random.uniform(3, 12))
    # 01:00 nightly backup: file server -> backup server, 300 MB over port 22
    tcp(kst(1, 0, 3.0), FS, BK, 41022, 22, 300_000_000, 600_000, 540)
    # the events under investigation (10.10.6.17)
    X = '10.10.6.17'
    t = kst(1, 32, 7.0); live = {DC: (445, 3389), FS: (445,), BK: (), WEB: ()}
    for i in range(1, 61):
        h = '10.10.1.%d' % i
        for dp in (445, 3389):
            sp = eph(X); add(t, X, h, 6, sp, dp, 0x02, 0)
            if h in live:
                if dp in live[h]: add(t+0.001, h, X, 6, dp, sp, 0x12, 0); add(t+0.0015, X, h, 6, sp, dp, 0x04, 0)
                else: add(t+0.001, h, X, 6, dp, sp, 0x14, 0)
            t += 0.25
    t = kst(1, 40, 12.0)
    for i in range(7):
        t = tcp(t, X, FS, eph(X), 445, random.randint(20000, 40000), random.randint(45_000_000, 55_000_000), random.uniform(60, 90)) + random.uniform(5, 20)
    t = kst(2, 10, 31.0); dns(t - 0.5, X, DC, eph(X))
    for i in range(6):
        t = tcp(t, X, '198.51.100.77', eph(X), 443, random.randint(52_000_000, 62_000_000), random.randint(20000, 60000), random.uniform(45, 70), rtt=0.09) + random.uniform(2, 6)
    P.sort(key=lambda p: p[0])
    w = W(out)
    for p in P: w.pkt(*p)
    w.close(); print(len(P))
    ```

    The answers are in the script, so I'd suggest following the lesson with nfdump first and opening it afterwards.

```bash
python3 mk33.py day.pcap
mkdir flows && TZ=UTC nfpcapd -r day.pcap -w flows -S 1 -t 300 -z=lz4
```

- `nfpcapd -r day.pcap`: reads the pcap and builds flows. The active and inactive timeouts were left at their defaults (300 seconds and 60 seconds).
- `-w flows -S 1 -t 300`: creates year/month/day directories under `flows` and rotates files every five minutes.
- `-z=lz4`: stores the files LZ4-compressed (lesson 3.2).
- `TZ=UTC`: makes the file names UTC, mimicking a collector server set to UTC.

### 4.2 `-r`, `-R` and `-M` { #read-options }

There are three ways to tell nfdump what to read.

- `-r file`: reads a single file.
- `-R directory`: reads every file under the directory, **including all subdirectories**. `-R flows` is the whole day.
- `-R firstfile:lastfile`: reads the files in between, in name order. Within one directory, the second can be just a file name; when crossing date directories, write the second name starting from the date directories (`2026/11/03/nfcapd.…`).
- `-M dir1:dir2`: reads **files with the same name** from several devices' directories together. It's a way of combining per-device directories, covered in detail in lesson 3.6.

The manual describes `-R` and `-M` as options that date from use with an older web front end (NfSen), but they work fine in 1.7.3 and are still the most common way to do it.

Before looking closely, use `-I` to summarise what's in the range and how much.

```bash
nfdump -R flows -I
nfdump -R flows/2026/11/02/nfcapd.202611021500:2026/11/02/nfcapd.202611022055 -I
```

- `-I`: instead of printing records one by one, shows only the summary stored in the files (flow, packet and byte counts, per-protocol totals, and the first and last times).

**(Actual output)** (first command, partial)

```text
Flows: 13337
Flows_tcp: 6911
Flows_udp: 6426
Packets: 1803431
Bytes: 1796970294
First: 1793631600
Last: 1793717866
Sequence failures: 0
```

There are 13,337 flows and about 1.8 GB over the day. `First` and `Last` are Unix times (convert them with `date -d @…` from section 3.3 and you get 00:00:00 to 23:57:46 KST on 3 November). `Sequence failures: 0` means the sequence numbers never went out of step during collection. With real collector files, if this isn't 0, suspect that **records may be missing** (lesson 3.1).

The second command reads only the files from 15:00 to 20:55 UTC and gives `Flows: 336`. In KST, that's midnight to 6 am. Keep it in mind: in section 5 we'll compare it with how many come out when the same range is filtered with a time window.

## 5. The `-t` time window: only what fits entirely inside { #time-window }

`-t start-end` keeps only the flows within that time. The format is `year/month/day.hour:minute:second-year/month/day.hour:minute:second`, and as we saw in section 3.3 it's interpreted **in the time zone of whoever runs nfdump**.

```bash
export TZ=Asia/Seoul
nfdump -R flows -t 2026/11/03.00:00:00-2026/11/03.06:00:00 -o null
```

- `-o null`: prints no records, only the summary at the bottom. Handy for quickly checking how many matched.

The result is `passed: 336`, the same as the file range in section 4.2. In this data, the flows in that period were all short, so the two methods gave the same result.

But what exactly is "a flow in the window"? One that **started** in the window? One that **overlaps** it? I tested it. Between 02:10 and 02:17, one PC made six consecutive connections to an external address (we'll come back to them in section 10). With a window of 02:12 to 02:16:

```bash
nfdump -R flows -t 2026/11/03.02:12:00-2026/11/03.02:16:00 -q -O tstart \
  -o "fmt:%ts %te %sap -> %dap %byt" 'src host 10.10.6.17 and dst host 198.51.100.77'
```

- `\`: continues a long command onto the next line.
- `-O tstart`: sorts by start time.
- `%te`: the end time (time of the last packet). Output formats are explained in section 7.

**(Actual output)**

```text
2026-11-03 02:12:41.137 2026-11-03 02:13:29.040       10.10.6.17:53266 ->    198.51.100.77:443     58.2 M
2026-11-03 02:13:32.578 2026-11-03 02:14:23.290       10.10.6.17:53268 ->    198.51.100.77:443     57.3 M
2026-11-03 02:14:28.359 2026-11-03 02:15:36.435       10.10.6.17:53269 ->    198.51.100.77:443     63.2 M
```

Only three. The connection that started at 02:11:38 and ended at 02:12:37 (started **before** the window) and the one that started at 02:15:41 and ended at 02:16:43 (ended **after** the window) both overlap the window, yet they're missing. I tested several windows against the five-minute pieces of the all-day connection as well, with the same result. In nfdump 1.7.3, `-t` keeps only flows whose **start and end are both inside the window**.

Why is that dangerous? If you answer "how many transfers between 02:12 and 02:16?" with three, you're wrong: five connections carried data during those four minutes. And the longer the connection, the more likely it is to drop out. A two-hour connection won't fit entirely inside most windows (and if it's been cut up by the active timeout, as in lesson 3.1, only some of its pieces survive). So:

- Make the window **wider than the active timeout on either side**, and judge by looking at the start and end times in the output yourself.
- Describe the result precisely: "flows that both started and ended within this window".
- Newer versions of nfdump classify `-t` as a legacy option and point you to the `first seen` and `last seen` filters so you can write the condition you actually want (such as overlap) yourself (section 12).

## 6. Filters: what to keep { #filters }

nfdump filters look a lot like the BPF from [lesson 1.7](../part-1/bpf.md), but **they aren't the same language**. You can use the fields of a flow record (byte counts, duration, the exporting device and so on) as conditions. Put the filter at the end of the command, in single quotes.

| Filter | Meaning |
| --- | --- |
| `host 10.10.6.17` | source or destination is this address |
| `src host …`, `dst host …` | source only, destination only |
| `net 10.10.0.0/16` | this range (source or destination) |
| `port 443`, `dst port 443` | port (source or destination), destination port only |
| `proto tcp`, `proto udp` | protocol |
| `flags S and not flags A` | TCP flags: flows with SYN but no ACK |
| `bytes > 40M`, `packets > 1k` | byte and packet comparisons. k, M and G are multiples of 1,000 (checked directly) |
| `duration > 300000` | duration (milliseconds) |
| `router ip 10.0.0.1` | only records exported by this device (lesson 3.2) |

Combine them with `and`, `or`, `not` and brackets. Long filters are easy to get wrong, so you can check just the syntax with `-Z` before running.

```bash
nfdump -Z 'host 10.10.6.17 and (port 445 or port 3389'
nfdump -Z 'bytes > 40 M'
```

**(Actual output)**

```text
Line 1: syntax error at ''
Line 1: syntax error at 'M'
```

The first has an unclosed bracket, and the second has a space between the number and the unit (`bytes > 40M` is correct). For very long filters, write them to a file and read it with `-f file`; that also makes them easy to keep with your notes.

Two common filter mistakes are worth pointing out. `src host` and `dst host` refer to **the direction of the flow record**. In the response flow a server sends to a PC, the source is the server (lesson 3.1). So use `host` for "everything involving the PC" and `src host` for "only what the PC sent". And a filter that **excludes the internal range**, such as `not dst net 10.10.0.0/16`, is only right if you know every internal range the company uses. If there are other private ranges or a VPN range, include them too.

### 6.1 A flag matches whenever it is set { #flag-filters }

`flags S` selects **every flow with S set**: SYN only, SYN with ACK, SYN with RST. To select **one exact combination**, write the flag value in hex. The bit values are FIN `0x01`, SYN `0x02`, RST `0x04`, PSH `0x08`, ACK `0x10` and URG `0x20`. In 1.7.3, a hex value kept **only flows with exactly that combination**. I checked this with a small test folder `ft` holding three flows (SYN only to `10.0.0.2`, SYN then RST to `.3`, SYN then ACK to `.4`).

```bash
for q in 'flags S' 'flags 0x02' 'flags S and not flags A'; do
  echo "== $q"; nfdump -R ft -q -o 'fmt:%da %flg' "$q"
done
```

**(Actual output)**

```text
== flags S
        10.0.0.2 ......S.
        10.0.0.3 .....RS.
        10.0.0.4 ...A..S.
== flags 0x02
        10.0.0.2 ......S.
== flags S and not flags A
        10.0.0.2 ......S.
        10.0.0.3 .....RS.
```

`flags S and not flags A` means "sent a SYN but never an ACK". So it also includes a connection where the other side answered with SYN/ACK and the sender cut it off with a RST (`.3`). To see only **attempts that got no answer**, select with `flags 0x02` (flows with nothing but SYN in that direction), then check that there really is no record in the other direction (section 10, step 5). The filter engine has changed between versions (section 12), so run this test once before relying on it with a different nfdump version.

### 6.2 Filtering by AS number { #as-filters }

If the exporting device knows BGP, records carry the source and destination **AS numbers**. Then you can use filters such as `src as 64500` and `dst as 64500`, and the statistics `-s srcas` and `-s dstas`. The useful move in an investigation is **widening to the "Internet neighbourhood"**. If a confirmed-malicious address sits in a hosting provider's AS, the attacker may have rented other servers from the same provider. So you pull out every internal address that talked to that whole AS with `-A srcip,dstip 'dst as <number>'`.

Watch out for two things. First, records for private addresses and records from devices that don't know AS numbers have an AS of **0**. Flows built from a pcap, like this lesson's practice data, were all 0 as well (checked directly). So if this filter matches nothing, that does not mean "there was no traffic with that AS". Such records need AS information added later from an address-to-AS database (the GeoIP data in lesson 1.14, lesson 3.4), and you should note that database's date. Second, being in the same AS only means the same provider. **It is not evidence of the same attacker.**

## 7. Output formats: how to show it { #output }

Choose the shape of the output with `-o`.

- `line` (default): start time, duration, protocol, addresses and ports, packets, bytes and flow count.
- `long`: `line` plus TCP flags and ToS. The one this series uses most.
- `extended`: `long` plus packets and bits per second and bytes per packet (lesson 3.2).
- `csv`, `json`: for handing off to other tools.
- `"fmt:…"`: pick the columns yourself.
- `null`: summary only, no records.
- `line6`, `long6`, `extended6`: formats that show IPv6 addresses **in full**. The default formats shorten long IPv6 addresses for readability, so use these when you copy an address down or compare it with another tool.

The `fmt:` fields you'll use most are: `%ts` start, `%te` end, `%td` duration, `%pr` protocol, `%sa` and `%da` addresses, `%sp` and `%dp` ports, `%sap` and `%dap` address and port, `%flg` TCP flags, `%pkt` packets, `%byt` bytes, `%bpp` bytes per packet, `%fl` number of flows combined, and `%ra` the exporting device's address.

```bash
nfdump -R flows -q -c 1 -O tstart -o "fmt:%ts|%te|%td|%pr|%sap|%dap|%flg|%pkt|%byt|%bpp|%fl" 'host 198.51.100.77'
```

- `-q`: drops the header and summary lines.
- `-c 1`: processes **only the first one** matching record (see the trap in section 8.3).

**(Actual output)** (run with `TZ=UTC`)

```text
2026-11-02 17:10:31.000|2026-11-02 17:11:33.889|    00:01:02.889|TCP  |      10.10.6.17:53263|   198.51.100.77:443  |...AP.SF|   38796|  58.2 M|  1499|    1
```

Bytes are abbreviated, as in `58.2 M`. When passing output to another program, add `-N` to get **plain numbers** such as `58170523`.

`csv` and `json` are for spreadsheets and other analysis tools. Here's the same record in both formats.

```bash
nfdump -R flows -O tstart -c 1 -o csv  'host 198.51.100.77'
nfdump -R flows -O tstart -c 1 -o json 'host 198.51.100.77'
```

**(Actual output)** (KST; the first few csv columns, part of the json)

```text
ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt,in,out,...
2026-11-03 02:10:31,2026-11-03 02:11:33,62.889,10.10.6.17,198.51.100.77,53263,443,TCP,...AP.SF,0,0,38796,58170523,...

	"first" : "2026-11-03T02:10:31.000",
	"last" : "2026-11-03T02:11:33.889",
	"received" : "2026-12-09T23:43:12.551",
	"in_packets" : 38796,
	"in_bytes" : 58170523,
```

Watch out for two things. First, both formats print times **with no time zone indicator**, in local time (and csv drops the milliseconds as well). When handing off to another tool, export with `TZ=UTC` and label it "UTC". Second, `received` in the json is **when the collector received the record**, not when the event happened. When a pcap has been converted with nfpcapd, as here, it shows when the conversion was run (2026-12-09).

## 8. Aggregation: many lines into one { #aggregation }

### 8.1 `-a`: rejoining the pieces { #aggregate-a }

Lesson 3.1 showed why one connection becomes several lines (direction and timeouts). In the practice data, `10.10.6.12` kept a connection open to a collaboration app all day. Counting that connection's records:

```bash
nfdump -R flows -q 'host 10.10.6.12 and port 50917' -o "fmt:%ts" | wc -l
nfdump -R flows -a -O tstart -o long 'host 10.10.6.12 and port 50917'
```

- `-a`: merges records with the same 5-tuple (protocol, source and destination address and port) into one. The start is the earliest time, the end is the latest, and packets and bytes are added together.

**(Actual output)**

```text
195
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port     Flags Tos  Packets    Bytes Flows
2026-11-03 09:02:11.000     08:56:01.045 TCP         10.10.6.12:50917 ->     203.0.113.60:443   ...AP.SF   0     1076   115195    97
2026-11-03 09:02:11.030     08:56:01.000 TCP       203.0.113.60:443   ->       10.10.6.12:50917 ...AP.SF   0     1074   606800    98
```

195 lines became two. The last column, `Flows`, tells you how many pieces were merged (97 and 98). The pieces cut every 300 seconds by the active timeout have been restored into "one connection lasting about nine hours from 09:02". What did we lose? The merged lines don't show **the distribution over time**, such as how much went back and forth in each five-minute period. If you need that, look at the records before merging.

Be careful with ICMP too. ICMP has no ports, so nfdump puts **the ICMP type and code** in the destination port column (for example, `8.0` is an echo request). A monitoring device pinging the same target every five minutes therefore produces the same 5-tuple each time, and `-a` merges it into **one line with a 24-hour duration**. There was no connection lasting all day. For lines like this, look at `%fl` (the number of merged records) as well.

### 8.2 `-A`: grouping by the fields you choose { #aggregate-A }

`-A` lets you pick the fields to group by. `-A srcip,dstip` gives "who talked to whom", `-A srcip,dstport` gives "who used which service", and you can group by range too, as in `-A srcip4/24`. In section 10 we'll use it to get "totals per PC, per destination".

### 8.3 `-b`: both directions on one line { #aggregate-b }

`-b` merges the request and response directions into one line (`-B` does the same but guesses which side is the client from the ports and orders them accordingly). The default output only shows one direction's numbers, so to see both directions separately use `%ipkt`/`%opkt` (packets in and out) and `%ibyt`/`%obyt` in `fmt:`.

```bash
nfdump -R flows -b -q -o "fmt:%ts %td %pr %sap <-> %dap %ipkt %opkt %ibyt %obyt %fl" 'host 10.10.6.12 and port 50917'
```

**(Actual output)**

```text
2026-11-03 09:02:11.000     08:56:01.045 TCP         10.10.6.12:50917 <->     203.0.113.60:443       1076     1074   115195   606800   195
```

Now a single line says "the PC sent 115,195 bytes and received 606,800 bytes".

**Trap: `-c` isn't an output limit, it's a read limit.** What happens if you add `-c 5` because you only want the top five aggregated results?

```bash
nfdump -R flows -t 2026/11/03.00:00:00-2026/11/03.06:00:00 -A srcip,dstip,dstport -O bytes -c 5 \
  -o "fmt:%sa -> %da %dp %fl %pkt %byt" 'src net 10.10.0.0/16 and not dst net 10.10.0.0/16'
```

**(Actual output)** (partial)

```text
      10.10.1.10 ->       192.0.2.53     53     4        4      240
      10.10.1.10 ->      192.0.2.123    123     1        1       76
Time window: 2026-11-03 00:00:00 - 2026-11-03 00:12:17
Total flows processed: 9, passed: 5, ...
```

It **read only the first five matching records** and aggregated those. The time window stopped at 00:12:17 as well. The overnight bulk transfer doesn't appear at all. For the top N of aggregated or sorted results, use `-n 5`. In step 2 of section 10 we'll run the same command again with `-n`.

## 9. Statistics: the top N { #statistics }

`-s element/order` groups by one element and ranks the results. It's the fastest way to answer an investigation's first question: "who did the most?"

- Elements: `srcip`, `dstip`, `ip` (counts both source and destination), `srcport`, `dstport`, `proto`, `record` (the flows themselves, grouped by 5-tuple) and others.
- Order: `/bytes`, `/packets`, `/flows`, `/bps`, `/pps`, `/bpp`. The default is flow count.
- Adding `:p` (as in `dstport:p`) counts TCP and UDP separately.
- `-n`: how many top entries to show (default 10).
- Use `-s` several times to produce several tables at once.

Here's the ranking of destination ports by bytes for the whole day.

```bash
nfdump -R flows -s dstport:p/bytes -n 5
```

**(Actual output)** (time and duration columns omitted)

```text
Proto          Dst Port    Flows(%)     Packets(%)       Bytes(%)         pps      bps   bpp
TCP                 443     2674(20.0)   465259(25.8)  369.4 M(20.6)        7    49944   793
TCP                  22        2( 0.0)   205689(11.4)  308.2 M(17.2)      380    4.6 M  1498
TCP               53247        1( 0.0)    36205( 2.0)   54.3 M( 3.0)      432    5.2 M  1499
TCP               53243        1( 0.0)    35762( 2.0)   53.6 M( 3.0)      466    5.6 M  1499
TCP               53250        1( 0.0)    34808( 1.9)   52.2 M( 2.9)      572    6.9 M  1499
```

What service is on port 53247, in third to fifth place? It isn't a service: it's **a client's ephemeral port**. In a response flow where a server sent a lot to a PC, the destination port is the PC's ephemeral port (the point about direction in section 6). To see "which service delivered the most", look at `srcport`, or merge the directions with `-b`/`-B` first. Statistics tables are fast, but forget that the elements follow **the direction of the record** and you'll draw the wrong conclusion.

## 10. From start to finish: the overnight bulk transfer { #walkthrough }

Now back to the question from section 1: "Was there a large transfer out of the company in the early hours of 3 November (KST)?" We'll set the time zone to KST and take "early hours" as midnight to 6 am.

```bash
export TZ=Asia/Seoul
W=2026/11/03.00:00:00-2026/11/03.06:00:00
```

- `W=…`: stores the window in a shell variable so it can be reused. The commands below use it as `$W`.

The investigation follows this order.

**Figure 1. The broad-to-narrow order of an nfdump investigation**

```mermaid
flowchart TD
    A["Check the scope<br/>-I, file list, time zone"] --> B["Step 1: the big picture<br/>-s srcip/bytes"]
    B --> C["Step 2: narrow by direction<br/>filter + -A srcip,dstip,dstport -n"]
    C --> D["Step 3: individual records<br/>-O tstart -o fmt"]
    D --> E["Steps 4 and 5: widen around it<br/>earlier activity, connection attempts"]
    E --> F["Interpretation<br/>facts · hypotheses · further evidence"]
    E -. "new lead" .-> B
```

**What to look for:** each step's result decides **the next question**. The ranking in step 1 decides "who to look at", the groupings in step 2 decide "which conversation to look at", and individual records come only at the very end. And when steps 4 and 5 turn up a new address or time, go back to step 1, as the dotted line shows, and look broadly again with that lead. It's not a straight line you walk once but a loop you go round.

**Step 1: the big picture.** Which addresses sent the most during that time?

```bash
nfdump -R flows -t $W -s srcip/bytes -n 5
```

**(Actual output)** (time column omitted)

```text
Duration Proto       Src IP Addr    Flows(%)     Packets(%)       Bytes(%)         pps      bps   bpp
00:50:28.166 any          10.10.1.20       11( 3.3)   442265(42.1)  663.0 M(62.3)      146    1.8 M  1499
01:40:35.443 any          10.10.6.17      136(40.5)   355699(33.9)  359.5 M(33.8)       58   476553  1010
00:16:43.346 any       203.0.113.200        8( 2.4)    20989( 2.0)   31.4 M( 3.0)       20   250707  1498
00:06:11.881 any       198.51.100.77        6( 1.8)   118333(11.3)    4.9 M( 0.5)      318   105980    41
00:32:18.747 any          10.10.1.30        4( 1.2)   103155( 9.8)    4.7 M( 0.4)       53    19502    45
```

The file server `10.10.1.20` is first with 663 MB, and the user PC `10.10.6.17` second with 359.5 MB. Is it odd for the file server to send that much overnight? We don't know yet; it might be the nightly backup. A user PC sending 360 MB in the early hours stands out, but again we need to see **where** it went.

**Step 2: only what went out.** Narrow it to sources in the internal range and destinations outside it, then group by source, destination and port and look at the top five.

```bash
nfdump -R flows -t $W -A srcip,dstip,dstport -O bytes -n 5 \
  -o "fmt:%sa -> %da %dp %fl %pkt %byt" 'src net 10.10.0.0/16 and not dst net 10.10.0.0/16'
```

**(Actual output)** (summary lines omitted)

```text
     Src IP Addr         Dst IP Addr Dst Pt Flows  Packets    Bytes
      10.10.6.17 ->    198.51.100.77    443     6   236463  354.6 M
      10.10.6.12 ->    203.0.113.200    443     1     1858    76520
      10.10.6.11 ->    203.0.113.200    443     1     1827    75280
      10.10.6.18 ->    203.0.113.200    443     1     1597    66080
      10.10.6.15 ->    203.0.113.200    443     1     1332    55480
```

Of what went out, `10.10.6.17 → 198.51.100.77:443` dominates at 354.6 MB; everything else is in the tens of KB. The file server isn't on this list, so its 663 MB from step 1 went **internally**. The connections from several PCs to `203.0.113.200` carried only tens of KB from the PCs (requests and ACKs), while step 1 shows that address sent 31.4 MB (responses), so they look like the overnight update downloads.

**Step 3: connection by connection.** Look at the records with that external address in time order.

```bash
nfdump -R flows -t $W -O tstart -o "fmt:%ts %te %sap -> %dap %flg %pkt %byt" 'host 198.51.100.77'
```

**(Actual output)** (first four and last two of 12 lines)

```text
2026-11-03 02:10:31.000 2026-11-03 02:11:33.889       10.10.6.17:53263 ->    198.51.100.77:443   ...AP.SF    38796   58.2 M
2026-11-03 02:10:31.090 2026-11-03 02:11:33.844    198.51.100.77:443   ->       10.10.6.17:53263 ...AP.SF    19417   812027
2026-11-03 02:11:38.046 2026-11-03 02:12:37.461       10.10.6.17:53265 ->    198.51.100.77:443   ...AP.SF    37513   56.2 M
2026-11-03 02:11:38.136 2026-11-03 02:12:37.416    198.51.100.77:443   ->       10.10.6.17:53265 ...AP.SF    18785   805991
...
2026-11-03 02:15:41.924 2026-11-03 02:16:43.016       10.10.6.17:53273 ->    198.51.100.77:443   ...AP.SF    40963   61.4 M
2026-11-03 02:15:42.014 2026-11-03 02:16:42.971    198.51.100.77:443   ->       10.10.6.17:53273 ...AP.SF    20498   851348
```

Over about six minutes, from 02:10:31 to 02:16:43, six connections were made **one after another**, each sending 56–63 MB from the PC to the outside over roughly a minute. The reverse direction carries about 0.8 MB per connection, with half as many packets as the sending side: the shape of one acknowledgement (ACK) coming back for every two data segments (the "shape of behaviour" from lesson 3.2). Every connection has S and F, so all six started within the window and closed normally.

**Step 4: what did this PC do before that?** Widen the range to 01:00–03:00 and group this PC's large flows (records over 1 MB) by source and destination.

```bash
nfdump -R flows -t 2026/11/03.01:00:00-2026/11/03.03:00:00 -A srcip,dstip -O tstart \
  -o "fmt:%ts %te %sa -> %da %fl %pkt %byt" 'host 10.10.6.17 and bytes > 1M'
```

**(Actual output)** (summary lines omitted)

```text
Date first seen         Date last seen               Src IP Addr         Dst IP Addr Flows  Packets    Bytes
2026-11-03 01:40:12.004 2026-11-03 01:50:31.166       10.10.1.20 ->       10.10.6.17     7   236574  354.7 M
2026-11-03 02:10:31.000 2026-11-03 02:16:43.016       10.10.6.17 ->    198.51.100.77     6   236463  354.6 M
```

About 20 minutes before sending data out, between 01:40 and 01:50, **the file server sent 354.7 MB to this PC** (seven connections). So that was part of the file server's 663 MB from step 1. And the rest? Look at `'src host 10.10.1.20 and bytes > 40M'` and you'll find a connection of about 308 MB to the backup server (`10.10.1.30:22`) starting at 01:00 (split into two records). The "might be the nightly backup" from step 1 turns out to be right.

**Step 5: and before that?** Look at who made the most flows with SYN but no ACK, that is, **attempts that never completed the connection**, during this period.

```bash
nfdump -R flows -t $W -s srcip/flows -n 3 'flags S and not flags A'
nfdump -R flows -t $W -s dstport:p/flows -n 5 'src host 10.10.6.17 and flags S and not flags A'
nfdump -R flows -t $W -q -o "fmt:%da" 'src host 10.10.6.17 and flags S and not flags A' | sort -u | wc -l
```

- Third line: prints only the destination addresses, removes duplicates with `sort -u` and counts them with `wc -l`. nfdump has no statistic for "number of distinct values", so it's combined with shell tools.

**(Actual output)** (the key lines from each command)

```text
Src IP Addr    Flows(%)     Packets(%)       Bytes(%)
 10.10.6.17      120(100.0)      123(100.0)     4920(100.0)

Dst Port    Flows(%)
     445       60(50.0)
    3389       60(50.0)

60
```

`10.10.6.17` was the only address making such attempts in this period, and its 120 attempts went half each to **445 (SMB) and 3389 (Remote Desktop) on 60 addresses in the server range**. The first record is at 01:32:07 and the last at 01:32:36, just over 30 seconds. Notice too that there are 120 flows but 123 packets. That means 117 flows ended with a single SYN and 3 flows sent a RST after the SYN. As section 6.1 showed, this filter picks up not only attempts that got no answer but also **attempts that got an answer and still didn't complete the connection**. Let's see which addresses responded.

```bash
nfdump -R flows -t 2026/11/03.01:32:00-2026/11/03.01:33:00 -q -O tstart \
  -o "fmt:%ts %sap -> %dap %flg" 'dst host 10.10.6.17 and src net 10.10.1.0/24'
```

**(Actual output)**

```text
2026-11-03 01:32:11.501       10.10.1.10:445   ->       10.10.6.17:52992 ...A..S.
2026-11-03 01:32:11.751       10.10.1.10:3389  ->       10.10.6.17:52993 ...A..S.
2026-11-03 01:32:16.501       10.10.1.20:445   ->       10.10.6.17:53041 ...A..S.
2026-11-03 01:32:16.751       10.10.1.20:3389  ->       10.10.6.17:53044 ...A.R..
2026-11-03 01:32:21.501       10.10.1.30:445   ->       10.10.6.17:53092 ...A.R..
2026-11-03 01:32:21.751       10.10.1.30:3389  ->       10.10.6.17:53095 ...A.R..
2026-11-03 01:32:26.501       10.10.1.40:445   ->       10.10.6.17:53146 ...A.R..
2026-11-03 01:32:26.751       10.10.1.40:3389  ->       10.10.6.17:53149 ...A.R..
```

There are three SYN/ACKs (`...A..S.`, open) and five RSTs (`...A.R..`, closed), and the other 52 addresses didn't respond at all. No response could mean there's no device at that address, a firewall silently dropped the attempt, or the response simply wasn't visible from this observation point (asymmetric routing, lesson 3.2).

**Interpretation:** ① Observed facts: at 01:32 KST on 3 November, `10.10.6.17` attempted connections to 445 and 3389 on 60 addresses in the server range over 30 seconds; between 01:40 and 01:50, 354.7 MB came to this PC over SMB from the file server `10.10.1.20`; and between 02:10 and 02:16, 354.6 MB went from this PC to the external address `198.51.100.77:443` over six connections. In the same period, no other PC sent more than 1 MB outside. ② Hypothesis: someone (a person or malware) on this PC may have swept the server range, found the file server, fetched files and sent them out. The near-identical amounts fetched and sent are consistent with this hypothesis. However, an authorised task (for example, a staff member remotely uploading material to the cloud overnight) can't be ruled out yet. ③ Conclusion that needs more evidence: **flows can't tell you** whether what was sent is the files that were fetched. The similar amounts could be coincidence, and compression or encryption would change the size anyway. You need the file server's access audit records (which account opened which files), the PC's execution and logon records, the name that resolved to `198.51.100.77` (the PC queried the DC's DNS at 02:10:30, so the DC's DNS logs), and proxy or firewall logs. In the report, separate "facts confirmed from flows" from "what still needs confirming".

## 11. How it's used in a real investigation { #in-practice }

- **Don't touch the originals.** Hash the directory you received ([lesson 1.11](../part-1/network-evidence-acquisition.md)) and work on a copy. nfdump only reads, but mistakes can happen when moving files with other tools or extracting archives.
- **Keep the commands exactly as run.** nfdump's results depend entirely on the command (file range, time window, filter, time zone). Recording the command alongside every number in the report lets someone else reproduce it.
- **Record the time zone and version.** `TZ=…`, the output of `nfdump -V`, and the collector server's time zone.
- **Check it two ways.** For example, check that the totals from `-s` match the totals grouped with `-A`, and that filtering with `-t` matches choosing by file range. If you misunderstand how a tool behaves, as with `-t` and `-c` in this lesson, the numbers go quietly wrong.
- **Go broad, then narrow.** Look at the overall shape with `-I` and `-s`, narrow down with filters and `-A`, and look at individual records (`-o long`) last. Paging through tens of thousands of lines from the start is how important things get missed.

## 12. 2026 supplement { #updates-2026 }

- **[Changed] nfcapd's storage directory option is `-w`** (checked: 2026-12-09). In 1.7.0 (2022), `-l` was replaced by `-w`. Using `-l` in 1.7.3 still worked, with a warning that it's a legacy option and to use `-w` (run directly), and the latest manual still lists it as a legacy alias. Read `nfcapd -l` in older material as `-w`. [nfdump ChangeLog](https://github.com/phaag/nfdump/blob/master/ChangeLog).
- **[Changed] the filter engine changed from 1.7.4** (checked: 2026-12-09). In 1.7.4 (February 2024) the filter code was rewritten and some syntax changed (for example, `icmp-type` → `icmp type`). Testing with `-Z` on 1.7.3, `icmp-type 8` passed and `icmp type 8` was a syntax error (run directly). When sharing filters between different nfdump versions, check them with `-Z` first.
- **[Changed] more output options and time filters** (checked: 2026-12-09). 1.7.5 (October 2024) added `ndjson` output (one record per line), csv with selectable fields, and `%tsg`/`%teg` for printing times in UTC; 1.7.6 (April 2025) added the `first seen` and `last seen` filters. The latest manual classifies `-t` as legacy and recommends these filters instead. The "flows that overlap the window" from section 5 can be expressed directly in newer versions with a condition such as `'first seen <= end and last seen >= start'`. 1.7.3 doesn't have this. [nfdump(1) manual](https://github.com/phaag/nfdump/blob/master/man/nfdump.1).
- **[Caution] there have been collector security fixes** (checked: 2026-12-09). 1.7.9 (September 2026) is a security release fixing several memory-safety bugs in IPFIX and NetFlow v9 template handling and in sFlow parsing, and 1.7.10, released the next day to fix a build problem in 1.7.9, is the current release. nfcapd parses UDP arriving from the network, so use a firewall to **accept only trusted exporters**, and if you're using a distribution package (Ubuntu 24.04 ships 1.7.3), check whether these fixes have been applied. The 1.8 series ("Colibri") is in development. [nfdump Releases](https://github.com/phaag/nfdump/releases).

## 13. Summary { #summary }

- An nfcapd file name is **the time the rotation interval started**, and the file contains the flows **exported** during that interval. A file still being written is `nfcapd.current.<number>`.
- The times in file names and nfdump output follow **the time zone of that computer**. Set `TZ=…` explicitly and write the time zone next to every time.
- Use `-R` for a directory or a file range, and `-I` for a summary. If `Sequence failures` isn't 0, suspect missing records.
- In 1.7.3, `-t` keeps only flows that **start and end inside the window**. Make your windows generous.
- Filters resemble BPF but are a different language; check them with `-Z`. `src` and `dst` are the record's direction.
- `flags S` selects every flow with S set; a hex value (`flags 0x02`) selects only that exact combination. `flags S and not flags A` also contains connections that were answered and then cut off. An AS filter can't sort records whose AS is 0 (private addresses, flows built from a pcap).
- `-a` rejoins the pieces, `-b` merges both directions, and `-A` groups by the fields you choose. Use `-n`, not `-c`, for the top N.
- `-s` is the fastest tool for a first question, but elements such as `dstport` follow the record's direction, so ephemeral ports get mixed in.
- Flows can narrow things down to "what went where, and how much", but "which files, and who" needs other evidence.

## Review questions { #review }

**Question 1. (File names)** A collector directory set to UTC contains the file `nfcapd.202611021710`. What KST period does it cover, and did all the flows in it **start** within those five minutes?

??? success "Answer and explanation"
    The file name is the UTC interval 17:10–17:15 on 2 November 2026, which is 02:10–02:15 KST on 3 November. The flows in it were **exported (received)** during that interval, so it may also contain pieces of long connections that started earlier (cut by the active timeout) or connections that ended just before and were exported after the inactive timeout. Check the start time with `%ts` in the records themselves.

**Question 2. (Time window)** A colleague filtered with `-t 2026/11/03.02:12:00-2026/11/03.02:16:00` and reported that "there were three connections out during those four minutes". What's wrong?

??? success "Answer and explanation"
    In nfdump 1.7.3, `-t` keeps only flows whose start and end are **both** inside the window. Connections that started before the window or ended after it drop out, even if they carried data during those four minutes. In this data, five connections actually overlapped those four minutes. Widen the window on both sides (by at least the active timeout), count again while looking at each record's start and end times, and state in the report what you counted.

**Question 3. (`-c` and `-n`)** Someone pulled "the top 10 conversations by bytes" with `-A srcip,dstip -O bytes -c 10`. Can you trust the result?

??? success "Answer and explanation"
    No. `-c 10` **reads only the first 10 matching records** and then stops processing, so the result is just those 10 records grouped and sorted. When we did the same in this lesson, the time window stopped at 00:12:17 and the overnight bulk transfer was missing entirely. Use `-n 10` for the top N of aggregated or sorted results. You can check whether it read everything from `Total flows processed` and `Time window` in the summary lines.

**Question 4. (Direction in statistics)** Several ports between 49000 and 65000 appear near the top of `-s dstport/bytes`. A colleague says "large transfers to high-numbered ports: isn't that a backdoor?" What should you consider first?

??? success "Answer and explanation"
    In a **response flow** from a server to a client, the destination port is the client's ephemeral port. When a server sends a lot, as in a file download, that ephemeral port rises to the top of `dstport`. Check those records' source ports (such as 445 or 443) and addresses, or merge the two directions with `-b`/`-B`. If the source port is a well-known service and there's a matching request-direction record for the same 5-tuple, it's most likely an ordinary response.

**Question 5. (Writing a filter)** Write a filter that selects "TCP records going out from the internal range (10.10.0.0/16) that are over 10 MB". What could this filter miss?

??? success "Answer and explanation"
    `'proto tcp and src net 10.10.0.0/16 and not dst net 10.10.0.0/16 and bytes > 10M'`. What it could miss: ① if the company also uses other internal ranges (other private ranges, a VPN range), internal traffic to them is wrongly treated as "outside", or traffic leaving from them is missed. ② If a single record is 10 MB or less because it's been split up (by timeouts, or by sending over many connections), none of it matches. In this case each connection was around 60 MB, but 100 connections of 3 MB each wouldn't show up with this filter, so also look at the **totals** grouped with `-A srcip,dstip`. ③ UDP and other protocols (such as DNS tunnels or QUIC) are missed too.

**Question 6. (Aggregation)** A connection that lasted all day was recorded as 195 lines and became two with `-a`. What might you lose by putting only the merged result in your report?

??? success "Answer and explanation"
    You lose the distribution over time. A merged line only says "this much in total over nine hours", so a moment when a lot suddenly went back and forth in a particular five minutes (for example, when a file was sent over that connection) is buried in the average. Use the merged line for the connection's existence and length, and the records before merging for changes over time. Also, `-a` only merges identical 5-tuples, so a **different connection** that happened to reuse the same ports could be merged into one. Look at the S and F flags and any gaps in the times as well.

**Question 7. (Interpretation)** In section 10, the amount the file server sent to the PC (354.7 MB) and the amount the PC sent outside (354.6 MB) were almost identical. Can you conclude that "the file server's data was exfiltrated"?

??? success "Answer and explanation"
    Not from flows alone. ① Observed facts: the time order (fetch, then send about 20 minutes later) and the similar amounts, and no more. ② Hypothesis: the fetched data may have been sent out. ③ Further evidence: flows have no content, so you can't tell whether it's the same data, and the similar amounts could be coincidence. You need the file server's access audit records, the programs run and logons on the PC, the DNS name that resolved to the external address, proxy or firewall logs, and confirmation of whether the task was authorised. Word the conclusion to match the strength of the evidence, for example "there are strong indications of possible exfiltration, being confirmed with the following evidence".

## References { #references }

- Tools used in this environment: nfdump, nfcapd and nfpcapd 1.7.3 (Ubuntu 24.04 package), the Python 3 standard library, and `date`, `sort` and `wc` from GNU coreutils. Outputs obtained on 2026-12-09.
- nfdump, [GitHub repository](https://github.com/phaag/nfdump), [nfdump(1) manual (latest)](https://github.com/phaag/nfdump/blob/master/man/nfdump.1), [nfcapd(1) manual (latest)](https://github.com/phaag/nfdump/blob/master/man/nfcapd.1), [manuals at the v1.7.3 tag](https://github.com/phaag/nfdump/tree/v1.7.3/man). The installed package had no manual pages, so I used the same version's manuals from GitHub alongside `nfdump -h`.
- nfdump, [ChangeLog](https://github.com/phaag/nfdump/blob/master/ChangeLog) (`-l` → `-w`, filter engine replacement, ndjson, `first seen`/`last seen`), [Releases](https://github.com/phaag/nfdump/releases) (1.7.9 security fixes, 1.7.10). Checked: 2026-12-09.

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice data and generator scripts are my own, and the scenario and addresses are hypothetical.
