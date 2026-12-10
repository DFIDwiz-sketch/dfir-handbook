---
title: "3.2 — Designing NetFlow Collection and the Limits of Flow Analysis"
tags:
  - training
  - network-forensics
  - netflow
  - cloud
---

# 3.2 — Designing NetFlow Collection and the Limits of Flow Analysis { #netflow-collection-and-limits }

!!! abstract "Scope of this lesson"
    - The order for deciding **where** to create flows: the data you're protecting → the paths to that data → the devices on those paths → duplicates and gaps
    - [Caution] when two devices export the same connection, it gets counted **twice** (tested directly)
    - Device settings change the evidence: **sampling** keeps the totals right but wipes out small events (tested directly)
    - Collectors and storage: measuring how much piles up in a day and working out a retention period
    - How cloud flow logs (AWS, Azure, Google Cloud) differ from on-premises NetFlow
    - The limits of flow analysis, and reasoning from **the shape of behaviour** without any content (tested directly)

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this environment (Ubuntu 24.04) on 2026-12-09 with nfdump, nfcapd and nfpcapd 1.7.3, softflowd 1.1.0 and scapy 2.8.0. The practice pcaps are `demo.pcap` from lesson 3.1 and `b.pcap`, built for this lesson (6,846 packets: an interactive SSH-like session, a bulk-transfer session and an IPsec ESP tunnel). I didn't create cloud flow logs in a real account, so that part is explained from the official documentation, and lines that only show the format are marked **(Illustrative output)**. The whole scenario is **(Hypothetical)**.

## 1. Situation: designing flow collection from scratch { #situation }

**(Hypothetical)** A company that's just been through an incident wants to bring in flow collection. The network team asks: "We'll just switch it on for every router and switch, right? More is better, isn't it?"

From an investigator's point of view, how would you answer? Is switching on more always better?

Not necessarily. Turn it on everywhere and the same connection gets recorded **multiple times** on different devices, device load and storage costs go up, and you can still **miss the segment that matters**. Traffic between PCs on the same subnet, for example, never crosses a router, so however many routers you enable, it won't show up there. Collection has to start not from "where do we switch it on" but from **"what are we protecting, and what questions do we want to answer?"**

## 2. Where to look { #where-to-collect }

### 2.1 Deciding in four steps { #four-steps }

1. **Where is the data you're protecting?** List what would hurt most to lose first: research data servers, customer databases, domain controllers. You can't protect every piece of data with the same weight.
2. **The paths to that data, and the paths out.** From the user segment to the server segment, from the server segment to the internet, from VPN users to the servers. Attackers end up using these paths too.
3. **The devices on those paths that can create flows.** Routers, layer 3 switches, firewalls, the virtual switches in your virtualisation platform, and cloud flow log features. Where there's no such device, put a software sensor (something that takes packets and builds flows) on that segment.
4. **Check for duplicates and gaps.** See whether the same connection is caught in two places (section 2.3), and whether any path isn't caught by any device.

If step 1 lists only the data, something gets left out: **the machines of the people who can touch that data**, meaning admin PCs and jump servers (relay servers used for administration). Attackers often reach the data by borrowing an administrator's rights and paths rather than going straight for it (the admin PC in lesson 3.5 is an example). So treat **the data you're protecting, the machines that administer it, and the user segment** as the three corners of one triangle, together with the paths between them, and choose collection points on that basis. If admin PCs sit in the same subnet as user PCs, movement between them may not be recorded by any device (the dotted line in Figure 1), so putting admin machines in their own segment is good collection design in itself.

**Flows and full packets together.** Spread flows wide and keep full packets narrow. Flows are cheap to store (section 4.1), so create them on as many paths as you can; full packet capture is expensive, so put it only at **the few places where paths converge** (inside the internet boundary, at the entrance to the key server segment). During an investigation, use flows to find "when, and between whom", then pull just that part from the packet store at that point to check the content (lesson 3.5, section 11). This hand-off only works smoothly if both records are watching the same point, so line up their positions from the design stage.

**Legal review before you start.** Flows have no content, but they still record who talked to whom and when, and full packets include the contents of email and chat. Recording staff communications can fall under privacy and telecommunications law, employment rules and company policy, which vary by country and organisation. Before switching collection on, agree with your legal and privacy people **what is kept, where, for how long and who can see it**, and check whether staff need to be told. That way, when the records are later used as evidence, the legitimacy of collecting them isn't the first thing in question.

Think of it as **placing CCTV cameras** in a building. You don't put one in every room; you put them in front of the vault, at the entrances and where corridors meet. The analogy breaks down in two places. First, if two cameras film the same person, the head count doesn't double, but flows **really are counted twice**. Second, a CCTV camera in the corridor just can't see inside a room, whereas flows may miss **all the movement within a floor (subnet)** entirely. That gap becomes important when we trace lateral movement in lesson 3.5.

**Figure 1. Collection points and what each one sees**

```mermaid
flowchart TD
    I["Internet"] --- FW["Edge firewall · NAT<br/>Flow A: on the inside interface"]
    FW --- CORE["Core switch<br/>Flow B"]
    CORE --- U["User segment 10.10.6.0/24"]
    CORE --- S["Server segment 10.10.1.0/24<br/>Research data server · DC"]
    FW --- VPN["VPN appliance<br/>Flow C"]
    I --- CL["Cloud VPC<br/>Cloud flow logs"]
    U -.- U2["PC to PC in the same segment:<br/>may appear in neither A nor B"]
```

**What to look for:** a single connection from a user PC to the internet is recorded **twice, in B and in A**. Traffic between PCs inside the user segment (the dotted line) leaves **no record anywhere** if it doesn't go through the core switch's routing. The figure also notes that A has to be created on the **inside** interface of the NAT for internal addresses to be kept (section 2.2). And the cloud may not pass through any of the devices in this figure, so it needs its own plan (section 5).

### 2.2 Before or after NAT? { #nat-position }

As we saw in lesson 1.12, from outside the NAT every PC looks like the same single public address. So if you create flows on an edge device, configure it to build them on the **inside interface**, or use a feature that exports the address translation records too. Some firewalls send the **pre- and post-translation addresses together** in their flow records (extensions such as Cisco ASA's NSEL, or NEL on carrier-grade NAT devices), and the nfdump used in this lesson shows `Options: NSEL-NEL` in its version information, which means it can read those fields.

```bash
nfdump -V
```

**(Actual output)**

```text
nfdump: Version: 1.7.3-release Options: NSEL-NEL Date: Mon Apr 1 09:36:05 2024
```

### 2.3 The same connection twice: duplicates { #duplicates }

What does it look like when two devices export the same connection? I took the v5 export packets from lesson 3.1 and sent them to the collector **from two different addresses (127.0.0.1 and 127.0.0.2)**, to mimic two devices seeing the same traffic.

```bash
nfcapd -w col_dup -p 9995 -b 127.0.0.1 -t 60 &
# (the same export data is sent once from each of two source addresses)
nfdump -R col_dup -q 'port 51010' -o "fmt:%ts %ra %sap -> %dap %pkt %byt"
```

- `nfcapd -w col_dup`: stores the flows it receives in the `col_dup` directory. `-p 9995` is the UDP port to listen on, `-b 127.0.0.1` is the address to bind that port to, and `-t 60` rotates to a new file every 60 seconds.
- `nfdump -q`: prints only the records, without the header and summary lines.
- `-o "fmt:…"`: picks the output columns yourself. `%ts` is the start time, `%ra` is **the address of the device (router) that sent the record**, `%sap` and `%dap` are the source and destination address and port, `%pkt` is the packet count and `%byt` the byte count.

**(Actual output)**

```text
2026-11-02 10:01:00.000        127.0.0.1       10.10.6.14:51010 ->   198.51.100.140:443        244    18040
2026-11-02 10:01:00.000        127.0.0.1   198.51.100.140:443   ->       10.10.6.14:51010      122    11240
2026-11-02 10:01:00.000        127.0.0.2       10.10.6.14:51010 ->   198.51.100.140:443        244    18040
2026-11-02 10:01:00.000        127.0.0.2   198.51.100.140:443   ->       10.10.6.14:51010      122    11240
```

The same connection, once per device: **four lines**. What happens if you total up `10.10.6.14` like this?

```bash
nfdump -R col_dup -q -s ip/bytes -n 1
nfdump -R col_dup -q -s ip/bytes -n 1 'router ip 127.0.0.1'
```

- `-s ip/bytes`: groups by IP address and produces statistics ordered by bytes (lesson 3.3). `-n 1` shows only the top entry.
- `'router ip 127.0.0.1'`: a filter that keeps only the records sent by this device.

**(Actual output)** (some columns omitted)

```text
... 10.10.6.14       24(100.0)      884(100.0)   180742(100.0) ...
... 10.10.6.14       12(100.0)      442(100.0)    90371(100.0) ...
```

Without narrowing by device, you get 24 flows and 180,742 bytes: **exactly double**. Narrow it to one device and you're back to the 12 flows and 90,371 bytes from lesson 3.1. So if you collect flows from several devices together, either ① pick **one observation point** per question and use only that device's records (`router ip`), or ② use the duplicates only for lining up the same connection across devices and comparing them. The same thing happens if a router exports both the incoming (ingress) and outgoing (egress) direction on an interface, so check in the device configuration which direction it exports.

## 3. Device settings change the evidence { #exporter-settings }

### 3.1 Sampling: the totals add up, the events disappear { #sampling }

Devices that carry a lot of traffic sometimes don't look at every packet: they build flows from **only one packet in N**. This is called **sampling**. I exported `demo.pcap` from lesson 3.1 without sampling and then with 1-in-10 sampling, and compared the results.

```bash
nfcapd -w col_s10 -p 9995 -b 127.0.0.1 -t 60 &
softflowd -r demo.pcap -n 127.0.0.1:9995 -v 5 -a -s 10 -d
nfdump -R col_s10 -O tstart -o long
```

- `softflowd … -s 10`: builds flows from only one packet in every 10 (softflowd picks at a fixed interval). The sampling rate travels in the v5 header.
- The collector, `nfcapd`, reads the sampling rate from the header and stores the packet and byte counts **multiplied by 10**, to estimate the full volume.

**(Actual output)** No sampling (`-s 1`, the start of the 12 lines plus the long connection) and 1-in-10 (`-s 10`, all lines)

```text
# -s 1
2026-11-02 10:00:00.000     00:00:00.012 UDP         10.10.6.14:53000 ->       10.10.0.53:53    ........   0        1       59     1
2026-11-02 10:00:00.000     00:00:00.012 UDP         10.10.0.53:53    ->       10.10.6.14:53000 ........   0        1       88     1
2026-11-02 10:00:00.050     00:00:00.105 TCP         10.10.6.14:51000 ->     203.0.113.80:80    ...AP.SF   0       24     1024     1
2026-11-02 10:00:00.050     00:00:00.105 TCP       203.0.113.80:80    ->       10.10.6.14:51000 ...A..SF   0       43    59640     1
  (six lines of connection attempts to 445, 3389 and 22 omitted)
2026-11-02 10:01:00.000     02:00:01.031 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP.SF   0      244    18040     1
2026-11-02 10:01:00.000     02:00:01.031 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP.SF   0      122    11240     1
Summary: total flows: 12, total bytes: 90371, total packets: 442, ...

# -s 10
2026-11-02 10:00:00.000     00:00:00.000 UDP         10.10.6.14:53000 ->       10.10.0.53:53    ........   0       10      590     1
2026-11-02 10:00:00.094     00:00:00.036 TCP         10.10.6.14:51000 ->     203.0.113.80:80    ...A....   0       20      800     1
2026-11-02 10:00:00.094     00:00:00.036 TCP       203.0.113.80:80    ->       10.10.6.14:51000 ...A....   0       40    59520     1
2026-11-02 10:00:30.000     00:00:00.000 TCP         10.10.7.15:445   ->       10.10.6.14:52045 ...A..S.   0       10      400     1
2026-11-02 10:02:00.030     01:59:01.000 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP...   0      240    17880     1
2026-11-02 10:02:00.030     01:59:01.000 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP..F   0      130    11560     1
Summary: total flows: 6, total bytes: 90750, total packets: 450, ...
```

What stayed the same, and what changed?

- **The totals are almost identical.** 442 packets and 90,371 bytes against 450 packets and 90,750 bytes. For a network team watching link utilisation, that's a perfectly usable estimate.
- **The events have gone.** Twelve lines became six, and the connection attempts to 3389 and 22 have **left no trace at all**. For 445, only the single SYN/ACK line sent by the other side is left. The DNS answer has gone too.
- **The numbers are estimates in multiples of 10.** The DNS query was really one packet, but it's recorded as 10 packets and 590 bytes.
- **The flags and times are blurred.** The two HTTP lines have lost S and F, so you can't tell where they started or ended, and the two-hour connection is recorded as starting at 10:02 rather than 10:01, with no S.

Why do the small things disappear first? If one packet in N is picked at random, the probability that a flow of k packets is picked **even once** is 1 − (1 − 1/N)<sup>k</sup>. With N = 10, that's 10% for a one-packet flow, about 27% for three packets and about 98.5% for 40 packets. The **small events that matter in an investigation**, such as scans, one-off DNS lookups and short beacons, are the most likely to vanish.

**Interpretation:** ① Observed fact: the sampled records contain just one line, a SYN/ACK from `10.10.7.15:445` to `10.10.6.14`. ② Hypothesis: `10.10.6.14` had probably tried to connect to 445 before that (a SYN/ACK is a reply to a SYN), and may have tried other ports too. ③ Conclusion that needs more evidence: how many ports and how many targets it tried can't be known from sampled records. You need another observation point without sampling (Zeek, firewall logs) or endpoint records. And always state in the report that "these records are 1-in-10 sampled, so **absence here doesn't mean it didn't happen**".

### 3.2 Timeouts and the cache { #timeouts-cache }

The active and inactive timeouts from lesson 3.1 tell the same story. With a long active timeout (softflowd's default is a week, for example), a long-running connection **doesn't appear until it ends**; with a short one, you get more lines and higher storage costs. And when short connections explode in number, as in a scan or a denial-of-service attack, the **flow cache can fill up**, and the device may do an emergency export or miss new flows. Remember that records from moments like that can be less complete than usual.

### 3.3 What to ask for { #what-to-request }

To use flows as evidence, get the **device configuration** along with the records. On a current Cisco device, that's the three Flexible NetFlow configuration blocks: what to record (`flow record`), where to send it (`flow exporter`), and which timeouts and cache to use on which interface and direction (`flow monitor` plus the interface configuration). Other vendors have the same information under different names. There are five things to check: **the format (v5/v9/IPFIX), the sampling rate, the timeouts, the interfaces and directions it's applied to, and the collector address it exports to.**

## 4. Collectors and storage { #collector-storage }

### 4.1 How much piles up: measuring it yourself { #storage-sizing }

I measured how many bytes a single flow takes up in an nfcapd file. A short Python script sent 20,000 random v5 records to the collector, and I compared storing them uncompressed with storing them LZ4-compressed.

```bash
nfcapd -w size_plain -p 9995 -b 127.0.0.1 -t 3600 &
python3 v5gen.py 20000 9995
nfcapd -w size_lz4 -p 9995 -b 127.0.0.1 -t 3600 -z=lz4 &
python3 v5gen.py 20000 9995
```

- `-z=lz4`: compresses with LZ4 on storage. nfdump decompresses automatically when reading.
- `v5gen.py`: a practice script that builds and sends v5 records with random addresses, ports and sizes (in the collapsible box below).

??? note "v5gen.py (practice generator for random v5 records)"
    ```python
    # Send N random NetFlow v5 records to a collector, 30 per packet (for measuring storage size)
    import socket, struct, random, sys, time
    N = int(sys.argv[1]); port = int(sys.argv[2]); random.seed(7)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    now = int(time.time()); up = 3_600_000; seq = 0
    def ip(a): return struct.unpack('!I', socket.inet_aton(a))[0]
    recs = []
    for i in range(N):
        src = ip('10.10.%d.%d' % (random.randint(1, 20), random.randint(10, 250)))
        dst = ip('203.0.113.%d' % random.randint(1, 254)) if random.random() < 0.6 else ip('10.10.1.%d' % random.randint(10, 40))
        pk = random.randint(1, 500); by = pk * random.randint(40, 1500)
        first = up - random.randint(1000, 300000); last = first + random.randint(0, 60000)
        recs.append(struct.pack('!IIIHHIIIIHHBBBBHHBBH', src, dst, 0, 1, 2, pk, by, first, min(last, up),
            random.randint(1024, 65535), random.choice([80, 443, 53, 445, 3389, 22]), 0, 0x1b,
            random.choice([6, 6, 6, 17]), 0, 0, 0, 24, 24, 0))
    for i in range(0, N, 30):
        chunk = recs[i:i+30]
        hdr = struct.pack('!HHIIIIBBH', 5, len(chunk), up, now, 0, seq, 0, 0, 0); seq += len(chunk)
        s.sendto(hdr + b''.join(chunk), ('127.0.0.1', port)); time.sleep(0.0002)
    ```
    The `struct.pack` format strings follow the field order of the v5 header (24 bytes) and record (48 bytes) from lesson 3.1.

**(Actual output)**

| Storage | File size | Flows | Per flow |
| --- | --- | --- | --- |
| Uncompressed | 2,080,285 bytes | 20,000 | about 104 bytes |
| LZ4 | 643,389 bytes | 20,000 | about 32 bytes |

Let's do the sums with these figures. A company generating an average of 2,000 flows a second produces 2,000 × 86,400 = 172.8 million flows a day: about **18 GB** uncompressed, or about **5.5 GB** with LZ4. Over 90 days that's roughly 1.6 TB and 0.5 TB respectively. Compare that with the full-packet figure from lesson 3.1 (3.2 TB **a day** for a 1 Gbps link at 30% utilisation) and you get a feel for why flows can be kept so much longer. Bear in mind that these records were random, so they may compress less well than real traffic (where the same addresses keep repeating). For a real design, measure again with a day's worth from your own environment.

**Estimating from traffic volume.** When you don't know the flow count, you can estimate from traffic volume instead. A common rule of thumb is "about 1 MB of flow storage per 2 GB of traffic". Checking it against the week of practice data from lesson 3.4, 5,880,891,573 bytes (about 5.9 GB) of traffic through the core switch became 3,323,200 bytes (about 3.3 MB, `du -sb flows/core`) of LZ4-compressed nfcapd files. That's 1 MB per roughly 1.8 GB, close to the rule of thumb (actual output). But that's because large file transfers make up most of the volume in that data. In an environment with lots of short connections (DNS, web ads, scans), the same amount of traffic generates far more flows, so use the rule of thumb only as a first guess and recalculate from flow counts as in section 4.1.

### 4.2 Retention and redundancy { #retention }

The retention period has to be longer than **the time it takes you to notice an incident**. It's common to learn about a compromise weeks or months later. So retention is often tiered: full packets for a few days, flows for a few months, aggregated statistics for longer still.

**The network team's flows and the security team's flows may not be the same.** In many companies, the first people to use flows were the network operations team. Their aim is bandwidth usage and troubleshooting, so it's common to see sampling switched on (section 3.1), only a few weeks kept, and older data rolled up into hourly statistics with the originals deleted. That's fine for operations but not for investigations, which need months of unsampled originals to find a single event. So have devices send **a second copy to the security team's collector** (where the device supports several export destinations), or have a collector forward what it receives (nfcapd's `-R`), and keep separate retention policies. When you start an investigation and are told "we have flows", always ask back **whose collector they're on, with what settings, and how far back they go**.

**Why export over UDP?** UDP is used for export even though records can be lost, because a device's real job is forwarding packets. Waiting for acknowledgements and resending, as TCP does, means the device has to hold on to what it sent, and if the collector stops or slows down that burden can affect forwarding performance. With UDP the device sends and forgets, which keeps it light. The price is loss, which is why we check for missing records with the sequence numbers from lesson 3.1. IPFIX can also be sent over TCP or SCTP (lesson 3.1), but in practice UDP is still the most common.

Records from while the collector was down can't be recovered, because export is over UDP (lesson 3.1). You can have devices send to two collectors, or have a collector forward the packets it receives to another collector. nfcapd does this with the `-R address/port` option. And as we saw in lesson 3.1, nfcapd names its files by **receive time**, so keep the collector server's clock in sync with NTP too, or picking files will get confusing.

### 4.3 The storage format decides the analysis tools { #analysis-tools }

The format you store in decides which tools you'll analyse with. nfcapd files are searched and aggregated quickly with `nfdump` (lesson 3.3), and to skim them visually you load them into something like the Elastic Stack (lesson 3.4). Beyond that, open-source collectors such as pmacct and GoFlow2 send straight to databases or message queues, and commercial products have their own storage and interfaces. What matters to an investigator is less the tool's name than **whether you can get the original records out as they are** (so you can verify them with another tool) and **how long they're kept**.

## 5. Cloud flow logs { #cloud-flow-logs }

Cloud virtual networks don't have routers for us to configure. Instead, each cloud provides its own **flow logs**. The name is similar, but they differ from on-premises NetFlow in many ways, so reading them with the same instincts will lead you astray.

**AWS VPC Flow Logs** (checked: 2026-12-09)

- Records are per **network interface (ENI)**. A connection from instance A to instance B in the same VPC can be recorded **separately** on A's interface and on B's. It's the same story as the duplicates in section 2.3.
- The **aggregation interval** is a maximum of 10 minutes by default, or 1 minute if you choose it. Flows are gathered within that interval into one line.
- The documentation says the `start` and `end` times can differ from the actual packet times by **up to 60 seconds**, and delivery usually takes several minutes, up to about 10, on a "best effort" basis.
- `action` is `ACCEPT`/`REJECT` (whether a security group or network ACL blocked it), and `log-status` is `OK`, `NODATA` (no traffic in that interval) or `SKIPDATA` (**some records were skipped** for internal reasons). If there's a `SKIPDATA` line, that interval is incomplete.
- `tcp-flags` records only FIN, SYN, RST and SYN-ACK, and **doesn't record ACK or PSH**. Don't read it as meaning the same as NetFlow's flags field.
- With NAT gateways or containers, you need to look at `pkt-srcaddr` and `pkt-dstaddr` (the addresses in the original packet) as well to know the real source. These fields aren't in the default format, so they have to be switched on with a custom format.

A line in the default format (version 2) looks like this.

**(Illustrative output)** (the account number and interface ID are made up)

```text
2 111122223333 eni-0a1b2c3d4e5f60718 10.20.1.15 198.51.100.140 49152 443 6 25 4200 1793613600 1793613660 ACCEPT OK
```

The fields are, in order: version, account, interface, source and destination address, source and destination port, protocol (6 = TCP), packets, bytes, start and end (Unix seconds), action and log status.

**Azure** (checked: 2026-12-09) — the long-standing **NSG (network security group) flow logs** will be retired on 30 September 2027, new ones can no longer be created, and Microsoft directs you to move to **virtual network (VNet) flow logs**. Records already in storage stay according to their retention policy after retirement. When investigating past events, you may find both formats mixed together.

**Google Cloud VPC Flow Logs** (checked: 2026-12-09) — these are built from **packet samples**. The primary sampling rate varies with host load and can't be changed by the user; records are aggregated over 5-second intervals by default and then go through secondary sampling (50% by default, among other options). The documentation says plainly that not every packet is captured. Everything in section 3.1 on sampling applies directly.

In short, when you receive cloud flow logs, first check **the format version and custom fields, the aggregation interval, whether sampling is involved, and the log status field**, and record those settings in your report.

## 6. The limits of flow analysis, and beyond { #limits }

### 6.1 No content, and then tunnels { #no-content }

Flows have no content. But with an encrypted **tunnel**, even more disappears. The practice `b.pcap` contains five minutes of an IPsec **ESP** tunnel between a PC and a VPN appliance. Converted to flows:

```bash
nfpcapd -r b.pcap -w fb -e 1800,120 -t 3600
nfdump -R fb -O tstart -o extended
```

- `-o extended`: the `long` format plus packets per second (pps), bits per second (bps) and **average bytes per packet (Bpp)**.

**(Actual output)** (the two ESP lines, some time and duration columns omitted)

```text
Proto      Src IP Addr:Port          Dst IP Addr:Port     Flags Tos  Packets    Bytes      pps      bps    Bpp Flows
ESP         10.10.6.14:0     ->     203.0.113.10:0     ........   0     1500   754640        5    20137    503     1
ESP       203.0.113.10:0     ->       10.10.6.14:0     ........   0     1500    1.4 M        5    36417    909     1
```

The ports are 0 and there are no flags, because ESP encrypts even the TCP and UDP headers. Whether someone browsed the web, moved files or used remote access inside the tunnel during those five minutes, and how many connections there were, **can't be known from flows**: "this much between the PC and the VPN appliance" is all you get. TLS and SSH at least show you the ports, but not the content. To see inside a tunnel, you have to create flows separately where the tunnel ends (inside the VPN appliance) (lesson 1.12, section 5).

**A port isn't a protocol.** The port number in a flow is only a guess at "which service this probably was"; it doesn't tell you what was exchanged. Tunnels need particular care.

- **SSH port forwarding and SOCKS.** SSH isn't only a remote shell; it's also used as a tunnel that carries other connections inside a single one (`ssh -L`, `ssh -R`, and the SOCKS proxy you get with `ssh -D`). Then, whether someone is browsing the web, using remote desktop or connecting to a file server inside it, the flows show only **one long connection to port 22**. If, unlike section 6.2, it runs for a long time with traffic in both directions rising and falling all through the working day, consider a tunnel rather than an interactive shell.
- **VPNs over 443.** SSTP (one of Windows' VPN methods) and TLS-based VPNs use TCP 443, so in flows they can't be told apart from HTTPS. The difference is in the shape. Ordinary web connections are short and split into many; a VPN carries steady traffic in both directions over **one connection to the same destination that lasts for hours**. If there's no reason for anyone in the company to use such a VPN, it's worth checking.
- **The reverse: a familiar protocol on an unfamiliar port.** Running a web server on 8443 or 2222, or SSH on 443, is common too. To confirm the protocol, you need packets or a record that recognises protocols by content, such as Zeek (the `service` field in lesson 3.9).

### 6.2 Reasoning from the shape of behaviour { #behaviour-shape }

Even without content, **the shape of behaviour** remains. I put two SSH-like sessions into the same `b.pcap`. One is interactive, a person typing commands at a keyboard; the other is a bulk transfer uploading a file. Looking at the lines for these two sessions from the same command:

**(Actual output)** (the four SSH lines)

```text
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port     Flags Tos  Packets    Bytes      pps      bps    Bpp Flows
2026-11-02 13:00:00.000     00:09:01.383 TCP         10.10.6.14:50500 ->       10.10.9.20:22    ...AP.SF   0      404    30560        0      451     75     1
2026-11-02 13:00:00.002     00:09:01.380 TCP         10.10.9.20:22    ->       10.10.6.14:50500 ...AP.SF   0      436    50143        0      740    115     1
2026-11-02 13:15:00.000     00:00:01.115 TCP         10.10.6.14:50501 ->       10.10.9.20:22    ...AP.SF   0     2004    3.0 M     1797   21.4 M   1485     1
2026-11-02 13:15:00.002     00:00:01.112 TCP         10.10.9.20:22    ->       10.10.6.14:50501 ...AP.SF   0     1002    41080      901   295539     40     1
```

Both are on port 22, both are encrypted, so there's no content. Yet their shapes are completely different.

| | Interactive (50500) | Bulk transfer (50501) |
| --- | --- | --- |
| Duration | 9 minutes | 1.1 seconds |
| Average bytes per packet (Bpp) | 75 / 115 (small) | 1,485 / 40 (large one way only) |
| Bytes in each direction | 30,560 / 50,143 (similar) | 3.0M / 41,080 (PC → server more than 70 times larger) |
| Packets per second | under 1 | 1,797 |

When a person presses keys, small packets go back and forth sporadically, in similar amounts each way. When a file is uploaded, full packets (close to 1,500 bytes on Ethernet) rush one way, and only small acknowledgements (ACKs) come back.

**Interpretation:** ① Observed fact: at 13:15:00, about 3 MB went one way from `10.10.6.14` to `10.10.9.20:22` in 1.1 seconds, and earlier the same day, from 13:00 for nine minutes, there was a session of small packets in both directions. ② Hypothesis: at 13:00 someone logged in to that server remotely and typed commands, and at 13:15 a file was copied from the PC to the server (with a tool such as `scp` or `sftp`). ③ Conclusion that needs more evidence: which file was uploaded, and by whom, has to be confirmed from the server's authentication logs, shell history and new files on its file system, and from the PC's execution records. Also note that this judgement is a **rule of thumb**: a single SSH session can mix interactive use and file transfer, and some tools deliberately pad their packets.

### 6.3 Other limits { #other-limits }

- **Asymmetric routing:** if the way out and the way back differ, a device only sees **one direction**. As in review question 1 of lesson 3.1, it's easy to misread this as "there was no response".
- **Sampling and cache exhaustion:** small events disappear (sections 3.1 and 3.2).
- **NAT and proxies:** depending on the observation point, the real source is hidden (section 2.2, lesson 1.12).
- **Clocks and loss:** device clocks, collector clocks and UDP loss (lesson 3.1).

These limits aren't a reason not to use flows. They mean **narrow the scope with flows, then complete the conclusion with other evidence**.

## 7. How it's used in a real investigation { #in-practice }

When you request flow records, ask for the following along with the records themselves.

1. **The list of collection points and the network diagram:** which device sees which segment, and whether it's before or after NAT.
2. **The device configuration:** format, sampling rate, timeouts, interfaces and directions, and where it exports to (section 3.3).
3. **Whose collector it is:** if the network team and the security team run separate collectors, both. Their sampling and retention may differ (section 4.2).
4. **Collector status:** sequence number error statistics, any periods it was down, and the clock settings on the collector server.
5. **The retention policy:** how much is left, and whether aggregation or compression has reduced the originals.
6. **Cloud:** the flow log format version and fields, the aggregation interval, whether sampling is involved, and status records such as `SKIPDATA` (section 5).

Then, for every analysis result, note "which observation point's records these are, and what the configuration of those records could have missed".

## 8. 2026 supplement { #updates-2026 }

- **[Changed] Azure NSG flow logs are being retired** (checked: 2026-12-09). NSG flow logs will be retired on 30 September 2027, new ones can't be created, and Microsoft directs you to move to virtual network flow logs. Records already stored remain according to their retention policy after retirement. [Microsoft Learn: Migrate to virtual network flow logs](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate).
- **[Supplement] AWS VPC Flow Logs keep gaining fields** (checked: 2026-12-09). The default format is still the 14 fields of version 2, but the fields you can switch on in a custom format, such as direction (`flow-direction`), path (`traffic-path`) and container (EKS) information, now go up to version 12. Always allow for the aggregation interval (a maximum of 10 minutes by default, 1 minute or less on Nitro-based instances), the timing error (up to 60 seconds) and the limits of `tcp-flags` (no ACK or PSH) when interpreting them. [AWS: Flow log records](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html).
- **[Supplement] Google Cloud VPC Flow Logs are sample-based** (checked: 2026-12-09). The primary sampling rate can't be changed and varies with load, the default aggregation interval is 5 seconds, and secondary sampling is applied on top. [Google Cloud: VPC Flow Logs](https://docs.cloud.google.com/vpc/docs/flow-logs).

## 9. Summary { #summary }

- Design collection in the order "data to protect → paths to that data → devices on those paths → duplicates and gaps". Movement within the same subnet may never appear in router flows.
- If several devices export the same connection, it's counted twice. Pick one observation point per question (the `router ip` filter) and check which direction each device exports.
- Sampling keeps the totals right but wipes out small events (scans, one-off connections), turns the numbers into estimates, and blurs the flags and times. "Not there" doesn't mean "didn't happen".
- Flow storage runs to a few GB a day, far smaller than full packets, so it can be kept much longer. Measure it in your own environment, and keep it for longer than your incident detection lag.
- Cloud flow logs have their own characteristics: per-interface records, aggregation intervals, sampling and limited flags.
- Even without content, you can reason about the shape of behaviour from duration, bytes per packet and the ratio between directions, but it's a rule of thumb, so confirm it with other evidence.

## Review questions { #review }

**Question 1. (Design)** A company has an edge firewall, a core switch and a server segment holding a research data server. If the budget only allows flows in one place, where would you choose? What would you miss as a result?

??? success "Answer and explanation"
    It depends on what you're protecting and what questions you want to answer. If the most important question is "where did the research data go?", **the path in and out of the server segment** (the core switch's interface to the server segment) is a good choice, because you can see connections to the research server from both user PCs and the outside. On the other hand, you'll miss exfiltration where a user PC sends data straight to the internet without touching the server, and movement between PCs within the user segment. Choose the edge firewall (inside interface) and you'll see everything going out to the internet, but not internal movement. Either way, **documenting what you'll miss** is part of the design.

**Question 2. (Duplicates)** A colleague reports from nfdump that "`10.10.6.14` sent 4 GB out yesterday". The collector receives records from two devices, the edge firewall and the core switch. What would you check?

??? success "Answer and explanation"
    The same connections may have been recorded on both devices and **counted twice**. Show the address of the device that sent each record with `-o "fmt:… %ra …"`, or narrow it to one device with something like `'router ip <firewall address>'` and recalculate. If you get about 2 GB with one device, it was duplication. Also check whether a single device is configured to export both ingress and egress.

**Question 3. (Sampling)** In flow records built with 1-in-1,000 sampling, there are no SMB (445) connections at all for a particular PC. Can you say "that PC didn't use SMB"? Roughly what is the probability that a 50-packet SMB connection is recorded even once?

??? success "Answer and explanation"
    You can't. With random sampling, the probability that a 50-packet connection is picked even once is 1 − (1 − 1/1000)<sup>50</sup> ≈ 1 − e<sup>−0.05</sup> ≈ **about 4.9%**. Most short SMB connections won't be recorded. You need to check another source without sampling (Zeek, logon records in the Windows Security log, audit records on the file server), and in the report write only "not in the records", along with the sampling rate.

**Question 4. (Cloud)** In AWS VPC Flow Logs, a connection's `tcp-flags` is 0. A colleague says "no flags at all, so these are abnormal packets". Are they right?

??? success "Answer and explanation"
    Probably not. `tcp-flags` in VPC Flow Logs records only FIN, SYN, RST and SYN-ACK, and **doesn't record ACK or PSH**. If the connection started before the aggregation interval and only data (ACK, PSH) passed during that interval, with no SYN or FIN, the value is 0. That's typical of the middle chunk of a long-running connection. Don't read it as meaning the same as NetFlow's flags field.

**Question 5. (Calculation)** Using the measurement in section 4.1 (about 32 bytes per flow with LZ4), roughly how many GB do you need to keep 180 days of flows in an environment averaging 500 flows a second?

??? success "Answer and explanation"
    500 × 86,400 = 43.2 million flows a day, × 32 bytes ≈ 1.38 GB a day, × 180 days ≈ **about 249 GB**. In practice the compression ratio depends on the shape of the traffic, so measure again with a day's worth from your own environment and add headroom (for growth, and for spikes during incidents).

**Question 6. (Reasoning)** The flow records show an internal PC sending about 300 MB one way to external `203.0.113.77:443` every day at 2 am, for about 40 seconds, over two weeks. The content is encrypted. Separate the observed facts, the hypotheses and the further evidence you'd need.

??? success "Answer and explanation"
    ① Observed fact: every day at the same time there was a short, large, **one-way** transfer from that PC to port 443 on that address (bytes from the PC to the outside overwhelmingly larger). ② Hypothesis: it could be a scheduled backup or sync job, or it could be exfiltration that gathers data and sends it out. ③ Further evidence: whose service the address belongs to (ASN, GeoIP from lesson 1.14, threat intelligence, the company's list of approved cloud services), the PC's scheduled tasks and the processes running at that time (endpoint records), and proxy or TLS SNI records (lesson 1.12). Don't conclude "exfiltration" from the flows alone.

**Question 7. (Limits)** Flows created outside the VPN appliance show only ESP records between a remote worker's home address and the VPN appliance. What would you need to find out which servers inside the company this person connected to?

??? success "Answer and explanation"
    Inside an ESP tunnel, even the ports and content are encrypted, so the outside flows can't tell you. You need flows created **inside the VPN appliance**, where the tunnel ends (or flows for the internal address the VPN appliance gave this user), the VPN appliance's session records (user name, internal address assigned, connection times), and the authentication logs of the servers that internal address connected to. That's why the inside of the VPN appliance is a point you must cover when designing collection.

## References { #references }

- Tools used in this environment: nfdump, nfcapd and nfpcapd 1.7.3, softflowd 1.1.0 (sampling with `-s`), scapy 2.8.0, and the Python 3 standard library. Outputs obtained on 2026-12-09.
- nfdump, [GitHub repository](https://github.com/phaag/nfdump) and the installed `nfcapd(1)` and `nfdump(1)` manual pages (`-z`, `-R`, `-s`, `%ra` in `fmt:`, the `router ip` filter).
- AWS, [Flow log records](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html) (aggregation interval, fields, `tcp-flags`, `log-status`). Checked: 2026-12-09.
- Microsoft, [Migrate to virtual network flow logs](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate) (retirement of NSG flow logs). Checked: 2026-12-09.
- Google Cloud, [VPC Flow Logs](https://docs.cloud.google.com/vpc/docs/flow-logs) (sampling, aggregation interval). Checked: 2026-12-09.
- Cisco, [IOS NetFlow Command Reference](https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/netflow/command/nf-01.html) (timeouts, as in lesson 3.1).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice pcaps, flow records and measurement script are my own, and the scenario and addresses are hypothetical.
