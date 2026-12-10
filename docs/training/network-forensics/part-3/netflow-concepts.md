---
title: "3.1 — What NetFlow Is: The Structure and Versions of Flow Records (v5, v9, IPFIX)"
tags:
  - training
  - network-forensics
  - netflow
  - ipfix
---

# 3.1 — What NetFlow Is: The Structure and Versions of Flow Records (v5, v9, IPFIX) { #netflow-concepts }

!!! abstract "Scope of this lesson"
    - What a **flow** is: a one-line summary of packets that share the same characteristics
    - How flows are created and ended: the flow cache, TCP teardown, **inactive and active timeouts**
    - The parts of an export setup: the exporter, the collector and the analysis tools
    - How the formats evolved: fixed-format **v5**, template-based **v9**, the **IPFIX** standard, and other approaches such as sFlow
    - [Caution] one connection becomes several flow records: one per direction, and long connections are split again (tested directly)
    - What flows can and can't tell you, and why "source" doesn't mean "client"

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this environment (Ubuntu 24.04) on 2026-12-09. I **built** the practice pcap with Python scapy 2.8.0 (442 packets, about two hours), exported it as NetFlow v5, v9 and IPFIX with softflowd 1.1.0, captured the exports on loopback and dissected them with tshark 4.2.2. The flow listings come from converting the pcap to flows with `nfpcapd` and printing them with `nfdump`, both from nfdump 1.7.3. The whole scenario is **(Hypothetical)**, and the addresses are documentation and private ranges.

## 1. The phone bill instead of the recording { #why-flows }

**(Hypothetical)** You need to investigate something that happened two months ago. There was no full-packet capture at the time. Instead, the internet edge router has kept **NetFlow** records for 90 days. What can those records tell you?

First, why do these records exist at all? Part 1 showed how powerful full packets (pcap) are, but capturing them everywhere, all the time, is hard. A 1 Gbps link averaging just 30% utilisation piles up 1×10⁹ × 0.3 ÷ 8 × 86,400 ≈ **3.2 TB** a day. Store the content as well and you take on privacy and legal issues, and most traffic today is encrypted, so even stored content often can't be read.

That's where **flow records** come in. Think of them as **the itemised phone bill instead of the call recording**. The recording (pcap) has the whole conversation, but it's big and sensitive. The bill only has "who called whom, when, for how long, and how much". No content, but it's small, can be kept for a long time, and lets you skim a huge number of calls at a glance.

Let's flag where the analogy breaks right away, because that's the heart of this lesson.

- A phone bill has **one line** per call. Flows usually have **one line per direction**, and long-running connections get **split into several lines** (section 2.4).
- A phone bill lists every call, but depending on device settings, flows may be built from **only a sample of packets** (sampling).
- A phone company keeps its bills without gaps, but flows can be **lost in transit** on their way from the device to the collector over UDP (section 3.1).

To get a feel for how small they are, take this lesson's practice pcap. The pcap file, about two hours and 442 packets, was 103,655 bytes; the same traffic exported as NetFlow v5 was **a single UDP datagram of 600 bytes** (a 24-byte header plus 12 records × 48 bytes) (Actual output). In this small example that's roughly 170 times smaller. The real ratio varies a lot with the shape of the traffic (large file transfers versus lots of short connections).

## 2. What a flow is { #what-is-a-flow }

### 2.1 A bundle of packets with the same key { #flow-key }

A flow is **a set of packets with common characteristics that passed an observation point during a period of time**. Those "common characteristics" are called the **flow key**. In classic NetFlow the key is these seven items:

| Key | Meaning |
| --- | --- |
| Source IP, destination IP | Who to whom |
| Source port, destination port | Which programs (services). For ICMP, type and code go in place of ports |
| Protocol | TCP (6), UDP (17), ICMP (1) and so on |
| ToS (type of service) byte | Priority marking |
| Input interface | Which port on the device the packets came in on |

The first five together are often called the **5-tuple**. When a packet with an existing key arrives, the device doesn't create a new line; it bumps the numbers on the existing one. The values that accumulate on that line are:

- **Packet count and byte count.** Bytes are the sum of **whole IP packet sizes** (headers included). They're not the same as a file size (checked in section 2.3).
- **First-seen and last-seen times.** The difference is the duration.
- **TCP flags.** **All the flags seen in the flow's packets, ORed together.**
- Depending on the device: next hop, output interface, source and destination AS numbers, network masks and so on.

A question. What does it mean to "OR" the TCP flags, and what can't you tell as a result?

It means that if **any** packet in the flow had SYN, S is set; if any had ACK, A is set. So you can tell that "this flow contained SYN, ACK, PSH and FIN", but not **their order or how many** there were. It still tells you a lot. A flow with **only S set**, for example, means a connection request was sent and nothing followed: no reply, a refusal, or a deliberate half-open probe (a scan).

### 2.2 The flow cache and when a flow ends { #flow-cache }

The device keeps flows in progress in a **flow cache** in memory. When certain conditions are met, it treats a line as "finished", takes it out of the cache and **exports** it. There are usually four conditions.

1. **TCP connection teardown.** Seeing FIN or RST, it treats the flow as finished soon after.
2. **Inactive timeout.** If no packets arrive for the flow for a set time, it's ended. Protocols with no "end" signal, such as UDP and ICMP, only end this way. Cisco IOS defaults to **15 seconds**.
3. **Active timeout.** Even if packets are still arriving, once a set time has passed since the flow started, it's **cut off** and exported, and a new line starts. This avoids hours-long connections showing nothing until they finish. Cisco IOS defaults to **30 minutes**.
4. **Cache full.** When memory runs short, the oldest flows are forcibly exported.

**Figure 1. How a flow is created and exported**

```mermaid
sequenceDiagram
    participant PC as PC 10.10.6.14
    participant R as Router (flow cache)
    participant C as Collector
    PC->>R: SYN (new key → new line in cache)
    PC->>R: Data packets (same key → counters go up)
    Note over R: Active timeout reached → export what's there as one line
    R-->>C: Flow record 1 (UDP)
    PC->>R: Data packets (accumulate on a new line)
    PC->>R: FIN
    Note over R: Connection ended → export the rest as one line
    R-->>C: Flow record 2 (UDP)
```

**What to look for:** from the PC's point of view it's **one connection**, but **two records** reach the collector. The figure only shows the PC's direction; packets from the server to the PC have a different key (source and destination swapped), so they accumulate on **another line** entirely. Also keep in mind that because export is over UDP, records may never reach the collector (the dashed arrows).

### 2.3 A small example: one pcap as flows { #small-example }

The practice pcap contains four kinds of traffic from PC `10.10.6.14`: ① one DNS lookup, ② a file download over HTTP from `203.0.113.80`, ③ connection attempts to ports 445, 3389 and 22 on another PC, `10.10.7.15`, and ④ **one connection to `198.51.100.140:443` kept open for two hours** (a short exchange every minute).

Let's turn the pcap into flows with `nfpcapd`, which ships with nfdump. It's a tool that imitates, on top of a pcap, what a router does (more on it in lesson 3.3).

```bash
mkdir f_main
nfpcapd -r demo.pcap -w f_main -e 1800,120 -t 3600
nfdump -R f_main -O tstart -o long
```

- `nfpcapd -r demo.pcap`: reads the pcap file and builds flows.
- `-w f_main`: writes the resulting flow files into this folder.
- `-e 1800,120`: **active timeout 1,800 seconds (30 minutes), inactive timeout 120 seconds**. The active value matches Cisco's default.
- `-t 3600`: splits the flow files into one-hour chunks.
- `nfdump -R f_main`: reads every flow file in that folder. `-O tstart` sorts by start time, and `-o long` is an output format that includes TCP flags.

**(Actual output)** (the long connection's lines are shown separately in section 2.4)

```text
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port     Flags Tos  Packets    Bytes Flows
2026-11-02 10:00:00.000     00:00:00.000 UDP         10.10.6.14:53000 ->       10.10.0.53:53    ........   0        1       59     1
2026-11-02 10:00:00.012     00:00:00.000 UDP         10.10.0.53:53    ->       10.10.6.14:53000 ........   0        1       88     1
2026-11-02 10:00:00.050     00:00:00.085 TCP         10.10.6.14:51000 ->     203.0.113.80:80    ...AP.SF   0       24     1024     1
2026-11-02 10:00:00.070     00:00:00.085 TCP       203.0.113.80:80    ->       10.10.6.14:51000 ...A..SF   0       43    59640     1
2026-11-02 10:00:30.000     00:00:00.000 TCP         10.10.6.14:52045 ->       10.10.7.15:445   .....RS.   0        2       80     1
2026-11-02 10:00:30.000     00:00:00.000 TCP         10.10.7.15:445   ->       10.10.6.14:52045 ...A..S.   0        1       40     1
2026-11-02 10:00:30.300     00:00:00.000 TCP         10.10.6.14:52089 ->       10.10.7.15:3389  ......S.   0        1       40     1
2026-11-02 10:00:30.301     00:00:00.000 TCP         10.10.7.15:3389  ->       10.10.6.14:52089 ...A.R..   0        1       40     1
2026-11-02 10:00:30.601     00:00:00.000 TCP         10.10.6.14:52022 ->       10.10.7.15:22    ......S.   0        1       40     1
2026-11-02 10:00:30.601     00:00:00.000 TCP         10.10.7.15:22    ->       10.10.6.14:52022 ...A.R..   0        1       40     1
```

Reading the columns:

- `Flags` has eight positions, in the order **C E U A P R S F** (CWR, ECE, URG, ACK, PSH, RST, SYN, FIN). Set flags show as letters, unset ones as `.`.
- The DNS lookup is **two lines**: the query (PC → DNS server) and the answer (DNS server → PC) have different keys. It's UDP, so the flags column is empty.
- The HTTP download is two lines as well. The server → PC line is big: **43 packets, 59,640 bytes**. The body actually sent was 1,448 bytes × 40 = 57,920 bytes, but the byte count includes the 40 bytes of IP and TCP headers on every packet, so it's larger (40 × 1,488 + 3 × 40 for the SYN/ACK, FIN and ACK = 59,640).

Now look at the six lines for ③, the connection attempts. Can you guess the state of each port from the flags alone?

- **445:** the PC's side is `.....RS.` (SYN, RST), the other side `...A..S.` (SYN+ACK). The target **replied with SYN/ACK, so the port was open**, and the PC tore the connection down with RST instead of completing it.
- **3389 and 22:** the PC's side is `......S.` (SYN only), the other side `...A.R..` (RST+ACK). **The ports were closed**, so the attempts were refused.

**Interpretation:** ① Observed fact: over 0.6 seconds from 10:00:30, `10.10.6.14` tried to connect to three ports on `10.10.7.15`; only 445 answered with SYN/ACK, and the PC didn't complete that connection. ② Hypothesis: this may be a **port check (scan)** of another PC's remote-access services from inside the network. ③ Conclusion that needs more evidence: it could also be a legitimate management tool or a security check. You'd need to know which process on that PC made the connections (endpoint records, lesson 2.14 step 8), whether the same pattern appears against other targets, and whether a real session followed on 445 (lesson 3.5). Getting this far from flags alone, without any packet content, is the power of flows.

### 2.4 Adding a condition: long connections become several lines { #long-flows }

How was ④, the two-hour connection, recorded? Picking out just its lines from the same data:

```bash
nfdump -R f_main -O tstart -o long 'port 51010'
```

- The final argument `'port 51010'` is an nfdump filter. It keeps only flows whose source or destination port is 51010 (the syntax is similar to BPF; see lesson 3.3).

**(Actual output)** (header and summary lines omitted)

```text
2026-11-02 10:01:00.000     00:31:00.000 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP.S.   0       63     4659     1
2026-11-02 10:01:00.030     00:30:00.000 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP.S.   0       31     2830     1
2026-11-02 10:32:00.030     00:30:00.000 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP...   0       31     2883     1
2026-11-02 10:32:00.031     00:30:59.969 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP...   0       62     4619     1
2026-11-02 11:03:00.030     00:30:00.000 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP...   0       31     2883     1
2026-11-02 11:03:00.031     00:30:59.969 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP...   0       62     4619     1
2026-11-02 11:34:00.030     00:27:01.000 TCP     198.51.100.140:443   ->       10.10.6.14:51010 ...AP..F   0       29     2644     1
2026-11-02 11:34:00.031     00:27:01.000 TCP         10.10.6.14:51010 ->   198.51.100.140:443   ...AP..F   0       57     4143     1
```

**One** TCP connection, **eight** flow lines. Not two per direction: because of the active timeout (30 minutes), each direction was split into **four lines**. Notice that only the first lines carry S and only the last lines carry F. Look at just a middle line and you have "a slice of a connection whose start and end you can't see". You can also see that the slices aren't exactly 30:00 long but vary (31:00, 30:59.969, 27:01), because **when the timeout gets checked** differs between implementations. Don't read too much into the boundary times.

Change the timeouts and the number of lines changes too. I converted the same pcap with two settings and counted:

| `-e` active,inactive (seconds) | PC → server lines | Server → PC lines |
| --- | --- | --- |
| 1800,120 | 4 | 4 |
| 300,60 (`nfpcapd` default) | 21 | 21 |

**(Actual output)**

This leads to an important conclusion: **the number of flow lines isn't the number of connections.** A report saying "this PC connected to that server 42 times" may really be one connection counted as 21 five-minute slices in each of two directions. To talk about connections, regroup slices with the same 5-tuple (nfdump's `-a` aggregation, lesson 3.3) and check for S on the first slice and F on the last. And an investigation report should state **the device's timeout settings**, so others can interpret the line counts.

## 3. Export: from device to collector { #export }

### 3.1 The components, and UDP's weakness { #components }

Flow-based monitoring has three parts.

- **Exporter:** the device that builds and sends flows. A router, switch or firewall, or a dedicated sensor (including software) that receives packets and builds flows from them.
- **Collector:** receives and stores the records. In Part 3 this is `nfcapd`'s job.
- **Analysis tools:** search, aggregate and chart the stored records. Tools such as `nfdump` and the Elastic Stack (lesson 3.4).

Most export is done over **UDP**. Ports 2055, 9995 and 9996 are common by convention, and 4739 is assigned to IPFIX. UDP has no retransmission, so records sent while the network is busy or the collector is down **simply vanish**. How do you know if that happened?

Through the header's **sequence number**. In v5 it holds "the total number of flows sent before this packet". In this lab I read the pcap with softflowd, exported it as v5, and captured the export packets on loopback with tshark.

```bash
tshark -i lo -f 'udp port 2055' -w export_v5b.pcap -a duration:6 &
softflowd -r demo.pcap -n 127.0.0.1:2055 -v 5 -a -d
tshark -r export_v5b.pcap -d udp.port==2055,cflow -T fields -e cflow.sequence -e cflow.count
```

- First line: captures only UDP port 2055 on loopback for six seconds and saves it to a file (run in the background with `&`).
- `softflowd -r demo.pcap`: reads the pcap, builds flows and sends them to the destination given by `-n` as `-v 5` (NetFlow v5). `-a` tells it to use the times inside the pcap, and `-d` runs it in the foreground instead of as a daemon.
- In the third line, `-d udp.port==2055,cflow` tells tshark to dissect UDP port 2055 as NetFlow (the `cflow` dissector). You need this when the port isn't one tshark recognises by convention.
- `-e cflow.sequence -e cflow.count`: the header's sequence number and the number of records in the packet.

**(Actual output)**

```text
0	12
```

One packet with sequence number 0 and 12 records. If this device sent another packet, its sequence number would have to be 0 + 12 = **12**. If the next packet that arrives says 42, then 30 flows **were lost on the way**. Collectors keep statistics on gaps like this, so get into the habit of checking them before you start an investigation. They separate "no traffic in this period" from "we lost the records for this period".

**[Caution] What the sequence number counts depends on the format.** The calculation above is for **v5**. The v5 sequence number counts the **flows** sent so far, but the v9 sequence number counts the **export packets** sent by that device (strictly, by the export unit identified by its Source ID) (RFC 3954). So in v9 the next packet's number should go up by 1, and you can't tell how many records were in a missing packet. IPFIX goes back to counting **data records** (RFC 7011). When you read a collector's "sequence failure" statistics, or work it out yourself, check which format the number comes from first.

### 3.2 v5: a fixed 48 bytes { #v5 }

**v5** is the most widespread of the older formats. Every record has **the same fields, the same sizes**: a 24-byte header followed by 1 to 30 records of 48 bytes each. Dissecting this lab's export packet with tshark:

```bash
tshark -r export_v5b.pcap -d udp.port==2055,cflow -V
```

- `-V`: shows every field of the packet in detail.

**(Actual output)** (header and the long connection's record only, trimmed)

```text
Cisco NetFlow/IPFIX
    Version: 5
    Count: 12
    SysUptime: 7261.031000000 seconds
    Timestamp: Nov  2, 2026 12:01:01.031000000 UTC
    FlowSequence: 0
    pdu 11/12
        SrcAddr: 10.10.6.14
        DstAddr: 198.51.100.140
        Packets: 244
        Octets: 18040
        [Duration: 7201.031000000 seconds]
            StartTime: 60.000000000 seconds
            EndTime: 7261.031000000 seconds
        SrcPort: 51010
        DstPort: 443
        TCP Flags: 0x1b
        Protocol: TCP (6)
```

softflowd sent this two-hour connection as **a single line** (244 packets). Its default maximum flow lifetime (`maxlife`) is a week (604,800 seconds), so the active timeout never kicked in. With `nfpcapd` in section 2.4 (30-minute active timeout), the same connection was four lines. It's another reminder that **the same traffic produces differently shaped records depending on the exporter and its settings**. `TCP Flags: 0x1b` is FIN (0x01) + SYN (0x02) + PSH (0x08) + ACK (0x10), ORed together.

A question: what does a `StartTime` of 60 seconds mean? It's just a number of seconds, not a date.

In v5, start and end times are measured against **how long the device has been up (SysUptime)**. The collector works out the real time from the header. When the header's `Timestamp` (by the device's clock) was 12:01:01.031, the device's uptime was 7,261.031 seconds, so the moment its uptime was 60 seconds was 12:01:01.031 − (7,261.031 − 60) seconds = **10:01:00**. That matches when the connection started in the pcap.

This way of calculating means two things need care. First, **if the device's clock is wrong, every flow time is wrong with it.** Real devices should sync with NTP, and during an investigation you should verify flow times against an event whose time you know (for example, a deliberate test connection). Second, **three different times** are tangled up in every flow: when the flow happened, when the device exported it (the header), and when the collector received and stored it. Running softflowd without `-a` shows the difference nicely. The export packet's header time was **the moment of export (12-09 14:17)**, but when I received that packet with the collector `nfcapd`, the flow time it calculated from the uptime difference was **11-02 10:00:59.999**, matching the pcap (the 1 ms difference comes from unit conversion), and the file nfcapd saved was named after the time it received the data, `nfcapd.202612091424` (Actual output). When you look at export packets in a pcap, don't mistake the header time for the flow time, and don't assume the time in a file name is the flow time either (more on this in lesson 3.3).

v5's limits are clear too. Because the fields are fixed, it **can't carry IPv6 addresses**, AS numbers are only 16 bits, and there's no room for new information (such as VLANs or application names).

There is one field in the v5 header you should always look at, though. In the last two bytes (`sampling_interval`), the first 2 bits are the **sampling mode** and the remaining 14 bits are the **sampling interval**. If this value isn't 0, the device built its records from only some of the packets, not all of them. Sampled records have estimated byte and packet counts and can miss short connections entirely, so they don't suit an investigation that has to account for individual events (lesson 3.2, section 3.1). Check whether the records you received are sampled, from this field or from the device configuration, before anything else.

### 3.3 v9: templates { #v9 }

**v9** solved this with **templates**. The device first sends a **template** saying "the records I'm about to send contain these fields, in this order and of these sizes", and from then on sends **data records** containing only the numbers, tagged with the template number. Sets carrying templates have FlowSet ID 0; a data set's FlowSet ID is its template number (256 or above).

```bash
softflowd -r demo.pcap -n 127.0.0.1:2055 -v 9 -t maxlife=1800 -d
tshark -r export_v9.pcap -d udp.port==2055,cflow -V | less
```

- `-v 9`: sends NetFlow v9. `-t maxlife=1800` lowers the maximum flow lifetime to 30 minutes; in this run it led softflowd to send the export **in two packets**, which made the "collector that missed the template" experiment below possible. (In pcap-reading mode, the two-hour connection wasn't actually split.)
- The export packets were captured with tshark the same way as in section 3.1.

**(Actual output)** (template 1024 from the first packet, beginning)

```text
    FlowSet 1 [id=0] (Data Template): 1024
        FlowSet Id: Data Template (V9) (0)
        Template (Id = 1024, Count = 16)
            Field (1/16): IP_SRC_ADDR
                Type: IP_SRC_ADDR (8)
                Length: 4
            Field (2/16): IP_DST_ADDR
                Type: IP_DST_ADDR (12)
                Length: 4
            Field (3/16): FIRST_SWITCHED
                Type: FIRST_SWITCHED (22)
                Length: 4
```

The start of the first packet held template 1024 (16 fields, including ports, so apparently for TCP and UDP) and template 1025 (14 fields, with an ICMP type field instead of ports); the second packet held 10 data records following template 1024.

It's like **sending a table's header row (the column names) first, then only rows of numbers**. So what happens to someone who missed the header row? To imitate a collector that started late and missed the first packet (the templates), I kept only the second packet and dissected it.

```bash
editcap -r export_v9.pcap v9_late.pcap 2
tshark -r v9_late.pcap -d udp.port==2055,cflow -V
```

- `editcap -r input output 2`: **keeps** only packet 2 (`-r` means "keep only the ones listed").

**(Actual output)** (trimmed)

```text
    FlowSet 1 [id=1024]
        FlowSet Id: (Data) (1024)
        FlowSet Length: 424
        Data (420 bytes), no template found
            [Expert Info (Warning/Malformed): Data (420 bytes), no template found]
```

There are 420 bytes of data, but **with no template, nothing can be decoded.** It's rows of numbers without the column names. Where the analogy breaks: when sending over UDP, devices **resend templates periodically**, so if you wait you'll eventually be able to decode. But whether a collector throws away the data it received in the meantime or keeps it and decodes it later **depends on the implementation**. That's why records right after a collector is started or restarted may be missing.

The v9 header is similar to v5, but its time is in whole seconds only, and instead of the engine fields it has a **Source ID** (4 bytes) that identifies the export unit. Several engines in one device can each have their own templates and sequence numbers, so a collector treats "address + Source ID" as one source. Cisco defined v9 and published it in 2004 as RFC 3954 (an informational document).

### 3.4 IPFIX: v9 made a standard { #ipfix }

**IPFIX (IP Flow Information Export)** is the IETF **standard** built on v9. The header's version field is **10**, so it's sometimes called "NetFlow v10". Here's this lab's IPFIX export:

**(Actual output)** (trimmed)

```text
Cisco NetFlow/IPFIX
    Version: 10
    Length: 872
    Timestamp: Nov  2, 2026 12:01:01.000000000 UTC
        ExportTime: 1793620861
    Observation Domain Id: 0
    Set 1 [id=2] (Data Template): 1024
        FlowSet Id: Data Template (V10 [IPFIX]) (2)
        Template (Id = 1024, Count = 16)
            Field (1/16): IP_SRC_ADDR
                0... .... .... .... = Pen provided: No
                .000 0000 0000 1000 = Type: IP_SRC_ADDR (8)
                Length: 4
```

What's changed compared with v9:

- **Template sets are numbered 2** (options templates are 3). In v9 they were 0.
- Field types are called **Information Elements**, and their numbers and names live in a **public registry** maintained by IANA: 8 is `sourceIPv4Address`, 12 is `destinationIPv4Address`, 1 is `octetDeltaCount` (the byte count), and so on. tshark shows the v9 names with the same numbers (`IP_SRC_ADDR`), but the meaning is the same.
- The `Pen provided` bit: when it's set, the field is an **enterprise-specific Information Element**, meaning a vendor can add fields of its own (application names, for instance). Tools that don't know that vendor's definitions can't decode those fields.
- Variable-length fields (such as strings) are allowed, and transport is defined over **TCP and SCTP** as well as UDP. The assigned port is 4739.
- Information Elements such as `flowEndReason` (136) can carry **why a record ended**. In this IPFIX export, the 10 TCP flows were "end of flow detected (3)" and the two DNS lines were "idle timeout (1)" (Actual output). The end conditions from section 2.2 end up in the records themselves.

The default is still **one line per direction**, as in v5 and v9, but a **bidirectional flow (biflow)** method that puts both directions in one record is defined in a separate document (RFC 5103). What "one line" means depends on which method the device used, so check that first when you receive records.

### 3.5 Other formats { #other-formats }

- **sFlow:** keeps no flow cache; it **samples packets and sends their first part (headers)** plus interface counters. It's common on switches. Being a sample, it doesn't show "every connection". nfdump also includes an sFlow collector (`sfcapd`).
- **Vendor names:** J-Flow, NetStream, AppFlow and others are mostly the same formats as v5, v9 or IPFIX under a different name, or extensions of them.
- **Cloud flow logs:** you can't reach the routers in a cloud virtual network, but the platform provides its own flow logs instead (lesson 3.2).
- **Zeek's conn.log** ([lesson 2.8](../part-2/zeek.md)): a **per-connection** record built by looking at the packets directly, so both directions are on one line, and it includes connection state and history, making it more detailed than flows. But it only exists where Zeek can see the packets.

## 4. What flows can and can't do { #can-and-cannot }

**What they can do**

- Show who talked to whom, when, for how long and how much. This works unchanged on encrypted traffic (lesson 1.12, section 3.3).
- Find scans (the S-only lines in section 2.3), periodic beacons ([Beaconing and C2](../../../network/beaconing-c2.md)), unusually large transfers, and movement between internal PCs (lesson 3.5).
- **Narrow down** where and when to pull full packets. Before trawling through terabytes of pcap, find the time and the counterpart in the flows first.

**What they can't do**

- **Content.** You don't know which files or commands were exchanged.
- **Who (person or process).** Only addresses. Which PC and user had that address at that time has to come from DHCP, logon records and endpoint records.
- **Completeness**, if sampling is on. A short connection can be missed entirely.
- Flows built outside a NAT device don't know the inside addresses (lesson 1.12, section 2).

One last misconception needs flagging. A flow's "source (Src)" is just **the side that sent the packets in that direction**. It doesn't mean the client. In the HTTP download in section 2.3, the source of the 59,640-byte line was the **server**, `203.0.113.80`. Which side started the connection is judged by ① the side whose line has S but no A (the first SYN), ② the port numbers (the well-known port is usually the server), and ③ which side was first seen earlier. And whether something was "uploaded or downloaded" is decided by **comparing the bytes in the two directions**: much more from PC → server is an upload, the opposite is a download.

## 5. Interpreting flows in real investigations { #in-practice }

When you receive flow records, check the following before analysis and record them in your report.

1. **Where the records were made.** Which device and interface, and whether it sits inside or outside NAT.
2. **Format and method.** v5, v9 or IPFIX; unidirectional or bidirectional; and the **sampling rate**.
3. **Timeout settings.** The active and inactive timeouts. You need them to interpret line counts.
4. **Clocks.** Whether the device was synced with NTP, and whether you can verify times against a known event.
5. **Missing periods.** The collector's sequence-error statistics, and any periods when the collector was down.

Then split the interpretation. ① Observed fact goes as far as "according to this device's records, this much passed between these addresses at this time". ② Build hypotheses from ports, flags, byte ratios and repeating patterns, and ③ fill in the rest of the conclusion (who and what) from endpoint records or full packets for that time window.

## 6. 2026 updates { #updates-2026 }

- **[Supplement] IPFIX is an Internet Standard** (checked: 2026-12-09). The IPFIX protocol specification, RFC 7011 (2013), is an Internet Standard (STD 77) and replaced the earlier specification, RFC 5101. Information Element numbers and names continue to be maintained in the IANA registry. [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011), [IANA IPFIX registry](https://www.iana.org/assignments/ipfix/ipfix.xhtml).
- **[Changed] The TCP flags Information Element's description has changed** (checked: 2026-12-09). RFC 9565 (March 2024), which replaces the earlier update RFC 7125, strips stale flag information from the description of `tcpControlBits` (6) in the IPFIX registry and makes IANA's "TCP Header Flags" registry the reference for what the bits mean. Tools may display some bits (especially long-deprecated ones) differently, so when in doubt check the flag value in hex as well. [RFC 9565](https://www.rfc-editor.org/rfc/rfc9565.html).
- **[Changed] The latest nfdump is 1.7.10** (checked: 2026-12-09). 1.7.9 and 1.7.10 came out in September 2026, and the next major line, 1.8 ("Colibri"), is in development. This lesson used 1.7.3 from the Ubuntu 24.04 package. The commands in Part 3 use 1.7-series syntax. [nfdump releases](https://github.com/phaag/nfdump/releases).
- **[Supplement] Cisco IOS default timeouts** (checked: 2026-12-09). For classic NetFlow, `ip flow-cache timeout` defaults to 30 minutes active and 15 seconds inactive. Devices and platforms differ, so get the actual configuration and check. [Cisco IOS NetFlow Command Reference](https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/netflow/command/nf-01.html).

## 7. Summary { #summary }

- A flow is a one-line summary of packets with the same key (the 5-tuple and so on). It has no content, but it has addresses, ports, protocol, times, packet and byte counts, and the ORed TCP flags.
- Flows end and are exported on TCP teardown, inactive timeout, active timeout or cache pressure. So **one connection can become several lines**, and the line count isn't the connection count.
- Export is usually over UDP and can be lost. Use sequence numbers to check for missing records.
- v5 is a fixed format (IPv4 only), v9 is template-based, and IPFIX is the standard built on v9 (version 10). Miss the template and you can't decode the data.
- A flow's source isn't the client; it's the sender in that direction. Work out which side started the connection from SYN, ports and times.

## Review questions { #review }

**Question 1. (Concept)** A flow has flags `......S.` and one packet. There's no flow with the same 5-tuple in the opposite direction. What can you tell, and what can't you?

??? success "Answer and explanation"
    You can tell that a single connection request (SYN) was sent and that no reply was visible at this observation point. The target may have been down, a firewall may have silently dropped it, or the reply may have come back by another route (asymmetric routing). If sampling is on, the reply may also have been left out of the sample. So don't state "the target didn't respond"; write "no response was visible in this device's records". If many lines like this appear from the same source to many targets and ports in a short time, you can form a scanning hypothesis.

**Question 2. (Calculation)** On a router with a 30-minute active timeout, a single TCP connection lasts five hours. If it's recorded as unidirectional flows, roughly how many lines will there be? How many of them will have the S flag?

??? success "Answer and explanation"
    Five hours ÷ 30 minutes = about 10 lines per direction, so **about 20 lines** for both directions (it can be off by one or two depending on when the timeout is checked, as in section 2.4). The S flag appears **only on the first line in each direction**, where the connection-opening packet falls, so two lines; F likewise appears only on the last lines. The middle lines are slices with no visible start or end, so don't count each of them as a "connection".

**Question 3. (Interpretation)** A colleague reports that "PC A uploaded 3 GB to an external server". The evidence is one flow line with the server as source, PC A as destination and 3 GB. What's wrong?

??? success "Answer and explanation"
    A flow's source is **the side that sent the packets in that direction**. The 3 GB on a line whose source is the server and whose destination is PC A is **what the server sent to PC A**, i.e. a download. To check for an upload, look at the bytes on the PC A → server line and compare the two directions. And check who started the connection from the first line with SYN and from the ports.

**Question 4. (Condition)** The collector was restarted at 3 pm yesterday. For ten minutes afterwards there are almost no records from the v9 devices. What could the cause be, and what would you check?

??? success "Answer and explanation"
    v9 and IPFIX (over UDP) need the template before data can be decoded. A freshly restarted collector doesn't know the templates, so it may have been unable to decode, and discarded, data received until the devices resent their templates. Check the devices' template resend interval settings, "no template" warnings in the collector's logs, and the sequence statistics for that period. In the report, state that "those ten minutes of records are incomplete".

**Question 5. (Time)** A v5 header has `unix_secs` of 2026-11-02 12:00:00 UTC and a `SysUptime` of 100,000 seconds, and a record's `First` is 93,400 seconds. When did the flow start? And if the device's clock was five minutes fast?

??? success "Answer and explanation"
    100,000 − 93,400 = 6,600 seconds = 1 hour 50 minutes earlier, so **10:10:00 UTC**. If the device's clock was five minutes fast, the header's 12:00:00 was really 11:55:00, so the real start was **10:05:00 UTC**. The collector trusts the device's clock in its calculation, so any error in that clock carries over to every flow.

**Question 6. (Format)** You receive IPFIX records in which some fields show only as numbers, with no name, in your tool, and `Pen provided: Yes`. What does that mean, and what would you do?

??? success "Answer and explanation"
    The field is an **enterprise-specific Information Element**. It's defined by the device vendor, not in the standard registry, so a tool that doesn't know the definition can't know its name or format. Find the definition for that vendor's number (PEN) and element number in the vendor's documentation and register it with your tool, or use a collector or analysis tool that knows it. Don't interpret the value and put it in a report until you've confirmed the definition.

**Question 7. (Comparison)** For the same period you have both the edge router's NetFlow and an internal sensor's Zeek conn.log. Their connection counts are very different. Give three possible reasons.

??? success "Answer and explanation"
    ① Flows are one line per direction and are split by the active timeout, whereas conn.log has one line per connection. ② If the router was sampling, short connections are missing from the flows. ③ The two devices see different slices of traffic: the router only sees what crosses the edge, the sensor only its own segment. Either side of NAT, the addresses differ as well. UDP export loss and differing clocks can also contribute. To compare them, aggregate the flows by 5-tuple to line up starts and ends first.

## References { #references }

- Tools used in this environment: scapy 2.8.0 (building the practice pcap), softflowd 1.1.0 (v5, v9 and IPFIX export), tshark, editcap and capinfos 4.2.2, nfdump and nfpcapd 1.7.3. Outputs obtained on 2026-12-09.
- IETF, [RFC 3954: Cisco Systems NetFlow Services Export Version 9](https://www.rfc-editor.org/rfc/rfc3954) (2004, informational).
- IETF, [RFC 7011: IPFIX Protocol Specification](https://www.rfc-editor.org/rfc/rfc7011) (STD 77), [RFC 7012: Information Model for IPFIX](https://www.rfc-editor.org/rfc/rfc7012), [RFC 5103: Bidirectional Flow Export](https://www.rfc-editor.org/rfc/rfc5103), [RFC 9565: An Update to the tcpControlBits IPFIX Information Element](https://www.rfc-editor.org/rfc/rfc9565.html). Checked: 2026-12-09.
- IANA, [IP Flow Information Export (IPFIX) Entities registry](https://www.iana.org/assignments/ipfix/ipfix.xhtml) (Information Element numbers and names, `flowEndReason` values). Checked: 2026-12-09.
- Cisco, [NetFlow Export Datagram Format (v5 header and records)](https://www.cisco.com/en/US/docs/net_mgmt/netflow_collection_engine/3.6/user/guide/format.html), [IOS NetFlow Command Reference (`ip flow-cache timeout`)](https://www3-realm.cisco.com/en/US/docs/ios-xml/ios/netflow/command/nf-01.html). Checked: 2026-12-09.
- nfdump, [GitHub repository and releases](https://github.com/phaag/nfdump/releases). Checked: 2026-12-09.

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice pcap and flow exports are my own, and the scenario and addresses are hypothetical.
