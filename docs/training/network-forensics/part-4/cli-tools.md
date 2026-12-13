---
title: "4.8 — Command-line tools: fast triage with editcap, ngrep, tcpflow, foremost, tcpstat and scapy"
tags:
  - training
  - network-forensics
  - cli
  - tools
---

# 4.8 — Command-line tools: fast triage with editcap, ngrep, tcpflow, foremost, tcpstat and scapy { #cli-tools }

!!! abstract "What this lesson covers"
    - Why use command-line tools: large captures, remote work over SSH, chaining with pipes, automating repetitive work
    - Four families of tool: **filter/manipulate**, **search**, **statistics**, **reassemble/extract**
    - **editcap, mergecap, capinfos** (convert formats, drop duplicates, slice by time, split)
    - **ngrep** (finding strings in clear-text protocols) and its packet-boundary limitation
    - **tcpflow** (stream reassembly, `-e http` to extract objects) and **foremost** (carving files by signature)
    - **tcpstat** (traffic statistics) with **gnuplot** to find a transfer spike, and **scapy** for a throwaway parser
    - **Dshell, tcpxtract, ntopng** covered by use and limits only (not run in this environment)
    - Lab: triage one small capture with the command line alone — find the spike, the clear-text credentials, recover the downloaded file, and tidy up the DNS (run first-hand)

!!! note "Lab environment and conventions"
    The Ethernet capture was built with Python 3.13 and scapy 2.8.0 in this working environment, and analysed with tcpflow 1.6.1, ngrep 1.47, editcap and capinfos 4.2.2, tcpstat 1.5, foremost 1.5.7 and gnuplot 6.0. **(Lab output)** was produced on the afternoon of 13 December 2026 (KST). The case is **(hypothetical)**; names, addresses and credentials are all made up. ntopng, Dshell and tcpxtract aren't present here, so they're only described.

## 1. The situation: before you open Wireshark { #situation }

**(Hypothetical case)** You're handed `case48.pcap`, a 10-second capture of what internal host `10.10.6.23` exchanged with the outside. It's large and sits on a remote server, so you want to **SSH in and work out what happened with the command line alone** first. Before opening it in a GUI (Wireshark), practise the flow of using command-line tools to **get the overall shape → narrow in on what's suspicious → pull out the evidence**. This lesson learns each tool, then ties them together in the lab. A larger follow-on intrusion capture is the subject of lesson 4.9.

## 2. Why the command line { #why-cli }

GUI tools are pleasant to look at, but the command line is far faster in these situations:

- **Large files.** Opening a multi-gigabyte capture whole in Wireshark is slow or hangs. Command-line tools process it streaming.
- **Remote.** When the evidence is on a collection server, SSH in and run them there. No screen sharing needed.
- **Chaining.** Pipe one tool's output into another to build "filter, then search, then count".
- **Automation.** Repeat the same work over hundreds of files, or wrap it in a script to make it reproducible (lesson 4.12).

Many of these tools sit on **libpcap** (the capture and filter library split out of tcpdump), so they share **BPF (Berkeley Packet Filter)** syntax (like `tcp port 21`). Sorting the tools into four families by purpose keeps things straight.

| Family | What it does | Tools in this lesson |
| --- | --- | --- |
| Filter/manipulate | Cut, change and combine captures | editcap, mergecap, capinfos |
| Search | Find strings and byte patterns in payloads | ngrep |
| Statistics | Measure volume, rate and distribution | tcpstat, (tcpdstat), tshark `-z` |
| Reassemble/extract | Rebuild streams, pull out files and objects | tcpflow, foremost, scapy |

## 3. Filter and manipulate: capinfos, editcap, mergecap { #manipulate }

**capinfos** is a capture's ID check. At a glance it gives the format, packet count, time range, average size and more.

```sh
capinfos case48.pcap
```

**(Lab output)**

```text
292 packets
cc14428abc3b05cc2c6fc3107add96dd  data/case48.pcap
File type: Wireshark/tcpdump/... - pcap
Number of packets: 292
Capture duration: 9.825405 seconds
First packet time: 2026-11-18 05:00:00.200000
Last packet time: 2026-11-18 05:00:10.025405
```

**editcap** is the Swiss army knife for reshaping captures. The common uses:

- **Convert format**: `-F pcapng` turns pcap into pcapng (or the reverse). Useful when an old tool can't read pcapng (lesson 4.3, NetworkMiner free edition).
- **Drop duplicates**: `-d` (or `-D <window>`) removes the same packet captured twice by mirroring or overlapping collection.
- **Slice by time**: `-A` (start) and `-B` (end) pull out a time window. **Note: the time is interpreted in the shell's time zone, not the capture device's** (lessons 1.11 and 3.5). When in doubt, pin it with `TZ=UTC editcap …`.
- **Others**: `-c <n>` splits into files of n packets, `-s <len>` truncates to a snap length.

```sh
editcap -F pcapng case48.pcap case48.pcapng          # pcap -> pcapng
editcap -d case48.pcap nodup.pcap                     # drop duplicates
editcap -A "2026-11-18 05:00:00" -B "2026-11-18 05:00:03" case48.pcap ftp-window.pcap
```

**(Lab output)**

```text
$ editcap -F pcapng case48.pcap case48.pcapng   # convert to pcapng
$ capinfos -t case48.pcapng
File type: Wireshark/... - pcapng

$ editcap -d case48.pcap nodup.pcap        # drop duplicate packets
292 packets seen, 0 packets skipped with duplicate window of 5 packets.

$ editcap -A "2026-11-18 05:00:00" -B "2026-11-18 05:00:03" case48.pcap ftp-window.pcap
$ capinfos -c ftp-window.pcap
Number of packets: 38
Number of packets = 38
```

- No duplicates here, so it's unchanged (this capture is clean). A real mirror-port capture can shrink noticeably.
- Slicing by time left just the 38 packets of the first 3 seconds (the FTP stretch).

**mergecap** does the reverse, **combining several captures in time order** (`mergecap -w all.pcap a.pcap b.pcap`). Use it to view several collection points as one (lesson 1.11), or to reverse a split. **reordercap** re-sorts out-of-order packets back into time order.

## 4. Search: ngrep { #ngrep }

**ngrep** (network grep) finds regular-expression or hex patterns in packet **payloads**. It's good for **quickly** picking credentials or a particular string out of clear-text protocols (HTTP, SMTP, FTP and so on). Being libpcap-based, it takes a BPF filter too.

```sh
ngrep -I case48.pcap -q -W single 'USER|PASS' 'tcp port 21'
ngrep -I case48.pcap -q -W single 'User-Agent' 'tcp port 80'
```

**(Lab output)**

```text
$ ngrep -I case48.pcap -q -W single 'USER|PASS' 'tcp port 21'
T 10.10.6.23:51010 -> 203.0.113.50:21 [AP] USER svc-backup..
T 10.10.6.23:51010 -> 203.0.113.50:21 [AP] PASS Autumn2026!archive..

$ ngrep -I case48.pcap -q -W single 'User-Agent' 'tcp port 80'
T 10.10.6.23:52222 -> 198.51.100.80:80 [AP] GET /assets/logo-update.png HTTP/1.1..Host: files.vendor-update.example..User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) InstallerAgent/3.1..Accept: */*....
```

- `-I` reads a capture file, `-q` is quiet (matches only), `-W single` prints on one line. The last argument `tcp port 21` is a BPF filter.
- The FTP control channel shows the **clear-text login** as is: user `svc-backup`, password `Autumn2026!archive`. In the output `..` is a line break (CRLF) and `[AP]` is the TCP flags (ACK+PSH).
- The HTTP request reveals the trace of a **suspicious installer** on one line too (`User-Agent: … InstallerAgent/3.1`).

!!! warning "ngrep's limit: packet boundaries"
    ngrep works **per packet**. If the string you're after spans two packets, it **won't match**. So for a long string or a large object that needs TCP reassembly, use tcpflow. ngrep is for "quickly scanning clear text for a short marker".

## 5. Reassemble: tcpflow { #tcpflow }

Unlike tcpdump, **tcpflow understands TCP sequence numbers**, so it **reassembles each flow by direction** and stores it as one file. The output isn't a new pcap but the flow's **continuous data (payload)**. Use it to rebuild an HTTP session, pull out a transferred file or malware, or reverse-engineer an undocumented protocol.

Add `-e http` and it also **identifies HTTP objects and stores them separately**.

```sh
mkdir out && cd out
tcpflow -r ../case48.pcap -e http
ls -S | head
file *HTTPBODY*
```

**(Lab output)**

```text
$ mkdir out && cd out
$ tcpflow -r ../case48.pcap -e http      # reassemble streams, extract HTTP objects
$ ls -S | head
198.051.100.080.00080-010.010.006.023.52222
198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png
report.xml
203.000.113.050.00021-010.010.006.023.51010
010.010.006.023.52222-198.051.100.080.00080
010.010.006.023.51010-203.000.113.050.00021
010.010.006.023.53000-198.051.100.080.00080
010.010.006.023.53001-198.051.100.080.00080
010.010.006.023.53002-198.051.100.080.00080

$ file *HTTPBODY*
198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png: PNG image data, 240 x 180, 8-bit/color RGB, non-interlaced
```

- Filenames take the form `source.port-destination.port`, one file per direction. The largest is the web server → host direction (`…80-…52222`).
- Thanks to `-e http`, the HTTP body was **extracted separately** as `…-HTTPBODY-001.png`, and `file` shows it's a **240×180 PNG**: exactly the file the host downloaded.

## 6. Extract: foremost { #foremost }

tcpflow pulled the object out because it understands HTTP, but when the protocol is unknown or the stream's headers are broken, you need a tool that **carves by file signature**. **foremost** finds a byte run's header and footer signatures (for example a PNG's `\x89PNG … IEND`) and recovers the file.

```sh
foremost -t png -o carved raw/198.051.100.080.00080-010.010.006.023.52222
file carved/png/*.png
```

**(Lab output)**

```text
$ foremost -t png -o carved raw/198.051.100.080.00080-010.010.006.023.52222
Num	 Name (bs=512)	       Size	 File Offset	 Comment 
0:	00000000.png 	     126 KB 	         83 	  (240 x 180)
Finish: Sun Dec 13 09:50:09 2026
1 FILES EXTRACTED

$ file carved/png/*.png
carved/png/00000000.png: PNG image data, 240 x 180, 8-bit/color RGB, non-interlaced

# the carved file equals the object tcpflow extracted:
$ md5sum carved/png/00000000.png out/*HTTPBODY*.png
449103db7a41d84edc1af8d9aa1dcde5 00000000.png
449103db7a41d84edc1af8d9aa1dcde5 198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png
```

- It found and recovered the PNG at **offset 83 bytes** in the reassembled stream (right after the HTTP headers), and its **hash matches** the object tcpflow extracted (the same file).
- **Note: foremost's quick mode `-q` only scans 512-byte block boundaries.** This PNG starts at offset 83, which isn't on a boundary, so `-q` would miss it. Use the default (full-scan) mode for carving.
- tcpflow (protocol-aware) and foremost (signature carving) **complement each other**. When you know the structure, as with HTTP or FTP, tcpflow is cleaner; when you don't, or the data is truncated, foremost is the last resort.

## 7. Statistics: tcpstat and gnuplot { #tcpstat }

**tcpstat** gives **traffic statistics** for a capture (or a live interface): packet count, average size, standard deviation, bits per second and over fifteen more. It's the network cousin of a host's `vmstat` (the similar `tcpdstat` also breaks down by protocol).

```sh
tcpstat -r case48.pcap 5                              # summary every 5 s
tcpstat -r case48.pcap -o "%R\t%n\t%N\n" 1 > rate.data   # per-second for plotting (sec, packets, bytes)
```

**(Lab output)**

```text
$ tcpstat -r case48.pcap 5           # summary every 5 s
Time:1794978003	n=232	avg=603.11	stddev=682.80	bps=223873.60
Time:1794978008	n=60	avg=50.50	stddev=21.20	bps=4848.00

$ tcpstat -r case48.pcap -o "%R\t%n\t%N\n" 1 > rate.data   # per-second for plotting
$ cat rate.data
1	38	2033
2	0	0
3	0	0
4	80	56562
5	114	81326
6	0	0
7	10	505
8	10	505
9	20	1010
10	20	1010
```

Feed the `-o` formatted output to **gnuplot** to see volume over time as a picture. A spike is a clue to data theft or a file transfer.

```sh
gnuplot <<'G'
set terminal pngcairo size 900,420; set output "case48-rate.png"
set xlabel "seconds from start"; set ylabel "packets/s"; set y2label "bytes/s"; set y2tics
plot "rate.data" using 1:2 axes x1y1 with boxes title "packets/s", \
     "rate.data" using 1:3 axes x1y2 with linespoints title "bytes/s"
G
```

**(Lab output)**

![Chart of packets per second (bars) and bytes per second (line) for case48.pcap: at 1 s the FTP control channel with 38 packets and low bytes, at 4-5 s a spike from the PNG download with 80 and 114 packets and 56 KB and 81 KB, and small background traffic at 7-10 s](../../../assets/network-forensics/case48-rate.png){ loading=lazy }

- 1 s: the FTP control channel (packets present, but few bytes).
- **4–5 s: the spike** (80 → 114 packets, 56 KB → 81 KB/s). That's the stretch where the PNG was downloaded. The statistics alone show "a big transfer happened here".
- 7–10 s: small background requests.

!!! tip "[Supplement] statistics already in the Wireshark suite"
    If tcpstat and tcpdstat are hard to install, the Wireshark suite's **tshark** gives similar statistics: for example `tshark -r case48.pcap -q -z io,stat,1` (I/O at 1-second intervals), `-z conv,tcp` (a conversation list), `-z io,phs` (the protocol hierarchy). Being already installed, it's convenient in the field.

## 8. A throwaway parser: scapy { #scapy }

When no ready-made tool fits, write a parser in a few lines of **scapy**. It's good for picking apart an undocumented C2 protocol, pulling one value out of an HTTP stream, or tidying up just the records you want from a capture. Here's one that pulls out only the **DNS answers**.

??? example "dnsparse48.py (tidy up DNS answers with scapy)"
    ```python
    #!/usr/bin/env python3
    """dnsparse48.py (lab 4.8): a few lines of scapy to pull every DNS answer out of a capture.
    This is the kind of throwaway parser you write when no ready-made tool fits.
    Usage: python3 dnsparse48.py CAPTURE   (needs scapy)"""
    import sys
    from scapy.all import PcapReader, DNS, DNSRR, IP

    for p in PcapReader(sys.argv[1]):
        if p.haslayer(DNS) and p[DNS].qr == 1 and p[DNS].ancount:       # responses with at least one answer
            who = p[IP].dst if p.haslayer(IP) else '?'
            for i in range(p[DNS].ancount):
                rr = p[DNS].an[i]
                if isinstance(rr, DNSRR):
                    name = rr.rrname.decode(errors='replace').rstrip('.')
                    print(f'{who:14} {name:38} -> {rr.rdata}')
    ```

```sh
python3 dnsparse48.py case48.pcap
```

**(Lab output)**

```text
$ python3 dnsparse48.py case48.pcap
10.10.6.23     files.vendor-update.example            -> 198.51.100.80
10.10.6.23     ftp.partner-archive.example            -> 203.0.113.50
```

- The host looked up `files.vendor-update.example` and `ftp.partner-archive.example` and got `198.51.100.80` and `203.0.113.50`. This gives the **names** behind the two external conversations seen earlier with ngrep and tcpflow.
- The point is that even with no finished tool, you can write the parser you need in 30 seconds. scapy is both an attack tool and an analysis tool.

## 9. Worth knowing: Dshell, tcpxtract, ntopng { #more-tools }

Not present here, so not run, but common in the field.

- **Dshell**: a Python-based protocol-parsing framework. `decode -d netflow` gives a NetFlow-like flow summary, `decode -d ftp --ftp_dump` pulls FTP users, passwords and downloaded files in one go, and you can bolt on incident-specific parsers.
- **tcpxtract**: like foremost, it **carves files by signature**, but built for network streams. It doesn't understand higher-layer protocols, though, so it can't recover a file intact when protocol headers are interleaved with the content, as in SMB. It suits flows where the content runs on unbroken, such as an FTP data channel. It also can't recover the original file names and saves files by number instead. These days foremost or tcpflow `-e` often replaces it.
- **ntopng**: the network cousin of `top`, it observes an interface **in real time** and shows per-host and per-flow usage in a web UI. It's often described as "real-time only, unable to read existing capture files, so suited to a tactical collection platform deployed before an incident".

!!! info "[Changed] ntopng reads pcap files too (checked: 2026-12-14)"
    Current ntopng can analyse saved pcaps. Give it a file in place of an interface when you start it (`ntopng -i capture.pcap`), or upload one through **Analyse Pcap File** on the Developer menu in the web UI (added in 2022, in all editions), and a new interface named after the file appears. Web uploads are capped at 10 MB, though, and its main job is still real-time monitoring. For deep analysis of large captures, tshark, Zeek and Arkime (lesson 4.10) are a better fit. Sources: ntop, [HowTo Use ntopng for Pcap Analysis](https://www.ntop.org/howto-use-ntopng-for-pcap-analysis/) (15 September 2022), [ntopng documentation: Pcap Analysis](https://www.ntop.org/guides/ntopng/web_gui/pcap_analysis.html).

!!! tip "[Supplement] A one-page overview with tcpflow: `-e netviz`"
    With `-e netviz`, tcpflow 1.6.1 writes a **`report.pdf`** alongside the flow files. It plots packet volume over time and the busiest source and destination addresses and ports on one page, which is handy for getting the shape of a capture you've just been handed (confirmed in this environment with the lesson 4.9 capture). `tcpflow -r capture.pcap -o outdir -e netviz`

## 10. Lab: triage with the command line alone { #lab }

### 10.1 Lab data { #lab-data }

??? note "How the lab data is made up (answers)"
    - Internal host `10.10.6.23` looks up two names, logs in to FTP (`203.0.113.50:21`) **in clear text** (`svc-backup` / `Autumn2026!archive`) and requests `quarterly-report.xlsx`, and downloads a PNG from a web server (`198.51.100.80:80`)
    - Plus a few small background HTTP requests

??? example "mk48.py (builds the lab capture; needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk48.py (lab 4.8, hypothetical case): a small Ethernet capture to practise the command-line toolkit on.
    An internal host resolves a name, logs in to an FTP server in clear text and downloads a file, and fetches
    a PNG over HTTP from another host. Flows have real TCP sequence numbers so tcpflow and Wireshark reassemble.
    Usage: python3 mk48.py OUTDIR   (needs scapy)"""
    import sys, os, struct, zlib, random
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, PcapWriter, raw

    random.seed(48)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794978000.0                                   # 2026-11-18 05:00:00 UTC = 14:00:00 KST
    HOST, GW = '10.10.6.23', '10.10.6.1'                # internal host and its gateway/resolver
    FTP = '203.0.113.50'                                # external FTP server
    WEB = '198.51.100.80'                               # external web server
    HOSTMAC, GWMAC = '52:54:00:6b:17:23', '52:54:00:00:00:01'
    pkts = []
    def push(t, p):
        p.time = t
        pkts.append(p)

    def png(w, h, rgb):
        """A tiny valid PNG so a carving tool has something real to find."""
        def chunk(typ, data):
            c = typ + data
            return struct.pack('!I', len(data)) + c + struct.pack('!I', zlib.crc32(c) & 0xffffffff)
        ihdr = struct.pack('!IIBBBBB', w, h, 8, 2, 0, 0, 0)
        rnd = random.Random(1)                           # deterministic 'photo-like' pixels that don't compress away
        raw_img = b''.join(b'\x00' + bytes(rnd.getrandbits(8) for _ in range(w * 3)) for _ in range(h))
        return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) +
                chunk(b'IDAT', zlib.compress(raw_img, 9)) + chunk(b'IEND', b''))

    class Flow:
        """A one-direction-aware TCP flow builder with correct seq/ack and a monotonic clock."""
        def __init__(self, t, cip, cport, sip, sport, cmac, smac):
            self.t = t
            self.cip, self.cport, self.sip, self.sport = cip, cport, sip, sport
            self.cmac, self.smac = cmac, smac
            self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)
            self._hs()
        def eth(self, to_server):
            return Ether(src=self.cmac if to_server else self.smac, dst=self.smac if to_server else self.cmac)
        def _emit(self, to_server, flags, payload=b''):
            self.t += random.uniform(0.0008, 0.004)
            if to_server:
                ip = IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, flags=flags,
                                                          seq=self.cseq, ack=self.sseq, window=64240)
            else:
                ip = IP(src=self.sip, dst=self.cip) / TCP(sport=self.sport, dport=self.cport, flags=flags,
                                                          seq=self.sseq, ack=self.cseq, window=64240)
            push(self.t, self.eth(to_server) / ip / payload)
            n = len(payload) + (1 if ('S' in flags or 'F' in flags) else 0)
            if to_server:
                self.cseq = (self.cseq + n) & 0xffffffff
            else:
                self.sseq = (self.sseq + n) & 0xffffffff
        def _hs(self):
            self._emit(True, 'S'); self._emit(False, 'SA'); self._emit(True, 'A')
        def send(self, to_server, payload):              # PSH,ACK + the other side's bare ACK
            self._emit(to_server, 'PA', payload)
            self._emit(not to_server, 'A')
        def close(self):
            self._emit(True, 'FA'); self._emit(False, 'FA'); self._emit(True, 'A')

    def dns(t, name, ip):
        push(t, Ether(src=HOSTMAC, dst=GWMAC) / IP(src=HOST, dst=GW) /
             UDP(sport=random.randint(40000, 60000), dport=53) / DNS(id=random.randint(1, 65535), rd=1, qd=DNSQR(qname=name)))
        push(t + 0.01, Ether(src=GWMAC, dst=HOSTMAC) / IP(src=GW, dst=HOST) /
             UDP(sport=53, dport=random.randint(40000, 60000)) /
             DNS(id=random.randint(1, 65535), qr=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=300, rdata=ip)))

    # --- DNS lookups ---
    dns(T0 + 0.2, 'files.vendor-update.example.', WEB)
    dns(T0 + 0.4, 'ftp.partner-archive.example.', FTP)

    # --- FTP control channel: clear-text login and a RETR ---
    f = Flow(T0 + 1.0, HOST, 51010, FTP, 21, HOSTMAC, GWMAC)
    for line in [(False, b'220 partner-archive FTP ready\r\n'),
                 (True,  b'USER svc-backup\r\n'), (False, b'331 Password required\r\n'),
                 (True,  b'PASS Autumn2026!archive\r\n'), (False, b'230 Login successful\r\n'),
                 (True,  b'TYPE I\r\n'), (False, b'200 Type set to I\r\n'),
                 (True,  b'SIZE quarterly-report.xlsx\r\n'), (False, b'213 20480\r\n'),
                 (True,  b'RETR quarterly-report.xlsx\r\n'), (False, b'150 Opening BINARY mode data connection\r\n'),
                 (False, b'226 Transfer complete\r\n'), (True, b'QUIT\r\n'), (False, b'221 Goodbye\r\n')]:
        f.send(line[0], line[1])
    f.close()

    # --- HTTP download of a PNG from the web host ---
    body = png(240, 180, (0, 0, 0))
    g = Flow(T0 + 4.0, HOST, 52222, WEB, 80, HOSTMAC, GWMAC)
    g.send(True, b'GET /assets/logo-update.png HTTP/1.1\r\nHost: files.vendor-update.example\r\n'
                 b'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) InstallerAgent/3.1\r\nAccept: */*\r\n\r\n')
    resp = (b'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: image/png\r\n'
            b'Content-Length: %d\r\n\r\n' % len(body)) + body
    for i in range(0, len(resp), 1400):                  # server sends the response in MSS-sized segments
        g.send(False, resp[i:i + 1400])
    g.close()

    # --- a little background HTTP so statistics aren't trivial ---
    for k in range(6):
        h = Flow(T0 + 7.0 + k * 0.6, HOST, 53000 + k, WEB, 80, HOSTMAC, GWMAC)
        h.send(True, b'GET /ping?%d HTTP/1.1\r\nHost: files.vendor-update.example\r\n\r\n' % k)
        h.send(False, b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n')
        h.close()

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/case48.pcap', linktype=1, sync=True)      # linktype 1 = Ethernet
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'packets')
    ```

```sh
cd ~/lab48                    # put mk48.py and dnsparse48.py here
python3 mk48.py data          # with a Python that has scapy
md5sum data/*.pcap
```

**(Lab output)** Running it twice produced an identical file.

```text
292 packets
cc14428abc3b05cc2c6fc3107add96dd  data/case48.pcap
```

### 10.2 The triage flow { #triage }

When you first receive evidence, narrow in in this order. Each step was already run in the sections above.

1. **ID check** — `capinfos case48.pcap` for format, packet count and time range (section 3).
2. **Overall shape** — `tcpstat` + `gnuplot` for **when the big transfer happened**. The spike at 4–5 s stands out (section 7).
3. **Quick scan** — `ngrep` to pick credentials and suspicious markers out of clear text. The FTP login and the installer User-Agent turn up (section 4).
4. **Extract evidence** — recover the file from the spike window. `tcpflow -e http` for the PNG object, or `foremost` to carve it from the stream. Their matching hashes confirmed it's the **same file** (sections 5 and 6).
5. **Tidy up** — a one-line `scapy` parser lists the DNS answers, so you can write the **external names** contacted into the report (section 8).

### 10.3 Chaining in one line { #pipes }

Chaining tools with a pipe is faster still. For example, to count the **external destination IPs and ports** that were contacted, pull them with tshark and tally them in the shell.

```sh
tshark -r data/case48.pcap -Y 'ip.src==10.10.6.23 && tcp.flags.syn==1 && tcp.flags.ack==0' \
  -T fields -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn
```

**(Lab output)**

```text
      7 198.51.100.80	80
      1 203.0.113.50	21
```

The **external destinations** the internal host first connected to are laid out at a glance. This "filter, then count" combination is the heart of command-line analysis.

## 11. Interpreting this in a real investigation { #in-practice }

- **Triage first, deep analysis later.** Use command-line tools to quickly narrow down "what happened, where and when", then hand the parts worth a closer look to Wireshark, Zeek or NetworkMiner. The larger the capture, the more this order saves time.
- **Deal with clear-text credentials at once.** The `svc-backup` account was exposed in clear text over FTP, so reset the password and review that account's access. Recommend moving clear-text FTP to FTPS or SFTP.
- **Preserve recovered files.** Hash the files pulled with tcpflow and foremost alongside the original capture. That the two tools produced the same hash supports the reliability of the recovery.
- **Reproducibility.** Keeping the exact commands as a script lets you reproduce the result and lets a colleague verify it. It matters especially when repeating over many files (lesson 4.12).

## 12. Summary { #summary }

- Command-line tools are strong at **large files, remote work, automation and chaining**. Most share **libpcap** and **BPF filters**.
- **Filter/manipulate**: capinfos (ID), editcap (convert, dedup, time-slice, split), mergecap (combine). Time-slicing is read in the **shell's time zone**, so pin it with `TZ=UTC`.
- **Search**: ngrep finds strings in clear text fast, but **can't cross packet boundaries**.
- **Reassemble/extract**: tcpflow reassembles TCP and pulls objects with `-e http`. foremost **carves by signature**, but `-q` only looks at block boundaries, so take care. The two complement each other.
- **Statistics**: tcpstat (plus tcpdstat, tshark `-z`) measure volume and rate, and gnuplot finds the **transfer spike** by eye.
- **Throwaway parser**: scapy tidies up the records you want in a few lines. Choose Dshell, tcpxtract or ntopng to suit the situation.
- The investigation flow is **ID → overall shape → quick scan → extract → tidy up**.

## Review questions { #review }

**Question 1. (Choosing a tool)** You want to recover a file downloaded over HTTP, but it was sent across several TCP packets. Can you pull the file with ngrep?

??? success "Answer and explanation"
    No. ngrep works **per packet**, so it can't reassemble data that crosses packet boundaries. Use **tcpflow** (which reassembles the TCP stream, and with `-e http` extracts objects) or **foremost** (which carves by signature). ngrep is for "quickly scanning clear text for a short marker".

**Question 2. (Time-slicing)** You pulled a specific five minutes with `editcap -A "09:00:00" -B "09:05:00"`, but the packets you expected are missing. What's the most common cause?

??? success "Answer and explanation"
    The **time zone**. editcap's `-A` and `-B` are read in the **shell's time zone**, not the capture device's. If the capture was recorded in UTC but your shell is KST, you're off by 9 hours. Pin the zone with `TZ=UTC editcap …`, or check the capture's actual times with capinfos first (lesson 3.5).

**Question 3. (Carving)** The PNG pulled by tcpflow and the PNG carved by foremost had the same hash. Why is that useful?

??? success "Answer and explanation"
    It's **cross-validation**: two **different methods** gave the same result. tcpflow understood the HTTP structure and pulled the body; foremost carved by byte signature with no knowledge of the structure. When their hashes match, the claim that "this file is the content of that transfer" is firmer. Record both methods and the hash in the report.

**Question 4. (Statistics)** Why run a **statistics tool** like tcpstat before looking at credentials or file content?

??? success "Answer and explanation"
    To **narrow down where to look**. Reading every packet from the start of a large capture is inefficient. A volume/rate graph finds the **time window of a big transfer** first, so you can look deeply at just that stretch with tcpflow and ngrep. In this lab, the spike at 4–5 s pointed to the PNG download.

**Question 5. (scapy)** Why is scapy the answer when "there's no tool that fits"?

??? success "Answer and explanation"
    Undocumented protocols or unusual extraction needs often defeat off-the-shelf tools. scapy is a Python library that handles packets as layers, so **a few lines give you a custom parser**. As here, you can tidy up just DNS answers, pick apart C2 traffic, or pull one value out of HTTP on the spot. For the same reason, attackers like it too.

**Question 6. (ntopng)** A colleague says "ntopng is real-time only, so it can't look at the pcaps we've collected". Are they right? And what about a plan to upload a 200 GB capture to ntopng's web UI for analysis?

??? success "Answer and explanation"
    That's an older description and no longer true. ntopng can read saved pcaps with `ntopng -i capture.pcap` or the web UI's **Analyse Pcap File** (section 9, [Changed]). But web uploads are capped at 10 MB, and ntopng's main job is real-time monitoring, "watching the traffic flowing now". For a 200 GB capture, first narrow the scope with flows or Zeek logs and cut out what you need, process it in bulk with tshark or Zeek (lesson 4.12), or index it with Arkime (lesson 4.10).

## References { #references }

- Tools used in the working environment: Python 3.13, scapy 2.8.0, tcpflow 1.6.1, ngrep 1.47, editcap and capinfos 4.2.2, tcpstat 1.5, foremost 1.5.7, gnuplot 6.0. Output obtained on the afternoon of 13 December 2026 (KST).
- Wireshark Documentation, [editcap](https://www.wireshark.org/docs/man-pages/editcap.html) (convert formats, drop duplicates, cut by time and count). Checked 13 December 2026.
- [tcpflow](https://github.com/simsong/tcpflow) (stream reassembly, `-e` post-processing). Checked 13 December 2026.
- [ngrep](https://github.com/jpr5/ngrep) (payload regex matching, packet-boundary limit). Checked 13 December 2026.
- [foremost](https://foremost.sourceforge.net/) (file signature carving). Checked 13 December 2026.
- [Scapy](https://scapy.net/) (Python packet manipulation and parsing). Checked 13 December 2026.
- In this series: [lesson 1.11](../part-1/network-evidence-acquisition.md) (collection points, combining), [lesson 3.5](../part-3/lab-lateral-movement.md) (time zones and editcap), and the next lessons, 4.9 (a command-line intrusion lab) and 4.10 (Arkime).

!!! note "About this page"
    A personal study note rewritten from a range of learning materials. The lab capture was generated with the scripts on this page, and the analysis output was produced first-hand in this environment. The case, names, addresses and credentials are hypothetical.
