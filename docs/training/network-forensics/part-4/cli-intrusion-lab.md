---
title: "Lesson 4.9 — Lab: analysing an intrusion with command-line tools only (recon, scanning, FTP theft, encrypted exfil)"
tags:
  - training
  - network-forensics
  - cli
  - lab
---

# Lesson 4.9 — Lab: analysing an intrusion with command-line tools only { #cli-intrusion-lab }

!!! abstract "What this lesson covers"
    - A hands-on lab that puts the command-line tools from Lesson 4.8 to work on **one intrusion capture**
    - Reading the traces stage by stage: **recon (DNS + ICMP) → port scan → FTP login attempts and file theft → DELETE attempt → exfil over SMTP (STARTTLS)**
    - The command-line triage flow: identify the capture → spot the scan → pull out credentials and commands → recover and verify the stolen file → note the limits of encrypted exfil → build a timeline
    - You run every step yourself and verify the recovered file by hash
    - [Note] Once exfil goes encrypted with STARTTLS you **can't see the contents, only the circumstantial evidence**

!!! note "Lab environment and notation"
    I built the Ethernet capture with Python 3.13 and scapy 2.8.0 in this working environment, and did the analysis with tshark/capinfos/editcap 4.2.2, ngrep 1.47, tcpflow 1.6.1, foremost 1.5.7 and unzip. The **(Lab output)** was captured on the afternoon of 2026-12-13 (KST). The case is **(hypothetical)**, and every name, address and credential is invented. It builds on the tools from Lesson 4.8, so it's worth reading that one first.

## 1. The situation: a trace from outside { #situation }

**(Hypothetical case)** A sensor in front of the company's public-facing server `files.acme-logistics.example` (`203.0.113.60`) flagged some odd traffic. You're handed a nine-second capture, `case49.pcap`, stored on the collector, and you need to work out what the attacker did — **from the command line only, no GUI**. We take the triage flow from Lesson 4.8 (identify → overall shape → quick skim → extract → write up) and apply it to **one real intrusion**.

## 2. The lab data { #lab-data }

??? note "What's in the lab data (the answer)"
    - Attacker `192.0.2.90`, target server `203.0.113.60`, external mail relay `198.51.100.70`
    - **Recon**: a DNS lookup of the target's name, then three ICMP pings
    - **Scan**: a TCP SYN scan across 14 ports. The open ones are 21, 22 and 443
    - **FTP**: failed logins as `anonymous` and `opsbackup` (wrong password), then success as `opsbackup` / `Winter2026#svc`. The attacker pulls down `payroll-2026Q4.zip` over a PASV data channel, then tries DELETE but is refused (550)
    - **Exfil**: a connection to the mail relay over SMTP that goes encrypted after `STARTTLS`. The byte count over TCP/25 is close to the size of the ZIP

??? example "mk49.py (builds the lab capture, needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk49.py (lab 4.9, hypothetical case): a multi-stage intrusion against a company-facing server, to be
    analysed with the command-line toolkit from lesson 4.8. Stages: recon (DNS + ICMP), a TCP SYN scan,
    an FTP session (failed and successful logins, an archive download, a delete attempt), and an SMTP
    session that goes encrypted with STARTTLS. The FTP data channel carries a real ZIP so it can be carved.
    Usage: python3 mk49.py OUTDIR   (needs scapy)"""
    import sys, os, struct, zipfile, io, random
    from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, PcapWriter

    random.seed(49)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794981600.0                                   # 2026-11-18 06:00:00 UTC = 15:00:00 KST
    ATT = '192.0.2.90'                                  # the attacker
    TGT = '203.0.113.60'                                # the company-facing server ('files.acme-logistics.example')
    MX = '198.51.100.70'                                # an external mail server the attacker exfiltrates through
    RES = '192.0.2.1'                                   # the attacker's resolver
    AMAC, GMAC = '52:54:00:9a:00:90', '52:54:00:00:00:fe'
    pkts = []
    def push(t, p):
        p.time = t; pkts.append(p)

    def zip_archive():
        """A real ZIP so a carving tool finds a valid file. Deterministic: fixed member contents and dates."""
        buf = io.BytesIO()
        rows = 'employee_id,name,iban,net_pay\n' + '\n'.join(
            f'E{1000+i},Staff Member {i},DE{random.Random(i).randint(10**18,10**19-1)},{random.Random(i).randint(2500,8200)}'
            for i in range(400))
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            zi = zipfile.ZipInfo('payroll-2026Q4.csv', (2026, 11, 18, 14, 0, 0))
            z.writestr(zi, rows)
            zi2 = zipfile.ZipInfo('README.txt', (2026, 11, 18, 14, 0, 0))
            z.writestr(zi2, 'Confidential - ACME Logistics payroll export Q4 2026\n')
        return buf.getvalue()

    class Flow:
        def __init__(self, t, cip, cport, sip, sport):
            self.t, self.cip, self.cport, self.sip, self.sport = t, cip, cport, sip, sport
            self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)
            self._emit(True, 'S'); self._emit(False, 'SA'); self._emit(True, 'A')
        def _emit(self, to_srv, flags, payload=b''):
            self.t += random.uniform(0.0006, 0.003)
            src, dst, sp, dp, seq, ack = ((self.cip, self.sip, self.cport, self.sport, self.cseq, self.sseq)
                                          if to_srv else (self.sip, self.cip, self.sport, self.cport, self.sseq, self.cseq))
            e = Ether(src=AMAC, dst=GMAC) if src == self.cip and self.cip == ATT else Ether(src=GMAC, dst=AMAC)
            push(self.t, e / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=64240) / payload)
            n = len(payload) + (1 if ('S' in flags or 'F' in flags) else 0)
            if to_srv: self.cseq = (self.cseq + n) & 0xffffffff
            else: self.sseq = (self.sseq + n) & 0xffffffff
        def send(self, to_srv, payload):
            self._emit(to_srv, 'PA', payload); self._emit(not to_srv, 'A')
        def close(self):
            self._emit(True, 'FA'); self._emit(False, 'FA'); self._emit(True, 'A')

    # ---------- stage 1: recon ----------
    t = T0 + 0.5
    push(t, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=RES) / UDP(sport=51234, dport=53) /
         DNS(id=0x1a2b, rd=1, qd=DNSQR(qname='files.acme-logistics.example')))
    push(t + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=RES, dst=ATT) / UDP(sport=53, dport=51234) /
         DNS(id=0x1a2b, qr=1, rd=1, ra=1, qd=DNSQR(qname='files.acme-logistics.example'),
             an=DNSRR(rrname='files.acme-logistics.example', ttl=300, rdata=TGT)))
    for i in range(3):                                   # ICMP ping sweep of the one host
        push(T0 + 1.0 + i * 0.5, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / ICMP(type=8, id=0x2200, seq=i) / (b'reconping' * 2))
        push(T0 + 1.0 + i * 0.5 + 0.03, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / ICMP(type=0, id=0x2200, seq=i) / (b'reconping' * 2))

    # ---------- stage 2: a TCP SYN scan ----------
    OPEN = {21, 22, 443}
    ports = [21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080, 8443]
    sseq = random.randint(1, 2**31)
    for k, p in enumerate(sorted(ports)):
        ts = T0 + 3.0 + k * 0.05
        push(ts, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / TCP(sport=44000 + k, dport=p, flags='S', seq=sseq + k, window=1024))
        if p in OPEN:
            push(ts + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / TCP(sport=p, dport=44000 + k, flags='SA', seq=random.randint(1, 2**31), ack=sseq + k + 1, window=29200))
            push(ts + 0.03, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / TCP(sport=44000 + k, dport=p, flags='R', seq=sseq + k + 1))
        else:
            push(ts + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / TCP(sport=p, dport=44000 + k, flags='RA', seq=0, ack=sseq + k + 1, window=0))

    # ---------- stage 3: FTP ----------
    f = Flow(T0 + 8.0, ATT, 40510, TGT, 21)
    dialogue = [(False, b'220 files.acme-logistics FTP (vsftpd)\r\n'),
                (True, b'USER anonymous\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS guest@example.com\r\n'), (False, b'530 Login incorrect.\r\n'),
                (True, b'USER opsbackup\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS Summer2026!\r\n'), (False, b'530 Login incorrect.\r\n'),
                (True, b'USER opsbackup\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS Winter2026#svc\r\n'), (False, b'230 Login successful.\r\n'),
                (True, b'TYPE I\r\n'), (False, b'200 Switching to Binary mode.\r\n'),
                (True, b'SIZE payroll-2026Q4.zip\r\n'), (False, b'213 %d\r\n' % len(zip_archive())),
                (True, b'PASV\r\n'), (False, b'227 Entering Passive Mode (203,0,113,60,200,21).\r\n'),   # port 200*256+21 = 51221
                (True, b'RETR payroll-2026Q4.zip\r\n'), (False, b'150 Opening BINARY mode data connection.\r\n'),
                (False, b'226 Transfer complete.\r\n'),
                (True, b'DELE payroll-2026Q4.zip\r\n'), (False, b'550 Permission denied.\r\n'),
                (True, b'QUIT\r\n'), (False, b'221 Goodbye.\r\n')]
    # play the control dialogue up to the RETR, then the data channel, then the rest
    blob = zip_archive()
    pre = dialogue[:dialogue.index((True, b'RETR payroll-2026Q4.zip\r\n')) + 2]   # through the 150 response
    post = dialogue[len(pre):]
    for to_srv, line in pre:
        f.send(to_srv, line)
    # PASV data channel: server port 51221 -> attacker, carries the ZIP
    d = Flow(f.t + 0.05, ATT, 40650, TGT, 51221)
    for i in range(0, len(blob), 1400):
        d.send(False, blob[i:i + 1400])
    d.close()
    f.t = d.t + 0.05
    for to_srv, line in post:
        f.send(to_srv, line)
    f.close()

    # ---------- stage 4: SMTP exfil with STARTTLS ----------
    s = Flow(f.t + 1.0, ATT, 40990, MX, 25)
    for to_srv, line in [(False, b'220 mail.relay-host.example ESMTP\r\n'),
                         (True, b'EHLO kali\r\n'),
                         (False, b'250-mail.relay-host.example\r\n250-STARTTLS\r\n250 SIZE 52428800\r\n'),
                         (True, b'STARTTLS\r\n'), (False, b'220 Ready to start TLS\r\n')]:
        s.send(to_srv, line)
    # from here the session is TLS: opaque bytes, total volume comparable to the ZIP
    enc = len(blob)
    sent = 0
    while sent < enc + 2600:
        n = min(1400, enc + 2600 - sent)
        s.send(sent % 2 == 0, bytes(random.getrandbits(8) for _ in range(n)))
        sent += n
    s.close()

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/case49.pcap', linktype=1, sync=True)
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'packets', '| zip', len(blob), 'bytes')
    ```

```sh
cd ~/lab49                    # put mk49.py here
python3 mk49.py data          # with a Python that has scapy
md5sum data/*.pcap
```

**(Lab output)** Running it twice produced the same file.

```text
183 packets | zip 20202 bytes
1c420699cf85855b2637746535a2be4f  data/case49.pcap
```

## 3. Step 1 — identify the capture { #id }

```sh
capinfos data/case49.pcap
```

**(Lab output)**

```text
File type: Wireshark/tcpdump/... - pcap
Number of packets: 183
Capture duration: 8.860834 seconds
First packet time: 2026-11-18 06:00:00.500000
Last packet time: 2026-11-18 06:00:09.360834
```

A small capture: 183 packets over nine seconds. Times are recorded in UTC (it starts at 15:00 KST). Running `tshark -r case49.pcap -q -z io,phs` first shows the protocol mix — DNS, ICMP and TCP (FTP, ftp-data, SMTP) all together.

## 4. Step 2 — spot the port scan { #scan }

When a single source fires **SYNs at many ports in a short window**, that's a scan. Split the SYNs it sent from the server's replies — SYN-ACK (open) or RST (closed).

```sh
tshark -r data/case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport>=44000 && tcp.srcport<44100' -T fields -e tcp.dstport | tr '\n' ' '
tshark -r data/case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==203.0.113.60' -T fields -e tcp.srcport | sort -u
```

**(Lab output)**

```text
$ tshark -r case49.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport>=44000 && tcp.srcport<44100" -T fields -e tcp.dstport | tr "\\n" " "
21 22 23 25 80 110 139 143 443 445 3306 3389 8080 8443 

# of these, the server answered SYN-ACK (open) on:
$ tshark -r case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==203.0.113.60' -T fields -e tcp.srcport | sort -u | tr '\n' ' '
21 22 443 
```

- From about +2.5s, over roughly 0.65s, **SYNs went to 14 ports**. One source rattling through ports as fast as that is a textbook SYN scan.
- The ports the server answered with a SYN-ACK — the **open ones — are 21, 22 and 443**. The rest got an RST, meaning "closed" (confirm with `tcp.flags.reset==1`). The attacker now goes after the open services.

## 5. Step 3 — FTP: login attempts and file theft { #ftp }

The FTP control channel (port 21) is cleartext, so ngrep lifts the **credentials and commands** straight out.

```sh
ngrep -q -I data/case49.pcap '^(USER|PASS|RETR|DELE|230|530|226|550) ' 'tcp port 21'
```

**(Lab output)** `-q` prints only matching packets and `^` anchors the pattern to the start of the line. Numbers such as `#9` are packet numbers, and `..` is the line break (CRLF).

```text
$ ngrep -q -I data/case49.pcap '^(USER|PASS|RETR|DELE|230|530|226|550) ' 'tcp port 21'
input: data/case49.pcap
filter: ( tcp port 21 ) and ((ip || ip6) || (vlan && (ip || ip6)))
match (JIT): ^(USER|PASS|RETR|DELE|230|530|226|550)

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #9
  USER anonymous..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #13
  PASS guest@example.com..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #15
  530 Login incorrect...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #17
  USER opsbackup..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #21
  PASS Summer2026!..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #23
  530 Login incorrect...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #25
  USER opsbackup..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #29
  PASS Winter2026#svc..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #31
  230 Login successful...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #45
  RETR payroll-2026Q4.zip..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #49
  226 Transfer complete...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #51
  DELE payroll-2026Q4.zip..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #53
  550 Permission denied...
```

- `anonymous`, then `opsbackup` with the password `Summer2026!`, both **failed (530)**; then `opsbackup` / `Winter2026#svc` **succeeded (230)**. That run of attempts with different passwords is the mark of **password guessing**. Three tries is too few to call a full brute-force attack, but on a public server, check the same source at other times and the server's own logs too.
- After getting in, the attacker pulls down the payroll file with **`RETR payroll-2026Q4.zip`** (226, complete), then tries to cover the tracks with **`DELE`** — which is **refused (550)**.
- The `opsbackup` account was exposed in cleartext, so a password change and an access-log review are needed straight away.

### 5.1 [Caution] Filtering by protocol and filtering by port give different results { #ftp-filter }

When you want to set aside just the FTP control channel, two methods are common. They look as if they do the same thing, but the files they produce differ.

```sh
tshark -r data/case49.pcap -Y ftp -F pcap -w ftp_proto.pcap      # by protocol (dissector)
tcpdump -r data/case49.pcap -w ftp_port.pcap 'tcp port 21'       # by port (BPF)
capinfos -c -M ftp_proto.pcap ftp_port.pcap
```

**(Lab output, excerpt)**

```text
File name:           ftp_proto.pcap
Number of packets:   26
File name:           ftp_port.pcap
Number of packets:   61
```

- `-Y ftp` keeps only the packets tshark **decoded as carrying FTP content** (26 commands and replies).
- `tcp port 21` looks only at the port, so it also takes 28 empty ACKs, the packets that open and close the connection, and **the SYN, SYN-ACK and RST from the scan that hit port 21**, giving 61.
- The other way round, if the attacker ran FTP on **a different port**, the port filter would miss it and only the dissector (or a content search) would find it.
- Neither is "right"; **they hold different things.** So put the exact command in the report and record a hash for each derived file. "A file with just the FTP" isn't enough for someone else to produce the same file.

## 6. Step 4 — recover and verify the stolen file { #recover }

The actual content of that RETR flows over the **PASV data channel** (here, server port 51221). Reassemble that flow with tcpflow.

```sh
mkdir out && cd out && tcpflow -r ../data/case49.pcap && ls -S | head
file 203.000.113.060.51221-192.000.002.090.40650
```

**(Lab output)**

```text
$ mkdir out && cd out && tcpflow -r ../case49.pcap && ls -S | head
192.000.002.090.40990-198.051.100.070.00025
203.000.113.060.51221-192.000.002.090.40650
report.xml
203.000.113.060.00021-192.000.002.090.40510
192.000.002.090.40510-203.000.113.060.00021
198.051.100.070.00025-192.000.002.090.40990

$ file 203.000.113.060.51221-192.000.002.090.40650
203.000.113.060.51221-192.000.002.090.40650: Zip archive data, at least v2.0 to extract, compression method=store
```

The reassembled data stream looks like a **ZIP file**. Pretending we don't know the protocol, we cross-check by **signature carving** with foremost, then look inside with unzip.

```sh
foremost -t zip -o carved 203.000.113.060.51221-192.000.002.090.40650
unzip -l carved/zip/00000000.zip
md5sum carved/zip/00000000.zip 203.000.113.060.51221-192.000.002.090.40650
```

**(Lab output)**

```text
$ foremost -t zip -o carved tf/203.000.113.060.51221-192.000.002.090.40650
Num	 Name (bs=512)	       Size	 File Offset	 Comment 
0:	00000000.zip 	      19 KB 	          0 	 
Finish: Sun Dec 13 10:20:31 2026
1 FILES EXTRACTED

$ unzip -l carved/zip/00000000.zip
Archive:  carved/zip/00000000.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
    19919  2026-11-18 14:00   payroll-2026Q4.csv
       53  2026-11-18 14:00   README.txt
---------                     -------
    19972                     2 files

# the carved archive equals the reassembled data stream:
a2e0e626454bc3d67675685702451bff 00000000.zip
a2e0e626454bc3d67675685702451bff 203.000.113.060.51221-192.000.002.090.40650
```

- The carved ZIP contains **`payroll-2026Q4.csv` and `README.txt`**. That's evidence the payroll data really did leave.
- The stream tcpflow reassembled and the file foremost carved have **the same hash.** Two different methods landing on the same result (Lesson 4.8, §6) makes the recovery trustworthy.

## 7. Step 5 — exfil: SMTP and the STARTTLS wall { #exfil }

The attacker connected to an external mail relay (`198.51.100.70:25`). This is where the file could have gone out as mail.

```sh
ngrep -t -q -I data/case49.pcap 'EHLO|STARTTLS|MAIL FROM|RCPT TO' 'tcp port 25'
tshark -r data/case49.pcap -Y 'tcp.port==25 && tcp.len>0' -T fields -e tcp.len | awk '{s+=$1} END{print s}'
```

**(Lab output)**

```text
$ ngrep -t -q -I case49.pcap 'EHLO|STARTTLS|MAIL FROM|RCPT TO' 'tcp port 25'
match (JIT): EHLO|STARTTLS|MAIL FROM|RCPT TO
  EHLO kali..                                                                
  250-mail.relay-host.example..250-STARTTLS..250 SIZE 52428800..             
  STARTTLS..                                                                 
  # nothing after STARTTLS is readable: the session is encrypted

$ tshark -r case49.pcap -Y "tcp.port==25 && tcp.len>0" -T fields -e tcp.len | awk "{s+=\$1} END{print s}"
22944   # bytes over TCP/25 (vs 20202-byte ZIP)
```

- After `EHLO`, the server advertised `STARTTLS`, and the attacker **encrypted the session with `STARTTLS`**. From there on, neither `MAIL FROM`/`RCPT TO` nor any attachment is **readable at all.**
- But the number of bytes over TCP/25 (about **22,944**) is **close to** the stolen ZIP (**20,202**). "The file may have gone out as mail" is a **reasonable hypothesis**, but the encryption means you **can't confirm it from the capture alone.** Your report should carry both the circumstantial match (byte counts) and the limit (contents hidden by STARTTLS).

!!! warning "[Note] Where encryption stops you"
    Once a session steps up to STARTTLS/TLS, the payload is no longer readable with ngrep or tcpflow. At that point you move to the **metadata (peer IP, port, byte count, time)** and, where you can get it, **endpoint evidence** (mail-server logs, the host's own sent-items trace, a TLS key log). Knowing exactly what a capture can and can't tell you is part of the analysis.

## 8. Build a timeline { #timeline }

Picking out just the key events with tshark and lining them up by time gives you the skeleton of a report.

```sh
tshark -r data/case49.pcap -Y 'dns.flags.response==0 || (icmp.type==8 && icmp.seq==0) || ftp.request.command=="RETR" || ftp.request.command=="DELE" || ftp.response.code==230 || ftp.response.code==550 || ftp.response.code==226' -T fields -e frame.time_relative -e _ws.col.Protocol -e _ws.col.Info
```

**(Lab output)**

```text
0.000000000	DNS	Standard query 0x1a2b A files.acme-logistics.example
0.500000000	ICMP	Echo (ping) request  id=0x2200, seq=0/0, ttl=64
7.550030000	FTP	Response: 230 Login successful.
7.576966000	FTP	Request: RETR payroll-2026Q4.zip
7.748448000	FTP	Response: 226 Transfer complete.
7.751212000	FTP	Request: DELE payroll-2026Q4.zip
7.755846000	FTP	Response: 550 Permission denied.
```

Add the scan (+2.5s, 14 SYNs) and the SMTP exfil (around +8s, STARTTLS) and the whole story falls into place: **recon → scan → password guessing → success → theft → delete attempt → encrypted exfil**. The first column is **seconds since the start of the capture (`frame.time_relative`)**. According to `capinfos`, the first packet is at 2026-11-18 06:00:00.5 UTC (15:00:00.5 KST), so add that and give KST times in the report (Lessons 1.11 and 3.5).

## 9. What this means in a real investigation { #in-practice }

- **Read it in stages.** An intrusion almost always moves through phases. Skimming a capture against the frame "recon → scan → break-in → theft → exfil" shows you the missing pieces (if there's a scan but no successful login, for instance, suspect another path).
- **Cleartext is a gift.** The FTP control channel handed us the credentials, the commands and the response codes in plain sight. Organisations should move cleartext FTP to FTPS or SFTP and alert on failed logins to public servers.
- **Recovery means cross-checking.** Noting in the report that tcpflow (protocol-aware) and foremost (signature carving) produced the same hash raises the confidence in the recovered evidence.
- **Spell out the limit of encryption.** When exfil is hidden behind STARTTLS, go only as far as "the byte counts are close" and leave the confirmation to endpoint evidence. Not over-reaching is what keeps a report trustworthy.
- **Keep it reproducible.** Saving the commands you ran as a script lets you reproduce the result and lets a colleague check it. That matters most when you repeat the work across many captures (Lesson 4.12).

## 10. Summary { #summary }

- We applied the Lesson 4.8 tools in sequence to one intrusion capture: capinfos (identify), tshark (scan, mix, timeline), ngrep (FTP credentials and commands), tcpflow (reassemble the data channel), foremost (carve the ZIP), unzip (verify).
- The traces fell into stages: **DNS/ICMP recon → a 14-port SYN scan (open: 21, 22, 443) → FTP password-guessing login and a `RETR` that stole the payroll ZIP → a failed `DELE` → SMTP STARTTLS exfil**.
- The stolen file was recovered with both tcpflow and foremost, which produced **matching hashes**, and it held the payroll CSV.
- The exfil was encrypted with STARTTLS, so the **contents can't be seen** — only the circumstantial byte count remains. Be clear about the capture's limit and move to endpoint evidence.
- The investigation flow is **identify → scan → credentials and commands → extract and verify → limits → timeline**.
- "Just the FTP" by protocol (`-Y ftp`, 26 packets) and by port (`tcp port 21`, 61) are different files. Record the command and the hash of each derived file.

## Review questions { #review }

**Question 1. (Spotting a scan)** A single source fired SYNs at many ports in a short window. How do you confirm it's a scan, and which ports are open?

??? success "Answer and explanation"
    Use `tcp.flags.syn==1 && tcp.flags.ack==0` to see whether one source sent SYNs to **many destination ports** at short intervals (the signature of a scan). The open ports are the ones the server answered with a **SYN-ACK** (`syn==1 && ack==1`); the closed ones answered with an **RST** (`tcp.flags.reset==1`). In this capture the open ports were 21, 22 and 443.

**Question 2. (FTP data channel)** The content of the file pulled down with RETR isn't in the port-21 stream. Where should you look?

??? success "Answer and explanation"
    FTP separates the control channel (21) from the **data channel**. The PASV reply (`227 Entering Passive Mode …`) tells you the **server's data port** (here 51221); reassemble that port's stream with tcpflow to get the file content. Wireshark/tshark recognise this channel as `ftp-data`.

**Question 3. (Cross-checking)** The ZIP pulled out by tcpflow and the one carved by foremost had the same hash. Why do both?

??? success "Answer and explanation"
    Two **different mechanisms** landing on the same result is a **cross-check** that makes the recovery believable. tcpflow reassembled the TCP; foremost carved by byte signature. When the hashes match, the claim "this ZIP is the content of that transfer" stands on firmer ground. Confirming the contents (the payroll CSV) with unzip is better still.

**Question 4. (STARTTLS)** Can you confirm from the capture that the attacker mailed the file out?

??? success "Answer and explanation"
    No. After `STARTTLS` the session is encrypted, so `MAIL FROM` and any attachment are unreadable. All you can do is **infer from the metadata**. You can report the **circumstantial** fact that the byte count over TCP/25 (about 22.9 KB) is close to the stolen ZIP (20.2 KB), but confirmation has to come from the **endpoint side** — mail-server logs or host evidence.

**Question 5. (Timeline)** Why build a separate timeline at the end, when you've already seen each stage?

??? success "Answer and explanation"
    Seeing each stage on its own is not the same as tying them into a **single chronological story**. A timeline reveals the **cause and order** of events (recon before scan, the delete attempt after the theft), makes missing pieces visible, and becomes the skeleton of the report and the response. Convert the capture's UTC times to KST in the report.

## References { #references }

- Tools used in the working environment: Python 3.13, scapy 2.8.0, tshark/capinfos/editcap 4.2.2, ngrep 1.47, tcpflow 1.6.1, foremost 1.5.7, unzip. The output was captured on the afternoon of 2026-12-13 (KST).
- In this series: [Lesson 4.8](cli-tools.md) (each command-line tool in turn), [Lesson 3.7](../part-3/ftp.md) (FTP control and data channels), [Lesson 4.4](lab-phishing-smtp.md) and [Lesson 4.2](smtp-dialogue.md) (SMTP and STARTTLS). Coming up: Lesson 4.10 (Arkime) and Lesson 4.12 (batch-processing many pcaps).

!!! note "About this page"
    A personal study note, rewritten from scratch from a range of learning materials. The lab capture was built with the script on this page, and the analysis results were obtained by running the tools in this environment. The case, names, addresses and credentials are all hypothetical.
