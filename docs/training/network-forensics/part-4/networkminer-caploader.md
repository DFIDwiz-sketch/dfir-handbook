---
title: "4.3 — Automated extraction tools: NetworkMiner and CapLoader"
tags:
  - training
  - network-forensics
  - networkminer
  - tools
---

# 4.3 — Automated extraction tools: NetworkMiner and CapLoader { #networkminer-caploader }

!!! abstract "Scope of this lesson"
    - What automated extraction tools, which organise a capture **by "things" rather than packets**, do for you, and what they quietly decide on your behalf
    - The tabs in NetworkMiner 3.2 (Hosts, Files, Images, Messages, Credentials, Sessions, DNS, Parameters) and the folder layout extracted files are saved in
    - The differences between the free and Professional editions, and **[Changed]** what's different since 3.0 (output folder, the Anomalies tab, licensing of the command-line edition)
    - Lab: opening one workstation's capture in NetworkMiner on Linux and matching the extracted files against the originals by hash (tested)
    - [Caution] The free edition **can't open pcapng**, and what you lose when you convert (tested)
    - [Caution] Why you can't take the tool's operating system, login "validity" and folder names at face value (tested)
    - Handling big captures: cut them down first, then open them. What CapLoader does, and the alternatives on Linux

!!! note "Lab environment and notation"
    **(Lab output)** was produced in this working environment (Ubuntu 24.04) in the afternoon of 2026-12-10 (KST). NetworkMiner 3.2 free edition (official Netresec download, zip SHA-256 `daceec64…6d60`) was run with Mono 6.8.0.105, and because this is a headless server it was shown on a virtual display (Xvfb) for the screenshots. The lab traffic was generated between private addresses on the loopback device using Python 3.13 web, FTP and DNS servers (`http.server`, pyftpdlib, dnspython), OpenSSL 3.0.13 and curl, captured with dumpcap 4.2.2, and merged with the mail capture from lesson 4.2. CapLoader is a Windows program, so it wasn't run in this environment and is described from official material only. The case is **(Hypothetical)**, and the accounts and passwords were made up for practice.

## 1. Situation: when you need to skim an hour's capture fast { #situation }

**(Hypothetical)** A security appliance flags that workstation `WS-0631` (`10.10.6.31`) "downloaded an executable that looks like an update". The network team pulls an hour of that PC's traffic as a pcap and hands it over, along with a capture taken in front of the mail relay the same day (lesson 4.2). The team lead asks: "Give me a rough picture within 30 minutes. What did it download, where did it connect, and have any credentials leaked?"

Going through the packets one by one in Wireshark is accurate but slow. The first thing to reach for in this situation is an **automated extraction tool**. It reads the whole capture and lays out "the hosts, files, images, emails, credentials and DNS queries that were in this capture" as tables. In this lesson you'll run NetworkMiner, the best-known of these tools, for real, and see what traps appear in the parts where the tool **makes judgements for you**.

## 2. What automated extraction tools do { #what-it-does }

**Analogy: a parcel sorting centre.** If Wireshark is opening boxes one at a time on a conveyor belt, an automated extraction tool is the sorting centre. It gathers the pieces (packets), puts the original parcels (sessions) back together, takes out the contents and drops them into "documents", "photos", "letters" and "keys" bins. Whoever's on duty can glance at the bins and quickly see what came in.

**Where the analogy breaks down.** Sorting centre staff sort by the label, but the tool sorts partly **by guesswork**. Judgements such as "this PC runs Windows", "this login succeeded (or: unknown)" and "this file came from this server" are mixed in. Copy the tables into a report without knowing where those guesses came from and you'll reach the wrong conclusions (section 5).

**How it actually works.** Tools like this generally do the following.

1. Reassemble TCP sessions in order and parse protocols (HTTP, FTP, SMTP, SMB and so on).
2. **Write files carried in those sessions straight to disk.** Run one on a machine with antivirus switched on and a malicious file gets deleted or quarantined the moment it's extracted. Run it on an isolated analysis machine, with the output folder excluded from antivirus scanning.
3. Gather values such as usernames and passwords from cleartext protocols, cookies, URL parameters and mail headers.
4. **Estimate** each host's operating system and software from what it saw (TTL, TCP window size, User-Agent, TLS handshake fingerprints and so on).

## 3. NetworkMiner at a glance { #networkminer }

NetworkMiner, made by Netresec, does all of the above, either sniffing straight from a network interface or reading pcap files. The tabs fill in live while it processes, and extracted files can be opened from disk in other tools straight away.

| Tab | What it shows |
| --- | --- |
| Hosts | Hosts in the capture. Expand one for MAC, hostname, estimated OS, data sent and received, DNS names queried, User-Agent, JA3/JA4 fingerprints and more |
| Files | Extracted files: frame number, file name, size, source and destination, protocol, time, saved path |
| Images | Previews of extracted images |
| Messages | Email and chat messages: headers, body, attachments |
| Credentials | Usernames and passwords, cookies, NTLM responses and so on |
| Sessions | List of sessions |
| DNS | DNS queries and responses |
| Parameters | Per-protocol values such as HTTP headers, form values and SMTP commands |
| Keywords | Search the capture for words you enter |

**Free versus Professional.** The free edition is licensed for real cases and isn't time-limited. Older explanations listed what the commercial edition adds as **a command-line interface, CSV and JSON export, and port-independent protocol identification**, among other things. The broad picture is still the same. According to Netresec's product page as of 2026, the free edition includes live sniffing, pcap parsing, extraction of files, mail, certificates and credentials, OS fingerprinting and JA3/JA3S/JA4 extraction, while the Professional edition (USD 1,300) adds **pcapng parsing**, port-independent protocol identification (PIPI), CSV, JSON and other exports, a configurable output folder and **time zone**, OSINT lookups, IP country and AS details, VoIP audio extraction and more. The command-line edition (NetworkMinerCLI) has needed a corporate licence since 3.0.

**Operating systems.** Windows is the primary platform; on Linux it runs on **Mono**, an open-source implementation of .NET. On Linux it can't sniff an interface directly, and live capture only works through "PCAP-over-IP", which receives `tcpdump` output over the network. Running it under Mono inside a virtual machine makes isolating the analysis environment easy, but processing gets noticeably slower.

!!! info "[Changed] What changed in NetworkMiner 3.0 (April 2025) (checked: 2026-12-10)"
    - Extracted files are written to the user's folder, **not the program folder**: `%LocalAppData%\NetworkMiner\` on Windows and `~/.local/share/NetworkMiner/` on Linux. If older explanations or material tell you to look in "`AssembledFiles` inside the NetworkMiner folder", from 3.0 onwards look in this path instead (in the lab, it appeared under `~/.local/share/NetworkMiner/AssembledFiles/`).
    - **The Anomalies tab is gone.** Warnings such as ARP spoofing from older versions are now seen through logging options (`--debug` and `--loglevel` on Linux).
    - It now reads TLS handshakes from the first QUIC packets to pull out SNI and JA3/JA4, and parses industrial control protocols (CIP/EtherNet/IP, UMAS) and the traffic of some remote-access malware.
    - The current version is **3.2** (7 October 2026). Sources: [NetworkMiner 3.0 Released](https://www.netresec.com/?page=Blog&month=2025-04&post=NetworkMiner-3-0-Released), [NetworkMiner product page](https://www.netresec.com/?page=NetworkMiner).

## 4. Lab: opening a workstation capture in NetworkMiner { #lab }

### 4.1 The lab data { #lab-data }

The capture covers `WS-0631` (`10.10.6.31`) doing the following.

- Querying four names from DNS server `10.10.1.53` (one of them doesn't exist)
- Fetching the front page and two images from the internal web server `intranet.corp.example` (`10.10.1.80`) with a session cookie attached, hitting `/admin/` with basic authentication, logging in to `/login` with a form, and downloading `AdobeUpdate.exe`
- Connecting to `cdn.example.net` (`10.10.1.43`) over HTTPS
- Logging in to a partner's FTP server `files.example.org` (`10.10.1.30`), downloading `budget-2027.zip` and uploading `notes.txt`

This was then merged with the mail relay capture from lesson 4.2 to make `lab43.pcap`. `AdobeUpdate.exe` is a harmless practice file that only mimics the start of an executable (MZ, PE). Keep in mind that curl was given a Windows Chrome User-Agent to look like a browser (it matters in section 5).

??? example "Capture scripts (mk43.sh and helper servers)"
    ```python
    #!/usr/bin/env python3
    # dns43.py: tiny authoritative-looking DNS responder on 10.10.1.53:53 for the lab names
    import socket, dns.message, dns.rrset
    ZONE = {'intranet.corp.example.': '10.10.1.80', 'cdn.example.net.': '10.10.1.43',
            'files.example.org.': '10.10.1.30', 'mail.corp.example.': '10.10.1.26'}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.10.1.53', 53))
    while True:
        data, peer = s.recvfrom(4096)
        q = dns.message.from_wire(data); r = dns.message.make_response(q)
        name = q.question[0].name.to_text()
        if name in ZONE:
            r.answer.append(dns.rrset.from_text(name, 300, 'IN', 'A', ZONE[name]))
        else:
            r.set_rcode(3)
        s.sendto(r.to_wire(), peer)
    ```

    ```python
    #!/usr/bin/env python3
    # ftp43.py
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    a = DummyAuthorizer(); a.add_user('partner01', 'Spring#2026', '/tmp/p4/43/ftp', perm='elradfmw')
    h = FTPHandler; h.authorizer = a; h.passive_ports = range(50000, 50010); h.banner = 'files.example.org FTP ready'
    FTPServer(('10.10.1.30', 21), h).serve_forever()
    ```

    ```sh
    #!/bin/sh
    # mk43.sh: one workstation (10.10.6.31) doing DNS, HTTP, HTTPS and FTP
    W=/tmp/p4/43; cd $W
    P=/tmp/venv/bin/python
    $P -I scripts/dns43.py & D=$!
    (cd www && exec $P -m http.server --bind 10.10.1.80 80 >/dev/null 2>&1) & H=$!
    openssl s_server -quiet -accept 10.10.1.43:443 -cert cert.pem -key key.pem -www >/dev/null 2>&1 & T=$!
    $P -I scripts/ftp43.py >/dev/null 2>&1 & F=$!
    sleep 2
    dumpcap -q -i lo -f "host 10.10.6.31" -w $W/ws0631.pcapng >/dev/null 2>&1 & C=$!; sleep 2
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    $P -I - <<'Q'
    import dns.query, dns.message
    for n in ['intranet.corp.example', 'cdn.example.net', 'files.example.org', 'updates-adobe.example.com']:
        dns.query.udp(dns.message.make_query(n, 'A'), '10.10.1.53', source='10.10.6.31', timeout=2)
    Q
    for f in / /logo.png /banner.png; do curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -H 'Cookie: SESSIONID=8f3a2c9d41e07b55' http://intranet.corp.example$f --resolve intranet.corp.example:80:10.10.1.80; done
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -u 'jkim:Intranet!234' http://intranet.corp.example/admin/ --resolve intranet.corp.example:80:10.10.1.80
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -d 'username=jkim&password=Intranet%21234' http://intranet.corp.example/login --resolve intranet.corp.example:80:10.10.1.80
    sleep 1
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" http://intranet.corp.example/AdobeUpdate.exe --resolve intranet.corp.example:80:10.10.1.80
    curl -sk --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" https://cdn.example.net/ --resolve cdn.example.net:443:10.10.1.43
    $P -I - <<'Q'
    import ftplib, io
    f = ftplib.FTP(source_address=('10.10.6.31', 0)); f.connect('10.10.1.30', 21); f.login('partner01', 'Spring#2026')
    f.retrbinary('RETR budget-2027.zip', open('/dev/null', 'wb').write)
    f.storbinary('STOR notes.txt', io.BytesIO(b'Meeting notes: Q3 targets (practice data)\n'))
    f.quit()
    Q
    sleep 2; kill $C; sleep 1; kill $D $H $T $F 2>/dev/null
    editcap -F pcap $W/ws0631.pcapng $W/ws0631.pcap
    ```

    `www/` was pre-populated with `index.html`, `logo.png`, `banner.png` and `AdobeUpdate.exe`, and `ftp/` with `budget-2027.zip`. Finally, `mergecap -F pcap -w lab43.pcap ws0631.pcap sub-classic.pcap` merged it with the lesson 4.2 capture (converted to `pcap`).

### 4.2 Installing and running it { #install }

This follows Netresec's Linux installation guide.

```sh
sudo apt install mono-devel
curl -o nm.zip https://download.netresec.com/networkminer/NetworkMiner_3-2.zip
unzip nm.zip -d /opt/
mono /opt/NetworkMiner_3-2/NetworkMiner.exe --noupdatecheck lab43.pcap
```

Give a file name as an argument and it starts reading as soon as it opens. In the GUI it's File → Open.

!!! warning "[Caution] The free edition can't open pcapng (tested)"
    dumpcap and Wireshark save in **pcapng** format by default. When `ws0631.pcapng` was opened as is, NetworkMiner 3.2 free edition read nothing and showed this window.

    ![NetworkMiner free edition warning: this is a pcapng file, and NetworkMiner Professional is required to parse it](../../../assets/network-forensics/networkminer-pcapng-refused.png){ loading=lazy }

    Converting it with `editcap -F pcap original.pcapng new.pcap` (or `tshark -r original.pcapng -F pcap -w new.pcap`) lets it open. But **some things are lost in the conversion**. The first packet in the lab capture went from `07:11:52.391846397` to `07:11:52.391846`: nanoseconds truncated to microseconds. Packet comments and per-interface details that only exist in pcapng don't survive either. So **keep the original pcapng as it is**, and record the converted file, with its hash, as "a working copy for NetworkMiner".

### 4.3 Hosts: an estimate is only an estimate { #hosts }

**(Lab output)** Opening `lab43.pcap` gave Hosts 9, Files 14, Images 3, Messages 3, Credentials 7, Sessions 16, DNS 4 and Parameters 166. Here's `10.10.6.31` expanded.

![NetworkMiner Hosts tab with 10.10.6.31 [WS-0631] (Windows) expanded: MAC 000000000000, NIC Vendor XEROX CORPORATION, Hostname WS-0631, OS Windows (User-Agent: Windows), four queried DNS names, User-Agent, two JA3 hashes, two JA4 fingerprints, TCP MSS 65495](../../../assets/network-forensics/networkminer-hostdetails.png){ loading=lazy }

There are **three pieces of wrong information** here. None of them is really the tool's fault; it's what the tool saw, which is exactly why you need to be careful.

- **"OS: Windows"**: expand it and the only evidence is `User-Agent: Windows`. The requests were actually sent by curl on Linux, which was simply **given** a Windows Chrome User-Agent. The User-Agent is text the sender writes however it likes (see the HTTP lessons in Part 2). Use OS estimates only as a lead, and confirm with the endpoint's own records.
    - Here the evidence was the User-Agent, but NetworkMiner also matches packet traits such as TTL, TCP window size and option order, and DHCP requests against fingerprint databases from libraries such as **p0f, Satori and Ettercap**. Those guesses come with a **percentage**, but even a high one only means "resembles that fingerprint". The less there is to observe (a handful of packets, a host far from the capture point), the more likely it is to be wrong.
- **"MAC: 000000000000, NIC Vendor: XEROX CORPORATION"**: the capture was taken on the loopback device, so the Ethernet addresses were all zeros, and the tool looked that value up in its vendor list and came back with Xerox. In real incidents too, if **the capture point is beyond a router** the MAC is the router's, and inside a VPN or tunnel there may be no MAC at all. MAC and vendor only mean something when the host is on the same segment as the capture point.
- **"Hostname: WS-0631"**: taken from the mail session in lesson 4.2, where the client announced `EHLO WS-0631`. That's a self-introduction too.

On the other hand, the **queried DNS names** (including the non-existent `updates-adobe.example.com`) and the **JA3/JA4 fingerprints** are leads you can use straight away. There are two JA3 hashes because two programs on this host used TLS (curl's HTTPS, and the Python mail client's STARTTLS from lesson 4.2). JA3 and JA4 summarise "which TLS library and settings made the connection", so the same malware often leaves the same value across many PCs. Part 5 goes into this in detail.

### 4.4 Files: extracted files and the folder layout { #files }

![NetworkMiner Files tab with 14 files: from SMTP, scan_0001.pdf, Scanneddoc.eml, logo.png, Q3_statement.html, 3.eml and ReLunch.eml; from HTTP, index.html, logo.png, banner.png, index.html, login.html and AdobeUpdate.exe; from FTP, budget-2027.zip and notes.txt](../../../assets/network-forensics/networkminer-files.png){ loading=lazy }

**(Lab output)** The extracted files on disk, and a SHA-256 comparison against the original files.

```text
$ cd ~/.local/share/NetworkMiner/AssembledFiles; find . -type f -not -path './cache*' | sort | xargs sha256sum
b2fef044583bef77281ebe09809d03a46afcc844e49c579778002de5da47f23c  10.10.1.26/TCP-587/3.eml
786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855  10.10.1.26/TCP-587/Q3_statement.html
7d8add4a2a1a86e4f3e75e4c430711e00e166b28a52c795ba09908c3a6cb6d99  10.10.1.26/TCP-587/ReLunch.eml
75790ab907de9d244e06e3ad0b103e2d218838ef921134abdfec8bede3172c0d  10.10.1.26/TCP-587/Scanneddoc.eml
59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15  10.10.1.26/TCP-587/logo.png
d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc  10.10.1.26/TCP-587/scan_0001.pdf
c64f37514fd1d339d947fae8f84c8deb56654846c58164990a348d2cfa1ac528  10.10.1.30/TCP-50002/budget-2027.zip
ab97525f7b2b8593f1659896f22094058c7dc901074caa72b8c343fe298188a3  10.10.1.30/TCP-50003/notes.txt
911df244c1e1f4f2afcb3600480c800a327caa48e2a5fe26a194b89edcdce593  10.10.1.80/TCP-80/AdobeUpdate.exe
860b53ed6ea6a0cf602fae632cfcd28dbcf637f85a8bee28d2ee9c6cc9081669  10.10.1.80/TCP-80/admin/index.html
676c74ee59460a7039e82be7fa3b1da2e72f0857225f19ee7b77717e981d7031  10.10.1.80/TCP-80/banner.png
73c413703922d5824268376c863fc68181d699ff86669206bd86066b82a4bf32  10.10.1.80/TCP-80/index.html
9db63badfe22ae317bb182ea4389178c45c2c003cced7362b283e97effbc348f  10.10.1.80/TCP-80/login.html
7e0fd5a4a160cd9e294b84249fdce43e8ee9ac2fe677d9a1baf2f1aa6f83b5a1  10.10.1.80/TCP-80/logo.png

$ sha256sum www/AdobeUpdate.exe www/logo.png www/banner.png ftp/budget-2027.zip ftp/notes.txt
911df244c1e1f4f2afcb3600480c800a327caa48e2a5fe26a194b89edcdce593  www/AdobeUpdate.exe
7e0fd5a4a160cd9e294b84249fdce43e8ee9ac2fe677d9a1baf2f1aa6f83b5a1  www/logo.png
676c74ee59460a7039e82be7fa3b1da2e72f0857225f19ee7b77717e981d7031  www/banner.png
c64f37514fd1d339d947fae8f84c8deb56654846c58164990a348d2cfa1ac528  ftp/budget-2027.zip
ab97525f7b2b8593f1659896f22094058c7dc901074caa72b8c343fe298188a3  ftp/notes.txt
```

Every transferred file matched its original by hash. The three mail attachments also match the values from Python and Zeek in lesson 4.2. There are a few things to read from this.

- **The folders are `server IP/protocol-port/`.** But that **isn't the direction the file travelled.** `notes.txt` was **uploaded** by the PC to the FTP server, yet it sits under `10.10.1.30/TCP-50003/`. You only know it was an upload because the Files tab shows the Source host as `10.10.6.31`. Note too that FTP files land in folders named after **the data connection's port** (50002, 50003), not the control connection (21), which ties back to lesson 3.7.
- **Error pages get saved as files too.** `admin/index.html` (335 B) is the 404 page the web server returned, and `login.html` (357 B) is a 501 (method not supported) page. Don't read these as "it downloaded the admin page". When counting files, check the HTTP response codes as well.
- **Messages without a file name are named after the subject.** `3.eml` is what's left of the Korean subject `3분기 정산 내역 확인 요청` ("Please check the Q3 settlement statement") once only the ASCII characters are kept. `Scanneddoc.eml` and `ReLunch.eml` are the start of their subjects too. When several files share a name they're hard to tell apart, so record them **by frame number and hash**.
- **Times are shown in UTC.** The free edition can't change the time zone (that's a Professional feature). State the time zone when you carry times into a report.

### 4.5 Credentials: the tool doesn't always know whether a login worked { #credentials }

![NetworkMiner Credentials tab: scan-mfp/scan1234 Valid login Yes; yhan/Autumn-2026! Unknown; yhan/Winter-2026! Unknown; HTTP Cookie SESSIONID; HTTP jkim/Intranet!234; MIME/MultiPart jkim/Intranet!234; FTP partner01/Spring#2026](../../../assets/network-forensics/networkminer-credentials.png){ loading=lazy }

Seven rows came out. This tab shows at a glance just how much cleartext protocols leak.

- **"Valid login" is mostly Unknown.** In lesson 4.2, `yhan`'s first attempt (`Autumn-2026!`) was **rejected** by the server with `535`, and the second (`Winter-2026!`) **succeeded** with `235`. Yet this tab shows both as `Unknown`. Write "two passwords were exposed" from this table alone and you're half wrong. Check success directly from the reply codes.

    ```text
    $ tshark -r lab43.pcap -Y 'smtp.response.code in {235, 535}' -T fields -e frame.number -e ip.dst -e smtp.response.code
    20   10.10.7.50  235
    51   10.10.6.44  535
    53   10.10.6.44  235
    128  10.10.6.31  235
    ```

- **The `OAUTHBEARER` token from lesson 4.2 (the login in frame 127) isn't in the list.** Authentication methods the tool doesn't parse are silently left out. You can't say "it's not in the Credentials tab, so no accounts were exposed".
- **Cookies show up like credentials.** Many websites recognise a user by a cookie after login, so whoever holds the `SESSIONID` value can act as the logged-in user while that session lasts. Treat it with the same weight as a password, and have the session terminated.
- The same account appears twice, from basic authentication (`HTTP`) and from the form login (shown as `MIME/MultiPart`). Protocol labels may not be exact, so check the original packet by frame number.
- When sharing a report or screen, **Mask Passwords** at the top hides the passwords.

### 4.6 Messages and Korean text { #messages }

![NetworkMiner Messages tab with three emails. The Korean From and Subject show as ???, and the body as ?????. The attachment list shows logo.png, Q3_statement.html and 3.eml](../../../assets/network-forensics/networkminer-messages.png){ loading=lazy }

The headers, body and attachments of the three emails are laid out. In this environment, though (Ubuntu 24.04, Mono 6.8, even after installing CJK fonts), **the Korean sender name, subject and body all showed up as `?`**. Whether the cause is NetworkMiner's decoding or Mono's rendering wasn't established, and it may be different on Windows. Either way the conclusion is the same: for Korean (or any non-Latin) mail, open the extracted `.eml` with the Python script from lesson 4.2 to check it. Don't read garbled characters on the tool's screen as "there was no subject".

### 4.7 Putting the results together { #lab-summary }

What goes to the team lead within 30 minutes comes out like this.

- `WS-0631` downloaded `AdobeUpdate.exe` (SHA-256 `911df244…`) from the internal web server. It came from `intranet.corp.example`, not from Adobe. Around the same time it queried the non-existent name `updates-adobe.example.com` (NXDOMAIN). → The file needs analysing, and someone needs to find out who put it on the internal web server.
- Credentials exposed in cleartext: internal web account `jkim` (basic auth and form), partner FTP account `partner01`, and one session cookie. → Change the passwords and terminate the session.
- It **uploaded** `notes.txt` (42 B) to the partner's FTP server; the content is meeting notes. → Check whether sending material out via the partner's FTP is normal for the business.
- For `cdn.example.net`, which this PC reached over HTTPS, only the SNI and JA3/JA4 are visible; the content can't be seen.

## 5. Big captures: cut down first, then open. CapLoader's role { #scale }

NetworkMiner extracts everything it can and writes it to disk, so **it's slow on big captures.** A small file like this lab's takes seconds, but feeding in tens of GB of capture in one go isn't what it's for. So the usual workflow goes like this.

1. Use flows (Part 3), Zeek logs (Part 2), alerts and so on to **narrow down the hosts and time window first.**
2. Cut out just that part with BPF. For example: `tcpdump -r big.pcap -w ws0631.pcap 'host 10.10.6.31'`. (`tcpdump -w` writes pcap format, so the free edition opens it straight away.)
3. Open the reduced file in NetworkMiner and pull out the things.

It's excellent for internal investigations, live response and beacon analysis on a single infected PC, but it isn't a tool that can handle, on its own, the volume of data involved in hunting for an attacker who's been hiding across an organisation for a long time. That scale belongs to indexing tools such as Arkime in lessons 4.10–4.11.

**CapLoader.** **CapLoader**, from the same company, is a GUI for exactly steps 1–2. It reads big captures (several GB), **indexes them into flows**, and lets you pick hosts, protocols or flows and send just those packets to NetworkMiner or Wireshark. You could call it "a GUI for data reduction". It also identifies protocols regardless of port and finds flows that repeat at regular intervals (beacons). It's a Windows program, with a feature-limited trial version. It wasn't run in this lab environment (Linux).

!!! info "[Supplement] CapLoader 2.x (checked: 2026-12-10)"
    Version 2.0 in June 2025 added QUIC SNI and JA3/JA4 extraction, alerts from matching against ThreatFox indicators, user-defined protocols and VPN estimation from TCP MSS, among other things; 2.1.0 on 27 May 2026 added reassembly of large TLS ClientHellos split across several packets (as with post-quantum key exchange or ECH) to pull out SNI and fingerprints, among other things. Port-independent protocol identification is a commercial feature. Sources: [CapLoader 2.0 Released](https://netresec.com/?b=256dbbc), [CapLoader 2.1.0 Released](https://netresec.com/?b=265c041).

To do something similar on Linux, the simplest approach is to list conversations with `tshark -q -z conv,tcp`, pick what you want, and cut it out with `tcpdump` or `editcap` (Part 1, lesson 3.5). At larger scale, Arkime does that job.

## 6. Interpreting it in a real investigation { #in-practice }

- **The tool's tables are a list of starting points.** Don't copy the file list, credential list or OS estimate straight into a report; for the rows that matter, **check the original packets by frame number**. This lab alone turned up five traps: the OS, the MAC vendor, login success, file direction and Korean rendering.
- **Keep originals and copies separate.** Record hashes for the original pcapng, the converted pcap and each extracted file, and write down what you did with which.
- **Run it in an isolated environment.** Extracted files may be real malware. Use an analysis VM with networking and shared folders cut off, and don't double-click extracted files. Start by opening the folder, hashing, and checking the format with `file`.
- **"Not there" is by the tool's standards.** Protocols the tool doesn't parse, encrypted sessions and files in truncated captures don't show up in the lists. "Not in the Files tab" doesn't mean "not transferred".

## 7. Summary { #summary }

- Automated extraction tools reassemble sessions and lay out files, images, emails, credentials, DNS and host details. They're fast, but **guesses** such as OS, login success and direction are mixed in.
- NetworkMiner 3.2 free edition reads pcap and writes files to `~/.local/share/NetworkMiner/AssembledFiles/server-IP/protocol-port/` (on Windows, `%LocalAppData%\NetworkMiner\`). **[Changed]** Since 3.0 the output path has moved and the Anomalies tab has gone.
- **[Caution]** The free edition can't open pcapng. Converting truncates nanoseconds to microseconds and drops pcapng-only details, so keep the original separately.
- Traps confirmed in this lab: OS decided from the User-Agent alone; MAC and vendor from loopback or beyond a router; failed logins also shown as `Unknown`; unparsed authentication (OAUTHBEARER) left out; folder names aren't direction; error pages saved as files; Korean shown as `?`; times fixed to UTC (free edition).
- Cut big captures down first, then open them. CapLoader is a Windows GUI that helps with reduction by indexing flows; on Linux, `tshark -z conv` with `tcpdump`/`editcap` does the job, and Arkime at large scale.

## Review questions { #review }

**Question 1. (pcapng)** A colleague dropped `incident.pcapng`, saved from Wireshark, into NetworkMiner free edition and got only a warning window and nothing else. What do you tell them? What should they watch out for?

??? success "Answer and explanation"
    The free edition can't read pcapng. Convert it with `editcap -F pcap incident.pcapng incident.pcap` (or `tshark -F pcap`) and open that. But conversion truncates times to microseconds and drops pcapng-only information such as packet comments and interface details. Leave the original pcapng as it is, record the converted file's hash and the conversion command, and use it only as a working copy.

**Question 2. (Operating system)** The Hosts tab shows `10.10.6.77 (Windows)`. A colleague wants to write "the attacker's PC runs Windows" in the report. What needs checking?

??? success "Answer and explanation"
    Expand it and see **what evidence** led to "Windows". If, as in this lab, the only evidence is a User-Agent, that's text the sender can make up. Fingerprints such as TTL and TCP window size also change with the capture point and devices in between (NAT, proxies). Record the tool's estimate as something like "shows characteristics consistent with Windows", and confirm from endpoint records or other evidence.

**Question 3. (Direction)** Looking only at the folders rather than the Files tab, a colleague says "`customers.csv` is under `AssembledFiles/203.0.113.40/TCP-21000/`, so it was downloaded from the external server". Right?

??? success "Answer and explanation"
    The folder name is only **the server-side IP and port**, not the direction the file travelled. In this lab, `notes.txt`, which the PC **uploaded**, also sat in the FTP server's IP folder. Check the Source host and Destination host in the Files tab, or `RETR` (download) and `STOR` (upload) on the FTP control connection. If `customers.csv` went up with `STOR`, it wasn't downloaded; it may be **exfiltration**.

**Question 4. (Credentials)** The Credentials tab shows three passwords for the same account, all with Valid login Unknown. What do you do?

??? success "Answer and explanation"
    Check each row's frame and the server reply straight after it to separate successes from failures: `235`/`535` for SMTP, `230`/`530` for FTP, and for HTTP the response code and what follows (a redirect, a cookie being issued). Several failed passwords may point to guessing; if one succeeded, treat the account as exposed and act on it. And since there may be authentication methods the tool doesn't parse, don't conclude there was no exposure just because something isn't in this tab.

**Question 5. (Scale)** You have full packet capture at the perimeter piling up at 200 GB a day. You want to find one suspect PC's file downloads within a week of it. Should you put the whole week into NetworkMiner?

??? success "Answer and explanation"
    That's not a good fit. NetworkMiner extracts and writes every file, so it's very slow on big data. First narrow down the PC and the time window of interest using flows, Zeek logs or proxy logs, then open a small pcap cut out with BPF, as in `tcpdump -r … -w … 'host <that PC>'`. Indexing tools such as CapLoader (Windows) or Arkime help with choosing what to cut out.

**Question 6. (Korean text)** In the Messages tab there's an email whose subject shows as `?? ?? ??`. What can you tell from that, and what can't you?

??? success "Answer and explanation"
    You can guess that the subject had non-ASCII characters (such as Korean) in it, but you can't tell what it said. In this lab, Korean showed up as `?` under Mono on Linux. Open the extracted `.eml` with another tool, such as the Python `email` library (the script from lesson 4.2), and decode the encoded-words to check. Don't use garbled characters on screen as evidence of "no subject" or "a strange email".

## References { #references }

- Tools used in the working environment: NetworkMiner 3.2 free edition, Mono 6.8.0.105, Xvfb, dumpcap, tshark, editcap and mergecap 4.2.2, Python 3.13 (`http.server`), pyftpdlib, dnspython, OpenSSL 3.0.13, curl. Output was produced in the afternoon of 2026-12-10 (KST).
- Netresec, [NetworkMiner product page](https://www.netresec.com/?page=NetworkMiner) (free and Professional features, 3.2 change log), [NetworkMiner 3.0 Released](https://www.netresec.com/?page=Blog&month=2025-04&post=NetworkMiner-3-0-Released), [How to Install NetworkMiner in Linux](https://www.netresec.com/?page=Blog&month=2025-04&post=How-to-Install-NetworkMiner-in-Linux). Checked: 2026-12-10.
- Netresec, [CapLoader 2.0 Released](https://netresec.com/?b=256dbbc), [CapLoader 2.1.0 Released](https://netresec.com/?b=265c041). Checked: 2026-12-10.
- In this series: [4.2](smtp-dialogue.md) (the mail capture and credentials), [3.7 FTP](../part-3/ftp.md) (data connections), [3.10](../part-3/lab-smb-file-recovery.md) (matching counts and hashes after extracting files).

!!! note "About this page"
    A personal study note, rewritten from a range of learning materials. The servers, traffic and captures were built and run first-hand, and the NetworkMiner screenshots were taken in this environment. The case, accounts and addresses are hypothetical.
