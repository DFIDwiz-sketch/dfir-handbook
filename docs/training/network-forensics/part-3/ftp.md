---
title: "3.7 — FTP: two connections, active and passive modes, FTPS and SFTP"
tags:
  - training
  - network-forensics
  - ftp
  - file-transfer
---

# 3.7 — FTP: two connections, active and passive modes, FTPS and SFTP { #ftp }

!!! abstract "Scope of this lesson"
    - Why FTP uses **separate connections for commands and for data**, and the advantages and traps that creates for an investigation
    - Reading the commands on the control connection (USER, PASS, PASV, PORT, RETR, STOR and so on) and the three-digit reply codes
    - Passive mode (PASV, EPSV) and active mode (PORT, EPRT): who opens the data connection
    - Capturing a session from a practice server and pulling commands and files out with tshark (tested)
    - [Caution] In active mode, if the server connects from a port other than 20, Wireshark doesn't recognise the data connection (tested, and confirmed in the source)
    - Looking at the same session with Zeek and as flows. What Zeek's `ftp.log` **leaves out by default**
    - What disappears once FTPS (AUTH TLS) is switched on, and why SFTP and SCP aren't FTP at all

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this working environment (Ubuntu 24.04) in the early hours of 2026-12-10 (KST). Two private addresses (`10.10.1.30`, `10.10.6.40`) were added to the loopback device to stand in for a server and a client. The server is Python's pyftpdlib 2.2.0, the client is the `ftplib` module from the Python 3.13 standard library, capture used dumpcap 4.2.2, analysis used tshark 4.2.2 and Zeek 9.0.1 (the official Docker image), flows used nfpcapd and nfdump 1.7.3, and the certificate was made with OpenSSL 3.0.13. The case is **(Hypothetical)**, and the account and passwords were made up for practice.

## 1. Situation: an FTP connection in the small hours { #situation }

**(Hypothetical)** There's an old in-house FTP server (`10.10.1.30`) used to swap design drawings with contractors. A colleague going through the flows asks: "In the small hours, user PC `10.10.6.40` connected to port 21 on this server, but the port 21 connection is only a few KB. Straight after that there are a handful of connections between the two machines on high ports I've never seen before. What are they all?"

To answer that, you need to know that FTP **doesn't do its work over a single connection**. The port 21 connection was small because only **commands** went over it, and the high-port connections very likely carried the actual **files**. In this lesson we'll get to grips with that structure, then build a session of the same shape ourselves and read it in turn as packets, as Zeek logs and as flows.

## 2. Why FTP is still worth knowing { #why-ftp }

Browsers have already dropped FTP (section 9). So why does an investigator still need to know it?

First, **there's plenty of it about**. It's still used by multifunction printers' "scan to FTP", factory equipment and old business systems, web hosting uploads and bulk file exchange with contractors. Second, **attackers use it too**. Stolen data gets uploaded to an attacker's FTP server, and infected PCs sometimes swap commands and files over FTP. MITRE ATT&CK has separate entries for using file transfer protocols as a communication channel (T1071.002) and for exfiltrating over an unencrypted protocol (T1048.003). Third, **it's a protocol investigators can be grateful for**. Because it's plaintext, the packets alone give you the account name, the password, the file names and even the file contents. Very few protocols show you that much these days.

## 3. Two connections { #two-connections }

**Analogy: ordering from a warehouse by phone.** You ring the warehouse and say "please send the box on shelf 3" (a command), and the box doesn't come down the phone line but on **a separate truck** (the data). The phone is only for placing orders and confirming "sent" and "received". Order several boxes and the truck turns up several times. That's the relationship between FTP's control connection and its data connection.

**Where the analogy breaks down.** Normally the person placing the order decides where the truck goes. In FTP, **who sends the truck (who opens the data connection)** depends on the mode. And an FTP truck only ever carries **one** box. A new data connection opens for every file and every directory listing, and closes once it's been sent.

**How it actually works.** The client opens a control connection to **TCP 21** on the server. Over it, the client sends commands as human-readable English words (`USER`, `RETR` and so on), and the server sends back replies that start with a three-digit number. Each time a file or directory listing is transferred, **a second TCP connection** is opened separately. Its address and port are settled by the conversation inside the control connection. That's exactly why firewalls, NAT and analysis tools all find FTP awkward: you have to **read the content** of the control connection to know where the next connection will go.

**Figure 1. Control and data connections (passive mode, downloading one file)**

```mermaid
sequenceDiagram
    participant C as Client<br/>10.10.6.40
    participant S as Server<br/>10.10.1.30
    C->>S: Open control connection, TCP 21
    S-->>C: 220 greeting
    C->>S: USER, PASS
    S-->>C: 230 logged in
    C->>S: PASV
    S-->>C: 227 (10,10,1,30,195,85) = port 50005
    C->>S: Open data connection, TCP 50005
    C->>S: RETR plan-v2.bin (on control connection)
    S-->>C: 125 transfer starting (on control connection)
    S->>C: File contents (on data connection)
    S-->>C: 226 transfer complete (on control connection)
```

**What to look for:** Only the arrow carrying the file contents (second from the bottom) is on the data connection; everything else is on the control connection. And **port 50005 for the data connection appears only in the 227 reply** inside the control connection. If you can't read the control connection, you can't tell that the connection to port 50005 is part of FTP.

### 3.1 Commands and replies on the control connection { #commands }

I've picked out only the commands and replies you'll come across often in investigations. Commands aren't case-sensitive, and lines end in CRLF.

| Command | Meaning | What it means for an investigation |
| --- | --- | --- |
| `USER`, `PASS` | Account name, password | Visible as is over plaintext. Redact in reports |
| `AUTH TLS` | Encrypt with TLS from here on | Commands after this aren't visible (section 7) |
| `CWD`, `PWD` | Change directory, current directory | Needed to work out a file's full path |
| `TYPE I`, `TYPE A` | Binary or text (ASCII) transfer | With ASCII, line endings may change and so may the hash |
| `PASV`, `EPSV` | Request passive mode | The data port is in the reply (227, 229) |
| `PORT`, `EPRT` | Active mode: connect to me here | The client's address and port are in the argument |
| `LIST`, `NLST`, `MLSD` | Directory listing | The listing itself arrives over a data connection. Shows the files present at that moment |
| `RETR` | Download | File goes server → client |
| `STOR`, `APPE`, `STOU` | Upload, append, upload under a unique name | File goes client → server |
| `DELE`, `RNFR`/`RNTO`, `MKD`, `RMD` | Delete, rename, make and remove directories | Covering tracks or getting set up |
| `REST`, `SIZE` | Restart offset, file size | Resuming an interrupted transfer |

You can roughly read a reply code by its first digit. **1xx** means "started, keep waiting" (125, 150); **2xx** means "done, success" (200, 226 transfer complete, 227 passive mode address, 229 extended passive mode, 230 logged in); **3xx** means "I need more information" (331 send your password); **4xx** means "temporary failure, you can try again" (425 can't open data connection, 421 service closing); and **5xx** means "permanent failure" (530 login failed, 550 file not found or no permission). In an investigation, **whether there was a 226** matters. If there's a `RETR` command but no 226, the transfer may never have finished.

### 3.2 Passive mode: the client opens the data connection { #passive }

When the client sends `PASV`, the server opens a port for data and announces it with `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`. The first four numbers are the address and the last two are the port. The port is worked out as **p1 × 256 + p2**. For example, `(10,10,1,30,195,85)` means port 195 × 256 + 85 = **50005** on `10.10.1.30`. The client then opens a connection to that port (Figure 1).

`EPSV` is the extended version that came about because of IPv6 and NAT (RFC 2428). Its reply carries **only the port**, as in `229 Entering Extended Passive Mode (|||6446|)`, and the address is the same as the control connection's. Since the address isn't in the conversation, NAT devices don't need to rewrite the content.

Passive mode has the client opening an outbound connection, which sits nicely with client-side firewalls, so most clients today use it by default. The catch is that the server has to accept connections on a number of high ports, so server admins usually set a **passive port range** (50000–50010 on this practice server).

### 3.3 Active mode: the server opens the data connection { #active }

When the client sends `PORT h1,h2,h3,h4,p1,p2`, it's opening a port on its own side and saying "connect to me here". The server then opens a connection **back** to that address and port. RFC 959 sets the server's default data port to the one just below the control port (L-1), which for a server on 21 is **port 20**. There's also an extended version that includes the address family, as in `EPRT |1|10.10.6.40|46195|`.

**Figure 2. Which way the data connection opens in active mode**

```mermaid
sequenceDiagram
    participant C as Client<br/>10.10.6.40
    participant S as Server<br/>10.10.1.30
    C->>S: PORT 10,10,6,40,137,187 (on control connection)
    Note over C: Waits on port 35259
    S->>C: Open data connection<br/>some server port → client 35259
    S-->>C: 200 (on control connection)
    C->>S: RETR plan-v2.bin
    S->>C: File contents (on data connection)
    S-->>C: 226 transfer complete
```

**What to look for:** The data connection's arrow points **from the server to the client**. If you only see that connection in firewall logs or flows, it looks like "the server connected to the user's PC first", which would normally be a suspicious direction. Once you know it's FTP active mode, it's perfectly natural. Turn that around, though: before you wave off an inbound connection from an outside server to an internal PC as "probably active FTP", check whether the PC sent a `PORT` to port 21 on that server just beforehand. We'll see for ourselves in section 5 that the server's source port isn't necessarily 20.

**Why is the `PORT` port 1024 or above?** In active mode, the port the client announces is almost always 1024 or higher (like 35259 in Figure 2). There are two reasons. First, on Unix-like systems ports below 1024 are **privileged ports** that need administrator rights to open, so an ordinary FTP client waits on a high ephemeral port handed out by the operating system. Second, servers block it too. `PORT` is a request to "connect to this port at this address", so by writing another machine's address and port you can use the FTP server as **a stepping stone that connects on your behalf** (the FTP bounce attack). That's why the FTP security recommendations (RFC 2577) advise servers not to open data connections to ports below 1024. Turn that around: if a `PORT` in a capture names an address that isn't the client itself, or a well-known port like `25`, `80` or `445`, suspect **an attempt to use the server as a stepping stone** rather than a normal transfer.

### 3.4 Capture filters: by port or by address? { #capture-filter }

The difference between the two modes shows up as soon as you choose a capture filter (BPF, [lesson 1.7](../part-1/bpf.md)) for FTP.

- **With only `tcp port 21`** you keep just the control connection. Commands, file names and the account are visible, but **none of the file contents** survive.
- **`tcp port 21 or tcp port 20`** only works when active-mode data comes from the server's port 20, the RFC 959 default. Passive-mode data connections go to the server's high ports (50000 to 50010 on this practice server), so they're all lost. Working through the connection list in section 5, the only things this filter would catch in this capture are the two control connections (streams 0 and 4). The practice server opened its active-mode connections from ports other than 20 as well (40123 and 55019), so all five data connections would be lost.
- **Capturing by the server's address (`host 10.10.1.30`)** is the most reliable. That's what section 4.1 did. Every connection to or from that server survives, whatever the port or mode. If you don't know the server, or there are several, capturing by the suspect client's address works too.
- If the volume is too high and you need to narrow it down, you can combine **the control port with the server's passive port range** (`tcp port 21 or tcp portrange 50000-50010`). But you need to know the server's configuration, and you can still miss active mode, so it's safer to add an address condition.

In short, capture FTP **by address, not by port**, because the data connection's port is settled on the fly in the conversation inside the control connection.

## 4. Small example: capturing a session with a practice server { #small-example }

### 4.1 Setting up and capturing { #capture }

**Goal.** Build a session of the same shape as the situation in section 1 and capture it as packets. We'll open two sessions. The first uses passive mode: it gets the password wrong once, then logs in, lists the folder, downloads the drawing and uploads a report. The second uses active mode: it lists the folder and downloads the same drawing.

??? note "mkfiles.py, ftpd.py, client.py (practice files, server and client)"
    ```python
    # Practice files: a 200 KB "drawing" on the server and a small report to upload
    import os, random
    random.seed(37)
    os.makedirs('srv/scans', exist_ok=True)
    open('srv/scans/plan-v2.bin', 'wb').write(bytes(random.getrandbits(8) for _ in range(204800)))
    open('report.txt', 'w').write('weekly report (practice file)\n' * 200)
    ```

    ```python
    # Practice FTP server (hypothetical case): 10.10.1.30:21, one account, passive ports 50000-50010
    # python ftpd.py      -> plain FTP
    # python ftpd.py tls  -> explicit FTPS (AUTH TLS required, data channels encrypted too)
    import os, sys
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
    from pyftpdlib.servers import FTPServer
    tls = len(sys.argv) > 1 and sys.argv[1] == 'tls'
    auth = DummyAuthorizer()
    auth.add_user('scanner', 'practice-only', os.path.abspath('srv'), perm='elradfmw')
    h = TLS_FTPHandler if tls else FTPHandler
    if tls:
        h.certfile, h.keyfile = 'cert.pem', 'key.pem'
        h.tls_control_required = h.tls_data_required = True
    h.authorizer = auth
    h.passive_ports = range(50000, 50011)
    h.banner = 'practice ftp ready'
    FTPServer(('10.10.1.30', 21), h).serve_forever()
    ```

    ```python
    # Practice FTP client (hypothetical case): 10.10.6.40 -> 10.10.1.30
    # Session 1: passive mode; one failed login first, then LIST, RETR, STOR
    # Session 2: active mode; LIST, RETR (plain FTP only)
    import ftplib, io, ssl, sys, time
    tls = len(sys.argv) > 1 and sys.argv[1] == 'tls'
    def session(pasv, wrong_first=False):
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE   # self-signed practice certificate
            f = ftplib.FTP_TLS(context=ctx, source_address=('10.10.6.40', 0))
        else:
            f = ftplib.FTP(source_address=('10.10.6.40', 0))
        f.connect('10.10.1.30', 21)
        if wrong_first and not tls:
            try: f.login('scanner', 'wrong-password')
            except ftplib.error_perm as e: print('login failed:', e)
        f.login('scanner', 'practice-only')      # FTP_TLS sends AUTH TLS before USER
        if tls: f.prot_p()                       # PBSZ 0 + PROT P: encrypt the data channels as well
        f.set_pasv(pasv)
        f.cwd('scans'); f.retrlines('LIST')
        buf = io.BytesIO(); f.retrbinary('RETR plan-v2.bin', buf.write)
        print('downloaded', len(buf.getvalue()), 'bytes,', 'passive' if pasv else 'active')
        if pasv:
            with open('report.txt', 'rb') as r: f.storbinary('STOR report.txt', r)
        f.quit()
    session(True, wrong_first=True)
    time.sleep(2)
    if not tls: session(False)
    ```

```bash
ip addr add 10.10.1.30/32 dev lo
ip addr add 10.10.6.40/32 dev lo
python3 -m venv ftpvenv && ftpvenv/bin/pip install pyftpdlib pyopenssl
ftpvenv/bin/python mkfiles.py
dumpcap -q -i lo -f 'host 10.10.1.30' -P -w ftp.pcap &
ftpvenv/bin/python ftpd.py &
ftpvenv/bin/python client.py
```

- The two `ip addr add … dev lo` lines: add a private address for the server and one for the client to the loopback device. It's a practice set-up that makes one machine look like two. You need admin rights for it.
- `python3 -m venv …`: create a practice virtual environment and install the FTP server library (pyftpdlib) and pyOpenSSL, which TLS needs.
- `mkfiles.py`: create the 200 KB (204,800-byte) drawing to keep on the server and the report to upload. The random seed is fixed, so you get the same file every time.
- `dumpcap … -f 'host 10.10.1.30' -P -w ftp.pcap &`: capture only the packets on loopback that involve the server's address and save them in pcap format (`-P`). If you have tcpdump, `tcpdump -i lo -w ftp.pcap host 10.10.1.30` does the same job.
- `ftpd.py &`: start the practice server. Using port 21 needs admin rights.
- `client.py`: run the two sessions one after the other. When it's finished, stop the server and dumpcap.

**(Actual output)** (client output)

```text
login failed: 530 Authentication failed.
-rw-r--r--   1 root     root       204800 Dec 09 19:14 plan-v2.bin
downloaded 204800 bytes, passive
-rw-r--r--   1 root     root       204800 Dec 09 19:14 plan-v2.bin
-rw-r--r--   1 root     root         6000 Dec 09 19:14 report.txt
downloaded 204800 bytes, active
```

The time in the listing (`Dec 09 19:14`) is the file modification time, stamped in the server process's time zone (UTC). In KST that's 04:14 on 10 December. The second listing shows the `report.txt` uploaded in the first session.

### 4.2 Reading the control connection { #read-control }

```bash
tshark -r ftp.pcap -Y ftp -T fields -E separator='|' \
  -e tcp.stream -e ip.src -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg
```

- `-Y ftp`: keep only packets decoded as the FTP control connection.
- `-T fields -e …`: pull out just the fields we need. `tcp.stream` is the number given to each TCP connection; the rest are the command, its argument, the reply code and the reply text.
- `-E separator='|'`: separate the fields with `|`.

**(Actual output)** (first session, stream 0)

```text
0|10.10.1.30|||220|practice ftp ready
0|10.10.6.40|USER|scanner||
0|10.10.1.30|||331|Username ok, send password.
0|10.10.6.40|PASS|wrong-password||
0|10.10.1.30|||530|Authentication failed.
0|10.10.6.40|USER|scanner||
0|10.10.1.30|||331|Username ok, send password.
0|10.10.6.40|PASS|practice-only||
0|10.10.1.30|||230|Login successful.
0|10.10.6.40|CWD|scans||
0|10.10.1.30|||250|"/scans" is the current directory.
0|10.10.6.40|TYPE|A||
0|10.10.1.30|||200|Type set to: ASCII.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,89).
0|10.10.6.40|LIST|||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|TYPE|I||
0|10.10.1.30|||200|Type set to: Binary.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,85).
0|10.10.6.40|RETR|plan-v2.bin||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|TYPE|I||
0|10.10.1.30|||200|Type set to: Binary.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,86).
0|10.10.6.40|STOR|report.txt||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|QUIT|||
0|10.10.1.30|||221|Goodbye.
```

**Result.** The whole session reads straight off the screen. Both the wrong password (`wrong-password`) and the right one are visible **in plaintext**, and the login succeeded with 230 after the 530. In the `scans` folder it listed the contents (LIST), downloaded the drawing (RETR) and uploaded the report (STOR). All three ended with 226. A fresh `PASV` was sent for each data connection, and the ports were 195 × 256 + 89 = 50009, 195 × 256 + 85 = 50005 and 195 × 256 + 86 = 50006.

**Interpretation.** In a real incident this output is strong evidence. Be careful about two things, though. First, this is **evidence that contains passwords**. Redact the passwords in reports and shared material, and store the originals with restricted access. Second, a single wrong password could just be a typo. Dozens or hundreds of 530s in quick succession are what password guessing looks like.

### 4.3 Data connections and pulling out files { #extract-files }

Wireshark and tshark read the `227` reply and mark connections to that port as **FTP data**. They also note which command each data connection belongs to.

```bash
tshark -r ftp.pcap -Y ftp-data -T fields -e tcp.stream -e ftp-data.setup-method \
  -e ftp-data.command -e ftp-data.current-working-directory | sort -u
mkdir exp && tshark -r ftp.pcap -q --export-objects ftp-data,exp
ls -l exp && sha256sum exp/* srv/scans/plan-v2.bin
```

- The first command: for each connection recognised as FTP data, show how it was set up (PASV/PORT), which command it was the result of and what the working folder was at the time. `sort -u` leaves one line per connection.
- `--export-objects ftp-data,exp`: write the contents of the FTP data connections out as files in the `exp` folder. The file names come from the `RETR`/`STOR` arguments.
- `sha256sum`: compare the extracted files with the original on the server.

**(Actual output)** (first 16 characters of each hash)

```text
1	PASV	LIST	scans
2	PASV	RETR plan-v2.bin	scans
3	PASV	STOR report.txt	scans
-rw-r--r-- 1 root root 204800 Dec  9 19:15 plan-v2.bin
-rw-r--r-- 1 root root   6000 Dec  9 19:15 report.txt
bf98133a9a99b78e  exp/plan-v2.bin
a644b37e94734137  exp/report.txt
bf98133a9a99b78e  srv/scans/plan-v2.bin
```

**Result.** All three data connections from the first session (streams 1–3) were recognised as FTP data, and the downloaded drawing and uploaded report came out with **the same hashes** as the originals. The drawing went over as binary (`TYPE I`), so not a single byte changed. Bear in mind that a file moved with `TYPE A` (ASCII) can have its line endings changed, so its hash may not match the original.

But something's missing. The second session (active mode) downloaded the drawing again, yet the list above only has **streams 1–3**.

## 5. Example with a condition: the connection the tool missed in active mode { #active-mode-trap }

**Goal.** Find out why the second session's data connection is missing, and pull the file out by hand.

```bash
tshark -r ftp.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields \
  -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport
```

- The filter: keep only packets with SYN set and ACK not set, in other words **the packets that start a connection**. You can see at a glance who opened a connection to whom.

**(Actual output)**

```text
0	10.10.6.40	36811	10.10.1.30	21
1	10.10.6.40	33909	10.10.1.30	50009
2	10.10.6.40	36771	10.10.1.30	50005
3	10.10.6.40	52881	10.10.1.30	50006
4	10.10.6.40	34909	10.10.1.30	21
5	10.10.1.30	40123	10.10.6.40	46195
6	10.10.1.30	55019	10.10.6.40	35259
```

**Result.** Streams 5 and 6 are connections **the server opened to the client**. They match the second session's `PORT 10,10,6,40,180,115` (= 46195) and `PORT 10,10,6,40,137,187` (= 35259). But the server's source ports aren't 20; they're **40123 and 55019**. This practice server (pyftpdlib) opens active-mode connections from an arbitrary port.

**So why did tshark miss them?** If you look at the source of Wireshark's FTP dissector (`epan/dissectors/packet-ftp.c`), when it sees a `PORT` command it registers **"server port 20 ↔ the port the client gave"** as an FTP data connection. The server-side port is hard-wired to RFC 959's default of 20. If the server connects from another port, as this one did, the pair it registered doesn't match and the connection is left as plain TCP. Both version 4.2.2 and the latest source as of 2026-12-09 work this way. Some real-world server software doesn't use port 20 either, depending on how it's configured, so always keep this trap in mind with active-mode sessions.

**Pulling it out by hand.** Even if the tool doesn't recognise it, the contents are in the packets. We'll stitch the TCP stream together and write it straight to a file.

```bash
tshark -r ftp.pcap -q -z follow,tcp,raw,6 | sed -n '/^Node 1:/,/^=====/p' | sed '1d;$d' \
  | tr -d '\t\n' | python3 -c 'import sys,binascii; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))' \
  > active-retr.bin
ls -l active-retr.bin && sha256sum active-retr.bin
```

- `-z follow,tcp,raw,6`: print the contents of stream 6, in order, as hex. After the header come the `Node 0:` and `Node 1:` lines, and the contents start after those.
- `sed -n '/^Node 1:/,/^=====/p' | sed '1d;$d'`: select from the `Node 1:` line to the final separator, then delete those two lines so **only the content lines** remain.
- `tr -d '\t\n'`: strip the newlines and tabs to join the hex into one line. This approach only works for **a connection where only one side sent data**. If both sides sent data, Node 1's lines start with a tab, so you'd need to filter those out separately.
- `python3 -c …unhexlify…`: turn the hex back into the original bytes and write them to a file.

**(Actual output)**

```text
-rw-r--r-- 1 root root 204800 Dec  9 19:15 active-retr.bin
bf98133a9a99b78e
```

The size and hash match the original. That confirms the second session downloaded **the same drawing** as well.

**Interpretation.** A tool's "export" list is a list of **what the tool recognised**, not a list of **what's in the packets**. When the server uses a port other than 20 in active mode, as here, a report that relies only on the export will say "the drawing was downloaded once", when in fact it was twice. Getting into the habit of counting the `RETR`/`STOR` commands and 226 replies on the control connection, and checking that against the number of exported files, will catch gaps like this.

## 6. The same session through Zeek and as flows { #zeek-and-flows }

### 6.1 Zeek { #zeek }

```bash
docker run --rm -v "$PWD":/w -w /w zeek/zeek:9.0.1 sh -c \
  'zeek -C -r ftp.pcap && zeek-cut user password command arg reply_code data_channel.passive data_channel.orig_h data_channel.resp_h data_channel.resp_p < ftp.log'
```

- `zeek -C -r ftp.pcap`: read the pcap and write logs. `-C` turns off checksum validation (loopback captures often have blank checksums).
- `zeek-cut …`: pull just the fields we need out of `ftp.log`. `data_channel.*` is the data connection address and port as Zeek worked them out.

**(Actual output)**

```text
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50009
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50005
scanner	<hidden>	RETR	ftp://10.10.1.30/./scans/plan-v2.bin	226	-	-	-	-
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50006
scanner	<hidden>	STOR	ftp://10.10.1.30/./scans/report.txt	226	-	-	-	-
scanner	<hidden>	PORT	10,10,6,40,180,115	200	F	10.10.1.30	10.10.6.40	46195
scanner	<hidden>	PORT	10,10,6,40,137,187	200	F	10.10.1.30	10.10.6.40	35259
scanner	<hidden>	RETR	ftp://10.10.1.30/./scans/plan-v2.bin	226	-	-	-	-
```

**Result.** Zeek logged **both** `RETR`s and recognised the active-mode data connections as well (in `conn.log`, the connections matching streams 5 and 6 show the service as `ftp-data`). That seems to be because Zeek only waits for a `PORT` data connection as "server address → client address:port" and doesn't care about the server-side port. The password field shows `<hidden>` by default.

But this log has **no failed login**. There's no `USER`, `PASS`, `LIST` or `CWD` either. By default, Zeek's `ftp.log` only records commands listed in `FTP::logged_commands`, and in 9.0.1 that list was `APPE, DELE, RETR, STOR, STOU, ACCT, PORT, PASV, EPRT, EPSV` (checked directly). To see failed logins, load a script that widens the list.

```bash
printf 'redef FTP::logged_commands += { "USER", "PASS" };\n' > log-login.zeek
docker run --rm -v "$PWD":/w -w /w zeek/zeek:9.0.1 sh -c \
  'mkdir -p l && cd l && zeek -C -r ../ftp.pcap ../log-login.zeek && zeek-cut user password command arg reply_code reply_msg < ftp.log | head -4'
```

- `redef FTP::logged_commands += { … }`: a one-line Zeek script that adds `USER` and `PASS` to the list of commands to log.
- `mkdir -p l && cd l`: run in a different folder so we don't overwrite the earlier logs.

**(Actual output)**

```text
scanner	-	USER	scanner	331	Username ok, send password.
scanner	<hidden>	PASS	<hidden>	530	Authentication failed.
scanner	<hidden>	USER	scanner	331	Username ok, send password.
scanner	<hidden>	PASS	<hidden>	230	Login successful.
```

Now the 530 shows up. If you're investigating with logs from a Zeek that's already in production, remember that **depending on how that Zeek was configured**, failed logins may never have been recorded in the first place. "There's no 530 in ftp.log" doesn't mean "there were no failed logins". For Zeek logs in general, see [Zeek](../../../network/zeek/index.md) and [lesson 2.8](../part-2/zeek.md).

### 6.2 Flows { #flows }

What does the same pcap look like once it's turned into flows? This is exactly what the colleague in section 1 was looking at.

```bash
mkdir flows && TZ=UTC nfpcapd -r ftp.pcap -w flows -t 300
TZ=Asia/Seoul nfdump -R flows -q -B -O tstart -o 'fmt:%ts %td %sa %sp %da %dp %ipkt %opkt %ibyt %obyt'
```

- `nfpcapd -r ftp.pcap -w flows`: build flow files from the pcap ([lesson 3.3](nfcapd-nfdump.md)).
- `-B`: combine both directions on one line. `%ibyt` is the bytes sent from the left side to the right side, and `%obyt` is the other direction ([lesson 3.5, section 6.2](lab-lateral-movement.md#bidirectional)).

**(Actual output)**

```text
2026-12-10 04:14:56.739     00:00:03.009       10.10.6.40  36811       10.10.1.30     21       22       25     1321     1958
2026-12-10 04:14:59.745     00:00:00.001       10.10.1.30  50009       10.10.6.40  33909        4        4      284      216
2026-12-10 04:14:59.747     00:00:00.000       10.10.1.30  50005       10.10.6.40  36771        7        7   205172      372
2026-12-10 04:14:59.748     00:00:00.000       10.10.1.30  50006       10.10.6.40  52881        3        5      164     6268
2026-12-10 04:15:01.749     00:00:00.004       10.10.6.40  34909       10.10.1.30     21       16       17      981     1315
2026-12-10 04:15:01.751     00:00:00.000       10.10.1.30  40123       10.10.6.40  46195        5        3      403      164
2026-12-10 04:15:01.752     00:00:00.000       10.10.1.30  55019       10.10.6.40  35259        9        6   205276      320
```

**Result.** Both port 21 connections are a few KB each. The files travelled in two of the high-port connections (the third and seventh lines), about 205 KB apiece: the 204,800-byte file plus IP and TCP headers. The 6,268 bytes on the fourth line (`%obyt`, the amount sent by the client on the right) is the uploaded report (6,000 bytes).

**Interpretation.** Flows alone let you say three things: ① when the port 21 control connection happened and how long it lasted; ② that straight afterwards there were short connections **between the same two addresses**, two of which carried about 200 KB from the server to the client; and ③ that one connection carried about 6 KB from the client to the server. But **there are no file names, no account and no indication of success**. And there are two things to watch out for. On the passive-mode lines, `-B` put the server on the left, but the side that actually opened the connection was the client (both ports are 1024 or above, so `-B` can't make a guess). On the active-mode lines, the server opened the connection. Flows make it hard to tell these apart; you need Zeek's `conn.log` (which looks at the SYN and records the side that opened the connection as `orig`) or the packets. Also, because the data ports are decided by **the conversation inside** the control connection, the most flows can do is group high-port connections between the same two addresses that overlap in time as "probably FTP data".

## 7. FTPS and SFTP { #ftps-sftp }

### 7.1 FTPS: FTP wrapped in TLS { #ftps }

FTPS is FTP with its commands and data **wrapped in TLS** (RFC 4217). It comes in two flavours.

- **Explicit FTPS**: connect to port 21 as usual, then start TLS with the `AUTH TLS` command. After that, `PBSZ 0` and `PROT P` agree that the data connections will be encrypted too. These days, when people say FTPS they usually mean this.
- **Implicit FTPS**: the older approach, which uses TLS from the very start. By convention it uses **port 990** (control).

What FTPS means for an investigator is simple. **Commands after `AUTH TLS` aren't visible**. That includes the account, the file names and, crucially, **the data ports set by `PASV`/`PORT`**. So the content no longer gives you any grounds for tying a data connection to its control connection. Firewalls can't know the data port in advance for the same reason, so FTPS servers often set a passive port range and open the whole range.

### 7.2 Checking it ourselves: after `AUTH TLS` { #ftps-capture }

I re-ran the server and client from section 4 with the `tls` argument. The certificate is a self-signed one made for practice (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=ftp.example.com`). The client runs just the one passive-mode session.

```bash
tshark -r ftps.pcap -Y ftp -T fields -E separator='|' -e tcp.stream -e ip.src \
  -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg
tshark -r ftps.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e tcp.stream -e tcp.dstport
tshark -r ftps.pcap -Y 'tls.handshake.type==2' -T fields -e tcp.stream -e tls.handshake.extensions.supported_version
```

- First: read the FTP control connection with the same command as in section 4.2.
- Second: show the destination port of each connection.
- Third: show the TLS version actually chosen, from the server's TLS reply (ServerHello). `0x0304` is TLS 1.3.

**(Actual output)**

```text
0|10.10.1.30|||220|practice ftp ready
0|10.10.6.40|AUTH|TLS||
0|10.10.1.30|||234|AUTH TLS successful.
```

```text
0	21
1	50009
2	50009
3	50009
```

```text
0	0x0304
1	0x0304
2	0x0304
3	0x0304
```

**Result.** The only commands you can read are `AUTH TLS` and its 234 reply. After that, the control connection and all three data connections are TLS 1.3. All three data connections went to port 50009 on the server, but the `227` reply that announced that number is encrypted and can't be seen. tshark's `--export-objects ftp-data` couldn't extract **a single file**. Zeek also logged the control connection as `ftp,ssl` and the three data connections simply as `ssl`. What's left to go on is the timing, order and size of the connections. One data connection took about 207 KB from the server (`resp_bytes` of 207,474 in `conn.log`), which fits the size of the drawing from section 4.

### 7.3 SFTP and SCP aren't FTP { #sftp }

The names are confusing, but **SFTP has nothing to do with FTP**. It's a separate file transfer protocol (the SSH File Transfer Protocol) that runs inside an SSH connection (usually TCP 22). There's only **one** connection, and the commands and the files are all encrypted inside it. With no split between control and data, there are no data ports to chase as with FTP; all you can see is the timing, duration and bytes in each direction of a single SSH connection. SCP runs over SSH too. And since OpenSSH 9.0 (April 2022), the `scp` command uses the **SFTP protocol** by default (section 9).

So if you see a connection that sent a large amount out over SSH (22), like the Saturday small-hours one in lesson 3.4, you have to infer from its **shape** whether it was an interactive shell or files sent with SFTP/SCP. If it's large in one direction rather than the small, steady packets of an interactive session, the weight falls on file transfer. You confirm it from the records at either end (shell history, SSH server logs, process records on the endpoint).

## 8. Interpreting it in a real investigation { #in-practice }

Back to the situation in section 1. Assuming we had the packets, here's what we found in sections 4–6, set out the way an incident report would.

**① Observed facts.** At 04:14:56 (KST) on 10 December, `10.10.6.40` connected to `10.10.1.30:21` over FTP. It failed to log in once (530) as the account `scanner`, succeeded (230) three seconds later, listed the `scans` folder, then downloaded `plan-v2.bin` (204,800 bytes) and uploaded `report.txt` (6,000 bytes). Two seconds later, a new session downloaded the same file once more in active mode. Both downloaded copies had the same SHA-256 as the original on the server.

**② Hypotheses.** Someone who knew the account's password may have taken the drawing in the small hours. The one wrong password could be a person going from memory, or a sign of trying several passwords. Downloading the same file twice in a row looks more like **a script or automated tool** than a person's hands (two seconds between sessions, around a millisecond between commands).

**③ Conclusions that need more evidence.** Before you can write "the drawing was exfiltrated", you need to check where the file went next (that PC's subsequent connections, any external transfer), who was using that PC at the time (the PC's logon records) and what the `scanner` account is meant for (if it's the account the multifunction printer uses for scanning, there's no reason for a person to use it). If the FTP server's own records are available (a transfer log such as xferlog), check them against what the packets show. And don't forget that `report.txt` was **uploaded**. In an incident, "what was left behind" matters as much as "what was taken".

Here's the order of checks I tend to use in investigations.

1. Find every `RETR`, `STOR`, `APPE`, `DELE` and `RNFR`/`RNTO` on the control connection, and check whether each one **ended with 226**.
2. Check whether the number of exported files matches the number of successful transfers from step 1. If it doesn't, look for the missed data connections as in section 5.
3. Record the hashes of the extracted files, and allow for line-ending differences in files moved with `TYPE A`.
4. Redact passwords in the report, and store the original pcap and logs with restricted access.
5. With FTPS or SFTP, infer from timing, order and size instead of content, and ask for the server-side logs.

## 9. 2026 supplement { #updates-2026 }

- **[Changed] Browsers have dropped FTP** (checked: 2026-12-09). Chrome began switching FTP off from pre-release builds in 86, made it effectively unusable from 88 and removed it completely in 95. Firefox disabled it by default in 88 and removed it in 90 (July 2021). The reasons given were the risks of plaintext transfer and a web centred on HTTPS. So FTP traffic today is likely to come **not from people using browsers** but from dedicated clients, scripts, devices and malware. [Deprecations and removals in Chrome 95](https://developer.chrome.com/blog/deps-rems-95), [Mozilla: Stopping FTP support in Firefox 90](https://blog.mozilla.org/security/2021/07/20/stopping-ftp-support-in-firefox-90/).
- **[Changed] `scp` is now SFTP** (checked: 2026-12-09). Since OpenSSH 9.0 (2022-04-08), the `scp` command uses the **SFTP protocol** by default instead of the old scp/rcp protocol. On the network both look like a single SSH connection, so flows show no difference, but keep the distinction in mind when you go looking for server-side logs (such as sftp-server's records). [OpenSSH 9.0 release notes](https://www.openssh.org/txt/release-9.0).
- **[Caution] Wireshark's active-mode assumption** (checked: 2026-12-09). As we saw in section 5, Wireshark's FTP dissector registers the data connection for a `PORT` command as coming from **port 20** on the server. Both 4.2.2 in this working environment and the latest source as of 2026-12-09 do this. If an active-mode session exports fewer files than there are `RETR`/`STOR` commands, suspect this assumption. [packet-ftp.c (Wireshark source)](https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-ftp.c).
- **[Supplement] FTP in ATT&CK** (checked: 2026-12-09). Using file transfer protocols such as FTP, FTPS, TFTP and SMB for command traffic is covered by T1071.002 (Application Layer Protocol: File Transfer Protocols), and exfiltrating data over an unencrypted protocol by T1048.003. [T1071.002](https://attack.mitre.org/techniques/T1071/002/), [T1048.003](https://attack.mitre.org/techniques/T1048/003/).

## 10. Summary { #summary }

- FTP uses a **control connection (TCP 21)** and a separate **data connection** opened afresh for each transfer. The data connection's port is set inside the control connection by `227`/`229` (passive) or `PORT`/`EPRT` (active).
- In passive mode the client opens the data connection; in active mode **the server** does. Active mode's server → client connections look suspicious but can be perfectly normal. Equally, before you dismiss one on that basis, check for the `PORT` just before it.
- Plaintext FTP shows you the account, password, file names and file contents. Verify extracted files by hash, and redact passwords in reports.
- A tool's export list is **what the tool recognised**. Wireshark assumes port 20 for the server in active mode, so it missed data connections that used another port. Count the commands and 226 replies and check them against each other.
- Zeek's `ftp.log` only records some commands by default. Failed logins (530) aren't visible with the default settings.
- Flows show you the shape, "a small port 21 connection plus short high-port connections between the same two addresses", but not file names or whether transfers succeeded.
- FTPS hides everything after `AUTH TLS`, so the grounds for linking data connections disappear too, and SFTP and SCP are protocols over SSH, separate from FTP. For both, infer from timing, order and size, and confirm with server logs.

## Review questions { #review }

**Question 1. (Working out the port)** The control connection contains the reply `227 Entering Passive Mode (198,51,100,7,78,52)`. Where will the client open the data connection? And what if it had been `229 Entering Extended Passive Mode (|||40021|)`?

??? success "Answer and explanation"
    In a 227 reply, the first four numbers are the address and the last two are the port. The port is 78 × 256 + 52 = **20,020**, so the client connects to `198.51.100.7:20020`. A 229 reply carries only the port, and the address is **the server address of the control connection**. So the client connects to port **40021** on the server the control connection went to. When you're hunting for data connections in flows, this calculation tells you the destination port in advance.

**Question 2. (Direction)** The firewall log shows a connection from source port 20 on the external address `203.0.113.50` to a high port on the internal PC `10.10.6.12`. A colleague says it's "an intrusion from outside into the PC". What should you check?

??? success "Answer and explanation"
    It could be a data connection in FTP **active mode**. Check whether the PC opened a control connection to `203.0.113.50:21` just beforehand, and whether that control connection contained `PORT 10,10,6,12,p1,p2` (or `EPRT`) with p1 × 256 + p2 equal to the destination port of the inbound connection. If so, it's normal FTP behaviour that the PC asked for (whether that FTP use is legitimate is a separate question). If there's no control connection or the ports don't match, you need to look for another explanation. Also remember that it can be active mode even when the source port isn't 20 (section 5).

**Question 3. (Gaps in the export)** An FTP session's control connection has five `RETR`s that ended with 226, but `--export-objects ftp-data` extracted only three files. What would you suspect, and how would you check?

??? success "Answer and explanation"
    First suspect data connections opened in active mode (`PORT`/`EPRT`). If the server connected from a port other than 20, Wireshark doesn't register it as FTP data (section 5). Pull out a list of connections from the SYN packets, find the ones that match the `PORT` ports, and extract their contents with `follow,tcp,raw`. Also check whether packets were dropped from the capture (part of a data connection is missing) or whether files with the same name overwrote each other. If a file with the same name is downloaded twice, it can show up as one file in the export folder, so it's safer to check **connection by connection** rather than just counting files.

**Question 4. (Zeek's defaults)** You've gone through a week of `ftp.log` from a production Zeek and there isn't a single 530 reply code. Can you write "there were no failed FTP logins in this period"?

??? success "Answer and explanation"
    No. With Zeek 9.0.1's default settings, `ftp.log` only records commands listed in `FTP::logged_commands` (`RETR`, `STOR`, `PORT`, `PASV` and so on), not `USER`/`PASS` (checked directly in section 6.1). So failed logins could have happened without being recorded. Check that Zeek's configuration (`local.zeek` and so on), and confirm with the packets or the FTP server's logs. Before you say "it's not in the log", first look at **what that log was configured to record**.

**Question 5. (FTPS)** The flows show a small connection from an internal PC to port 21 on an external server, followed by several connections to high ports on the same server. Looking at the packets, the port 21 connection is TLS after `AUTH TLS`. What can you conclude, and what can't you?

??? success "Answer and explanation"
    You can say it's an explicit FTPS session, and that the high-port connections that followed are **very likely data connections** (the same two addresses, back-to-back timing, ports that look like a passive port range). From each data connection's size and direction you can also estimate "about so many MB were downloaded/uploaded". But you can't know the account, file names, commands or whether they succeeded. The `227` reply that announced the data port is encrypted too, so strictly speaking it's also an inference that the high-port connections are this session's data connections. You confirm it with server-side logs or the endpoint's records.

**Question 6. (SFTP)** A colleague says, "SFTP is the secure version of FTP, so we just need to look at port 21 and the data connections." What's wrong with that?

??? success "Answer and explanation"
    SFTP isn't a secure version of FTP; it's **a separate protocol that runs over SSH**. It usually sends both commands and files over **a single** SSH connection on TCP 22 and doesn't open separate data connections. It doesn't use port 21 either. FTP wrapped in TLS is FTPS. You infer SFTP transfers from the timing, duration and bytes in each direction of a single port 22 connection, and confirm them with the SSH server's logs. And since OpenSSH 9.0, `scp` uses the SFTP protocol too, so a large transfer on port 22 could be either.

## References { #references }

- Tools used in the working environment: pyftpdlib 2.2.0, Python 3.13 `ftplib`, dumpcap and tshark 4.2.2, Zeek 9.0.1 (the official Docker image), nfpcapd and nfdump 1.7.3, OpenSSL 3.0.13. Output was produced in the early hours of 2026-12-10 (KST).
- RFC 959, [File Transfer Protocol (FTP)](https://www.rfc-editor.org/rfc/rfc959) (commands, replies, default data port L-1). RFC 2428, [FTP Extensions for IPv6 and NATs](https://www.rfc-editor.org/rfc/rfc2428) (EPRT, EPSV, 229). RFC 4217, [Securing FTP with TLS](https://www.rfc-editor.org/rfc/rfc4217). Checked: 2026-12-09.
- Wireshark, [packet-ftp.c](https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-ftp.c) (registering data connections for `PORT`). Checked: 2026-12-09.
- Zeek, [the FTP analyser and `ftp.log`](https://docs.zeek.org/en/master/scripts/base/protocols/ftp/main.zeek.html) (`FTP::logged_commands`). Checked: 2026-12-09.
- OpenSSH, [Release 9.0](https://www.openssh.org/txt/release-9.0). Chrome, [Deprecations and removals in Chrome 95](https://developer.chrome.com/blog/deps-rems-95). Mozilla, [Stopping FTP support in Firefox 90](https://blog.mozilla.org/security/2021/07/20/stopping-ftp-support-in-firefox-90/). Checked: 2026-12-09.
- MITRE ATT&CK, [T1071.002](https://attack.mitre.org/techniques/T1071/002/), [T1048.003](https://attack.mitre.org/techniques/T1048/003/). Checked: 2026-12-09.
- On this site: [Wireshark and tshark](../../../network/wireshark-tshark.md), [Zeek](../../../network/zeek/index.md). In this series: [lesson 2.8, Zeek](../part-2/zeek.md), [lesson 3.3](nfcapd-nfdump.md), [lesson 3.5](lab-lateral-movement.md).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice server, client and captures are my own, created and run by me, and the scenario, addresses and account are hypothetical.
