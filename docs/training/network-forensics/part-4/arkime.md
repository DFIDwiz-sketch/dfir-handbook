---
title: "Lesson 4.10 — Arkime: architecture, loading pcaps, query syntax, Hunt and Connections"
tags:
  - training
  - network-forensics
  - arkime
  - full-packet-capture
---

# Lesson 4.10 — Arkime: architecture, loading pcaps, query syntax, Hunt and Connections { #arkime }

!!! abstract "What this lesson covers"
    - What **Arkime** is, and how its three parts (**capture**, **OpenSearch/Elasticsearch** and the **viewer**) split the work
    - Taking in evidence pcaps: **hash first, then load with tags (`capture -R … --copy -t …`)**, and how the copy Arkime keeps differs from the original
    - The Sessions view and **SPI** (Session Profile Information), plus the **query syntax** (tokens, lists, wildcards, regex, IPs, numbers, dates, `EXISTS!`)
    - **Pulling files and images** out of a session (`.pellet`), peeling layered encoding with the built-in **CyberChef**, **exporting session pcaps and CSVs** and recording their hashes, and the investigation trail left in **History**
    - The **Connections** graph and **Hunt**: finding content in the raw packets that the SPI doesn't hold
    - **Fingerprints** such as JA3, JA4 and HASSH, and **enrichment** such as GeoIP and WISE

!!! note "Lab environment and notation"
    I installed **Arkime 6.9.3** (the stable release published on 10 December 2026) and **OpenSearch 3.3.2** in this working environment (Ubuntu 24.04) and ran everything for real. The **(hands-on output)** was captured on the afternoon of 2026-12-13 (KST); the CyberChef, query-syntax detail and hunt-deletion parts were checked against the same data that evening (KST) and added afterwards. The case is **(hypothetical)**, and every name and address is invented. The lab capture is built by the script on this page.

## 1. Why Arkime? { #why }

The command-line tools from Lessons 4.8 and 4.9 are great at chewing through large amounts of data, but maintaining the scripts, chaining the tools together and reviewing the results gets a bit clunky. Wireshark is easy on the eye, but it struggles once the data gets big. There are plenty of commercial full-packet capture and indexing products, but they're usually expensive.

**Arkime** is a free, open-source tool that fills that gap. It **stores packets in standard pcap format**, pulls out a summary of each session (the SPI), **indexes it in a search engine**, and lets you **browse, search and export** from a web interface. The project was started by people at AOL, and it runs either **standalone** (everything on one box) or as a **fleet** of machines working together.

!!! info "[Changed] From Moloch to Arkime"
    Arkime used to be called **Moloch**, and material from the renaming period refers to commands such as `moloch-capture` and paths such as `/data/moloch/raw/`. None of those names were left in Arkime 6.9.3 here: it installs under **`/opt/arkime/`**, the capture program is **`/opt/arkime/bin/capture`**, and the default pcap storage folder is **`/opt/arkime/raw/`**. When you follow older instructions, just read them with these names. A few traces of the old name do remain in the interface (for example, the login realm is still `Moloch`).

## 2. Architecture: three parts { #architecture }

```mermaid
flowchart LR
    A[Network interface<br/>or pcap files] --> B[capture<br/>parse, build SPI, write pcap]
    B -->|SPI documents| C[(OpenSearch /<br/>Elasticsearch)]
    B -->|raw packets| D[(pcap storage<br/>/opt/arkime/raw)]
    C --> E[viewer<br/>web UI and API]
    D --> E
    E --> F[Analyst: search, export, Hunt]
```

| Part | What it does |
|---|---|
| **capture** | Listens passively on an interface or reads existing pcaps. It parses the traffic, builds the **SPI** for each session and writes the raw packets to disk. |
| **OpenSearch / Elasticsearch** | Stores and searches the SPI documents. Because it's such a widely used engine, other analysis tools can hook into the same data easily (see the Elastic Stack in Lesson 2.13). |
| **viewer** | The web interface and **API**. Searching, viewing sessions, exporting per-session pcaps and Hunt all happen here. The API means you can repeat the same lookups from a script. |

Each part scales on its own. For a small deployment, or for loading a handful of pcaps, putting **everything on one machine** (as in this lab) is plenty. At larger scale you put capture boxes at several points, each storing the packets for its own patch, while the SPI flows back to a single search cluster. The viewer only needs that one cluster to search **every capture box's SPI in one place**.

This design also lets you **manage full packets and SPI separately**: different storage media, different **retention periods** and different **access controls**. For instance, you might keep pcap for two weeks and SPI for a year. Section 12 shows what that difference means for an investigation.

!!! tip "[Supplement] Supported search engines (as of December 2026)"
    The version table in the official FAQ lists, for Arkime 6.x, **OpenSearch 1.x, 2.x and 3.x** (2.10+ or 3.x recommended) and **Elasticsearch 7.10+, 8.x and 9.x** (8.10+ or 9.x recommended). It also warns separately to **avoid OpenSearch 2.19.0, which has a known bug that hangs Arkime** — which is why this lab used OpenSearch 3.3.2. The next major version, Arkime 7, is still a release candidate; it adds running without OpenSearch/Elasticsearch (using ClickHouse and others) as an "experimental" feature.

## 3. Strengths and limitations { #limits }

- **Strengths**: it's free, it scales, and it puts full packets and fast search in one interface. Per-session export is easy, which makes it especially good for **data reduction** — picking out just what you need from a huge data set and handing it to other tools.
- **The load of live capture**: with heavy traffic, the protocol parsers can fall behind and **data can be lost**. The hardware and configuration need to be designed for the throughput.
- **Protocol coverage**: Arkime parses fewer protocols than Wireshark or commercial products. Obscure protocols aren't supported out of the box, and adding them takes development work. (Arkime 6 lets you write protocol parsers in Python as well. The same release notes say the `disablePython` setting now defaults to `true`, though, so you have to change that first.)
- **Running it**: the bigger and more varied the environment, the more you need to know about tuning both capture and the search engine. Help mostly comes from the community, through the official Slack and GitHub Discussions. The official docs don't offer any paid support, and community help comes with no guaranteed response time (no SLA). Teams that need support at a business level sometimes turn to outside consultants with Arkime experience.

## 4. Setting up the lab { #lab-setup }

??? note "Installation and initial setup (the order actually used here)"
    ```sh
    # 1) Search engine: OpenSearch 3.3.2 (security plugin off, lab only, bound to localhost)
    docker run -d --name os410 -p 127.0.0.1:9200:9200 -e discovery.type=single-node \
      -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
      -e "OPENSEARCH_JAVA_OPTS=-Xms2g -Xmx2g" opensearchproject/opensearch:3.3.2

    # 2) Arkime 6.9.3 (the Ubuntu 24.04 package from the GitHub release)
    sudo apt-get install ./arkime_6.9.3-1.ubuntu2404_amd64.deb

    # 3) Run Configure without prompts (answers passed as environment variables)
    sudo ARKIME_INTERFACE=lo ARKIME_ELASTICSEARCH=http://localhost:9200 ARKIME_PASSWORD=<secret> \
         ARKIME_INET=no ARKIME_INSTALLELASTICSEARCH=no /opt/arkime/bin/Configure

    # 4) Initialise the database (indices) and create users
    /opt/arkime/db/db.pl http://localhost:9200 init
    /opt/arkime/bin/arkime_add_user.sh admin "Lab Admin" <password> --admin
    /opt/arkime/bin/arkime_add_user.sh analyst1 "Case analyst" <password> --packetSearch

    # 5) Start the viewer (directly rather than via systemd)
    cd /opt/arkime/viewer && /opt/arkime/bin/node viewer.js -c /opt/arkime/etc/config.ini -n arkime-lab
    ```

    Things that tripped me up here:

    - `Configure` downloads the OUI file (a list of MAC address vendors) and the IP allocation list from the internet. Those sites were blocked in this environment, so the downloads failed and capture stopped with `FATAL CONFIG ERROR - Couldn't stat oui file`. For the lab I pointed `ouiFile` at a one-line file to get past it. On a real box, fetch them properly with `/opt/arkime/bin/arkime_update_geo.sh`.
    - **GeoIP/ASN** needs a MaxMind account and licence key (Section 13). I didn't set it up for this lab, so the country and ASN fields are empty.
    - **For Hunt to work**, exactly **one** viewer must have **`cronQueries=true`** in `config.ini`. Without it, hunt jobs just sat at `queued`. Once I added the setting and restarted the viewer, it logged "This node will process Periodic Queries (CRON) & Hunts, delayed by 85 seconds", and the jobs ran from then on.
    - Since Arkime 5 the default web authentication is **digest**. When you call the API with `curl`, add `--digest -u user:password`.

**Split the permissions first.** In the lab I created separate accounts for an administrator (`admin`) and a case analyst (`analyst1`). **Hunt**, which reads the raw packets, **needs its own permission (`packetSearch`)** — so much so that here even the admin account initially got `Permission denied to admin … using permission packetSearch` when opening the hunt list. Only the analyst account was given `--packetSearch`. `arkime_add_user.sh` also offers options such as `--disablePcapDownload` (no pcap downloads), `--hidePcap` (packet contents hidden), `--expression` (limit which sessions a user can see with a search expression) and `--timeLimit`. Deciding **who can see what** for each case is part of evidence handling too.

## 5. The case and the lab data { #case }

**(Hypothetical case)** A sensor called `core-sensor01`, attached to a mirror port on the office core switch, starts a new pcap file every ten minutes. You're handed the two files covering 14:00–14:20 (KST) on Tuesday 24 November 2026, under case number **`case-2026-114`**. This lesson is about the features, so the data is mostly ordinary business traffic with one host that behaves "a bit differently". The proper hunting comes in the next lesson (4.11).

??? note "What's in the lab data (the answer)"
    - Office PCs `10.10.6.21`–`.26`, internal DNS `10.10.1.53`, intranet `10.10.1.80`, and an admin PC `10.10.6.31` → server `10.10.1.22` (SSH)
    - Ordinary traffic: DNS lookups, browser TLS connections, a gzip-compressed HTML page and its logo (PNG), a vendor tool ZIP download, and someone opening `Q4-forecast-draft.csv` on the intranet
    - Only `10.10.6.23`: it looks up a name no other PC asks for, `sync.cloudnote-app.example`, about every two minutes, and connects to `198.51.100.44:443` with a different TLS fingerprint from the browsers. At 14:13 it sends a cleartext HTTP `POST /api/v2/upload` to the same server, and the body carries the file `Q4-forecast-draft.csv` (the file name isn't in the URI)

??? example "mk410.py (builds the two lab captures, needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk410.py (lesson 4.10, hypothetical case): twenty minutes of traffic from a core-switch sensor at a
    small office (corp.example, 10.10.0.0/16), written as two rotated sensor files like a real collector would.
    It holds ordinary browsing (DNS, HTTP with gzip, an image, a file download, TLS), an admin SSH session,
    and one host (10.10.6.23) that behaves differently. Used to show Arkime loading, SPI, queries,
    Connections, Hunt and session export.   Usage: python3 mk410.py OUTDIR   (needs scapy)"""
    import sys, os, io, gzip, zlib, struct, zipfile, random, hashlib
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, PcapWriter

    R = random.Random(410)
    OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
    T0 = 1795496400.0                       # 2026-11-24 05:00:00 UTC = 14:00:00 KST
    SPLIT = T0 + 600                        # the sensor rotates its file every 10 minutes
    RES = '10.10.1.53'                      # internal DNS resolver
    GW = '52:54:00:00:00:fe'
    CLIENTS = ['10.10.6.21', '10.10.6.22', '10.10.6.23', '10.10.6.24', '10.10.6.25', '10.10.6.26']
    SITES = {'www.newsportal.example': '203.0.113.80', 'cdn.newsportal.example': '203.0.113.81',
             'updates.vendor.example': '198.51.100.20', 'intranet.corp.example': '10.10.1.80',
             'mail.corp.example': '10.10.1.40', 'login.saas-office.example': '192.0.2.30',
             'weather.example': '203.0.113.120', 'sync.cloudnote-app.example': '198.51.100.44'}
    pkts = []
    def mac(ip): return '52:54:00:%02x:%02x:%02x' % tuple(int(x) for x in ip.split('.')[1:])
    def push(t, src, dst, l4):
        pkts.append((t, Ether(src=mac(src) if src.startswith('10.') else GW,
                              dst=mac(dst) if dst.startswith('10.') else GW) / IP(src=src, dst=dst) / l4))

    def dns(t, cip, name):
        qid, sp = R.randint(1, 65535), R.randint(49152, 65535)
        push(t, cip, RES, UDP(sport=sp, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name)))
        push(t + 0.004, RES, cip, UDP(sport=53, dport=sp) / DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name),
             an=DNSRR(rrname=name, ttl=300, rdata=SITES[name])))

    class Flow:
        """One TCP connection with correct sequence numbers, handshake and teardown."""
        def __init__(self, t, cip, sip, sport):
            self.t, self.c, self.s, self.cp, self.sp = t, cip, sip, R.randint(49152, 65535), sport
            self.cs, self.ss = R.randint(1, 2**31), R.randint(1, 2**31)
            self.emit(True, 'S'); self.emit(False, 'SA'); self.emit(True, 'A')
        def emit(self, up, flags, data=b''):
            self.t += R.uniform(0.0008, 0.004)
            if up: push(self.t, self.c, self.s, TCP(sport=self.cp, dport=self.sp, flags=flags, seq=self.cs, ack=self.ss if 'A' in flags else 0, window=64240) / data)
            else:  push(self.t, self.s, self.c, TCP(sport=self.sp, dport=self.cp, flags=flags, seq=self.ss, ack=self.cs, window=65160) / data)
            n = len(data) + (1 if ('S' in flags or 'F' in flags) else 0)
            if up: self.cs = (self.cs + n) & 0xffffffff
            else:  self.ss = (self.ss + n) & 0xffffffff
        def send(self, up, data):
            for i in range(0, len(data), 1400):
                self.emit(up, 'PA', data[i:i + 1400])
            self.emit(not up, 'A')
        def close(self):
            self.emit(True, 'FA'); self.emit(False, 'FA'); self.emit(True, 'A')

    # ---------- content ----------
    HTML = ('<html><head><title>Newsportal - Today</title></head><body>' +
            ''.join(f'<p>Story {i}: markets, weather and sport round-up for the afternoon.</p>' for i in range(60)) +
            '</body></html>').encode()
    def png(w, h):
        rr = random.Random(1)
        raw = b''.join(b'\x00' + bytes(rr.getrandbits(8) for _ in range(w * 3)) for _ in range(h))
        chunk = lambda k, d: struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d) & 0xffffffff)
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + \
               chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    def zipped(name, text):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo(name, (2026, 11, 20, 9, 0, 0)), text)
        return b.getvalue()
    LOGO = png(120, 60)
    PKG = zipped('tool-2.4.1/README.txt', 'Vendor tool 2.4.1 release notes\n' * 40)
    FORECAST = ('region,quarter,revenue_forecast\n' + '\n'.join(f'R{i:02d},2026Q4,{R.randint(100, 900)}000' for i in range(80))).encode()

    def http(t, cip, host, path, status, ctype, body, extra=b'', method=b'GET', reqbody=b'', ua=None):
        f = Flow(t, cip, SITES[host], 80)
        ua = ua or b'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
        req = method + b' ' + path.encode() + b' HTTP/1.1\r\nHost: ' + host.encode() + b'\r\nUser-Agent: ' + ua + b'\r\nAccept: */*\r\n'
        if reqbody: req += extra + b'Content-Length: %d\r\n' % len(reqbody)
        f.send(True, req + b'\r\n' + reqbody)
        f.send(False, b'HTTP/1.1 ' + status + b'\r\nServer: nginx\r\nContent-Type: ' + ctype + b'\r\n' +
               (extra if not reqbody else b'') + b'Content-Length: %d\r\n\r\n' % len(body) + body)
        f.close(); return f.t

    # ---------- TLS: a ClientHello/ServerHello pair, then opaque records ----------
    def ext(typ, data): return struct.pack('>HH', typ, len(data)) + data
    def client_hello(sni, ciphers, groups, alpn):
        sn = sni.encode()
        exts = (ext(0, struct.pack('>HBH', len(sn) + 3, 0, len(sn)) + sn) +
                ext(23, b'') + ext(65281, b'\x00') +
                ext(10, struct.pack('>H', 2 * len(groups)) + b''.join(struct.pack('>H', g) for g in groups)) +
                ext(11, b'\x01\x00') +
                (ext(16, struct.pack('>H', sum(len(a) + 1 for a in alpn)) + b''.join(bytes([len(a)]) + a for a in alpn)) if alpn else b'') +
                ext(13, struct.pack('>H', 8) + b'\x04\x03\x08\x04\x04\x01\x05\x03') +
                ext(51, struct.pack('>HHH', 36, 29, 32) + bytes(R.getrandbits(8) for _ in range(32))) +
                ext(45, b'\x01\x01') + ext(43, b'\x04\x03\x04\x03\x03'))
        body = (b'\x03\x03' + bytes(R.getrandbits(8) for _ in range(32)) + b'\x20' + bytes(R.getrandbits(8) for _ in range(32)) +
                struct.pack('>H', 2 * len(ciphers)) + b''.join(struct.pack('>H', c) for c in ciphers) + b'\x01\x00' +
                struct.pack('>H', len(exts)) + exts)
        hs = b'\x01' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    def server_hello(cipher):
        exts = ext(43, b'\x03\x04') + ext(51, struct.pack('>HH', 29, 32) + bytes(R.getrandbits(8) for _ in range(32)))
        body = (b'\x03\x03' + bytes(R.getrandbits(8) for _ in range(32)) + b'\x20' + bytes(32) +
                struct.pack('>H', cipher) + b'\x00' + struct.pack('>H', len(exts)) + exts)
        hs = b'\x02' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x03' + struct.pack('>H', len(hs)) + hs + b'\x14\x03\x03\x00\x01\x01'
    def appdata(n): return b'\x17\x03\x03' + struct.pack('>H', n) + bytes(R.getrandbits(8) for _ in range(n))
    BROWSER = ([0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
               [29, 23, 24], [b'h2', b'http/1.1'])
    SCRIPT = ([0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x009f, 0xc0ad, 0xc09f, 0xc024, 0xc028, 0x006b, 0xc00a, 0xc014, 0x0039],
              [29, 23, 30, 25, 24], [])
    def tls(t, cip, host, profile, up_bytes, down_bytes):
        f = Flow(t, cip, SITES[host], 443)
        f.send(True, client_hello(host, *profile)); f.send(False, server_hello(0x1302))
        f.send(True, appdata(up_bytes)); f.send(False, appdata(down_bytes)); f.close(); return f.t

    # ---------- SSH: banners and KEXINIT both ways (enough for version and HASSH) ----------
    def namelist(s): return struct.pack('>I', len(s)) + s.encode()
    def kexinit(kex, hostkey, enc, mac_, comp='none'):
        p = b'\x14' + bytes(R.getrandbits(8) for _ in range(16)) + b''.join(namelist(x) for x in
            [kex, hostkey, enc, enc, mac_, mac_, comp, comp, '', '']) + b'\x00' + b'\x00\x00\x00\x00'
        pad = 8 - ((len(p) + 5) % 8); pad += 8 if pad < 4 else 0
        return struct.pack('>IB', len(p) + pad + 1, pad) + p + bytes(pad)
    def ssh(t, cip, sip):
        f = Flow(t, cip, sip, 22)
        f.send(False, b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n'); f.send(True, b'SSH-2.0-OpenSSH_for_Windows_9.5\r\n')
        f.send(True, kexinit('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,ext-info-c',
                             'ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512', 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr',
                             'hmac-sha2-256-etm@openssh.com,hmac-sha2-512'))
        f.send(False, kexinit('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,kex-strict-s-v00@openssh.com',
                              'rsa-sha2-512,ssh-ed25519', 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com',
                              'hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com'))
        for _ in range(12): f.send(True, bytes(R.getrandbits(8) for _ in range(R.choice([36, 52, 68])))); f.send(False, bytes(R.getrandbits(8) for _ in range(R.randint(60, 900))))
        f.close()

    # ---------- the twenty minutes ----------
    COMMON = ['www.newsportal.example', 'cdn.newsportal.example', 'login.saas-office.example', 'weather.example', 'mail.corp.example', 'intranet.corp.example']
    for c in CLIENTS:
        t = T0 + R.uniform(5, 40)
        while t < T0 + 1180:
            name = R.choice(COMMON)
            dns(t, c, name)
            if name in ('www.newsportal.example', 'login.saas-office.example', 'weather.example'):
                tls(t + 0.01, c, name, BROWSER, R.randint(300, 900), R.randint(2000, 9000))
            t += R.uniform(45, 140)
    # a gzip-compressed page, its logo and a vendor download (ordinary browsing over plain HTTP)
    dns(T0 + 61, '10.10.6.22', 'www.newsportal.example')
    tt = http(T0 + 61.02, '10.10.6.22', 'www.newsportal.example', '/today', b'200 OK', b'text/html; charset=utf-8',
              gzip.compress(HTML, mtime=0), extra=b'Content-Encoding: gzip\r\n')
    http(tt + 0.2, '10.10.6.22', 'cdn.newsportal.example', '/img/logo.png', b'200 OK', b'image/png', LOGO)
    dns(T0 + 245, '10.10.6.25', 'updates.vendor.example')
    http(T0 + 245.02, '10.10.6.25', 'updates.vendor.example', '/pkg/tool-2.4.1.zip', b'200 OK', b'application/zip', PKG)
    # an internal user opens the forecast from the intranet (legitimate)
    http(T0 + 402, '10.10.6.22', 'intranet.corp.example', '/finance/Q4-forecast-draft.csv', b'200 OK', b'text/csv', FORECAST)
    # an admin SSH session to a server
    ssh(T0 + 530, '10.10.6.31', '10.10.1.22')
    # 10.10.6.23: a script-like client to one new name, every ~2 minutes, and one upload over plain HTTP
    for k in range(9):
        t = T0 + 95 + k * 120 + R.uniform(-3, 3)
        dns(t, '10.10.6.23', 'sync.cloudnote-app.example')
        tls(t + 0.01, '10.10.6.23', 'sync.cloudnote-app.example', SCRIPT, R.randint(180, 260), R.randint(90, 140))
    dns(T0 + 812, '10.10.6.23', 'sync.cloudnote-app.example')
    bnd = b'----cn7f3a'
    up = (b'--' + bnd + b'\r\nContent-Disposition: form-data; name="file"; filename="Q4-forecast-draft.csv"\r\n'
          b'Content-Type: text/csv\r\n\r\n' + FORECAST + b'\r\n--' + bnd + b'--\r\n')
    http(T0 + 812.02, '10.10.6.23', 'sync.cloudnote-app.example', '/api/v2/upload', b'201 Created', b'application/json',
         b'{"status":"stored","id":"a91c"}', method=b'POST', reqbody=up, ua=b'python-requests/2.32.3',
         extra=b'Content-Type: multipart/form-data; boundary=' + bnd + b'\r\n')

    pkts.sort(key=lambda x: x[0])
    names = {0: 'core-sensor01_20261124T0500Z.pcap', 1: 'core-sensor01_20261124T0510Z.pcap'}
    ws = {k: PcapWriter(os.path.join(OUT, v), linktype=1, sync=True) for k, v in names.items()}
    for t, p in pkts:
        p.time = t; ws[0 if t < SPLIT else 1].write(p)
    for w in ws.values(): w.close()
    for v in names.values():
        print(hashlib.sha256(open(os.path.join(OUT, v), 'rb').read()).hexdigest(), v)
    print(len(pkts), 'packets')
    ```

```sh
python3 mk410.py data
```

## 6. Evidence intake and loading { #load }

When evidence arrives, you **record its hash first** (Lesson 1.11) and only then load it. These are the main loading options (from `capture --help` on this install).

| Option | Meaning |
|---|---|
| `-r file` | Reads one pcap file. Can be given more than once. |
| `-R dir` | Reads every **`*.pcap`** in the directory. Add `--recursive` to include subdirectories. |
| `--copy` | **Copies** the packets it reads into the configured `pcapDir` (default `/opt/arkime/raw/`). The evidence can sit on transient storage and you can still view the packets in the interface later. |
| `-t tag` | Adds a tag to every session in this load. Can be given more than once. Handy for metadata such as **the case number and capture location**. |
| `-n name` | The node name, defaulting to the hostname. Start the viewer with the same name so it can find the packets. |
| `-s`, `--skip` | With `-R` and without `--copy`, skips files already processed. |
| `-m`, `--monitor` | With `-R`, keeps loading new files as they're closed in the directory. |
| `--delete` | Deletes the source files once processed. Requires `--copy`. **Never use it on original evidence.** |
| `-q` | Less output — but you see nothing until it finishes. |

```sh
sha256sum data/*.pcap
/opt/arkime/bin/capture -n arkime-lab --host localhost -R data --copy -t case-2026-114 -t core-sensor01
ls -l /opt/arkime/raw/
```

**(Hands-on output)**

```text
$ sha256sum data/*.pcap
a14dfc84154bb628a8e2fe675825dde665338c90aed5cc56ecc5c2ec0147f602  data/core-sensor01_20261124T0500Z.pcap
dc8a9f6d65a6c91351555107a2926d350e58f21dcedc29f9e5571341cfb9d22b  data/core-sensor01_20261124T0510Z.pcap

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -R data --copy -t case-2026-114 -t core-sensor01
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data/core-sensor01_20261124T0500Z.pcap
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data/core-sensor01_20261124T0510Z.pcap
packet.c:786 arkime_packet_log(): packets: 1116 ... drop: 0 ...

$ ls -l /opt/arkime/raw/
120139 arkime-lab-261124-00000101.pcap.zst
198696 arkime-lab-261124-00000102.pcap.zst
```

- All 1,116 packets were read with nothing dropped (`drop: 0`). I added `--host` because capture warned that a hostname that isn't fully qualified may cause problems when viewing pcaps.
- The storage folder now holds **`.pcap.zst`** files. Arkime rewrites the packets into **its own zstd-compressed files**, so **their hashes differ from the originals, and so do the file boundaries.** I checked this in the Files view and through the API.

```sh
curl -s --digest -u analyst1:<password> 'http://localhost:8005/api/files?length=10'
```

**(Hands-on output)**

```text
$ curl -s --digest -u analyst1:lab410pw 'http://localhost:8005/api/files?length=10' | jq -r '.data[] | [.name,.packets,.filesize,.compression] | @tsv'
/opt/arkime/raw/arkime-lab-261124-00000101.pcap.zst	425	120139	zstd
/opt/arkime/raw/arkime-lab-261124-00000102.pcap.zst	691	198696	zstd
```

![Arkime Files view](../../../assets/network-forensics/arkime-files-en.png)

The originals were split into ten-minute files of **648 + 468** packets, but the files Arkime stored hold **425 + 691**. After decompressing both with `zstd -d` and comparing packet by packet with the originals, **all 1,116 packets had identical timestamps and bytes.** Same contents, different container.

!!! warning "[Note] Arkime's copy is not the original evidence"
    The files made by `--copy` are a **working copy**. They're compressed and split differently, so you can't verify them against the original's hash. Keep the original pcaps and their hashes separately, and treat Arkime as a tool for "looking through the originals quickly". When material pulled from Arkime goes into a report, what matters is that you can **trace it back to the original** (Section 10).

!!! info "[Changed] Offline loading and file formats"
    - Older material gives the default storage path as `/data/moloch/raw/`. It's now `/opt/arkime/raw/`.
    - Since Arkime 5 the stored files are compressed with **zstd** by default, and since Arkime 6 offline pcap reading defaults to the faster **`--scheme`** method (the `reader-scheme.c` in the log is the giveaway). The old method is available with `--libpcap`.
    - According to the official FAQ, **Arkime 6 and earlier read only pcap.** Convert pcapng first, for example with `editcap -F pcap in.pcapng out.pcap` (Lesson 4.8). Reading and writing PCAPng directly arrives in Arkime 7.

## 7. The Sessions view and SPI { #sessions }

!!! tip "[Extra] The viewer's tabs at a glance (6.9.3)"
    | Tab | What it does |
    |---|---|
    | **Sessions** | The session list, with unrolled SPI and packets. The heart of the interface. |
    | **SPI View** | Shows which values appear in each field and how often. Click a value to add it to the search. |
    | **SPI Graph** | Draws a graph over time for each value of a chosen field. |
    | **Connections** | A graph of the relationships between two fields' values (Section 11). |
    | **Hunt** | Raw packet search jobs (Section 12). Needs the `packetSearch` permission. |
    | **Files** | The pcap files that have been loaded and stored (Section 6). |
    | **Stats** | The data processed and the health of the search cluster. |
    | **History** | The pages viewed and API calls made by each account (Section 10). |
    | **Settings** | Interface preferences for the logged-in user (column layouts, time display and so on). Admins also get user management. |

    Lesson 4.11 uses SPI View and SPI Graph properly. The help behind the owl icon at the top left includes **the full list of known fields**, which is a handy way to see which protocol fields a new version has added.

![Arkime Sessions view: tags == case-2026-114, 14:00–14:20](../../../assets/network-forensics/arkime-sessions-en.png)

- **Each row is one session.** Arkime **merges both directions of a conversation into a single record**, so you can put conditions on client-side and server-side values at the same time. That's different from Wireshark, which matches packet by packet, and from NetFlow (Lesson 3.1), which records each direction separately.
- The graph at the top shows sessions, packets or bytes over time, and you can select a stretch of it to narrow the time range. This install is set to hide the graph when the time range is 30 days or more, so until I set a time range a "Fetch Viz Data" button appeared instead.
- **Times are shown in the browser's time zone.** The stored values are UTC (05:00–05:20), but this browser was set to KST, so they appear as 14:00–14:20. Always note the time zone when you copy times into a report.
- Click the **+** at the left of a row to unroll that session's SPI. Any value you see there can be clicked to add it to the search expression.
- **You can change the columns.** Use the column button at the right of the table header (Toggle visible columns) to search for a field and add it as a column, and **Hide column** in a column header's menu to take one away. Layouts you use often can be saved as a **Custom Column Layout** and loaded again later. When you're looking at HTTP, for example, adding `http.user-agent` and `http.statuscode` columns lets you spot patterns just by skimming the list.

![An unrolled session: SPI and packets, with the gzip body decompressed](../../../assets/network-forensics/arkime-session-detail-en.png)

- The top half is the SPI. Beyond generic fields such as IPs, ports and bytes, the protocols Arkime parses (DNS, HTTP, SMB, TLS and so on) add many more. Here you can see the response headers, the server version, **Body MD5s** (hashes of the bodies) and the libfile content type (`application/x-gzip`).
- **SPI is built at load time and stored in the search engine.** That's why searching is fast, and why **the SPI survives even after the original pcap is gone** (checked in Section 12).
- The bottom half is the raw packets, which you can only see while the pcap still exists. As in Wireshark, **the source (client) side is shown in red and the destination (server) side in blue**, so you can tell the directions apart at a glance. This response was gzip-compressed; turning on **Packet Options → Enable Uncompressing** made the HTML readable straight away.

## 8. Query syntax { #query }

Like Wireshark, Arkime has its own query language — but it **isn't compatible with Wireshark display filters or BPF**.

| Expression | Meaning | Example |
|---|---|---|
| `==`, `!=` | equal, not equal | `port.dst == 443` |
| `&&`, `\|\|`, `( )` | and, or, grouping | `(ip.src == 10.10.6.23 \|\| ip.src == 10.10.6.25) && protocols == http` |
| `EXISTS!` | sessions where the field has been indexed | `ssh.hassh == EXISTS!` |
| `[a, b]` | shorthand for OR on the same field | `host.dns == [weather.example, intranet.corp.example]` |
| `*` | wildcard (zero or more characters) | `host.dns == *.newsportal.example` |
| `/regex/` | regular expression (must match the whole value) | `host.dns == /.*cloud.*/` |
| IP fields | full or partial address, CIDR, `address:port`, lists | `ip.src == 10.10.6.0/24`, `ip.dst == 198.51.100.44:80`, `ip.dst == [198.51.100.44:80, 10.10.1.22]` |
| Numeric fields | `>`, `<`, `>=`, `<=` | `bytes > 5000` |
| Date fields | equality and range comparisons, times relative to now | `starttime >= "2026/11/24 05:10:00"`, `starttime >= "-30d"` |

I threw a set of expressions at the same data through the viewer API and counted the matching sessions. The helper script is below.

??? example "akq.py (a helper that runs a search expression through the viewer API)"
    ```python
    #!/usr/bin/env python3
    """akq.py: query the Arkime viewer API with a search expression and print a small table.
    Usage: python3 akq.py 'EXPRESSION' [extra.field ...]   (viewer at localhost:8005, digest auth)"""
    import sys, json, urllib.request, urllib.parse, datetime
    BASE, USER, PW = 'http://localhost:8005', 'analyst1', 'lab410pw'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, USER, PW)
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm))
    def api(path, **q):
        return json.load(op.open(BASE + path + '?' + urllib.parse.urlencode(q)))
    if __name__ == '__main__':
        expr, extra = sys.argv[1], sys.argv[2:]
        fields = ['firstPacket', 'source.ip', 'source.port', 'destination.ip', 'destination.port', 'protocol', 'network.bytes'] + extra
        r = api('/api/sessions', date=-1, expression=expr, length=500, order='firstPacket:asc', fields=','.join(fields))
        print(f"# {r['recordsFiltered']} sessions match: {expr}")
        for s in r['data']:
            ts = datetime.datetime.fromtimestamp(s['firstPacket'] / 1000, datetime.timezone.utc).strftime('%H:%M:%S')
            src = f"{s['source']['ip']}:{s['source']['port']}"
            dst = f"{s['destination']['ip']}:{s['destination']['port']}"
            def get(d, k):
                for part in k.split('.'):
                    d = d.get(part, {}) if isinstance(d, dict) else {}
                return d if d != {} else '-'
            ex = '  '.join(str(get(s, k)) for k in extra)
            print(f"{ts}Z  {src:<21} -> {dst:<20} {','.join(s.get('protocol', [])):<10} {s['network']['bytes']:>6}  {ex}")
    ```

**(Hands-on output)**

```text
# 146 sessions match: tags == case-2026-114
# 47 sessions match: ip.src == 10.10.6.0/24 && port.dst == 443
# 1 sessions match: ip.dst == 198.51.100.44:80
# 0 sessions match: host.dns == newsportal
# 27 sessions match: host.dns.tokens == newsportal
# 27 sessions match: host.dns == *.newsportal.example
# 23 sessions match: host.dns == [weather.example, intranet.corp.example]
# 10 sessions match: host.dns == /.*cloud.*/
# 0 sessions match: host.dns == weathe?.example
# 10 sessions match: host.dns == "weathe?.example*"
# 36 sessions match: bytes > 5000
# 1 sessions match: ssh.hassh == EXISTS!
# 66 sessions match: starttime >= "2026/11/24 05:10:00"
```

A few things stand out.

- **Token searches use the `.tokens` fields.** You'll often read that Arkime splits strings on separators such as `.`, `-` and `/` (tokenises them) when indexing, so `www.example.org` can be found with `www` or `example`. On 6.9.3 here, though, `host.dns == newsportal` returned **0**, while `host.dns.tokens == newsportal` found **27**. The host field itself matches the whole value; when you want to search by token, use the field with `.tokens` on the end.
- **The `?` wildcard only worked alongside `*`.** `host.dns == weathe?.example` gave 0, but `"weathe?.example*"` gave 10. Looking at this version's expression parser (`arkimeparser.js`), it only switches to a wildcard query when the value contains `*`, and only then is `?` treated as a single character. On its own, `?` is just a literal character.
- **Regular expressions match the whole value.** You need `/.*cloud.*/`, not `/cloud/`. The engine is OpenSearch/Elasticsearch regex, which isn't as fully featured as PCRE.
- **Check the time zone of date strings.** Run through the API here, `"2026/11/24 05:10:00"` was read as UTC and returned 66, while the same moment written in KST, `"2026/11/24 14:10:00"`, returned 0. In the interface it's less confusing to set the range with the Start and End boxes at the top.
- **`http.uri` is stored with the host name in front** (`cdn.newsportal.example/img/logo.png`). So `/img/logo.*` doesn't match, but `*/img/logo.*` does.
- **`host.http` also holds the TLS SNI.** `host.http == sync.cloudnote-app.example` found ten sessions: one cleartext HTTP and nine TLS.
- **Case sensitivity depends on the field.** Fields that are **lower-cased when indexed**, such as host names, lower-case the search term too, so upper case still matches. SSH version strings are stored in lower case as well (see `ssh-2.0-openssh_9.6p1 …` in the Section 13 output). `http.user-agent`, on the other hand, is stored exactly as received, so **the case has to match**.
- **Relative times** work too. `"-30d"` means "30 days before now". The data is about 19 days old, so `-30d` matched all 146 sessions and `-1d` matched none. If you also set the time range boxes, bear in mind that both limits apply.
- **IP lists can mix in `address:port`.** `ip.dst == [198.51.100.44, 10.10.1.22]` matched 11 (9 TLS + 1 HTTP + 1 SSH), and `[198.51.100.44:80, 10.10.1.22]` matched 2.

**(Hands-on output)**

```text
# 146 sessions match: starttime >= "-30d"
# 0 sessions match: starttime >= "-1d"
# 11 sessions match: ip.dst == [198.51.100.44, 10.10.1.22]
# 2 sessions match: ip.dst == [198.51.100.44:80, 10.10.1.22]
# 10 sessions match: host.dns == WEATHER.EXAMPLE
# 10 sessions match: host.http == SYNC.CLOUDNOTE-APP.EXAMPLE
# 1 sessions match: ssh.ver == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8"
# 1 sessions match: ssh.ver == "ssh-2.0-openssh_9.6p1 ubuntu-3ubuntu13.8"
# 1 sessions match: http.user-agent == "python-requests/2.32.3"
# 0 sessions match: http.user-agent == "PYTHON-REQUESTS/2.32.3"
```

```text
# 10 sessions match: host.http == sync.cloudnote-app.example
05:01:32Z  10.10.6.23:54106      -> 198.51.100.44:443    tls,tcp      1432  ['t13d140900_c6117781caa0_723c724467bb']  -
05:03:37Z  10.10.6.23:65056      -> 198.51.100.44:443    tls,tcp      1474  ['t13d140900_c6117781caa0_723c724467bb']  -
05:05:37Z  10.10.6.23:50262      -> 198.51.100.44:443    tls,tcp      1517  ['t13d140900_c6117781caa0_723c724467bb']  -
05:07:36Z  10.10.6.23:61145      -> 198.51.100.44:443    tls,tcp      1499  ['t13d140900_c6117781caa0_723c724467bb']  -
05:09:33Z  10.10.6.23:54388      -> 198.51.100.44:443    tls,tcp      1461  ['t13d140900_c6117781caa0_723c724467bb']  -
05:11:35Z  10.10.6.23:60100      -> 198.51.100.44:443    tls,tcp      1436  ['t13d140900_c6117781caa0_723c724467bb']  -
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  -  ['sync.cloudnote-app.example/api/v2/upload']
05:13:37Z  10.10.6.23:51080      -> 198.51.100.44:443    tls,tcp      1468  ['t13d140900_c6117781caa0_723c724467bb']  -
05:15:32Z  10.10.6.23:57090      -> 198.51.100.44:443    tls,tcp      1480  ['t13d140900_c6117781caa0_723c724467bb']  -
05:17:35Z  10.10.6.23:51265      -> 198.51.100.44:443    tls,tcp      1487  ['t13d140900_c6117781caa0_723c724467bb']  -
```

If you type part of a name such as `host` in the search bar, matching field names drop down below it, and clicking the owl icon at the top left opens the help bundled with the install. Getting comfortable with those two features is quicker than memorising the syntax.

## 9. Pulling out files and images { #files }

With a session unrolled, turn on **Packet Options → Show Images & Files**. Images appear inline next to the headers, and other files show up as download links.

![Show Images & Files: the logo PNG displayed inline](../../../assets/network-forensics/arkime-images-files-en.png)

Arkime deliberately adds a **`.pellet` extension** to downloaded files, so that a possibly malicious file isn't opened or run by accident. I called the same URL the interface uses and compared the downloaded file's hash with `http.md5` in the SPI.

**(Hands-on output)**

```text
$ python3 akq.py 'http.uri == */img/logo.png' http.md5      # session id and the body MD5 Arkime indexed
id=3@261124-pA5v-rD6bS1FqZPQ6puXaQKF  http.md5=ab3a85d82d04208829d0996238023768
$ curl -s --digest -u analyst1:lab410pw -o export/logo.png.pellet \
    'http://localhost:8005/api/session/arkime-lab/3@261124-pA5v-rD6bS1FqZPQ6puXaQKF/body/image/1/logo.png.pellet'
$ md5sum export/logo.png.pellet; file export/logo.png.pellet
ab3a85d82d04208829d0996238023768  export/logo.png.pellet
export/logo.png.pellet: PNG image data, 120 x 60, 8-bit/color RGB, non-interlaced
```

```text
# 5 sessions match: protocols == http
05:01:01Z  10.10.6.22:52357      -> 203.0.113.80:80      tcp,http     1145  ['www.newsportal.example/today']  ['a3fb059f8a3f1cad267113f7b2789407']
05:01:01Z  10.10.6.22:56263      -> 203.0.113.81:80      tcp,http    23359  ['cdn.newsportal.example/img/logo.png']  ['ab3a85d82d04208829d0996238023768']
05:04:05Z  10.10.6.25:57603      -> 198.51.100.20:80     tcp,http     2301  ['updates.vendor.example/pkg/tool-2.4.1.zip']  ['37a89f19f90667b7e1b080df1246ec2f']
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']  ['373152d86c0b5942d854720e47b4e883']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']  ['2ec216bd43ac827674a73c5fe067efc5', 'f7f9e151cd9afb0fbac6ed85a2af556d']
```

- The MD5 of the downloaded file **matched** the `http.md5` indexed in the SPI, and also matched the MD5 of the PNG produced by the generator script.
- `http.md5` is the hash of the **body exactly as it was transferred**. The `a3fb059f…` for the gzip-encoded page is the MD5 of the compressed bytes, not of the decompressed HTML. Bear that in mind when you compare against files extracted with other tools.
- When both the request and the response have a body, as in the POST session, two MD5s are recorded.

### Carrying on in CyberChef { #cyberchef }

Plenty of content won't come apart with uncompressing or image display: gzip inside Base64, a body hidden with XOR, web shell traffic wrapped in several layers. That's when you hand it over to **CyberChef**, the decoding tool open-sourced by the UK's GCHQ. The idea of a **recipe**, where you stack operations in order, came up in [Lesson 1.14](../part-1/working-environment-tips.md#cyberchef).

**CyberChef ships with the Arkime viewer.** The 6.9.3 install here had `viewer/public/CyberChef_v11.5.0.zip` (CyberChef 11.5.0), which the viewer serves itself. Unroll a session, then choose **Packet Options → Open src packets with CyberChef** or **Open dst packets with CyberChef**, and it opens in a new tab. The **UnXOR Brute GZip Header**, **UnXOR** and **Unbase64** buttons on the same row are simple decoders you can try in place.

![The CyberChef items in the Packet Options menu](../../../assets/network-forensics/arkime-cyberchef-menu-en.png)

Here's how it works (checked in the viewer code, `apiMisc.js` and `public/cyberchef.html`):

- The viewer returns **one direction of the session, joined together, as a hex string** from `/cyberchef/<node>/session/<session ID>?type=src` or `type=dst`. Source (`src`) is what the client sent; destination (`dst`) is what the server sent. Packet headers are left out, so you only get the TCP payload.
- The CyberChef page drops that value into the input pane and pre-loads **From Hex** into the recipe, so you see the original bytes as soon as it opens.
- This route is **blocked for accounts with `hidePcap` or `disablePcapDownload`.** Calling the same URL with a `--disablePcapDownload` account and a `--hidePcap` account both returned `You do not have permission to access this resource`. In other words, someone who isn't allowed to see packet contents can't get round it through CyberChef.

I opened the response side of the gzip page from Section 9 (`www.newsportal.example/today`) and added **Strip HTTP headers → Gunzip** to the recipe.

![Built-in CyberChef: From Hex → Strip HTTP headers → Gunzip decompressing the response body](../../../assets/network-forensics/arkime-cyberchef-en.png)

**(Hands-on output)**

```text
Recipe (Save recipe → Clean JSON)
[
  { "op": "From Hex", "args": ["Auto"] },
  { "op": "Strip HTTP headers", "args": [] },
  { "op": "Gunzip", "args": [] }
]
Output: <html><head><title>Newsportal - Today</title></head><body><p>Story 0: markets, weather and sport round-up ...
Output after adding MD5 to the end of the recipe: 925db111c59183c20a7fdb4cecb40ae8
```

I checked CyberChef's result separately on the command line, taking exactly the data the viewer hands to CyberChef and decoding it in Python (session IDs change every time you load the data).

```sh
curl -s --digest -u analyst1:<password> \
  'http://localhost:8005/cyberchef/arkime-lab/session/3@261124-MAh1_yyQ2XJKOohfLLKxT_2U?type=dst' > cc_dst.json
python3 -c '
import sys, json, gzip, hashlib
raw = bytes.fromhex(json.load(open(sys.argv[1]))["data"])
head, body = raw.split(b"\r\n\r\n", 1)
html = gzip.decompress(body)
print("dst bytes", len(raw), "| body md5", hashlib.md5(body).hexdigest(), "| gunzip md5", hashlib.md5(html).hexdigest(), len(html), "bytes")' cc_dst.json
```

**(Hands-on output)**

```text
dst bytes 418 | body md5 a3fb059f8a3f1cad267113f7b2789407 | gunzip md5 925db111c59183c20a7fdb4cecb40ae8 4322 bytes
```

- The MD5 of the compressed body (`a3fb059f…`) matches the **Body MD5s** in the SPI, and the MD5 of the decompressed HTML (`925db111…`) matches what I got by adding **MD5** to the end of the CyberChef recipe. When you put something you decoded in the interface into a report, **cross-checking it with a second tool** like this makes it much easier to stand behind.
- **Keep the recipe as part of your notes.** The Save recipe dialog lets you copy it in Chef format, as JSON or as a deep link (URL). Paste it into the report as is, and someone else can reproduce exactly how you got the result.
- **Only handle sensitive data in the built-in copy.** The public CyberChef website is convenient, but pasting case data into a page served from someone else's server is best avoided as a rule. The built-in copy is served by the viewer itself: while this page was open and the recipe was running, the browser made no requests to anywhere other than the viewer (I logged every request with Playwright to check). If you want to use it on its own, download the official ZIP and open it offline.
- What CyberChef receives is **the whole of one direction joined together**. If a connection carries several requests and responses (keep-alive), several responses arrive as one lump, so you may need a step at the start of the recipe to cut out the part you want.

## 10. Exporting sessions and handling evidence { #export }

Sessions you've narrowed down can be exported as **pcap** or **CSV**. In the interface, choose **Export PCAP** or **Export CSV** from the menu (▾) on the sessions list; for a single session, you can download it from the unrolled view. I did the same thing through the API.

**(Hands-on output)**

```text
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-114_cloudnote.pcap \
    'http://localhost:8005/api/sessions/pcap/sessions.pcap?date=-1&expression=ip.src%20%3D%3D%2010.10.6.23%20%26%26%20host.http%20%3D%3D%20sync.cloudnote-app.example'
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-114_cloudnote.csv \
    'http://localhost:8005/api/sessions/csv?date=-1&expression=ip.src%20%3D%3D%2010.10.6.23%20%26%26%20host.http%20%3D%3D%20sync.cloudnote-app.example&fields=firstPacket,source.ip,source.port,destination.ip,destination.port,network.bytes,http.host,tls.ja4,tags'
$ sha256sum export/*
0b91fd0bdd44d0a7ac8f0cf870f3e3a7b863e2aac8e7a0dbd05a0a2bbb95f720  export/case-2026-114_cloudnote.csv
cab33ffd697391b083208f501e1907e1977a672978bd9780314b6df965d6c8d3  export/case-2026-114_cloudnote.pcap
$ capinfos -c -a -e export/case-2026-114_cloudnote.pcap
Number of packets:   137
First packet time:   2026-11-24 05:01:32.742243
Last packet time:    2026-11-24 05:17:35.383121
$ reordercap export/case-2026-114_cloudnote.pcap /tmp/sorted.pcap
137 frames, 10 out of order
$ head -3 export/case-2026-114_cloudnote.csv
Start Time, Src IP, Src Port, Dst IP, Dst Port, Bytes, HTTP Host, JA4, Tags
1795496492742,10.10.6.23,54106,198.51.100.44,443,1432,"sync.cloudnote-app.example","t13d140900_c6117781caa0_723c724467bb","core-sensor01, case-2026-114"
1795496617657,10.10.6.23,65056,198.51.100.44,443,1474,"sync.cloudnote-app.example","t13d140900_c6117781caa0_723c724467bb","core-sensor01, case-2026-114"
```

- It holds 10 sessions and 137 packets. Picking the same sessions out of the original pcaps and comparing packet by packet, **every timestamp and byte matched.**
- However, the exported pcap was **not in time order** (10 of 137 packets out of order on this run). For analysis, work on a copy sorted with `reordercap`.
- And **exporting again with the same query gave a different file hash.** I rebuilt the whole lab from scratch three times, and the SHA-256 of the exported pcap was different each time (same packets, different order). So **record the hash of the file you actually exported, at the time you export it.** Re-exporting later and expecting the hash to match won't work as verification.

!!! tip "Evidence-handling checklist (what this lesson confirmed)"
    1. Record the hashes of the original pcaps **before** loading.
    2. Tag the load with `-t` for **the case number and capture location**.
    3. Treat Arkime's stored copies (`.pcap.zst`) as working copies and keep the originals separately.
    4. Hash every exported pcap, CSV and file (`.pellet`) **as soon as you export it**, and note the query that produced it.
    5. Split permissions. Give Hunt (`packetSearch`) and pcap downloads only to the people who need them.

The **History** view records who called which API, when, and with which expression. The exports above, the sessions opened and the Connections lookup are all there in time order. Use it to retrace an investigation, or to confirm the conditions an exported item came from.

![History: the analyst account's searches and API calls](../../../assets/network-forensics/arkime-history-en.png)

## 11. Connections { #connections }

The **Connections** tab links the values of two SPI fields and draws them as a graph. With `Src IP` as the source, `DNS Host` as the destination and `protocols == dns` as the filter, you can see at a glance which PC asked for which name. Hover over a node to see its link, session, byte and packet counts on the left, and drag nodes around to explore.

![Connections graph: sync.cloudnote-app.example is linked to 10.10.6.23 alone](../../../assets/network-forensics/arkime-connections-en.png)

I pulled the same result through the API and summarised it by name (the API wanted **database field names** such as `source.ip` and `dns.host`, not the field names shown in the interface).

**(Hands-on output)**

```text
dns.host                       clients  who
sync.cloudnote-app.example           1  10.10.6.23
updates.vendor.example               1  10.10.6.25
www.newsportal.example               4  ...
cdn.newsportal.example               5  ...
intranet.corp.example                5  ...
mail.corp.example                    5  ...
weather.example                      5  ...
login.saas-office.example            6  ...
```

- A name that many PCs ask for (`login.saas-office.example`, six of them) is most likely a service the whole office uses.
- Two names are **asked for by only one PC**. `10.10.6.23` alone asked for `sync.cloudnote-app.example` ten times in twenty minutes, and `10.10.6.25` asked for `updates.vendor.example` once. "Only one PC" isn't enough to call something bad on its own. Add the repetition, the fingerprints (Section 13) and the content (Section 12) before you decide.
- Plenty of other pairings work too: `ip.src`–`ip.dst` (who talks to whom), `ip.src`–`host.http` (who visits which website), SMB user–file name, and so on.

It's worth knowing the controls above the graph too (going by the interface's own tooltips):

- **Node/Link weight**: the field that sets node size and **link width**. It defaults to sessions, so a thicker line means more sessions share those two values. Switch it to bytes or packets to see the relationships that carry the most traffic.
- **Min connections**: hides relationships with fewer sessions than this. Useful when the graph gets too crowded.
- **Query size**: how many connections to draw. It defaults to **100**, so on a large dataset you only see part of the picture. Raise it into the thousands as in Lesson 4.11, but going too high will slow the interface down.
- **Baseline**: runs a separate search over the period **before** the current time range, so you can show or hide each node depending on whether it was there in the baseline as well. Good for spotting "peers we hadn't seen before".
- **Hide Node** in the node info panel lets you clear away nodes you've already checked. If you've dragged nodes into place, a button at the top unlocks them again.

## 12. Hunt: searching the raw packets { #hunt }

SPI is fast, but it can only find **fields that were indexed**. Content that isn't indexed, such as text inside a request body, won't show up in an SPI search. That's what **Hunt** is for: it **reopens the raw pcap** of the sessions selected by your session search and looks for text or byte patterns.

![Creating a hunt: 146 sessions to search, ascii, reassembled packets](../../../assets/network-forensics/arkime-hunt-en.png)

- The session search at the top (here `tags == case-2026-114`, 146 sessions) is **what the hunt will search**. The page even warns you to make sure the session search holds only the sessions you want.
- You choose the **maximum number of packets** to examine per session, the matching method (**ascii**, case-sensitive ascii, **hex**, safe regex, safe hex regex), the **direction** (src and/or dst packets), and whether to search **raw packets one at a time** or **reassembled packets**. The job is queued and runs in the background.

I searched for the text `Q4-forecast` both with SPI and with a hunt.

??? example "akhunt.py (a helper that creates a hunt through the API and waits for it to finish)"
    ```python
    #!/usr/bin/env python3
    """akhunt.py: create an Arkime packet-search hunt over the sessions an expression matches, then wait
    for it to finish.   Usage: python3 akhunt.py NAME 'TEXT' ['EXPRESSION']"""
    import sys, json, time, urllib.request, urllib.parse, http.cookiejar
    BASE, USER, PW = 'http://localhost:8005', 'analyst1', 'lab410pw'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, USER, PW)
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm), urllib.request.HTTPCookieProcessor(jar))
    def call(method, path, body=None):
        tok = next((c.value for c in jar if c.name == 'ARKIME-COOKIE'), '')
        req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={'Content-Type': 'application/json', 'x-arkime-cookie': tok})
        return json.load(op.open(req))
    name, text = sys.argv[1], sys.argv[2]
    expr = sys.argv[3] if len(sys.argv) > 3 else ''
    n = call('GET', '/api/sessions?' + urllib.parse.urlencode({'date': -1, 'expression': expr, 'length': 1}))['recordsFiltered']
    call('GET', '/api/hunts?history=false')                     # also hands us the ARKIME-COOKIE token
    hunt = call('POST', '/api/hunt', {'name': name, 'totalSessions': n, 'size': 50, 'search': text, 'searchType': 'ascii',
                'type': 'reassembled', 'src': True, 'dst': True,
                'query': {'expression': expr, 'startTime': 0, 'stopTime': int(time.time())}})
    while True:                                                 # finished hunts are listed with history=true
        time.sleep(3)
        done = [x for x in call('GET', '/api/hunts?history=true&length=100')['data'] if x['name'] == name]
        if done: h = done[0]; break
    print(json.dumps({k: h.get(k) for k in ('name', 'id', 'status', 'search', 'searchType', 'type', 'size', 'src', 'dst',
                      'totalSessions', 'searchedSessions', 'matchedSessions', 'query')}, indent=1))
    ```

**(Hands-on output)**

```text
# 1 sessions match: http.uri == *Q4-forecast*
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']

$ python3 akhunt.py q4-forecast "Q4-forecast"      # = Hunt tab: ascii, reassembled, src+dst, 50 packets
name=q4-forecast status=finished search='Q4-forecast' type=reassembled searched=146/146 matched=2

# 2 sessions match: huntName == q4-forecast
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']  ['jKMtb6IBuw8Y8FUgJqEa']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']  ['jKMtb6IBuw8Y8FUgJqEa']
```

- The SPI search (`http.uri == *Q4-forecast*`) found **only the intranet download**. The upload request's URI is `/api/v2/upload`, so the file name wasn't in the SPI.
- The hunt went through the packets of all 146 sessions and found **2**. The second is the **upload body** that `10.10.6.23` sent out.
- Sessions matched by a hunt get **`huntName` and `huntId`** fields. These are stored in the SPI, so afterwards you can search straight away with `huntName == q4-forecast`.
- **These fields stay even if you delete the hunt job.** I deleted a re-run hunt (`huntId` `2CArcKIBR9cFTXilFeSq`) through the API, leaving the hunt list empty, and searching on `huntName` and `huntId` still found the same two sessions. Tidying up the job list doesn't lose the record of which sessions matched; that lives with the sessions.

??? example "delhunt.py (a helper that deletes one hunt job through the API)"
    ```python
    #!/usr/bin/env python3
    """delhunt.py: delete one Arkime hunt job by id (the session fields it added stay).   Usage: python3 delhunt.py HUNT_ID"""
    import sys, json, urllib.request, http.cookiejar
    BASE = 'http://localhost:8005'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, 'analyst1', 'lab410pw')
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm), urllib.request.HTTPCookieProcessor(jar))
    op.open(BASE + '/api/hunts?history=false').read()          # hands us the ARKIME-COOKIE token
    tok = next(c.value for c in jar if c.name == 'ARKIME-COOKIE')
    req = urllib.request.Request(BASE + '/api/hunt/' + sys.argv[1], method='DELETE', headers={'x-arkime-cookie': tok})
    print(op.open(req).read().decode())
    print('remaining hunts:', len(json.load(op.open(BASE + '/api/hunts?history=true&length=100'))['data']))
    ```

**(Hands-on output)**

```text
$ python3 delhunt.py 2CArcKIBR9cFTXilFeSq      # DELETE /api/hunt/<id>
{"success":true,"text":"Deleted hunt successfully","i18n":"api.hunts.deleted"}
remaining hunts: 0
# 2 sessions match: huntName == q4-forecast
# 2 sessions match: huntId == 2CArcKIBR9cFTXilFeSq
```

I also checked what happens once the original pcap is gone, by temporarily moving the files out of the storage folder and trying again.

**(Hands-on output)**

```text
$ mv /opt/arkime/raw/*.pcap.zst /somewhere/else/        # the stored pcap is gone (expired, moved, deleted)
# 2 sessions match: huntName == q4-forecast
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']
$ curl -s --digest -u analyst1:lab410pw -o gone.pcap '.../api/sessions/pcap/sessions.pcap?date=-1&expression=huntName%20%3D%3D%20q4-forecast'; capinfos -c gone.pcap
Number of packets:   0
0 bytes
```

**The SPI (including `huntName`) can still be searched, but the pcap export came back empty (0 bytes).** This is where the different retention periods bite. After the pcap expires, the facts that "this session happened" and "a hunt matched it" remain, but **you can't re-check the contents or run a new hunt.** When an incident comes up, export and preserve the pcap of the relevant sessions first. Saved hunts can also be re-run against a different set of sessions, which is handy for searches you repeat.

## 13. Fingerprints and enrichment { #enrichment }

While parsing, Arkime calculates several **fingerprints** and stores them in the SPI.

- **JA3 / JA3S**: hashes built from the negotiation preferences a TLS client (ClientHello) and server (ServerHello) put forward. They help you profile the client software or library (you met them with Zeek in Lesson 2.8).
- **JA4**: an improved successor to JA3. The first part, as in `t13d1510h2_…`, is a human-readable summary (TLS 1.3, SNI present, 15 ciphers, 10 extensions, ALPN h2) and the rest are hashes.
- **HASSH / HASSH Server**: the same idea applied to SSH.

**(Hands-on output)**

```text
# 47 sessions match: tls.ja4 == EXISTS!
 18  login.saas-office.example          t13d1510h2_8daaf6152771_723c724467bb
 10  weather.example                    t13d1510h2_8daaf6152771_723c724467bb
 10  www.newsportal.example             t13d1510h2_8daaf6152771_723c724467bb
  9  sync.cloudnote-app.example         t13d140900_c6117781caa0_723c724467bb
```

```text
# 1 sessions match: ssh.hassh == EXISTS!
05:08:50Z  10.10.6.31:54299      -> 10.10.1.22:22        ssh,tcp     10012  ['ssh-2.0-openssh_9.6p1 ubuntu-3ubuntu13.8', 'ssh-2.0-openssh_for_windows_9.5']  ['612fafe622a986519d4434645e4c2c70']  ['bad33127fcba38a6431e0cf6a7003749']
```

- All 38 browser connections share one JA4 (`t13d1510h2_…`); only the nine to `sync.cloudnote-app.example` have a **different JA4** (`t13d140900_…`, no ALPN). The same PC's (`10.10.6.23`) browser connections carry the same fingerprint as everyone else's, so it's natural to read those nine as connections made by **a program other than the browser**. That fits with the upload request's User-Agent, `python-requests/2.32.3`.
- The SSH session recorded both version strings, plus HASSH and HASSH Server.

!!! info "[Supplement] JA4 since Arkime 5"
    The Arkime 5 release notes say JA4 values are exposed for viewing and searching as new session fields such as `tls.ja4`. The rest of the JA4 family (JA4+) needs a separate plugin.

**Enrichment** adds outside information to the SPI.

- **GeoIP and ASN**: country and AS for each IP, from local copies of MaxMind databases. MaxMind's licensing means they can't ship with Arkime, so you need to create a free account and licence key and download them yourself. I didn't set this up for the lab, so the capture log showed `No Geo Country file could be loaded` and the country fields were empty. Downloading them once isn't the end of it; they need **regular updates**. `/opt/arkime/bin/arkime_update_geo.sh` fetches the OUI file and, if MaxMind's `geoipupdate` program is installed, runs that too. Scheduling the script with cron or similar is the usual approach.
- **Yara and Suricata**: when they run on the same box, Yara rule matches or Suricata alerts can be stored in the SPI of the matching session.
- **WISE** ("With Intelligence See Everything"): looks up values such as IPs, domains, email addresses, file hashes and URLs against external threat intelligence services or **internal data** (other search indices, Redis, LDAP, local JSON or CSV files and more), and attaches the results to the SPI. Using internal sources lets you enrich without sending sensitive values to outside services.

## 14. What this means in a real investigation { #in-practice }

- **Narrow down with SPI, confirm with packets.** Use SPI searches and the Connections graph to cut thousands of sessions down to a few, then unroll or export just those to check the contents. Here the path was "a name only one PC asks for → a different JA4 → Hunt to confirm the body".
- **Not in the SPI doesn't mean not there.** The file name in the upload body didn't show up in the SPI search, but the hunt found it. Conversely, a hunt only works while the pcap exists.
- **Don't break the chain back to the evidence.** If you can follow original hash → tagged load → query → exported file and its hash → History, then every figure in your report can be traced back to the original. And remember that re-exporting a pcap can give a different hash.
- **Settle permissions and retention before the investigation.** Who can run hunts and download pcaps, and how long pcap and SPI are each kept, decide what you'll be able to do later.
- **Write down the time zone.** The interface shows the browser's time zone, storage is UTC, and date strings in the API are interpreted by the server (Lessons 1.11 and 3.5).

## 15. Summary { #summary }

- Arkime is made up of **capture** (parsing, SPI, writing pcap), **OpenSearch/Elasticsearch** (storing and searching the SPI) and the **viewer** (web interface and API), and each part scales on its own. Today's names and paths are `/opt/arkime/…`.
- Load evidence in the order **hash → `capture -R … --copy -t case-number -t location`**. The stored copy is a working copy rewritten with zstd, so its hashes and file boundaries differ from the original (the packets are identical).
- Each row is a **session with both directions merged**; unroll it to see the SPI and packets. Enable Uncompressing and Show Images & Files (`.pellet`) let you check the contents straight away, and you can match a downloaded file's hash against `http.md5`. For trickier encoding, send one direction of the data to the built-in **CyberChef**, decode it with a recipe, and record both the recipe and the hash of the result.
- The query syntax supports `==`, `!=`, `&&`, `||`, `EXISTS!`, lists, wildcards, regex, CIDR, `address:port` and numeric ranges. On 6.9.3, token searches went through `.tokens` fields, and `?` only worked together with `*`. Dates also take relative times such as `"-30d"`, and case sensitivity varies by field.
- Exported pcaps can be out of order, and **re-exporting can change the hash**, so record the hash immediately. History keeps the investigation trail.
- **Connections** shows the relationship between two fields, and **Hunt** finds content that isn't in the SPI by searching the raw pcap, tagging matches with `huntName` and `huntId`. Once the pcap is gone, only the SPI remains and the contents can't be viewed.
- JA3, JA3S, JA4 and HASSH fingerprints and GeoIP, Yara, Suricata and WISE enrichment make the SPI richer.

## Review questions { #review }

**Question 1. (Loading and the copy)** After loading two original pcaps with `--copy`, the hashes of the files in `/opt/arkime/raw/` don't match the originals. Has the evidence been altered?

??? success "Answer and explanation"
    No. Arkime rewrites the packets into **its own zstd-compressed files** for storage, and in this lab the file boundaries changed as well (648 + 468 packets in the originals → 425 + 691 stored). Decompressing and comparing packets showed all 1,116 with identical timestamps and bytes. That's why you keep the originals and their hashes separately and use Arkime's copy as a working copy.

**Question 2. (Query syntax)** `host.dns == newsportal` returned 0. How do you find every name containing `newsportal`? And why doesn't `/cloud/` match anything?

??? success "Answer and explanation"
    On this version, use the token field **`host.dns.tokens == newsportal`** (27) or a wildcard such as **`host.dns == *.newsportal.example`** (27). Regular expressions have to match **the whole value**, so `/cloud/` only finds values that are exactly "cloud". Open it up at both ends — **`/.*cloud.*/`** — to catch `sync.cloudnote-app.example`.

**Question 3. (Exports and hashes)** You put the hash of a pcap you exported yesterday in your report. Today you export again with the same query and the hash is different. What do you suspect, and what should you do?

??? success "Answer and explanation"
    Arkime can write exported pcaps with packets out of time order, and that order can change from one export to the next. In this lab the hash differed all three times while the packets themselves were the same. So **record the hash of the file you actually exported, at the time**, and preserve that file. Check whether the contents match by comparing packets (timestamps and bytes), and analyse a copy sorted with `reordercap`. Also make sure the pcap hasn't expired in the meantime (leaving only the SPI).

**Question 4. (SPI versus Hunt)** `http.uri == *Q4-forecast*` found one session but the hunt found two. Why the difference? When can't you use Hunt?

??? success "Answer and explanation"
    An SPI search only looks at **indexed fields** (here, the URI). The upload request's URI was `/api/v2/upload` and the file name was only in the body, so it wasn't in the SPI. Hunt reopens the **raw packets** of the selected sessions and searches them, so it found `Q4-forecast` inside the body. But Hunt **needs the pcap**: once it's expired or deleted you can't run new hunts (any `huntName` already added stays in the SPI). The user also needs the `packetSearch` permission, and one viewer must have `cronQueries=true` for jobs to run.

**Question 5. (Connections and fingerprints)** The Connections graph shows two names asked for by a single PC (`sync.cloudnote-app.example` and `updates.vendor.example`). Which would you look at first, and why?

??? success "Answer and explanation"
    `sync.cloudnote-app.example`. `10.10.6.23` asked for it **repeatedly**, about every two minutes over twenty minutes, and only those nine TLS connections used a **different JA4** (no ALPN) — different even from the same PC's browser. The cleartext HTTP request to the same server had a `python-requests` User-Agent, and the hunt confirmed that `Q4-forecast-draft.csv` went out in the body. `updates.vendor.example` was a single program download, so it's lower priority. "Only one PC" is just a starting point; layer repetition, fingerprints and content on top before you judge.

## References { #references }

- Tools used in the working environment: Arkime 6.9.3 (published 10 December 2026, with CyberChef 11.5.0 built in), OpenSearch 3.3.2, Python 3.13, scapy 2.8.0, tshark/capinfos/reordercap 4.2.2, zstd, and Playwright (screenshots). The output was captured on the afternoon of 2026-12-13 (KST).
- Official Arkime documentation: [FAQ (supported search engine versions, loading pcaps)](https://arkime.com/faq), [Arkime 5 release notes](https://arkime.com/release-v5), [Arkime 6 release notes](https://arkime.com/release-v6), [Arkime 7 (RC) release notes](https://arkime.com/release-v7), [settings](https://arkime.com/settings).
- In this series: [Lesson 1.11](../part-1/network-evidence-acquisition.md) (evidence acquisition and hashing), [Lesson 2.8](../part-2/zeek.md) (Zeek and JA3), [Lesson 2.13](../part-2/elastic-stack-sof-elk.md) (the Elastic Stack), [Lesson 3.1](../part-3/netflow-concepts.md) (flow records), [Lesson 1.14](../part-1/working-environment-tips.md#cyberchef) (CyberChef recipes), [Lesson 4.8](cli-tools.md) (command-line tools such as editcap and reordercap) and [Lesson 4.9](cli-intrusion-lab.md) (a command-line intrusion analysis). Next up, [Lesson 4.11](arkime-lab.md) is a proper hunting lab in Arkime.

!!! note "About this page"
    A personal study note, rewritten from scratch from a range of learning materials. The lab capture was built with the script on this page, and the output and screenshots were obtained in this environment. The case, names and addresses are hypothetical.
