---
title: "4.11 — Lab: rebuilding an intrusion from two sensors with Arkime"
tags:
  - training
  - network-forensics
  - arkime
  - lab
---

# 4.11 — Lab: rebuilding an intrusion from two sensors with Arkime { #arkime-lab }

!!! abstract "What this lesson covers"
    - Using the Arkime skills from Lesson 4.10 on **one investigation**, from start to finish
    - Loading pcaps from **two sensors** (internal core and the edge outside the proxy) with tags, and using those tags to handle requests that show up twice
    - Getting the overall shape with **SPI View** (how per-protocol session counts relate) and picking out odd values from the **HTTP fields**
    - The difference between **body magic** (`http.bodymagic`) and `Content-Type`, and **cross-checking** a `.pellet` file with other tools
    - Reading time patterns with **SPI Graph** and mapping where one PC went with the **Connections** graph
    - Reading an uploaded file and its `?c=` commands, **backing them up with database sessions**, and **following the same file with `http.md5`**
    - A timeline, **exporting the evidence**, and the care needed around the Remove Data feature

!!! note "Lab environment and conventions"
    Everything was run in the same environment as Lesson 4.10 (Ubuntu 24.04, **Arkime 6.9.3**, **OpenSearch 3.3.2**). The **(hands-on output)** results were captured on the evening of 13 December 2026 (KST). This time every screen and output is in **UTC**. We're overlaying records from two sensors and lining them up with other logs, so sticking to one time zone avoids mistakes (KST is UTC+9). The case is **(hypothetical)** and every name, address and account is made up. The "executable" and the "web shell" in the capture are **placeholders with no working code**. It's worth reading [Lesson 4.10](arkime.md) first for installation and query syntax.

## 1. The situation { #situation }

**(Hypothetical case)** On the morning of Tuesday 1 December 2026, the administrator of the internal build portal (`devportal.corp.example`, `10.10.1.85:8080`) reported that "an unknown file appeared in the upload folder and then vanished". Because of the server's log rotation settings, only part of the web log survived. Luckily the company has two sensors that keep packets continuously.

- **`core-sensor01`**: the mirror port on the internal core switch. It sees user PCs ↔ web proxy, user PCs ↔ internal servers, DNS, monitoring pings, and portal ↔ database traffic.
- **`edge-sensor01`**: between the web proxy (`10.10.1.8`) and the Internet. It only sees the connections the proxy makes outwards on users' behalf.

Under case number **`case-2026-121`** we've been given both sensors' files for 01:00–03:00 (UTC). The goal is to work out **what happened and in what order**, **what left the network**, and **which evidence supports each conclusion**.

## 2. Lab data { #lab-data }

??? note "What's in the lab data (spoilers, so open it after the lab)"
    - User PCs `10.10.6.21`–`.40`, web proxy `10.10.1.8:3128`, internal DNS `10.10.1.53`, wiki `10.10.1.80`, build portal `10.10.1.85:8080`, portal database `10.10.1.86:3306`, monitoring `10.10.1.70`
    - Ordinary traffic: HTTP and HTTPS (CONNECT) through the proxy, wiki browsing, the proxy's name lookups, a ping to each server every minute, the portal app's database connections (every 90 seconds), one admin SSH session, and a fellow developer `10.10.6.29` using the portal
    - `10.10.6.34` (a developer PC): downloads a file from the bare IP address `198.51.100.61`, then sends small POSTs to the same address about every 45 seconds. After that: a port check against the portal, a directory probe, a file upload through the portal's upload form, commands sent via `?c=`, a database dump and archive, downloading the archive and sending it out, and cleaning up

??? example "mk411.py (builds both sensors' captures; needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk411.py (lesson 4.11, hypothetical case): two hours of traffic seen by two sensors at corp.example.
      core-sensor01 : inside the network (clients <-> proxy, clients <-> internal servers, DNS, ICMP, MySQL)
      edge-sensor01 : between the web proxy (10.10.1.8) and the Internet
    Ordinary browsing goes through the proxy, so most web requests appear twice: once on each sensor.
    One developer workstation behaves differently. Every payload is a harmless placeholder (no working code).
    Usage: python3 mk411.py OUTDIR   (needs scapy)"""
    import sys, os, io, gzip, zlib, struct, tarfile, random, hashlib, base64
    from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, PcapWriter

    R = random.Random(411)
    OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
    T0 = 1796086800.0                      # 2026-12-01 01:00:00 UTC = 10:00:00 KST
    END = T0 + 7200
    PROXY, RES, MON = '10.10.1.8', '10.10.1.53', '10.10.1.70'
    WIKI, PORTAL, DB, ADMSRV = '10.10.1.80', '10.10.1.85', '10.10.1.86', '10.10.1.22'
    WS = '10.10.6.34'                      # the developer workstation this case is about
    DEV = '10.10.6.29'                     # another developer who uses the build portal normally
    CLIENTS = [f'10.10.6.{i}' for i in range(21, 41)]
    EXT = {'www.newsportal.example': '203.0.113.80', 'cdn.newsportal.example': '203.0.113.81',
           'login.saas-office.example': '192.0.2.30', 'weather.example': '203.0.113.120',
           'updates.vendor.example': '198.51.100.20', 'docs.devtools.example': '192.0.2.140',
           'pkg.registry.example': '198.51.100.30'}
    BAD = '198.51.100.61'                  # only ever reached by IP address, never by name
    GW = '52:54:00:00:00:fe'
    CHROME = b'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    OLDIE = b'Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko'
    PROBE = b'dirprobe/2.1'
    PYREQ = b'python-requests/2.32.3'
    VIA = b'Via: 1.1 proxy.corp.example (squid/6.10)\r\n'

    core, edge = [], []
    def mac(ip): return '52:54:00:%02x:%02x:%02x' % tuple(int(x) for x in ip.split('.')[1:])
    def push(lst, t, src, dst, l4):
        lst.append((t, Ether(src=mac(src) if src.startswith('10.') else GW,
                             dst=mac(dst) if dst.startswith('10.') else GW) / IP(src=src, dst=dst) / l4))

    def dns(t, cip, name, ip):
        qid, sp = R.randint(1, 65535), R.randint(49152, 65535)
        push(core, t, cip, RES, UDP(sport=sp, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name)))
        push(core, t + 0.003, RES, cip, UDP(sport=53, dport=sp) / DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name),
             an=DNSRR(rrname=name, ttl=300, rdata=ip)))

    class Flow:
        """One TCP connection with correct sequence numbers, handshake and teardown, written to one sensor."""
        def __init__(self, lst, t, cip, sip, sport):
            self.l, self.t, self.c, self.s, self.cp, self.sp = lst, t, cip, sip, R.randint(49152, 65535), sport
            self.cs, self.ss = R.randint(1, 2**31), R.randint(1, 2**31)
            self.emit(True, 'S'); self.emit(False, 'SA'); self.emit(True, 'A')
        def emit(self, up, flags, data=b''):
            self.t += R.uniform(0.0008, 0.004)
            if up: push(self.l, self.t, self.c, self.s, TCP(sport=self.cp, dport=self.sp, flags=flags, seq=self.cs, ack=self.ss if 'A' in flags else 0, window=64240) / data)
            else:  push(self.l, self.t, self.s, self.c, TCP(sport=self.sp, dport=self.cp, flags=flags, seq=self.ss, ack=self.cs, window=65160) / data)
            n = len(data) + (1 if ('S' in flags or 'F' in flags) else 0)
            if up: self.cs = (self.cs + n) & 0xffffffff
            else:  self.ss = (self.ss + n) & 0xffffffff
        def send(self, up, data):
            for i in range(0, len(data), 1400):
                self.emit(up, 'PA', data[i:i + 1400])
            self.emit(not up, 'A')
        def close(self):
            self.emit(True, 'FA'); self.emit(False, 'FA'); self.emit(True, 'A')

    def req(method, target, host, ua, body=b'', extra=b''):
        r = method + b' ' + target + b' HTTP/1.1\r\nHost: ' + host + b'\r\nUser-Agent: ' + ua + b'\r\nAccept: */*\r\n' + extra
        if body: r += b'Content-Length: %d\r\n' % len(body)
        return r + b'\r\n' + body
    def resp(status, ctype, body, extra=b'', server=b'nginx'):
        return (b'HTTP/1.1 ' + status + b'\r\nServer: ' + server + b'\r\nContent-Type: ' + ctype + b'\r\n' + extra +
                b'Content-Length: %d\r\n\r\n' % len(body) + body)
    def chunked(status, ctype, body, extra=b'', server=b'nginx'):
        out = b'HTTP/1.1 ' + status + b'\r\nServer: ' + server + b'\r\nContent-Type: ' + ctype + b'\r\n' + extra + b'Transfer-Encoding: chunked\r\n\r\n'
        for i in range(0, len(body), 4096):
            c = body[i:i + 4096]; out += b'%x\r\n' % len(c) + c + b'\r\n'
        return out + b'0\r\n\r\n'

    def proxied(t, cip, host, ip, path, method, ua, status, ctype, body, reqbody=b'', rqx=b'', rsx=b''):
        """Plain HTTP through the proxy: client->proxy on the core sensor, proxy->origin on the edge sensor."""
        hb = host.encode(); pb = path.encode()
        c = Flow(core, t, cip, PROXY, 3128)
        c.send(True, req(method, b'http://' + hb + pb, hb, ua, reqbody, rqx))
        o = Flow(edge, c.t + R.uniform(0.002, 0.006), PROXY, ip, 80)
        o.send(True, req(method, pb, hb, ua, reqbody, rqx + VIA + b'X-Forwarded-For: ' + cip.encode() + b'\r\n'))
        o.send(False, resp(status, ctype, body, rsx)); o.close()
        c.t = o.t + 0.002
        c.send(False, resp(status, ctype, body, rsx + VIA + b'X-Cache: MISS from proxy.corp.example\r\n', b'nginx'))
        c.close(); return c.t

    # ---------- TLS (through the proxy with CONNECT) ----------
    def ext(typ, data): return struct.pack('>HH', typ, len(data)) + data
    def client_hello(sni):
        sn = sni.encode(); groups = [29, 23, 24]; alpn = [b'h2', b'http/1.1']
        ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]
        exts = (ext(0, struct.pack('>HBH', len(sn) + 3, 0, len(sn)) + sn) + ext(23, b'') + ext(65281, b'\x00') +
                ext(10, struct.pack('>H', 2 * len(groups)) + b''.join(struct.pack('>H', g) for g in groups)) + ext(11, b'\x01\x00') +
                ext(16, struct.pack('>H', sum(len(a) + 1 for a in alpn)) + b''.join(bytes([len(a)]) + a for a in alpn)) +
                ext(13, struct.pack('>H', 8) + b'\x04\x03\x08\x04\x04\x01\x05\x03') +
                ext(51, struct.pack('>HHH', 36, 29, 32) + R.randbytes(32)) + ext(45, b'\x01\x01') + ext(43, b'\x04\x03\x04\x03\x03'))
        body = (b'\x03\x03' + R.randbytes(32) + b'\x20' + R.randbytes(32) + struct.pack('>H', 2 * len(ciphers)) +
                b''.join(struct.pack('>H', c) for c in ciphers) + b'\x01\x00' + struct.pack('>H', len(exts)) + exts)
        hs = b'\x01' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    def server_hello():
        exts = ext(43, b'\x03\x04') + ext(51, struct.pack('>HH', 29, 32) + R.randbytes(32))
        body = b'\x03\x03' + R.randbytes(32) + b'\x20' + bytes(32) + struct.pack('>H', 0x1301) + b'\x00' + struct.pack('>H', len(exts)) + exts
        hs = b'\x02' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x03' + struct.pack('>H', len(hs)) + hs + b'\x14\x03\x03\x00\x01\x01'
    def appdata(n): return b'\x17\x03\x03' + struct.pack('>H', n) + R.randbytes(n)
    def tls_proxied(t, cip, host, up, down):
        hb = host.encode()
        c = Flow(core, t, cip, PROXY, 3128)
        c.send(True, b'CONNECT ' + hb + b':443 HTTP/1.1\r\nHost: ' + hb + b':443\r\nUser-Agent: ' + CHROME + b'\r\n\r\n')
        o = Flow(edge, c.t + 0.003, PROXY, EXT[host], 443)
        c.t = o.t + 0.001; c.send(False, b'HTTP/1.1 200 Connection established\r\n\r\n')
        ch, sh, a1, a2 = client_hello(host), server_hello(), appdata(up), appdata(down)
        for f in (c, o): f.send(True, ch)
        for f in (o, c): f.send(False, sh)
        for f in (c, o): f.send(True, a1)
        for f in (o, c): f.send(False, a2)
        o.close(); c.t = max(c.t, o.t); c.close()

    # ---------- content (all placeholders) ----------
    def page(title, n): return ('<html><head><title>' + title + '</title></head><body>' +
                                ''.join(f'<p>{title} item {i}</p>' for i in range(n)) + '</body></html>').encode()
    def png(w, h):
        raw = b''.join(b'\x00' + R.randbytes(w * 3) for _ in range(h))
        chunk = lambda k, d: struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d) & 0xffffffff)
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    def fake_dll(size):
        """A PE header with no sections and no code: tools see 'PE32 ... DLL', but there is nothing to run."""
        dos = bytearray(0x80); dos[0:2] = b'MZ'; struct.pack_into('<I', dos, 0x3c, 0x80)
        dos[0x40:0x40 + 39] = b'This program cannot be run in DOS mode.'
        coff = struct.pack('<4sHHIIIHH', b'PE\0\0', 0x14c, 0, 1795000000, 0, 0, 0xE0, 0x2102)
        opt = bytearray(0xE0); struct.pack_into('<H', opt, 0, 0x10b); struct.pack_into('<H', opt, 68, 3)
        struct.pack_into('<I', opt, 28, 0x10000000); struct.pack_into('<I', opt, 32, 0x1000); struct.pack_into('<I', opt, 36, 0x200)
        struct.pack_into('<I', opt, 92, 16)
        head = bytes(dos) + coff + bytes(opt)
        return head + b'LAB-PLACEHOLDER: no executable code in this file.\n' + R.randbytes(size - len(head) - 50)
    DLL = fake_dll(24576)
    SHELL = (b'<?php\n// health-check.php (lab placeholder)\n'
             b'// In a real case a file like this runs whatever command arrives in ?c= (base64).\n'
             b'// This copy contains no working code.\n?>\n')
    PASSWD = ('root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
              'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n'
              'builder:x:1001:1001:Build Service,,,:/home/builder:/bin/bash\nmysql:x:114:120:MySQL Server,,,:/nonexistent:/bin/false\n')
    DBPHP = ("<?php\n$db_host = '10.10.1.86';\n$db_name = 'builddb';\n$db_user = 'portal_app';\n$db_pass = 'Lab-only-not-real-0411';\n")
    def mksql():
        rr = random.Random(4110)
        rows = ',\n'.join(f"({i},'dev{i:02d}','dev{i:02d}@corp.example','$2y$10${rr.randbytes(16).hex()}')" for i in range(1, 1201))
        toks = ',\n'.join(f"({i},'ci-runner-{i}','tok_lab_{rr.randbytes(12).hex()}')" for i in range(1, 301))
        return ('-- MySQL dump 10.13  Distrib 8.0.40\n-- Host: 10.10.1.86    Database: builddb\n'
                'CREATE TABLE `users` (`id` int, `login` varchar(32), `email` varchar(64), `pw_hash` varchar(80));\n'
                f'INSERT INTO `users` VALUES\n{rows};\n'
                'CREATE TABLE `api_tokens` (`id` int, `name` varchar(32), `token` varchar(64));\n'
                f'INSERT INTO `api_tokens` VALUES\n{toks};\n').encode()
    SQL = mksql()
    def mktgz(data):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w', format=tarfile.USTAR_FORMAT) as tf:
            ti = tarfile.TarInfo('b.sql'); ti.size = len(data); ti.mtime = 1796093100; ti.uname = ti.gname = 'www-data'; ti.uid = ti.gid = 33
            tf.addfile(ti, io.BytesIO(data))
        return gzip.compress(b.getvalue(), mtime=0)
    TGZ = mktgz(SQL)

    # ---------- MySQL (cleartext handshake, as the portal app uses it) ----------
    def mpk(seq, payload): return struct.pack('<I', len(payload))[:3] + bytes([seq]) + payload
    def mysql(t, big=None):
        f = Flow(core, t, PORTAL, DB, 3306)
        greet = (b'\x0a8.0.40-0ubuntu0.24.04.1\x00' + struct.pack('<I', R.randint(1000, 9999)) + R.randbytes(8) + b'\x00' +
                 struct.pack('<HBHH', 0xffff, 255, 2, 0xdfff) + b'\x15' + bytes(10) + R.randbytes(12) + b'\x00' + b'caching_sha2_password\x00')
        f.send(False, mpk(0, greet))
        login = (struct.pack('<IIB', 0x000AA20F, 16777216, 255) + bytes(23) + b'portal_app\x00' + b'\x20' + R.randbytes(32) +
                 b'builddb\x00' + b'caching_sha2_password\x00')
        f.send(True, mpk(1, login)); f.send(False, mpk(2, b'\x01\x03') + mpk(3, b'\x00\x00\x00\x02\x00\x00\x00'))
        if big is None:
            f.send(True, mpk(0, b'\x03SELECT id,status FROM builds WHERE status=\'queued\' LIMIT 20'))
            f.send(False, mpk(1, b'\x02') + R.randbytes(R.randint(120, 600)))
        else:
            for k, q in enumerate((b'SHOW TABLES', b'SELECT /*!40001 SQL_NO_CACHE */ * FROM `users`',
                      b'SELECT /*!40001 SQL_NO_CACHE */ * FROM `api_tokens`', b'SELECT /*!40001 SQL_NO_CACHE */ * FROM `builds`')):
                f.send(True, mpk(0, b'\x03' + q)); f.send(False, mpk(1, b'\x01') + big[k * len(big) // 4:(k + 1) * len(big) // 4])
        f.emit(True, 'PA', mpk(0, b'\x01')); f.close(); return f.t

    def portal(t, cip, method, path, ua, status, ctype, body, reqbody=b'', rqx=b'', direct_list=core):
        f = Flow(direct_list, t, cip, PORTAL, 8080)
        f.send(True, req(method, path.encode(), b'devportal.corp.example:8080', ua, reqbody, rqx))
        f.send(False, (chunked if isinstance(status, tuple) else resp)(status[0] if isinstance(status, tuple) else status,
                       ctype, body, server=b'Apache/2.4.58 (Ubuntu)'))
        f.close(); return f.t

    def ping(t, src, dst):
        i = R.randint(1, 60000)
        push(core, t, src, dst, ICMP(type=8, id=i, seq=1) / R.randbytes(32)); push(core, t + 0.0004, dst, src, ICMP(type=0, id=i, seq=1) / R.randbytes(32))

    def ssh(t, cip, sip):
        f = Flow(core, t, cip, sip, 22)
        f.send(False, b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n'); f.send(True, b'SSH-2.0-OpenSSH_for_Windows_9.5\r\n')
        for _ in range(14): f.send(True, R.randbytes(R.choice([36, 52, 68]))); f.send(False, R.randbytes(R.randint(60, 900)))
        f.close()

    # ================= background: two ordinary hours =================
    PROXIED_HTTP = [('weather.example', '/api/today?city=seoul', b'application/json', lambda: b'{"temp":%d,"sky":"clear"}' % R.randint(-5, 9)),
                    ('cdn.newsportal.example', '/img/banner.png', b'image/png', lambda: png(R.randint(30, 60), R.randint(20, 40))),
                    ('updates.vendor.example', '/check?v=2.4.1', b'text/plain', lambda: b'up-to-date'),
                    ('pkg.registry.example', '/simple/requests/', b'text/html', lambda: page('Links for requests', 30))]
    TLS_SITES = ['www.newsportal.example', 'login.saas-office.example', 'docs.devtools.example']
    for c in CLIENTS:
        t = T0 + R.uniform(5, 60)
        while t < END - 20:
            k = R.random()
            if k < 0.45:
                tls_proxied(t, c, R.choice(TLS_SITES), R.randint(300, 900), R.randint(2000, 12000))
            elif k < 0.80:
                host, path, ct, body = R.choice(PROXIED_HTTP)
                proxied(t, c, host, EXT[host], path, b'GET', CHROME, b'200 OK', ct, body())
            else:
                dns(t, c, 'wiki.corp.example', WIKI)
                f = Flow(core, t + 0.01, c, WIKI, 80)
                f.send(True, req(b'GET', b'/pages/%d' % R.randint(1, 400), b'wiki.corp.example', CHROME))
                f.send(False, resp(b'200 OK', b'text/html', page('Wiki', R.randint(10, 80)))); f.close()
            t += R.uniform(60, 200)
    # the proxy resolves the names it fetches (clients behind an explicit proxy don't)
    for t in range(int(T0) + 3, int(END), 37):
        name = R.choice(list(EXT)); dns(t + R.random(), PROXY, name, EXT[name])
    # monitoring pings, app <-> database, an admin session, a colleague using the build portal
    for t in range(int(T0) + 10, int(END), 60):
        for s in (WIKI, PORTAL, DB, ADMSRV): ping(t + R.random() * 0.2, MON, s)
    for t in range(int(T0) + 20, int(END), 90): mysql(t + R.random())
    ssh(T0 + 2405, '10.10.6.31', ADMSRV)
    t = T0 + 900
    while t < END - 600:
        dns(t, DEV, 'devportal.corp.example', PORTAL)
        for p in ('/', '/builds/', '/builds/%d' % R.randint(3000, 3400), '/static/app.css'):
            t = portal(t + R.uniform(0.3, 4), DEV, b'GET', p, CHROME, b'200 OK', b'text/html', page('Build portal', R.randint(5, 40)))
        t += R.uniform(500, 900)

    # ================= the case: 10.10.6.34 =================
    # 01:14 a download from a bare IP address (Content-Type says octet-stream; the bytes start with MZ)
    proxied(T0 + 847.2, WS, BAD, BAD, '/d/vsc-ext-helper.bin', b'GET', CHROME, b'200 OK', b'application/octet-stream', DLL,
            rsx=b'Content-Disposition: attachment; filename="vsc-ext-helper.bin"\r\n')
    # 01:16 onward: regular small POSTs to the same address, one long keep-alive connection to the proxy
    def bpath(): return '/assets/%s/%s.php' % (R.randbytes(4).hex(), ''.join(R.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(5)))
    keep = Flow(core, T0 + 963.0, WS, PROXY, 3128)
    t = T0 + 963.4
    while t < END - 120:
        p = bpath().encode(); up = base64.b64encode(R.randbytes(R.randint(64, 180))); down = base64.b64encode(R.randbytes(R.randint(16, 48)))
        keep.t = t; keep.send(True, req(b'POST', b'http://' + BAD.encode() + p, BAD.encode(), OLDIE, up, b'Content-Type: application/octet-stream\r\n'))
        o = Flow(edge, keep.t + 0.003, PROXY, BAD, 80)
        o.send(True, req(b'POST', p, BAD.encode(), OLDIE, up, b'Content-Type: application/octet-stream\r\n' + VIA + b'X-Forwarded-For: ' + WS.encode() + b'\r\n'))
        o.send(False, resp(b'200 OK', b'application/octet-stream', down)); o.close()
        keep.t = o.t + 0.002; keep.send(False, resp(b'200 OK', b'application/octet-stream', down, VIA))
        t += 45 + R.uniform(-6, 6)
    keep.close()
    # 01:37 a quick look at which ports the build portal answers on (22 and 8080 open, 3306 silent)
    t = T0 + 2263.0
    for port in (21, 22, 80, 443, 3306, 8080, 8443):
        sp = R.randint(40000, 60000)
        push(core, t, WS, PORTAL, TCP(sport=sp, dport=port, flags='S', seq=R.randint(1, 2**31)))
        if port in (22, 8080): push(core, t + 0.0005, PORTAL, WS, TCP(sport=port, dport=sp, flags='SA', seq=R.randint(1, 2**31), ack=1))
        elif port != 3306: push(core, t + 0.0005, PORTAL, WS, TCP(sport=port, dport=sp, flags='RA', seq=0, ack=1))
        t += 0.05
    # 01:38 a directory probe against the portal (one connection per guess)
    GUESSES = ['/admin/', '/backup/', '/.git/HEAD', '/config/', '/login.php', '/phpinfo.php', '/server-status', '/tools/',
               '/tools/upload.php', '/uploads/', '/api/', '/old/', '/test.php', '/db/', '/install/', '/.env', '/wp-login.php',
               '/console/', '/debug/', '/files/', '/static/', '/builds/', '/cgi-bin/', '/dev/', '/tmp/', '/logs/']
    GUESSES += ['/%s%s' % (w, e) for w in ('index', 'upload', 'admin', 'shell', 'cmd', 'backup', 'config', 'test') for e in ('.bak', '.old', '.txt', '.zip')]
    t = T0 + 2302.0
    for g in GUESSES:
        if g in ('/login.php', '/tools/', '/tools/upload.php', '/builds/', '/static/'): st, body = b'200 OK', page('Portal', 6)
        elif g in ('/uploads/', '/config/', '/server-status', '/.git/HEAD'): st, body = b'403 Forbidden', b'<h1>Forbidden</h1>'
        else: st, body = b'404 Not Found', b'<h1>Not Found</h1>'
        t = portal(t + R.uniform(0.05, 0.4), WS, b'GET', g, PROBE, st, b'text/html', body)
    # 01:47 an upload through the portal's own upload form
    bnd = b'----lab0411'
    form = (b'--' + bnd + b'\r\nContent-Disposition: form-data; name="file"; filename="health-check.php"\r\nContent-Type: application/x-php\r\n\r\n' +
            SHELL + b'\r\n--' + bnd + b'--\r\n')
    portal(T0 + 2851.6, WS, b'POST', '/tools/upload.php', PYREQ, b'200 OK', b'text/html', b'<p>Saved: /uploads/health-check.php</p>',
           reqbody=form, rqx=b'Content-Type: multipart/form-data; boundary=' + bnd + b'\r\n')
    # 01:48 onward: commands sent as base64 in ?c=, answers come back as plain text
    CMDS = [(2910, 'id', 'uid=33(www-data) gid=33(www-data) groups=33(www-data)\n'),
            (2958, 'uname -a', 'Linux devportal 6.8.0-49-generic #49-Ubuntu SMP x86_64 GNU/Linux\n'),
            (3031, 'cat /etc/passwd', PASSWD),
            (3150, 'ls -la /var/www/devportal/config', 'total 16\n-rw-r----- 1 www-data www-data  142 Nov 10 02:11 db.php\n-rw-r----- 1 www-data www-data 2210 Nov 10 02:11 app.ini\n'),
            (3198, 'cat /var/www/devportal/config/db.php', DBPHP),
            (3402, 'mysqldump -h 10.10.1.86 -u portal_app -p"$(php -r \'include "/var/www/devportal/config/db.php"; echo $db_pass;\')" builddb > /tmp/.hc/b.sql && echo done', 'done\n'),
            (3530, 'tar czf /tmp/.hc/b.tgz -C /tmp/.hc b.sql && ls -l /tmp/.hc', 'total %d\n-rw-r--r-- 1 www-data www-data %d Dec  1 01:58 b.sql\n-rw-r--r-- 1 www-data www-data %d Dec  1 01:58 b.tgz\n' % ((len(SQL) + len(TGZ)) // 1024, len(SQL), len(TGZ))),
            (3611, 'cp /tmp/.hc/b.tgz /var/www/devportal/uploads/r.dat', ''),
            (3790, 'rm -f /var/www/devportal/uploads/r.dat; shred -u /tmp/.hc/b.sql /tmp/.hc/b.tgz', ''),
            (4980, 'rm -f /var/www/devportal/uploads/health-check.php', '')]
    for off, cmd, out in CMDS:
        tt = portal(T0 + off + R.random(), WS, b'GET', '/uploads/health-check.php?c=' + base64.b64encode(cmd.encode()).decode(), PYREQ,
                    b'200 OK', b'text/plain', out.encode())
        if cmd.startswith('mysqldump'): mysql(T0 + off + 0.3, big=SQL)
    # 02:00 the archive leaves the portal for the workstation (chunked), then the workstation sends it out
    portal(T0 + 3655.4, WS, b'GET', '/uploads/r.dat', PYREQ, (b'200 OK',), b'application/octet-stream', TGZ)
    proxied(T0 + 3725.8, WS, BAD, BAD, '/assets/%s/up.php' % R.randbytes(4).hex(), b'POST', OLDIE, b'200 OK', b'application/octet-stream',
            b'\x00\x01', reqbody=TGZ, rqx=b'Content-Type: application/octet-stream\r\n')
    # 02:23 a last check that the uploaded file is gone
    portal(T0 + 5012.2, WS, b'GET', '/uploads/health-check.php?c=' + base64.b64encode(b'id').decode(), PYREQ, b'404 Not Found', b'text/html', b'<h1>Not Found</h1>')

    # ---------- write one file per sensor ----------
    for name, lst in (('core-sensor01_20261201T0100Z.pcap', core), ('edge-sensor01_20261201T0100Z.pcap', edge)):
        lst.sort(key=lambda x: x[0])
        w = PcapWriter(os.path.join(OUT, name), linktype=1, sync=False)
        for t, p in lst:
            p.time = t; w.write(p)
        w.close()
        print(hashlib.sha256(open(os.path.join(OUT, name), 'rb').read()).hexdigest(), name, len(lst), 'packets')
    print('placeholder file md5s: dll', hashlib.md5(DLL).hexdigest(), ' tgz', hashlib.md5(TGZ).hexdigest(), ' sql', hashlib.md5(SQL).hexdigest())
    ```

??? example "akq.py (runs a query against the viewer API and prints a table)"
    ```python
    #!/usr/bin/env python3
    """akq.py: query the Arkime viewer API with a search expression and print a small table.
    Usage: python3 akq.py [-s] 'EXPRESSION' [extra.field ...]   (viewer at localhost:8005, digest auth)
           -s : short lines (start time and the extra fields only)"""
    import sys, json, urllib.request, urllib.parse, datetime
    BASE, USER, PW = 'http://localhost:8005', 'analyst1', 'lab410pw'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, USER, PW)
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm))
    def api(path, **q):
        return json.load(op.open(BASE + path + '?' + urllib.parse.urlencode(q)))
    if __name__ == '__main__':
        short = sys.argv[1] == '-s'
        if short: sys.argv.pop(1)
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
            if short: print(f"{ts}Z  {ex}"); continue
            print(f"{ts}Z  {src:<21} -> {dst:<20} {','.join(s.get('protocol', [])):<10} {s['network']['bytes']:>6}  {ex}")
    ```

    The Hunt helper `akhunt.py` is the script from [Lesson 4.10](arkime.md#hunt), unchanged.

## 3. Getting ready: hashes, tags and loading { #load }

When evidence comes in, hash it first and load each sensor with **its own tag**. The case tag (`case-2026-121`) goes on everything, and a location tag (`core`/`edge`) goes on each sensor's file. That location tag turns out to be very handy later.

**(Hands-on output)**

```text
$ sha256sum *.pcap
b1832f1e28ba5b9ae28e3e21db9505eea7251c49cedd57546eb126d779270552  core-sensor01_20261201T0100Z.pcap
9e42ec0e2e412c8a774559e693b99a675d0638e38a0a81dedc3f1a145f31224f  edge-sensor01_20261201T0100Z.pcap

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -r core-sensor01_20261201T0100Z.pcap --copy -t case-2026-121 -t core
packet.c:786 arkime_packet_log(): packets: 21990 ... drop: 0 ...

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -r edge-sensor01_20261201T0100Z.pcap --copy -t case-2026-121 -t edge
packet.c:786 arkime_packet_log(): packets: 14259 ... drop: 0 ...
```

Once loading finishes, record **what came in** before you start searching. I counted sessions per tag and checked the Files list.

**(Hands-on output)**

```text
# 3207 sessions match: tags == case-2026-121
# 2202 sessions match: tags == core
# 1005 sessions match: tags == edge

$ curl -s --digest -u analyst1:lab410pw 'http://localhost:8005/api/files' | jq -r '.data[] | [.name,.packets,.filesize] | @tsv'
/opt/arkime/raw/arkime-lab-261201-00000101.pcap.zst	10549	2407877
/opt/arkime/raw/arkime-lab-261201-00000102.pcap.zst	11441	2520468
/opt/arkime/raw/arkime-lab-261201-00000103.pcap.zst	6904	2236732
/opt/arkime/raw/arkime-lab-261201-00000104.pcap.zst	7355	2259706
```

- Of the **3,207** sessions, 2,202 come from the core sensor and 1,005 from the edge. Putting the case window (01:00–03:00) into the time picker gives the same numbers.
- Two input files went in, but Arkime keeps **four** files. The packet counts add up to the originals: 10,549 + 11,441 = 21,990 (core) and 7,355 + 6,904 = 14,259 (edge). As we saw in Lesson 4.10, the stored copies are working copies rewritten with zstd, so the number of files and their hashes can differ from the originals. Keep the originals and their hashes separately.

## 4. Step 1: get the overall shape with SPI View { #spiview }

When you don't know where to start, **SPI View** is a good place. It shows, for each indexed field, **the values and how many sessions have each one**. First I expanded **Protocols** in the `general` category and noted the session count for each protocol.

**(Hands-on output)** The same values, fetched through the API.

```text
# 3207 sessions in scope
protocol
     2299  tcp
     1754  http
      912  tls
      480  icmp
      428  dns
      428  udp
       81  mysql
        1  ssh
```

!!! question "Think about it: the numbers add up to far more than 3,207"
    They total 6,383. There are 3,207 sessions, so why is it nearly double?

    Arkime attaches **several protocol layers** to one session. A single HTTPS session through the proxy is `tcp`, `http` (the CONNECT request) and `tls` all at once. That's why only the layer 4 protocols match the session count exactly: **`tcp` + `udp` + `icmp` = 2,299 + 428 + 480 = 3,207**. `dns` (428) equals `udp` (428) because every UDP session in this data was DNS. The 912 `tls` sessions are 456 CONNECT tunnels on the core side plus 456 direct TLS connections on the edge side, which is also a hint that **the same connection appears once on each sensor**.

## 5. Step 2: pick out odd values from the HTTP fields { #http-fields }

Next I expanded the `http` category and chose the **HTTP Host**, **HTTP Body Magic** and **HTTP Useragent** fields (you can find a field by typing its name in the search box inside the category). The query `protocols == http` keeps only HTTP sessions.

![SPI View with the http category expanded, showing Host, Body Magic and Useragent values with session counts](../../../assets/network-forensics/arkime-lab-spiview-en.png)

**(Hands-on output)**

```text
# 1754 sessions in scope
http.statuscode
     1700  200
       50  404
        4  403
http.bodyMagic
      470  text/html
      423  text/plain
      210  image/png
      186  application/json
        3  application/x-gzip
        2  application/x-dosexec
        1  text/x-php
http.method
     1149  GET
      456  CONNECT
      149  POST
http.host
      225  wiki.corp.example
      216  updates.vendor.example
      210  cdn.newsportal.example
      208  pkg.registry.example
      186  weather.example
      157  docs.devtools.example
      157  docs.devtools.example:443
      150  198.51.100.61
      150  login.saas-office.example
      150  login.saas-office.example:443
      149  www.newsportal.example
      149  www.newsportal.example:443
      103  devportal.corp.example
      103  devportal.corp.example:8080
http.useragent
     1535  Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
      148  Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko
       58  dirprobe/2.1
       13  python-requests/2.32.3
```

Go through the values asking "can I explain this?" and pick out the ones that stand out.

| Value that stands out | Why it's odd |
| --- | --- |
| Host `198.51.100.61` (150) | Every other value is a name; this one is an **IP address**. Users rarely end up on a site without a name. |
| Useragent `… Windows NT 6.1; Trident/7.0 …` (148) | That's **Internet Explorer 11 on Windows 7**. Every PC in the office runs Chrome 131, so this old value sticks out. |
| Useragent `dirprobe/2.1` (58) | Not a browser but **the name of a tool**. |
| Useragent `python-requests/2.32.3` (13) | Requests sent by a script. Plausible on a developer PC, but worth checking. |
| Body Magic `application/x-dosexec` (2) | The response body starts like a **Windows executable**. |
| Body Magic `application/x-gzip` (3), `text/x-php` (1) | A compressed file being transferred, and **PHP source code going out in a response**. |

Clicking a value adds it to the query (if there's already a query, you choose whether to join it with `and`, `or` or `and not`). The query only runs **when you press Search or switch tabs**, so you can stack up several conditions and run them in one go.

!!! tip "Why some HTTP Host values appear twice"
    `devportal.corp.example` and `devportal.corp.example:8080` both show 103. When the `Host:` header carries a port, Arkime indexes **both the value with the port and the value without it**. CONNECT requests (`docs.devtools.example:443`) and TLS SNI (`docs.devtools.example`) also land in this field. Keep that in mind when comparing numbers.

## 6. Step 3: an address with no name, and two sensors { #two-sensors }

First I checked whether this address ever appeared in a DNS answer, then split the sessions that used it as the Host by sensor.

**(Hands-on output)** `last=` is the time of the session's last packet; after that come `rootId` and `segmentCnt`.

```text
# 0 sessions match: ip.dns == 198.51.100.61
# 150 sessions match: host.http == 198.51.100.61
# 139 sessions match: host.http == 198.51.100.61 && tags == edge
# 11 sessions match: host.http == 198.51.100.61 && tags == core
01:14:07Z  10.10.6.34:51537  -> 10.10.1.8:3128   tcp,http  26493  last=01:14:07Z  -  1
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  12895  last=02:40:53Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  7
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  12679  last=02:03:58Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  4
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  13190  last=02:52:52Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  8
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  13802  last=02:16:16Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  5
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  12520  last=01:27:39Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  1
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  12459  last=02:28:11Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  6
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  12915  last=01:39:22Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  2
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http  13552  last=01:51:48Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  3
01:16:03Z  10.10.6.34:49486  -> 10.10.1.8:3128   tcp,http   4755  last=02:57:20Z  261201-tQpSt608qbJKs6sgwnTrdyjZ  9
02:02:05Z  10.10.6.34:49338  -> 10.10.1.8:3128   tcp,http  44972  last=02:02:05Z  -  1
```

- **`ip.dns == 198.51.100.61` returns 0.** No DNS answer contained this address. The user was given **the address itself**, not a name.
- Of the 150, **139 are edge and 11 are core**. It's the same traffic, so why the gap?

**It's the proxy.** This PC kept **one connection open to the proxy (keep-alive)** and sent many requests over it. The core sensor sees that long connection as one session, but the proxy opened a **new connection** outwards for each request, so the edge sensor gets one session per request.

**So why does the long core connection show as 9 rows?** Arkime writes a record for TCP sessions that haven't finished yet at a fixed interval (`tcpSaveTimeout` in `config.ini`, 720 seconds here). The one connection that ran from 01:16:03 to 02:57:20 was therefore split into **9 segments roughly 12 minutes apart**. The segments share the start time and the **same `rootId`**, and `segmentCnt` numbers them 1 to 9.

![Sessions narrowed to the core tag. Sessions from the same source port 49486 appear as several rows with the same start time but different stop times](../../../assets/network-forensics/arkime-lab-segments-en.png)

!!! tip "Which sensor should you look at? Using tags to strip duplicates"
    - If you want **one session per request**, the edge side (`tags == edge`) is easier. In this case it's the better side for counting the beacon interval.
    - **Who sent it (which internal PC)** only exists on the core side (`tags == core`). On the edge, every source is the proxy `10.10.1.8`. You can make an educated guess from the `X-Forwarded-For` header the proxy adds, but the core session is more direct evidence.
    - When looking at both sensors together, add `tags != core` or `tags != edge` so you **don't count the same exchange twice**. Be especially careful when adding up bytes.

## 7. Step 4: body magic and the downloaded file { #bodymagic }

Now for the response that looks like an executable.

**(Hands-on output)**

```text
# 2 sessions match: http.bodymagic == application/x-dosexec
01:14:07Z  10.10.6.34:51537      -> 10.10.1.8:3128       tcp,http    26493  ['case-2026-121', 'core']  ['f9a46e94100db17147533520f1a46efc']
01:14:07Z  10.10.1.8:53694       -> 198.51.100.61:80     http,tcp    26463  ['case-2026-121', 'edge']  ['f9a46e94100db17147533520f1a46efc']

$ tshark -r core-sensor01_20261201T0100Z.pcap -Y 'http.response_for.uri contains "vsc-ext"' -T fields -e ip.src -e ip.dst -e http.content_type
10.10.1.8	10.10.6.34	application/octet-stream
$ tshark -r edge-sensor01_20261201T0100Z.pcap -Y 'http.response_for.uri contains "vsc-ext"' -T fields -e ip.src -e ip.dst -e http.content_type
198.51.100.61	10.10.1.8	application/octet-stream
```

The same download shows up once on each sensor (01:14:07). But **the real response header in the packets is `Content-Type: application/octet-stream`**, and yet Arkime's SPI says `application/x-dosexec`.

**Body magic isn't the type the server claimed; it's the type Arkime worked out from the first bytes of the body** (a file signature check). This body starts with `MZ`, the Windows PE format, so it became `x-dosexec`. That's very useful because it catches servers that hide or mislabel the type, but in a report you need to **keep "what the server sent" (the `Content-Type` header) separate from "what the tool decided" (Body Magic)**.

!!! warning "Body magic is based on the response body"
    In this data the upload request (`POST /tools/upload.php`) has a body magic of `text/plain`, but that's the verdict on **the server's response** (`<p>Saved: …</p>`), not on the uploaded file. Conversely, `text/x-php` means PHP source went out **in a response body** (we'll confirm it in step 8). To see what's inside a request body, expand the session or use Hunt.

Expand the session, then choose **Packet Options → Show Images & Files**, and a file link replaces the response body. The download gets a `.pellet` extension, a safeguard against opening and running it by accident. I did the same thing through the API.

**(Hands-on output)**

```text
id=3@261201-tQq3dTIYhYpDkY4LIrzULrTf
$ curl -s --digest -u analyst1:lab410pw -o export/vsc-ext-helper.bin.pellet \
    'http://localhost:8005/api/session/arkime-lab/3@261201-tQq3dTIYhYpDkY4LIrzULrTf/body/file/1/vsc-ext-helper.bin.pellet'
$ md5sum export/vsc-ext-helper.bin.pellet; file export/vsc-ext-helper.bin.pellet
f9a46e94100db17147533520f1a46efc  export/vsc-ext-helper.bin.pellet
export/vsc-ext-helper.bin.pellet: PE32 executable (DLL) (console) Intel 80386, for MS Windows
```

**Don't rely on one tool's output.** I downloaded the session pcap separately and pulled the body out with `tcpflow`, then pulled it out of the original capture with tshark, and compared hashes.

**(Hands-on output)**

```text
$ curl -s --digest -u analyst1:lab410pw -o export/dl-core.pcap 'http://localhost:8005/api/sessions/pcap/dl-core.pcap?date=-1&expression=http.bodymagic%20%3D%3D%20application/x-dosexec%20%26%26%20tags%20%3D%3D%20core'
$ capinfos -c export/dl-core.pcap | tail -1
Number of packets:   27
$ cd export/flow && tcpflow -e http -r ../dl-core.pcap
$ file *HTTPBODY* ; md5sum *HTTPBODY*
010.010.001.008.03128-010.010.006.034.51537-HTTPBODY-001: PE32 executable (DLL) (console) Intel 80386, for MS Windows
f9a46e94100db17147533520f1a46efc  010.010.001.008.03128-010.010.006.034.51537-HTTPBODY-001
$ tshark -r core-sensor01_20261201T0100Z.pcap --export-objects http,objs -q ; md5sum objs/vsc-ext-helper.bin
f9a46e94100db17147533520f1a46efc  objs/vsc-ext-helper.bin
```

All three routes (Arkime's `.pellet`, the exported session pcap + tcpflow, the original pcap + tshark) give the same MD5, `f9a46e94…`, which also matches the `http.md5` value in SPI. Different routes reaching the same result gives you grounds to say the extraction was accurate. Matching against **a result taken straight from the original pcap** matters most, because Arkime isn't involved in that route at all.

!!! warning "Before you send a file to an outside service"
    **Looking up** a hash in a threat intelligence service is not the same as **uploading** the whole file. Uploading a sample can tip off the attacker that they've been spotted (operational security, OPSEC). Look up the hash first, and hand file analysis to an internal analysis environment or a reverse engineer. The file in this lab is a placeholder with a PE header and no code, so it isn't a real analysis target.

## 8. Step 5: time patterns with SPI Graph { #spigraph }

Sometimes a **graph** shows a pattern faster than thousands of lines of text. Put the field name `http.user-agent` into the **SPI Graph** tab and you get a separate timeline of session counts for each value.

![SPI Graph timelines per HTTP Useragent value. Chrome runs for the whole two hours, the IE11 value repeats at a steady interval from 01:16, dirprobe spikes once at 01:38, and python-requests only appears between 01:47 and 02:23](../../../assets/network-forensics/arkime-lab-spigraph-en.png)

**(Hands-on output)** Session counts, first and last times, and sources per value, gathered through the API.

```text
Mozilla/5.0 (Windows NT 10.... sessions=1535  01:00-02:59Z  src=21 hosts
Mozilla/5.0 (Windows NT 6.1... sessions=148   01:16-02:57Z  src=10.10.1.8,10.10.6.34
dirprobe/2.1                   sessions=58    01:38-01:38Z  src=10.10.6.34
python-requests/2.32.3         sessions=13    01:47-02:23Z  src=10.10.6.34
```

- **Chrome** shows up evenly across the two hours from 20 user PCs (and the proxy on the edge side). That's an ordinary working pattern.
- The **IE11** value repeats at a **steady interval** from 01:16 to the end. That's not the irregular shape of someone browsing; it's the shape of a program checking in on a schedule (a beacon). The only sources are `10.10.1.8` (the proxy, edge side) and `10.10.6.34` (core side).
- **dirprobe** packs 58 sessions into less than a minute at 01:38.
- **python-requests** only appears between 01:47 and 02:23.

All three have **one internal source: `10.10.6.34`**. From here we focus on that PC. Hover over the graph to see each bar's time, and use that to narrow the time picker to **the window of interest** as you go.

## 9. Step 6: where this PC went, with the Connections graph { #connections }

I changed the query to `ip.src == 10.10.6.34` and opened the **Connections** tab, with `Src IP` as the source and `Dst IP:Dst Port` as the destination. Line thickness is proportional to the number of sessions.

![Connections graph. Thick lines run from 10.10.6.34 to proxy port 3128 and portal port 8080, with thin lines to portal ports 21, 22, 80, 443, 3306 and 8443](../../../assets/network-forensics/arkime-lab-connections-en.png)

**(Hands-on output)**

```text
Dst IP:Dst Port        sessions     bytes
10.10.1.85:8080              72    100994
10.10.1.8:3128               60    423453
10.10.1.53:53                 7      1309
10.10.1.80:80                 7     12048
10.10.1.85:21                 1       108
10.10.1.85:22                 1       108
10.10.1.85:80                 1       108
10.10.1.85:443                1       108
10.10.1.85:3306               1        54
10.10.1.85:8443               1       108
```

| Destination | Reading |
| --- | --- |
| `10.10.1.8:3128` | The web proxy. The most bytes (the beacon, the download and the outbound transfer all pass through here). |
| `10.10.1.85:8080` | The build portal. The most sessions, 72 (58 directory probe, 13 `python-requests`, 1 port check). A developer could legitimately use it, but most of these sessions are tiny. |
| `10.10.1.85:21`, `22`, `80`, `443`, `3306`, `8443` | **One session and 54–108 bytes** per port. Connection attempts with no data: the shape of a **port check**. |
| `10.10.1.53:53`, `10.10.1.80:80` | Looking up and browsing the wiki. Nothing unusual. |

Hover over a node or line to see its sessions and bytes, and add it straight to the query from there. The graph's **Query size** (100 by default) caps how many sessions are used to draw it. This PC has more than 100 sessions, so when I first called the API with the default, the portal showed **too few** sessions (60). The table above is the result after raising the query size to 5,000 and redrawing. Raise it when you need to, but bear in mind that very large values slow the page down.

## 10. Step 7: the port check and the directory probe { #probe }

I looked at the sessions to the portal on ports other than 8080, and at the response codes for the `dirprobe` requests.

**(Hands-on output)** In the port check rows, the last two numbers are `tcpflags.syn-ack` and `tcpflags.rst`.

```text
# 6 sessions match: ip.src == 10.10.6.34 && ip.dst == 10.10.1.85 && port.dst != 8080
01:37:43Z  10.10.6.34:46362      -> 10.10.1.85:21        tcp           108  0  1
01:37:43Z  10.10.6.34:48796      -> 10.10.1.85:22        tcp           108  1  0
01:37:43Z  10.10.6.34:54243      -> 10.10.1.85:80        tcp           108  0  1
01:37:43Z  10.10.6.34:40521      -> 10.10.1.85:443       tcp           108  0  1
01:37:43Z  10.10.6.34:57328      -> 10.10.1.85:3306      tcp            54  0  0
01:37:43Z  10.10.6.34:52612      -> 10.10.1.85:8443      tcp           108  0  1

http.statuscode
       49  404
        5  200
        4  403

# 9 sessions match: http.user-agent == "dirprobe/2.1" && http.statuscode != 404
01:38:22Z  [403]  ['devportal.corp.example:8080/.git/HEAD']
01:38:22Z  [403]  ['devportal.corp.example:8080/config/']
01:38:23Z  [200]  ['devportal.corp.example:8080/login.php']
01:38:23Z  [403]  ['devportal.corp.example:8080/server-status']
01:38:23Z  [200]  ['devportal.corp.example:8080/tools/']
01:38:24Z  [200]  ['devportal.corp.example:8080/tools/upload.php']
01:38:24Z  [403]  ['devportal.corp.example:8080/uploads/']
01:38:27Z  [200]  ['devportal.corp.example:8080/static/']
01:38:28Z  [200]  ['devportal.corp.example:8080/builds/']
```

- At 01:37:43 seven ports (including 8080) were knocked on within 0.3 seconds. **Only 22 answered with SYN-ACK** (8080 is left out of the list above); 21, 80, 443 and 8443 replied with **RST** (closed), and **3306 didn't answer at all**, most likely because a firewall quietly dropped it.
- Of the 58 directory probe requests at 01:38:22–28, 49 got 404, **4 got 403 and 5 got 200**. To a probing tool, 403 and 200 both mean "something's there". Of those, **`/tools/upload.php` (200)** and **`/uploads/` (403)** lead straight into the next step.

## 11. Step 8: the uploaded file and the `?c=` commands { #webshell }

Nine minutes after the probe, the same PC sends requests to the portal, this time with `python-requests`.

**(Hands-on output)** The top part shows the upload and the `text/x-php` response; the bottom part is the `?c=` values decoded from base64 in time order (time, response code, session bytes, decoded command).

```text
# 1 sessions match: http.method == POST && http.uri == *upload.php
01:47:31Z  ['POST']  ['devportal.corp.example:8080/tools/upload.php']  ['python-requests/2.32.3']  ['text/plain']
# 1 sessions match: http.bodymagic == text/x-php
01:53:18Z  ['GET']  ['devportal.corp.example:8080/uploads/health-check.php?c=Y2F0IC92YXIvd3d3L2RldnBvcnRhbC9jb25maWcvZGIucGhw']  ['text/x-php']

01:48:30Z  200    824  id
01:49:18Z  200    843  uname -a
01:50:31Z  200   1083  cat /etc/passwd
01:52:30Z  200    933  ls -la /var/www/devportal/config
01:53:18Z  200    930  cat /var/www/devportal/config/db.php
01:56:42Z  200    970  mysqldump -h 10.10.1.86 -u portal_app -p"$(php -r 'include "/var/www/...
01:58:50Z  200    970  tar czf /tmp/.hc/b.tgz -C /tmp/.hc b.sql && ls -l /tmp/.hc
02:00:11Z  200    833  cp /tmp/.hc/b.tgz /var/www/devportal/uploads/r.dat
02:03:10Z  200    869  rm -f /var/www/devportal/uploads/r.dat; shred -u /tmp/.hc/b.sql /tmp/...
02:23:00Z  200    833  rm -f /var/www/devportal/uploads/health-check.php
02:23:32Z  404    794  id
```

- At 01:47:31 a file called `health-check.php` was uploaded through the portal's **upload form** (`/tools/upload.php`). Expand the session and you can see the file name and content in the multipart body.
- From 01:48:30 that file is called with `?c=<base64>`. Decoded, the values are **commands** such as `id`, `uname -a` and `cat /etc/passwd`. It's fair to say the uploaded file acted as a **web shell** that took commands and ran them.
- The responses are plain text, so **the command output is right there**. It ran as `www-data`, and at 01:53:18 it read `db.php`, which holds the database connection details. That's the **single `text/x-php`** we saw in SPI View.
- The last two lines: at 02:23:00 the uploaded file deleted itself, and at 02:23:32 a second call confirmed a **404**.

![The session that sent cat /etc/passwd, expanded. The source side shows the GET request with the base64 value; the destination side shows the passwd file contents in plain text](../../../assets/network-forensics/arkime-lab-shell-en.png)

You can decode base64 on screen with the **Unbase64** button at the top, and the HTTP panel of the session detail shows the query string key (`QS Keys: c`), which is indexed as SPI too. Searching `http.uri.key == c` returned 11 sessions (checked in this environment).

!!! warning "Quote search values that contain `=` or `?`"
    My first attempt to find URIs containing `?c=` was unquoted and returned zero.

    **(Hands-on output)**

    ```text
    # 0 sessions match: http.uri == *health-check.php?c=*
    # 11 sessions match: http.uri == "*health-check.php?c=*"
    # 0 sessions match: http.uri == *c=*
    # 11 sessions match: http.uri == "*c=*"
    ```

    The query parser in 6.9.3 couldn't take characters such as `=` in an unquoted value. Getting into the habit of **putting values with special characters in double quotes** cuts down on "zero results, but it's actually there" mistakes. When you get zero, suspect the query before you write "not found".

## 12. Step 9: backing it up from the database side { #database }

The command at 01:56:42 was `mysqldump`. The command ran **on the portal server**, so if it really connected to the database there should be a **portal → database (`10.10.1.86:3306`)** session on the core sensor. The portal app normally connects to the database every 90 seconds with the same account (`portal_app`), so **the account name alone won't separate them**. We need to look at size.

**(Hands-on output)**

```text
# 81 sessions: mysql.user == portal_app  (10.10.1.85 -> 10.10.1.86:3306)
bytes: min=1334 median=1597 max=120102
outlier: 01:56:42Z  120102 bytes

$ python3 akhunt.py dump-check "SQL_NO_CACHE" "protocols == mysql"
name=dump-check status=finished search='SQL_NO_CACHE' searched=81/81 matched=1
# 1 sessions match: huntName == dump-check
01:56:42Z  10.10.1.85:64432      -> 10.10.1.86:3306      mysql,tcp  120102  ['portal_app']
```

- Of the 81 `mysql.user == portal_app` sessions, 80 are 1–2 KB, but **the one that started at 01:56:42 is 120,102 bytes**. It lines up exactly with the command time.
- A Hunt through the raw packets of all 81 MySQL sessions for `SQL_NO_CACHE` (a string in the queries mysqldump sends) matched **only that one session**. In other words, these were **dump queries**, not the app's usual ones.

**Same account, different shape.** When a legitimate account is misused, searching by account name won't find it, but size, timing and query content change. And rather than writing "they dumped the database" based only on the web shell's response ("done"), backing it up with **independent evidence from another segment** (the database session) makes the conclusion much stronger.

## 13. Step 10: following the same file by its hash { #follow-file }

According to the commands, the dump was archived as `b.tgz` and copied into the upload folder as `r.dat`. At 02:00:55 the PC downloaded that file (the server sent it with **chunked** transfer encoding). Arkime indexes the MD5 of HTTP bodies as `http.md5`, so I **searched by that hash**.

**(Hands-on output)**

```text
# 3 sessions match: http.md5 == 0f94fdf15b5e1be498208ef77c6cb589
02:00:55Z  10.10.6.34:62987      -> 10.10.1.85:8080      tcp,http    44889  ['case-2026-121', 'core']  ['devportal.corp.example:8080/uploads/r.dat']
02:02:05Z  10.10.6.34:49338      -> 10.10.1.8:3128       tcp,http    44972  ['case-2026-121', 'core']  ['http://198.51.100.61/assets/c7113871/up.php']
02:02:05Z  10.10.1.8:63056       -> 198.51.100.61:80     http,tcp    44942  ['case-2026-121', 'edge']  ['198.51.100.61/assets/c7113871/up.php']
```

- The same body hash appears in **three sessions**: ① the download from the portal to the PC (core), ② the PC's POST to the proxy (core), and ③ the proxy's POST out to `198.51.100.61` (edge).
- So **the portal's database dump went through the PC and out to that same IP address from the start**, and one search ties the whole path together. The file names differ (`r.dat`, `up.php`), but the hash shows the content is identical.
- Arkime stitched the chunked body back together before hashing, which is why it matches the POST body's hash (checked in this environment). Tools handle chunked or compressed bodies differently, though, so if hashes don't match, check how each tool handled the body first.

!!! info "What's in the archive?"
    The PC-to-proxy leg was plain HTTP, so you can pull this file out of the exported session pcap and unpack it. The dump in this lab holds 1,200 fake accounts and 300 fake API tokens. In a real case, **what data left** (personal information, credentials, tokens) is central to deciding the notification and response scope. Tokens and passwords need revoking and rotating straight away.

## 14. Timeline { #timeline }

Here's what we found, in time order. Times are UTC with KST in brackets.

| Time UTC (KST) | Event | Evidence (query or field) |
| --- | --- | --- |
| 01:14:07 (10:14) | `10.10.6.34` downloads `http://198.51.100.61/d/vsc-ext-helper.bin`, a PE executable (MD5 `f9a46e94…`) | `http.bodymagic == application/x-dosexec`; `.pellet`, tcpflow and tshark hashes match |
| 01:16:03 (10:16) – 02:57 | Small POSTs to the same address about every 45 s (IE11 User-Agent): one core connection (9 segments), 137 edge sessions | `host.http == 198.51.100.61`, `rootId`, SPI Graph |
| 01:37:43 (10:37) | Port check of 7 portal ports: 22 and 8080 open, 3306 silent | `tcpflags.syn-ack`, `tcpflags.rst`, Connections |
| 01:38:22 (10:38) | 58-request directory probe (`dirprobe/2.1`): `/tools/upload.php` 200, `/uploads/` 403 | `http.user-agent`, `http.statuscode` |
| 01:47:31 (10:47) | `health-check.php` uploaded through the upload form | `http.method == POST && http.uri == *upload.php` |
| 01:48:30 – 01:53:18 | `?c=` commands: `id`, `uname -a`, `/etc/passwd`, the config folder, reading `db.php` | `http.uri == "*health-check.php?c=*"`, `text/x-php` |
| 01:56:42 (10:56) | `mysqldump` command; portal → database session of 120,102 bytes | `mysql.user`, `bytes`, Hunt for `SQL_NO_CACHE` |
| 01:58:50 – 02:00:11 | Archived (`b.tgz`) and copied to the upload folder as `r.dat` | Command output (`ls -l`) |
| 02:00:55 (11:00) | PC downloads `r.dat` (chunked) | `http.md5 == 0f94fdf1…` |
| 02:02:05 (11:02) | The same file POSTed to `198.51.100.61` (seen on core and edge) | `http.md5 == 0f94fdf1…` |
| 02:03:10 (11:03) | `r.dat` deleted, dump files `shred`-ed | Command |
| 02:23:00 (11:23) | Uploaded `health-check.php` deleted; 404 confirmed at 02:23:32 | Command, `http.statuscode` |

!!! tip "Traces wiped on the server versus network evidence"
    `shred` overwrites file contents so they're hard to recover from the server's disk. But **content that has already crossed the network stays in the sensors' pcaps**. In this case the dump file is gone from the server, yet a copy sits in the pcap. Flip it around: when server logs are gone, packet evidence can become the backbone of the timeline.

## 15. Tidying up and exporting the evidence { #export }

Export the sessions used in the analysis as one case set and record their hashes. The query was "every session involving this PC or that external address, plus the large database session".

**(Hands-on output)** The query is `tags == case-2026-121 && (ip == 10.10.6.34 || ip == 198.51.100.61 || mysql.user == portal_app && bytes > 10000)`.

```text
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-121_ws34.pcap 'http://localhost:8005/api/sessions/pcap/x.pcap?date=-1&expression=...'
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-121_ws34.csv 'http://localhost:8005/api/sessions/csv?date=-1&expression=...&fields=...'
$ sha256sum export/case-2026-121_ws34.*
7d081777ad56d3f3423b4e14effd7df287b840fea9dce0284c47dd59f493cc9f  export/case-2026-121_ws34.csv
6f2621edd3d767193cab380c90ca3b81106a6f5388bdf2925f3e77552e00db9c  export/case-2026-121_ws34.pcap
$ capinfos -c -a -e export/case-2026-121_ws34.pcap | tail -3
Number of packets:   4045
First packet time:   2026-12-01 01:00:53.907917
Last packet time:    2026-12-01 02:59:33.364884
$ wc -l export/case-2026-121_ws34.csv
319 export/case-2026-121_ws34.csv
```

- As we saw in Lesson 4.10, **an exported pcap can hash differently if you export it again**. So record the hash of **that exact file** straight away, along with the query, time range, user and time. Keeping the session list CSV (with `rootId`) alongside makes it easy to trace later which sessions went in.
- In this lab the pcap holds packets from **both** the core and the edge sensors. Note down that the same exchange appears twice, so whoever analyses it next knows.

!!! danger "Remove Data destroys evidence"
    Arkime's Sessions page can **overwrite the pcap (scrub)** and **delete the SPI records** for the selected sessions. You choose the scope from open items, visible items or every item matching the query, and whether to include the other segments of long sessions. Picking "every matching item" by mistake can wipe a whole case's evidence.

    - The feature needs the **`--remove` permission** on the user (see `arkime_add_user.sh --help`). The lab's investigation account `analyst1` doesn't have it.
    - Even with a legitimate reason to delete (a legal deletion request, or data loaded by mistake), **export and hash first**, and record who deleted what, when and why.

## 16. Interpretation and limits { #in-practice }

- **Go wide with SPI, go deep with packets.** This investigation started with a few SPI View values (an IP address as Host, an old User-Agent, body magic), narrowed to one PC with SPI Graph and Connections, and then read the commands and responses by expanding sessions.
- **The two sensors fill each other's gaps.** With only the edge sensor, every source would be the proxy and pinning down the PC would be hard. With only the core sensor, we couldn't directly see that the data really left past the proxy. The price is that **the same exchange appears twice**, so count by tag.
- **Write down what you can't know, too.** The bodies of the 45-second POSTs were random bytes wrapped in base64, so their content couldn't be interpreted. This data alone can't tell us who runs the external address or what the downloaded file does. "The PC communicated with an external server on a regular schedule" is as far as the packets go.
- **The initial way in is outside this data.** Why the PC went to that address at 01:14 (email, chat, another web page) needs records from before 01:00, mail or proxy logs, or the PC itself.
- **The follow-up actions write themselves.** Review the portal's upload feature, rotate the `portal_app` password and the dumped API tokens, isolate and examine `10.10.6.34`, block `198.51.100.61`, and check whether any other PC contacted it (search `ip == 198.51.100.61` across the full retention period).

## 17. Summary { #summary }

- Load pcaps from several sensors with **a hash, then a per-sensor location tag**. The tags are what stop you counting the same exchange twice and let you say which side the evidence came from.
- **SPI View** protocol counts overlap across layers, so only layer 4 (`tcp` + `udp` + `icmp`) matches the session count. The field value lists are the fastest starting point for finding "values you can't explain".
- Through a proxy, **the core side sees one long connection and the edge side sees one session per request**. Long connections are written as **segments** every `tcpSaveTimeout` and tied together by `rootId`.
- **Body magic** is the response type Arkime decides from the body's signature. It can differ from the `Content-Type` header, and request bodies aren't judged. Check extracted files **by hash against other tools, especially a result taken straight from the original pcap**.
- **SPI Graph** shows each value's pattern over time (a beacon's steady interval, a tool's short burst), and **Connections** shows where one host went (the thin lines of a port check).
- **Quote** search values that contain special characters. When you get zero, suspect the query first.
- Separate misuse of a legitimate account by **size, timing and content**, and use **`http.md5`** to follow the same file as it changes names.
- Record exported files' hashes and queries straight away, and only use **Remove Data** with separated permissions and a written record.

## Review questions { #review }

**Question 1. (SPI View numbers)** SPI View shows `tcp` 2,299, `http` 1,754, `tls` 912, `udp` 428, `dns` 428, `icmp` 480, `mysql` 81 and `ssh` 1. What should the total on the Sessions page be, and why?

??? success "Answer and explanation"
    **3,207.** Every session has exactly one layer 4 protocol, so `tcp` + `udp` + `icmp` = 2,299 + 428 + 480 = 3,207 equals the session count. `http`, `tls`, `dns`, `mysql` and `ssh` are higher layers stacked on the same sessions, so adding everything (6,383) overshoots the session count.

**Question 2. (Two sensors)** `host.http == 198.51.100.61` returns 150, with 11 on the core side and 139 on the edge. Give two reasons for the difference, and say which side you'd use to state "which internal PC sent it".

??? success "Answer and explanation"
    ① The PC kept **one connection open to the proxy (keep-alive)** and sent many requests over it, while the proxy opened a **new connection** outwards for each request, so the edge has one session per request. ② Arkime wrote the long core connection every `tcpSaveTimeout` (720 s), splitting it into **9 segments** (same `rootId`). Every edge-side source is the proxy `10.10.1.8`, so the internal PC is identified from the **core-side** sessions (`tags == core`).

**Question 3. (Body magic)** The response header says `Content-Type: application/octet-stream`, but the SPI `http.bodymagic` is `application/x-dosexec`. Which is right, and how should it go in the report?

??? success "Answer and explanation"
    Both are "right", but they come from different places. `Content-Type` is **the type the server claimed**; body magic is **the type Arkime decided from the first bytes of the body (`MZ`)**. In the report, keep them apart: "the server sent it as octet-stream, and the body starts with a Windows PE signature (Arkime body magic, consistent with `file`)". Also note that the extracted file's hash was cross-checked with other tools (tcpflow, tshark).

**Question 4. (Same account)** The portal app always connects to the database as `portal_app`. What evidence would you gather, and how, to say the web shell's `mysqldump` command really led to a database dump?

??? success "Answer and explanation"
    The account name is the same, so look at **shape**. Among the `mysql.user == portal_app` sessions, find the one that started at the command time (01:56:42) and is tens of times the usual size (median 1,597 bytes): **120,102 bytes**. Then use Hunt to search the raw packets for a string from mysqldump's queries (`SQL_NO_CACHE`) and confirm it's in **that session only**. When evidence from the database segment agrees with the web shell's response ("done") independently, the conclusion holds up much better.

**Question 5. (Following the file and handling evidence)** How did we show that `r.dat` downloaded from the portal and the body of the `up.php` request sent outside are the same file? And what must you record after exporting the case sessions?

??? success "Answer and explanation"
    Searching Arkime's indexed HTTP body hash, **`http.md5 == 0f94fdf1…`**, showed three sessions (portal → PC download, PC → proxy POST, proxy → external POST) carrying the same body: same content despite different names. After exporting, record **the hash of that exact exported file** (a re-export can differ), the query, the time range, the account used and the time, and the session list (CSV, including `rootId`). If data must be deleted, do it only after those records exist, by someone with the `--remove` permission, with the reason written down.

## References { #references }

- Tools used in the lab environment: Arkime 6.9.3, OpenSearch 3.3.2, Python 3.13, scapy 2.8.0, tshark and capinfos 4.2.2, tcpflow 1.6.1, Playwright (screenshots). Outputs were captured on the evening of 13 December 2026 (KST).
- Arkime documentation: [FAQ](https://arkime.com/faq), [Settings (including `tcpSaveTimeout`)](https://arkime.com/settings), [Arkime 6 release notes](https://arkime.com/release-v6).
- In this series: [Lesson 4.10](arkime.md) (Arkime architecture, loading, query syntax, Hunt), [Lesson 4.8](cli-tools.md) (tcpflow and other command-line tools), [Lesson 4.9](cli-intrusion-lab.md) (command-line intrusion analysis), [Lesson 2.8](../part-2/zeek.md) (Zeek), [Lesson 3.5](../part-3/lab-lateral-movement.md) (finding lateral movement in flow records), [Lesson 1.11](../part-1/network-evidence-acquisition.md) (evidence acquisition and hashing).

!!! note "About this page"
    These are personal study notes, rewritten in my own words from a range of learning materials. The lab captures were built with the scripts on this page, and the outputs and screenshots come from my own runs in this environment. The case, names and addresses are fictional, and the files in the capture are placeholders with no working code.
