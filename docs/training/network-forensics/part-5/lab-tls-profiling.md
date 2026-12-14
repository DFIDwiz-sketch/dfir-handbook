---
title: "5.5 — Lab: profiling HTTPS traffic with client fingerprints"
tags:
  - training
  - network-forensics
  - tls
  - ja4
  - zeek
  - lab
---

# 5.5 — Lab: profiling HTTPS traffic with client fingerprints { #lab-tls-profiling }

!!! abstract "What this lesson covers"
    - Reading, counting and filtering Zeek **JSON logs** with `jq`
    - Attaching **JA3 and JA4** to a day of HTTPS connections and building a **baseline** (which fingerprints turn up, and how often)
    - **[Changed]** How one browser scatters into hundreds of JA3 values, and the trap where a tool version scatters JA4 as well
    - Checking against a **fingerprint reference list** measured in-house, to pick out fingerprints nobody recognises
    - Moving from fingerprint → source → destination (SNI, IP) → **certificate** to build and test a hypothesis
    - Bonus: cutting out just the sessions of interest and **extracting the certificate files** with Zeek and tshark

!!! note "Lab environment and conventions"
    I used the same clients as Lesson 5.3 (Python 3.13 `urllib`, Node.js 22, Go 1.24, curl 8.5.0), added **Chromium 158** (the headless browser bundled with Playwright) and `openssl s_client` (OpenSSL 3.0.13), and generated real TLS handshakes over loopback. I then moved each connection's source and destination addresses and its timestamp to match a schedule, so the result looks like a day's capture (section 2). Analysis used Zeek 9.0.1 (Docker image), tshark 4.2.2, jq 1.7 and OpenSSL 3.0.13. **(Lab output)** was produced on the morning of 14 December 2026 (KST). The case is **(hypothetical)**; the company, site names, addresses and certificate authorities are all made up.

## 1. The situation: a baseline for encrypted traffic { #situation }

**(Hypothetical)** The security team has been reviewing web traffic through the proxy's decryption logs. But some PCs in the user segment (`10.10.6.0/24`) go straight out without touching the proxy. The manager asks:

> "We've got a **day of TCP/443** from the tap at the user-segment exit. We can't decrypt it, so using what's visible before encryption, can you build a baseline of **which programs are using HTTPS**? And flag anything odd while you're at it."

Where the tap sits matters. It's **in front of** the proxy, so the Client Hello each PC's program sends is visible as-is. Had we captured **behind** the proxy (on the internet side), every connection would have carried the proxy's single fingerprint (Lesson 5.3 section 6).

Questions to answer in this lab:

1. How many HTTPS client fingerprints turned up during the day, and how many times each?
2. Which fingerprints don't match a program the company knows, and who connected where with them?
3. What should be looked at first, and why?
4. (Bonus) Can the certificate of a server of interest be extracted as a file and kept?

## 2. Lab data { #lab-data }

### 2.1 What was built, and how { #lab-build }

Real company traffic isn't available, so I **generated the handshakes with real clients and only moved the addresses and times**.

1. TLS servers imitating ten sites listen on `127.0.0.1`, ports 44301 to 44310 (`srv55.py`). Their certificates come from a made-up public CA, "Example Trust", and an in-house CA, "Corp Issuing CA 1" (`mkpki55.py`).
2. Clients run **one at a time** following the day's schedule (`plan55.py`, seed 55), and the start and end time of each run is recorded (`run55.js`). Meanwhile `tcpdump` records loopback (`cap55.sh`).
3. `rewrite55.py` works out which scheduled run each connection belongs to from its SYN time, then rewrites the source to that PC's address, the destination to the site's address and port 443, and the time to the scheduled time. It recalculates checksums as well.

So **the Client Hello, Server Hello and certificates are exactly what the real libraries produced**; only addresses, ports and times have changed. Keys and random values are new each run, so rebuilding it gives a different file hash, different source ports and some different JA3 values. JA4 values and per-site counts come out the same.

| Group | Address | What it does |
| --- | --- | --- |
| 12 ordinary PCs | `10.10.6.31` to `10.10.6.42` | Browser, update agent (hourly), some also run the chat app and password-vault sync |
| Admin PC | `10.10.6.12` | As above, plus occasional `curl` to a package repository |
| Facilities PC | `10.10.6.45` | Browser, label-printer program |
| Internal servers | `10.10.1.80` (portal), `10.10.1.30` (updates) | TLS 1.3, in-house CA |
| External sites | `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` | News, shopping, document service, chat, vault sync, repository, label service and so on |

??? example "mkpki55.py — the lab CAs and certificates"
    ```python
    # Lesson 5.5 lab PKI: a made-up public CA, a corporate CA, and one throwaway self-signed cert.
    # Fixed dates so the certificates look the same on every run (keys are new each run).
    import datetime as dt, sys, os
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    out = sys.argv[1]; os.makedirs(out, exist_ok=True)
    U = lambda s: dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)

    def name(cn, o=None):
        a = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
        if o: a.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, o))
        return x509.Name(a)

    def save(tag, key, cert):
        open(f"{out}/{tag}.key", "wb").write(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        open(f"{out}/{tag}.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))

    def make(tag, subj, issuer_name, issuer_key, nb, na, serial, ca=False, dns_names=(), key=None, ips=()):
        key = key or ec.generate_private_key(ec.SECP256R1())
        b = (x509.CertificateBuilder().subject_name(subj).issuer_name(issuer_name or subj)
             .public_key(key.public_key()).serial_number(serial)
             .not_valid_before(U(nb)).not_valid_after(U(na))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
        ik = (issuer_key or key).public_key()
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik), critical=False)
        if ca:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        if not ca:
            alt = [x509.DNSName(s) for s in dns_names]
            import ipaddress
            alt += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
            if alt: b = b.add_extension(x509.SubjectAlternativeName(alt), critical=False)
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        cert = b.sign(issuer_key or key, hashes.SHA256())
        save(tag, key, cert)
        return key, cert

    rk, rc = make("root", name("Example Trust Root R1", "Example Trust"), None, None,
                  "2025-01-01", "2040-01-01", 0x1001, ca=True)
    dk, dc = make("dvca", name("Example Trust DV CA 1", "Example Trust"), rc.subject, rk,
                  "2025-01-01", "2032-01-01", 0x1002, ca=True)
    ck, cc = make("corpca", name("Corp Issuing CA 1", "Corp Example"), None, None,
                  "2024-06-01", "2034-06-01", 0x2001, ca=True)

    sites = [  # tag, CN, extra DNS names, issuer, not before, not after, serial
        ("portal",   "portal.corp.example",      [],                         "corp", "2026-03-02T01:00:00", "2027-03-02T01:00:00", 0x5a01),
        ("patch",    "patch.corp-tools.example", [],                         "corp", "2026-03-02T01:05:00", "2027-03-02T01:05:00", 0x5a02),
        ("news",     "www.news-today.example",   ["news-today.example"],     "dv", "2026-11-02T06:14:51", "2027-01-31T06:14:50", 0x03a4c1e7b2905d11),
        ("books",    "www.bookshop.example",     ["bookshop.example"],       "dv", "2026-10-19T22:40:07", "2027-01-17T22:40:06", 0x03a45f02c8e17b3a),
        ("docs",     "docs.cloudsuite.example",  ["*.cloudsuite.example"],   "dv", "2026-11-20T00:00:00", "2027-02-18T00:00:00", 0x03a5d9e044b16c02),
        ("chat",     "api.teamchat.example",     ["*.teamchat.example"],     "dv", "2026-11-11T09:31:22", "2027-02-09T09:31:21", 0x03a5770ab1e2f490),
        ("vault",    "sync.vaultbox.example",    ["*.vaultbox.example"],     "dv", "2026-11-26T15:02:44", "2027-02-24T15:02:43", 0x03a61be5f0937d28),
        ("repo",     "repo.distro.example",      ["mirror.distro.example"],  "dv", "2026-10-30T04:20:18", "2027-01-28T04:20:17", 0x03a4a3c7d1b6e809),
        ("labels",   "labels.printco.example",   [],                         "dv", "2026-09-15T02:00:00", "2026-12-14T02:00:00", 0x03a2f1c9a7d0b345),
        ("feed",     "cdn.newsfeed-hub.example", [],                         "dv", "2026-12-07T03:12:09", "2026-12-13T03:12:08", 0x03a6e2b19c4d7f53),
    ]
    for tag, cn, extra, iss, nb, na, serial in sites:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if tag == "labels" else None
        ikey, icert = (ck, cc) if iss == "corp" else (dk, dc)
        make(tag, name(cn), icert.subject, ikey, nb, na, serial, dns_names=[cn] + extra, key=key)
        chain = open(f"{out}/{tag}.pem").read() + open(f"{out}/{'corpca' if iss=='corp' else 'dvca'}.pem").read()
        open(f"{out}/{tag}-chain.pem", "w").write(chain)

    # Throwaway self-signed certificate the C2 server hands out when no SNI is sent.
    make("selfsigned", name("localhost"), None, None, "2026-12-07T03:05:41", "2036-12-05T03:05:41", 0x01, dns_names=["localhost"])
    open(f"{out}/trust.pem", "w").write(open(f"{out}/root.pem").read() + open(f"{out}/corpca.pem").read())
    print("ok")
    ```

??? example "srv55.py — TLS servers imitating ten sites"
    ```python
    # Lesson 5.5 lab servers: one TLS listener per site on 127.0.0.1, ports 44301-44310.
    # Every response closes the connection, and session tickets are off, so each visit is a fresh full handshake.
    import ssl, socket, threading, sys
    P = sys.argv[1]
    SITES = {  # port: (cert tag, max TLS version, cipher string or None)
        44301: ("portal", ssl.TLSVersion.TLSv1_3, None),
        44302: ("patch",  ssl.TLSVersion.TLSv1_3, None),
        44303: ("news",   ssl.TLSVersion.TLSv1_2, None),
        44304: ("books",  ssl.TLSVersion.TLSv1_3, None),
        44305: ("docs",   ssl.TLSVersion.TLSv1_3, None),
        44306: ("chat",   ssl.TLSVersion.TLSv1_3, None),
        44307: ("vault",  ssl.TLSVersion.TLSv1_2, None),
        44308: ("repo",   ssl.TLSVersion.TLSv1_3, None),
        44309: ("labels", ssl.TLSVersion.TLSv1_2, "AES256-SHA:AES128-SHA:@SECLEVEL=0"),
        44310: ("feed",   ssl.TLSVersion.TLSv1_2, None),
    }
    def ctx_for(tag, maxv, ciphers):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(f"{P}/{tag}-chain.pem" if tag != "selfsigned" else f"{P}/selfsigned.pem", f"{P}/{tag}.key")
        c.maximum_version = maxv
        c.num_tickets = 0
        c.options |= ssl.OP_NO_TICKET
        c.set_alpn_protocols(["http/1.1"])
        if ciphers: c.set_ciphers(ciphers)
        return c
    BODY = b"<html><head><link rel=icon href='data:,'></head><body>ok</body></html>"
    def handle(conn):
        try:
            conn.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                d = conn.recv(65536)
                if not d: return
                data += d
            hdr, _, rest = data.partition(b"\r\n\r\n")
            cl = 0
            for line in hdr.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"): cl = int(line.split(b":")[1])
            while len(rest) < cl:
                d = conn.recv(65536)
                if not d: break
                rest += d
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(BODY), BODY))
            conn.unwrap()
        except Exception:
            pass
        finally:
            try: conn.close()
            except Exception: pass
    def serve(port, tag, maxv, ciphers):
        ctx = ctx_for(tag, maxv, ciphers)
        if tag == "feed":  # no SNI -> self-signed default; SNI -> DV certificate
            dflt = ctx_for("selfsigned", maxv, ciphers); named = ctx
            def cb(sslobj, sni, c):
                sslobj.context = named if sni else dflt
            named.sni_callback = cb; ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(f"{P}/selfsigned.pem", f"{P}/selfsigned.key")
            ctx.maximum_version = maxv; ctx.num_tickets = 0; ctx.options |= ssl.OP_NO_TICKET
            ctx.set_alpn_protocols(["http/1.1"]); ctx.sni_callback = cb
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port)); s.listen(64)
        while True:
            c, _ = s.accept()
            def run(c=c):
                try: t = ctx.wrap_socket(c, server_side=True)
                except Exception: c.close(); return
                handle(t)
            threading.Thread(target=run, daemon=True).start()
    for port, (tag, maxv, ciphers) in SITES.items():
        threading.Thread(target=serve, args=(port, tag, maxv, ciphers), daemon=True).start()
    print("listening", flush=True)
    threading.Event().wait()
    ```

??? example "plan55.py — the schedule for Tuesday 8 December 2026"
    ```python
    # Lesson 5.5: the made-up working day (2026-12-08, KST) as a list of sessions. Seed 55, so the plan is the same every run.
    import json, random, datetime as dt
    R = random.Random(55)
    KST = dt.timezone(dt.timedelta(hours=9))
    DAY = dt.datetime(2026, 12, 8, tzinfo=KST)
    T = lambda h, m=0, s=0: (DAY + dt.timedelta(hours=h, minutes=m, seconds=s)).timestamp()
    SITES = {  # name: (port, [server IPs])
        "portal.corp.example": (44301, ["10.10.1.80"]),
        "patch.corp-tools.example": (44302, ["10.10.1.30"]),
        "www.news-today.example": (44303, ["203.0.113.21", "203.0.113.22"]),
        "www.bookshop.example": (44304, ["203.0.113.35"]),
        "docs.cloudsuite.example": (44305, ["198.51.100.61", "198.51.100.62"]),
        "api.teamchat.example": (44306, ["198.51.100.90"]),
        "sync.vaultbox.example": (44307, ["203.0.113.70", "203.0.113.71", "203.0.113.72"]),
        "repo.distro.example": (44308, ["198.51.100.120"]),
        "labels.printco.example": (44309, ["192.0.2.60"]),
        "cdn.newsfeed-hub.example": (44310, ["192.0.2.140"]),
    }
    OFFICE = [f"10.10.6.{i}" for i in range(31, 43)]   # 12 ordinary workstations
    ADMIN, FACIL, X = "10.10.6.12", "10.10.6.45", "10.10.6.37"
    CHAT = OFFICE[:8] + [ADMIN]
    VAULT = ["10.10.6.32", "10.10.6.35", "10.10.6.37", "10.10.6.39", "10.10.6.41", ADMIN]
    plan = []
    def add(t, ws, client, site, path="/", sni=True):
        port, ips = SITES[site]
        plan.append(dict(t=round(t, 3), ws=ws, client=client, site=site, port=port,
                         ip=R.choice(ips), path=path, sni=sni))
    for ws in OFFICE + [ADMIN, FACIL]:
        start = T(8, R.randint(20, 55), R.randint(0, 59))
        add(start, ws, "browser", "portal.corp.example", "/home")
        for _ in range(R.randint(5, 8)):        # browsing during the day
            t = T(R.randint(9, 17), R.randint(0, 59), R.randint(0, 59))
            site = R.choice(["www.news-today.example", "www.bookshop.example", "docs.cloudsuite.example",
                             "docs.cloudsuite.example", "portal.corp.example"])
            add(t, ws, "browser", site, "/")
        for h in range(9, 18):                    # IT update agent, once an hour
            add(T(h, 7, R.randint(0, 59)) + R.random(), ws, "updater", "patch.corp-tools.example", "/api/v1/check")
    for ws in CHAT:                              # chat app reconnects every couple of hours
        for h in range(9, 18, 2):
            add(T(h, R.randint(0, 59), R.randint(0, 59)), ws, "chat", "api.teamchat.example", "/v3/socket")
    for ws in VAULT:                             # password-vault sync agent, every 45 minutes
        t = T(8, 40) + R.randint(0, 600)
        while t < T(18, 20):
            add(t, ws, "vault", "sync.vaultbox.example", "/v2/sync")
            t += 2700 + R.randint(-60, 60)
    for t in (T(10, 12, 5), T(10, 12, 9), T(14, 31, 40), T(14, 31, 44), T(16, 2, 10)):
        add(t, ADMIN, "curl", "repo.distro.example", "/pool/main/")
    for t in (T(9, 0, 12), T(13, 30, 15), T(17, 45, 3)):
        add(t, FACIL, "legacy", "labels.printco.example", "/printjob/status")
    # The odd one out: first contact by bare IP (no SNI), then a beacon every ~20 minutes by name, and one larger upload.
    add(T(10, 41, 7), X, "implant", "cdn.newsfeed-hub.example", "/", sni=False)
    add(T(10, 41, 9), X, "implant", "cdn.newsfeed-hub.example", "/", sni=False)
    t = T(10, 43, 30)
    while t < T(18, 20):
        add(t, X, "implant", "cdn.newsfeed-hub.example", "/v2/feed")
        t += 1200 + R.randint(-90, 90)
    add(T(17, 52, 31), X, "upload", "cdn.newsfeed-hub.example", "/v2/sync")
    plan.sort(key=lambda p: p["t"])
    json.dump(plan, open("plan55.json", "w"), indent=0)
    from collections import Counter
    print(len(plan), Counter(p["client"] for p in plan))
    ```

??? example "updater55.py, implant55.py, chat55.js — the clients"
    ```python
    # IT update agent: Python urllib, verifies the server against the company trust store. Usage: updater55.py <url> <cafile>
    import ssl, sys, urllib.request
    ctx = ssl.create_default_context(cafile=sys.argv[2])
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({}))
    print(op.open(sys.argv[1], timeout=10).read()[:20])
    ```

    ```python
    # The unknown program on 10.10.6.37: also Python urllib, but it skips certificate checks. Usage: implant55.py <url> [upload_bytes]
    import ssl, sys, os, urllib.request
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({}))
    data = os.urandom(int(sys.argv[2])) if len(sys.argv) > 2 else None
    print(op.open(urllib.request.Request(sys.argv[1], data=data), timeout=20).read()[:20])
    ```

    ```javascript
    // Chat app connector: Node.js https. Usage: node chat55.js <url> <cafile>
    const https = require('https'), fs = require('fs');
    const [url, ca] = process.argv.slice(2);
    https.get(url, { ca: fs.readFileSync(ca), agent: false }, r => { r.resume(); r.on('end', () => console.log(r.statusCode)); });
    ```

    Vault sync reuses the Go client from Lesson 5.3 (`cli53`), the admin tool is plain `curl`, and the label-printer program is `openssl s_client`.

??? example "run55.js, cap55.sh — running the schedule and capturing it"
    ```javascript
    // Lesson 5.5: replay the planned day in order, one session at a time, and note when each one ran.
    const { chromium } = require('playwright');
    const { execFileSync } = require('child_process');
    const fs = require('fs');
    const plan = JSON.parse(fs.readFileSync('plan55.json'));
    const env = { ...process.env };
    for (const k of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY', 'no_proxy', 'NO_PROXY']) delete env[k];
    const T = 'pki/trust.pem';
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    (async () => {
      const browser = await chromium.launch({ args: ['--no-proxy-server', '--host-resolver-rules=MAP *.example 127.0.0.1',
        '--disable-background-networking', '--disable-component-update'] });
      const win = [];
      for (const [i, p] of plan.entries()) {
        const url = p.sni ? `https://${p.site}:${p.port}${p.path}` : `https://127.0.0.1:${p.port}${p.path}`;
        const t0 = Date.now() / 1000;
        try {
          if (p.client === 'browser') {
            const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
            const pg = await ctx.newPage(); await pg.goto(url, { timeout: 15000 }); await pg.close(); await ctx.close();
          } else {
            const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { env, timeout: 30000, stdio: ['pipe', 'pipe', 'pipe'], ...opts });
            if (p.client === 'updater') run('python3', ['scripts/updater55.py', url, T]);
            else if (p.client === 'implant') run('python3', ['scripts/implant55.py', url]);
            else if (p.client === 'upload') run('python3', ['scripts/implant55.py', url, '1843200']);
            else if (p.client === 'chat') run('node', ['scripts/chat55.js', url, T]);
            else if (p.client === 'vault') run('/tmp/p5/53/go/cli53', [url, T, '1', 'h2'], { env: { ...env, SRC: '' } });
            else if (p.client === 'curl') run('curl', ['-s', '--cacert', T, url]);
            else if (p.client === 'legacy') run('openssl', ['s_client', '-connect', `127.0.0.1:${p.port}`, '-servername', p.site,
              '-no_tls1_3', '-cipher', 'AES256-SHA:AES128-SHA', '-CAfile', T, '-quiet', '-ign_eof'],
              { input: `GET ${p.path} HTTP/1.1\r\nHost: ${p.site}\r\nConnection: close\r\n\r\n` });
          }
        } catch (e) { console.error(i, p.client, String(e).slice(0, 200)); }
        await sleep(300);
        win.push({ i, t0, t1: Date.now() / 1000 });
        await sleep(200);
      }
      await browser.close();
      fs.writeFileSync('windows55.json', JSON.stringify(win));
      console.log('done', win.length);
    })();
    ```

    ```sh
    #!/bin/sh
    # Lesson 5.5 capture: start the site servers, record loopback, replay the planned day.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    pkill -f srv55.py; python3 scripts/srv55.py pki > srv.log 2>&1 & S=$!
    sleep 1
    tcpdump -q -i lo -s 0 -w raw55.pcap 'tcp and portrange 44301-44310' 2>/dev/null & T=$!
    sleep 1
    NODE_PATH=$(npm root -g) node scripts/run55.js
    sleep 1; kill $T; sleep 1; kill $S
    ```

??? example "rewrite55.py — moving addresses and times"
    ```python
    # Lesson 5.5: move each captured loopback session to its planned workstation, server address and time of day.
    # Usage: rewrite55.py raw55.pcap plan55.json windows55.json day55.pcap
    import struct, json, sys
    raw, plan, win, out = sys.argv[1:5]
    plan = json.load(open(plan)); win = json.load(open(win))
    def csum(b):
        if len(b) % 2: b += b"\0"
        s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        return (~s) & 0xffff
    ip4 = lambda s: bytes(int(x) for x in s.split("."))
    def mac_ws(ip): return bytes([0x00, 0x1c, 0x42, 0x0a, 0x06, int(ip.split(".")[-1])])
    GW = bytes([0x00, 0x1c, 0x42, 0xfe, 0x00, 0x01])
    f = open(raw, "rb"); gh = f.read(24)
    pkts = []
    while True:
        h = f.read(16)
        if len(h) < 16: break
        s, us, il, ol = struct.unpack("<IIII", h)
        pkts.append((s + us / 1e6, f.read(il)))
    # Which planned session does each TCP connection belong to? The one whose run window holds its SYN.
    stream_item, out_pk = {}, []
    for ts, d in pkts:
        ihl = (d[14] & 15) * 4; tcp = 14 + ihl
        sp, dp = struct.unpack("!HH", d[tcp:tcp + 4])
        flags = d[tcp + 13]
        cport, sport_ = (sp, dp) if 44301 <= dp <= 44310 else (dp, sp)
        key = (cport, sport_)
        if flags & 0x02 and not flags & 0x10:
            for w in win:
                if w["t0"] - 0.05 <= ts <= w["t1"]:
                    stream_item[key] = w; break
        w = stream_item.get(key)
        if w is None: continue
        p = plan[w["i"]]
        nts = p["t"] + (ts - w["t0"])
        to_srv = dp == sport_
        src, dst = (p["ws"], p["ip"]) if to_srv else (p["ip"], p["ws"])
        eth = (GW + mac_ws(p["ws"]) if to_srv else mac_ws(p["ws"]) + GW) + d[12:14]   # destination MAC first
        iph = bytearray(d[14:tcp]); iph[12:16] = ip4(src); iph[16:20] = ip4(dst)
        iph[8] = 64 if to_srv else (126 if p["ip"].startswith("10.") else 49)
        iph[10:12] = b"\0\0"; iph[10:12] = struct.pack("!H", csum(bytes(iph)))
        seg = bytearray(d[tcp:14 + struct.unpack("!H", d[16:18])[0]])
        if to_srv: seg[2:4] = struct.pack("!H", 443)
        else: seg[0:2] = struct.pack("!H", 443)
        seg[16:18] = b"\0\0"
        ph = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 6, len(seg))
        seg[16:18] = struct.pack("!H", csum(ph + bytes(seg)))
        out_pk.append((nts, eth + bytes(iph) + bytes(seg)))
    out_pk.sort(key=lambda x: x[0])
    o = open(out, "wb"); o.write(gh)
    for ts, d in out_pk:
        s = int(ts); us = int(round((ts - s) * 1e6))
        if us == 1000000: s, us = s + 1, 0
        o.write(struct.pack("<IIII", s, us, len(d), len(d)) + d)
    print(len(pkts), "in,", len(out_pk), "out,", len(stream_item), "connections")
    ```

Checking the resulting file. I ran it with `TZ=Asia/Seoul` so times show in Korean time.

**(Lab output)**

```text
$ sha256sum day55.pcap | cut -c1-16
e4c1bb4a82f5ca8b
$ capinfos -c -a -e day55.pcap | tail -3
Number of packets:   10 k
First packet time:   2026-12-08 08:25:12.063608
Last packet time:    2026-12-08 18:19:53.043304
```

From 08:25 to 18:19, roughly 10,000 packets.

## 3. Step 1: producing and reading Zeek JSON logs { #step-zeek }

Run Zeek with **JSON output**. With `LogAscii::use_json=T`, each record is written as one line of JSON. Being line-based, it's easy to filter with `grep` first and then pull fields out and format them with `jq`.

**(Lab output)**

```text
$ docker run --rm -v /tmp/p5/55:/d -w /d/zeek zeek/zeek:9.0.1 zeek -C -r /d/day55.pcap LogAscii::use_json=T
$ wc -l zeek/*.log
   506 zeek/conn.log
     1 zeek/packet_filter.log
   506 zeek/ssl.log
     6 zeek/x509.log
  1019 total
$ head -n 1 zeek/ssl.log | jq .
{
  "ts": 1796685912.064313,
  "uid": "CsNJKD3TrHSDMR2gn8",
  "id.orig_h": "10.10.6.31",
  "id.orig_p": 49458,
  "id.resp_h": "10.10.1.80",
  "id.resp_p": 443,
  "version": "TLSv13",
  "cipher": "TLS_AES_256_GCM_SHA384",
  "curve": "X25519MLKEM768",
  "server_name": "portal.corp.example",
  "resumed": false,
  "established": true,
  "ssl_history": "CsiI"
}
```

The `jq` basics:

| Usage | Meaning |
| --- | --- |
| `jq .` | Pretty-print with line breaks |
| `jq -r .server_name` | Print one field without quotes (raw). Use it when feeding another command |
| `jq -c '{uid, server_name}'` | Pick only the fields you want and print them on one (compact) line |
| <code>jq -r '[.a, .b] &#124; @tsv'</code> | Print several fields separated by tabs |
| `jq 'select(.x=="y")'` | Keep only records that match a condition |
| `."id.orig_h"` | Field names containing a dot need quotes |

**Zeek's default `ssl.log` has no JA3 or JA4.** You can see there's no `ja3` or `ja4` field in the record above. Installing FoxIO's Zeek package (`zkg install zeek/foxio/ja4`) adds `ja4` and `ja4s` to `ssl.log`. In this working environment I didn't install the package; instead I calculated the values with tshark and joined them on in section 4. On a real sensor, the package is the simpler route.

Next, whether certificates were logged, by TLS version:

**(Lab output)**

```text
$ jq -r '[.version, (.cert_chain_fps // [] | length)] | @tsv' zeek/ssl.log | sort | uniq -c
      2 TLSv12	1
    138 TLSv12	2
    366 TLSv13	0
$ jq -r '."certificate.subject"' zeek/x509.log
CN=sync.vaultbox.example
CN=Example Trust DV CA 1,O=Example Trust
CN=labels.printco.example
CN=www.news-today.example
CN=localhost
CN=cdn.newsfeed-hub.example
```

- **All 366 TLS 1.3 connections have zero certificates.** In TLS 1.3 the certificate is encrypted and can't be seen (Lesson 5.2). The certificates for the internal portal, update server, shopping site, document service, chat and repository can't be learned from this capture.
- Only the 140 TLS 1.2 connections show certificates, and `x509.log` holds just **6**. Zeek writes each certificate once rather than per connection, and links it to connections through `cert_chain_fps` in `ssl.log` (the list of certificate SHA-256 fingerprints).

## 4. Step 2: attaching a fingerprint to every connection { #step-fingerprint }

### 4.1 [Caution] When a tool's JA4 values scatter { #ja4-grease-bug }

tshark 4.2.2 provides a `tls.handshake.ja4` field directly. First, counting those as they come:

**(Lab output)**

```text
$ tshark -r day55.pcap -Y 'tls.handshake.type==1' -T fields -e tls.handshake.ja4 | sort -u | wc -l
22
$ tshark -r day55.pcap -Y 'tls.handshake.type==1' -T fields -e tls.handshake.ja4 | sort | uniq -c | sort -nr | head -4
    151 t13d171100_ab0a1bf427ad_8e6e362c5eac
     78 t13d1311h2_f57a46bbacb6_e7c285222651
     45 t13d521100_b262b3658495_8e6e362c5eac
     17 t13d1516h2_8daaf6152771_c3e7bf4ff4fb
$ tshark -r day55.pcap -Y 'tls.handshake.type==1 && tls.handshake.ja4 contains "t13d1516h2"' -T fields -e tls.handshake.ja4 -e tls.handshake.sig_hash_alg -E occurrence=a -E aggregator=' ' | head -4 | cut -d' ' -f1-4
t13d1516h2_8daaf6152771_0487ca17a1a4	0xbaba 0x0904 0x0905 0x0906
t13d1516h2_8daaf6152771_27c4a575235d	0x7a7a 0x0904 0x0905 0x0906
t13d1516h2_8daaf6152771_91ce50358de4	0x2a2a 0x0904 0x0905 0x0906
t13d1516h2_8daaf6152771_27c4a575235d	0x7a7a 0x0904 0x0905 0x0906
```

That's **22** fingerprints, and the browser (`t13d1516h2_8daaf6152771_...`) has scattered into many values that differ only in the c part. The last command shows why. This Chromium build puts a **GREASE value at the front of its signature algorithm list** as well (values of the form `0x?a?a`, such as `0xbaba` and `0x7a7a`; RFC 8701), and that value changes with every connection. The JA4 specification says to **ignore GREASE values wherever they appear**, but tshark 4.2.2 removes them from extensions and cipher suites and not from the signature algorithm list. Wireshark fixed this in 4.6.9 (Issue 21548, "Wireshark is not ignoring GREASE values in the JA4 calculation").

Two lessons:

- **Record the tool and version along with any fingerprint value.** The same packets can produce different JA4 values in different tools.
- When a suspiciously large number of fingerprints share the a and b parts and differ only in c, check the raw string (`ja4_r`) for GREASE or for extensions that change each time (such as `pre_shared_key` for session resumption).

Here I used a small script that takes tshark's raw `ja4_r` string, drops GREASE signature algorithms, and re-hashes.

??? example "ja4fix55.py — recalculating JA4 without GREASE"
    ```python
    # Recompute JA4 from tshark's raw JA4 string (ja4_r), dropping GREASE values from the signature algorithm list.
    # tshark 4.2.2 leaves them in, so a client that GREASEs its signature algorithms gets a different JA4_c each time.
    # Reads TSV lines whose LAST column is ja4_r; prints the same line with the corrected JA4 added at the end.
    import sys, hashlib, re
    GREASE = re.compile(r"^([0-9a-f])a\1a$")
    h12 = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12] if s else "000000000000"
    for line in sys.stdin:
        cols = line.rstrip("\n").split("\t")
        a, ciphers, exts, *sig = cols[-1].split("_")
        sig = ",".join(x for x in (sig[0].split(",") if sig else []) if not GREASE.match(x))
        c = h12(exts + ("_" + sig if sig else ""))
        print("\t".join(cols + [f"{a}_{h12(ciphers)}_{c}"]))
    ```

For clients that don't use GREASE, the result matches tshark's value. Comparing them, only the browser changed; the other six were unchanged.

### 4.2 Joining fingerprints onto `ssl.log` { #join }

For every Client Hello, extract the source and destination addresses and ports, JA3 and the corrected JA4, then attach them to `ssl.log` by matching the same four values (`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`). The result, `ssl-fp.log`, is the original `ssl.log` JSON with `ja3` and `ja4` fields added, much like the output of Zeek with the JA4 package installed.

??? example "join55.py — matching on the four values"
    ```python
    # Add ja3 and ja4 fields to Zeek's JSON ssl.log, matching connections by their four-tuple.
    # Usage: join55.py <ssl.log> <fp.tsv: src sport dst dport ja3 ja4>  > ssl-fp.log
    import json, sys
    fp = {}
    for line in open(sys.argv[2]):
        src, sport, dst, dport, ja3, ja4 = line.rstrip("\n").split("\t")
        fp[(src, int(sport), dst, int(dport))] = (ja3, ja4)
    for line in open(sys.argv[1]):
        r = json.loads(line)
        k = (r["id.orig_h"], r["id.orig_p"], r["id.resp_h"], r["id.resp_p"])
        if k in fp: r["ja3"], r["ja4"] = fp[k]
        print(json.dumps(r, separators=(",", ":")))
    ```

**(Lab output)**

```text
$ tshark -r day55.pcap -Y 'tls.handshake.type==1' -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tls.handshake.ja3 -e tls.handshake.ja4_r | python3 scripts/ja4fix55.py | cut -f1-5,7 > fp55.tsv
$ wc -l < fp55.tsv
506
$ python3 scripts/join55.py zeek/ssl.log fp55.tsv > ssl-fp.log
$ head -n 1 ssl-fp.log | jq '{uid, "id.orig_h", server_name, ja3, ja4}'
{
  "uid": "CsNJKD3TrHSDMR2gn8",
  "id.orig_h": "10.10.6.31",
  "server_name": "portal.corp.example",
  "ja3": "2785f14dcdb4e79dbcd75c7b6a78a69b",
  "ja4": "t13d1516h2_8daaf6152771_806a8c22fdea"
}
```

All 506 lines of `ssl.log` now carry a fingerprint.

## 5. Step 3: building the baseline { #step-baseline }

**Question 1. How many HTTPS client fingerprints turned up during the day, and how many times each?**

**(Lab output)**

```text
$ jq -r .ja4 ssl-fp.log | sort | uniq -c | sort -nr
    222 t13d1516h2_8daaf6152771_806a8c22fdea
    151 t13d171100_ab0a1bf427ad_8e6e362c5eac
     78 t13d1311h2_f57a46bbacb6_e7c285222651
     45 t13d521100_b262b3658495_8e6e362c5eac
      5 t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
      3 t12d030500_03e80547d04c_847bbcdea70d
      2 t13i171000_ab0a1bf427ad_8e6e362c5eac
$ jq -r .ja3 ssl-fp.log | sort -u | wc -l
228
$ jq -r .ja3 ssl-fp.log | sort | uniq -c | sort -nr | head -6
    151 e8df55bdfa49d878dc07891c00a025ce
     78 ceb419f4203d3159e7a7cb3aa7efd5bd
     45 944d1e1858cd278718f8a46b65d3212f
      5 0149f47eabf9a20d0893e2a44e5a6323
      3 87ad76d5dd1ca7a362ae18bd9c01e70f
      2 dbb158bbf02cb040164d288c9b1d8492
```

??? success "Answer"
    **Seven, counted by JA4**: 222 (`t13d1516h2_8daaf6152771_806a8c22fdea`), 151 (`t13d171100_...`), 78 (`t13d1311h2_...`), 45 (`t13d521100_...`), 5 (`t13d3112h2_...`), 3 (`t12d030500_...`) and 2 (`t13i171000_...`). **Counted by JA3, the same data gives 228.**

Why 228 JA3 values? Here's how many JA3 values sit under each JA4:

**(Lab output)**

```text
$ jq -r '[.ja4, .ja3] | @tsv' ssl-fp.log | sort -u | cut -f1 | uniq -c | sort -nr
    222 t13d1516h2_8daaf6152771_806a8c22fdea
      1 t13i171000_ab0a1bf427ad_8e6e362c5eac
      1 t13d521100_b262b3658495_8e6e362c5eac
      1 t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
      1 t13d171100_ab0a1bf427ad_8e6e362c5eac
      1 t13d1311h2_f57a46bbacb6_e7c285222651
      1 t12d030500_03e80547d04c_847bbcdea70d
```

One browser JA4 has **222 JA3 values**: a different JA3 for every connection. Since 2023 Chromium **shuffles the order of Client Hello extensions on every connection.** JA3 hashes extensions in the order they appear, so it changes every time; JA4 **sorts** the extensions before hashing, so it collapses to one value (Lesson 5.3 sections 3.2 and 4.1). The other six programs map one-to-one between JA3 and JA4.

That's why **baselines are built on JA4** these days. Built on JA3, the "seen only once today" list fills up with browser connections and becomes useless. In this data, 111 browser visits produced 222 connections; browsers commonly open two connections per visit.

## 6. Step 4: checking against a fingerprint reference list { #step-reference }

A fingerprint on its own doesn't tell you which program it is. You need **a table pairing fingerprints with programs**. On the public side there's the JA4+ database run by FoxIO (ja4db.com). Public databases vary in accuracy depending on who submitted what from which environment, though, and one fingerprint is often linked to several programs. So this lab uses a reference list the security team **measured themselves by running approved software on the standard PC image**.

```text
ja4,software,measured_on
t13d1516h2_8daaf6152771_806a8c22fdea,Standard PC browser (Chromium 158),2026-12-01 build bench
t13d171100_ab0a1bf427ad_8e6e362c5eac,IT update agent (Python 3.13 urllib),2026-12-01 build bench
t13d521100_b262b3658495_8e6e362c5eac,TeamChat desktop app (Node.js 22),2026-12-01 build bench
t13d1311h2_f57a46bbacb6_e7c285222651,VaultBox sync agent (Go 1.24),2026-12-01 build bench
```

First save the list of unique fingerprints to a file, then look each one up in the reference list.

**(Lab output)**

```text
$ jq -r .ja4 ssl-fp.log | sort -u > unique_ja4.txt
$ md5sum unique_ja4.txt
232a939bd3d9cfce2155d1d605df756c  unique_ja4.txt
$ for fp in $(cat unique_ja4.txt); do sw=$(grep "^$fp," lab/ja4-reference.csv | cut -d, -f2); printf '%-38s %4s  %s\n' $fp $(grep -c "\"$fp\"" ssl-fp.log) "${sw:-(not in reference)}"; done
t12d030500_03e80547d04c_847bbcdea70d      3  (not in reference)
t13d1311h2_f57a46bbacb6_e7c285222651     78  VaultBox sync agent (Go 1.24)
t13d1516h2_8daaf6152771_806a8c22fdea    222  Standard PC browser (Chromium 158)
t13d171100_ab0a1bf427ad_8e6e362c5eac    151  IT update agent (Python 3.13 urllib)
t13d3112h2_e8f1e7e78f70_b26ce05bbdd6      5  (not in reference)
t13d521100_b262b3658495_8e6e362c5eac     45  TeamChat desktop app (Node.js 22)
t13i171000_ab0a1bf427ad_8e6e362c5eac      2  (not in reference)
```

The MD5 of `unique_ja4.txt` is `232a939bd3d9cfce2155d1d605df756c`. Anyone producing the same fingerprint list gets the same value, which is handy for checking that several analysts reached the same result.

The four fingerprints in the reference list account for most of the day's connections (496), and **three** fingerprints (10 connections) aren't in it.

## 7. Step 5: fingerprints missing from the reference list { #step-unknown }

**Question 2. Which fingerprints don't match a program the company knows, and who connected where with them?**

**(Lab output)**

```text
$ for fp in $(cat unique_ja4.txt); do grep -q "^$fp," lab/ja4-reference.csv || echo $fp; done > suspect_ja4.txt
$ cat suspect_ja4.txt
t12d030500_03e80547d04c_847bbcdea70d
t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
t13i171000_ab0a1bf427ad_8e6e362c5eac
$ for fp in $(cat suspect_ja4.txt); do jq -c --arg f $fp 'select(.ja4==$f) | {ja4, "id.orig_h", "id.resp_h", server_name}' ssl-fp.log | sort | uniq -c; done
      3 {"ja4":"t12d030500_03e80547d04c_847bbcdea70d","id.orig_h":"10.10.6.45","id.resp_h":"192.0.2.60","server_name":"labels.printco.example"}
      5 {"ja4":"t13d3112h2_e8f1e7e78f70_b26ce05bbdd6","id.orig_h":"10.10.6.12","id.resp_h":"198.51.100.120","server_name":"repo.distro.example"}
      2 {"ja4":"t13i171000_ab0a1bf427ad_8e6e362c5eac","id.orig_h":"10.10.6.37","id.resp_h":"192.0.2.140","server_name":null}
```

??? success "Answer"
    | JA4 | Count | Source | Destination |
    | --- | --- | --- | --- |
    | `t12d030500_03e80547d04c_847bbcdea70d` | 3 | `10.10.6.45` (facilities) | `labels.printco.example` (`192.0.2.60`) |
    | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | 5 | `10.10.6.12` (admin) | `repo.distro.example` (`198.51.100.120`) |
    | `t13i171000_ab0a1bf427ad_8e6e362c5eac` | 2 | `10.10.6.37` | No SNI, `192.0.2.140` |

Taking them one at a time:

- **`t12d030500_...`**: TLS 1.2 at most (`t12`), three cipher suites, five extensions, no ALPN (`00`). One facilities PC, one label service, three times a day. In section 2 this program was set to use only `AES256-SHA:AES128-SHA` (the third value is `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`, `0x00ff`, which OpenSSL adds by itself). With RSA key exchange, that's **an old configuration with no forward secrecy** (Lessons 5.1 and 5.4). Rare, but most likely business software. Note the security issue (outdated TLS settings) separately, and ask the owning team whether it should go in the reference list.
- **`t13d3112h2_...`**: the same fingerprint as **curl 8.5.0** in Lesson 5.3. Five connections from the admin PC to a package repository. It looks like an admin tool; if curl isn't on the approved list, that's a policy question. Decide whether to add it to the reference list as "admin tool (curl)".
- **`t13i171000_ab0a1bf427ad_8e6e362c5eac`**: the `i` means **no SNI**, i.e. it **connected by IP address** rather than by name. But the b and c parts (`ab0a1bf427ad_8e6e362c5eac`) are **identical to the IT update agent (Python)** in the reference list. Only the SNI marker in the a part (`d`→`i`) and the extension count (11→10, as the SNI extension has gone) differ. This is **a program using the same Python library, connecting straight to an IP**. The update agent only ever connects by name (`patch.corp-tools.example`), so this is probably a different program.

!!! tip "Rare ≠ malicious, common ≠ safe"
    A fingerprint missing from the reference list, or seen only a few times a day, is just a clue for **deciding what to look at first**. Like the first two, it can be rare and perfectly legitimate, and like the third, the real lead can be a **variant** of a common fingerprint. The next step checks the common fingerprints too.

## 8. Step 6: destinations by fingerprint { #step-destinations }

Even a fingerprint that's in the reference list deserves suspicion if it connects **somewhere unusual**. For each fingerprint, I counted **how many PCs** connected to each SNI (several connections from the same PC count once).

**(Lab output)**

```text
$ for fp in $(cut -d, -f1 lab/ja4-reference.csv | tail -n +2); do echo "== $fp"; jq -r --arg f $fp 'select(.ja4==$f) | [(.server_name // "(no SNI)"), ."id.orig_h"] | @tsv' ssl-fp.log | sort -u | cut -f1 | uniq -c | sort -nr; done
== t13d1516h2_8daaf6152771_806a8c22fdea
     14 portal.corp.example
     14 docs.cloudsuite.example
     13 www.bookshop.example
      9 www.news-today.example
== t13d171100_ab0a1bf427ad_8e6e362c5eac
     14 patch.corp-tools.example
      1 cdn.newsfeed-hub.example
== t13d521100_b262b3658495_8e6e362c5eac
      9 api.teamchat.example
== t13d1311h2_f57a46bbacb6_e7c285222651
      6 sync.vaultbox.example
```

- The browser reached four sites, from 9 to 14 PCs each, fairly evenly.
- The **Python fingerprint** went to `patch.corp-tools.example` from 14 PCs (12 ordinary + admin + facilities = all of them), and to **`cdn.newsfeed-hub.example` from just one**. An update agent should send every PC to the same server. One PC going somewhere else doesn't fit.
- Chat and vault sync each go to a single service.

**Question 3. What should be looked at first, and why?**

??? success "Answer"
    **The Python-fingerprint connections from `10.10.6.37`.** Three reasons: (1) it's the only PC with connections made straight to an IP (no SNI) using that library fingerprint; (2) the update-agent fingerprint goes to a destination no other PC uses (`cdn.newsfeed-hub.example`); and (3) both share the destination IP `192.0.2.140` (confirmed in the next step). The label program and curl are rare, but their sources and destinations fit the business, so they're lower priority.

    Looking at the fingerprint alone, you'd have missed it. This program's usual connections (with SNI) have **exactly the same fingerprint** as the update agent, so they pass as "in the reference list". It only shows up when the fingerprint is **combined with source and destination**.

## 9. Step 7: digging into `10.10.6.37` { #step-pivot }

Grouping this PC's HTTPS connections for the day by fingerprint and destination:

**(Lab output)**

```text
$ jq -r 'select(."id.orig_h"=="10.10.6.37") | [.ja4, (.server_name // "(no SNI)"), ."id.resp_h"] | @tsv' ssl-fp.log | sort | uniq -c | sort -nr
     25 t13d171100_ab0a1bf427ad_8e6e362c5eac	cdn.newsfeed-hub.example	192.0.2.140
      9 t13d171100_ab0a1bf427ad_8e6e362c5eac	patch.corp-tools.example	10.10.1.30
      7 t13d1311h2_f57a46bbacb6_e7c285222651	sync.vaultbox.example	203.0.113.72
      6 t13d1516h2_8daaf6152771_806a8c22fdea	www.bookshop.example	203.0.113.35
      5 t13d521100_b262b3658495_8e6e362c5eac	api.teamchat.example	198.51.100.90
      4 t13d1516h2_8daaf6152771_806a8c22fdea	www.news-today.example	203.0.113.21
      4 t13d1516h2_8daaf6152771_806a8c22fdea	portal.corp.example	10.10.1.80
      4 t13d1516h2_8daaf6152771_806a8c22fdea	docs.cloudsuite.example	198.51.100.62
      4 t13d1311h2_f57a46bbacb6_e7c285222651	sync.vaultbox.example	203.0.113.71
      2 t13i171000_ab0a1bf427ad_8e6e362c5eac	(no SNI)	192.0.2.140
      2 t13d1311h2_f57a46bbacb6_e7c285222651	sync.vaultbox.example	203.0.113.70
```

Browser, chat, vault sync and update agent look the same as on other PCs. What's different is the **27** connections to `192.0.2.140` (25 with SNI, 2 without). Now for times, intervals and sizes:

**(Lab output)**

```text
$ jq -r 'select(."id.resp_h"=="192.0.2.140") | [(.ts | strflocaltime("%H:%M:%S")), ."id.orig_h", (.server_name // "(no SNI)"), .version, .cipher] | @tsv' ssl-fp.log | head -5
10:41:07	10.10.6.37	(no SNI)	TLSv12	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
10:41:09	10.10.6.37	(no SNI)	TLSv12	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
10:43:30	10.10.6.37	cdn.newsfeed-hub.example	TLSv12	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
11:04:32	10.10.6.37	cdn.newsfeed-hub.example	TLSv12	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
11:23:49	10.10.6.37	cdn.newsfeed-hub.example	TLSv12	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
$ jq -r 'select(."id.resp_h"=="192.0.2.140") | .ts' zeek/conn.log | awk 'NR>3{d=$1-p; printf "%d ", d} {p=$1} END{print ""}'
1261 1156 1165 1198 1210 1276 1286 1197 1116 1130 1281 1122 1135 1152 1284 1143 1177 1240 1142 1116 1200 746 412 1228 
$ jq -r 'select(."id.resp_h"=="192.0.2.140" and .orig_bytes > 100000) | [(.ts | strflocaltime("%H:%M:%S")), .orig_bytes, .resp_bytes, .duration] | @tsv' zeek/conn.log
17:52:31	1848346	1448	0.04588508605957031
```

- It connects **twice by IP at 10:41:07 and 10:41:09**, then from 10:43:30, about two minutes later, **by name**. It looks as if it tested the connection by IP first and then switched to the name.
- Intervals between the by-name connections are mostly **1,116 to 1,286 seconds (about 20 minutes, give or take a minute or so)**. That's a program's schedule, not a person (Lesson 5.3 section 5.1). The 746 and 412 seconds in the middle come from a separate connection at 17:52:31 slotting in; together they make 1,158 seconds, which fits the cycle.
- One connection at 17:52:31 **sent 1,848,346 bytes** and received only 1,448. The other connections are in the hundreds of bytes. Around knock-off time, about 1.8 MB went up.
- The cipher suite is ECDHE, so even the server's private key wouldn't allow decryption (Lesson 5.4). The content has to be established from evidence on the PC (processes, files).

## 10. Step 8: checking certificates { #step-certificates }

This server uses TLS 1.2, so its certificates are visible. First, the whole of `x509.log` by issue date and **validity period (days)**:

**(Lab output)**

```text
$ jq -r '[(."certificate.not_valid_before" | strflocaltime("%Y-%m-%d")), (((."certificate.not_valid_after" - ."certificate.not_valid_before") / 86400) | round), ."certificate.subject", ."certificate.issuer"] | @tsv' zeek/x509.log
2026-11-27	90	CN=sync.vaultbox.example	CN=Example Trust DV CA 1,O=Example Trust
2025-01-01	2556	CN=Example Trust DV CA 1,O=Example Trust	CN=Example Trust Root R1,O=Example Trust
2026-09-15	90	CN=labels.printco.example	CN=Example Trust DV CA 1,O=Example Trust
2026-11-02	90	CN=www.news-today.example	CN=Example Trust DV CA 1,O=Example Trust
2026-12-07	3651	CN=localhost	CN=localhost
2026-12-07	6	CN=cdn.newsfeed-hub.example	CN=Example Trust DV CA 1,O=Example Trust
```

Then look up `x509.log` using the `cert_chain_fps` of the `192.0.2.140` connections:

**(Lab output)**

```text
$ jq -r 'select(."id.resp_h"=="192.0.2.140") | [(.server_name // "(no SNI)"), (.cert_chain_fps | map(.[0:16]) | join(","))] | @tsv' ssl-fp.log | sort | uniq -c
      2 (no SNI)	dc32f9a71ba8f8d5
     25 cdn.newsfeed-hub.example	18645364bafad2e2,71e57e31812b0c15
$ for f in $(jq -r 'select(."id.resp_h"=="192.0.2.140") | .cert_chain_fps[0]' ssl-fp.log | sort -u); do jq -c --arg f $f 'select(.fingerprint==$f) | {"certificate.serial", "certificate.subject", "certificate.issuer", start: (."certificate.not_valid_before" | todate), end: (."certificate.not_valid_after" | todate), "san.dns"}' zeek/x509.log; done
{"certificate.serial":"03A6E2B19C4D7F53","certificate.subject":"CN=cdn.newsfeed-hub.example","certificate.issuer":"CN=Example Trust DV CA 1,O=Example Trust","start":"2026-12-07T03:12:09Z","end":"2026-12-13T03:12:08Z","san.dns":["cdn.newsfeed-hub.example"]}
{"certificate.serial":"01","certificate.subject":"CN=localhost","certificate.issuer":"CN=localhost","start":"2026-12-07T03:05:41Z","end":"2036-12-05T03:05:41Z","san.dns":["localhost"]}
```

- **With SNI**: `CN=cdn.newsfeed-hub.example`, issued by the public CA "Example Trust DV CA 1" **the day before the capture (03:12 UTC on 7 December 2026, 12:12 Korean time)**, valid for **6 days**. That CA's certificates for other sites are valid for 90 days.
- **Without SNI**: the server hands out its default certificate, **self-signed `CN=localhost`, valid for 10 years**. It was issued about six minutes before the DV certificate, a hint that the server was set up on 7 December.

A few cautions when interpreting this:

- **A short validity period doesn't make it malicious.** Public certificate lifetimes keep shrinking in 2026 (Lesson 5.2), and some CAs officially offer 6-day short-lived certificates. "**First issued yesterday**" is a stronger lead than "short". In a real investigation, look up this name's issuance history in the Certificate Transparency logs (Lesson 5.7).
- A self-signed default certificate means a sloppy server setup, not malice in itself. What is suspicious is that a program on a company PC connected by IP **without verifying the certificate** and accepted it (the connection completed). A genuine update agent drops the connection when verification fails.

### 10.1 Findings so far { #findings }

| Item | Detail | Basis |
| --- | --- | --- |
| Baseline | 7 JA4 values; 4 of them (browser, update, chat, vault) account for 496 connections | Sections 5–6 |
| Low priority | Label program (outdated TLS settings), admin curl | Section 7 |
| Under investigation | A Python-based program on `10.10.6.37` → `cdn.newsfeed-hub.example` (`192.0.2.140`) | Sections 7–10 |
| Characteristics | First contact by IP, then roughly every 20 minutes, about 1.8 MB uploaded at 17:52, 6-day certificate issued the day before | Sections 9–10 |
| Limits | Content not visible. The fingerprint matches the update agent, so **the fingerprint alone can't find other PCs** | Section 8 |

Next steps:

- **Finding other PCs**: JA4 alone can't tell it apart from the update agent. Instead, search Zeek, proxy and DNS records across the company for **SNI `cdn.newsfeed-hub.example`, IP `192.0.2.140` and certificate fingerprints `18645364...` and `dc32f9a7...`**.
- **Checking the PC**: on `10.10.6.37`, use endpoint evidence to find the Python process that started around 10:41, its executable, and the files read around 17:52.
- **DNS**: check when this name was first looked up, and whether the answer IP has ever changed.
- **Caution**: don't block it or connect to the server yet. The other side may notice (Lesson 5.10).

## 11. Bonus: extracting the certificate files { #bonus-extract }

**Question 4. Can the certificate of a server of interest be extracted as a file and kept?**

If you only keep a certificate's fingerprint (hash), you can't go back and see its contents (names, extensions, public key). Keeping the original DER file as evidence means you can share it with other organisations or re-analyse it later.

Feeding the whole capture back into Zeek with file extraction switched on would produce a flood of files. Real captures run to several gigabytes, so **cut out just the sessions of interest first.** The certificate is the same on every connection (same fingerprint), so the first session for each name is enough.

**(Lab output)**

```text
$ jq -c 'select(."id.resp_h"=="192.0.2.140") | {"id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", server_name}' ssl-fp.log | head -3
{"id.orig_h":"10.10.6.37","id.orig_p":48700,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":null}
{"id.orig_h":"10.10.6.37","id.orig_p":48714,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":null}
{"id.orig_h":"10.10.6.37","id.orig_p":48728,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":"cdn.newsfeed-hub.example"}
```

Cut out the first connection without SNI (source port 48700) and the first with SNI (48728) using a BPF:

**(Lab output)**

```text
$ tcpdump -n -r day55.pcap -w cert55.pcap 'host 10.10.6.37 and host 192.0.2.140 and (port 48700 or port 48728)'
reading from file day55.pcap, link-type EN10MB (Ethernet), snapshot length 262144
$ md5sum cert55.pcap
65579274ec209f3843f6e81a14faa9cc  cert55.pcap
$ capinfos -c cert55.pcap | tail -1
Number of packets:   32
```

Two connections, 32 packets. Feed this small file to Zeek along with a certificate-extraction script:

**(Lab output)**

```text
$ cat scripts/extract-certs.zeek
# Save every certificate Zeek sees in TLS handshakes to extract_files/.
event file_sniff(f: fa_file, meta: fa_metadata)
	{
	if ( f$source == "SSL" )
		Files::add_analyzer(f, Files::ANALYZER_EXTRACT);
	}
$ docker run --rm -v /tmp/p5/55:/d -w /d/zc zeek/zeek:9.0.1 zeek -C -r /d/cert55.pcap /d/scripts/extract-certs.zeek LogAscii::use_json=T
$ ls zc/extract_files
extract-1796694067.04591-SSL-FPR2An3xHsx3fqSrJa
extract-1796694210.044195-SSL-FCeRXjUjfgfwgW50h
extract-1796694210.044195-SSL-FejFu92PlDr2Z9jUhg
$ sha256sum zc/extract_files/* | cut -c1-16,65-
dc32f9a71ba8f8d5  zc/extract_files/extract-1796694067.04591-SSL-FPR2An3xHsx3fqSrJa
71e57e31812b0c15  zc/extract_files/extract-1796694210.044195-SSL-FCeRXjUjfgfwgW50h
18645364bafad2e2  zc/extract_files/extract-1796694210.044195-SSL-FejFu92PlDr2Z9jUhg
```

The file names follow `extract-<transfer time>-<protocol>-<Zeek file ID>`. **The SHA-256 of the three files is identical to the `cert_chain_fps` values in `ssl.log`** (`dc32f9a7...`, `18645364...`, `71e57e31...`). Zeek's certificate fingerprint is the SHA-256 of the DER file, so you can show straight away that the log entries and the files are the same certificates. Read their contents with OpenSSL:

**(Lab output)**

```text
$ for f in zc/extract_files/*; do echo "== ${f##*-}"; openssl x509 -inform der -in $f -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName 2>/dev/null | grep -v 'X509v3'; done
== FPR2An3xHsx3fqSrJa
subject=CN = localhost
issuer=CN = localhost
serial=01
notBefore=Dec  7 03:05:41 2026 GMT
notAfter=Dec  5 03:05:41 2036 GMT
    DNS:localhost
== FCeRXjUjfgfwgW50h
subject=O = Example Trust, CN = Example Trust DV CA 1
issuer=O = Example Trust, CN = Example Trust Root R1
serial=1002
notBefore=Jan  1 00:00:00 2025 GMT
notAfter=Jan  1 00:00:00 2032 GMT
== FejFu92PlDr2Z9jUhg
subject=CN = cdn.newsfeed-hub.example
issuer=O = Example Trust, CN = Example Trust DV CA 1
serial=03A6E2B19C4D7F53
notBefore=Dec  7 03:12:09 2026 GMT
notAfter=Dec 13 03:12:08 2026 GMT
    DNS:cdn.newsfeed-hub.example
```

tshark can do it without Zeek, too. Pull the first (server) certificate from each Certificate message as hex and turn it back into bytes:

**(Lab output)**

```text
$ tshark -r cert55.pcap -Y 'tls.handshake.type==11' -T fields -e tcp.stream -e tls.handshake.certificate -E occurrence=f | while read s hex; do echo $hex | xxd -r -p > cert55-stream$s.der; sha256sum cert55-stream$s.der | cut -c1-16,65-; done
dc32f9a71ba8f8d5  cert55-stream0.der
18645364bafad2e2  cert55-stream1.der
```

Same hashes. List the extracted files, their hashes and the cut-down pcap (`cert55.pcap`, MD5 `65579274ec209f3843f6e81a14faa9cc`) together in the evidence register.

## 12. Interpreting it in a real investigation { #in-practice }

- **A baseline is never finished.** When browsers and programs update, their fingerprints change. Record **the date and version measured** in the reference list, and when a new fingerprint appears, check whether it's an update or a new program, then update the list.
- **Sensor placement changes which fingerprints you see.** Outside the proxy you only see the proxy's fingerprint; behind a TLS inspection appliance you only see the appliance's. Record where the baseline was built.
- **Look at HTTP/3 (QUIC) separately.** Browsers use QUIC over UDP 443 a lot. JA4 produces values starting with `q` for QUIC Client Hellos too. A baseline built only from TCP/443 leaves them out.
- **As ECH spreads**, only the outer (public) name shows in the SNI (Lesson 5.2). Destination IPs, certificates (for TLS 1.2) and DNS records then carry more weight.

## 13. Updates as of 2026 { #updates-2026 }

- **[Changed] Check the tool that calculates JA4.** Wireshark 4.6.9 fixed JA4 calculations not ignoring GREASE (Issue 21548). tshark 4.2.2, the default package on Ubuntu 24.04, doesn't have the fix. The Chromium 158 build in this lab puts GREASE in its signature algorithm list, so the difference was large.
- **[New] JA4 in Zeek.** Installing with `zkg install zeek/foxio/ja4` adds `ja4` and `ja4s` to `ssl.log`, and `ja4l`, `ja4t` and others to `conn.log`. The JA3 repository (salesforce/ja3) says in its README that it's no longer actively maintained. For a new setup, go with JA4.
- **[Changed] Public fingerprint databases.** The once widely used JA3 database (ja3er.com) should now be treated as historical; FoxIO's JA4+ database (ja4db.com) is the main one today. Use public databases as a reference, and base decisions on your own measured reference list and the context.
- **[Supplement] Signature scheme codes.** `0x0904` to `0x0906` near the front of the browser's signature algorithm list above are the values for the post-quantum signature ML-DSA (ML-DSA-44, 65 and 87), still at IETF draft stage (draft-ietf-tls-mldsa). Following post-quantum key exchange (`X25519MLKEM768`), more browsers are now advertising post-quantum signatures as well.

## 14. Summary { #summary }

- With Zeek JSON logs and `jq`, **counting (`sort | uniq -c`), filtering (`select`) and picking fields (`{a, b}`)** cover most baselining work.
- Build baselines on **JA4**. JA3 scatters one browser into hundreds of values. JA4 can scatter too depending on the **tool version**, so check the raw string.
- A fingerprint tells you the **library and its configuration**. Even fingerprints in the reference list need to be **looked at alongside source and destination**. In this case, the suspicious program had the same fingerprint as the legitimate update agent.
- Widen the leads in order: **fingerprint → source → SNI and IP → intervals and sizes → certificate**.
- Keep certificates as **DER files**, not just fingerprints, and confirm their SHA-256 matches the fingerprint in the Zeek logs.

## Review questions { #review }

**Question 1. (JA3 vs JA4)** A day of HTTPS logs gives 1,800 JA3 values and 40 JA4 values. If the investigation list is to be "fingerprints seen only once today", which should it be built on, and why?

??? success "Answer and explanation"
    **JA4.** Since 2023, Chrome-family browsers shuffle extension order on every connection, so counted by JA3 most browser connections become "fingerprints seen only once". JA4 sorts extensions before hashing, so the browser collapses to one or two values. That said, if there are more JA4 values than expected, check for groups sharing a and b with only c differing, and whether your tool drops GREASE properly.

**Question 2. (What `i` means)** How are `t13i171000_ab0a1bf427ad_8e6e362c5eac` and `t13d171100_ab0a1bf427ad_8e6e362c5eac` related?

??? success "Answer and explanation"
    The b and c parts match, so **the cipher suite list, extensions and signature algorithms are the same**: very likely the same library and configuration. The differences are the `i` in a (no SNI, connecting by IP) and the extension count (10 vs 11, the one SNI extension). Either the same program connected by IP, or a different program using the same library did. Telling them apart needs the source and destination as well.

**Question 3. (TLS 1.3 and certificates)** If the suspicious server used only TLS 1.3, what would happen to the methods in sections 10 and 11? What could you look at instead?

??? success "Answer and explanation"
    **The certificate is encrypted, so a passive capture can neither see nor extract it.** `cert_chain_fps` in `ssl.log` is empty and nothing lands in `x509.log`. SNI, destination IP, JA4 and JA4S, timing and size are all still visible. For the certificate itself, search the Certificate Transparency logs for the name, extract it if you can decrypt with a key log (Lesson 5.4), or fetch it from a separate environment within the bounds of investigative OPSEC (Lesson 5.10).

**Question 4. (Being in the reference list)** A colleague says, "So we only need to look at the three fingerprints that aren't in the reference list." Use this lab's results to argue against that.

??? success "Answer and explanation"
    Of the suspicious program's 27 connections, **25 had exactly the same fingerprint as the update agent in the reference list.** The only fingerprints missing from the list were the two connections made by IP, and those were only caught because it happened to connect by IP. Had it used the name from the start, checking against the reference list would have caught nothing. You have to look at "fingerprint plus context", such as the **spread of destinations per fingerprint** (section 8).

**Question 5. (Certificate evidence)** The report only gives the certificate's SHA-256 fingerprint. Why keep the DER file as well, and how do you show the file and the log entry are the same certificate?

??? success "Answer and explanation"
    A fingerprint (hash) alone doesn't let you go back to the **contents**: subject, issuer, SAN list, validity period, public key. You need the original to compare with other incidents later or to share intelligence (Lesson 5.11). Show that the `sha256sum` of the extracted DER file equals `cert_chain_fps` in Zeek's `ssl.log` and `fingerprint` in `x509.log`. Record the cut-down pcap's hash and the filter (BPF) used to cut it as well.

**Question 6. (Sensor placement)** If this capture had been taken between the proxy and the internet, what would the baseline have looked like?

??? success "Answer and explanation"
    Every connection through the proxy would carry **the proxy software's single fingerprint**, and the source would be the proxy's one address. To tell programs apart by PC, capture inside the proxy (between PCs and the proxy), or tie it to the users and sources in the proxy logs (Lesson 1.3).

## References { #references }

- Tools used in the working environment: Chromium 158.0.8127.88 (bundled with Playwright), Python 3.13 (OpenSSL 3.5.9), Node.js 22 (OpenSSL 3.5.9), Go 1.24, curl 8.5.0 and OpenSSL 3.0.13, tshark 4.2.2, Zeek 9.0.1 (Docker `zeek/zeek:9.0.1`), jq 1.7. Results were produced on the morning of 14 December 2026 (KST).
- FoxIO, [JA4 technical details](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) ("ignore GREASE values anywhere"). Checked: 14 December 2026.
- FoxIO, [JA4+ Network Fingerprinting](https://github.com/FoxIO-LLC/ja4) (includes the pointer to ja4db.com). Checked: 14 December 2026.
- Zeek Project, [How to use JA4 network fingerprints in Zeek](https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/) (`zkg install zeek/foxio/ja4`, the fields it adds). Checked: 14 December 2026.
- Wireshark, [Release notes 4.6.10](https://www.wireshark.org/docs/relnotes/wireshark-4.6.10.html) (includes the 4.6.9 fix for Issue 21548). Checked: 14 December 2026.
- IETF, [draft-ietf-tls-mldsa-05: Use of ML-DSA in TLS 1.3](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-05.html) (signature scheme values 0x0904 to 0x0906). Checked: 14 December 2026.
- Salesforce, [JA3 README](https://github.com/salesforce/ja3) (no longer actively maintained). Checked: 14 December 2026.
- RFC 8701, [Applying Generate Random Extensions And Sustain Extensibility (GREASE) to TLS Extensibility](https://www.rfc-editor.org/rfc/rfc8701). Checked: 14 December 2026.
- Zeek Documentation, [ssl.log](https://docs.zeek.org/en/master/logs/ssl.html), [x509.log](https://docs.zeek.org/en/master/logs/x509.html). Checked: 14 December 2026.
- jq, [jq Manual](https://jqlang.org/manual/). Checked: 14 December 2026.
- In this series: [Lesson 5.2](tls-handshake.md) (certificates and TLS 1.3), [Lesson 5.3](tls-profiling.md) (JA3, JA4, beacons), [Lesson 5.4](tls-decryption.md) (when decryption is possible), [Lesson 2.8](../part-2/zeek.md) (Zeek), [Lesson 1.3](../part-1/proxy-logs.md) (proxy logs).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab capture was built with the scripts on this page, and the results were produced by running them in this environment. The case, names and addresses are hypothetical.
