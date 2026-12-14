---
title: "5.5강 — 실습: 클라이언트 핑거프린트로 HTTPS 트래픽 프로파일링"
tags:
  - training
  - network-forensics
  - tls
  - ja4
  - zeek
  - lab
---

# 5.5강 — 실습: 클라이언트 핑거프린트로 HTTPS 트래픽 프로파일링 { #lab-tls-profiling }

!!! abstract "이번 회차의 범위"
    - Zeek의 **JSON 로그**&#8203;를 `jq`로 읽고 세고 거르기
    - 하루치 HTTPS 연결에 **JA3·JA4**&#8203;를 붙여 **기준선**(어떤 지문이 얼마나 나오는지) 만들기
    - **[변경됨]** 브라우저 하나가 JA3 수백 개로 흩어지는 모습과, 도구 버전 때문에 JA4까지 흩어지는 함정
    - 회사에서 직접 잰 **지문 기준표**&#8203;와 대조해 처음 보는 지문 골라내기
    - 지문 → 출발지 → 목적지(SNI, IP) → **인증서**&#8203;로 옮겨 가며 가설 세우고 확인하기
    - 보너스: 관심 세션만 잘라 내서 Zeek과 tshark로 **인증서 파일 꺼내기**

!!! note "실습 환경과 표기"
    5.3강과 같은 클라이언트(파이썬 3.13 `urllib`, Node.js 22, Go 1.24, curl 8.5.0)에 **Chromium 158**(Playwright 내장 헤드리스 브라우저)과 `openssl s_client`(OpenSSL 3.0.13)를 더해, 루프백에서 실제 TLS 핸드셰이크를 만들었어요. 그다음 연결마다 출발지·목적지 주소와 시각만 계획표대로 옮겨 하루치 캡처로 꾸몄어요(2절). 분석은 Zeek 9.0.1(Docker 이미지), tshark 4.2.2, jq 1.7, OpenSSL 3.0.13으로 했어요. **(직접 실행 결과)**&#8203;는 2026-12-14 오전(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 회사·사이트 이름과 주소, 인증 기관은 모두 지어낸 것이에요.

## 1. 상황: 암호화된 트래픽의 기준선 만들기 { #situation }

**(가상 사례)** 보안팀은 그동안 프록시의 복호화 기록으로 웹 트래픽을 봤어요. 그런데 사용자 구역(`10.10.6.0/24`)의 일부 PC는 프록시를 거치지 않고 바로 나가요. 팀장이 이렇게 부탁해요.

> "사용자 구역 출구 탭에서 받은 **하루치 TCP/443** 캡처가 있어요. 복호화는 못 하니까, 암호화 전에 보이는 값으로 **어떤 프로그램들이 HTTPS를 쓰는지** 기준선을 만들어 주세요. 이상한 게 있으면 같이 알려 주고요."

탭 위치가 중요해요. 프록시 **앞**&#8203;이라 PC의 프로그램이 보낸 Client Hello가 그대로 보여요. 프록시 **뒤**(바깥쪽)에서 잡았다면 모든 연결이 프록시 하나의 지문으로 보였을 거예요(5.3강 6절).

이번 실습에서 답할 질문이에요.

1. 하루 동안 HTTPS 클라이언트 지문은 몇 가지이고, 각각 몇 번 나왔나?
2. 회사가 아는 프로그램과 맞지 않는 지문은 무엇이고, 누가 어디로 접속했나?
3. 가장 먼저 살펴볼 것은 무엇이고, 왜 그런가?
4. (보너스) 관심 있는 서버의 인증서를 파일로 꺼내 보관할 수 있나?

## 2. 실습 데이터 { #lab-data }

### 2.1 무엇을 어떻게 만들었나 { #lab-build }

진짜 회사 트래픽은 쓸 수 없어서, **핸드셰이크는 실제 클라이언트로 만들고 주소와 시각만 옮기는** 방법을 썼어요.

1. 사이트 10개를 흉내 내는 TLS 서버를 `127.0.0.1`의 포트 44301~44310에 띄워요(`srv55.py`). 인증서는 지어낸 공개 인증 기관 "Example Trust"와 사내 인증 기관 "Corp Issuing CA 1"로 만들었어요(`mkpki55.py`).
2. 하루 일정(`plan55.py`, 시드 55)대로 클라이언트를 **한 번에 하나씩** 실행하고, 각 실행의 시작·끝 시각을 적어요(`run55.js`). 이 동안 루프백을 `tcpdump`로 받아요(`cap55.sh`).
3. `rewrite55.py`가 연결마다 SYN 시각으로 어느 일정에 속하는지 찾아, 출발지를 그 PC 주소로, 목적지를 사이트 주소와 443번 포트로, 시각을 계획된 시각으로 바꿔요. 체크섬도 다시 계산해요.

그래서 **Client Hello·Server Hello·인증서는 실제 라이브러리가 만든 그대로**&#8203;이고, 주소·포트·시각만 바뀌었어요. 키와 무작위 값이 매번 새로 생겨서, 다시 만들면 파일 해시와 출발지 포트, 일부 JA3는 달라져요. JA4와 사이트별 개수는 같게 나와요.

| 구분 | 주소 | 하는 일 |
| --- | --- | --- |
| 일반 PC 12대 | `10.10.6.31`~`10.10.6.42` | 브라우저, 업데이트 에이전트(매시), 일부는 채팅 앱·비밀번호 금고 동기화 |
| 관리자 PC | `10.10.6.12` | 위와 같고, 가끔 `curl`로 패키지 저장소 접속 |
| 시설팀 PC | `10.10.6.45` | 브라우저, 라벨 프린터 프로그램 |
| 사내 서버 | `10.10.1.80`(포털), `10.10.1.30`(업데이트) | TLS 1.3, 사내 인증 기관 |
| 외부 사이트 | `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` | 뉴스, 쇼핑, 문서 서비스, 채팅, 금고 동기화, 저장소, 라벨 서비스 등 |

??? example "mkpki55.py — 실습용 인증 기관과 인증서"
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

??? example "srv55.py — 사이트 10개를 흉내 내는 TLS 서버"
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

??? example "plan55.py — 2026-12-08(화) 하루 일정"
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

??? example "updater55.py, implant55.py, chat55.js — 클라이언트"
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

    금고 동기화는 5.3강의 Go 클라이언트(`cli53`)를, 관리자 도구는 `curl`을, 라벨 프린터 프로그램은 `openssl s_client`를 그대로 썼어요.

??? example "run55.js, cap55.sh — 일정대로 실행하고 받기"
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

??? example "rewrite55.py — 주소와 시각 옮기기"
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

만든 파일을 확인해요. 시각은 한국 시간으로 보이게 `TZ=Asia/Seoul`을 두고 실행했어요.

**(직접 실행 결과)**

```text
$ sha256sum day55.pcap | cut -c1-16
e4c1bb4a82f5ca8b
$ capinfos -c -a -e day55.pcap | tail -3
Number of packets:   10 k
First packet time:   2026-12-08 08:25:12.063608
Last packet time:    2026-12-08 18:19:53.043304
```

08:25부터 18:19까지, 패킷 약 1만 개예요.

## 3. 단계 1: Zeek JSON 로그 만들고 읽기 { #step-zeek }

Zeek을 **JSON 형식**&#8203;으로 돌려요. `LogAscii::use_json=T`를 주면 한 줄에 기록 하나가 JSON으로 써져요. 줄 단위라 `grep`으로 먼저 거르고, `jq`로 꺼내고 모양을 잡기 좋아요.

**(직접 실행 결과)**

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

`jq` 기본 사용법이에요.

| 쓰는 법 | 뜻 |
| --- | --- |
| `jq .` | 보기 좋게 줄 바꿔 출력 |
| `jq -r .server_name` | 필드 하나를 따옴표 없이(raw) 출력. 다른 명령으로 넘길 때 써요 |
| `jq -c '{uid, server_name}'` | 원하는 필드만 골라 한 줄(compact)로 출력 |
| <code>jq -r '[.a, .b] &#124; @tsv'</code> | 여러 필드를 탭으로 구분해 출력 |
| `jq 'select(.x=="y")'` | 조건에 맞는 기록만 남기기 |
| `."id.orig_h"` | 이름에 점이 든 필드는 따옴표로 감싸요 |

**Zeek 기본 `ssl.log`에는 JA3·JA4가 없어요.** 위 기록에도 `ja3`, `ja4` 필드가 없죠. FoxIO의 Zeek 패키지를 설치하면(`zkg install zeek/foxio/ja4`) `ssl.log`에 `ja4`·`ja4s`가 생겨요. 이 작업 환경에서는 패키지를 설치하지 않고, 4절에서 tshark로 계산해 붙였어요. 실제 센서라면 패키지를 쓰는 편이 간단해요.

TLS 버전별로 인증서가 기록됐는지도 봐요.

**(직접 실행 결과)**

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

- **TLS 1.3 연결 366개는 인증서 수가 0**&#8203;이에요. TLS 1.3에서는 인증서가 암호화돼 보이지 않아요(5.2강). 사내 포털, 업데이트 서버, 쇼핑, 문서 서비스, 채팅, 저장소의 인증서는 이 캡처로는 알 수 없어요.
- TLS 1.2 연결 140개만 인증서가 보이고, `x509.log`에는 **6개**&#8203;만 있어요. Zeek은 같은 인증서를 연결마다 다시 쓰지 않고 한 번만 남기고, `ssl.log`의 `cert_chain_fps`(인증서 SHA-256 지문 목록)로 연결과 이어요.

## 4. 단계 2: 연결마다 지문 붙이기 { #step-fingerprint }

### 4.1 [주의] 도구가 계산한 JA4가 흩어질 때 { #ja4-grease-bug }

tshark 4.2.2는 `tls.handshake.ja4` 필드를 바로 줘요. 먼저 그대로 세어 봤어요.

**(직접 실행 결과)**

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

지문이 **22가지**&#8203;로 나왔고, 브라우저(`t13d1516h2_8daaf6152771_...`)가 c 부분만 다른 여러 값으로 흩어졌어요. 마지막 명령을 보면 이유가 보여요. 이 Chromium 빌드는 **서명 방식 목록의 맨 앞에도 GREASE 값**(`0xbaba`, `0x7a7a`처럼 `0x?a?a` 꼴, RFC 8701)을 넣고, 그 값이 연결마다 바뀌어요. JA4 규격은 GREASE 값을 **어디에 있든 무시**&#8203;하라고 하는데, tshark 4.2.2는 확장·암호 스위트에서는 빼면서 서명 방식 목록에서는 빼지 않아요. Wireshark는 4.6.9에서 이 문제(Issue 21548, "Wireshark is not ignoring GREASE values in the JA4 calculation")를 고쳤어요.

교훈은 두 가지예요.

- **지문 값은 계산한 도구와 버전까지 같이 적어요.** 같은 패킷도 도구에 따라 JA4가 달라질 수 있어요.
- 이상하게 많은 지문이 a·b 부분은 같고 c만 다르면, 원문(`ja4_r`)을 보고 GREASE나 매번 바뀌는 확장(세션 재개용 `pre_shared_key` 등)이 섞였는지 확인해요.

여기서는 tshark가 주는 원문 `ja4_r`에서 GREASE 서명 방식만 빼고 다시 해시하는 작은 스크립트를 썼어요.

??? example "ja4fix55.py — GREASE를 뺀 JA4 다시 계산"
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

GREASE를 쓰지 않는 클라이언트는 tshark 값과 결과가 같아요. 직접 비교해 보니 브라우저만 달라졌고, 나머지 6가지는 그대로였어요.

### 4.2 `ssl.log`에 지문 합치기 { #join }

Client Hello마다 출발지·목적지 주소와 포트, JA3, 고친 JA4를 뽑고, `ssl.log`의 같은 네 값(`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`)에 맞춰 붙여요. 결과 `ssl-fp.log`는 원래 `ssl.log`에 `ja3`·`ja4` 필드가 더해진 JSON이에요. JA4 패키지를 설치한 Zeek의 출력과 비슷한 모양이 돼요.

??? example "join55.py — 네 값으로 맞춰 붙이기"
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

**(직접 실행 결과)**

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

`ssl.log` 506줄 모두에 지문이 붙었어요.

## 5. 단계 3: 기준선 만들기 { #step-baseline }

**질문 1. 하루 동안 HTTPS 클라이언트 지문은 몇 가지이고, 각각 몇 번 나왔나?**

**(직접 실행 결과)**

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

??? success "답"
    **JA4로는 7가지**&#8203;예요. 222(`t13d1516h2_8daaf6152771_806a8c22fdea`), 151(`t13d171100_...`), 78(`t13d1311h2_...`), 45(`t13d521100_...`), 5(`t13d3112h2_...`), 3(`t12d030500_...`), 2(`t13i171000_...`)번이에요. 같은 데이터를 **JA3로 세면 228가지**&#8203;예요.

JA3가 왜 228가지일까요? JA4별로 JA3가 몇 개 딸려 있는지 봐요.

**(직접 실행 결과)**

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

브라우저 JA4 하나에 **JA3가 222개**, 즉 연결마다 JA3가 달라요. Chromium은 2023년부터 Client Hello의 **확장 순서를 연결마다 섞어요.** JA3는 확장을 보이는 순서대로 이어 붙여 해시하니 매번 달라지고, JA4는 확장을 **정렬한 뒤** 해시해서 하나로 모여요(5.3강 3.2절, 4.1절). 나머지 6가지 프로그램은 JA3와 JA4가 1대 1이에요.

그래서 **요즘 기준선은 JA4로** 만들어요. JA3로 만들면 "하루에 한 번만 나온 지문" 목록이 브라우저 연결로 가득 차서 쓸모가 없어요. 이번 데이터에서는 브라우저 방문 111번에 연결이 222개였어요. 브라우저는 방문 한 번에 연결을 두 개 여는 일이 흔해요.

## 6. 단계 4: 지문 기준표와 대조하기 { #step-reference }

지문만으로는 어떤 프로그램인지 알 수 없어요. **지문과 프로그램을 짝지은 표**&#8203;가 있어야 해요. 공개 자료로는 FoxIO가 운영하는 JA4+ 데이터베이스(ja4db.com)가 있어요. 다만 공개 데이터베이스는 누가 어떤 환경에서 올렸는지에 따라 정확도가 들쭉날쭉하고, 같은 지문에 프로그램 여러 개가 걸리는 일이 많아요. 그래서 이번 실습에서는 보안팀이 **표준 PC 이미지에서 회사 허용 프로그램을 직접 실행해 잰** 기준표를 써요.

```text
ja4,software,measured_on
t13d1516h2_8daaf6152771_806a8c22fdea,Standard PC browser (Chromium 158),2026-12-01 build bench
t13d171100_ab0a1bf427ad_8e6e362c5eac,IT update agent (Python 3.13 urllib),2026-12-01 build bench
t13d521100_b262b3658495_8e6e362c5eac,TeamChat desktop app (Node.js 22),2026-12-01 build bench
t13d1311h2_f57a46bbacb6_e7c285222651,VaultBox sync agent (Go 1.24),2026-12-01 build bench
```

먼저 고유 지문 목록을 파일로 만들어 두고, 하나씩 기준표에서 찾아요.

**(직접 실행 결과)**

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

`unique_ja4.txt`의 MD5는 `232a939bd3d9cfce2155d1d605df756c`예요. 이 값은 지문 목록이 같으면 누가 만들어도 같아요. 여러 분석가가 같은 결과를 얻었는지 맞춰 볼 때 써요.

기준표에 있는 4가지가 하루 연결의 대부분(496개)을 차지하고, **3가지**(10개 연결)가 기준표에 없어요.

## 7. 단계 5: 기준표에 없는 지문 { #step-unknown }

**질문 2. 회사가 아는 프로그램과 맞지 않는 지문은 무엇이고, 누가 어디로 접속했나?**

**(직접 실행 결과)**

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

??? success "답"
    | JA4 | 횟수 | 출발지 | 목적지 |
    | --- | --- | --- | --- |
    | `t12d030500_03e80547d04c_847bbcdea70d` | 3 | `10.10.6.45`(시설팀) | `labels.printco.example`(`192.0.2.60`) |
    | `t13d3112h2_e8f1e7e78f70_b26ce05bbdd6` | 5 | `10.10.6.12`(관리자) | `repo.distro.example`(`198.51.100.120`) |
    | `t13i171000_ab0a1bf427ad_8e6e362c5eac` | 2 | `10.10.6.37` | SNI 없음, `192.0.2.140` |

하나씩 읽어요.

- **`t12d030500_...`**: TLS 1.2까지만(`t12`), 암호 스위트 3개, 확장 5개, ALPN 없음(`00`). 출발지는 시설팀 PC 한 대, 목적지는 라벨 서비스 한 곳, 하루 세 번이에요. 2절에서 이 프로그램은 `AES256-SHA:AES128-SHA`만 쓰게 만들었어요(세 번째 값은 OpenSSL이 스스로 붙이는 `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`, `0x00ff`예요). 키 교환이 RSA라 **전방 비밀성이 없는 오래된 설정**&#8203;이에요(5.1강, 5.4강). 드물지만 업무용 프로그램일 가능성이 높아요. 보안 측면의 문제(오래된 TLS 설정)로 따로 적어 두고, 기준표에 추가할지 담당 부서에 물어요.
- **`t13d3112h2_...`**: 5.3강에서 본 **curl 8.5.0**&#8203;의 지문과 같아요. 관리자 PC에서 패키지 저장소로 다섯 번. 관리자 도구로 보이는데, 허용 목록에 curl이 없다면 정책 문제예요. 기준표에 "관리자 도구(curl)"로 추가할지 정해요.
- **`t13i171000_ab0a1bf427ad_8e6e362c5eac`**: `i`는 **SNI 없음**, 즉 이름이 아니라 **IP 주소로 접속**&#8203;했다는 뜻이에요. 그런데 b·c 부분(`ab0a1bf427ad_8e6e362c5eac`)이 기준표의 **IT 업데이트 에이전트(파이썬)**&#8203;와 똑같아요. a 부분의 SNI 표시(`d`→`i`)와 확장 수(11→10, SNI 확장이 빠짐)만 달라요. **같은 파이썬 라이브러리를 쓰는 프로그램이 IP로 직접 접속**&#8203;한 거예요. 업데이트 에이전트는 이름(`patch.corp-tools.example`)으로만 접속하니, 이건 다른 프로그램일 가능성이 커요.

!!! tip "드물다 ≠ 악성, 흔하다 ≠ 안전"
    기준표에 없는 지문이나 하루 몇 번만 나온 지문은 **살펴볼 순서**&#8203;를 정하는 단서일 뿐이에요. 첫째·둘째 지문처럼 드물어도 정상일 수 있고, 셋째처럼 흔한 지문의 **변형**&#8203;이 진짜 단서일 수 있어요. 다음 단계에서 흔한 지문 쪽도 확인해요.

## 8. 단계 6: 지문별 목적지 보기 { #step-destinations }

기준표에 있는 지문도 **평소와 다른 곳**&#8203;에 접속하면 의심해야 해요. 지문마다 SNI별로 **몇 대의 PC가** 접속했는지 셌어요(같은 PC의 여러 연결은 하나로).

**(직접 실행 결과)**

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

- 브라우저는 네 사이트에 9~14대가 고르게 접속했어요.
- **파이썬 지문**&#8203;은 `patch.corp-tools.example`에 14대(일반 PC 12대 + 관리자 + 시설팀 = 전체), 그리고 **`cdn.newsfeed-hub.example`에 단 1대**&#8203;가 접속했어요. 업데이트 에이전트라면 모든 PC가 같은 서버로 가야 해요. 한 대만 다른 곳으로 가는 건 맞지 않아요.
- 채팅과 금고 동기화는 각각 한 서비스로만 가요.

**질문 3. 가장 먼저 살펴볼 것은 무엇이고, 왜 그런가?**

??? success "답"
    **`10.10.6.37`의 파이썬 지문 연결**&#8203;이에요. 근거는 세 가지예요. (1) 같은 라이브러리 지문으로 IP에 직접(SNI 없이) 접속한 연결이 이 PC에만 있고, (2) 업데이트 에이전트 지문이 다른 PC에는 없는 목적지(`cdn.newsfeed-hub.example`)로 가며, (3) 둘의 목적지 IP가 `192.0.2.140`으로 같아요(다음 단계에서 확인). 라벨 프로그램과 curl은 드물지만 출발지와 목적지가 업무와 잘 맞아서 우선순위가 낮아요.

    지문 하나만 봤다면 놓쳤을 거예요. 이 프로그램의 평소 연결(SNI 있음)은 업데이트 에이전트와 **지문이 완전히 같아서** "기준표에 있음"으로 통과해요. 지문을 **출발지·목적지와 묶어서** 봐야 보여요.

## 9. 단계 7: `10.10.6.37` 파고들기 { #step-pivot }

이 PC의 하루 HTTPS 연결을 지문·목적지별로 모아요.

**(직접 실행 결과)**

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

브라우저, 채팅, 금고 동기화, 업데이트 에이전트는 다른 PC와 같은 모습이에요. 다른 건 `192.0.2.140`으로 가는 **27개**(SNI 있음 25, 없음 2)예요. 시각과 간격, 크기를 봐요.

**(직접 실행 결과)**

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

- **10:41:07과 10:41:09에 IP로 두 번** 접속하고, 2분쯤 뒤인 10:43:30부터 **이름으로** 접속해요. 처음에 IP로 연결을 시험한 뒤 이름으로 바꾼 모양이에요.
- 이름으로 접속한 간격은 대부분 **1,116~1,286초(약 20분 ± 1분 남짓)**&#8203;예요. 사람이 아니라 프로그램의 주기예요(5.3강 5.1절). 중간의 746초·412초는 17:52:31의 별도 연결이 끼어서 생긴 값이고, 둘을 더하면 1,158초로 주기와 맞아요.
- **17:52:31에 1,848,346바이트를 보낸** 연결이 하나 있어요. 받은 건 1,448바이트뿐이에요. 다른 연결은 수백 바이트 수준이에요. 퇴근 무렵 약 1.8 MB를 올린 거예요.
- 암호 스위트는 ECDHE라 서버 개인키를 얻어도 복호화할 수 없어요(5.4강). 내용은 PC 쪽 증거(프로세스, 파일)로 확인해야 해요.

## 10. 단계 8: 인증서 확인하기 { #step-certificates }

이 서버는 TLS 1.2라 인증서가 보여요. 먼저 `x509.log` 전체를 발급일과 **유효 기간(일)** 기준으로 봐요.

**(직접 실행 결과)**

```text
$ jq -r '[(."certificate.not_valid_before" | strflocaltime("%Y-%m-%d")), (((."certificate.not_valid_after" - ."certificate.not_valid_before") / 86400) | round), ."certificate.subject", ."certificate.issuer"] | @tsv' zeek/x509.log
2026-11-27	90	CN=sync.vaultbox.example	CN=Example Trust DV CA 1,O=Example Trust
2025-01-01	2556	CN=Example Trust DV CA 1,O=Example Trust	CN=Example Trust Root R1,O=Example Trust
2026-09-15	90	CN=labels.printco.example	CN=Example Trust DV CA 1,O=Example Trust
2026-11-02	90	CN=www.news-today.example	CN=Example Trust DV CA 1,O=Example Trust
2026-12-07	3651	CN=localhost	CN=localhost
2026-12-07	6	CN=cdn.newsfeed-hub.example	CN=Example Trust DV CA 1,O=Example Trust
```

그리고 `192.0.2.140` 연결의 `cert_chain_fps`로 `x509.log`를 찾아요.

**(직접 실행 결과)**

```text
$ jq -r 'select(."id.resp_h"=="192.0.2.140") | [(.server_name // "(no SNI)"), (.cert_chain_fps | map(.[0:16]) | join(","))] | @tsv' ssl-fp.log | sort | uniq -c
      2 (no SNI)	dc32f9a71ba8f8d5
     25 cdn.newsfeed-hub.example	18645364bafad2e2,71e57e31812b0c15
$ for f in $(jq -r 'select(."id.resp_h"=="192.0.2.140") | .cert_chain_fps[0]' ssl-fp.log | sort -u); do jq -c --arg f $f 'select(.fingerprint==$f) | {"certificate.serial", "certificate.subject", "certificate.issuer", start: (."certificate.not_valid_before" | todate), end: (."certificate.not_valid_after" | todate), "san.dns"}' zeek/x509.log; done
{"certificate.serial":"03A6E2B19C4D7F53","certificate.subject":"CN=cdn.newsfeed-hub.example","certificate.issuer":"CN=Example Trust DV CA 1,O=Example Trust","start":"2026-12-07T03:12:09Z","end":"2026-12-13T03:12:08Z","san.dns":["cdn.newsfeed-hub.example"]}
{"certificate.serial":"01","certificate.subject":"CN=localhost","certificate.issuer":"CN=localhost","start":"2026-12-07T03:05:41Z","end":"2036-12-05T03:05:41Z","san.dns":["localhost"]}
```

- **SNI가 있을 때**: `CN=cdn.newsfeed-hub.example`, 공개 인증 기관 "Example Trust DV CA 1"이 **캡처 전날(2026-12-07 03:12 UTC, 한국 시간 12:12)** 발급했고, 유효 기간은 **6일**&#8203;이에요. 같은 인증 기관의 다른 사이트 인증서는 90일이에요.
- **SNI가 없을 때**: 서버가 기본 인증서로 **자체 서명 `CN=localhost`, 10년짜리**&#8203;를 내줬어요. 발급 시각이 DV 인증서보다 약 6분 빨라요. 서버를 처음 꾸린 날이 12월 7일이라는 단서예요.

해석할 때 조심할 점이 있어요.

- **유효 기간이 짧다고 악성은 아니에요.** 2026년에는 공개 인증서 유효 기간이 계속 줄고 있고(5.2강), 6일짜리 단기 인증서를 공식으로 주는 인증 기관도 있어요. "짧다"보다는 "**어제 처음 발급됐다**"가 더 강한 단서예요. 실제 조사라면 Certificate Transparency 로그(5.7강)에서 이 이름의 발급 이력을 찾아봐요.
- 자체 서명 기본 인증서는 서버 설정이 허술하다는 뜻이지, 그 자체로 악성은 아니에요. 다만 회사 PC의 정상 프로그램이 **인증서 검증 없이** IP로 접속해 이런 인증서를 받아들였다는 점(연결이 끝까지 성립함)은 수상해요. 정상 업데이트 에이전트는 검증에 실패하면 연결을 끊어요.

### 10.1 지금까지의 결론 { #findings }

| 항목 | 내용 | 근거 |
| --- | --- | --- |
| 기준선 | JA4 7가지. 4가지(브라우저·업데이트·채팅·금고)가 496개 연결 | 5~6절 |
| 낮은 우선순위 | 라벨 프로그램(오래된 TLS 설정), 관리자 curl | 7절 |
| 조사 대상 | `10.10.6.37`의 파이썬 기반 프로그램 → `cdn.newsfeed-hub.example`(`192.0.2.140`) | 7~10절 |
| 특징 | 첫 접속은 IP로, 이후 약 20분 주기, 17:52 약 1.8 MB 업로드, 전날 발급된 6일 인증서 | 9~10절 |
| 한계 | 내용은 못 봄. 지문이 업데이트 에이전트와 같아 **지문만으로는 다른 PC를 못 찾음** | 8절 |

다음 단계는 이래요.

- **다른 PC 찾기**: JA4만으로는 업데이트 에이전트와 구별이 안 돼요. 대신 **SNI `cdn.newsfeed-hub.example`, IP `192.0.2.140`, 인증서 지문 `18645364...`·`dc32f9a7...`** 을 회사 전체 Zeek·프록시·DNS 기록에서 찾아요.
- **PC 확인**: `10.10.6.37`에서 10:41 무렵 시작된 파이썬 프로세스와 그 실행 파일, 17:52 무렵 읽은 파일을 엔드포인트 증거로 확인해요.
- **DNS**: 이 이름을 처음 물어본 시각과 응답 IP가 바뀐 적 있는지 봐요.
- **조심**: 아직 차단하거나 서버에 접속해 보지 않아요. 상대가 눈치챌 수 있어요(5.10강).

## 11. 보너스: 인증서 파일 꺼내기 { #bonus-extract }

**질문 4. 관심 있는 서버의 인증서를 파일로 꺼내 보관할 수 있나?**

인증서는 지문(해시)만 남기면 나중에 내용(이름, 확장, 공개키)을 다시 볼 수 없어요. 원본 DER 파일을 증거로 보관해 두면 다른 기관과 나누거나 나중에 다시 분석할 수 있어요.

전체 캡처를 파일 추출 기능을 켠 Zeek에 다시 넣으면 모든 파일이 쏟아져요. 실제 현장의 캡처는 수 GB이니 **관심 있는 세션만 먼저 잘라 내요.** 인증서는 연결마다 같으니(지문이 같음) 이름별로 첫 세션 하나씩이면 충분해요.

**(직접 실행 결과)**

```text
$ jq -c 'select(."id.resp_h"=="192.0.2.140") | {"id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", server_name}' ssl-fp.log | head -3
{"id.orig_h":"10.10.6.37","id.orig_p":48700,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":null}
{"id.orig_h":"10.10.6.37","id.orig_p":48714,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":null}
{"id.orig_h":"10.10.6.37","id.orig_p":48728,"id.resp_h":"192.0.2.140","id.resp_p":443,"server_name":"cdn.newsfeed-hub.example"}
```

SNI 없는 첫 연결(출발지 포트 48700)과 SNI 있는 첫 연결(48728)을 BPF로 잘라요.

**(직접 실행 결과)**

```text
$ tcpdump -n -r day55.pcap -w cert55.pcap 'host 10.10.6.37 and host 192.0.2.140 and (port 48700 or port 48728)'
reading from file day55.pcap, link-type EN10MB (Ethernet), snapshot length 262144
$ md5sum cert55.pcap
65579274ec209f3843f6e81a14faa9cc  cert55.pcap
$ capinfos -c cert55.pcap | tail -1
Number of packets:   32
```

두 연결, 패킷 32개예요. 이 작은 파일을 인증서 추출 스크립트와 함께 Zeek에 넣어요.

**(직접 실행 결과)**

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

파일 이름은 `extract-<전송 시각>-<프로토콜>-<Zeek 파일 ID>` 형식이에요. 세 파일의 **SHA-256이 `ssl.log`의 `cert_chain_fps` 값과 똑같아요**(`dc32f9a7...`, `18645364...`, `71e57e31...`). Zeek의 인증서 지문은 DER 파일의 SHA-256이라서, 기록과 파일이 같은 인증서라는 걸 바로 증명할 수 있어요. 내용은 OpenSSL로 읽어요.

**(직접 실행 결과)**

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

Zeek 없이 tshark만으로도 꺼낼 수 있어요. Certificate 메시지에서 첫 번째(서버) 인증서를 16진수로 뽑아 바이트로 되돌려요.

**(직접 실행 결과)**

```text
$ tshark -r cert55.pcap -Y 'tls.handshake.type==11' -T fields -e tcp.stream -e tls.handshake.certificate -E occurrence=f | while read s hex; do echo $hex | xxd -r -p > cert55-stream$s.der; sha256sum cert55-stream$s.der | cut -c1-16,65-; done
dc32f9a71ba8f8d5  cert55-stream0.der
18645364bafad2e2  cert55-stream1.der
```

같은 해시가 나와요. 꺼낸 파일과 해시, 잘라 낸 pcap(`cert55.pcap`, MD5 `65579274ec209f3843f6e81a14faa9cc`)을 증거 목록에 함께 적어요.

## 12. 실제 조사에서의 해석 { #in-practice }

- **기준선은 한 번에 끝나지 않아요.** 브라우저와 프로그램이 업데이트되면 지문이 바뀌어요. 기준표에 **잰 날짜와 버전**&#8203;을 같이 적고, 새 지문이 나오면 "업데이트인가, 새 프로그램인가"를 확인해 표를 고쳐요.
- **센서 위치에 따라 보이는 지문이 달라요.** 프록시 바깥쪽에서는 프록시의 지문만, TLS 검사 장비 뒤에서는 장비의 지문만 보여요. 기준선을 만든 위치를 기록에 남겨요.
- **HTTP/3(QUIC)도 따로 봐요.** 브라우저는 UDP 443으로 QUIC을 많이 써요. JA4는 QUIC Client Hello에도 `q`로 시작하는 값을 만들어요. TCP/443만 모은 기준선에는 빠져 있어요.
- **ECH가 퍼지면** SNI 자리에 바깥 이름(공용 이름)만 보여요(5.2강). 그때는 목적지 IP, 인증서(TLS 1.2라면), DNS 기록의 비중이 더 커져요.

## 13. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] JA4 계산 도구 확인**: Wireshark는 4.6.9에서 JA4 계산 때 GREASE를 무시하지 않던 문제를 고쳤어요(Issue 21548). 우분투 24.04 기본 패키지 tshark 4.2.2에는 이 수정이 없어요. 이번 실습의 Chromium 158 빌드는 서명 방식 목록에 GREASE를 넣어서 차이가 크게 났어요.
- **[신규] Zeek의 JA4**: `zkg install zeek/foxio/ja4`로 설치하면 `ssl.log`에 `ja4`·`ja4s`, `conn.log`에 `ja4l`·`ja4t` 등이 생겨요. JA3 저장소(salesforce/ja3)는 README에 더 이상 활발히 관리하지 않는다고 적혀 있어요. 새로 구성한다면 JA4 쪽을 권해요.
- **[변경됨] 공개 지문 데이터베이스**: 예전에 많이 쓰던 JA3 데이터베이스(ja3er.com)는 이제 지난 자료로 봐야 하고, 지금은 FoxIO의 JA4+ 데이터베이스(ja4db.com)가 대표적이에요. 공개 데이터베이스는 참고용으로 쓰고, 판단은 직접 잰 기준표와 맥락으로 해요.
- **[보충] 서명 방식 코드**: 위 브라우저의 서명 방식 목록 앞쪽 `0x0904`~`0x0906`은 양자 내성 서명 ML-DSA(ML-DSA-44·65·87)용 값이에요. 아직 IETF 초안(draft-ietf-tls-mldsa) 단계예요. 키 교환(`X25519MLKEM768`)에 이어 서명 쪽도 양자 내성 방식을 미리 알리는 브라우저가 늘고 있어요.

## 14. 정리 { #summary }

- Zeek JSON 로그 + `jq`로 **세기(`sort | uniq -c`), 거르기(`select`), 고르기(`{a, b}`)** 를 익히면 기준선 작업 대부분을 할 수 있어요.
- 기준선은 **JA4**&#8203;로 만들어요. JA3는 브라우저 하나를 수백 개로 흩어 놓아요. JA4도 **도구 버전**&#8203;에 따라 흩어질 수 있으니 원문을 확인해요.
- 지문은 **라이브러리와 설정**&#8203;을 알려 줘요. 기준표에 있는 지문이라도 **출발지·목적지와 묶어서** 봐야 해요. 이번 사례의 수상한 프로그램은 정상 업데이트 에이전트와 지문이 같았어요.
- 단서는 **지문 → 출발지 → SNI·IP → 시간 간격·크기 → 인증서** 순서로 넓혀 가요.
- 인증서는 지문만이 아니라 **DER 파일**&#8203;로 꺼내 보관하고, SHA-256이 Zeek 기록의 지문과 같은지 확인해요.

## 복습 문제 { #review }

**문제 1. (JA3 대 JA4)** 하루치 HTTPS 기록에서 JA3는 1,800가지, JA4는 40가지가 나왔어요. "하루에 한 번만 나온 지문"을 조사 목록으로 삼으려면 어느 쪽으로 만들어야 할까요? 이유는요?

??? success "정답과 해설"
    **JA4**&#8203;예요. 2023년 이후 Chrome 계열 브라우저는 확장 순서를 연결마다 섞어서, JA3로 세면 브라우저 연결 대부분이 "한 번만 나온 지문"이 돼요. JA4는 확장을 정렬해 해시하니 브라우저가 한두 값으로 모여요. 단, JA4가 생각보다 많으면 a·b가 같고 c만 다른 묶음이 있는지, 도구가 GREASE를 제대로 빼는지 확인해요.

**문제 2. (`i`의 의미)** `t13i171000_ab0a1bf427ad_8e6e362c5eac`와 `t13d171100_ab0a1bf427ad_8e6e362c5eac`는 어떤 관계일까요?

??? success "정답과 해설"
    b·c가 같으니 **같은 암호 스위트 목록과 같은 확장·서명 방식**, 즉 같은 라이브러리와 설정일 가능성이 커요. 다른 점은 a의 `i`(SNI 없음, IP로 접속)와 확장 수(10 대 11, SNI 확장 하나 차이)예요. 같은 프로그램이 IP로 접속했거나, 같은 라이브러리를 쓰는 다른 프로그램이 IP로 접속한 거예요. 출발지와 목적지를 함께 봐야 구별돼요.

**문제 3. (TLS 1.3과 인증서)** 수상한 서버가 TLS 1.3만 쓴다면 이번 10절과 11절의 방법은 어떻게 될까요? 대신 무엇을 볼 수 있을까요?

??? success "정답과 해설"
    **인증서가 암호화돼 패시브 캡처로는 볼 수도, 꺼낼 수도 없어요.** `ssl.log`의 `cert_chain_fps`가 비고 `x509.log`에도 남지 않아요. 대신 SNI, 목적지 IP, JA4·JA4S, 시간과 크기는 여전히 보여요. 인증서는 Certificate Transparency 로그에서 그 이름으로 찾거나, 키 로그로 복호화할 수 있을 때(5.4강) 꺼내거나, 조사 OPSEC를 지키는 선에서 별도 환경에서 접속해 받아 볼 수 있어요(5.10강).

**문제 4. (기준표에 있다는 것)** 동료가 "기준표에 없는 지문 3개만 보면 되겠네요"라고 해요. 이번 실습 결과로 반박해 보세요.

??? success "정답과 해설"
    수상한 프로그램의 연결 27개 중 **25개는 기준표에 있는 업데이트 에이전트 지문과 똑같았어요.** 기준표에 없는 지문은 IP로 접속한 2개뿐이었고, 그것도 우연히 IP로 접속했기 때문에 걸렸어요. 처음부터 이름으로만 접속했다면 기준표 대조로는 하나도 안 걸렸을 거예요. 지문별 **목적지 분포**(8절)처럼 "지문 + 맥락"을 함께 봐야 해요.

**문제 5. (인증서 증거)** 보고서에 인증서의 SHA-256 지문만 적었어요. 왜 DER 파일도 보관해야 할까요? 그리고 파일과 기록이 같은 인증서라는 걸 어떻게 보여 줄까요?

??? success "정답과 해설"
    지문(해시)만으로는 주체·발급자·SAN·유효 기간·공개키 같은 **내용을 다시 볼 수 없어요.** 나중에 다른 사건과 비교하거나 인텔리전스를 나눌 때(5.11강) 원본이 필요해요. 꺼낸 DER 파일의 `sha256sum` 값이 Zeek `ssl.log`의 `cert_chain_fps`, `x509.log`의 `fingerprint`와 같다는 걸 보여 주면 돼요. 잘라 낸 pcap의 해시와 자른 조건(BPF)도 함께 적어요.

**문제 6. (센서 위치)** 이번 캡처를 프록시와 인터넷 사이에서 잡았다면 기준선은 어떻게 보였을까요?

??? success "정답과 해설"
    프록시를 거치는 연결은 모두 **프록시 프로그램의 지문 하나**&#8203;로 보이고, 출발지도 프록시 주소 하나로 보여요. PC별 프로그램을 구별하려면 프록시 안쪽(PC와 프록시 사이)에서 잡거나, 프록시 로그(1.3강)의 사용자·출발지와 엮어야 해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Chromium 158.0.8127.88(Playwright 내장), 파이썬 3.13(OpenSSL 3.5.9), Node.js 22(OpenSSL 3.5.9), Go 1.24, curl 8.5.0·OpenSSL 3.0.13, tshark 4.2.2, Zeek 9.0.1(Docker `zeek/zeek:9.0.1`), jq 1.7. 실행 결과는 2026-12-14 오전(KST)에 얻었습니다.
- FoxIO, [JA4 technical details](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)("GREASE 값은 어디서든 무시"). 확인: 2026-12-14.
- FoxIO, [JA4+ Network Fingerprinting](https://github.com/FoxIO-LLC/ja4)(ja4db.com 안내 포함). 확인: 2026-12-14.
- Zeek Project, [How to use JA4 network fingerprints in Zeek](https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/)(`zkg install zeek/foxio/ja4`, 추가되는 필드). 확인: 2026-12-14.
- Wireshark, [Release notes 4.6.10](https://www.wireshark.org/docs/relnotes/wireshark-4.6.10.html)(4.6.9의 Issue 21548 수정 포함). 확인: 2026-12-14.
- IETF, [draft-ietf-tls-mldsa-05: Use of ML-DSA in TLS 1.3](https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-05.html)(서명 방식 값 0x0904~0x0906). 확인: 2026-12-14.
- Salesforce, [JA3 README](https://github.com/salesforce/ja3)(더 이상 활발히 관리하지 않음). 확인: 2026-12-14.
- RFC 8701, [Applying Generate Random Extensions And Sustain Extensibility (GREASE) to TLS Extensibility](https://www.rfc-editor.org/rfc/rfc8701). 확인: 2026-12-14.
- Zeek Documentation, [ssl.log](https://docs.zeek.org/en/master/logs/ssl.html), [x509.log](https://docs.zeek.org/en/master/logs/x509.html). 확인: 2026-12-14.
- jq, [jq Manual](https://jqlang.org/manual/). 확인: 2026-12-14.
- 이 시리즈의 [5.2강](tls-handshake.md)(인증서와 TLS 1.3), [5.3강](tls-profiling.md)(JA3·JA4, 비콘), [5.4강](tls-decryption.md)(복호화 조건), [2.8강](../part-2/zeek.md)(Zeek), [1.3강](../part-1/proxy-logs.md)(프록시 로그).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소는 가상입니다.
