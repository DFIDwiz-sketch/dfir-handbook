---
title: "4.11강 — 실습: Arkime로 두 센서의 패킷을 따라 침입 재구성하기"
tags:
  - training
  - network-forensics
  - arkime
  - lab
---

# 4.11강 — 실습: Arkime로 두 센서의 패킷을 따라 침입 재구성하기 { #arkime-lab }

!!! abstract "이번 회차의 범위"
    - 4.10강에서 익힌 Arkime를 **하나의 사건 조사**에 처음부터 끝까지 써 보는 실습
    - **두 센서**(내부 코어, 프록시 바깥 경계)의 pcap을 태그를 붙여 함께 적재하고, 같은 요청이 두 번 보이는 문제를 태그로 다루기
    - **SPI 뷰**로 전체 모양 잡기(프로토콜별 세션 수의 관계), **HTTP 필드 값**에서 이상한 값 고르기
    - **바디 매직**(`http.bodymagic`)과 `Content-Type`의 차이, `.pellet` 파일을 다른 도구로 **교차 검증**하기
    - **SPI 그래프**로 시간 패턴 보기, **연결** 그래프로 한 PC가 만난 곳 정리하기
    - 업로드된 파일과 `?c=` 명령 풀어 읽기, **데이터베이스 세션**으로 뒷받침하기, **`http.md5`로 같은 파일 따라가기**
    - 타임라인과 **증거 내보내기**, 그리고 지우기(Remove Data) 기능을 다룰 때의 주의점

!!! note "실습 환경과 표기"
    4.10강과 같은 환경(Ubuntu 24.04, **Arkime 6.9.3**, **OpenSearch 3.3.2**)에서 직접 실행했어요. **(직접 실행 결과)** 는 2026-12-13 밤(KST)에 얻었습니다. 이번에는 화면과 출력의 시각을 모두 **UTC**로 맞췄어요. 센서 두 대의 기록을 겹쳐 보고 다른 로그와 맞춰야 해서, 시간대를 하나로 통일하는 편이 실수가 적어요(KST는 UTC+9). 사례는 **(가상 사례)** 이고 이름·주소·계정은 모두 지어낸 것이에요. 캡처 속 "실행 파일"과 "웹 셸"은 **동작하는 코드가 없는 자리표시자**예요. 설치 방법과 검색 문법은 [4.10강](arkime.md)을 먼저 보고 오면 좋아요.

## 1. 상황 { #situation }

**(가상 사례)** 2026-12-01(화) 오전, 사내 빌드 포털(`devportal.corp.example`, `10.10.1.85:8080`)의 관리자가 "업로드 폴더에 모르는 파일이 생겼다가 사라졌다"고 알려 왔어요. 서버의 웹 로그는 회전 설정 때문에 일부만 남아 있었어요. 다행히 회사에는 패킷을 계속 저장하는 센서가 두 대 있어요.

- **`core-sensor01`**: 내부 코어 스위치의 미러 포트. 사용자 PC ↔ 웹 프록시, 사용자 PC ↔ 내부 서버, DNS, 모니터링 핑, 포털 ↔ 데이터베이스 트래픽을 봐요.
- **`edge-sensor01`**: 웹 프록시(`10.10.1.8`)와 인터넷 사이. 프록시가 바깥으로 대신 나가는 연결만 봐요.

사건 번호 **`case-2026-121`** 로 두 센서의 01:00–03:00(UTC) 파일을 넘겨받았어요. 목표는 **무슨 일이 어떤 순서로 일어났는지**, **무엇이 밖으로 나갔는지**, 그리고 **그 판단을 어떤 증거가 뒷받침하는지**를 정리하는 거예요.

## 2. 실습 데이터 { #lab-data }

??? note "실습 데이터의 구성(답이 들어 있으니 실습 뒤에 펼쳐 보세요)"
    - 사용자 PC `10.10.6.21`–`.40`, 웹 프록시 `10.10.1.8:3128`, 내부 DNS `10.10.1.53`, 위키 `10.10.1.80`, 빌드 포털 `10.10.1.85:8080`, 포털 DB `10.10.1.86:3306`, 모니터링 `10.10.1.70`
    - 평범한 트래픽: 프록시를 거친 HTTP·HTTPS(CONNECT), 위키 열람, 프록시의 이름 조회, 1분마다 서버 핑, 포털 앱의 DB 접속(90초마다), 관리자 SSH 한 번, 동료 개발자 `10.10.6.29`의 포털 사용
    - `10.10.6.34`(개발자 PC): 이름 없이 IP 주소 `198.51.100.61`에서 파일을 내려받은 뒤, 같은 주소로 약 45초마다 작은 POST. 이어서 포털의 포트 확인, 디렉터리 탐색, 업로드 양식으로 파일 올리기, `?c=`로 명령 보내기, DB 덤프와 압축, 압축 파일 내려받기와 외부 전송, 흔적 지우기

??? example "mk411.py (두 센서의 캡처 만들기, scapy 필요)"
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

??? example "akq.py (viewer API로 검색식 결과를 표로 보기)"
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

    Hunt를 만드는 `akhunt.py`는 [4.10강](arkime.md#hunt)의 스크립트를 그대로 썼어요.

## 3. 준비: 해시, 태그, 적재 { #load }

증거를 받으면 먼저 해시를 남기고, **센서마다 다른 태그**를 붙여 적재해요. 사건 번호 태그(`case-2026-121`)는 공통으로, 위치 태그(`core`/`edge`)는 따로 붙였어요. 이 위치 태그가 뒤에서 아주 요긴하게 쓰여요.

**(직접 실행 결과)**

```text
$ sha256sum *.pcap
b1832f1e28ba5b9ae28e3e21db9505eea7251c49cedd57546eb126d779270552  core-sensor01_20261201T0100Z.pcap
9e42ec0e2e412c8a774559e693b99a675d0638e38a0a81dedc3f1a145f31224f  edge-sensor01_20261201T0100Z.pcap

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -r core-sensor01_20261201T0100Z.pcap --copy -t case-2026-121 -t core
packet.c:786 arkime_packet_log(): packets: 21990 ... drop: 0 ...

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -r edge-sensor01_20261201T0100Z.pcap --copy -t case-2026-121 -t edge
packet.c:786 arkime_packet_log(): packets: 14259 ... drop: 0 ...
```

적재가 끝나면 검색을 시작하기 전에 **무엇이 들어왔는지**부터 기록해요. 세션 수를 태그별로 세고, 파일(Files) 목록을 확인했어요.

**(직접 실행 결과)**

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

- 전체 **3,207개** 세션 가운데 코어가 2,202개, 경계가 1,005개예요. 사건 기간(01:00–03:00)을 시간 선택기에 넣고 보면 같은 숫자가 나와요.
- 입력 파일은 두 개였지만 Arkime가 보관한 파일은 **네 개**예요. 패킷 수를 더하면 10,549 + 11,441 = 21,990(코어), 7,355 + 6,904 = 14,259(경계)로 원본과 같아요. 4.10강에서 봤듯이 보관 사본은 zstd로 다시 쓴 작업용 사본이라, 파일 개수와 해시가 원본과 다를 수 있어요. 원본과 그 해시는 따로 보관해요.

## 4. 1단계: SPI 뷰로 전체 모양 잡기 { #spiview }

어디서 시작할지 모를 때는 **SPI 뷰(SPI View)** 가 좋은 출발점이에요. SPI 뷰는 색인된 필드마다 **값과 그 값을 가진 세션 수**를 보여 줘요. 먼저 `general` 범주의 **Protocols**를 펼쳐 프로토콜별 세션 수를 적었어요.

**(직접 실행 결과)** API로 같은 값을 받은 결과예요.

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

!!! question "생각해 보기: 숫자를 모두 더하면 3,207보다 훨씬 커요"
    더해 보면 6,383이에요. 세션은 3,207개인데 왜 두 배 가까이 될까요?

    Arkime는 세션 하나에서 **여러 층의 프로토콜**을 함께 붙여요. 프록시를 거친 HTTPS 세션 하나는 `tcp`이면서 `http`(CONNECT 요청)이고 `tls`이기도 해요. 그래서 4계층인 **`tcp` + `udp` + `icmp` = 2,299 + 428 + 480 = 3,207**만 세션 수와 정확히 같아요. `dns`(428)가 `udp`(428)와 같은 것도 이 데이터의 UDP가 모두 DNS였기 때문이에요. `tls` 912개는 코어의 CONNECT 터널 456개와 경계의 직접 TLS 456개를 합친 수예요. **같은 접속이 두 센서에 한 번씩** 보인다는 신호이기도 해요.

## 5. 2단계: HTTP 필드 값에서 이상한 값 고르기 { #http-fields }

다음으로 `http` 범주를 펼치고 **HTTP Host**, **HTTP Body Magic**, **HTTP Useragent** 필드를 골랐어요(범주 안의 검색 칸에 필드 이름을 쳐서 찾을 수 있어요). 검색식은 `protocols == http`로 HTTP 세션만 남겼어요.

![SPI 뷰에서 http 범주를 펼쳐 Host, Body Magic, Useragent 값과 세션 수를 본 화면](../../../assets/network-forensics/arkime-lab-spiview-ko.png)

**(직접 실행 결과)**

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

값마다 "이건 설명이 되나?"를 물어보며 눈에 띄는 것을 골라요.

| 눈에 띄는 값 | 왜 이상한가 |
| --- | --- |
| Host `198.51.100.61` (150) | 다른 값은 모두 이름인데 이것만 **IP 주소**예요. 사용자가 링크를 눌러 이름 없이 접속하는 일은 드물어요. |
| Useragent `… Windows NT 6.1; Trident/7.0 …` (148) | **Windows 7의 Internet Explorer 11**이에요. 사내 PC는 모두 Chrome 131을 쓰는데 이것만 오래된 값이에요. |
| Useragent `dirprobe/2.1` (58) | 브라우저가 아닌 **도구 이름**이에요. |
| Useragent `python-requests/2.32.3` (13) | 스크립트가 보낸 요청이에요. 개발자 PC라면 있을 수는 있지만 확인이 필요해요. |
| Body Magic `application/x-dosexec` (2) | 응답 본문이 **Windows 실행 파일**로 시작해요. |
| Body Magic `application/x-gzip` (3), `text/x-php` (1) | 압축 파일 전송, 그리고 **PHP 소스 코드가 응답으로** 나갔다는 뜻이에요. |

값을 클릭하면 그 조건이 검색식에 붙어요(이미 검색식이 있으면 `and`·`or`·`and not` 중 무엇으로 붙일지 고를 수 있어요). 검색식은 **검색 버튼을 누르거나 다른 탭으로 옮길 때** 적용되기 때문에, 여러 조건을 쌓은 뒤 한 번에 실행하면 돼요.

!!! tip "HTTP Host 값이 두 번씩 보이는 이유"
    `devportal.corp.example`과 `devportal.corp.example:8080`이 103개씩 똑같이 보여요. Arkime는 `Host:` 헤더에 포트가 붙어 있으면 **포트를 뗀 값과 붙인 값을 둘 다** 색인해요. CONNECT 요청(`docs.devtools.example:443`)과 TLS의 SNI(`docs.devtools.example`)도 이 필드에 함께 모여요. 숫자를 비교할 때 이 점을 기억해요.

## 6. 3단계: 이름 없는 주소와 두 센서 { #two-sensors }

먼저 이 주소가 DNS 응답에 나온 적이 있는지 보고, 몇 개의 세션이 이 주소를 Host로 썼는지 센서별로 나눠 봤어요.

**(직접 실행 결과)** `last=`는 세션의 마지막 패킷 시각, 그 뒤는 `rootId`와 `segmentCnt`예요.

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

- **`ip.dns == 198.51.100.61`은 0개**예요. 어떤 DNS 응답에도 이 주소가 없었어요. 사용자는 이름이 아니라 **주소를 직접** 받아 접속한 거예요.
- 150개 가운데 **경계 139개, 코어 11개**예요. 같은 요청인데 왜 이렇게 다를까요?

**프록시 때문이에요.** 이 PC는 프록시와 **연결 하나를 계속 열어 둔 채(keep-alive)** 요청을 여러 번 보냈어요. 코어 센서에는 그 긴 연결이 세션 하나로 보이지만, 프록시는 요청마다 바깥으로 **새 연결**을 맺었기 때문에 경계 센서에는 요청 수만큼 세션이 생겨요.

**그런데 코어의 긴 연결은 왜 9줄일까요?** Arkime는 끝나지 않은 TCP 세션도 일정 시간마다 기록을 써요(`config.ini`의 `tcpSaveTimeout`, 이 환경은 720초). 그래서 01:16:03부터 02:57:20까지 이어진 연결 하나가 **약 12분 간격의 조각(segment) 9개**로 나뉘었어요. 조각들은 시작 시각과 **`rootId`가 같고**, `segmentCnt`가 1부터 9까지 매겨져 있어요.

![코어 태그로 좁힌 세션 화면. 같은 출발 포트 49486의 세션이 시작 시각은 같고 종료 시각만 다른 여러 줄로 보인다](../../../assets/network-forensics/arkime-lab-segments-ko.png)

!!! tip "어느 쪽 센서를 볼까: 태그로 중복 걷어 내기"
    - 요청 하나하나를 **세션 하나로** 보고 싶으면 경계 쪽(`tags == edge`)이 편해요. 이번 사례에서 비컨 간격을 세기에 좋아요.
    - **누가(어느 내부 PC가)** 보냈는지는 코어 쪽(`tags == core`)에만 있어요. 경계에서는 출발지가 모두 프록시 `10.10.1.8`이에요. 프록시가 붙인 `X-Forwarded-For` 헤더로 짐작할 수는 있지만, 코어 세션이 더 직접적인 증거예요.
    - 두 센서를 함께 볼 때는 `tags != core`나 `tags != edge`를 붙여 **같은 교환을 두 번 세지 않게** 해요. 특히 바이트를 합산할 때 조심해요.

## 7. 4단계: 바디 매직과 내려받은 파일 { #bodymagic }

이제 실행 파일로 보이는 응답을 봐요.

**(직접 실행 결과)**

```text
# 2 sessions match: http.bodymagic == application/x-dosexec
01:14:07Z  10.10.6.34:51537      -> 10.10.1.8:3128       tcp,http    26493  ['case-2026-121', 'core']  ['f9a46e94100db17147533520f1a46efc']
01:14:07Z  10.10.1.8:53694       -> 198.51.100.61:80     http,tcp    26463  ['case-2026-121', 'edge']  ['f9a46e94100db17147533520f1a46efc']

$ tshark -r core-sensor01_20261201T0100Z.pcap -Y 'http.response_for.uri contains "vsc-ext"' -T fields -e ip.src -e ip.dst -e http.content_type
10.10.1.8	10.10.6.34	application/octet-stream
$ tshark -r edge-sensor01_20261201T0100Z.pcap -Y 'http.response_for.uri contains "vsc-ext"' -T fields -e ip.src -e ip.dst -e http.content_type
198.51.100.61	10.10.1.8	application/octet-stream
```

같은 내려받기가 두 센서에 한 번씩 보였어요(01:14:07). 그런데 패킷 속 **실제 응답 헤더는 `Content-Type: application/octet-stream`** 이에요. 그런데도 Arkime의 SPI에는 `application/x-dosexec`가 나와요.

**바디 매직은 서버가 말한 형식이 아니라, Arkime가 본문의 첫 바이트를 보고 판단한 형식**이에요(파일 시그니처 판정). 이 본문은 `MZ`로 시작하는 Windows PE 형식이라 `x-dosexec`가 된 거예요. 서버가 형식을 숨기거나 잘못 적어도 걸러 낼 수 있어서 아주 유용하지만, 보고서에 쓸 때는 **"서버가 보낸 형식"(`Content-Type` 헤더)과 "도구가 판단한 형식"(Body Magic)을 구분해서** 적어야 해요.

!!! warning "바디 매직은 응답 본문 기준이에요"
    이번 데이터에서 업로드 요청(`POST /tools/upload.php`)의 바디 매직은 `text/plain`이었는데, 이건 업로드된 파일이 아니라 **서버의 응답**(`<p>Saved: …</p>`)을 판정한 값이에요. 반대로 `text/x-php`는 **응답 본문**으로 PHP 소스가 나갔다는 뜻이에요(8단계에서 확인). 요청 본문 속 내용은 세션을 펼쳐 보거나 Hunt로 찾아야 해요.

세션을 펼친 뒤 **패킷 옵션 → 이미지 및 파일 표시**를 누르면 응답 본문 자리에 파일 링크가 생겨요. 받으면 `.pellet` 확장자가 붙는데, 실수로 열어 실행하는 일을 막으려는 장치예요. 같은 일을 API로 해 봤어요.

**(직접 실행 결과)**

```text
id=3@261201-tQq3dTIYhYpDkY4LIrzULrTf
$ curl -s --digest -u analyst1:lab410pw -o export/vsc-ext-helper.bin.pellet \
    'http://localhost:8005/api/session/arkime-lab/3@261201-tQq3dTIYhYpDkY4LIrzULrTf/body/file/1/vsc-ext-helper.bin.pellet'
$ md5sum export/vsc-ext-helper.bin.pellet; file export/vsc-ext-helper.bin.pellet
f9a46e94100db17147533520f1a46efc  export/vsc-ext-helper.bin.pellet
export/vsc-ext-helper.bin.pellet: PE32 executable (DLL) (console) Intel 80386, for MS Windows
```

**한 도구의 결과만 믿지 않아요.** 세션 pcap을 따로 내려받아 `tcpflow`로 본문을 꺼내고, 원본 캡처에서 tshark로도 꺼내 해시를 맞춰 봤어요.

**(직접 실행 결과)**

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

세 방법(Arkime의 `.pellet`, 내보낸 세션 pcap + tcpflow, 원본 pcap + tshark)의 MD5가 모두 `f9a46e94…`로 같아요. SPI의 `http.md5` 값과도 같아요. 서로 다른 경로로 같은 결과가 나왔으니 추출이 정확했다고 말할 근거가 생겨요. 특히 **원본 pcap에서 직접 꺼낸 결과**와 맞춰 보는 게 중요해요. Arkime가 사이에 끼지 않은 경로이기 때문이에요.

!!! warning "파일을 바깥 서비스에 올리기 전에"
    해시를 위협 정보 서비스에 **조회**하는 것과 파일을 통째로 **올리는** 것은 달라요. 표본을 올리면 공격자가 "들켰다"는 사실을 알아챌 수 있어요(운영 보안, OPSEC). 먼저 해시로 조회하고, 파일 분석은 내부 분석 환경이나 역분석 담당에게 넘기는 편이 안전해요. 이 실습의 파일은 PE 머리만 있고 코드가 없는 자리표시자라 실제 분석 대상은 아니에요.

## 8. 5단계: SPI 그래프로 시간 패턴 보기 { #spigraph }

글자로 된 수천 줄보다 **그래프**가 패턴을 더 빨리 보여 줄 때가 있어요. **SPI 그래프(SPI Graph)** 탭에 필드 이름 `http.user-agent`를 넣으면 값마다 시간에 따른 세션 수가 따로 그려져요.

![SPI 그래프에서 HTTP Useragent 값별 시간 그래프. Chrome은 두 시간 내내, IE11 값은 01:16부터 일정 간격, dirprobe는 01:38에 한 번 솟고, python-requests는 01:47부터 02:23 사이에만 보인다](../../../assets/network-forensics/arkime-lab-spigraph-ko.png)

**(직접 실행 결과)** 값별 세션 수, 처음·마지막 시각, 출발지를 API로 정리했어요.

```text
Mozilla/5.0 (Windows NT 10.... sessions=1535  01:00-02:59Z  src=21 hosts
Mozilla/5.0 (Windows NT 6.1... sessions=148   01:16-02:57Z  src=10.10.1.8,10.10.6.34
dirprobe/2.1                   sessions=58    01:38-01:38Z  src=10.10.6.34
python-requests/2.32.3         sessions=13    01:47-02:23Z  src=10.10.6.34
```

- **Chrome**은 사용자 PC 20대(경계 쪽에서는 프록시)에서 두 시간 내내 고르게 보여요. 평범한 업무 패턴이에요.
- **IE11** 값은 01:16부터 끝까지 **일정한 간격**으로 이어져요. 사람이 웹을 볼 때의 불규칙한 모양이 아니라 프로그램이 정해진 주기로 연락하는 모양이에요(비컨). 출발지가 `10.10.1.8`(프록시, 경계 쪽)과 `10.10.6.34`(코어 쪽) 둘뿐이에요.
- **dirprobe**는 01:38에 1분도 안 되는 사이에 58개가 몰렸어요.
- **python-requests**는 01:47–02:23에만 있어요.

세 값 모두 내부 출발지는 **`10.10.6.34` 한 대**예요. 이제 이 PC에 집중해요. 그래프에 마우스를 올리면 막대의 시각이 나오니, 이런 식으로 **관심 구간**을 정해 시간 선택기를 좁혀 가며 보면 돼요.

## 9. 6단계: 연결 그래프로 이 PC가 만난 곳 정리하기 { #connections }

검색식을 `ip.src == 10.10.6.34`로 바꾸고 **연결(Connections)** 탭을 열었어요. 출발지는 `Src IP`, 목적지는 `Dst IP:Dst Port`예요. 선의 굵기는 세션 수에 비례해요.

![연결 그래프. 10.10.6.34에서 프록시 3128, 포털 8080으로 굵은 선이 있고, 포털의 21, 22, 80, 443, 3306, 8443 포트로 가는 가는 선들이 보인다](../../../assets/network-forensics/arkime-lab-connections-ko.png)

**(직접 실행 결과)**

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

| 목적지 | 해석 |
| --- | --- |
| `10.10.1.8:3128` | 웹 프록시. 바이트가 가장 많아요(비컨, 내려받기, 외부 전송이 모두 여기를 지나요). |
| `10.10.1.85:8080` | 빌드 포털. 세션 72개로 가장 많아요(디렉터리 탐색 58, `python-requests` 13, 포트 확인 1). 개발자라면 쓸 수 있는 서버지만, 세션이 대부분 작아요. |
| `10.10.1.85:21`·`22`·`80`·`443`·`3306`·`8443` | 포트마다 **세션 1개, 바이트 54–108**이에요. 연결만 시도하고 데이터는 없는, **포트 확인**의 모양이에요. |
| `10.10.1.53:53`, `10.10.1.80:80` | 위키 이름 조회와 위키 열람. 평범해요. |

노드나 선에 마우스를 올리면 세션 수와 바이트가 나오고, 거기서 바로 검색식에 추가할 수 있어요. 그래프의 **쿼리 크기**(기본 100)는 그래프에 쓰는 세션 수의 상한이에요. 이 PC의 세션은 100개가 넘어서, 처음 기본값으로 API를 불렀을 때는 포털 세션이 60개로 **적게** 나왔어요. 쿼리 크기를 5,000으로 늘리고 다시 그린 결과가 위의 표예요. 크기를 늘리되 너무 크게 잡으면 화면이 느려진다는 점도 기억해요.

## 10. 7단계: 포트 확인과 디렉터리 탐색 { #probe }

포털로 가는 세션 중 8080이 아닌 것과, `dirprobe` 요청의 응답 코드를 봤어요.

**(직접 실행 결과)** 포트 확인 줄의 마지막 두 숫자는 `tcpflags.syn-ack`, `tcpflags.rst`예요.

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

- 01:37:43에 포트 7개(8080 포함)를 0.3초 안에 두드렸어요. **22만 SYN-ACK**으로 응답했고(8080은 위 목록에서 뺐어요), 21·80·443·8443은 **RST**(닫힘), **3306은 아무 응답이 없었어요**. 방화벽이 조용히 버렸을 가능성이 커요.
- 01:38:22–28의 디렉터리 탐색 58건 가운데 404가 49건, **403이 4건, 200이 5건**이에요. 탐색 도구 입장에서는 403·200이 "무언가 있다"는 신호예요. 그중 **`/tools/upload.php`(200)** 와 **`/uploads/`(403)** 가 바로 다음 단계와 이어져요.

## 11. 8단계: 업로드된 파일과 `?c=` 명령 { #webshell }

탐색 9분 뒤, 같은 PC가 이번에는 `python-requests`로 포털에 요청을 보내요.

**(직접 실행 결과)** 위는 업로드와 `text/x-php` 응답, 아래는 `?c=` 값을 base64로 풀어 시간순으로 놓은 거예요(시각, 응답 코드, 세션 바이트, 풀어 낸 명령).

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

- 01:47:31에 포털의 **업로드 양식**(`/tools/upload.php`)으로 `health-check.php`라는 파일을 올렸어요. 세션을 펼치면 multipart 본문에서 파일 이름과 내용을 볼 수 있어요.
- 01:48:30부터는 그 파일을 `?c=<base64>`로 불러요. 풀어 보면 `id`, `uname -a`, `cat /etc/passwd` 같은 **명령**이에요. 업로드된 파일이 명령을 받아 실행하는 **웹 셸** 역할을 했다고 볼 수 있어요.
- 응답은 평문이라 **명령의 결과가 그대로** 보여요. `www-data` 권한이었고, 01:53:18에는 DB 접속 정보가 든 `db.php`를 읽었어요. 이게 바로 SPI 뷰에서 본 **`text/x-php` 한 건**이에요.
- 마지막 두 줄: 02:23:00에 업로드한 파일 자신을 지우고, 02:23:32에 다시 불러 **404**를 확인했어요.

![cat /etc/passwd 명령을 보낸 세션을 펼친 화면. 출발지 쪽에 GET 요청과 base64 값이, 목적지 쪽에 passwd 파일 내용이 평문으로 보인다](../../../assets/network-forensics/arkime-lab-shell-ko.png)

화면 위쪽의 **Unbase64** 버튼으로 base64를 화면에서 바로 풀 수도 있고, 세션 상세의 HTTP 칸에는 쿼리 문자열의 키(`QS Keys: c`)도 SPI로 색인돼 있어요. 이 키로 `http.uri.key == c`처럼 검색하면 11개가 나왔어요(이 환경에서 확인).

!!! warning "검색 값에 `=`·`?`가 들어가면 따옴표로 감싸요"
    `?c=`가 들어간 URI를 찾으려고 처음에 따옴표 없이 썼다가 0개가 나왔어요.

    **(직접 실행 결과)**

    ```text
    # 0 sessions match: http.uri == *health-check.php?c=*
    # 11 sessions match: http.uri == "*health-check.php?c=*"
    # 0 sessions match: http.uri == *c=*
    # 11 sessions match: http.uri == "*c=*"
    ```

    6.9.3의 검색식 해석기는 따옴표 없는 값 속의 `=` 같은 문자를 값으로 받지 못했어요. **특수 문자가 든 값은 큰따옴표로 감싸는** 습관을 들이면 이런 "0건인데 사실은 있는" 실수를 줄일 수 있어요. 결과가 0이면 "없다"고 쓰기 전에 검색식부터 의심해요.

## 12. 9단계: 데이터베이스 쪽에서 뒷받침하기 { #database }

01:56:42의 명령은 `mysqldump`였어요. 명령은 포털 서버 **안에서** 실행됐으니, 실제로 DB에 접속했다면 코어 센서에 **포털 → DB(`10.10.1.86:3306`)** 세션이 남아 있어야 해요. 포털 앱은 원래 같은 계정(`portal_app`)으로 90초마다 DB에 접속하니, **계정 이름만으로는 구분이 안 돼요.** 크기를 봐야 해요.

**(직접 실행 결과)**

```text
# 81 sessions: mysql.user == portal_app  (10.10.1.85 -> 10.10.1.86:3306)
bytes: min=1334 median=1597 max=120102
outlier: 01:56:42Z  120102 bytes

$ python3 akhunt.py dump-check "SQL_NO_CACHE" "protocols == mysql"
name=dump-check status=finished search='SQL_NO_CACHE' searched=81/81 matched=1
# 1 sessions match: huntName == dump-check
01:56:42Z  10.10.1.85:64432      -> 10.10.1.86:3306      mysql,tcp  120102  ['portal_app']
```

- `mysql.user == portal_app` 세션 81개 가운데 80개는 1–2KB인데, **01:56:42에 시작한 한 개만 120,102바이트**예요. 명령 시각과 정확히 맞아요.
- Hunt로 MySQL 세션 81개의 원본 패킷에서 `SQL_NO_CACHE`(mysqldump가 보내는 질의에 들어가는 문자열)를 찾았더니 **그 한 세션만** 걸렸어요. 앱의 평소 질의와 다른, **덤프의 질의**였다는 뜻이에요.

**같은 계정, 다른 모양.** 정상 계정이 악용되면 계정 이름 검색으로는 찾기 어렵지만, 크기·시각·질의 내용은 달라져요. 그리고 웹 셸의 응답("done")만 보고 "덤프했다"고 쓰는 것보다, **다른 구간의 독립된 증거**(DB 세션)로 뒷받침하면 결론이 훨씬 단단해져요.

## 13. 10단계: 같은 파일을 해시로 따라가기 { #follow-file }

명령 기록에 따르면 덤프는 `b.tgz`로 압축돼 업로드 폴더에 `r.dat`라는 이름으로 복사됐어요. 02:00:55에 PC가 그 파일을 내려받았어요(서버는 **chunked** 전송으로 보냈어요). Arkime는 HTTP 본문의 MD5를 `http.md5`로 색인하니, **그 해시로 검색**해 봤어요.

**(직접 실행 결과)**

```text
# 3 sessions match: http.md5 == 0f94fdf15b5e1be498208ef77c6cb589
02:00:55Z  10.10.6.34:62987      -> 10.10.1.85:8080      tcp,http    44889  ['case-2026-121', 'core']  ['devportal.corp.example:8080/uploads/r.dat']
02:02:05Z  10.10.6.34:49338      -> 10.10.1.8:3128       tcp,http    44972  ['case-2026-121', 'core']  ['http://198.51.100.61/assets/c7113871/up.php']
02:02:05Z  10.10.1.8:63056       -> 198.51.100.61:80     http,tcp    44942  ['case-2026-121', 'edge']  ['198.51.100.61/assets/c7113871/up.php']
```

- 같은 본문 해시가 **세 세션**에 나와요. ① 포털에서 PC로 내려받기(코어), ② PC에서 프록시로 보낸 POST(코어), ③ 프록시에서 `198.51.100.61`로 나간 POST(경계).
- 즉 **포털 DB의 덤프가 PC를 거쳐 처음의 그 IP 주소로 나갔다**는 흐름이 한 번의 검색으로 이어져요. 파일 이름(`r.dat`, `up.php`)은 달라도 내용이 같다는 걸 해시가 보여 줘요.
- chunked로 온 본문도 Arkime가 조각을 이어 붙인 뒤 해시를 계산했기 때문에 POST 본문의 해시와 같게 나왔어요(이 환경에서 확인). 반대로 도구에 따라 chunked나 압축 처리 방식이 다르면 해시가 어긋날 수 있으니, 어긋날 때는 처리 방식부터 확인해요.

!!! info "압축 파일의 내용은?"
    PC와 프록시 사이는 평문 HTTP였으니 내보낸 세션 pcap에서 이 파일을 꺼내 풀어 볼 수 있어요. 이 실습의 덤프에는 가짜 계정 1,200개와 가짜 API 토큰 300개가 들어 있어요. 실제 사건이라면 **어떤 데이터가 나갔는지**(개인정보, 자격 증명, 토큰)가 신고·대응 범위를 정하는 핵심이 돼요. 토큰과 비밀번호는 바로 폐기·교체 대상이에요.

## 14. 타임라인 { #timeline }

지금까지 찾은 것을 시간순으로 놓아요. 시각은 UTC, 괄호 안은 KST예요.

| 시각 UTC (KST) | 사건 | 근거(검색식·필드) |
| --- | --- | --- |
| 01:14:07 (10:14) | `10.10.6.34`가 `http://198.51.100.61/d/vsc-ext-helper.bin` 내려받기. PE 실행 파일(MD5 `f9a46e94…`) | `http.bodymagic == application/x-dosexec`, `.pellet`·tcpflow·tshark 해시 일치 |
| 01:16:03 (10:16) – 02:57 | 같은 주소로 약 45초마다 작은 POST(IE11 User-Agent). 코어 연결 1개(조각 9), 경계 세션 137개 | `host.http == 198.51.100.61`, `rootId`, SPI 그래프 |
| 01:37:43 (10:37) | 포털 포트 확인 7개. 22·8080 열림, 3306 무응답 | `tcpflags.syn-ack`, `tcpflags.rst`, 연결 그래프 |
| 01:38:22 (10:38) | 디렉터리 탐색 58건(`dirprobe/2.1`). `/tools/upload.php` 200, `/uploads/` 403 | `http.user-agent`, `http.statuscode` |
| 01:47:31 (10:47) | 업로드 양식으로 `health-check.php` 올림 | `http.method == POST && http.uri == *upload.php` |
| 01:48:30 – 01:53:18 | `?c=` 명령: `id`, `uname -a`, `/etc/passwd`, 설정 폴더, `db.php` 읽기 | `http.uri == "*health-check.php?c=*"`, `text/x-php` |
| 01:56:42 (10:56) | `mysqldump` 명령. 포털 → DB 세션 120,102바이트 | `mysql.user`, `bytes`, Hunt `SQL_NO_CACHE` |
| 01:58:50 – 02:00:11 | 압축(`b.tgz`)하고 업로드 폴더에 `r.dat`로 복사 | 명령 응답(`ls -l`) |
| 02:00:55 (11:00) | PC가 `r.dat` 내려받기(chunked) | `http.md5 == 0f94fdf1…` |
| 02:02:05 (11:02) | 같은 파일을 `198.51.100.61`로 POST(코어·경계 모두) | `http.md5 == 0f94fdf1…` |
| 02:03:10 (11:03) | `r.dat` 삭제, 덤프 파일 `shred` | 명령 |
| 02:23:00 (11:23) | 업로드한 `health-check.php` 삭제, 02:23:32에 404 확인 | 명령, `http.statuscode` |

!!! tip "서버에서 지운 흔적과 네트워크 증거"
    `shred`는 파일 내용을 덮어써서 서버 디스크에서는 되살리기 어렵게 만들어요. 하지만 **이미 네트워크를 지나간 내용은 센서의 pcap에 남아요.** 이번 사례에서 덤프 파일은 서버에서 사라졌지만 그 사본은 pcap 안에 있어요. 거꾸로, 서버 로그가 사라졌을 때 패킷 증거가 타임라인의 뼈대가 되기도 해요.

## 15. 증거 정리와 내보내기 { #export }

분석에 쓴 세션을 사건 단위로 내보내고 해시를 남겨요. 검색식은 "이 PC와 그 외부 주소가 관련된 모든 세션 + 큰 DB 세션"으로 잡았어요.

**(직접 실행 결과)** 검색식은 `tags == case-2026-121 && (ip == 10.10.6.34 || ip == 198.51.100.61 || mysql.user == portal_app && bytes > 10000)`이에요.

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

- 4.10강에서 봤듯이 **내보낸 pcap은 다시 내보내면 해시가 달라질 수 있어요.** 그래서 내보낸 **그 파일**의 해시를 바로 기록하고, 검색식과 시간 범위, 사용자, 시각도 함께 적어요. 세션 목록 CSV(`rootId` 포함)를 같이 남기면 나중에 어떤 세션이 들어갔는지 되짚기 쉬워요.
- 이번 실습에서 pcap에는 코어와 경계의 패킷이 **둘 다** 들어 있어요. 분석할 때 같은 교환이 두 번 나온다는 점을 함께 적어 두세요.

!!! danger "지우기(Remove Data)는 증거를 없애는 기능이에요"
    Arkime의 세션 화면에는 고른 세션의 **pcap을 덮어쓰거나(scrub)**, **SPI 기록을 지우는** 기능이 있어요. 범위는 펼친 항목, 화면에 보이는 항목, 검색식에 맞는 항목 전체 중에서 고르고, 긴 세션의 다른 조각(segment)까지 함께 지울지도 정해요. 실수로 "검색식에 맞는 항목 전체"를 고르면 사건 증거가 통째로 사라질 수 있어요.

    - 이 기능은 사용자에게 **`--remove` 권한**이 있어야 써요(`arkime_add_user.sh --help`에서 확인). 이번 실습의 조사 계정 `analyst1`에는 주지 않았어요.
    - 지워야 할 정당한 이유(예: 법적 삭제 요청, 잘못 적재한 데이터)가 있어도, **먼저 내보내고 해시를 남긴 뒤**, 누가·언제·왜 지웠는지 기록해요.

## 16. 해석과 한계 { #in-practice }

- **SPI로 넓게, 패킷으로 깊게.** 이번 조사는 SPI 뷰의 값 몇 개(IP 주소 Host, 오래된 User-Agent, 바디 매직)에서 시작해, SPI 그래프와 연결 그래프로 한 PC에 모였고, 세션을 펼쳐 명령과 응답을 읽었어요.
- **두 센서는 서로를 보완해요.** 경계 센서만 있었다면 출발지가 모두 프록시라 PC를 특정하기 어려웠고, 코어 센서만 있었다면 프록시 바깥으로 정말 나갔는지 직접 보지 못했을 거예요. 대신 **같은 교환이 두 번** 보이니 태그로 나눠 세야 해요.
- **알 수 없는 것도 적어요.** 45초마다 오간 POST 본문은 base64로 감싼 임의의 바이트라 내용을 해석할 수 없었어요. 외부 주소의 정체와 내려받은 파일의 기능도 이 데이터만으로는 몰라요. "PC가 외부 서버와 주기적으로 통신했다"까지가 패킷이 말해 주는 범위예요.
- **처음 침입 경로는 이 데이터 밖에 있어요.** PC가 왜 01:14에 그 주소에 접속했는지(메일, 메신저, 다른 웹 페이지)는 01:00 이전 기록이나 메일·프록시 로그, PC 자체를 봐야 해요.
- **후속 조치가 바로 나와요.** 포털 업로드 기능 점검, `portal_app` 비밀번호와 덤프된 API 토큰 교체, `10.10.6.34` 격리와 PC 조사, `198.51.100.61` 차단과 다른 PC의 접속 여부 확인(`ip == 198.51.100.61` 전체 기간 검색)이에요.

## 17. 정리 { #summary }

- 여러 센서의 pcap은 **해시 → 센서별 위치 태그**를 붙여 적재해요. 태그가 있어야 같은 교환을 두 번 세지 않고, 어느 쪽 증거인지 말할 수 있어요.
- **SPI 뷰**의 프로토콜 수는 층마다 겹쳐 세서, 4계층(`tcp`+`udp`+`icmp`)만 세션 수와 같아요. 필드 값 목록은 "설명이 안 되는 값"을 찾는 가장 빠른 출발점이에요.
- 프록시를 거치면 **코어 쪽은 긴 연결 하나, 경계 쪽은 요청마다 세션**이 돼요. 긴 연결은 `tcpSaveTimeout`마다 **조각(segment)** 으로 기록되고 `rootId`로 묶여요.
- **바디 매직**은 Arkime가 본문 시그니처로 판단한 응답 형식이에요. `Content-Type` 헤더와 다를 수 있고, 요청 본문은 판정하지 않아요. 꺼낸 파일은 **다른 도구, 특히 원본 pcap에서 직접 꺼낸 결과와 해시로** 맞춰 봐요.
- **SPI 그래프**는 값별 시간 패턴(비컨의 일정한 간격, 도구의 짧은 폭발)을, **연결** 그래프는 한 호스트가 만난 곳(포트 확인의 가는 선들)을 보여 줘요.
- 특수 문자가 든 검색 값은 **따옴표로** 감싸요. 0건이 나오면 검색식부터 의심해요.
- 정상 계정의 악용은 **크기·시각·내용**으로 구분하고, **`http.md5`** 로 같은 파일이 이름을 바꿔 가며 움직인 경로를 따라가요.
- 내보낸 파일의 해시와 검색식을 바로 기록하고, **Remove Data**는 권한을 나누고 기록을 남긴 뒤에만 써요.

## 복습 문제 { #review }

**문제 1. (SPI 뷰의 숫자)** SPI 뷰에서 `tcp` 2,299, `http` 1,754, `tls` 912, `udp` 428, `dns` 428, `icmp` 480, `mysql` 81, `ssh` 1이 나왔어요. 세션 화면의 전체 수는 몇이어야 하고, 왜 그런가요?

??? success "정답과 해설"
    **3,207**이에요. 세션마다 4계층 프로토콜은 하나뿐이라 `tcp`+`udp`+`icmp` = 2,299+428+480 = 3,207이 세션 수와 같아요. `http`·`tls`·`dns`·`mysql`·`ssh`는 같은 세션에 겹쳐 붙는 상위 계층이라, 모두 더하면(6,383) 세션 수보다 커져요.

**문제 2. (두 센서)** `host.http == 198.51.100.61`이 150개인데, 코어는 11개, 경계는 139개예요. 차이가 나는 이유 두 가지를 설명하고, "내부의 어느 PC가 보냈는가"를 말하려면 어느 쪽을 봐야 하나요?

??? success "정답과 해설"
    ① PC는 프록시와 **연결 하나를 계속 열어 두고(keep-alive)** 요청을 여러 번 보냈지만, 프록시는 요청마다 바깥으로 **새 연결**을 맺었어요. 그래서 경계에는 요청 수만큼 세션이 생겨요. ② 코어의 긴 연결은 Arkime가 `tcpSaveTimeout`(720초)마다 기록을 써서 **조각 9개**로 나뉘었어요(같은 `rootId`). 경계 쪽 출발지는 모두 프록시 `10.10.1.8`이라, 내부 PC는 **코어 쪽**(`tags == core`) 세션에서 확인해요.

**문제 3. (바디 매직)** 응답 헤더는 `Content-Type: application/octet-stream`인데 SPI의 `http.bodymagic`은 `application/x-dosexec`예요. 둘 중 무엇이 맞나요? 보고서에는 어떻게 적어야 할까요?

??? success "정답과 해설"
    둘 다 "맞는" 정보지만 출처가 달라요. `Content-Type`은 **서버가 주장한 형식**이고, 바디 매직은 **Arkime가 본문 첫 바이트(`MZ`)를 보고 판단한 형식**이에요. 보고서에는 "서버는 octet-stream으로 보냈고, 본문은 Windows PE 시그니처로 시작한다(Arkime 바디 매직, `file` 명령 결과 일치)"처럼 둘을 구분해 적어요. 그리고 꺼낸 파일의 해시를 다른 도구(tcpflow, tshark)로 교차 확인한 사실도 함께 적어요.

**문제 4. (같은 계정)** 포털 앱은 평소에도 `portal_app` 계정으로 DB에 접속해요. 웹 셸의 `mysqldump` 명령이 실제로 DB 덤프로 이어졌다고 말하려면 어떤 근거를 어떻게 모으나요?

??? success "정답과 해설"
    계정 이름은 같으니 **모양**을 봐요. `mysql.user == portal_app` 세션 중 명령 시각(01:56:42)에 시작했고 크기가 평소(중앙값 1,597바이트)의 수십 배인 **120,102바이트** 세션을 찾고, Hunt로 원본 패킷에서 mysqldump 질의의 문자열(`SQL_NO_CACHE`)을 찾아 **그 세션에만** 있다는 걸 확인해요. 웹 셸 응답("done")과 독립된 DB 구간의 증거가 서로 맞으면 결론이 단단해져요.

**문제 5. (파일 따라가기와 증거 관리)** 포털에서 내려받은 `r.dat`와 외부로 보낸 `up.php` 요청 본문이 같은 파일이라는 걸 어떻게 보였나요? 그리고 사건 세션을 내보낸 뒤 반드시 남겨야 할 기록은 무엇인가요?

??? success "정답과 해설"
    Arkime가 색인한 HTTP 본문 해시로 **`http.md5 == 0f94fdf1…`** 을 검색해 세 세션(포털 → PC 내려받기, PC → 프록시 POST, 프록시 → 외부 POST)이 같은 본문을 가졌다는 걸 보였어요. 이름이 달라도 내용이 같다는 증거예요. 내보낸 뒤에는 **내보낸 그 파일의 해시**(다시 내보내면 달라질 수 있음), 검색식, 시간 범위, 사용한 계정과 시각, 세션 목록(CSV, `rootId` 포함)을 기록해요. 데이터를 지워야 한다면 이 기록을 남긴 뒤, `--remove` 권한이 있는 사람이 이유와 함께 처리해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Arkime 6.9.3, OpenSearch 3.3.2, 파이썬 3.13, scapy 2.8.0, tshark·capinfos 4.2.2, tcpflow 1.6.1, Playwright(화면 캡처). 실행 결과는 2026-12-13 밤(KST)에 얻었습니다.
- Arkime 공식 문서: [FAQ](https://arkime.com/faq), [설정 항목(`tcpSaveTimeout` 등)](https://arkime.com/settings), [Arkime 6 릴리스 노트](https://arkime.com/release-v6).
- 이 시리즈의 [4.10강](arkime.md)(Arkime 구조·적재·검색 문법·Hunt), [4.8강](cli-tools.md)(tcpflow 등 명령줄 도구), [4.9강](cli-intrusion-lab.md)(명령줄 침입 분석), [2.8강](../part-2/zeek.md)(Zeek), [3.5강](../part-3/lab-lateral-movement.md)(플로 기록으로 내부 이동 찾기), [1.11강](../part-1/network-evidence-acquisition.md)(증거 수집과 해시).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 실행 결과와 화면은 이 환경에서 직접 얻었습니다. 사례와 이름, 주소는 가상이며, 캡처 속 파일은 동작하는 코드가 없는 자리표시자입니다.
