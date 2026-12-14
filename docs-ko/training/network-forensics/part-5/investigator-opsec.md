---
title: "5.10강 — 조사자의 OPSEC: 공격자가 볼 수 있는 조사 흔적, 너무 이른 차단"
tags:
  - training
  - network-forensics
  - opsec
  - incident-response
---

# 5.10강 — 조사자의 OPSEC: 공격자가 볼 수 있는 조사 흔적, 너무 이른 차단 { #investigator-opsec }

!!! abstract "이번 회차의 범위"
    - 네트워크 조사가 디스크·메모리 조사와 다른 점: **살아 있는 환경**&#8203;에서 하는 수집과, 조사 자체가 **공격자에게 신호**&#8203;가 되는 위험
    - 실습: 공격자가 운영하는 DNS·웹 서버에 **우리의 조사 행동이 어떻게 남는지** 직접 확인하기(직접 실행)
    - OSINT와 추적 기술, 감염된 사내 통신, 조사 장비가 스스로 내는 트래픽
    - **너무 이른 차단**&#8203;이 부르는 공격자의 대응
    - 위험을 줄이는 방법: 제3자 서비스, 별도 회선, 조사용 브라우저, "포렌식 워크스테이션으로 인터넷 조사 금지"
    - 우리가 만든 위협 정보의 가치와 보호: 고통의 피라미드

!!! note "실습 환경과 표기"
    공격자의 권한 있는 DNS 서버와 웹 서버, 웹 캐시 서비스, 회사 DNS 리졸버, 이동통신사 리졸버, 조사자 PC 두 대를 한 컴퓨터 안의 **네트워크 네임스페이스**&#8203;로 꾸몄어요. 모든 주소와 이름은 문서용 범위이고, 공격자 서버도 실습용으로 만든 파이썬 프로그램이에요. 브라우저는 Chromium 158(Playwright 헤드리스), DNS 조회는 dig, 캡처는 tcpdump, 분석은 tshark 4.2.2로 했어요. **(직접 실행 결과)**&#8203;는 2026-12-14 오후(KST)에 얻었어요. **(예시 출력)**&#8203;은 설명을 위해 꾸민 것이고, 실행 결과가 아니에요. 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황: 경보가 울리자마자 하고 싶은 일들 { #situation }

**(가상 사례)** 사용자 PC가 `www.update-cdn.example`(203.0.113.80)과 통신한다는 경보가 떴어요. 팀원들이 곧바로 이런 일을 하려고 해요.

- 사무실 PC에서 그 도메인을 `nslookup`하고, 브라우저로 사이트를 열어 본다.
- 지난주 화요일에만 쓰인 것으로 보이는 이상한 하위 도메인(`x7kq2a.update-cdn.example`)도 조회해 본다.
- 회사 메일로 "C2 서버 찾았습니다, IP 막겠습니다"라고 전 직원 관리자 그룹에 알린다.
- 방화벽에서 203.0.113.80을 바로 막는다.

모두 자연스러운 행동이지만, 이번 회차에서 보듯 **하나하나가 공격자에게 신호**&#8203;가 될 수 있어요.

## 2. 네트워크 조사는 무엇이 다른가 { #why-different }

디스크·메모리 포렌식은 어느 시점의 **스냅숏**&#8203;을 확보한 뒤 오프라인에서 반복 분석하는 방식이 잘 자리 잡았어요. 네트워크 조사는 두 가지가 달라요.

1. **조사 행동 자체가 사건을 일으켜요.** DNS 조회 하나, 경계 방화벽 차단 하나가 공격자에게 "들켰다"는 신호가 돼요. 공격자가 프록시 서버를 장악했다면 우리의 웹 조사를 모두 볼 수 있어요. 악성코드와 관련된 URL을 여는 것만으로 새로운 악성 파일을 들여올 수도 있어요.
2. **수집을 살아 있는 상태에서 해요.** 스위치, 라우터, 방화벽은 오래 멈출 수 없고, 디스크의 스냅숏이나 복원 지점 같은 기능이 펌웨어에 없는 경우가 많아요. 사람이 운영 중인 장비를 직접 만져야 해요.

그래서 조사의 결과가 훼손되지 않도록, 그리고 공격자가 눈치채지 않도록 **작전 보안(OPSEC)**&#8203;을 수집 단계부터 챙겨야 해요. OPSEC이 없으면 조사가 그 자리에서 멈출 수도 있어요.

## 3. 이상과 현실 { #ideal-vs-reality }

이상적으로는 센서가 **단방향·읽기 전용 탭**&#8203;으로만 네트워크에 붙고, 분석은 **인터넷과 완전히 분리된 공간**&#8203;에서 해요. 그러면 공격자가 조사 사실을 알 길이 거의 없어요.

하지만 현실은 달라요.

- DNS 전체나 WHOIS 같은 데이터를 오프라인에 **최신 상태로 복제할 수는 없어요.**
- **범위 산정**&#8203;은 본질적으로 반복적이고 동적이라, 환경과 인터넷에 계속 접근해야 해요. 어떤 HTTP 통신이 광고 회사의 추적 쿠키인지 공격자의 피싱인지 확인하려면 결국 밖을 봐야 해요.

그러니 "전혀 접속하지 않는다"가 아니라, **무엇이 정말 온라인이 필요하고, 무엇이 단지 편할 뿐이며, 무엇이 오프라인에서도 똑같이 되는지** 나누고, 온라인이 필요한 일의 위험을 줄이는 쪽으로 가요.

## 4. 실습: 공격자 서버에는 무엇이 남나 { #lab }

### 4.1 실습 구성 { #lab-setup }

| 역할 | 주소 | 설명 |
| --- | --- | --- |
| 공격자 DNS·웹 | 203.0.113.53, 203.0.113.80 | `update-cdn.example` 영역의 권한 있는 DNS, 웹 서버. 받은 질의와 요청을 모두 기록 |
| 회사 DNS 리졸버 | 198.51.100.53 | 회사 PC와 SIEM이 쓰는 리졸버(공인 출구 주소) |
| SIEM 보강 서버 | 198.51.100.70 | 경보에 나온 IP를 자동으로 역방향 조회 |
| 조사자 PC(사내) | 198.51.100.200 | 회사 출구 주소로 나가는 일반 업무 PC, 한국어·서울 시간 |
| 조사자 노트북(LTE) | 198.18.7.20 | 이동통신 핫스폿, 조사용 브라우저(영어·UTC), 통신사 리졸버 198.18.0.53 |
| 웹 캐시 서비스 | 192.0.2.10 | 공격자 페이지의 저장본을 보여 주는 서비스 |

공격자 웹 페이지에는 그림 하나와, 방문자 브라우저의 **시간대·언어·화면 크기·플랫폼**&#8203;을 보고하는 짧은 스크립트가 있어요. 흔한 추적 기법이에요.

??? example "up510.sh — 네임스페이스로 실습 네트워크 만들기"
    ```sh
    #!/bin/bash
    # Lab network for lesson 5.10: one bridge, five namespaces, on-link default routes.
    set -e
    ip link del br510 2>/dev/null || true
    for n in atk cache corp siem inv hot carrier; do ip netns del $n 2>/dev/null || true; done
    ip link add br510 type bridge && ip link set br510 up
    iptables -I DOCKER-USER -i br510 -o br510 -j ACCEPT 2>/dev/null || true
    iptables -I FORWARD -i br510 -o br510 -j ACCEPT
    i=0
    add() { # ns addr...
      local n=$1; shift; i=$((i+1))
      ip netns add $n; ip link add v$i type veth peer name e$i; ip link set v$i master br510 up
      ip link set e$i netns $n; ip -n $n link set lo up; ip -n $n link set e$i up
      for a in "$@"; do ip -n $n addr add $a/32 dev e$i; done
      ip -n $n route add default dev e$i src $1
      mkdir -p /etc/netns/$n
    }
    add atk 203.0.113.53 203.0.113.80        # attacker: authoritative DNS + web server
    add cache 192.0.2.10                     # web cache / archive service
    add corp 198.51.100.53                   # company resolver (public egress)
    add siem 198.51.100.70                   # company SIEM enrichment host
    add inv 198.51.100.200                   # investigator PC inside the company (NAT egress)
    add hot 198.18.7.20                      # investigator laptop on an LTE hotspot
    add carrier 198.18.0.53                  # mobile carrier resolver
    echo "nameserver 198.51.100.53" > /etc/netns/inv/resolv.conf
    echo "nameserver 198.51.100.53" > /etc/netns/siem/resolv.conf
    echo "nameserver 198.18.0.53"   > /etc/netns/hot/resolv.conf
    printf '127.0.0.1 localhost\n192.0.2.10 webcache.example\n' > /etc/netns/hot/hosts
    printf '127.0.0.1 localhost\n' > /etc/netns/inv/hosts
    ```

??? example "atkdns510.py, atkweb510.py — 기록하는 공격자 서버"
    ```python
    """'Attacker-controlled' authoritative DNS server for the lab zone update-cdn.example.
    Answers A queries for any name in the zone and PTR for 203.0.113.80, and logs every query
    (time, source IP, query name, type) the way an attacker would see them."""
    import socket, struct, sys, datetime
    LOG = open(sys.argv[2], 'a', buffering=1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
    def name(b, o):
        parts = []
        while b[o]: parts.append(b[o + 1:o + 1 + b[o]].decode()); o += 1 + b[o]
        return '.'.join(parts), o + 1
    while True:
        q, (ip, port) = s.recvfrom(512)
        qid, = struct.unpack('!H', q[:2]); qn, o = name(q, 12); qt, = struct.unpack('!H', q[o:o + 2])
        ts = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime('%H:%M:%S')
        LOG.write(f'{ts} query from {ip}:{port} {qn} {dict([(1, "A"), (12, "PTR"), (28, "AAAA")]).get(qt, qt)}\n')
        ans = b''
        if qt == 1 and qn.endswith('update-cdn.example'):
            ans = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4) + bytes([203, 0, 113, 80])
        elif qt == 12 and qn == '80.113.0.203.in-addr.arpa':
            ptr = b'\x03www\x0aupdate-cdn\x07example\x00'
            ans = b'\xc0\x0c' + struct.pack('!HHIH', 12, 1, 300, len(ptr)) + ptr
        rc = 0 if ans or qn.endswith(('update-cdn.example', 'in-addr.arpa')) else 5
        hdr = struct.pack('!HHHHHH', qid, 0x8400 | rc, 1, 1 if ans else 0, 0, 0)
        s.sendto(hdr + q[12:o + 4] + ans, (ip, port))
    ```

    ```python
    """'Attacker-controlled' web server: logs what each visitor reveals (IP, User-Agent, Referer,
    Accept-Language, and what the page's JavaScript reports back)."""
    import http.server, sys, datetime, urllib.parse
    LOG = open(sys.argv[2], 'a', buffering=1)
    PAGE = b'''<!DOCTYPE html><html><head><title>Update CDN</title></head><body>
    <h1>Service status</h1><img src="/logo.png" alt="logo">
    <script>
    new Image().src = '/c?tz=' + encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone)
      + '&lang=' + encodeURIComponent(navigator.languages.join(','))
      + '&scr=' + screen.width + 'x' + screen.height + '&plat=' + encodeURIComponent(navigator.platform);
    </script></body></html>'''
    PNG = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010806000000'
                        '1f15c4890000000d49444154789c6360000000000500010d0a2db40000000049454e44ae426082')
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            ts = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime('%H:%M:%S')
            LOG.write(f'{ts} {self.client_address[0]} GET {urllib.parse.unquote(self.path)} | UA={self.headers.get("User-Agent")} '
                      f'| Referer={self.headers.get("Referer", "-")} | Lang={self.headers.get("Accept-Language", "-")}\n')
            body, ct = (PNG, 'image/png') if self.path == '/logo.png' else (PAGE, 'text/html') if self.path == '/' else (b'', 'text/plain')
            self.send_response(200); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(body)))
            self.end_headers(); self.wfile.write(body)
    class S(http.server.ThreadingHTTPServer):
        def server_bind(self):  # skip the reverse DNS lookup http.server does at start-up
            import socketserver; socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    S((sys.argv[1], 80), H).serve_forever()
    ```

??? example "fwd510.py, cache510.py, browse510.js — 리졸버, 캐시 서비스, 브라우저"
    ```python
    """Minimal recursive-resolver stand-in: forwards every query to the zone's authoritative
    server from its own address and relays the answer (so the attacker sees the resolver's IP)."""
    import socket, sys
    lis = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lis.bind((sys.argv[1], 53))
    up = (sys.argv[2], 53)
    while True:
        q, cli = lis.recvfrom(512)
        o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.bind((sys.argv[1], 0)); o.settimeout(2)
        try:
            o.sendto(q, up); a, _ = o.recvfrom(512); lis.sendto(a, cli)
        except OSError: pass
        o.close()
    ```

    ```python
    """A 'web cache / archive' service that serves a stored copy of the attacker page.
    Scripts are stripped, but the image still points at the original server."""
    import http.server, sys
    COPY = b'''<!DOCTYPE html><html><head><title>Cached: Update CDN</title></head><body>
    <p>This is a cached copy of http://www.update-cdn.example/ taken 2026-12-01.</p>
    <h1>Service status</h1><img src="http://www.update-cdn.example/logo.png" alt="logo">
    </body></html>'''
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(COPY)))
            self.end_headers(); self.wfile.write(COPY)
    class S(http.server.ThreadingHTTPServer):
        def server_bind(self):  # skip the reverse DNS lookup http.server does at start-up
            import socketserver; socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    S((sys.argv[1], 80), H).serve_forever()
    ```

    ```javascript
    // Open a URL in headless Chromium with a given locale and time zone: node browse510.js URL LOCALE TZ
    const { chromium } = require('playwright');
    (async () => {
      const [url, locale, tz] = process.argv.slice(2);
      const b = await chromium.launch();
      const ctx = await b.newContext({ locale, timezoneId: tz });
      const p = await ctx.newPage();
      await p.goto(url, { waitUntil: 'networkidle' });
      await b.close();
    })();
    ```

??? example "lab510.sh — 조사 행동 다섯 가지를 차례로 실행"
    ```sh
    #!/bin/bash
    # Lesson 5.10 lab: what the attacker's own servers see when we investigate. Run ./up510.sh first.
    cd /tmp/p5/510
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    rm -f logs/*.log lab510.pcap
    tcpdump -i br510 -w lab510.pcap -U 'not arp' 2>/dev/null & TD=$!
    ip netns exec atk python3 scripts/atkdns510.py 203.0.113.53 logs/atk-dns.log & P1=$!
    ip netns exec atk python3 scripts/atkweb510.py 203.0.113.80 logs/atk-web.log & P2=$!
    ip netns exec cache python3 scripts/cache510.py 192.0.2.10 & P3=$!
    ip netns exec corp python3 scripts/fwd510.py 198.51.100.53 203.0.113.53 & P4=$!
    ip netns exec carrier python3 scripts/fwd510.py 198.18.0.53 203.0.113.53 & P5=$!
    sleep 2
    # 1. SIEM enrichment: automatic reverse lookup of an IP seen in an alert
    ip netns exec siem dig +short -x 203.0.113.80 @198.51.100.53
    sleep 3
    # 2. Investigator at a company PC checks a DGA-style name that was only used last Tuesday
    ip netns exec inv dig +short x7kq2a.update-cdn.example @198.51.100.53
    sleep 3
    # 3. Investigator opens the C2 site in the normal company browser (Korean locale, Seoul time)
    ip netns exec inv node scripts/browse510.js http://www.update-cdn.example/ ko-KR Asia/Seoul
    sleep 3
    # 4. Investigator on an LTE hotspot, research browser set to en-US and UTC
    ip netns exec hot node scripts/browse510.js http://www.update-cdn.example/ en-US UTC
    sleep 3
    # 5. Same hotspot, but looking at a cached copy instead of the live site
    ip netns exec hot node scripts/browse510.js http://webcache.example/cache?u=www.update-cdn.example en-US UTC
    sleep 2
    kill $P1 $P2 $P3 $P4 $P5; sleep 1; kill $TD; wait 2>/dev/null
    ```

### 4.2 DNS 조회가 남기는 것 { #lab-dns }

공격자의 권한 있는 DNS 서버 기록이에요.

**(직접 실행 결과)**

```text
$ cat logs/atk-dns.log
15:03:44 query from 198.51.100.53:40248 80.113.0.203.in-addr.arpa PTR
15:03:47 query from 198.51.100.53:34098 x7kq2a.update-cdn.example A
15:03:51 query from 198.51.100.53:34989 www.update-cdn.example A
15:03:54 query from 198.18.0.53:55667 www.update-cdn.example A
15:03:58 query from 198.18.0.53:41391 www.update-cdn.example A
```

- **15:03:44 역방향 조회(PTR)**: 사람이 한 게 아니라 SIEM이 경보의 IP를 **자동으로** 역방향 조회한 거예요. 공격자는 "203.0.113.80을 누군가 살펴본다"는 걸 알게 돼요. 모든 IP를 실시간 역방향 조회하는 센서·SIEM 설정은 트래픽도 많이 만들고, **우리 방어 수준을 공격자에게 알려 줘요.**
- **15:03:47 `x7kq2a.update-cdn.example`**: 지난주 화요일에만 쓰인 이름이에요. 악성코드가 날짜에 따라 이름을 만드는 **도메인 생성 알고리즘(DGA, 2.7강)**&#8203;을 쓴다면, 이 질의는 공격자에게 "**그 세대의 악성코드가 분석되고 있다**"고 알려 줘요. 공격자는 대응하거나, 적어도 조사보다 얼마나 앞서 있는지 가늠할 수 있어요.
- 질의의 출발지는 조사자 PC가 아니라 **리졸버**(198.51.100.53, 198.18.0.53)예요. 하지만 회사 리졸버의 주소는 곧 **회사**&#8203;예요. 감염 PC들도 같은 리졸버를 쓰니, 공격자는 "피해 조직이 지금 이 이름을 다시 찾는다"는 걸 알 수 있어요. 통신사 리졸버로 바꾸면 조직은 가려지지만, **누군가 찾아본다는 사실**&#8203;은 여전히 보여요.

### 4.3 웹 방문이 남기는 것 { #lab-web }

공격자 웹 서버 기록이에요(User-Agent는 따로 셌어요).

**(직접 실행 결과)**

```text
$ sed -E 's/ [|] UA=[^|]*//' logs/atk-web.log
15:03:51 198.51.100.200 GET /| Referer=- | Lang=ko-KR
15:03:51 198.51.100.200 GET /logo.png| Referer=http://www.update-cdn.example/ | Lang=ko-KR
15:03:51 198.51.100.200 GET /c?tz=Asia/Seoul&lang=ko-KR&scr=1280x720&plat=Linux x86_64| Referer=http://www.update-cdn.example/ | Lang=ko-KR
15:03:54 198.18.7.20 GET /| Referer=- | Lang=en-US
15:03:54 198.18.7.20 GET /logo.png| Referer=http://www.update-cdn.example/ | Lang=en-US
15:03:54 198.18.7.20 GET /c?tz=UTC&lang=en-US&scr=1280x720&plat=Linux x86_64| Referer=http://www.update-cdn.example/ | Lang=en-US
15:03:58 198.18.7.20 GET /logo.png| Referer=http://webcache.example/ | Lang=en-US
$ awk -F' [|] ' '{print $2}' logs/atk-web.log | sort | uniq -c
      7 UA=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.8127.88 Safari/537.36
```

- **15:03:51, 회사 PC**: 회사 출구 IP, `Accept-Language: ko-KR`, 그리고 스크립트가 보고한 **시간대 `Asia/Seoul`**, 화면 크기, 플랫폼이 남았어요. 피해 조직의 IP 대역에서, 피해 조직의 언어와 시간대로, 감염 직후 이 페이지를 연 사람이 누구일지는 뻔해요.
- **15:03:54, LTE 핫스폿 + 조사용 브라우저(영어·UTC)**: IP, 언어, 시간대가 회사와 이어지지 않아요. 훨씬 나아요. 하지만 이 도메인이 **한 피해 조직만을 위해 만든 것**(일회용 도메인)이라면, 방문자가 있다는 사실 자체가 "그 조직이 조사 중"이라는 뜻이에요. 공격자의 수준에 따라 어떤 조사 방법이 괜찮은지 판단이 달라져요.
- User-Agent는 일곱 번 모두 같은 헤드리스 Chromium이었어요. 실제로는 조사용 브라우저의 User-Agent 같은 특징도 일관되게 남아, **여러 방문을 하나로 묶는 단서**&#8203;가 될 수 있어요.

### 4.4 캐시·보관 사이트로 보면 안전할까 { #lab-cache }

마지막 줄(15:03:58)은 조사자가 공격자 사이트가 아닌 **웹 캐시 서비스의 저장본**&#8203;을 연 결과예요. 저장본은 스크립트를 뺐지만 **그림은 원래 서버를 가리켜**, 브라우저가 공격자 서버에서 `/logo.png`를 직접 받아 왔어요. 공격자는 방문자 IP와 함께 `Referer: http://webcache.example/`, 즉 **누군가 캐시 서비스로 우리 페이지를 보고 있다**는 것까지 알게 됐어요. (Chromium의 기본 리퍼러 정책 때문에 다른 사이트로는 경로 없이 출처만 보냈어요.)

캐시나 인터넷 보관소는 거리를 벌려 주지만, 쓰기 전에 **원래 서버로 무엇이 새는지** 확인해야 해요. 예를 들어 보관소에 "지금 이 페이지를 저장해 달라"고 요청하면, 보관소가 원래 서버에 접속해요. 공격자 입장에서는 갑자기 보관소의 수집기가 찾아온 셈이에요.

### 4.5 우리 쪽 기록에도 남는다 { #lab-own-logs }

같은 행동이 **회사 쪽 센서**&#8203;에는 이렇게 남아요.

**(직접 실행 결과)**

```text
$ tshark -r lab510.pcap -t ad -Y 'dns.flags.response == 0 && ip.src == 198.51.100.0/24 && ip.dst == 198.51.100.53' -T fields -e _ws.col.Time -e ip.src -e ip.dst -e dns.qry.name | cut -c12-
15:03:44.693664	198.51.100.70	198.51.100.53	80.113.0.203.in-addr.arpa
15:03:47.720024	198.51.100.200	198.51.100.53	x7kq2a.update-cdn.example
15:03:51.008401	198.51.100.200	198.51.100.53	www.update-cdn.example
```

**(직접 실행 결과)**

```text
$ tshark -r lab510.pcap -t ad -Y 'http.request && ip.src == 198.51.100.0/24' -T fields -e _ws.col.Time -e ip.src -e http.host -e http.request.uri -e http.referer | cut -c12-
15:03:51.009655	198.51.100.200	www.update-cdn.example	/	
15:03:51.015955	198.51.100.200	www.update-cdn.example	/logo.png	http://www.update-cdn.example/
15:03:51.027416	198.51.100.200	www.update-cdn.example	/c?tz=Asia%2FSeoul&lang=ko-KR&scr=1280x720&plat=Linux%20x86_64	http://www.update-cdn.example/
```

조사자 PC의 DNS 질의와 웹 요청이 회사 DNS 로그·프록시 로그에 **감염 PC들의 기록과 똑같은 모양**&#8203;으로 섞였어요. 몇 주 뒤 다른 분석가가 "C2 이름을 조회한 PC"를 찾으면 198.51.100.200도 나와요. 감염이 퍼졌다고 오해할 수도 있죠. 조사 중에 한 온라인 행동은 **시각, 장비, 주소와 함께 사건 기록에 남겨** 나중에 걸러 낼 수 있게 해요.

## 5. OSINT와 추적 { #osint }

공개 정보 조사(OSINT)도 공격자에게 **조기 경보**&#8203;가 될 수 있어요.

- 공격자가 운영하는 서버(웹, DNS)라면 접근 기록, 검색어, 시간대를 모아 **우리 조사의 그림**&#8203;을 꽤 정확히 그릴 수 있어요. 모든 공격자가 이런 역조사 능력을 갖추지는 않지만, 자금과 인력이 있는 집단은 **우리와 같은 수준의 전문성**&#8203;을 가졌다고 가정해야 해요. 우리가 공격자를 추적하는 모든 기법은, 우리가 그들도 접근할 수 있는 기반 시설에 접근하는 순간 **우리에게 거꾸로 쓰일 수 있어요.**
- **서비스 자체의 추적 기능**&#8203;도 문제예요. 전문가 인맥 서비스의 "이 프로필을 본 사람이 본 다른 프로필" 같은 추천은 한 계정으로 여러 용의자를 조회하면 **그들을 서로 연결**&#8203;해 보여 줄 수 있어요. 위치 기반 서비스는 모바일 기기가 우리도 모르게 많은 정보를 내보내게 해요.
- **추적 쿠키**: 광고 회사와 소셜 미디어는 쿠키로 여러 사이트에 걸쳐 활동을 추적해요. 개인 소셜 계정에 로그인한 채 사건 조사를 하면 신원 일부가 제3자에게, 어쩌면 공격자에게까지 넘어갈 수 있어요. 곳곳에 박힌 "좋아요", "공유" 버튼과 퍼 온 게시물이 모두 쿠키와 추적 기능을 가져요.

## 6. 공격자가 지켜보고 있다 { #attacker-watching }

사건 범위가 확정되기 전에는 **공격자가 사내의 모든 움직임을 보고 있을 수 있다**&#8203;고 가정해요. 능숙한 공격자는 내부로 퍼지면서 메일, 메신저 같은 통신을 감시해 조사 상황을 파악해요.

- 대부분의 메일 시스템은 도메인 환경(Active Directory 등)과 연결돼 있어요. **도메인 관리자 권한을 빼앗기면 메일 서버도 추가 비용 없이** 공격자 손에 들어가요(5.8강 실습에서 공격자가 가장 먼저 도메인 관리자 계정을 확인한 것을 떠올려 보세요).
- 상대의 통신선을 장악하는 건 수천 년 된 전쟁과 첩보의 기본이에요. 방법만 바뀌었어요.
- 그래서 조사 팀의 소통은 **사내 메일·메신저 밖의 별도 채널**(조사용 별도 계정, 별도 기기, 전화)로 하고, 사내 채널에는 공격자가 읽어도 되는 내용만 둬요. 냉전 시절 모스크바에서 일하던 정보 요원들이 따랐다는 "모스크바 규칙"처럼, **나와 내 환경이 감시받고 있다고 전제**&#8203;해요.

## 7. 너무 이른 차단 { #premature-block }

관리자에게 가장 "팔기" 어려운 원칙이 이거예요. **너무 빨리 막으면 제대로 된 복구 기회를 잃을 수 있어요.** 예전에는 C2 서버를 찾자마자 막거나, 모든 IPS에 새 서명을 바로 배포했어요. 공격자는 잠시 큰 타격을 받았지만, 곧 적응했어요. 조사자도 바뀌어야 해요.

오늘날 능숙한 공격자는 들킬 위험을 계산하고 여러 겹의 대비책을 둬요. **감염 범위와 악성코드 기능을 다 알기 전에** C2를 막으면 이런 일이 생길 수 있어요.

- 주 C2가 끊긴 걸 알아채고 **예비 경로**(다른 도메인, 다른 프로토콜)로 옮겨요. 우리가 모르는 경로예요.
- 조사 팀이 다가온다는 걸 알고 **잠복**&#8203;해요. 자료 유출을 미루고, 며칠·몇 주 동안 비컨을 멈춰요.
- 곧 쫓겨날 것을 예상하고 **이미 모아 둔 자료를 서둘러 빼 가고**, 흔적을 지우려 파괴적인 조치를 해요. 연막으로 랜섬웨어를 터뜨리기도 해요.

그래서 차단은 **범위를 충분히 파악한 뒤, 한꺼번에, 계획대로**(필요하면 계정 재설정, 격리와 함께) 해요. 시스템 관리자와 정보를 나눌 때도 필요한 만큼만, 공격자가 조사 팀의 정보를 엿보지 못하는 방식으로 나눠요.

## 8. 조사 장비가 스스로 내는 트래픽 { #investigator-traffic }

로그인은 조사자가 의식하고 하는 행동이지만, 장비를 네트워크에 **꽂기만 해도** 자동으로 나가는 통신이 많아요.

- **DHCP**: 링크가 올라오면 장비가 바로 `DHCPDISCOVER`나 `DHCPREQUEST`를 보내요. DHCP 기록은 새 장비가 네트워크에 들어왔다는 첫 증거가 되곤 해요. 조사자 장비도 마찬가지예요.
- **DNS**: 응용 프로그램은 대개 이름으로 통신을 시작하니 DNS가 뒤따라요.

두 프로토콜은 수상한 활동을 볼 때 중요한 증거라서, **조사자가 만든 트래픽을 걸러 낼 수 있어야** 신호 대 잡음 비가 좋아져요. 예를 들어 DNS 로그에 알려진 C2 이름이 보이면 추가 감염일 수도 있고, OSINT를 하던 조사자일 수도 있어요.

**멀티캐스트 DNS(mDNS)**&#8203;도 조심해요. UDP 5353으로 같은 구간에 장비의 서비스와 이름을 알리는 프로토콜(Bonjour 등)이라, 노트북 하나가 네트워크에 들어오기만 해도 수십 개의 패킷이 나가요. 아래는 조사자 노트북이 회사 사용자 구역에 연결됐을 때 나갈 수 있는 모습이에요.

**(예시 출력)**

```text
$ tshark -r user-segment.pcap -Y 'dhcp || mdns' -T fields -e ip.src -e _ws.col.Info
0.0.0.0        DHCP Request  - Transaction ID 0x5b1e0c2a  (Host Name: IR-LAPTOP-JPARK)
10.10.6.118    Standard query response 0x0000 PTR, cache flush IR-LAPTOP-JPARK.local
10.10.6.118    Standard query response 0x0000 TXT "model=MacBookPro18,3" "osxvers=24"
10.10.6.118    Standard query 0x0000 PTR _companion-link._tcp.local, PTR _googlecast._tcp.local
10.10.6.118    Standard query response 0x0000 SRV 0 0 7000 Jihyun-Parks-MacBook-Pro.local
```

장비 이름, 모델, OS 버전, 사용자 이름까지 나가요. 사용자 구역을 장악한 공격자에게는 "조사 담당자의 노트북이 들어왔다"는 알림과 같아요.

!!! info "[변경됨] mDNS와 UPnP"
    mDNS를 "UPnP"와 같은 것으로 소개하는 자료가 있지만, UPnP의 장비 발견은 **SSDP**(UDP 1900)라는 다른 프로토콜이에요. 둘 다 같은 구간에 장비 정보를 널리 알린다는 점은 같아요.

**보이지 않는 배경 통신**&#8203;도 있어요. 소프트웨어는 사용자가 모르는 사이에 이런 통신을 해요.

- **새 버전 확인**: 앱 스토어처럼 한곳에서 하기도 하지만, 개발사마다 자기 방식으로 확인하기도 해요.
- **사용 통계 전송**: 설치할 때 짧게 동의를 받고 계속 보내요.
- **라이선스 확인**, 불법 복제 방지

대부분 HTTP·HTTPS를 써요. 어디서나 통과하니까요. 이런 통신을 **완전히 없앨 수는 없다**&#8203;는 걸 받아들이고, **최소화한 뒤 남는 통신을 이해하고 설명할 수 있게** 하는 게 중요해요. 프록시, 방화벽, 라우터가 이 통신을 어떻게 바꾸는지도 알아야 해요. macOS의 Little Snitch, Windows의 GlassWire, 리눅스의 OpenSnitch 같은 **나가는 연결 차단 도구**&#8203;가 "새는" 통신을 막는 데 도움이 되지만, 실제 조사에 쓰기 전에 도구를 **속속들이 알아야** 해요. 모르는 도구가 오히려 정보를 흘릴 수 있어요.

## 9. 위험 줄이기 { #mitigations }

완벽한 방법은 없지만, 위험을 덜 심각하게 만드는 방법은 있어요.

- **제3자 서비스로 조사하기**: 피해 조직 네트워크 밖의 서비스(수동 DNS, WHOIS 이력, 평판 조회 서비스 등)로 조사하면 공격자 입장에서 우리의 조사가 **배경 잡음에 섞여요.** 이런 서비스는 더 큰 데이터와 과거 기록까지 보여 주는 덤도 있어요.
- **캐시와 보관소**: 원래 서버와 거리를 두게 해 주지만, 4.4절처럼 **원래 서버에서 바로 불러오는 자원**&#8203;이 있는지 먼저 확인해요.
- **프록시, VPN, Tor**: 출발지를 가려 주지만 그 자체로 특징이 있어요. 예를 들어 Tor 출구 노드 목록은 공개돼 있어, 공격자는 방문자가 Tor로 왔다는 걸 쉽게 알아요.
- **공격자 수준에 맞게**: 일회용 도메인을 쓰는 공격자라면 **어떤 조회든** 그 자체로 신호예요. 이럴 때는 이미 수집된 자료(수동 DNS, 공유받은 위협 정보)만 쓰는 편이 나아요.
- **무엇이 온라인이 필요한지 나누기**: "콘크리트에 묻어 바다에 가라앉힌 컴퓨터는 안전하지만 쓸모없다"는 말처럼, 전면 차단은 답이 아니에요. 꼭 필요한 일, 편할 뿐인 일, 오프라인으로도 되는 일을 나눠요.
- **별도 회선**: 꼭 인터넷 조사가 필요하면 **피해 조직(외부 대응 팀이라면 대응 팀 자신)과 직접 연결되지 않은 회선**&#8203;을 써요. 가장 쉬운 방법은 출동 가방에 **LTE·5G 핫스폿**&#8203;을 넣어 두는 거예요. 대응 팀 전용 유선 회선을 따로 들이는 방법도 있어요. 4.3절의 두 번째 방문처럼 조사용 브라우저의 언어·시간대도 조직과 이어지지 않게 해요.

!!! danger "포렌식 워크스테이션으로 인터넷 조사를 하지 마세요"
    분석 전체가 오염될 위험이 너무 커요. 시간을 조금 아끼려다 조사 끝의 "교훈 사례"가 되지 마세요. 인터넷 조사는 분리된 장비와 회선에서 해요.

## 10. 우리가 만든 정보도 지켜야 한다 { #protect-intel }

조사 중 우리가 만든 위협 정보(지표, 분석 결과)는 공격자에게 **엄청나게 유용**&#8203;해요. 공격자가 그걸 보면 숨을 곳과 시간을 벌어요. 실제로 Mandiant가 APT1 보고서를 공개(2013년)한 뒤, 이 집단이 도구와 기반 시설을 바꿔 다시 활동했다는 보고가 이어졌어요. 그래서 **우리 정보는 최대한 좁게** 공유해요(5.11강의 공유 규칙).

지표를 잃었을 때의 영향은 David Bianco의 **고통의 피라미드(Pyramid of Pain)**&#8203;로 가늠해요. 위로 갈수록 공격자가 바꾸기 어렵고, 그래서 우리에게 더 값진 지표예요.

| 단계(아래 → 위) | 예 | 공격자가 바꾸는 데 드는 수고 |
| --- | --- | --- |
| 해시 값 | 실행 파일의 SHA-256 | 아주 쉬움(1바이트만 바꿔도 됨) |
| IP 주소 | 203.0.113.80 | 쉬움 |
| 도메인 이름 | `update-cdn.example` | 간단함(등록 비용, 시간 약간) |
| 네트워크·호스트 흔적 | 헤더 순서, 프로토콜 구조(5.8강), 레지스트리 키 | 귀찮음 |
| 도구 | 특정 RAT, 자체 제작 도구 | 어려움(새로 만들거나 구해야 함) |
| 전술·기법·절차(TTP) | 일하는 방식 자체 | 매우 어려움 |

공격자가 우리가 **IP와 도메인만** 안다는 걸 알면 바꾸면 그만이에요. 하지만 **프로토콜 구조나 TTP**&#8203;를 안다는 걸 알게 되면, 그건 쉽게 못 바꾸니 **그 정보가 새는 것 자체가 큰 손실**&#8203;이에요. 무엇을 공유할지 정할 때 이 표를 함께 봐요.

## 11. 2026년 기준 보충 { #updates-2026 }

- **[보충] 검색 엔진 캐시의 종료**: 조사자들이 "거리를 두고 보는" 데 자주 쓰던 Google 검색 캐시는 2024년에 링크가 사라졌고, 같은 해 9월에는 `cache:` 연산자까지 완전히 없어졌어요. 지금은 인터넷 보관소 같은 다른 서비스를 쓰는데, 4.4절의 주의가 그대로 적용돼요.
- **[보충] 브라우저의 DoH**: 조사용 브라우저가 DNS over HTTPS를 쓰면 DNS 질의가 회사 리졸버나 통신사 리졸버가 아닌 **DoH 제공자**&#8203;로 가요. 공격자 DNS에는 그 제공자의 주소가 남아요. 장단점이 있으니, 어떤 경로로 이름이 풀리는지 알고 써요.
- **[보충] 리퍼러 정책**: 지금의 브라우저는 기본적으로 다른 사이트에 **출처(origin)만** 보내요(실습에서 `http://webcache.example/`). 예전에는 전체 URL이 가서 검색어나 내부 경로가 새기도 했어요. 조사용 브라우저는 리퍼러를 아예 보내지 않게 설정할 수도 있어요.

## 12. 정리 { #summary }

- 네트워크 조사는 **살아 있는 환경**&#8203;에서 하고, **조사 행동 자체가 공격자에게 보일 수** 있어요.
- DNS 조회는 리졸버를 통해 **조직**&#8203;을, DGA 이름 조회는 **분석 중인 세대**&#8203;를, SIEM의 자동 역방향 조회는 **방어 수준**&#8203;을 알려 줘요.
- 웹 방문은 IP, 언어, **시간대**, 화면 정보까지 남겨요. 캐시로 봐도 원래 서버의 자원을 불러오면 새요.
- 조사 행동은 **회사 로그에도 감염처럼** 남아요. 사건 기록에 남겨 나중에 걸러 내요.
- 사내 통신이 감시당한다고 전제하고, **너무 이른 차단**&#8203;은 공격자를 예비 경로와 잠복으로 몰아요.
- 별도 회선, 조사용 브라우저, 제3자 서비스를 쓰고, **포렌식 워크스테이션으로는 절대 인터넷 조사를 하지 않아요.**
- 우리가 가진 정보는 고통의 피라미드 위쪽일수록 값지고, 새면 손실도 커요.

## 복습 문제 { #review }

**문제 1. (DNS 조회)** "사무실 PC에서 `nslookup` 한 번 했을 뿐인데요. 우리 PC 주소는 공격자에게 안 가잖아요?"라는 말에 어떻게 답할까요?

??? success "정답과 해설"
    맞아요, 공격자의 권한 있는 DNS에 남는 건 PC가 아니라 **리졸버 주소**&#8203;예요(실습 4.2절). 하지만 회사 리졸버 주소는 곧 **회사**&#8203;이고, 감염 PC들도 같은 리졸버를 써요. 게다가 조회한 이름(특히 지난주에만 쓰인 DGA 이름)이 무엇을 분석 중인지 알려 줘요. 필요하면 수동 DNS 같은 이미 수집된 자료로 대신해요.

**문제 2. (조사용 브라우저)** LTE 핫스폿에서 언어·시간대를 바꾼 브라우저로 공격자 사이트를 열었어요. 이제 완전히 안전할까요?

??? success "정답과 해설"
    **아니요.** 조직과 이어지는 단서(IP, 언어, 시간대)는 줄었지만, **방문 사실**&#8203;은 남아요. 일회용 도메인이라면 방문자가 있다는 것 자체가 신호예요. 또 브라우저 특징(User-Agent, 화면 크기 등)이 일관되면 여러 방문이 하나로 묶여요. 공격자 수준과 도메인의 성격을 보고 방문 여부를 정해요.

**문제 3. (캐시)** 웹 캐시로 공격자 페이지를 보면 공격자 서버에 접속하지 않는다고 할 수 있나요?

??? success "정답과 해설"
    **꼭 그렇지는 않아요.** 저장본이 그림·스크립트 같은 자원을 원래 서버에서 불러오면 브라우저가 공격자 서버에 직접 접속하고, 리퍼러로 "캐시를 통해 보고 있다"는 사실까지 알려 줘요(실습 4.4절). 보관소에 새로 저장을 요청하는 것도 원래 서버 접속을 일으켜요.

**문제 4. (차단 시점)** 경영진이 "C2 IP를 찾았으면 당장 막아야죠"라고 해요. 어떻게 설명할까요?

??? success "정답과 해설"
    범위와 악성코드 기능을 알기 전에 막으면 공격자가 **우리가 모르는 예비 경로로 옮기거나, 잠복하거나, 서둘러 자료를 빼 가고 흔적을 지울** 수 있어요. 그러면 오히려 피해가 커지고 복구가 늦어져요. 감시를 강화하면서 범위를 파악하고, 계정 재설정·격리와 함께 **한꺼번에 계획대로** 막는 편이 효과적이라고 설명해요. 다만 자료 유출이나 파괴가 진행 중이면 즉시 차단이 맞을 수 있어요.

**문제 5. (우리 로그의 오염)** 3주 뒤 DNS 로그에서 C2 이름을 조회한 PC 목록을 뽑았더니 감염되지 않은 것으로 아는 PC가 하나 섞여 있어요. 무엇부터 확인할까요?

??? success "정답과 해설"
    **조사 팀의 활동 기록**&#8203;부터 봐요. 그 시각에 그 PC(또는 그 주소)에서 조사자가 조회·방문을 했는지 사건 기록과 맞춰 봐요(실습 4.5절). 조사 행동을 기록해 두지 않았다면 감염 여부를 따로 확인해야 해서 시간이 많이 들어요.

**문제 6. (고통의 피라미드)** 협력사와 지표를 공유하려고 해요. 해시·IP 목록과 프로토콜 구조 분석 중 무엇을 더 조심해서 공유해야 할까요?

??? success "정답과 해설"
    **프로토콜 구조 분석**(네트워크 흔적·도구 수준)이에요. 해시나 IP는 공격자가 쉽게 바꾸니 새도 손실이 작지만, 구조 지표는 바꾸기 어려워 값지고, 공격자가 그걸 우리가 안다는 걸 알면 도구 자체를 바꾸려 할 거예요. 공유 범위를 좁히고 공유 규칙(TLP)을 붙여요(5.11강).

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 리눅스 네트워크 네임스페이스, 파이썬 3.13, Chromium 158(Playwright), dig, tcpdump, tshark 4.2.2. 실행 결과는 2026-12-14 오후(KST)에 얻었습니다.
- David J. Bianco, [The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html)(2013). 확인: 2026-12-14.
- Google Cloud(Mandiant), [Mandiant Exposes APT1](https://cloud.google.com/blog/topics/threat-intelligence/mandiant-exposes-apt1-chinas-cyber-espionage-units/). 확인: 2026-12-14.
- Search Engine Land, [Google Search completely kills the cache feature](https://searchengineland.com/google-search-completely-kills-the-cache-feature-446904)(2024-09). 확인: 2026-12-14.
- RFC 6762, [Multicast DNS](https://www.rfc-editor.org/rfc/rfc6762). 확인: 2026-12-14.
- MDN, [Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy)(기본값 `strict-origin-when-cross-origin`). 확인: 2026-12-14.
- Tor Project, [Tor bulk exit list](https://check.torproject.org/torbulkexitlist)(공개 출구 노드 목록). 확인: 2026-12-14.
- 이 시리즈의 [1.11강](../part-1/network-evidence-acquisition.md)(증거 수집과 센서 위치), [2.7강](../part-2/dns-investigation.md)(DGA와 DNS 조사), [5.8강](protocol-reversing.md)(지표 만들기), [5.9강](lab-protocol-reversing.md)(지표 목록).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습은 이 페이지의 스크립트로 직접 실행했고, **(예시 출력)**&#8203;으로 표시한 부분만 설명을 위해 꾸민 것입니다. 사례와 이름, 주소는 가상입니다.
