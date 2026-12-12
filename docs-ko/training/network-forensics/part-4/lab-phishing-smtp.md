---
title: "4.4강 — 실습 가이드: 메일 캡처에서 피싱 메일과 위험한 첨부 찾기"
tags:
  - training
  - network-forensics
  - smtp
  - phishing
  - lab
---

# 4.4강 — 실습 가이드: 메일 캡처에서 피싱 메일과 위험한 첨부 찾기 { #lab-phishing-smtp }

!!! abstract "이번 회차의 범위"
    - 일주일치 메일(25번 포트) 캡처에서 **사용자가 찾지 못하는 피싱 메일**을 찾아내기
    - 캡처 훑기: 많이 주고받은 호스트와 **응답 없는 연결 시도**(DMZ 웹 서버)
    - NetworkMiner로 메일과 첨부 훑기, 그리고 명령줄(tshark, 파이썬, Zeek)로 같은 일을 다시 하기
    - 위험한 첨부(`.hta`) 찾기와 [주의] **확장자 열과 이중 확장자**에 속지 않기(직접 확인)
    - 피싱 메일 머리글에서 **위조된 Received 줄**을 가려내고 실제 보낸 곳 찾기
    - 반송 메일(backscatter)로 "우리 도메인이 사칭되고 있다"는 사실 읽기
    - 패시브 DNS 기록으로 링크 속 도메인의 IP 변화 보기, 프록시 캡처 여러 개를 걸러 합치기
    - 메일로 온 파일과 웹에서 받은 파일의 **해시가 다른 이유**(직접 확인)

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-12 낮(KST)에 얻었습니다. 일주일치 메일을 실제 서버로 주고받을 수는 없어서, 이번에는 **패킷을 파이썬 스크립트로 직접 만들었어요**(아래 4절, 표준 라이브러리만 사용). SMTP 대화, 메일 머리글, 첨부, DNS, HTTP는 실제 형식을 따르고, 분석은 capinfos·tshark·mergecap 4.2.2, tcpdump 4.99.4, Zeek 9.0.1(공식 Docker 이미지), NetworkMiner 3.2 무료판(Mono 6.8.0.105, 가상 화면 Xvfb), 파이썬 3.13으로 했습니다. 사례는 **(가상 사례)**&#8203;이고, 사람 이름, 도메인, 주소는 모두 지어낸 것이에요. 첨부된 HTA 파일은 아무 동작도 하지 않는 연습용 견본입니다.

## 1. 상황: 받았는데 찾을 수 없는 메일 { #situation }

**(가상 사례)** 2026년 11월 19일 목요일 오후, 재무팀 김지수 님(`jkim@corp.example`)과 한영희 님(`yhan@corp.example`)이 보안팀에 비슷한 이야기를 했어요. "오전에 해외 소재 포럼에서 발표자로 초청한다는 영어 메일을 받았다. 첨부를 열려다 이상해서 그만뒀는데, 지금 받은편지함에서 찾으니 없다." 보낸 사람 주소도, 정확한 제목도 기억나지 않는다고 해요. 메일함 서버에서 검색해 봤지만 기억나는 단어로는 걸리지 않았습니다.

보안팀에 있는 자료는 세 가지예요.

| 자료 | 내용 | 시간 범위(KST) |
| --- | --- | --- |
| `dmz-smtp_2026-11-16_22.pcap` | DMZ 스위치에서 잡은 **TCP 25번 전체**. 인터넷 ↔ 메일 중계 서버, 중계 서버 ↔ 사내 메일함 서버 | 11-16(월) 07:57 ~ 11-22(일) 23:57 |
| `edge-dns_2026-11-18_20.pcap` | 방화벽과 인터넷 회선 사이에서 잡은 DNS | 11-18(수) 09:00 ~ 11-21(토) 09:00 |
| `proxy/proxy01-p80_20261119_*.pcap` | 프록시 서버가 밖으로 나가는 **80번 연결**, 한 시간에 파일 하나 | 11-19(목) 10:00 ~ 14:00 |

네트워크 구성은 4.1강과 같아요.

| 호스트 | 주소 | 역할 |
| --- | --- | --- |
| `mx1.corp.example` | `203.0.113.25` | DMZ의 메일 중계 서버(MX). 인터넷에서 오는 메일을 받아 사내로 넘기고, 사내 메일을 밖으로 내보냄. 머리글 시각은 UTC |
| `mbx.corp.example` | `10.10.1.40` | 사내 메일함 서버. 시각은 KST |
| `www.corp.example` | `203.0.113.80` | DMZ의 웹 서버. 메일을 보낼 일이 **없는** 서버 |
| `proxy01` | `10.10.3.8` | 사내 웹 프록시(Squid 형식의 `Via`, `X-Forwarded-For` 머리글을 붙임) |
| (DNS 캐시 서버) | `203.0.113.53` | 사내 DNS 캐시 서버가 밖으로 나갈 때 쓰는 주소 |

이번 실습의 목표는 세 가지예요. ① 두 사람이 받은 메일을 캡처에서 찾아 **언제, 어디서, 무엇이** 왔는지 밝히기, ② 그 메일이 진짜로 어디서 출발했는지 머리글로 판단하기, ③ 누가 링크를 눌렀는지 단서 찾기.

## 2. 왜 메일 캡처를 보나 { #why }

사용자가 지웠거나, 메일 보안 제품이 나중에 격리했거나, 메일함 검색이 제목을 다르게 저장했으면 메일함 쪽에서는 메일이 잘 안 보여요. 경계에서 잡은 25번 캡처는 **메일이 회사에 들어오는 순간의 원본**을 갖고 있습니다. 사람의 기억("영어 메일, 포럼, 첨부")이 흐릿해도, 캡처 전체를 표로 펼쳐 놓고 **첨부 종류, 보낸 곳, 시간대**로 좁혀 가면 찾을 수 있어요.

**비유: 우편물 접수 대장과 CCTV.** 받은편지함은 각자 책상 위 서랍이라 버리면 그만이에요. 25번 캡처는 건물 우편실 입구의 CCTV 녹화와 같습니다. 누가 서랍에서 버렸든, 우편실을 지나간 봉투는 녹화에 남아 있어요.

**비유가 안 맞는 곳.** 요즘 메일 서버 사이 연결은 대부분 STARTTLS로 암호화돼요(4.2강). 그러면 녹화에는 "봉투가 지나갔다"만 남고 안의 편지는 보이지 않습니다. 이번 실습의 중계 서버는 연습을 위해 암호화를 끈 설정이에요. 실제로는 중계 서버 **안**에서 보관(저널링)하거나, TLS를 푼 뒤의 구간에서 잡아야 내용을 볼 수 있어요(12절).

## 3. 순서 한눈에 보기 { #flow }

1. 캡처 훑기: 크기, 기간, 호스트별 양, 이상한 연결
2. NetworkMiner로 훑기: 호스트, 파일, 메시지
3. 명령줄로 다시 하기: 메일을 모두 꺼내 표로 만들고, 첨부를 종류별로 보기
4. 피싱 메일 머리글 읽기
5. 반송 메일 읽기
6. 패시브 DNS로 링크 속 도메인 보기
7. 프록시 캡처에서 내려받기 찾고 해시 비교하기

## 4. 실습 데이터 만들기 { #lab-data }

스크립트 두 개로 만들어요. `pcapw.py`는 이더넷·IPv4·TCP·UDP 패킷을 직접 짜서 pcap으로 쓰는 작은 도구이고, `mk44.py`가 일주일치 메일과 DNS, 프록시 트래픽을 만듭니다. 난수의 씨앗을 고정해서 **누가 돌려도 같은 파일**이 나와요.

??? example "pcapw.py (패킷을 직접 써 주는 도구)"
    ```python
    """pcapw.py: write classic pcap files with hand-built Ethernet/IPv4/TCP/UDP packets (lab data only)."""
    import struct, random

    def _csum(b):
        if len(b) % 2:
            b += b'\0'
        s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
        while s >> 16:
            s = (s & 0xffff) + (s >> 16)
        return ~s & 0xffff

    def _ip(a):
        return bytes(int(x) for x in a.split('.'))

    class Pcap:
        def __init__(self, path, hosts):
            """hosts: {ip: (mac, ttl)}; unknown IPs use the router MAC and TTL 52."""
            self.path, self.hosts, self.ipid, self.buf = path, hosts, random.randint(1, 60000), []

        def _l2(self, ip):
            return self.hosts.get(ip, ('00:1b:21:0e:00:01', 52))

        def write(self, ts, src, dst, proto, l4):
            smac, ttl = self._l2(src)
            dmac, _ = self._l2(dst)
            self.ipid = (self.ipid + 1) & 0xffff
            h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), self.ipid, 0x4000, ttl, proto, 0, _ip(src), _ip(dst))
            h = h[:10] + struct.pack('!H', _csum(h)) + h[12:]
            eth = bytes.fromhex(dmac.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x08\x00'
            frame = eth + h + l4
            self.buf.append((int(round(ts * 1e6)), len(self.buf), frame))

        def tcp(self, ts, src, sp, dst, dp, seq, ack, flags, data=b'', opts=b''):
            off = (20 + len(opts)) // 4
            win = 64240 if flags & 0x02 else 501
            hdr = struct.pack('!HHIIBBHHH', sp, dp, seq & 0xffffffff, ack & 0xffffffff, off << 4, flags, win, 0, 0) + opts
            pseudo = _ip(src) + _ip(dst) + struct.pack('!BBH', 0, 6, len(hdr) + len(data))
            c = _csum(pseudo + hdr + data)
            self.write(ts, src, dst, 6, hdr[:16] + struct.pack('!H', c) + hdr[18:] + data)

        def udp(self, ts, src, sp, dst, dp, data):
            hdr = struct.pack('!HHHH', sp, dp, 8 + len(data), 0)
            pseudo = _ip(src) + _ip(dst) + struct.pack('!BBH', 0, 17, 8 + len(data))
            c = _csum(pseudo + hdr + data) or 0xffff
            self.write(ts, src, dst, 17, hdr[:6] + struct.pack('!H', c) + data)

        def close(self):
            """Sessions are generated one by one, so sort everything by time before writing."""
            with open(self.path, 'wb') as f:
                f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for us, _, fr in sorted(self.buf):
                    f.write(struct.pack('<IIII', us // 1000000, us % 1000000, len(fr), len(fr)) + fr)

    SYN_OPTS = bytes.fromhex('020405b4' '0402' '080a00000000' '00000000' '01' '030307')   # MSS, SACK, TS, NOP, WS

    def session(pc, t, c, cp, s, sp, script, rtt=0.03):
        """Play a whole TCP conversation. script: [('c'|'s', bytes), ...]. Returns the end time."""
        a = {'c': [c, cp, random.randint(1, 2**31)], 's': [s, sp, random.randint(1, 2**31)]}
        def send(d, data, flags=0x18):
            nonlocal t
            me, peer = a[d], a['s' if d == 'c' else 'c']
            for i in range(0, max(len(data), 1), 1448):
                seg = data[i:i + 1448]
                pc.tcp(t, me[0], me[1], peer[0], peer[1], me[2], peer[2], flags if i + 1448 >= len(data) else 0x10, seg)
                me[2] += len(seg)
                t += 0.0004
            t += rtt / 2
            pc.tcp(t, peer[0], peer[1], me[0], me[1], peer[2], me[2], 0x10)
        pc.tcp(t, c, cp, s, sp, a['c'][2], 0, 0x02, opts=SYN_OPTS); a['c'][2] += 1; t += rtt / 2
        pc.tcp(t, s, sp, c, cp, a['s'][2], a['c'][2], 0x12, opts=SYN_OPTS); a['s'][2] += 1; t += rtt / 2
        pc.tcp(t, c, cp, s, sp, a['c'][2], a['s'][2], 0x10)
        for d, data in script:
            t += random.uniform(0.002, 0.02) if d == 's' else random.uniform(0.01, 0.15)
            send(d, data)
        t += 0.01
        pc.tcp(t, c, cp, s, sp, a['c'][2], a['s'][2], 0x11); a['c'][2] += 1; t += rtt / 2
        pc.tcp(t, s, sp, c, cp, a['s'][2], a['c'][2], 0x11); a['s'][2] += 1; t += rtt / 2
        pc.tcp(t, c, cp, s, sp, a['c'][2], a['s'][2], 0x10)
        return t

    def syn_retries(pc, t, c, cp, s, sp, waits=(1, 2, 4)):
        """A connection attempt nobody answers: the first SYN plus retransmissions."""
        seq = random.randint(1, 2**31)
        pc.tcp(t, c, cp, s, sp, seq, 0, 0x02, opts=SYN_OPTS)
        for w in waits:
            t += w
            pc.tcp(t, c, cp, s, sp, seq, 0, 0x02, opts=SYN_OPTS)
        return t
    ```

??? example "mk44.py (실습 데이터 만들기)"
    ```python
    #!/usr/bin/env python3
    """mk44.py (lab 4.4, hypothetical case): one week of port-25 traffic at the corp.example DMZ,
    three days of DNS seen at the edge, and four hourly captures of the proxy's port-80 traffic.
    Usage: python3 mk44.py OUTDIR"""
    import os, sys, random, struct, zlib, io, zipfile, hashlib
    from datetime import datetime, timedelta, timezone
    from email.message import EmailMessage
    from email.utils import format_datetime
    from email import policy, message_from_string
    from pcapw import Pcap, session, syn_retries

    random.seed(44)
    OUT = sys.argv[1]
    os.makedirs(OUT + '/proxy', exist_ok=True)
    UTC, KST = timezone.utc, timezone(timedelta(hours=9), 'KST')
    MX1, MBX, WWW = '203.0.113.25', '10.10.1.40', '203.0.113.80'
    HOSTS = {MX1: ('00:50:56:20:00:25', 64), WWW: ('00:50:56:20:00:80', 64), MBX: ('00:50:56:01:00:40', 128),
             '10.10.3.8': ('00:50:56:03:00:08', 64), '203.0.113.53': ('00:50:56:20:00:53', 64)}

    USERS = {'jkim': '김지수', 'yhan': '한영희', 'sjlee': '이수진', 'mhcho': '조민호', 'dwkang': '강동욱', 'hryu': '류하나'}
    PEERS = [  # (address, display name, MTA name, MTA IP)
        ('jhpark@vendor.example', '박지현', 'mail.vendor.example', '198.51.100.25'),
        ('sales@vendor.example', '거래처 영업팀', 'mail.vendor.example', '198.51.100.25'),
        ('e.chen@partner-lab.example', 'Emily Chen', 'mx.partner-lab.example', '198.51.100.40'),
        ('r.okafor@partner-lab.example', 'Ray Okafor', 'mx.partner-lab.example', '198.51.100.40'),
        ('buyer@customer.example', '고객사 구매팀', 'mx.customer.example', '198.51.100.60'),
    ]
    SUBJECTS = ['견적서 송부드립니다', 'Re: 납기 일정 확인', '회의록 공유', '11월 정산 자료', 'Re: 샘플 시험 결과',
                'Lab results for batch 27', 'Re: Draft agreement', '주간 업무 보고', '세금계산서 발행 안내', 'Re: 출장 일정']

    def dt(s):  # 'YYYY-MM-DD HH:MM:SS' in UTC
        return datetime.strptime(s, '%Y-%m-%d %H:%M:%S').replace(tzinfo=UTC)

    def make_msgid(domain, when):
        return f'<{when:%Y%m%d%H%M%S}.{random.getrandbits(40):010x}@{domain}>'

    def qid():
        return ''.join(random.choice('0123456789BCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz') for _ in range(14))

    def received(helo, rdns, ip, by, with_, rcpt, when, tz):
        peer = f'{rdns} [{ip}]'
        return (f'from {helo} ({peer})\r\n\tby {by} with {with_} id {qid()}\r\n'
                f'\tfor <{rcpt}>; {format_datetime(when.astimezone(tz))}')

    def raw(msg, extra=()):
        """Message bytes with extra header lines (newest first) put on top, CRLF line ends."""
        top = ''.join(f'{name}: {value}\r\n' for name, value in extra)
        return top.encode() + msg.as_bytes(policy=policy.SMTP)

    def smtp(pc, t, cip, sip, banner, helo, mfrom, rcpts, data, rejects=()):
        s = [('s', f'220 {banner} ESMTP\r\n'.encode()), ('c', f'EHLO {helo}\r\n'.encode()),
             ('s', f'250-{banner.split()[0]}\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n'.encode()),
             ('c', f'MAIL FROM:<{mfrom}> SIZE={len(data)}\r\n'.encode()), ('s', b'250 2.1.0 Ok\r\n')]
        ok = 0
        for r in rcpts:
            s.append(('c', f'RCPT TO:<{r}>\r\n'.encode()))
            if r in rejects:
                s.append(('s', f'550 5.1.1 <{r}>: Recipient address rejected: User unknown\r\n'.encode()))
            else:
                s.append(('s', b'250 2.1.5 Ok\r\n')); ok += 1
        if ok and data:
            body = data.replace(b'\r\n.', b'\r\n..')
            s += [('c', b'DATA\r\n'), ('s', b'354 End data with <CR><LF>.<CR><LF>\r\n'),
                  ('c', body + b'\r\n.\r\n'), ('s', f'250 2.0.0 Ok: queued as {qid()}\r\n'.encode())]
        s += [('c', b'QUIT\r\n'), ('s', b'221 2.0.0 Bye\r\n')]
        return session(pc, t, cip, random.randint(32768, 60999), sip, 25, s)

    def inbound(pc, when, peer_ip, peer_name, msg, rcpt, auth='spf=pass smtp.mailfrom={d}; dkim=pass header.d={d}; dmarc=pass header.from={d}', helo=None, rdns=None, mfrom=None, pre=()):
        """Internet -> mx1 (leg 1), then mx1 -> mbx a moment later (leg 2)."""
        mfrom = mfrom if mfrom is not None else msg['From'].addresses[0].addr_spec
        d = (mfrom or msg['From'].addresses[0].addr_spec).split('@')[-1]
        leg1 = raw(msg, pre)
        t = smtp(pc, when.timestamp(), peer_ip, MX1, 'mx1.corp.example', helo or peer_name, mfrom, [rcpt], leg1)
        recv = received(helo or peer_name, rdns or peer_name, peer_ip, 'mx1.corp.example (Postfix)', 'ESMTP', rcpt, datetime.fromtimestamp(t, UTC), UTC)
        leg2 = raw(msg, [('Authentication-Results', 'mx1.corp.example; ' + auth.format(d=d)), ('Received', recv)] + list(pre))
        return smtp(pc, t + random.uniform(0.5, 2.5), MX1, MBX, 'mbx.corp.example', 'mx1.corp.example', mfrom, [rcpt], leg2)

    def outbound(pc, when, user, msg, peer_ip, peer_name):
        """mbx -> mx1 (leg 1), then mx1 -> the recipient's MTA (leg 2)."""
        rcpt = msg['To'].addresses[0].addr_spec
        pcip = f'10.10.6.{random.randint(11, 60)}'
        r0 = received(f'[{pcip}]', f'[{pcip}]', pcip, 'mbx.corp.example', 'ESMTPSA', rcpt, when, KST).replace('([', '(').replace('] [', ' [')
        leg1 = raw(msg, [('Received', r0)])
        t = smtp(pc, when.timestamp() + 1, MBX, MX1, 'mx1.corp.example', 'mbx.corp.example', f'{user}@corp.example', [rcpt], leg1)
        recv = received('mbx.corp.example', 'mbx.corp.example', MBX, 'mx1.corp.example (Postfix)', 'ESMTP', rcpt, datetime.fromtimestamp(t, UTC), UTC)
        leg2 = raw(msg, [('Received', recv), ('Received', r0)])
        return smtp(pc, t + random.uniform(0.5, 2.5), MX1, peer_ip, peer_name, 'mx1.corp.example', f'{user}@corp.example', [rcpt], leg2)

    def mkmsg(frm, to, subj, when, text, html=None, mid_domain=None):
        m = EmailMessage()
        m['From'], m['To'], m['Subject'] = frm, to, subj
        m['Date'] = format_datetime(when.astimezone(KST))
        m['Message-ID'] = make_msgid(mid_domain or frm.split('@')[-1].rstrip('>'), when)
        m['MIME-Version'] = '1.0'
        m.set_content(text)
        if html:
            m.add_alternative(html, subtype='html')
        return m

    def png(w=160, h=40):
        rows = b''.join(b'\0' + b''.join(bytes((20, 60 + 3 * y, 140)) if (x // 8 + y // 8) % 3 else b'\xe6\xe6\xe6' for x in range(w)) for y in range(h))
        chunk = lambda t, d: struct.pack('!I', len(d)) + t + d + struct.pack('!I', zlib.crc32(t + d))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('!IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b'')

    def fake_pdf(title):
        return f'%PDF-1.7\n% lab sample\n1 0 obj << /Title ({title}) >> endobj\n'.encode() + random.randbytes(3000) + b'\n%%EOF\n'

    def fake_xlsx():
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w') as z:
            z.writestr(zipfile.ZipInfo('[Content_Types].xml', (2026, 11, 1, 9, 0, 0)), '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            z.writestr(zipfile.ZipInfo('xl/worksheets/sheet1.xml', (2026, 11, 1, 9, 0, 0)), '<worksheet>' + 'x' * random.randint(500, 4000) + '</worksheet>')
        return b.getvalue()

    HTA = '''<html>
    <head>
    <title>AMF 2027 Invitation</title>
    <HTA:APPLICATION ID="inv" APPLICATIONNAME="Invitation" WINDOWSTATE="minimize" SHOWINTASKBAR="no">
    <script language="VBScript">
    ' Training sample for a network forensics lab. It does nothing.
    Sub Window_OnLoad
        ' A real lure would start a downloader here.
        Dim msg
        msg = "Training sample - no action taken"
        window.close
    End Sub
    </script>
    </head>
    <body>
    <p>Loading invitation...</p>
    </body>
    </html>
    '''
    HTA_WEB = HTA.replace('\n    ', '\n\t')         # same script, indented with a tab on the web server

    pc = Pcap(OUT + '/dmz-smtp_2026-11-16_22.pcap', HOSTS)
    day0 = dt('2026-11-16 00:00:00')

    # ---- ordinary inbound and outbound mail, Mon 16 to Sun 22 November ----
    for d in range(7):
        base = day0 + timedelta(days=d)
        weekend = d >= 5
        for _ in range(3 if weekend else 18):
            when = base + timedelta(minutes=random.randint(-30, 570))     # about 08:30-18:30 KST
            addr, name, mta, ip = random.choice(PEERS)
            user = random.choice(list(USERS))
            subj = random.choice(SUBJECTS)
            m = mkmsg(f'{name} <{addr}>', f'{USERS[user]} <{user}@corp.example>', subj, when,
                      f'{USERS[user]} 님, 안녕하세요.\n\n{subj} 건으로 연락드립니다.\n확인 부탁드립니다.\n\n{name} 드림\n')
            r = random.random()
            if r < 0.25:
                m.add_attachment(fake_pdf(subj), maintype='application', subtype='pdf', filename=f'doc_{random.randint(100, 999)}.pdf')
            elif r < 0.35:
                m.add_attachment(fake_xlsx(), maintype='application', subtype='vnd.openxmlformats-officedocument.spreadsheetml.sheet', filename=f'list_{random.randint(10, 99)}.xlsx')
            inbound(pc, when, ip, mta, m, f'{user}@corp.example')
        for _ in range(0 if weekend else 6):
            when = base + timedelta(minutes=random.randint(0, 540))
            addr, name, mta, ip = random.choice(PEERS)
            user = random.choice(list(USERS))
            subj = 'Re: ' + random.choice(SUBJECTS)
            m = mkmsg(f'{USERS[user]} <{user}@corp.example>', f'{name} <{addr}>', subj, when,
                      f'{name} 님,\n\n확인했습니다. 감사합니다.\n\n{USERS[user]} 드림\n')
            outbound(pc, when, user, m, ip, mta)
        when = base - timedelta(hours=1, minutes=random.randint(0, 20))  # newsletter at about 07:45 KST
        html = '<html><body><h1>Materials Weekly</h1><p>' + ' '.join(['Industry news and events.'] * 40) + '</p></body></html>'
        m = mkmsg('Materials Weekly <news@mailer.example>', f'{USERS["mhcho"]} <mhcho@corp.example>', 'Materials Weekly - 이번 주 소식', when,
                  'Materials Weekly\n\n' + 'Industry news and events.\n' * 20, html)
        inbound(pc, when, '192.0.2.30', 'news.mailer.example', m, 'mhcho@corp.example', mfrom='bounce-7731@mailer.example')

    # ---- mhcho subscribes to a mailing list: HTML mail with an inline signature image ----
    when = dt('2026-11-17 05:12:40')
    m = mkmsg(f'{USERS["mhcho"]} <mhcho@corp.example>', 'listserv@lists.kmaterials.example', 'subscribe', when,
              'subscribe\n\n조민호 | 소재연구소 | corp.example\n',
              '<html><body><p>subscribe</p><p>조민호 | 소재연구소<br><img src="cid:sig001"></p></body></html>')
    m.get_payload()[1].add_related(png(), maintype='image', subtype='png', cid='<sig001>', filename='image001.png')
    outbound(pc, when, 'mhcho', m, '192.0.2.45', 'lists.kmaterials.example')
    when = dt('2026-11-17 05:13:20')
    m = mkmsg('KMaterials List Server <listserv@lists.kmaterials.example>', 'mhcho@corp.example', 'Welcome to MATERIALS-L', when,
              'You are now subscribed to MATERIALS-L.\n')
    inbound(pc, when, '192.0.2.45', 'lists.kmaterials.example', m, 'mhcho@corp.example')

    # ---- backscatter: bounces for spam that someone else sent with corp.example as the sender ----
    BOUNCERS = [('mx.remote-a.example', '192.0.2.88'), ('mail.remote-b.example', '198.51.100.99'), ('mx2.remote-c.example', '192.0.2.120')]
    for i, (whens, forged) in enumerate([('2026-11-17 13:02:11', 'payment@corp.example'), ('2026-11-17 13:05:40', 'jkim@corp.example'),
                                         ('2026-11-17 13:40:02', 'billing@corp.example'), ('2026-11-17 14:21:55', 'yhan@corp.example'),
                                         ('2026-11-18 02:10:31', 'sjlee@corp.example'), ('2026-11-18 03:47:09', 'dwkang@corp.example')]):
        mta, ip = BOUNCERS[i % 3]
        when = dt(whens)
        victim = f'user{random.randint(100, 999)}@remote-{"abc"[i % 3]}.example'
        orig = EmailMessage()
        orig['Received'] = f'from [192.0.2.{random.randint(150, 199)}] by {mta} with ESMTP; {format_datetime(when - timedelta(seconds=40))}'
        orig['From'], orig['To'], orig['Subject'] = f'Corp Billing <{forged}>', victim, 'Overdue invoice - action required'
        orig['Date'] = format_datetime(when - timedelta(seconds=45))
        orig['Message-ID'] = make_msgid('corp.example', when)
        orig.set_content('Please pay the attached overdue invoice today.\n')
        bnd = f'{qid()}.{int(when.timestamp())}/{mta}'
        dsn = message_from_string(
            f'From: MAILER-DAEMON@{mta} (Mail Delivery System)\nTo: {forged}\nSubject: Undelivered Mail Returned to Sender\n'
            f'Date: {format_datetime(when)}\nMessage-ID: {make_msgid(mta, when)}\nMIME-Version: 1.0\n'
            f'Content-Type: multipart/report; report-type=delivery-status; boundary="{bnd}"\n\n'
            f'--{bnd}\nContent-Type: text/plain; charset=us-ascii\n\nThis is the mail system at host {mta}.\n\n'
            f"I'm sorry to have to inform you that your message could not\nbe delivered to one or more recipients.\n\n<{victim}>: user unknown\n\n"
            f'--{bnd}\nContent-Type: message/delivery-status\n\nReporting-MTA: dns; {mta}\n\n'
            f'Final-Recipient: rfc822; {victim}\nAction: failed\nStatus: 5.1.1\n\n'
            f'--{bnd}\nContent-Type: message/rfc822\n\n{orig.as_string()}\n--{bnd}--\n', policy=policy.default)
        if forged.split('@')[0] in USERS:
            inbound(pc, when, ip, mta, dsn, forged, mfrom='', auth='spf=pass smtp.helo={d}; dkim=none; dmarc=none'.replace('{d}', mta))
        else:   # no such mailbox: mx1 refuses it at RCPT and the message never reaches mbx
            smtp(pc, when.timestamp(), ip, MX1, 'mx1.corp.example', mta, '', [forged], raw(dsn), rejects=[forged])

    # ---- a dictionary attack against mx1 (all recipients unknown) ----
    for whens in ('2026-11-18 16:20:05', '2026-11-20 17:02:44'):
        names = [f'{n}@corp.example' for n in random.sample(['admin', 'info', 'office', 'support', 'test', 'contact', 'hr', 'accounts', 'webmaster', 'sales2'], 8)]
        smtp(pc, dt(whens).timestamp(), '192.0.2.150', MX1, 'mx1.corp.example', 'localhost', 'promo@deals.example', names, b'', rejects=names)

    # ---- the DMZ web server keeps trying to reach two outside mail servers; the firewall drops it ----
    t = dt('2026-11-18 14:07:12').timestamp()
    while t < dt('2026-11-22 14:59:00').timestamp():   # until Sunday 23:59 KST
        for dst in ('192.0.2.201', '198.51.100.77'):
            syn_retries(pc, t + random.uniform(0, 3), WWW, random.randint(32768, 60999), dst, 25)
        t += 300

    # ---- the phishing messages (Thursday 19 November, about 10:52 KST) ----
    FORGED_RCV = ('from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])\r\n'
                  '\tby smtp118.mail.freemail.example (Freemail SMTP Server) with ESMTPA id 8f3c1e0a;\r\n'
                  '\tThu, 19 Nov 2026 01:10:50 +0000 (UTC)')
    TEXT = ('Dear {n},\n\nYou are invited to speak at the Advanced Materials Forum 2027 in Seoul.\n'
            'Please open the attached invitation for the programme and the speaker form.\n'
            'If the attachment does not open, enable content when asked, or download the backup copy:\n'
            'http://forum-invite.example/files/forum-invitation.pdf.hta\n\nKind regards,\nAMF 2027 Secretariat\n')
    for whens, user in (('2026-11-19 01:51:58', 'jkim'), ('2026-11-19 01:55:31', 'yhan')):
        when = dt(whens)
        m = EmailMessage()
        m['From'] = 'AMF 2027 Secretariat <secretariat@forum-invite.example>'
        m['To'] = f'{user}@corp.example'
        m['Subject'] = 'Invitation: Advanced Materials Forum 2027 (Seoul)'
        m['Date'] = 'Thu, 19 Nov 2026 01:10:47 +0000'
        m['Message-ID'] = '<1763514647.88213.web-sm412@mail.freemail.example>'
        m['MIME-Version'] = '1.0'
        m.set_content(TEXT.format(n=USERS[user]))
        m.add_alternative('<html><body>' + TEXT.format(n=USERS[user]).replace('\n', '<br>\n') + '</body></html>', subtype='html')
        m.add_attachment(HTA.encode(), maintype='application', subtype='hta', filename='forum-invitation.pdf.hta')
        inbound(pc, when, '192.0.2.147', 'forum-invite.example', m, f'{user}@corp.example', rdns='unknown',
                auth='spf=none smtp.mailfrom={d}; dkim=none; dmarc=none header.from={d}',
                pre=[('Received', FORGED_RCV)])
    pc.close()

    # ---- DNS seen between the firewall and the edge router, 18-20 November ----
    def dnsmsg(tid, name, qtype, answers, ttl, response):
        q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0' + struct.pack('!HH', qtype, 1)
        flags = 0x8180 if response else 0x0100
        h = struct.pack('!HHHHHH', tid, flags, 1, len(answers) if response else 0, 0, 0)
        a = b''.join(b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4) + bytes(int(x) for x in ip.split('.')) for ip in answers) if response else b''
        return h + q + a

    NAMES = {'www.vendor.example': ['198.51.100.26'], 'portal.partner-lab.example': ['198.51.100.41'],
             'cdn.static.example': ['192.0.2.10', '192.0.2.11'], 'update.os-vendor.example': ['198.51.100.200'],
             'news.mailer.example': ['192.0.2.30'], 'login.cloud-suite.example': ['198.51.100.210', '198.51.100.211'],
             'api.weather.example': ['192.0.2.60'], 'time.ntp.example': ['192.0.2.123']}
    dpc = Pcap(OUT + '/edge-dns_2026-11-18_20.pcap', HOSTS)
    R, UP = '203.0.113.53', '198.51.100.53'
    def lookup(t, name, answers, ttl=300):
        tid, sp = random.randint(1, 65535), random.randint(1024, 65535)
        dpc.udp(t, R, sp, UP, 53, dnsmsg(tid, name, 1, [], 0, False))
        dpc.udp(t + random.uniform(0.01, 0.05), UP, 53, R, sp, dnsmsg(tid, name, 1, answers, ttl, True))
    t = dt('2026-11-18 00:00:00').timestamp()
    while t < dt('2026-11-21 00:00:00').timestamp():
        name = random.choice(list(NAMES))
        lookup(t, name, NAMES[name], random.choice((300, 600, 3600)))
        t += random.uniform(60, 400)
    lookup(dt('2026-11-19 02:12:05').timestamp(), 'forum-invite.example', ['192.0.2.80'])
    lookup(dt('2026-11-19 04:20:47').timestamp(), 'forum-invite.example', ['198.51.100.180'])
    dpc.close()

    # ---- the proxy's outgoing port-80 traffic, one file per hour, 01:00-05:00 UTC on 19 November ----
    PROXY = '10.10.3.8'
    SITES = [('www.vendor.example', '198.51.100.26'), ('cdn.static.example', '192.0.2.10'), ('api.weather.example', '192.0.2.60'),
             ('update.os-vendor.example', '198.51.100.200')]
    UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0'
    def http(p, t, host, ip, path, client, body, ctype):
        req = (f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nAccept: */*\r\n'
               f'Via: 1.1 proxy01 (squid/6.10)\r\nX-Forwarded-For: {client}\r\nCache-Control: max-age=259200\r\nConnection: keep-alive\r\n\r\n').encode()
        resp = (f'HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: {format_datetime(datetime.fromtimestamp(t, UTC), usegmt=True)}\r\n'
                f'Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body
        return session(p, t, PROXY, random.randint(32768, 60999), ip, 80, [('c', req), ('s', resp)])
    for hour in range(1, 5):
        start = dt(f'2026-11-19 0{hour}:00:00').timestamp()
        pp = Pcap(OUT + f'/proxy/proxy01-p80_20261119_0{hour}00.pcap', HOSTS)
        t = start + random.uniform(5, 40)
        while t < start + 3600 - 30:
            host, ip = random.choice(SITES)
            http(pp, t, host, ip, f'/assets/{random.randint(1000, 9999)}.js', f'10.10.6.{random.randint(11, 60)}',
                 b'/* static */' + b'var a=1;' * random.randint(20, 400), 'application/javascript')
            t += random.uniform(20, 120)
        if hour == 2:
            http(pp, dt('2026-11-19 02:12:06').timestamp(), 'forum-invite.example', '192.0.2.80',
                 '/files/forum-invitation.pdf.hta', '10.10.6.31', HTA_WEB.encode(), 'application/hta')
        if hour == 4:
            syn_retries(pp, dt('2026-11-19 04:20:48').timestamp(), PROXY, 51544, '198.51.100.180', 80, waits=(1, 2, 4, 8, 16))
        pp.close()

    for name, data in (('forum-invitation.pdf.hta (mail)', HTA.encode()), ('forum-invitation.pdf.hta (web)', HTA_WEB.encode())):
        print(hashlib.md5(data).hexdigest(), name)
    ```

```sh
cd ~/lab44                    # 이 회차의 스크립트와 4.1강의 hops.py를 모두 여기에 둬요
python3 mk44.py data
md5sum data/*.pcap data/proxy/*.pcap
```

**(직접 실행 결과)**

```text
ad885ea97c557b73c2819ddee0f4379d forum-invitation.pdf.hta (mail)
aeb6384a366671513f10a3256a1b1468 forum-invitation.pdf.hta (web)
d7ff58fff7df1a2f1722e929e9bb8ee6  data/dmz-smtp_2026-11-16_22.pcap
94cb713c64211ebca9f0d6ada81d75b3  data/edge-dns_2026-11-18_20.pcap
f88b786bcfcaeec1c73a0a75f5ae9dc7  data/proxy/proxy01-p80_20261119_0100.pcap
57591331ed46ea065b088c87f12d11c6  data/proxy/proxy01-p80_20261119_0200.pcap
c4ceb8313f8cbbe50dccf8c066e45a39  data/proxy/proxy01-p80_20261119_0300.pcap
a63fafe50c7ab4d3a88e2875503da687  data/proxy/proxy01-p80_20261119_0400.pcap
```

첫 두 줄은 스크립트가 알려 주는 "정답" 해시예요. 실습 중에 꺼낸 파일과 맞춰 볼 때 쓰고, 처음 풀 때는 가려 두세요. 실제 사건처럼 하려면 증거 파일을 읽기 전용으로 바꾸고(`chmod -w`) 해시를 기록한 뒤 시작해요(1.10강).

!!! warning "[주의] 만든 데이터의 한계"
    실제 MTA가 아니라 스크립트가 머리글을 써 넣었기 때문에, 시간 간격과 서버 응답이 실제보다 단순해요. 그래도 **도구가 읽는 형식은 실제와 같아서**, 아래의 도구 동작(이름 붙이기, 확장자 판단, 로그 필드)은 실제 캡처에서도 똑같이 나타나요.

## 5. 1단계: 캡처 훑기 { #step1-triage }

```sh
cd ~/lab44/data
capinfos -c -s -a -e -u dmz-smtp_2026-11-16_22.pcap
tshark -r dmz-smtp_2026-11-16_22.pcap -q -z endpoints,ip
```

**(직접 실행 결과, 일부)**

```text
Number of packets:   18 k
File size:           2154 kB
Capture duration:    576020.185715 seconds
First packet time:   2026-11-15 22:57:00.000000
Last packet time:    2026-11-22 14:57:20.185715

                       |  Packets  | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |
203.0.113.25                9407       1166918       4702          606183        4705          560735
203.0.113.80                9304        688496       9304          688496           0               0
192.0.2.201                 4652        344248          0               0        4652          344248
198.51.100.77               4652        344248          0               0        4652          344248
10.10.1.40                  4630        594315       2178          169855        2452          424460
198.51.100.40               1982        213011       1033          134771         949           78240
198.51.100.25               1394        192506        750          142398         644           50108
```

`capinfos`는 UTC로 찍어요. 22:57 UTC는 한국 시각 월요일 07:57이고, 14:57 UTC는 일요일 23:57이에요.

맨 위의 `203.0.113.25`(중계 서버)는 예상대로예요. 모든 메일이 지나가니까요. 사내 메일함 서버 `10.10.1.40`도 자연스럽습니다. 그런데 **두 번째가 웹 서버** `203.0.113.80`이에요. 보낸 패킷만 9,304개이고 **받은 것은 0개**입니다. 무엇을 보냈는지 봐요.

```sh
TZ=UTC tcpdump -n -r dmz-smtp_2026-11-16_22.pcap 'host 203.0.113.80' | head -3
TZ=UTC tcpdump -n -r dmz-smtp_2026-11-16_22.pcap 'host 203.0.113.80' | awk '{print $5, $7}' | sort | uniq -c
```

**(직접 실행 결과)**

```text
14:07:12.710047 IP 203.0.113.80.36827 > 192.0.2.201.25: Flags [S], seq 760151457, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
14:07:13.710047 IP 203.0.113.80.36827 > 192.0.2.201.25: Flags [S], seq 760151457, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
14:07:14.528529 IP 203.0.113.80.51898 > 198.51.100.77.25: Flags [S], seq 237483752, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
   4652 192.0.2.201.25: [S],
   4652 198.51.100.77.25: [S],
```

웹 서버가 **바깥의 두 메일 서버 25번에 SYN만** 계속 보내고 있어요. 첫 시도는 11-18 14:07 UTC(수요일 23:07 KST)이고, 같은 순서 번호의 SYN이 1초, 2초, 4초 뒤에 다시 나가는 것은 응답이 없어서 재전송한 거예요. 5분마다 되풀이됩니다. 응답이 하나도 없는 것은 방화벽이 DMZ 웹 서버의 바깥 25번 연결을 막고 있기 때문으로 보여요(캡처 지점이 방화벽 안쪽).

- **해석.** 웹 서버가 메일을 직접 보내려 한다는 것 자체가 이상해요. 웹 문의 양식의 설정 실수일 수도 있지만, 웹 셸이나 스팸 발송 도구가 심어졌을 때 흔히 보이는 모습이기도 합니다. 피싱 메일과는 별개의 일일 수 있어도, **따로 조사할 일**로 적어 둬요(11절).
- **교훈.** "많이 보낸 순서"는 막힌 연결 시도처럼 **내용 없는 패킷**에도 부풀어요. 순위표를 보면 바이트, 패킷, 세션 수를 같이 보고, 받은 쪽이 0인지도 확인합니다.

## 6. 2단계: NetworkMiner로 훑기 { #step2-networkminer }

4.3강에서 설치한 NetworkMiner 3.2 무료판으로 메일 캡처를 열어요(이 파일은 pcap 형식이라 무료판으로 열려요). 일주일치를 읽는 데 이 환경에서 1분이 채 걸리지 않았습니다.

### 6.1 Hosts: 이름은 상대가 말한 것 { #hosts }

![NetworkMiner Hosts 탭. 15개 호스트. 192.0.2.147 [forum-invite.example], 192.0.2.150 [localhost], 응답이 없는 192.0.2.201과 198.51.100.77은 회색. 펼친 203.0.113.80은 Sent 9304 packets, Received 0 packets, Incoming sessions 0, Outgoing sessions 0](../../../assets/network-forensics/networkminer-mail-hosts.png){ loading=lazy }

**(직접 확인)** 몇 가지가 눈에 띄어요.

- 펼친 `203.0.113.80`은 **Sent 9304 packets, Received 0 packets**, 세션 0개예요. 5절과 같은 결론이 화면 하나로 나옵니다. 응답하지 않은 `192.0.2.201`과 `198.51.100.77`은 회색으로 표시돼요.
- 대괄호 안의 이름은 DNS 조회 결과가 아니라 **상대가 SMTP `EHLO`에서 스스로 말한 이름**이에요. `192.0.2.147 [forum-invite.example]`은 "나는 forum-invite.example이다"라고 **주장**했다는 뜻이고, `192.0.2.150 [localhost]`는 EHLO에 `localhost`라고 적었다는 뜻입니다. 이 표를 근거로 "forum-invite.example의 서버는 192.0.2.147"이라고 쓰면 안 돼요.
- 대부분 `(Linux)`로 추정했는데, 이번 데이터에서는 TTL과 TCP 옵션을 그렇게 만들었기 때문이에요. 운영체제 추정은 4.3강에서 본 것처럼 참고만 합니다.

### 6.2 Files: 확장자 열을 믿지 마세요 { #files }

Files 탭에는 파일이 396개 있어요. 일주일치 메일이니 직접 훑기는 어렵습니다. 위험한 형식을 찾을 때 흔히 **Extension 열로 정렬**하는데, 여기서 함정이 있어요.

![NetworkMiner Files 탭에 키워드 hta를 넣은 결과. forum-invitation.pdf.hta와 forum-invitation.pdf[1].hta가 두 번씩, 모두 Extension 열은 html, 크기 460 B, 출발지는 192.0.2.147 [forum-invite.example]→203.0.113.25 그리고 203.0.113.25→10.10.1.40](../../../assets/network-forensics/networkminer-mail-files-hta.png){ loading=lazy }

**(직접 확인)** 키워드 칸에 `hta`를 넣으면 네 줄이 나와요. 파일 이름은 `forum-invitation.pdf.hta`인데 **Extension 열은 `html`**입니다. NetworkMiner가 파일 내용(맨 앞이 `<html>`)을 보고 정한 값이에요. 그래서 Extension 열을 정렬해 `hta`를 찾으면 **아무것도 안 나오고**, 이 파일은 평범한 HTML 메일 본문 20개 사이에 섞여 버립니다. 디스크에 꺼낸 파일 이름에는 `.hta`가 그대로 남아 있었어요.

```text
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/10.10.1.40/TCP-25/forum-invitation.pdf[1].hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/10.10.1.40/TCP-25/forum-invitation.pdf.hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/203.0.113.25/TCP-25/forum-invitation.pdf[1].hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/203.0.113.25/TCP-25/forum-invitation.pdf.hta
```

**같은 파일이 네 번** 나온 이유도 알아 둬요. 메일 두 통이 각각 **두 구간**(인터넷 → 중계 서버, 중계 서버 → 메일함 서버)을 지나갔고, 캡처 지점이 두 구간을 다 봤기 때문이에요. 메시지 수(282)도 같은 이유로 실제 메일 수의 약 두 배입니다.

HTA(HTML Application)는 Windows의 `mshta.exe`가 실행하는 HTML 파일이에요. 브라우저의 보안 제한 없이 스크립트를 돌릴 수 있어서, 첨부로 오면 거의 항상 위험 신호입니다. 이름의 `.pdf.hta`는 **이중 확장자**로, 확장자를 숨기는 설정의 Windows에서는 `forum-invitation.pdf`로 보여요.

그 밖에 이번 데이터에서 확인한 것:

- `.xlsx` 첨부는 Extension 열에 `zip`으로 나와요(xlsx는 실제로 zip 파일이라서).
- 한글 제목은 파일 이름에서 빠지거나(`2026111523.eml`처럼 날짜로 대체) 4.3강처럼 `?`로 보였어요.
- `Undelivere.delivery-status`, `Undelivere.rfc822` 같은 파일은 반송 메일의 부분이에요(9절).

### 6.3 Messages: 메일 머리글과 첨부 { #messages }

Messages 탭의 키워드 칸에 `forum-invite`를 넣었어요.

![NetworkMiner Messages 탭. forum-invite 필터로 4개 메시지(프레임 6956, 6990, 7031, 7065). 첫 줄 선택. 오른쪽 머리글에 Received from web-sm412.mail.free…, From AMF 2027 Secretariat, To jkim@corp.example, Subject Invitation: Advanced Mate…, 본문은 Dear ???, You are invited to speak…, 첨부 목록에 Invitation.html, forum-invitation.pdf.hta, Invitation.eml과 [1]이 붙은 같은 이름들](../../../assets/network-forensics/networkminer-mail-messages.png){ loading=lazy }

**(직접 확인)**

- 받는 사람이 `jkim@corp.example`처럼 **이름 없이 주소만** 있어요. 사내에서 오가는 다른 메일은 모두 `김지수 <jkim@corp.example>` 형식이었습니다. 받는 사람 목록을 사서 쓰거나 긁어 모은 대량 발송에서 흔한 모습이에요.
- 본문의 "Dear ???"는 한글 이름이 Mono에서 `?`로 보인 것이에요(4.3강).
- 첨부 칸에는 선택한 메시지의 것 말고도 `[1]`이 붙은 같은 이름의 항목까지 함께 보였어요. 어느 메시지의 첨부인지는 Files 탭의 **프레임 번호**로 확인하는 편이 안전합니다.
- `Invitation.html`과 `.eml`이 따로 생기는 것은 `multipart/alternative`(같은 내용의 텍스트판과 HTML판, 4.2강) 때문이에요. 첨부처럼 보여도 본문입니다.

NetworkMiner는 여기까지 몇 분이면 와요. 다음 단계는 같은 결과를 **명령줄로 다시** 얻는 거예요. 도구 하나의 화면만으로 결론을 내지 않기 위해서이고, 결과를 보고서에 붙일 표로 남기기 위해서이기도 합니다.

## 7. 3단계: 명령줄로 메일 목록 만들기 { #step3-cli }

### 7.1 tshark로 메일 꺼내기 { #tshark-imf }

```sh
mkdir -p ~/lab44/work/imf && cd ~/lab44/work
tshark -r ../data/dmz-smtp_2026-11-16_22.pcap -q --export-objects imf,imf
ls imf | wc -l
ls imf | head -3
```

**(직접 실행 결과)**

```text
290
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(1).eml
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(10).eml
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(11).eml
```

tshark는 `.eml` 파일 이름을 **제목 머리글을 디코딩하지 않은 채** 붙이고, 같은 제목에는 `(1)`, `(2)`를 달아요. 위 이름은 한글 제목 "견적서 송부드립니다"의 RFC 2047 인코딩이에요. 이름만으로는 어느 연결의 메일인지 알 수 없어요.

290개는 SMTP로 옮겨진 메시지 282개에, 반송 메일 안에 **통째로 들어 있는 원래 메일**(`message/rfc822`) 8개가 더해진 수예요.

### 7.2 표로 만들기: 두 번 잡힌 메일 합치기 { #mail-table }

꺼낸 `.eml`을 읽어 한 줄에 메일 하나씩 보여 주는 짧은 스크립트예요. **같은 Message-ID와 받는 사람**이면 두 구간에서 두 번 잡힌 같은 메일로 보고 하나만 남깁니다.

??? example "mails44.py"
    ```python
    #!/usr/bin/env python3
    """mails44.py: list .eml files (e.g. from tshark --export-objects imf) one line per message,
    dropping the second copy of a message that was captured twice (same Message-ID and To).
    Usage: python3 mails44.py DIR [--attachments]"""
    import sys, os, hashlib, signal
    from email import policy
    from email.parser import BytesParser
    from email.utils import parsedate_to_datetime
    from datetime import timezone

    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # quiet exit when piped into head
    seen, rows = set(), []
    for name in sorted(os.listdir(sys.argv[1])):
        msg = BytesParser(policy=policy.default).parse(open(os.path.join(sys.argv[1], name), 'rb'))
        if msg['Message-ID'] is None:
            continue
        key = (msg['Message-ID'], str(msg['To']))
        if key in seen:
            continue
        seen.add(key)
        when = parsedate_to_datetime(msg['Date']).astimezone(timezone.utc)
        atts = []
        for part in msg.walk():
            fn = part.get_filename()
            if fn and not part.is_multipart():
                data = part.get_payload(decode=True) or b''
                atts.append((fn, part.get_content_type(), len(data), hashlib.md5(data).hexdigest()))
        rows.append((when, str(msg['From']), str(msg['To']), str(msg['Subject']), atts))

    rows.sort(key=lambda r: r[0])
    for when, frm, to, subj, atts in rows:
        if '--attachments' in sys.argv:
            for fn, ctype, size, md5 in atts:
                print(f'{when:%m-%d %H:%M}Z  {md5}  {size:>6}  {ctype:<24} {fn}  <- {frm}')
        else:
            print(f'{when:%m-%d %H:%M}Z  {frm[:38]:<38}  {to[:28]:<28}  {subj[:40]}  [{len(atts)}]')
    print(f'# {len(rows)} messages', file=sys.stderr)
    ```

```sh
python3 ../mails44.py imf > mails.txt
head -3 mails.txt
python3 ../mails44.py imf --attachments 2>/dev/null | awk '{print $5}' | sort | uniq -c
```

**(직접 실행 결과)**

```text
# 145 messages
11-15 22:57Z  Materials Weekly <news@mailer.example>  조민호 <mhcho@corp.example>      Materials Weekly - 이번 주 소식  [0]
11-15 23:50Z  박지현 <jhpark@vendor.example>             조민호 <mhcho@corp.example>      Re: 납기 일정 확인  [1]
11-15 23:54Z  Emily Chen <e.chen@partner-lab.example  강동욱 <dwkang@corp.example>     세금계산서 발행 안내  [1]
      2 application/hta
     22 application/pdf
     14 application/vnd.openxmlformats-officedocument.spreadsheetml.sheet
      1 image/png
```

282개가 145개로 줄었어요(실제 메일 141통 + 반송 안의 원래 메일 4통). 첨부 형식을 세어 보니 `application/hta` 두 개가 바로 보입니다.

!!! warning "[주의] 이중 확장자와 `grep -v`"
    "PDF와 엑셀은 흔하니 빼고 보자"며 아래처럼 거르면 **HTA까지 사라져요.** 파일 이름 `forum-invitation.pdf.hta`에 `.pdf`가 들어 있으니까요.

    ```sh
    python3 ../mails44.py imf --attachments 2>/dev/null | grep -v -E '\.pdf|\.xlsx'
    ```

    **(직접 실행 결과)**

    ```text
    11-17 05:12Z  120698df5f81e7be9e7d6d9dfc5b39aa     439  image/png                image001.png  <- 조민호 <mhcho@corp.example>
    ```

    거를 때는 **끝**을 기준으로 하세요(`'\.pdf  <-'`처럼 뒤의 구분자까지 넣거나, 형식 열로 거르기). 공격자가 이중 확장자를 쓰는 이유가 바로 사람과 도구의 이런 습관이에요.

```sh
grep -i hta <(python3 ../mails44.py imf --attachments 2>/dev/null)
grep Invitation mails.txt
```

**(직접 실행 결과)**

```text
11-19 01:10Z  ad885ea97c557b73c2819ddee0f4379d     460  application/hta          forum-invitation.pdf.hta  <- AMF 2027 Secretariat <secretariat@forum-invite.example>
11-19 01:10Z  ad885ea97c557b73c2819ddee0f4379d     460  application/hta          forum-invitation.pdf.hta  <- AMF 2027 Secretariat <secretariat@forum-invite.example>
11-19 01:10Z  AMF 2027 Secretariat <secretariat@foru  jkim@corp.example             Invitation: Advanced Materials Forum 202  [1]
11-19 01:10Z  AMF 2027 Secretariat <secretariat@foru  yhan@corp.example             Invitation: Advanced Materials Forum 202  [1]
```

찾았어요. 두 사람에게 같은 첨부(MD5 `ad885ea9…`)가 갔습니다. 표의 시각 01:10Z는 **보낸 쪽이 적은 `Date:` 머리글**이라 믿을 수 없어요. 실제로 회사에 들어온 시각은 8절에서 봅니다. 본문에는 "첨부가 안 열리면 콘텐츠를 사용하도록 허용하거나 백업본을 받으라"며 `http://forum-invite.example/files/forum-invitation.pdf.hta` 링크가 있었어요.

### 7.3 Zeek로 확인하기 { #zeek }

```sh
mkdir -p zeek && cd zeek
docker run --rm -v ~/lab44/data:/d:ro -v $PWD:/o -w /o zeek/zeek:9.0.1 \
  zeek -C -r /d/dmz-smtp_2026-11-16_22.pcap policy/frameworks/files/hash-all-files
zeek-cut -d ts id.orig_h id.resp_h helo mailfrom rcptto path < smtp.log | grep forum
zeek-cut -d ts mime_type filename md5 < files.log | grep -i hta
```

**(직접 실행 결과)**

```text
2026-11-19T01:51:58+0000	192.0.2.147	203.0.113.25	forum-invite.example	secretariat@forum-invite.example	jkim@corp.example	203.0.113.25,192.0.2.147,192.0.2.212
2026-11-19T01:51:59+0000	203.0.113.25	10.10.1.40	mx1.corp.example	secretariat@forum-invite.example	jkim@corp.example	10.10.1.40,203.0.113.25,192.0.2.147,192.0.2.212
2026-11-19T01:55:31+0000	192.0.2.147	203.0.113.25	forum-invite.example	secretariat@forum-invite.example	yhan@corp.example	203.0.113.25,192.0.2.147,192.0.2.212
2026-11-19T01:55:32+0000	203.0.113.25	10.10.1.40	mx1.corp.example	secretariat@forum-invite.example	yhan@corp.example	10.10.1.40,203.0.113.25,192.0.2.147,192.0.2.212

2026-11-19T01:51:58+0000	text/html	forum-invitation.pdf.hta	ad885ea97c557b73c2819ddee0f4379d
2026-11-19T01:52:00+0000	text/html	forum-invitation.pdf.hta	ad885ea97c557b73c2819ddee0f4379d
2026-11-19T01:55:31+0000	text/html	forum-invitation.pdf.hta	ad885ea97c557b73c2819ddee0f4379d
2026-11-19T01:55:32+0000	text/html	forum-invitation.pdf.hta	ad885ea97c557b73c2819ddee0f4379d
```

(시각을 읽기 쉽게 하려고 `zeek-cut -d`를 썼어요. 출력의 줄 사이 빈 줄은 두 명령을 구분하려고 넣은 거예요.)

- `ts`는 **연결이 시작된 실제 시각**이에요. 김지수 님 메일은 01:51:58 UTC(10:51:58 KST), 한영희 님 메일은 01:55:31 UTC(10:55:31 KST)에 들어왔습니다.
- `files.log`의 `mime_type`도 **`text/html`**이에요. Zeek도 메일이 적은 `Content-Type: application/hta`가 아니라 내용으로 형식을 정해요. 형식으로 거르면 HTA가 HTML에 묻힙니다. **파일 이름으로도** 찾으세요.
- `path`는 Received 머리글에 적힌 IP를 **위에서부터** 모은 것이에요. 마지막의 `192.0.2.212`는 머리글에 적혀 있을 뿐, 캡처에서 실제로 연결한 곳이 아니에요. 다음 절에서 이 줄이 가짜인지 봅니다.

!!! tip "Zeek `smtp.log`의 `rcptto`는 받아들여진 주소만이 아니에요"
    이번 데이터의 사전 공격(`192.0.2.150`, 없는 주소 8개에 RCPT)도 `rcptto`에 주소 8개가 모두 찍혀요. 서버가 `550`으로 거절했는지는 이 필드로 알 수 없고, `last_reply`가 `221 Bye`(DATA 없이 끝남)인 것 같은 다른 단서로 판단해야 해요.

## 8. 4단계: 피싱 메일의 머리글 읽기 { #step4-headers }

4.1강의 `hops.py`로 Received 줄을 오래된 것부터 보고, 머리글 윗부분도 직접 봐요. 중계 서버 → 메일함 서버 구간에서 꺼낸 사본을 써요(중계 서버가 붙인 줄까지 들어 있어서).

```sh
cd ~/lab44/work/imf
grep -l forum-invite * | while IFS= read -r f; do echo "== $f"; grep -m1 '^To:' "$f"; python3 ../../hops.py "$f"; done
sed -n '1,12p' 'Invitation%3a Advanced Materials Forum 2027 (Seoul)(1).eml'
```

**(직접 실행 결과)**

```text
== Invitation%3a Advanced Materials Forum 2027 (Seoul)(1).eml
To: jkim@corp.example
1. 2026-11-19 01:10:50Z         by smtp118.mail.freemail.example from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])
2. 2026-11-19 01:51:58Z +2468s  by mx1.corp.example       from forum-invite.example (unknown [192.0.2.147])
== Invitation%3a Advanced Materials Forum 2027 (Seoul)(2).eml
To: yhan@corp.example
1. 2026-11-19 01:10:50Z         by smtp118.mail.freemail.example from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])
== Invitation%3a Advanced Materials Forum 2027 (Seoul)(3).eml
To: yhan@corp.example
1. 2026-11-19 01:10:50Z         by smtp118.mail.freemail.example from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])
2. 2026-11-19 01:55:31Z +2681s  by mx1.corp.example       from forum-invite.example (unknown [192.0.2.147])
== Invitation%3a Advanced Materials Forum 2027 (Seoul).eml
To: jkim@corp.example
1. 2026-11-19 01:10:50Z         by smtp118.mail.freemail.example from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])

Authentication-Results: mx1.corp.example; spf=none smtp.mailfrom=forum-invite.example; dkim=none; dmarc=none header.from=forum-invite.example
Received: from forum-invite.example (unknown [192.0.2.147])
	by mx1.corp.example (Postfix) with ESMTP id 6GTsLcNCSB3vgx
	for <jkim@corp.example>; Thu, 19 Nov 2026 01:51:58 +0000
Received: from web-sm412.mail.freemail.example (web-sm412.mail.freemail.example [192.0.2.212])
	by smtp118.mail.freemail.example (Freemail SMTP Server) with ESMTPA id 8f3c1e0a;
	Thu, 19 Nov 2026 01:10:50 +0000 (UTC)
From: AMF 2027 Secretariat <secretariat@forum-invite.example>
To: jkim@corp.example
Subject: Invitation: Advanced Materials Forum 2027 (Seoul)
Date: Thu, 19 Nov 2026 01:10:47 +0000
Message-ID: <1763514647.88213.web-sm412@mail.freemail.example>
```

Received 줄이 하나뿐인 사본은 인터넷 → 중계 서버 구간에서 잡은 것이에요(중계 서버가 줄을 붙이기 **전**).

4.1강의 원칙대로, **우리 서버가 쓴 줄부터 믿고** 아래로 내려가요.

1. **믿을 수 있는 줄.** 우리 중계 서버 `mx1`이 쓴 2번 줄: 01:51:58 UTC에 `192.0.2.147`이 접속했고, 역방향 조회(PTR)가 없어 `unknown`, EHLO로는 `forum-invite.example`이라고 말했어요. 이 IP는 캡처에서 실제 TCP 연결의 출발지와 같습니다(7.3절).
2. **의심스러운 줄.** 그 아래 1번 줄은 "무료 메일 서비스(`freemail.example`) 안에서 01:10:50에 오갔다"고 말해요. 그런데:
    - **두 메일의 1번 줄이 글자 하나, 초 하나까지 똑같아요.** 같은 시스템에서 따로 보낸 두 메일이라면 접수 번호(`id`)와 시각이 달라야 합니다. 한 번 만든 머리글을 **복사해 붙였다**고 보는 편이 자연스러워요.
    - 1번 줄 뒤 **41분(2,468초), 45분(2,681초)** 동안 메일이 어디 있었는지 설명이 없어요. 무료 메일 서비스에서 나온 메일이라면 다음 줄은 그 서비스의 발송 서버여야 하는데, 다음 줄은 PTR도 없는 `192.0.2.147`이 **`forum-invite.example`이라고 자칭하며** 직접 들어온 기록이에요. 무료 메일 서비스가 남의 도메인 이름을 대며 PTR 없는 서버에서 메일을 내보낼 리는 거의 없습니다.
    - From 도메인(`forum-invite.example`)과 Message-ID 도메인(`mail.freemail.example`)이 달라요.
    - Message-ID 앞의 `1763514647`을 Unix 시각으로 풀면 `2025-11-19 01:10:47 UTC`, **정확히 1년 전**이에요(`date -u -d @1763514647`). 오래된 진짜 메일의 머리글을 가져와 날짜만 고쳐 쓴 흔적일 수 있어요(추정).
3. **인증 결과.** `spf=none`, `dkim=none`, `dmarc=none`이에요. `forum-invite.example`은 SPF도 DMARC도 없는 도메인이라, 누가 어디서 보내든 "위조"라고 판정할 기준 자체가 없습니다. 통과도 실패도 아닌 "판단 불가"예요.

**결론.** 1번 줄(무료 메일 서비스)은 **위조**로 봅니다. 확인할 수 있는 마지막 지점은 **`192.0.2.147`이 01:51:58 UTC와 01:55:31 UTC에 우리 중계 서버로 직접 보냈다**는 것이고, 이 IP가 사실상의 발송지예요. 보고서에는 "무료 메일 서비스 경유로 보이도록 위조된 머리글이 있음"과 "실제 접속지는 PTR 없는 192.0.2.147"을 함께 적어요.

## 9. 5단계: 반송 메일이 말해 주는 것 { #step5-backscatter }

메일 목록에는 "Undelivered Mail Returned to Sender"가 몇 통 있었어요. 피싱과 직접 관계는 없어 보여도, 일주일치 캡처를 볼 때 자주 마주치니 읽는 법을 익혀 둬요.

```sh
cd ~/lab44/work
grep -E 'Undeliver|Overdue' mails.txt
```

**(직접 실행 결과)**

```text
11-17 13:04Z  Corp Billing <jkim@corp.example>        user463@remote-b.example      Overdue invoice - action required  [0]
11-17 13:05Z  MAILER-DAEMON@mail.remote-b.example     jkim@corp.example             Undelivered Mail Returned to Sender  [0]
11-17 14:21Z  Corp Billing <yhan@corp.example>        user829@remote-a.example      Overdue invoice - action required  [0]
11-17 14:21Z  MAILER-DAEMON@mx.remote-a.example       yhan@corp.example             Undelivered Mail Returned to Sender  [0]
11-18 02:09Z  Corp Billing <sjlee@corp.example>       user559@remote-b.example      Overdue invoice - action required  [0]
11-18 02:10Z  MAILER-DAEMON@mail.remote-b.example     sjlee@corp.example            Undelivered Mail Returned to Sender  [0]
11-18 03:46Z  Corp Billing <dwkang@corp.example>      user789@remote-c.example      Overdue invoice - action required  [0]
11-18 03:47Z  MAILER-DAEMON@mx2.remote-c.example      dwkang@corp.example           Undelivered Mail Returned to Sender  [0]
```

반송 메일은 `multipart/report` 형식이고, 세 부분으로 되어 있어요. 사람이 읽는 설명(`text/plain`), 기계가 읽는 상태(`message/delivery-status`), 그리고 **돌려보낸 원래 메일**(`message/rfc822`)이에요. NetworkMiner가 `.delivery-status`, `.rfc822` 파일을 따로 꺼낸 것이 이 부분들입니다. 원래 메일의 머리글을 봐요.

```text
Received: from [192.0.2.181] by mail.remote-b.example with ESMTP; Tue, 17 Nov
 2026 13:05:00 +0000
From: Corp Billing <jkim@corp.example>
To: user463@remote-b.example
Subject: Overdue invoice - action required
```

**(직접 실행 결과, 김지수 님에게 온 반송의 원래 메일)** "우리 직원이 보낸 연체 청구서"라는데, 원래 메일은 **우리 중계 서버를 거친 적이 없어요.** 남의 서버(`mail.remote-b.example`)에 `192.0.2.181`이 직접 넣은 메일이고, 25번 캡처에도 그 메일이 **나간** 기록이 없습니다. 누군가 우리 직원 주소를 보낸 사람으로 **사칭해** 스팸을 뿌렸고, 받는 주소가 없어서 반송이 **사칭된 주소로** 돌아온 거예요. 이것을 **백스캐터(backscatter)**라고 해요.

- 반송 6건 중 4건(실제 직원 주소)은 메일함까지 갔고, `payment@`, `billing@` 같은 없는 주소 앞으로 온 2건은 중계 서버가 RCPT 단계에서 `550`으로 거절했어요.
- **해석.** 우리 도메인이 사칭에 쓰이고 있다는 증거예요. `corp.example`의 DMARC 정책이 `p=none`이거나 아예 없으면, 받는 쪽이 이런 위조 메일을 거르지 못해요. 피싱 대응과 별개로 DMARC를 `quarantine`이나 `reject`로 올릴지 검토할 근거가 됩니다(4.1강).
- 사칭된 직원(김지수, 한영희)이 피싱을 받은 사람과 겹치는 것은 이번 사례에서 **우연일 수도** 있어요. 겹친다는 사실만으로 같은 공격자라고 단정하지 마세요.

## 10. 6단계: 패시브 DNS로 링크 속 도메인 보기 { #step6-passive-dns }

### 10.1 패시브 DNS란 { #what-is-pdns }

**패시브 DNS(passive DNS)**는 네트워크에서 오가는 DNS **응답**을 엿들어 "언제, 어떤 이름이, 어떤 값으로 풀렸는지"를 쌓아 둔 기록이에요. 질의를 새로 보내지 않으니 공격자에게 들킬 일이 없고, 지금은 바뀌어 버린 **과거의 주소**도 남아 있어요.

**비유: 전화번호 안내 기록.** 누가 114에 물을 때마다 "그때 그 가게 번호는 이것이었다"를 적어 두는 장부예요. 가게가 번호를 바꿔도, 그 날 사람들이 어느 번호로 걸었는지는 장부에 남습니다.

**비유가 안 맞는 곳.** 사내 DNS 캐시 서버 바깥쪽에서 엿들으면, 누가(어느 PC가) 물었는지는 안 보이고 **캐시 서버가 물은 것**만 보여요. 그리고 캐시에 남아 있는 동안(TTL)에는 같은 이름을 다시 묻지 않으니, 질의 횟수는 실제 사용 횟수보다 훨씬 적어요.

오픈 소스로는 gamelinux의 `passivedns`가 이런 로그를 `시각||클라이언트||서버||클래스||이름||형식||값||TTL||횟수` 형식으로 남겨요. Zeek의 `dns.log`도 같은 역할을 하고, 인터넷 전체를 모은 상용 패시브 DNS 데이터베이스도 있어요. 이번 실습에서는 같은 형식의 로그를 tshark로 직접 만듭니다. 같은 (이름, 값) 짝은 처음 볼 때 한 번 적고, 24시간이 지나 다시 나오면 또 적어요(이 규칙은 이 스크립트의 것이고, 도구마다 달라요).

??? example "pdns44.py"
    ```python
    #!/usr/bin/env python3
    """pdns44.py: turn DNS answers in a pcap into a passive-DNS style log (one line per answer).
    A (name, type, answer) pair is printed when first seen, and again if it comes back after 24 hours.
    Format: ts||client||server||IN||name.||A||answer||ttl||count
    Usage: python3 pdns44.py file.pcap > pdns.log"""
    import sys, subprocess
    out = subprocess.run(['tshark', '-r', sys.argv[1], '-Y', 'dns.flags.response == 1 && dns.count.answers > 0',
                          '-T', 'fields', '-E', 'separator=/t', '-e', 'frame.time_epoch', '-e', 'ip.dst', '-e', 'ip.src',
                          '-e', 'dns.qry.name', '-e', 'dns.a', '-e', 'dns.resp.ttl'], capture_output=True, text=True).stdout
    last = {}
    for line in out.splitlines():
        ts, client, server, name, answers, ttls = line.split('\t')
        for ip, ttl in zip(answers.split(','), ttls.split(',')):
            key = (name, 'A', ip)
            if key in last and float(ts) - last[key] < 86400:
                continue
            last[key] = float(ts)
            print(f'{float(ts):.6f}||{client}||{server}||IN||{name}.||A||{ip}||{ttl}||1')
    ```

### 10.2 도메인 찾기 { #pdns-lookup }

```sh
cd ~/lab44/work
python3 ../pdns44.py ../data/edge-dns_2026-11-18_20.pcap > pdns_edge_2026-11-18_20.log
wc -l pdns_edge_2026-11-18_20.log
grep forum-invite pdns_edge_2026-11-18_20.log
date -u -d @1795054325; date -u -d @1795062047
```

**(직접 실행 결과)**

```text
32 pdns_edge_2026-11-18_20.log
1795054325.042690||203.0.113.53||198.51.100.53||IN||forum-invite.example.||A||192.0.2.80||300||1
1795062047.022410||203.0.113.53||198.51.100.53||IN||forum-invite.example.||A||198.51.100.180||300||1
Thu Nov 19 02:12:05 UTC 2026
Thu Nov 19 04:20:47 UTC 2026
```

- DNS 응답 1,130개가 32줄로 줄었어요. 패시브 DNS는 "모든 질의"가 아니라 **"풀린 값의 변화"**를 남기는 기록이에요.
- `forum-invite.example`은 **11:12:05 KST에 `192.0.2.80`**, **13:20:47 KST에 `198.51.100.180`**으로 풀렸어요. 두 시간 사이에 주소가 바뀌었고, TTL은 300초(5분)로 짧아요.
- 메일을 보낸 `192.0.2.147`과도 다른 주소예요. 발송, 첫 번째 내려받기, 두 번째 내려받기가 **모두 다른 IP**입니다.
- **해석.** TTL이 짧고 주소가 자주 바뀌는 것만으로 악성이라고 할 수는 없어요(정상 CDN도 그래요). 하지만 갓 쓰기 시작한 도메인이 몇 시간 만에 서버를 옮겼다면, 차단 목록에는 **이름과 두 IP를 모두** 넣고 프록시 기록도 두 IP로 찾아야 합니다.
- 메일이 들어온 10:51~10:55 무렵에는 `forum-invite.example`의 **A 레코드 응답이 없어요.** 중계 서버의 SPF 확인(TXT 질의)이 있었다면 그것은 값이 없는 응답이라 이 로그에 남지 않습니다. "로그에 없음"은 "질의 없음"이 아니에요.

## 11. 7단계: 프록시 캡처에서 내려받기 찾기 { #step7-proxy }

### 11.1 여러 파일을 걸러 합치기 { #filter-merge }

프록시 캡처는 한 시간에 하나씩 네 개예요. 실제로는 수백 개일 수 있으니 **반복문으로 거르고, 결과만 합치는** 습관을 들여요(1.14강, 4.12강).

```sh
cd ~/lab44/work && mkdir -p sub
for f in ../data/proxy/proxy01-p80_*.pcap; do
  tcpdump -n -r "$f" -w "sub/$(basename "$f" .pcap).forum.pcap" 'host 192.0.2.80 or host 198.51.100.180'
done
ls -l sub
mergecap -F pcap -w forum_all.pcap sub/*.forum.pcap
md5sum forum_all.pcap
TZ=UTC tcpdump -n -r forum_all.pcap
```

**(직접 실행 결과, 일부)**

```text
-rw-r--r-- 1 tcpdump tcpdump   24 Dec 12 02:55 proxy01-p80_20261119_0100.forum.pcap
-rw-r--r-- 1 tcpdump tcpdump 1697 Dec 12 02:55 proxy01-p80_20261119_0200.forum.pcap
-rw-r--r-- 1 tcpdump tcpdump   24 Dec 12 02:55 proxy01-p80_20261119_0300.forum.pcap
-rw-r--r-- 1 tcpdump tcpdump  564 Dec 12 02:55 proxy01-p80_20261119_0400.forum.pcap
7449d9fef6bd8fc17bf7ac3df79f44ee  forum_all.pcap
02:12:06.000000 IP 10.10.3.8.38134 > 192.0.2.80.80: Flags [S], seq 256369523, …
02:12:06.015000 IP 192.0.2.80.80 > 10.10.3.8.38134: Flags [S.], seq 743809825, ack 256369524, …
02:12:06.174168 IP 10.10.3.8.38134 > 192.0.2.80.80: Flags [P.], seq 1:344, ack 1, win 501, length 343: HTTP: GET /files/forum-invitation.pdf.hta HTTP/1.1
02:12:06.208193 IP 192.0.2.80.80 > 10.10.3.8.38134: Flags [P.], seq 1:591, ack 344, win 501, length 590: HTTP: HTTP/1.1 200 OK
…
04:20:48.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
04:20:49.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
04:20:51.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
04:20:55.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
04:21:03.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
04:21:19.000000 IP 10.10.3.8.51544 > 198.51.100.180.80: Flags [S], seq 1691823550, …
```

- 24바이트 파일은 **pcap 머리만 있고 패킷이 없는** 파일이에요(그 시간에는 해당 없음). 지우지 말고 "찾았지만 없었다"는 기록으로 둬요.
- 11:12:06 KST, DNS 응답 1초 뒤에 프록시가 `192.0.2.80`에서 HTA를 **받는 데 성공**했어요(`200 OK`).
- 13:20:48 KST에는 `198.51.100.180`으로 SYN만 여섯 번 보내고 응답을 못 받았어요. **누군가 또 링크를 눌렀지만** 서버가 응답하지 않아 실패한 것으로 보여요.

### 11.2 누가 눌렀나 { #who-clicked }

프록시 바깥에서 잡은 캡처라 출발지는 모두 프록시(`10.10.3.8`)예요. 다행히 이 프록시는 요청에 원래 클라이언트를 적어 보내요.

```sh
tshark -r forum_all.pcap -Y http.request -T fields -e frame.time_epoch -e http.host -e http.request.uri -e http.x_forwarded_for
```

**(직접 실행 결과)**

```text
1795054326.174168000	forum-invite.example	/files/forum-invitation.pdf.hta	10.10.6.31
```

11:12에 받은 것은 **`10.10.6.31`의 요청**이에요. 이 주소가 그 시각에 누구의 PC였는지는 DHCP 기록과 자산 대장으로 확인해야 해요(이 주소는 4.3강의 `WS-0631`과 같은 대역이지만, 날짜가 다르니 그대로 같은 PC라고 하면 안 돼요). 13:20의 시도는 TCP 연결 자체가 안 됐으니 요청 머리글이 없고, **프록시의 접근 기록**(2부)을 봐야 누가 눌렀는지 알 수 있어요.

!!! tip "`X-Forwarded-For`는 믿을 만한가"
    이번에는 **우리 프록시가 붙인** 값이라 쓸 만해요. 하지만 클라이언트가 직접 써 넣은 `X-Forwarded-For`를 프록시가 지우지 않고 뒤에 덧붙이는 설정도 있어서, 값이 여러 개면 **맨 오른쪽(우리 프록시가 붙인 것)**부터 믿어요. 인터넷에서 들어온 요청의 이 머리글은 누구든 지어 쓸 수 있어요.

### 11.3 메일 첨부와 웹 파일은 같은 파일일까 { #hash-compare }

```sh
mkdir -p http att
tshark -r forum_all.pcap -q --export-objects http,http
python3 - <<'EOF'
from email import policy
from email.parser import BytesParser
m = BytesParser(policy=policy.default).parse(open('imf/Invitation%3a Advanced Materials Forum 2027 (Seoul).eml', 'rb'))
for p in m.walk():
    if p.get_filename():
        open('att/' + p.get_filename(), 'wb').write(p.get_payload(decode=True))
EOF
md5sum att/* http/*
cmp att/forum-invitation.pdf.hta http/forum-invitation.pdf.hta
diff att/forum-invitation.pdf.hta http/forum-invitation.pdf.hta | cat -A
expand -i -t4 http/forum-invitation.pdf.hta | md5sum
```

**(직접 실행 결과)**

```text
ad885ea97c557b73c2819ddee0f4379d  att/forum-invitation.pdf.hta
aeb6384a366671513f10a3256a1b1468  http/forum-invitation.pdf.hta
att/forum-invitation.pdf.hta http/forum-invitation.pdf.hta differ: char 259, line 8
8,11c8,11$
<     ' A real lure would start a downloader here.$
<     Dim msg$
<     msg = "Training sample - no action taken"$
<     window.close$
---$
> ^I' A real lure would start a downloader here.$
> ^IDim msg$
> ^Imsg = "Training sample - no action taken"$
> ^Iwindow.close$
ad885ea97c557b73c2819ddee0f4379d  -
```

**이름은 같은데 해시가 달라요.** `diff`와 `cat -A`로 보니 내용은 같고, 메일 첨부는 들여쓰기가 **빈칸 네 개**, 웹 파일은 **탭(`^I`)**이에요. 웹 파일의 탭을 빈칸 네 개로 바꾸면(`expand -i -t4`) 메일 첨부와 해시가 똑같아집니다. 크기도 460바이트와 448바이트로 12바이트(네 줄 × 3바이트) 차이예요.

- **해석.** 같은 공격자가 만든 같은 스크립트를 경로마다 조금 다르게 내보낸 거예요. 편집기 설정 차이일 수도 있고, 해시 차단을 피하려고 일부러 바꾼 것일 수도 있어요.
- **교훈.** 해시 하나로 만든 차단 목록과 검색은 **한 글자만 바뀌어도** 빠져나가요. 공유할 침해 지표(IOC)에는 두 해시를 모두 적고, 이름, URL, 도메인, IP를 함께 넣어요. 내용이 조금 다른 파일을 묶으려면 퍼지 해시(ssdeep 등)나 YARA 규칙처럼 **구조를 보는 방법**이 필요해요.

## 12. 결과 정리: 시간표 { #timeline }

| KST | UTC | 사건 | 근거 |
| --- | --- | --- | --- |
| 11-17(화) 22:02 ~ 11-18(수) 12:47 | 11-17 13:02 ~ 11-18 03:47 | 사내 주소를 사칭한 스팸의 반송 6건(4건 수신, 2건 거절) | 25번 캡처, 반송 안의 원래 메일 |
| 11-18(수) 23:07 ~ | 11-18 14:07 ~ | DMZ 웹 서버가 바깥 25번에 5분마다 연결 시도(모두 무응답) | 25번 캡처 |
| (위조) 11-19 10:10:50 | (위조) 01:10:50 | 무료 메일 서비스 경유처럼 보이게 쓴 Received 줄 | 두 메일에 똑같은 줄 |
| 11-19(목) 10:51:58 | 01:51:58 | `192.0.2.147` → 중계 서버, 김지수 님 앞 피싱 메일(HTA 첨부) | 25번 캡처, Zeek `ts`, mx1의 Received |
| 11-19 10:55:31 | 01:55:31 | 같은 IP → 한영희 님 앞 같은 메일 | 같음 |
| 11-19 11:12:05 | 02:12:05 | `forum-invite.example` → `192.0.2.80`(TTL 300) | 패시브 DNS |
| 11-19 11:12:06 | 02:12:06 | 프록시가 `10.10.6.31`의 요청으로 HTA 내려받기 성공 | 프록시 캡처, `X-Forwarded-For` |
| 11-19 13:20:47 | 04:20:47 | `forum-invite.example` → `198.51.100.180` | 패시브 DNS |
| 11-19 13:20:48 | 04:20:48 | 프록시가 `198.51.100.180:80`에 연결 실패(누가 요청했는지는 프록시 로그 필요) | 프록시 캡처 |

## 13. 실제 조사에서의 해석 { #in-practice }

- **메일 회수.** 메일함 서버(또는 Microsoft 365의 메시지 추적·콘텐츠 검색)에서 **Message-ID**(`<1763514647.88213.web-sm412@mail.freemail.example>`)와 발신 IP `192.0.2.147`로 찾으면 사용자가 기억하지 못하는 제목과 상관없이 찾을 수 있어요. 같은 IP나 같은 첨부 해시로 **다른 받는 사람이 없는지**도 확인합니다. 이번 캡처에서는 두 명뿐이었어요.
- **누른 사람 찾기.** `10.10.6.31`의 사용자를 DHCP·자산 기록으로 확정하고, 그 PC에서 `mshta.exe`가 실행됐는지(EDR, 이벤트 로그, Prefetch) 확인해요. 13:20의 실패한 시도는 프록시 접근 기록에서 요청한 PC를 찾습니다. 받은 HTA가 무해한 견본이 아니라 실제 악성이었다면, 그 다음 단계(추가 내려받기, 외부 연결)를 프록시와 플로우에서 찾아요(2부, 3부).
- **차단.** 도메인 `forum-invite.example`, IP `192.0.2.147`, `192.0.2.80`, `198.51.100.180`, 두 HTA 해시, 첨부 이름. 메일 게이트웨이에서 `.hta` 첨부를 아예 막고 있지 않았다면 그것부터 고쳐요.
- **함께 나온 다른 일.** DMZ 웹 서버의 25번 연결 시도는 별도 사건으로 조사해요(웹 로그, 서버의 프로세스와 크론, 최근 바뀐 파일). 백스캐터는 DMARC 정책 강화의 근거로 보고합니다.
- **암호화.** 실제 경계에서는 서버 간 메일 대부분이 STARTTLS로 암호화돼서, 25번 캡처로는 이번처럼 본문과 첨부를 꺼낼 수 없는 경우가 많아요. 그때는 메일 서버의 로그(접속 IP, 봉투 주소, Message-ID, 크기), 메일 게이트웨이의 격리 사본, 저널링이 원본 역할을 합니다. 캡처는 "언제 어느 IP가 몇 바이트를 보냈나"를 맞춰 보는 데 써요.

## 14. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] 왜 하필 HTA 같은 파일일까: 매크로 차단 이후"
    예전에는 이런 피싱의 첨부가 주로 매크로가 든 Word·Excel 문서였어요. Microsoft는 2022년부터 인터넷에서 온 파일(Mark of the Web이 붙은 파일)의 VBA 매크로를 Office에서 **기본으로 막기** 시작했고, 그 뒤 공격자들은 ISO·RAR 같은 압축·디스크 이미지, LNK(바로 가기), HTML 첨부처럼 다른 형식으로 옮겨 갔어요. Proofpoint는 2021년 10월부터 2022년 6월 사이 매크로 문서를 쓴 캠페인이 약 66% 줄었고, LNK를 쓴 캠페인은 1,675% 늘었다고 보고했어요. 이번 사례처럼 "콘텐츠를 사용하도록 허용하라"는 문구가 남아 있는 것은 매크로 시절의 미끼 문장을 그대로 쓴 흔적일 수 있어요.

!!! info "[보충] VBScript 단계적 폐지와 HTA"
    Microsoft는 2024년 5월 VBScript 폐지 일정을 발표했어요. 1단계(Windows 11 24H2)에서는 VBScript가 "필요할 때 설치하는 기능(FOD)"으로 바뀌었지만 **기본으로 켜져 있고**, 2단계(2027년 무렵 예정)에 **기본으로 꺼지며**, 3단계에 완전히 없어질 예정이에요. 이번 HTA처럼 VBScript로 쓴 HTA는 2단계 이후 기본 설정에서 동작하지 않게 될 가능성이 커요. 다만 HTA는 JScript로도 쓸 수 있고, `mshta.exe` 자체의 폐지 일정은 이 글을 쓰는 시점(2026-12)에 공식 발표를 찾지 못했어요. 탐지 규칙에서 `mshta.exe` 실행과 메일·웹에서 온 `.hta` 파일을 계속 보는 것이 좋아요.

!!! info "[변경됨] NetworkMiner의 탭"
    예전 판에는 **Anomalies** 탭(ARP 스푸핑 같은 이상 징후 목록)이 있었지만, 3.0부터 없어졌어요(4.3강). 이번 실습의 화면에도 Hosts, Files, Images, Messages, Credentials, Sessions, DNS, Parameters, Keywords만 있습니다.

## 15. 정리 { #summary }

- 25번 캡처는 사용자가 지운 메일도 **들어오던 순간 그대로** 갖고 있어요. 단, 서버 간 STARTTLS가 켜져 있으면 내용은 볼 수 없어요.
- 훑기 단계에서 **받은 것이 0인 호스트**(DMZ 웹 서버의 막힌 25번 시도)처럼 피싱과 다른 일도 보여요. 별도로 적어 둡니다.
- 캡처 지점이 두 구간을 보면 같은 메일이 **두 번** 잡혀요. Message-ID와 받는 사람으로 합칩니다.
- [주의] 도구의 확장자·형식 판단(NetworkMiner Extension 열, Zeek `mime_type`)은 **내용 기준**이라 HTA가 HTML로 분류돼요. 이름으로도 찾고, 이중 확장자에 `grep -v`가 속지 않게 해요.
- 머리글은 **우리 서버가 쓴 줄부터** 믿고 내려가요. 두 메일에 똑같이 들어 있는 줄, 설명되지 않는 시간 공백, 도메인 불일치는 위조의 신호예요.
- 반송 메일 안의 원래 메일을 보면 **우리 도메인이 사칭되고 있는지** 알 수 있어요.
- 패시브 DNS는 **풀린 값의 변화**를 남겨요. 캐시 서버 바깥에서는 누가 물었는지 안 보이고, 값이 없는 응답은 남지 않을 수 있어요.
- 여러 pcap은 **반복문으로 거르고 합쳐서** 작게 만든 뒤 자세히 봐요. 같은 이름의 파일도 해시가 다를 수 있으니, IOC에는 여러 해시와 이름·URL·IP를 함께 적어요.

## 복습 문제 { #review }

**문제 1. (호스트 이름)** 동료가 NetworkMiner Hosts 탭의 `192.0.2.147 [forum-invite.example]`을 보고 "forum-invite.example의 메일 서버 IP는 192.0.2.147"이라고 보고서에 쓰려고 해요. 무엇이 문제일까요?

??? success "정답과 해설"
    대괄호 안의 이름은 그 IP가 SMTP `EHLO`에서 **스스로 말한 이름**이에요. DNS로 확인한 값이 아니고, 누구나 아무 이름이나 쓸 수 있어요(같은 캡처에서 `localhost`라고 말한 호스트도 있었어요). 실제로 이 IP는 PTR이 없어 중계 서버가 `unknown`으로 적었습니다. "192.0.2.147이 EHLO에서 forum-invite.example이라고 자칭했다"고 쓰고, 도메인의 MX·A 레코드나 패시브 DNS로 따로 확인해야 해요. 이번 데이터에서 그 도메인은 `192.0.2.80`, `198.51.100.180`으로 풀렸고 `192.0.2.147`은 나오지 않았어요.

**문제 2. (형식으로 거르기)** 다른 사건에서 Zeek `files.log`를 `mime_type`으로 세어 보니 `application/hta`가 0건이었어요. "HTA 첨부는 없었다"고 해도 될까요?

??? success "정답과 해설"
    안 돼요. Zeek는 메일이 적은 `Content-Type`이 아니라 **내용을 보고** 형식을 정해서, 이번 실습의 HTA도 `text/html`로 기록됐어요. `filename` 필드에서 `.hta`(그리고 `.pdf.hta` 같은 이중 확장자)를 찾고, 필요하면 `smtp.log`의 `fuids`로 메일과 이어서 봐야 해요. NetworkMiner의 Extension 열도 같은 이유로 `html`이었어요.

**문제 3. (머리글)** 피싱 메일 두 통의 맨 아래 Received 줄이 접수 번호와 초까지 똑같아요. 이것이 왜 위조의 신호인가요? 그리고 실제 발송지는 어디로 봐야 하나요?

??? success "정답과 해설"
    서로 다른 받는 사람에게 따로 보낸 두 메일이 같은 서버를 지났다면 접수 번호와 시각이 달라야 해요. 똑같다는 것은 한 번 만든 머리글을 복사해 넣었다는 뜻이고, 그 위로 41~45분의 설명 없는 공백, From·Message-ID 도메인 불일치까지 겹쳐요. 믿을 수 있는 마지막 줄은 **우리 중계 서버가 쓴 줄**이고, 거기 적힌 `unknown [192.0.2.147]`이 실제로 연결해 온 곳이에요. 캡처의 TCP 연결 출발지와도 일치합니다.

**문제 4. (반송 메일)** 사장님이 "우리 직원 이름으로 연체 청구서가 나갔다는 반송 메일이 왔는데, 직원 PC가 해킹당한 거냐"고 물어요. 무엇을 확인해서 어떻게 답할까요?

??? success "정답과 해설"
    반송 메일 안의 원래 메일(`message/rfc822` 부분)의 Received 줄을 봐요. 이번 실습처럼 원래 메일이 우리 중계 서버를 거친 적이 없고, 25번 캡처나 중계 서버 로그에도 그 메일이 **나간 기록이 없다면**, 직원 PC가 보낸 것이 아니라 바깥에서 **보낸 사람 주소만 사칭**한 것이에요(백스캐터). 그 직원 계정은 일단 안심해도 되지만, 우리 도메인의 SPF·DMARC 정책을 강화해 받는 쪽이 이런 위조를 거를 수 있게 하라고 권해요.

**문제 5. (패시브 DNS)** 패시브 DNS 로그에서 `forum-invite.example`이 두 번만 보여요. "링크를 누른 사람은 두 명"이라고 할 수 있을까요?

??? success "정답과 해설"
    없어요. 이번 로그는 캐시 서버 **바깥**에서 잡은 것이라 질의한 쪽이 모두 캐시 서버(`203.0.113.53`)이고, TTL(300초) 안에 같은 이름을 다시 물은 PC는 아예 바깥으로 질의가 나가지 않아요. 게다가 로그는 같은 (이름, 값) 짝을 한 번만 적어요. 누른 사람 수는 프록시 접근 기록이나 사내 DNS 서버의 질의 기록(클라이언트 IP가 있는 것)으로 세야 해요.

**문제 6. (해시)** 위협 정보 공유 채널에 메일 첨부의 MD5 `ad885ea9…`만 올렸더니, 다른 회사에서 "우리 프록시 기록에는 그 해시가 없다"고 해요. 이번 실습으로 보면 무엇을 더 공유했어야 할까요?

??? success "정답과 해설"
    웹으로 받은 같은 이름의 파일은 들여쓰기만 달라서 MD5가 `aeb6384a…`였어요. 두 해시를 모두 올리고, 파일 이름(`forum-invitation.pdf.hta`), URL, 도메인, 관련 IP 세 개(`192.0.2.147`, `192.0.2.80`, `198.51.100.180`), 메일 제목과 Message-ID를 함께 공유해야 해요. 내용이 조금씩 다른 변종까지 묶으려면 퍼지 해시나 YARA 규칙처럼 구조를 보는 지표가 좋아요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13(`email`, `zlib`, `zipfile` 등 표준 라이브러리), capinfos·tshark·mergecap 4.2.2, tcpdump 4.99.4, Zeek 9.0.1(공식 Docker 이미지), NetworkMiner 3.2 무료판, Mono 6.8.0.105, Xvfb. 실행 결과는 2026-12-12 낮(KST)에 얻었습니다.
- Microsoft Tech Community, [Helping users stay safe: Blocking internet macros by default in Office](https://techcommunity.microsoft.com/blog/exchange/helping-users-stay-safe-blocking-internet-macros-by-default-in-office/3071805)(2022). 확인: 2026-12-12.
- Microsoft Tech Community, [VBScript deprecation: Timelines and next steps](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/vbscript-deprecation-timelines-and-next-steps/4148301)(2024-05-22, 2024-06-13 갱신). 확인: 2026-12-12.
- Proofpoint, [How threat actors are adapting to a post-macro world](https://www.proofpoint.com/us/blog/threat-insight/how-threat-actors-are-adapting-post-macro-world)(2022-07). 확인: 2026-12-12.
- gamelinux, [passivedns](https://github.com/gamelinux/passivedns)(패시브 DNS 로그 형식). 확인: 2026-12-12.
- RFC 3464(배달 상태 알림, `message/delivery-status`), RFC 6522(`multipart/report`), RFC 5321(SMTP와 Received 줄).
- 이 시리즈의 [4.1강](email-path-and-headers.md)(Received 읽기, SPF·DKIM·DMARC), [4.2강](smtp-dialogue.md)(SMTP 대화, MIME, STARTTLS), [4.3강](networkminer-caploader.md)(NetworkMiner), [1.14강](../part-1/working-environment-tips.md)(반복문과 여러 파일 다루기).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 데이터는 이 페이지의 스크립트로 직접 만들었고, 명령 결과와 NetworkMiner 화면은 이 환경에서 직접 실행하고 갈무리했습니다. 사례와 사람, 도메인, 주소는 가상입니다.
