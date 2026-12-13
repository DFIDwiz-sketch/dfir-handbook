---
title: "4.4 — Lab guide: finding phishing mail and risky attachments in a mail capture"
tags:
  - training
  - network-forensics
  - smtp
  - phishing
  - lab
---

# 4.4 — Lab guide: finding phishing mail and risky attachments in a mail capture { #lab-phishing-smtp }

!!! abstract "What this lesson covers"
    - Finding a **phishing message the users can no longer find** in a week of mail (port 25) capture
    - Triage: the busiest hosts, and **connection attempts that never get an answer** (the DMZ web server)
    - Skimming mail and attachments with NetworkMiner, then doing the same job again on the command line (tshark, Python, Zeek)
    - Spotting a risky attachment (`.hta`), and [Caution] not being fooled by **the extension column and double extensions** (checked first-hand)
    - Picking out **forged Received lines** in the phishing headers and finding where the mail really came from
    - Reading bounce messages (backscatter) as evidence that "our domain is being spoofed"
    - Using passive DNS to see how the domain in the link changed IP, and filtering and merging several proxy captures
    - Why the file attached to the mail and the file downloaded from the web **have different hashes** (checked first-hand)

!!! note "Lab environment and conventions"
    **(Lab output)** was produced in this working environment (Ubuntu 24.04) around midday on 12 December 2026 (KST). There's no practical way to run a week of real mail through real servers, so this time **the packets were built by a Python script** (section 4, standard library only). The SMTP dialogues, headers, attachments, DNS and HTTP all follow the real formats. Analysis used capinfos, tshark and mergecap 4.2.2, tcpdump 4.99.4, Zeek 9.0.1 (official Docker image), NetworkMiner 3.2 Free (Mono 6.8.0.105 on an Xvfb virtual display) and Python 3.13. The case is **(hypothetical)**; every person, domain and address is made up. The attached HTA is a harmless practice sample that does nothing.

## 1. The situation: mail that arrived but can't be found { #situation }

**(Hypothetical case)** On the afternoon of Thursday 19 November 2026, Jisoo Kim (`jkim@corp.example`) and Younghee Han (`yhan@corp.example`) from Finance tell the security team much the same story: "This morning I got an English email inviting me to speak at an overseas materials forum. I nearly opened the attachment but it felt off, so I didn't. Now I can't find it in my inbox." Neither of them remembers the sender's address or the exact subject. A search on the mailbox server using the words they do remember finds nothing.

The security team has three sources of evidence.

| Evidence | Contents | Time range (KST) |
| --- | --- | --- |
| `dmz-smtp_2026-11-16_22.pcap` | **All TCP port 25** seen on the DMZ switch: internet ↔ mail relay, relay ↔ internal mailbox server | Mon 16 Nov 07:57 to Sun 22 Nov 23:57 |
| `edge-dns_2026-11-18_20.pcap` | DNS captured between the firewall and the internet link | Wed 18 Nov 09:00 to Sat 21 Nov 09:00 |
| `proxy/proxy01-p80_20261119_*.pcap` | The web proxy's **outbound port 80 connections**, one file per hour | Thu 19 Nov 10:00 to 14:00 |

The network is the same as in lesson 4.1.

| Host | Address | Role |
| --- | --- | --- |
| `mx1.corp.example` | `203.0.113.25` | Mail relay (MX) in the DMZ. Accepts mail from the internet and passes it inside, and sends internal mail out. Header times in UTC |
| `mbx.corp.example` | `10.10.1.40` | Internal mailbox server. Times in KST |
| `www.corp.example` | `203.0.113.80` | Web server in the DMZ. It has **no** reason to send mail |
| `proxy01` | `10.10.3.8` | Internal web proxy (adds Squid-style `Via` and `X-Forwarded-For` headers) |
| (DNS cache) | `203.0.113.53` | The address the internal DNS cache uses when it goes out |

There are three goals: (1) find the messages the two users received and establish **when, from where and what** arrived; (2) decide from the headers where the messages really started; and (3) find clues to who clicked the link.

## 2. Why look at a mail capture? { #why }

If a user has deleted a message, a mail security product has quarantined it after the fact, or the mailbox search indexes the subject differently, the mailbox side often won't show it. A port 25 capture at the perimeter holds **the original as it arrived at the organisation**. Even when people's memories are hazy ("English, a forum, an attachment"), you can lay the whole capture out as a table and narrow it down by **attachment type, sender and time**.

**Analogy: the mailroom CCTV.** An inbox is a drawer on someone's desk; once they bin something, it's gone. A port 25 capture is like the CCTV recording at the door of the building's mailroom. Whoever cleared out their drawer, every envelope that passed through the mailroom is on the recording.

**Where the analogy breaks down.** These days most server-to-server mail is encrypted with STARTTLS (lesson 4.2). Then the recording only shows "an envelope went past", not the letter inside. The relay in this lab has encryption switched off for practice. In real life you'd need archiving (journaling) **inside** the relay, or a capture point after TLS has been terminated, to see the content (section 13).

## 3. The steps at a glance { #flow }

1. Triage the capture: size, time span, volume per host, odd connections
2. Skim with NetworkMiner: hosts, files, messages
3. Do it again on the command line: extract every message into a table and look at attachments by type
4. Read the phishing headers
5. Read the bounce messages
6. Look up the link's domain in passive DNS
7. Find the download in the proxy captures and compare hashes

## 4. Building the lab data { #lab-data }

Two scripts do the work. `pcapw.py` is a small helper that hand-builds Ethernet, IPv4, TCP and UDP packets and writes them to pcap, and `mk44.py` generates a week of mail plus the DNS and proxy traffic. The random seed is fixed, so **anyone who runs it gets identical files**.

??? example "pcapw.py (writes the packets)"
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

??? example "mk44.py (builds the lab data)"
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
cd ~/lab44                    # keep this lesson's scripts and lesson 4.1's hops.py here
python3 mk44.py data
md5sum data/*.pcap data/proxy/*.pcap
```

**(Lab output)**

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

The first two lines are the "answer" hashes the script prints. Use them to check files you extract later, and cover them up the first time you work through the lab. To treat it like a real case, make the evidence files read-only (`chmod -w`) and record their hashes before you start (lesson 1.10).

!!! warning "[Caution] Limits of generated data"
    Because a script wrote the headers rather than a real MTA, timings and server replies are simpler than real life. But **the formats the tools read are the real ones**, so the tool behaviour below (file naming, type detection, log fields) shows up in exactly the same way on real captures.

## 5. Step 1: triage the capture { #step1-triage }

```sh
cd ~/lab44/data
capinfos -c -s -a -e -u dmz-smtp_2026-11-16_22.pcap
tshark -r dmz-smtp_2026-11-16_22.pcap -q -z endpoints,ip
```

**(Lab output, excerpt)**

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

`capinfos` prints UTC. 22:57 UTC is 07:57 on Monday in Korea, and 14:57 UTC is 23:57 on Sunday.

The relay `203.0.113.25` at the top is no surprise; every message passes through it. The internal mailbox server `10.10.1.40` makes sense too. But **number two is the web server** `203.0.113.80`. It sent 9,304 packets and **received none**. Let's see what it sent.

```sh
TZ=UTC tcpdump -n -r dmz-smtp_2026-11-16_22.pcap 'host 203.0.113.80' | head -3
TZ=UTC tcpdump -n -r dmz-smtp_2026-11-16_22.pcap 'host 203.0.113.80' | awk '{print $5, $7}' | sort | uniq -c
```

**(Lab output)**

```text
14:07:12.710047 IP 203.0.113.80.36827 > 192.0.2.201.25: Flags [S], seq 760151457, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
14:07:13.710047 IP 203.0.113.80.36827 > 192.0.2.201.25: Flags [S], seq 760151457, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
14:07:14.528529 IP 203.0.113.80.51898 > 198.51.100.77.25: Flags [S], seq 237483752, win 64240, options [mss 1460,sackOK,TS val 0 ecr 0,nop,wscale 7], length 0
   4652 192.0.2.201.25: [S],
   4652 198.51.100.77.25: [S],
```

The web server keeps sending **nothing but SYNs to port 25 on two outside mail servers**. The first attempt is at 14:07 UTC on 18 November (23:07 KST on Wednesday). The same sequence number going out again after 1, 2 and 4 seconds is retransmission because nothing answered, and the whole thing repeats every five minutes. The total silence suggests the firewall blocks outbound port 25 from the DMZ web server (the capture point is inside the firewall).

- **Interpretation.** A web server trying to send mail directly is odd in itself. It could be a misconfigured contact form, but it's also a common sign of a web shell or spam tool that's been planted. It may have nothing to do with the phishing, but **note it as a separate line of enquiry** (section 13).
- **Lesson.** A "top senders" list is inflated by **packets with no content**, such as blocked connection attempts. When you read a ranking, look at bytes, packets and sessions together, and check whether the received side is zero.

## 6. Step 2: skim with NetworkMiner { #step2-networkminer }

Open the mail capture in NetworkMiner 3.2 Free, installed in lesson 4.3 (this file is classic pcap, so the Free edition can open it). Reading the whole week took under a minute here.

### 6.1 Hosts: names are what the other side claimed { #hosts }

![NetworkMiner Hosts tab with 15 hosts: 192.0.2.147 [forum-invite.example], 192.0.2.150 [localhost], and 192.0.2.201 and 198.51.100.77 greyed out because they never answered. The expanded 203.0.113.80 shows Sent 9304 packets, Received 0 packets, Incoming sessions 0, Outgoing sessions 0](../../../assets/network-forensics/networkminer-mail-hosts.png){ loading=lazy }

**(Checked first-hand)** A few things stand out.

- The expanded `203.0.113.80` shows **Sent 9304 packets, Received 0 packets** and no sessions. Section 5's conclusion on a single screen. The silent `192.0.2.201` and `198.51.100.77` are greyed out.
- The name in square brackets isn't a DNS lookup. It's **the name the host gave itself in its SMTP `EHLO`**. `192.0.2.147 [forum-invite.example]` means it **claimed** to be forum-invite.example, and `192.0.2.150 [localhost]` means it said `localhost` in its EHLO. Don't write "forum-invite.example's server is 192.0.2.147" on the strength of this table.
- Most hosts are guessed as `(Linux)` because that's how the TTLs and TCP options were generated for this data. As lesson 4.3 showed, treat the OS guess as a hint only.

### 6.2 Files: don't trust the extension column { #files }

The Files tab lists 396 files, which is too many to read through for a week of mail. A common move when hunting for risky types is to **sort on the Extension column**, and that's where the trap lies.

![NetworkMiner Files tab filtered on the keyword hta: forum-invitation.pdf.hta and forum-invitation.pdf[1].hta, each twice, all with html in the Extension column, 460 B, from 192.0.2.147 [forum-invite.example] to 203.0.113.25 and from 203.0.113.25 to 10.10.1.40](../../../assets/network-forensics/networkminer-mail-files-hta.png){ loading=lazy }

**(Checked first-hand)** Typing `hta` into the keyword box gives four rows. The file name is `forum-invitation.pdf.hta`, but **the Extension column says `html`**. NetworkMiner decided that from the content (it starts with `<html>`). So if you sort the Extension column looking for `hta`, **you find nothing**, and this file is buried among 20 ordinary HTML message bodies. The files written to disk did keep the `.hta` name.

```text
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/10.10.1.40/TCP-25/forum-invitation.pdf[1].hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/10.10.1.40/TCP-25/forum-invitation.pdf.hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/203.0.113.25/TCP-25/forum-invitation.pdf[1].hta
ad885ea97c557b73c2819ddee0f4379d  …/AssembledFiles/203.0.113.25/TCP-25/forum-invitation.pdf.hta
```

It's worth knowing why **the same file shows up four times**. Two messages each crossed **two segments** (internet → relay, relay → mailbox server), and the capture point saw both. The message count (282) is roughly double the real number of messages for the same reason.

An HTA (HTML Application) is an HTML file run by Windows' `mshta.exe`. It can run scripts without the browser's security restrictions, so as an email attachment it's almost always a red flag. The `.pdf.hta` name is a **double extension**: on Windows with "hide extensions for known file types" switched on, it shows as `forum-invitation.pdf`.

Other things confirmed in this data:

- `.xlsx` attachments appear as `zip` in the Extension column (an xlsx really is a zip file).
- Korean subjects either vanished from the file names (replaced by a date, as in `2026111523.eml`) or showed as `?`, as in lesson 4.3.
- Files such as `Undelivere.delivery-status` and `Undelivere.rfc822` are parts of bounce messages (section 9).

### 6.3 Messages: headers and attachments { #messages }

I typed `forum-invite` into the Messages tab's keyword box.

![NetworkMiner Messages tab filtered on forum-invite, showing four messages (frames 6956, 6990, 7031 and 7065) with the first selected. The header pane shows Received from web-sm412.mail.free…, From AMF 2027 Secretariat, To jkim@corp.example, Subject Invitation: Advanced Mate…; the body reads Dear ???, You are invited to speak…; the attachment list shows Invitation.html, forum-invitation.pdf.hta and Invitation.eml plus the same names with [1]](../../../assets/network-forensics/networkminer-mail-messages.png){ loading=lazy }

**(Checked first-hand)**

- The recipient is a **bare address**, such as `jkim@corp.example`, with no display name. Every other message to staff used the `김지수 <jkim@corp.example>` form (the display name in Korean, then the address). Bare addresses are typical of bulk sends built from bought or scraped address lists.
- "Dear ???" is the Korean name showing as `?` under Mono (lesson 4.3).
- The attachment pane listed not only the selected message's attachments but also same-named items with `[1]`. It's safer to confirm which message an attachment belongs to by its **frame number** in the Files tab.
- The separate `Invitation.html` and `.eml` exist because of `multipart/alternative` (a plain-text and an HTML version of the same content, lesson 4.2). They look like attachments but they're the message body.

NetworkMiner gets you this far in a few minutes. The next step is to get the same results **again on the command line**: partly so that one tool's screen isn't the only basis for a conclusion, and partly so you have a table you can put in the report.

## 7. Step 3: build a message list on the command line { #step3-cli }

### 7.1 Extracting messages with tshark { #tshark-imf }

```sh
mkdir -p ~/lab44/work/imf && cd ~/lab44/work
tshark -r ../data/dmz-smtp_2026-11-16_22.pcap -q --export-objects imf,imf
ls imf | wc -l
ls imf | head -3
```

**(Lab output)**

```text
290
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(1).eml
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(10).eml
=%3futf-8%3fb%3f6rKs7KCB7IScIOyGoeu2gOuTnOumveuLiOuLpA==%3f=(11).eml
```

tshark names each `.eml` after the **undecoded Subject header** and adds `(1)`, `(2)` and so on for repeats. The name above is the RFC 2047 encoding of a Korean subject meaning "Sending you the quotation". The name alone doesn't tell you which connection the message came from.

The 290 files are the 282 messages carried over SMTP plus 8 **original messages embedded whole** inside bounces (`message/rfc822`).

### 7.2 Making a table and merging messages captured twice { #mail-table }

This short script reads the extracted `.eml` files and prints one message per line. If **the Message-ID and recipient are the same**, it treats the second one as the same message captured on the other segment and keeps only one.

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

**(Lab output)**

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

282 has dropped to 145 (141 real messages plus 4 originals inside bounces). Counting attachment types, the two `application/hta` entries jump straight out.

!!! warning "[Caution] Double extensions and `grep -v`"
    If you decide "PDFs and spreadsheets are common, let's drop them" and filter like this, **the HTA disappears too**, because the name `forum-invitation.pdf.hta` contains `.pdf`.

    ```sh
    python3 ../mails44.py imf --attachments 2>/dev/null | grep -v -E '\.pdf|\.xlsx'
    ```

    **(Lab output)**

    ```text
    11-17 05:12Z  120698df5f81e7be9e7d6d9dfc5b39aa     439  image/png                image001.png  <- 조민호 <mhcho@corp.example>
    ```

    Anchor the filter on the **end** of the name (include the separator that follows, as in `'\.pdf  <-'`, or filter on the type column instead). Habits like this, in people and in tools, are exactly why attackers use double extensions.

```sh
grep -i hta <(python3 ../mails44.py imf --attachments 2>/dev/null)
grep Invitation mails.txt
```

**(Lab output)**

```text
11-19 01:10Z  ad885ea97c557b73c2819ddee0f4379d     460  application/hta          forum-invitation.pdf.hta  <- AMF 2027 Secretariat <secretariat@forum-invite.example>
11-19 01:10Z  ad885ea97c557b73c2819ddee0f4379d     460  application/hta          forum-invitation.pdf.hta  <- AMF 2027 Secretariat <secretariat@forum-invite.example>
11-19 01:10Z  AMF 2027 Secretariat <secretariat@foru  jkim@corp.example             Invitation: Advanced Materials Forum 202  [1]
11-19 01:10Z  AMF 2027 Secretariat <secretariat@foru  yhan@corp.example             Invitation: Advanced Materials Forum 202  [1]
```

Found them. Both users got the same attachment (MD5 `ad885ea9…`). The 01:10Z in the table comes from the **`Date:` header the sender wrote**, so it can't be trusted; section 8 shows when the messages actually reached us. The body said "if the attachment doesn't open, enable content when asked, or download the backup copy" and gave the link `http://forum-invite.example/files/forum-invitation.pdf.hta`.

### 7.3 Cross-checking with Zeek { #zeek }

```sh
mkdir -p zeek && cd zeek
docker run --rm -v ~/lab44/data:/d:ro -v $PWD:/o -w /o zeek/zeek:9.0.1 \
  zeek -C -r /d/dmz-smtp_2026-11-16_22.pcap policy/frameworks/files/hash-all-files
zeek-cut -d ts id.orig_h id.resp_h helo mailfrom rcptto path < smtp.log | grep forum
zeek-cut -d ts mime_type filename md5 < files.log | grep -i hta
```

**(Lab output)**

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

(I used `zeek-cut -d` for readable times. The blank line just separates the two commands' output.)

- `ts` is **when the connection actually started**. Jisoo Kim's message arrived at 01:51:58 UTC (10:51:58 KST) and Younghee Han's at 01:55:31 UTC (10:55:31 KST).
- In `files.log`, `mime_type` is also **`text/html`**. Like NetworkMiner, Zeek decides the type from the content, not from the `Content-Type: application/hta` in the message. Filter on type and the HTA is buried among the HTML. **Search on file name as well.**
- `path` collects the IPs in the Received headers, **top down**. The final `192.0.2.212` is only written in a header; nothing in the capture actually connected from it. The next section looks at whether that line is genuine.

!!! tip "Zeek's `smtp.log` `rcptto` isn't just accepted addresses"
    In this data, the dictionary attack (`192.0.2.150` trying RCPT for 8 non-existent addresses) also puts all 8 addresses in `rcptto`. That field doesn't tell you whether the server refused them with `550`; you have to judge from other clues, such as `last_reply` being `221 Bye` (the session ended without DATA).

## 8. Step 4: reading the phishing headers { #step4-headers }

Use lesson 4.1's `hops.py` to list the Received lines oldest first, and read the top of the headers yourself. Use the copy captured on the relay → mailbox server segment, because it includes the line the relay added.

```sh
cd ~/lab44/work/imf
grep -l forum-invite * | while IFS= read -r f; do echo "== $f"; grep -m1 '^To:' "$f"; python3 ../../hops.py "$f"; done
sed -n '1,12p' 'Invitation%3a Advanced Materials Forum 2027 (Seoul)(1).eml'
```

**(Lab output)**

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

The copies with only one Received line were captured on the internet → relay segment, **before** the relay added its line.

Following lesson 4.1's rule, **start from the line our own server wrote** and work down.

1. **The line you can trust.** Line 2, written by our relay `mx1`: at 01:51:58 UTC, `192.0.2.147` connected; it had no reverse DNS (PTR), hence `unknown`, and in its EHLO it called itself `forum-invite.example`. This IP matches the source of the actual TCP connection in the capture (section 7.3).
2. **The suspect line.** Line 1 below it says the message passed through a free webmail service (`freemail.example`) at 01:10:50. But:
    - **Line 1 is identical in both messages, down to the character and the second.** Two messages sent separately through the same system would have different queue IDs (`id`) and times. The natural reading is that a header was made once and **pasted in**.
    - Nothing explains where the message spent the **41 minutes (2,468 s) and 45 minutes (2,681 s)** after line 1. If the mail really came from a webmail service, the next line would be that service's outbound server. Instead it's `192.0.2.147`, with no PTR, **calling itself `forum-invite.example`** and connecting to us directly. A webmail service is very unlikely to send mail out of a PTR-less server while claiming someone else's domain name.
    - The From domain (`forum-invite.example`) and the Message-ID domain (`mail.freemail.example`) don't match.
    - Decode the leading `1763514647` of the Message-ID as a Unix time and you get `2025-11-19 01:10:47 UTC`, **exactly one year earlier** (`date -u -d @1763514647`). It may be a header lifted from an old genuine message with only the date changed (an inference).
3. **Authentication results.** `spf=none`, `dkim=none`, `dmarc=none`. `forum-invite.example` has neither SPF nor DMARC, so there's no yardstick for calling anything forged, whoever sends it from wherever. It isn't a pass or a fail; it's "can't tell".

**Conclusion.** Treat line 1 (the webmail service) as **forged**. The last point you can verify is that **`192.0.2.147` sent directly to our relay at 01:51:58 and 01:55:31 UTC**; that IP is effectively the sender. In the report, record both "a header forged to suggest the mail came via a webmail service" and "actual connecting host 192.0.2.147, no PTR".

## 9. Step 5: what the bounces tell you { #step5-backscatter }

The message list contained several "Undelivered Mail Returned to Sender" messages. They don't look directly connected to the phishing, but you'll meet them in almost any week of mail capture, so it's worth knowing how to read them.

```sh
cd ~/lab44/work
grep -E 'Undeliver|Overdue' mails.txt
```

**(Lab output)**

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

A bounce is a `multipart/report` message in three parts: a human-readable explanation (`text/plain`), a machine-readable status (`message/delivery-status`) and **the original message being returned** (`message/rfc822`). Those are the `.delivery-status` and `.rfc822` files NetworkMiner extracted. Look at the original's headers.

```text
Received: from [192.0.2.181] by mail.remote-b.example with ESMTP; Tue, 17 Nov
 2026 13:05:00 +0000
From: Corp Billing <jkim@corp.example>
To: user463@remote-b.example
Subject: Overdue invoice - action required
```

**(Lab output: the original inside the bounce sent to Jisoo Kim)** It claims to be "an overdue invoice sent by one of our staff", yet the original **never went through our relay**. `192.0.2.181` handed it straight to someone else's server (`mail.remote-b.example`), and there's no record of it **leaving** in our port 25 capture either. Someone **spoofed** a staff address as the sender to spray spam, the recipient didn't exist, and the bounce came back **to the spoofed address**. This is called **backscatter**.

- Of the six bounces, four (real staff addresses) reached the mailbox server. The two addressed to non-existent mailboxes such as `payment@` and `billing@` were refused by the relay at the RCPT stage with `550`.
- **Interpretation.** This is evidence that our domain is being used for spoofing. If `corp.example`'s DMARC policy is `p=none`, or there's no DMARC record at all, receivers can't filter out forged mail like this. Separately from the phishing response, it's grounds to consider moving DMARC to `quarantine` or `reject` (lesson 4.1).
- In this case the spoofed staff (Jisoo Kim, Younghee Han) overlap with the phishing recipients, which **may be coincidence**. Don't conclude it's the same attacker from the overlap alone.

## 10. Step 6: the link's domain in passive DNS { #step6-passive-dns }

### 10.1 What passive DNS is { #what-is-pdns }

**Passive DNS** is a record built by listening to DNS **responses** on the network: when a given name resolved, and to what. It sends no new queries, so the attacker can't see you looking, and it keeps **past addresses** that have since changed.

**Analogy: a directory-enquiries log.** Every time someone rings directory enquiries, a clerk notes "on that day, the shop's number was this". Even after the shop changes its number, the log shows which number people were ringing that day.

**Where the analogy breaks down.** If you listen outside the internal DNS cache, you can't see who (which PC) asked, only **what the cache asked**. And while an answer is cached (its TTL), the same name isn't asked again, so the number of queries is far lower than the number of times the name was used.

The open-source `passivedns` by gamelinux writes logs in the form `time||client||server||class||name||type||answer||TTL||count`. Zeek's `dns.log` does a similar job, and there are commercial passive DNS databases collected across the whole internet. In this lab we build a log in the same format with tshark. A (name, answer) pair is written the first time it's seen, and again if it reappears after 24 hours (that rule belongs to this script; tools differ).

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

### 10.2 Looking up the domain { #pdns-lookup }

```sh
cd ~/lab44/work
python3 ../pdns44.py ../data/edge-dns_2026-11-18_20.pcap > pdns_edge_2026-11-18_20.log
wc -l pdns_edge_2026-11-18_20.log
grep forum-invite pdns_edge_2026-11-18_20.log
date -u -d @1795054325; date -u -d @1795062047
```

**(Lab output)**

```text
32 pdns_edge_2026-11-18_20.log
1795054325.042690||203.0.113.53||198.51.100.53||IN||forum-invite.example.||A||192.0.2.80||300||1
1795062047.022410||203.0.113.53||198.51.100.53||IN||forum-invite.example.||A||198.51.100.180||300||1
Thu Nov 19 02:12:05 UTC 2026
Thu Nov 19 04:20:47 UTC 2026
```

- 1,130 DNS responses became 32 lines. Passive DNS records **changes in what names resolve to**, not every query.
- `forum-invite.example` resolved to **`192.0.2.80` at 11:12:05 KST** and to **`198.51.100.180` at 13:20:47 KST**. The address changed within two hours, and the TTL is a short 300 seconds (five minutes).
- Neither is `192.0.2.147`, which sent the mail. Sending, the first download and the second download **all used different IPs**.
- **Interpretation.** A short TTL and a changing address aren't malicious on their own (legitimate CDNs do it too). But when a newly used domain moves servers within hours, the block list needs **the name and both IPs**, and proxy records need searching for both IPs.
- Around 10:51–10:55, when the mail arrived, there's **no A record response** for `forum-invite.example`. If the relay did an SPF check (a TXT query), that response had no answer and so doesn't appear in this log. "Not in the log" doesn't mean "not queried".

## 11. Step 7: finding the download in the proxy captures { #step7-proxy }

### 11.1 Filtering and merging many files { #filter-merge }

There are four proxy captures, one an hour. In practice there could be hundreds, so get into the habit of **filtering in a loop and merging only the results** (lessons 1.14 and 4.12).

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

**(Lab output, excerpt)**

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

- The 24-byte files contain **only a pcap header and no packets** (nothing matched in that hour). Don't delete them; keep them as a record of "searched, found nothing".
- At 11:12:06 KST, a second after the DNS response, the proxy **successfully downloaded** the HTA from `192.0.2.80` (`200 OK`).
- At 13:20:48 KST it sent six SYNs to `198.51.100.180` and got no answer. It looks as though **someone else clicked the link** but the server didn't respond, so it failed.

### 11.2 Who clicked? { #who-clicked }

This capture is from outside the proxy, so every source is the proxy (`10.10.3.8`). Fortunately, this proxy records the original client in the request.

```sh
tshark -r forum_all.pcap -Y http.request -T fields -e frame.time_epoch -e http.host -e http.request.uri -e http.x_forwarded_for
```

**(Lab output)**

```text
1795054326.174168000	forum-invite.example	/files/forum-invitation.pdf.hta	10.10.6.31
```

The 11:12 download was **requested by `10.10.6.31`**. Whose PC had that address at that moment needs confirming from DHCP records and the asset register (it's in the same range as `WS-0631` from lesson 4.3, but on a different day, so don't assume it's the same machine). The 13:20 attempt never completed a TCP connection, so there are no request headers; you'll need **the proxy's access log** (Part 2) to see who clicked.

!!! tip "Can you trust `X-Forwarded-For`?"
    This time it's usable because **our own proxy added it**. But some setups let a client write its own `X-Forwarded-For` and the proxy simply appends to it, so when there are several values, trust them **from the right-hand end (the one our proxy added)**. On requests arriving from the internet, anyone can make this header up.

### 11.3 Is the mail attachment the same file as the web download? { #hash-compare }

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

**(Lab output)**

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

**Same name, different hash.** `diff` with `cat -A` shows the content is the same: the mail attachment is indented with **four spaces** and the web file with **a tab (`^I`)**. Convert the web file's tabs to four spaces (`expand -i -t4`) and its hash matches the attachment exactly. The sizes, 460 and 448 bytes, differ by 12 bytes (four lines × 3 bytes).

- **Interpretation.** The same attacker shipped the same script slightly differently on each route. It could be an editor setting, or a deliberate change to dodge hash-based blocking.
- **Lesson.** Block lists and searches built on a single hash miss a file if **even one character changes**. Indicators of compromise (IOCs) you share should include both hashes plus the name, URL, domain and IPs. To group files whose content differs slightly, you need methods that **look at structure**, such as fuzzy hashes (ssdeep and the like) or YARA rules.

## 12. Putting it together: the timeline { #timeline }

| KST | UTC | Event | Evidence |
| --- | --- | --- | --- |
| Tue 17 Nov 22:02 to Wed 18 Nov 12:47 | 17 Nov 13:02 to 18 Nov 03:47 | Six bounces for spam spoofing staff addresses (4 accepted, 2 refused) | Port 25 capture, originals inside the bounces |
| Wed 18 Nov 23:07 onwards | 18 Nov 14:07 onwards | DMZ web server tries outside port 25 every five minutes (never answered) | Port 25 capture |
| (forged) 19 Nov 10:10:50 | (forged) 01:10:50 | Received line written to look like a webmail relay | Identical line in both messages |
| Thu 19 Nov 10:51:58 | 01:51:58 | `192.0.2.147` → relay, phishing to Jisoo Kim (HTA attached) | Port 25 capture, Zeek `ts`, mx1's Received line |
| 19 Nov 10:55:31 | 01:55:31 | Same IP → same message to Younghee Han | As above |
| 19 Nov 11:12:05 | 02:12:05 | `forum-invite.example` → `192.0.2.80` (TTL 300) | Passive DNS |
| 19 Nov 11:12:06 | 02:12:06 | Proxy successfully downloads the HTA for `10.10.6.31` | Proxy capture, `X-Forwarded-For` |
| 19 Nov 13:20:47 | 04:20:47 | `forum-invite.example` → `198.51.100.180` | Passive DNS |
| 19 Nov 13:20:48 | 04:20:48 | Proxy fails to connect to `198.51.100.180:80` (requester needs the proxy log) | Proxy capture |

## 13. Interpreting it in a real investigation { #in-practice }

- **Recovering the mail.** On the mailbox server (or with Microsoft 365 message trace or content search), searching on the **Message-ID** (`<1763514647.88213.web-sm412@mail.freemail.example>`) and the sending IP `192.0.2.147` finds the messages regardless of the subject nobody remembers. Also check **whether anyone else** received mail from the same IP or with the same attachment hash. In this capture there were only two recipients.
- **Finding who clicked.** Confirm the user of `10.10.6.31` from DHCP and asset records, and check whether `mshta.exe` ran on that PC (EDR, event logs, Prefetch). For the failed 13:20 attempt, find the requesting PC in the proxy access log. If the HTA had been genuinely malicious rather than a harmless sample, you'd then look in proxy logs and flows for the next stage (further downloads, outbound connections) (Parts 2 and 3).
- **Blocking.** The domain `forum-invite.example`, the IPs `192.0.2.147`, `192.0.2.80` and `198.51.100.180`, both HTA hashes and the attachment name. If the mail gateway wasn't already blocking `.hta` attachments outright, fix that first.
- **The other findings.** Investigate the DMZ web server's port 25 attempts as a separate incident (web logs, the server's processes and cron jobs, recently changed files). Report the backscatter as grounds for a stricter DMARC policy.
- **Encryption.** At a real perimeter most server-to-server mail is STARTTLS-encrypted, so a port 25 capture often won't let you pull out bodies and attachments as we did here. Then the mail server's logs (connecting IP, envelope addresses, Message-ID, size), the mail gateway's quarantine copies and journaling become the source of truth, and the capture is used to corroborate "which IP sent how many bytes, and when".

## 14. Updates as of 2026 { #updates-2026 }

!!! info "[Supplement] Why an HTA? Life after macro blocking"
    In the past, the attachment in this kind of phishing was usually a Word or Excel document with macros. From 2022 Microsoft began **blocking VBA macros by default** in Office for files from the internet (files carrying the Mark of the Web), and attackers moved to other formats: ISO and RAR archives and disk images, LNK (shortcut) files and HTML attachments. Proofpoint reported that campaigns using macro documents fell by about 66% between October 2021 and June 2022, while campaigns using LNK files rose by 1,675%. A line such as "enable content when asked", as in this case, may be a leftover lure from the macro era.

!!! info "[Supplement] The phased retirement of VBScript, and HTAs"
    In May 2024 Microsoft announced its VBScript deprecation timeline. In phase 1 (Windows 11 24H2), VBScript became a Feature on Demand (FOD) but **stays enabled by default**; in phase 2 (planned for around 2027) it will be **disabled by default**; and in phase 3 it will be removed entirely. An HTA written in VBScript, like this one, is likely to stop working under default settings after phase 2. However, HTAs can also be written in JScript, and at the time of writing (December 2026) I couldn't find any official retirement date for `mshta.exe` itself. Detection rules should keep watching for `mshta.exe` executions and for `.hta` files arriving by mail or web.

!!! info "[Changed] NetworkMiner's tabs"
    Older versions had an **Anomalies** tab (a list of oddities such as ARP spoofing), but it was removed in 3.0 (lesson 4.3). The screens in this lab show only Hosts, Files, Images, Messages, Credentials, Sessions, DNS, Parameters and Keywords.

## 15. Summary { #summary }

- A port 25 capture holds even mail the user has deleted, **exactly as it arrived**. If server-to-server STARTTLS is in use, though, you can't see the content.
- Triage also turns up things unrelated to the phishing, such as **a host that received nothing** (the DMZ web server's blocked port 25 attempts). Note them separately.
- If the capture point sees both segments, every message is captured **twice**. Merge them on Message-ID and recipient.
- [Caution] Tools decide extension and type **from content** (NetworkMiner's Extension column, Zeek's `mime_type`), so an HTA is classed as HTML. Search on names too, and don't let a double extension slip past `grep -v`.
- Trust headers **from the line our server wrote** and work down. A line that's identical in two messages, an unexplained time gap and mismatched domains are signs of forgery.
- The original message inside a bounce shows **whether our domain is being spoofed**.
- Passive DNS records **changes in what names resolve to**. Outside the cache you can't see who asked, and empty answers may not be recorded.
- **Filter and merge many pcaps in a loop** to get something small, then look closely. Files with the same name can have different hashes, so IOCs should include several hashes plus names, URLs and IPs.

## Review questions { #review }

**Question 1. (Host names)** A colleague sees `192.0.2.147 [forum-invite.example]` in NetworkMiner's Hosts tab and wants to write "forum-invite.example's mail server IP is 192.0.2.147" in the report. What's wrong with that?

??? success "Answer and explanation"
    The name in brackets is **what that IP called itself** in its SMTP `EHLO`. It isn't a DNS-verified value, and anyone can write any name (the same capture has a host that said `localhost`). In fact this IP had no PTR, so the relay recorded it as `unknown`. Write "192.0.2.147 identified itself as forum-invite.example in EHLO", and check the domain separately using its MX and A records or passive DNS. In this data the domain resolved to `192.0.2.80` and `198.51.100.180`, never to `192.0.2.147`.

**Question 2. (Filtering on type)** In another case, counting Zeek's `files.log` by `mime_type` shows zero `application/hta`. Can you say "there were no HTA attachments"?

??? success "Answer and explanation"
    No. Zeek decides the type **from the content**, not from the `Content-Type` the message declares, so this lab's HTA was logged as `text/html`. Search the `filename` field for `.hta` (including double extensions such as `.pdf.hta`) and, if needed, tie it back to the message through `fuids` in `smtp.log`. NetworkMiner's Extension column said `html` for the same reason.

**Question 3. (Headers)** The bottom Received line of the two phishing messages is identical, down to the queue ID and the second. Why is that a sign of forgery, and where should you place the real origin?

??? success "Answer and explanation"
    Two messages sent separately to different recipients through the same server would have different queue IDs and times. Identical lines mean a header was made once and pasted in, and on top of that there's an unexplained 41–45 minute gap and a mismatch between the From and Message-ID domains. The last line you can trust is **the one our relay wrote**, and the `unknown [192.0.2.147]` in it is the host that actually connected. It also matches the source of the TCP connection in the capture.

**Question 4. (Bounces)** The CEO asks: "We got a bounce saying an overdue invoice went out under a staff member's name. Has their PC been hacked?" What do you check, and what do you tell them?

??? success "Answer and explanation"
    Look at the Received lines of the original message inside the bounce (the `message/rfc822` part). If, as in this lab, the original never went through our relay and there's **no record of it leaving** in the port 25 capture or the relay logs, the staff member's PC didn't send it; someone outside **spoofed only the sender address** (backscatter). That account can be considered safe for now, but recommend tightening the domain's SPF and DMARC policies so receivers can reject forgeries like this.

**Question 5. (Passive DNS)** `forum-invite.example` appears only twice in the passive DNS log. Can you say "two people clicked the link"?

??? success "Answer and explanation"
    No. This log was captured **outside** the cache, so every query comes from the cache (`203.0.113.53`), and a PC that asked for the same name within the TTL (300 seconds) never caused a query to go out at all. On top of that, the log writes each (name, answer) pair only once. Count clicks from the proxy access log, or from the internal DNS server's query log (which has client IPs).

**Question 6. (Hashes)** You posted only the attachment's MD5 `ad885ea9…` to a threat-sharing channel, and another organisation replies "that hash isn't in our proxy records". Based on this lab, what else should you have shared?

??? success "Answer and explanation"
    The same-named file downloaded over the web differed only in indentation and had MD5 `aeb6384a…`. Share both hashes, plus the file name (`forum-invitation.pdf.hta`), the URL, the domain, the three related IPs (`192.0.2.147`, `192.0.2.80`, `198.51.100.180`), and the subject and Message-ID. To catch variants whose content differs slightly, structural indicators such as fuzzy hashes or YARA rules work better.

## References { #references }

- Tools used in the working environment: Python 3.13 (standard library: `email`, `zlib`, `zipfile` and others), capinfos, tshark and mergecap 4.2.2, tcpdump 4.99.4, Zeek 9.0.1 (official Docker image), NetworkMiner 3.2 Free, Mono 6.8.0.105, Xvfb. Output obtained around midday on 12 December 2026 (KST).
- Microsoft Tech Community, [Helping users stay safe: Blocking internet macros by default in Office](https://techcommunity.microsoft.com/blog/exchange/helping-users-stay-safe-blocking-internet-macros-by-default-in-office/3071805) (2022). Checked 12 December 2026.
- Microsoft Tech Community, [VBScript deprecation: Timelines and next steps](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/vbscript-deprecation-timelines-and-next-steps/4148301) (22 May 2024, updated 13 June 2024). Checked 12 December 2026.
- Proofpoint, [How threat actors are adapting to a post-macro world](https://www.proofpoint.com/us/blog/threat-insight/how-threat-actors-are-adapting-post-macro-world) (July 2022). Checked 12 December 2026.
- gamelinux, [passivedns](https://github.com/gamelinux/passivedns) (passive DNS log format). Checked 12 December 2026.
- RFC 3464 (delivery status notifications, `message/delivery-status`), RFC 6522 (`multipart/report`), RFC 5321 (SMTP and Received lines).
- In this series: [lesson 4.1](email-path-and-headers.md) (reading Received lines; SPF, DKIM and DMARC), [lesson 4.2](smtp-dialogue.md) (SMTP dialogue, MIME, STARTTLS), [lesson 4.3](networkminer-caploader.md) (NetworkMiner), [lesson 1.14](../part-1/working-environment-tips.md) (loops and working with many files).

!!! note "About this page"
    A personal study note rewritten from a range of learning materials. The lab data was generated with the scripts on this page, and the command output and NetworkMiner screens were produced and captured first-hand in this environment. The case, people, domains and addresses are hypothetical.
