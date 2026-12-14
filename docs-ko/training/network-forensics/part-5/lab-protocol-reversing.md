---
title: "5.9강 — 실습: 악성코드 통신에서 지표와 명령 목록 뽑기"
tags:
  - training
  - network-forensics
  - protocol-analysis
  - lab
  - suricata
---

# 5.9강 — 실습: 악성코드 통신에서 지표와 명령 목록 뽑기 { #lab-protocol-reversing }

!!! abstract "이번 회차의 범위"
    - 샌드박스에서 얻은 pcap 두 개로 5.8강의 프로토콜 분석을 **처음부터 끝까지** 직접 해 보기
    - **경로 A — 빨리 퍼지는 표본**: 정상 업데이트 프로그램을 흉내 내는 HTTP 통신에서, 확산을 막을 **넓고 빠른 지표** 만들기
    - **경로 B — 오래 머무는 원격 제어 도구**: 이상한 포트의 HTTP 내려받기, TCP keep-alive에 묻힌 **바이너리 프로토콜**&#8203;을 풀어 **공격자의 명령 목록**&#8203;과 **연결 정보** 찾기
    - 프로토콜 계층·대화 통계, 휴리스틱 프로토콜 판별, keep-alive 걸러 내기, 헤더 바이트 비교, zlib 해제, DNS로 거슬러 올라가기
    - 두 경로의 지표를 Suricata 서명으로 만들어 확인하기

!!! note "실습 환경과 표기"
    pcap 두 개(`sample-a.pcap`, `sample-b.pcap`)는 이 페이지의 `mk59.py`가 만든 **훈련용 데이터**&#8203;예요. 진짜 악성코드는 없고, 암호화된 것처럼 보이는 본문은 무작위 바이트, 내려받은 "실행 파일"은 앞부분만 PE 형식을 흉내 낸 가짜예요. IP 주소별 소속(AS) 정보는 실습용 표 `asn59.csv`로 대신했어요(AS 번호도 문서용 범위). 분석은 tshark 4.2.2, xxd, 파이썬 3.13, Suricata 7.0.3으로 했고, **(직접 실행 결과)**&#8203;는 2026-12-14(KST)에 얻었어요. 시각은 한국 시간이에요. 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황: 새 표본 두 개 { #situation }

**(가상 사례)** 업계 위협 정보 공유 채널에 "새로운 백도어 두 개가 돌고 있다"는 글과 표본의 해시만 올라왔어요. 자세한 설명은 없어요. 보안팀은 공유받은 표본을 회사의 **격리된 샌드박스**(10.99.0.0/24, 인터넷 연결은 감시 중)에서 각각 실행해 pcap을 얻었어요.

- `sample-a.pcap`(2026-12-03 14:20 실행): 분류 결과 **랜섬웨어 계열의 내려받기 도구**&#8203;로 보여요. 퍼지기 시작하면 시간이 없어요. **빨리, 넓게 막을 지표**&#8203;가 가장 중요해요.
- `sample-b.pcap`(2026-12-04 09:00 실행): **원격 제어 도구(RAT)**&#8203;로 보여요. 급하긴 하지만 공격자의 **의도와 능력**&#8203;을 이해하는 게 더 중요해서, 프로토콜을 더 깊이 봐요.

경로 하나를 골라 먼저 하고, 시간이 되면 다른 경로도 해 보세요. 실제 조사에서는 정보가 다 모이기 전에 **근거 있는 추정**(조사상의 도약)을 해야 할 때가 있어요. 이 실습도 그래요. 추정하되, 무엇을 근거로 했는지 적어 두세요(5.8강 4절).

??? example "mk59.py — 샌드박스 pcap 두 개 생성(훈련용, 결정적)"
    ```python
    """Lesson 5.9 datasets (deterministic, seed 59): two sandbox runs.
    sample-a.pcap: a fast-spreading downloader that impersonates an update agent over HTTP.
    sample-b.pcap: a remote-access tool with a custom binary protocol on an odd port.
    Training data only: every payload is made up or random bytes; nothing here is real malware."""
    import datetime, random, struct, sys, zlib
    sys.path.insert(0, __file__.rsplit('/', 1)[0])
    from pcapw import Pcap, Session, udp, arp, dns_msg, keepalive

    random.seed(59)
    KST = datetime.timezone(datetime.timedelta(hours=9))
    def T(day, hms):
        h, m, s = hms.split(':')
        return datetime.datetime(2026, 12, day, int(h), int(m), 0, tzinfo=KST).timestamp() + float(s)
    def rnd(n): return bytes(random.getrandbits(8) for _ in range(n))
    CRLF = '\r\n'
    def http(lines, body=b''): return (CRLF.join(lines) + CRLF + CRLF).encode() + body
    GWMAC = '08:00:27:00:00:01'; GW = '10.99.0.1'
    LLMNR_MAC = '01:00:5e:00:00:fc'

    def noise(pc, t, mac, ip):
        arp(pc, t, mac, ip, GW); arp(pc, t + 0.0004, mac, ip, GW, reply_mac=GWMAC)
        udp(pc, t + 0.8, mac, LLMNR_MAC, ip, '224.0.0.252', 50871, 5355, dns_msg(0x4c1a, 'wpad'), ttl=1)
        udp(pc, t + 0.9, mac, LLMNR_MAC, ip, '224.0.0.252', 50871, 5355, dns_msg(0x4c1a, 'wpad'), ttl=1)

    def dns(pc, t, mac, ip, port, qid, name, answers, ttl):
        udp(pc, t, mac, GWMAC, ip, GW, port, 53, dns_msg(qid, name))
        udp(pc, t + 0.021, GWMAC, mac, GW, ip, 53, port, dns_msg(qid, name, answers=answers, ttl=ttl), ttl=64)

    # ---------------- sample A ----------------
    pa = Pcap(sys.argv[1])
    MA, IA = '08:00:27:3a:91:0c', '10.99.0.21'
    cli = lambda p: (MA, IA, p, 128)
    srv = lambda ip, p=80, ttl=52: (GWMAC, ip, p, ttl)
    UA = 'User-Agent: Microsoft-Delivery-Optimization/10.0'
    t = T(3, '14:20:05'); noise(pa, t, MA, IA)
    dns(pa, t + 2.0, MA, IA, 61201, 0x1a01, 'www.msftconnecttest.example', ['203.0.113.12'], 3600)
    s = Session(pa, t + 2.1, cli(49710), srv('203.0.113.12'))
    s.send(True, http(['GET /connecttest.txt HTTP/1.1', 'Connection: Close', 'User-Agent: Microsoft NCSI', 'Host: www.msftconnecttest.example']))
    s.send(False, http(['HTTP/1.1 200 OK', 'Content-Length: 22', 'Content-Type: text/plain'], b'Microsoft Connect Test')); s.close()
    dns(pa, t + 9.4, MA, IA, 61202, 0x1a02, 'ctldl.windowsupdate.example', ['203.0.113.10'], 3600)
    s = Session(pa, t + 9.5, cli(49712), srv('203.0.113.10'))
    s.send(True, http(['POST / HTTP/1.1', 'Accept: */*', UA, 'Host: ctldl.windowsupdate.example', 'Content-Length: 0', 'Connection: Keep-Alive', 'Cache-Control: no-cache']))
    s.send(False, http(['HTTP/1.1 405 Method Not Allowed', 'Allow: GET, HEAD', 'Server: Microsoft-IIS/10.0', 'Content-Length: 0'])); s.close()
    FLUX = ['198.51.100.31', '203.0.113.77', '192.0.2.201', '198.51.100.144', '203.0.113.190', '192.0.2.58', '198.51.100.9']
    dns(pa, t + 10.6, MA, IA, 61203, 0x1a03, 'parcel-track.example', FLUX, 60)
    def c2(start, port, ip, host, up, down, ttl=48):
        s = Session(pa, start, cli(port), srv(ip, 80, ttl))
        body = rnd(up)
        s.send(True, http(['POST / HTTP/1.1', 'Accept: */*', UA, f'Host: {host}', 'Content-Type: application/x-www-form-urlencoded',
                           f'Content-Length: {len(body)}', 'Connection: Keep-Alive', 'Cache-Control: no-cache'], body))
        rb = rnd(down)
        s.send(False, http(['HTTP/1.1 200 OK', 'Server: nginx', 'Content-Type: text/html', f'Content-Length: {len(rb)}'], rb))
        s.close()
    c2(t + 10.7, 49714, FLUX[0], 'parcel-track.example', 148, 412)
    c2(t + 12.3, 49716, FLUX[0], 'parcel-track.example', 96, 1196)
    dns(pa, t + 13.9, MA, IA, 61204, 0x1a04, 'files.kvadrat-host.example', ['192.0.2.88'], 300)
    c2(t + 14.0, 49718, '192.0.2.88', 'files.kvadrat-host.example', 148, 64, ttl=55)
    dns(pa, t + 75.2, MA, IA, 61205, 0x1a05, 'ctldl.windowsupdate.example', ['203.0.113.10'], 3600)
    s = Session(pa, t + 75.3, cli(49731), srv('203.0.113.10'))
    s.send(True, http(['GET /msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab HTTP/1.1', 'Accept: */*',
                       'User-Agent: Microsoft-CryptoAPI/10.0', 'Host: ctldl.windowsupdate.example', 'Connection: Keep-Alive']))
    cab = b'MSCF' + rnd(8180)
    s.send(False, http(['HTTP/1.1 200 OK', 'Content-Type: application/vnd.ms-cab-compressed', f'Content-Length: {len(cab)}'], cab)); s.close()
    pa.close()

    # ---------------- sample B ----------------
    pb = Pcap(sys.argv[2])
    MB, IB = '08:00:27:5c:17:e2', '10.99.0.37'
    cli = lambda p: (MB, IB, p, 128)
    t = T(4, '09:00:03'); noise(pb, t, MB, IB)
    dns(pb, t + 3.0, MB, IB, 62001, 0x2b01, 'dl1.mirror-hub.example', ['192.0.2.140'], 600)
    s = Session(pb, t + 3.1, cli(49701), srv('192.0.2.140', 8642))
    s.send(True, http(['GET /b.exe HTTP/1.1', 'Accept: */*', 'User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)', 'Host: dl1.mirror-hub.example:8642', 'Connection: Keep-Alive']))
    pe = (b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00' + b'\x00' * 44 + b'\x80\x00\x00\x00').ljust(0x80, b'\x00') + b'PE\x00\x00\x4c\x01'
    pe += rnd(24576 - len(pe))
    s.send(False, http(['HTTP/1.1 200 OK', 'Server: HFS 2.3m', 'Content-Type: application/octet-stream', f'Content-Length: {len(pe)}',
                        'Content-Disposition: attachment; filename="b.exe"'], pe)); s.close()
    s = Session(pb, t + 6.0, cli(49703), srv('192.0.2.140', 8643))
    s.send(True, http(['GET /cfg.txt HTTP/1.1', 'Accept: */*', 'User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)', 'Host: 192.0.2.140:8643', 'Connection: Keep-Alive']))
    cfg = b'1|sync.helpdesk-portal.example|18443|300\r\n'
    s.send(False, http(['HTTP/1.1 200 OK', 'Server: HFS 2.3m', 'Content-Type: text/plain', f'Content-Length: {len(cfg)}'], cfg)); s.close()
    dns(pb, t + 7.0, MB, IB, 62002, 0x2b02, 'dl2.mirror-hub.example', ['203.0.113.66'], 600)
    s = Session(pb, t + 7.1, cli(49705), srv('203.0.113.66', 8642))
    s.send(True, http(['GET /b.exe HTTP/1.1', 'Accept: */*', 'User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)', 'Host: dl2.mirror-hub.example:8642', 'Connection: Keep-Alive']))
    s.t += 20; s._raw(s.c, s.s, s.cs, s.ss, 0x14)   # no answer for 20 s, client resets
    dns(pb, t + 28.0, MB, IB, 62003, 0x2b03, 'dl3.mirror-hub.example', ['198.51.100.23'], 600)
    s = Session(pb, t + 28.1, cli(49707), srv('198.51.100.23', 8642))
    s.send(True, http(['GET /b.exe HTTP/1.1', 'Accept: */*', 'User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)', 'Host: dl3.mirror-hub.example:8642', 'Connection: Keep-Alive']))
    nf = b'<html><body>404 Not Found</body></html>'
    s.send(False, http(['HTTP/1.1 404 Not Found', 'Server: HFS 2.3m', 'Content-Type: text/html', f'Content-Length: {len(nf)}'], nf)); s.close()

    C2 = '198.51.100.214'
    dns(pb, t + 31.0, MB, IB, 62004, 0x2b04, 'sync.helpdesk-portal.example', [C2], 120)
    MAGIC = b'Hz8qe'
    def frame(raw): z = zlib.compress(raw); return MAGIC + struct.pack('<II', 13 + len(z), len(raw)) + z
    def pad(x, n): return x.encode().ljust(n, b'\x00')
    login = (b'\x01' + pad('DESKTOP-7QK2M4P', 64) + pad('Windows 10 Pro 22H2 (19045)', 96) + struct.pack('<IIB', 3192, 8192, 0) +
             pad('Administrator', 32) + pad('2026-12-04 09:00', 24) + pad('Hz8qe-1.4', 16))
    hb = b'\x02'
    c2s = lambda p: (GWMAC, C2, 18443, 46)
    # stream 1: login, then heartbeats every 300 s, TCP keep-alives every 10 s in between
    s1 = Session(pb, t + 31.2, cli(49710), c2s(0))
    s1.send(True, frame(login)); s1.send(False, frame(b'\x81' + struct.pack('<I', 300)))
    start = s1.t
    for k in range(1, 9):
        while s1.t + 10 < start + 300 * k:
            s1.t += 10; keepalive(s1)
        s1.t = start + 300 * k; s1.send(True, frame(hb))
    # stream 2 (opened at ~09:04): directory listing of the hosts-file folder
    s2 = Session(pb, t + 240.0, cli(49716), c2s(0))
    s2.send(True, frame(b'\x10' + pad('fm', 8)))
    s2.send(False, frame(b'\x11' + b'c:/windows/system32/drivers/etc\\\x00'))
    listing = '\r\n'.join(f'{n}|{sz}|2026-0{m}-1{m} 0{m}:1{m}' for n, sz, m in
                          [('hosts', 824, 4), ('lmhosts.sam', 3683, 4), ('networks', 407, 4), ('protocol', 1358, 4), ('services', 17635, 4)])
    s2.send(True, frame(b'\x12' + listing.encode() + b'\x00'))
    s2.send(False, frame(b'\x13' + b'c:/windows/system32/drivers/etc/hosts\x00'))
    hosts = ('# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n'
             + '#\r\n' * 12 + '# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n')
    s2.send(True, frame(b'\x14' + struct.pack('<I', len(hosts)) + hosts.encode()))
    s2.close()
    # short reconnect attempts: handshake only, then reset
    for i, at in enumerate([900.0, 1500.0, 1800.0, 2100.0]):
        s = Session(pb, t + at, cli(49720 + i * 2), c2s(0)); s._raw(s.c, s.s, s.cs, s.ss, 0x14)
    s1.close()
    pb.close()
    ```

??? example "asn59.csv — 실습용 IP 소속 정보"
    ```text
    ip,asn,as_name,country,registered
    203.0.113.10,AS64500,EXAMPLESOFT-CDN Example Software Corp (update delivery),US,1997-03-31
    203.0.113.12,AS64500,EXAMPLESOFT-CDN Example Software Corp (update delivery),US,1997-03-31
    198.51.100.31,AS64501,HOMENET-BB residential broadband,UA,2009-06-11
    203.0.113.77,AS64502,CITYLINK-DSL residential DSL,RO,2011-02-02
    192.0.2.201,AS64501,HOMENET-BB residential broadband,UA,2009-06-11
    198.51.100.144,AS64503,MOBI-4G mobile operator,TR,2014-08-19
    203.0.113.190,AS64502,CITYLINK-DSL residential DSL,RO,2011-02-02
    192.0.2.58,AS64504,CABLENET residential cable,BR,2008-10-27
    198.51.100.9,AS64503,MOBI-4G mobile operator,TR,2014-08-19
    192.0.2.88,AS64505,QUICKVPS budget VPS hosting,NL,2025-11-03
    192.0.2.140,AS64506,FASTHOST-DC dedicated servers,HK,2016-05-09
    203.0.113.66,AS64507,GOCLOUD shared web hosting,US,2003-09-15
    198.51.100.23,AS64508,LEASEWEB-LIKE dedicated servers,NL,2005-01-20
    198.51.100.214,AS64509,KRNET-IDC data centre,KR,2010-12-01
    ```

??? example "run59.sh — 이 페이지의 모든 분석 명령"
    ```sh
    #!/bin/bash
    # Lesson 5.9 lab steps -> out/B_nn.txt (run ./mk59.sh first). Work directory: lab/
    cd /tmp/p5/59/lab
    export TZ=Asia/Seoul
    export S=../scripts
    blk() { local n=$1; shift; { for c in "$@"; do echo "\$ $c"; bash -c "$c" 2>&1 | grep -v '^Running as user'; done; } > ../out/B_$n.txt; }
    # ---- path A ----
    blk 01 "tshark -r sample-a.pcap -q -z io,phs | sed -n '5,\$p'"
    blk 02 "tshark -r sample-a.pcap -Y http.request -T fields -e frame.number -e ip.dst -e http.host -e http.request.method -e http.request.uri -e http.user_agent -e http.content_length" \
           "tshark -r sample-a.pcap -Y http.response -T fields -e frame.number -e ip.src -e http.response.code -e http.response.phrase -e http.server -e http.content_length"
    blk 03 "tshark -r sample-a.pcap -Y http.request -T fields -e ip.dst -e http.host | sort -u | python3 \$S/asn59.py asn59.csv"
    blk 04 "tshark -r sample-a.pcap -Y 'http.user_agent == \"Microsoft-Delivery-Optimization/10.0\" && !(http.host contains \"windowsupdate\")' -T fields -e ip.dst -e http.host | sort | uniq -c"
    blk 05 "tshark -r sample-a.pcap -Y 'dns.flags.response == 1' -T fields -e frame.number -e dns.qry.name -e dns.count.answers -e dns.resp.ttl -e dns.a | sed 's/,\([0-9]*\),/,\1,/g'" \
           "tshark -r sample-a.pcap -Y 'dns.a == 198.51.100.31 or dns.a == 192.0.2.88' -T fields -e frame.number -e dns.qry.name"
    blk 06 "tshark -r sample-a.pcap -Y 'http.request.method == \"POST\" && http.content_length > 0' -T fields -e frame.number -e http.file_data | python3 \$S/entropy59.py" \
           "tshark -r sample-a.pcap -Y 'http.response.code == 200 && ip.src != 203.0.113.12 && ip.src != 203.0.113.10' -T fields -e frame.number -e http.file_data | python3 \$S/entropy59.py"
    blk 07 "rm -rf sur-a; mkdir sur-a; suricata -r sample-a.pcap -S \$S/sample-a.rules -l sur-a -k none --runmode single >/dev/null 2>&1; cut -d']' -f3- sur-a/fast.log | cut -d'[' -f1 | sort | uniq -c"
    # ---- path B ----
    blk 11 "tshark -r sample-b.pcap -q -z io,phs | sed -n '5,\$p'"
    blk 12 "tshark -r sample-b.pcap -q -z conv,tcp | sed -n '5,\$p'"
    blk 13 "tshark -r sample-b.pcap -Y http -T fields -e frame.number -e tcp.dstport -e tcp.srcport -e http.host -e http.request.uri -e http.response.code -e http.server" \
           "tshark -r sample-b.pcap -q -z follow,tcp,ascii,10.99.0.37:49703,192.0.2.140:8643 | sed -n '7,\$p' | tr -d '\r' | grep -v '^===='"
    blk 14 "tshark -r sample-b.pcap -Y data.data -T fields -e ip.dst -e tcp.dstport | sort | uniq -c"
    blk 15 "tshark -r sample-b.pcap -q -z conv,tcp,ip.addr==198.51.100.214 | sed -n '5,\$p'"
    blk 16 "tshark -r sample-b.pcap -Y 'tcp.port == 49710' | wc -l" \
           "tshark -r sample-b.pcap -Y 'tcp.port == 49710 && (tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack)' | wc -l" \
           "tshark -r sample-b.pcap -Y 'tcp.port == 49710 && !(tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack)' | wc -l" \
           "tshark -r sample-b.pcap -t ad -Y 'tcp.port == 49710 && tcp.analysis.keep_alive' -T fields -e _ws.col.Time -e tcp.seq -e tcp.len -e tcp.payload | sed -n '1,3p' | cut -c12-"
    blk 17 "tshark -r sample-b.pcap -Y 'tcp.port == 49710 && tcp.len > 1 && !tcp.analysis.keep_alive' -T fields -e frame.number -e ip.src -e tcp.payload | python3 \$S/hdr59.py"
    blk 18 "tshark -r sample-b.pcap -Y 'tcp.port == 49716 && tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.payload | python3 \$S/hdr59.py"
    F=$(tshark -r sample-b.pcap -Y 'tcp.port == 49716 && tcp.len > 0 && ip.src == 198.51.100.214' -T fields -e frame.number 2>/dev/null | head -1)
    blk 19 "tshark -r sample-b.pcap -Y 'frame.number == $F' -T fields -e tcp.payload | xxd -r -p > frame$F.bin; xxd frame$F.bin" \
           "dd if=frame$F.bin of=frame$F.zz bs=1 skip=13 status=none; xxd frame$F.zz | head -2" \
           "python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(open(sys.argv[1],\"rb\").read()))' frame$F.zz > frame$F.raw; xxd frame$F.raw; wc -c < frame$F.raw"
    blk 20 "tshark -r sample-b.pcap -Y 'tcp.port == 49716 && tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.payload | while read f s h; do echo \"== frame \$f (\$s)\"; echo \$h | xxd -r -p | tail -c +14 | python3 -c 'import sys,zlib; d=zlib.decompress(sys.stdin.buffer.read()); print(d[:1].hex(), d[1:].replace(b\"\\x00\", b\"\").decode(\"latin-1\")[:300])'; done | tr -d '\r'"
    blk 21 "tshark -r sample-b.pcap -Y 'dns.a == 198.51.100.214' -T fields -e frame.number -e dns.qry.name -e dns.resp.ttl" \
           "tshark -r sample-b.pcap -Y 'tcp.port == 49710 && frame.number < 80 && tcp.len > 1' -T fields -e tcp.payload | head -1 | python3 \$S/login59.py"
    blk 22 "rm -rf sur-b; mkdir sur-b; suricata -r sample-b.pcap -S \$S/sample-b.rules -l sur-b -k none --runmode single >/dev/null 2>&1; cut -d']' -f3- sur-b/fast.log | cut -d'[' -f1 | sort | uniq -c"
    ```

## 2. 경로 A: 업데이트 프로그램인 척하는 표본 { #path-a }

### 2.1 어떤 프로토콜이 있나 { #a-protocols }

**질문 A1. pcap에 어떤 프로토콜이 있나요? C2(명령·제어)가 들어 있을 가능성이 가장 큰 것, 가장 작은 것, 그리고 C2의 부산물이 남을 만한 것은요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -q -z io,phs | sed -n '5,$p'

eth                                      frames:79 bytes:16734
  arp                                    frames:2 bytes:120
  ip                                     frames:77 bytes:16614
    udp                                  frames:12 bytes:1158
      llmnr                              frames:2 bytes:128
      dns                                frames:10 bytes:1030
    tcp                                  frames:65 bytes:15456
      http                               frames:12 bytes:5594
        data-text-lines                  frames:4 bytes:2215
        urlencoded-form                  frames:3 bytes:1246
        media                            frames:1 bytes:1328
          tcp.segments                   frames:1 bytes:1328
===================================================================
```

??? success "답"
    ARP(IP ↔ MAC 주소 변환), LLMNR(같은 링크 안의 이름 확인, UDP), DNS(UDP), HTTP(TCP)가 있어요. `data-text-lines`, `urlencoded-form`, `media`는 HTTP 본문의 형식이에요.

    - **C2 가능성 가장 큼: HTTP.** 응용 계층이라 내용을 마음대로 꾸밀 수 있어요.
    - **가장 작음: ARP.** 2계층의 기본 동작이라 공격자 정보를 담을 여지가 거의 없어요.
    - **부산물: DNS.** 명령은 없어도, C2 서버를 이름으로 찾으려면 DNS 질의를 해야 하니 **이름과 IP 목록**&#8203;이 남아요.

### 2.2 HTTP 요청과 응답 { #a-http }

**질문 A2. 각 HTTP 요청의 메서드, URI, User-Agent, 본문 길이, 호스트, 응답 코드는요? 프레임 22의 요청은 정상, 수상, 악성 중 무엇으로 보이나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -Y http.request -T fields -e frame.number -e ip.dst -e http.host -e http.request.method -e http.request.uri -e http.user_agent -e http.content_length
10	203.0.113.12	www.msftconnecttest.example	GET	/connecttest.txt	Microsoft NCSI	
22	203.0.113.10	ctldl.windowsupdate.example	POST	/	Microsoft-Delivery-Optimization/10.0	0
34	198.51.100.31	parcel-track.example	POST	/	Microsoft-Delivery-Optimization/10.0	148
44	198.51.100.31	parcel-track.example	POST	/	Microsoft-Delivery-Optimization/10.0	96
56	192.0.2.88	files.kvadrat-host.example	POST	/	Microsoft-Delivery-Optimization/10.0	148
68	203.0.113.10	ctldl.windowsupdate.example	GET	/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab	Microsoft-CryptoAPI/10.0	
$ tshark -r sample-a.pcap -Y http.response -T fields -e frame.number -e ip.src -e http.response.code -e http.response.phrase -e http.server -e http.content_length
12	203.0.113.12	200	OK		22
24	203.0.113.10	405	Method Not Allowed	Microsoft-IIS/10.0	0
36	198.51.100.31	200	OK	nginx	412
46	198.51.100.31	200	OK	nginx	1196
58	192.0.2.88	200	OK	nginx	64
75	203.0.113.10	200	OK		8184
```

??? success "답"
    프레임 22는 `ctldl.windowsupdate.example`에 **본문 0바이트로 `POST /`**&#8203;를 보내고 `405 Method Not Allowed`를 받았어요. 내용 없는 POST는 명세상 금지는 아니지만 흔한 쓰임은 아니고, 405도 이상해요. 그러나 호스트와 IP(아래 A3에서 업데이트 배포 회사 소속)는 정상이고 User-Agent도 Windows의 배달 최적화(Delivery Optimization) 구성 요소 이름이라, **이 세션 하나만으로는 악성이라고 할 근거가 부족해요.** 오히려 정상처럼 보이는 게 문제예요. 맥락이 필요해요.

    프레임 10(`Microsoft NCSI`, 인터넷 연결 확인)과 68(`Microsoft-CryptoAPI`, 인증서 해지 목록)은 Windows가 평소 하는 통신이에요.

### 2.3 IP 주소의 소속 { #a-asn }

**질문 A3. 각 목적지 IP의 소속을 보면 무엇을 알 수 있나요?**

??? example "asn59.py — IP 목록에 소속 정보 붙이기"
    ```python
    """Join IP addresses (one per line on stdin, optionally with extra tab-separated columns) to lab/asn59.csv."""
    import csv, sys
    db = {r['ip']: r for r in csv.DictReader(open(sys.argv[1]))}
    for line in sys.stdin:
        cols = line.rstrip('\n').split('\t'); r = db.get(cols[0], {})
        print('\t'.join(cols + [r.get('asn', '?'), r.get('as_name', '?'), r.get('country', '?'), r.get('registered', '?')]))
    ```

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -Y http.request -T fields -e ip.dst -e http.host | sort -u | python3 $S/asn59.py asn59.csv
192.0.2.88	files.kvadrat-host.example	AS64505	QUICKVPS budget VPS hosting	NL	2025-11-03
198.51.100.31	parcel-track.example	AS64501	HOMENET-BB residential broadband	UA	2009-06-11
203.0.113.10	ctldl.windowsupdate.example	AS64500	EXAMPLESOFT-CDN Example Software Corp (update delivery)	US	1997-03-31
203.0.113.12	www.msftconnecttest.example	AS64500	EXAMPLESOFT-CDN Example Software Corp (update delivery)	US	1997-03-31
```

??? success "답"
    `ctldl.windowsupdate.example`과 연결 확인 서버는 업데이트 배포 회사(오래전에 등록된 AS)예요. 반면 같은 User-Agent로 `POST /`를 보낸 `parcel-track.example`은 **가정용 인터넷 회선**, `files.kvadrat-host.example`은 **한 달 전에 등록된 저가 VPS**&#8203;예요. 업데이트 구성 요소가 이런 곳에 데이터를 올릴 이유가 없어요. User-Agent는 **표본에 박혀 있는 위장 값**&#8203;일 가능성이 높고, 프레임 22는 정상 서버에 섞어 보낸 **위장용 요청**&#8203;으로 보여요.

### 2.4 같은 표본의 통신 모두 찾기 { #a-filter }

**질문 A4. 위장 User-Agent로 같은 표본의 통신을 모두 찾는 표시 필터는요? 정상 업데이트 서버를 뺀 악성 IP와 호스트는요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -Y 'http.user_agent == "Microsoft-Delivery-Optimization/10.0" && !(http.host contains "windowsupdate")' -T fields -e ip.dst -e http.host | sort | uniq -c
      1 192.0.2.88	files.kvadrat-host.example
      2 198.51.100.31	parcel-track.example
```

??? success "답"
    `http.user_agent == "Microsoft-Delivery-Optimization/10.0"`에 정상 서버를 빼는 조건을 붙였어요. 악성 목적지는 `198.51.100.31`(`parcel-track.example`, 두 번)과 `192.0.2.88`(`files.kvadrat-host.example`, 한 번)이에요.

    주의: 실제 Windows 구성 요소도 이 User-Agent를 써요. **User-Agent만으로 막으면 정상 업데이트도 막혀요.** 서명에는 메서드·URI·호스트 조건을 함께 써요(2.7절).

### 2.5 DNS: 하나의 이름, 여러 IP { #a-dns }

**질문 A5. 두 악성 호스트 이름에 대한 DNS 응답은 어떤가요? IP 하나만 막으면 될까요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -Y 'dns.flags.response == 1' -T fields -e frame.number -e dns.qry.name -e dns.count.answers -e dns.resp.ttl -e dns.a | sed 's/,\([0-9]*\),/,\1,/g'
6	www.msftconnecttest.example	1	3600	203.0.113.12
18	ctldl.windowsupdate.example	1	3600	203.0.113.10
30	parcel-track.example	7	60,60,60,60,60,60,60	198.51.100.31,203.0.113.77,192.0.2.201,198.51.100.144,203.0.113.190,192.0.2.58,198.51.100.9
52	files.kvadrat-host.example	1	300	192.0.2.88
64	ctldl.windowsupdate.example	1	3600	203.0.113.10
$ tshark -r sample-a.pcap -Y 'dns.a == 198.51.100.31 or dns.a == 192.0.2.88' -T fields -e frame.number -e dns.qry.name
30	parcel-track.example
52	files.kvadrat-host.example
```

??? success "답"
    `parcel-track.example`은 **A 레코드 7개**, TTL **60초**&#8203;예요. 서로 다른 나라의 가정용·모바일 회선 IP들이라(A3의 표), 감염된 기기 여러 대를 돌려 쓰는 **패스트 플럭스**&#8203;형 구조로 보여요. 표본은 그중 첫 번째(`198.51.100.31`)에 접속했지만, 다음 실행이나 다른 PC는 다른 IP로 갈 수 있어요. **IP 하나를 막아서는 소용없고, 이름(도메인) 단위로 막고 DNS 질의를 감시**&#8203;해야 해요. `files.kvadrat-host.example`은 A 레코드 1개, TTL 300초예요.

    반대로 질문해 보는 것도 중요해요. 표본이 이름을 쓰지 않고 IP로 바로 접속했다면 DNS에는 흔적이 없었을 거예요. 이번에는 두 IP 모두 직전 DNS 응답에서 나왔어요(두 번째 명령).

### 2.6 본문은 풀 수 있나 { #a-body }

**질문 A6. POST 본문과 응답 본문을 풀어 볼 만한가요?**

??? example "entropy59.py — 본문의 엔트로피와 출력 가능 비율"
    ```python
    """Shannon entropy (bits per byte) of hex HTTP bodies on stdin (frame<TAB>hex)."""
    import math, sys, collections
    for line in sys.stdin:
        f, h = line.split()
        b = bytes.fromhex(h); c = collections.Counter(b)
        e = -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())
        print(f'frame {f}: {len(b)} bytes, entropy {e:.2f} bits/byte, printable {sum(32 <= x < 127 for x in b) / len(b):.0%}, first 8: {b[:8].hex(" ")}')
    ```

**(직접 실행 결과)**

```text
$ tshark -r sample-a.pcap -Y 'http.request.method == "POST" && http.content_length > 0' -T fields -e frame.number -e http.file_data | python3 $S/entropy59.py
frame 34: 148 bytes, entropy 6.77 bits/byte, printable 32%, first 8: 39 15 ee a6 f2 75 05 22
frame 44: 96 bytes, entropy 6.22 bits/byte, printable 45%, first 8: 36 82 1e 55 b3 e2 33 a0
frame 56: 148 bytes, entropy 6.78 bits/byte, printable 36%, first 8: 5f 3b 1c 8c d9 0c 8d bf
$ tshark -r sample-a.pcap -Y 'http.response.code == 200 && ip.src != 203.0.113.12 && ip.src != 203.0.113.10' -T fields -e frame.number -e http.file_data | python3 $S/entropy59.py
frame 36: 412 bytes, entropy 7.51 bits/byte, printable 37%, first 8: 90 6b 0b cf 6b 7a 27 4b
frame 46: 1196 bytes, entropy 7.82 bits/byte, printable 36%, first 8: 9c de 02 1a f2 25 64 61
frame 58: 64 bytes, entropy 5.80 bits/byte, printable 36%, first 8: 8f 32 63 33 6a b6 32 d1
```

??? success "답"
    엔트로피가 높고(바이트당 6~7.8비트, 짧은 본문은 길이 때문에 값이 낮게 나와요) 반복이나 고정된 앞부분이 없어요. 5.8강의 XOR처럼 쉬운 실마리가 보이지 않으니 **제대로 된 암호화**&#8203;일 가능성이 커요. 이 경로의 목표는 **확산 차단**&#8203;이니, 본문 해독에 시간을 쓰기보다 지금 가진 지표로 먼저 막고, 해독은 악성코드 분석팀에 맡기는 게 맞아요.

### 2.7 빠른 서명 { #a-signatures }

??? example "sample-a.rules — 경로 A 서명"
    ```text
    # Lesson 5.9 path A: broad, fast-to-deploy signatures (hypotheses; test before production)
    alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB59 A: POST / with Delivery Optimization UA to non-vendor host"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/"; bsize:1; http.user_agent; content:"Microsoft-Delivery-Optimization/"; startswith; http.host; content:!"windowsupdate"; classtype:trojan-activity; sid:5900001; rev:1;)
    alert dns $HOME_NET any -> any any (msg:"LAB59 A: query for parcel-track.example"; dns.query; content:"parcel-track.example"; nocase; isdataat:!1,relative; classtype:trojan-activity; sid:5900002; rev:1;)
    alert dns $HOME_NET any -> any any (msg:"LAB59 A: query for files.kvadrat-host.example"; dns.query; content:"files.kvadrat-host.example"; nocase; isdataat:!1,relative; classtype:trojan-activity; sid:5900003; rev:1;)
    ```

**(직접 실행 결과)**

```text
$ rm -rf sur-a; mkdir sur-a; suricata -r sample-a.pcap -S $S/sample-a.rules -l sur-a -k none --runmode single >/dev/null 2>&1; cut -d']' -f3- sur-a/fast.log | cut -d'[' -f1 | sort | uniq -c
      3  LAB59 A: POST / with Delivery Optimization UA to non-vendor host 
      1  LAB59 A: query for files.kvadrat-host.example 
      1  LAB59 A: query for parcel-track.example 
```

악성 POST 3건과 DNS 질의 2건이 잡히고, 같은 User-Agent의 정상 업데이트 서버 요청(프레임 22)은 `http.host` 제외 조건 때문에 걸리지 않았어요. 단, 이 제외 조건은 공격자가 호스트 이름에 `windowsupdate`를 넣으면 피할 수 있어요. 실제 운영에서는 회사가 쓰는 업데이트 서버 목록(또는 프록시의 분류)과 대조하는 편이 더 단단해요.

**경로 A에서 얻은 지표**

| 종류 | 값 | 비고 |
| --- | --- | --- |
| 도메인 | `parcel-track.example` | 패스트 플럭스형(A 7개, TTL 60). 도메인 단위로 차단 |
| 도메인 | `files.kvadrat-host.example` | 한 달 전 등록된 VPS |
| IP | `198.51.100.31`, `192.0.2.88` (+ 패스트 플럭스 목록 6개) | IP 차단은 보조 수단 |
| HTTP | `POST /` + UA `Microsoft-Delivery-Optimization/10.0` + 업데이트 서버가 아닌 호스트 | UA만으로는 오탐 |

## 3. 경로 B: 원격 제어 도구 { #path-b }

### 3.1 프로토콜과 대화 { #b-overview }

**질문 B1. 어떤 프로토콜이 있나요? 대화(Conversations) 통계는 프로토콜 계층 통계와 맞나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -q -z io,phs | sed -n '5,$p'

eth                                      frames:587 bytes:58644
  arp                                    frames:2 bytes:120
  ip                                     frames:585 bytes:58524
    udp                                  frames:10 bytes:860
      llmnr                              frames:2 bytes:128
      dns                                frames:8 bytes:732
    tcp                                  frames:575 bytes:57664
      http                               frames:7 bytes:2189
        data                             frames:1 bytes:981
          tcp.segments                   frames:1 bytes:981
        data-text-lines                  frames:2 bytes:361
      data                               frames:247 bytes:14341
===================================================================
```

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -q -z conv,tcp | sed -n '5,$p'
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.99.0.37:49710           <-> 198.51.100.214:18443           244 13 kB         246 13 kB         490 27 kB        31.200000000      2400.1120
10.99.0.37:49701           <-> 192.0.2.140:8642                21 25 kB           6 484 bytes      27 26 kB         3.100000000         0.1120
10.99.0.37:49716           <-> 198.51.100.214:18443             7 493 bytes       9 819 bytes      16 1312 bytes   240.000000000         0.1460
10.99.0.37:49703           <-> 192.0.2.140:8643                 4 341 bytes       6 475 bytes      10 816 bytes     6.000000000         0.0950
10.99.0.37:49707           <-> 198.51.100.23:8642               4 344 bytes       6 484 bytes      10 828 bytes    28.100000000         0.0950
10.99.0.37:49705           <-> 203.0.113.66:8642                2 108 bytes       4 376 bytes       6 484 bytes     7.100000000        20.0480
10.99.0.37:49720           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes   900.000000000         0.0310
10.99.0.37:49722           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  1500.000000000         0.0310
10.99.0.37:49724           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  1800.000000000         0.0310
10.99.0.37:49726           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  2100.000000000         0.0310
================================================================================
```

??? success "답"
    ARP, LLMNR, DNS, HTTP, 그리고 `data`가 있어요. `data`는 **Wireshark가 해석하지 못한 TCP 데이터**&#8203;예요(247프레임). 대화 표를 보면 HTTP로 분류된 연결의 포트가 80이나 8080 같은 흔한 HTTP 포트가 아니라 **8642, 8643**&#8203;이에요. 그리고 `198.51.100.214:18443`과 40분(2400초) 동안 이어진 연결 하나, 짧은 연결 몇 개가 있어요.

### 3.2 흔하지 않은 포트의 HTTP { #b-http }

**질문 B2. 각 HTTP 요청의 URI, 호스트, 서버 IP, 응답 코드는요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y http -T fields -e frame.number -e tcp.dstport -e tcp.srcport -e http.host -e http.request.uri -e http.response.code -e http.server
10	8642	49701	dl1.mirror-hub.example:8642	/b.exe		
29	49701	8642			200	HFS 2.3m
37	8643	49703	192.0.2.140:8643	/cfg.txt		
39	49703	8643			200	HFS 2.3m
49	8642	49705	dl2.mirror-hub.example:8642	/b.exe		
57	8642	49707	dl3.mirror-hub.example:8642	/b.exe		
59	49707	8642			404	HFS 2.3m
$ tshark -r sample-b.pcap -q -z follow,tcp,ascii,10.99.0.37:49703,192.0.2.140:8643 | sed -n '7,$p' | tr -d '\r' | grep -v '^===='
151
GET /cfg.txt HTTP/1.1
Accept: */*
User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)
Host: 192.0.2.140:8643
Connection: Keep-Alive


	125
HTTP/1.1 200 OK
Server: HFS 2.3m
Content-Type: text/plain
Content-Length: 42

1|sync.helpdesk-portal.example|18443|300
```

??? success "답"
    - 프레임 10: `GET /b.exe`, `dl1.mirror-hub.example:8642`(192.0.2.140) → **200**
    - 프레임 37: `GET /cfg.txt`, `192.0.2.140:8643` → **200**. 본문은 `1|sync.helpdesk-portal.example|18443|300`이에요. **연결할 호스트와 포트**, 그리고 무언가의 값 300으로 보이는 설정이에요.
    - 프레임 49: `GET /b.exe`, `dl2.mirror-hub.example:8642`(203.0.113.66) → **응답 없음**(20초 뒤 클라이언트가 RST)
    - 프레임 57: `GET /b.exe`, `dl3.mirror-hub.example:8642`(198.51.100.23) → **404**

    같은 포트, 같은 파일을 세 호스트에서 받으려 했어요. 예비 배포 서버 목록을 차례로 시도하는 모습이에요. 서버 이름 `HFS 2.3m`은 파일 공유용 웹 서버 프로그램으로, 공격자가 임시 배포 서버로 자주 써요.

!!! tip "포트와 상관없는 프로토콜 판별"
    tshark는 8642·8643번을 HTTP로 등록하지 않았는데도 내용을 보고 HTTP로 해석했어요(휴리스틱). 하지만 모든 해석기가 이렇게 하지는 않아요. 분석가가 이상을 먼저 알아채야 할 때가 많고, 그럴 때 Wireshark에서는 패킷을 오른쪽 클릭해 **Decode As…**&#8203;로 해석기를 정해 주고, tshark에서는 `-d tcp.port==8642,http`처럼 지정해요.

### 3.3 모르는 프로토콜 찾기 { #b-unknown }

**질문 B3. 해석되지 않은 프로토콜을 고르는 표시 필터는요? 어느 IP와 통신하나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y data.data -T fields -e ip.dst -e tcp.dstport | sort | uniq -c
      1 10.99.0.37	49701
      1 10.99.0.37	49710
      2 10.99.0.37	49716
    244 198.51.100.214	18443
```

??? success "답"
    `data.data`예요. Wireshark가 해석하지 못한 바이트가 이 필드로 들어가요. **아주 넓은 그물**&#8203;이라 만능은 아니지만(HTTP 응답의 일부 조각도 걸렸어요), 여기서는 `198.51.100.214:18443`으로 가는 244개가 두드러져요.

**질문 B4. 그 IP와의 TCP 대화를 모두 나열하면요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -q -z conv,tcp,ip.addr==198.51.100.214 | sed -n '5,$p'
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.99.0.37:49710           <-> 198.51.100.214:18443           244 13 kB         246 13 kB         490 27 kB        31.200000000      2400.1120
10.99.0.37:49716           <-> 198.51.100.214:18443             7 493 bytes       9 819 bytes      16 1312 bytes   240.000000000         0.1460
10.99.0.37:49720           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes   900.000000000         0.0310
10.99.0.37:49722           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  1500.000000000         0.0310
10.99.0.37:49724           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  1800.000000000         0.0310
10.99.0.37:49726           <-> 198.51.100.214:18443             1 54 bytes        3 162 bytes       4 216 bytes  2100.000000000         0.0310
================================================================================
```

??? success "답"
    | 출발지 포트 | 목적지 포트 | 전체 패킷 |
    | --- | --- | --- |
    | 49710 | 18443 | 490 |
    | 49716 | 18443 | 16 |
    | 49720, 49722, 49724, 49726 | 18443 | 각 4 |

    첫 연결은 길고 패킷이 많고, 두 번째는 짧지만 데이터가 있어요. 나머지 네 개는 연결만 맺고 끊은 재접속 시도로 보여요. 첫 연결부터 볼 수도, 짧은 연결들을 나란히 비교할 수도 있어요. 여기서는 첫 연결부터 봐요.

### 3.4 keep-alive 걷어 내기 { #b-keepalive }

첫 연결을 Follow TCP Stream으로 보면 오가는 데이터가 몇 줄 안 되는데, 대화 표의 패킷은 490개예요. 차이는 **TCP keep-alive**&#8203;예요. 운영체제가 오래 조용한 연결이 살아 있는지 확인하려고, **순서 번호를 하나 낮춘 1바이트 세그먼트**&#8203;를 보내고 상대가 ACK로 답해요. 응용 프로그램의 데이터가 아니에요. Wireshark는 이를 `tcp.analysis.keep_alive`, `tcp.analysis.keep_alive_ack`로 표시해요.

**질문 B5. keep-alive를 빼는 표시 필터와, 빼고 남는 패킷 수는요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'tcp.port == 49710' | wc -l
490
$ tshark -r sample-b.pcap -Y 'tcp.port == 49710 && (tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack)' | wc -l
464
$ tshark -r sample-b.pcap -Y 'tcp.port == 49710 && !(tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack)' | wc -l
26
$ tshark -r sample-b.pcap -t ad -Y 'tcp.port == 49710 && tcp.analysis.keep_alive' -T fields -e _ws.col.Time -e tcp.seq -e tcp.len -e tcp.payload | sed -n '1,3p' | cut -c12-
09:00:44.265000	121	1	00
09:00:54.281000	121	1	00
09:01:04.297000	121	1	00
```

??? success "답"
    `tcp.port == 49710 && !(tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack)`예요. 490개 중 464개가 keep-alive와 그 ACK이고, **26개**&#8203;만 남아요. 3방향 핸드셰이크, 종료, 데이터 10개와 그 ACK예요. keep-alive는 10초마다 순서 번호 121(= 다음 순서 번호 − 1)에 1바이트 `00`을 실었어요. `data.data`의 244개 대부분이 바로 이 1바이트였어요(B3).

### 3.5 헤더 바이트 비교 { #b-header }

**질문 B6. 데이터가 있는 세그먼트마다 처음 16바이트를 나란히 놓으면 어떤 패턴이 보이나요?**

??? example "hdr59.py — 처음 16바이트, 오프셋 5·9의 리틀 엔디언 정수, 페이로드 길이"
    ```python
    """For each frame (frame<TAB>src<TAB>hex payload on stdin): first 16 bytes, the two little-endian
    uint32 values at offsets 5 and 9, and the TCP payload length."""
    import struct, sys
    print('frame  dir  first 16 bytes                                    u32@5  u32@9  tcp.len')
    for line in sys.stdin:
        f, src, h = line.split(); b = bytes.fromhex(h)
        a, c = struct.unpack('<II', b[5:13])
        d = 'C>S' if src.startswith('10.') else 'S>C'
        print(f'{f:<6} {d}  {b[:16].hex(" "):<48}  {a:<5}  {c:<5}  {len(b)}')
    ```

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'tcp.port == 49710 && tcp.len > 1 && !tcp.analysis.keep_alive' -T fields -e frame.number -e ip.src -e tcp.payload | python3 $S/hdr59.py
frame  dir  first 16 bytes                                    u32@5  u32@9  tcp.len
69     C>S  48 7a 38 71 65 79 00 00 00 f2 00 00 00 78 9c 63   121    242    121
71     S>C  48 7a 38 71 65 1a 00 00 00 05 00 00 00 78 9c 6b   26     5      26
147    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
207    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
271    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
331    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
395    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
459    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
523    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
583    C>S  48 7a 38 71 65 16 00 00 00 01 00 00 00 78 9c 63   22     1      22
```

??? success "답"
    - 처음 5바이트 `48 7a 38 71 65`(`Hz8qe`)는 **양방향 모두 같아요.** 프로토콜 표시(매직)로 보여요.
    - 오프셋 13~14의 `78 9c`도 늘 같아요.
    - 그 사이 8바이트(오프셋 5~12)는 4바이트씩 끝에 `00`이 몰려 있어요. **리틀 엔디언 32비트 정수 두 개**&#8203;라고 가정하고 읽으면(조사상의 도약), 첫 번째 값(121, 26, 22 …)이 **TCP 페이로드 길이와 정확히 같아요.** 메시지 전체 길이예요.
    - 두 번째 값은 아직 모르겠어요. 첫 메시지(242)는 전체 길이보다 크고, 나머지(5, 1)는 작아요. 압축 전후의 크기일 수 있다는 가설을 세워요.
    - 클라이언트가 처음 121바이트를 보내고 서버가 26바이트로 답한 뒤, 클라이언트가 같은 22바이트 메시지를 **5분 간격**&#8203;으로 보내요(프레임 147, 207, …. 사이사이에 10초 간격 keep-alive 쌍이 약 30개씩 끼어 있어요). 하트비트로 보여요.

**질문 B7. 두 번째 연결(49716)에서도 가정이 맞나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'tcp.port == 49716 && tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.payload | python3 $S/hdr59.py
frame  dir  first 16 bytes                                    u32@5  u32@9  tcp.len
116    C>S  48 7a 38 71 65 1a 00 00 00 09 00 00 00 78 9c 13   26     9      26
118    S>C  48 7a 38 71 65 37 00 00 00 22 00 00 00 78 9c 13   55     34     55
120    C>S  48 7a 38 71 65 6e 00 00 00 9f 00 00 00 78 9c 6d   110    159    110
122    S>C  48 7a 38 71 65 3c 00 00 00 27 00 00 00 78 9c 13   60     39     60
124    C>S  48 7a 38 71 65 c5 00 00 00 11 01 00 00 78 9c 85   197    273    197
```

??? success "답"
    맞아요. 양방향 모두 `Hz8qe`로 시작하고, 첫 정수 = 페이로드 길이, 오프셋 13~14 = `78 9c`예요. 두 번째 정수는 여전히 길이보다 클 때도(159 > 110) 작을 때도(34 < 55) 있어요. 짧은 메시지는 압축하면 오히려 커지니 "압축 전 길이"라는 가설과 어긋나지 않아요.

### 3.6 보너스: 압축 풀기 { #b-zlib }

`78 9c`는 흔히 알려진 파일 서명 목록에서 **zlib 압축 데이터**(기본 압축 수준)의 시작으로 나와요. 서버가 보낸 프레임 118로 확인해요. 페이로드를 파일로 꺼내고(Wireshark에서는 Data 필드를 오른쪽 클릭 → **Export Packet Bytes…**), 앞 13바이트를 잘라 낸 뒤 압축을 풀어요.

**질문 B8. 풀린 내용과 그 크기에서 두 번째 정수의 의미를 알 수 있나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'frame.number == 118' -T fields -e tcp.payload | xxd -r -p > frame118.bin; xxd frame118.bin
00000000: 487a 3871 6537 0000 0022 0000 0078 9c13  Hz8qe7..."...x..
00000010: 4cb6 d22f cfcc 4bc9 2f2f d62f ae2c 2e49  L../..K.//./.,.I
00000020: cd35 36d2 4f29 ca2c 4b2d 2ad6 4f2d 498e  .56.O).,K-*.O-I.
00000030: 6100 00d3 680c 17                        a...h..
$ dd if=frame118.bin of=frame118.zz bs=1 skip=13 status=none; xxd frame118.zz | head -2
00000000: 789c 134c b6d2 2fcf cc4b c92f 2fd6 2fae  x..L../..K.//./.
00000010: 2c2e 49cd 3536 d24f 29ca 2c4b 2d2a d64f  ,.I.56.O).,K-*.O
$ python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(open(sys.argv[1],"rb").read()))' frame118.zz > frame118.raw; xxd frame118.raw; wc -c < frame118.raw
00000000: 1163 3a2f 7769 6e64 6f77 732f 7379 7374  .c:/windows/syst
00000010: 656d 3332 2f64 7269 7665 7273 2f65 7463  em32/drivers/etc
00000020: 5c00                                     \.
34
```

??? success "답"
    풀린 내용은 첫 바이트 `0x11` 다음에 경로 `c:/windows/system32/drivers/etc\`예요. 크기는 **34바이트**&#8203;로, 이 프레임의 두 번째 정수(34)와 같아요. 두 번째 정수는 **압축 전 길이**&#8203;예요.

    정리하면 한 메시지는 `매직 "Hz8qe"(5) + 전체 길이(4, LE) + 압축 전 길이(4, LE) + zlib 데이터(78 9c …)`이고, zlib 데이터 길이 = 전체 길이 − 13이에요. 5.8강의 "Lumen"과 같은 꼴이고, 공개된 Gh0st RAT 계열의 헤더 구조와도 같아요.

**질문 B9. 두 번째 연결의 메시지를 모두 풀면 공격자는 무엇을 했나요?**

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'tcp.port == 49716 && tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.payload | while read f s h; do echo "== frame $f ($s)"; echo $h | xxd -r -p | tail -c +14 | python3 -c 'import sys,zlib; d=zlib.decompress(sys.stdin.buffer.read()); print(d[:1].hex(), d[1:].replace(b"\x00", b"").decode("latin-1")[:300])'; done | tr -d '\r'
== frame 116 (10.99.0.37)
10 fm
== frame 118 (198.51.100.214)
11 c:/windows/system32/drivers/etc\
== frame 120 (10.99.0.37)
12 hosts|824|2026-04-14 04:14
lmhosts.sam|3683|2026-04-14 04:14
networks|407|2026-04-14 04:14
protocol|1358|2026-04-14 04:14
services|17635|2026-04-14 04:14
== frame 122 (198.51.100.214)
13 c:/windows/system32/drivers/etc/hosts
== frame 124 (10.99.0.37)
14 # Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
#
#
#
#
#
#
#
#
#
#
#
# localhost name resolution is handled within DNS itself.
#	127.0.0.1       localhost
#	::1             localhost
```

??? success "답"
    첫 바이트를 명령 코드로 보면 흐름이 읽혀요.

    | 프레임 | 방향 | 코드 | 내용 | 해석(가설) |
    | --- | --- | --- | --- | --- |
    | 116 | PC → 서버 | `0x10` | `fm` | 파일 관리 세션 열기 |
    | 118 | 서버 → PC | `0x11` | `c:/windows/system32/drivers/etc\` | 폴더 목록 요청 |
    | 120 | PC → 서버 | `0x12` | 파일 5개의 <code>이름&#124;크기&#124;시각</code> | 목록 응답 |
    | 122 | 서버 → PC | `0x13` | `.../etc/hosts` | 파일 요청 |
    | 124 | PC → 서버 | `0x14` | 길이 + `hosts` 파일 내용 | 파일 전송 |

    공격자는 `hosts` 파일을 가져갔어요. 내용은 기본 상태라 피해는 작지만, **이름 변조 가능성을 살피거나 파일 가져가기 기능을 시험**&#8203;한 것으로 볼 수 있어요. 코드가 `0x10`부터 하나씩 늘며 서버의 요청과 PC의 응답이 번갈아 나와요.

### 3.7 연결 정보와 감염 PC 정보 { #b-callback }

**질문 B10. C2 서버 IP는 DNS로 찾은 건가요, 박혀 있는 건가요? 첫 메시지에는 무엇이 있나요?**

??? example "login59.py — 첫 메시지 필드 풀기(가설)"
    ```python
    """Decode the first (login) message of the Hz8qe protocol from a hex TCP payload on stdin.
    Field layout is the analyst's hypothesis from comparing the decompressed bytes."""
    import struct, sys, zlib
    b = bytes.fromhex(sys.stdin.readline().split()[-1])
    raw = zlib.decompress(b[13:])
    s = lambda o, n: raw[o:o + n].split(b'\x00')[0].decode()
    cpu, mem, cam = struct.unpack('<IIB', raw[161:170])
    print(f'raw length {len(raw)}, opcode 0x{raw[0]:02x}')
    print(f'  [1:65]    host     {s(1, 64)}')
    print(f'  [65:161]  os       {s(65, 96)}')
    print(f'  [161:165] u32 LE   {cpu}  (CPU MHz?)')
    print(f'  [165:169] u32 LE   {mem}  (memory MB?)')
    print(f'  [169]     u8       {cam}  (flag: webcam?)')
    print(f'  [170:202] user     {s(170, 32)}')
    print(f'  [202:226] time     {s(202, 24)}')
    print(f'  [226:242] version  {s(226, 16)}')
    ```

**(직접 실행 결과)**

```text
$ tshark -r sample-b.pcap -Y 'dns.a == 198.51.100.214' -T fields -e frame.number -e dns.qry.name -e dns.resp.ttl
65	sync.helpdesk-portal.example	120
$ tshark -r sample-b.pcap -Y 'tcp.port == 49710 && frame.number < 80 && tcp.len > 1' -T fields -e tcp.payload | head -1 | python3 $S/login59.py
raw length 242, opcode 0x01
  [1:65]    host     DESKTOP-7QK2M4P
  [65:161]  os       Windows 10 Pro 22H2 (19045)
  [161:165] u32 LE   3192  (CPU MHz?)
  [165:169] u32 LE   8192  (memory MB?)
  [169]     u8       0  (flag: webcam?)
  [170:202] user     Administrator
  [202:226] time     2026-12-04 09:00
  [226:242] version  Hz8qe-1.4
```

??? success "답"
    `dns.a == 198.51.100.214`로 찾으면 프레임 65의 `sync.helpdesk-portal.example`(TTL 120초) 응답이에요. 이 이름은 `cfg.txt`의 내용과도 같아요. 즉 표본은 **설정 파일에서 이름과 포트(18443)를 받아 DNS로 찾아 접속**&#8203;했어요. `cfg.txt`의 마지막 값 300은 B6에서 본 **하트비트 간격(300초)**&#8203;과 맞아요.

    첫 메시지(코드 `0x01`)는 감염 PC의 **등록 정보**&#8203;예요. 호스트 이름 `DESKTOP-7QK2M4P`, OS, 정수 두 개(3192, 8192: CPU MHz와 메모리 MB로 추정), 플래그 0(웹캠 없음으로 추정), 사용자 `Administrator`, 시각, 그리고 버전 문자열 `Hz8qe-1.4`예요. 같은 프로토콜이 회사 안에서 보이면 이 메시지 하나로 **어느 PC가 감염됐는지** 바로 알 수 있어요.

### 3.8 서명과 지표 { #b-signatures }

??? example "sample-b.rules — 경로 B 서명"
    ```text
    # Lesson 5.9 path B: signatures for the binary protocol and its delivery (hypotheses; test before production)
    alert tcp any any -> any any (msg:"LAB59 B: Hz8qe header followed by zlib"; flow:established; content:"Hz8qe"; offset:0; depth:5; content:"|78 9c|"; offset:13; depth:2; classtype:trojan-activity; sid:5900011; rev:1;)
    alert http $HOME_NET any -> $EXTERNAL_NET !$HTTP_PORTS (msg:"LAB59 B: GET /b.exe on a non-standard port"; flow:established,to_server; http.uri; content:"/b.exe"; endswith; classtype:trojan-activity; sid:5900012; rev:1;)
    alert dns $HOME_NET any -> any any (msg:"LAB59 B: query for sync.helpdesk-portal.example"; dns.query; content:"sync.helpdesk-portal.example"; nocase; isdataat:!1,relative; classtype:trojan-activity; sid:5900013; rev:1;)
    ```

**(직접 실행 결과)**

```text
$ rm -rf sur-b; mkdir sur-b; suricata -r sample-b.pcap -S $S/sample-b.rules -l sur-b -k none --runmode single >/dev/null 2>&1; cut -d']' -f3- sur-b/fast.log | cut -d'[' -f1 | sort | uniq -c
      3  LAB59 B: GET /b.exe on a non-standard port 
     19  LAB59 B: Hz8qe header followed by zlib 
      1  LAB59 B: query for sync.helpdesk-portal.example 
```

내려받기 3건(응답 여부와 상관없이 요청에 걸림), DNS 1건, 그리고 `Hz8qe` + `78 9c` 19건이에요. 메시지는 15개(첫 연결 10, 두 번째 연결 5)인데 19건인 건, 경보 시각을 보면 **연결이 끝날 때** 마지막 메시지가 한 번 더 검사된 것으로 보여요(5.8강과 같은 현상). 경보 수를 메시지 수로 읽지 말아요.

**경로 B에서 얻은 지표**

| 종류 | 값 | 비고 |
| --- | --- | --- |
| IP | `198.51.100.214` | C2 서버(18443/TCP) |
| IP | `192.0.2.140`, `203.0.113.66`, `198.51.100.23` | 배포 서버(8642·8643/TCP) |
| 도메인 | `sync.helpdesk-portal.example` | C2 이름. 같은 상위 도메인의 다른 이름도 찾아볼 것 |
| 도메인 | `dl1`·`dl2`·`dl3.mirror-hub.example` | 배포용 |
| 바이트 패턴 | 페이로드 오프셋 0의 `48 7a 38 71 65` + 오프셋 13의 `78 9c` | 매직은 바뀔 수 있으니 "길이 = 페이로드 길이" 구조 검사도 고려 |
| HTTP | `GET /b.exe`, `GET /cfg.txt` (흔하지 않은 포트, `HFS 2.3m`) | |
| 흐름 | 300초 하트비트, 10초 TCP keep-alive | 다른 버전에서는 바뀔 수 있음 |

## 4. 두 경로를 마치며 { #takeaways }

- **지표를 먼저**: 네트워크 프로토콜 분석의 첫 목표는 조직을 **지금 바로 보호할 지표**&#8203;예요.
    - 먼저 **연결 정보**(IP, 도메인, 호스트 이름). C2 통신만 보지 말고 **그 앞의 DNS**&#8203;까지 거슬러 올라가요.
    - 다음으로 서명을 빨리 만들 수 있는 **고유한 속성**(URI, User-Agent, 자체 프로토콜의 문자열과 구조).
- **목표에 맞게 깊이를 정해요.** 경로 A는 암호화 본문을 풀지 않고도 막을 수 있었고, 경로 B는 깊이 파서 공격자의 행동(파일 관리, `hosts` 가져가기)과 감염 PC 정보까지 얻었어요.
- **양방향을 함께, 그리고 전체를 보며**: 클라이언트 → 서버와 서버 → 클라이언트 메시지를 비교하고, 여러 연결을 나란히 놓아야 패턴(매직, 길이, 압축 표시)이 드러나요.
- 패턴이 바로 보이지 않으면 **차근차근**: 잡음(keep-alive)을 걷어 내고, 바이트를 정렬하고, 가설을 하나씩 확인해요.

## 5. 2026년 기준 보충 { #updates-2026 }

- **[보충] tshark에서 해석기 지정·끄기**: `-d tcp.port==8642,http`(Decode As)로 해석기를 지정하고, `--enable-heuristic`·`--disable-heuristic`으로 휴리스틱 해석기를 켜고 끌 수 있어요. 휴리스틱이 틀리게 붙는 경우(예: 바이너리 데이터를 다른 프로토콜로 오해)에 유용해요.
- **[보충] 샌드박스 pcap 공유**: 공개 샌드박스에 표본을 올리면 공격자도 그 결과를 볼 수 있어요. 회사 샌드박스를 쓰고, 공유할 때는 공유 범위 표시(TLP)를 지켜요(5.10강, 5.11강).

## 6. 정리 { #summary }

- 프로토콜 계층 → 대화 → 해석 안 된 데이터(`data.data`) 순서로 **수상한 통신을 좁혀요.**
- User-Agent 같은 위장 값은 **소속 정보와 행동**(본문 없는 POST, 가정용 회선)으로 반박해요. 하나의 이름에 여러 IP와 짧은 TTL이 있으면 **도메인 단위**&#8203;로 막아요.
- 긴 연결의 패킷 대부분은 **TCP keep-alive**&#8203;일 수 있어요. 걷어 내고 봐요.
- 바이너리는 **처음 몇 바이트를 정렬해 비교**&#8203;하고, 0이 몰린 4바이트를 정수로, `78 9c`를 zlib으로 의심해요. 크기를 맞춰 보며 가설을 확인해요.
- C2 IP는 **DNS 응답으로 거슬러** 이름을 찾고, 설정 파일 같은 다른 단서와 맞춰 봐요.

## 복습 문제 { #review }

**문제 1. (경로 선택)** 경로 A에서 암호화된 본문을 풀지 않고 넘어간 건 성급한 판단일까요?

??? success "정답과 해설"
    목표에 따라 달라요. 경로 A는 랜섬웨어 계열이라 **확산을 막는 것**&#8203;이 가장 중요하고, 이미 도메인·IP·HTTP 패턴으로 충분한 지표를 얻었어요. 본문 해독은 시간이 오래 걸리고 차단에는 꼭 필요하지 않아요. 해독은 악성코드 분석(키 추출)과 함께 나중에 하는 게 효율적이에요.

**문제 2. (패스트 플럭스)** `parcel-track.example`의 A 레코드 7개를 모두 방화벽에 넣었어요. 이것으로 충분할까요?

??? success "정답과 해설"
    **아니요.** TTL이 60초라 곧 다른 IP 묶음으로 바뀔 수 있어요. 도메인을 DNS 단에서 막고(RPZ, 프록시 분류 등), DNS 질의 기록으로 **이미 이 이름을 찾은 다른 PC**&#8203;를 찾아야 해요. IP 목록은 과거 접속 확인용으로 써요.

**문제 3. (keep-alive)** keep-alive 세그먼트를 프로토콜의 일부(예: 1바이트 하트비트)로 착각하지 않으려면 무엇을 보나요?

??? success "정답과 해설"
    keep-alive는 **순서 번호가 다음 기대 값보다 1 작고**, 데이터가 0~1바이트이며, 상대는 순서 번호를 늘리지 않은 ACK로 답해요. Wireshark의 `tcp.analysis.keep_alive` 표시가 이 조건을 봐요. 응용 프로그램의 하트비트는 순서 번호를 정상적으로 늘리고, 이 실습처럼 자체 헤더(`Hz8qe` …)를 가져요.

**문제 4. (두 번째 정수)** 하트비트 메시지(전체 22바이트, 두 번째 정수 1)만 있었다면 두 번째 정수의 의미를 알 수 있었을까요?

??? success "정답과 해설"
    어려웠을 거예요. 값이 늘 1이면 플래그, 개수, 버전 등 해석이 여러 가지예요. 값이 달라지는 여러 메시지(242, 5, 9, 34, 159, …)를 모으고, 실제로 압축을 풀어 크기를 비교해서야 "압축 전 길이"로 확정할 수 있었어요. **다양한 표본을 모을수록 분석이 쉬워져요.**

**문제 5. (지표의 수명)** 경로 B의 지표 중 공격자가 다음 버전에서 가장 쉽게 바꿀 것과 가장 바꾸기 어려운 것은요?

??? success "정답과 해설"
    가장 쉬운 것: IP 주소와 도메인, 포트, 매직 문자열(`Hz8qe`), 설정 값(300초). 가장 어려운 것: **메시지 구조**(전체 길이 + 압축 전 길이 + zlib), 명령 코드 체계, 등록 메시지의 필드 배치처럼 코드를 고쳐야 바뀌는 것. 그래서 구조를 검사하는 서명을 함께 준비해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: tshark 4.2.2, xxd, 파이썬 3.13, Suricata 7.0.3. 실행 결과는 2026-12-14(KST)에 얻었습니다.
- Wireshark User's Guide, [TCP Analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)(keep-alive 판별 조건). 확인: 2026-12-14.
- Wireshark User's Guide, [Control Protocol Dissection](https://www.wireshark.org/docs/wsug_html_chunked/ChCustProtocolDissectionSection.html)(11.5.2 User Specified Decodes, Decode As). 확인: 2026-12-14.
- RFC 1122, [Requirements for Internet Hosts — Communication Layers](https://www.rfc-editor.org/rfc/rfc1122) 4.2.3.6(TCP keep-alive). 확인: 2026-12-14.
- RFC 1950, [ZLIB Compressed Data Format Specification](https://www.rfc-editor.org/rfc/rfc1950)(헤더 `78 9c`의 의미). 확인: 2026-12-14.
- Suricata, [DNS Keywords](https://docs.suricata.io/en/suricata-7.0.15/rules/dns-keywords.html). 확인: 2026-12-14.
- 이 시리즈의 [5.8강](protocol-reversing.md)(프로토콜 분석 방법), [2.9강](../part-2/lab-dns-profiling.md)(DNS 프로파일링과 범위 산정), [5.1강](encoding-and-encryption.md)(인코딩과 엔트로피).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. pcap은 이 페이지의 스크립트로 만든 훈련용 데이터이고, 분석 결과는 모두 직접 실행해 얻었습니다. 사례와 이름, 주소는 가상입니다.
