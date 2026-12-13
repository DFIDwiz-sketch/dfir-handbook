---
title: "4.9강 — 실습: 명령줄만으로 침입 분석하기(정찰·스캔·FTP 탈취·암호화 유출)"
tags:
  - training
  - network-forensics
  - cli
  - lab
---

# 4.9강 — 실습: 명령줄만으로 침입 분석하기 { #cli-intrusion-lab }

!!! abstract "이번 회차의 범위"
    - 4.8강의 명령줄 도구를 **하나의 침입 캡처**에 이어서 써 보는 실습
    - 공격 단계별로 흔적 읽기: **정찰(DNS·ICMP) → 포트 스캔 → FTP 로그인 시도와 파일 탈취 → DELETE 시도 → SMTP로 유출(STARTTLS)**
    - 명령줄로 분류하는 흐름: 신원 확인 → 스캔 탐지 → 자격 증명·명령 추출 → 탈취 파일 복구·검증 → 암호화된 유출의 한계 짚기 → 타임라인 세우기
    - 모든 단계를 직접 실행하고, 복구한 파일을 해시로 검증해요
    - [주의] 탈취가 STARTTLS로 암호화되면 **내용은 확인할 수 없고 정황만** 남는다는 점

!!! note "실습 환경과 표기"
    이 작업 환경에서 파이썬 3.13과 scapy 2.8.0으로 이더넷 캡처를 만들었고, 분석은 tshark·capinfos·editcap 4.2.2, ngrep 1.47, tcpflow 1.6.1, foremost 1.5.7, unzip로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-13 오후(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소·자격 증명은 모두 지어낸 것이에요. 4.8강의 도구를 전제로 하니, 먼저 보고 오면 좋아요.

## 1. 상황: 외부에서 들어온 흔적 { #situation }

**(가상 사례)** 회사의 외부 공개 서버 `files.acme-logistics.example`(`203.0.113.60`) 앞단 센서가 이상 트래픽을 잡았어요. 수집 서버에 저장된 9초짜리 캡처 `case49.pcap`을 받아, **GUI 없이 명령줄만으로** 공격자가 무엇을 했는지 정리하려고 해요. 4.8강의 분류 흐름(신원 → 전체 모양 → 빠른 훑기 → 추출 → 정리)을 **실제 침입 한 건**에 그대로 적용해요.

## 2. 실습 데이터 { #lab-data }

??? note "실습 데이터의 구성(답)"
    - 공격자 `192.0.2.90`, 표적 서버 `203.0.113.60`, 외부 메일 중계 `198.51.100.70`
    - **정찰**: 표적 이름 DNS 조회, ICMP 핑 3회
    - **스캔**: 14개 포트로 TCP SYN 스캔. 열린 포트는 21·22·443
    - **FTP**: `anonymous`·`opsbackup`(틀린 비밀번호) 로그인 실패 뒤, `opsbackup` / `Winter2026#svc`로 성공. `payroll-2026Q4.zip`를 PASV 데이터 채널로 내려받고, 이어 DELETE를 시도했지만 거부(550)됨
    - **유출**: 메일 중계에 SMTP로 접속, `STARTTLS` 뒤 암호화. TCP/25 바이트량이 ZIP 크기와 비슷함

??? example "mk49.py (실습 캡처 만들기, scapy 필요)"
    ```python
    #!/usr/bin/env python3
    """mk49.py (lab 4.9, hypothetical case): a multi-stage intrusion against a company-facing server, to be
    analysed with the command-line toolkit from lesson 4.8. Stages: recon (DNS + ICMP), a TCP SYN scan,
    an FTP session (failed and successful logins, an archive download, a delete attempt), and an SMTP
    session that goes encrypted with STARTTLS. The FTP data channel carries a real ZIP so it can be carved.
    Usage: python3 mk49.py OUTDIR   (needs scapy)"""
    import sys, os, struct, zipfile, io, random
    from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, PcapWriter

    random.seed(49)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794981600.0                                   # 2026-11-18 06:00:00 UTC = 15:00:00 KST
    ATT = '192.0.2.90'                                  # the attacker
    TGT = '203.0.113.60'                                # the company-facing server ('files.acme-logistics.example')
    MX = '198.51.100.70'                                # an external mail server the attacker exfiltrates through
    RES = '192.0.2.1'                                   # the attacker's resolver
    AMAC, GMAC = '52:54:00:9a:00:90', '52:54:00:00:00:fe'
    pkts = []
    def push(t, p):
        p.time = t; pkts.append(p)

    def zip_archive():
        """A real ZIP so a carving tool finds a valid file. Deterministic: fixed member contents and dates."""
        buf = io.BytesIO()
        rows = 'employee_id,name,iban,net_pay\n' + '\n'.join(
            f'E{1000+i},Staff Member {i},DE{random.Random(i).randint(10**18,10**19-1)},{random.Random(i).randint(2500,8200)}'
            for i in range(400))
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            zi = zipfile.ZipInfo('payroll-2026Q4.csv', (2026, 11, 18, 14, 0, 0))
            z.writestr(zi, rows)
            zi2 = zipfile.ZipInfo('README.txt', (2026, 11, 18, 14, 0, 0))
            z.writestr(zi2, 'Confidential - ACME Logistics payroll export Q4 2026\n')
        return buf.getvalue()

    class Flow:
        def __init__(self, t, cip, cport, sip, sport):
            self.t, self.cip, self.cport, self.sip, self.sport = t, cip, cport, sip, sport
            self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)
            self._emit(True, 'S'); self._emit(False, 'SA'); self._emit(True, 'A')
        def _emit(self, to_srv, flags, payload=b''):
            self.t += random.uniform(0.0006, 0.003)
            src, dst, sp, dp, seq, ack = ((self.cip, self.sip, self.cport, self.sport, self.cseq, self.sseq)
                                          if to_srv else (self.sip, self.cip, self.sport, self.cport, self.sseq, self.cseq))
            e = Ether(src=AMAC, dst=GMAC) if src == self.cip and self.cip == ATT else Ether(src=GMAC, dst=AMAC)
            push(self.t, e / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=64240) / payload)
            n = len(payload) + (1 if ('S' in flags or 'F' in flags) else 0)
            if to_srv: self.cseq = (self.cseq + n) & 0xffffffff
            else: self.sseq = (self.sseq + n) & 0xffffffff
        def send(self, to_srv, payload):
            self._emit(to_srv, 'PA', payload); self._emit(not to_srv, 'A')
        def close(self):
            self._emit(True, 'FA'); self._emit(False, 'FA'); self._emit(True, 'A')

    # ---------- stage 1: recon ----------
    t = T0 + 0.5
    push(t, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=RES) / UDP(sport=51234, dport=53) /
         DNS(id=0x1a2b, rd=1, qd=DNSQR(qname='files.acme-logistics.example')))
    push(t + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=RES, dst=ATT) / UDP(sport=53, dport=51234) /
         DNS(id=0x1a2b, qr=1, rd=1, ra=1, qd=DNSQR(qname='files.acme-logistics.example'),
             an=DNSRR(rrname='files.acme-logistics.example', ttl=300, rdata=TGT)))
    for i in range(3):                                   # ICMP ping sweep of the one host
        push(T0 + 1.0 + i * 0.5, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / ICMP(type=8, id=0x2200, seq=i) / (b'reconping' * 2))
        push(T0 + 1.0 + i * 0.5 + 0.03, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / ICMP(type=0, id=0x2200, seq=i) / (b'reconping' * 2))

    # ---------- stage 2: a TCP SYN scan ----------
    OPEN = {21, 22, 443}
    ports = [21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080, 8443]
    sseq = random.randint(1, 2**31)
    for k, p in enumerate(sorted(ports)):
        ts = T0 + 3.0 + k * 0.05
        push(ts, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / TCP(sport=44000 + k, dport=p, flags='S', seq=sseq + k, window=1024))
        if p in OPEN:
            push(ts + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / TCP(sport=p, dport=44000 + k, flags='SA', seq=random.randint(1, 2**31), ack=sseq + k + 1, window=29200))
            push(ts + 0.03, Ether(src=AMAC, dst=GMAC) / IP(src=ATT, dst=TGT) / TCP(sport=44000 + k, dport=p, flags='R', seq=sseq + k + 1))
        else:
            push(ts + 0.02, Ether(src=GMAC, dst=AMAC) / IP(src=TGT, dst=ATT) / TCP(sport=p, dport=44000 + k, flags='RA', seq=0, ack=sseq + k + 1, window=0))

    # ---------- stage 3: FTP ----------
    f = Flow(T0 + 8.0, ATT, 40510, TGT, 21)
    dialogue = [(False, b'220 files.acme-logistics FTP (vsftpd)\r\n'),
                (True, b'USER anonymous\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS guest@example.com\r\n'), (False, b'530 Login incorrect.\r\n'),
                (True, b'USER opsbackup\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS Summer2026!\r\n'), (False, b'530 Login incorrect.\r\n'),
                (True, b'USER opsbackup\r\n'), (False, b'331 Please specify the password.\r\n'),
                (True, b'PASS Winter2026#svc\r\n'), (False, b'230 Login successful.\r\n'),
                (True, b'TYPE I\r\n'), (False, b'200 Switching to Binary mode.\r\n'),
                (True, b'SIZE payroll-2026Q4.zip\r\n'), (False, b'213 %d\r\n' % len(zip_archive())),
                (True, b'PASV\r\n'), (False, b'227 Entering Passive Mode (203,0,113,60,200,21).\r\n'),   # port 200*256+21 = 51221
                (True, b'RETR payroll-2026Q4.zip\r\n'), (False, b'150 Opening BINARY mode data connection.\r\n'),
                (False, b'226 Transfer complete.\r\n'),
                (True, b'DELE payroll-2026Q4.zip\r\n'), (False, b'550 Permission denied.\r\n'),
                (True, b'QUIT\r\n'), (False, b'221 Goodbye.\r\n')]
    # play the control dialogue up to the RETR, then the data channel, then the rest
    blob = zip_archive()
    pre = dialogue[:dialogue.index((True, b'RETR payroll-2026Q4.zip\r\n')) + 2]   # through the 150 response
    post = dialogue[len(pre):]
    for to_srv, line in pre:
        f.send(to_srv, line)
    # PASV data channel: server port 51221 -> attacker, carries the ZIP
    d = Flow(f.t + 0.05, ATT, 40650, TGT, 51221)
    for i in range(0, len(blob), 1400):
        d.send(False, blob[i:i + 1400])
    d.close()
    f.t = d.t + 0.05
    for to_srv, line in post:
        f.send(to_srv, line)
    f.close()

    # ---------- stage 4: SMTP exfil with STARTTLS ----------
    s = Flow(f.t + 1.0, ATT, 40990, MX, 25)
    for to_srv, line in [(False, b'220 mail.relay-host.example ESMTP\r\n'),
                         (True, b'EHLO kali\r\n'),
                         (False, b'250-mail.relay-host.example\r\n250-STARTTLS\r\n250 SIZE 52428800\r\n'),
                         (True, b'STARTTLS\r\n'), (False, b'220 Ready to start TLS\r\n')]:
        s.send(to_srv, line)
    # from here the session is TLS: opaque bytes, total volume comparable to the ZIP
    enc = len(blob)
    sent = 0
    while sent < enc + 2600:
        n = min(1400, enc + 2600 - sent)
        s.send(sent % 2 == 0, bytes(random.getrandbits(8) for _ in range(n)))
        sent += n
    s.close()

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/case49.pcap', linktype=1, sync=True)
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'packets', '| zip', len(blob), 'bytes')
    ```

```sh
cd ~/lab49                    # mk49.py를 여기에 둬요
python3 mk49.py data          # scapy가 있는 파이썬으로
md5sum data/*.pcap
```

**(직접 실행 결과)** 두 번 실행해도 같은 파일이 나왔어요.

```text
183 packets | zip 20202 bytes
1c420699cf85855b2637746535a2be4f  data/case49.pcap
```

## 3. 1단계 — 신원 확인 { #id }

```sh
capinfos data/case49.pcap
```

**(직접 실행 결과)**

```text
File type: Wireshark/tcpdump/... - pcap
Number of packets: 183
Capture duration: 8.860834 seconds
First packet time: 2026-11-18 06:00:00.500000
Last packet time: 2026-11-18 06:00:09.360834
```

183개 패킷, 9초짜리 작은 캡처예요. 시각은 UTC로 기록돼 있어요(15:00 KST에 시작). 먼저 `tshark -r case49.pcap -q -z io,phs`로 프로토콜 구성을 보면 DNS·ICMP·TCP(FTP·ftp-data·SMTP)가 섞여 있음을 알 수 있어요.

## 4. 2단계 — 포트 스캔 탐지 { #scan }

공격자 한 주소가 **짧은 시간에 여러 포트로 SYN**을 보내면 스캔이에요. 보낸 SYN과, 서버가 돌려준 SYN-ACK(열림)·RST(닫힘)를 갈라 봐요.

```sh
tshark -r data/case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport>=44000 && tcp.srcport<44100' -T fields -e tcp.dstport | tr '\n' ' '
tshark -r data/case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==203.0.113.60' -T fields -e tcp.srcport | sort -u
```

**(직접 실행 결과)**

```text
$ tshark -r case49.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport>=44000 && tcp.srcport<44100" -T fields -e tcp.dstport | tr "\\n" " "
21 22 23 25 80 110 139 143 443 445 3306 3389 8080 8443 

# of these, the server answered SYN-ACK (open) on:
$ tshark -r case49.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==203.0.113.60' -T fields -e tcp.srcport | sort -u | tr '\n' ' '
21 22 443 
```

- +2.5초부터 약 0.65초 동안 **14개 포트로 SYN**이 날아갔어요. 하나의 출발지에서 포트만 바꿔 가며 빠르게 보내는 전형적인 SYN 스캔이에요.
- 서버가 SYN-ACK로 답한, 즉 **열린 포트는 21·22·443**이에요. 나머지는 RST로 "닫힘"을 알렸어요(`tcp.flags.reset==1`로 확인). 공격자는 이제 열린 서비스를 노려요.

## 5. 3단계 — FTP: 로그인 시도와 파일 탈취 { #ftp }

FTP 제어 채널(21번)은 평문이에요. ngrep으로 **자격 증명과 명령**을 바로 뽑아요.

```sh
ngrep -q -I data/case49.pcap '^(USER|PASS|RETR|DELE|230|530|226|550) ' 'tcp port 21'
```

**(직접 실행 결과)** `-q`는 일치한 패킷만, 패턴의 `^`는 줄 맨 앞에서만 찾아요. `#9` 같은 숫자는 패킷 번호, `..`는 줄바꿈(CRLF)이에요.

```text
$ ngrep -q -I data/case49.pcap '^(USER|PASS|RETR|DELE|230|530|226|550) ' 'tcp port 21'
input: data/case49.pcap
filter: ( tcp port 21 ) and ((ip || ip6) || (vlan && (ip || ip6)))
match (JIT): ^(USER|PASS|RETR|DELE|230|530|226|550)

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #9
  USER anonymous..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #13
  PASS guest@example.com..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #15
  530 Login incorrect...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #17
  USER opsbackup..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #21
  PASS Summer2026!..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #23
  530 Login incorrect...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #25
  USER opsbackup..

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #29
  PASS Winter2026#svc..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #31
  230 Login successful...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #45
  RETR payroll-2026Q4.zip..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #49
  226 Transfer complete...

T 192.0.2.90:40510 -> 203.0.113.60:21 [AP] #51
  DELE payroll-2026Q4.zip..

T 203.0.113.60:21 -> 192.0.2.90:40510 [AP] #53
  550 Permission denied...
```

- `anonymous`와 `opsbackup`(비밀번호 `Summer2026!`)은 **실패(530)**, 그다음 `opsbackup` / `Winter2026#svc`로 **성공(230)**&#8203;했어요. 비밀번호를 바꿔 가며 들어가 보려 한 **비밀번호 추측**의 흔적이에요. 세 번뿐이라 대량 무차별 대입(brute force)이라 부르기엔 이르지만, 공개 서버라면 같은 출발지의 다른 시각 기록과 서버 로그도 함께 확인해요.
- 성공 뒤 **`RETR payroll-2026Q4.zip`**&#8203;로 급여 파일을 내려받고(226 완료), 이어 **`DELE`**&#8203;로 흔적을 지우려 했지만 **거부(550)**&#8203;됐어요.
- `opsbackup` 계정이 평문으로 노출됐으니, 비밀번호 변경과 접근 기록 점검이 바로 필요해요.

### 5.1 [주의] 프로토콜로 거르기와 포트로 거르기는 결과가 달라요 { #ftp-filter }

FTP 제어 채널만 따로 떼어 두려 할 때 흔히 두 방법을 써요. 같은 일을 하는 것 같지만 결과 파일이 달라요.

```sh
tshark -r data/case49.pcap -Y ftp -F pcap -w ftp_proto.pcap      # 프로토콜(해석기) 기준
tcpdump -r data/case49.pcap -w ftp_port.pcap 'tcp port 21'       # 포트(BPF) 기준
capinfos -c -M ftp_proto.pcap ftp_port.pcap
```

**(직접 실행 결과, 발췌)**

```text
File name:           ftp_proto.pcap
Number of packets:   26
File name:           ftp_port.pcap
Number of packets:   61
```

- `-Y ftp`는 tshark가 **FTP 내용이 들어 있다고 해석한 패킷**만 남겨요(명령과 응답 26개).
- `tcp port 21`은 포트만 봐요. 그래서 내용 없는 ACK 28개, 연결을 맺고 끊는 패킷, 그리고 **스캔 때 21번으로 간 SYN·SYN-ACK·RST**까지 담겨 61개가 됐어요.
- 반대로 공격자가 FTP를 **다른 포트**에서 돌렸다면 포트 필터는 그것을 놓치고, 해석기 기준(또는 내용 검색)만 찾아요.
- 어느 쪽이 맞다기보다 **무엇을 담았는지가 달라요.** 그래서 보고서에는 쓴 명령을 그대로 적고, 파생 파일마다 해시를 따로 남겨요. "FTP만 뽑은 파일"이라는 말만으로는 다른 사람이 같은 파일을 만들 수 없어요.

## 6. 4단계 — 탈취 파일 복구와 검증 { #recover }

RETR의 실제 내용은 **PASV 데이터 채널**(여기서는 서버 포트 51221)로 흘러요. tcpflow로 그 흐름을 재조립해요.

```sh
mkdir out && cd out && tcpflow -r ../data/case49.pcap && ls -S | head
file 203.000.113.060.51221-192.000.002.090.40650
```

**(직접 실행 결과)**

```text
$ mkdir out && cd out && tcpflow -r ../case49.pcap && ls -S | head
192.000.002.090.40990-198.051.100.070.00025
203.000.113.060.51221-192.000.002.090.40650
report.xml
203.000.113.060.00021-192.000.002.090.40510
192.000.002.090.40510-203.000.113.060.00021
198.051.100.070.00025-192.000.002.090.40990

$ file 203.000.113.060.51221-192.000.002.090.40650
203.000.113.060.51221-192.000.002.090.40650: Zip archive data, at least v2.0 to extract, compression method=store
```

재조립한 데이터 스트림이 **ZIP 파일**로 보여요. 프로토콜을 모른다고 가정하고, foremost로 **시그니처 카빙**해서 교차 검증한 뒤, unzip으로 내용을 확인해요.

```sh
foremost -t zip -o carved 203.000.113.060.51221-192.000.002.090.40650
unzip -l carved/zip/00000000.zip
md5sum carved/zip/00000000.zip 203.000.113.060.51221-192.000.002.090.40650
```

**(직접 실행 결과)**

```text
$ foremost -t zip -o carved tf/203.000.113.060.51221-192.000.002.090.40650
Num	 Name (bs=512)	       Size	 File Offset	 Comment 
0:	00000000.zip 	      19 KB 	          0 	 
Finish: Sun Dec 13 10:20:31 2026
1 FILES EXTRACTED

$ unzip -l carved/zip/00000000.zip
Archive:  carved/zip/00000000.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
    19919  2026-11-18 14:00   payroll-2026Q4.csv
       53  2026-11-18 14:00   README.txt
---------                     -------
    19972                     2 files

# the carved archive equals the reassembled data stream:
a2e0e626454bc3d67675685702451bff 00000000.zip
a2e0e626454bc3d67675685702451bff 203.000.113.060.51221-192.000.002.090.40650
```

- 카빙한 ZIP 안에 **`payroll-2026Q4.csv`와 `README.txt`**&#8203;가 들어 있어요. 급여 데이터가 실제로 빠져나갔다는 증거예요.
- tcpflow가 재조립한 스트림과 foremost가 카빙한 파일의 **해시가 같아요.** 서로 다른 방법으로 같은 결과가 나왔으니(4.8강 6절), 복구의 신뢰도가 높아요.

## 7. 5단계 — 유출: SMTP와 STARTTLS의 벽 { #exfil }

공격자는 외부 메일 중계(`198.51.100.70:25`)에 접속했어요. 여기서 파일을 메일로 내보냈을 수 있어요.

```sh
ngrep -t -q -I data/case49.pcap 'EHLO|STARTTLS|MAIL FROM|RCPT TO' 'tcp port 25'
tshark -r data/case49.pcap -Y 'tcp.port==25 && tcp.len>0' -T fields -e tcp.len | awk '{s+=$1} END{print s}'
```

**(직접 실행 결과)**

```text
$ ngrep -t -q -I case49.pcap 'EHLO|STARTTLS|MAIL FROM|RCPT TO' 'tcp port 25'
match (JIT): EHLO|STARTTLS|MAIL FROM|RCPT TO
  EHLO kali..                                                                
  250-mail.relay-host.example..250-STARTTLS..250 SIZE 52428800..             
  STARTTLS..                                                                 
  # nothing after STARTTLS is readable: the session is encrypted

$ tshark -r case49.pcap -Y "tcp.port==25 && tcp.len>0" -T fields -e tcp.len | awk "{s+=\$1} END{print s}"
22944   # bytes over TCP/25 (vs 20202-byte ZIP)
```

- `EHLO` 다음 서버가 `STARTTLS`를 광고하자 공격자가 **`STARTTLS`로 세션을 암호화**했어요. 그 뒤로는 `MAIL FROM`·`RCPT TO`도, 첨부 내용도 **하나도 읽히지 않아요.**
- 다만 TCP/25로 오간 바이트량(약 **22,944바이트**)이 탈취한 ZIP(**20,202바이트**)과 **비슷해요.** "그 파일을 메일로 보냈을 수 있다"는 **합리적 가설**이지만, 암호화 때문에 **캡처만으로는 확정할 수 없어요.** 보고서에는 정황(바이트량 일치)과 한계(STARTTLS로 내용 불명)를 함께 적어요.

!!! warning "[주의] 암호화 앞에서 멈추는 지점"
    STARTTLS·TLS로 넘어가면 페이로드는 더 이상 ngrep·tcpflow로 읽히지 않아요. 이때는 **메타데이터(상대 IP·포트·바이트량·시각)**&#8203;와, 가능하면 **엔드포인트 증거**(메일 서버 로그, 호스트의 발송 흔적, TLS 키 로그)로 넘어가야 해요. 캡처의 역할과 한계를 분명히 아는 것이 분석의 일부예요.

## 8. 타임라인 세우기 { #timeline }

tshark로 핵심 사건만 골라 시간순으로 정리하면 보고서의 뼈대가 돼요.

```sh
tshark -r data/case49.pcap -Y 'dns.flags.response==0 || (icmp.type==8 && icmp.seq==0) || ftp.request.command=="RETR" || ftp.request.command=="DELE" || ftp.response.code==230 || ftp.response.code==550 || ftp.response.code==226' -T fields -e frame.time_relative -e _ws.col.Protocol -e _ws.col.Info
```

**(직접 실행 결과)**

```text
0.000000000	DNS	Standard query 0x1a2b A files.acme-logistics.example
0.500000000	ICMP	Echo (ping) request  id=0x2200, seq=0/0, ttl=64
7.550030000	FTP	Response: 230 Login successful.
7.576966000	FTP	Request: RETR payroll-2026Q4.zip
7.748448000	FTP	Response: 226 Transfer complete.
7.751212000	FTP	Request: DELE payroll-2026Q4.zip
7.755846000	FTP	Response: 550 Permission denied.
```

여기에 스캔(+2.5초, 14개 SYN)과 SMTP 유출(+8초대, STARTTLS)을 더하면 **정찰 → 스캔 → 비밀번호 추측 → 성공 → 탈취 → 삭제 시도 → 암호화 유출**이라는 한 편의 이야기가 완성돼요. 첫 칸은 캡처 시작부터 흐른 **초(`frame.time_relative`)**예요. 첫 패킷은 `capinfos` 기준 2026-11-18 06:00:00.5 UTC(15:00:00.5 KST)이니, 보고서에는 이 기준을 더해 KST로 적어요(1.11강·3.5강).

## 9. 실제 조사에서의 해석 { #in-practice }

- **단계로 읽기.** 침입은 거의 늘 여러 단계를 밟아요. "정찰 → 스캔 → 침투 → 탈취 → 유출"의 틀로 캡처를 훑으면 빠진 조각이 보여요(예: 스캔은 있는데 로그인 성공이 안 보이면 다른 경로를 의심).
- **평문은 선물.** FTP 제어 채널 덕분에 자격 증명·명령·응답 코드가 그대로 보였어요. 조직은 평문 FTP를 FTPS·SFTP로 바꾸고, 공개 서버의 로그인 실패를 경보로 걸어야 해요.
- **복구는 교차 검증.** tcpflow(프로토콜 인식)와 foremost(시그니처 카빙)가 같은 해시를 냈다는 점을 보고서에 적으면, 복구한 증거의 신뢰도가 올라가요.
- **암호화의 한계를 명시.** 유출이 STARTTLS로 가려졌을 때 "바이트량이 비슷하다"까지만 말하고, 확정은 엔드포인트 증거로 미뤄요. 넘겨짚지 않는 것이 신뢰를 지켜요.
- **재현 가능하게.** 쓴 명령을 스크립트로 남기면 같은 결과를 재현하고 동료가 검증할 수 있어요. 여러 캡처에 반복할 때 특히 중요해요(4.12강).

## 10. 정리 { #summary }

- 4.8강의 도구를 한 침입 캡처에 이어서 적용했어요: capinfos(신원), tshark(스캔·구성·타임라인), ngrep(FTP 자격 증명·명령), tcpflow(데이터 채널 재조립), foremost(ZIP 카빙), unzip(검증).
- 흔적은 단계별로 남았어요: **DNS·ICMP 정찰 → 14포트 SYN 스캔(열림 21·22·443) → FTP 비밀번호 추측 로그인과 `RETR`로 급여 ZIP 탈취 → `DELE` 실패 → SMTP STARTTLS 유출**.
- 탈취 파일은 tcpflow와 foremost로 복구해 **해시가 일치**함을 확인했고, 안에 급여 CSV가 들어 있었어요.
- 유출은 STARTTLS로 암호화돼 **내용은 확인 불가**, 바이트량 정황만 남았어요. 캡처의 한계를 분명히 하고 엔드포인트 증거로 넘어가요.
- 조사 흐름은 **신원 → 스캔 → 자격 증명·명령 → 추출·검증 → 한계 → 타임라인**이에요.
- 같은 "FTP만 뽑기"도 프로토콜 기준(`-Y ftp`, 26개)과 포트 기준(`tcp port 21`, 61개)의 결과가 달라요. 쓴 명령과 파생 파일의 해시를 함께 적어요.

## 복습 문제 { #review }

**문제 1. (스캔 판별)** 한 출발지에서 짧은 시간에 여러 포트로 SYN이 날아갔어요. 이게 스캔인지, 그리고 어떤 포트가 열렸는지 어떻게 확인하나요?

??? success "정답과 해설"
    `tcp.flags.syn==1 && tcp.flags.ack==0`로 한 출발지가 **여러 목적지 포트**에 짧은 간격으로 SYN을 보냈는지 봐요(스캔의 표지). 열린 포트는 서버가 **SYN-ACK**(`syn==1 && ack==1`)로 답한 포트, 닫힌 포트는 **RST**(`tcp.flags.reset==1`)로 답한 포트예요. 이번 캡처에서 열린 포트는 21·22·443이었어요.

**문제 2. (FTP 데이터 채널)** RETR로 받은 파일 내용이 21번 포트 스트림에 안 보여요. 어디를 봐야 하나요?

??? success "정답과 해설"
    FTP는 제어 채널(21)과 **데이터 채널이 분리**돼 있어요. PASV 응답(`227 Entering Passive Mode …`)이 알려 준 **서버의 데이터 포트**(여기서는 51221)의 스트림을 tcpflow로 재조립해야 파일 내용이 나와요. Wireshark/tshark는 이 채널을 `ftp-data`로 인식해요.

**문제 3. (교차 검증)** tcpflow로 뽑은 ZIP과 foremost로 카빙한 ZIP의 해시가 같았어요. 왜 둘 다 해 보나요?

??? success "정답과 해설"
    서로 **다른 원리**로 같은 결과가 나오면 복구가 믿을 만하다는 **교차 검증**이 돼요. tcpflow는 TCP를 재조립했고, foremost는 바이트 시그니처로 카빙했어요. 해시가 같으면 "이 ZIP이 그 전송의 내용"이라는 주장이 탄탄해져요. unzip으로 내용(급여 CSV)까지 확인하면 더 좋아요.

**문제 4. (STARTTLS)** 공격자가 메일로 파일을 보냈는지 캡처로 확정할 수 있나요?

??? success "정답과 해설"
    확정할 수 없어요. `STARTTLS` 이후 세션이 암호화돼서 `MAIL FROM`·첨부 내용이 전혀 읽히지 않아요. 할 수 있는 건 **메타데이터로 추정**뿐이에요. TCP/25 바이트량(약 22.9KB)이 탈취 ZIP(20.2KB)과 비슷하다는 **정황**은 보고할 수 있지만, 확정은 메일 서버 로그나 호스트 증거 같은 **엔드포인트 쪽**으로 넘어가야 해요.

**문제 5. (타임라인)** 왜 마지막에 타임라인을 따로 세우나요? 각 단계를 이미 봤는데요.

??? success "정답과 해설"
    각 단계를 따로 보는 것과, 이를 **시간순 한 줄 이야기**로 묶는 것은 달라요. 타임라인은 사건의 **인과와 순서**(정찰이 스캔보다 먼저, 삭제 시도가 탈취 뒤)를 드러내고, 빠진 조각을 보이게 하며, 보고서·대응의 뼈대가 돼요. 시각은 캡처의 UTC를 KST로 환산해 적어요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, scapy 2.8.0, tshark·capinfos·editcap 4.2.2, ngrep 1.47, tcpflow 1.6.1, foremost 1.5.7, unzip. 실행 결과는 2026-12-13 오후(KST)에 얻었습니다.
- 이 시리즈의 [4.8강](cli-tools.md)(명령줄 도구 하나하나), [3.7강](../part-3/ftp.md)(FTP 제어·데이터 채널), [4.4강](lab-phishing-smtp.md)과 [4.2강](smtp-dialogue.md)(SMTP·STARTTLS). 다음 회차 4.10강(Arkime), 4.12강(여러 pcap 일괄 처리).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 자격 증명은 가상입니다.
