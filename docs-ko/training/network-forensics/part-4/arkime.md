---
title: "4.10강 — Arkime: 구조, pcap 적재, 검색 문법, Hunt와 Connections"
tags:
  - training
  - network-forensics
  - arkime
  - full-packet-capture
---

# 4.10강 — Arkime: 구조, pcap 적재, 검색 문법, Hunt와 Connections { #arkime }

!!! abstract "이번 회차의 범위"
    - **Arkime**가 무엇이고, 세 부품(**capture**, **OpenSearch/Elasticsearch**, **viewer**)이 어떻게 나뉘어 일하는지
    - 증거 pcap을 **해시 → 태그를 붙여 적재(`capture -R … --copy -t …`)** 하는 흐름과, Arkime가 보관하는 사본이 원본과 어떻게 다른지
    - 세션 화면과 **SPI**(Session Profile Information), 그리고 **검색 문법**(토큰·목록·와일드카드·정규식·IP·숫자·날짜·`EXISTS!`)
    - 세션에서 **파일과 이미지 꺼내기**(`.pellet`), 내장 **CyberChef**로 여러 겹의 인코딩 풀기, **세션 pcap·CSV 내보내기**와 해시 기록, **기록(History)** 으로 남는 조사 행적
    - **연결(Connections)** 그래프와 **사냥(Hunt)**: SPI에 없는 내용을 원본 패킷에서 찾기
    - JA3·JA4·HASSH 같은 **지문**과 GeoIP·WISE 같은 **보강(enrichment)**

!!! note "실습 환경과 표기"
    이 작업 환경(Ubuntu 24.04)에 **Arkime 6.9.3**(2026-12-10 배포된 안정판)과 **OpenSearch 3.3.2**를 설치해 직접 실행했어요. **(직접 실행 결과)** 는 2026-12-13 오후(KST)에 얻었고, CyberChef·검색 문법 세부·Hunt 삭제 부분은 같은 날 밤(KST)에 같은 데이터로 다시 확인해 보탰습니다. 화면은 Arkime의 **한국어 번역 UI**로 찍었는데, 메뉴와 버튼은 한국어로 나오고 표의 열 이름이나 필드 이름은 영어 그대로예요. 사례는 **(가상 사례)** 이고, 이름과 주소는 모두 지어낸 것이에요. 실습 캡처는 이 페이지의 스크립트로 만들었습니다.

## 1. 왜 Arkime인가 { #why }

4.8강·4.9강에서 본 명령줄 도구는 크고 많은 데이터를 처리하는 데 강하지만, 스크립트를 관리하고 도구를 이어 붙이고 결과를 다시 훑어보는 일이 꽤 번거로워요. Wireshark는 보기 편하지만 데이터가 커지면 금방 버거워지고요. 상용 전체 패킷 수집·색인 제품은 많지만 대개 비쌉니다.

**Arkime**는 그 사이를 메우는 무료 오픈소스 도구예요. 패킷을 표준 **pcap 형식으로 저장**하면서, 세션마다 요약 정보(SPI)를 뽑아 **검색 엔진에 색인**하고, 웹 화면에서 **찾아보고·검색하고·내보내게** 해 줍니다. 원래 AOL 직원들이 시작한 프로젝트이고, 한 대에서 모두 돌리는 **단독(standalone)** 방식과 여러 대를 묶는 **플릿(fleet)** 방식 둘 다 지원해요.

!!! info "[변경됨] Moloch에서 Arkime로"
    예전 이름은 **Moloch**였고, 이름을 바꾸던 시기의 자료에는 `moloch-capture` 같은 명령과 `/data/moloch/raw/` 같은 경로가 나와요. 이 환경의 Arkime 6.9.3에는 그런 이름이 남아 있지 않았어요. 설치 위치는 **`/opt/arkime/`**, 수집 프로그램은 **`/opt/arkime/bin/capture`**, 기본 pcap 보관 폴더는 **`/opt/arkime/raw/`** 였습니다. 오래된 자료의 명령을 따라 할 때는 이 이름들로 바꿔 읽으면 돼요. 화면 곳곳(예: 로그인 창의 영역 이름 `Moloch`)에는 아직 옛 이름이 조금 남아 있어요.

## 2. 구조: 세 부품 { #architecture }

```mermaid
flowchart LR
    A[네트워크 인터페이스<br/>또는 pcap 파일] --> B[capture<br/>파싱·SPI 생성·pcap 기록]
    B -->|SPI 문서| C[(OpenSearch /<br/>Elasticsearch)]
    B -->|원본 패킷| D[(pcap 보관 폴더<br/>/opt/arkime/raw)]
    C --> E[viewer<br/>웹 화면·API]
    D --> E
    E --> F[분석가: 검색·내보내기·Hunt]
```

| 부품 | 하는 일 |
|---|---|
| **capture** | 인터페이스를 수동으로 듣거나 기존 pcap을 읽어요. 트래픽을 파싱해 세션별 **SPI**를 만들고, 원본 패킷은 디스크에 써 둬요. |
| **OpenSearch / Elasticsearch** | SPI 문서를 저장하고 검색해 줘요. 널리 쓰이는 검색 엔진이라, 다른 분석 도구가 같은 데이터에 붙기도 쉬워요(2.13강의 Elastic Stack 참고). |
| **viewer** | 웹 화면과 **API**예요. 검색, 세션 보기, 세션 단위 pcap 내보내기, Hunt를 여기서 해요. API가 있어서 같은 조회를 스크립트로 반복할 수 있어요. |

부품마다 따로 늘릴 수 있어요. 작은 규모나 pcap 몇 개를 적재하는 정도라면 이번 실습처럼 **한 대에 모두** 올려도 충분해요. 규모가 커지면 여러 지점에 capture 장비를 두고, 각자 자기 구간의 패킷을 저장하면서 SPI는 하나의 검색 클러스터로 모아요. viewer는 그 클러스터 하나만 보면 **모든 장비의 SPI를 한 화면에서** 검색할 수 있어요.

이 구조 덕분에 **전체 패킷과 SPI를 따로 관리**할 수 있어요. 저장 매체, **보존 기간**, **접근 권한**을 다르게 둘 수 있다는 뜻이에요. 예를 들어 pcap은 2주만 두고 SPI는 1년 둘 수 있어요. 이 차이가 조사에 어떤 영향을 주는지는 12절에서 직접 확인해요.

!!! tip "[보충] 지원하는 검색 엔진(2026년 12월 기준)"
    공식 FAQ의 버전 표는 Arkime 6.x에 대해 **OpenSearch 1.x·2.x·3.x**(2.10 이상 또는 3.x 권장)와 **Elasticsearch 7.10 이상·8.x·9.x**(8.10 이상 또는 9.x 권장)를 적고 있어요. 그리고 **OpenSearch 2.19.0은 Arkime가 멈추는 알려진 버그가 있으니 피하라**고 따로 경고해요. 그래서 이 실습은 OpenSearch 3.3.2를 썼어요. 다음 판인 Arkime 7은 아직 릴리스 후보(RC) 단계인데, OpenSearch/Elasticsearch 없이 ClickHouse 등을 쓰는 방식을 "실험적" 기능으로 넣고 있어요.

## 3. 강점과 한계 { #limits }

- **강점**: 무료이고, 대규모로 키울 수 있고, 전체 패킷과 빠른 검색을 한 화면에서 제공해요. 세션 단위 내보내기가 쉬워서, 큰 데이터에서 필요한 부분만 골라 다른 도구로 넘기는 **데이터 축소**에 특히 좋아요.
- **실시간 수집의 부담**: 트래픽이 많으면 프로토콜 파서가 따라가지 못해 **데이터를 놓칠 수 있어요**. 처리량에 맞춰 장비와 설정을 설계해야 해요.
- **프로토콜 지원 범위**: Wireshark나 상용 제품보다 파싱하는 프로토콜이 적어요. 흔치 않은 프로토콜은 기본 지원이 없고, 추가하려면 개발이 필요해요. (Arkime 6은 프로토콜 파서를 Python으로도 쓸 수 있게 했어요. 다만 같은 릴리스 노트에 따르면 `disablePython` 설정의 기본값이 `true`라서, 쓰려면 이 설정부터 바꿔야 해요.)
- **운영 난도**: 환경이 크고 다양할수록 capture와 검색 엔진을 함께 조정하는 지식이 필요해요. 도움은 주로 공식 Slack과 GitHub Discussions 같은 커뮤니티에서 받아요. 공식 문서에는 유료 지원 안내가 없고, 커뮤니티 도움은 응답 시간을 보장하지 않아요(SLA 없음). 업무에 필요한 수준의 지원이 있어야 한다면 Arkime 운영 경험이 있는 외부 업체를 찾는 경우도 있어요.

## 4. 실습 환경 만들기 { #lab-setup }

??? note "설치와 초기 설정(이 환경에서 실제로 한 순서)"
    ```sh
    # 1) 검색 엔진: OpenSearch 3.3.2 (보안 플러그인 끔, 실습 전용, 로컬 주소에만 공개)
    docker run -d --name os410 -p 127.0.0.1:9200:9200 -e discovery.type=single-node \
      -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
      -e "OPENSEARCH_JAVA_OPTS=-Xms2g -Xmx2g" opensearchproject/opensearch:3.3.2

    # 2) Arkime 6.9.3 (GitHub 릴리스의 Ubuntu 24.04용 패키지)
    sudo apt-get install ./arkime_6.9.3-1.ubuntu2404_amd64.deb

    # 3) Configure를 질문 없이 실행 (환경 변수로 답을 넘김)
    sudo ARKIME_INTERFACE=lo ARKIME_ELASTICSEARCH=http://localhost:9200 ARKIME_PASSWORD=<비밀값> \
         ARKIME_INET=no ARKIME_INSTALLELASTICSEARCH=no /opt/arkime/bin/Configure

    # 4) 데이터베이스(색인) 초기화와 사용자
    /opt/arkime/db/db.pl http://localhost:9200 init
    /opt/arkime/bin/arkime_add_user.sh admin "Lab Admin" <비밀번호> --admin
    /opt/arkime/bin/arkime_add_user.sh analyst1 "Case analyst" <비밀번호> --packetSearch

    # 5) viewer 실행 (systemd 대신 직접)
    cd /opt/arkime/viewer && /opt/arkime/bin/node viewer.js -c /opt/arkime/etc/config.ini -n arkime-lab
    ```

    이 환경에서 걸렸던 점:

    - `Configure`는 OUI 파일(MAC 제조사 목록)과 IP 할당 목록을 인터넷에서 받아요. 이 환경은 그 주소가 막혀 있어서 받지 못했고, capture가 `FATAL CONFIG ERROR - Couldn't stat oui file`로 멈췄어요. 실습에서는 `ouiFile`에 한 줄짜리 파일을 지정해 넘어갔어요. 실제 장비라면 `/opt/arkime/bin/arkime_update_geo.sh`로 제대로 받아 두세요.
    - **GeoIP/ASN**은 MaxMind 계정과 라이선스 키가 있어야 해요(13절). 이 실습은 설정하지 않아서 국가·ASN 필드가 비어 있어요.
    - **Hunt를 쓰려면** `config.ini`에 **`cronQueries=true`** 를 넣은 viewer가 **딱 한 대** 있어야 해요. 없으면 Hunt 작업이 `queued` 상태에서 움직이지 않았어요. 설정을 넣고 viewer를 다시 띄우자 "This node will process Periodic Queries (CRON) & Hunts, delayed by 85 seconds"라는 메시지가 나오고, 그 뒤로 작업이 돌았어요.
    - Arkime 5부터 화면 인증 기본값이 **digest**예요. `curl`로 API를 부를 때는 `--digest -u 사용자:비밀번호`를 붙여요.

**권한부터 나눠 둬요.** 실습에서는 관리자(`admin`)와 조사 담당(`analyst1`) 계정을 따로 만들었어요. 원본 패킷을 훑는 **Hunt는 별도 권한(`packetSearch`)** 이라, 이 환경에서는 관리자 계정조차 처음에는 Hunt 목록을 열 때 `Permission denied to admin … using permission packetSearch`가 나왔어요. 조사 담당 계정에만 `--packetSearch`를 줬습니다. `arkime_add_user.sh`에는 이 밖에도 `--disablePcapDownload`(pcap 내려받기 금지), `--hidePcap`(패킷 내용 숨김), `--expression`(볼 수 있는 세션을 검색식으로 제한), `--timeLimit` 같은 선택지가 있어요. 사건마다 **누가 무엇을 볼 수 있는지**를 정해 두는 일도 증거 관리의 일부예요.

## 5. 사례와 실습 데이터 { #case }

**(가상 사례)** 사무실 코어 스위치의 미러 포트에 붙은 센서 `core-sensor01`이 10분마다 pcap 파일을 새로 만들어요. 2026-11-24(화) 14:00–14:20(KST) 구간의 파일 두 개를 사건 번호 **`case-2026-114`** 로 넘겨받았어요. 이 강의는 기능 설명이 중심이라, 데이터에는 평범한 업무 트래픽과 함께 "조금 다른" 호스트 하나가 섞여 있어요. 본격적인 헌팅은 다음 강의(4.11강)에서 해요.

??? note "실습 데이터의 구성(답)"
    - 사무실 PC `10.10.6.21`–`.26`, 내부 DNS `10.10.1.53`, 인트라넷 `10.10.1.80`, 관리자 PC `10.10.6.31` → 서버 `10.10.1.22`(SSH)
    - 평범한 트래픽: DNS 조회, 브라우저의 TLS 접속, gzip으로 압축된 HTML 페이지와 그 로고(PNG), 공급업체 프로그램 ZIP 내려받기, 인트라넷에서 `Q4-forecast-draft.csv` 열람
    - `10.10.6.23`만: 다른 PC가 묻지 않는 이름 `sync.cloudnote-app.example`을 약 2분마다 조회하고, 브라우저와 다른 TLS 지문으로 `198.51.100.44:443`에 접속해요. 14:13에는 같은 서버에 평문 HTTP로 `POST /api/v2/upload`를 보내는데, 본문에 `Q4-forecast-draft.csv` 파일이 들어 있어요(URI에는 파일 이름이 없음)

??? example "mk410.py (실습 캡처 두 개 만들기, scapy 필요)"
    ```python
    #!/usr/bin/env python3
    """mk410.py (lesson 4.10, hypothetical case): twenty minutes of traffic from a core-switch sensor at a
    small office (corp.example, 10.10.0.0/16), written as two rotated sensor files like a real collector would.
    It holds ordinary browsing (DNS, HTTP with gzip, an image, a file download, TLS), an admin SSH session,
    and one host (10.10.6.23) that behaves differently. Used to show Arkime loading, SPI, queries,
    Connections, Hunt and session export.   Usage: python3 mk410.py OUTDIR   (needs scapy)"""
    import sys, os, io, gzip, zlib, struct, zipfile, random, hashlib
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, PcapWriter

    R = random.Random(410)
    OUT = sys.argv[1]; os.makedirs(OUT, exist_ok=True)
    T0 = 1795496400.0                       # 2026-11-24 05:00:00 UTC = 14:00:00 KST
    SPLIT = T0 + 600                        # the sensor rotates its file every 10 minutes
    RES = '10.10.1.53'                      # internal DNS resolver
    GW = '52:54:00:00:00:fe'
    CLIENTS = ['10.10.6.21', '10.10.6.22', '10.10.6.23', '10.10.6.24', '10.10.6.25', '10.10.6.26']
    SITES = {'www.newsportal.example': '203.0.113.80', 'cdn.newsportal.example': '203.0.113.81',
             'updates.vendor.example': '198.51.100.20', 'intranet.corp.example': '10.10.1.80',
             'mail.corp.example': '10.10.1.40', 'login.saas-office.example': '192.0.2.30',
             'weather.example': '203.0.113.120', 'sync.cloudnote-app.example': '198.51.100.44'}
    pkts = []
    def mac(ip): return '52:54:00:%02x:%02x:%02x' % tuple(int(x) for x in ip.split('.')[1:])
    def push(t, src, dst, l4):
        pkts.append((t, Ether(src=mac(src) if src.startswith('10.') else GW,
                              dst=mac(dst) if dst.startswith('10.') else GW) / IP(src=src, dst=dst) / l4))

    def dns(t, cip, name):
        qid, sp = R.randint(1, 65535), R.randint(49152, 65535)
        push(t, cip, RES, UDP(sport=sp, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name)))
        push(t + 0.004, RES, cip, UDP(sport=53, dport=sp) / DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name),
             an=DNSRR(rrname=name, ttl=300, rdata=SITES[name])))

    class Flow:
        """One TCP connection with correct sequence numbers, handshake and teardown."""
        def __init__(self, t, cip, sip, sport):
            self.t, self.c, self.s, self.cp, self.sp = t, cip, sip, R.randint(49152, 65535), sport
            self.cs, self.ss = R.randint(1, 2**31), R.randint(1, 2**31)
            self.emit(True, 'S'); self.emit(False, 'SA'); self.emit(True, 'A')
        def emit(self, up, flags, data=b''):
            self.t += R.uniform(0.0008, 0.004)
            if up: push(self.t, self.c, self.s, TCP(sport=self.cp, dport=self.sp, flags=flags, seq=self.cs, ack=self.ss if 'A' in flags else 0, window=64240) / data)
            else:  push(self.t, self.s, self.c, TCP(sport=self.sp, dport=self.cp, flags=flags, seq=self.ss, ack=self.cs, window=65160) / data)
            n = len(data) + (1 if ('S' in flags or 'F' in flags) else 0)
            if up: self.cs = (self.cs + n) & 0xffffffff
            else:  self.ss = (self.ss + n) & 0xffffffff
        def send(self, up, data):
            for i in range(0, len(data), 1400):
                self.emit(up, 'PA', data[i:i + 1400])
            self.emit(not up, 'A')
        def close(self):
            self.emit(True, 'FA'); self.emit(False, 'FA'); self.emit(True, 'A')

    # ---------- content ----------
    HTML = ('<html><head><title>Newsportal - Today</title></head><body>' +
            ''.join(f'<p>Story {i}: markets, weather and sport round-up for the afternoon.</p>' for i in range(60)) +
            '</body></html>').encode()
    def png(w, h):
        rr = random.Random(1)
        raw = b''.join(b'\x00' + bytes(rr.getrandbits(8) for _ in range(w * 3)) for _ in range(h))
        chunk = lambda k, d: struct.pack('>I', len(d)) + k + d + struct.pack('>I', zlib.crc32(k + d) & 0xffffffff)
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + \
               chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')
    def zipped(name, text):
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo(name, (2026, 11, 20, 9, 0, 0)), text)
        return b.getvalue()
    LOGO = png(120, 60)
    PKG = zipped('tool-2.4.1/README.txt', 'Vendor tool 2.4.1 release notes\n' * 40)
    FORECAST = ('region,quarter,revenue_forecast\n' + '\n'.join(f'R{i:02d},2026Q4,{R.randint(100, 900)}000' for i in range(80))).encode()

    def http(t, cip, host, path, status, ctype, body, extra=b'', method=b'GET', reqbody=b'', ua=None):
        f = Flow(t, cip, SITES[host], 80)
        ua = ua or b'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
        req = method + b' ' + path.encode() + b' HTTP/1.1\r\nHost: ' + host.encode() + b'\r\nUser-Agent: ' + ua + b'\r\nAccept: */*\r\n'
        if reqbody: req += extra + b'Content-Length: %d\r\n' % len(reqbody)
        f.send(True, req + b'\r\n' + reqbody)
        f.send(False, b'HTTP/1.1 ' + status + b'\r\nServer: nginx\r\nContent-Type: ' + ctype + b'\r\n' +
               (extra if not reqbody else b'') + b'Content-Length: %d\r\n\r\n' % len(body) + body)
        f.close(); return f.t

    # ---------- TLS: a ClientHello/ServerHello pair, then opaque records ----------
    def ext(typ, data): return struct.pack('>HH', typ, len(data)) + data
    def client_hello(sni, ciphers, groups, alpn):
        sn = sni.encode()
        exts = (ext(0, struct.pack('>HBH', len(sn) + 3, 0, len(sn)) + sn) +
                ext(23, b'') + ext(65281, b'\x00') +
                ext(10, struct.pack('>H', 2 * len(groups)) + b''.join(struct.pack('>H', g) for g in groups)) +
                ext(11, b'\x01\x00') +
                (ext(16, struct.pack('>H', sum(len(a) + 1 for a in alpn)) + b''.join(bytes([len(a)]) + a for a in alpn)) if alpn else b'') +
                ext(13, struct.pack('>H', 8) + b'\x04\x03\x08\x04\x04\x01\x05\x03') +
                ext(51, struct.pack('>HHH', 36, 29, 32) + bytes(R.getrandbits(8) for _ in range(32))) +
                ext(45, b'\x01\x01') + ext(43, b'\x04\x03\x04\x03\x03'))
        body = (b'\x03\x03' + bytes(R.getrandbits(8) for _ in range(32)) + b'\x20' + bytes(R.getrandbits(8) for _ in range(32)) +
                struct.pack('>H', 2 * len(ciphers)) + b''.join(struct.pack('>H', c) for c in ciphers) + b'\x01\x00' +
                struct.pack('>H', len(exts)) + exts)
        hs = b'\x01' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    def server_hello(cipher):
        exts = ext(43, b'\x03\x04') + ext(51, struct.pack('>HH', 29, 32) + bytes(R.getrandbits(8) for _ in range(32)))
        body = (b'\x03\x03' + bytes(R.getrandbits(8) for _ in range(32)) + b'\x20' + bytes(32) +
                struct.pack('>H', cipher) + b'\x00' + struct.pack('>H', len(exts)) + exts)
        hs = b'\x02' + struct.pack('>I', len(body))[1:] + body
        return b'\x16\x03\x03' + struct.pack('>H', len(hs)) + hs + b'\x14\x03\x03\x00\x01\x01'
    def appdata(n): return b'\x17\x03\x03' + struct.pack('>H', n) + bytes(R.getrandbits(8) for _ in range(n))
    BROWSER = ([0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035],
               [29, 23, 24], [b'h2', b'http/1.1'])
    SCRIPT = ([0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x009f, 0xc0ad, 0xc09f, 0xc024, 0xc028, 0x006b, 0xc00a, 0xc014, 0x0039],
              [29, 23, 30, 25, 24], [])
    def tls(t, cip, host, profile, up_bytes, down_bytes):
        f = Flow(t, cip, SITES[host], 443)
        f.send(True, client_hello(host, *profile)); f.send(False, server_hello(0x1302))
        f.send(True, appdata(up_bytes)); f.send(False, appdata(down_bytes)); f.close(); return f.t

    # ---------- SSH: banners and KEXINIT both ways (enough for version and HASSH) ----------
    def namelist(s): return struct.pack('>I', len(s)) + s.encode()
    def kexinit(kex, hostkey, enc, mac_, comp='none'):
        p = b'\x14' + bytes(R.getrandbits(8) for _ in range(16)) + b''.join(namelist(x) for x in
            [kex, hostkey, enc, enc, mac_, mac_, comp, comp, '', '']) + b'\x00' + b'\x00\x00\x00\x00'
        pad = 8 - ((len(p) + 5) % 8); pad += 8 if pad < 4 else 0
        return struct.pack('>IB', len(p) + pad + 1, pad) + p + bytes(pad)
    def ssh(t, cip, sip):
        f = Flow(t, cip, sip, 22)
        f.send(False, b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n'); f.send(True, b'SSH-2.0-OpenSSH_for_Windows_9.5\r\n')
        f.send(True, kexinit('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,ext-info-c',
                             'ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512', 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr',
                             'hmac-sha2-256-etm@openssh.com,hmac-sha2-512'))
        f.send(False, kexinit('curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,kex-strict-s-v00@openssh.com',
                              'rsa-sha2-512,ssh-ed25519', 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com',
                              'hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com'))
        for _ in range(12): f.send(True, bytes(R.getrandbits(8) for _ in range(R.choice([36, 52, 68])))); f.send(False, bytes(R.getrandbits(8) for _ in range(R.randint(60, 900))))
        f.close()

    # ---------- the twenty minutes ----------
    COMMON = ['www.newsportal.example', 'cdn.newsportal.example', 'login.saas-office.example', 'weather.example', 'mail.corp.example', 'intranet.corp.example']
    for c in CLIENTS:
        t = T0 + R.uniform(5, 40)
        while t < T0 + 1180:
            name = R.choice(COMMON)
            dns(t, c, name)
            if name in ('www.newsportal.example', 'login.saas-office.example', 'weather.example'):
                tls(t + 0.01, c, name, BROWSER, R.randint(300, 900), R.randint(2000, 9000))
            t += R.uniform(45, 140)
    # a gzip-compressed page, its logo and a vendor download (ordinary browsing over plain HTTP)
    dns(T0 + 61, '10.10.6.22', 'www.newsportal.example')
    tt = http(T0 + 61.02, '10.10.6.22', 'www.newsportal.example', '/today', b'200 OK', b'text/html; charset=utf-8',
              gzip.compress(HTML, mtime=0), extra=b'Content-Encoding: gzip\r\n')
    http(tt + 0.2, '10.10.6.22', 'cdn.newsportal.example', '/img/logo.png', b'200 OK', b'image/png', LOGO)
    dns(T0 + 245, '10.10.6.25', 'updates.vendor.example')
    http(T0 + 245.02, '10.10.6.25', 'updates.vendor.example', '/pkg/tool-2.4.1.zip', b'200 OK', b'application/zip', PKG)
    # an internal user opens the forecast from the intranet (legitimate)
    http(T0 + 402, '10.10.6.22', 'intranet.corp.example', '/finance/Q4-forecast-draft.csv', b'200 OK', b'text/csv', FORECAST)
    # an admin SSH session to a server
    ssh(T0 + 530, '10.10.6.31', '10.10.1.22')
    # 10.10.6.23: a script-like client to one new name, every ~2 minutes, and one upload over plain HTTP
    for k in range(9):
        t = T0 + 95 + k * 120 + R.uniform(-3, 3)
        dns(t, '10.10.6.23', 'sync.cloudnote-app.example')
        tls(t + 0.01, '10.10.6.23', 'sync.cloudnote-app.example', SCRIPT, R.randint(180, 260), R.randint(90, 140))
    dns(T0 + 812, '10.10.6.23', 'sync.cloudnote-app.example')
    bnd = b'----cn7f3a'
    up = (b'--' + bnd + b'\r\nContent-Disposition: form-data; name="file"; filename="Q4-forecast-draft.csv"\r\n'
          b'Content-Type: text/csv\r\n\r\n' + FORECAST + b'\r\n--' + bnd + b'--\r\n')
    http(T0 + 812.02, '10.10.6.23', 'sync.cloudnote-app.example', '/api/v2/upload', b'201 Created', b'application/json',
         b'{"status":"stored","id":"a91c"}', method=b'POST', reqbody=up, ua=b'python-requests/2.32.3',
         extra=b'Content-Type: multipart/form-data; boundary=' + bnd + b'\r\n')

    pkts.sort(key=lambda x: x[0])
    names = {0: 'core-sensor01_20261124T0500Z.pcap', 1: 'core-sensor01_20261124T0510Z.pcap'}
    ws = {k: PcapWriter(os.path.join(OUT, v), linktype=1, sync=True) for k, v in names.items()}
    for t, p in pkts:
        p.time = t; ws[0 if t < SPLIT else 1].write(p)
    for w in ws.values(): w.close()
    for v in names.values():
        print(hashlib.sha256(open(os.path.join(OUT, v), 'rb').read()).hexdigest(), v)
    print(len(pkts), 'packets')
    ```

```sh
python3 mk410.py data
```

## 6. 증거 접수와 적재 { #load }

증거를 받으면 **먼저 해시**를 남기고(1.11강), 그다음에 적재해요. 적재 명령의 주요 선택지는 이렇습니다(이 환경의 `capture --help` 기준).

| 선택지 | 뜻 |
|---|---|
| `-r 파일` | pcap 파일 하나를 읽어요. 여러 번 줄 수 있어요. |
| `-R 폴더` | 폴더 안의 **`*.pcap`** 을 모두 읽어요. 하위 폴더까지 보려면 `--recursive`를 더해요. |
| `--copy` | 읽은 패킷을 설정의 `pcapDir`(기본 `/opt/arkime/raw/`)에 **복사해 보관**해요. 증거가 일시적인 저장 장치에 있어도, 나중에 화면에서 패킷을 계속 볼 수 있게 돼요. |
| `-t 태그` | 이번에 적재하는 모든 세션에 태그를 붙여요. 여러 번 줄 수 있어요. **사건 번호, 수집 위치** 같은 메타데이터를 남기기 좋아요. |
| `-n 이름` | 노드 이름. 기본값은 호스트 이름이에요. viewer도 같은 이름으로 띄워야 패킷을 찾아요. |
| `-s`, `--skip` | `-R`에서, `--copy` 없이 적재할 때 이미 처리한 파일은 건너뛰어요. |
| `-m`, `--monitor` | `-R`과 함께 써서, 폴더에 새로 닫힌 파일이 생기면 계속 적재해요. |
| `--delete` | 처리한 원본 파일을 지워요. `--copy`가 필요해요. **증거 원본에는 쓰지 마세요.** |
| `-q` | 진행 메시지를 줄여요. 대신 끝날 때까지 아무것도 안 보여요. |

```sh
sha256sum data/*.pcap
/opt/arkime/bin/capture -n arkime-lab --host localhost -R data --copy -t case-2026-114 -t core-sensor01
ls -l /opt/arkime/raw/
```

**(직접 실행 결과)**

```text
$ sha256sum data/*.pcap
a14dfc84154bb628a8e2fe675825dde665338c90aed5cc56ecc5c2ec0147f602  data/core-sensor01_20261124T0500Z.pcap
dc8a9f6d65a6c91351555107a2926d350e58f21dcedc29f9e5571341cfb9d22b  data/core-sensor01_20261124T0510Z.pcap

$ /opt/arkime/bin/capture -n arkime-lab --host localhost -R data --copy -t case-2026-114 -t core-sensor01
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data/core-sensor01_20261124T0500Z.pcap
reader-scheme.c:153 arkime_reader_scheme_load_thread(): Processing data/core-sensor01_20261124T0510Z.pcap
packet.c:786 arkime_packet_log(): packets: 1116 ... drop: 0 ...

$ ls -l /opt/arkime/raw/
120139 arkime-lab-261124-00000101.pcap.zst
198696 arkime-lab-261124-00000102.pcap.zst
```

- 1,116개 패킷을 버린 것 없이(`drop: 0`) 읽었어요. `--host`는 "호스트 이름이 완전한 도메인 이름이 아니면 pcap을 볼 때 문제가 생길 수 있다"는 경고가 나와서 붙였어요.
- 보관 폴더에는 **`.pcap.zst`** 파일이 생겼어요. Arkime는 패킷을 **zstd로 압축한 자기 파일**에 다시 써요. 그래서 **원본 파일과 해시가 다르고, 파일 경계도 달라요.** Files 화면과 API로 확인해 봤어요.

```sh
curl -s --digest -u analyst1:<비밀번호> 'http://localhost:8005/api/files?length=10'
```

**(직접 실행 결과)**

```text
$ curl -s --digest -u analyst1:lab410pw 'http://localhost:8005/api/files?length=10' | jq -r '.data[] | [.name,.packets,.filesize,.compression] | @tsv'
/opt/arkime/raw/arkime-lab-261124-00000101.pcap.zst	425	120139	zstd
/opt/arkime/raw/arkime-lab-261124-00000102.pcap.zst	691	198696	zstd
```

![Arkime 파일 화면](../../../assets/network-forensics/arkime-files-ko.png)

원본은 10분 단위로 나뉜 **648개 + 468개**였는데, Arkime가 보관한 파일은 **425개 + 691개**예요. 두 파일을 `zstd -d`로 풀어 원본과 패킷을 하나하나 비교해 보니, **패킷의 시각과 바이트는 1,116개 모두 같았어요.** 내용은 그대로이지만 담는 그릇이 바뀐 거예요.

!!! warning "[주의] Arkime의 사본은 증거 원본이 아니에요"
    `--copy`로 만든 파일은 **작업용 사본**이에요. 압축되고, 파일 나눔도 달라서, 원본의 해시로 검증할 수 없어요. 원본 pcap과 그 해시를 따로 보관하고, Arkime는 "원본을 빠르게 찾아보는 도구"로 써요. 나중에 보고서에 Arkime에서 꺼낸 자료를 실을 때도, 그 자료를 **원본까지 거슬러 올라가 확인할 수 있는지**가 중요해요(10절).

!!! info "[변경됨] 오프라인 적재 방식과 파일 형식"
    - Moloch 시절의 기본 보관 경로는 `/data/moloch/raw/`였어요. 지금은 `/opt/arkime/raw/`예요.
    - Arkime 5부터 보관 파일의 기본 압축이 **zstd**로 바뀌었고, Arkime 6부터 오프라인 pcap 읽기의 기본값이 더 빠른 **`--scheme`** 방식이에요(로그의 `reader-scheme.c`가 그 표시예요). 예전 방식은 `--libpcap`으로 고를 수 있어요.
    - 공식 FAQ에 따르면 **Arkime 6까지는 pcap만 읽어요.** pcapng는 먼저 `editcap -F pcap in.pcapng out.pcap`처럼 바꿔야 해요(4.8강). PCAPng를 직접 읽고 쓰는 건 Arkime 7부터예요.

## 7. 세션 화면과 SPI { #sessions }

!!! tip "[보충] viewer의 탭 한눈에 보기(6.9.3 한국어 화면 기준)"
    | 탭 | 하는 일 |
    |---|---|
    | **세션** | 세션 목록과 펼친 SPI·패킷. 화면의 중심이에요. |
    | **SPI 뷰** | 필드별로 어떤 값이 몇 번 나왔는지 모아 보여 줘요. 값을 누르면 검색식에 더해져요. |
    | **SPI 그래프** | 고른 필드의 값마다 시간에 따른 그래프를 그려요. |
    | **연결** | 두 필드 값의 관계 그래프(11절). |
    | **사냥(Hunt)** | 원본 패킷 검색 작업(12절). `packetSearch` 권한이 있어야 해요. |
    | **파일** | 적재·보관된 pcap 파일 목록(6절). |
    | **통계** | 처리한 데이터와 검색 클러스터의 상태. |
    | **기록** | 조사 계정이 본 화면과 부른 API의 기록(10절). |
    | **설정** | 로그인한 사용자의 화면 설정(열 배치, 시간대 표시 등). 관리자에게는 사용자 관리 화면도 있어요. |

    SPI 뷰와 SPI 그래프는 4.11강 실습에서 본격적으로 써요. 왼쪽 위 올빼미 아이콘의 도움말에는 **알려진 필드 전체 목록**이 있어서, 새 버전에서 어떤 프로토콜 필드가 늘었는지 확인할 때도 좋아요.

![Arkime 세션 화면: tags == case-2026-114, 14:00–14:20](../../../assets/network-forensics/arkime-sessions-ko.png)

- **한 줄이 한 세션**이에요. Arkime는 대화의 양쪽 방향을 **하나의 기록으로 합쳐요**. 그래서 클라이언트 쪽 값과 서버 쪽 값을 한 번에 조건으로 걸 수 있어요. 패킷 단위로 맞추는 Wireshark나, 한 방향씩 기록하는 NetFlow(3.1강)와 다른 점이에요.
- 위쪽 그래프는 시간대별 세션·패킷·바이트 수예요. 그래프에서 구간을 골라 시간 범위를 좁힐 수 있어요. 이 설치본은 시간 범위가 30일 이상이면 그래프를 숨기도록 설정돼 있어서, 시간 범위를 정하기 전에는 "시각화 데이터 가져오기" 버튼이 대신 보였어요.
- **시각은 브라우저의 시간대로 보여요.** 저장된 값은 UTC(05:00–05:20)이지만 이 화면은 KST 브라우저라 14:00–14:20으로 나와요. 보고서에 옮길 때 어느 시간대인지 꼭 적어요.
- 줄 왼쪽의 **+** 를 누르면 그 세션의 SPI가 펼쳐져요. 펼친 값은 눌러서 바로 검색식에 더할 수 있어요.
- **열은 바꿀 수 있어요.** 표 머리글 오른쪽의 열 버튼(가시 열 전환)에서 필드를 검색해 열로 더하고, 열 머리글 메뉴의 **열 숨기기**로 빼요. 자주 쓰는 배치는 **사용자 지정 열 레이아웃**으로 저장해 두고 불러 쓸 수 있어요. 예를 들어 HTTP를 볼 때는 `http.user-agent`, `http.statuscode` 열을 더해 두면 목록만 훑어도 패턴이 보여요.

![세션 펼치기: SPI와 패킷, gzip 본문을 풀어 본 모습](../../../assets/network-forensics/arkime-session-detail-ko.png)

- 위쪽은 SPI예요. IP·포트·바이트 같은 일반 정보에 더해, Arkime가 파싱하는 프로토콜(DNS, HTTP, SMB, TLS 등)은 필드가 훨씬 많아요. 여기서는 응답 헤더, 서버 버전, **Body MD5s**(본문 해시), libfile content type(`application/x-gzip`)이 보여요.
- **SPI는 적재할 때 만들어져 검색 엔진에 저장돼요.** 그래서 검색이 빠르고, **원본 pcap이 사라져도 SPI는 남아요**(12절에서 확인).
- 아래쪽은 원본 패킷이에요. pcap이 아직 있어야 보여요. Wireshark처럼 **출발지(클라이언트) 쪽은 빨간색, 목적지(서버) 쪽은 파란색**으로 나와서 방향을 바로 구별할 수 있어요. 이 응답은 gzip으로 압축돼 있었는데, **패킷 옵션 → 압축 해제 활성화**를 켜자 HTML이 바로 읽혔어요.

## 8. 검색 문법 { #query }

Wireshark처럼 Arkime에도 자기 검색 문법이 있어요. 다만 **Wireshark 표시 필터나 BPF와는 호환되지 않아요.**

| 표현 | 뜻 | 예 |
|---|---|---|
| `==`, `!=` | 같다, 다르다 | `port.dst == 443` |
| `&&`, `\|\|`, `( )` | 그리고, 또는, 묶기 | `(ip.src == 10.10.6.23 \|\| ip.src == 10.10.6.25) && protocols == http` |
| `EXISTS!` | 그 필드가 색인돼 있는 세션 | `ssh.hassh == EXISTS!` |
| `[a, b]` | 같은 필드에 대한 OR의 줄임 | `host.dns == [weather.example, intranet.corp.example]` |
| `*` | 와일드카드(아무 글자 0개 이상) | `host.dns == *.newsportal.example` |
| `/정규식/` | 정규식(값 전체에 맞춰야 함) | `host.dns == /.*cloud.*/` |
| IP 필드 | 전체·일부 주소, CIDR, `주소:포트`, 목록 | `ip.src == 10.10.6.0/24`, `ip.dst == 198.51.100.44:80`, `ip.dst == [198.51.100.44:80, 10.10.1.22]` |
| 숫자 필드 | `>`, `<`, `>=`, `<=` | `bytes > 5000` |
| 날짜 필드 | 같음·범위 비교, 지금 기준 상대 시각 | `starttime >= "2026/11/24 05:10:00"`, `starttime >= "-30d"` |

viewer API로 같은 데이터에 여러 식을 던져, 맞는 세션 수를 셌어요. 쓴 도우미 스크립트는 아래에 있어요.

??? example "akq.py (viewer API로 검색식을 실행하는 도우미)"
    ```python
    #!/usr/bin/env python3
    """akq.py: query the Arkime viewer API with a search expression and print a small table.
    Usage: python3 akq.py 'EXPRESSION' [extra.field ...]   (viewer at localhost:8005, digest auth)"""
    import sys, json, urllib.request, urllib.parse, datetime
    BASE, USER, PW = 'http://localhost:8005', 'analyst1', 'lab410pw'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, USER, PW)
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm))
    def api(path, **q):
        return json.load(op.open(BASE + path + '?' + urllib.parse.urlencode(q)))
    if __name__ == '__main__':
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
            print(f"{ts}Z  {src:<21} -> {dst:<20} {','.join(s.get('protocol', [])):<10} {s['network']['bytes']:>6}  {ex}")
    ```

**(직접 실행 결과)**

```text
# 146 sessions match: tags == case-2026-114
# 47 sessions match: ip.src == 10.10.6.0/24 && port.dst == 443
# 1 sessions match: ip.dst == 198.51.100.44:80
# 0 sessions match: host.dns == newsportal
# 27 sessions match: host.dns.tokens == newsportal
# 27 sessions match: host.dns == *.newsportal.example
# 23 sessions match: host.dns == [weather.example, intranet.corp.example]
# 10 sessions match: host.dns == /.*cloud.*/
# 0 sessions match: host.dns == weathe?.example
# 10 sessions match: host.dns == "weathe?.example*"
# 36 sessions match: bytes > 5000
# 1 sessions match: ssh.hassh == EXISTS!
# 66 sessions match: starttime >= "2026/11/24 05:10:00"
```

여기서 눈여겨볼 점이 몇 가지 있어요.

- **토큰 검색은 `.tokens` 필드로 해요.** 흔히 "Arkime가 문자열을 `.`, `-`, `/` 같은 구분자로 잘라(토큰화) 색인하므로 `www.example.org`는 `www`나 `example`로도 찾힌다"고 설명해요. 그런데 이 환경의 6.9.3에서 `host.dns == newsportal`은 **0개**였고, `host.dns.tokens == newsportal`이 **27개**를 찾았어요. 호스트 필드 자체는 값 전체로 맞추고, 토큰으로 찾고 싶을 때는 `.tokens`가 붙은 필드를 쓰면 돼요.
- **`?` 와일드카드는 `*`와 함께 있어야 동작했어요.** `host.dns == weathe?.example`은 0개, `"weathe?.example*"`은 10개였어요. 이 버전의 검색식 해석기(`arkimeparser.js`)를 보니, 값에 `*`가 있을 때만 와일드카드 검색으로 바꾸고 그때 `?`가 한 글자로 처리돼요. `?`만 있으면 그냥 글자로 취급돼요.
- **정규식은 값 전체에 맞춰요.** `/cloud/`가 아니라 `/.*cloud.*/`처럼 앞뒤를 열어 줘야 해요. 엔진은 OpenSearch/Elasticsearch의 정규식이라 PCRE만큼 기능이 많지 않아요.
- **날짜 문자열의 시간대를 확인해요.** API로 실행한 이 환경에서는 `"2026/11/24 05:10:00"`이 UTC로 해석돼 66개가 나왔고, 같은 순간을 KST로 쓴 `"2026/11/24 14:10:00"`은 0개였어요. 화면에서는 위쪽의 시작·종료 칸으로 범위를 정하는 편이 헷갈리지 않아요.
- **`http.uri`에는 호스트 이름이 앞에 붙어 저장돼요**(`cdn.newsportal.example/img/logo.png`). 그래서 `/img/logo.*`로는 안 찾히고 `*/img/logo.*`로 찾아야 했어요.
- **`host.http`에는 TLS의 SNI도 들어가요.** `host.http == sync.cloudnote-app.example`은 평문 HTTP 1개와 TLS 9개, 모두 10개를 찾았어요.
- **대소문자는 필드마다 달라요.** 호스트 이름처럼 **소문자로 바꿔 색인하는 필드**는 검색어도 소문자로 바꿔 맞춰서, 대문자로 써도 찾혀요. SSH 버전 문자열도 소문자로 저장돼요(13절 결과의 `ssh-2.0-openssh_9.6p1 …`). 반면 `http.user-agent`는 받은 그대로 저장돼서 **대소문자가 정확해야** 찾혀요.
- **상대 시각**도 쓸 수 있어요. `"-30d"`는 "지금부터 30일 전"이에요. 데이터가 약 19일 전 것이라 `-30d`는 146개 전부, `-1d`는 0개였어요. 시간 범위 칸과 함께 쓸 때는 둘 다 걸린다는 점을 기억해요.
- **IP 목록에는 `주소:포트`도 섞을 수 있어요.** `ip.dst == [198.51.100.44, 10.10.1.22]`는 11개(TLS 9 + HTTP 1 + SSH 1), `[198.51.100.44:80, 10.10.1.22]`는 2개였어요.

**(직접 실행 결과)**

```text
# 146 sessions match: starttime >= "-30d"
# 0 sessions match: starttime >= "-1d"
# 11 sessions match: ip.dst == [198.51.100.44, 10.10.1.22]
# 2 sessions match: ip.dst == [198.51.100.44:80, 10.10.1.22]
# 10 sessions match: host.dns == WEATHER.EXAMPLE
# 10 sessions match: host.http == SYNC.CLOUDNOTE-APP.EXAMPLE
# 1 sessions match: ssh.ver == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8"
# 1 sessions match: ssh.ver == "ssh-2.0-openssh_9.6p1 ubuntu-3ubuntu13.8"
# 1 sessions match: http.user-agent == "python-requests/2.32.3"
# 0 sessions match: http.user-agent == "PYTHON-REQUESTS/2.32.3"
```

```text
# 10 sessions match: host.http == sync.cloudnote-app.example
05:01:32Z  10.10.6.23:54106      -> 198.51.100.44:443    tls,tcp      1432  ['t13d140900_c6117781caa0_723c724467bb']  -
05:03:37Z  10.10.6.23:65056      -> 198.51.100.44:443    tls,tcp      1474  ['t13d140900_c6117781caa0_723c724467bb']  -
05:05:37Z  10.10.6.23:50262      -> 198.51.100.44:443    tls,tcp      1517  ['t13d140900_c6117781caa0_723c724467bb']  -
05:07:36Z  10.10.6.23:61145      -> 198.51.100.44:443    tls,tcp      1499  ['t13d140900_c6117781caa0_723c724467bb']  -
05:09:33Z  10.10.6.23:54388      -> 198.51.100.44:443    tls,tcp      1461  ['t13d140900_c6117781caa0_723c724467bb']  -
05:11:35Z  10.10.6.23:60100      -> 198.51.100.44:443    tls,tcp      1436  ['t13d140900_c6117781caa0_723c724467bb']  -
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  -  ['sync.cloudnote-app.example/api/v2/upload']
05:13:37Z  10.10.6.23:51080      -> 198.51.100.44:443    tls,tcp      1468  ['t13d140900_c6117781caa0_723c724467bb']  -
05:15:32Z  10.10.6.23:57090      -> 198.51.100.44:443    tls,tcp      1480  ['t13d140900_c6117781caa0_723c724467bb']  -
05:17:35Z  10.10.6.23:51265      -> 198.51.100.44:443    tls,tcp      1487  ['t13d140900_c6117781caa0_723c724467bb']  -
```

검색창에 `host`처럼 일부만 쳐도 해당하는 필드 이름이 아래로 펼쳐지고, 왼쪽 위 올빼미 아이콘을 누르면 설치본에 들어 있는 도움말이 열려요. 문법을 외우기보다 이 두 기능을 먼저 손에 익히는 게 빨라요.

## 9. 파일과 이미지 꺼내기 { #files }

세션을 펼친 뒤 **패킷 옵션 → 이미지 및 파일 표시**를 켜면, 이미지는 헤더와 함께 화면에 바로 보이고, 이미지가 아닌 파일은 내려받기 링크로 나와요.

![이미지 및 파일 표시: 로고 PNG가 화면에 나타난 모습](../../../assets/network-forensics/arkime-images-files-ko.png)

내려받는 파일에는 Arkime가 일부러 **`.pellet` 확장자**를 붙여요. 악성일 수 있는 파일이 실수로 열리거나 실행되지 않게 하려는 거예요. 화면이 쓰는 주소를 그대로 불러, 받은 파일의 해시를 SPI의 `http.md5`와 비교했어요.

**(직접 실행 결과)**

```text
$ python3 akq.py 'http.uri == */img/logo.png' http.md5      # session id and the body MD5 Arkime indexed
id=3@261124-pA5v-rD6bS1FqZPQ6puXaQKF  http.md5=ab3a85d82d04208829d0996238023768
$ curl -s --digest -u analyst1:lab410pw -o export/logo.png.pellet \
    'http://localhost:8005/api/session/arkime-lab/3@261124-pA5v-rD6bS1FqZPQ6puXaQKF/body/image/1/logo.png.pellet'
$ md5sum export/logo.png.pellet; file export/logo.png.pellet
ab3a85d82d04208829d0996238023768  export/logo.png.pellet
export/logo.png.pellet: PNG image data, 120 x 60, 8-bit/color RGB, non-interlaced
```

```text
# 5 sessions match: protocols == http
05:01:01Z  10.10.6.22:52357      -> 203.0.113.80:80      tcp,http     1145  ['www.newsportal.example/today']  ['a3fb059f8a3f1cad267113f7b2789407']
05:01:01Z  10.10.6.22:56263      -> 203.0.113.81:80      tcp,http    23359  ['cdn.newsportal.example/img/logo.png']  ['ab3a85d82d04208829d0996238023768']
05:04:05Z  10.10.6.25:57603      -> 198.51.100.20:80     tcp,http     2301  ['updates.vendor.example/pkg/tool-2.4.1.zip']  ['37a89f19f90667b7e1b080df1246ec2f']
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']  ['373152d86c0b5942d854720e47b4e883']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']  ['2ec216bd43ac827674a73c5fe067efc5', 'f7f9e151cd9afb0fbac6ed85a2af556d']
```

- 받은 파일의 MD5가 SPI에 색인된 `http.md5`와 **같았고**, 생성 스크립트가 만든 PNG의 MD5와도 같았어요.
- `http.md5`는 **전송된 그대로의 본문** 해시예요. gzip으로 보낸 페이지의 `a3fb059f…`는 압축된 바이트의 MD5였어요(풀어낸 HTML의 MD5와 다름). 다른 도구로 뽑은 파일과 비교할 때 이 차이를 기억해요.
- POST 세션처럼 요청과 응답 모두 본문이 있으면 MD5가 두 개 기록돼요.

### CyberChef로 이어서 풀기 { #cyberchef }

압축 해제나 이미지 표시로 풀리지 않는 내용도 많아요. Base64 안에 gzip이 들어 있거나, XOR로 가린 본문이거나, 여러 겹으로 감싼 웹 셸 통신 같은 것들이에요. 이럴 때는 **CyberChef**로 넘겨요. CyberChef는 영국 GCHQ가 공개한 디코딩 도구이고, 연산을 차례로 쌓는 **레시피** 개념은 [1.14강](../part-1/working-environment-tips.md#cyberchef)에서 봤어요.

**Arkime viewer에는 CyberChef가 함께 들어 있어요.** 이 환경의 6.9.3에는 `viewer/public/CyberChef_v11.5.0.zip`(CyberChef 11.5.0)이 있었고, viewer가 이 파일을 직접 내줘요. 세션을 펼친 뒤 **패킷 옵션 → CyberChef로 출발지 패킷 열기** 또는 **CyberChef로 목적지 패킷 열기**를 고르면 새 탭에 열려요. 같은 줄의 **UnXOR Brute GZip Header**, **UnXOR**, **Unbase64** 버튼은 화면 안에서 바로 해 보는 간단한 디코더예요.

![패킷 옵션 메뉴의 CyberChef 항목](../../../assets/network-forensics/arkime-cyberchef-menu-ko.png)

열리는 방식은 이래요(viewer 코드 `apiMisc.js`, `public/cyberchef.html`에서 확인).

- viewer가 `/cyberchef/<노드>/session/<세션 ID>?type=src` 또는 `type=dst`로 그 세션의 **한쪽 방향 데이터를 이어 붙여 16진수 문자열로** 돌려줘요. 출발지(`src`)는 클라이언트가 보낸 쪽, 목적지(`dst`)는 서버가 보낸 쪽이에요. 패킷 헤더는 빠지고 TCP 내용만 들어가요.
- CyberChef 페이지가 이 값을 입력 칸에 넣고, 레시피에 **From Hex**를 미리 넣어 둬요. 그래서 열자마자 원래 바이트가 보여요.
- 이 경로는 **`hidePcap`이나 `disablePcapDownload`가 걸린 계정에는 막혀요.** 실습에서 `--disablePcapDownload` 계정과 `--hidePcap` 계정으로 같은 주소를 불러 보니 둘 다 `You do not have permission to access this resource`가 나왔어요. 패킷 내용을 못 보게 한 사람이 CyberChef로 돌아서 보는 일은 없다는 뜻이에요.

9절의 gzip 페이지(`www.newsportal.example/today`)의 응답 쪽을 열고, 레시피에 **Strip HTTP headers → Gunzip**을 더했어요.

![내장 CyberChef: From Hex → Strip HTTP headers → Gunzip으로 압축된 응답 본문을 푼 모습](../../../assets/network-forensics/arkime-cyberchef-ko.png)

**(직접 실행 결과)**

```text
Recipe (Save recipe → Clean JSON)
[
  { "op": "From Hex", "args": ["Auto"] },
  { "op": "Strip HTTP headers", "args": [] },
  { "op": "Gunzip", "args": [] }
]
Output: <html><head><title>Newsportal - Today</title></head><body><p>Story 0: markets, weather and sport round-up ...
Output after adding MD5 to the end of the recipe: 925db111c59183c20a7fdb4cecb40ae8
```

CyberChef의 결과를 명령줄로 따로 확인했어요. viewer가 CyberChef에 넘긴 데이터를 그대로 받아 파이썬으로 풀었어요(세션 ID는 적재할 때마다 달라져요).

```sh
curl -s --digest -u analyst1:<비밀번호> \
  'http://localhost:8005/cyberchef/arkime-lab/session/3@261124-MAh1_yyQ2XJKOohfLLKxT_2U?type=dst' > cc_dst.json
python3 -c '
import sys, json, gzip, hashlib
raw = bytes.fromhex(json.load(open(sys.argv[1]))["data"])
head, body = raw.split(b"\r\n\r\n", 1)
html = gzip.decompress(body)
print("dst bytes", len(raw), "| body md5", hashlib.md5(body).hexdigest(), "| gunzip md5", hashlib.md5(html).hexdigest(), len(html), "bytes")' cc_dst.json
```

**(직접 실행 결과)**

```text
dst bytes 418 | body md5 a3fb059f8a3f1cad267113f7b2789407 | gunzip md5 925db111c59183c20a7fdb4cecb40ae8 4322 bytes
```

- 압축된 본문의 MD5(`a3fb059f…`)는 SPI의 **Body MD5s**와 같고, 풀어낸 HTML의 MD5(`925db111…`)는 CyberChef 레시피 끝에 **MD5**를 더해 얻은 값과 같았어요. 화면에서 푼 결과를 보고서에 쓸 때는 이렇게 **다른 도구로 한 번 더 맞춰 보면** 근거가 단단해져요.
- **레시피는 기록으로 남겨요.** 레시피 저장(Save recipe) 창에서 Chef 형식, JSON, 딥 링크(URL)로 복사할 수 있어요. 어떤 순서로 풀었는지 보고서에 그대로 붙이면 다른 사람이 같은 결과를 재현할 수 있어요.
- **민감한 데이터는 내장판에서만 다뤄요.** 인터넷에 공개된 CyberChef 사이트는 편하지만, 사건 데이터를 남의 서버에 올린 페이지에 붙여 넣는 건 피하는 게 원칙이에요. 내장판은 viewer가 파일을 내주는 방식이라, 이 화면을 열고 레시피를 돌리는 동안 브라우저가 viewer 말고 다른 곳으로 보낸 요청은 없었어요(Playwright로 요청을 모두 기록해 확인). 따로 쓰고 싶으면 공식 ZIP을 받아 오프라인으로 열면 돼요.
- CyberChef에 넘어가는 건 **한 방향 전체를 이어 붙인 데이터**예요. 한 연결 안에 요청·응답이 여러 번 오가면(keep-alive) 여러 응답이 한 덩어리로 들어오니, 레시피 앞에 필요한 부분을 잘라 내는 단계가 필요할 수 있어요.

## 10. 세션 내보내기와 증거 관리 { #export }

검색으로 좁힌 세션은 **pcap**이나 **CSV**로 내보낼 수 있어요. 화면에서는 세션 목록의 메뉴(▾)에서 **Export PCAP**·**Export CSV**를 고르고, 한 세션만이라면 펼친 화면에서 받을 수 있어요. 같은 일을 API로 했어요.

**(직접 실행 결과)**

```text
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-114_cloudnote.pcap \
    'http://localhost:8005/api/sessions/pcap/sessions.pcap?date=-1&expression=ip.src%20%3D%3D%2010.10.6.23%20%26%26%20host.http%20%3D%3D%20sync.cloudnote-app.example'
$ curl -s --digest -u analyst1:lab410pw -o export/case-2026-114_cloudnote.csv \
    'http://localhost:8005/api/sessions/csv?date=-1&expression=ip.src%20%3D%3D%2010.10.6.23%20%26%26%20host.http%20%3D%3D%20sync.cloudnote-app.example&fields=firstPacket,source.ip,source.port,destination.ip,destination.port,network.bytes,http.host,tls.ja4,tags'
$ sha256sum export/*
0b91fd0bdd44d0a7ac8f0cf870f3e3a7b863e2aac8e7a0dbd05a0a2bbb95f720  export/case-2026-114_cloudnote.csv
cab33ffd697391b083208f501e1907e1977a672978bd9780314b6df965d6c8d3  export/case-2026-114_cloudnote.pcap
$ capinfos -c -a -e export/case-2026-114_cloudnote.pcap
Number of packets:   137
First packet time:   2026-11-24 05:01:32.742243
Last packet time:    2026-11-24 05:17:35.383121
$ reordercap export/case-2026-114_cloudnote.pcap /tmp/sorted.pcap
137 frames, 10 out of order
$ head -3 export/case-2026-114_cloudnote.csv
Start Time, Src IP, Src Port, Dst IP, Dst Port, Bytes, HTTP Host, JA4, Tags
1795496492742,10.10.6.23,54106,198.51.100.44,443,1432,"sync.cloudnote-app.example","t13d140900_c6117781caa0_723c724467bb","core-sensor01, case-2026-114"
1795496617657,10.10.6.23,65056,198.51.100.44,443,1474,"sync.cloudnote-app.example","t13d140900_c6117781caa0_723c724467bb","core-sensor01, case-2026-114"
```

- 10개 세션, 137개 패킷이 담겼어요. 원본 pcap에서 같은 세션을 골라 패킷을 하나하나 비교해 보니 **시각과 바이트가 모두 같았어요.**
- 그런데 내보낸 pcap은 **패킷이 시간순이 아니었어요**(이번 실행에서 137개 중 10개). 분석할 때는 `reordercap`으로 정렬한 사본을 쓰면 돼요.
- 그리고 **같은 조건으로 다시 내보내도 파일 해시가 달라졌어요.** 실습을 세 번 처음부터 다시 했는데, 내보낸 pcap의 SHA-256이 세 번 모두 달랐어요(패킷 내용은 같고 순서만 다름). 그래서 **"내보낸 그 파일"의 해시를 그때그때 기록**해야 해요. 나중에 다시 내보내 해시를 맞춰 보는 방식으로는 검증이 안 돼요.

!!! tip "증거 관리 체크리스트(이 강의에서 확인한 것)"
    1. 원본 pcap의 해시를 적재 **전에** 기록한다.
    2. 적재할 때 `-t`로 **사건 번호와 수집 위치**를 태그로 붙인다.
    3. Arkime의 보관 사본(`.pcap.zst`)은 작업용으로 보고, 원본과 따로 보관한다.
    4. 내보낸 pcap·CSV·파일(`.pellet`)은 **내보낸 즉시 해시**를 남기고, 어떤 검색식으로 뽑았는지 함께 적는다.
    5. 권한을 나눈다. Hunt(`packetSearch`)와 pcap 내려받기는 필요한 사람에게만 준다.

**기록(History)** 화면은 누가, 언제, 어떤 검색식으로, 어떤 API를 불렀는지 남겨요. 위의 내보내기, 세션 열람, 연결 그래프 조회가 모두 시간순으로 쌓여 있어요. 조사 행적을 되짚거나, 내보낸 자료가 어떤 조건에서 나왔는지 확인할 때 써요.

![기록(History) 화면: 조사 계정의 검색과 API 호출 기록](../../../assets/network-forensics/arkime-history-ko.png)

## 11. 연결(Connections) { #connections }

**연결** 탭은 두 SPI 필드의 값을 이어서 그래프로 보여 줘요. 출발지에 `Src IP`, 목적지에 `DNS Host`를 두고 `protocols == dns`로 거르면 "어느 PC가 어느 이름을 물었는지"가 한눈에 보여요. 노드에 마우스를 올리면 왼쪽에 링크·세션·바이트·패킷 수가 나오고, 노드를 끌어 옮길 수도 있어요.

![연결 그래프: sync.cloudnote-app.example은 10.10.6.23 하나와만 이어짐](../../../assets/network-forensics/arkime-connections-ko.png)

같은 결과를 API로 받아 이름별로 정리했어요(API에는 화면의 필드 대신 `source.ip`, `dns.host` 같은 **데이터베이스 필드 이름**을 넘겨야 했어요).

**(직접 실행 결과)**

```text
dns.host                       clients  who
sync.cloudnote-app.example           1  10.10.6.23
updates.vendor.example               1  10.10.6.25
www.newsportal.example               4  ...
cdn.newsportal.example               5  ...
intranet.corp.example                5  ...
mail.corp.example                    5  ...
weather.example                      5  ...
login.saas-office.example            6  ...
```

- 여러 PC가 함께 묻는 이름(`login.saas-office.example`은 6대)은 회사 전체가 쓰는 서비스일 가능성이 커요.
- **한 대만 묻는 이름**이 두 개 있어요. `sync.cloudnote-app.example`은 `10.10.6.23` 혼자 20분 동안 10번 물었고, `updates.vendor.example`은 `10.10.6.25`가 한 번 물었어요. "한 대만"이라는 사실만으로 나쁘다고 볼 수는 없어요. 반복되는 패턴, 지문(13절), 내용(12절)을 더해 판단해요.
- 다른 조합도 얼마든지 돼요. `ip.src`–`ip.dst`(누가 누구와), `ip.src`–`host.http`(누가 어느 웹사이트에), SMB 사용자–파일 이름 같은 식으로요.

그래프 위쪽의 조절 항목도 알아 두면 좋아요(화면의 도움말 문구 기준).

- **노드/링크 가중치**: 노드 크기와 **링크 굵기**를 정하는 기준이에요. 기본값은 세션 수라서, 굵은 선일수록 두 값이 함께 나온 세션이 많다는 뜻이에요. 바이트나 패킷으로 바꿔 "양이 많은 관계"를 볼 수도 있어요.
- **최소 연결**: 이 수보다 세션이 적은 관계는 숨겨요. 그래프가 너무 빽빽할 때 써요.
- **쿼리 크기**: 그래프에 그릴 연결 수예요. 기본값이 **100**이라 큰 데이터에서는 일부만 보여요. 4.11강처럼 수천으로 늘리되, 너무 크게 잡으면 화면이 느려져요.
- **기준점(Baseline)**: 지금 시간 범위 **앞의 기간**을 기준으로 따로 검색해, 노드마다 기준 기간에도 있었는지에 따라 보이거나 숨길 수 있게 해 줘요. "그전에는 없던 상대"를 찾을 때 좋아요.
- 노드 정보 창의 **노드 숨기기**로 이미 확인한 노드를 치워 가며 볼 수 있어요. 노드를 끌어 둔 자리는 위쪽 버튼으로 풀 수 있어요.

## 12. 사냥(Hunt): 원본 패킷에서 찾기 { #hunt }

SPI는 빠르지만 **색인한 필드만** 찾을 수 있어요. 요청 본문 속 글자처럼 색인되지 않은 내용은 SPI 검색으로 안 보여요. 이럴 때 **Hunt**를 써요. 세션 검색으로 고른 세션들의 **원본 pcap을 다시 열어** 글자나 바이트 패턴을 찾는 작업이에요.

![Hunt 작업 만들기: 검색 대상 146개 세션, ascii, 재조합된 패킷](../../../assets/network-forensics/arkime-hunt-ko.png)

- 위쪽 세션 검색(여기서는 `tags == case-2026-114`, 146개 세션)이 **Hunt의 대상**이에요. 화면에도 "검색 대상 세션만 들어 있는지 다시 확인하라"는 경고가 나와요.
- 세션마다 살펴볼 **최대 패킷 수**, 찾는 방식(**ascii**, 대소문자 구분 ascii, **hex**, 정규식, hex 정규식), **방향**(출발지·목적지), 그리고 **패킷 하나씩 볼지(원시)** 아니면 **재조합해서 볼지**를 정해요. 만든 작업은 뒤에서 차례로 돌아요.

`Q4-forecast`라는 글자를 SPI 검색과 Hunt로 각각 찾아봤어요.

??? example "akhunt.py (API로 Hunt를 만들고 끝날 때까지 기다리는 도우미)"
    ```python
    #!/usr/bin/env python3
    """akhunt.py: create an Arkime packet-search hunt over the sessions an expression matches, then wait
    for it to finish.   Usage: python3 akhunt.py NAME 'TEXT' ['EXPRESSION']"""
    import sys, json, time, urllib.request, urllib.parse, http.cookiejar
    BASE, USER, PW = 'http://localhost:8005', 'analyst1', 'lab410pw'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, USER, PW)
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm), urllib.request.HTTPCookieProcessor(jar))
    def call(method, path, body=None):
        tok = next((c.value for c in jar if c.name == 'ARKIME-COOKIE'), '')
        req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={'Content-Type': 'application/json', 'x-arkime-cookie': tok})
        return json.load(op.open(req))
    name, text = sys.argv[1], sys.argv[2]
    expr = sys.argv[3] if len(sys.argv) > 3 else ''
    n = call('GET', '/api/sessions?' + urllib.parse.urlencode({'date': -1, 'expression': expr, 'length': 1}))['recordsFiltered']
    call('GET', '/api/hunts?history=false')                     # also hands us the ARKIME-COOKIE token
    hunt = call('POST', '/api/hunt', {'name': name, 'totalSessions': n, 'size': 50, 'search': text, 'searchType': 'ascii',
                'type': 'reassembled', 'src': True, 'dst': True,
                'query': {'expression': expr, 'startTime': 0, 'stopTime': int(time.time())}})
    while True:                                                 # finished hunts are listed with history=true
        time.sleep(3)
        done = [x for x in call('GET', '/api/hunts?history=true&length=100')['data'] if x['name'] == name]
        if done: h = done[0]; break
    print(json.dumps({k: h.get(k) for k in ('name', 'id', 'status', 'search', 'searchType', 'type', 'size', 'src', 'dst',
                      'totalSessions', 'searchedSessions', 'matchedSessions', 'query')}, indent=1))
    ```

**(직접 실행 결과)**

```text
# 1 sessions match: http.uri == *Q4-forecast*
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']

$ python3 akhunt.py q4-forecast "Q4-forecast"      # = Hunt tab: ascii, reassembled, src+dst, 50 packets
name=q4-forecast status=finished search='Q4-forecast' type=reassembled searched=146/146 matched=2

# 2 sessions match: huntName == q4-forecast
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']  ['jKMtb6IBuw8Y8FUgJqEa']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']  ['jKMtb6IBuw8Y8FUgJqEa']
```

- SPI 검색(`http.uri == *Q4-forecast*`)은 **인트라넷 열람 1건**만 찾았어요. 업로드 요청의 URI는 `/api/v2/upload`라서 파일 이름이 SPI에 없었거든요.
- Hunt는 146개 세션의 패킷을 모두 훑어 **2건**을 찾았어요. 두 번째가 `10.10.6.23`이 외부로 보낸 **업로드 본문**이에요.
- Hunt가 맞춘 세션에는 **`huntName`과 `huntId`** 필드가 붙어요. 이 값은 SPI에 저장되므로 이후 `huntName == q4-forecast`로 바로 검색할 수 있어요.
- **Hunt 작업을 지워도 이 필드는 남아요.** 다시 돌린 Hunt(`huntId` `2CArcKIBR9cFTXilFeSq`)를 API로 지워 Hunt 목록이 0개가 된 뒤에도, `huntName`·`huntId` 검색은 그대로 2개를 찾았어요. 작업 목록을 정리해도 "어느 세션이 걸렸는지"는 세션 쪽에 남는다는 뜻이에요.

??? example "delhunt.py (API로 Hunt 작업 하나를 지우는 도우미)"
    ```python
    #!/usr/bin/env python3
    """delhunt.py: delete one Arkime hunt job by id (the session fields it added stay).   Usage: python3 delhunt.py HUNT_ID"""
    import sys, json, urllib.request, http.cookiejar
    BASE = 'http://localhost:8005'
    pm = urllib.request.HTTPPasswordMgrWithDefaultRealm(); pm.add_password(None, BASE, 'analyst1', 'lab410pw')
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pm), urllib.request.HTTPCookieProcessor(jar))
    op.open(BASE + '/api/hunts?history=false').read()          # hands us the ARKIME-COOKIE token
    tok = next(c.value for c in jar if c.name == 'ARKIME-COOKIE')
    req = urllib.request.Request(BASE + '/api/hunt/' + sys.argv[1], method='DELETE', headers={'x-arkime-cookie': tok})
    print(op.open(req).read().decode())
    print('remaining hunts:', len(json.load(op.open(BASE + '/api/hunts?history=true&length=100'))['data']))
    ```

**(직접 실행 결과)**

```text
$ python3 delhunt.py 2CArcKIBR9cFTXilFeSq      # DELETE /api/hunt/<id>
{"success":true,"text":"Deleted hunt successfully","i18n":"api.hunts.deleted"}
remaining hunts: 0
# 2 sessions match: huntName == q4-forecast
# 2 sessions match: huntId == 2CArcKIBR9cFTXilFeSq
```

원본 pcap이 없어지면 어떻게 되는지도 확인했어요. 보관 폴더의 파일을 잠시 다른 곳으로 옮기고 같은 일을 해 봤어요.

**(직접 실행 결과)**

```text
$ mv /opt/arkime/raw/*.pcap.zst /somewhere/else/        # the stored pcap is gone (expired, moved, deleted)
# 2 sessions match: huntName == q4-forecast
05:06:42Z  10.10.6.22:62509      -> 10.10.1.80:80        tcp,http     2355  ['intranet.corp.example/finance/Q4-forecast-draft.csv']
05:13:32Z  10.10.6.23:64628      -> 198.51.100.44:80     tcp,http     2517  ['sync.cloudnote-app.example/api/v2/upload']
$ curl -s --digest -u analyst1:lab410pw -o gone.pcap '.../api/sessions/pcap/sessions.pcap?date=-1&expression=huntName%20%3D%3D%20q4-forecast'; capinfos -c gone.pcap
Number of packets:   0
0 bytes
```

**SPI(`huntName` 포함)는 그대로 검색되지만, pcap 내보내기는 빈 파일(0바이트)** 이 됐어요. 보존 기간이 다른 이유가 여기서 드러나요. pcap이 만료된 뒤에도 "그런 세션이 있었다"와 "Hunt에서 걸렸다"는 사실은 남지만, **내용을 다시 확인하거나 새 Hunt를 돌릴 수는 없어요.** 사건이 생기면 관련 세션의 pcap부터 내보내 따로 보존해요. 저장한 Hunt는 다른 세션 묶음에 다시 돌릴 수도 있어서, 같은 검색을 반복할 때 편해요.

## 13. 지문과 보강(enrichment) { #enrichment }

Arkime는 파싱하면서 여러 **지문**을 계산해 SPI에 넣어요.

- **JA3 / JA3S**: TLS 클라이언트(ClientHello)와 서버(ServerHello)가 내미는 협상 선호값으로 만든 해시예요. 클라이언트 소프트웨어나 라이브러리를 가늠하게 해 줘요(2.8강의 Zeek에서도 봤어요).
- **JA4**: JA3를 개선한 지문이에요. `t13d1510h2_…`처럼 앞부분은 사람이 읽을 수 있는 요약(TLS 1.3, SNI 있음, 암호 15개, 확장 10개, ALPN h2)이고 뒤는 해시예요.
- **HASSH / HASSH Server**: 같은 생각을 SSH에 적용한 지문이에요.

**(직접 실행 결과)**

```text
# 47 sessions match: tls.ja4 == EXISTS!
 18  login.saas-office.example          t13d1510h2_8daaf6152771_723c724467bb
 10  weather.example                    t13d1510h2_8daaf6152771_723c724467bb
 10  www.newsportal.example             t13d1510h2_8daaf6152771_723c724467bb
  9  sync.cloudnote-app.example         t13d140900_c6117781caa0_723c724467bb
```

```text
# 1 sessions match: ssh.hassh == EXISTS!
05:08:50Z  10.10.6.31:54299      -> 10.10.1.22:22        ssh,tcp     10012  ['ssh-2.0-openssh_9.6p1 ubuntu-3ubuntu13.8', 'ssh-2.0-openssh_for_windows_9.5']  ['612fafe622a986519d4434645e4c2c70']  ['bad33127fcba38a6431e0cf6a7003749']
```

- 브라우저 접속 38건은 모두 같은 JA4(`t13d1510h2_…`)였는데, `sync.cloudnote-app.example`로 간 9건만 **다른 JA4**(`t13d140900_…`, ALPN 없음)였어요. 같은 PC(`10.10.6.23`)의 브라우저 접속은 다른 PC와 같은 지문이었으니, 이 9건은 **브라우저가 아닌 다른 프로그램**이 만든 접속으로 보는 게 자연스러워요. 업로드 요청의 User-Agent가 `python-requests/2.32.3`이었던 것과도 맞아요.
- SSH 세션에서는 양쪽 버전 문자열과 HASSH·HASSH Server가 기록됐어요.

!!! info "[보충] JA4는 Arkime 5부터"
    Arkime 5 릴리스 노트는 JA4 값을 `tls.ja4` 같은 새 세션 필드로 보여 주고 검색할 수 있게 했다고 적고 있어요. JA4 계열의 다른 지문(JA4+)은 별도 플러그인이 필요해요.

**보강**은 바깥 정보를 SPI에 덧붙이는 기능이에요.

- **GeoIP·ASN**: 로컬에 둔 MaxMind 데이터베이스로 IP의 국가와 AS를 붙여요. MaxMind 라이선스 때문에 Arkime와 함께 배포할 수 없어서, 무료 계정과 라이선스 키를 만들어 직접 받아야 해요. 이 실습은 설정하지 않아서 capture 로그에 `No Geo Country file could be loaded` 경고가 나오고 국가 필드가 비어 있었어요. 받아 두면 끝이 아니라 **주기적으로 갱신**해야 해요. `/opt/arkime/bin/arkime_update_geo.sh`는 OUI 파일을 받고, MaxMind의 `geoipupdate` 프로그램이 설치돼 있으면 그것도 실행해요. 이 스크립트를 cron 같은 예약 작업에 걸어 두는 방식이 흔해요.
- **Yara·Suricata**: 같은 장비에서 돌리면 Yara 규칙이나 Suricata 경보를 해당 세션의 SPI에 남길 수 있어요.
- **WISE**("With Intelligence See Everything"): IP·도메인·이메일·파일 해시·URL 같은 값을 외부 위협 정보 서비스나 **내부 데이터**(다른 검색 색인, Redis, LDAP, 로컬 JSON·CSV 파일 등)에 물어보고 결과를 SPI에 붙여요. 내부 자료를 쓰면 민감한 값을 바깥 서비스에 보내지 않고도 보강할 수 있어요.

## 14. 실제 조사에서의 해석 { #in-practice }

- **SPI로 좁히고, 패킷으로 확인해요.** 세션 수천 개를 SPI 검색·연결 그래프로 몇 개까지 줄인 다음, 그 세션만 펼치거나 내보내 내용을 확인해요. 이번에는 "한 대만 묻는 이름 → 다른 JA4 → Hunt로 본문 확인"의 순서였어요.
- **SPI에 없다고 없는 게 아니에요.** 업로드 본문의 파일 이름은 SPI 검색에 안 걸렸지만 Hunt에는 걸렸어요. 반대로 Hunt는 pcap이 있어야만 돼요.
- **증거의 출처를 끊지 마세요.** 원본 해시 → 태그 붙여 적재 → 검색식 → 내보낸 파일과 해시 → 기록(History)까지 이어지면, 보고서의 숫자 하나하나를 원본까지 되짚을 수 있어요. 내보낸 pcap의 해시는 다시 내보내면 달라질 수 있다는 점을 꼭 기억해요.
- **권한과 보존 기간은 조사 전에 정해요.** 누가 Hunt를 돌리고 pcap을 받을 수 있는지, pcap과 SPI를 각각 얼마나 둘지에 따라 나중에 할 수 있는 일이 정해져요.
- **시간대를 적어요.** 화면은 브라우저 시간대, 저장은 UTC, API의 날짜 문자열은 서버 해석이에요(1.11강·3.5강).

## 15. 정리 { #summary }

- Arkime는 **capture**(파싱·SPI·pcap 기록), **OpenSearch/Elasticsearch**(SPI 저장·검색), **viewer**(웹 화면·API) 세 부품으로 이뤄지고, 부품마다 따로 늘릴 수 있어요. 지금 이름과 경로는 `/opt/arkime/…`예요.
- 증거는 **해시 → `capture -R … --copy -t 사건번호 -t 위치`** 순서로 적재해요. 보관 사본은 zstd로 다시 쓴 작업용 사본이라 원본과 해시·파일 경계가 달라요(패킷 내용은 같음).
- 한 줄은 **양방향을 합친 세션**이고, 펼치면 SPI와 패킷이 보여요. 압축 해제, 이미지 및 파일 표시(`.pellet`)로 내용을 바로 확인하고, 받은 파일의 해시를 `http.md5`와 맞춰 볼 수 있어요. 더 복잡한 인코딩은 내장 **CyberChef**에 한 방향의 데이터를 넘겨 레시피로 풀고, 레시피와 결과 해시를 기록해요.
- 검색 문법은 `==`·`!=`·`&&`·`||`·`EXISTS!`·목록·와일드카드·정규식·CIDR·`주소:포트`·숫자 범위를 지원해요. 6.9.3에서 토큰 검색은 `.tokens` 필드로, `?`는 `*`와 함께일 때만 동작했어요. 날짜는 `"-30d"` 같은 상대 시각도 되고, 대소문자 구분은 필드마다 달라요.
- 내보낸 pcap은 순서가 섞이고 **다시 내보내면 해시가 달라질 수 있어** 즉시 해시를 기록해야 해요. 기록(History)이 조사 행적을 남겨요.
- **연결**은 두 필드의 관계를, **Hunt**는 SPI에 없는 내용을 원본 pcap에서 찾아 `huntName`·`huntId`로 남겨요. pcap이 사라지면 SPI만 남고 내용은 볼 수 없어요.
- JA3·JA3S·JA4·HASSH 지문과 GeoIP·Yara·Suricata·WISE 보강이 SPI를 더 풍부하게 해요.

## 복습 문제 { #review }

**문제 1. (적재와 사본)** 원본 pcap 두 개를 `--copy`로 적재한 뒤 `/opt/arkime/raw/`의 파일 해시를 원본과 비교했더니 달랐어요. 증거가 바뀐 건가요?

??? success "정답과 해설"
    아니에요. Arkime는 패킷을 **zstd로 압축한 자기 파일**에 다시 써서 보관해요. 이번 실습에서는 파일 경계도 달라졌어요(원본 648+468개 → 보관 425+691개). 풀어서 패킷을 비교하면 1,116개 모두 시각과 바이트가 같았어요. 그래서 원본과 그 해시는 따로 보관하고, Arkime의 사본은 작업용으로 써야 해요.

**문제 2. (검색 문법)** `host.dns == newsportal`이 0개를 돌려줬어요. `newsportal`이 들어간 이름을 모두 찾으려면 어떻게 하나요? 그리고 `/cloud/`로는 왜 안 찾힐까요?

??? success "정답과 해설"
    이 버전에서는 토큰 필드인 **`host.dns.tokens == newsportal`**(27개)이나 와일드카드 **`host.dns == *.newsportal.example`**(27개)을 써요. 정규식은 **값 전체**에 맞춰야 해서 `/cloud/`는 정확히 "cloud"인 값만 찾아요. 앞뒤를 열어 **`/.*cloud.*/`** 로 써야 `sync.cloudnote-app.example`이 걸려요.

**문제 3. (내보내기와 해시)** 어제 내보낸 pcap의 해시를 보고서에 적었는데, 오늘 같은 검색식으로 다시 내보내 보니 해시가 달라요. 무엇을 의심하고 어떻게 해야 하나요?

??? success "정답과 해설"
    Arkime가 내보내는 pcap은 패킷 순서가 시간순이 아닐 수 있고, 그 순서가 내보낼 때마다 달라질 수 있어요. 이번 실습에서도 세 번 모두 해시가 달랐지만 패킷 내용은 같았어요. 그래서 **내보낸 그 파일의 해시를 즉시 기록**하고 파일 자체를 보존해요. 내용이 같은지는 패킷 단위로(시각·바이트) 비교해 확인하고, 분석용으로는 `reordercap`으로 정렬한 사본을 써요. 물론 그사이 pcap이 만료되지 않았는지(SPI만 남지 않았는지)도 확인해요.

**문제 4. (SPI 대 Hunt)** `http.uri == *Q4-forecast*`는 1건만 찾았는데 Hunt는 2건을 찾았어요. 왜 다를까요? Hunt를 쓸 수 없는 상황은 언제인가요?

??? success "정답과 해설"
    SPI 검색은 **색인된 필드**(여기서는 URI)만 봐요. 업로드 요청은 URI가 `/api/v2/upload`이고 파일 이름은 본문에만 있어서 SPI에 없었어요. Hunt는 고른 세션의 **원본 패킷**을 다시 열어 글자를 찾으므로 본문 속 `Q4-forecast`까지 찾았어요. 대신 Hunt는 **pcap이 있어야** 돼요. pcap이 만료·삭제되면 Hunt를 새로 돌릴 수 없어요(이미 붙은 `huntName`은 SPI에 남아요). 또 사용자에게 `packetSearch` 권한이 있어야 하고, `cronQueries=true`인 viewer가 한 대 있어야 작업이 돌아요.

**문제 5. (연결과 지문)** 연결 그래프에서 한 PC만 묻는 이름이 두 개(`sync.cloudnote-app.example`, `updates.vendor.example`) 보였어요. 둘 중 어느 쪽을 먼저 보겠어요? 근거는요?

??? success "정답과 해설"
    `sync.cloudnote-app.example`이에요. `10.10.6.23`이 20분 동안 약 2분 간격으로 **반복해서** 물었고, 그 TLS 접속 9건만 **다른 JA4**(ALPN 없음)를 써서 같은 PC의 브라우저와도 달랐어요. 같은 서버로 간 평문 HTTP 요청은 User-Agent가 `python-requests`였고, Hunt로 본문에 `Q4-forecast-draft.csv`가 실려 나간 것도 확인했어요. `updates.vendor.example`은 한 번의 프로그램 내려받기라 우선순위가 낮아요. "한 대만"은 출발점일 뿐이고, 반복·지문·내용을 겹쳐서 판단해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Arkime 6.9.3(2026-12-10 배포, CyberChef 11.5.0 내장), OpenSearch 3.3.2, 파이썬 3.13, scapy 2.8.0, tshark·capinfos·reordercap 4.2.2, zstd, Playwright(화면 캡처). 실행 결과는 2026-12-13 오후(KST)에 얻었습니다.
- Arkime 공식 문서: [FAQ(지원 검색 엔진 버전, pcap 적재)](https://arkime.com/faq), [Arkime 5 릴리스 노트](https://arkime.com/release-v5), [Arkime 6 릴리스 노트](https://arkime.com/release-v6), [Arkime 7(RC) 릴리스 노트](https://arkime.com/release-v7), [설정 항목](https://arkime.com/settings).
- 이 시리즈의 [1.11강](../part-1/network-evidence-acquisition.md)(증거 수집과 해시), [2.8강](../part-2/zeek.md)(Zeek와 JA3), [2.13강](../part-2/elastic-stack-sof-elk.md)(Elastic Stack), [3.1강](../part-3/netflow-concepts.md)(플로 기록), [1.14강](../part-1/working-environment-tips.md#cyberchef)(CyberChef 레시피), [4.8강](cli-tools.md)(editcap·reordercap 등 명령줄 도구), [4.9강](cli-intrusion-lab.md)(명령줄 침입 분석). 다음 회차 [4.11강](arkime-lab.md)에서는 Arkime로 본격적인 헌팅 실습을 해요.

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 실행 결과와 화면은 이 환경에서 직접 얻었습니다. 사례와 이름, 주소는 가상입니다.
