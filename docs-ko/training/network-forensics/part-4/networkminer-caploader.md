---
title: "4.3강 — 자동 추출 도구: NetworkMiner와 CapLoader"
tags:
  - training
  - network-forensics
  - networkminer
  - tools
---

# 4.3강 — 자동 추출 도구: NetworkMiner와 CapLoader { #networkminer-caploader }

!!! abstract "이번 회차의 범위"
    - 캡처를 **패킷이 아니라 "물건" 단위로** 정리해 주는 자동 추출 도구가 무엇을 해 주고, 무엇을 대신 판단해 버리는지
    - NetworkMiner 3.2의 탭(호스트, 파일, 이미지, 메시지, 계정, 세션, DNS, 매개변수)과 꺼낸 파일이 저장되는 폴더 구조
    - 무료판과 전문가판의 차이, 그리고 **[변경됨]** 3.0 이후 달라진 점(출력 폴더, 이상 징후 탭, 명령줄 판의 라이선스)
    - 실습: 업무 PC 한 대의 캡처를 Linux에서 NetworkMiner로 열고, 꺼낸 파일을 원본과 해시로 맞춰 보기(직접 실행)
    - [주의] 무료판은 **pcapng를 열지 못한다**. 변환할 때 사라지는 것(직접 확인)
    - [주의] 도구가 보여 주는 운영체제, 계정의 "성공 여부", 폴더 이름을 그대로 믿으면 안 되는 이유(직접 확인)
    - 큰 캡처를 다루는 법: 먼저 줄이고 연다. CapLoader가 하는 일과 Linux에서의 대안

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 오후(KST)에 얻었습니다. NetworkMiner 3.2 무료판(Netresec 공식 내려받기, zip SHA-256 `daceec64…6d60`)을 Mono 6.8.0.105로 실행했고, 화면이 없는 서버라 가상 화면(Xvfb)에 띄워 갈무리했어요. 실습 트래픽은 루프백에 붙인 사설 주소 사이에서 파이썬 3.13의 웹·FTP·DNS 서버(`http.server`, pyftpdlib, dnspython), OpenSSL 3.0.13, curl로 만들고 dumpcap 4.2.2로 캡처했으며, 4.2강의 메일 캡처를 합쳤습니다. CapLoader는 Windows 프로그램이라 이 환경에서 실행하지 않았고, 공식 자료로만 설명해요. 사례는 **(가상 사례)**&#8203;이고, 계정과 비밀번호는 연습용으로 지어낸 것이에요.

## 1. 상황: 한 시간치 캡처를 빨리 훑어야 할 때 { #situation }

**(가상 사례)** 보안 장비가 업무 PC `WS-0631`(`10.10.6.31`)에서 "업데이트 파일처럼 보이는 실행 파일을 내려받았다"고 알렸어요. 네트워크팀이 그 PC의 트래픽 한 시간치를 pcap으로 떠서 넘겨줬고, 같은 날 메일 중계 서버 앞에서 잡은 캡처(4.2강)도 함께 왔습니다. 팀장이 묻습니다. "30분 안에 대략이라도 알려 줘요. 무엇을 받았고, 어디에 접속했고, 계정이 새어 나간 건 없는지."

Wireshark로 패킷을 하나씩 보면 정확하지만 시간이 걸려요. 이럴 때 먼저 손이 가는 것이 **자동 추출 도구**입니다. 캡처를 통째로 읽어서 "이 캡처 안에 있던 호스트, 파일, 그림, 메일, 계정, DNS 질의"를 표로 정리해 주거든요. 이번 회차는 그 대표 도구인 NetworkMiner를 실제로 돌려 보고, 도구가 **대신 판단해 주는 부분**에서 어떤 함정이 생기는지 확인합니다.

## 2. 자동 추출 도구는 무엇을 해 주나 { #what-it-does }

**비유: 택배 분류 센터.** Wireshark가 컨베이어 벨트 위의 상자를 한 개씩 열어 보는 일이라면, 자동 추출 도구는 분류 센터예요. 상자 조각(패킷)을 모아 원래 소포(세션)로 다시 붙이고, 내용물을 꺼내 "서류함", "사진함", "편지함", "열쇠함"에 나눠 담아 줍니다. 담당자는 칸만 훑어보면 무엇이 들어왔는지 금방 알 수 있어요.

**비유가 안 맞는 곳.** 분류 센터 직원은 송장을 보고 분류하지만, 도구는 **추측으로** 분류하는 부분이 있어요. "이 PC는 Windows다", "이 로그인은 성공했다(또는 모르겠다)", "이 파일은 이 서버에서 왔다" 같은 판단이 섞여 있습니다. 그 추측이 어디서 왔는지 모르고 표를 그대로 보고서에 옮기면 틀린 결론이 나와요(5절).

**실제 원리.** 이런 도구들은 대체로 다음 일을 합니다.

1. TCP 세션을 순서대로 다시 조립하고, 프로토콜(HTTP, FTP, SMTP, SMB 등)을 해석해요.
2. 세션 안에서 옮겨진 **파일을 디스크에 바로 써 냅니다**. 그래서 백신이 켜진 컴퓨터에서 돌리면 악성 파일이 꺼내지는 순간 지워지거나 격리돼요. 격리된 분석용 컴퓨터에서, 꺼낸 폴더를 백신 검사 대상에서 빼고 돌리세요.
3. 평문 프로토콜의 사용자 이름·비밀번호, 쿠키, URL의 매개변수, 메일의 머리글 같은 값을 따로 모아요.
4. 관찰한 값(TTL, TCP 창 크기, User-Agent, TLS 핸드셰이크의 지문 등)으로 호스트의 운영체제와 프로그램을 **추정**해요.

## 3. NetworkMiner 한눈에 보기 { #networkminer }

NetworkMiner는 Netresec이 만든 도구로, 네트워크 인터페이스에서 직접 받거나 pcap 파일을 읽어서 위 일을 해 줘요. 처리하는 동안에도 탭이 실시간으로 채워지고, 꺼낸 파일은 바로 디스크에서 다른 도구로 열어 볼 수 있습니다.

| 탭 | 보여 주는 것 |
| --- | --- |
| Hosts | 캡처에 나온 호스트. 펼치면 MAC, 호스트 이름, 추정 운영체제, 보낸·받은 양, 질의한 DNS 이름, User-Agent, JA3·JA4 지문 등 |
| Files | 꺼낸 파일 목록. 프레임 번호, 파일 이름, 크기, 보낸 쪽·받는 쪽, 프로토콜, 시각, 저장 경로 |
| Images | 꺼낸 그림의 미리 보기 |
| Messages | 메일·채팅 메시지. 머리글, 본문, 첨부 |
| Credentials | 사용자 이름·비밀번호, 쿠키, NTLM 응답 등 |
| Sessions | 세션 목록 |
| DNS | DNS 질의와 응답 |
| Parameters | HTTP 머리글, 폼 값, SMTP 명령 등 프로토콜별 값 |
| Keywords | 직접 넣은 단어를 캡처에서 찾기 |

**무료판과 전문가판.** 무료판도 실제 사건에 쓸 수 있고 기간 제한이 없어요. 예전 설명에서는 상용판이 더해 주는 것으로 **명령줄 인터페이스, CSV·JSON 내보내기, 포트와 상관없는 프로토콜 식별** 등을 꼽았습니다. 지금도 큰 틀은 같아요. 2026년 현재 Netresec 제품 페이지 기준으로, 무료판에는 실시간 수집, pcap 읽기, 파일·메일·인증서·계정 추출, 운영체제 추정, JA3/JA3S/JA4 추출 등이 있고, 전문가판(USD 1,300)에는 **pcapng 읽기**, 포트와 상관없는 프로토콜 식별(PIPI), CSV·JSON 등 내보내기, 출력 폴더와 **시간대 설정**, OSINT 조회, IP의 국가·AS 정보, VoIP 음성 추출 등이 더해져요. 명령줄 판(NetworkMinerCLI)은 3.0부터 기업용 라이선스가 있어야 합니다.

**운영체제.** Windows가 기본 플랫폼이고, Linux에서는 .NET의 오픈소스 구현인 **Mono**로 돌아가요. Linux에서는 인터페이스에서 직접 받지 못하고, `tcpdump`의 출력을 네트워크로 넘겨받는 "PCAP-over-IP"로만 실시간 수집을 할 수 있습니다. 가상 머신 안에서 Mono로 돌리면 분석 환경을 격리하기 편하지만, 처리 속도는 꽤 느려져요.

!!! info "[변경됨] NetworkMiner 3.0(2025-04)에서 바뀐 점 (확인: 2026-12-10)"
    - 꺼낸 파일을 **프로그램 폴더가 아니라** 사용자 폴더에 써요. Windows는 `%LocalAppData%\NetworkMiner\`, Linux는 `~/.local/share/NetworkMiner/`입니다. 예전 설명이나 자료에서 "NetworkMiner 폴더 안의 `AssembledFiles`"를 찾으라고 하면, 3.0 이후에는 이 경로에서 찾아야 해요(실습에서도 `~/.local/share/NetworkMiner/AssembledFiles/`에 생겼어요).
    - **Anomalies(이상 징후) 탭이 없어졌어요.** 예전 판의 ARP 스푸핑 같은 경고는 이제 로그 옵션(Linux는 `--debug`, `--loglevel`)으로 봅니다.
    - QUIC의 첫 패킷에서 TLS 핸드셰이크를 읽어 SNI와 JA3·JA4를 뽑고, 산업 제어 프로토콜(CIP/EtherNet/IP, UMAS)과 일부 원격 제어 악성 코드의 통신을 해석하는 기능이 더해졌어요.
    - 현재 판은 **3.2**(2026-10-07)예요. 근거: [NetworkMiner 3.0 Released](https://www.netresec.com/?page=Blog&month=2025-04&post=NetworkMiner-3-0-Released), [NetworkMiner 제품 페이지](https://www.netresec.com/?page=NetworkMiner).

## 4. 실습: 업무 PC 캡처를 NetworkMiner로 열기 { #lab }

### 4.1 실습 데이터 { #lab-data }

`WS-0631`(`10.10.6.31`)이 다음 일을 하는 동안 캡처했어요.

- DNS 서버 `10.10.1.53`에 이름 네 개를 질의(하나는 없는 이름)
- 사내 웹 서버 `intranet.corp.example`(`10.10.1.80`)에서 첫 페이지와 그림 두 개를 받음(세션 쿠키를 붙여서), `/admin/`에 기본 인증으로 접속, `/login`에 폼으로 로그인, `AdobeUpdate.exe`를 받음
- `cdn.example.net`(`10.10.1.43`)에 HTTPS로 접속
- 협력업체 FTP 서버 `files.example.org`(`10.10.1.30`)에 로그인해 `budget-2027.zip`을 받고, `notes.txt`를 올림

그리고 4.2강의 메일 중계 서버 캡처를 합쳐 `lab43.pcap`을 만들었습니다. `AdobeUpdate.exe`는 실행 파일의 머리(MZ, PE)만 흉내 낸 무해한 연습 파일이에요. 브라우저처럼 보이도록 curl에 Windows의 Chrome User-Agent를 붙였다는 점을 기억해 두세요(5절에서 중요해요).

??? example "캡처 만들기 스크립트 (mk43.sh와 보조 서버)"
    ```python
    #!/usr/bin/env python3
    # dns43.py: tiny authoritative-looking DNS responder on 10.10.1.53:53 for the lab names
    import socket, dns.message, dns.rrset
    ZONE = {'intranet.corp.example.': '10.10.1.80', 'cdn.example.net.': '10.10.1.43',
            'files.example.org.': '10.10.1.30', 'mail.corp.example.': '10.10.1.26'}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.10.1.53', 53))
    while True:
        data, peer = s.recvfrom(4096)
        q = dns.message.from_wire(data); r = dns.message.make_response(q)
        name = q.question[0].name.to_text()
        if name in ZONE:
            r.answer.append(dns.rrset.from_text(name, 300, 'IN', 'A', ZONE[name]))
        else:
            r.set_rcode(3)
        s.sendto(r.to_wire(), peer)
    ```

    ```python
    #!/usr/bin/env python3
    # ftp43.py
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    a = DummyAuthorizer(); a.add_user('partner01', 'Spring#2026', '/tmp/p4/43/ftp', perm='elradfmw')
    h = FTPHandler; h.authorizer = a; h.passive_ports = range(50000, 50010); h.banner = 'files.example.org FTP ready'
    FTPServer(('10.10.1.30', 21), h).serve_forever()
    ```

    ```sh
    #!/bin/sh
    # mk43.sh: one workstation (10.10.6.31) doing DNS, HTTP, HTTPS and FTP
    W=/tmp/p4/43; cd $W
    P=/tmp/venv/bin/python
    $P -I scripts/dns43.py & D=$!
    (cd www && exec $P -m http.server --bind 10.10.1.80 80 >/dev/null 2>&1) & H=$!
    openssl s_server -quiet -accept 10.10.1.43:443 -cert cert.pem -key key.pem -www >/dev/null 2>&1 & T=$!
    $P -I scripts/ftp43.py >/dev/null 2>&1 & F=$!
    sleep 2
    dumpcap -q -i lo -f "host 10.10.6.31" -w $W/ws0631.pcapng >/dev/null 2>&1 & C=$!; sleep 2
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
    $P -I - <<'Q'
    import dns.query, dns.message
    for n in ['intranet.corp.example', 'cdn.example.net', 'files.example.org', 'updates-adobe.example.com']:
        dns.query.udp(dns.message.make_query(n, 'A'), '10.10.1.53', source='10.10.6.31', timeout=2)
    Q
    for f in / /logo.png /banner.png; do curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -H 'Cookie: SESSIONID=8f3a2c9d41e07b55' http://intranet.corp.example$f --resolve intranet.corp.example:80:10.10.1.80; done
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -u 'jkim:Intranet!234' http://intranet.corp.example/admin/ --resolve intranet.corp.example:80:10.10.1.80
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" -d 'username=jkim&password=Intranet%21234' http://intranet.corp.example/login --resolve intranet.corp.example:80:10.10.1.80
    sleep 1
    curl -s --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" http://intranet.corp.example/AdobeUpdate.exe --resolve intranet.corp.example:80:10.10.1.80
    curl -sk --noproxy '*' -o /dev/null --interface 10.10.6.31 -A "$UA" https://cdn.example.net/ --resolve cdn.example.net:443:10.10.1.43
    $P -I - <<'Q'
    import ftplib, io
    f = ftplib.FTP(source_address=('10.10.6.31', 0)); f.connect('10.10.1.30', 21); f.login('partner01', 'Spring#2026')
    f.retrbinary('RETR budget-2027.zip', open('/dev/null', 'wb').write)
    f.storbinary('STOR notes.txt', io.BytesIO(b'Meeting notes: Q3 targets (practice data)\n'))
    f.quit()
    Q
    sleep 2; kill $C; sleep 1; kill $D $H $T $F 2>/dev/null
    editcap -F pcap $W/ws0631.pcapng $W/ws0631.pcap
    ```

    `www/`에는 `index.html`, `logo.png`, `banner.png`, `AdobeUpdate.exe`를, `ftp/`에는 `budget-2027.zip`을 미리 만들어 두었어요. 마지막에 `mergecap -F pcap -w lab43.pcap ws0631.pcap sub-classic.pcap`으로 4.2강 캡처(`pcap`으로 바꾼 것)와 합쳤습니다.

### 4.2 설치와 실행 { #install }

Netresec의 Linux 설치 안내를 따랐어요.

```sh
sudo apt install mono-devel
curl -o nm.zip https://download.netresec.com/networkminer/NetworkMiner_3-2.zip
unzip nm.zip -d /opt/
mono /opt/NetworkMiner_3-2/NetworkMiner.exe --noupdatecheck lab43.pcap
```

파일 이름을 인자로 주면 열자마자 읽기 시작합니다. GUI에서는 File → Open이에요.

!!! warning "[주의] 무료판은 pcapng를 열지 못해요 (직접 확인)"
    dumpcap과 Wireshark는 기본으로 **pcapng** 형식으로 저장합니다. 처음에 `ws0631.pcapng`를 그대로 열었더니 NetworkMiner 3.2 무료판은 아무것도 읽지 않고 이 창을 띄웠어요.

    ![NetworkMiner 무료판 경고 창. pcapng 파일이므로 전문가판이 있어야 읽을 수 있다는 내용](../../../assets/network-forensics/networkminer-pcapng-refused.png){ loading=lazy }

    `editcap -F pcap 원본.pcapng 새파일.pcap`(또는 `tshark -r 원본.pcapng -F pcap -w 새파일.pcap`)으로 바꾸면 열려요. 다만 **바꿀 때 사라지는 것**이 있습니다. 실습 캡처의 첫 패킷 시각이 `07:11:52.391846397`에서 `07:11:52.391846`으로 바뀌었어요. 나노초 단위가 마이크로초로 잘린 거예요. pcapng에만 있는 패킷 주석, 여러 인터페이스의 정보도 남지 않습니다. 그러니 **원본 pcapng는 그대로 보관하고**, 변환본은 "NetworkMiner용 작업 사본"으로 해시와 함께 기록해 두세요.

### 4.3 Hosts: 추정은 추정일 뿐 { #hosts }

**(직접 실행 결과)** `lab43.pcap`을 열자 Hosts 9, Files 14, Images 3, Messages 3, Credentials 7, Sessions 16, DNS 4, Parameters 166이 나왔어요. `10.10.6.31`을 펼친 화면이에요.

![NetworkMiner Hosts 탭. 10.10.6.31 [WS-0631] (Windows)를 펼친 모습. MAC 000000000000, NIC Vendor XEROX CORPORATION, Hostname WS-0631, OS Windows(User-Agent: Windows), 질의한 DNS 이름 네 개, User-Agent, JA3 해시 두 개, JA4 지문 두 개, TCP MSS 65495](../../../assets/network-forensics/networkminer-hostdetails.png){ loading=lazy }

여기에 **틀린 정보가 세 가지** 있어요. 모두 도구의 잘못이라기보다 도구가 본 것이 그랬기 때문이고, 그래서 더 조심해야 합니다.

- **"OS: Windows"**: 펼쳐 보면 근거는 `User-Agent: Windows` 하나예요. 실제로 요청을 보낸 것은 Linux의 curl이고, User-Agent를 Windows의 Chrome으로 **지어 붙였을** 뿐입니다. User-Agent는 보내는 쪽이 마음대로 쓰는 글자예요(2부의 HTTP 회차). 운영체제 추정은 단서로만 쓰고, 단말의 기록으로 확인하세요.
    - 이번에는 User-Agent가 근거였지만, NetworkMiner는 TTL·TCP 창 크기·옵션 순서, DHCP 요청 같은 패킷 특징을 **p0f, Satori, Ettercap** 같은 라이브러리의 지문 데이터베이스와 맞춰 보기도 해요. 그때는 추정마다 **확률(%)**이 붙는데, 높은 확률도 "그 지문과 비슷하다"는 뜻일 뿐이에요. 관찰할 것이 적을수록(패킷 몇 개, 수집 지점에서 멀리 떨어진 호스트) 틀리기 쉬워요.
- **"MAC: 000000000000, NIC Vendor: XEROX CORPORATION"**: 루프백 장치에서 캡처해서 이더넷 주소가 모두 0이었고, 도구가 그 값을 제조사 목록에서 찾아 Xerox라고 보여 준 거예요. 실제 사건에서도 **캡처 지점이 라우터 너머**라면 MAC은 라우터의 것이고, VPN이나 터널 안이라면 MAC이 없을 수 있어요. MAC과 제조사는 캡처 지점과 같은 구간에 있을 때만 의미가 있습니다.
- **"Hostname: WS-0631"**: 4.2강의 메일 세션에서 클라이언트가 `EHLO WS-0631`이라고 밝힌 것을 가져왔어요. 이것도 자기소개예요.

한편 **질의한 DNS 이름**(없는 이름 `updates-adobe.example.com` 포함)과 **JA3·JA4 지문**은 바로 쓸 만한 단서예요. JA3 해시가 두 개인 것은 이 호스트에서 TLS를 쓴 프로그램이 두 개(curl의 HTTPS, 4.2강의 파이썬 메일 클라이언트의 STARTTLS)였기 때문입니다. JA3·JA4는 "어떤 TLS 라이브러리와 설정으로 접속했는가"를 요약한 값이라, 같은 악성 코드가 여러 PC에서 같은 값을 남기는 경우가 많아요. 5부에서 자세히 다뤄요.

### 4.4 Files: 꺼낸 파일과 폴더 구조 { #files }

![NetworkMiner Files 탭. 14개 파일. SMTP로 온 scan_0001.pdf, Scanneddoc.eml, logo.png, Q3_statement.html, 3.eml, ReLunch.eml, HTTP로 받은 index.html, logo.png, banner.png, index.html, login.html, AdobeUpdate.exe, FTP의 budget-2027.zip, notes.txt](../../../assets/network-forensics/networkminer-files.png){ loading=lazy }

**(직접 실행 결과)** 꺼낸 파일이 디스크에 쌓인 모습과, 원본 파일과의 SHA-256 비교예요.

```text
$ cd ~/.local/share/NetworkMiner/AssembledFiles; find . -type f -not -path './cache*' | sort | xargs sha256sum
b2fef044583bef77281ebe09809d03a46afcc844e49c579778002de5da47f23c  10.10.1.26/TCP-587/3.eml
786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855  10.10.1.26/TCP-587/Q3_statement.html
7d8add4a2a1a86e4f3e75e4c430711e00e166b28a52c795ba09908c3a6cb6d99  10.10.1.26/TCP-587/ReLunch.eml
75790ab907de9d244e06e3ad0b103e2d218838ef921134abdfec8bede3172c0d  10.10.1.26/TCP-587/Scanneddoc.eml
59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15  10.10.1.26/TCP-587/logo.png
d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc  10.10.1.26/TCP-587/scan_0001.pdf
c64f37514fd1d339d947fae8f84c8deb56654846c58164990a348d2cfa1ac528  10.10.1.30/TCP-50002/budget-2027.zip
ab97525f7b2b8593f1659896f22094058c7dc901074caa72b8c343fe298188a3  10.10.1.30/TCP-50003/notes.txt
911df244c1e1f4f2afcb3600480c800a327caa48e2a5fe26a194b89edcdce593  10.10.1.80/TCP-80/AdobeUpdate.exe
860b53ed6ea6a0cf602fae632cfcd28dbcf637f85a8bee28d2ee9c6cc9081669  10.10.1.80/TCP-80/admin/index.html
676c74ee59460a7039e82be7fa3b1da2e72f0857225f19ee7b77717e981d7031  10.10.1.80/TCP-80/banner.png
73c413703922d5824268376c863fc68181d699ff86669206bd86066b82a4bf32  10.10.1.80/TCP-80/index.html
9db63badfe22ae317bb182ea4389178c45c2c003cced7362b283e97effbc348f  10.10.1.80/TCP-80/login.html
7e0fd5a4a160cd9e294b84249fdce43e8ee9ac2fe677d9a1baf2f1aa6f83b5a1  10.10.1.80/TCP-80/logo.png

$ sha256sum www/AdobeUpdate.exe www/logo.png www/banner.png ftp/budget-2027.zip ftp/notes.txt
911df244c1e1f4f2afcb3600480c800a327caa48e2a5fe26a194b89edcdce593  www/AdobeUpdate.exe
7e0fd5a4a160cd9e294b84249fdce43e8ee9ac2fe677d9a1baf2f1aa6f83b5a1  www/logo.png
676c74ee59460a7039e82be7fa3b1da2e72f0857225f19ee7b77717e981d7031  www/banner.png
c64f37514fd1d339d947fae8f84c8deb56654846c58164990a348d2cfa1ac528  ftp/budget-2027.zip
ab97525f7b2b8593f1659896f22094058c7dc901074caa72b8c343fe298188a3  ftp/notes.txt
```

옮겨진 파일은 모두 원본과 해시가 같았어요. 메일 첨부 세 개의 해시도 4.2강에서 파이썬과 Zeek로 얻은 값과 같습니다. 이 결과에서 읽을 것이 몇 가지 있어요.

- **폴더는 `서버 IP/프로토콜-포트/`**&#8203;예요. 그런데 이것은 **파일이 흐른 방향이 아니에요.** `notes.txt`는 PC가 FTP 서버로 **올린** 파일인데도 `10.10.1.30/TCP-50003/` 아래에 있습니다. Files 탭의 Source host가 `10.10.6.31`이라는 것을 봐야 "올렸다"는 걸 알 수 있어요. FTP 파일은 제어 연결(21)이 아니라 **데이터 연결의 포트**(50002, 50003) 폴더에 들어갔다는 점도 3.7강과 이어져요.
- **오류 페이지도 파일로 저장돼요.** `admin/index.html`(335 B)은 웹 서버가 돌려준 404 페이지, `login.html`(357 B)은 501(지원하지 않는 메서드) 페이지예요. "관리자 페이지를 받아 갔다"고 읽으면 안 됩니다. 파일 수를 셀 때는 HTTP 응답 코드를 함께 확인하세요.
- **이름 없는 메일은 제목으로 이름을 지어요.** `3.eml`은 한글 제목 `3분기 정산 내역 확인 요청`에서 ASCII 글자만 남긴 이름이에요. `Scanneddoc.eml`, `ReLunch.eml`도 제목의 앞부분입니다. 같은 이름의 파일이 여럿이면 구별이 어려우니, **프레임 번호와 해시**로 기록하세요.
- **시각은 UTC로** 보여 줘요. 무료판은 시간대를 바꿀 수 없어요(전문가판 기능). 보고서에 옮길 때는 시간대를 밝혀 적습니다.

### 4.5 Credentials: "성공 여부"는 도구가 다 알지 못해요 { #credentials }

![NetworkMiner Credentials 탭. scan-mfp/scan1234 Valid login Yes, yhan/Autumn-2026! Unknown, yhan/Winter-2026! Unknown, HTTP Cookie SESSIONID, HTTP jkim/Intranet!234, MIME/MultiPart jkim/Intranet!234, FTP partner01/Spring#2026](../../../assets/network-forensics/networkminer-credentials.png){ loading=lazy }

일곱 줄이 나왔어요. 평문 프로토콜이 얼마나 많은 것을 흘리는지 한눈에 보여 주는 탭입니다.

- **"Valid login"이 대부분 Unknown이에요.** 4.2강에서 `yhan`의 첫 시도(`Autumn-2026!`)는 서버가 `535`로 **거절**했고 두 번째(`Winter-2026!`)는 `235`로 **성공**했어요. 그런데 이 탭에는 둘 다 `Unknown`입니다. 이 표만 보고 "비밀번호 두 개가 노출됐다"고 쓰면 반쯤 틀려요. 성공 여부는 응답 코드로 직접 확인합니다.

    ```text
    $ tshark -r lab43.pcap -Y 'smtp.response.code in {235, 535}' -T fields -e frame.number -e ip.dst -e smtp.response.code
    20   10.10.7.50  235
    51   10.10.6.44  535
    53   10.10.6.44  235
    128  10.10.6.31  235
    ```

- **4.2강의 `OAUTHBEARER` 토큰(127번 프레임의 로그인)은 목록에 없어요.** 도구가 해석하지 않는 인증 방식은 조용히 빠집니다. "Credentials 탭에 없으니 노출된 계정은 없다"고 말할 수 없어요.
- **쿠키도 계정처럼** 나와요. 많은 웹사이트가 로그인 뒤 쿠키로 사용자를 알아보기 때문에, `SESSIONID` 값을 가진 사람은 그 세션이 살아 있는 동안 로그인한 사용자처럼 행동할 수 있어요. 비밀번호와 같은 무게로 다루고, 세션을 끊도록 알려야 합니다.
- 기본 인증(`HTTP`)과 폼 로그인(`MIME/MultiPart`라고 표시됨)에서 같은 계정이 두 번 나왔어요. 프로토콜 이름이 정확하지 않을 수 있으니 프레임 번호로 원래 패킷을 확인하세요.
- 보고서나 화면을 공유할 때는 위쪽의 **Mask Passwords**로 비밀번호를 가릴 수 있어요.

### 4.6 Messages와 한글 { #messages }

![NetworkMiner Messages 탭. 세 메일. 한글 From과 Subject가 ???로 보이고, 본문도 ?????. 로 보인다. 첨부 목록에 logo.png, Q3_statement.html, 3.eml](../../../assets/network-forensics/networkminer-messages.png){ loading=lazy }

메일 세 통의 머리글, 본문, 첨부가 정리돼요. 다만 이 환경(Ubuntu 24.04, Mono 6.8, 한중일 글꼴을 설치한 뒤에도)에서는 **한글 보낸 사람, 제목, 본문이 모두 `?`로** 보였어요. 원인이 NetworkMiner의 해석인지 Mono의 화면 표시인지는 확인하지 못했고, Windows에서는 다를 수 있습니다. 어느 쪽이든 결론은 같아요. 한글 메일은 꺼낸 `.eml`을 4.2강의 파이썬 스크립트로 열어 확인하세요. 도구 화면에서 글자가 깨졌다는 것을 "제목이 없었다"로 읽으면 안 됩니다.

### 4.7 결과를 정리하면 { #lab-summary }

30분 안에 팀장에게 보고할 내용은 이렇게 정리돼요.

- `WS-0631`은 사내 웹 서버에서 `AdobeUpdate.exe`(SHA-256 `911df244…`)를 받았다. 내려받은 곳은 Adobe가 아니라 `intranet.corp.example`이다. 같은 시간에 없는 이름 `updates-adobe.example.com`을 질의했다(NXDOMAIN). → 파일 분석과, 사내 웹 서버에 이 파일을 누가 올렸는지 조사가 필요하다.
- 평문으로 노출된 계정: 사내 웹 `jkim`(기본 인증과 폼), 협력업체 FTP `partner01`, 세션 쿠키 하나. → 비밀번호 변경, 세션 끊기.
- 협력업체 FTP에 `notes.txt`(42 B)를 **올렸다**. 내용은 회의 메모다. → 협력업체 FTP로 자료를 내보내는 것이 업무상 정상인지 확인.
- 이 PC가 HTTPS로 접속한 `cdn.example.net`은 SNI와 JA3·JA4만 보이고 내용은 알 수 없다.

## 5. 큰 캡처: 먼저 줄이고 연다. CapLoader의 역할 { #scale }

NetworkMiner는 꺼낼 수 있는 것을 모두 꺼내 디스크에 쓰기 때문에, **큰 캡처에서는 느려요.** 이 실습처럼 작은 파일은 몇 초면 끝나지만, 수십 GB의 캡처를 통째로 넣는 것은 맞지 않습니다. 그래서 흔히 쓰는 흐름은 이래요.

1. 플로우(3부), Zeek 로그(2부), 경보 등으로 **볼 호스트와 시간대를 먼저 좁힌다.**
2. BPF로 그 부분만 잘라 낸다. 예: `tcpdump -r 큰캡처.pcap -w ws0631.pcap 'host 10.10.6.31'`. (`tcpdump -w`는 pcap 형식으로 쓰므로 무료판에서 바로 열려요.)
3. 줄인 파일을 NetworkMiner로 열어 물건을 꺼낸다.

내부 조사, 실시간 대응, 감염 PC 하나의 비콘 분석에는 아주 좋지만, 조직 전체에서 오래 숨어 있는 공격자를 찾는(헌팅) 규모의 데이터를 혼자 감당하는 도구는 아니에요. 그 규모는 4.10~4.11강의 Arkime 같은 색인형 도구의 몫입니다.

**CapLoader.** 같은 회사가 만든 **CapLoader**는 바로 1~2단계를 위한 GUI예요. 큰 캡처(여러 GB)를 읽어 **플로우 단위로 색인**하고, 호스트나 프로토콜, 플로우를 골라 그 패킷만 NetworkMiner나 Wireshark로 넘깁니다. 일종의 "데이터 줄이기용 GUI"라고 할 수 있어요. 포트와 상관없이 프로토콜을 알아보고, 일정한 간격으로 반복되는 플로우(비콘)를 찾는 기능도 있습니다. Windows 프로그램이고, 기능이 제한된 체험판이 있어요. 이번 실습 환경(Linux)에서는 돌려 보지 않았습니다.

!!! info "[보충] CapLoader 2.x (확인: 2026-12-10)"
    2025년 6월의 2.0에서 QUIC의 SNI와 JA3·JA4 추출, ThreatFox 지표와의 대조 경보, 사용자가 정의하는 프로토콜, TCP MSS로 VPN 추정 등이 더해졌고, 2026년 5월 27일의 2.1.0에서는 여러 패킷에 나뉜 큰 TLS ClientHello(양자 내성 키 교환, ECH를 쓰는 경우)를 다시 조립해 SNI와 지문을 뽑는 기능 등이 더해졌어요. 포트와 상관없는 프로토콜 식별은 상용판 기능입니다. 근거: [CapLoader 2.0 Released](https://netresec.com/?b=256dbbc), [CapLoader 2.1.0 Released](https://netresec.com/?b=265c041).

Linux에서 비슷한 일을 하려면, `tshark -q -z conv,tcp`로 대화 목록을 보고 고른 뒤 `tcpdump`나 `editcap`으로 잘라 내는 방법이 가장 단순해요(1부, 3.5강). 규모가 커지면 Arkime가 그 역할을 합니다.

## 6. 실제 조사에서의 해석 { #in-practice }

- **도구의 표는 "출발점 목록"이에요.** 파일 목록, 계정 목록, 운영체제 추정을 그대로 보고서에 옮기지 말고, 중요한 줄은 **프레임 번호로 원래 패킷을 확인**하세요. 이번 실습에서만 운영체제, MAC 제조사, 로그인 성공 여부, 파일의 방향, 한글 표시에서 다섯 가지 함정이 나왔어요.
- **원본과 사본을 구별해요.** pcapng 원본, 변환한 pcap, 꺼낸 파일 각각의 해시를 기록하고, 어느 것으로 무엇을 했는지 적습니다.
- **격리된 환경에서 돌려요.** 꺼낸 파일은 진짜 악성 코드일 수 있어요. 분석용 가상 머신에서, 네트워크와 공유 폴더를 막고, 꺼낸 파일을 더블클릭하지 마세요. 폴더를 열어 해시를 구하고 `file`로 형식을 보는 것부터 합니다.
- **"없다"는 도구 기준이에요.** 도구가 해석하지 않는 프로토콜, 암호화된 세션, 잘린 캡처의 파일은 목록에 없어요. "Files 탭에 없음"은 "옮겨지지 않았음"이 아닙니다.

## 7. 정리 { #summary }

- 자동 추출 도구는 세션을 다시 조립해 파일, 그림, 메일, 계정, DNS, 호스트 정보를 정리해 줘요. 빠르지만, 운영체제·성공 여부·방향 같은 **추측**이 섞여 있습니다.
- NetworkMiner 3.2 무료판은 pcap을 읽고 파일을 `~/.local/share/NetworkMiner/AssembledFiles/서버IP/프로토콜-포트/`(Windows는 `%LocalAppData%\NetworkMiner\`)에 써요. **[변경됨]** 3.0부터 출력 경로가 바뀌었고 Anomalies 탭이 없어졌어요.
- **[주의]** 무료판은 pcapng를 열지 못해요. 변환하면 나노초가 마이크로초로 잘리고 pcapng만의 정보가 사라지니, 원본은 따로 보관해요.
- 이번 실습에서 확인한 함정: 운영체제를 User-Agent 하나로 정함, 루프백·라우터 너머의 MAC과 제조사, 실패한 로그인도 `Unknown`, 해석하지 않는 인증(OAUTHBEARER)은 빠짐, 폴더 이름은 방향이 아님, 오류 페이지도 파일, 한글이 `?`로 표시됨, 시각은 UTC 고정(무료판).
- 큰 캡처는 먼저 줄이고 연다. CapLoader는 플로우 색인으로 줄이기를 돕는 Windows용 GUI이고, Linux에서는 `tshark -z conv`와 `tcpdump`/`editcap`, 큰 규모에서는 Arkime가 그 역할을 해요.

## 복습 문제 { #review }

**문제 1. (pcapng)** 동료가 Wireshark로 저장한 `incident.pcapng`를 NetworkMiner 무료판에 넣었더니 경고 창만 뜨고 아무것도 나오지 않았다고 해요. 어떻게 하라고 알려 줄까요? 주의할 점은?

??? success "정답과 해설"
    무료판은 pcapng를 읽지 못해요. `editcap -F pcap incident.pcapng incident.pcap`(또는 `tshark -F pcap`)으로 바꿔서 열면 됩니다. 다만 바꾸면 시각이 마이크로초로 잘리고 패킷 주석과 인터페이스 정보 같은 pcapng만의 정보가 사라져요. 원본 pcapng는 그대로 두고, 변환본의 해시와 변환 명령을 기록한 뒤 작업 사본으로만 쓰세요.

**문제 2. (운영체제)** Hosts 탭에 `10.10.6.77 (Windows)`라고 나와요. 동료가 "공격자 PC는 Windows"라고 보고서에 쓰려고 해요. 무엇을 확인해야 할까요?

??? success "정답과 해설"
    펼쳐서 **무엇을 근거로** Windows라고 했는지 봐야 해요. 이번 실습처럼 User-Agent 하나가 근거라면, 그것은 보내는 쪽이 지어 쓸 수 있는 글자예요. TTL·TCP 창 크기 같은 지문도 캡처 지점과 중간 장비(NAT, 프록시)에 따라 바뀝니다. 도구의 추정은 "Windows로 보이는 특징이 있다" 정도로 적고, 단말의 기록이나 다른 근거로 확인하세요.

**문제 3. (방향)** Files 탭이 아니라 폴더만 보고 동료가 "`AssembledFiles/203.0.113.40/TCP-21000/` 아래에 `customers.csv`가 있으니 외부 서버에서 받은 파일"이라고 말해요. 맞나요?

??? success "정답과 해설"
    폴더 이름은 **서버 쪽 IP와 포트**일 뿐 파일이 흐른 방향이 아니에요. 이번 실습에서도 PC가 **올린** `notes.txt`가 FTP 서버 IP 폴더에 있었어요. Files 탭의 Source host와 Destination host, 또는 FTP 제어 연결의 `RETR`(받음)·`STOR`(올림)을 확인해야 합니다. 이 경우 `customers.csv`가 `STOR`로 올라갔다면 받은 것이 아니라 **유출**일 수 있어요.

**문제 4. (계정)** Credentials 탭에 같은 계정의 비밀번호가 세 개 나오고, 모두 Valid login이 Unknown이에요. 무엇을 할까요?

??? success "정답과 해설"
    각 줄의 프레임과 바로 뒤 서버 응답을 확인해 성공과 실패를 가려요. SMTP라면 `235`/`535`, FTP라면 `230`/`530`, HTTP라면 응답 코드와 이어지는 동작(리디렉트, 쿠키 발급)을 봅니다. 실패한 비밀번호가 여러 개라면 추측 공격일 수 있고, 성공한 것이 있다면 그 계정은 노출된 것으로 보고 조치해요. 또 도구가 해석하지 않는 인증 방식이 있을 수 있으니, 이 탭에 없다고 노출이 없다고 하지는 않습니다.

**문제 5. (규모)** 경계에서 하루에 200 GB씩 쌓이는 전체 패킷 캡처가 있어요. 일주일치에서 의심 PC 하나의 파일 다운로드를 찾고 싶어요. NetworkMiner에 일주일치를 모두 넣으면 될까요?

??? success "정답과 해설"
    맞지 않아요. NetworkMiner는 모든 파일을 꺼내 쓰기 때문에 큰 데이터에서는 매우 느립니다. 먼저 플로우나 Zeek 로그, 프록시 로그로 그 PC와 관심 시간대를 좁히고, `tcpdump -r … -w … 'host 그PC'`처럼 BPF로 잘라 낸 작은 pcap을 여세요. 잘라 낼 파일을 고르는 일은 CapLoader(Windows)나 Arkime 같은 색인형 도구가 도와줘요.

**문제 6. (한글)** Messages 탭에 제목이 `?? ?? ??`로 보이는 메일이 있어요. 이것으로 알 수 있는 것과 없는 것은?

??? success "정답과 해설"
    제목에 ASCII가 아닌 글자(한글 등)가 있었다는 것까지는 짐작할 수 있지만, 내용은 알 수 없어요. 이번 실습에서는 Linux의 Mono 환경에서 한글이 `?`로 보였습니다. 꺼낸 `.eml`을 파이썬 `email` 라이브러리(4.2강의 스크립트) 같은 다른 도구로 열어 encoded-word를 풀어 확인하세요. 화면에 글자가 깨져 보인다는 것을 "제목이 없었다"나 "이상한 메일"의 근거로 쓰면 안 됩니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: NetworkMiner 3.2 무료판, Mono 6.8.0.105, Xvfb, dumpcap·tshark·editcap·mergecap 4.2.2, 파이썬 3.13(`http.server`), pyftpdlib, dnspython, OpenSSL 3.0.13, curl. 실행 결과는 2026-12-10 오후(KST)에 얻었습니다.
- Netresec, [NetworkMiner 제품 페이지](https://www.netresec.com/?page=NetworkMiner)(무료판과 전문가판 기능, 3.2 변경 기록), [NetworkMiner 3.0 Released](https://www.netresec.com/?page=Blog&month=2025-04&post=NetworkMiner-3-0-Released), [How to Install NetworkMiner in Linux](https://www.netresec.com/?page=Blog&month=2025-04&post=How-to-Install-NetworkMiner-in-Linux). 확인: 2026-12-10.
- Netresec, [CapLoader 2.0 Released](https://netresec.com/?b=256dbbc), [CapLoader 2.1.0 Released](https://netresec.com/?b=265c041). 확인: 2026-12-10.
- 이 시리즈의 [4.2강](smtp-dialogue.md)(메일 캡처와 계정), [3.7강 FTP](../part-3/ftp.md)(데이터 연결), [3.10강](../part-3/lab-smb-file-recovery.md)(파일을 꺼낸 뒤 개수와 해시 맞추기).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 서버, 트래픽, 캡처는 직접 만들고 실행했으며, NetworkMiner 화면은 이 환경에서 직접 갈무리했습니다. 사례와 계정, 주소는 가상입니다.
