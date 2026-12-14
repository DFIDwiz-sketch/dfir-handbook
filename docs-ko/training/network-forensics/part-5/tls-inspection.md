---
title: "5.7강 — 기업의 TLS 검사: 가로채기 프록시, 인증서 고정, Certificate Transparency"
tags:
  - training
  - network-forensics
  - tls
  - proxy
  - polarproxy
---

# 5.7강 — 기업의 TLS 검사: 가로채기 프록시, 인증서 고정, Certificate Transparency { #tls-inspection }

!!! abstract "이번 회차의 범위"
    - 방어 쪽의 "중간자": 프록시, NSM, IDS·DLP가 무엇을 보고, 암호화가 무엇을 막는지
    - 약한 키, 약한 키 교환, **다운그레이드**: 암호를 깨지 않고 우회하는 길과 TLS의 대책
    - **TLS 검사 장비**&#8203;의 종류(웹 프록시, 차세대 방화벽, 복호화 탭)와 **동적 인증서 발급** 원리
    - 실습: PolarProxy로 회사 TLS 검사 프록시를 꾸미고, **가로챈 연결과 아닌 연결을 구별**하기, 복호화 pcap 읽기, 개인정보 예외와 고정 앱의 자동 예외 확인(직접 실행)
    - **인증서 고정(pinning)**, 사라진 HPKP, **Certificate Transparency**가 TLS 검사와 어떻게 얽히는지
    - 법·개인정보 문제와 범위 정하기, 그리고 복호화할 수 없을 때 남는 것

!!! note "실습 환경과 표기"
    5.5강의 실습 사이트 10개(파이썬 TLS 서버, 지어낸 공개 인증 기관 "Example Trust")를 루프백에 다시 띄우고, NETRESEC의 **PolarProxy 2.0.2**(무료 판, 2026-09-08 공개)를 HTTP CONNECT 프록시로 앞에 세웠어요. 클라이언트는 curl 8.5.0(OpenSSL 3.0.13), 파이썬 3.13, `openssl s_client`, 분석은 tshark 4.2.2로 했어요. 모든 프로그램이 한 컴퓨터(`127.0.0.1`)에서 돌아서 주소는 모두 같고, 포트로 구간을 구별해요(8080 = PC↔프록시, 44301~44310 = 프록시↔사이트). **(직접 실행 결과)**&#8203;는 2026-12-14 오후(KST)에 얻었어요. 몇 군데의 **(예시 출력)**&#8203;은 설명을 위해 꾸민 것이고, 실행 결과가 아니에요. 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황: 회사가 TLS 검사를 켰다 { #situation }

**(가상 사례)** 회사가 사용자 구역의 HTTPS를 **검사 프록시**&#8203;로 보내기로 했어요. 보안팀은 복호화된 트래픽을 pcap으로 받아 기존 도구(Zeek, Arkime 등)로 분석할 수 있게 됐어요. 조사 담당자로서 알아야 할 것이 있어요.

1. 어떤 연결이 **가로채졌고** 어떤 연결은 **그대로 통과**&#8203;했는지 어떻게 아나?
2. 프록시 바깥쪽(인터넷 쪽) 캡처는 무엇을 보여 주고, 무엇을 숨기나?
3. 복호화되지 않는 연결(개인정보 예외, 고정 앱)은 어떻게 남나?
4. 이런 검사를 어디까지 해도 되나?

## 2. 방어 쪽의 중간자 { #defensive-mitm }

5.6강에서 중간자는 공격자와 조사자가 모두 쓰는 기법이라고 했어요. 회사 네트워크에는 원래부터 **트래픽을 들여다보는 장비**&#8203;가 많아요.

| 장비 | 하는 일 | 암호화되면 |
| --- | --- | --- |
| 포워드 프록시 | PC의 요청을 대신 보내고 URL·DNS·IP·MIME·키워드로 거르거나 막음. 발전된 제품은 비콘 같은 패턴도 봄 | HTTPS는 CONNECT 목적지와 SNI 정도만 보여요 |
| NSM(네트워크 보안 모니터링) | Zeek처럼 프로토콜 메타데이터를 미리 기록해 두는 방식. 서명을 찾기보다 기록을 쌓는 쪽 | TLS 핸드셰이크 필드, 크기와 시간만 남아요 |
| IDS | 주로 **들어오는** 트래픽에서 알려진 악성 패턴(서명)을 찾음 | 내용 서명은 못 써요 |
| DLP(데이터 유출 방지) | 주로 **나가는** 트래픽에서 민감 정보 패턴(주민등록번호, 기밀 표시 등)을 찾음 | 내용 검사를 못 해요 |

암호화는 **들여다보지 못하게** 만든 기술이니, 이 장비들은 대부분 무력해져요. 남는 선택지는 크게 둘이에요. **암호를 약하게 만들거나**(3절), **암호화가 끝나는 지점에 서서 풀었다가 다시 암호화**&#8203;하는 거예요(4절 이후).

## 3. 약한 키, 약한 키 교환, 다운그레이드 { #weak-crypto }

### 3.1 약한 키 { #weak-keys }

좋은 암호 알고리즘은 모든 키가 똑같이 강하도록 설계해요. 예외가 아주 적으면 설계에서 그 키를 피하면 되지만, 많으면 결함이에요. 예를 들어 DES에는 암호화와 복호화가 같은 동작이 되는 **약한 키 4개**(그리고 서로 짝을 이루는 준약한 키 12개)가 알려져 있어요.

악성코드 제작자는 더 흔하게 스스로 키를 약하게 만들어요.

- **사전 단어를 키로** 써요. 사전 공격으로 찾을 수 있어요.
- 키 공간의 **일부만** 써요. 예를 들어 32비트 자리에 20비트짜리 키를 넣고 나머지를 `0x00`으로 채우면 찾아야 할 범위가 크게 줄어요.
- **키를 프로그램에 박아 넣거나**, 키를 **다른 경로로 평문 전송**&#8203;해요. 키 교환이 약하면 키가 아무리 강해도 소용없어요.

이런 약점은 5.8~5.9강(프로토콜 분석)에서 실제로 노려요.

### 3.2 다운그레이드 { #downgrade }

중간에 선 장비가 클라이언트의 암호 스위트 목록을 **약한 것 하나로 바꿔치기**&#8203;하면, 양쪽이 약한 암호로 합의하게 만들 수 있어요. 이것이 다운그레이드 공격이에요. 지금의 TLS에는 대책이 들어 있어요.

- **TLS 1.3의 핸드셰이크 서명**: 서버가 핸드셰이크 전체에 서명(CertificateVerify)하고 양쪽이 Finished로 확인하니, 중간에서 목록을 바꾸면 들켜요.
- **다운그레이드 표시**: TLS 1.3을 지원하는 서버가 1.2 이하로 합의할 때 Server Random 마지막 8바이트에 `DOWNGRD`로 시작하는 표시값을 넣어요(RFC 8446 4.1.3). 1.3을 아는 클라이언트는 이 값을 보고 공격을 알아채요.
- **TLS_FALLBACK_SCSV**(RFC 7507): 예전 클라이언트가 "재시도"로 버전을 낮출 때 이를 알려, 서버가 부당한 하향을 거부하게 해요.

그래서 오늘날 정상적인 TLS 검사 장비는 다운그레이드가 아니라 **연결을 끊고 두 개로 나누는**(4절) 방식을 써요.

## 4. TLS 검사 장비 { #inspection-products }

### 4.1 동작 원리 { #how-it-works }

TLS 검사(가로채기) 장비는 PC와 서버 사이에서 **PC에게는 서버인 척, 서버에게는 클라이언트인 척** 해요.

1. PC가 `www.bookshop.example`에 접속하려 해요. 장비가 연결을 받아요.
2. 장비가 진짜 서버에 **따로 TLS 연결**&#8203;을 맺고 서버 인증서를 받아 확인해요.
3. 장비는 그 이름으로 **인증서를 즉석에서 만들어**(동적 인증서 발급), **회사 자체 루트 인증 기관**&#8203;으로 서명해 PC에게 내밀어요.
4. 회사가 관리하는 PC는 이 회사 루트를 **신뢰 목록에 미리 넣어 두었기** 때문에 경고 없이 연결돼요.
5. 장비는 양쪽 암호를 모두 풀 수 있으니, 가운데에서 평문을 검사·기록하고 다시 암호화해 넘겨요.

핵심은 **신뢰 목록을 회사가 관리한다**는 점이에요. 신뢰 목록을 못 건드리는 외부 공격자가 같은 일을 하려면 공개 인증 기관을 속이거나 뚫어야 해요. 2011년 Comodo와 DigiNotar 인증 기관이 뚫려 가짜이지만 "유효한" 인증서가 발급된 사건이 큰 충격을 준 이유예요(DigiNotar는 그 뒤 신뢰가 취소돼 파산했어요).

### 4.2 장비의 종류 { #product-types }

| 분류 | 예 | 특징 |
| --- | --- | --- |
| 웹 프록시 | Zscaler(클라우드), Broadcom(옛 Symantec·Blue Coat)의 웹 보안 제품, Forcepoint, 오픈소스 Squid(`ssl_bump`) | HTTPS 중심. 프록시 로그에 URL까지 남아요(1.3강) |
| 방화벽·차세대 IPS | Palo Alto Networks, Cisco(옛 Sourcefire 계열, Firepower → Secure Firewall) 등 | 경로에 서 있는 장비가 정책에 따라 복호화 |
| 복호화 탭 | Gigamon 등 상용 제품, **NETRESEC PolarProxy**(무료 판 있음) | 복호화한 평문을 **pcap이나 스트림**&#8203;으로 내보내 Arkime·Zeek 같은 기존 도구에 그대로 넣을 수 있음. 조사·보안 운영에 맞춤 |

일부 제품은 SSH/SCP, SFTP 같은 다른 암호 프로토콜도 다뤄요. 상용 제품은 성능과 여러 기능의 통합에, 오픈소스는 투명성과 비용에 강점이 있어요.

## 5. 실습: TLS 검사 프록시 뒤에서 무엇이 보이나 { #lab }

### 5.1 실습 구성 { #lab-setup }

PolarProxy를 회사 HTTPS 프록시(`127.0.0.1:8080`)로 띄우고, 다섯 가지 접속을 했어요.

| 순서 | 클라이언트 | 사이트 | 기대 |
| --- | --- | --- | --- |
| 1 | curl | `www.bookshop.example` | 검사(복호화) |
| 2 | curl(TLS 1.2까지만) | `www.news-today.example` | 검사, 인증서가 평문으로 보임 |
| 3 | curl, 검색어 POST | `docs.cloudsuite.example` | 검사 |
| 4 | curl | `sync.vaultbox.example`(비밀번호 금고) | **개인정보 예외**(`--bypassexact`) |
| 5 | 파이썬 "채팅 앱" 두 번 | `api.teamchat.example` | 앱이 **자기 CA 묶음만 믿어서** 첫 연결 실패 → 자동 예외(`--bypassonfail`) → 두 번째 성공 |

회사 PC의 신뢰 목록(`company-trust.pem`)에는 공개 루트(실습용 Example Trust)와 프록시 루트를 함께 넣었어요. 채팅 앱은 자기가 가져온 CA 묶음만 써요(가장 단순한 형태의 고정).

??? example "cap57.sh — 사이트, 프록시, 클라이언트 실행과 캡처"
    ```sh
    #!/bin/sh
    # Lesson 5.7 capture: lab sites from 5.5, PolarProxy as the company's inspecting HTTPS proxy, a few clients.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    for n in www.news-today.example www.bookshop.example docs.cloudsuite.example api.teamchat.example sync.vaultbox.example; do
      grep -q " $n$" /etc/hosts || echo "127.0.0.1 $n" >> /etc/hosts; done
    rm -f decrypted57.pcap flows57.log wire57.pcap
    echo sync.vaultbox.example > bypass57.txt                 # privacy exception: the password vault
    pkill -f srv55.py; python3 ../55/scripts/srv55.py pki > srv.log 2>&1 &
    pp/PolarProxy --httpconnect 127.0.0.1:8080 --cacert cn:"Corp TLS Inspection CA" --leafcert sign \
      --bypassexact bypass57.txt --bypassonfail 1:3600 --autoflush 1 -w decrypted57.pcap -f flows57.log -x corp-inspect-ca.cer \
      > pp.log 2>&1 &
    sleep 4
    openssl x509 -inform der -in corp-inspect-ca.cer -out corp-inspect-ca.pem
    cat corp-inspect-ca.pem pki/trust.pem > company-trust.pem   # managed PCs trust the public roots plus the inspection CA
    tcpdump -q -i lo -s 0 -w wire57.pcap 'tcp port 8080 or tcp portrange 44301-44310' 2>/dev/null & T=$!
    sleep 1
    P="-s -x http://127.0.0.1:8080 --cacert company-trust.pem"
    curl $P https://www.bookshop.example:44304/basket -o /dev/null
    curl $P --tls-max 1.2 https://www.news-today.example:44303/today -o /dev/null   # an older client limited to TLS 1.2
    curl $P -d 'q=quarterly+report' https://docs.cloudsuite.example:44305/search -o /dev/null
    curl $P https://sync.vaultbox.example:44307/v2/sync -o /dev/null
    python3 scripts/pinned57.py https://api.teamchat.example:44306/v3/socket 127.0.0.1:8080 pki/trust.pem
    python3 scripts/pinned57.py https://api.teamchat.example:44306/v3/socket 127.0.0.1:8080 pki/trust.pem
    sleep 3; kill $T; sleep 1
    sleep 2; pkill -TERM -f PolarProxy; sleep 3; pkill -9 -f PolarProxy; pkill -f srv55.py
    ```

??? example "pinned57.py — 자기 CA 묶음만 믿는 채팅 앱"
    ```python
    # A chat app that ships its own CA bundle and trusts nothing else (a simple form of pinning).
    # Usage: pinned57.py <url> <proxy_host:port> <own_ca.pem>
    import ssl, sys, socket, urllib.parse
    url = urllib.parse.urlsplit(sys.argv[1]); ph, pp = sys.argv[2].split(":")
    ctx = ssl.create_default_context(cafile=sys.argv[3])          # only the vendor's own root
    s = socket.create_connection((ph, int(pp)), timeout=10)
    s.sendall(f"CONNECT {url.hostname}:{url.port} HTTP/1.1\r\nHost: {url.hostname}:{url.port}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += s.recv(4096)
    try:
        t = ctx.wrap_socket(s, server_hostname=url.hostname)
        t.sendall(f"GET {url.path} HTTP/1.1\r\nHost: {url.hostname}\r\nConnection: close\r\n\r\n".encode())
        print("connected:", t.recv(200).split(b"\r\n")[0].decode())
    except ssl.SSLError as e:
        print("refused:", e.reason)
    ```

프록시가 연결마다 내린 결정이에요.

**(직접 실행 결과)**

```text
$ grep -E 'Action|unknown_ca' pp.log | cut -c5-
8080] 127.0.0.1 -> www.bookshop.example:44304 Action: INSPECT
8080] 127.0.0.1 -> www.news-today.example:44303 Action: INSPECT
8080] 127.0.0.1 -> docs.cloudsuite.example:44305 Action: INSPECT
8080] 127.0.0.1 -> sync.vaultbox.example:44307 Action: BYPASS
8080] 127.0.0.1 -> api.teamchat.example:44306 decrypt_fail_errorcode 0x0A000418 (unknown_ca)
8080] 127.0.0.1 -> api.teamchat.example:44306 Action: BYPASS
```

세 개는 **INSPECT**(복호화), 금고는 예외 목록 때문에 **BYPASS**, 채팅 앱은 첫 연결에서 클라이언트가 `unknown_ca` 경고를 보내며 끊은 뒤 **BYPASS**&#8203;로 바뀌었어요. 앱 화면에는 첫 번째 `refused: CERTIFICATE_VERIFY_FAILED`, 두 번째 `connected: HTTP/1.1 200 OK`가 찍혔어요.

### 5.2 PC가 받은 인증서: 가로챈 연결 알아보기 { #lab-certificate }

같은 사이트에 **직접** 접속했을 때와 **프록시를 거쳐** 접속했을 때 받은 인증서를 비교했어요.

**(직접 실행 결과)**

```text
$ openssl s_client -connect 127.0.0.1:44304 -servername www.bookshop.example </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName -fingerprint -sha256 | grep -v X509v3
subject=CN = www.bookshop.example
issuer=O = Example Trust, CN = Example Trust DV CA 1
serial=03A45F02C8E17B3A
notBefore=Oct 19 22:40:07 2026 GMT
notAfter=Jan 17 22:40:06 2027 GMT
    DNS:www.bookshop.example, DNS:bookshop.example
sha256 Fingerprint=F4:3B:4C:2E:7A:58:DF:94:2D:95:5A:74:44:EA:87:D2:02:4B:C2:A6:D8:AB:D6:9D:F1:57:BE:0D:79:09:5A:DD
$ openssl s_client -proxy 127.0.0.1:8080 -connect www.bookshop.example:44304 -servername www.bookshop.example </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName -fingerprint -sha256 | grep -v X509v3
subject=CN = www.bookshop.example
issuer=CN = Corp TLS Inspection CA
serial=ADD83A82DCBC8642A0A7B315F432E373
notBefore=Oct 19 22:40:07 2026 GMT
notAfter=Jan 17 22:40:06 2027 GMT
    DNS:www.bookshop.example, DNS:bookshop.example
sha256 Fingerprint=6E:10:2E:93:90:FC:AB:7B:98:AD:D3:F1:63:65:CC:6E:16:F1:C0:83:62:1E:D3:23:12:C9:77:39:E3:DC:F4:72
```

PolarProxy는 기본적으로(`--leafcert clone`) 원래 인증서를 **베껴요.** 실습에서는 프록시가 실습용 공개 루트를 모르기 때문에 `--leafcert sign`(원래 인증서를 믿을 수 없어도 프록시 루트로 서명)을 줬는데, 결과에서 보듯 이때도 내용을 베꼈어요. 주체(CN), SAN, 유효 기간이 똑같아요. 다른 것은 **발급자**(`Corp TLS Inspection CA`), **일련번호**(무작위, 원래 번호까지 베끼는 `cloneserials` 옵션도 있음), **공개키**, 그래서 **지문**&#8203;이에요. 사용자가 브라우저 자물쇠를 눌러 이름과 날짜만 보면 차이를 모르지만, **발급자와 지문**&#8203;을 보면 바로 알아요.

**(직접 실행 결과)**

```text
$ openssl x509 -in corp-inspect-ca.pem -noout -subject -issuer -startdate -enddate -fingerprint -sha256
subject=CN = Corp TLS Inspection CA
issuer=CN = Corp TLS Inspection CA
notBefore=Dec 14 05:22:35 2023 GMT
notAfter=Dec 14 05:22:35 2036 GMT
sha256 Fingerprint=C5:DB:80:37:70:B9:10:41:1A:AB:88:E5:24:A6:89:BD:2B:4F:56:0B:C0:3C:36:70:33:B0:C0:EE:AC:1F:75:EA
$ openssl s_client -proxy 127.0.0.1:8080 -connect www.bookshop.example:44304 -servername www.bookshop.example -CAfile company-trust.pem </dev/null 2>/dev/null | grep -E '^ *[0-9] s:|^ +i:|Verify return code'
 0 s:CN = www.bookshop.example
   i:CN = Corp TLS Inspection CA
Verify return code: 0 (ok)
```

- 프록시 루트의 유효 기간 시작이 **생성 시각보다 3년 전**(2023-12-14)으로 잡혀 있어요. 이 실습 환경의 시계 기준으로 루트는 방금 만들어졌어요. 오래돼 보이게 만든 값이라, **루트의 날짜로 도입 시기를 추정하면 안 돼요.**
- 프록시가 PC에 보낸 체인은 **잎 인증서 하나**&#8203;뿐이에요(`0 s:`만 있음). PC는 신뢰 목록의 프록시 루트로 바로 검증해요(`Verify return code: 0 (ok)`).

PC 쪽에서 확인하려면 신뢰 목록에 회사 루트가 있는지 봐요. 아래는 형식을 보여 주는 예시예요.

**(예시 출력)**

```text
PS C:\> Get-ChildItem Cert:\LocalMachine\Root | ? Subject -like '*Inspection*' | ft Subject,NotBefore,Thumbprint
Subject                      NotBefore              Thumbprint
-------                      ---------              ----------
CN=Corp TLS Inspection CA    2023-12-14 오후 2:22:35  9F3C...E1A7
```

### 5.3 선 위의 모습: 두 구간의 지문 { #lab-two-legs }

프록시 앞(8080)과 뒤(443xx)의 Client Hello를 모두 뽑았어요.

**(직접 실행 결과)**

```text
$ tshark -r wire57.pcap -Y 'tls.handshake.type==1' -T fields -e tcp.dstport -e tls.handshake.extensions_server_name -e tls.handshake.ja4 | sort -k1,1n -k2
8080	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
8080	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
8080	docs.cloudsuite.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	sync.vaultbox.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	www.bookshop.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	www.news-today.example	t12d2807h2_d943125447b4_a44c6288192a
44303	www.news-today.example	t12d0909h2_6c807cedc4b4_0f0eab847d69
44304	www.bookshop.example	t13d1212h2_a538d02d76d5_f6eeaf393d2e
44305	docs.cloudsuite.example	t13d1212h2_a538d02d76d5_f6eeaf393d2e
44306	api.teamchat.example	t13d121100_a538d02d76d5_f6eeaf393d2e
44306	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
44307	sync.vaultbox.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
```

- **PC → 프록시 구간(8080)**: 각 프로그램의 지문이 그대로예요. curl은 5.3강과 같은 `t13d3112h2_...`, 파이썬은 `t13d171100_...`, TLS 1.2로 제한한 curl은 `t12d2807h2_...`.
- **프록시 → 사이트 구간(443xx), 검사한 연결**: 클라이언트가 누구든 **프록시의 지문**(`t13d1212h2_a538d02d76d5_...`)이에요. 바깥쪽 센서에서는 모든 PC가 프로그램 하나처럼 보여요(5.5강 문제 6). 흥미롭게도 TLS 1.2로 제한한 클라이언트 때는 프록시도 바깥에서 TLS 1.2(`t12d0909h2_...`)로 접속했어요. 클라이언트가 제시한 최고 버전을 따라간 것으로 보여요. 채팅 앱의 실패한 첫 연결도 ALPN이 없는 프록시 지문(`t13d121100_...`)이에요.
- **예외 처리된 연결(금고, 채팅 앱 두 번째)**: 바깥 구간에도 **클라이언트 원래 지문**&#8203;이 그대로 나가요. 프록시가 바이트를 그대로 넘기기 때문이에요. 바깥쪽 캡처에서 "프록시 지문이 아닌 연결"은 예외 처리된 연결이라는 단서가 돼요.

인증서가 평문으로 오가는 TLS 1.2 연결에서는 선 위에서도 차이가 보여요.

**(직접 실행 결과)**

```text
$ tshark -r wire57.pcap -Y 'tls.handshake.type==11' -T fields -e tcp.srcport -e x509sat.printableString -e x509sat.uTF8String -E occurrence=a -E aggregator=' | '
44303		Example Trust Example Trust DV CA 1 www.news-today.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
8080	Corp TLS Inspection CA www.news-today.example	
44307		Example Trust Example Trust DV CA 1 sync.vaultbox.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
8080		Example Trust Example Trust DV CA 1 sync.vaultbox.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
```

뉴스 사이트(TLS 1.2): 바깥 구간(44303)에는 진짜 체인(Example Trust DV CA 1 → 잎)이, 안쪽 구간(8080)에는 `Corp TLS Inspection CA`가 서명한 잎만 있어요. 예외 처리된 금고(TLS 1.2 서버)는 안쪽에서도 **진짜 체인**&#8203;이 보여요. Zeek을 프록시 안쪽에 두면 `x509.log`의 발급자로 검사 여부를 바로 셀 수 있어요(단, TLS 1.3 구간은 인증서가 암호화돼 안 보여요. 5.2강).

### 5.4 프록시가 남기는 기록 { #lab-flows }

PolarProxy의 흐름 기록(`-f`)은 연결마다 **안쪽 5-tuple, 바깥쪽 5-tuple, 도메인, 원래 서버 인증서 해시(SHA-1), 복호화 pcap의 5-tuple, 클라이언트 JA3, JA4**&#8203;를 남겨요. 앞부분의 시각 열과 복호화 5-tuple 열은 줄였어요.

**(직접 실행 결과)**

```text
$ cut -f2,3,4,5,7,8 flows57.log | tr -d '\r'
127.0.0.1:47424-127.0.0.1:8080	127.0.0.1:43806-127.0.0.1:44304	www.bookshop.example	04270cdc73d823b38012dd74d2c878ef9c4cb28a	0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47434-127.0.0.1:8080	127.0.0.1:34304-127.0.0.1:44303	www.news-today.example	0d731dedc81070316281da8ebf6c36a6a7aa2538	87b9bfc7da97115ed2276737b09f8d74	t12d2807h2_d943125447b4_a44c6288192a
127.0.0.1:47446-127.0.0.1:8080	127.0.0.1:52036-127.0.0.1:44305	docs.cloudsuite.example	0dac1e2fa1bbc6225078d7cd41adbf34feee813e	0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47456-127.0.0.1:8080	127.0.0.1:36640-127.0.0.1:44307	sync.vaultbox.example		0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47466-127.0.0.1:8080	127.0.0.1:55858-127.0.0.1:44306	api.teamchat.example		e8df55bdfa49d878dc07891c00a025ce	t13d171100_ab0a1bf427ad_8e6e362c5eac
```

- 안쪽(`...:8080`)과 바깥쪽(`...:44304`)의 출발지 포트가 달라요. **두 구간을 이어 주는 건 이 기록**&#8203;이에요. 바깥쪽 경보(위협 정보에 걸린 IP 등)를 받았을 때 어느 PC였는지 찾으려면 프록시 기록이 꼭 필요해요.
- 원래 서버 인증서 해시는 **검사한 연결에만** 있어요. 예외 처리한 연결은 프록시가 인증서를 확인하지 않아 비어 있어요.
- JA3·JA4는 **클라이언트(안쪽)** 지문이에요. 바깥 센서에서는 볼 수 없는 값을 프록시가 대신 남겨 줘요.

### 5.5 복호화 pcap { #lab-decrypted }

PolarProxy가 쓴 `decrypted57.pcap`은 평문 HTTP를 담은 **보통 TCP 세션 pcap**&#8203;이라, 일반 도구로 바로 읽혀요.

**(직접 실행 결과)**

```text
$ tshark -r decrypted57.pcap -Y http.request -T fields -e ip.src -e tcp.dstport -e http.host -e http.request.method -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value
127.0.0.1	44304	www.bookshop.example:44304	GET	/basket		
127.0.0.1	44303	www.news-today.example:44303	GET	/today		
127.0.0.1	44305	docs.cloudsuite.example:44305	POST	/search	q	quarterly report
```

검사한 세 연결의 요청이 평문으로 보이고, POST 본문의 검색어(`q=quarterly report`)까지 읽혀요. **예외 처리한 금고와 채팅 앱은 이 파일에 없어요.** 기본 설정에서는 예외 연결의 암호화된 바이트도 쓰지 않아요(`--writeall`을 주면 써요). 복호화 pcap만 보고 "그 PC는 그 시간에 HTTPS를 안 썼다"고 결론 내리면 틀려요.

### 5.6 예외 연결의 인증서 { #lab-bypass }

**(직접 실행 결과)**

```text
$ openssl s_client -proxy 127.0.0.1:8080 -connect sync.vaultbox.example:44307 -servername sync.vaultbox.example </dev/null 2>/dev/null | openssl x509 -noout -issuer
issuer=O = Example Trust, CN = Example Trust DV CA 1
```

예외 처리된 금고 사이트는 프록시를 거쳐도 **원래 공개 인증 기관**&#8203;의 인증서가 와요. 사용자 쪽에서 "이 사이트는 검사되지 않는다"를 확인하는 방법이기도 해요.

## 6. 인증서 고정(pinning) { #pinning }

**인증서 고정**&#8203;은 앱이 "이 서비스는 이 인증서(또는 이 공개키, 이 인증 기관)만 믿는다"는 정보를 **미리 갖고 있는** 방식이에요. 검사 프록시가 내미는 인증서는 그 값과 다르니 앱이 연결을 거부해요. 형태는 여러 가지예요.

- 공개키(SPKI) 해시를 앱에 넣어 두기
- 특정 중간·루트 인증 기관만 허용하기
- 이번 실습처럼 **자기 CA 묶음만** 쓰고 운영체제 신뢰 목록을 무시하기

모바일·데스크톱 앱에서 흔하고, 브라우저도 일부 자기 서비스에 고정을 써요. 그래서 TLS 검사를 하는 회사는 **고정 앱 목록**&#8203;을 예외로 둬요. 검사 제품 업체가 "검사와 호환되지 않는 앱 목록"을 공개하기도 해요. 흥미로운 점은 같은 서비스도 **전용 앱은 고정 때문에 실패하고 웹 브라우저 접속은 검사되는** 경우가 많다는 거예요. 실습의 `--bypassonfail`처럼 실패한 조합을 자동으로 예외로 돌리는 기능도 있어요.

조사자에게는 이게 두 가지 의미예요.

- 예외 목록과 자동 예외 기록은 **검사의 사각지대 목록**&#8203;이에요. 공격자가 그 도메인·앱을 흉내 내면 검사를 피할 수 있어요.
- 반대로, 고정 앱이 검사 프록시 뒤에서 **연결 실패를 반복**&#8203;하는 기록은 "그 PC에 그 앱이 있다"는 단서이기도 해요.

### 6.1 HPKP: 사라진 웹 표준 { #hpkp }

브라우저용 고정 표준이었던 **HTTP Public Key Pinning(HPKP)**&#8203;은 서버가 HTTP 헤더로 "앞으로 이 키만 믿어라"를 알리는 방식이었어요. 하지만 첫 접속이 이미 가로채졌다면 소용없고, 운영 실수 한 번에 사이트가 오랫동안 접속 불가가 되는 위험(그리고 공격자가 악용할 위험)이 커서 거의 쓰이지 않았어요. Chrome은 72(2019년)에서, Firefox도 그 뒤 제거해서 **지금은 주요 브라우저 어디에서도 지원하지 않아요.** 앱 안의 고정과는 다른 이야기예요.

## 7. Certificate Transparency { #certificate-transparency }

**Certificate Transparency(CT)**&#8203;는 공개 인증 기관이 발급한 인증서를 **누구나 볼 수 있는 추가 전용 로그**&#8203;에 올리게 하는 제도예요. 인증서에는 "로그에 올렸다"는 증표(SCT)가 붙고, 브라우저는 SCT가 없는 공개 인증서를 거부해요.

- Chrome은 2018년 4월 30일 이후 발급된 공개 인증서에 CT를 요구했고, Apple도 비슷한 정책을 쓰며, Firefox는 135(2025년 2월)부터 데스크톱에서 CT를 강제해요.
- **회사가 직접 설치한 루트**&#8203;로 발급한 인증서에는 CT를 요구하지 않아요. 그래서 TLS 검사 프록시는 CT 때문에 막히지 않아요.
- 반대로 2011년 사건처럼 **공개 인증 기관이 속아서** 가짜 인증서를 발급하면, CT 로그에 남아 도메인 주인이 발견할 수 있어요.

조사에서는 CT 로그(crt.sh 등 검색 서비스)를 **수동적 정보원**&#8203;으로 써요. 수상한 도메인의 인증서가 언제, 어느 인증 기관에서, 어떤 이름 묶음으로 발급됐는지 상대 서버에 접속하지 않고 알 수 있어요(5.5강의 "전날 발급된 인증서", 5.10강의 OPSEC).

## 8. 법·개인정보와 범위 { #legal }

TLS 검사는 기술보다 **법과 신뢰**&#8203;의 문제가 더 커요.

- 은행, 의료, 개인 메일 같은 사이트는 **개인정보가 있기 때문에** 암호화돼 있어요. 검사하면 회사가 직원의 사적인 정보를 보게 돼요.
- 그래서 보통 **분류 기반 예외**(금융, 의료 등)를 두고, 직원에게 미리 알리고(정책, 동의), 법무·개인정보 담당과 검토해요. 나라마다 통신비밀·개인정보 법이 다르니 일반론으로 판단하지 말고 확인해요.
- 많은 회사는 전체 검사 대신 **가장 중요한 구역**(서버 관리망, 연구 구역 등)에만 깊은 검사와 전체 캡처를 적용해 범위와 위험을 줄여요.
- 검사 장비 자체가 **가장 민감한 데이터가 모이는 곳**&#8203;이 돼요. 복호화 pcap과 프록시 루트 개인키를 증거·비밀 정보 수준으로 보호해요. 루트 개인키가 새면 회사 PC 전체에 대한 가짜 인증서를 만들 수 있어요.
- 성능도 문제예요. 암호화·복호화는 비싸서, 큰 규모로 하려면 전용 장비나 클라우드 서비스가 필요해요.

## 9. 복호화할 수 없을 때 남는 것 { #when-encrypted }

검사가 없거나 예외라서 복호화할 수 없어도 할 수 있는 일은 많아요. 지금까지 5부에서 다룬 것들이에요.

- **핸드셰이크 필드**: SNI, 버전, 암호 스위트, 인증서(TLS 1.2), JA3·JA4(5.2~5.5강)
- **NetFlow**: 내용과 관계없이 누가, 언제, 얼마나(3부)
- **프로토콜 분석·리버싱**: 구현의 약점(약한 키, 박힌 키)으로 암호를 풀 실마리(5.8~5.9강)
- **엔드포인트 로그**: 암호화는 양 끝에서 풀리니, 클라이언트·서버의 로그는 평문이에요

암호화가 조사를 "더 어렵게" 만든다기보다 **보는 곳을 바꾸게** 만든다고 생각하는 편이 맞아요.

## 10. 2026년 기준 보충 { #updates-2026 }

- **[보충] ECH와 검사 프록시**: ECH(5.2강)는 SNI를 숨겨서 **연결을 끊지 않는(투명) 장비**&#8203;의 도메인 기반 정책을 무력하게 만들어요. 연결을 끊고 다시 맺는 검사 프록시는 영향이 적다고 알려져 있어요. 투명 장비를 쓰는 회사는 ECH 연결을 막거나, Chrome·Edge의 `EncryptedClientHelloEnabled` 정책, Firefox의 ECH 끄기 정책으로 관리 PC의 ECH를 끄기도 해요.
- **[보충] TLS 1.3과 서버 개인키**: 예전에는 서버 개인키를 장비에 넣어 들어오는 트래픽을 수동으로 복호화하는 방식이 있었지만, TLS 1.3(항상 전방 비밀성)에서는 불가능해요(5.4강). 그래서 들어오는 트래픽도 종단(로드 밸런서 등)에서 풀거나 키 로그를 쓰는 쪽으로 바뀌었어요.
- **[보충] PolarProxy 2.0**: 2.0.2(2026-09)는 명령줄 옵션을 환경 변수로 줄 수 있고(`--helpenv`로 목록 확인), 바깥 연결을 SOCKS 프록시로 보낼 수 있어요(`--connect socks5:호스트:포트`). 무료 판은 하루 10 GB 또는 TLS 세션 1만 개까지 복호화하고, 그 뒤에는 복호화 없이 넘기기만 해요.

## 11. 정리 { #summary }

- 방어 장비 대부분은 암호화 앞에서 무력해요. 남는 길은 **약점을 노리기**(약한 키·키 교환)와 **양 끝 사이에서 끊어 풀기**(TLS 검사)예요. 다운그레이드는 지금의 TLS가 막아요.
- TLS 검사는 **회사가 신뢰 목록을 관리하기** 때문에 가능해요. 가로챈 연결은 **발급자·일련번호·공개키·지문**&#8203;이 다르고, 이름과 날짜는 같을 수 있어요.
- 프록시 바깥에서는 **모든 PC가 프록시 지문 하나**&#8203;로 보이고, 예외 연결만 원래 지문이 나가요. 두 구간을 잇는 건 **프록시 기록**&#8203;이에요.
- 복호화 pcap에는 **예외 연결이 없어요.** 고정 앱과 개인정보 예외는 검사의 사각지대예요.
- HPKP는 사라졌고, CT는 공개 인증서를 감시하지만 **회사 루트는 예외**&#8203;예요. CT 로그는 조사의 수동적 정보원이에요.

## 복습 문제 { #review }

**문제 1. (가로챈 연결 알아보기)** 직원이 "은행 사이트 자물쇠를 눌러 보니 이름과 날짜가 맞던데요?"라고 해요. 그 연결이 검사됐는지 어떻게 확인할까요?

??? success "정답과 해설"
    PolarProxy의 기본 방식처럼 검사 장비는 이름·SAN·유효 기간을 그대로 베낄 수 있어요. **발급자**(회사 검사 CA인지)와 **지문**(다른 망에서 직접 받은 인증서와 같은지)을 봐요. 체인이 잎 하나와 회사 루트로 끝나는지도 단서예요. 은행이 분류 기반 예외에 들어 있다면 원래 공개 인증 기관이 발급자로 보여요(실습 5.6절).

**문제 2. (바깥쪽 경보)** 인터넷 출구 센서가 위협 정보에 걸린 IP로 가는 HTTPS를 잡았는데, 출발지가 모두 프록시 주소예요. 어느 PC인지 어떻게 찾을까요?

??? success "정답과 해설"
    **프록시의 흐름 기록**&#8203;에서 바깥쪽 5-tuple(프록시 주소·포트 ↔ 그 IP:443)과 시각으로 줄을 찾고, 같은 줄의 **안쪽 5-tuple**&#8203;에서 PC 주소를 얻어요(실습 5.4절). 기록이 없으면 시각과 도메인으로 프록시 접근 로그를 찾아야 하는데 훨씬 부정확해요. 그래서 프록시 기록 보존 기간이 중요해요.

**문제 3. (복호화 pcap의 공백)** 복호화 pcap에서 어떤 PC의 17:00~17:30 사이 HTTPS가 하나도 없어요. "그 시간엔 HTTPS를 안 썼다"고 써도 될까요?

??? success "정답과 해설"
    **안 돼요.** 기본 설정에서 예외 처리한 연결(분류 예외, 고정 앱 자동 예외)은 복호화 pcap에 남지 않아요. 프록시 흐름 기록과 바깥쪽 캡처·NetFlow로 예외 연결이 있었는지 확인해야 해요. 쓰려면 "복호화 대상 연결은 없었다"까지만 써요.

**문제 4. (고정 앱)** 고정을 쓰는 앱은 검사를 피하니 공격자에게 유리할까요, 조사자에게도 쓸모가 있을까요?

??? success "정답과 해설"
    둘 다예요. 예외 목록은 **검사의 사각지대**&#8203;라 공격자가 그 도메인이나 앱의 지문을 흉내 내면 숨기 쉬워요. 하지만 고정 앱이 검사 뒤에서 남기는 **반복된 핸드셰이크 실패**(`unknown_ca` 등)는 그 PC에 어떤 앱이 깔렸는지 알려 주는 단서예요. 자동 예외 기록은 정기적으로 검토해서, 예외가 된 도메인이 정말 그 앱의 것인지 확인해요.

**문제 5. (CT)** "CT가 있으니 회사 검사 프록시도 곧 막히겠네요"라는 말은 맞을까요?

??? success "정답과 해설"
    **아니요.** 브라우저의 CT 요구는 **공개 인증 기관**&#8203;이 발급한 인증서에 적용되고, 회사가 직접 설치한 루트로 발급한 인증서에는 적용되지 않아요. CT가 막는 건 공개 인증 기관을 속이거나 뚫어서 만든 가짜 인증서예요.

**문제 6. (루트의 날짜)** 검사 루트 인증서의 유효 기간 시작이 3년 전이에요. "3년 전부터 검사를 했다"고 할 수 있을까요?

??? success "정답과 해설"
    **아니요.** 실습에서 PolarProxy는 방금 만든 루트의 시작일을 3년 전으로 잡았어요. 인증서 날짜는 만든 쪽이 마음대로 정할 수 있어요. 도입 시기는 변경 관리 기록, 그 루트가 PC 신뢰 목록에 들어간 시각(그룹 정책 기록 등), 프록시 로그의 시작 시점으로 확인해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: NETRESEC PolarProxy 2.0.2(linux-x64, SHA-256 `d5edfcee...14d89a` 확인), curl 8.5.0·OpenSSL 3.0.13, 파이썬 3.13, tshark 4.2.2. 실행 결과는 2026-12-14 오후(KST)에 얻었습니다.
- NETRESEC, [PolarProxy](https://www.netresec.com/?page=PolarProxy)(옵션, 라이선스와 무료 판 한도). 확인: 2026-12-14.
- RFC 8446, [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)(4.1.3 다운그레이드 보호). 확인: 2026-12-14.
- RFC 7507, [TLS Fallback Signaling Cipher Suite Value (SCSV)](https://www.rfc-editor.org/rfc/rfc7507). 확인: 2026-12-14.
- RFC 6962, [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962). 확인: 2026-12-14.
- Chrome for Developers, [Deprecations and removals in Chrome 72](https://developer.chrome.com/blog/chrome-72-deps-rems)(HPKP 제거). 확인: 2026-12-14.
- Mozilla dev-security-policy, [Certificate Transparency is now enforced in Firefox on desktop platforms starting with version 135](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/OagRKpVirsA)(직접 설치한 루트는 CT 불필요). 확인: 2026-12-14.
- Chaser Systems, [Disabling Encrypted ClientHello in Google Chrome, and why](https://chasersystems.com/blog/disabling-encrypted-clienthello-in-google-chrome-and-why/)(투명 장비와 ECH, `EncryptedClientHelloEnabled`). 확인: 2026-12-14.
- 이 시리즈의 [1.3강](../part-1/proxy-logs.md)(프록시 로그), [5.2강](tls-handshake.md)(인증서와 ECH), [5.4강](tls-decryption.md)(복호화 조건), [5.5강](lab-tls-profiling.md)(지문 기준선), [5.6강](mitm.md)(중간자 공격).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습은 이 페이지의 스크립트로 직접 실행했고, **(예시 출력)**&#8203;으로 표시한 부분만 설명을 위해 꾸민 것입니다. 사례와 이름, 주소는 가상입니다.
