---
title: "5.4강 — TLS 복호화: 서버 개인키, 키 로그 파일, Wireshark·tshark로 HTTP/2 읽기"
tags:
  - training
  - network-forensics
  - tls
  - decryption
---

# 5.4강 — TLS 복호화: 서버 개인키, 키 로그 파일, Wireshark·tshark로 HTTP/2 읽기 { #tls-decryption }

!!! abstract "이번 회차의 범위"
    - TLS를 풀 수 있는 **두 가지 조건**: 서버 개인키(RSA 키 전송일 때만)와 세션 키를 남긴 **키 로그 파일**
    - 서버 개인키로 풀기: 조건, Wireshark의 RSA Keys 설정, tshark 옵션, 키와 인증서가 짝인지 확인하기
    - 키 로그 파일(SSLKEYLOGFILE): 형식(**[변경됨]** RFC 9850, 2026년 7월), 만드는 법(브라우저, curl, 파이썬, Node.js, Go), Client Random으로 연결과 짝짓기
    - 복호화한 뒤: HTTP/2 필드(`:authority`, `:path`), 파일 꺼내기, 폼 데이터
    - `editcap --inject-secrets`로 키를 pcapng 안에 함께 보관하기
    - **[주의]** 키 로그 파일은 **내용 그 자체만큼 민감한 증거**예요
    - 실습: 키 로그로 TLS 1.3·HTTP/2 캡처를 풀어 요청 목록, 로그인 폼, 내려받은 파일 꺼내기 / 압수한 서버 개인키로 5.2강의 수상한 연결 풀기 / 같은 키로 전방 비밀성 연결은 왜 안 풀리는지 확인(직접 실행)

!!! note "실습 환경과 표기"
    5.2·5.3강과 같은 루프백 환경에서 Go 1.24 서버 두 개에 curl 8.5.0, Go 1.24, Node.js 22로 접속하면서 각 클라이언트가 세션 키를 키 로그 파일에 쓰게 했어요. 복호화와 분석은 tshark·editcap 4.2.2로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-14 오전(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소·계정·비밀번호는 모두 지어낸 것이에요.

## 1. 상황: 키가 두 개 생겼다 { #situation }

**(가상 사례)** 조사가 진행되면서 TLS를 풀 수 있는 재료가 두 가지 생겼어요.

1. 수상한 서버 `192.0.2.77`이 있던 호스팅 업체가 수사 기관의 요청으로 서버를 압수했고, 그 안의 **TLS 개인키** `c2.key`를 넘겨받았어요. 5.2강의 캡처를 풀 수 있을까요?
2. 보안팀은 사내 포털 앱이 실제로 무엇을 주고받는지 확인하려고, **분석용 PC**&#8203;에서 브라우저와 도구들이 세션 키를 파일에 남기도록 설정한 뒤 같은 업무를 재현하며 캡처했어요.

이번 회차에서는 두 방법의 원리와 조건을 익히고, 실습에서 둘 다 직접 풀어 봐요.

## 2. 무엇이 있어야 풀 수 있나 { #conditions }

TLS로 암호화된 데이터를 푸는 데 필요한 건 결국 **그 연결의 세션 키**&#8203;예요. 세션 키를 얻는 길은 두 가지뿐이에요.

| 방법 | 필요한 것 | 풀리는 연결 | 안 풀리는 연결 |
| --- | --- | --- | --- |
| **서버 개인키** | 서버의 RSA 개인키, 그리고 **핸드셰이크 전체**&#8203;가 담긴 캡처 | TLS 1.2 이하의 **RSA 키 전송** 연결(`TLS_RSA_WITH_...`) | (EC)DHE 연결 전부, **TLS 1.3 전부** |
| **키 로그 파일** | 연결할 때 한쪽 끝이 기록한 세션 비밀, 그리고 해당 연결의 캡처 | 기록된 연결이면 버전·키 교환과 상관없이 모두 | 기록되지 않은 연결 |

두 방법 모두 **캡처에 핸드셰이크가 있어야** 해요. 연결이 이미 시작된 뒤부터 잡은 캡처는, 키가 있어도 어느 연결의 키인지 짝지을 정보(Client Random 등)가 없어서 풀기 어려워요. 그래서 상시 수집이 중요해요(1.11강).

## 3. 서버 개인키로 풀기 { #rsa-key }

### 3.1 원리와 조건 { #rsa-how }

RSA 키 전송에서는 클라이언트가 세션 키의 재료(pre-master secret)를 **서버의 공개키로 암호화해** Client Key Exchange 메시지에 실어 보내요(5.1강 7.1절, 5.2강 3.1절). 서버 개인키가 있으면 그걸 풀어 세션 키를 다시 만들 수 있어요.

조건을 정리하면 이래요.

- 연결이 **TLS 1.2 이하**&#8203;이고, 서버가 고른 스위트가 **`TLS_RSA_WITH_...`**(키 교환이 RSA)여야 해요. `TLS_ECDHE_RSA_...`의 RSA는 서명용일 뿐이라 안 돼요.
- 캡처에 **Client Hello부터 Client Key Exchange까지** 있어야 해요.
- 개인키가 그 **서버 인증서의 짝**&#8203;이어야 해요. 인증서의 공개키와 개인키에서 뽑은 공개키를 비교해 확인해요(8.8절).
- 키 파일에 암호가 걸려 있으면 그 암호도 필요해요.
- 세션 재개(session ID·ticket)로 줄인 핸드셰이크는, **처음의 전체 핸드셰이크**&#8203;도 같은 캡처에 있어야 풀 수 있어요.

요즘 인터넷 서버는 대부분 ECDHE나 TLS 1.3을 쓰니, 이 방법이 통하는 경우는 많지 않아요. 하지만 **오래된 내부 시스템**, 성능 때문에 RSA를 고집하는 장비, 그리고 이번 사례처럼 **스위트를 직접 고른 공격 도구**&#8203;에서는 아직 만나요.

### 3.2 설정 { #rsa-setup }

- **Wireshark**: Edit → Preferences → **RSA Keys**&#8203;에서 개인키 파일(PEM 또는 PKCS#12)을 추가해요. 예전 버전은 Protocols → TLS → RSA keys list에서 IP·포트·프로토콜과 함께 넣었어요.
- **tshark**: `-o 'uat:rsa_keys:"키파일경로","암호"'` 옵션을 써요. Wireshark에서 저장한 설정은 tshark도 같이 읽어요.

## 4. 키 로그 파일로 풀기 { #keylog }

### 4.1 형식 { #keylog-format }

키 로그 파일은 한 줄에 하나씩 **"이름표 + Client Random + 비밀값"**&#8203;을 적은 텍스트 파일이에요. 원래 Mozilla NSS 라이브러리가 디버깅용으로 만든 형식인데, 지금은 거의 모든 TLS 라이브러리가 지원하고, 2026년 7월 **RFC 9850**&#8203;(정보성 문서)으로 정리됐어요.

```text
CLIENT_RANDOM <Client Random 64글자> <master secret 96글자>         ← TLS 1.2 이하
CLIENT_HANDSHAKE_TRAFFIC_SECRET <Client Random> <비밀>                ← TLS 1.3
SERVER_HANDSHAKE_TRAFFIC_SECRET <Client Random> <비밀>
CLIENT_TRAFFIC_SECRET_0 <Client Random> <비밀>
SERVER_TRAFFIC_SECRET_0 <Client Random> <비밀>
EXPORTER_SECRET <Client Random> <비밀>                                ← 복호화에는 안 씀
```

- 두 번째 값은 그 연결 Client Hello의 **Random(32바이트)**&#8203;이에요. Wireshark는 이 값으로 **어느 줄이 어느 연결의 키인지** 짝지어요.
- TLS 1.2는 한 줄(master secret)이면 되고, TLS 1.3은 핸드셰이크용과 데이터용 비밀이 방향별로 따로 있어서 네 줄이 필요해요. 데이터용 두 줄만 있으면 인증서 등 암호화된 핸드셰이크는 못 보고 데이터만 보여요.
- 0-RTT(조기 데이터)를 쓴 연결이면 `CLIENT_EARLY_TRAFFIC_SECRET`과 `EARLY_EXPORTER_SECRET` 줄도 생겨요. RFC 9850이 정한 TLS 1.3 이름표는 이 둘까지 모두 일곱 가지예요.

### 4.2 만드는 법 { #keylog-make }

| 프로그램 | 방법 |
| --- | --- |
| Firefox, Chrome 등 주요 브라우저 | 실행 전에 환경 변수 `SSLKEYLOGFILE=경로` |
| curl(OpenSSL 등으로 빌드) | 같은 환경 변수 |
| 파이썬 `ssl` | `ssl.create_default_context()`가 환경 변수를 읽어요. 직접 지정은 `context.keylog_filename` |
| Node.js | `node --tls-keylog=경로` |
| Go | 환경 변수를 안 읽어요. 코드에서 `tls.Config.KeyLogWriter`를 지정해야 해요 |
| OpenSSL을 쓰는 C 프로그램 | `SSL_CTX_set_keylog_callback()` |

같은 파일에 여러 프로그램이 덧붙여 써도 괜찮아요. Wireshark는 Client Random으로 골라 써요.

### 4.3 설정 { #keylog-setup }

- **Wireshark**: Edit → Preferences → Protocols → **TLS** → **(Pre)-Master-Secret log filename**&#8203;에 파일을 지정해요.
- **tshark**: `-o tls.keylog_file:경로`.
- **키를 pcapng 안에 넣기**: `editcap --inject-secrets tls,키파일 입력.pcap 출력.pcapng`. pcapng의 **Decryption Secrets Block(DSB)**&#8203;에 키가 들어가서, 받는 사람은 설정 없이 바로 복호화된 화면을 봐요. 증거 보관이 단순해지는 대신, 그 파일이 곧 **평문과 같은 민감도**&#8203;가 돼요.

### 4.4 [주의] 키 로그 파일 다루기 { #keylog-caution }

- **키 로그 파일 = 내용.** 이 파일과 캡처를 함께 가진 사람은 모든 내용을 읽을 수 있어요. TLS 1.2의 master secret은 메시지를 **위조**&#8203;하는 데도 쓰일 수 있어요. 캡처와 똑같이 **해시를 남기고, 접근을 통제**&#8203;하세요.
- **운영 환경에서 켜지 마세요.** RFC 9850도 운영 시스템에서 쓰면 **안 된다(MUST NOT)**&#8203;고 해요. 사용자 PC에 `SSLKEYLOGFILE`을 켜 두면, 그 파일을 읽을 수 있는 악성코드도 모든 HTTPS를 읽을 수 있어요.
- 반대로, **누군가 몰래 켜 둔 `SSLKEYLOGFILE`**&#8203;은 조사할 만한 흔적이에요. 공격자가 HTTPS 내용을 훔치려고 설정했을 수 있어요.
- 이번 사례처럼 **분석용 PC에서 재현**&#8203;하는 건 좋은 쓰임이에요. 앱이 실제로 무엇을 보내는지 알면, 암호화된 운영 트래픽의 크기·시간 패턴(5.3강)을 해석할 근거가 생겨요.

## 5. 복호화한 뒤에 읽기 { #after }

복호화되면 Wireshark·tshark는 안쪽 프로토콜을 평소처럼 해석해요. 디스플레이 필터, Follow Stream, Export Objects를 그대로 쓸 수 있어요.

**HTTP/2**&#8203;는 필드 이름이 HTTP/1.x와 달라요.

| 의미 | HTTP/1.x | HTTP/2 |
| --- | --- | --- |
| 메서드 | `http.request.method` | `http2.headers.method` |
| 호스트 | `http.host`(Host 머리글) | `http2.headers.authority`(`:authority`) |
| 경로 | `http.request.uri` | `http2.headers.path` |
| 상태 코드 | `http.response.code` | `http2.headers.status` |
| User-Agent | `http.user_agent` | `http2.headers.user_agent` |

HTTP/2에는 `Host` 머리글 대신 **`:authority`**&#8203;가 있어요. 앞에 콜론이 붙은 머리글(`:method`, `:path` 등)을 **가상 머리글(pseudo-header)**&#8203;이라고 해요. 2부에서 HTTP/1.x로 하던 프로파일링(호스트별·경로별 집계)은 이 필드로 그대로 할 수 있어요.

## 6. 그 밖의 방법 { #other-ways }

- **TLS 가로채기 프록시**: 회사 프록시가 TLS를 끊고 다시 맺으면 프록시에서 평문을 볼 수 있어요(5.7강).
- **서버·로드밸런서 쪽**: TLS를 로드밸런서에서 끝내는 구조라면, 그 뒤 구간은 평문이거나 별도 키로 암호화돼요. 일부 제품은 진단용 키 기록 기능을 제공해요.
- **엔드포인트**: 메모리에서 세션 키를 찾거나, TLS 라이브러리의 읽기·쓰기 함수를 가로채 암호화 전후의 평문을 기록하는 도구도 있어요. 다만 이건 엔드포인트 포렌식 영역이고, 증거 처리 절차를 꼭 지켜야 해요.

## 7. 실습 데이터 { #lab-data }

??? example "cli54.go — 키 로그를 쓰는 Go 클라이언트"
    ```go
    // cli54: Go client that writes TLS secrets to $SSLKEYLOGFILE (Go doesn't read that variable itself).
    // Usage: SRC=<ip> SSLKEYLOGFILE=<file> cli54 <url> <trust.pem>
    package main

    import (
    	"crypto/tls"
    	"crypto/x509"
    	"fmt"
    	"io"
    	"net"
    	"net/http"
    	"os"
    )

    func main() {
    	pool := x509.NewCertPool()
    	pem, _ := os.ReadFile(os.Args[2])
    	pool.AppendCertsFromPEM(pem)
    	cfg := &tls.Config{RootCAs: pool}
    	if f := os.Getenv("SSLKEYLOGFILE"); f != "" {
    		w, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
    		if err != nil {
    			panic(err)
    		}
    		cfg.KeyLogWriter = w
    	}
    	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Getenv("SRC"))}}
    	c := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
    	r, err := c.Get(os.Args[1])
    	if err != nil {
    		fmt.Println("error:", err)
    		os.Exit(1)
    	}
    	b, _ := io.ReadAll(r.Body)
    	fmt.Println(r.Proto, len(b), "bytes")
    }
    ```

??? example "cap54.sh — 키를 남기며 캡처하기"
    ```sh
    #!/bin/sh
    # Lesson 5.4 capture: HTTPS from one PC while every client writes its TLS secrets to a key log file.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    for a in 10.10.6.41 203.0.113.10 198.51.100.20; do ip addr add $a/32 dev lo 2>/dev/null; done
    P=pki; rm -f keys54.log tls54.pcap
    go/srv53 203.0.113.10:443 $P/portal.pem $P/portal.key 13 & S1=$!
    go/srv53 198.51.100.20:443 $P/shop-chain.pem $P/shop.key 12 & S2=$!
    sleep 1
    tcpdump -q -i lo -s 0 -w tls54.pcap 'tcp port 443' 2>/dev/null & T=$!
    sleep 1
    export SSLKEYLOGFILE=$PWD/keys54.log
    # 1 curl over HTTP/2 (TLS 1.3): a page, then a form login
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/home >/dev/null
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem -d 'user=jkim&pass=Harbour-Lights-77' https://portal.corp.example/login >/dev/null
    sleep 1
    # 2 Go client over HTTP/2: a 200 kB download
    SRC=10.10.6.41 go/cli54 https://portal.corp.example/big $P/trust.pem >/dev/null
    sleep 1
    # 3 curl over HTTP/1.1 to the TLS 1.2 shop (ECDHE)
    curl -s --http1.1 --interface 10.10.6.41 --cacert $P/trust.pem 'https://www.shop.example/basket?item=4471&qty=2' >/dev/null
    sleep 1
    # 4 Node.js with its own key log option
    node --tls-keylog=$PWD/keys54.log scripts/node54.js https://portal.corp.example/api/status $P/trust.pem 10.10.6.41 >/dev/null
    sleep 1
    unset SSLKEYLOGFILE
    # 5 one more connection WITHOUT key logging
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/private >/dev/null
    sleep 1
    kill $T; sleep 1; kill $S1 $S2 2>/dev/null; wait 2>/dev/null
    ```

연결 여섯 개 중 다섯 개는 키 로그를 남겼고, 마지막 하나(5번)는 일부러 남기지 않았어요. 서버 쪽 Go 프로그램은 5.3강의 `srv53.go`, Node.js 클라이언트는 5.3강의 `node53.js`와 같아요.

**(직접 실행 결과)**

```text
$ sha256sum tls54.pcap keys54.log | cut -c1-16,65-
ec0f1e21e30b5439  tls54.pcap
12ef6f2748283889  keys54.log
$ capinfos -c tls54.pcap | tail -1
Number of packets:   320
$ cut -d' ' -f1 keys54.log | sort | uniq -c
      4 CLIENT_HANDSHAKE_TRAFFIC_SECRET
      1 CLIENT_RANDOM
      4 CLIENT_TRAFFIC_SECRET_0
      3 EXPORTER_SECRET
      4 SERVER_HANDSHAKE_TRAFFIC_SECRET
      4 SERVER_TRAFFIC_SECRET_0
```

TLS 1.3 연결 네 개(연결마다 핸드셰이크·데이터 비밀 네 줄과 `EXPORTER_SECRET` 한 줄. Go는 `EXPORTER_SECRET`을 안 써서 네 줄)와 TLS 1.2 연결 하나(`CLIENT_RANDOM` 한 줄)의 키가 들어 있어요.

## 8. 실습: 풀어 보기 { #lab }

### 8.1 복호화 전과 후 { #lab-before-after }

먼저 키 없이 프로토콜 계층 통계를 봐요.

**(직접 실행 결과)**

```text
$ tshark -r tls54.pcap -q -z io,phs | sed -n '5,12p'

eth                                      frames:320 bytes:245240
  ip                                     frames:320 bytes:245240
    tcp                                  frames:320 bytes:245240
      tls                                frames:115 bytes:65166
        tcp.segments                     frames:26 bytes:22383
          tls                            frames:10 bytes:12664
===================================================================
```

TCP 위에 TLS만 있어요. 이제 키 로그 파일을 지정해요.

**(직접 실행 결과)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -q -z io,phs | sed -n '5,30p'

eth                                      frames:320 bytes:245240
  ip                                     frames:320 bytes:245240
    tcp                                  frames:320 bytes:245240
      tls                                frames:115 bytes:65166
        http2                            frames:43 bytes:12857
          http2                          frames:20 bytes:3585
            http2                        frames:4 bytes:1483
              http2                      frames:1 bytes:161
              tcp.segments               frames:1 bytes:1012
            data-text-lines              frames:2 bytes:415
            urlencoded-form              frames:1 bytes:209
          tls.segments                   frames:12 bytes:7074
            tcp.segments                 frames:5 bytes:6395
              tls                        frames:4 bytes:6056
          tcp.segments                   frames:1 bytes:1049
          data-text-lines                frames:1 bytes:97
        tcp.segments                     frames:19 bytes:13927
          tls                            frames:6 bytes:6608
        http                             frames:4 bytes:953
          data-text-lines                frames:2 bytes:526
===================================================================
```

TLS 아래에 **`http2`**(43프레임)와 **`http`**(4프레임)가 나타났고, 그 안에 `urlencoded-form`(폼 전송)과 `data-text-lines`(본문)도 보여요. 같은 파일, 같은 패킷인데 키 하나로 보이는 게 달라졌어요.

### 8.2 요청 목록 { #lab-requests }

HTTP/2와 HTTP/1.1 요청을 한 번에 뽑았어요.

**(직접 실행 결과)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y 'http2.headers.method || http.request' -T fields -e tcp.stream -e http2.headers.method -e http2.headers.authority -e http2.headers.path -e http.request.method -e http.host -e http.request.uri
0	GET	portal.corp.example	/home			
1	POST	portal.corp.example	/login			
2	GET	portal.corp.example	/big			
3				GET	www.shop.example	/basket?item=4471&qty=2
4				GET	portal.corp.example	/api/status
```

0~2번 스트림은 HTTP/2(`:authority`, `:path`), 3·4번은 HTTP/1.1(`Host`, URI)이에요. 3번은 **TLS 1.2 + ECDHE** 연결이지만 `CLIENT_RANDOM` 줄 덕분에 풀렸어요. 키 로그 방식은 전방 비밀성과 상관없이 통해요.

### 8.3 폼 데이터 { #lab-form }

**(직접 실행 결과)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y urlencoded-form -T fields -e frame.number -e tcp.stream -e urlencoded-form.key -e urlencoded-form.value -E occurrence=a
31	1	user,pass	jkim,Harbour-Lights-77
```

1번 스트림의 `POST /login`에 담긴 **아이디와 비밀번호**&#8203;가 그대로 보여요. 이게 4.4절에서 키 로그 파일을 "내용과 같다"고 한 이유예요. 실제 조사 보고서에서는 비밀번호를 가리고(예: `Harb***`), 원본은 증거 보관소에만 둬요.

### 8.4 파일 꺼내기 { #lab-export }

Export Objects는 HTTP/2 응답도 꺼내 줘요.

**(직접 실행 결과)**

```text
$ rm -rf export; mkdir export; tshark -r tls54.pcap -o tls.keylog_file:keys54.log -q --export-objects http,export; ls -l export | awk 'NR>1 {print $5, $9}'
51 basket%3fitem=4471&qty=2
204800 big
52 home
32 login
53 login(1)
58 status
$ sha256sum export/big | cut -c1-16
e3272bc45cd3a2b4
```

200 KB짜리 `big`(2번 스트림)이 그대로 나왔어요. `login`과 `login(1)`은 POST 요청 본문(32바이트)과 응답(53바이트)이에요. 꺼낸 파일은 바로 해시를 남겨요(1.13강).

### 8.5 키가 없는 연결 { #lab-missing }

키 로그 파일의 두 번째 값(Client Random)과 각 연결의 Client Hello Random을 맞춰 봤어요.

**(직접 실행 결과)**

```text
$ tshark -r tls54.pcap -Y 'tls.handshake.type==1' -T fields -e tcp.stream -e tls.handshake.random | while read s r; do n=$(grep -c "$r" keys54.log); echo "stream $s  random ${r:0:16}...  lines in key log: $n"; done
stream 0  random 6e978dd6d79ff669...  lines in key log: 5
stream 1  random dffeff3cd3f000fa...  lines in key log: 5
stream 2  random 240ab038b77d1348...  lines in key log: 4
stream 3  random fa0da355724fbfe2...  lines in key log: 1
stream 4  random d6a7a02eeb823506...  lines in key log: 5
stream 5  random 64570aadd551e392...  lines in key log: 0
$ grep -c '64570aadd551e392' keys54.log; tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y 'tcp.stream==5 && tls.record.opaque_type==23' -T fields -e frame.number -e _ws.col.Info | head -3
0
305	Server Hello, Change Cipher Spec, Application Data, Application Data, Application Data, Application Data, Application Data
307	Change Cipher Spec, Application Data
308	Application Data
```

0·1·4번은 다섯 줄, Go 클라이언트인 2번은 네 줄, TLS 1.2인 3번은 한 줄이 있어요. **5번은 0줄**&#8203;이에요. 그래서 키 로그를 지정해도 5번은 여전히 `Application Data`로만 보여요. 이 방법으로 "어떤 연결은 키가 있고 어떤 연결은 없는지"를 보고서에 정확히 적을 수 있어요. 키가 없는 연결은 5.3강의 방법(크기·시간)으로 판단해요.

### 8.6 키를 pcapng에 넣기 { #lab-dsb }

**(직접 실행 결과)**

```text
$ editcap --inject-secrets tls,keys54.log tls54.pcap tls54-dsb.pcapng
$ capinfos tls54-dsb.pcapng | grep -i secret
Number of decryption secrets in file: 1
$ tshark -r tls54-dsb.pcapng -Y 'http2.headers.path' -T fields -e tcp.stream -e http2.headers.path
0	/home
1	/login
2	/big
```

`tls54-dsb.pcapng`에는 키가 들어 있어서, `-o` 옵션 없이도 요청 경로가 보여요. 동료에게 넘기기 편하지만, 이 파일은 이제 **평문 증거와 같은 등급**&#8203;으로 다뤄야 해요.

### 8.7 압수한 서버 개인키로 풀기 { #lab-rsa }

이제 1번 질문이에요. 5.2강의 캡처 `tls52.pcap`에서 서버가 고른 스위트를 먼저 보고, 압수한 `c2.key`로 풀어요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2' -T fields -e tcp.stream -e ip.src -e tls.handshake.ciphersuite
0	203.0.113.10	0x1301
1	198.51.100.20	0xc02b
2	203.0.113.10	0x1301
3	192.0.2.77	0x0035
4	192.0.2.77	0x0035
5	192.0.2.78	0x0035
6	192.0.2.77	0xc030
$ tshark -r tls52.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -Y http.request -T fields -e tcp.stream -e ip.dst -e http.request.method -e http.request.uri
3	192.0.2.77	GET	/cfg?id=FIN-WS07&seq=0
4	192.0.2.77	GET	/cfg?id=FIN-WS07&seq=1
5	192.0.2.78	GET	/cfg?id=FIN-WS07&seq=0
```

3·4·5번 스트림(`192.0.2.77/78`)은 `0x0035` = **`TLS_RSA_WITH_AES_256_CBC_SHA`**, 즉 RSA 키 전송이에요. 개인키를 지정하자 세 연결의 요청이 모두 보였어요. 5.2강에서 짐작만 했던 `/cfg?id=FIN-WS07&seq=...`, 즉 **PC 이름을 담은 설정 요청**&#8203;이에요. `192.0.2.78`의 연결도 같은 키로 풀렸어요. 두 서버가 **같은 인증서와 키**&#8203;를 쓴다는 5.2강의 결론을 다시 확인한 셈이에요.

스트림 하나를 따라가 보면 이래요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -q -z follow,tls,ascii,3 | sed -n '6,18p'
Node 1: 192.0.2.77:8443
101
GET /cfg?id=FIN-WS07&seq=0 HTTP/1.1
Host: 192.0.2.77
User-Agent: Mozilla/5.0
Connection: close


	4268
HTTP/1.0 200 ok
Content-type: text/html

<HTML><BODY BGCOLOR="#ffffff">
```

응답은 OpenSSL 시험용 서버(`s_server -www`)의 상태 페이지예요. 실습용으로 띄운 서버라서 그래요. 실제 사건이라면 여기에 명령이나 설정값이 들어 있을 거예요.

### 8.8 같은 키로 안 풀리는 연결 { #lab-pfs }

5.3강의 캡처에서도 같은 서버(같은 인증서와 키)가 쓰였어요. 같은 키로 풀어 볼게요.

**(직접 실행 결과)**

```text
$ tshark -r ../53/tls53.pcap -Y 'tls.handshake.type==2 && ip.src==192.0.2.77' -T fields -e tls.handshake.ciphersuite | sort | uniq -c
     11 0xc013
$ tshark -r ../53/tls53.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -Y 'http.request && ip.dst==192.0.2.77' | wc -l
0
$ openssl rsa -in pki/c2.key -pubout 2>/dev/null | sha256sum | cut -c1-16; openssl x509 -in pki/c2.pem -pubkey -noout | sha256sum | cut -c1-16
28ebc1701128e941
28ebc1701128e941
```

5.3강의 서버는 11번 모두 **`0xc013`(ECDHE-RSA-AES128-SHA)**&#8203;를 골랐어요. 키 교환이 ECDHE라서, 같은 개인키를 지정해도 풀린 HTTP 요청이 **0개**&#8203;예요. 서버 개인키는 서명에만 쓰였기 때문이에요(5.1강 7.2절). 마지막 두 줄은 개인키에서 뽑은 공개키와 인증서의 공개키 해시가 같다는 확인이에요. **키가 틀려서가 아니라 전방 비밀성 때문에** 안 풀린 거예요. 보고서에도 이 구분을 분명히 적어야 해요.

## 9. 실제 조사에서의 해석 { #in-practice }

- **스위트부터 확인하세요.** 서버 개인키를 받으면 먼저 Server Hello의 스위트를 봐요. `TLS_RSA_WITH_...` 연결만 풀린다는 걸 알고 시작하면 헛수고를 줄여요.
- **키와 인증서가 짝인지 확인하세요.** 공개키 해시를 비교해 "키는 맞는데 전방 비밀성 때문에 못 푼다"와 "키가 틀렸다"를 구분해요.
- **키 로그 파일은 캡처와 한 묶음으로 보관하세요.** 해시, 수집 경위(어느 PC, 누가, 언제 켰는지), 대응하는 캡처 파일을 함께 기록해요. pcapng에 넣었다면 그 파일 자체가 민감 증거예요.
- **풀린 내용과 안 풀린 연결을 모두 보고하세요.** Client Random 대조로 어느 연결이 풀렸고 어느 연결이 안 풀렸는지 적어요. 안 풀린 연결의 존재도 중요한 사실이에요.
- **재현 캡처는 해석의 열쇠예요.** 분석용 PC에서 키 로그로 풀어 본 앱의 요청 모양(크기, 순서)을 알면, 운영 환경의 암호화된 트래픽에서 같은 모양을 찾아낼 수 있어요.

## 10. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] 키 로그 형식 문서화.** RFC 9850 "The SSLKEYLOGFILE Format for TLS"(2026년 7월, 정보성)가 이름표(TLS 1.3의 일곱 가지, ECH용 `ECH_SECRET`·`ECH_CONFIG` 포함)와 미디어 타입 `application/sslkeylogfile`을 정리했어요. 운영 환경 사용 금지도 명시해요.
- **[변경됨] 서버 개인키 방식은 점점 드물어요.** TLS 1.3과 ECDHE가 기본이라, 서버 개인키로 풀리는 연결은 오래된 시스템이나 직접 만든 도구에서만 남아 있어요.
- **[보충] ECH와 복호화.** ECH를 쓴 연결은 키 로그에 `ECH_SECRET`이 있어야 안쪽 Client Hello(진짜 SNI)까지 볼 수 있어요.
- **[보충] QUIC(HTTP/3)**&#8203;도 키 로그 파일로 풀 수 있어요. 형식이 같아서 같은 파일을 쓰면 돼요.

## 11. 정리 { #summary }

- 세션 키를 얻는 길은 **서버 개인키**(TLS 1.2 이하 RSA 키 전송만)와 **키 로그 파일**(기록된 연결이면 모두) 두 가지예요.
- 둘 다 **핸드셰이크가 담긴 캡처**&#8203;가 필요해요.
- 키 로그 파일은 Client Random으로 연결과 짝지어져요. 대조하면 어느 연결이 풀렸는지 정확히 알 수 있어요.
- 복호화되면 HTTP/2는 `http2.headers.*` 필드로, HTTP/1.x처럼 분석하고 파일도 꺼낼 수 있어요.
- 키 로그 파일과 키를 넣은 pcapng는 **평문과 같은 민감도**&#8203;로 다뤄요. 운영 환경에서는 켜지 않아요.

## 복습 문제 { #review }

**문제 1. (서버 개인키)** 웹 서버 관리자가 개인키를 넘겨줬는데, Wireshark에 넣어도 아무 연결도 안 풀려요. 가능한 원인을 세 가지 들어 보세요.

??? success "정답과 해설"
    (1) 연결이 **ECDHE나 TLS 1.3**&#8203;이라 전방 비밀성 때문에 원래 풀 수 없어요(가장 흔해요). (2) 키가 그 서버 **인증서의 짝이 아니에요**(다른 서버, 갱신 전후의 키). 공개키 해시를 비교해 확인해요. (3) 캡처에 **핸드셰이크가 없어요**(연결 중간부터 잡았거나, 세션 재개만 있고 처음 핸드셰이크가 없어요). 그 밖에 키 파일 암호, 비표준 포트 문제도 있을 수 있어요.

**문제 2. (키 로그 이름표)** 키 로그 파일에 `CLIENT_TRAFFIC_SECRET_0`과 `SERVER_TRAFFIC_SECRET_0`만 있고 HANDSHAKE 줄이 없어요. 무엇을 볼 수 있고 무엇을 못 보나요?

??? success "정답과 해설"
    TLS 1.3 연결의 **애플리케이션 데이터**(HTTP 요청·응답)는 볼 수 있어요. 하지만 핸드셰이크 구간을 푸는 비밀이 없어서 **암호화된 핸드셰이크 메시지**(Encrypted Extensions, 서버 인증서 등)는 볼 수 없어요. 서버 인증서가 필요하면 HANDSHAKE 줄까지 기록하도록 설정해요.

**문제 3. (연결 짝짓기)** 키 로그 파일이 있는데 어떤 연결은 풀리고 어떤 연결은 안 풀려요. 어떻게 확인하나요?

??? success "정답과 해설"
    각 연결 Client Hello의 **Random**&#8203;을 뽑아, 키 로그 파일의 두 번째 열에 있는지 찾아요. 없으면 그 연결의 키는 기록되지 않은 거예요(키 로그를 켜기 전·끈 뒤의 연결, 키 로그를 지원하지 않는 다른 프로그램의 연결 등). 이번 실습의 5번 스트림이 그 예예요.

**문제 4. (HTTP/2 필드)** 복호화한 HTTP/2 트래픽에서 `http.host` 필터로 호스트별 집계를 했더니 아무것도 안 나와요. 왜일까요?

??? success "정답과 해설"
    HTTP/2에는 Host 머리글 대신 **`:authority` 가상 머리글**&#8203;이 있고, Wireshark 필드도 **`http2.headers.authority`**&#8203;예요. 경로는 `http2.headers.path`, 메서드는 `http2.headers.method`를 써요. HTTP/1.x와 HTTP/2가 섞인 캡처라면 두 필드를 모두 뽑아야 해요.

**문제 5. (증거 처리)** 동료가 "편하게 보라고" 키를 넣은 pcapng를 공유 폴더에 올렸어요. 무엇이 문제인가요?

??? success "정답과 해설"
    그 파일은 **복호화된 평문과 같아요.** 비밀번호, 개인정보, 업무 내용이 그대로 보일 수 있어요. 원래 캡처와 같은 수준 이상으로 접근을 통제하고, 해시와 보관 경위를 기록해야 해요. 공유가 필요하면 필요한 부분만 잘라 민감 정보를 가린 파생본을 만들고, 원본은 증거 보관소에 둬요.

**문제 6. (운영 환경)** 앞으로의 조사를 위해 전 직원 PC에 `SSLKEYLOGFILE`을 켜 두자는 제안이 나왔어요. 어떻게 답할까요?

??? success "정답과 해설"
    **반대해야 해요.** 그 파일을 읽을 수 있는 누구(악성코드 포함)나 모든 HTTPS를 읽을 수 있게 되고, RFC 9850도 운영 시스템 사용을 금지해요. 개인정보·법적 문제도 커요. 조직 차원에서 내용이 필요하다면 법무 검토를 거친 **TLS 검사 프록시**(5.7강)처럼 통제된 방식을 쓰고, 분석이 필요하면 **분석용 PC에서 재현**&#8203;해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Go 1.24.7, curl 8.5.0, Node.js 22.23, tshark·editcap 4.2.2, OpenSSL 3.0.13. 실행 결과는 2026-12-14 오전(KST)에 얻었습니다.
- M. Thomson 외, [RFC 9850 — The SSLKEYLOGFILE Format for TLS](https://www.rfc-editor.org/rfc/rfc9850)(2026년 7월, 정보성. 이름표 목록, 운영 환경 사용 금지). 확인: 2026-12-14.
- Wireshark Wiki, [TLS](https://wiki.wireshark.org/TLS)(RSA 키와 키 로그 파일 설정, 조건). 확인: 2026-12-14.
- Wireshark Documentation, [editcap](https://www.wireshark.org/docs/man-pages/editcap.html)(`--inject-secrets`). 확인: 2026-12-14.
- Node.js Documentation, [Command-line options: --tls-keylog](https://nodejs.org/api/cli.html). 확인: 2026-12-14.
- Go Documentation, [crypto/tls: Config.KeyLogWriter](https://pkg.go.dev/crypto/tls#Config). 확인: 2026-12-14.
- 이 시리즈의 [5.1강](encoding-and-encryption.md)(전방 비밀성), [5.2강](tls-handshake.md)(핸드셰이크와 수상한 서버), [5.3강](tls-profiling.md)(크기와 시간), [1.13강](../part-1/lab-carving-exfiltrated-data.md)(꺼낸 파일 해시).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 계정은 가상입니다.
