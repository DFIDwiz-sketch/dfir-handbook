---
title: "5.2강 — TLS 핸드셰이크 읽기: Client Hello, Server Hello, 인증서, TLS 1.3과 ECH"
tags:
  - training
  - network-forensics
  - tls
  - encryption
---

# 5.2강 — TLS 핸드셰이크 읽기: Client Hello, Server Hello, 인증서, TLS 1.3과 ECH { #tls-handshake }

!!! abstract "이번 회차의 범위"
    - HTTPS에서 **암호화 전에 보이는 것**과 **안 보이는 것**
    - TLS 1.2와 TLS 1.3 핸드셰이크의 흐름 비교
    - **Client Hello** 읽기: 버전 필드 세 개, Random, 암호 스위트 목록, 확장(SNI, ALPN, supported_groups, key_share, supported_versions)
    - **Server Hello** 읽기: 서버가 고른 버전·암호 스위트·키 교환 그룹
    - **인증서** 읽기: 주체(CN)와 SAN, 발급자, 일련번호, 유효 기간, 지문, 인증서 체인
    - **[변경됨]** TLS 1.3에서는 인증서가 암호화돼서 pcap으로 안 보여요 / **[변경됨]** ECH(RFC 9849, 2026년 3월)와 양자 내성 하이브리드 키 교환 / **[변경됨]** 인증서 최대 유효 기간 단축(200일 → 47일)
    - **[정정]** Client Hello의 "GMT Unix Time"은 이제 시각이 아니에요
    - 실습: 한 PC의 6초짜리 캡처에서 TLS 연결 일곱 개를 읽고, **기본값 그대로인 자체 서명 인증서**&#8203;와 **같은 인증서를 쓰는 두 서버**&#8203;를 찾기(직접 실행)

!!! note "실습 환경과 표기"
    이 작업 환경(Ubuntu 24.04)의 루프백 인터페이스에 가상 주소를 붙이고, 서버는 Go 1.24 `net/http`와 OpenSSL 3.0.13 `s_server`, 클라이언트는 curl 8.5.0(OpenSSL), Go 1.24, 파이썬 3.13 `ssl` 모듈로 실제 TLS 연결을 만들었어요. 캡처는 tcpdump, 분석은 tshark 4.2.2와 OpenSSL로 했습니다. 실제 이더넷처럼 보이도록 루프백의 MTU를 1500으로 낮추고 세그먼트 오프로드(TSO/GSO)를 껐어요. **(직접 실행 결과)**&#8203;는 2026-12-14 오전(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소·인증서는 모두 지어낸 것이에요. 인증서와 키는 실행할 때마다 새로 만들어지므로, 직접 다시 해 보면 일련번호 외의 값(지문, Random 등)은 달라져요.

## 1. 상황: 내용은 못 봐도 { #situation }

**(가상 사례)** 5.1강의 재무팀 PC `FIN-WS07`(`10.10.6.41`)을 격리하기 전에, 보안팀이 스위치 미러 포트에서 이 PC의 트래픽을 잠깐 잡았어요. 그런데 거의 다 **HTTPS**예요. 내용은 암호화돼서 못 봐요.

그래도 포기하기엔 일러요. TLS는 암호화를 시작하기 전에 **양쪽이 조건을 맞추는 대화(핸드셰이크)**&#8203;를 평문으로 주고받아요. 거기에는 "어디에 접속하려는지", "어떤 프로그램(라이브러리)이 접속하는지", "서버가 자기를 누구라고 소개하는지"가 담겨 있어요. 이번 회차에서는 그 대화를 한 줄씩 읽는 법을 익히고, 9절 실습에서 이 PC의 6초짜리 캡처를 읽어요.

## 2. HTTPS에서 보이는 것과 안 보이는 것 { #visible }

HTTPS는 **HTTP를 TLS로 감싼 것**&#8203;이에요. 안쪽의 HTTP는 2부에서 배운 그대로예요. 다만 감싸져 있어서 바로 못 볼 뿐이에요.

| 보이는 것 | 안 보이는 것 |
| --- | --- |
| 앞선 DNS 조회(DoH를 안 쓴다면) | HTTP 메서드, URL 경로, 쿼리 문자열 |
| IP 주소, 포트, TCP 연결 시각과 길이 | 요청·응답 머리글(Host, User-Agent, Cookie 등) |
| Client Hello 전체(SNI, 지원 목록, 확장) | 요청·응답 본문 |
| Server Hello(고른 버전과 암호 스위트) | TLS 1.3의 인증서와 나머지 핸드셰이크 |
| TLS 1.2 이하의 **인증서**와 키 교환 메시지 | 재협상·키 갱신 메시지(암호화된 채널 안에서 일어나요) |
| 암호화된 레코드의 **개수, 크기, 시각** | |

마지막 줄이 중요해요. 내용은 못 봐도 **크기와 시간**은 보여요. 5.3강에서 이걸로 무엇을 할 수 있는지 다뤄요.

## 3. 핸드셰이크의 흐름 { #flow }

### 3.1 TLS 1.2 { #flow-12 }

```mermaid
sequenceDiagram
    participant C as 클라이언트
    participant S as 서버
    C->>S: Client Hello (지원 버전·암호 스위트·확장, SNI)
    S->>C: Server Hello (고른 버전·암호 스위트)
    S->>C: Certificate (서버 인증서와 체인) — 평문
    S->>C: Server Key Exchange (ECDHE 공개값 + 서명)
    S->>C: Server Hello Done
    C->>S: Client Key Exchange (클라이언트 공개값)
    C->>S: Change Cipher Spec, Finished (여기부터 암호화)
    S->>C: Change Cipher Spec, Finished
    C->>S: Application Data (암호화된 HTTP)
```

TLS 1.2에서는 핸드셰이크가 **두 번 오가야** 끝나고, **서버 인증서가 평문**&#8203;으로 지나가요. 키 교환이 RSA 방식이면 Server Key Exchange가 없고, Client Key Exchange에 **서버 공개키로 암호화한 비밀**&#8203;이 실려요(5.1강 7.1절, 5.4강).

### 3.2 TLS 1.3 { #flow-13 }

```mermaid
sequenceDiagram
    participant C as 클라이언트
    participant S as 서버
    C->>S: Client Hello (+ key_share: 키 교환 공개값을 미리 보냄)
    S->>C: Server Hello (+ key_share) — 여기까지만 평문
    S->>C: (암호화) Encrypted Extensions, Certificate, Certificate Verify, Finished
    C->>S: (암호화) Finished
    C->>S: Application Data
```

TLS 1.3은 클라이언트가 Client Hello에 **키 교환 공개값(key_share)을 미리** 넣어 보내서, 한 번 오가면 끝나요. 그리고 Server Hello 바로 다음부터 **전부 암호화**&#8203;돼요. 인증서도 예외가 아니에요. 포렌식에서 가장 큰 변화가 이거예요(7절).

**[보충] 호환 모드 때문에 헷갈리는 점.** TLS 1.3 연결도 Wireshark에서 `Change Cipher Spec`이 보이고, 암호화된 핸드셰이크 메시지가 `Application Data`로 표시돼요. 오래된 중간 장비가 "모르는 프로토콜"이라며 연결을 끊지 않도록, TLS 1.3이 **겉모습을 TLS 1.2처럼** 꾸미기 때문이에요(RFC 8446 부록 D.4). 그래서 "Application Data가 보이니 이미 HTTP 데이터가 오간다"고 판단하면 안 돼요.

## 4. Client Hello 읽기 { #client-hello }

### 4.1 버전 필드가 세 개인 이유 { #versions }

Client Hello에는 "버전"이라는 이름의 값이 여러 곳에 있어요.

| 위치 | 흔한 값 | 뜻 |
| --- | --- | --- |
| 레코드 머리의 Version | `0x0301`(TLS 1.0) | 호환성 때문에 고정된 값. 거의 의미 없어요 |
| Client Hello의 Version | `0x0303`(TLS 1.2) | TLS 1.2까지는 "내가 아는 최고 버전". TLS 1.3부터는 1.2로 **고정** |
| **supported_versions 확장** | `0x0304, 0x0303` | **진짜 지원 버전 목록.** TLS 1.3 지원 여부는 여기서 봐요 |

서버도 마찬가지예요. Server Hello의 Version이 `0x0303`이어도, **supported_versions 확장에 `0x0304`가 있으면 TLS 1.3**&#8203;으로 연결된 거예요. 확장이 없으면 TLS 1.2 이하예요.

### 4.2 Random과 [정정] "GMT Unix Time" { #random }

Client Hello와 Server Hello에는 각각 32바이트 **Random**&#8203;이 들어 있어요. 세션 키를 만들 때 섞이는 값이에요. 원래 규격(TLS 1.2까지)은 앞 4바이트를 현재 시각으로 채우게 했고, Wireshark는 지금도 그 4바이트를 **"GMT Unix Time"**&#8203;으로 풀어서 보여 줘요.

하지만 기기를 식별하는 데 악용될 수 있어서, 주요 TLS 라이브러리는 오래전부터 이 4바이트도 **무작위로** 채워요. 실습 캡처에서도 2057년으로 나와요(9.3절). **이 값을 접속 시각이나 클라이언트 시계의 증거로 쓰면 안 돼요.** 시각은 캡처 장비의 타임스탬프로 판단하세요.

### 4.3 암호 스위트 목록 { #cipher-suites }

클라이언트는 쓸 수 있는 **암호 스위트(cipher suite)**&#8203;를 **선호하는 순서대로** 나열해요. 암호 스위트 이름은 조합을 뜻해요.

- TLS 1.2: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` = 키 교환 **ECDHE**, 인증 **RSA** 인증서, 대칭 암호 **AES-128-GCM**, 해시 **SHA-256**
- TLS 1.3: `TLS_AES_128_GCM_SHA256` = 대칭 암호와 해시만. 키 교환은 항상 (EC)DHE이고, 인증서 종류는 따로 협상해요

개별 스위트의 뜻은 조사에서 크게 중요하지 않아요. 중요한 건 **목록의 구성과 순서**&#8203;예요. 같은 라이브러리, 같은 버전, 같은 설정이면 목록이 같아요. 그래서 이 목록은 "어떤 프로그램이 접속했는가"를 알려 주는 **지문**&#8203;이 돼요(5.3강의 JA3·JA4). 최신 라이브러리는 안전한 스위트를 앞에 두고, 오래된 스위트는 호환성 때문에 뒤에 붙여요. 반대로 **아주 짧거나 오래된 스위트만 있는 목록**&#8203;은 직접 만든 도구나 오래된 라이브러리를 의심하게 해요.

**[보충] GREASE.** Chrome 계열은 `0x0a0a`, `0x1a1a` 같은 **의미 없는 값**&#8203;을 스위트와 확장 목록에 일부러 끼워 넣어요(RFC 8701). 서버가 모르는 값을 잘 무시하는지 확인하려는 장치예요. 값이 연결마다 바뀌므로 지문을 계산할 때는 빼요.

### 4.4 확장 { #extensions }

| 확장 | 뜻 | 포렌식 가치 |
| --- | --- | --- |
| **server_name (SNI)** | 접속하려는 호스트 이름 | **가장 중요.** 한 IP에 여러 사이트가 있을 때 어느 사이트인지 알려 줘요 |
| application_layer_protocol_negotiation (ALPN) | 안에서 쓸 프로토콜(`h2`, `http/1.1`) | 브라우저류인지, HTTP/2를 쓸지 |
| supported_versions | 진짜 지원 버전 | TLS 1.3 지원 여부 |
| supported_groups | 키 교환에 쓸 곡선·그룹 | 라이브러리 지문의 일부, 양자 내성 하이브리드 여부 |
| key_share | (TLS 1.3) 미리 보내는 키 교환 공개값 | 그룹 종류와 크기 |
| signature_algorithms | 받아들일 서명 방식 | 지문의 일부 |
| padding | 길이 맞추기 | 특정 라이브러리의 습관 |

**SNI**&#8203;는 RFC 6066에 정의돼 있어요. 웹 서버 하나가 이름 기반으로 여러 사이트를 운영하려면, 암호화가 시작되기 **전에** 어느 사이트의 인증서를 내밀지 알아야 하니 Client Hello에 평문으로 실려요. 그래서 프록시·방화벽·Zeek가 HTTPS의 목적지 이름을 기록할 수 있어요.

**SNI가 없다고 다 수상한 건 아니에요.** RFC 6066은 SNI에 **IP 주소를 넣지 못하게** 해요. 그래서 `https://192.0.2.77/`처럼 IP로 접속하면 정상 클라이언트도 SNI를 안 보내요(9.9절). 다만 이름이 있는 일반 사이트에 SNI 없이 접속하는 건 흔하지 않으니, 다른 단서와 함께 보세요.

## 5. Server Hello 읽기 { #server-hello }

서버는 Client Hello의 목록에서 **하나씩 골라** 답해요.

- **버전**: supported_versions 확장(TLS 1.3) 또는 Version 필드(TLS 1.2 이하)
- **암호 스위트**: 클라이언트 목록 중 하나. 클라이언트 순서를 따를지, **서버 자기 우선순위**&#8203;를 따를지는 서버 설정이에요. 클라이언트가 2순위로 둔 걸 서버가 골랐다면 서버 쪽 우선순위가 작동한 거예요
- **키 교환 그룹**(TLS 1.3 key_share)

서버의 선택도 라이브러리와 설정에 따라 일정해서, 서버 쪽 지문(5.3강의 JA3S)으로 쓸 수 있어요. 다만 같은 서버라도 **클라이언트가 무엇을 제안했느냐에 따라** 답이 달라지는 점은 기억하세요.

## 6. 인증서 읽기 { #certificate }

### 6.1 필드 { #cert-fields }

| 필드 | 뜻 | 포렌식 가치 |
| --- | --- | --- |
| Subject (주체) | 인증서의 주인. 웹은 보통 CN(Common Name)에 호스트 이름 | 접속 대상 확인. **단, 브라우저는 CN을 안 봐요**(아래) |
| **Subject Alternative Name (SAN)** | 이 인증서로 증명할 수 있는 이름 목록 | **같은 운영자의 다른 도메인**&#8203;이 드러나요 |
| Issuer (발급자) | 서명한 인증 기관(CA) | 공인 CA, 사내 CA, 자체 서명 구분 |
| Serial Number | 발급자가 붙인 번호 | 발급자 안에서 유일. 인증서 검색용 |
| Validity | 유효 기간(Not Before, Not After) | 발급 시점, 기간의 길이로 발급 방식 추정 |
| 지문(fingerprint) | 인증서 전체의 해시(SHA-256 등) | **인프라 추적에 가장 확실한 값** |

**SAN과 CN.** Chrome은 2017년(Chrome 58)부터 **SAN만 보고 CN은 무시**&#8203;해요. 다른 브라우저도 같아요. 그래서 요즘 인증서는 이름을 반드시 SAN에 넣어요. SAN에는 이름이 여럿 들어갈 수 있어서, CDN이나 호스팅 업체 인증서에는 이름이 수십 개씩 들어 있기도 해요. 수상한 서버의 인증서 SAN에서 **공격자의 다른 도메인**&#8203;이 보이는 경우도 있어요.

**일련번호와 지문. [보충]** 일련번호는 **같은 발급자 안에서만** 유일해요. 자체 서명 인증서는 누구나 아무 번호나 붙일 수 있으니(기본값이 같은 도구도 많아요), 일련번호만 같다고 같은 인증서라고 할 수 없어요. **두 서버가 같은 인증서를 쓰는지**&#8203;는 인증서 전체의 **SHA-256 지문**&#8203;으로 확인하세요. 같은 지문이면 같은 키, 같은 인증서예요. 빠른 플럭스(fast flux)처럼 IP를 자주 바꾸는 인프라나, 한 번 만든 키를 여러 서버에 돌려 쓰는 공격자를 이걸로 묶을 수 있어요.

**유효 기간. [변경됨]** 기간의 길이로 발급 방식을 짐작할 수 있어요. Let's Encrypt는 2015년부터 **90일** 인증서를 발급해 왔고(2026년 12월 현재도 기본값), 원하면 **6일짜리** 단기 인증서도 받을 수 있어요. 앞으로 2028년 2월까지 최대 **45일**&#8203;로 줄일 계획이에요. 업계 전체로는 CA/Browser Forum 결정(SC-081)에 따라 공인 인증서의 최대 유효 기간이 **2026년 3월 15일부터 200일**, 2027년 3월 15일부터 100일, **2029년 3월 15일부터 47일**&#8203;로 줄어요. 그래서 "90일이면 Let's Encrypt"라는 옛 요령은 이제 잘 안 맞아요. 발급자는 Issuer 필드로 확인하세요. 반대로 **10년짜리 자체 서명 인증서**&#8203;는 공인 CA가 발급할 수 없는 값이라 눈에 띄어요.

### 6.2 인증서 체인 { #chain }

서버는 자기 인증서와 함께 **중간 CA 인증서**&#8203;를 이어 보내요. 이걸 **인증서 체인**&#8203;이라고 해요. 클라이언트는 운영체제나 브라우저에 내장된 **루트 CA 목록**&#8203;에서 출발해 체인을 따라 내려오며 서명을 확인하고, 마지막으로 **접속하려던 이름이 SAN에 있는지** 봐요. 루트 인증서는 클라이언트가 이미 갖고 있으니 보통 보내지 않아요.

확인에 실패하면 브라우저는 경고를 띄우고, 프로그램은 **TLS Alert**(예: `unknown_ca`, `bad_certificate`)를 보내고 연결을 끊어요. 이 Alert는 Server Hello 전후 평문 구간에 있으면 pcap에서 보여요(9.9절). 사용자가 경고를 무시하고 진행하면 그 흔적은 네트워크에 안 남아요.

### 6.3 기본값 그대로인 인증서 { #default-cert }

공격자가 급히 띄운 서버에는 도구의 **기본값**&#8203;이 그대로 남은 자체 서명 인증서가 자주 보여요. OpenSSL로 대충 만들면 조직 이름이 `Internet Widgits Pty Ltd`, 지역이 `Some-State`로 채워지는 게 대표적이에요. 이런 값, 그리고 `localhost`처럼 실제 이름과 상관없는 CN은 그 자체로 좋은 검색어예요. 물론 개발용 서버나 내부 장비도 같은 기본값을 쓰니, 접속한 쪽과 시점을 함께 봐야 해요.

## 7. [변경됨] TLS 1.3에서 달라진 것 { #tls13-changes }

- **인증서가 안 보여요.** TLS 1.3에서는 Certificate 메시지가 암호화돼요. 그래서 pcap이나 Zeek `x509.log`로 인증서를 모으는 방법이 TLS 1.3 연결에서는 통하지 않아요. 대안은 세 가지예요.
    - **SNI**&#8203;로 접속 대상을 알고, **Certificate Transparency(CT) 로그**(crt.sh 등)에서 그 이름으로 발급된 공인 인증서를 찾아요(5.7강).
    - 서버에 **직접 접속해서** 인증서를 받아 봐요. 단, 공격자 서버에 조사 쪽 IP로 접속하면 **들킬 수 있어요**(5.10강 OPSEC).
    - 엔드포인트나 TLS 가로채기 프록시의 기록을 써요(5.7강).
- **RSA 키 전송과 고정 DH가 사라졌어요.** 모든 연결이 전방 비밀성을 가져요(5.1강).
- **세션 재개(PSK)와 0-RTT.** 다시 접속할 때 이전 세션의 키로 핸드셰이크를 줄이고, 첫 패킷부터 데이터를 보낼 수도 있어요. 이때는 인증서 교환 자체가 없어요.

## 8. SNI를 숨기는 기술: ECH { #ech }

SNI는 평문이라, 엿보는 쪽(우리도, 검열하는 쪽도)이 접속 대상을 알 수 있어요. 이걸 막으려는 **ECH(Encrypted Client Hello)**&#8203;가 2026년 3월 **RFC 9849**&#8203;로 표준이 됐어요(초안 시절 이름은 ESNI).

ECH는 Client Hello를 두 겹으로 만들어요. 바깥 Client Hello에는 공용 이름(예: CDN의 대표 이름)만 평문으로 넣고, **진짜 SNI와 확장이 담긴 안쪽 Client Hello는 암호화**&#8203;해서 `encrypted_client_hello` 확장에 넣어요. 암호화에 쓸 공개키는 DNS의 **HTTPS 레코드**로 미리 받아요.

포렌식에 주는 의미는 이래요.

- 바깥 SNI만 보이니, **CDN 뒤의 어느 사이트인지** 알 수 없어요. 같은 CDN을 쓰는 수많은 사이트가 한 이름으로 보여요.
- 공개키를 DNS로 받으니, **DNS 로그(특히 HTTPS 레코드 조회)**&#8203;가 더 중요해져요. 다만 DNS도 DoH로 암호화되면 그것도 안 보여요.
- 회사 네트워크에서는 ECH를 끄도록 정책을 걸거나(브라우저 정책), TLS 가로채기를 쓰는 경우가 많아요(5.7강).

## 9. 실습: 한 PC의 6초짜리 캡처 읽기 { #lab }

### 9.1 실습 데이터 { #lab-data }

아래 스크립트들로 PKI(가짜 공인 체인, 사내 CA, 자체 서명 인증서), 서버 네 개, 클라이언트 네 종류를 띄워 캡처했어요. 루트 권한, Go 1.24, OpenSSL, curl, tcpdump, iproute2, ethtool이 필요해요.

??? example "pki52.sh — 인증서 만들기"
    ```sh
    #!/bin/sh
    # Build the lab PKI: a public-style chain for shop.example, an internal CA for portal.corp.example,
    # and a self-signed certificate left at OpenSSL defaults for the suspicious server.
    set -e
    cd "$(dirname "$0")/../pki"
    o() { openssl "$@" 2>/dev/null; }
    # public-style chain: root -> issuing CA -> leaf
    o req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/C=US/O=Example Trust Services/CN=Example Root CA X1" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
    o req -newkey rsa:2048 -nodes -keyout ica.key -out ica.csr -subj "/C=US/O=Example Trust Services/CN=Example Issuing CA R7"
    printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" > ica.ext
    o x509 -req -in ica.csr -CA root.pem -CAkey root.key -set_serial 0x7a01 -days 1825 -extfile ica.ext -out ica.pem
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout shop.key -out shop.csr -subj "/CN=shop.example"
    printf "subjectAltName=DNS:shop.example,DNS:www.shop.example,DNS:static.shop.example,DNS:pay.shop-partner.example\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > shop.ext
    o x509 -req -in shop.csr -CA ica.pem -CAkey ica.key -set_serial 0x04d2a9c35b17e8f0 -days 90 -extfile shop.ext -out shop.pem
    cat shop.pem ica.pem > shop-chain.pem
    # internal CA
    o req -x509 -newkey rsa:2048 -nodes -keyout corp-ca.key -out corp-ca.pem -days 3650 -subj "/O=Corp Example/CN=Corp Internal CA" -addext "basicConstraints=critical,CA:TRUE"
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout portal.key -out portal.csr -subj "/O=Corp Example/CN=portal.corp.example"
    printf "subjectAltName=DNS:portal.corp.example\nextendedKeyUsage=serverAuth\n" > portal.ext
    o x509 -req -in portal.csr -CA corp-ca.pem -CAkey corp-ca.key -set_serial 0x1001 -days 365 -extfile portal.ext -out portal.pem
    # suspicious server: self-signed, OpenSSL default organisation, RSA key
    o req -x509 -newkey rsa:2048 -nodes -keyout c2.key -out c2.pem -days 3650 -set_serial 0x3e8 -subj "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd/CN=localhost"
    cat root.pem ica.pem corp-ca.pem > trust.pem
    ls
    ```

??? example "srv52.go, cli52.go — Go 서버와 클라이언트"
    ```go
    // srv52: a tiny HTTPS server for the lab. Usage: srv52 <addr> <chain.pem> <key.pem> <maxver 12|13>
    package main

    import (
    	"crypto/tls"
    	"fmt"
    	"net/http"
    	"os"
    )

    func main() {
    	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
    	if err != nil {
    		panic(err)
    	}
    	max := uint16(tls.VersionTLS13)
    	if os.Args[4] == "12" {
    		max = tls.VersionTLS12
    	}
    	srv := &http.Server{
    		Addr: os.Args[1],
    		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: max,
    			NextProtos: []string{"http/1.1"}},
    		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    			fmt.Fprintf(w, "hello from %s, you asked for %s\n", r.Host, r.URL.Path)
    		}),
    	}
    	panic(srv.ListenAndServeTLS("", ""))
    }
    ```

    ```go
    // cli52: an HTTPS client built with Go's standard library. Usage: cli52 <url> <trust.pem>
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
    	d := &net.Dialer{}
    	if src := os.Getenv("SRC"); src != "" { // bind a source address so the lab looks like a workstation
    		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
    	}
    	c := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: pool}}}
    	r, err := c.Get(os.Args[1])
    	if err != nil {
    		fmt.Println("error:", err)
    		os.Exit(1)
    	}
    	b, _ := io.ReadAll(r.Body)
    	fmt.Printf("%s %s %s", r.Proto, r.Status, b)
    	if r.TLS != nil {
    		fmt.Printf("tls version=%x cipher=%s\n", r.TLS.Version, tls.CipherSuiteName(r.TLS.CipherSuite))
    	}
    }
    ```

??? example "imp52.py — 수상한 프로그램 흉내"
    ```python
    #!/usr/bin/env python3
    """A stand-in for an implant's HTTPS check-in: connects by IP, sends no SNI, offers a short,
    old-fashioned cipher list and skips certificate checks. Usage: imp52.py <ip> <port> <count>"""
    import socket, ssl, sys, time
    ip, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES256-SHA:AES128-SHA:ECDHE-RSA-AES128-SHA:DES-CBC3-SHA")
    for i in range(n):
        with socket.create_connection((ip, port), source_address=("10.10.6.41", 0)) as raw:
            with ctx.wrap_socket(raw, server_hostname=None) as s:       # no SNI
                s.sendall(f"GET /cfg?id=FIN-WS07&seq={i} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\n"
                          "Connection: close\r\n\r\n".encode())
                while s.recv(4096):
                    pass
        time.sleep(1)
    ```

??? example "cap52.sh — 서버 띄우고 캡처하기"
    ```sh
    #!/bin/sh
    # Start the lab servers on loopback addresses, capture, run the clients, stop.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    for a in 10.10.6.41 203.0.113.10 198.51.100.20 192.0.2.77 192.0.2.78; do ip addr add $a/32 dev lo 2>/dev/null; done
    grep -q shop.example /etc/hosts || printf "203.0.113.10 portal.corp.example\n198.51.100.20 shop.example\n198.51.100.20 www.shop.example\n" >> /etc/hosts
    P=pki
    go/srv52 203.0.113.10:443 $P/portal.pem $P/portal.key 13 & S1=$!
    go/srv52 198.51.100.20:443 $P/shop-chain.pem $P/shop.key 12 & S2=$!
    openssl s_server -quiet -accept 192.0.2.77:8443 -cert $P/c2.pem -key $P/c2.key -www -tls1_2 & S3=$!
    openssl s_server -quiet -accept 192.0.2.78:8443 -cert $P/c2.pem -key $P/c2.key -www -tls1_2 & S4=$!
    sleep 1
    tcpdump -q -i lo -s 0 -w tls52.pcap 'tcp port 443 or tcp port 8443' 2>/dev/null & T=$!
    sleep 1
    # 1 curl (OpenSSL) -> internal portal, TLS 1.3
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/home; sleep 1
    # 2 curl -> shop, server only speaks TLS 1.2
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://www.shop.example/basket; sleep 1
    # 3 Go client -> internal portal (post-quantum hybrid key share)
    SRC=10.10.6.41 go/cli52 https://portal.corp.example/news $P/trust.pem; sleep 1
    # 4 implant stand-in -> 192.0.2.77 x2, then 192.0.2.78 x1
    python3 scripts/imp52.py 192.0.2.77 8443 2 >/dev/null
    python3 scripts/imp52.py 192.0.2.78 8443 1 >/dev/null
    # 5 a person tries the same server in a browser-like client: certificate rejected
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://192.0.2.77:8443/ ; echo "curl exit=$?"
    sleep 1
    kill $T; sleep 1; kill $S1 $S2 $S3 $S4 2>/dev/null; wait 2>/dev/null
    ```

먼저 해시와 기본 정보, TCP 연결 목록을 봐요(오른쪽 두 숫자는 프레임 수와 바이트 수).

**(직접 실행 결과)**

```text
$ sha256sum tls52.pcap | cut -c1-16
6382bf9947b9e167
$ capinfos -c -a -e tls52.pcap | tail -3
Number of packets:   116
First packet time:   2026-12-13 22:47:28.448249
Last packet time:    2026-12-13 22:47:34.538667
$ tshark -r tls52.pcap -q -z conv,tcp | awk 'NR>5 && /<->/ {print $1, $2, $3, $10, $11}'
10.10.6.41:35081 <-> 192.0.2.77:8443 19 7543
10.10.6.41:53073 <-> 192.0.2.77:8443 19 7543
10.10.6.41:47945 <-> 192.0.2.78:8443 19 7543
10.10.6.41:57379 <-> 203.0.113.10:443 18 5180
10.10.6.41:53776 <-> 198.51.100.20:443 17 4016
10.10.6.41:40182 <-> 203.0.113.10:443 15 3094
10.10.6.41:45760 <-> 192.0.2.77:8443 9 2462
```

6초 동안 TCP 연결이 일곱 개예요. 443번 세 개(`203.0.113.10` 두 번, `198.51.100.20` 한 번), 8443번 네 개(`192.0.2.77` 세 번, `192.0.2.78` 한 번)예요. 8443번 연결 세 개는 프레임 수와 바이트 수가 **완전히 같아요.** 같은 프로그램이 같은 일을 반복했을 가능성이 높아요.

### 9.2 핸드셰이크 한눈에 보기 { #lab-overview }

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake' -T fields -e frame.number -e ip.src -e ip.dst -e _ws.col.Info
4	10.10.6.41	203.0.113.10	Client Hello (SNI=portal.corp.example)
6	203.0.113.10	10.10.6.41	Server Hello, Change Cipher Spec, Application Data, Application Data, Application Data, Application Data, Application Data
19	10.10.6.41	198.51.100.20	Client Hello (SNI=www.shop.example)
21	198.51.100.20	10.10.6.41	Server Hello
22	198.51.100.20	10.10.6.41	Certificate, Server Key Exchange, Server Hello Done
25	10.10.6.41	198.51.100.20	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
26	198.51.100.20	10.10.6.41	Change Cipher Spec, Encrypted Handshake Message
37	10.10.6.41	203.0.113.10	Client Hello (SNI=portal.corp.example)
40	203.0.113.10	10.10.6.41	Server Hello, Change Cipher Spec, Application Data
54	10.10.6.41	192.0.2.77	Client Hello
56	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Hello Done
58	10.10.6.41	192.0.2.77	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
59	192.0.2.77	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
73	10.10.6.41	192.0.2.77	Client Hello
75	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Hello Done
77	10.10.6.41	192.0.2.77	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
78	192.0.2.77	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
92	10.10.6.41	192.0.2.78	Client Hello
94	192.0.2.78	10.10.6.41	Server Hello, Certificate, Server Hello Done
96	10.10.6.41	192.0.2.78	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
97	192.0.2.78	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
111	10.10.6.41	192.0.2.77	Client Hello
113	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Key Exchange, Server Hello Done
```

- `203.0.113.10`(4·6번, 37·40번): Server Hello 바로 뒤에 `Change Cipher Spec`과 `Application Data`가 붙어요. **TLS 1.3**&#8203;의 모습이에요. Certificate가 안 보여요.
- `198.51.100.20`(19~26번): Server Hello, Certificate, Server Key Exchange, Client Key Exchange가 따로 보이는 **TLS 1.2 + ECDHE**예요.
- `192.0.2.77/78`(54번 등): Client Hello에 **SNI가 없고**, Server Key Exchange 없이 Client Key Exchange로 바로 가요. **TLS 1.2 + RSA 키 전송**이에요. 이건 5.4강에서 다시 봐요.
- 111·113번: 같은 `192.0.2.77`인데, 이번엔 Server Key Exchange가 있어요. 클라이언트가 다르다는 뜻이에요(9.9절).

### 9.3 Client Hello 자세히 보기 { #lab-client-hello }

4번 프레임(curl → `portal.corp.example`)의 Client Hello에서 중요한 줄만 골랐어요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'frame.number==4' -O tls -V | grep -E 'Version:|GMT Unix|Cipher Suites \(|Cipher Suite: TLS_AES|Extension: |Server Name:|ALPN Next|Supported Version:|Group: x25519' | sed 's/^ *//' | head -40
Version: TLS 1.0 (0x0301)
Version: TLS 1.2 (0x0303)
GMT Unix Time: Oct 23, 2057 15:49:25.000000000 UTC
Cipher Suites (31 suites)
Cipher Suite: TLS_AES_256_GCM_SHA384 (0x1302)
Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)
Extension: server_name (len=24) name=portal.corp.example
Server Name: portal.corp.example
Extension: ec_point_formats (len=4)
Extension: supported_groups (len=22)
Supported Group: x25519 (0x001d)
Extension: application_layer_protocol_negotiation (len=14)
ALPN Next Protocol: h2
ALPN Next Protocol: http/1.1
Extension: encrypt_then_mac (len=0)
Extension: extended_master_secret (len=0)
Extension: post_handshake_auth (len=0)
Extension: signature_algorithms (len=42)
Extension: supported_versions (len=5) TLS 1.3, TLS 1.2
Supported Version: TLS 1.3 (0x0304)
Supported Version: TLS 1.2 (0x0303)
Extension: psk_key_exchange_modes (len=2)
Extension: key_share (len=38) x25519
Key Share Entry: Group: x25519, Key Exchange length: 32
Group: x25519 (29)
Extension: padding (len=174)
```

- 버전: 레코드는 `0x0301`, Client Hello는 `0x0303`이지만, **supported_versions에 TLS 1.3**&#8203;이 있어요.
- **GMT Unix Time이 2057년**&#8203;이에요. 4.2절에서 말한 대로 무작위 값이에요.
- 암호 스위트 31개, TLS 1.3 스위트 세 개가 맨 앞이에요.
- SNI `portal.corp.example`, ALPN `h2`와 `http/1.1`, key_share는 `x25519` 하나.
- 끝의 `padding` 확장은 Client Hello 길이를 일정 크기 이상으로 맞추는 OpenSSL의 습관이에요.

### 9.4 Server Hello 비교 { #lab-server-hello }

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2' -T fields -e frame.number -e ip.src -e tls.record.version -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group -E header=y
frame.number	ip.src	tls.record.version	tls.handshake.version	tls.handshake.extensions.supported_version	tls.handshake.ciphersuite	tls.handshake.extensions_key_share_group
6	203.0.113.10	0x0303,0x0303,0x0303,0x0303,0x0303,0x0303,0x0303	0x0303	0x0304	0x1301	29
21	198.51.100.20	0x0303	0x0303		0xc02b	
40	203.0.113.10	0x0303,0x0303,0x0303	0x0303	0x0304	0x1301	4588
56	192.0.2.77	0x0303,0x0303,0x0303	0x0303		0x0035	
75	192.0.2.77	0x0303,0x0303,0x0303	0x0303		0x0035	
94	192.0.2.78	0x0303,0x0303,0x0303	0x0303		0x0035	
113	192.0.2.77	0x0303,0x0303,0x0303,0x0303	0x0303		0xc030	
```

`tls.handshake.version`은 모두 `0x0303`이지만, **supported_version이 `0x0304`**&#8203;인 6·40번만 TLS 1.3이에요. 나머지는 TLS 1.2예요.

21번(`shop.example`)의 서버는 `0xc02b`(ECDHE-ECDSA-AES128-GCM-SHA256)를 골랐어요. curl의 목록에서는 `0xc02c`(AES256)가 더 앞이었으니, **서버가 자기 우선순위**&#8203;로 골랐다는 걸 알 수 있어요(Go는 AES 하드웨어 가속이 있으면 AES-128-GCM을 앞에 둬요).

40번은 key_share 그룹이 `4588`(0x11ec), 즉 **X25519MLKEM768**&#8203;이에요(9.7절).

### 9.5 TLS 1.2 인증서 꺼내기 { #lab-cert }

22번 프레임에는 인증서 두 개(서버 인증서와 중간 CA)가 있어요. tshark로 SAN과 일련번호를 보고, 첫 인증서를 DER 파일로 꺼내 OpenSSL로 읽었어요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'frame.number==22' -T fields -e tls.handshake.certificate_length -e x509af.serialNumber -e x509ce.dNSName -E occurrence=a -E aggregator=,
734,895	04d2a9c35b17e8f0,7a01	shop.example,www.shop.example,static.shop.example,pay.shop-partner.example
$ tshark -r tls52.pcap -Y 'frame.number==22' -T fields -e tls.handshake.certificate -E occurrence=f | xxd -r -p > shop-leaf.der; openssl x509 -inform DER -in shop-leaf.der -noout -subject -issuer -serial -dates -ext subjectAltName -fingerprint -sha256
subject=CN = shop.example
issuer=C = US, O = Example Trust Services, CN = Example Issuing CA R7
serial=04D2A9C35B17E8F0
notBefore=Dec 13 22:45:46 2026 GMT
notAfter=Mar 13 22:45:46 2027 GMT
X509v3 Subject Alternative Name: 
    DNS:shop.example, DNS:www.shop.example, DNS:static.shop.example, DNS:pay.shop-partner.example
sha256 Fingerprint=5A:80:47:CC:86:9B:CE:89:20:C2:F3:94:90:B9:1A:23:DD:14:71:33:FB:B4:6A:87:1E:C3:82:06:D8:B8:78:F1
```

- 체인: `shop.example` ← `Example Issuing CA R7`(일련번호 `7a01`). 루트는 보내지 않았어요.
- SAN에 이름이 네 개예요. 그중 `pay.shop-partner.example`은 **다른 도메인**&#8203;이에요. 같은 운영자(또는 같은 결제 대행)를 가리키는 단서가 될 수 있어요.
- 유효 기간 90일.
- 지문(SHA-256)은 이 인증서를 다른 기록(CT 로그, 다른 센서)에서 찾을 때 쓰는 값이에요.

같은 방법으로 인증서를 꺼내 두면, 나중에 서버가 인증서를 바꿔도 **그때 무엇을 받았는지** 증거로 남아요. Wireshark에서는 Certificate 항목을 오른쪽 클릭하고 **Export Packet Bytes**&#8203;로 `.der`를 저장할 수 있어요(1.13강).

### 9.6 TLS 1.3에서는 인증서가 안 보인다 { #lab-tls13-cert }

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==11' -T fields -e frame.number -e ip.src -e tcp.srcport
22	198.51.100.20	443
56	192.0.2.77	8443
75	192.0.2.77	8443
94	192.0.2.78	8443
113	192.0.2.77	8443
$ tshark -r tls52.pcap -Y 'ip.addr==203.0.113.10 && tls' -T fields -e frame.number -e ip.src -e tls.record.content_type -e tls.record.length -e tls.record.opaque_type -E occurrence=a | head -8
4	10.10.6.41	22	512	
6	203.0.113.10	22,20	122,1,38,689,95,53,139	23,23,23,23,23
8	10.10.6.41	20	1,53	23
9	10.10.6.41		103	23
11	203.0.113.10		186	23
12	10.10.6.41		19	23
14	203.0.113.10		19	23
36	10.10.6.41			
```

Certificate 메시지(handshake type 11)는 `198.51.100.20`과 `192.0.2.77/78`에서만 나와요. TLS 1.3인 `203.0.113.10`은 없어요. 아래 명령의 6번 프레임을 보면 레코드 종류가 `22`(Handshake, Server Hello)와 `20`(Change Cipher Spec) 다음에 **`23`(Application Data)만** 다섯 개 있어요. 그 안에 Encrypted Extensions, Certificate, Certificate Verify, Finished가 암호화돼 들어 있어요. 이 연결의 서버가 누구인지는 **SNI**(`portal.corp.example`)로만 알 수 있어요.

### 9.7 양자 내성 하이브리드 키 교환 { #lab-pq }

Go 1.24 클라이언트(세 번째 연결)는 key_share에 **X25519MLKEM768**&#8203;을 넣어요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tcp.stream==2 && tcp.len>0' -T fields -e frame.number -e ip.src -e tcp.len -e _ws.col.Info | head -4
36	10.10.6.41	1448	[TCP segment of a reassembled PDU]
37	10.10.6.41	33	Client Hello (SNI=portal.corp.example)
40	203.0.113.10	1448	Server Hello, Change Cipher Spec, Application Data
41	203.0.113.10	654	Application Data, Application Data, Application Data
$ tshark -r tls52.pcap -Y 'frame.number==37' -T fields -e tls.handshake.length -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions_key_share_key_exchange_length -E occurrence=a
1472	4588,29	1216,32
$ tshark -r tls52.pcap -Y 'frame.number==40' -T fields -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions_key_share_key_exchange_length
4588	1120
```

- Client Hello 하나가 1,472바이트라 TCP 세그먼트 **두 개**(1,448 + 33바이트)로 나뉘었어요. 36번 프레임은 `[TCP segment of a reassembled PDU]`로만 보이고, Client Hello는 **37번에서야** 보여요.
- key_share에 그룹이 두 개예요. `4588`(X25519MLKEM768, 1,216바이트)과 `29`(x25519, 32바이트).
- 서버(Go 1.24)도 X25519MLKEM768로 답했어요(1,120바이트).

**[주의]** 세그먼트 하나만 보고 판단하는 도구는 이런 Client Hello를 놓칠 수 있어요. 예를 들어 첫 패킷만 보고 SNI를 뽑는 장비나 스크립트, `tcp.len`이 작은 패킷만 거르는 필터예요. 2024년 Chrome이 양자 내성 키 교환을 기본으로 켰을 때, Client Hello가 한 세그먼트에 들어온다고 가정한 일부 보안 장비와 서버가 연결을 처리하지 못하는 문제가 실제로 보고됐어요. 분석 도구가 **TCP 재조립**&#8203;을 하는지 확인하세요.

**[보충] 오프로드 때문에 생기는 착시.** 송신 호스트에서 직접 캡처하면 NIC의 세그먼트 오프로드(TSO/GSO) 때문에 MTU보다 **큰** 프레임이 보이기도 해요. 이 실습도 처음에는 Client Hello가 1,547바이트짜리 프레임 하나로 잡혔어요. 실제 회선에서는 나뉘어 지나가요. 캡처한 위치가 어디인지 늘 기록하세요(1.11강).

### 9.8 수상한 서버 { #lab-suspicious }

8443번 연결 네 개를 Client Hello부터 봐요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==1 && tcp.dstport==8443' -T fields -e frame.number -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.cipher_suites_length -e tls.handshake.ciphersuite -E occurrence=a -E aggregator=,
54	192.0.2.77		6	0x0035,0x002f,0xc013
73	192.0.2.77		6	0x0035,0x002f,0xc013
92	192.0.2.78		6	0x0035,0x002f,0xc013
111	192.0.2.77		62	0x1302,0x1303,0x1301,0xc02c,0xc030,0x009f,0xcca9,0xcca8,0xccaa,0xc02b,0xc02f,0x009e,0xc024,0xc028,0x006b,0xc023,0xc027,0x0067,0xc00a,0xc014,0x0039,0xc009,0xc013,0x0033,0x009d,0x009c,0x003d,0x003c,0x0035,0x002f,0x00ff
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2 && tcp.srcport==8443' -T fields -e frame.number -e ip.src -e tls.handshake.ciphersuite
56	192.0.2.77	0x0035
75	192.0.2.77	0x0035
94	192.0.2.78	0x0035
113	192.0.2.77	0xc030
```

54·73·92번은 **SNI가 없고**, 암호 스위트가 **딱 세 개**(`0x0035` AES256-SHA, `0x002f` AES128-SHA, `0xc013` ECDHE-RSA-AES128-SHA)예요. 모두 CBC에 SHA-1, 앞의 둘은 RSA 키 전송이에요. 일반 브라우저나 curl(111번, 31개)과 확연히 달라요. 서버는 클라이언트가 1순위로 둔 `0x0035`를 골랐어요. 그 결과 **전방 비밀성이 없는 연결**&#8203;이 됐어요.

이제 인증서를 봐요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==11 && tcp.srcport==8443' -T fields -e frame.number -e ip.src -e x509af.serialNumber -e x509sat.printableString -e x509sat.uTF8String -E occurrence=a -E aggregator=' | '
56	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
75	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
94	192.0.2.78	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
113	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
$ for f in 56 94; do tshark -r tls52.pcap -Y "frame.number==$f" -T fields -e tls.handshake.certificate | xxd -r -p | sha256sum | cut -c1-32; done
a073861ea644ad9fd6b3d43f9f45ab0d
a073861ea644ad9fd6b3d43f9f45ab0d
$ openssl x509 -in pki/c2.pem -noout -dates
notBefore=Dec 13 22:45:46 2026 GMT
notAfter=Dec 10 22:45:46 2036 GMT
```

- 주체와 발급자가 똑같아요(`localhost`, `Internet Widgits Pty Ltd`, `Some-State`). **OpenSSL 기본값으로 만든 자체 서명 인증서**&#8203;예요(6.3절).
- 두 IP(`192.0.2.77`, `192.0.2.78`)의 인증서 SHA-256 해시가 **같아요.** 같은 키와 인증서를 두 서버에 올린 거예요. 일련번호(`03e8`)만으로는 이 결론을 못 내리지만, 지문이 같으니 **같은 운영자의 인프라**&#8203;로 묶을 수 있어요.
- 유효 기간이 **10년**&#8203;이에요. 공인 CA는 발급할 수 없는 기간이에요.

### 9.9 접속 실패도 증거 { #lab-alert }

마지막 연결은 curl로 `https://192.0.2.77:8443/`에 접속한 거예요.

**(직접 실행 결과)**

```text
$ tshark -r tls52.pcap -Y 'tcp.stream==6 && tls' -T fields -e frame.number -e ip.src -e _ws.col.Info
111	10.10.6.41	Client Hello
113	192.0.2.77	Server Hello, Certificate, Server Key Exchange, Server Hello Done
115	10.10.6.41	Alert (Level: Fatal, Description: Unknown CA)
$ tshark -r tls52.pcap -Y 'tls.alert_message' -T fields -e frame.number -e ip.src -e tls.alert_message.level -e tls.alert_message.desc
29	10.10.6.41		
31	198.51.100.20		
65	192.0.2.77		
84	192.0.2.77		
103	192.0.2.78		
115	10.10.6.41	2	48
```

curl은 이 인증서를 믿을 수 없어서 **Fatal Alert `Unknown CA`(48)**&#8203;를 보내고 끊었어요. 앞쪽 Alert들(29·31번 등)은 이미 암호화된 구간의 정상 종료(close_notify)라 내용이 안 보여요. 평문 구간의 Alert만 읽을 수 있어요.

그리고 이 Client Hello(111번)도 **SNI가 없어요.** IP로 접속했기 때문이에요(4.4절). 그러니 "SNI 없음"만으로 54·73·92번을 악성이라고 할 수는 없고, **짧은 스위트 목록, 기본값 인증서, 같은 지문, 반복 패턴**&#8203;을 함께 봐야 해요. 이 연결은 누군가(아마 사용자나 다른 프로그램)가 같은 서버에 브라우저류 클라이언트로 접속해 봤다는 흔적이에요.

## 10. 실제 조사에서의 해석 { #in-practice }

- **TLS 1.2인지 1.3인지 먼저 보세요.** supported_versions로 판단해요. 1.2면 인증서까지 손에 넣고, 1.3이면 SNI와 크기·시간이 주된 단서예요.
- **SNI는 DNS 조회와 짝지어 보세요.** 접속 직전의 DNS 질의와 SNI가 같은 이름이면 자연스러워요. SNI 없이 IP로 접속했는데 그 IP를 조회한 DNS 기록도 없다면, 주소가 프로그램에 박혀 있었을 수 있어요.
- **인증서 지문으로 인프라를 묶으세요.** 같은 지문, 같은 SAN, 같은 기본값 조합은 다른 IP·다른 기간의 연결을 한 운영자로 엮어 줘요. 지문과 SAN은 위협 인텔리전스로 공유하기 좋은 지표이기도 해요(5.11강).
- **Client Hello의 구성은 거의 바뀌지 않아요.** 공격자가 IP와 도메인을 바꿔도 같은 도구를 쓰면 Client Hello는 같아요. 이게 5.3강 지문의 출발점이에요.
- **Random의 시각, 레코드 버전 같은 "의미 없는 필드"에 속지 마세요.** 해석하기 전에 그 필드가 지금도 의미가 있는지 확인하세요.

## 11. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] ECH 표준화.** RFC 9849(2026년 3월). Chrome과 Firefox는 표준화 전부터 지원했고, 대형 CDN도 켜고 있어요. 회사 네트워크에서는 브라우저 정책으로 끌 수 있어요.
- **[변경됨] 양자 내성 하이브리드 키 교환 기본화.** 주요 브라우저와 Go 1.24 이상 표준 라이브러리가 X25519MLKEM768을 기본으로 써요. Client Hello가 커져서 세그먼트가 나뉘는 걸 기본으로 생각하세요. 이 실습의 OpenSSL 3.0.13과 curl 8.5.0은 아직 이 그룹을 보내지 않았어요(OpenSSL은 3.5부터 지원).
- **[변경됨] 인증서 유효 기간 단축.** 200일(2026년 3월) → 100일(2027년 3월) → 47일(2029년 3월). 인증서가 더 자주 바뀌니, 인증서 지문은 **짧은 기간의 지표**&#8203;로 보고 SAN·발급 패턴과 함께 쓰세요.
- **[보충] 숫자로만 보이는 그룹.** 이 실습의 tshark 4.2.2는 그룹 `4588`(0x11ec)의 이름을 표시하지 않았어요. 도구가 이름을 모르면 IANA의 TLS Supported Groups 레지스트리에서 번호를 찾아보세요(`0x11ec` = X25519MLKEM768).

## 12. 정리 { #summary }

- TLS 핸드셰이크의 앞부분은 평문이라, 내용 없이도 **목적지 이름(SNI), 클라이언트 구성, 서버 선택**&#8203;을 읽을 수 있어요.
- 진짜 버전은 **supported_versions**&#8203;에 있어요. 레코드 버전과 Hello 버전은 호환용 고정값이에요.
- Client Hello의 암호 스위트·확장 목록은 **프로그램의 지문**&#8203;이에요.
- 인증서에서는 **SAN, 발급자, 유효 기간, SHA-256 지문**&#8203;이 중요해요. 같은 인프라는 지문으로 묶어요. 일련번호는 발급자 안에서만 유일해요.
- **TLS 1.3에서는 인증서가 암호화**&#8203;돼요. SNI, CT 로그, 다른 기록으로 보완해요.
- ECH는 SNI까지 숨겨요. DNS의 HTTPS 레코드가 새 단서가 돼요.

## 복습 문제 { #review }

**문제 1. (버전)** Server Hello의 Version 필드가 `0x0303`(TLS 1.2)이에요. 이 연결은 TLS 1.2라고 결론 내려도 될까요?

??? success "정답과 해설"
    **아니요.** TLS 1.3은 호환성 때문에 Version 필드를 `0x0303`으로 고정하고, 진짜 버전을 **supported_versions 확장**&#8203;에 넣어요. Server Hello에 supported_versions가 있고 값이 `0x0304`면 TLS 1.3이에요. 확장이 없을 때만 Version 필드의 값을 그대로 믿어요.

**문제 2. (시각)** Client Hello의 "GMT Unix Time"이 사건 사흘 전 날짜를 가리켜요. 클라이언트 시계가 사흘 늦었다는 증거로 쓸 수 있을까요?

??? success "정답과 해설"
    **쓸 수 없어요.** 주요 TLS 라이브러리는 Random의 앞 4바이트도 무작위로 채워요. Wireshark가 그 값을 날짜로 풀어 보여 줄 뿐이에요. 이번 실습에서도 2057년이 나왔어요. 접속 시각은 캡처 장비의 타임스탬프로 판단하고, 클라이언트 시계는 HTTP Date 머리글(평문일 때), 엔드포인트 로그 등 다른 증거로 확인하세요.

**문제 3. (TLS 1.3 인증서)** Zeek `x509.log`에 의심 IP의 인증서가 하나도 없어요. 그 서버는 인증서를 안 쓴 걸까요?

??? success "정답과 해설"
    **TLS 1.3 연결이었을 가능성이 높아요.** TLS 1.3에서는 Certificate 메시지가 암호화돼서 센서가 볼 수 없어요(세션 재개로 인증서 교환 자체가 없었을 수도 있어요). `ssl.log`에서 버전과 SNI를 확인하고, SNI로 CT 로그를 검색하거나, OPSEC을 고려해 별도 환경에서 서버 인증서를 받아 보는 방법을 써요.

**문제 4. (인프라 묶기)** 두 IP의 인증서 일련번호가 둘 다 `1000`이에요. 같은 인증서라고 보고해도 될까요?

??? success "정답과 해설"
    **아직 안 돼요.** 일련번호는 **발급자 안에서만** 유일해요. 자체 서명 인증서는 누구나 아무 번호를 붙일 수 있고, 같은 도구의 기본값이면 번호가 겹칠 수 있어요. 인증서 전체의 **SHA-256 지문**&#8203;이 같아야 같은 인증서(같은 공개키)라고 할 수 있어요. 이번 실습에서는 지문까지 같아서 같은 인프라로 묶을 수 있었어요.

**문제 5. (SNI 없음)** SNI가 없는 Client Hello를 모두 경보로 만들자는 제안이 나왔어요. 어떻게 답할까요?

??? success "정답과 해설"
    **오탐이 많을 거예요.** RFC 6066은 SNI에 IP 주소를 넣지 못하게 해서, IP로 접속하는 정상 클라이언트(관리 콘솔, 장비 API, 이번 실습의 curl)는 SNI를 안 보내요. SNI 없음은 **다른 조건과 묶을 때** 쓸모 있어요. 예: 이름 있는 공인 인증서를 쓰는 외부 서버에 SNI 없이 접속, 짧거나 오래된 스위트 목록, 일정한 주기, 알려진 지문(5.3강).

**문제 6. (ECH)** 직원 PC들이 같은 CDN 이름으로만 SNI를 보내고 있어요. 어떤 일이 일어나고 있을 수 있고, 무엇을 더 볼 수 있나요?

??? success "정답과 해설"
    **ECH**&#8203;를 쓰고 있을 수 있어요. 바깥 Client Hello에는 CDN의 공용 이름만 있고, 진짜 SNI는 `encrypted_client_hello` 확장 안에 암호화돼 있어요. 이럴 땐 접속 직전의 **DNS 조회(특히 HTTPS 레코드 질의 이름)**, 엔드포인트의 브라우저 기록, 프록시의 TLS 검사 기록을 봐요. 회사 정책상 허용하지 않는다면 브라우저 정책으로 ECH를 끄는 방법도 있어요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Go 1.24.7, OpenSSL 3.0.13, curl 8.5.0, 파이썬 3.13, tcpdump, tshark 4.2.2. 실행 결과는 2026-12-14 오전(KST)에 얻었습니다.
- E. Rescorla, [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)(4.1.2 Client Hello와 legacy_version, 4.2.1 supported_versions, 부록 D.4 호환 모드). 확인: 2026-12-14.
- D. Eastlake 3rd, [RFC 6066 — TLS Extensions: Extension Definitions](https://www.rfc-editor.org/rfc/rfc6066)(3절 Server Name Indication, IP 주소 금지). 확인: 2026-12-14.
- [RFC 9849 — TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)(2026년 3월). 확인: 2026-12-14.
- D. Benjamin, [RFC 8701 — Applying GREASE to TLS Extensibility](https://www.rfc-editor.org/rfc/rfc8701). 확인: 2026-12-14.
- CA/Browser Forum, [Ballot SC-081v3: Introduce Schedule of Reducing Validity and Data Reuse Periods](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/). 확인: 2026-12-14.
- Let's Encrypt, [Certificate Lifetime Rationale and Plans](https://letsencrypt.org/docs/cert-lifetimes/)(90일 기본, 6일 선택, 2028년 2월까지 45일). 확인: 2026-12-14.
- 이 시리즈의 [5.1강](encoding-and-encryption.md)(대칭·비대칭, DH, 전방 비밀성), [1.11강](../part-1/network-evidence-acquisition.md)(수집 위치), [1.13강](../part-1/lab-carving-exfiltrated-data.md)(Export Packet Bytes).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 인증서는 가상입니다.
