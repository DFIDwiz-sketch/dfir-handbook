---
title: "4.2강 — SMTP 대화 읽기: 명령과 응답, MIME 첨부, 인증, STARTTLS"
tags:
  - training
  - network-forensics
  - email
  - smtp
---

# 4.2강 — SMTP 대화 읽기: 명령과 응답, MIME 첨부, 인증, STARTTLS { #smtp-dialogue }

!!! abstract "이번 회차의 범위"
    - SMTP 대화의 순서: 인사(220) → `EHLO`와 확장 목록 → 봉투(`MAIL FROM`, `RCPT TO`) → `DATA`와 마침표 → `QUIT`, 그리고 세 자리 응답 코드
    - **MIME**: 영어 글자만 나르던 SMTP가 첨부와 한글을 나르는 방법(경계 문자열, base64, quoted-printable, `=?utf-8?b?...?=`)
    - **SMTP 인증**: `LOGIN`, `PLAIN`, `OAUTHBEARER`는 인코딩일 뿐 암호화가 아니다
    - **STARTTLS**: 같은 연결을 도중에 암호화로 바꾸기. 바꾸기 전과 후에 서버가 알려 주는 기능이 달라지는 것
    - 제출 서버 두 대를 띄워 네 가지 세션을 잡고, 계정 정보를 읽고, 첨부를 꺼내 해시로 맞춰 보기(직접 실행)
    - [주의] tshark 4.2.2에서 `smtp.req.command == "STARTTLS"` 필터가 **아무것도 찾지 못하는** 이유(직접 확인)
    - Zeek의 `smtp.log`와 `files.log`가 남기는 것과 남기지 않는 것
    - **[보충]** MTA-STS·DANE, Exchange Online의 SMTP AUTH 기본 인증 종료 일정, STARTTLS 구현 취약점 연구

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 낮(KST)에 얻었습니다. 서버는 파이썬 aiosmtpd 1.4.6으로 두 대를 띄웠고(정상 설정 한 대, 오래된 설정 한 대), 클라이언트는 파이썬 3.13 표준 라이브러리 `smtplib`, 인증서는 OpenSSL 3.0.13으로 만들었어요. 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2와 Zeek 9.0.1(공식 Docker 이미지)로 했습니다. 사례는 **(가상 사례)**&#8203;이고, 계정, 비밀번호, 토큰은 모두 연습용으로 지어낸 것이에요.

## 1. 상황: 내가 보내지 않은 전 직원 메일 { #situation }

**(가상 사례)** 재무팀 한영희 님(`yhan@corp.example`)의 이름으로 전 직원에게 "3분기 정산 내역 확인 요청" 메일이 나갔어요. 첨부된 HTML 파일을 열면 로그인 화면처럼 생긴 바깥 주소로 이어집니다. 한영희 님은 그런 메일을 보낸 적이 없다고 해요. 사내 메일 서버의 로그를 보니 이 메일은 평소 쓰는 제출 서버(`smtp.corp.example`)가 아니라, 복합기의 "스캔해서 메일로 보내기"용으로 남겨 둔 **오래된 중계 서버**(`relay-old.corp.example`)를 거쳐 들어왔어요. 다행히 그 서버 앞에서 잡은 캡처가 있습니다.

4.1강에서는 메일이 **어디를 지나왔는지**를 머리글로 읽었어요. 이번 회차는 한 구간 안의 **대화 자체**를 읽습니다. 누가 어떤 계정으로 로그인했는지, 무엇을 첨부했는지, 어디서부터 암호화되어 보이지 않는지를 캡처에서 꺼내는 법이에요.

## 2. SMTP 대화의 구조 { #dialogue }

**비유: 전화로 하는 등기 접수.** 전화를 걸면 직원이 "○○우체국입니다"라고 받고(인사), 나는 "△△회사입니다, 어떤 서비스가 되나요?"라고 물어요(EHLO). 직원이 가능한 서비스를 죽 불러 주면(확장 목록), "보내는 사람은 이렇고, 받는 사람은 이렇습니다"(봉투)라고 말한 뒤 "이제 내용을 불러 드릴게요"(DATA)라고 하고 편지를 끝까지 읽어 줍니다. 끝났다는 표시로 "이상입니다"(마침표 한 줄)라고 하면, 직원이 접수 번호를 알려 줘요(250 queued as …).

**비유가 안 맞는 곳.** 전화와 달리 SMTP에서는 **"이상입니다"가 마침표 한 글자**예요. 편지 본문에 마침표만 있는 줄이 있으면 어떻게 할까요? 보내는 쪽이 그 줄 앞에 마침표를 하나 더 붙여 보내고(dot-stuffing), 받는 쪽이 하나를 떼어 냅니다(RFC 5321 4.5.2절). 패킷에서 본문을 직접 꺼낼 때 `..`로 시작하는 줄이 보이면 이 때문이에요.

**실제 원리.** 4.2강 실습의 한 세션(복합기가 스캔 파일을 보내는 장면)을 그대로 옮기면 이래요. `C:`는 클라이언트, `S:`는 서버예요.

```text
S: 220 relay-old.corp.example Python SMTP 1.4.6
C: ehlo mfp7f.corp.example
S: 250-relay-old.corp.example
S: 250-SIZE 33554432
S: 250-8BITMIME
S: 250-SMTPUTF8
S: 250-AUTH LOGIN OAUTHBEARER PLAIN
S: 250 HELP
C: AUTH LOGIN c2Nhbi1tZnA=
S: 334 UGFzc3dvcmQA
C: c2NhbjEyMzQ=
S: 235 2.7.0 Authentication successful
C: mail from:<scan-mfp@corp.example> size=762
S: 250 OK
C: rcpt to:<yhan@corp.example>
S: 250 OK
C: data
S: 354 End data with <CR><LF>.<CR><LF>
C: (머리글, 빈 줄, 본문 …)
C: .
S: 250 2.0.0 Ok: queued
C: quit
S: 221 Bye
```

| 단계 | 내용 | 조사에서 볼 것 |
| --- | --- | --- |
| 인사 `220` | 서버가 먼저 말함. 서버 이름과 종종 **프로그램 이름과 버전** | 서버 소프트웨어 식별(위 예는 `Python SMTP 1.4.6`). 공격자의 서버를 찾는 단서가 되기도 함 |
| `EHLO`/`HELO` | 클라이언트가 자기 이름을 밝힘. `EHLO`는 확장 기능 목록을 요청 | 4.1강의 `Received: from` 뒤 이름이 이것. 자기 소개일 뿐 |
| 확장 목록 `250-` | `SIZE`, `8BITMIME`, `SMTPUTF8`, `PIPELINING`, `STARTTLS`, `AUTH ...`, `CHUNKING` 등 | **암호화 전후로 목록이 달라지는지**(5절), 어떤 인증 방식을 허용하는지 |
| `AUTH` | 로그인(제출 서버) | 계정 이름, 성공(`235`)·실패(`535`) |
| `MAIL FROM`, `RCPT TO` | 봉투. 받는 사람이 여럿이면 `RCPT TO`가 여러 번 | 실제 받는 사람 전체 목록(Bcc 포함) |
| `DATA` → `354` → 내용 → `.` | 머리글과 본문. 머리글과 본문 사이는 빈 줄(`0D 0A 0D 0A`) | 메시지 전체. 첨부는 MIME으로 이 안에(3절) |
| `250 ... queued as` | 서버가 받아들임. 대기열 번호 | 서버 로그와 잇는 열쇠 |

**응답 코드.** 첫 자리로 뜻이 갈려요. `2xx` 성공, `3xx` 계속 보내라(`334` 인증 다음 단계, `354` 내용 보내라), `4xx` 일시적 실패(나중에 다시 보내라. 그레이리스팅이 이것을 씀), `5xx` 영구 실패(`535` 인증 실패, `550` 받는 사람 없음·정책 거부). `2.7.0`, `5.7.8` 같은 세 숫자는 확장 상태 코드(RFC 3463)로, 가운데 `7`은 보안·정책 관련이라는 뜻이에요.

**명령이 한 패킷에 하나라는 보장은 없어요.** 4.1강의 Postfix끼리의 대화처럼 서버가 `PIPELINING`을 알리면 클라이언트는 `MAIL`, `RCPT`, `DATA`를 한꺼번에 보냅니다. 또 `CHUNKING`(RFC 3030)을 알린 서버에는 `DATA` 대신 `BDAT 크기` 명령으로 정해진 바이트 수만큼 내용을 보낼 수 있고, 이때는 끝을 알리는 마침표 줄이 없어요. "마침표 줄을 찾아 본문을 자른다"는 식으로 직접 짠 스크립트는 이런 세션에서 틀립니다. 그리고 명령은 대소문자를 가리지 않아요. 위 예의 클라이언트(파이썬 `smtplib`)는 `ehlo`, `mail`, `data`를 소문자로 보냈습니다. 문자열로 검색할 때는 대소문자를 무시하세요.

## 3. MIME: 첨부와 한글을 나르는 법 { #mime }

SMTP는 처음에 **영어 글자(7비트 US-ASCII)로 된 짧은 글**을 나르려고 만들어졌어요. 파워포인트 파일, 사진, 한글은 고려하지 않았습니다. 그래서 나중에 **MIME**(Multipurpose Internet Mail Extensions, RFC 2045~2049)이 덧붙었어요. 핵심은 세 가지예요.

1. **글자로 바꿔 싣기(인코딩).** 이진 파일은 **base64**로 바꿔요. 3바이트를 영문자·숫자·`+`·`/` 64가지 글자 4개로 나타내므로 크기가 약 4/3배가 됩니다. 글자가 대부분인 본문은 **quoted-printable**로, ASCII가 아닌 바이트만 `=EC=95=88`처럼 바꿔요.
2. **경계 문자열로 나누기.** 메일 머리글의 `Content-Type: multipart/mixed; boundary="..."`가 이 메일 안에서만 쓰는 경계 문자열을 알려 줘요. 본문 안에서 `--경계`로 시작하는 줄마다 새 조각(part)이 시작되고, `--경계--`로 끝납니다. 각 조각은 **자기만의 머리글**(종류, 인코딩, 파일 이름)과 빈 줄, 내용으로 이루어져요.
3. **머리글 속 비ASCII 글자.** 제목이나 이름의 한글은 `=?utf-8?b?7ZWc7JiB7Z2s?=` 같은 **encoded-word**(RFC 2047)로 씁니다. `=?문자 집합?인코딩?내용?=` 모양이고, 인코딩은 `b`(base64) 또는 `q`(quoted-printable 비슷한 방식)예요.

    문자 집합은 UTF-8만이 아니에요. 오래된 메일 프로그램이나 서유럽 쪽 메일에서는 `=?iso-8859-1?q?Caf=E9?=`(latin-1), 한국어 메일에서는 `=?euc-kr?b?...?=`나 `=?ks_c_5601-1987?b?...?=`도 흔해요. 문자 집합을 잘못 골라 풀면 글자가 깨지니, 꼭 머리글에 적힌 문자 집합으로 풀어요. 손으로 풀 때는 Python의 `email.header.decode_header()`나 오프라인 CyberChef(1.14강)를 쓰고, 사건 자료를 온라인 디코더에 넣지 않아요.

**(직접 실행 결과)** 1절 사건의 메일이 서버에 도착한 모습이에요.

```text
From: =?utf-8?b?7ZWc7JiB7Z2s?= <yhan@corp.example>
To: all-staff@corp.example
Subject: =?utf-8?b?M+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=?=
Date: Thu, 10 Dec 2026 03:47:08 +0000
Message-ID: <179687442892.4266.3072025343616401782@corp.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="===============1852256402590844750=="

--===============1852256402590844750==
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

=EC=95=88=EB=85=95=ED=95=98=EC=84=B8=EC=9A=94. =EC=B2=A8=EB=B6=80=ED=95=9C =
=EC=A0=95=EC=82=B0 =EB=82=B4=EC=97=AD=EC=9D=84 =EC=97=B4=EC=96=B4 =ED=99=95=
=EC=9D=B8=ED=95=B4 =EC=A3=BC=EC=84=B8=EC=9A=94.
=EC=9E=AC=EB=AC=B4=ED=8C=80 =ED=95=9C=EC=98=81=ED=9D=AC =EB=93=9C=EB=A6=BC

--===============1852256402590844750==
Content-Type: image/png
Content-Transfer-Encoding: base64
Content-Disposition: inline; filename="logo.png"
MIME-Version: 1.0

iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEUlEQVR4nGM4ISeHFTEMLQkAkL9B
AbKfPiIAAAAASUVORK5CYII=

--===============1852256402590844750==
Content-Type: text/html
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="Q3_statement.html"
MIME-Version: 1.0

PGh0bWw+PGJvZHk+PHA+UHJhY3RpY2UgZmlsZSBmb3IgbGVzc29uIDQuMi48L3A+PGEgaHJlZj0i
aHR0cHM6Ly9sb2dpbi5leGFtcGxlLm5ldC9jb3JwIj5WaWV3IHN0YXRlbWVudDwvYT48L2JvZHk+
PC9odG1sPgo=

--===============1852256402590844750==--
```

사람 눈으로는 한 글자도 읽히지 않지만, 구조는 단순해요. 조각이 셋이고, 첫째는 본문(quoted-printable), 둘째는 `inline`으로 표시하라는 그림, 셋째는 `attachment`인 HTML 파일입니다.

- **`Content-Disposition: inline`**&#8203;은 받는 프로그램에게 "아이콘이 아니라 **본문 안에 바로 보여 달라**"고 요청해요. 공격자가 그림을 해석하는 라이브러리의 취약점을 노린다면, 사용자가 클릭하지 않아도 미리 보기만으로 그 코드가 돌게 만들 수 있다는 점에서 의미가 있습니다.
- **`multipart/alternative`**&#8203;는 "같은 내용의 다른 판"이라는 뜻이에요. 보통 일반 텍스트판과 HTML판이 함께 들어 있고, 받는 프로그램은 하나만 보여 줍니다. 자동 추출 도구가 같은 내용의 파일을 두 개(`.txt`와 `.html`) 꺼내 놓는 흔한 이유예요(4.4강).
- **파일 이름은 보낸 사람이 정해요.** `filename="Q3_statement.html"`은 아무렇게나 쓸 수 있는 글자이고, 확장자와 실제 내용이 다를 수 있습니다. 꺼낸 뒤에는 `file` 명령이나 해시로 내용을 확인해요.

!!! info "[보충] SMTPUTF8: 인코딩 없이 UTF-8 그대로 (확인: 2026-12-10)"
    위 서버들은 확장 목록에 `SMTPUTF8`을 알렸어요(4.1강의 Postfix도). RFC 6531(2012)의 이 확장을 쓰면 주소와 머리글에 UTF-8 글자를 encoded-word 없이 그대로 보낼 수 있고, `한영희@회사.example` 같은 국제화 메일 주소도 가능해집니다. 이 실습의 클라이언트는 쓰지 않았지만, 캡처에서 머리글에 UTF-8 바이트가 그대로 보인다면 이 확장을 쓴 세션일 수 있어요. 문자열 검색을 할 때는 **encoded-word로 된 것과 UTF-8 그대로인 것 둘 다** 찾아야 합니다.

## 4. SMTP 인증 { #auth }

예전에는 메일 서버가 누가 보내든 받아서 넘겨 줬어요. 스팸 발송자가 이것을 이용해(오픈 릴레이) 남의 서버로 대량의 위조 메일을 보내자, 1999년 RFC 2554로 **SMTP AUTH**가 만들어졌고 지금은 RFC 4954가 이를 대체했습니다. 오늘날의 제출 서버(587/465)는 거의 모두 로그인을 요구해요.

인증 방식(SASL 메커니즘)은 여러 가지이고, 서버가 `250-AUTH ...` 줄로 허용하는 방식을 알려 줍니다.

| 방식 | 보내는 것 | 패킷에서 보이는 것 |
| --- | --- | --- |
| `LOGIN` | 서버가 `334`로 "Username:", "Password:"를 묻고(base64), 클라이언트가 하나씩 base64로 답함. 사용자 이름을 `AUTH LOGIN` 줄에 미리 붙일 수도 있음 | 사용자 이름과 비밀번호 **그대로** (base64만 풀면 됨) |
| `PLAIN` | `권한 ID \0 사용자 이름 \0 비밀번호`를 base64로 한 줄에(RFC 4616) | 같음 |
| `OAUTHBEARER` | 메일 서비스가 발급한 접근 토큰을 base64로(RFC 7628) | **토큰 그대로**. 토큰을 가진 사람은 그 계정으로 메일을 보낼 수 있음 |
| `CRAM-MD5`, `SCRAM-SHA-*` | 서버가 준 도전값에 대한 해시·증명 | 비밀번호는 보이지 않음(다만 `CRAM-MD5`는 사전 공격 대상이 될 수 있음) |

**인코딩은 암호화가 아니에요.** base64는 누구나 되돌릴 수 있습니다. 그래서 정상적인 서버는 TLS가 걸리기 전에는 `LOGIN`, `PLAIN`을 알리지 않아요(5절). 반대로 말하면, **평문 연결에서 이런 인증이 오갔다면 그 계정 정보는 캡처를 볼 수 있는 모든 사람에게 노출된 것**이고, 조사자에게는 "어떤 계정이 쓰였는가"라는 강한 증거가 됩니다. `OAUTHBEARER`는 비밀번호가 아니라 철회할 수 있는 토큰이라는 점에서 낫지만, 패킷에 보인다면 **유효 기간 동안은 비밀번호와 같다**고 보고 철회해야 해요.

## 5. STARTTLS와 처음부터 TLS { #starttls }

SMTP 연결을 암호화하는 방법은 두 가지예요.

- **처음부터 TLS(implicit TLS).** 465번 포트처럼 연결하자마자 TLS 협상을 하고, 그 안에서 SMTP를 시작해요(4.1강 [보충]).
- **STARTTLS.** 평문으로 시작해서, 서버가 확장 목록에 `STARTTLS`를 알리면 클라이언트가 `STARTTLS` 명령을 보내고, 서버가 `220 Ready to start TLS`로 답하면 **같은 TCP 연결 위에서** TLS 협상을 합니다. 협상이 끝나면 클라이언트는 `EHLO`를 **다시** 보내야 하고, 서버는 그때 새로운 확장 목록을 알려 줘요. 25번과 587번에서 쓰는 방식입니다(RFC 3207).

STARTTLS의 장점은 포트를 따로 쓰지 않아도 된다는 것이지만, 조사자와 공격자 모두에게 중요한 약점이 있어요. **암호화 전의 대화는 누구나 보고 바꿀 수 있다**는 점입니다. 중간에서 서버의 `250-STARTTLS` 줄을 지우면, "가능하면 암호화"로 설정된 클라이언트는 그냥 평문으로 계속 보내요(STRIPTLS, 다운그레이드). 오래된 방화벽의 SMTP 검사 기능이 `STARTTLS` 줄을 `XXXXXXXA` 같은 글자로 덮어써서 같은 결과를 내는 경우도 흔히 알려져 있습니다. 캡처의 확장 목록에 이런 이상한 줄이 보이면, 중간 장비가 대화를 고치고 있다는 신호예요.

## 6. 실습: 제출 서버 두 대, 네 가지 세션 { #lab }

1절의 상황을 만들어 봤어요. 서버 두 대를 띄웠습니다.

- `smtp.corp.example`(`10.10.1.25:587`): 정상 설정. `STARTTLS`를 요구하고, TLS 뒤에만 인증을 허용해요.
- `relay-old.corp.example`(`10.10.1.26:587`): 복합기 때문에 남겨 둔 오래된 설정. TLS가 없고, **평문으로 인증을 허용**해요. aiosmtpd는 이 설정을 띄울 때 스스로 경고를 냈습니다.

```text
UserWarning: Requiring AUTH while not requiring TLS can lead to security vulnerabilities!
```

그리고 네 가지 세션을 보냈어요.

1. 복합기(`10.10.7.50`)가 오래된 중계 서버로 스캔 파일을 보냄(`AUTH LOGIN`).
2. **`10.10.6.44`(한영희 님의 PC가 아님)**&#8203;가 한영희 님 계정으로 오래된 중계 서버에 로그인. 한 번 틀리고 두 번째에 성공한 뒤, 전 직원에게 HTML 첨부 메일을 보냄(`AUTH PLAIN`).
3. 한영희 님의 실제 PC(`10.10.6.31`)가 정상 서버로 `STARTTLS` 후 로그인해서 메일을 보냄.
4. 같은 PC의 메일 앱이 설정 실수로 오래된 중계 서버에 `OAUTHBEARER` 토큰으로 로그인.

??? example "서버 스크립트 (srv42.py)"
    ```python
    #!/usr/bin/env python3
    """Two practice submission servers (aiosmtpd).
     10.10.1.25:587  smtp.corp.example   STARTTLS, AUTH only after TLS (the normal setup)
     10.10.1.26:587  relay-old.corp.example  no TLS, AUTH allowed in the clear (a legacy relay for printers)
    Accepted messages are written to ./spool/<server>-<n>.eml"""
    import ssl, time, base64, itertools, pathlib
    from aiosmtpd.controller import Controller
    from aiosmtpd.smtp import AuthResult, LoginPassword

    USERS = {'yhan': 'Winter-2026!', 'scan-mfp': 'scan1234'}
    TOKENS = {'ya29.EXAMPLE-token-yhan': 'yhan'}
    spool = pathlib.Path('spool'); spool.mkdir(exist_ok=True)
    seq = itertools.count(1)

    def authenticator(server, session, envelope, mechanism, auth_data):
        if isinstance(auth_data, LoginPassword):
            ok = USERS.get(auth_data.login.decode()) == auth_data.password.decode()
            return AuthResult(success=ok, handled=False)
        return AuthResult(success=False, handled=False)

    class Handler:
        def __init__(self, name): self.name = name
        async def handle_DATA(self, server, session, envelope):
            p = spool / f'{self.name}-{next(seq)}.eml'
            p.write_bytes(envelope.original_content)
            return '250 2.0.0 Ok: queued'
        async def auth_OAUTHBEARER(self, server, args):
            # RFC 7628: AUTH OAUTHBEARER <base64 gs2-header ^A auth=Bearer <token> ^A^A>
            raw = base64.b64decode(args[1]).decode()
            tok = raw.split('auth=Bearer ')[1].split('\x01')[0]
            return AuthResult(success=tok in TOKENS, auth_data=TOKENS.get(tok))

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain('cert.pem', 'key.pem')
    a = Controller(Handler('smtp'), hostname='10.10.1.25', port=587, server_hostname='smtp.corp.example',
                   tls_context=ctx, require_starttls=True, authenticator=authenticator, auth_required=True)
    b = Controller(Handler('relay-old'), hostname='10.10.1.26', port=587, server_hostname='relay-old.corp.example',
                   authenticator=authenticator, auth_required=True, auth_require_tls=False)
    a.start(); b.start()
    print('listening')
    while True: time.sleep(3600)
    ```

??? example "클라이언트 스크립트 (send42.py)"
    ```python
    #!/usr/bin/env python3
    """Four submissions for lesson 4.2 (run while dumpcap captures lo)."""
    import smtplib, ssl, base64, time, zlib, struct
    from email.message import EmailMessage
    from email.headerregistry import Address
    from email.utils import make_msgid, formatdate

    def png(w=8, h=8, rgb=(200, 30, 30)):
        raw = b''.join(b'\x00' + bytes(rgb) * w for _ in range(h))
        def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + \
               chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')

    # 1) a multifunction printer sends a scan through the legacy relay: AUTH LOGIN, no TLS
    m = EmailMessage()
    m['From'] = 'Scanner 7F <scan-mfp@corp.example>'; m['To'] = 'yhan@corp.example'
    m['Subject'] = 'Scanned document'; m['Date'] = formatdate(localtime=True)
    m['Message-ID'] = make_msgid(domain='mfp7f.corp.example')
    m.set_content('Scanned on MFP-7F.\n')
    m.add_attachment(b'%PDF-1.4\n% practice file\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n',
                     maintype='application', subtype='pdf', filename='scan_0001.pdf')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='mfp7f.corp.example', source_address=('10.10.7.50', 0))
    s.ehlo(); s.user, s.password = 'scan-mfp', 'scan1234'
    s.auth('LOGIN', s.auth_login); s.send_message(m); s.quit()
    time.sleep(5)

    # 2) someone on 10.10.6.44 uses yhan's account on the legacy relay: one wrong password, then the right one
    m = EmailMessage()
    m['From'] = Address('한영희', 'yhan', 'corp.example'); m['To'] = 'all-staff@corp.example'
    m['Subject'] = '3분기 정산 내역 확인 요청'; m['Date'] = formatdate(localtime=True)
    m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('안녕하세요. 첨부한 정산 내역을 열어 확인해 주세요.\n재무팀 한영희 드림\n', cte='quoted-printable')
    m.add_attachment(png(), maintype='image', subtype='png', filename='logo.png', disposition='inline')
    m.add_attachment(b'<html><body><p>Practice file for lesson 4.2.</p>'
                     b'<a href="https://login.example.net/corp">View statement</a></body></html>\n',
                     maintype='text', subtype='html', filename='Q3_statement.html')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='WS-0644', source_address=('10.10.6.44', 0))
    s.ehlo()
    for pw in ('Autumn-2026!', 'Winter-2026!'):
        s.user, s.password = 'yhan', pw
        try:
            s.auth('PLAIN', s.auth_plain); break
        except smtplib.SMTPAuthenticationError as e:
            print('auth failed:', e.smtp_code)
    s.send_message(m); s.quit()
    time.sleep(5)

    # 3) yhan's own PC, the normal way: STARTTLS first, then AUTH LOGIN inside TLS
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    m = EmailMessage()
    m['From'] = 'yhan@corp.example'; m['To'] = 'jkim@corp.example'; m['Subject'] = 'Lunch?'
    m['Date'] = formatdate(localtime=True); m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('Lunch at 12?\n')
    s = smtplib.SMTP('10.10.1.25', 587, local_hostname='WS-0631', source_address=('10.10.6.31', 0))
    s.ehlo(); s.starttls(context=ctx); s.ehlo()
    s.user, s.password = 'yhan', 'Winter-2026!'
    s.auth('LOGIN', s.auth_login); s.send_message(m); s.quit()
    time.sleep(5)

    # 4) a mail app on yhan's PC using an OAuth bearer token, pointed at the legacy relay by mistake
    m = EmailMessage()
    m['From'] = 'yhan@corp.example'; m['To'] = 'jkim@corp.example'; m['Subject'] = 'Re: Lunch?'
    m['Date'] = formatdate(localtime=True); m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('Sounds good.\n')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='WS-0631', source_address=('10.10.6.31', 0))
    s.ehlo()
    tok = base64.b64encode(b'n,a=yhan@corp.example,\x01auth=Bearer ya29.EXAMPLE-token-yhan\x01\x01').decode()
    print(s.docmd('AUTH', 'OAUTHBEARER ' + tok))
    s.send_message(m); s.quit()
    ```

    루프백에 `10.10.1.25`, `10.10.1.26`, `10.10.7.50`, `10.10.6.31`, `10.10.6.44`를 붙이고, `openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 -subj "/CN=smtp.corp.example"`로 인증서를 만든 뒤, `dumpcap -i lo -f "tcp port 587" -w sub.pcap`으로 캡처하며 실행했어요.

### 6.1 세션 한눈에 보기 { #overview }

**(직접 실행 결과)** 클라이언트가 보낸 명령과 서버의 인증 응답만 추렸어요(`EHLO` 응답 줄과 `250 OK`는 줄였어요).

```text
$ tshark -r sub.pcap -Y smtp -T fields -e frame.number -e ip.src -e ip.dst \
    -e smtp.req.command -e smtp.req.parameter -e smtp.response.code -e smtp.rsp.parameter
13  10.10.1.26  10.10.7.50          250  AUTH LOGIN OAUTHBEARER PLAIN
17  10.10.7.50  10.10.1.26  AUTH  LOGIN c2Nhbi1tZnA=
18  10.10.1.26  10.10.7.50          334  UGFzc3dvcmQA
19  10.10.7.50  10.10.1.26
20  10.10.1.26  10.10.7.50          235  2.7.0 Authentication successful
21  10.10.7.50  10.10.1.26  mail  from:<scan-mfp@corp.example> size=762
23  10.10.7.50  10.10.1.26  rcpt  to:<yhan@corp.example>
…
47  10.10.1.26  10.10.6.44          250  AUTH LOGIN OAUTHBEARER PLAIN
50  10.10.6.44  10.10.1.26  AUTH  PLAIN AHloYW4AQXV0dW1uLTIwMjYh
51  10.10.1.26  10.10.6.44          535  5.7.8 Authentication credentials invalid
52  10.10.6.44  10.10.1.26  AUTH  PLAIN AHloYW4AV2ludGVyLTIwMjYh
53  10.10.1.26  10.10.6.44          235  2.7.0 Authentication successful
54  10.10.6.44  10.10.1.26  mail  from:<yhan@corp.example> size=1445
56  10.10.6.44  10.10.1.26  rcpt  to:<all-staff@corp.example>
…
79  10.10.1.25  10.10.6.31          250  STARTTLS
83  10.10.6.31  10.10.1.25  STAR  TLS
84  10.10.1.25  10.10.6.31          220  Ready to start TLS
…
124 10.10.1.26  10.10.6.31          250  AUTH LOGIN OAUTHBEARER PLAIN
127 10.10.6.31  10.10.1.26  AUTH  OAUTHBEARER bixhPXloYW5AY29ycC5leGFtcGxlLAFhdXRoPUJlYXJlciB5YTI5LkVYQU1QTEUtdG9rZW4teWhhbgEB
128 10.10.1.26  10.10.6.31          235  2.7.0 Authentication successful
```

정상 서버(`10.10.1.25`)는 처음 확장 목록에 `AUTH`를 **알리지 않고** `STARTTLS`만 알렸어요(79번). 그 뒤로 85번 패킷부터는 TLS라서, 두 번째 `EHLO`, 인증, 봉투, 내용이 모두 보이지 않습니다. 반면 오래된 중계 서버는 평문 연결에서 바로 `AUTH LOGIN OAUTHBEARER PLAIN`을 알렸어요.

!!! warning "[주의] `smtp.req.command == \"STARTTLS\"`는 tshark 4.2.2에서 아무것도 찾지 못해요 (직접 확인)"
    위 출력의 83번 줄을 보세요. `STARTTLS`가 명령 `STAR`와 인자 `TLS`로 쪼개져 있어요. `-V`로 보면 `Command Line: STARTTLS`, `Command: STAR`, `Request parameter: TLS`입니다. 그래서 `-Y 'smtp.req.command == "STARTTLS"'`는 0개, `-Y 'smtp.req.command == "STAR"'`는 1개를 찾았어요. STARTTLS를 쓴 세션을 찾을 때는 응답 쪽(`smtp.response.code == 220 && smtp.rsp.parameter contains "TLS"`)이나 그 연결에 이어진 TLS 핸드셰이크로 찾는 편이 안전해요. 이렇게 필터가 조용히 0건을 내는 경우가 있으니, 새 필터는 **결과가 있어야 할 캡처로 먼저 시험**해 보세요.

### 6.2 계정 정보 읽기 { #credentials }

base64는 `base64 -d`로 바로 풀려요.

**(직접 실행 결과)**

```text
$ echo c2Nhbi1tZnA= | base64 -d; echo; echo c2NhbjEyMzQ= | base64 -d; echo
scan-mfp
scan1234
$ echo AHloYW4AV2ludGVyLTIwMjYh | base64 -d | od -c
0000000  \0   y   h   a   n  \0   W   i   n   t   e   r   -   2   0   2
0000020   6   !
$ echo bixhPXloYW5AY29ycC5leGFtcGxlLAFhdXRoPUJlYXJlciB5YTI5LkVYQU1QTEUtdG9rZW4teWhhbgEB | base64 -d | od -c
0000000   n   ,   a   =   y   h   a   n   @   c   o   r   p   .   e   x
0000020   a   m   p   l   e   , 001   a   u   t   h   =   B   e   a   r
0000040   e   r       y   a   2   9   .   E   X   A   M   P   L   E   -
0000060   t   o   k   e   n   -   y   h   a   n 001 001
$ echo UGFzc3dvcmQA | base64 -d | od -c
0000000   P   a   s   s   w   o   r   d  \0
```

- `PLAIN`은 `\0` 사이에 사용자 이름과 비밀번호가 있어요. 맨 앞 칸(권한 ID)은 비어 있습니다.
- `OAUTHBEARER`는 `n,a=사용자,` 다음에 `\x01`로 나뉜 `auth=Bearer 토큰`이 있어요.
- 서버의 `334` 프롬프트는 서버마다 달라요. 흔히 `Username:`, `Password:`(base64로 `VXNlcm5hbWU6`, `UGFzc3dvcmQ6`)이지만, aiosmtpd 1.4.6은 끝에 NUL이 붙은 `Password\0`을 보냈습니다. 그리고 이 클라이언트는 사용자 이름을 `AUTH LOGIN` 줄에 미리 붙였기 때문에 서버는 비밀번호만 물었어요. 프롬프트 글자로 검색하는 규칙은 서버가 바뀌면 빗나갈 수 있습니다.

Wireshark도 이 값을 풀어 줄 수 있지만, **기본으로는 꺼져** 있어요.

**(직접 실행 결과)** 기본 설정에서는 base64 그대로이고, `PLAIN`에는 경고가 붙어요.

```text
$ tshark -r sub.pcap -V -Y frame.number==50 | sed -n '/Simple Mail/,$p'
Simple Mail Transfer Protocol
    Command Line: AUTH PLAIN AHloYW4AQXV0dW1uLTIwMjYh\r\n
        Command: AUTH
        Request parameter: PLAIN AHloYW4AQXV0dW1uLTIwMjYh
        Username/Password: AHloYW4AQXV0dW1uLTIwMjYh
            [Expert Info (Warning/Protocol): base64 decode failed or is not enabled (check SMTP preferences)]
```

```text
$ tshark -o smtp.decryption:TRUE -r sub.pcap -V -Y frame.number==50 | sed -n '/Simple Mail/,$p'
Simple Mail Transfer Protocol
    Command Line: AUTH PLAIN AHloYW4AQXV0dW1uLTIwMjYh\r\n
        Command: AUTH
        Request parameter: PLAIN AHloYW4AQXV0dW1uLTIwMjYh
        Username: yhan
        Password: Autumn-2026!
```

GUI에서는 Edit → Preferences → Protocols → SMTP의 "Decode Base64 encoded AUTH parameters"가 같은 설정이에요. 계정 정보를 모아 주는 통계(`-z credentials`)도 있지만, 이 캡처에서는 완전하지 않았어요.

```text
$ tshark -o smtp.decryption:TRUE -r sub.pcap -q -z credentials
===================================================================
Packet     Protocol         Username         Info
------     --------         --------         --------
19         SMTP             (null)           Username in packet 0
50         SMTP             yhan
52         SMTP             yhan
===================================================================
```

사용자 이름을 `AUTH LOGIN` 줄에 미리 붙인 세션(17번)은 사용자 이름을 `(null)`로 보여 주고, `OAUTHBEARER`(127번)는 아예 빠졌어요. 이런 요약은 **출발점**으로만 쓰고, 인증 명령(`smtp.req.command == "AUTH"`)과 그 바로 뒤 응답 코드를 직접 확인하세요.

정리하면 이 캡처에서 알 수 있는 것은 이래요.

| 세션 | 출발지 | 계정 | 결과 | 의미 |
| --- | --- | --- | --- | --- |
| 1 | `10.10.7.50` (복합기) | `scan-mfp` / `scan1234` | 성공 | 복합기 계정이 평문으로 노출 |
| 2 | `10.10.6.44` | `yhan` / `Autumn-2026!` | **실패(535)** | 틀린 비밀번호 시도 |
| 2 | `10.10.6.44` | `yhan` / `Winter-2026!` | 성공 | **한영희 님의 PC가 아닌 곳에서 실제 비밀번호로 로그인** |
| 3 | `10.10.6.31` (한영희 님 PC) | 알 수 없음(TLS) | 알 수 없음 | 정상 경로 |
| 4 | `10.10.6.31` | `yhan`의 OAuth 토큰 | 성공 | 토큰이 평문으로 노출 |

### 6.3 첨부 꺼내기 { #carving }

**(직접 실행 결과)** Wireshark는 `DATA`로 오간 메시지를 `.eml` 파일로 내보낼 수 있어요(`imf` 객체).

```text
$ tshark -r sub.pcap -q --export-objects imf,imf
$ ls imf
'=%3futf-8%3fb%3fM+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=%3f=.eml'
'Re%3a Lunch%3f.eml'
'Scanned document.eml'
```

파일 이름은 `Subject:`에서 오는데, encoded-word를 풀지 않고 `?`, `:` 같은 글자를 `%3f`, `%3a`로 바꿔 써요. 한글 제목 메일은 이름만 봐서는 무엇인지 알 수 없습니다. 그리고 TLS로 보낸 세션 3의 메일은 당연히 없어요(세 개).

꺼낸 `.eml`에서 MIME 조각을 풀고 해시를 남기는 짧은 스크립트예요.

```python
#!/usr/bin/env python3
"""List the MIME parts of a message and save attachments with their SHA-256."""
import sys, hashlib, pathlib
from email import policy
from email.parser import BytesParser

msg = BytesParser(policy=policy.default).parse(open(sys.argv[1], 'rb'))
out = pathlib.Path(sys.argv[2]); out.mkdir(exist_ok=True)
print('From:', msg['From']); print('Subject:', msg['Subject'])
for i, part in enumerate(msg.walk()):
    if part.is_multipart():
        print(f'[{i}] {part.get_content_type()} boundary={part.get_boundary()}'); continue
    data = part.get_payload(decode=True)
    name = part.get_filename()
    print(f'[{i}] {part.get_content_type():<11} {str(part["Content-Transfer-Encoding"]):<16} '
          f'{str(part.get_content_disposition()):<10} {len(data):>4} bytes  {name or ""}')
    if name:
        (out / name).write_bytes(data)
        print(f'     sha256 {hashlib.sha256(data).hexdigest()}')
```

**(직접 실행 결과)**

```text
## imf/=%3futf-8%3fb%3fM+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=%3f=.eml
From: 한영희 <yhan@corp.example>
Subject: 3분기 정산 내역 확인 요청
[0] multipart/mixed boundary================1852256402590844750==
[1] text/plain  quoted-printable None         99 bytes
[2] image/png   base64           inline       74 bytes  logo.png
     sha256 59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15
[3] text/html   base64           attachment  122 bytes  Q3_statement.html
     sha256 786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855
## imf/Scanned document.eml
From: Scanner 7F <scan-mfp@corp.example>
Subject: Scanned document
[0] multipart/mixed boundary================2991678426419850160==
[1] text/plain  7bit             None         19 bytes
[2] application/pdf base64           attachment   61 bytes  scan_0001.pdf
     sha256 d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc
```

파이썬의 `email` 라이브러리가 encoded-word를 풀어 `From`과 `Subject`를 한글로 보여 줬어요. `Q3_statement.html`의 해시는 보낸 스크립트에 넣은 원래 바이트의 SHA-256(`786b7a70…`)과 같았습니다. 꺼낸 파일이 원본과 같다는 것을 이렇게 **해시로 확인**해 두면, 분석팀에 넘긴 파일과 메일 속 파일이 같은 것인지 나중에 다툴 일이 없어요.

### 6.4 같은 캡처를 Zeek로 보면 { #zeek }

**(직접 실행 결과)** `smtp.log`의 주요 열이에요(열을 골라 옮겼어요).

```text
id.orig_h   id.resp_h   helo                mailfrom               rcptto                 subject                                                  tls  path
10.10.7.50  10.10.1.26  mfp7f.corp.example  scan-mfp@corp.example  yhan@corp.example      Scanned document                                         F    10.10.1.26,10.10.7.50
10.10.6.44  10.10.1.26  WS-0644             yhan@corp.example      all-staff@corp.example =?utf-8?b?M+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=?= F    10.10.1.26,10.10.6.44
10.10.6.31  10.10.1.25  WS-0631             -                      -                      -                                                        T    10.10.1.25,10.10.6.31
10.10.6.31  10.10.1.26  WS-0631             yhan@corp.example      jkim@corp.example      Re: Lunch?                                               F    10.10.1.26,10.10.6.31
```

- **인증 계정을 남기는 열이 없어요.** Zeek 9.0.1의 `smtp.log`에는 `AUTH`로 로그인한 사용자 이름이 없습니다. 누가 로그인했는지는 패킷이나 메일 서버의 로그로 봐야 해요.
- `subject`는 encoded-word 그대로예요. 한글 제목을 검색하려면 먼저 풀어야 합니다.
- `tls`가 `T`인 줄은 `STARTTLS` 이후를 볼 수 없어서 봉투와 제목이 모두 비어 있고, `last_reply`는 `220 Ready to start TLS`였어요. 이 연결의 TLS 정보는 `ssl.log`에 따로 남습니다(`version`이 `TLSv13`).
- `path`는 4.1강의 `Received:` 경로를 Zeek가 정리한 것이에요. 맨 앞은 이 연결의 서버, 뒤로 갈수록 메일 머리글의 `Received:`에서 읽은 이전 홉 주소입니다(이 실습의 서버는 `Received:`를 붙이지 않아 두 개뿐이에요).

**(직접 실행 결과)** 첨부는 `files.log`에 남아요. 다만 Zeek 9.0.1의 기본 설정에서는 `md5`, `sha1`, `sha256` 열이 모두 `-`(비어 있음)였어요. `frameworks/files/hash-all-files` 스크립트를 함께 불러야 해시가 남습니다.

```text
$ zeek -C -r sub.pcap frameworks/files/hash-all-files
$ zeek-cut source mime_type filename seen_bytes sha256 < files.log
SMTP  text/plain       -                  20   81144298864ab2556fb276b9cbaf1b83530f092a2696051feffb2940227547ca
SMTP  application/pdf  scan_0001.pdf      61   d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc
SMTP  -                -                  103  c2213ae49e195bdbd3d7404bfe2915a1b269c6b078bb36d2b50d9491425d49a8
SMTP  image/png        logo.png           74   59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15
SMTP  text/html        Q3_statement.html  122  786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855
SMTP  text/plain       -                  14   229846040f7b9d7025d8be129eec0138ec109aa58ec12f0df3eb23ac04c33058
```

첨부 세 개(`scan_0001.pdf`, `logo.png`, `Q3_statement.html`)의 SHA-256이 파이썬으로 꺼낸 것과 같았어요. 운영 중인 Zeek에서 메일 첨부의 해시로 조직 전체를 검색하고 싶다면, 이 스크립트가 켜져 있는지부터 확인하세요.

## 7. 실제 조사에서의 해석 { #in-practice }

이 사건이라면 보고서의 핵심은 이렇게 정리돼요.

- **누가 보냈나.** 전 직원 메일은 `10.10.6.44`에서 `yhan` 계정으로 오래된 중계 서버에 로그인해 보냈다. 첫 시도는 다른 비밀번호로 실패했고, 두 번째에 **실제 비밀번호**로 성공했다. 한영희 님의 PC는 `10.10.6.31`이다. 그러므로 **비밀번호가 유출되었고, 다른 단말에서 쓰였다**고 판단한다. 다음 단계는 `10.10.6.44`의 사용자와 그 단말의 조사, 그리고 같은 비밀번호가 다른 서비스(VPN, 웹메일)에 쓰였는지 확인이에요.
- **어떻게 알았나(유출 경로의 후보).** 같은 캡처에서 이 계정의 **OAuth 토큰**과 복합기 계정이 평문으로 오갔다. 오래된 중계 서버 앞의 네트워크를 볼 수 있는 사람은 누구나 계정 정보를 얻을 수 있었다. 이것이 유출 경로라고 단정할 수는 없지만, 반드시 적어야 할 위험이에요. 노출된 비밀번호를 바꾸고, 토큰을 철회하고, 평문 인증을 허용하는 설정을 고칩니다.
- **누가 받았나.** 봉투의 `RCPT TO`는 `all-staff@corp.example` 하나지만, 이것은 배포 목록이에요. 실제 받은 사람은 메일 서버가 목록을 펼친 기록(서버 로그의 `to=` 줄)으로 셉니다.
- **무엇이 첨부됐나.** `Q3_statement.html`(SHA-256 `786b7a70…`)은 바깥 로그인 화면으로 이어지는 링크를 담고 있다. 이 해시와 링크의 도메인으로 다른 사서함, 프록시 로그(1부), DNS 기록(2부)을 검색해 **누가 열고 접속했는지**를 찾아요.
- **보이지 않는 것도 적어요.** TLS 세션(3번)의 계정과 내용은 이 캡처로 알 수 없다. 정상 서버의 로그로 채운다.

## 8. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] 서버 사이의 STARTTLS를 강제하는 방법: MTA-STS와 DANE (확인: 2026-12-10)"
    서버와 서버 사이(25번)의 `STARTTLS`는 기본적으로 "되면 하고 안 되면 평문"이라서 5절의 다운그레이드에 약해요. 이를 막는 표준이 두 가지 있습니다. **MTA-STS**(RFC 8461)는 받는 도메인이 HTTPS로 "우리 MX는 반드시 TLS로, 이 인증서 이름으로 접속하라"는 정책을 알리는 방식이고, **DANE**(RFC 7672)는 DNSSEC으로 서명된 TLSA 레코드에 MX의 인증서 정보를 두는 방식이에요. 두 방식 모두 실패 보고를 받는 **TLS-RPT**(RFC 8460)와 함께 쓰입니다. 조사에서는 상대 도메인이 이런 정책을 두었는데도 평문 SMTP 세션이 보인다면, 보내는 쪽이 정책을 무시했거나 중간에서 무엇인가 바뀐 것인지 따져 볼 수 있어요.

!!! info "[보충] Exchange Online의 SMTP AUTH 기본 인증 종료 일정 (확인: 2026-12-10)"
    Microsoft는 Exchange Online에서 사용자 이름과 비밀번호로 하는 SMTP AUTH(Client Submission)를 없애겠다고 2024년에 알렸어요. 처음에는 2026년 3월 1일부터 4월 30일 사이에 없앤다고 했지만, 2026년 1월 27일 갱신에서 일정을 바꿨습니다. **2026년 12월 말**에 기존 테넌트는 기본으로 꺼지고(관리자가 다시 켤 수 있음), 그 뒤 새로 만든 테넌트는 기본으로 쓸 수 없으며, **최종 종료일은 2027년 하반기에 발표**한다고 해요. 그래서 2026~2027년의 사건에서는 복합기나 오래된 업무 프로그램 때문에 기본 인증을 다시 켜 둔 테넌트를 만날 수 있습니다. 근거: [Exchange Team Blog](https://techcommunity.microsoft.com/blog/exchange/exchange-online-to-retire-basic-auth-for-client-submission-smtp-auth/4114750), 메시지 센터 MC786329.

!!! info "[보충] STARTTLS 자체의 구현 취약점 (확인: 2026-12-10)"
    2021년 USENIX Security에 발표된 연구 "Why TLS is better without STARTTLS"는 메일 클라이언트와 서버의 STARTTLS 구현에서 40개가 넘는 취약점을 찾았어요. 대표적인 것이 **명령 주입**으로, TLS로 바꾸기 직전에 평문으로 끼워 넣은 명령이 TLS 뒤에 실행되는 문제입니다. 연구진은 가능하면 STARTTLS보다 **처음부터 TLS(implicit TLS)**&#8203;를 쓰라고 권했고, 이는 RFC 8314의 권고와 같은 방향이에요. 캡처에서 `STARTTLS` 명령과 같은 패킷에 다른 명령이 붙어 있다면 이런 시도일 수 있으니 눈여겨보세요. 근거: [USENIX Security 2021 발표](https://www.usenix.org/conference/usenixsecurity21/presentation/poddebniak).

## 9. 정리 { #summary }

- SMTP 대화는 `220` 인사 → `EHLO`와 확장 목록 → (`STARTTLS`) → (`AUTH`) → `MAIL FROM` → `RCPT TO` → `DATA` … `.` → `250 queued` → `QUIT` 순서예요. `PIPELINING`이면 명령이 묶여 오고, `BDAT`이면 마침표 줄이 없습니다. 명령은 대소문자를 가리지 않아요.
- 첨부와 비ASCII 글자는 MIME으로 실려요. 경계 문자열로 조각을 나누고, 각 조각의 머리글(종류, 인코딩, 파일 이름, `inline`/`attachment`)을 읽은 뒤 base64·quoted-printable을 풀어요. 제목과 이름의 한글은 encoded-word(`=?utf-8?b?…?=`)예요.
- `LOGIN`, `PLAIN`, `OAUTHBEARER`는 base64일 뿐이에요. 평문 연결에서 보였다면 그 계정은 노출된 것이고, 조사자에게는 계정 사용의 직접 증거예요.
- `STARTTLS` 뒤로는 계정과 내용이 보이지 않아요. 정상 서버는 TLS 전에는 `AUTH`를 알리지 않습니다.
- tshark 4.2.2는 `STARTTLS`를 `STAR`+`TLS`로 나눠요. 계정 해석(`smtp.decryption`)은 기본으로 꺼져 있고, `-z credentials` 요약은 불완전할 수 있어요. Zeek의 `smtp.log`에는 인증 계정이 없고, `files.log`의 해시는 `hash-all-files`를 불러야 남아요.
- 꺼낸 첨부는 해시로 원본과 맞추고 기록해요.

## 복습 문제 { #review }

**문제 1. (응답 코드)** 어떤 세션에서 `RCPT TO` 50개 중 47개에 `250`, 3개에 `550 5.1.1`이 돌아왔어요. 그리고 `DATA` 뒤에 `250`이 왔습니다. 메일은 몇 명에게 갔나요?

??? success "정답과 해설"
    서버는 `250`을 받은 **47명**에 대해서만 메일을 받아들였어요. `550 5.1.1`은 "그런 받는 사람이 없다"는 영구 실패이고, 그 3명에게는 가지 않습니다. 공격자가 주소 목록을 추측해서 보낸 경우 이런 실패가 섞이는데, 실패한 주소들은 **공격자가 가진 주소 목록의 단서**가 되기도 해요. 실제 전달 여부는 서버 로그의 `to=` 줄로 최종 확인합니다.

**문제 2. (base64)** 평문 SMTP 캡처에서 `AUTH PLAIN dGVzdAB0ZXN0AHAkc3cwcmQ=`를 봤어요. 무엇을 알 수 있나요?

??? success "정답과 해설"
    풀면 `test\0test\0p$sw0rd`예요. `PLAIN`은 `권한 ID \0 사용자 이름 \0 비밀번호`이므로, 권한 ID와 사용자 이름이 모두 `test`, 비밀번호가 `p$sw0rd`입니다. 바로 뒤 서버 응답이 `235`였는지 `535`였는지로 성공 여부를 확인하고, 성공했다면 그 계정은 노출된 것으로 보고 비밀번호를 바꾸도록 알려요. 보고서에 비밀번호를 그대로 적을지는 조직의 규칙을 따르세요(보통 가리거나 해시로 적습니다).

**문제 3. (STARTTLS)** Zeek `smtp.log`에서 `tls`가 `T`이고 `mailfrom`, `rcptto`, `subject`가 모두 `-`인 줄이 많아요. 동료가 "이 연결들은 메일을 보내지 않고 끊긴 것"이라고 말해요. 맞나요?

??? success "정답과 해설"
    아니에요. `tls`가 `T`라는 것은 `STARTTLS`로 암호화로 바뀌었다는 뜻이고, 그 뒤의 봉투와 내용은 Zeek가 볼 수 없어서 `-`로 남은 거예요. 메일을 보냈는지는 이 로그로 알 수 없습니다. `conn.log`의 바이트 수(TLS 뒤에 수 KB 이상이 오갔는지), 메일 서버의 로그로 확인하세요.

**문제 4. (필터)** 동료가 "지난달 캡처에서 `smtp.req.command == \"STARTTLS\"`로 찾았더니 0건이라 STARTTLS를 쓴 세션이 없다"고 보고했어요. 어떻게 답할까요?

??? success "정답과 해설"
    tshark 4.2.2에서는 `STARTTLS`가 명령 `STAR`와 인자 `TLS`로 나뉘어서 그 필터가 0건을 낼 수 있어요(6.1절에서 직접 확인). `smtp.req.command == "STAR"`, 또는 서버 응답 `220 ... TLS`, 또는 SMTP 포트 위의 TLS 핸드셰이크(`tcp.port in {25, 587} && tls.handshake.type == 1`)로 다시 찾아보라고 하세요. 필터의 결과가 0건일 때는, 결과가 있어야 할 작은 캡처로 필터를 먼저 시험해 보는 습관이 중요해요. 쓰는 Wireshark 버전에서 다시 확인하는 것도 잊지 마세요.

**문제 5. (inline 그림)** 피싱 메일의 첨부가 `Content-Disposition: inline`인 `image/png` 하나뿐이고, 링크도 없어요. 위험이 없다고 볼 수 있나요?

??? success "정답과 해설"
    단정할 수 없어요. `inline`은 받는 프로그램이 미리 보기에서 그림을 바로 그리게 하므로, 그림 해석 라이브러리의 취약점을 노린 파일이라면 사용자가 클릭하지 않아도 위험할 수 있습니다. 또 `image/png`라는 종류와 `.png` 이름은 보낸 사람이 적은 것이라 실제 내용과 다를 수 있어요. 꺼내서 `file`로 실제 형식을 보고, 해시로 위협 정보를 검색하고, 필요하면 격리된 환경에서 분석하세요. 그림 안에 다른 단서(추적 픽셀 역할의 외부 그림 링크라면 HTML 본문의 `<img src=…>`)가 있는지도 확인해요.

**문제 6. (보이지 않는 계정)** 6.4절처럼 Zeek 로그만 있는 환경에서 "어떤 계정으로 보냈는지"를 알아야 해요. 무엇을 볼 수 있나요?

??? success "정답과 해설"
    Zeek 9.0.1의 `smtp.log`에는 인증 계정이 없어요. 메일 서버(MSA)의 로그를 봅니다. Postfix라면 `sasl_username=`, Microsoft 365라면 로그인 기록(Entra ID 로그인 로그)과 메시지 추적, Exchange 온프레미스라면 프로토콜 로그예요. 평문 세션이었고 전체 패킷이 남아 있다면 6.2절처럼 직접 풀 수 있습니다. `mailfrom`이나 `from`은 보낸 사람이 적은 값일 뿐, 로그인한 계정과 같다는 보장이 없다는 점을 보고서에 분명히 적어요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: aiosmtpd 1.4.6, 파이썬 3.13 `smtplib`·`email`, OpenSSL 3.0.13, dumpcap·tshark 4.2.2, Zeek 9.0.1(공식 Docker 이미지). 실행 결과는 2026-12-10 낮(KST)에 얻었습니다.
- RFC 5321 [SMTP](https://www.rfc-editor.org/rfc/rfc5321)(4.5.2절 dot-stuffing), RFC 3463 [Enhanced Mail System Status Codes](https://www.rfc-editor.org/rfc/rfc3463), RFC 2920 [Pipelining](https://www.rfc-editor.org/rfc/rfc2920), RFC 3030 [CHUNKING/BDAT](https://www.rfc-editor.org/rfc/rfc3030). 확인: 2026-12-10.
- RFC 2045 [MIME Part One](https://www.rfc-editor.org/rfc/rfc2045), RFC 2047 [MIME Part Three: Message Header Extensions](https://www.rfc-editor.org/rfc/rfc2047), RFC 2183 [Content-Disposition](https://www.rfc-editor.org/rfc/rfc2183), RFC 6531 [SMTPUTF8](https://www.rfc-editor.org/rfc/rfc6531). 확인: 2026-12-10.
- RFC 4954 [SMTP AUTH](https://www.rfc-editor.org/rfc/rfc4954), RFC 4616 [PLAIN](https://www.rfc-editor.org/rfc/rfc4616), RFC 7628 [OAUTHBEARER](https://www.rfc-editor.org/rfc/rfc7628), RFC 3207 [STARTTLS](https://www.rfc-editor.org/rfc/rfc3207). 확인: 2026-12-10.
- RFC 8461 [MTA-STS](https://www.rfc-editor.org/rfc/rfc8461), RFC 7672 [DANE for SMTP](https://www.rfc-editor.org/rfc/rfc7672), RFC 8460 [TLS-RPT](https://www.rfc-editor.org/rfc/rfc8460). 확인: 2026-12-10.
- Microsoft, [Exchange Online to retire Basic auth for Client Submission (SMTP AUTH)](https://techcommunity.microsoft.com/blog/exchange/exchange-online-to-retire-basic-auth-for-client-submission-smtp-auth/4114750)(2026-01-27 갱신). 확인: 2026-12-10.
- Poddebniak 외, [Why TLS is better without STARTTLS](https://www.usenix.org/conference/usenixsecurity21/presentation/poddebniak), USENIX Security 2021.
- Zeek, [smtp/main.zeek](https://docs.zeek.org/en/master/scripts/base/protocols/smtp/main.zeek.html), [hash-all-files.zeek](https://docs.zeek.org/en/master/scripts/policy/frameworks/files/hash-all-files.zeek.html).
- 이 시리즈의 [4.1강](email-path-and-headers.md), [2.8강 Zeek](../part-2/zeek.md), [3.7강 FTP](../part-3/ftp.md)(평문 프로토콜의 계정 정보).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 메일 서버, 메일, 캡처는 직접 만들고 실행했으며, 사례와 계정, 주소는 가상입니다.
