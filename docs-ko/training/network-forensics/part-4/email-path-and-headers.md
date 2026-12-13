---
title: "4.1강 — 이메일이 전달되는 길: MUA·MSA·MTA·MX·MDA와 Received 헤더 읽기"
tags:
  - training
  - network-forensics
  - email
  - smtp
---

# 4.1강 — 이메일이 전달되는 길: MUA·MSA·MTA·MX·MDA와 Received 헤더 읽기 { #email-path-and-headers }

!!! abstract "이번 회차의 범위"
    - 메일 한 통이 보내는 사람의 프로그램에서 받는 사람의 받은편지함까지 지나가는 **역할들**(MUA, MSA, MTA, MX, MDA)
    - 메일에 쓰이는 포트(25, 587, 465, 그리고 받을 때 쓰는 110/995, 143/993)와 **[보충]** 465 포트의 현재 위치
    - **봉투**(SMTP의 `MAIL FROM`, `RCPT TO`)와 **편지지**(메시지의 `From:`, `To:`)는 다르다는 것
    - `Received:` 헤더를 **아래에서 위로** 읽고, 시간대를 맞춰 홉 사이의 시간을 계산하기
    - 메일 서버 세 대를 직접 띄워 진짜 메일 한 통과 **위조한 메일 한 통**을 보내고, 헤더·서버 로그·패킷으로 가려내기(직접 실행)
    - 어디까지의 헤더를 믿을 수 있는가: **내 조직의 서버가 붙인 헤더**와 그 아래의 헤더
    - **[보충]** SPF·DKIM·DMARC와 `Authentication-Results:`, 큰 메일 서비스들의 발신 요건(2024~2025)

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 낮(KST)에 얻었습니다. 루프백 장치에 주소 다섯 개를 붙이고 Postfix 3.8.6 인스턴스 세 개를 띄워 "보내는 회사의 메일 서버", "받는 회사의 MX", "받는 회사의 사서함 서버"를 흉내 냈어요. 메일 프로그램 역할은 swaks 20240103.0, 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2와 파이썬 3.13 표준 라이브러리 `email`로 했습니다. 사례는 **(가상 사례)**&#8203;이고, 사람 이름, 도메인, 주소는 모두 지어낸 것이에요.

## 1. 상황: 거래처가 보낸 "계좌 변경" 메일 { #situation }

**(가상 사례)** 재무팀 김지수 님(`jkim@corp.example`)이 보안팀에 메일 두 통을 들고 왔어요. 둘 다 보낸 사람이 거래처 담당자 박지현 님(`jhpark@vendor.example`)으로 보여요. 첫 번째는 "3분기 단가표를 포털에 올렸다"는 평범한 메일이고, 20초 뒤에 온 두 번째는 "이번 달부터 입금 계좌가 바뀌었다"는 메일입니다. 김지수 님은 묻습니다. "둘 다 박지현 님이 보낸 거 맞나요?"

메일 프로그램 화면의 "보낸 사람"은 보내는 쪽이 **마음대로 적을 수 있는 글자**일 뿐이에요. 이 질문에 답하려면 메일이 실제로 **어떤 서버들을 거쳐 왔는지**를 봐야 합니다. 그 길은 메일 머리글의 `Received:` 줄들에 남고, 우리 조직이 직접 받은 구간은 메일 서버의 로그와 네트워크 캡처에도 남아요. 이번 회차는 그 길을 읽는 법을 익히고, 같은 상황을 직접 만들어 확인합니다.

## 2. 왜 지금도 SMTP를 봐야 하나 { #why-smtp }

SMTP(Simple Mail Transfer Protocol)는 인터넷 초창기부터 있던 오래된 프로토콜이지만, 지금도 조직과 조직 사이에서 메일을 옮기는 일은 거의 전부 SMTP가 합니다. 웹메일이나 Outlook처럼 사용자는 SMTP를 직접 쓰지 않는 경우에도, 메일이 회사 밖으로 나가는 순간부터는 SMTP로 옮겨져요.

조사자에게 메일이 중요한 이유는 세 가지예요.

1. **피싱의 마지막 구간.** 표적형 피싱 메일은 받는 사람의 사서함에 들어가기 직전 구간을 거의 언제나 SMTP로 지나갑니다. 그 구간을 볼 수 있으면 메일이 어디서 왔는지, 어떤 첨부가 붙었는지 알 수 있어요. 첨부를 꺼내면 분석팀에 최초 악성 파일을 넘길 수 있고, 그 분석이 새 지표(IOC)로 이어집니다.
2. **유출 통로.** 내부자가 회사 메일로 자료를 밖에 보내거나, 키로거 같은 악성 코드가 모은 정보를 외부 메일 계정으로 보내는 일이 여전히 있어요.
3. **위조와 진짜의 구별.** 헤더가 어떻게 만들어지고 어떻게 위조되는지 알아야 엉뚱한 단서(red herring)에 시간을 쓰지 않습니다.

## 3. 메일이 지나가는 역할들 { #roles }

**비유: 국제 우편.** 편지를 써서(메일 프로그램) 동네 우체국 창구에 맡기면(제출), 우체국은 편지를 분류 센터와 항공편으로 넘기고(중계), 받는 나라의 우체국이 편지를 받아(수신 담당), 받는 사람의 우편함에 넣어 줍니다(배달). 각 우체국은 지나간 편지에 **소인**을 찍어요. 메일의 `Received:` 헤더가 이 소인입니다.

**비유가 안 맞는 곳.** 진짜 소인은 위조하기 어렵지만, 메일의 `Received:`는 **그냥 글자**예요. 보내는 쪽이 처음부터 가짜 소인 몇 개를 찍어서 보낼 수 있습니다. 또 우체국은 편지 봉투만 보지만, 메일 서버는 봉투(SMTP 명령)와 편지지(메시지 머리글)를 따로 받고, 둘의 내용이 달라도 대부분 그냥 전달해요(5절).

**실제 원리.** 메일 한 통의 여정은 다섯 역할로 나눠 부릅니다.

| 역할 | 이름 | 하는 일 | 예 |
| --- | --- | --- | --- |
| MUA | Mail User Agent | 사람이 메일을 쓰고 읽는 프로그램 | Outlook, Thunderbird, macOS 메일, 휴대폰 메일 앱 |
| MSA | Mail Submission Agent | MUA가 보낸 메일을 **처음 받아 주는** 서버 프로그램. 보통 로그인을 요구 | 회사 메일 서버의 587/465 포트 |
| MTA | Mail Transfer Agent | 메일을 다음 서버로 **중계**하는 서버 프로그램. 여러 단계가 있을 수 있음 | Postfix, Exim, Sendmail, Exchange의 전송 서비스 |
| MX | Mail Exchanger | 받는 도메인의 메일을 **받기로 지정된** 서버. DNS의 MX 레코드로 알려짐 | `corp.example`의 MX인 `mx1.corp.example` |
| MDA | Mail Delivery Agent | 메일을 사서함에 넣고, 사용자가 로그인하면 내어 주는 쪽 | 사서함 저장소, POP3·IMAP 서버, Exchange 사서함 |

**그림 1. 이번 회차 실습의 메일 경로**

```mermaid
flowchart LR
    A["MUA<br/>박지현 님 PC<br/>10.20.0.15"] -- "SMTP 587<br/>(제출)" --> B["MSA/MTA<br/>smtp.vendor.example<br/>198.51.100.25"]
    B -- "SMTP 25<br/>(인터넷 구간)" --> C["MX<br/>mx1.corp.example<br/>203.0.113.25"]
    C -- "SMTP 25<br/>(사내 중계)" --> D["MDA<br/>mbx.corp.example<br/>10.10.1.40"]
    D -- "IMAP/POP3/MAPI 등" --> E["MUA<br/>김지수 님 PC"]
```

알아 둘 점이 몇 가지 있어요.

- **중계하는 서버는 다음 구간에서는 클라이언트가 됩니다.** `smtp.vendor.example`은 PC가 보낸 메일을 받을 때는 서버지만, MX로 넘길 때는 SMTP 클라이언트로 연결을 엽니다. 패킷에서 같은 IP가 한 번은 25번 포트에서 응답하고, 한 번은 높은 포트에서 25번으로 연결하는 모습으로 보여요.
- **MX는 DNS가 정합니다.** 보내는 MTA는 받는 사람 주소의 도메인(`corp.example`)으로 MX 레코드를 조회해서 연결할 서버를 고릅니다. MX가 여러 개면 우선순위(숫자가 작은 쪽 먼저)를 따르고, 같은 순위면 나눠 보내요. 조사할 때 "이 메일이 정상 경로라면 어느 서버로 들어왔어야 하나?"를 MX 레코드로 확인할 수 있습니다.
- **받는 쪽의 마지막 구간은 SMTP가 아닙니다.** 사용자가 메일을 읽어 가는 것은 POP3, IMAP, Exchange의 MAPI(HTTP 위), 웹메일(HTTPS) 같은 다른 프로토콜이에요. SMTP 캡처에는 "사서함에 들어간 것"까지만 보이고, "사용자가 열었는가"는 보이지 않습니다.
- **웹메일도 결국 SMTP로 나갑니다.** 사용자는 브라우저(HTTPS)로 쓰지만, 웹메일 서버가 메일을 받는 순간부터는 SMTP로 옮겨져요.

## 4. 포트 { #ports }

| 포트 | 쓰임 | 비고 |
| --- | --- | --- |
| TCP 25 | 서버와 서버 사이 중계(MTA→MTA, MTA→MX) | 처음엔 평문, `STARTTLS`로 암호화로 올릴 수 있음(4.2강) |
| TCP 587 | MUA → MSA 제출(submission) | 보통 로그인(SMTP AUTH) 요구, `STARTTLS` 사용 |
| TCP 465 | MUA → MSA 제출, 연결하자마자 TLS | 아래 **[보충]** 참고 |
| TCP 110 / 995 | POP3 / TLS 위의 POP3 | 사서함에서 메일 가져오기 |
| TCP 143 / 993 | IMAP / TLS 위의 IMAP | 사서함에서 메일 읽기 |

예전 설명에서는 465 포트를 이렇게 소개했어요. "한때 SSL/TLS로 감싼 SMTP에 465가 쓰였지만, 이 방식은 25번이나 587번의 `STARTTLS`로 대체되며 쓰이지 않게 됐다." 실제로 465는 1990년대 후반 잠시 `smtps`로 등록됐다가 취소된 적이 있어서, 오랫동안 "비공식, 곧 사라질 포트"로 여겨졌습니다.

!!! info "[보충] 465 포트는 다시 표준이 됐어요 (확인: 2026-12-10)"
    2018년에 나온 RFC 8314는 465 포트를 **메일 제출용 "submissions" 서비스**로 다시 지정했어요. 연결하자마자 TLS를 시작하는 방식(implicit TLS)이고, 메일 프로그램이 서버에 연결할 때는 평문 포트보다 **이 방식을 우선하라**고 권합니다. 다만 과도기 동안은 587번의 `STARTTLS`와 465번의 implicit TLS를 **둘 다** 지원하라고 하고, 올바르게 구현됐다면 둘의 보안 수준에 큰 차이는 없다고 적고 있어요. 그래서 지금 조직의 캡처에서 465번 연결은 "오래된 설정"이 아니라 **정상적인 메일 제출**일 수 있습니다. 반대로 서버와 서버 사이(25번)는 여전히 `STARTTLS`가 기본이에요. 근거: [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314) 1절, 3.3절, 7.3절.

조사에 주는 의미는 이렇습니다. 25번 연결은 **어떤 서버가 우리 MX(또는 상대 MX)와 대화했는지**를, 587/465번 연결은 **어떤 PC나 앱이 메일 서버에 메일을 맡겼는지**를 보여 줘요. 사내 PC가 바깥 서버의 25번으로 직접 연결한다면, 정상적인 메일 프로그램이 아니라 스팸 봇이나 악성 코드일 가능성을 먼저 의심합니다. 그래서 많은 조직과 통신사가 일반 PC의 25번 바깥 연결을 막아요.

## 5. 봉투와 편지지 { #envelope-and-letter }

SMTP로 메일을 보낼 때는 **두 겹의 정보**가 오갑니다.

- **봉투(envelope).** SMTP 명령 `MAIL FROM:<...>`과 `RCPT TO:<...>`에 적는 주소예요. 서버는 이걸 보고 메일을 어디로 보낼지, 실패하면 누구에게 알릴지 정합니다. 받는 쪽에서는 보통 `Return-Path:` 헤더로 남아요.
- **편지지(message).** `DATA` 명령 뒤에 보내는 내용이에요. 여기에 `From:`, `To:`, `Subject:`, `Date:` 같은 머리글과 본문이 들어 있고, 사람이 메일 프로그램에서 보는 것은 이쪽입니다.

두 겹은 **서로 독립**이에요. 봉투의 `RCPT TO`에는 있지만 편지지의 `To:`/`Cc:`에는 없는 사람이 바로 숨은 참조(Bcc)입니다. 마찬가지로 봉투의 `MAIL FROM`과 편지지의 `From:`이 달라도 SMTP 자체는 상관하지 않아요. 메일링 리스트나 대행 발송 서비스처럼 정상적으로 다른 경우도 많습니다. 그래서 "보낸 사람"이 무엇이었는지 말할 때는 **어느 쪽의 보낸 사람인지**를 꼭 밝혀 적어요.

머리글 가운데 조사에 자주 쓰는 것은 다음과 같아요.

| 머리글 | 누가 붙이나 | 조사에서의 쓰임 |
| --- | --- | --- |
| `From:`, `To:`, `Subject:`, `Date:` | 보내는 쪽(MUA) | 사람이 본 정보. 얼마든지 지어낼 수 있음 |
| `Reply-To:` | 보내는 쪽 | "답장"을 누르면 가는 주소. 사칭 메일에서 자주 바꿔 둠 |
| `Message-ID:` | 보내는 쪽(없으면 첫 서버) | 메일마다 고유. 서버 로그와 다른 사서함에서 같은 메일 찾기. `@` 뒤 도메인이 보낸 시스템의 단서 |
| `Received:` | **지나간 서버마다** | 경로와 시각. 6절 |
| `Return-Path:` | 마지막에 사서함에 넣는 쪽 | 봉투의 `MAIL FROM` |
| `X-...` | 아무나 | 스팸 점수, 백신 결과, 웹메일이 남기는 보낸 사람 정보 등. 형식은 서버마다 다름 |
| `Authentication-Results:` | 받는 쪽 서버 | SPF·DKIM·DMARC 확인 결과. 9절 |

## 6. Received 헤더 읽기 { #received }

서버는 메일을 받을 때마다 `Received:` 줄을 **맨 위에** 하나 덧붙입니다(RFC 5321 4.4절). 그래서 머리글의 `Received:` 줄은 **위가 최근, 아래가 오래된 것**이에요. 경로를 따라가려면 **아래에서 위로** 읽습니다.

한 줄은 대략 이렇게 생겼어요.

```text
Received: from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
        by mx1.corp.example (Postfix) with ESMTP id 00DFD9415F
        for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:28 +0000 (UTC)
```

| 부분 | 뜻 | 믿을 만한가 |
| --- | --- | --- |
| `from smtp.vendor.example` | 연결해 온 쪽이 `EHLO`/`HELO`에서 **스스로 밝힌** 이름 | 상대가 적은 글자. 아무 이름이나 댈 수 있음 |
| `(smtp.vendor.example [198.51.100.25])` | 받는 서버가 **직접 본** 연결의 IP와, 그 IP를 역방향 조회(PTR)해서 얻은 이름. 조회가 안 되면 `unknown` | 이 줄을 쓴 서버를 믿을 수 있다면 IP는 믿을 수 있음 |
| `by mx1.corp.example (Postfix)` | 이 줄을 쓴 서버 | 이 줄을 쓴 서버가 진짜라면 |
| `with ESMTP` | 쓴 프로토콜. `ESMTPS`는 TLS, `ESMTPA`는 로그인, `ESMTPSA`는 둘 다(RFC 3848) | 같음 |
| `id 00DFD9415F` | 그 서버의 대기열 번호 | **서버 로그와 잇는 열쇠** |
| `for <jkim@corp.example>` | 봉투의 받는 사람 | Bcc가 드러날 수 있음 |
| `; Thu, 10 Dec ... +0000` | 그 서버의 시계로 본 받은 시각과 **그 서버의 시간대** | 서버 시계가 맞다면 |

괄호 안의 형식은 서버 프로그램마다 조금씩 달라요(Exchange, Exim, Gmail이 모두 조금씩 다름). 하지만 "상대가 밝힌 이름"과 "내가 본 IP"를 나눠 적는다는 원리는 같습니다.

**시간 읽기.** 각 서버는 **자기 시간대**로 시각을 적어요. 위 예의 MX는 `+0000`, 다른 두 서버는 `+0900`입니다. 홉 사이의 시간을 계산하려면 먼저 모두 UTC로 바꿔야 해요. 바꾼 뒤에 시간이 **거꾸로 흐르는** 곳이 있다면, 어느 서버 시계가 틀렸거나 그 줄이 위조된 것입니다(7절에서 직접 봐요). 반대로 한 구간에서 몇십 분이 걸렸다면, 그 서버의 대기열에 머물렀거나(상대 서버가 응답하지 않아 다시 보내기를 기다림), 스팸 검사 같은 처리에 오래 걸렸을 수 있어요.

**어디까지 믿나.** 핵심은 이 한 문장이에요. **"내가 믿는 서버가 쓴 줄과, 그 서버가 직접 본 IP까지만 믿는다."** 우리 조직의 MX가 쓴 줄의 `[IP]`는 우리 서버가 TCP 연결에서 직접 본 주소이니 믿을 수 있어요. 그보다 **아래 줄들은 전부 그 IP의 주인이 보낸 글자**입니다. 그 주인이 정상적인 거래처 메일 서버라면 아래 줄도 대체로 믿을 만하지만, 공격자의 서버라면 아래 줄은 무엇이든 될 수 있어요.

## 7. 작은 예제: 진짜 메일 한 통과 위조 메일 한 통 { #lab }

1절의 상황을 그대로 만들어 봅니다. Postfix 인스턴스 세 개를 루프백 주소에 띄우고, 거래처 PC에서 거래처 메일 서버를 거쳐 보낸 **진짜 메일**과, 바깥 주소 `192.0.2.66`에서 우리 MX로 **바로** 보낸 **위조 메일**을 차례로 보냈어요. 위조 메일에는 공격자가 미리 "거래처 서버를 지나온 것처럼" 보이는 `Received:` 줄 하나를 넣었습니다.

??? example "실습 준비 스크립트 (up.sh: Postfix 세 대 띄우기)"
    ```sh
    #!/bin/sh
    # 3 Postfix instances on loopback aliases
    set -e
    for a in 10.20.0.15 198.51.100.25 203.0.113.25 10.10.1.40 192.0.2.66; do ip addr add $a/32 dev lo 2>/dev/null || true; done
    # reverse lookups come from /etc/hosts; 192.0.2.66 deliberately has no name
    grep -q vendor.example /etc/hosts || cat >> /etc/hosts <<H
    10.20.0.15 pc15.vendor.example
    198.51.100.25 smtp.vendor.example
    203.0.113.25 mx1.corp.example
    10.10.1.40 mbx.corp.example
    H
    mk() { # name ip hostname extra
      d=/tmp/p4/41/$1; mkdir -p $d/etc $d/spool $d/data $d/log
      cp /etc/postfix/master.cf $d/etc/master.cf
      cat > $d/etc/main.cf <<M
    compatibility_level = 3.6
    config_directory = $d/etc
    queue_directory = $d/spool
    data_directory = $d/data
    myhostname = $3
    mydomain = ${3#*.}
    inet_interfaces = $2
    inet_protocols = ipv4
    smtp_bind_address = $2
    maillog_file = $d/log/maillog
    maillog_file_prefixes = /tmp
    mynetworks = 127.0.0.0/8 10.0.0.0/8 198.51.100.0/24
    smtpd_banner = \$myhostname ESMTP
    smtp_dns_support_level = disabled
    smtp_tls_security_level = none
    smtpd_tls_security_level = none
    alias_maps =
    alias_database =
    local_recipient_maps =
    mydestination =
    $4
    M
      sed -i 's/^#\?postlog .*//' $d/etc/master.cf
      echo 'postlog   unix-dgram n  -       n       -       1       postlogd' >> $d/etc/master.cf
      postconf -c $d/etc -F "*/*/chroot = n"
      postfix -c $d/etc check
    }
    # the vendor's submission/outbound server
    mk pf1 198.51.100.25 smtp.vendor.example "relayhost = [203.0.113.25]:25"
    sed -i 's/^#submission inet n       -       y       -       -       smtpd/submission inet n       -       y       -       -       smtpd/' /tmp/p4/41/pf1/etc/master.cf
    # corp's MX (gateway)
    mk pf2 203.0.113.25 mx1.corp.example "relay_domains = corp.example
    transport_maps = inline:{ corp.example=smtp:[10.10.1.40]:25 }
    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
    # corp's internal mailbox server
    mkdir -p /tmp/p4/41/mail
    mk pf3 10.10.1.40 mbx.corp.example "virtual_mailbox_domains = corp.example
    virtual_mailbox_base = /tmp/p4/41/mail
    virtual_mailbox_maps = inline:{ jkim@corp.example=jkim/ }
    virtual_uid_maps = static:65534
    virtual_gid_maps = static:65534"
    chown -R nobody /tmp/p4/41/mail
    for i in 1 2 3; do chown -R postfix /tmp/p4/41/pf$i/data; postfix -c /tmp/p4/41/pf$i/etc set-permissions >/dev/null 2>&1 || true; done
    # each organisation's server keeps its own time zone
    TZ=Asia/Seoul postfix -c /tmp/p4/41/pf1/etc start
    TZ=UTC postfix -c /tmp/p4/41/pf2/etc start
    TZ=Asia/Seoul postfix -c /tmp/p4/41/pf3/etc start
    ```

??? example "메일 보내기 스크립트 (mk41.sh)"
    ```sh
    #!/bin/sh
    # one genuine message and one forged message to jkim@corp.example
    set -e
    W=/tmp/p4/41
    rm -rf $W/mail/jkim; rm -f $W/mail.pcap
    dumpcap -q -i lo -f "tcp port 25 or tcp port 587" -w $W/mail.pcap >/dev/null 2>&1 &
    CAP=$!; sleep 2

    # 1) genuine: vendor PC -> vendor submission server (587) -> corp MX -> mailbox server
    NOW=$(TZ=Asia/Seoul date -R)
    cat > $W/genuine.eml <<M
    Date: $NOW
    From: Jihyun Park <jhpark@vendor.example>
    To: Jisoo Kim <jkim@corp.example>
    Subject: Q3 price list
    Message-ID: <q3-$(date +%s)@pc15.vendor.example>

    Hi Jisoo, the Q3 price list is up on the portal as usual.
    Regards, Jihyun
    M
    swaks -4 -S --server 198.51.100.25 --port 587 --local-interface 10.20.0.15 \
      --helo pc15.vendor.example --from jhpark@vendor.example --to jkim@corp.example \
      --data @$W/genuine.eml
    sleep 20

    # 2) forged: an outside host talks straight to the corp MX and pretends to be the vendor
    FAKE=$(TZ=Asia/Seoul date -R -d '+3 min')     # forged hop time, written by the sender
    NOW=$(TZ=Asia/Seoul date -R -d '-1 min')
    cat > $W/forged.eml <<M
    Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
    	by smtp.vendor.example (Postfix) with ESMTP id 7A1C094150
    	for <jkim@corp.example>; $FAKE (KST)
    Date: $NOW
    From: Jihyun Park <jhpark@vendor.example>
    Reply-To: Jihyun Park <jhpark.accounts@example.net>
    To: Jisoo Kim <jkim@corp.example>
    Subject: Re: Q3 price list - updated bank details
    Message-ID: <$(date +%s).4411@mail.example.net>

    Hi Jisoo, please note our bank account has changed from this month.
    Please use the details below for the Q3 invoice.
    M
    swaks -4 -S --server 203.0.113.25 --port 25 --local-interface 192.0.2.66 \
      --helo smtp.vendor.example --from jhpark@vendor.example --to jkim@corp.example \
      --data @$W/forged.eml
    sleep 3; kill $CAP
    ```

### 7.1 사서함에 들어간 두 메일 { #two-messages }

**(직접 실행 결과)** 진짜 메일이 김지수 님의 사서함에 저장된 모습이에요.

```text
Return-Path: <jhpark@vendor.example>
X-Original-To: jkim@corp.example
Delivered-To: jkim@corp.example
Received: from mx1.corp.example (mx1.corp.example [203.0.113.25])
	by mbx.corp.example (Postfix) with ESMTP id 0149D9415E
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:28 +0900 (KST)
Received: from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
	by mx1.corp.example (Postfix) with ESMTP id 00DFD9415F
	for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:28 +0000 (UTC)
Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
	by smtp.vendor.example (Postfix) with ESMTP id 006909415E
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:28 +0900 (KST)
Date: Thu, 10 Dec 2026 12:36:27 +0900
From: Jihyun Park <jhpark@vendor.example>
To: Jisoo Kim <jkim@corp.example>
Subject: Q3 price list
Message-ID: <q3-1796873787@pc15.vendor.example>

Hi Jisoo, the Q3 price list is up on the portal as usual.
Regards, Jihyun
```

아래에서 위로 읽으면 그림 1의 길 그대로예요. PC(`10.20.0.15`) → 거래처 서버 → 우리 MX → 사서함 서버. 보낸 PC가 붙인 머리글(`Date:`부터 본문까지)은 세 서버를 지나는 동안 그대로이고, 서버들은 위에 `Received:`를, 마지막 서버는 `Return-Path:`와 `Delivered-To:`를 덧붙였습니다. 맨 아래 줄에 **보낸 사람 PC의 사설 IP**가 그대로 남은 점도 보세요. 많은 메일 서비스가 이 줄을 지우거나 감추지만, 남아 있다면 상대 조직 안의 어느 PC에서 보냈는지 알려 주는 단서가 돼요.

**(직접 실행 결과)** 위조 메일이에요.

```text
Return-Path: <jhpark@vendor.example>
X-Original-To: jkim@corp.example
Delivered-To: jkim@corp.example
Received: from mx1.corp.example (mx1.corp.example [203.0.113.25])
	by mbx.corp.example (Postfix) with ESMTP id 10E8194164
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:48 +0900 (KST)
Received: from smtp.vendor.example (unknown [192.0.2.66])
	by mx1.corp.example (Postfix) with ESMTP id 0FDF09414F
	for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:48 +0000 (UTC)
Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
	by smtp.vendor.example (Postfix) with ESMTP id 7A1C094150
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:39:48 +0900 (KST)
Date: Thu, 10 Dec 2026 12:35:48 +0900
From: Jihyun Park <jhpark@vendor.example>
Reply-To: Jihyun Park <jhpark.accounts@example.net>
To: Jisoo Kim <jkim@corp.example>
Subject: Re: Q3 price list - updated bank details
Message-ID: <1796873808.4411@mail.example.net>

Hi Jisoo, please note our bank account has changed from this month.
Please use the details below for the Q3 invoice.
```

메일 프로그램 화면에서는 두 메일 모두 "Jihyun Park &lt;jhpark@vendor.example&gt;"로 보여요. 봉투(`Return-Path:`)도 같습니다. 차이는 머리글 안에 있어요.

1. **우리 MX가 쓴 줄(위에서 두 번째).** 상대는 `EHLO smtp.vendor.example`이라고 **밝혔지만**, 우리 MX가 직접 본 IP는 `192.0.2.66`이고 역방향 조회는 `unknown`이에요. 진짜 메일에서는 같은 자리에 `smtp.vendor.example [198.51.100.25]`가 있었습니다. 이 줄은 우리 서버가 쓴 것이니 믿을 수 있어요. 여기가 **신뢰 경계**입니다.
2. **그 아래 줄.** 거래처 서버를 지나온 것처럼 보이지만, 이 줄을 "보낸" 것은 `192.0.2.66`이에요. 신뢰 경계 아래이므로 증거로 쓰지 않습니다. 실제로 시각도 이상해요(7.2절).
3. **`Reply-To:`.** 답장하면 `example.net`의 다른 주소로 갑니다. 계좌 변경 사기에서 흔한 모양이에요.
4. **`Message-ID:`.** 보낸 사람 도메인과 다른 `mail.example.net`입니다. 진짜 메일은 거래처 PC 이름이었어요. 이것만으로 위조라고 할 수는 없지만(대행 발송 서비스도 다른 도메인을 씀), 다른 단서와 겹치면 무게가 실려요.

### 7.2 시간을 UTC로 맞춰 보기 { #hop-times }

`Received:` 줄을 아래에서 위로 읽고 UTC로 바꿔 홉 사이의 시간을 보여 주는 작은 스크립트를 썼어요.

```python
#!/usr/bin/env python3
"""Print the Received: chain of a message oldest-first, with UTC times and the gap to the next hop."""
import sys, re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from datetime import timezone

msg = BytesParser(policy=policy.compat32).parse(open(sys.argv[1], 'rb'))
hops = []
for h in reversed(msg.get_all('Received', [])):       # added at the top -> read from the bottom
    h = ' '.join(h.split())
    body, _, date = h.rpartition(';')
    frm = re.search(r'from (\S+) \(([^)]*)\)', body)
    by = re.search(r'by (\S+)', body)
    t = parsedate_to_datetime(date.strip()).astimezone(timezone.utc)
    hops.append((t, frm.groups() if frm else ('-', '-'), by.group(1) if by else '-'))
prev = None
for i, (t, (helo, peer), by) in enumerate(hops, 1):
    gap = '' if prev is None else f'{(t - prev).total_seconds():+.0f}s'
    print(f'{i}. {t:%Y-%m-%d %H:%M:%S}Z {gap:>6}  by {by:<22} from {helo} ({peer})')
    prev = t
```

**(직접 실행 결과)** 진짜 메일, 위조 메일 순서예요.

```text
$ python3 -I hops.py genuine-delivered.eml
1. 2026-12-10 03:36:28Z         by smtp.vendor.example    from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
2. 2026-12-10 03:36:28Z    +0s  by mx1.corp.example       from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
3. 2026-12-10 03:36:28Z    +0s  by mbx.corp.example       from mx1.corp.example (mx1.corp.example [203.0.113.25])

$ python3 -I hops.py forged-delivered.eml
1. 2026-12-10 03:39:48Z         by smtp.vendor.example    from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
2. 2026-12-10 03:36:48Z  -180s  by mx1.corp.example       from smtp.vendor.example (unknown [192.0.2.66])
3. 2026-12-10 03:36:48Z    +0s  by mbx.corp.example       from mx1.corp.example (mx1.corp.example [203.0.113.25])
```

`+0900`, `+0000`이 섞여 있어 눈으로는 알아채기 어렵지만, UTC로 맞추면 위조 메일의 첫 홉이 우리 MX가 받은 시각보다 **3분 늦어요**. 메일이 거래처 서버를 지나기도 전에 우리 MX에 도착했다는 뜻이니, 그 줄은 사실일 수 없습니다. 실제 위조에서는 시간을 이렇게 서투르게 적지 않는 경우도 많으니, 시간이 맞는다고 해서 진짜라는 뜻은 아니에요. **시간이 안 맞으면 강한 단서, 맞으면 판단 보류**로 씁니다.

### 7.3 서버 로그와 잇기 { #server-logs }

`Received:` 줄의 `id`는 그 서버의 대기열 번호예요. 우리 MX의 로그를 그 번호로 찾으면 같은 메일의 기록이 나옵니다.

**(직접 실행 결과)** MX(`mx1.corp.example`, UTC)의 로그에서 두 메일의 대기열 번호로 찾은 줄이에요.

```text
Dec 10 03:36:28 mx1 postfix/smtpd[3620]: 00DFD9415F: client=smtp.vendor.example[198.51.100.25]
Dec 10 03:36:28 mx1 postfix/cleanup[3622]: 00DFD9415F: message-id=<q3-1796873787@pc15.vendor.example>
Dec 10 03:36:28 mx1 postfix/qmgr[3533]: 00DFD9415F: from=<jhpark@vendor.example>, size=662, nrcpt=1 (queue active)
Dec 10 03:36:28 mx1 postfix/smtp[3623]: 00DFD9415F: to=<jkim@corp.example>, relay=10.10.1.40[10.10.1.40]:25, delay=0, delays=0/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 0149D9415E)
Dec 10 03:36:48 mx1 postfix/smtpd[3620]: 0FDF09414F: client=unknown[192.0.2.66]
Dec 10 03:36:48 mx1 postfix/cleanup[3622]: 0FDF09414F: message-id=<1796873808.4411@mail.example.net>
Dec 10 03:36:48 mx1 postfix/qmgr[3533]: 0FDF09414F: from=<jhpark@vendor.example>, size=769, nrcpt=1 (queue active)
Dec 10 03:36:48 mx1 postfix/smtp[3623]: 0FDF09414F: to=<jkim@corp.example>, relay=10.10.1.40[10.10.1.40]:25, delay=0.01, delays=0/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 10E8194164)
```

로그는 사서함의 메일과 독립된 두 번째 증거예요. 사용자가 메일을 지웠더라도 로그에는 연결해 온 IP, 봉투 주소, `Message-ID`, 다음 서버로 넘긴 기록(`queued as 10E8194164`, 사서함 서버의 번호)이 남습니다. 서버마다 대기열 번호가 바뀌므로, 서버와 서버를 넘어 같은 메일을 찾을 때는 **`Message-ID`**&#8203;와 **`queued as`** 번호를 열쇠로 써요. Exchange·Microsoft 365라면 메시지 추적(message trace)이 같은 역할을 합니다.

### 7.4 패킷에서 보기 { #packets }

메일 경로의 한 구간이라도 캡처할 수 있다면, 그 구간에서는 **헤더가 아니라 연결 자체**를 볼 수 있어요.

**(직접 실행 결과)** SMTP 명령만 뽑았어요(시각은 UTC).

```text
$ tshark -r mail.pcap -Y 'smtp.req.command' -T fields \
    -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e smtp.req.command -e smtp.req.parameter
Dec 10, 2026 03:36:28.001122288 UTC 10.20.0.15 198.51.100.25 587 EHLO pc15.vendor.example
Dec 10, 2026 03:36:28.001275061 UTC 10.20.0.15 198.51.100.25 587 MAIL FROM:<jhpark@vendor.example>
Dec 10, 2026 03:36:28.001370814 UTC 10.20.0.15 198.51.100.25 587 RCPT TO:<jkim@corp.example>
Dec 10, 2026 03:36:28.002088470 UTC 10.20.0.15 198.51.100.25 587 DATA
Dec 10, 2026 03:36:28.002687727 UTC 10.20.0.15 198.51.100.25 587 QUIT
Dec 10, 2026 03:36:28.003325097 UTC 198.51.100.25 203.0.113.25 25 EHLO smtp.vendor.example
Dec 10, 2026 03:36:28.003421713 UTC 198.51.100.25 203.0.113.25 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=466,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:28.003707741 UTC 198.51.100.25 203.0.113.25 25 QUIT
Dec 10, 2026 03:36:28.005058593 UTC 203.0.113.25 10.10.1.40 25 EHLO mx1.corp.example
Dec 10, 2026 03:36:28.005128508 UTC 203.0.113.25 10.10.1.40 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=662,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:28.005413143 UTC 203.0.113.25 10.10.1.40 25 QUIT
Dec 10, 2026 03:36:48.063994303 UTC 192.0.2.66 203.0.113.25 25 EHLO smtp.vendor.example
Dec 10, 2026 03:36:48.064173780 UTC 192.0.2.66 203.0.113.25 25 MAIL FROM:<jhpark@vendor.example>
Dec 10, 2026 03:36:48.064287980 UTC 192.0.2.66 203.0.113.25 25 RCPT TO:<jkim@corp.example>
Dec 10, 2026 03:36:48.065753523 UTC 192.0.2.66 203.0.113.25 25 DATA
Dec 10, 2026 03:36:48.068241436 UTC 192.0.2.66 203.0.113.25 25 QUIT
Dec 10, 2026 03:36:48.068718816 UTC 203.0.113.25 10.10.1.40 25 EHLO mx1.corp.example
Dec 10, 2026 03:36:48.068797988 UTC 203.0.113.25 10.10.1.40 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=769,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:48.070007803 UTC 203.0.113.25 10.10.1.40 25 QUIT
```

위조 메일은 `192.0.2.66`이 **우리 MX의 25번에 직접** 연결해서 `EHLO smtp.vendor.example`이라고 말한 것이 그대로 보여요. 그리고 Postfix끼리의 구간에서는 `MAIL`, `RCPT`, `DATA`가 한 패킷에 묶여 있습니다. 서버가 `PIPELINING` 확장을 알렸기 때문에 클라이언트가 응답을 기다리지 않고 명령을 한꺼번에 보낸 거예요. 명령 하나가 한 패킷이라고 가정하고 필터를 짜면 이런 연결을 놓칠 수 있습니다(4.2강에서 더 다뤄요).

**(직접 실행 결과)** Wireshark의 메시지 해석기(`imf`, Internet Message Format)는 `DATA` 안의 머리글까지 읽어 줘요(탭으로 나뉜 출력을 보기 좋게 열만 맞췄어요).

```text
$ tshark -r mail.pcap -Y imf -T fields -e ip.src -e ip.dst -e imf.from -e imf.reply_to -e imf.subject
10.20.0.15     198.51.100.25  Jihyun Park <jhpark@vendor.example>                                              Q3 price list
198.51.100.25  203.0.113.25   Jihyun Park <jhpark@vendor.example>                                              Q3 price list
203.0.113.25   10.10.1.40     Jihyun Park <jhpark@vendor.example>                                              Q3 price list
192.0.2.66     203.0.113.25   Jihyun Park <jhpark@vendor.example>  Jihyun Park <jhpark.accounts@example.net>  Re: Q3 price list - updated bank details
203.0.113.25   10.10.1.40     Jihyun Park <jhpark@vendor.example>  Jihyun Park <jhpark.accounts@example.net>  Re: Q3 price list - updated bank details
```

같은 메일이 구간마다 한 번씩 보여요. 캡처 위치에 따라 **같은 메일이 여러 번 세어질 수 있다**는 점은 플로우에서 배운 것(3.6강)과 같습니다. 메일 수를 셀 때는 `Message-ID`로 묶어 세요.

## 8. 실제 조사에서의 해석 { #in-practice }

- **신뢰 경계부터 찾아요.** 받은 메일의 `Received:` 줄을 위에서부터 내려가며 **우리 조직의 서버가 쓴 마지막 줄**(보통 MX나 메일 보안 게이트웨이가 쓴 줄)을 찾습니다. 그 줄의 `[IP]`가 이 메일을 우리에게 건넨 상대예요. 조사의 첫 질문은 "그 IP가 보낸 사람 도메인의 정상적인 메일 서버인가?"입니다. MX 레코드, SPF 레코드(9절), 평소 그 거래처에서 온 메일의 같은 줄과 비교하세요.
- **위조된 줄의 흔한 모양.** 시간이 거꾸로 흐름, 다른 줄과 형식이 다름(같은 서버 프로그램이라면 형식이 같아야 함), 역방향 조회가 `unknown`인데 `EHLO`는 유명한 도메인, 줄 사이의 시간대 표기가 서버 위치와 어울리지 않음, 다른 사람이 받은 같은 메일과 첫 줄이 똑같이 겹침(서버 대기열 번호와 시각까지 같다면 복사해 붙였을 가능성).
- **웹메일과 큰 메일 서비스.** Gmail, Outlook.com 같은 서비스는 보낸 사람 PC의 IP를 남기지 않거나, 남기더라도 암호화된 값으로 넣습니다. 이 경우 보낸 사람 PC를 찾으려면 서비스 제공자에게 법적 절차로 요청해야 해요.
- **머리글 분석 도구는 오프라인으로.** `Received:` 줄이 많으면 Google Admin Toolbox의 Messageheader나 Microsoft의 Message Header Analyzer 같은 도구가 구간별 지연을 표로 그려 줘서 편해요. 다만 머리글에는 직원 주소, 내부 서버 이름과 IP가 그대로 들어 있어요. 사건 자료를 외부 웹 서비스에 붙여 넣는 것은 정보를 밖으로 내보내는 일이니, 조직의 규정을 확인하고, 가능하면 7.2절의 스크립트처럼 **직접 돌리는 도구**를 써요. 일부 메일 서비스는 보낸 사람의 IP를 `X-Originating-IP` 같은 확장 머리글이나 인코딩된 값으로 넣기도 하니, 이런 `X-` 머리글도 함께 살펴봐요.
- **경로 중간의 서버도 머리글을 바꿀 수 있어요.** 메일 보안 게이트웨이는 링크를 다시 쓰거나(URL rewriting), 제목에 `[외부]`를 붙이거나, 첨부를 바꿉니다. 받은편지함의 메일과 게이트웨이 앞에서 잡은 패킷이 다를 수 있으니, 어느 지점의 메일인지 적어 둬요.
- **보고서에 쓰는 말.** "박지현 님이 보냈다"가 아니라 "`From:`에 `jhpark@vendor.example`이 적힌 메일이 `192.0.2.66`에서 우리 MX로 직접 전달되었으며, 이 IP는 `vendor.example`의 메일 서버로 확인되지 않는다"처럼 **누가 쓴 어떤 값인지**를 밝혀 적습니다.

## 9. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] SPF·DKIM·DMARC와 Authentication-Results (확인: 2026-12-10)"
    위조 메일을 받는 서버가 직접 걸러 내도록 만든 장치가 세 가지 있어요. 이 실습의 서버들은 일부러 켜지 않았습니다.

    - **SPF**(RFC 7208): 도메인 주인이 DNS에 "우리 메일은 이 IP들에서만 나간다"고 적어 둡니다. 받는 서버는 **봉투의 `MAIL FROM` 도메인**과 연결해 온 IP를 비교해요. 7절의 위조 메일이라면 `192.0.2.66`이 `vendor.example`의 SPF에 없으니 실패했을 거예요.
    - **DKIM**(RFC 6376): 보내는 서버가 머리글과 본문 일부에 전자 서명을 붙이고(`DKIM-Signature:`), 공개 키를 DNS에 둡니다. 중계 중에 내용이 바뀌었거나, 서명할 키가 없는 사람이 보냈다면 검증에 실패해요.
    - **DMARC**: 사람이 보는 **`From:` 도메인**이 SPF나 DKIM으로 확인된 도메인과 일치(alignment)하는지 보고, 실패하면 어떻게 할지(none, quarantine, reject) 도메인 주인이 정해 둡니다. 원래 RFC 7489(2015, 정보 문서)였는데, 2026년 5월 **RFC 9989**가 표준 문서로 나오며 RFC 7489를 대체했어요.

    받는 서버는 결과를 `Authentication-Results:` 머리글(RFC 8601)로 남깁니다. 예를 들면 `Authentication-Results: mx1.corp.example; spf=fail smtp.mailfrom=vendor.example; dkim=none; dmarc=fail header.from=vendor.example` 같은 줄이에요. 이 머리글도 6절의 원칙을 따라, **우리 서버가 쓴 것만** 믿습니다(보내는 쪽이 가짜 결과를 미리 넣어 둘 수 있어요). 메일링 리스트처럼 중간에서 메일을 바꾸는 서버를 지나면 DKIM이 깨지기 쉬워서, 중간 서버가 앞선 검증 결과를 서명해 넘기는 **ARC**(RFC 8617)도 쓰입니다.

!!! info "[보충] 큰 메일 서비스의 발신 요건 (확인: 2026-12-10)"
    - **Gmail**: 2024년 2월 1일부터 개인 Gmail 계정으로 보내는 모든 발신자에게 SPF 또는 DKIM, 올바른 정·역방향 DNS, TLS 전송을 요구합니다. 하루 5,000통 이상 보내는 발신자에게는 SPF와 DKIM 모두, DMARC(정책은 none이어도 됨), `From:` 도메인 일치, 원클릭 수신 거부까지 요구해요.
    - **Outlook.com**(hotmail.com, live.com, outlook.com): 하루 5,000통 넘게 보내는 도메인에 SPF, DKIM, DMARC(최소 p=none, 일치)를 요구하고, 2025년 5월 5일부터 지키지 않는 메일을 `550 5.7.515` 오류로 **거부**한다고 밝혔어요.

    조사에 주는 의미: 큰 서비스로 가는 위조 메일은 예전보다 훨씬 걸러지기 쉬워졌어요. 그래서 공격자는 **비슷하게 생긴 도메인**(예: `vendor-example.com`)을 새로 등록하고 SPF·DKIM을 제대로 갖춰 보내거나, 거래처의 **진짜 계정을 탈취**해 보내는 쪽으로 옮겨 갔습니다. 이런 메일은 인증을 모두 통과하므로, `Authentication-Results:`가 pass라고 해서 안심하면 안 돼요. 도메인의 등록일(WHOIS), 평소와 다른 보낸 IP, 평소와 다른 `Reply-To:`를 함께 봅니다.

## 10. 정리 { #summary }

- 메일은 MUA → MSA → (MTA …) → MX → MDA를 지나고, MDA에서 사용자의 MUA까지는 SMTP가 아닌 프로토콜(POP3, IMAP, MAPI, HTTPS)을 씁니다. 중계 서버는 다음 구간에서 클라이언트가 돼요.
- 25번은 서버 사이, 587과 465는 제출용입니다. **[보충]** RFC 8314(2018) 이후 465는 정식 제출 포트이고, 메일 프로그램에는 implicit TLS가 권장돼요.
- 봉투(`MAIL FROM`, `RCPT TO`)와 편지지(`From:`, `To:`)는 독립입니다. Bcc는 봉투에만 있어요.
- `Received:`는 서버마다 맨 위에 붙으므로 아래에서 위로 읽고, 시간은 UTC로 맞춰 비교합니다. 줄 안에서 `from` 뒤의 이름은 상대가 밝힌 것, 괄호 속 `[IP]`는 받은 서버가 직접 본 것이에요.
- **우리 서버가 쓴 줄과 그 줄의 IP까지만** 믿습니다. 그 아래는 그 IP의 주인이 보낸 글자예요.
- 헤더의 `id`, `Message-ID`, `queued as`로 서버 로그와 잇고, 캡처가 있으면 연결 자체로 확인합니다.

## 복습 문제 { #review }

**문제 1. (읽는 방향)** 어떤 메일의 `Received:` 줄이 위에서부터 A, B, C, D 순서로 있어요. 이 메일이 처음 지나간 서버의 기록은 어느 줄이고, 우리 MX가 쓴 줄은 보통 어디쯤에 있나요?

??? success "정답과 해설"
    서버는 `Received:`를 맨 위에 덧붙이므로 **가장 오래된 기록은 맨 아래 D**예요. 우리 MX가 쓴 줄은 우리 조직 안의 서버들이 쓴 줄들 **바로 아래**, 즉 위에서부터 내려가다 처음으로 우리 조직 밖의 IP가 `[ ]` 안에 나오는 줄입니다. 예를 들어 A가 사서함 서버, B가 MX라면 B의 `[IP]`가 이 메일을 우리에게 건넨 상대예요.

**문제 2. (믿을 수 있는 값)** 우리 MX가 쓴 줄이 `Received: from mail.bank.example (unknown [192.0.2.200]) by mx1.corp.example ...`예요. 동료가 "은행 메일 서버에서 온 것"이라고 말해요. 어떻게 답할까요?

??? success "정답과 해설"
    `mail.bank.example`은 상대가 `EHLO`에서 **스스로 밝힌 이름**일 뿐이에요. 우리 MX가 직접 본 것은 IP `192.0.2.200`이고, 역방향 조회는 `unknown`(이름 없음)입니다. 이 IP가 `bank.example`의 MX·SPF 레코드나 평소 그 은행 메일이 오던 IP와 맞는지 확인하기 전에는 "은행 메일 서버에서 왔다"고 말할 수 없어요. 보고서에는 "`192.0.2.200`에서 전달되었고, 이 IP는 `mail.bank.example`이라고 자신을 소개했다"라고 씁니다.

**문제 3. (시간)** 아래에서부터 첫 번째 줄의 시각이 `Mon, 7 Dec 2026 09:10:05 +0900`, 두 번째 줄(우리 MX)이 `Mon, 7 Dec 2026 00:52:40 +0000`이에요. 무엇이 이상한가요?

??? success "정답과 해설"
    UTC로 바꾸면 첫 줄은 **00:10:05Z**, 우리 MX는 **00:52:40Z**예요. 시간이 거꾸로 흐르지는 않지만, 첫 서버에서 우리 MX까지 **42분 넘게** 걸렸습니다. 첫 서버의 대기열에서 오래 머물렀거나(다시 보내기), 첫 서버의 시계가 틀렸거나, 첫 줄이 위조되었을 수 있어요. 첫 줄은 신뢰 경계 아래이니, 같은 날 같은 상대에게서 온 다른 메일들의 시간 차와 비교하고, 상대 조직에 확인을 요청하는 것이 다음 단계예요. "시간이 이상하다"만으로 위조라고 단정하지는 않습니다.

**문제 4. (Bcc)** 받는 사람 목록(`To:`, `Cc:`)에 없는 직원의 사서함에도 같은 피싱 메일이 들어 있어요. 어떻게 된 걸까요? 어디서 확인할 수 있나요?

??? success "정답과 해설"
    봉투의 `RCPT TO`에만 그 직원을 넣은 것, 즉 **숨은 참조(Bcc)**&#8203;일 가능성이 커요. 편지지(`To:`, `Cc:`)와 봉투는 독립이기 때문입니다. 그 직원 사서함의 메일에서 `Received: ... for <그 직원 주소>`나 `Delivered-To:`를 보고, MX 로그의 같은 `Message-ID` 기록에서 `to=` 줄들을 모아 이 메일을 받은 **전체 사람 목록**을 만드세요. 패킷이 있다면 그 연결의 `RCPT TO` 명령들이 같은 목록을 보여 줘요. 피싱 조사에서 "누가 받았나"를 빠짐없이 세는 데 꼭 필요한 단계예요.

**문제 5. (위조된 인증 결과)** 받은 메일 머리글 아래쪽에 `Authentication-Results: mx.vendor.example; spf=pass; dkim=pass; dmarc=pass`가 있어요. 우리 MX가 쓴 `Authentication-Results:`는 없고요. "인증을 모두 통과했으니 진짜"라고 해도 될까요?

??? success "정답과 해설"
    안 돼요. 그 줄은 신뢰 경계 **아래**에 있고, 우리 서버가 쓴 것이 아니에요. 보내는 쪽이 미리 써 넣었을 수 있습니다. 우리 MX나 메일 보안 게이트웨이가 SPF·DKIM·DMARC를 확인하도록 설정돼 있는지 보고, 확인했다면 **우리 서버가 쓴** 결과만 봐요. 우리 서버가 확인하지 않는다면 지금이라도 SPF는 연결한 IP와 DNS로, DKIM은 서명과 공개 키로 직접 검증할 수 있습니다(단, DNS 레코드가 그 사이 바뀌었을 수 있음을 적어 둬요). 또 인증 통과는 "그 도메인의 서버에서 나왔다"는 뜻일 뿐, 비슷하게 생긴 도메인이나 탈취된 계정의 메일이 아니라는 뜻은 아닙니다(9절).

**문제 6. (포트)** 플로우에서 사내 PC `10.10.6.31`이 여러 외부 IP의 TCP 25번으로 하루에 수천 번 연결한 기록이 있어요. 사내 메일은 Microsoft 365를 써요. 무엇을 의심하고, 무엇을 확인할까요?

??? success "정답과 해설"
    정상적인 메일 프로그램은 회사가 정한 제출 서버(Microsoft 365라면 HTTPS 위의 MAPI/EWS, 또는 587/465 제출)로 보내지, 여러 외부 서버의 25번에 직접 연결하지 않아요. **스팸 봇이나 메일을 퍼뜨리는 악성 코드**를 먼저 의심합니다. 확인할 것: 연결 상대들이 여러 도메인의 MX인지(역방향 조회, MX 레코드), 그 PC의 프로세스(어떤 프로그램이 25번에 연결했는지), 경계 방화벽이 25번을 막았는지(막혔다면 시도만 있고 데이터는 거의 없음), 가능하면 한 연결을 캡처해 `MAIL FROM`/`RCPT TO`와 본문을 봐요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Postfix 3.8.6, swaks 20240103.0, dumpcap·tshark 4.2.2, 파이썬 3.13 `email` 라이브러리. 실행 결과는 2026-12-10 낮(KST)에 얻었습니다.
- RFC 5321, [Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321)(4.4절 trace 정보). RFC 5322, [Internet Message Format](https://www.rfc-editor.org/rfc/rfc5322). RFC 3848, [ESMTP and LMTP Transmission Types Registration](https://www.rfc-editor.org/rfc/rfc3848)(`ESMTPS`, `ESMTPA`, `ESMTPSA`). 확인: 2026-12-10.
- RFC 8314, [Cleartext Considered Obsolete: Use of TLS for Email Submission and Access](https://www.rfc-editor.org/rfc/rfc8314). 확인: 2026-12-10.
- RFC 7208 [SPF](https://www.rfc-editor.org/rfc/rfc7208), RFC 6376 [DKIM](https://www.rfc-editor.org/rfc/rfc6376), RFC 9989 [DMARC](https://www.rfc-editor.org/rfc/rfc9989)(2026-05, RFC 7489 대체), RFC 8601 [Authentication-Results](https://www.rfc-editor.org/rfc/rfc8601), RFC 8617 [ARC](https://www.rfc-editor.org/rfc/rfc8617). 확인: 2026-12-10.
- Google, [Email sender guidelines](https://support.google.com/mail/answer/81126). Microsoft, [Strengthening Email Ecosystem: Outlook's New Requirements for High-Volume Senders](https://techcommunity.microsoft.com/blog/outlook/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730). 확인: 2026-12-10.
- Postfix, [postconf(5)](https://www.postfix.org/postconf.5.html), [Postfix logging](https://www.postfix.org/MAILLOG_README.html).
- 이 시리즈의 [2.6강 DNS의 구조](../part-2/dns-structure.md)(MX 레코드), [2.7강 DNS 조사](../part-2/dns-investigation.md), [3.6강](../part-3/lab-merge-and-reduce.md)(같은 기록이 두 번 세어지는 문제).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 메일 서버, 메일, 캡처는 직접 만들고 실행했으며, 사례와 사람 이름, 주소는 가상입니다.
