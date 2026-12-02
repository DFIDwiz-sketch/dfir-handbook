---
title: "이메일·웹·호스트 봉쇄 — SMTP 차단과 대응 선택지, 프록시·IPS·NGFW 차단, 웹 애플리케이션 방화벽, 호스트·파일 기반 차단, 모든 계층에 걸친 봉쇄 정리"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - email
  - web
---

# 이메일·웹·호스트 봉쇄 — SMTP 차단과 대응 선택지, 프록시·IPS·NGFW 차단, 웹 애플리케이션 방화벽, 호스트·파일 기반 차단, 모든 계층에 걸친 봉쇄 정리 { #smtp-proxy-waf-host }

!!! abstract "이 페이지에서 다루는 것"
    봉쇄 섹션의 마지막 페이지입니다. 계층을 끝까지 올라간 다음 다시 호스트로 내려옵니다. 먼저 <strong>이메일</strong>입니다. 메일 시스템이 무엇으로 막을 수 있는지(보내는 IP, 도메인, 보낸 사람 주소, 헤더, 본문 내용, 첨부 파일, 언어, 국가), 스팸 물결이 네트워크 지표를 하나도 공유하지 않을 때 왜 <strong>내용</strong> 규칙이 중요한지, 그리고 "버리기 아니면 통과"보다 훨씬 넓은 <strong>조치</strong> 메뉴 — 정크 폴더, 삭제, SOC로 전달, 스팸 헤더, 제목 앞 문구, 격리나 첨부 파일 제거 — 를 얼마나 확신하는지와 틀렸을 때 비용이 얼마인지로 고르는 법을 봅니다. 이어서 SOC가 믿음을 잃지 않게 해 주는 이메일 <strong>대응 습관</strong>입니다. 전달 단계에서 막기, 끝없이 커지는 차단 목록 관리, 사용자 신고에 답해 주기(그리고 가장 정확한 신고자에게 상 주기), 악성 메일과 대량 광고 메일의 차이 가르치기, 그리고 메일을 지우거나 막기 전에 <strong>반드시 시험 운영</strong>하기. 규칙은 구체적으로 보여 줍니다. Postfix `header_checks` 파일과 감사 모드로 돌리는 Microsoft 365 전송 규칙을 한 줄씩 설명합니다. 다음은 <strong>웹</strong>입니다. 프록시, IPS, 차세대 방화벽이 3계층부터 7계층까지, 그리고 분류·위험도·사용자 같은 메타데이터로 무엇을 막을 수 있는지 보고, 프록시 접근 제어 목록을 한 줄씩 설명합니다. 그리고 우리 사이트로 *들어오는* HTTP 공격을 막는 <strong>웹 애플리케이션 방화벽(WAF)</strong>입니다. 인젝션 시도를 가상 패치로 막고 허니토큰으로 데이터 유출을 잡는 규칙을 한 줄씩 봅니다. 그다음 <strong>호스트·파일 기반 봉쇄</strong>입니다. EDR, 애플리케이션 제어, 백신으로 해시·게시자·경로·이름·부모 프로세스·명령줄 기준으로 파일을 막고, 호스트 방화벽, EDR 네트워크 보호, hosts 파일, 블랙홀 라우트로 호스트에서 트래픽을 막는 법과, 각각이 동작했다는 걸 보여 주는 Windows 이벤트를 다룹니다. 마지막으로 <strong>모든 계층에 걸친 봉쇄 정리</strong>와, 이메일·웹·호스트에서 한꺼번에 봉쇄하는 피싱 사건 예제로 끝냅니다. 2026년 관점에서는 클라우드 이메일 보안과 전달 후 자동 제거, 암호화된 클라이언트 헬로, 오래 쓰인 오픈 소스 WAF 엔진의 지원 종료, Windows 애플리케이션 제어의 이름 변경, EDR 지표를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Saltbush Freight), 호스트 이름, 사용자 이름, 이메일 주소, 사건 번호, 도메인(모두 `.example`), IP, 파일 이름, 해시, 건수와 모든 시각은 설명용 가상 값(문서용·사설 IP)입니다. 공개 도구, 제품, 표준, 서비스 이름은 무엇을 하는지 설명하려고 쓴 것입니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. <strong>이메일 차단</strong>은 보내는 IP, 도메인, 보낸 사람 주소, 헤더 정보, 본문 내용, 첨부 파일 내용, 언어, 국가를 쓸 수 있습니다. 서로 다른 주소 수백 개에서 오고 네트워크 지표가 하나도 겹치지 않는 스팸 물결을 막는 건 <strong>내용 기반</strong> 규칙(첨부 파일 이름, 링크, 문구)입니다.
2. 이메일은 그냥 버리거나 통과시키는 패킷이 아닙니다. <strong>조치</strong>는 부드러운 것부터 되돌릴 수 없는 것까지 있습니다. 헤더로 표시, 제목 앞에 문구, 정크로 이동, 격리하거나 첨부 파일 제거, SOC 메일함으로 전달, 삭제. <strong>확신의 정도</strong>와 <strong>틀렸을 때의 비용</strong>으로 고르세요.
3. <strong>전달 단계가 차단하기 가장 좋은 자리</strong>입니다. 공격자가 발판을 아예 못 잡으니까요. 하지만 메일은 업무에 꼭 필요한 시스템입니다. 무엇이든 지우거나 막기 전에 <strong>시험 운영</strong>(감사 모드, 또는 지난 메일 검색)을 하세요. 회사의 중요한 메일을 막아 버리는 것만큼 SOC가 권한을 빨리 잃는 길은 없습니다.
4. <strong>사용자 신고</strong>에 답해 주면 — 결과 알려 주기, 정확도 추적, 가장 정확한 신고자에게 매달 상 주기까지 — 사용자가 대량 광고 메일이 아니라 진짜 피싱을 신고하도록 훈련되고, 신고 버튼이 쓸모 있게 유지됩니다.
5. <strong>프록시, IPS, 차세대 방화벽</strong>은 7계층까지 봅니다. 도메인, IP, ASN, 포트, TLS 인증서 정보, URL(정규 표현식 포함), 메서드, User-Agent, Referer, MIME 유형, 상태 코드, 내용, 프로토콜 — 그리고 <strong>분류, 위험도, 사용자 이름</strong> 같은 메타데이터까지. 이런 장치가 경로에 하나 있으면 나가는 웹 트래픽은 거의 무엇이든 막을 수 있습니다.
6. <strong>웹 애플리케이션 방화벽(WAF)</strong>은 *우리* 웹 애플리케이션을 *들어오는* HTTP 공격에서 지킵니다. HTTP를 이해하고 — 웹 서버 모듈로 붙으면 TLS가 풀린 뒤의 트래픽을 보므로 — NGFW가 못 하는 인젝션 차단(가상 패치)과 데이터 유출 차단(허니토큰)을 할 수 있습니다.
7. <strong>호스트·파일 봉쇄</strong>: EDR, HIPS, 백신 사용자 지정 시그니처, 애플리케이션 제어로 파일을 <strong>해시</strong>(다형성 악성 코드에는 약함), <strong>게시자, 경로, 이름, 부모 프로세스, 명령줄</strong>(훨씬 강함) 기준으로 막고, 호스트 방화벽, EDR 네트워크 보호, <strong>hosts 파일</strong>, 블랙홀 라우트로 호스트에서 트래픽을 막습니다.
8. <strong>킬 체인 전체와 모든 계층에 걸쳐 봉쇄하세요</strong>: 물리·링크(뽑기, VLAN, ACL), 네트워크·전송(방화벽, 라우터, DNS), 애플리케이션(프록시, NGFW, IPS, WAF, SMTP), 호스트(EDR, HIPS, 애플리케이션 제어, DNS, 백신, 익스플로잇 보호). 무엇을 섞을지는 자산에 달렸습니다. 네트워크 밖으로 나가는가, 무엇과 통신할 수 있는가, 얼마나 급한가?

## SOC에서 왜 중요한가 { #why }

SOC가 다루는 침해 대부분은 두 길 가운데 하나로 들어옵니다. 누군가 뭔가를 <strong>받았거나</strong>(이메일, 링크, 다운로드), 누군가 <strong>우리가 열어 둔 서비스를 공격했거나</strong>(웹사이트, VPN, 메일 포털). 이 페이지의 도구들은 정확히 그 두 길 위에 서 있습니다. 메일 규칙은 다음 사람이 누르기 전에 모든 받은편지함에서 미끼를 치웁니다. 프록시 규칙은 모두에게서 2단계 다운로드를 막습니다. WAF 규칙은 개발자가 진짜 수정본을 만드는 동안 웹사이트에 대한 인젝션 시도를 막습니다. 그리고 이미 노트북에 뭔가 내려앉았다면, 호스트·파일 기반 차단은 그 노트북을 따라 집까지 갑니다.

또 하나의 이유는 <strong>정밀함</strong>입니다. 이것들은 우리가 가진 가장 겨냥된 차단입니다. "이 IP를 막아"가 아니라 "*이* 첨부 파일 이름을 가진 메일을 막아", "*이* URL 경로를 막아", "*이* 폴더의 *이* 실행 파일을 막아"죠. 정밀한 차단은 부작용이 작고, 부작용이 작아야 SOC가 매번 허락을 구하지 않고 빨리 움직일 수 있습니다.

## SMTP 기반 차단 { #smtp-blocks }

### 무엇으로 막을 수 있나 { #smtp-handles }

이메일로 들어온 공격(**T1566** 피싱 — 첨부 파일이면 **T1566.001**, 링크면 **T1566.002**)을 봉쇄할 때, 메일 시스템이 무엇을 할 수 있느냐가 얼마나 정밀할 수 있는지를 정합니다. 요즘 게이트웨이와 클라우드 메일 서비스는 대부분 이런 것에 맞출 수 있습니다.

| 손잡이 | 예 | 메모 |
| --- | --- | --- |
| <strong>보내는 IP</strong> | `198.51.100.77` | 봇넷은 쉽게 돌려씀. 침해된 협력사 서버 한 대에는 좋음 |
| <strong>도메인</strong> | 봉투 발신자나 From 도메인 `invoices-portal.example` | SPF/DKIM/DMARC 결과도 확인 — 위조된 도메인이라면 다른 해법이 필요 |
| <strong>보낸 사람 주소</strong> | `accounts@invoices-portal.example` | 정밀함. 주소 여러 개로 오는 물결에는 약함 |
| <strong>헤더 정보</strong> | `Reply-To`, `X-Mailer`, `Message-ID` 패턴, `Received` 경로 | 스팸 물결 메시지들의 유일한 공통점인 경우가 많음 |
| <strong>메일 내용</strong> | 본문의 문구, URL이나 URL 도메인 | 보낸 사람과 제목을 바꿔 가며 오는 물결을 잡을 수 있음 |
| <strong>첨부 파일 내용</strong> | 파일 이름, 확장자, 실제 파일 형식, 해시, 매크로, 암호 걸린 압축 파일 | 확장자와 실제 형식은 끈질김. 해시는 메시지마다 바뀜 |
| <strong>언어 / 문자 집합</strong> | 회사가 전혀 안 쓰는 언어의 메시지 | 거칠지만 어떤 조직에는 비용이 적음 |
| <strong>국가 / 지역</strong> | 예상 밖 지역에 위치한 발송 기반 시설 | 거침. 공격자가 쉽게 돌아감 |

핵심은 이메일에서는 네트워크 지표보다 <strong>내용</strong>이 더 중요하다는 겁니다. 요즘 피싱 물결은 침해된 메일함 400개에서, IP 300개를 거쳐, 제목 20가지로 올 수 있습니다. 하지만 모든 메시지가 같은 첨부 파일 이름 패턴을 달고 있거나 같은 URL 경로로 연결됩니다. 거기에 거는 규칙은 레이저처럼 정밀합니다.

### "막기" 말고 할 수 있는 것 { #smtp-actions }

방화벽은 패킷을 버리거나 통과시키거나 둘 중 하나입니다. 이메일은 메뉴를 줍니다.

| 조치 | 사용자가 겪는 일 | 되돌릴 수 있나 | 언제 쓰나 |
| --- | --- | --- | --- |
| <strong>스팸 헤더 추가</strong>(헤더 주입) | 메일 프로그램이 헤더를 보고 스팸·의심으로 표시 | 예 — 꼬리표일 뿐 | 확신이 낮음. 클라이언트와 이후 규칙이 이걸 보고 움직이게 하고 싶을 때 |
| <strong>제목 앞에 문구</strong>(예: `[SUSPICIOUS]`) | 받은편지함에 보이는 경고 | 예 | 확신이 낮음~중간. 사용자 교육 효과 |
| <strong>정크 폴더로 이동</strong> | 받은편지함이 아니라 정크에 있음 | 예 — 사용자가 여전히 열 수 있음 | 확신이 중간 |
| <strong>격리 / 첨부 파일 제거</strong> | 메시지가 보류되거나 파일 없이 전달됨. 사용자가 풀어 달라고 요청해야 함 | 예 — 관리자가 풀어 줄 수 있음 | 파일에 대해서는 확신이 높고 메시지 자체는 덜할 때 |
| <strong>SOC로 전달(또는 복사)</strong> | 아무 일 없을 수도 — 또는 평소처럼 전달 | — | 다른 조치와 함께 늘 쓸모 있음. 분석과 추세 추적 |
| <strong>완전히 삭제</strong> | 아무것도 — 도착하지 않음 | <strong>아니요</strong>(시스템이 사본을 안 남기면) | 확신도 높고 피해도 클 때 |

이걸 섞어 씁니다. 흔한 사다리는 이렇습니다. 피싱 *가능성*이 있으면 헤더와 제목 문구, 피싱일 *가능성이 높으면* 격리하고 SOC로 복사, *확인된* 악성 메일에 위험한 첨부 파일이 있으면 전달 단계에서 삭제하고 SOC로 복사. 확인된 악성 메일을 SOC가 관리하는 메일함으로 전달하는 게 과소평가된 조치입니다. 분석할 진짜 표본이 계속 들어오고, 시간에 따라 물결을 셀 수 있게 해 주니까요.

### 규칙 쓰기 — Postfix 예 { #postfix }

Postfix처럼 직접 운영하는 메일 게이트웨이에서는 헤더·첨부 파일 규칙이 정규 표현식 조회 표에 들어갑니다. 사건 하나를 위한 작은 `header_checks` 파일입니다.

```text
# /etc/postfix/header_checks  (regexp table)
# IR-4790 invoice-lure wave, 2026-12-02
/^Subject:.*Remittance advice ref [0-9]{6}/      PREPEND X-Saltbush-Suspect: IR-4790
/^From:.*@invoices-portal\.example/              REDIRECT soc-samples@saltbush.example
/^Content-(Type|Disposition):.*name="?[^"]*\.(iso|img|vhd|lnk|js|hta)"?/   REJECT Attachment type not accepted
```

그리고 이걸 켜는 `main.cf`의 한 줄입니다(MIME 부분의 헤더를 포함해 모든 헤더에 대해 확인합니다).

```text
header_checks = regexp:/etc/postfix/header_checks
```

한 줄씩 보면:

- `/^Subject:.*Remittance advice ref [0-9]{6}/` — 헤더 줄 하나하나에 적용하는 정규 표현식입니다. `^Subject:`는 제목 헤더로 시작한다는 뜻, `.*`는 미끼 문구 앞에 무엇이 와도 된다는 뜻, `[0-9]{6}`은 물결마다 바뀌는 여섯 자리 참조 번호에 맞습니다. `PREPEND X-Saltbush-Suspect: IR-4790`은 <strong>헤더를 덧붙이는</strong> 부드러운 조치입니다. 클라이언트나 이후 규칙이 이걸 보고 움직일 수 있고, 우리가 검색할 수도 있습니다.
- `/^From:.*@invoices-portal\.example/` — 공격자 도메인의 From 헤더라면 무엇이든(`\.`는 진짜 점 문자). `REDIRECT soc-samples@saltbush.example`은 받는 사람 **대신** SOC 메일함으로 메시지를 보냅니다. 봉쇄와 표본 수집을 한 번에 하는 거죠.
- `/^Content-(Type|Disposition):.*name="?[^"]*\.(iso|img|vhd|lnk|js|hta)"?/` — 첨부 파일 이름을 담은 MIME 헤더입니다. `(Type|Disposition)`은 파일 이름이 나올 수 있는 두 자리를 모두 덮고, `name="?`는 따옴표가 있을 수도 없을 수도 있는 매개변수, `[^"]*`는 파일 이름, `\.(iso|img|...)`는 필터를 피해 악성 코드를 들여오는 데 흔히 악용되는 확장자입니다. `REJECT`는 SMTP 대화 중에 메시지를 거부하므로, <strong>보낸 쪽</strong>이 오류를 받고 아무것도 저장되지 않습니다.

같은 표에서 쓸 수 있는 다른 조치로는 `DISCARD`(받은 척하고 조용히 버림), `HOLD`(관리자가 볼 때까지 대기열에 보관 — 격리), `WARN`(기록만 함 — **시험 운영용**), `PREPEND`가 있습니다. `postfix reload`로 다시 불러옵니다. `REJECT`의 득실도 알아 두세요. 깔끔하지만, 공격자에게 메시지가 막혔다고 알려 줍니다.

<strong>시험 운영 먼저.</strong> 어떤 규칙이든 `REJECT`, `DISCARD`, `REDIRECT`를 하기 전에, 몇 시간 동안 `WARN`으로 돌려 놓고 로그를 읽으세요.

```text
Dec  2 10:41:07 mx1 postfix/cleanup[48211]: 4QxK2m1Zz8: warning: header Subject: Remittance advice ref 448120 from mail.partner-co.example[192.0.2.40]; from=<ap@partner-co.example> to=<j.ward@saltbush.example>
```

읽는 법: `4QxK2m1Zz8`은 대기열 ID, `warning: header Subject: ...`는 맞은 헤더, `from mail.partner-co.example[192.0.2.40]`은 보낸 서버입니다. 그리고 `from=<ap@partner-co.example>`은 진짜 공급업체입니다. 그 업체의 진짜 송금 통지 메일이 같은 문구를 씁니다. 시험이라 다행이었죠. 제목 규칙은 꼬리표 붙이기보다 센 일을 하기 전에 더 좁혀야 합니다(예: 보낸 도메인과 묶기).

### Microsoft 365에서 같은 일 — 감사 모드의 전송 규칙 { #exo-rules }

Exchange Online에서는 메일 흐름(전송) 규칙이 같은 역할을 합니다. PowerShell로 하면 반복할 수 있고 검토하기도 좋습니다.

```powershell
New-TransportRule -Name "IR-4790 quarantine lure attachments" `
    -FromScope NotInOrganization `
    -AttachmentExtensionMatchesWords "iso","img","vhd","lnk" `
    -SubjectContainsWords "Remittance advice ref" `
    -Quarantine $true `
    -BlindCopyTo "soc-samples@saltbush.example" `
    -Mode Audit `
    -Comments "IR-4790 test run; review 2026-12-03"
```

(줄 끝의 백틱 `` ` ``은 PowerShell에서 "명령이 다음 줄로 이어진다"는 뜻입니다.) 매개변수 하나씩:

| 매개변수 | 값 | 하는 일 |
| --- | --- | --- |
| `-Name` | `"IR-4790 ..."` | 사건 번호로 시작하는 읽기 쉬운 이름. 내 규칙을 찾고 지우기 쉬움 |
| `-FromScope` | `NotInOrganization` | 외부 발신자만 |
| `-AttachmentExtensionMatchesWords` | `"iso","img","vhd","lnk"` | 그 확장자의 첨부 파일에 맞음 |
| `-SubjectContainsWords` | `"Remittance advice ref"` | **그리고** 제목에 이 문구가 있음(조건끼리는 AND로 묶임) |
| `-Quarantine` | `$true` | 조치: 메시지를 호스팅 격리 공간으로 보냄 |
| `-BlindCopyTo` | SOC 메일함 | 조치: 분석용으로 SOC에 숨은 사본 |
| `-Mode` | `Audit` | <strong>시험 운영</strong>: 규칙을 평가하고 기록은 하지만, 조치는 *하지 않음*. 검토 뒤 `Enforce`로 바꿈 |
| `-Comments` | 글 | 규칙이 왜 있고 언제 검토할지 |

같은 cmdlet의 다른 조치로 나머지 메뉴도 됩니다. `-PrependSubject "[SUSPICIOUS] "`(제목 앞 문구), `-SetHeaderName`/`-SetHeaderValue`(헤더 주입), `-SetSCL`(스팸 신뢰 수준 — 정크로 보냄), `-RedirectMessageTo`(다른 곳으로 돌리기), `-DeleteMessage $true`(삭제). 몇 시간 뒤 무엇이 맞았는지(메시지 추적·규칙 보고서) 확인하고, 맞은 게 모두 악성일 때만 `Set-TransportRule -Identity "IR-4790 quarantine lure attachments" -Mode Enforce`를 실행합니다.

### 이메일 대응 습관 { #smtp-response }

우리 팀이 메일을 막거나, 받은편지함에서 메시지를 빼내거나, 회사의 "피싱 신고" 버튼 뒤에 앉아 있다면, 몇 가지 습관이 믿음직한 서비스와 무서운 서비스를 가릅니다.

- <strong>할 수 있으면 전달 단계에서 막으세요.</strong> 게이트웨이에서 멈춘 메시지는 시작도 못 한 공격입니다.
- <strong>커지기만 하는 차단 목록을 계획하세요.</strong> 추가한 보낸 사람, 도메인, 패턴은 누가 지우지 않으면 영원히 남습니다. 항목마다 사건 번호와 만료·검토 날짜를 달고 정기적으로 정리하세요. 오래된 항목은 메일 흐름을 느리게 하고, 규칙 더미 속에 숨고, 가끔은 그 뒤에 주인이 바뀐 도메인을 막아 버립니다.
- <strong>사용자 신고에 답하세요.</strong> 신고자에게 그 메일이 무엇이었는지 알려 주세요("피싱으로 확인 — 메일함 37개에서 지웠습니다, 고맙습니다" 또는 "광고 메일입니다, *보낸 사람 차단*을 쓰세요"). 피드백이 사람을 가르치고, 신고자마다 정확도를 추적하면 누구를 믿을지 보입니다. 매달 가장 정확한 신고자에게 상을 주는 건 게임처럼 만드는 간단한 방법입니다.
- <strong>악성 메일과 대량 메일의 차이를 가르치세요.</strong> 사용자가 신고하는 것 중 상당수는 원치 않는 뉴스레터이고, 이게 SOC 대기열을 막습니다. 신고 버튼은 자기를 속이려는 메일용이고, 원치 않는 광고는 수신 거부나 *보낸 사람 차단*으로 처리하라고 가르치세요.
- <strong>지우기 전에 시험하세요.</strong> 전달된 메일 제거("검색 후 제거")는 강력하고 되돌릴 수 없습니다. 검색을 돌리고, 건수와 표본 몇 개를 보고, *그다음* 지우세요. "invoice"로 검색했는데 41,000건이 나왔다면 공격이 큰 게 아니라 검색이 틀린 겁니다.

## 프록시, IPS, 차세대 방화벽으로 막기 { #proxy-ngfw }

DNS를 넘어, 7계층까지 보는 장치들이 <strong>나가는</strong> 웹 트래픽을 가장 세밀하게 통제하게 해 줍니다. 프록시, 네트워크 IPS, 차세대 방화벽(NGFW)이 막을 수 있는 것:

| 계층 | 손잡이 |
| --- | --- |
| 3계층 | 도메인, 출발지 IP, 목적지 IP, <strong>ASN</strong>(네트워크 소유자 — 방탄 호스팅 업체 하나를 통째로 막기) |
| 4/5계층 | 포트 번호, <strong>TLS 인증서 정보</strong>(발급자, 주체, 자체 서명, 유효 기간), TLS 지문 |
| 7계층 | <strong>URL</strong>(정규 표현식 포함), 메서드, User-Agent, Referer, MIME 유형, 상태 코드, 내용, 프로토콜(HTTP(S), FTP, SSH) |
| 메타데이터 | <strong>분류</strong>("새로 등록됨", "동적 DNS", "악성 코드"), <strong>위험도</strong>, <strong>사용자 이름</strong> |

사람들이 잊는 건 메타데이터 줄입니다. 사용자를 인증하는 프록시라면 침해된 계정 하나의 웹 접근만 막거나, 위험이 높은 그룹에 더 엄격한 정책을 걸 수 있습니다. "새로 등록된 도메인" 분류 차단 하나로 새로 만든 피싱·악성 코드 기반 시설의 상당 부분이 무뎌집니다.

### 프록시 규칙을 한 줄씩 { #squid }

Squid 프록시 설정의 사건용 부분입니다. Squid는 이름 붙인 <strong>ACL</strong>(맞출 것들의 목록)로 규칙을 만들고, 그 조합을 허용하거나 거부하는 **http_access** 줄을 위에서 아래로 읽습니다. 처음 맞는 줄이 이깁니다.

```text
# IR-4790 containment rules - review 2026-12-16
acl ir4790_domains dstdomain .files-relay.example .invoices-portal.example
acl ir4790_urlpath urlpath_regex -i ^/dl/[a-f0-9]{16}/remit_[0-9]+\.(iso|img)$
acl ir4790_ua browser -i ^SyncHelper/[0-9.]+$
acl dyn_dns dstdomain .dyn-home.example

http_access deny ir4790_domains
http_access deny ir4790_urlpath
http_access deny ir4790_ua
http_access deny dyn_dns
# ... the organisation's normal allow rules follow here ...
```

- `acl ir4790_domains dstdomain .files-relay.example .invoices-portal.example` — `dstdomain`(목적지 도메인) 유형의 `ir4790_domains`라는 ACL입니다. <strong>앞의 점</strong>은 "이 도메인과 모든 하위 도메인"이라는 뜻입니다.
- `acl ir4790_urlpath urlpath_regex -i ^/dl/[a-f0-9]{16}/remit_[0-9]+\.(iso|img)$` — URL의 <strong>경로</strong>(호스트 이름 뒤 부분)를 대소문자 구분 없이(`-i`) 정규 표현식과 맞춥니다. `^/dl/`은 경로가 `/dl/`로 시작, `[a-f0-9]{16}`은 16자리 16진수 토큰, `/remit_[0-9]+`는 숫자가 붙은 미끼 파일 이름, `\.(iso|img)$`는 `.iso`나 `.img`로 끝남. 공격자가 침해한 정상 사이트로 옮겨 가더라도, **어느 호스트에서든** 이 다운로드 경로를 잡습니다.
- `acl ir4790_ua browser -i ^SyncHelper/[0-9.]+$` — `browser` ACL 유형은 <strong>User-Agent</strong> 헤더에 맞춥니다. 악성 코드에 박힌 User-Agent(예: `SyncHelper/2.1.4`)는 선물입니다. 진짜 브라우저는 이걸 보내지 않으니까요.
- `acl dyn_dns dstdomain .dyn-home.example` — 앞 페이지의 동적 DNS 상위 도메인을 프록시에서도 강제합니다.
- `http_access deny ...` — 줄마다 그 ACL에 맞는 요청을 거부합니다. 처음 맞는 게 이기므로 평소 허용 규칙보다 **앞에** 와야 합니다.

막힌 요청이 Squid 접근 로그에서 어떻게 보이는지:

```text
1796208124.512    0 10.20.30.41 TCP_DENIED/403 3921 GET http://cdn-a.files-relay.example/dl/9f2c41aa07be13d5/remit_448120.iso m.okafor HIER_NONE/- text/html
```

필드별로: `1796208124.512`는 유닉스 타임스탬프로 된 시각(2026-12-02 10:42:04 UTC), `0`은 걸린 밀리초, `10.20.30.41`은 클라이언트, `TCP_DENIED/403`은 Squid가 거부하고 HTTP 403을 돌려줬다는 뜻, `3921`은 돌려보낸 오류 페이지의 바이트 수, `GET`과 전체 URL, `m.okafor`는 인증된 사용자, `HIER_NONE/-`는 바깥 서버에 아무것도 연결하지 않았다는 뜻, `text/html`은 오류 페이지의 형식입니다. 이 한 줄이 다음에 봉쇄할 사용자와 호스트를 알려 줍니다.

(HTTPS에서는 프록시가 TLS를 <strong>복호화</strong>할 때만 경로와 User-Agent를 봅니다. 복호화하지 않으면 CONNECT 요청이나 TLS SNI의 호스트 이름만 봅니다. 암호화된 클라이언트 헬로에 대해서는 2026년 관점을 보세요.)

## 웹 애플리케이션 방화벽 { #waf }

<strong>웹 애플리케이션 방화벽(Web Application Firewall, WAF)</strong>은 분석가들이 가장 덜 아는 도구이고, 이 페이지의 다른 모든 것과 하는 일이 다릅니다. **우리 웹 애플리케이션**을 <strong>들어오는</strong> 공격(**T1190** — 공개된 애플리케이션 악용)에서 지킵니다. 사이트 전체를 두르는 성벽이라기보다, 웹 애플리케이션 하나에 맞춰 지은 맞춤 갑옷이라고 생각하세요.

보통 말하는 패킷 방화벽이 아닙니다. 애플리케이션이 하는 방식 그대로 HTTP를 해석합니다 — 매개변수, 쿠키, 헤더, JSON 본문. 그래서 폼 필드에 든 SQL 인젝션, URL에 든 경로 탐색, 들어 있으면 안 되는 데이터가 담긴 서버 응답을 알아볼 수 있습니다. WAF가 돌 수 있는 자리는:

- 사이트 앞의 <strong>클라우드 서비스</strong> — 깨끗한 트래픽만 넘겨줌
- 웹 서버 앞의 별도 <strong>장비나 리버스 프록시·부하 분산기</strong>
- 웹 서버 소프트웨어 안의 <strong>모듈</strong>

모듈 형태에는 특별한 장점이 있습니다. 들어올 때는 **TLS 복호화 뒤**, 나갈 때는 **암호화 전**의 트래픽을 보므로 요청과 응답을 모두 온전히 검사할 수 있습니다.

### WAF 규칙 두 개를 한 줄씩 { #modsecurity }

아래 규칙 언어는 오픈 소스 ModSecurity 형식이고, 다른 엔진(예: Coraza)도 이해합니다. 먼저 <strong>가상 패치(virtual patching)</strong>입니다. 주문 조회 페이지의 `id` 매개변수에 인젝션이 되는데, 개발자가 고치는 데 이틀이 걸리고, 공격자는 이미 찔러 보고 있습니다.

```text
SecRule REQUEST_FILENAME "@streq /track/order.php" \
    "id:1047901,phase:2,deny,status:403,log,auditlog,\
    msg:'IR-4802 virtual patch: non-numeric order id',\
    chain"
    SecRule ARGS:id "!@rx ^[0-9]{1,10}$"
```

- `SecRule REQUEST_FILENAME "@streq /track/order.php"` — <strong>요청 경로</strong>에 거는 규칙입니다. `@streq`는 "문자열이 같음". 이 페이지만 영향을 받습니다.
- `id:1047901` — 규칙마다 고유 ID가 필요합니다(여기서는 자체 범위). 로그에 나타나고, 나중에 규칙을 끄거나 조정할 때 씁니다.
- `phase:2` — <strong>요청 본문</strong>을 읽은 뒤에 실행하므로, 질의 문자열뿐 아니라 POST로 보낸 폼 매개변수도 볼 수 있습니다.
- `deny,status:403` — 요청을 막고 HTTP 403을 돌려줍니다.
- `log,auditlog` — 오류 로그와 상세 감사 로그에 남깁니다.
- `msg:'...'` — 로그에 찍힐 메시지, 사건 번호 포함.
- `chain` — **다음** 규칙도 맞을 때만 걸립니다(AND).
- `SecRule ARGS:id "!@rx ^[0-9]{1,10}$"` — `id` 매개변수를 봅니다. `@rx`는 정규 표현식, `!`는 뒤집기. 그러니까 "`id`가 1~10자리 숫자가 **아니면**". 진짜 주문 ID(`id=448120`)는 통과하고, `id=448120' OR '1'='1`은 막힙니다. 이건 <strong>허용 목록</strong> 방식, 가장 강한 형태의 가상 패치입니다. 모든 공격을 알아보려 애쓰는 대신, 예상한 모양만 들여보내는 거죠.

둘째는 데이터 도난을 잡는 <strong>허니토큰(honeytoken)</strong>입니다. 이메일 칸에 고유한 표식(`ht-7f3a9c21@saltbush.example`)을 넣은 가짜 고객 기록을 데이터베이스에 심어 둡니다. 진짜 페이지는 이걸 절대 보여 주지 않습니다. 이게 <strong>응답</strong>에 나타나면, 누군가 표를 통째로 빼내고 있는 겁니다.

```text
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains ht-7f3a9c21@saltbush.example" \
    "id:1047910,phase:4,deny,status:500,log,auditlog,\
    msg:'IR-4802 honeytoken in response - possible data exfiltration'"
```

- `SecResponseBodyAccess On` — WAF가 <strong>응답 본문</strong>을 담아 두고 검사하도록 허락합니다(성능 때문에 많은 환경에서 기본으로 꺼져 있습니다).
- `RESPONSE_BODY "@contains ..."` — 돌려보내는 페이지에서 표식을 찾습니다.
- `phase:4` — 응답 본문 단계. 서버가 페이지를 만들었지만 아직 나가지 않은 시점입니다.
- `deny,status:500` — 응답을 멈춥니다. 공격자는 데이터 대신 오류를 받고, 우리는 원인이 된 요청과 함께 경보를 받습니다.

공개 규칙 세트(예: OWASP Core Rule Set)가 기본적으로 넓은 보호를 주고, 이런 사건 규칙은 공격 중에 SOC가 써 넣는 겨냥된 추가분입니다.

## 호스트·파일 기반 봉쇄 { #host-file }

### 파일과 프로그램 막기 { #block-files }

파일이 열리거나 프로그램·스크립트가 실행되는 걸 막으려면, 팀이 가진 모든 도구와 각각의 차단 목록에 항목을 얼마나 빨리 넣을 수 있는지 알아야 합니다.

| 도구 | 무엇으로 막나 | 메모 |
| --- | --- | --- |
| **EDR** | 해시, 대개 인증서·게시자, 사용자 지정 지표, 행위 | 보통 가장 빠름. 지표 하나를 모든 에이전트에 밀어 넣음 |
| <strong>호스트 침입 방지(HIPS)</strong> | 행위, 프로세스·파일·레지스트리 동작 | 엔드포인트 제품군의 일부인 경우가 많음 |
| <strong>백신 사용자 지정 시그니처</strong> | 해시, 바이트 패턴 | EDR이 없는 곳에서 쓸모 있음 |
| <strong>애플리케이션 제어</strong>(Windows App Control for Business — 옛 이름 WDAC — AppLocker, 서드파티) | 게시자, 경로, 해시, 파일 이름 | 가장 강력. 기본 거부 목록이면 모르는 프로그램이 아예 안 돔 |
| <strong>익스플로잇 보호</strong>(EMET의 후계자) | 특정 프로그램 안의 익스플로잇 기법 | 파일이 아니라 *기법*을 막음 |

가장 중요한 점: <strong>해시만 믿지 마세요.</strong> 다형성(polymorphic) 악성 코드는 내려받을 때마다 바뀌므로, 우리가 분석한 사본의 해시는 다시는 안 나타날 수 있습니다. 변하지 않는 것으로 막으세요.

| 속성 | 예 | 다시 포장한 표본에도 살아남나 |
| --- | --- | --- |
| 해시(SHA-256) | `5f0c...e91a`(표본 하나) | 아니요 |
| 게시자 / 서명자 | 훔친 코드 서명 인증서의 주체 | 인증서가 폐기되거나 바뀔 때까지 |
| 경로 | `%APPDATA%\SyncHelper\*.exe` | 예, 악성 코드가 폴더를 바꿀 때까지 |
| 파일 이름 | `synchelper.exe` | 예, 이름을 바꿀 때까지 |
| 부모 프로세스 | `outlook.exe` → `mshta.exe` | 예 — 어떻게 실행되는지에 관한 것 |
| 명령줄 | `winword.exe`가 띄운 `powershell.exe -enc ...` | 예 — 어떻게 행동하는지에 관한 것 |

그 폴더에 대한 AppLocker <strong>거부</strong> 규칙이 내보낸 AppLocker 정책(XML)에서 어떻게 보이는지 보면, 경로 차단이 얼마나 단순한지 알 수 있습니다.

```xml
<RuleCollection Type="Exe" EnforcementMode="Enabled">
  <FilePathRule Id="3d1f6a0e-5b7c-4e52-9a1d-0c8e2f4b7a91" Name="IR-4790 deny SyncHelper folder"
                Description="Review 2026-12-16" UserOrGroupSid="S-1-1-0" Action="Deny">
    <Conditions>
      <FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*" />
    </Conditions>
  </FilePathRule>
  <!-- ... the existing allow rules for Windows and Program Files stay here ... -->
</RuleCollection>
```

- `RuleCollection Type="Exe" EnforcementMode="Enabled"` — 실행 파일(`.exe`, `.com`)용 묶음이고, 감사만 하는 것(`AuditOnly`)이 아니라 강제합니다.
- `FilePathRule ... Action="Deny"` — <strong>경로</strong>로 맞추는 규칙이고, 거부로 설정했습니다. `Id`는 아무 고유 GUID나, `Name`과 `Description`에는 사건 번호와 검토 날짜를 넣습니다.
- `UserOrGroupSid="S-1-1-0"` — <strong>Everyone</strong>(모든 사람)을 뜻하는 잘 알려진 SID입니다. 그래서 모든 사용자에게 적용됩니다.
- `FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*"` — **어느** 사용자 프로필이든 그 폴더 안의 모든 파일(`*`는 와일드카드, `%OSDRIVE%`는 시스템 드라이브를 뜻하는 AppLocker 변수).

이걸 호스트 하나하나 고치지 않고 기존 정책에 합칩니다(예: `Set-AppLockerPolicy -XmlPolicy .\ir4790.xml -Merge`, 또는 그룹 정책, Intune, EDR 콘솔). **[주의]** AppLocker에서는 규칙 묶음에 규칙이 *하나라도* 있으면, 명시적으로 **허용**하지 않은 건 모두 막힙니다. 이 거부 규칙 하나만 든 정책은 기계의 모든 프로그램을 멈춰 세웁니다. 거부 규칙은 이미 허용 규칙(최소한 Windows와 Program Files용 기본 규칙)이 있는 정책 안에 넣어야 합니다. AppLocker가 무엇이든 강제하려면 Application Identity 서비스도 돌고 있어야 합니다.

동작한다는 증거는 이벤트 로그에 있습니다. <strong>AppLocker 이벤트 8004</strong>는 "이 실행 파일이 **차단됨**"이라는 뜻입니다(이벤트 **8003**은 감사 모드의 같은 내용 — "차단됐을 것임"). App Control for Business에서는 그에 맞는 Code Integrity 이벤트가 **3077**(강제 모드에서 차단)과 **3076**(감사)입니다. 공격자에게 이 이벤트가 중요한 이유는 *자기* 도구가 막히고 있다는 걸 보여 주기 때문입니다. 관리자 권한을 가진 공격자라면 정책을 지우려 할 수 있고, 그래서 중앙 관리와 변조 방지가 중요합니다.

### 호스트에서 네트워크 트래픽 막기 { #host-network }

호스트 쪽 네트워크 차단 선택지:

- <strong>호스트 방화벽</strong> — 인바운드와 아웃바운드, 포트·프로토콜·IP·프로그램 기준([4계층 페이지](layer4-firewall.md)에서 깊이 다룸).
- <strong>EDR 네트워크 차단</strong> — 에이전트가 강제하는 사용자 지정 IP·URL·도메인 지표(Windows에서는 대개 Windows Defender Exploit Guard에서 온 내장 *네트워크 보호* 기능에 기댑니다), 그리고 EDR 콘솔과는 계속 통신하는 호스트의 완전한 <strong>네트워크 격리</strong>.
- **hosts 파일** — 운영체제가 DNS에 묻기 **전에** 확인하는 이름-주소 표입니다. 기계 한 대에 대한, 따로 설치할 것 없는 RPZ식 차단이죠.

```text
# C:\Windows\System32\drivers\etc\hosts   (Linux: /etc/hosts)
# IR-4790 - remove after case closure
0.0.0.0   update.cdn-sync.example
0.0.0.0   cdn-a.files-relay.example
```

  줄마다 이름을 `0.0.0.0`에 연결해서 연결이 바로 실패합니다. 한계: 와일드카드가 없고(이름마다 한 줄), DoH나 자체 해석기를 쓰는 프로그램은 무시하며, 관리자 권한으로 도는 악성 코드는 고칠 수 있습니다. 실제로 <strong>공격자가 직접 hosts 파일을 고쳐서</strong> 보안 사이트나 은행 사이트를 다른 곳으로 돌리기도 합니다. 그래서 많은 보안 제품이 hosts 파일 변경에 경보를 냅니다. 더 나은 도구가 없는 호스트를 위한 임시방편으로 여기세요.

- <strong>블랙홀 라우트</strong> — 호스트에서 IP 하나를 "널 라우트"로 보내는 것. Linux에서는:

```console
$ sudo ip route add blackhole 203.0.113.66/32
$ ip route get 203.0.113.66
blackhole 203.0.113.66 table main
```

  `ip route add blackhole`은 그 IP로 가는 건 모두 버리라고 커널에 말하고, `ip route get`은 커널이 어떤 경로를 쓸지 확인해 줍니다. Windows에는 진짜 블랙홀 경로 유형이 없으니, 거기서는 방화벽 규칙을 쓰세요.

## 모든 계층에 걸친 봉쇄 — 정리 { #summary }

진행 중인 침해를 마주하면, 킬 체인 전체에 걸쳐, 네트워크 안팎에서 <strong>단기</strong> 봉쇄와 <strong>장기</strong> 봉쇄를 고릅니다. 이 섹션의 도구 상자를 한곳에 모으면:

| 계층 | 도구 | 가장 잘하는 것 | 약점 |
| --- | --- | --- | --- |
| 물리 / 링크 | 뽑기, 스위치 포트 끄기, 격리 VLAN, ACL | "**지금** 찾아서 끊어" | 집에 간 노트북은 못 따라감. 네트워크 팀 권한 필요 |
| 네트워크 / 전송 | 방화벽, 라우터, 널 라우트 | 빠르고 중앙에서, 뒤의 모두를 위해 | IP와 포트는 바뀜. 트래픽 안을 못 봄 |
| DNS | RPZ, 보호 DNS | 규칙 하나로 모든 클라이언트. 연결 전에 막음 | 박힌 IP, DoH, 다른 해석기로 우회됨 |
| 애플리케이션 — 나가는 것 | 프록시, NGFW, 네트워크 IPS | URL, 분류, 사용자, 내용 | 온전히 보려면 TLS 검사 필요. 네트워크 밖 노트북 |
| 애플리케이션 — 들어오는 웹 | WAF | 인젝션, 가상 패치, 허니토큰 | 우리 HTTP 애플리케이션에만 |
| 애플리케이션 — 이메일 | SMTP 게이트웨이 / 클라우드 메일 규칙 | 전달 단계에서 모든 받은편지함의 미끼를 멈춤 | 업무에 꼭 필요 — 먼저 시험 |
| 호스트 | EDR, HIPS, 애플리케이션 제어, 호스트 방화벽, hosts 파일, 백신, 익스플로잇 보호 | 어디든 장치를 따라감. 가장 정밀 | 관리자 권한 공격자가 되돌릴 수 있음. 에이전트 필요 |

고르는 법: <strong>자산</strong>을 자세히 보세요. 네트워크를 드나드는가(노트북)? 그렇다면 호스트 기반 통제가 꼭 들어가야 합니다. 그 밖에 무엇과 통신할 수 있는가? 그렇다면 측면 이동 경로를 네트워크에서 끊어야 합니다. 얼마나 급한가? 위험이 낮은 사건이라면 DNS나 프록시에서 도메인 하나 막는 걸로 충분할 수 있고, 랜섬웨어를 퍼뜨리는 호스트라면 "지금 끊어" 사건입니다. 방법마다 강점, 약점, 위험, 쓰기 쉬움을 알아야 매번 알맞은 대응을 고를 수 있습니다.

## 예제 사건 — 피싱 물결 하나, 계층 셋 { #worked-example }

<strong>상황.</strong> 화요일 10:15 UTC. Saltbush 사용자들이 "Remittance advice ref ######"라는 제목에 `.iso` 첨부 파일이 달린 메일을 신고합니다. 사용자 한 명, `FIN-LT-0442`의 `m.okafor`가 열어 봤습니다. EDR을 보면 `synchelper.exe`가 `%APPDATA%\SyncHelper\`에서 돌면서 User-Agent `SyncHelper/2.1.4`로 `cdn-a.files-relay.example`에 연결하고 있습니다.

<strong>범위 확인(10:15–10:30).</strong> 메일 추적: 지난 3시간 동안 서로 다른 발신자 61명에게서 온 메시지 212건, 모두 `remit_<번호>.iso`라는 `.iso` 첨부 파일과 "Remittance advice ref"로 시작하는 제목. 3명이 열었고, EDR로 확인한 실행은 `FIN-LT-0442` 한 대뿐. 진짜 공급업체 `partner-co.example`이 같은 문구로 진짜 송금 통지 메일을 보낸다는 게 `WARN` 시험 운영에서 드러났습니다 — 하지만 `.iso` 첨부 파일은 절대 안 붙입니다.

<strong>계획:</strong>

| 시각(UTC) | 계층 | 조치 | 이유 |
| --- | --- | --- | --- |
| 10:31 | 호스트 | `FIN-LT-0442` EDR 격리. 해시 **그리고** `%APPDATA%\SyncHelper\*` 경로 규칙을 EDR 지표로 | 알려진 피해자 봉쇄. 경로 규칙은 다시 포장한 표본에도 살아남음 |
| 10:35 | 이메일 | 전송 규칙(감사 → 확인 → 10:50 강제): 외부 + 제목 문구 + `.iso/.img/.vhd/.lnk` → 격리 + SOC 복사 | 공급업체의 진짜 메일은 살릴 만큼 좁게 |
| 10:40 | 이메일 | 전달된 메일 검색: 212건, 표본 20건 모두 악성 → 복구 가능한 폴더로 제거 | 다음 클릭 전에 모든 받은편지함에서 미끼 치우기 |
| 10:42 | 웹 | `.files-relay.example`, 다운로드 경로 정규식, `SyncHelper/` User-Agent에 프록시 거부 | 새 호스트를 포함해 모두에게서 2단계 차단 |
| 10:43 | DNS | C2와 다운로드 이름에 RPZ QNAME 규칙 | 프록시를 우회하는 클라이언트 대비 |
| 10:45 | 사용자 | 신고자 모두에게 답장: "피싱으로 확인, 지웠습니다 — 고맙습니다" | 신고 버튼을 쓸모 있게 유지하는 피드백 |

<strong>결과.</strong> 11:00까지 어느 받은편지함에도 미끼가 남지 않았고, 감염된 노트북 한 대는 격리됐고, 나중에 사본을 열려던 시도 두 번(그 메일을 캐시해 둔 모바일 메일 앱 동기화에서 온 것)은 프록시에서 실패했고, 프록시가 그때마다 사용자와 호스트를 기록했습니다. 공급업체의 진짜 메일은 계속 들어왔습니다. 규칙을 켜기 전에 시험 운영이 겹치는 부분을 드러내 줬으니까요.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    이메일의 손잡이와 조치 메뉴, 전달 단계에서 막기, 지우기 전에 시험하기, 사용자 신고에 답하기, 프록시·NGFW의 3~7계층과 메타데이터 손잡이, 들어오는 HTTP에 대한 WAF의 역할(가상 패치, 허니토큰), 해시에 기대지 않기, 자산에 따라 모든 계층에 걸쳐 봉쇄 고르기 — 모두 정확히 맞습니다. 보여 준 Postfix, 전송 규칙, Squid, ModSecurity 방식 문법도 그대로 동작합니다.

!!! info "[변경됨] 바뀐 점"
    - <strong>이메일 보안은 대부분 클라우드와 API 기반이 됐습니다.</strong> 많은 조직이 클라우드 메일 업체 자체 보호에 통합형 클라우드 이메일 보안 제품을 더해 씁니다. 보낸 사람, 도메인, URL, 파일 해시에 대한 테넌트 허용·차단 목록이 내장돼 있고, 나중에 악성으로 밝혀진 메시지를 <strong>전달 후 자동으로 제거</strong>합니다. Microsoft 365에서는 Outlook의 내장 <strong>신고(Report)</strong> 버튼이 예전의 별도 신고 추가 기능을 대신하고, 사용자 신고 분류와 신고자에게 자동 피드백 보내기가 이제 기본 기능입니다.
    - <strong>AI의 도움을 받은 피싱</strong>은 미끼를 더 자연스럽고 다양하게 만듭니다. 정확한 문구에 거는 내용 규칙은 더 빨리 낡으므로, 파일 형식, 링크 목적지, 발신자 인증, 행위가 더 중요해졌습니다.
    - 지원하는 서버에 대해 주요 브라우저에서 켜진 <strong>암호화된 클라이언트 헬로(ECH)</strong>는 TLS를 복호화하지 않는 네트워크 장치에서 진짜 호스트 이름을 숨깁니다. TLS를 종단하는 프록시, 엔드포인트 기반 웹 필터링, DNS 계층 차단이 그 빈틈을 메웁니다.
    - <strong>ModSecurity</strong>는 상용 지원을 잃었습니다(Trustwave가 2024년 7월에 지원을 끝내고 프로젝트를 OWASP에 넘겼고, F5도 2024년에 NGINX ModSecurity 모듈을 끝냈습니다). 규칙 언어는 OWASP ModSecurity와 <strong>Coraza</strong> 같은 다른 엔진에서 이어지고, <strong>OWASP Core Rule Set</strong>은 2024년에 버전 4가 나왔습니다. 클라우드·CDN WAF를 쓰는 팀도 많아졌습니다.
    - <strong>Windows Defender Application Control</strong>은 이제 <strong>App Control for Business</strong>라고 부릅니다. **EMET**은 2018년에 지원이 끝났고, Windows 내장 <strong>익스플로잇 보호</strong>가 대신합니다. EDR "사용자 지정 지표"(파일, 인증서, IP, URL, 도메인)가 호스트 차단을 밀어 넣는 일상적인 방법입니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - <strong>시험 운영 없이 메일을 지우거나 막지 마세요.</strong> 먼저 감사·`WARN` 모드나 검색을 쓰고, 표본을 읽고, 건수를 확인하세요. 전달 후 제거는 메일함당·조치당 한도가 있는 경우가 많으니, 큰 제거 한 번에 기대기 전에 현재 한도를 확인하세요.
    - <strong>제목만으로 막지 마세요.</strong> 미끼 문구는 진짜 업무 메일과 겹칩니다. 첨부 파일 형식, 보낸 사람, 링크와 묶으세요.
    - **`REJECT`는 공격자에게 알려 줍니다.** 추적 중인 진행형 캠페인이라면 격리나 SOC로 돌리기가 더 현명할 수 있습니다.
    - <strong>다형성 악성 코드에 해시 차단을 믿지 마세요.</strong> 경로, 게시자, 부모 프로세스, 명령줄 규칙을 더하세요.
    - **hosts 파일 항목은 통제가 아니라 임시방편입니다.** 그리고 예상 못 한 hosts 파일 변경은 그 자체로 침해의 신호입니다(공격자가 트래픽을 돌리려고 씁니다).
    - <strong>취약한 애플리케이션 앞의 WAF는 수정이 아닙니다.</strong> 가상 패치는 시간을 벌어 줄 뿐입니다. 코드는 여전히 고쳐야 하고, 고친 뒤에는 규칙을 지워야 합니다.
    - <strong>모든 차단에는 주인과 만료가 필요합니다.</strong> 이메일 차단 목록, 프록시 ACL, WAF 규칙, EDR 지표는 누가 정리하지 않으면 끝없이 커집니다.

## 확인 문제 { #quiz }

### 문제 1

피싱 물결이 서로 다른 발신 주소 90개와 발신 IP 70개에서 메일함 180개를 덮쳤습니다. 모든 메시지에 `https://<무작위>.files-relay.example/dl/<16자리 16진수>/remit_<번호>.img`로 가는 링크가 있습니다. 이메일과 프록시에서 무엇으로 막겠고, 이메일 규칙의 조치는 무엇을 고르겠으며, 켜기 전에 무엇을 하겠나요?

??? success "정답과 해설"
    네트워크 지표(IP, 발신자)는 여기서 쓸모가 없습니다. 반복되지 않으니까요. <strong>내용</strong>으로 막습니다. 이메일에서는 본문에 `files-relay.example`로 가는 링크가 있는 메시지에 거는 규칙(게이트웨이가 지원하면 `/dl/.../remit_...img` 패턴까지). 좋은 조치는 <strong>격리와 SOC 복사</strong>입니다. 링크에 대해서는 확신이 높지만, 격리는 되돌릴 수 있고 복사본은 표본과 건수를 줍니다. 시험에서 맞은 게 모두 악성으로 나오면 전달 단계 삭제도 정당화됩니다. <strong>프록시</strong>에서는 앞에 점을 붙인 와일드카드로 도메인(`.files-relay.example`)을 거부하고, `^/dl/[a-f0-9]{16}/remit_[0-9]+\.img$` 같은 URL 경로 정규식을 더합니다. 공격자가 파일을 다른 호스트로 옮겨도 계속 통합니다. 켜기 전에: 이메일 규칙을 <strong>감사·WARN 모드</strong>로 돌리거나 지난 메일을 검색해서 건수와 표본으로 오탐을 확인하고, 프록시 로그에서 그 도메인의 정상 사용이 있는지 과거 기록을 확인합니다. 그다음 전달된 사본을 찾아서 제거하고(역시 먼저 검색, 그다음 제거), 신고자에게 답하고, 누른 사람을 봉쇄합니다.

### 문제 2

이 규칙이 하는 일을 한 줄씩 설명하고, 왜 가상 패치라고 부르는지 말해 보세요. 그리고 이 규칙이 고치지 *못하는* 것 하나를 말해 보세요.

```text
SecRule REQUEST_FILENAME "@streq /account/statement.php" \
    "id:1049002,phase:2,deny,status:403,log,msg:'IR-4850 virtual patch',chain"
    SecRule ARGS:month "!@rx ^(0[1-9]|1[0-2])$"
```

??? success "정답과 해설"
    첫 줄은 경로가 `/account/statement.php`인 요청에만 적용됩니다(`@streq` = 문자열이 같음). `id:1049002`는 규칙의 고유 ID, `phase:2`는 요청 본문을 읽은 뒤 실행하므로 POST 매개변수도 포함, `deny,status:403`은 HTTP 403으로 막기, `log`는 기록, `msg`는 사건 번호 꼬리표, `chain`은 다음 조건도 맞아야 한다는 뜻입니다. 둘째 줄은 `month` 매개변수를 `^(0[1-9]|1[0-2])$` — 정확히 `01`부터 `12`까지 — 와 맞춰 보고, `!`로 뒤집으므로, 올바른 두 자리 월 **말고는** 모두 막힙니다. 애플리케이션 코드를 바꾸지 않고 애플리케이션 앞의 WAF에서 구멍을 막기 때문에 <strong>가상 패치</strong>입니다. 예상한 입력 모양만 들여보내는 허용 목록이죠. 취약한 **코드 자체**는 고치지 못합니다(같은 결함이 다른 페이지나 매개변수에 있을 수도, WAF를 우회하는 경로로 닿을 수도 있습니다). 그리고 공격자가 이미 해 놓은 일에는 아무 효과가 없습니다. 그래서 개발자는 여전히 패치해야 하고, SOC는 이전에 성공한 시도가 없었는지 로그를 거슬러 봐야 합니다.

### 문제 3

노트북 한 대의 악성 코드 표본이 내려받을 때마다 다시 포장되고, `%APPDATA%\SyncHelper\`에서 실행되며, `mshta.exe`가 띄웁니다. 그 노트북은 매일 밤 집에 갑니다. 어떤 호스트 기반 차단을 고르겠고, 그게 동작한다는 걸 보여 주는 Windows 이벤트는 무엇이며, 그래도 더할 네트워크 수준 통제는 무엇인가요?

??? success "정답과 해설"
    해시 차단만으로는 안 됩니다. 내려받을 때마다 해시가 바뀌니까요. 지금 당장 알려진 피해자는 <strong>EDR 격리</strong>, 그다음 변하지 않는 것으로 막습니다. `%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*` 아래 실행 파일을 거부하는 <strong>애플리케이션 제어 경로 규칙</strong>(AppLocker나 App Control for Business, 중앙에서 배포 — AppLocker라면 허용 규칙이 이미 있는 정책에 넣어야 함), 그리고 <strong>부모 프로세스</strong>(`mshta.exe`가 사용자 프로필의 실행 파일을 띄우는 것)에 거는 EDR 규칙이나 공격 표면 축소 같은 통제. 호스트 기반 통제는 노트북을 따라 집까지 갑니다. 네트워크 차단은 못 하는 일이죠. 증거는 AppLocker라면 <strong>8004</strong>("차단됨". 먼저 감사 모드로 돌렸다면 **8003**), App Control이라면 Code Integrity <strong>3077</strong>(감사 모드면 3076), 그리고 EDR 경보입니다. 네트워크 수준에서는 여전히 C2와 다운로드 도메인에 <strong>DNS(RPZ)와 프록시 차단</strong>을, 박힌 IP에는 <strong>방화벽</strong> 차단을 더합니다. 그래야 다른 모든 기계가 보호되고, 새 시도가 범위 확인 단서로 로그에 나타납니다. hosts 파일 항목은 더 나은 게 없을 때의 임시방편일 뿐입니다.

## 관련 레퍼런스 { #related }

- [애플리케이션 프로토콜 차단과 DNS 방화벽](dns-rpz.md) — 손잡이 지도와 응답 정책 영역
- [4계층과 호스트 방화벽 봉쇄](layer4-firewall.md) — 호스트 방화벽 규칙과 기본 아웃바운드 거부
- [봉쇄와 조치할 수 있는 신뢰](containment-trust.md) — 차단 겹쳐 쌓기와 그걸 쓸 신뢰 얻기
- [SMTP 전달](../email/delivery-smtp.md)과 [이메일 헤더](../email/email-headers.md) — 이메일 규칙 뒤에 있는 프로토콜
- [악성 HTTP와 평판](../http-analysis/evil-http-and-reputation.md)과 [TLS 지문과 TLS 1.3](../http-analysis/tls-fingerprints-tls13.md) — 프록시와 NGFW가 보는 것
- [애플리케이션 제어, FIM, 지속성](../endpoint-defense/appcontrol-fim-persistence.md) — AppLocker와 App Control 자세히
- [PAW, EDR, DLP, UEBA](../endpoint-defense/paw-edr-dlp-ueba.md) — EDR 격리와 지표
- [피싱 전달](../../../adversary/phishing-delivery.md) — 이 페이지 예제의 미끼가 어떻게 만들어지는가
