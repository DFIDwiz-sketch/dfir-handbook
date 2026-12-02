---
title: "애플리케이션 프로토콜 차단과 DNS 방화벽 — DNS·SMTP·HTTP에서 막을 수 있는 것, 나쁜 도메인·나쁜 IP·나쁜 네임서버를 막는 응답 정책 영역(RPZ), 동적 DNS"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - dns
---

# 애플리케이션 프로토콜 차단과 DNS 방화벽 — DNS·SMTP·HTTP에서 막을 수 있는 것, 나쁜 도메인·나쁜 IP·나쁜 네임서버를 막는 응답 정책 영역(RPZ), 동적 DNS { #dns-rpz }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지들은 주소(3계층)와 포트(4계층)로 막았습니다. 이 페이지는 <strong>애플리케이션 계층</strong>으로 올라가서, 프로토콜의 *내용*으로 막습니다. DNS 질의에 들어 있는 이름, 이메일의 보낸 사람, 웹 요청의 URL이나 인증서 같은 것들이죠. 먼저 프로토콜마다 쓸 수 있는 <strong>손잡이 지도</strong>부터 봅니다. DNS(질의, 응답, 네임서버), SMTP(보내는 IP와 도메인, From 주소, 제목, 첨부 파일 이름·해시·확장자), HTTP(S)(도메인과 IP, 포트, 프로토콜, TLS 정보와 인증서, 연결 지문, User-Agent, MIME 유형, Referer, 평판과 분류)입니다. 그리고 <strong>도메인 생성 알고리즘</strong>과 <strong>패스트 플럭스</strong> 같은 공격자 요령 때문에 어떤 손잡이는 왜 쉽게 빠져나가는지 설명합니다. 이어서 이 페이지의 주인공인 <strong>응답 정책 영역(Response Policy Zone, RPZ)</strong>, 흔히 "DNS 방화벽"이라 부르는 것을 다룹니다. 우리가 나쁘다고 정한 것에 대해 우리 해석기(resolver)가 일부러 다른 답을 주게 만드는 방법이죠. RPZ가 다루는 세 가지 상황(<strong>알려진 나쁜 도메인</strong>, 응답에 든 <strong>알려진 나쁜 IP</strong>, <strong>알려진 나쁜 네임서버</strong>), 할 수 있는 조치(NXDOMAIN, 빈 응답, 버리기, 싱크홀로 돌리기, 그냥 통과), 한 줄씩 설명한 BIND 정책 영역 파일과 설정, 낯설게 생긴 거꾸로 쓴 IP 표기, `dig`로 테스트하는 법과 전후 출력, 필드별로 읽는 RPZ 로그, Unbound와 Windows DNS에서 같은 일 하기, 그리고 클라이언트 쪽 로그(Sysmon 이벤트 22)에 보이는 것까지 다룹니다. 그다음 <strong>동적 DNS</strong> 호스트 이름입니다. 공격자가 왜 좋아하는지, 왜 업무에는 거의 필요 없는지, 그래서 어떻게 통째로 막거나 경고를 띄우는지 봅니다. 예제 사건에서는 호스팅 IP 세 개, 추가 스테이징 도메인, 도메인 생성 알고리즘을 가진 로더에 세 가지 트리거를 겹쳐 씁니다. 2026년 관점에서는 보호 DNS(Protective DNS) 서비스(정부 서비스 포함), 우회로가 되는 암호화 DNS와 암호화된 클라이언트 헬로(ECH), 클라우드·EDR의 DNS 필터링, 그리고 RPZ 차단이 조용히 실패하거나 멀쩡한 사이트를 깨뜨리는 함정들을 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Saltbush Freight), 호스트 이름, 사용자 이름, 사건 번호, 도메인(모두 `.example`), IP, 건수와 모든 시각은 설명용 가상 값(문서용·사설 IP)입니다. DNS 서버 예시는 따로 말하지 않으면 BIND 9 문법입니다. 공개 도구, 표준, 서비스, 보고서 이름은 무엇을 하는지 설명하려고 쓴 것입니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. <strong>애플리케이션 계층 차단</strong>은 주소와 포트만이 아니라 프로토콜의 *내용*을 보고 막습니다. 프로토콜마다 손잡이가 따로 있습니다. DNS(질의 이름, 응답, 네임서버), SMTP(보내는 IP와 도메인, From, 제목, 첨부 파일), HTTP(S)(도메인, URL, TLS 정보, 인증서, 지문, User-Agent, MIME 유형, Referer, 분류).
2. 어떤 손잡이는 <strong>잘 빠져나갑니다</strong>. <strong>도메인 생성 알고리즘</strong>(DGA, **T1568.002**)은 이름 차단을 몇 시간 만에 쓸모없게 만들고, <strong>패스트 플럭스</strong>(**T1568.001**)는 IP 차단을 몇 분 만에 쓸모없게 만듭니다. 공격자가 바꾸기 가장 비싼 손잡이를 고르고, 하나 이상을 겹쳐 쓰세요.
3. <strong>응답 정책 영역(RPZ)</strong>, 곧 "DNS 방화벽"은 목록에 올린 이름·IP·네임서버에 대해 *우리* 해석기가 일부러 다른 답을 주게 합니다. 클라이언트에게 의도적으로 "거짓말"을 해서, 연결이 아예 시작되지 않거나 안전한 곳으로 가게 만드는 거죠.
4. <strong>도메인 트리거</strong>(QNAME)는 알려진 나쁜 이름을 **어떤 IP를 쓰든** 막습니다. 호스팅 주소 세 개를 쫓아다니는 대신 규칙 하나면 됩니다. 설정만 맞추면 공격자의 네임서버와 한 번도 대화하지 않고 답할 수 있습니다.
5. <strong>IP 트리거</strong>(응답 IP)는 응답에 알려진 나쁜 IP가 **들어 있는 모든 이름**을 막습니다. 아직 찾지 못한 이름까지요. 다만 진짜 답을 먼저 봐야 하므로 DNS 조회 자체는 일어나고, 공유 호스팅이나 CDN에서는 죄 없는 사이트까지 막을 수 있습니다.
6. <strong>네임서버 트리거</strong>(NSDNAME/NSIP)는 알려진 나쁜 네임서버가 **답해 주는 모든 이름**을 막습니다. 전부 공격자 자신의 DNS 서버 뒤에 있는 DGA 도메인에 대한 가장 강한 답입니다.
7. 조치는 일부러 골라야 합니다. **NXDOMAIN**(이름이 "없음"), **NODATA**, **버리기**, `0.0.0.0` 같은 고정 주소, 또는 누가 시도했는지 기록하는 내부 <strong>싱크홀</strong>로 돌리기. 그리고 바꿔 쓴 답은 항상 기록하세요. 적용 전과 후에 `dig`로 테스트하세요.
8. <strong>동적 DNS</strong> 호스트 이름은 공짜이고, 익명이고, 몇 초 만에 바뀝니다. 집 공유기에 좋고, 명령·제어(C2)에도 좋습니다. 업무가 여기에 기대는 경우는 거의 없으므로, 상위 도메인을 와일드카드로 막거나(또는 프록시에서 "경고 후 계속" 페이지를 띄우거나) 하면 싸게 넓은 보호를 얻습니다.

## SOC에서 왜 중요한가 { #why }

DNS는 거의 모든 악성 코드가 맨 먼저 밟는 단계입니다. 본거지에 연락하려면 먼저 이름을 주소로 바꿔야 하고, 대부분의 조직에서 그 일을 **우리** 해석기에 부탁합니다. 그래서 해석기는 한 번 바꾸면 그걸 쓰는 모든 장치 — 업무용 PC, 서버, 프린터, 아무도 에이전트를 못 까는 실험실 장비까지 — 를 지켜 주는 몇 안 되는 자리입니다. 게다가 연결의 맨 처음, 공격자 서버에 단 한 바이트도 닿기 전에 작동합니다. IP 방화벽 규칙이 문을 잠그는 거라면, RPZ 규칙은 전화번호부가 애초에 그 번호를 안 알려 주는 것과 같습니다.

생각보다 자주 이게 *딱 맞는 수준*의 차단이기도 합니다. 공격자는 IP를 싸게, 끊임없이 바꿉니다. 하지만 등록하고, 묵혀 두고, 악성 코드에 박아 넣은 도메인은 버리기가 더 비쌉니다. 이름을 막으면 — 더 나아가 공격자의 네임서버 뒤에 있는 걸 전부 막으면 — 공격자가 느끼는 "고통"의 단계가 올라갑니다. 그리고 해석기가 바꿔 쓴 답을 하나하나 기록하므로, 차단이 곧 탐지기가 됩니다. 나중에 막힌 이름을 시도하는 장치는 모두 로그에 범위 확인용 단서로 나타납니다.

## 애플리케이션 프로토콜로 막기 { #app-protocol }

3·4계층 차단은 넣기 쉽습니다. 어떤 방화벽이든 할 수 있죠. 하지만 무딥니다. IP나 포트는 좋은 트래픽과 나쁜 트래픽이 함께 쓰니까요. 계층을 올라갈수록 손잡이가 날카로워지지만, 그걸 쓰려면 그 프로토콜을 *이해하는* 장치가 필요합니다. 비유하면, 어느 동네에서 오는 우편물을 전부 거절하는 것(3계층)과, 우편실에서 봉투를 열어 특정 회사 로고가 찍힌 편지만 거절하는 것(애플리케이션 계층)의 차이입니다.

SOC가 가장 자주 막는 세 프로토콜에서 알아 둘 손잡이 지도입니다. 하나하나에 대해 *헌팅할 때* 했던 질문을 똑같이 던져 보세요. "나는 어느 필드로 이 악성 활동을 찾았지?" — 대개 그 필드로 막을 수도 있습니다.

| 프로토콜 | 손잡이 | 그걸로 막을 수 있는 대표 장치 | 공격자에게 얼마나 잘 빠져나가나 |
| --- | --- | --- | --- |
| DNS | <strong>질의 이름</strong>(물어본 도메인) | RPZ를 쓰는 해석기, 보호 DNS 서비스, DNS를 이해하는 방화벽 | 중간 — 새 이름은 싸지만 하나하나 등록하고 악성 코드에 넣어야 함 |
| DNS | <strong>응답</strong>(답에 든 IP) | RPZ IP 트리거를 쓰는 해석기 | 공격자가 IP 옮기기는 쉬움. 패스트 플럭스는 분 단위로 바꿈 |
| DNS | <strong>네임서버</strong>(그 이름의 권한 있는 서버) | RPZ NSDNAME/NSIP 트리거를 쓰는 해석기 | 더 어려움 — 공격자는 자기 DNS 서버를 여러 도메인에 재사용하는 경우가 많음 |
| SMTP | <strong>보내는 IP / 보내는 도메인</strong> | 메일 게이트웨이, 클라우드 메일 필터링 | 쉬움 — 봇넷은 IP 수천 개에서 보냄 |
| SMTP | <strong>From 주소</strong>, <strong>제목</strong> | 메일 게이트웨이 전송 규칙 | 쉬움~중간 — 물결마다 쉽게 바꿈 |
| SMTP | <strong>첨부 파일 이름, 해시, 확장자</strong> | 메일 게이트웨이, 첨부 파일 필터링 | 해시는 아주 쉽게 바뀜. 확장자와 파일 형식은 훨씬 끈질김 |
| HTTP(S) | <strong>도메인 / IP</strong>, <strong>포트</strong>, <strong>프로토콜</strong> | 프록시, NGFW, IPS | DNS, 3·4계층과 같음 |
| HTTP(S) | <strong>TLS 정보와 인증서</strong>(SNI, 발급자, 자체 서명, 유효 기간) | NGFW, 프록시, IPS | 중간 — 인증서는 싸지만 재사용하는 경우가 많음 |
| HTTP(S) | <strong>연결 지문</strong>(JA3/JA4 같은 TLS 클라이언트 지문) | NGFW, IPS, 일부 프록시 | 어려움 — 기반 시설이 아니라 악성 코드의 코드에 묶여 있음 |
| HTTP(S) | <strong>User-Agent, MIME 유형, Referer</strong>, URL 패턴 | 프록시, NGFW, WAF | 경우에 따라 — 코드에 박힌 이상한 User-Agent는 선물 |
| HTTP(S) | <strong>평판 / 분류</strong>("새로 등록됨", "동적 DNS", "악성 코드") | 프록시, NGFW, 보호 DNS | 공격자는 "새 도메인" 기간을 기다리거나 묵은 도메인을 사야 함 |

이메일과 웹 차단은 다음 페이지에서 따로 다루고, 이 페이지는 DNS를 깊이 팝니다.

### 어떤 DNS 손잡이는 왜 손가락 사이로 빠져나가나 { #slippery }

"그냥 도메인을 막자"나 "그냥 IP를 막자"로 끝나지 않는 이유를 공격자 요령 두 가지가 설명해 줍니다.

<strong>도메인 생성 알고리즘</strong>(Domain Generation Algorithm, DGA, ATT&CK **T1568.002**)은 악성 코드 안에 든 코드로, 양쪽이 다 아는 값 — 보통 오늘 날짜와 비밀 시드 — 으로 도메인 이름 목록을 계산해 냅니다. 악성 코드는 매일 새로 계산한 이름을 예를 들어 500개씩 시도하고, 공격자는 그중 한두 개만 등록하면 됩니다. 어제 이름을 막은 건 오늘 아무 소용이 없죠. 감염된 호스트의 하루 질의가 어떻게 보일지 가상으로 만들어 보면:

```text
qkzv7m2hxa.example       NXDOMAIN
r0bt9pwe1l.example       NXDOMAIN
hy3nqd8fzu.example       NXDOMAIN
...
w8c2kd0mrq.example       NOERROR  198.51.100.77   <- the one the attacker registered today
```

거의 다 NXDOMAIN(없는 이름)이고, 공격자가 오늘 등록한 딱 하나만 진짜 IP를 돌려줍니다.

<strong>패스트 플럭스</strong>(Fast Flux, ATT&CK **T1568.001**)는 그 거울상입니다. *이름*은 그대로인데 뒤의 IP가 몇 분마다 바뀌면서, 침해된 기계 수많은 대를 돌아가며 씁니다. 답의 TTL을 아주 짧게 해서 클라이언트가 계속 다시 묻게 만들죠. IP 차단은 다음 교대 때까지만 갑니다.

그럼 둘 다에서 살아남는 손잡이는 뭘까요? 두 요령 모두 여전히 **DNS 답을 내줄 곳**이 필요합니다. 공격자가 등록한 DGA 이름은 보통 공격자가 통제하는 네임서버에 위임되고, 패스트 플럭스 이름도 돌아가는 IP를 나눠 줄 네임서버가 필요합니다. 그래서 <strong>네임서버</strong> 손잡이(그리고 실무에서는 이름·IP·네임서버 차단을 *겹쳐 쓰는 것*)가 중요합니다. 아래에서 보겠습니다.

## 응답 정책 영역 — DNS 방화벽 { #rpz }

<strong>응답 정책 영역</strong>은 재귀 해석기에 올리는 특별한 DNS 영역(zone)인데, 안에 **보통 레코드 대신 규칙**이 들어 있습니다. 해석기가 클라이언트를 위해 뭔가를 조회하기 전(또는 후)에, 질문이나 답이 정책 영역의 규칙에 맞는지 확인합니다. 맞으면 해석기가 **답을 바꿔 씁니다.** 일부러 사실과 다른 말을 클라이언트에게 하고, 그렇게 했다고 기록하죠.

비유하면, 해석기는 회사 교환원입니다. 평소에는 직원이 번호를 물으면 찾아서 읽어 줍니다. RPZ는 교환원 책상에 붙은 메모지입니다. "누가 *이* 회사를 찾으면 그런 번호는 없다고 해" 또는 "…대신 보안팀으로 연결해." 직원의 전화기는 나쁜 번호를 한 번도 누르지 않습니다.

기술적 실체는 이렇습니다.

- 형식은 공개된 약속(원래 ISC가 만들었고 인터넷 초안으로 문서화됨)이고, 주요 오픈 소스 해석기 — BIND, Unbound, PowerDNS Recursor, Knot Resolver — 와 여러 상용 "DNS 방화벽"·보호 DNS 제품이 지원합니다.
- 규칙이 영역 안의 DNS 레코드로 쓰이므로, 다른 영역처럼 서버에서 서버로 <strong>전송(zone transfer)</strong>할 수 있습니다. 상용 위협 피드가 RPZ 데이터를 보내는 방식이 이겁니다. 우리 해석기가 그들 정책 영역의 보조(secondary) 서버가 되고, 갱신이 자동으로 들어옵니다.
- 해석기는 클라이언트가 실제로 쓰는 그 해석기여야 합니다. 그림과 예제에서 "DNS 서버"는 **우리 내부 해석기**이지 공격자의 네임서버가 아니라는 점에 주의하세요. 공격자 서버가 뭐라고 하는지는 바꿀 수 없고, *우리* 서버가 우리 클라이언트에게 뭐라고 하는지만 바꿀 수 있습니다.

RPZ가 만들어진 상황은 셋이고, 저마다 트리거(trigger, 규칙이 걸리는 조건) 종류가 있습니다.

| 상황 | RPZ 트리거 | 무엇에 맞추나 | 진짜 답을 먼저 봐야 하나 |
| --- | --- | --- | --- |
| <strong>나쁜 도메인</strong>을 안다 | **QNAME** | 질문에 든 이름 | 아니요(기다리지 않게 설정하면 — 아래 참고) |
| <strong>나쁜 IP</strong>는 아는데 그걸 쓰는 이름을 다 모른다 | **응답 IP**(`rpz-ip`) | 답의 A/AAAA 레코드에 든 IP | 예 — IP를 보려면 조회해야 함 |
| 여러 도메인 뒤에 있는 <strong>나쁜 네임서버</strong>를 안다 | **NSDNAME** / **NSIP**(`rpz-nsdname`, `rpz-nsip`) | 권한 있는 네임서버의 이름이나 IP | 예 — 위임 정보를 찾아야 함 |

(특정 클라이언트에만 규칙을 거는 <strong>클라이언트 IP</strong> 트리거 `rpz-client-ip`도 있습니다. 예를 들어 격리 서브넷에 더 엄격한 정책을 걸 때 씁니다.)

### 상황 1 — 알려진 나쁜 도메인 { #rpz-domain }

SOC가 감염된 노트북이 `update.cdn-sync.example`과 통신하는 걸 찾았습니다. 패시브 DNS를 보니 이 이름은 IP **세 개** — `198.51.100.21`, `198.51.100.22`, `198.51.100.23` — 로 풀립니다. 공격자는 예비용으로 이렇게 하는 경우가 많습니다. 방화벽 규칙 세 개를 쓰고 네 번째가 안 생기길 빌 수도 있습니다. 아니면 RPZ 규칙 **하나**를 쓰면 됩니다. "누가 `update.cdn-sync.example`을 물으면 조회하지 말고, 그런 이름은 없다고 답해." 공격자가 오늘이든 내일이든 어떤 IP를 쓰든 상관없습니다.

QNAME 규칙은 **질문**만 있으면 되므로, 원리상 해석기는 바깥 어디에도 묻지 않고 답할 수 있습니다. 실제로 그렇게 하는지는 꼭 알아야 할 설정 하나(`qname-wait-recurse`, 아래)에 달려 있습니다.

### 상황 2 — 알려진 나쁜 IP { #rpz-ip }

이번엔 반대 경우입니다. 감염된 호스트 두 대가 `evil-one.example`, `evil-two.example`과 통신하는 게 보였습니다. 아직 못 찾은 이름이 더 있을 것 같은데, 두 이름이 모두 `203.0.113.66`으로 풀렸다는 건 *압니다*. IP 트리거는 이렇게 말합니다. "누가 어떤 이름을 조회하든, 답에 `203.0.113.66`이 들어 있으면 주지 마." 이제 한 번도 본 적 없는 이름까지 막은 겁니다.

함정이 있습니다. 답에 뭐가 들었는지 알려면 해석기가 **실제로 이름을 조회해야** 합니다. 공격자 기반 시설로 가는 DNS 트래픽은 그대로 일어나고, 우리 클라이언트에게 가는 답만 바뀝니다. 공격자가 자기 DNS 로그를 지켜본다면 우리 해석기가 묻는 걸 보게 된다는 뜻이고, 그래서 같은 IP에 방화벽 차단을 함께 거는 게 좋습니다.

!!! warning "[주의] 공유된 IP"
    IP 트리거는 그 IP로 풀리는 *모든* 이름을 막습니다. `203.0.113.66`이 공격자 전용 서버라면 완벽합니다. 공유 호스팅 서버, CDN 엣지, 클라우드 부하 분산기라면, 관계없는 사이트 수백 개를 방금 막은 겁니다. 넣기 전에 패시브 DNS로 그 IP를 가리키는 이름이 몇 개인지, 우리 사용자 가운데 그중 어디든 방문한 사람이 몇 명인지 확인하세요.

### 상황 3 — 알려진 나쁜 네임서버 { #rpz-ns }

앞의 DGA 이름들이 모두 `ns1.flux-host.example`과 `ns2.flux-host.example`에 위임돼 있다고 해 봅시다. <strong>NSDNAME</strong> 트리거는 이렇게 말합니다. "조회하는 이름을 `ns1.flux-host.example`이 답해 주고 있다면, 답을 바꿔." 공격자가 등록해서 자기 DNS 서버로 향하게 한 DGA 도메인은 이름을 몰라도 살아나는 그날 바로 막힙니다. <strong>NSIP</strong>는 네임서버의 IP 주소로 같은 일을 합니다.

공유 기반 시설에 대한 경고는 여기서 더 강하게 적용됩니다. 큰 등록 대행업체나 DNS 호스팅 업체의 네임서버를 NSDNAME 규칙에 넣으면 인터넷의 꽤 큰 조각을 막게 됩니다. 절대 그러지 마세요.

### 해석기가 대신 줄 수 있는 답 — 조치 { #rpz-actions }

"거짓말"의 내용은 규칙마다 고릅니다. 영역 파일에서는 레코드의 *오른쪽*에 조치를 씁니다.

| 조치 | 쓰는 법 | 클라이언트가 받는 것 | 언제 쓰나 |
| --- | --- | --- | --- |
| **NXDOMAIN** | `CNAME .` | "그런 이름은 없음" | 알려진 나쁜 이름의 기본값. 깔끔하고 빨리 실패함 |
| **NODATA** | `CNAME *.` | "이름은 있지만 그 유형의 레코드는 없음" | 드묾. 어떤 소프트웨어는 NODATA일 때 덜 재시도함 |
| **버리기(Drop)** | `CNAME rpz-drop.` | 아무 답도 없음 — 클라이언트가 시간 초과 | 악성 코드 반복을 느리게 함. 사용자 앱도 느려질 수 있음 |
| **지역 데이터(Local data)** | `A 0.0.0.0`(또는 어떤 레코드든) | 우리가 고른 고정 답 | `0.0.0.0`은 대부분의 시스템에서 연결이 즉시 실패하게 함 |
| **돌리기(울타리 친 정원, walled garden)** | `CNAME sinkhole.saltbush.example.` | *우리* 싱크홀 서버의 주소 | 누가, 무엇으로(Host 헤더, URL, User-Agent) 시도했는지 보고 싶을 때 |
| **통과(Pass through)** | `CNAME rpz-passthru.` | 진짜 답 그대로(하지만 기록됨) | 예외 — 예를 들어 승인된 장치 하나 |
| **TCP 전용** | `CNAME rpz-tcp-only.` | TCP로 다시 묻게 만드는 잘린 응답 | 특수한 용도. 주로 출발지를 속인 폭주 대응 |

돌리기는 좀 더 설명할 가치가 있습니다. 클라이언트가 NXDOMAIN을 받으면, RPZ 로그는 **어느 클라이언트가 물었는지**는 알려 주지만 그 이상은 없습니다. 내부 <strong>싱크홀</strong>(sinkhole) 웹 서버로 돌리면 악성 코드가 실제로 우리에게 연결하고, 싱크홀 로그에 **전체 URL, Host 헤더, User-Agent**가 남습니다. 어떤 악성 코드 계열인지 알기에 충분한 경우가 많죠. 대신 악성 코드가 말을 거는 서버를 우리가 운영하게 되는 것이니, 단순하게, 격리해서, 기록만 하게 만드세요.

### 정책 영역 전체를 한 줄씩 { #zone-file }

Saltbush Freight의 작은 정책 영역입니다. 세 가지 트리거에 동적 DNS 규칙과 예외 하나를 더했습니다. 주석은 `;`로 시작합니다.

```text
$TTL 300
@   IN SOA  localhost. dns-admin.saltbush.example. (
            2026120203 ; serial - bump on every change
            3600       ; refresh
            600        ; retry
            86400      ; expire
            300 )      ; negative-cache TTL
    IN NS   localhost.

; IR-4733 known bad C2 name and everything under it -> NXDOMAIN
update.cdn-sync.example              CNAME .
*.update.cdn-sync.example            CNAME .

; IR-4733 credential-phishing page -> internal sinkhole (walled garden)
login.portal-verify.example          CNAME sinkhole.saltbush.example.

; IR-4733 any answer containing 203.0.113.66 -> NXDOMAIN
32.66.113.0.203.rpz-ip               CNAME .

; IR-4733 any name served by the attacker's nameserver -> NXDOMAIN
ns1.flux-host.example.rpz-nsdname    CNAME .
ns2.flux-host.example.rpz-nsdname    CNAME .

; POL-017 dynamic DNS parent domain -> walled garden with warning page
dyn-home.example                     CNAME sinkhole.saltbush.example.
*.dyn-home.example                   CNAME sinkhole.saltbush.example.

; POL-017 exception: the approved branch-office NAS
nas-albury.dyn-home.example          CNAME rpz-passthru.
```

한 줄씩 보면:

- `$TTL 300` — 이 영역 레코드들의 기본 유효 시간(5분)입니다. 클라이언트가 *바꿔 쓴* 답을 얼마나 오래 캐시해도 되는지를 정하므로, 짧게 두면 실수를 빨리 되돌릴 수 있습니다.
- `SOA` 레코드 — 모든 영역에 하나씩 있어야 합니다. 중요한 건 <strong>일련번호(serial)</strong>입니다. 보조 서버(그리고 우리의 다시 불러오기)는 이 숫자가 커져야만 변경을 받아들입니다. 날짜 기반 번호(`YYYYMMDDnn`)를 쓰면 편합니다. 직접 질의받을 일이 없는 영역이라 주 네임서버로 `localhost.`를 적는 게 흔한 관례입니다.
- `IN NS localhost.` — 영역에는 NS 레코드가 있어야 하므로 넣는 자리 채우기입니다.
- `update.cdn-sync.example CNAME .` — <strong>QNAME</strong> 규칙입니다. 왼쪽 이름이 나쁜 도메인입니다(*영역 기준 상대 이름*으로 쓰므로 해석기는 내부적으로 `update.cdn-sync.example.rpz.saltbush.example`로 읽고, 그걸 질문과 맞춰 봅니다). `CNAME .`은 NXDOMAIN이라는 뜻입니다.
- `*.update.cdn-sync.example CNAME .` — 와일드카드가 모든 <strong>하위 도메인</strong>(`a.update.cdn-sync.example`, `x.y.update...`)을 잡습니다. 와일드카드는 상위 이름 자체에는 **맞지 않습니다.** 그래서 두 줄이 다 있는 겁니다.
- `login.portal-verify.example CNAME sinkhole.saltbush.example.` — 돌리기입니다. 끝의 점에 주의하세요. 대상은 정책 영역 밖의 완전한 이름이고, 평소처럼 조회됩니다.
- `32.66.113.0.203.rpz-ip CNAME .` — <strong>응답 IP</strong> 규칙입니다. 표기가 이상해 보이죠. 먼저 <strong>프리픽스 길이</strong>(`32` = 주소 하나), 그다음 주소의 **옥텟을 거꾸로**(`203.0.113.66`이면 `66.113.0.203`), 마지막에 `rpz-ip` 라벨입니다. /24 전체라면 `24.0.113.0.203.rpz-ip`입니다. IPv6도 같은 방식으로 16비트 묶음을 거꾸로 쓰고, `::`로 줄인 0 구간은 `zz`로 씁니다.
- `ns1.flux-host.example.rpz-nsdname CNAME .` — <strong>네임서버 이름</strong> 규칙입니다. 권한 있는 네임서버가 `ns1.flux-host.example`인 이름은 모두 NXDOMAIN을 받습니다.
- `dyn-home.example` 두 줄 — 사건이 아니라 정책에 따른 규칙입니다. 동적 DNS 상위 도메인 전체와 그 하위 도메인을 경고 페이지를 보여 주는 싱크홀로 보냅니다(아래 참고).
- `nas-albury.dyn-home.example CNAME rpz-passthru.` — <strong>예외</strong>입니다. 더 구체적인 이름이 와일드카드를 이기므로, 승인된 이 장치 하나는 평소처럼 풀리고, 조회는 여전히 하나하나 기록됩니다.

차단마다 주석에 사건 번호나 정책 번호를 다는 건 방화벽 규칙 이름에 사건 번호를 붙이는 것의 DNS판입니다. 나중에 내 규칙을 찾고, 감사하고, 지울 수 있게 해 줍니다.

### 해석기에 올리기 { #named-conf }

BIND에서는 정책 영역을 다른 영역처럼 올린 다음, `response-policy` 문에 이름을 적습니다.

```text
options {
    // ... existing recursive-resolver options ...
    response-policy {
        zone "rpz.saltbush.example" log yes;
    } qname-wait-recurse no;
};

zone "rpz.saltbush.example" {
    type primary;
    file "/etc/bind/db.rpz.saltbush.example";
    allow-query { none; };
};

logging {
    channel rpz_log {
        file "/var/log/named/rpz.log" versions 5 size 50m;
        print-time yes;
        severity info;
    };
    category rpz { rpz_log; };
};
```

- `response-policy { zone "..." log yes; }` — 그 영역의 규칙을 적용하고, 바꿔 쓴 답을 하나하나 기록하라는 뜻입니다. 정책 영역을 여러 개 적을 수 있는데(예: 우리 것 먼저, 그다음 업체 피드), **순서대로** 확인해서 처음 맞은 게 이깁니다. 그래서 우리 예외는 첫 번째 영역에 있어야 합니다.
- `qname-wait-recurse no` — **[보충]** 이게 중요합니다. 기본값에서 BIND는 QNAME 규칙을 적용하기 전에도 **진짜 이름을 조회합니다.** 진짜 답이 없거나 실패하는 경우와 겉보기가 같게 만들어서 RPZ를 쓰고 있다는 걸 드러내지 않으려는 거죠. 부작용은 공격자의 네임서버가 여전히 우리 해석기가 자기 도메인을 묻는 걸 본다는 겁니다. `no`로 두면 BIND가 QNAME(그리고 클라이언트 IP) 규칙에는 바깥 조회 없이 **바로** 답합니다. IP 트리거와 네임서버 트리거는 성격상 여전히 조회가 필요합니다.
- `zone "rpz.saltbush.example" { type primary; ... }` — 파일을 올립니다. `type primary`가 지금 쓰는 표기입니다(옛 설정에는 `type master`라고 돼 있습니다). 업체 피드라면 대신 `type secondary`와 `primaries { ... };` 목록을 씁니다.
- `allow-query { none; };` — 정책 영역을 직접 질의할 사람은 없습니다. 남이 우리 차단 목록을 훑어보는 걸 막습니다.
- `logging` 블록은 `rpz` 분류를 별도 파일로 보내서, 바꿔 쓴 답을 SIEM으로 보내기 쉽게 합니다.

그다음 일련번호를 올리고 그 영역만 다시 불러옵니다.

```console
$ sudo rndc reload rpz.saltbush.example
zone reload queued
```

### dig로 테스트하기 — 전과 후 { #dig-test }

항상 그 해석기(여기서는 `10.10.0.53`)를 쓰는 기계에서 테스트하세요. 규칙을 넣기 전:

```console
$ dig @10.10.0.53 update.cdn-sync.example A +noall +comments +answer
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 18822
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
update.cdn-sync.example. 60   IN  A   198.51.100.21
update.cdn-sync.example. 60   IN  A   198.51.100.22
update.cdn-sync.example. 60   IN  A   198.51.100.23
```

명령부터 보면, `@10.10.0.53`은 물어볼 서버, `A`는 IPv4 주소 레코드를 달라는 뜻, `+noall`은 출력을 다 끄고, `+comments`는 머리글 주석을, `+answer`는 답 부분만 다시 켭니다. 결과는 `status: NOERROR`와 A 레코드 세 개 — 진짜 답입니다. 60초짜리 TTL은 공격자가 IP를 바꿀 생각이라는 힌트입니다.

규칙을 넣고 다시 불러온 뒤:

```console
$ dig @10.10.0.53 update.cdn-sync.example A +noall +comments +additional
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 40517
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 2

;; ADDITIONAL SECTION:
rpz.saltbush.example.   300  IN  SOA  localhost. dns-admin.saltbush.example. 2026120203 3600 600 86400 300
```

읽는 법: `status: NXDOMAIN`과 `ANSWER: 0` — 클라이언트는 그런 이름이 없다는 답을 받습니다. 이게 진짜 인터넷이 아니라 *우리* 정책이라는 결정적 증거는 추가(additional) 부분에 있는 **정책 영역의 SOA**입니다(BIND는 바꿔 쓴 답에 이걸 붙입니다. 추가 레코드 두 번째 것은 EDNS OPT 가상 레코드로, `dig`가 따로 보여 줍니다). 거기에 `rpz.saltbush.example`이 보이면 규칙이 걸렸다는 증거입니다. 아무것도 깨지지 않았는지 정상 이름도 하나 확인하고, 돌리기 규칙을 건 이름이 싱크홀 주소를 돌려주는지도 테스트하세요.

### RPZ 로그 읽기 { #rpz-log }

답을 바꿔 쓸 때마다 이런 줄이 남습니다(폭 때문에 두 줄로 나눴습니다).

```text
02-Dec-2026 10:14:07.312 rpz: info: client @0x7f3a1c0a2168 10.20.30.41#51544 (update.cdn-sync.example):
  rpz QNAME NXDOMAIN rewrite update.cdn-sync.example/A/IN via update.cdn-sync.example.rpz.saltbush.example
```

필드별로:

| 부분 | 뜻 |
| --- | --- |
| `02-Dec-2026 10:14:07.312` | 바꿔 쓴 시각(해석기 시계 기준 — 시간 동기화를 확인하세요) |
| `rpz: info:` | 로그 분류와 심각도 |
| `client @0x7f3a1c0a2168` | 클라이언트 객체의 내부 메모리 주소 — 무시해도 됨 |
| `10.20.30.41#51544` | <strong>누가 물었나</strong>: 클라이언트 IP와 출발지 포트. 범위 확인의 단서 |
| `(update.cdn-sync.example)` | 질문에 든 이름 |
| `rpz QNAME` | 어떤 <strong>트리거</strong>가 걸렸나 — `QNAME`, `IP`, `NSDNAME`, `NSIP`, `CLIENTIP` |
| `NXDOMAIN rewrite` | 어떤 <strong>조치</strong>가 적용됐나 |
| `update.cdn-sync.example/A/IN` | 이름, 레코드 유형(A), 클래스 |
| `via update.cdn-sync.example.rpz.saltbush.example` | 어느 정책 영역의 <strong>어느 규칙</strong>이 걸렸나 — 영역을 여러 개 쓸 때 유용 |

!!! warning "[주의] 로그에 찍힌 건 누구의 IP인가?"
    RPZ 로그는 **이 서버에** 질의를 보낸 쪽의 IP를 보여 줍니다. 업무용 PC가 도메인 컨트롤러에 묻고, 도메인 컨트롤러가 RPZ 해석기로 전달(forward)한다면, 모든 줄에 도메인 컨트롤러의 IP가 찍힙니다. 진짜 클라이언트로 가는 흔적을 잃은 거죠. 클라이언트가 처음 묻는 해석기에 RPZ를 걸든지, 첫 단계 서버도 질의를 기록하게 해서(예: Windows DNS 서버의 DNS 분석 로그) 시각과 이름으로 이어 붙일 수 있게 하세요.

### 클라이언트 쪽에서 보이는 것 { #client-view }

Sysmon이 깔린 Windows 클라이언트에서는 막힌 조회가 <strong>이벤트 22(DNSEvent — DNS 질의)</strong>로 나타납니다. Sysmon 이벤트 22는 Windows DNS 클라이언트를 통한 DNS 조회를 기록합니다. 어느 프로세스가, 어떤 이름을 물었고, 무엇이 돌아왔는지요. 공격 관점에서 이게 중요한 이유는 **이름**과 **프로세스**를 이어 주기 때문입니다. 노트북의 어느 프로그램이 악성 코드인지 찾는 데 꼭 필요한 연결고리죠.

```text
EventID:       22
UtcTime:       2026-12-02 10:14:07.318
ProcessId:     6612
QueryName:     update.cdn-sync.example
QueryStatus:   9003
QueryResults:  -
Image:         C:\Users\m.okafor\AppData\Roaming\SyncHelper\synchelper.exe
User:          SALTBUSH\m.okafor
```

`QueryStatus: 9003`은 Windows에서 "이름이 없음"을 뜻하는 코드입니다(우리 RPZ가 준 NXDOMAIN). 조회가 성공하면 `0`입니다. `QueryResults: -` — 돌아온 주소가 없습니다. `Image`는 질문한 프로그램입니다. 브라우저가 아니라 사용자의 로밍 프로필에 있는 실행 파일이죠. 이벤트 하나에서 사실 셋을 얻습니다. 차단이 동작했고, 어느 호스트가 아직 감염돼 있고, 어느 파일을 수집해야 하는지.

## 동적 DNS 사이트 { #dynamic-dns }

<strong>동적 DNS</strong>(Dynamic DNS) 서비스는 누구에게나 자기 도메인 아래의 호스트 이름 — 예를 들어 `myhouse.dyn-home.example` — 을 주고, 그 이름이 사용자 집 인터넷의 그때그때 IP를 가리키게 해 줍니다. 공유기에 있는 작은 프로그램이 IP가 바뀔 때마다 레코드를 고칩니다. 정당하게 편리한 서비스입니다. 지금 IP를 몰라도 집의 NAS나 카메라에 접속할 수 있으니까요.

공격자 눈으로 보면 같은 특징이 소원 목록처럼 읽힙니다.

- <strong>공짜</strong> — 도메인을 살 필요가 없습니다.
- <strong>개인 정보 불필요</strong> — 누군가에게로 이어지는 등록 기록이 없습니다.
- <strong>즉시 변경</strong> — 짧은 TTL로 몇 초 만에 새 서버를 가리키게 할 수 있습니다.
- <strong>빌린 평판</strong> — 상위 도메인이 오래되고 잘 알려져 있어서, 단순한 "새 도메인" 검사에 걸리지 않습니다.

그래서 동적 DNS 호스트 이름은 C2와 피싱 기반 시설의 단골입니다. (ATT&CK에 이것만을 위한 하위 기법은 없고, 보통 공격자 기반 시설 — **T1583.001**(도메인) — 과 동적 이름 해석 **T1568** 아래에서 다뤄집니다.)

반대쪽의 좋은 소식은, <strong>업무에 꼭 필요한 사이트가 동적 DNS 이름에 있는 경우는 거의 없다</strong>는 겁니다. 그래서 <strong>상위 도메인 와일드카드 차단</strong>은 쓸 수 있는 DNS 규칙 가운데 가성비가 가장 좋은 축에 듭니다. 위 영역 파일의 `dyn-home.example` 두 줄이죠. 업체 도메인마다 규칙 하나로 공격자 기반 시설 한 부류를 통째로 치우고, 업무 영향은 아주 적습니다.

켜기 전에 다른 차단과 똑같이 숙제를 하세요.

1. <strong>과거 기록 확인.</strong> 동적 DNS 상위 도메인마다 그 아래 질의를 30일 치 DNS 로그에서 찾아보세요. 몇 건은 나올 겁니다. 엔지니어의 집 실험실, 업체의 원격 지원 장비, 지점 NAS 같은 것들이요.
2. <strong>예외 먼저.</strong> 승인된 것들은 차단을 넣기 *전에* `rpz-passthru` 항목(기록은 되지만 허용)으로 넣으세요.
3. <strong>차단할지 경고할지 고르기.</strong> 바로 막는 게 이해관계자를 불안하게 한다면, 울타리 친 정원으로 돌리거나, 대신 <strong>웹 프록시</strong>에서 하세요. <strong>안내 페이지</strong>("이 사이트는 공격자가 자주 쓰는 동적 DNS 서비스를 사용합니다. 왜 필요한지 알 때만 계속하세요.")에 *계속* 버튼을 다는 거죠. 정말 필요한 사용자는 눌러서 들어가고(그리고 기록되고), 버튼을 누르지 않는 악성 코드는 실패합니다.
4. <strong>업체 목록을 최신으로.</strong> 동적 DNS 업체는 많고 시간이 지나며 도메인을 늘립니다. 보호 DNS와 프록시 제품 상당수가 "동적 DNS" 분류를 대신 관리해 줍니다.

## 예제 사건 — 트리거 셋, 로더 하나 { #worked-example }

<strong>상황.</strong> 수요일 09:50 UTC. Saltbush 노트북 `FIN-LT-0442`의 EDR이 사용자 로밍 프로필의 `synchelper.exe`를 표시합니다. 피싱 링크로 들어왔고(**T1566.002**) 사용자가 실행했습니다(**T1204.002**). 샌드박스에서 뜯어보니 세 가지가 보입니다.

- HTTPS로(**T1071.001**) `update.cdn-sync.example`에 신호를 보내는데, 지금 `198.51.100.21`, `.22`, `.23`으로 풀립니다.
- 2단계를 `cdn-a.files-relay.example`과 `cdn-b.files-relay.example`에서 받는데, 둘 다 `203.0.113.66`으로 풀립니다. 패시브 DNS를 보면 지난 2주 동안 같은 IP를 가리킨 **다른 이름이 14개** 있고, 모두 같은 인증서를 씁니다.
- C2 이름이 실패하면 하루 200개 이름을 만드는 **DGA**(**T1568.002**)로 넘어갑니다. 풀리는 몇 개는 모두 `ns1.flux-host.example` / `ns2.flux-host.example`에 위임돼 있습니다.

<strong>과거 기록 확인(09:58).</strong> 30일 치 DNS 로그. `update.cdn-sync.example` — `FIN-LT-0442`와 **`FIN-LT-0519`**(두 번째 감염 호스트)뿐. `203.0.113.66` — 이름 16개 모두 공격자 소유이고, 그 IP를 공유하는 다른 사이트 없음. `flux-host.example` 네임서버 — 그 DGA 이름들만 답해 줌. 어느 것에도 업무 용도 없음. 세 수준 모두에서 막아도 안전합니다.

<strong>계획:</strong>

| 시각(UTC) | 조치 | 이유 |
| --- | --- | --- |
| 10:02 | `FIN-LT-0442`, `FIN-LT-0519` EDR 격리 | 알려진 피해자, 어디에 있든 |
| 10:06 | RPZ: `update.cdn-sync.example`(+ 와일드카드) QNAME 규칙 | C2 이름 차단, 어떤 IP로 옮기든 |
| 10:06 | RPZ: IP 규칙 `32.66.113.0.203.rpz-ip` | 알려진 스테이징 이름 16개 *그리고* 그 IP의 새 이름까지 차단 |
| 10:06 | RPZ: `flux-host.example` 네임서버 두 대의 NSDNAME 규칙 | 아직 만들어지지 않은 이름까지 포함해 DGA 대체 경로 차단 |
| 10:07 | 방화벽: any → `198.51.100.21-23`, `203.0.113.66` 거부, 기록 | 코드에 박힌 IP와 우리 해석기를 우회하는 것 대비 |
| 10:08 | 트리거마다 `dig` 테스트. 답에 `rpz.saltbush.example`의 SOA가 있는지 확인 | 규칙마다 걸리는지 증명. 정상 이름이 여전히 풀리는지 확인 |
| 10:10 → | IR-4733 규칙에 대한 RPZ 로그 줄 `via ...rpz.saltbush.example`마다 경보 | 새로 걸리면 = 새 피해자 |

<strong>그다음 일어난 일.</strong> 11:32에 RPZ 로그에 `10.20.44.17`에서 온 `p7xk2v9nq.example`의 `NSDNAME` 바꿔 쓰기가 찍혔습니다. 아무도 본 적 없는 이름인데, 공격자 네임서버가 답해 주는 이름이었죠. 그 클라이언트는 **`FIN-LT-0601`**, C2 이름이 실패해서 DGA로 넘어간 세 번째 감염 노트북이었습니다. 네임서버 규칙이 DGA 첫 시도에서 잡은 겁니다. 그 노트북의 Sysmon 이벤트 22에도 같은 `synchelper.exe`가 찍혀 있었고, 11:36에 격리됐습니다.

교훈: 트리거마다 다른 탈출로를 막았습니다. 이름(QNAME), 호스팅(IP), 이름 뒤의 기반 시설(네임서버). 그리고 RPZ 로그가 차단을 탐지기로 바꿔 놓았습니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    애플리케이션 계층 손잡이 지도, DGA와 패스트 플럭스 문제, RPZ의 세 상황(나쁜 도메인, 나쁜 IP, 나쁜 네임서버), IP·네임서버 트리거는 먼저 조회해야 한다는 득실, 동적 DNS 상위 도메인을 막거나 경고 페이지를 앞에 두라는 조언 모두 그대로 통합니다. RPZ는 여전히 BIND, Unbound(1.10부터 QNAME과 응답 IP 트리거, 이후 트리거 종류가 늘었으니 버전 확인 필요), PowerDNS Recursor, Knot Resolver가 지원하고, RPZ 피드는 여전히 DNS 위협 인텔리전스를 받는 표준 방법입니다.

!!! info "[변경됨] 바뀐 점"
    - <strong>보호 DNS(Protective DNS)가 서비스가 됐습니다.</strong> 많은 조직이 해석기(또는 엔드포인트)를 클라우드 <strong>보호 DNS</strong> 서비스로 향하게 하고, 그 서비스가 업체 위협 인텔리전스와 "새로 등록됨", "동적 DNS" 같은 분류를 대신 적용합니다. 정부도 직접 운영합니다. 호주에서는 ASD의 <strong>AUPDNS</strong>가 2021년부터 정부 기관에 제공되고 있고, 미국에서는 CISA의 Protective DNS 해석기가 2024년에 연방 기관 대상 정식 서비스가 됐습니다. 우리만의 RPZ는 피드가 알 리 없는 *사건 맞춤* 차단에 여전히 쓸모 있습니다.
    - <strong>DNS 필터링이 장치를 따라다닙니다.</strong> 보안 서비스 엣지(SSE) 에이전트와 EDR 기능(예: 웹 콘텐츠 필터링, 엔드포인트의 네트워크 보호 기능이 강제하는 사용자 지정 도메인·IP 지표)이 회사 네트워크 밖의 노트북에도 DNS·URL 차단을 적용합니다. 해석기에만 있는 RPZ는 거기까지 닿지 못합니다.
    - <strong>암호화 DNS가 가장 큰 우회로입니다.</strong> 브라우저, 앱, 악성 코드에 내장된 DNS over HTTPS(DoH)는 우리 해석기를 통째로 건너뜁니다(터널로 쓰는 DoH는 **T1572**에 있습니다). 기업용 브라우저 정책으로 브라우저 DoH를 끄거나 우리 해석기로 향하게 할 수 있고, Firefox의 "카나리아 도메인"(`use-application-dns.net`에 NXDOMAIN을 답하기)은 Firefox의 기본 DoH를 끕니다. 다만 사용자가 직접 켠 DoH는 못 끕니다. 방화벽에서 아웃바운드 53/853과 알려진 공개 DoH 엔드포인트를 막는 것과 짝을 지으세요.
    - 지원하는 서버에 대해 주요 브라우저에서 켜진 <strong>암호화된 클라이언트 헬로(Encrypted Client Hello, ECH)</strong>는 TLS 안의 진짜 사이트 이름을 숨깁니다. 그래서 DNS가 네트워크 방어자가 이름을 보고 막을 수 있는 마지막 자리 가운데 하나가 됐습니다.
    - BIND 설정에서는 이제 `master`/`slave` 대신 `primary`/`secondary`를 쓰고, Microsoft 문서는 docs.microsoft.com에서 learn.microsoft.com으로 옮겨졌습니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - <strong>[정정] "도메인 차단은 공격자 서버에 절대 닿지 않는다."</strong> 해석기가 QNAME 일치에 대해 재귀 조회를 하지 않게 설정했을 때만 그렇습니다(BIND `qname-wait-recurse no`). 기본값에서 BIND는 진짜 이름을 그대로 조회합니다. 공격자가 우리 해석기의 질문을 볼 수 있습니다.
    - <strong>와일드카드는 상위 이름에 맞지 않습니다.</strong> `*.bad.example`은 `bad.example`을 막지 않습니다. 둘 다 쓰세요.
    - <strong>IP·네임서버 규칙 전에 공유 기반 시설을 확인하세요.</strong> CDN 주소에 IP 트리거를 걸거나 큰 DNS 호스팅의 네임서버에 NSDNAME 트리거를 걸면 정상 사이트 수백 개가 함께 죽습니다.
    - **RPZ는 *우리* 해석기를 통한 조회만 막습니다.** 코드에 박힌 IP, DoH, 다른 해석기, 캐시된 답(클라이언트와 브라우저는 TTL이 끝날 때까지 진짜 답을 들고 있을 수 있습니다 — 알려진 피해자에서는 DNS 캐시를 비우세요), 이미 열린 연결은 모두 빠져나갑니다. 항상 방화벽 차단과 호스트 기반 봉쇄를 짝지으세요.
    - <strong>로그에 클라이언트 IP를 남기세요.</strong> RPZ가 전달 서버 뒤에 있으면 로그에는 전달 서버가 찍힙니다. 첫 단계에서 기록하세요.
    - **`0.0.0.0`이 어디서나 중립적이지는 않습니다.** 대부분의 시스템에서 빨리 실패하지만, 어떤 소프트웨어는 "이 호스트 자신"으로 취급합니다. NXDOMAIN이나 싱크홀 돌리기가 더 예측 가능합니다.
    - **Windows DNS 서버에는 RPZ가 없습니다.** DNS 정책(`Add-DnsServerQueryResolutionPolicy`에 `-FQDN` 조건과 `-Action DENY` 또는 `IGNORE`)으로 이름은 막을 수 있지만, IP·네임서버 트리거는 없습니다. Active Directory 환경 상당수가 RPZ를 지원하는 해석기로 전달하거나 보호 DNS 서비스를 씁니다.
    - <strong>만료와 검토.</strong> 사건 규칙마다 사건 번호와 검토 날짜를 다세요. 잊힌 "임시" DNS 차단은 내일의 원인 모를 장애가 되고, 예외 절차 없는 동적 DNS 차단은 조용히 우회됩니다.

## 확인 문제 { #quiz }

### 문제 1

동료가 "그쪽 도메인을 다 잡으니까" 피싱 키트의 IP `203.0.113.140`을 RPZ IP 트리거로 막자고 합니다. 먼저 무엇을 확인하고, 규칙을 어떻게 쓰고, QNAME 트리거는 할 수 있는데 IP 트리거는 못 하는 것 한 가지는 무엇인가요?

??? success "정답과 해설"
    <strong>그 IP가 공유된 건지 확인합니다.</strong> 패시브 DNS(와 우리 DNS 로그)로 `203.0.113.140`을 가리키는 이름이 몇 개인지, 우리 사용자 가운데 정당한 이유로 그중 어디든 방문한 사람이 있는지 봅니다. 공유 호스팅 서버나 CDN 엣지라면 이 규칙은 관계없는 사이트까지 막으니, 대신 특정 이름에 QNAME 규칙을 씁니다. 공격자 전용 기반 시설이라면 규칙은 `32.140.113.0.203.rpz-ip CNAME .`입니다. 프리픽스 길이 32, 옥텟을 거꾸로, `rpz-ip` 라벨, 그리고 NXDOMAIN을 뜻하는 `CNAME .`. IP 트리거가 **못 하는** 건 질문만 보고 판단하는 일입니다. 답에 든 IP를 보려면 해석기가 이름을 실제로 조회해야 하므로, DNS 조회가 공격자 기반 시설까지 갑니다. QNAME 규칙은(`qname-wait-recurse no`와 함께라면) 바깥 어디에도 묻지 않고 답할 수 있습니다. 코드에 박힌 연결에 대비해 같은 IP를 방화벽에서도 막아 짝을 지으세요.

### 문제 2

악성 코드가 하루에 새 이름 300개를 만드는 도메인 생성 알고리즘으로 넘어갑니다. 어제 이름을 막은 건 아무 효과가 없었습니다. 어떤 RPZ 트리거를 쓰겠고, 그게 왜 통하며, 쓰기 전에 무엇을 확인하겠나요?

??? success "정답과 해설"
    공격자의 DGA 도메인이 위임된 <strong>네임서버</strong>에 거는 **NSDNAME**(또는 **NSIP**) 트리거입니다. 이름은 매일 바뀌지만, 공격자가 실제로 등록한 도메인에는 여전히 권한 있는 네임서버가 필요하고, 공격자는 자기 것을 재사용하는 경우가 많습니다. `ns1.flux-host.example.rpz-nsdname CNAME .` 같은 규칙은 그 네임서버가 답해 주는 모든 이름을, 아직 만들어지지 않은 이름까지 막습니다. 쓰기 전에 그 네임서버가 <strong>공유된 것</strong>이 아닌지 확인하세요. DGA 도메인이 큰 DNS 업체에 호스팅돼 있다면 이 규칙은 엄청난 수의 정상 도메인을 막으니, 대신 IP 트리거, 방화벽 차단, 호스트 봉쇄로 갑니다. 우리 해석기 버전이 네임서버 트리거를 지원하는지도 확인하고, RPZ 로그를 지켜보세요. 아무도 본 적 없는 이름에 NSDNAME이 걸렸다면, 대체 경로를 돌리는 또 다른 감염 호스트라는 강한 신호입니다.

### 문제 3

정책 영역에 `*.dyn-home.example CNAME sinkhole.saltbush.example.`을 넣었습니다. 관리자가 왜 "잘 알려진 정상 서비스"를 막냐고 묻습니다. 몇 문장으로 이유를 설명하고, 변경 전에 한 일 두 가지, 그리고 바로 막는 것 말고 다른 선택지가 어떤 모습인지 말해 보세요.

??? success "정답과 해설"
    동적 DNS 호스트 이름은 공짜이고, 개인 정보가 필요 없고, 몇 초 만에 다른 곳을 가리키게 할 수 있습니다. 바로 그래서 공격자가 C2와 피싱에 씁니다. 반면 업무에 꼭 필요한 사이트가 여기에 있는 경우는 거의 없습니다. 그래서 와일드카드 규칙 하나로 공격자 기반 시설 한 부류를 아주 적은 업무 비용으로 치울 수 있습니다. 변경 전에 한 일: 그 상위 도메인에 대한 30일 치 DNS 로그 <strong>과거 기록 확인</strong>, 그리고 찾아낸 정당한 용도에 대한 <strong>예외</strong>(예: `nas-albury.dyn-home.example CNAME rpz-passthru.` — 계속 풀리고 기록됨). 와일드카드만으로는 상위 이름이 안 막히므로 `dyn-home.example` 줄도 따로 넣습니다. 싱크홀로 돌리는 것 자체가 이미 NXDOMAIN보다 부드럽습니다. 싱크홀이 경고 페이지를 보여 주고 무엇을 시도했는지 기록할 수 있으니까요. 또 다른 선택지는 <strong>웹 프록시에서 동적 DNS 분류에 안내 페이지</strong>를 띄우고 "계속" 버튼을 다는 것입니다. 정말 필요한 사람은 눌러서 들어가고(기록되고), 버튼을 누르지 않는 악성 코드는 실패합니다.

## 관련 레퍼런스 { #related }

- [4계층과 호스트 방화벽 봉쇄](layer4-firewall.md) — 포트 차단, 기본 아웃바운드 거부, DNS 차단과 짝을 이루는 방화벽 규칙
- [물리·2계층·3계층 봉쇄](layer2-layer3.md) — IP 차단, 패스트 플럭스, 널 라우트
- [봉쇄와 조치할 수 있는 신뢰](containment-trust.md) — 차단 고르기와 겹쳐 쌓기, 과거 기록 확인
- [DNS 이해하기](../dns/understanding-dns.md) — 질의, 응답, 위임, 네임서버
- [DNS 악용](../dns/dns-abuse.md) — 허가받지 않은 DNS, 레코드 변조, 터널링
- [암호화 DNS](../dns/encrypted-dns.md) — DoH, DoT와 그것들이 우리 해석기를 우회하는 방식
- [도메인 신호](../dns/domain-signals.md) — 새로 등록된 도메인, DGA처럼 생긴 이름 같은 악성 징후
- [SOAR 활용 사례와 도구](../automation/use-cases-tools.md) — 승인과 만료를 갖춘 차단 자동화
