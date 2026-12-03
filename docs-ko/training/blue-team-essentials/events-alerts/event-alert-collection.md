---
title: "이벤트·경보·사고 — 세 가지 정의, 얼마나 모을지, 이벤트와 경보의 로그 흐름, 분류, 어디서 분류할지"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - siem
  - triage
  - logging
---

# 이벤트·경보·사고 — 세 가지 정의, 얼마나 모을지, 이벤트와 경보의 로그 흐름, 분류, 어디서 분류할지 { #event-alert-collection }

!!! abstract "이 페이지에서 다루는 것"
    앞 섹션에서는 SOC의 데이터가 어디서 오는지 물었습니다. 이 페이지는 <strong>SOC가 그 데이터로 무엇을 하는지</strong> 묻습니다. 출발점은 분석가가 매일 쓰지만 도구마다 제각각 쓰는 세 단어, <strong>이벤트(Event)</strong>, <strong>경보(Alert)</strong>, <strong>사고(Incident)</strong>입니다. 표준 정의(와 최신 사고 대응 지침이 이를 어떻게 표현하는지), 수십억 개의 이벤트가 사고 몇 건으로 줄어드는 과정을 가상의 숫자로 보여 주는 깔때기, 그리고 실패한 로그온 하나(이벤트 4625)가 임계값 규칙(경보)을 거쳐 확인된 RDP 침입(사고)이 되기까지의 이야기 하나를 따라가며 이벤트 4624와 4688도 설명합니다. 이어서 <strong>이벤트 수집</strong>: 일상적인 이벤트 로그 다섯 가지 — Sysmon 네트워크 연결, Linux `pam_unix`, Squid 프록시, Apache 접근 로그, BIND 질의 로그 — 를 필드별로 읽고, <strong>"얼마나 모아야 하나?"</strong>라는 질문을 용량과 비용이 들어간 수집 결정표로 풀어 봅니다(5156과 4663이 왜 전형적인 용량 함정인지 포함). 그다음 SIEM을 지나는 <strong>이벤트 로그 흐름</strong>, 이미 "경보 상태"로 도착하는 <strong>경보 로그</strong>(Suricata `fast.log` 한 줄, 같은 경보의 EVE JSON, 차세대 방화벽 위협 로그를 필드별로 읽기), <strong>경보 분류</strong>와 성공적인 분류 대기열의 모습(순위를 매긴 대기열과 그 뒤의 점수 논리), 마지막으로 오래된 논쟁인 <strong>어디서 분류할지</strong> — 각 도구의 콘솔에서인가, 하나로 합친 대기열에서인가 — 를 다룹니다. 2026년 관점에서는 NIST SP 800-61r3, 벤더마다 다른 "incident"의 뜻, Security Onion 3, 계층형 로그 저장, ATT&CK의 Defense Evasion 분할, AI 분류 에이전트를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사 이름, 호스트 이름, 사용자 이름, 도메인(모두 `.example`), IP(문서용·사설 대역), 규칙 ID, 용량, 시각, 비용은 설명용 가상 값입니다. 공개 도구, 제품, 표준, 회사 이름은 그것이 무엇인지 설명하려고 쓴 것입니다. 실제로 쓰기 전에 최신 내용을 확인하세요.

## 한눈에 보는 핵심 8가지 { #key-points }

1. <strong>이벤트</strong>는 시스템이나 네트워크에서 관찰할 수 있는 모든 일입니다. 로그온, 웹 요청, DNS 질의 같은 것들이죠. 모으는 것의 거의 전부가 이벤트이고, 그 거의 전부가 무해합니다.
2. <strong>경보</strong>는 무언가가 "원치 않거나 허가되지 않은 것일 *수도* 있다"고 표시한 이벤트(또는 이벤트 묶음)입니다. 그러니 사람이 봐야 합니다. 경보는 답이 아니라 질문입니다.
3. <strong>사고</strong>는 보안 정책, 사용 정책, 표준 보안 관행을 위반했거나 곧 위반할 것이 확인된 일입니다. 보통 기밀성, 무결성, 가용성에 영향을 줍니다. 진짜 양성(True Positive)으로 확인된 경보가 사고가 됩니다.
4. 셋을 <strong>깔때기</strong>로 생각하세요. 수십억 개의 이벤트 → 수천 개의 경보 → 몇 건의 사고. 단계마다 거름망이 있고, 거름망은 양쪽 방향 모두로 틀릴 수 있습니다.
5. <strong>도구마다 이 단어를 다르게 씁니다.</strong> 어떤 제품의 "incident"는 그냥 "관련된 경보 묶음"이란 뜻일 수 있습니다. 도구의 용어를 머릿속에서 이 세 가지 정의로 번역하세요.
6. <strong>"전부 모으기"는 답이 아닙니다.</strong> 양이 많을수록 비용이 늘고, 검색이 느려지고, 잡음이 늘어납니다. <strong>보안에 의미 있는</strong> 로그를 모으세요. 대부분의 SOC는 필요 없는 건 너무 많이, 필요한 건 너무 적게 모읍니다.
7. 이벤트 로그는 <strong>SIEM 안에서</strong> 경보가 됩니다(파싱 → 보강 → 분석 규칙). 경보 로그는 보안 도구(IDS, EDR, 방화벽 위협 로그)에서 <strong>이미 경보인 상태로</strong> 도착하므로 다르게 다뤄야 합니다.
8. 분류(Triage)는 "모든 경보"를 "가장 중요한 경보부터"로 바꾸는 일입니다. 열쇠는 <strong>우선순위, 맥락, 속도</strong>입니다. 그래서 많은 SOC가 모든 경보를 SIEM 맥락과 함께 <strong>대기열 하나</strong>에 모으고, 각 도구 콘솔로 한 번에 넘어가는 링크를 붙여 둡니다.

## SOC에서 왜 중요한가 { #why }

이 정의들은 단어 공부처럼 보이지만 실제로 중요한 것을 결정합니다. <strong>무엇에 티켓을 열고</strong> 무엇을 대기열에서 닫을지, 경영진·규제 기관·고객에게 <strong>무엇을 보고할지</strong>(법적인 "사고"는 보고 기한의 시계를 출발시킬 수 있습니다), 그리고 <strong>무엇을 측정할지</strong>. 모든 경보를 "사고"로 세는 SOC는 무섭지만 아무 의미 없는 숫자를 보고하게 되고, 사고를 한 번도 선언하지 않는 SOC는 침해당하는 동안에도 평온해 보입니다.

이벤트와 경보의 흐름도 똑같이 중요합니다. 모든 분석가가 언젠가 이렇게 묻게 됩니다. "이건 왜 울렸지? 이 로그는 어디서 왔지? 왜 패킷이 안 보이지? 왜 같은 경보가 두 개지?" 답은 이벤트가 어떻게 모이고, 어떻게 경보가 되고, 어느 콘솔에서 분류하기로 했는지에 있습니다. 배관을 알아야 대기열이 보여 주는 것을 믿을 수 있고 — 또는 제대로 의심할 수 있습니다.

## 도구 이해하기: 한 장으로 보는 일 { #understanding-tools }

제품 이름을 다 걷어 내면 SOC의 도구들이 하는 일은 하나입니다. <strong>보안에 의미 있는 이벤트를 기록하고, 수상한 것을 경보로 표시하고, 확인된 것을 사고로 처리한다.</strong>

```text
 Endpoints, servers, network, cloud
            |  every observable occurrence
            v
   [ EVENTS ]  -- collected, centralised, parsed, enriched (SIEM)
            |  analytic rules, threat-intel matches, security tools
            v
   [ ALERTS ]  -- triage queue(s): "which one first?"
            |  analyst investigation: true positive?
            v
   [ INCIDENTS ] -- incident management system: scope, contain, eradicate, recover
```

그림을 위에서부터 읽으면: 엔드포인트, 서버, 네트워크, 클라우드에서 관찰 가능한 모든 일이 <strong>이벤트</strong>로 모이고, SIEM에서 모이고·한곳에 정리되고·파싱되고·보강됩니다. 분석 규칙, 위협 인텔리전스 일치, 보안 도구가 그중 일부를 <strong>경보</strong>로 올리고, 경보는 "무엇부터 볼까?"를 정하는 분류 대기열로 갑니다. 분석가가 조사해서 진짜 양성이면 <strong>사고</strong>가 되어 사고 관리 시스템에서 범위 파악, 봉쇄, 제거, 복구를 거칩니다. 이 페이지의 나머지는 이 그림의 화살표를 하나씩 따라 내려갑니다.

## 이벤트·경보·사고의 정의 { #definitions }

여기서 쓰는 정의는 오래 쓰여 온 NIST 사고 처리 지침(SP 800-61)을 따릅니다. IT 서비스 관리용 ITIL 같은 다른 프레임워크는 이 단어들을 다르게 정의하고, 여러분의 도구도 그럴 수 있습니다.

| 용어 | 정의(쉬운 말로) | 일상적인 예 |
| --- | --- | --- |
| <strong>이벤트</strong> | 시스템이나 네트워크에서 관찰할 수 있는 모든 일 | 사용자가 로그온함, 누군가 웹사이트를 엶, DNS 질의가 생김, 서비스가 시작됨 |
| <strong>경보</strong> | 원치 않거나 허가되지 않은 것일 수 있는 관심 대상 이벤트 — SOC에 알려야 할 만큼 흥미로운 것 | IDS가 악성코드 명령·제어 트래픽을 봤다고 함, 2분 동안 로그온 실패 10번, 알려진 악성 도메인이 조회됨 |
| <strong>사고</strong> | 컴퓨터 보안 정책, 사용 정책, 표준 보안 관행의 위반 또는 임박한 위반 위협 | 확인된 악성코드 감염, 훔친 자격 증명으로 로그온한 공격자, 고객 데이터를 개인 클라우드 드라이브로 복사하는 직원 |

표가 숨기고 있는 몇 가지가 있습니다.

- <strong>"경보"는 NIST 용어가 아닙니다.</strong> 사고 처리 지침은 이벤트와 사고(그리고 "전조(Precursor)"와 "지표(Indicator)")를 말합니다. "경보"는 모든 SOC에 필요한 실무용 중간층입니다. 규칙, 도구, 사람이 "봐야 한다"고 표시한 이벤트들이죠.
- <strong>사고는 로그 한 줄이 아니라 판단입니다.</strong> "사고"라고 적힌 로그는 없습니다. 사람이(또는 점점 더 많이, 사람이 믿는 자동화 절차가) 증거를 보고 정책이 위반됐거나 곧 위반된다고 결정하는 것입니다.
- <strong>"임박한 위협"이 중요합니다.</strong> 40개 받은편지함에 도착했지만 아직 아무도 클릭하지 않은 피싱 메일도 사고일 수 있습니다. 위반은 아직 일어나지 않았지만, 손쓰지 않으면 곧 일어납니다.
- <strong>사고는 보통 CIA 3요소를 건드립니다.</strong> 기밀성(Confidentiality, 엉뚱한 사람이 데이터를 봄), 무결성(Integrity, 권한 없이 데이터나 시스템이 바뀜), 가용성(Availability, 시스템이나 데이터를 쓸 수 없음).

### 숫자로 보는 깔때기 { #funnel }

비유 하나. 큰 공항의 보안 검색대를 떠올려 보세요. 터미널을 지나가는 승객 한 명 한 명이 <strong>이벤트</strong>입니다. 하루에 수만 명이고 거의 전부 무해하죠. 검색대가 그중 수백 명에게 삑 소리를 냅니다. 그게 <strong>경보</strong>입니다 — 벨트 버클, 가방에 넣어 둔 노트북, 가끔 주머니칼. 그 삑 소리 중 몇 건만 실제로 규칙을 어겨서 조치가 필요한 것으로 밝혀집니다. 그게 <strong>사고</strong>입니다. 승객을 한 명씩 다 조사하도록 인력을 짜는 공항은 없고, 삑 소리를 무시하는 공항도 없습니다.

같은 깔때기를 가상의 회사 Corvel Logistics(직원 4,000명)의 평범한 한 주에 적용해 보면 이렇습니다.

| 단계 | 주당 건수 | 이 단계에서 일어난 일 |
| --- | --- | --- |
| SIEM에 모인 이벤트 | 약 12,600,000,000 | 모든 로그온, 프로세스, 연결, DNS 질의, 프록시 요청, 클라우드 API 호출 |
| 생성된 경보 | 약 16,800 | 분석 규칙, IDS 시그니처, EDR 탐지, 위협 인텔리전스 일치 |
| 분석가 대기열에 도착한 경보 | 약 2,100 | 자동 중복 제거와 알려진 정상 패턴 억제를 거친 뒤 |
| 사건(Case)으로 올라간 경보 | 약 95 | 분석가가 제대로 조사해야 한다고 판단함 |
| 확인된 사고 | 약 6 | 범용 악성코드 3, 피싱으로 인한 자격 증명 탈취 1, 정책 위반 1(개인 저장소로 데이터 복사), 노출된 테스트 서버 1 |

숫자 속에 교훈이 두 개 숨어 있습니다. 첫째, <strong>단계마다 거의 전부를 버립니다.</strong> 이벤트 약 75만 개당 경보 1개, 경보 약 2,800개당 사고 1건. 그러니 거름망 하나하나가 좋아야 합니다. 둘째, <strong>거름망은 양쪽으로 다 틀릴 수 있습니다.</strong> 너무 민감한 규칙은 대기열을 넘치게 하고(오탐, False Positive), 너무 엄격한 규칙이나 아예 모으지 않은 로그는 사고를 경보 없는 이벤트로 흘려보냅니다(미탐, False Negative). 이 두 가지 실패는 이 과정 뒤쪽의 탐지 정확도와 경보 튜닝 섹션의 주제입니다.

### 실제 예제: 이벤트에서 사고까지 이야기 하나 { #story }

Corvel에서 실 한 가닥을 잡고 세 단계를 끝까지 따라가 봅시다.

<strong>1. 이벤트.</strong> 원격 데스크톱 게이트웨이 `RDG-01`은 인터넷에서 접속할 수 있습니다. 밤사이 이 서버의 Security 로그에 이런 줄이 잔뜩 쌓입니다(핵심 필드만 표시).

```text
EventID: 4625   TimeCreated: 2026-12-02T02:14:07Z   Computer: RDG-01.corvel.example
TargetUserName: s.whitlock   TargetDomainName: CORVEL
Status: 0xC000006D   SubStatus: 0xC000006A
LogonType: 10   IpAddress: 203.0.113.58   IpPort: 0
```

한 줄씩 읽어 봅니다.

- <strong>`EventID: 4625`</strong> — "An account failed to log on"(계정 로그온 실패). 사용자를 인증하려던 컴퓨터에 로그온이 실패할 때마다 기록됩니다. 비밀번호를 추측하면 4625가 쏟아지기 때문에 공격자에게 중요하고, 방어자는 이걸로 무차별 대입(Brute Force)과 비밀번호 스프레이(Password Spraying)를 잡아냅니다.
- <strong>`TargetUserName: s.whitlock`</strong> — 누군가가 로그온하려 한 계정.
- <strong>`Status` / `SubStatus`</strong> — 실패한 이유. `0xC000006A`는 "사용자 이름은 맞는데 비밀번호가 틀림", `0xC0000064`라면 "그런 사용자 없음"입니다. 실제 사용자 이름에 대해 `0xC000006A`가 줄줄이 나온다면 공격자가 이미 유효한 계정 이름을 안다는 뜻입니다.
- <strong>`LogonType: 10`</strong> — RemoteInteractive, 즉 원격 데스크톱 로그온.
- <strong>`IpAddress: 203.0.113.58`</strong> — 시도가 온 곳. 외부 주소입니다.

이 줄 하나하나는 <strong>그냥 이벤트</strong>입니다. 사람들은 하루 종일 비밀번호를 잘못 칩니다.

<strong>2. 경보.</strong> SIEM에 이런 분석 규칙이 있습니다. "<strong>10분 안에 한 출발지 IP에서 서로 다른 계정 5개 넘게, 로그온 실패 20번 넘게</strong>". 02:10부터 02:20 사이에 `203.0.113.58`이 계정 37개에 걸쳐 실패 212번을 만들었습니다. 그래서 규칙이 울리고 <strong>경보</strong>가 생깁니다. "Possible password spraying against RDG-01 from 203.0.113.58". ATT&CK <strong>T1110.003</strong>(Brute Force: Password Spraying) — 계정 잠금 한도에 걸리지 않으려고 흔한 비밀번호 몇 개를 많은 계정에 하나씩 대 보는 수법입니다.

경보는 아직 *질문*일 뿐입니다. 이게 공격인가? 그리고 성공했나? (옛 비밀번호로 계속 접속하려는 잘못 설정된 서비스도 실패를 만들 수 있습니다. 다만 서로 다른 계정 37개에 대해서는 아니겠죠.)

<strong>3. 조사.</strong> 분석가가 같은 출발지 IP의 *성공한* 로그온을 찾아봅니다.

```text
EventID: 4624   TimeCreated: 2026-12-02T02:31:55Z   Computer: RDG-01.corvel.example
TargetUserName: k.baptiste   LogonType: 10   IpAddress: 203.0.113.58
AuthenticationPackageName: Negotiate   ElevatedToken: %%1843
```

<strong>4624</strong>는 "An account was successfully logged on"(계정 로그온 성공)이고, 로그온 대상 컴퓨터에 기록됩니다. `LogonType: 10`은 역시 RDP, `ElevatedToken: %%1843`은 "아니요"(권한 상승 토큰 아님)입니다. 훔친 자격 증명을 쓸 때마다 4624가 생기니 공격자에게 중요하고, 방어자는 이걸로 <strong>누가, 어디에, 어떻게, 어디서</strong> 로그온했는지 봅니다. 여기서는 스프레이 대상 계정 하나가 공격자 IP에서 로그온에 성공했습니다. ATT&CK <strong>T1078</strong>(Valid Accounts)과 <strong>T1021.001</strong>(Remote Services: Remote Desktop Protocol).

이어서 그 세션의 프로세스 생성 이벤트:

```text
EventID: 4688   TimeCreated: 2026-12-02T02:33:10Z   Computer: RDG-01.corvel.example
SubjectUserName: k.baptiste   NewProcessName: C:\Windows\System32\whoami.exe
CommandLine: whoami /groups              ParentProcessName: C:\Windows\System32\cmd.exe

EventID: 4688   TimeCreated: 2026-12-02T02:33:41Z
SubjectUserName: k.baptiste   NewProcessName: C:\Windows\System32\net.exe
CommandLine: net group "Domain Admins" /domain
```

<strong>4688</strong>은 "A new process has been created"(새 프로세스 생성)이고, 명령줄 감사를 켜 두면 전체 명령을 기록합니다. 공격자가 무엇을 하든 프로세스로 돌아야 하니 피할 수 없는 이벤트입니다. 여기서는 급여 담당 직원의 계정이 새벽 2시 33분에 외부 IP에서 `whoami /groups`(<strong>T1033</strong>, System Owner/User Discovery)를 실행하고, Domain Admins 그룹을 나열합니다(<strong>T1069.002</strong>, Permission Groups Discovery: Domain Groups). 침입자가 "내가 지금 어디에 있고, 다음에 누구를 노려야 하나"를 알아내는 전형적인 첫걸음입니다.

<strong>4. 사고.</strong> 정책이 위반됐습니다. 허가되지 않은 누군가가 직원의 자격 증명으로 로그온해 있습니다(기밀성과 무결성이 위험). 분석가는 <strong>사고를 선언</strong>하고, 사고 관리 시스템에 사건을 열고, 봉쇄로 넘어갑니다. 계정을 비활성화하고 비밀번호를 재설정하고, 세션을 끊고, IP를 차단하고, 스프레이 대상이 된 다른 모든 계정에 성공한 로그온이 있는지 확인하고, 02:33 이후 침입자가 한 일을 찾습니다.

단계마다 무엇이 바뀌었는지 보세요. <strong>같은 종류의 로그</strong>(Windows Security 이벤트)가 처음엔 이벤트였고, 그다음엔 경보의 일부였고, 마지막엔 사고의 증거였습니다. 차이는 로그가 아니라 <strong>그 로그에 대해 우리가 아는 것</strong>입니다.

## 이벤트 수집 { #event-collection }

모으는 로그의 대부분은 <strong>이벤트</strong>입니다. 무슨 일이 있었다는 기록일 뿐, 그게 나쁜지에 대한 판단은 들어 있지 않습니다. Corvel의 평범한 로그 다섯 개를 필드별로 읽어 봅시다.

<strong>Sysmon 이벤트 3 — 네트워크 연결(Windows 엔드포인트):</strong>

```text
Network connection detected:
UtcTime: 2026-12-02 16:16:16.054
ProcessId: 8012
Image: C:\Users\m.oduya\AppData\Local\Programs\chatapp\chatapp.exe
User: CORVEL\m.oduya
Protocol: tcp
SourceIp: 10.10.14.61
SourceHostname: WS-OPS-061.corvel.example
SourcePort: 60201
DestinationIp: 198.51.100.120
DestinationPort: 443
DestinationPortName: https
```

Sysmon 이벤트 3은 프로세스가 네트워크 연결을 만들 때 생깁니다(Sysmon 설정에 포함돼 있다면). `Image`는 프로그램, `User`는 그걸 돌리는 계정, `SourceIp`/`SourcePort`는 내 쪽 끝, `DestinationIp`/`DestinationPort`는 상대 쪽 끝입니다. 여기선 채팅 앱이 HTTPS 연결을 합니다. 완전히 정상이죠. 이 이벤트의 가치는, 언젠가 *이상한* 프로그램이 연결을 만들면 같은 이벤트가 그게 어떤 프로그램인지 알려 준다는 데 있습니다.

<strong>Linux 인증 로그(`/var/log/auth.log`):</strong>

```text
Dec  2 08:54:56 web-lnx-03 CRON[16355]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
```

시각, 호스트 `web-lnx-03`, 프로그램과 프로세스 ID(`CRON[16355]`), 인증 모듈(`pam_unix`)과 그걸 쓰는 서비스(`cron:session`), 그리고 메시지 — `root`로 세션이 열렸다. 예약 작업 관리자 cron이 예약된 작업을 root로 시작한 것으로, 대부분의 서버에서 몇 분마다 일어납니다.

<strong>Squid 프록시(`access.log`, 기본 형식):</strong>

```text
1796228096.315    315 10.10.14.61 TCP_MISS/301 412 GET http://www.news-portal.example/story/4471 - HIER_DIRECT/198.51.100.20 text/html
```

순서대로: 밀리초까지 있는 Unix 타임스탬프, 걸린 시간(315 ms), 클라이언트 IP, 캐시 결과와 HTTP 상태(`TCP_MISS` = 캐시에 없었음, `301` = 영구 이동), 클라이언트에게 보낸 바이트(412), 메서드(`GET`), URL, 사용자 이름(`-` = 인증 안 함), 가져온 방법(`HIER_DIRECT` = 원래 서버에서 바로)과 그 서버의 IP, 콘텐츠 유형. 누군가 뉴스 기사를 읽었습니다.

<strong>Apache 웹 서버(`access.log`, combined 형식):</strong>

```text
198.51.100.77 - - [02/Dec/2026:02:35:54 +0000] "GET / HTTP/1.1" 200 34374 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
```

클라이언트 IP, 옛 `identd` 신원과 인증된 사용자를 뜻하는 대시 두 개(둘 다 안 씀), 시간대 오프셋이 붙은 시각, 요청 줄(메서드, 경로, 프로토콜), 상태 `200`(OK), 응답 크기(바이트), `Referer`(`-` = 없음), `User-Agent`(Windows의 Firefox 브라우저). 방문자가 홈페이지를 열었습니다.

<strong>BIND DNS 서버(질의 로그):</strong>

```text
02-Dec-2026 15:12:28.104 queries: info: client @0x7f3a2c 10.10.14.61#38595 (portal.corvel.example): query: portal.corvel.example IN A +E(0)K (10.20.0.53)
```

시각, 로그 분류(`queries`)와 심각도(`info`), 클라이언트 IP와 출발지 포트(`10.10.14.61#38595`), 물어본 이름, 클래스와 유형(`IN A` = IPv4 주소), 플래그(`+` = 재귀 요청, `E(0)` = EDNS 버전 0 사용, `K` = DNS 쿠키를 보냄), 질의를 받은 서버 주소. 워크스테이션이 사내 포털 주소를 찾았습니다.

다섯 개 모두 그 자체로는 흥미롭지 않습니다. <strong>한곳에 모이고 처리된 뒤에야</strong> 흥미로워집니다. 필드로 파싱되고, 보강되고(이 IP가 위협 목록에 있나? 이 호스트가 서버인가? 이 사용자가 전에 이런 일을 한 적이 있나?), 다른 로그와 상관 분석되고, 분석 규칙과 대조됩니다. 그게 SIEM의 일이고, 거기서 일부 이벤트가 <strong>경보로 올라갑니다</strong>.

## 얼마나 모아야 하나? { #how-much }

데이터가 많을수록 탐지에 도움이 된다면 왜 전부 모으지 않을까요? "전부 모으기"에는 비용이 세 가지 있기 때문입니다.

1. <strong>돈.</strong> 대부분의 SIEM은 들어오거나 저장되는 양에 따라 요금을 매기거나, 양에 따라 커지는 하드웨어가 필요합니다.
2. <strong>속도.</strong> 검색할 때마다 더 많은 데이터를 읽어야 하니 더 오래 걸립니다. 사고 대응 중이라면 아픕니다.
3. <strong>잡음.</strong> 많은 소스의 기본 로깅 설정은 가치가 낮은 기록을 엄청나게 쏟아냅니다. 건초 더미가 커질수록 바늘 찾기는 더 어렵고, 느리고, 비싸집니다.

그래서 목표는 <strong>보안에 의미 있는(Security-Relevant)</strong> 로그를 모으는 것입니다. 보안 문제를 탐지하거나 조사하는 데 도움이 되는 것이면 무엇이든요. 그리고 어떤 부분이 아무 가치도 없다는 걸 보여 줄 수 있으면 잘라 내세요. 실제로 대부분의 팀은 <strong>필요 없는 건 너무 많이, 필요한 건 너무 적게</strong> 모읍니다. 제대로 하려면 세 가지 지식이 필요합니다. 로깅이 어떻게 작동하는지, 무엇을 모을 수 있는지, 그리고 어떤 공격을 맞을 가능성이 높고 그 공격이 어떤 증거를 남기는지(이건 위협 인텔리전스에서 옵니다). 공격도 로깅 기능도 계속 바뀌니 움직이는 과녁입니다.

### 실제 예제: 수집 결정표 { #worksheet }

Corvel의 SIEM 라이선스는 하루 약 600 GB까지인데 지금 720 GB를 넣고 있습니다. 아무 데나 자르는 대신, SOC가 큰 소스마다 용량, 쓰임새, 결정을 적습니다(비용은 가상 값으로 핫 검색 계층 GB당 $0.90, 싼 보관 계층 GB당 $0.05로 가정).

| 소스 | GB/일 | 보안 가치 | 결정 |
| --- | --- | --- | --- |
| 워크스테이션 4,200대 전부의 Windows <strong>5156</strong>(필터링 플랫폼이 연결을 허용함) | 165 | 낮음: 연결이 허용됐다는 것만 말함. 관심 있는 트래픽은 Sysmon 3이 연결 *그리고 프로세스까지* 이미 줌 | <strong>워크스테이션에서는 버림</strong>, 도메인 컨트롤러는 유지 |
| 파일 서버의 Windows <strong>4663</strong>(객체 접근 시도) | 95 | 중간: 민감한 공유 폴더에만 쓸모 있음 | <strong>기밀 데이터에 감사 규칙(SACL)이 걸린 공유 6개만 유지</strong> |
| 내부 방화벽 "허용" 로그(동서 트래픽) | 180 | 중간: 조사엔 필요, 경보엔 거의 안 씀 | <strong>보관 계층으로 보냄</strong>, 핫 계층엔 NetFlow 요약만 |
| 운송 계획 시스템의 애플리케이션 디버그 로그 | 55 | 낮음 | <strong>버림</strong>, 감사 로그(2 GB)는 유지 |
| 명령줄이 포함된 Windows <strong>4688</strong> | 7 | 높음: 모든 프로세스 시작 | 유지 |
| PowerShell <strong>4104</strong> 스크립트 블록 로깅 | 3 | 높음: 실제로 실행된 코드 | 유지 |
| Zeek `conn`, `dns`, `http`, `ssl` 로그 | 70 | 높음 | 유지 |
| 프록시 로그 | 40 | 높음 | 유지 |
| EDR 경보와 선별된 텔레메트리 | 25 | 높음 | 유지 |
| Microsoft Entra ID 로그인·감사 로그 | 0(안 모으고 있었음!) | 높음: 클라우드 아이덴티티는 주요 공격 경로 | <strong>추가</strong>(약 4 GB) |
| 인터넷에 노출된 서버의 Linux `auditd` | 0(안 모으고 있었음!) | 높음: 노출된 서버의 명령 실행 | <strong>추가</strong>(약 6 GB) |

두 가지 Windows "용량 함정"이 무엇인지 봅시다.

- <strong>5156</strong> — "The Windows Filtering Platform has permitted a connection"(Windows 필터링 플랫폼이 연결을 허용함). "Filtering Platform Connection" 감사가 켜져 있으면 허용된 네트워크 연결마다 기록됩니다. 출발지, 목적지, 포트, 애플리케이션을 보여 주니 좋아 보이지만, 바쁜 워크스테이션에서는 시간당 수만 개가 될 수 있습니다. 이걸 켠 방어자는 대개 보관할 여력이 없어서 결국 끄기 때문에, 공격자는 이 이벤트를 별로 걱정하지 않습니다.
- <strong>4663</strong> — "An attempt was made to access an object"(객체 접근 시도). 감사 규칙(SACL)이 걸린 파일, 폴더, 레지스트리 키에 누군가 접근하면 기록됩니다. 급여 폴더를 누가 읽었는지 추적할 때는 귀중하지만, 드라이브 전체에 감사를 걸면 이 이벤트에 빠져 죽습니다.

결과: 핫 계층 용량이 하루 720 GB에서 약 335 GB로 줄고, 보관 계층이 하루 180 GB를 싸게 보관하고, <strong>빠져 있던 가치 높은 소스</strong> 두 개가 추가됩니다. 교훈은 "덜 모아라"가 아니라 <strong>"의도를 갖고 모아라"</strong>입니다. 탐지나 조사에 가치가 없는 건 자르고, 크지만 쓸모 있는 데이터는 싼 저장소로 옮기고, 중요한 빈틈은 채우세요.

**[보충]** 소스를 버리기 전에 두 가지를 확인하세요. 그걸 쓰는 분석 규칙이나 대시보드가 있는지(규칙 모음에서 그 인덱스나 이벤트 코드를 검색), 그리고 최근 6–12개월의 조사에서 그게 필요했는지(사건 기록을 검색). "아무도 그걸로 경보를 안 건다"와 "아무도 그게 필요 없다"는 같은 말이 아닙니다.

## 이벤트 로그 흐름 { #event-log-flow }

평범한 이벤트는 이렇게 이동합니다.

```text
 Network events (Zeek, firewall, proxy, DNS)  --\
                                                  >-->  SIEM  --> [ enrichment + analytic rules ] --> ALERT --> triage queue --> incident management system
 Endpoint events (Windows, Sysmon, Linux, EDR) --/       (parse, normalise, store, search)
```

1. 엔드포인트에서 <strong>무슨 일이 일어나거나</strong> 네트워크를 무언가가 지나가고, 도구가 그걸 로그로 기록합니다.
2. 로그가 <strong>수집되어 한곳에 모입니다</strong>(에이전트, syslog, 수집기, API 커넥터를 거쳐 SIEM으로).
3. SIEM이 로그를 필드로 <strong>파싱</strong>하고, 필드 이름을 <strong>정규화</strong>하고, <strong>보강</strong>합니다. 자산 소유자와 중요도, 사용자 부서, IP의 위치 정보, 위협 인텔리전스 일치 같은 맥락을 붙이는 거죠.
4. <strong>분석 규칙(Analytic Rule)</strong> — 탐지 팀이 쓴 관심 조건 — 이 흐름 위에서(또는 일정에 따라) 돕니다. 대부분의 이벤트는 아무것에도 걸리지 않고 검색용으로 그냥 저장됩니다.
5. 이벤트(또는 이벤트 패턴)가 걸리면 SIEM이 <strong>경보를 올립니다</strong>. 걸린 로그와 그걸 수상하게 보이게 만든 추가 정보(어떤 규칙, 어떤 위협 인텔리전스 항목, 어떤 임계값)가 <strong>분류 대기열</strong>로 갑니다.
6. 분석가가 살펴보고, 진짜라면 <strong>사고 관리 시스템</strong>으로 사건을 넘깁니다.

## 경보 수집: 이미 경보인 로그 { #alert-collection }

머릿속에서 두 가지를 나눠 두세요. <strong>로그</strong>와 <strong>그 로그가 나타내는 것</strong>. 많은 로그가 이벤트를 나타내지만, IDS, EDR, 방화벽의 위협 방지 엔진 같은 <strong>보안 장비</strong>의 로그는 흔히 <strong>경보</strong>를 나타냅니다. 도구가 트래픽이나 파일을 알려진 악성 활동 목록과 *이미* 대조한 결과이기 때문입니다.

<strong>`fast.log`에 남은 Suricata 경보(Snort도 쓰는 한 줄 형식):</strong>

```text
12/02/2026-06:22:52.879193  [**] [1:1000123:2] LOCAL MALWARE Fake browser update payload request [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 10.10.14.61:51046 -> 203.0.113.47:80
```

- `12/02/2026-06:22:52.879193` — 패킷을 본 시각(월/일/연도, 마이크로초까지).
- `[1:1000123:2]` — <strong>생성기 ID : 시그니처 ID : 개정 번호</strong>. 생성기 1은 일반 규칙 엔진, `1000123`은 규칙 고유 번호(1,000,000 이상은 직접 쓴 로컬 규칙용으로 비워 둔 범위), `2`는 그 규칙의 두 번째 버전이라는 뜻입니다.
- `LOCAL MALWARE Fake browser update payload request` — 규칙의 메시지. 규칙 작성자가 무엇을 탐지한다고 말하는지. 공개 규칙 모음은 `ET MALWARE`, `ET POLICY` 같은 접두어로 규칙을 묶습니다.
- `[Classification: A Network Trojan was detected]`와 `[Priority: 1]` — 규칙의 분류와 우선순위(1이 가장 심각).
- `{TCP} 10.10.14.61:51046 -> 203.0.113.47:80` — 프로토콜, 출발지 IP와 포트, 목적지 IP와 포트. 내부 호스트 `10.10.14.61`이 요청을 보냈습니다.

<strong>같은 경보를 Suricata EVE JSON으로</strong> — 맥락을 훨씬 많이 담고 있어서 대부분의 SOC가 SIEM으로 보내는 형식입니다.

```json
{"timestamp":"2026-12-02T06:22:52.879193+0000","flow_id":1499012873345612,"in_iface":"ens5",
 "event_type":"alert","src_ip":"10.10.14.61","src_port":51046,"dest_ip":"203.0.113.47","dest_port":80,"proto":"TCP",
 "alert":{"action":"allowed","gid":1,"signature_id":1000123,"rev":2,
          "signature":"LOCAL MALWARE Fake browser update payload request",
          "category":"A Network Trojan was detected","severity":1},
 "http":{"hostname":"update-check.velvet-cdn.example","url":"/chrome/update.zip",
         "http_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64)","http_method":"GET"}}
```

새로 생긴 것들: `flow_id`(같은 연결의 `flow`, `http` 기록과 이 경보를 이어 줌), `in_iface`(이걸 본 센서 인터페이스), `event_type: alert`(EVE는 같은 파일에 `dns`, `http`, `tls`, `flow` 같은 경보 아닌 이벤트도 씀), `alert.action: allowed`(IDS는 지켜보기만 함. 막은 IPS라면 `blocked`라고 씀), 그리고 호스트 이름과 URL이 담긴 `http` 블록 — 규칙이 걸린 "이유"입니다. 규칙이 의심하는 것을 ATT&CK로 보면 <strong>T1189</strong>(Drive-by Compromise), 사용자가 그 "업데이트"를 실행하면 <strong>T1204.002</strong>(User Execution: Malicious File)로 이어집니다.

<strong>차세대 방화벽(NGFW) 위협 로그(단순화한 key=value 형식):</strong>

```text
Dec  2 09:50:48 fw-edge-01 type=THREAT subtype=url src=10.10.22.40 dst=198.51.100.84 dport=80 user=CORVEL\j.ferreira app=web-browsing action=block-url url="get-update.velvet-cdn.example/install/ws.zip" category=malware severity=informational direction=client-to-server
```

`type=THREAT subtype=url` — 일반 트래픽 로그가 아니라 방화벽의 URL 필터링 엔진에서 나온 기록, `src`/`dst`/`dport` — 누가 어디로 연결했나, `user` — 방화벽이 사용자를 앎(디렉터리 연동 덕분), `app=web-browsing` — 방화벽이 알아본 애플리케이션, `action=block-url` — 방화벽이 <strong>막았음</strong>, `url`과 `category=malware` — URL이 벤더의 악성코드 분류에 걸림. `severity=informational`을 눈여겨보세요. 벤더는 성공적으로 막은 걸 낮은 심각도로 매기지만, 분류하는 입장에서는 `10.10.22.40`이 *왜* 악성코드 사이트에서 zip을 내려받으려 했는지 여전히 알고 싶습니다.

이벤트 로그와 경보 로그 둘 다 SIEM으로 가지만, 경보 로그는 <strong>이미</strong> 악성 활동 목록과 대조된 것이라서 다르게 다뤄야 합니다. SOC는 정해야 합니다. 분석가가 IDS 자체 콘솔에서 먼저 분류하고 확인된 것만 넘길까? 모든 경보 로그를 SIEM으로 바로 보낼까? 일부는 대응을 시작하도록 티켓 시스템으로 곧장 보낼까? 맞는 답이 여러 개 있고, 아래에서 다룹니다.

## 경보 분류 { #alert-triage }

SIEM 자체 규칙이든 보안 도구든, 생성된 모든 경보는 <strong>분류 대기열</strong>로 갑니다. 전형적인 분류 화면은 최근 울린 경보를, 각각 몇 번 울렸는지, 어디서 왔는지, 평가된 심각도 등과 함께 보여 줍니다.

```text
 Status   Count  Severity  Rule / alert name                                     Source        First seen   Last seen
 NEW        212  high      Possible password spraying against RDG-01              SIEM rule     02:10        02:20
 NEW          1  critical  Credential dumping tool detected on SRV-FS-02          EDR           03:47        03:47
 NEW         58  medium    LOCAL MALWARE Fake browser update payload request      Suricata      06:22        08:41
 NEW          9  low       ET POLICY curl User-Agent outbound                     Suricata      05:02        09:15
 NEW          3  medium    Login from new country for c.marsh                     SIEM rule     07:12        07:19
 NEW          1  info      URL blocked: malware category (10.10.22.40)            Firewall      09:50        09:50
```

좋은 대기열은 목록만 보여 주지 않습니다. 분석가가 <strong>가장 중요한 상황을 먼저 보도록</strong> 도와서, 언제든 가장 우선순위 높은 것을 집어 처리할 수 있게 합니다. 분류의 성공에는 열쇠가 세 개 있습니다.

- <strong>우선순위(Prioritisation)</strong> — 대기열(과 분석가)은 도착 순서가 아니라 얼마나 위험한지로 경보를 줄 세워야 합니다.
- <strong>맥락(Context)</strong> — 경보마다 판단에 필요한 정보(자산, 사용자, 이력, 관련 경보)가 콘솔 다섯 개 너머가 아니라 바로 손에 있어야 합니다.
- <strong>속도(Speed)</strong> — "경보 울림"에서 "사람이 봄"까지의 시간이 짧아야 합니다. 특히 중요한 경보일수록.

어떤 SOC는 모든 경보를 대기열 하나에 모으고, 어떤 SOC는 각각 따로 처리해야 하는 대기열 여러 개를 운영합니다.

## 성공적인 분류의 모습 { #successful-triage }

분류를 입력, 출력, 목표가 있는 작은 시스템으로 생각해 보세요.

- <strong>입력:</strong> 모든 소스의 경보.
- <strong>출력:</strong> 순위가 매겨진 경보 — 가장 우선순위 높은 것이 맨 위.
- <strong>목표:</strong> 가장 중요한 경보, 가장 위험한 공격(중요한 시스템, 데이터, 사용자를 노리는 것)을 쉽게 알아보게 하기, 그리고 대기열 크기를 감당할 수 있게 유지하기.

전형적인 SOC 분석가의 일은 여기서 시작합니다. 분석가는 탐지된 악성일 수도 있는 활동 전부를 훑으며 <strong>지금 당장</strong> 가장 급한 것이 무엇인지 정합니다. 판단 기준은 보통 이렇습니다.

1. <strong>공격이 이미 얼마나 진행됐을 수 있나</strong> — 스프레이 뒤의 로그온 성공은 스프레이보다 더 나아간 단계이고, 데이터가 나가는 건 피싱 메일 도착보다 더 나아간 단계입니다.
2. <strong>공격받는 시스템이 얼마나 중요한가</strong> — 도메인 컨트롤러나 급여 서버가 키오스크보다 앞섭니다.
3. <strong>관련 계정의 권한이 얼마나 높은가</strong> — 관리자 계정이 손님 계정보다 앞섭니다.
4. <strong>독특하거나 표적 공격처럼 보이나</strong> — 손으로 다듬은 일회성 공격이 인터넷의 모두를 훑는 스캔보다 앞섭니다.

뛰어난 분석가는 공격이 보통 어떻게 진행되는지, *자기* 환경에서 공격자가 다음에 어디로 갈지, 공격자가 쓰는 전술·기법·절차(TTP)에 대한 지식으로 순위를 매깁니다. 순위가 정해지면 맨 위의 것을 골라 조사하고 검증합니다.

### 실제 예제: 위 대기열에 순위 매기기 { #ranking }

Corvel의 SIEM은 돕기 위해 간단한 우선순위 점수를 붙입니다(실제 제품 언어가 아닌 의사 논리).

```text
priority = rule_severity            # info 0, low 1, medium 2, high 3, critical 4
         + asset_criticality        # 0 workstation/kiosk, 1 server, 2 crown jewel (DC, payroll, file server with confidential data)
         + account_privilege        # 0 none/standard, 1 privileged, 2 domain/global admin
         + progression_bonus        # +2 if a related alert shows success (logon, execution, exfiltration)
         + uniqueness_bonus         # +1 if the rule has fired fewer than 3 times this month across the estate
```

한 줄씩: 규칙 심각도(info 0점 ~ critical 4점), 자산 중요도(워크스테이션·키오스크 0, 서버 1, 핵심 자산 — DC, 급여, 기밀 데이터가 있는 파일 서버 — 2), 계정 권한(일반 0, 특권 1, 도메인·전역 관리자 2), 진행 가산점(관련 경보가 성공 — 로그온, 실행, 유출 — 을 보여 주면 +2), 독특함 가산점(이번 달 전체 환경에서 그 규칙이 3번 미만 울렸으면 +1). 여섯 경보에 적용하면(SIEM 보강이 아는 정보와 함께):

| 경보 | 심각도 | 자산 | 계정 | 진행 | 독특함 | 점수 | 순위 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `SRV-FS-02`의 자격 증명 덤프 | 4 | 2(기밀 데이터가 있는 파일 서버) | 1(서비스 관리자) | +2(도구 실행됨) | +1 | <strong>10</strong> | 1 |
| `RDG-01` 대상 비밀번호 스프레이 | 3 | 1 | 0 | +2(같은 IP에서 4624 성공) | 0 | <strong>6</strong> | 2 |
| 가짜 브라우저 업데이트(58건) | 2 | 0 | 0 | 0(아직 다운로드 완료 없음) | +1 | <strong>3</strong> | 3 |
| `c.marsh`의 새 국가 로그인 | 2 | 0 | 0 | 0 | 0 | <strong>2</strong> | 4 |
| curl User-Agent 외부 통신 | 1 | 1 | 0 | 0 | 0 | <strong>2</strong> | 5 |
| 차단된 URL: 악성코드 분류 | 0 | 0 | 0 | 0 | +1 | <strong>1</strong> | 6 |

결과를 비판적으로 읽어 보세요. 자격 증명 덤프 경보가 맨 앞인 건 맞습니다. 비밀번호를 빼내는 도구가 기밀 데이터가 있는 서버에서 *이미 실행됐으니까요*. 스프레이 경보는 "인터넷에 노출된 서비스라면 다 받는 잡음"에서 2위로 올라왔는데, 순전히 보강이 그것을 <strong>성공한</strong> 로그온과 이어 줬기 때문입니다 — 앞에서 본 그 이야기죠. 점수는 도우미일 뿐 판결이 아닙니다. `c.marsh`가 재무 이사이고 그의 "새 국가" 로그인이 스프레이 몇 분 뒤였다는 걸 알아챈 분석가라면 그 경보를 바로 위로 올릴 겁니다. 순위 매기기는 분석 파트의 경보 분류 섹션에서 훨씬 깊이 다룹니다.

## 어디서 분류하나? 경보 로그 흐름의 선택지 { #alert-flow-options }

경보는 <strong>흔히 두 곳</strong>에서 생깁니다.

1. <strong>개별 보안 도구(Point Product)</strong> — IDS, EDR, 이메일 보안, 방화벽 위협 엔진. 각자 경보를 만들고 대개 <strong>자기만의 콘솔과 대기열</strong>이 있어서, 분석가가 로그인해서 경보를 직접 처리할 수 있습니다. 이 도구들은 상관 분석과 장기 기록을 위해 경보를 SIEM에도 보내야 *하지만*, 그건 <strong>분석가가 실제로 어디서 보고 분류하느냐</strong>와는 별개의 문제입니다.
2. <strong>SIEM 자체</strong> — 이벤트 위에서 도는 분석 규칙으로. Windows 호스트의 로그온 실패 여러 번은 하나하나가 그냥 이벤트지만, SIEM이 그 패턴을 알아보고 경보를 만들고, 그 경보는 SIEM 안에 있습니다.

```text
   Monitoring tools with their own alert consoles            Events
   (IDS, EDR, email security, NGFW)                             |
         |  security tool alerts                                v
         +-----------------------------------------------> SIEM + analytic rules
                                                              |  SIEM-generated alerts
                                                              v
                                    All alerts (in the SIEM, or further downstream in SOAR / incident management)

   Where do you triage?   1. Each point product separately, plus the SIEM?
                          2. Everything in the SIEM?
                          3. Everything in another tool (SOAR, incident management)?
```

그림 아래쪽의 질문이 핵심입니다. 어디서 분류할 건가? 1) 개별 도구마다 따로, 그리고 SIEM도? 2) 전부 SIEM에서? 3) 전부 다른 도구(SOAR, 사고 관리 시스템)에서?

### 두 선택지 비교 { #options-compared }

| | 선택지 1: 각 도구의 콘솔에서 분류 | 선택지 2: 통합 대기열 하나(SIEM, SOAR, 사고 관리) |
| --- | --- | --- |
| <strong>분석 화면</strong> | 맞춤형: 예를 들어 패킷 캡처 도구는 패킷 내용을 보여 주고 파일을 추출함, EDR은 프로세스 트리를 보여 줌 | 범용: SIEM은 패킷이나 프로세스 트리를 같은 방식으로 못 보여 줌 |
| <strong>우선순위 보기</strong> | 어려움: 대기열 네 개를 머릿속에 들고 있어야 하고, 가장 위험한 게 어디 있는지 쉽게 알 수 없음 | 쉬움: 모든 것을 한곳에서 비교하고 줄 세움 |
| <strong>맥락</strong> | 그 도구가 아는 것뿐 | SIEM이 아는 전부: 다른 데이터 소스, 자산·사용자 보강, 위협 인텔리전스 |
| <strong>정확도(Fidelity)</strong> | 각 도구의 경보가 따로 놂 | 경보를 <strong>합쳐서</strong> 더 정확한 경보 하나로 만들 수 있음(같은 호스트의 IDS 탐지 + 엔드포인트 이벤트 + 위협 인텔리전스 일치) |
| <strong>자동화</strong> | 도구별로, 있다면 | SOAR 플랫폼에 밀어 넣은 경보로 자동 보강과 대응을 시작할 수 있음 |
| <strong>주된 단점</strong> | 대기열이 여러 개라 우선순위를 놓침 | 경보 종류별 맞춤 화면이 없음 |

대부분의 팀이 <strong>선택지 2</strong>를 고릅니다. 이유는 둘입니다. <strong>우선순위를 판단할 곳이 하나</strong>라는 것(그게 분류의 핵심이니까), 그리고 <strong>맥락과 정확도</strong> — SIEM은 IDS가 말한 것과 엔드포인트가 기록한 것을 합쳐서 중간 경보 두 개를 정확도 높은 경보 하나로 바꿀 수 있습니다. 각 도구의 전용 화면을 잃는다는 단점은 보통 <strong>딥 링크(Deep Link)</strong>로 해결합니다. 통합 대기열의 모든 경보에 원래 도구 콘솔의 같은 경보를 여는 링크를 달아 두면, 패킷이나 프로세스 트리가 필요할 때 클릭 한 번으로 넘어갈 수 있습니다.

### 실제 예제: 통합 대기열에서의 상관 분석 { #correlation }

06:22에 Suricata가 `10.10.14.61`에 대해 "Fake browser update payload request"를 올렸습니다. 그것만 보면 중간 심각도의 네트워크 경보입니다. 사용자가 정말로 뭔가를 내려받아 실행했을까? SIEM에서 상관 규칙이 같은 호스트의 15분 안 엔드포인트 이벤트와 이것을 묶습니다.

```text
06:22:52  Suricata alert     10.10.14.61 -> update-check.velvet-cdn.example /chrome/update.zip
06:23:30  Sysmon 11          WS-OPS-061  C:\Users\m.oduya\Downloads\update.zip created by chrome.exe
06:24:02  Sysmon 1 / 4688    WS-OPS-061  wscript.exe "C:\Users\m.oduya\Downloads\update\Update.js"   parent: explorer.exe
06:24:05  Sysmon 3           WS-OPS-061  wscript.exe -> 203.0.113.47:443
```

합쳐진 경보는 이렇게 읽힙니다. "<strong>네트워크 IDS 탐지 뒤에 다운로드한 파일에서 스크립트가 실행되고 `wscript.exe`가 외부로 연결함</strong>". Sysmon 11("File created", 파일 생성)은 zip이 `Downloads`에 떨어진 걸, Sysmon 1 / 이벤트 4688(프로세스 생성)은 Windows Script Host가 압축을 푼 zip 안의 JavaScript 파일을 실행한 걸 보여 줍니다 — 흔한 가짜 업데이트 수법으로, <strong>T1204.002</strong>(User Execution) 뒤의 ATT&CK <strong>T1059.007</strong>(Command and Scripting Interpreter: JavaScript)입니다. Sysmon 3은 스크립트 자신이 인터넷과 통신하는 걸 보여 줍니다. IDS 콘솔도, EDR 콘솔도 혼자서는 이 이야기를 이렇게 빨리 들려주지 못합니다. 이것이 통합 대기열을 지지하는 논리입니다 — 물론 Suricata(패킷용)와 EDR(전체 프로세스 트리용)로 돌아가는 딥 링크와 함께.

**[보충]** 어느 쪽을 고르든 문서로 남기세요. 실제로 있는 실패 패턴: SOC가 "전부 SIEM에서 분류한다"고 정했는데, 한 도구의 경보가 전달되지 않고 있었고(연동이 고장 났거나, 아무도 연결하지 않은 새 제품), 그 도구의 콘솔에는 몇 달 동안 아무도 모르게 경보가 쌓였습니다. 점검을 하나 더하세요. 보안 도구마다, 자기 콘솔의 경보 수와 여러분 대기열에 도착하는 경보 수가 맞는지 확인하는 것입니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    이벤트 → 경보 → 사고의 깔때기는 여전히 SOC 업무의 뼈대이고, 정의도 여전히 맞습니다. 이벤트는 관찰 가능한 일, 경보는 주목하라고 표시된 일부, 사고는 사람이 판단하는 확인된(또는 임박한) 정책 위반입니다. "보안에 의미 있는 데이터를 의도를 갖고 모아라"는 여전히 옳은 규칙이고, 데이터 양과 SIEM 비용이 커지면서 더 중요해졌습니다. SIEM은 여전히 파싱, 보강, 분석 규칙을 통해 이벤트가 경보가 되는 곳이고, 보안 도구는 여전히 자기 경보를 만들며, 대부분의 SOC는 여전히 각 도구로 돌아가는 딥 링크를 단 통합 대기열 하나를 고릅니다. 우선순위, 맥락, 속도는 여전히 분류의 열쇠입니다.

!!! info "[변경됨] 바뀐 점"
    - **NIST가 사고 처리 지침을 교체했습니다.** SP 800-61 Revision 3(2025년 4월)이 2012년의 Revision 2를 대체했고, 이제 CSF 2.0 커뮤니티 프로필입니다. 사고 대응을 CSF 2.0의 여섯 기능(Govern, Identify, Protect, Detect, Respond, Recover)으로 설명하고, 옛 4단계 생애주기를 거기에 대응시킵니다. 이벤트는 여전히 컴퓨팅 자산이 관련된 관찰 가능한 모든 일로 정의하고, *부정적(Adverse)* 이벤트(나쁜 결과가 따르는 것)에 초점을 맞추며, 사고 정의는 미국 연방법(FISMA)에서 가져옵니다. 정보나 시스템의 기밀성·무결성·가용성을 실제로 또는 임박하게 위태롭게 하는 일, 또는 법·보안 정책·사용 정책의 위반이나 임박한 위반 위협. 이 페이지의 생각은 그대로이고, 표현이 더 넓어졌습니다.
    - **벤더의 "incident"는 흔히 "묶인 경보"를 뜻합니다.** Microsoft Defender XDR과 Microsoft Sentinel에서 "incident"는 관련 경보를 조사용으로 묶는 그릇이고, 아무도 확인하기 전에 자동으로 만들어집니다. 다른 XDR·SIEM 제품도 "case"나 "attack story"로 같은 일을 합니다. 보고서에서는 제품의 incident 수를 세지 말고 "확인된 사고" 같은 별도 상태를 두세요.
    - **계층형 저장 덕분에 "얼마나 모을지"가 더 섬세해졌습니다.** 대부분의 SIEM이 비싼 핫 검색 계층 옆에 싼 보관·데이터 레이크 계층을 제공하고(예: Microsoft의 Sentinel 데이터 레이크), 보안 데이터 파이프라인 도구가 수집 전에 데이터를 거르고 경로를 정합니다. 이제 결정은 "유지냐 버리냐"만이 아니라 "어느 계층이냐"입니다.
    - **오픈소스 분류 플랫폼도 바뀌었습니다.** Security Onion 3.0(2026년 3월 출시)은 새 화면을 들여왔고, 전체 패킷 캡처를 Suricata로 옮겼으며(Stenographer 대체), Oracle Linux 9에서만 돕니다. 2.4 버전은 2026년 10월 1일에 지원이 끝났습니다. 그 Alerts와 Detections 화면은 여기서 설명한 대기열을 그대로 연습하기 좋은 무료 환경입니다.
    - **MITRE ATT&CK가 전술 하나를 재구성했습니다.** 버전 19(2026년 4월)가 Defense Evasion을 <strong>Stealth</strong>와 <strong>Defense Impairment</strong> 두 전술로 나눴고, 일부 기법 ID를 교체했습니다(예: Impair Defenses T1562가 폐기되고 T1685 Disable or Modify Tools 같은 새 기법으로 대체). 현재 버전은 v20(2026년 10월)입니다. 경보나 규칙에 ATT&CK 태그를 달아 두었다면 현재 버전과 대조해 보세요. 이 페이지에서 쓴 기법(T1110.003, T1078, T1021.001, T1033, T1069.002, T1189, T1204.002, T1059.007)은 영향을 받지 않습니다.
    - **AI 분류 에이전트가 대기열에 들어왔습니다.** 많은 SIEM, XDR, SOAR 제품이 경보를 요약하고, 보강하고, 판정을 제안하는 AI 도우미나 "에이전트"를 제공합니다. Gartner의 2026년 지침은 2028년까지 대형 SOC의 70%가 1·2단계 업무에 AI 에이전트를 시범 도입하겠지만, 체계적인 평가 없이 측정 가능한 개선을 보는 곳은 약 15%뿐일 거라고 예측합니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **경보나 벤더의 "incident"를 지표나 보고서에서 사고로 세지 마세요.** 확인된 사고는 따로 세세요. 그렇지 않으면 숫자가 경영진을 오도하고, 법적 보고 의무를 잘못 촉발하거나 놓칠 수 있습니다.
    - **"전부 모으기"도, 마구 자르기도 하지 마세요.** 소스를 버리기 전에 규칙, 대시보드, 과거 조사를 확인하고, 빠져 있는 가치 높은 소스를 찾으세요(클라우드 아이덴티티 로그가 전형적인 빈틈입니다).
    - **개별 도구 콘솔을 아무도 안 보는 두 번째 대기열로 두지 마세요.** 중앙에서 분류한다면 모든 도구의 경보가 실제로 도착하는지 확인하세요.
    - **벤더의 심각도를 여러분의 우선순위로 착각하지 마세요.** "informational"로 매겨진 차단된 다운로드가 침해된 호스트의 첫 신호일 수 있습니다. 자산, 계정, 진행 정도, 독특함으로 순위를 매기세요.
    - **근거 없이 AI의 분류 판정을 받아들이지 마세요.** AI는 맥락을 모으고 요약 초안을 쓰는 데 쓰되, 무엇을 사고로 선언할지 — 또는 기각할지 — 는 사람이 결정하고, 닫힌 경보를 표본 점검하세요.

## 확인 문제 { #quiz }

### 문제 1

다음 각각을 이벤트, 경보, 사고 중 하나로 분류하고 이유를 말해 보세요. (a) `j.ferreira`가 09:01에 자기 노트북에서 한 4624 로그온, (b) "한 계정에 2분 동안 로그온 실패 10번"으로 울린 SIEM 규칙, (c) 랜섬웨어가 파일 공유를 암호화했다고 분석가가 확인함, (d) 아직 아무도 열어 보지 않은 EDR 제품의 "Incident #4471: WS-OPS-061의 관련 경보 3개".

??? success "정답과 해설"
    (a) <strong>이벤트</strong> — 원치 않는 일이라는 근거가 전혀 없는 관찰 가능한 일입니다. 기록되고 검색할 수 있을 뿐, 그 이상은 아닙니다. (b) <strong>경보</strong> — 규칙이 원치 않는 일일 *수도* 있는 이벤트를 표시했습니다(무차별 대입일 수도, Caps Lock을 켜 둔 사용자일 수도). 분류가 필요합니다. (c) <strong>사고</strong> — 가용성에 영향을 준 확인된 위반입니다(먼저 데이터를 훔쳤다면 기밀성도). 사고 관리 시스템으로 갑니다. (d) 제품이 "incident"라고 불러도, 이 페이지의 기준으로는 여전히 <strong>경보</strong>(또는 경보 묶음)입니다. 악성 행위가 있었는지 아무도 확인하지 않았으니까요. 도구의 용어를 세 가지 정의로 번역하세요. 분석가가 확인한 뒤에야 사고가 됩니다.

### 문제 2

SIEM이 라이선스를 넘었습니다. 동료가 "Windows에서 제일 큰 소스니까" 워크스테이션의 Windows 4688을 끄자고 합니다. 수집 결정표 방식으로 무엇을 확인하고, 대신 무엇을 제안하겠습니까?

??? success "정답과 해설"
    먼저 사실부터 확인합니다. 명령줄이 포함된 4688은 보통 가장 큰 소스가 *아닙니다*. 전형적인 용량 함정은 5156(필터링 플랫폼이 연결을 허용함)과 넓게 걸린 4663 객체 접근 감사, 그리고 방화벽 허용 로그와 디버그 로그입니다. 소스별·이벤트 ID별로 하루 GB를 재 보세요. 그다음 가치를 확인합니다. 4688은 모든 프로세스 시작을 명령줄과 함께 기록하고, 대부분의 엔드포인트 탐지와 거의 모든 조사가 이것에 기댑니다(공격자는 프로세스를 만들지 않고는 아무것도 실행할 수 없으니까요). 버리면 눈이 멉니다. 후보 소스마다 어떤 규칙과 대시보드가 쓰는지, 최근 사건에서 필요했는지 확인합니다. 대신 제안할 것: 워크스테이션의 5156을 버리고(Sysmon 3이 프로세스와 함께 연결을 줌), 4663은 민감한 폴더의 SACL로 한정하고, 내부 방화벽 허용 로그처럼 크지만 쓸모 있는 데이터는 더 싼 보관 계층으로 옮기고, 디버그 로그는 버리고 — 아낀 일부로 클라우드 아이덴티티 로그인 로그 같은 빠진 가치 높은 소스를 추가합니다.

### 문제 3

여러분 SOC는 IDS 경보는 IDS 콘솔에서, EDR 경보는 EDR 콘솔에서, SIEM 경보는 SIEM에서 분류합니다. "가짜 브라우저 업데이트" 예제를 써서 이 방식이 일으키는 문제 두 가지를 말하고, 추천하는 구성을 설명하세요.

??? success "정답과 해설"
    문제: (1) <strong>우선순위가 안 보입니다</strong> — 대기열이 셋이면 어디에 가장 위험한 게 있는지 아무도 쉽게 알 수 없습니다. IDS 대기열을 보는 분석가는 중간 경보를 보는 동안, 치명적인 EDR 경보가 다른 콘솔에서 기다립니다. (2) <strong>맥락과 정확도를 잃습니다</strong> — IDS 경보("가짜 업데이트 요청")와 엔드포인트 이벤트(zip 생성, `wscript.exe`가 `Update.js` 실행, 외부 연결)가 서로 다른 콘솔에 있어서, 누구도 이것들을 "다운로드 → 스크립트 실행 → 명령·제어"라는 정확도 높은 이야기 하나로 묶지 않습니다. 콘솔 하나가 아무도 안 보는 채로 남을 위험도 있습니다. 추천: 모든 도구의 경보를 통합 대기열 하나(SIEM, 또는 SIEM이 먹여 주는 SOAR나 사고 관리 플랫폼)로 보내고, 거기서 엔드포인트·네트워크·아이덴티티 데이터와 보강으로 상관 분석하고, 한곳에서 순위를 매기고, 경보마다 패킷이나 프로세스 트리 세부를 볼 수 있게 원래 콘솔로 가는 딥 링크를 붙입니다. 그리고 각 도구의 경보 수가 대기열에 도착하는 수와 맞는지 정기적으로 확인합니다.

## 관련 레퍼런스 { #related }

- [시그니처 경보와 이상 징후 경보](signatures-anomalies-workflow.md) — 다음 페이지: 두 종류의 경보와 그에 맞춘 업무 흐름
- [이벤트·경보·사고 — 섹션 개요](index.md)
- [네트워크 데이터 대 엔드포인트 데이터, 그리고 한곳에 모으기](../defensible-network/data-sources-centralisation.md) — 앞 섹션: 데이터가 SIEM에 닿는 방법
- [로그인 이벤트](../important-events/logins.md) — 4624, 4625, 로그온 유형 깊이 보기
- [프로세스 생성 이벤트](../important-events/process-creation.md) — 4688과 Sysmon 1
- [방화벽과 객체 접근 이벤트](../important-events/firewall-object-access.md) — 5156과 4663
- [로그 보강, 정규화, 저장](../log-pipeline/enrichment-normalization-storage.md) — SIEM이 이벤트마다 하는 일
- [분류와 "위험함"의 정의](../alert-triage/defining-dangerous.md) — 경보 순위 매기기 깊이 보기
- [경보 우선순위 정하기](../alert-triage/prioritising-alerts.md) — IDS 대기열과 기다려도 되는 것
- [탐지를 위한 로그 보강](../detection-fidelity/log-enrichment.md) — 정확도 낮은 경보를 높은 경보로 바꾸기
- [경보 양 전략](../alert-tuning/alert-volume-strategy.md) — 대기열을 감당할 수 있는 크기로 유지하기
