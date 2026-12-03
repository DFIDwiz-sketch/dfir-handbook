---
title: "TheHive — 사건이 흘러가는 길, 사건과 작업 배정, 사건 템플릿, 관찰 대상과 Cortex, 사건 닫기, 그리고 어떤 IMS에든 요구할 것"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - playbooks
  - thehive
---

# TheHive — 사건이 흘러가는 길, 사건과 작업 배정, 사건 템플릿, 관찰 대상과 Cortex, 사건 닫기, 그리고 어떤 IMS에든 요구할 것 { #thehive }

!!! abstract "이 페이지에서 다루는 것"
    이 섹션의 첫 페이지는 사고 관리 시스템(Incident Management System, IMS)이 무엇을 해야 하는지, 두 번째 페이지는 그 안에 담긴 것을 어떻게 분류하는지 설명했습니다. 이 페이지는 둘을 실제로 널리 쓰이는 도구 하나로 구체화합니다. 보안 사고 대응 플랫폼인 **TheHive**입니다. 구성 요소 — **경보(Alert)**, **사건(Case)**, **사건 템플릿(Case Template)**(플레이북), <strong>작업 로그(Task Log)</strong>가 딸린 **작업(Task)**, **관찰 대상(Observable)**, 그리고 짝이 되는 엔진 **Cortex**와 그 **분석기(Analyzer)**·**대응기(Responder)** — 를 보고, 가상의 피싱 대량 유입 사건 하나를 처음부터 끝까지 따라갑니다. API로 TheHive에 보내는 SIEM 경보(요청을 한 줄씩 읽기), 경보 대기열에서의 선별, 킬 체인 단계별로 작업이 묶인 템플릿으로 만든 사건, **새내기 분석가와 선임 분석가가 나눠 맡고** 교대 때 넘기는 작업, *IOC*와 *sighted* 표시를 이유를 갖고 켠 채 한꺼번에 입력하는 관찰 대상, 분류 라벨 하나하나 읽는 Cortex 보고서, 그리고 마지막으로 해결 상태, 영향 상태, 분류 필드, 종결 요약과 함께하는 **사건 닫기** — 그리고 한 달 치 종결이 어떻게 지표가 되는지. 여러분 SOC가 다른 IMS를 쓰더라도 모든 개념이 그대로 옮겨집니다. 대응표로 보여 줍니다. 마지막에는 어떤 IMS든 통과해야 할 점검표가 있고, 2026년 관점에서는 TheHive 5.x와 6, 라이선스 판, TheHive Flow, MCP 서버, Cortex 4를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사(Corvel), 호스트 이름, 사용자 이름, 분석가, 도메인(모두 `.example`), IP 주소(문서용 대역), 해시, 사건 번호, 시각, 건수는 설명용 가상 값입니다. TheHive, Cortex, StrangeBee는 실제 제품과 실제 회사이며 우리말로 풀어 설명했습니다. API 필드와 화면은 버전마다 바뀌니, 쓰는 버전의 문서를 확인하세요.

## 한눈에 보는 핵심 8가지 { #key-points }

1. **TheHive**는 보안에 맞춰 만든 IMS로, 배우는 용도로도 인기가 많고 실무에서도 널리 쓰입니다. 구조가 보안 IMS의 전형이라, 이걸 배우면 거의 모든 IMS의 모양을 배우게 됩니다.
2. 구성 요소: **경보**가 대기열로 들어옵니다(SIEM, 메일, TIP에서). 분석가는 경보를 <strong>무시(Ignore)</strong>하거나, **사건**으로 **가져오거나(Import)**, 이미 있는 사건에 **합칩니다(Merge)**. **사건 템플릿**(플레이북)이 사건을 **작업**으로 채우고, 작업마다 메모를 남기는 **작업 로그**(워크로그)가 있습니다.
3. **관찰 대상**은 사건 속 흥미로운 데이터 조각입니다 — IP, 도메인, URL, 해시, 파일 이름, 사용자 이름, 호스트 이름. 각각 **IOC**(침해 지표라고 본다)와 **sighted**(우리 환경에서 실제로 보였다) 표시를 달 수 있습니다. 정의상 전부 악성인 것은 아닙니다.
4. 짝이 되는 엔진 **Cortex**가 관찰 대상에 **분석기**를 돌리고(보강: 평판, WHOIS, 패시브 DNS, 샌드박스), 사건·작업·관찰 대상에 **대응기**를 돌립니다(행동: 메일 보내기, 도메인 차단, 수집 시작). 보강이 버튼 한 번이 됩니다.
5. **사건과 작업 둘 다 배정할 수 있습니다.** 모든 IMS가 작업 단위 배정을 지원하지는 않습니다. 이 덕분에 여러 사람이 한 사건을 동시에 처리할 수 있고, **티어 없는(Tierless)** SOC에 잘 맞고, 새내기가 선임의 작업 로그를 보며 배우고, 업무량을 고르게 나누고, **교대 인수인계**가 쉬워집니다.
6. 좋은 사건 템플릿은 한 사건 종류의 **조사 질문과 대응 조치**를 그대로 담고, 작업을 단계별로 묶을 수 있습니다(예: **전달, 익스플로잇, 설치, 명령·제어, 목표 행동**).
7. 사건을 **닫는다**는 건 **진짜 양성인지 오탐인지**, **분류**와 **영향**, 그리고 무슨 일이 있었고 어떻게 해결했는지 짧은 **요약**을 기록하는 것입니다. 시간이 쌓이면 종결 기록은 조직이 자신에 대해 가진 최고의 위협 인텔리전스가 되고, 예산 결정의 근거가 됩니다.
8. IMS는 아주 신중하게 고르세요. **화면을 직접 시험하고**, **검증된** 경보로만 사건을 만들고, **경보 맥락을 필드로 파싱하고**, **플레이북이 작업을 이끌게** 하고, 관찰 대상은 **찾는 즉시(가능하면 자동으로)** 넣고, **분류와 함께 닫고**, **지표로 개선하세요**.

## SOC에서 왜 중요한가 { #why }

분석가는 다른 어떤 도구보다 IMS 안에서 더 많은 시간을 보냅니다. 업무 흐름에 맞으면 IMS는 눈에 띄지 않습니다. 사건을 열면 단계가 있고, 보강은 클릭 한 번이고, 다음 분석가가 내가 멈춘 바로 그 지점에서 이어받을 수 있습니다. 맞지 않으면 — 클릭이 늘고, 우회하고, SIEM에서 필드를 손으로 복사하고 — 사건마다 몇 분과 약간의 사기가 깎이고, 그게 1년에 수천 건으로 곱해집니다.

실제 IMS 하나를 깊이 알면 **기준 모델**도 생깁니다. 다른 제품(상용 SIRP, SOAR의 사건 모듈, XDR 콘솔의 사고 화면, 보안용으로 고친 헬프데스크 도구)을 만났을 때 정확한 질문을 던질 수 있습니다. 관찰 대상은 어디 있지? 작업 하나만 배정할 수 있나? 플레이북은 어디서 오지? 닫으려면 무엇을 채워야 하지? 종결 기록은 어떻게 지표가 되지? TheHive는 이 질문 하나하나에 분명하게 답하기 때문에 좋은 선생님입니다.

## 그림 하나로 보는 TheHive { #model }

먼저 비유: 바쁜 식당 주방. 홀에서 **주문**이 들어옵니다(SIEM에서 오는 경보). 주방장은 주문마다 보고 거절하거나(중복이나 잘못된 주문), **주문표**를 새로 만들거나(사건), 이미 있는 테이블의 주문표에 덧붙입니다(합치기). 요리마다 단계가 적힌 **레시피 카드**(사건 템플릿)가 있고, 단계마다 특정 요리사가 맡는 **조리대**(작업)로 가며, 요리사들은 일하면서 주문표에 메모를 적습니다(작업 로그). 쓴 **재료**는 기록되고(관찰 대상), 일부는 **식품 안전 검사실**에 보내 검사합니다(Cortex 분석기). 마지막 단계가 끝나면 메모와 함께 주문표를 닫고 — 월말이 되면 주문표들이 사장에게 무엇이 팔렸고, 무엇이 잘못됐고, 어디에 투자할지 알려 줍니다.

이제 기술적 실체로 — TheHive의 구성 요소와 서로의 관계:

```text
 SIEM / EDR / email / TIP                        Cortex
          |                                (analyzers, responders)
          v                                        ^
   [ Alert queue ]  -- ignore --> (closed alert)   | run on observables / case / task
          |
     import / merge
          v
      [ Case ] <---- case template (playbook): title prefix, severity, TLP/PAP, tags, tasks
       |   |   \
       |   |    +--> TTPs (ATT&CK techniques), pages, attachments, timeline
       |   +-------> Observables  (type, value, IOC flag, sighted flag, tags, TLP)
       +-----------> Tasks (group, order, assignee, mandatory)  --> task logs (notes, files)
```

한 줄씩: 연결된 어떤 출처에서든 경보가 **대기열**로 들어옵니다. 분석가는 경보를 **무시**하거나(오탐이나 잡음), 새 사건으로 **가져오거나**, 기존 사건에 **합칩니다**(같은 사고를 또 본 것). 가져올 때 **사건 템플릿**을 적용할 수 있고, 템플릿이 제목 앞머리, 심각도, **TLP**(Traffic Light Protocol — 누가 볼 수 있나), **PAP**(Permissible Actions Protocol — 이걸로 무엇을 해도 되나), 태그, **작업 목록**을 정합니다. 그다음 사건에 **작업**(각각 자기 로그가 있음), **관찰 대상**, ATT&CK **TTP**, 자유 형식 메모 페이지, 첨부 파일, 자동 **타임라인**이 쌓입니다. Cortex는 TheHive 옆에서 요청이 오면(또는 자동으로) 분석기와 대응기를 돌립니다.

| TheHive 용어 | 일반 IMS 용어 | 담는 것 |
| --- | --- | --- |
| Alert | 경보, 이벤트, notable, 탐지 | 도구가 보낸 신호 하나, 아직 확인 전 |
| Case | 사건, 사고, 티켓 | 생성부터 종결까지 조사 하나 |
| Case template | 플레이북, 런북, 워크플로 | 사건 종류별 기본 작업과 설정 |
| Task | 플레이북 단계, 하위 작업, 활동 | 담당자와 상태가 있는 일 한 단위 |
| Task log | 워크로그, 작업 메모, 활동 메모 | 한 일과 찾은 것, 증거와 함께 |
| Observable | 아티팩트, 지표, 엔터티, 증거 | 유형이 있는 데이터 점, 일부는 IOC 표시 |
| Cortex analyzer | 보강, 연동 동작 | 관찰 대상을 내부나 외부 출처에서 조회 |
| Cortex responder | 대응 동작, 플레이북 동작 | 무언가 하기: 알림, 차단, 수집 |

## 처음부터 끝까지: 피싱 대량 유입 하나 { #workflow }

### 1단계 — SIEM이 무언가를 보고 경보를 보낸다 { #step-alert }

12월 3일 09:31, Corvel의 SIEM 규칙 *Office 애플리케이션이 스크립트 해석기를 실행함*이 워크스테이션 `CORV-WS-0412`에서 울립니다. 그 뒤의 증거는 프로세스 생성 이벤트입니다. Windows에서는 두 곳이 이를 기록할 수 있습니다.

- **Windows 보안 이벤트 4688**(*새 프로세스가 생성됨*) — 프로세스 생성 감사가 켜져 있으면 Windows가 남기고, 명령줄 포함 정책도 켜져 있으면 전체 명령줄까지 남깁니다. 새 프로세스, 부모, 사용자를 기록합니다. 공격자가 신경 쓰는 이유는 인코딩된 PowerShell을 포함해 자기가 실행하는 것이 그대로 드러나기 때문입니다. 그래서 공격자는 정상 도구에 섞여 들어가려고 합니다.
- **Sysmon 이벤트 ID 1**(*프로세스 생성*) — Microsoft의 무료 도구 Sysmon이 남기며 필드가 더 풍부합니다. 실행 파일의 해시, 부모의 전체 명령줄, 관련 이벤트를 잇는 프로세스 GUID. Sysmon **이벤트 3**(네트워크 연결)과 **이벤트 22**(DNS 질의)는 새 프로세스가 어떤 호스트에 연락했는지 더해 줍니다.

해당 Sysmon 이벤트(단순화):

```text
EventID: 1
UtcTime: 2026-12-03 09:31:07.412
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -nop -w hidden -enc SQBFAFgA...
ParentImage: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ParentCommandLine: "WINWORD.EXE" /n "C:\Users\m.alvarez\Downloads\Invoice_88231.docm"
User: CORVEL\m.alvarez
Hashes: SHA256=7A3F0C9E51D2B84F06E3A9C1D5B7E2F40819C6A3D5E7B9F1024C6E8A0B2D4F61
```

필드별로: <strong>`Image`</strong>는 새 프로세스(PowerShell)입니다. <strong>`CommandLine`</strong>에는 `-nop`(프로필 안 읽음), `-w hidden`(창 숨김), `-enc`(Base64로 인코딩한 명령, 여기선 잘림)가 보입니다 — 무엇을 실행하는지 숨기는 전형적인 모양입니다. <strong>`ParentImage`</strong>는 Word인데, Word가 PowerShell을 띄울 일은 거의 없습니다. <strong>`ParentCommandLine`</strong>은 다운로드 폴더의 **매크로 포함** 문서(`.docm`)를 가리킵니다. <strong>`User`</strong>는 누구의 세션인지 알려 줍니다. <strong>`Hashes`</strong>는 `powershell.exe` 자체의 해시입니다(정상 바이너리 — 이름만 바꾼 가짜가 아닌지 확인하는 데 쓰지, IOC가 아닙니다). ATT&CK로는 **T1566.001**(Phishing: Spearphishing Attachment)로 전달된 뒤 **T1204.002**(User Execution: Malicious File)가 **T1059.005**(Command and Scripting Interpreter: Visual Basic, 매크로)와 **T1059.001**(PowerShell)로 이어진 것입니다.

SIEM(또는 SIEM과 TheHive 사이의 SOAR)이 TheHive의 REST API로 경보를 만듭니다.

```bash
curl -s -X POST "https://thehive.corvel.example/api/v1/alert" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" \
  -H "Content-Type: application/json" \
  -d @alert-0142.json
```

한 줄씩: `/api/v1/alert`로 보내는 `-X POST`는 TheHive에 **경보를 만들어 달라**는 요청입니다(API 버전 1). `Authorization` 헤더는 서비스 계정의 **API 키**를 담습니다(스크립트에 적지 않고 환경 변수에 둡니다). `Content-Type`은 본문이 JSON이라는 뜻이고, `-d @alert-0142.json`은 파일에서 본문을 읽어 보냅니다. 파일 내용:

```json
{
  "type": "siem-rule",
  "source": "corvel-siem",
  "sourceRef": "R0142-20261203T093107-CORV-WS-0412",
  "title": "Office application spawned PowerShell on CORV-WS-0412",
  "description": "WINWORD.EXE started powershell.exe with -enc. Document: Invoice_88231.docm. User: m.alvarez. Rule R0142.",
  "severity": 3,
  "tlp": 2,
  "pap": 2,
  "tags": ["rule:R0142", "attack:T1204.002", "attack:T1059.001"],
  "observables": [
    {"dataType": "hostname", "data": "CORV-WS-0412"},
    {"dataType": "other",    "data": "m.alvarez", "message": "user account"},
    {"dataType": "filename", "data": "Invoice_88231.docm", "ioc": true}
  ]
}
```

한 줄씩: <strong>`type`</strong>과 <strong>`source`</strong>는 무엇이 경보를 만들었는지 말합니다. <strong>`sourceRef`</strong>는 **출처마다 고유해야** 합니다. TheHive는 `type` + `source` + `sourceRef`로 중복을 거부하니, SIEM이 안심하고 다시 보낼 수 있습니다. <strong>`title`</strong>과 <strong>`description`</strong>은 분석가가 SIEM을 열지 않아도 되도록 맥락을 담습니다. <strong>`severity`</strong>는 1(낮음)부터 4(치명)까지, 여기선 3(높음). **`tlp`** 2는 AMBER(조직 안, 알아야 할 사람과만 공유), **`pap`** 2도 AMBER(수동적이거나 제한된 능동 조치만 — 나중에 어떤 Cortex 분석기를 돌려도 되는지 이걸로 정해집니다). <strong>`tags`</strong>는 검색과 지표를 위해 규칙과 ATT&CK ID를 담습니다. <strong>`observables`</strong>는 핵심 필드를 미리 파싱해 두어 아무도 손으로 복사하지 않게 합니다 — "맥락을 필드로 파싱하라"는 요구 사항을 실제로 구현한 모습입니다.

TheHive는 만든 경보를 대략 이렇게 돌려줍니다.

```json
{"_id": "~40968312", "_type": "Alert", "title": "Office application spawned PowerShell on CORV-WS-0412",
 "status": "New", "severity": 3, "observableCount": 3, "createdAt": 1796290268000}
```

`_id`는 TheHive 내부 ID, `status: New`는 대기열에 들어갔다는 뜻, `createdAt`은 밀리초 단위 타임스탬프입니다. 10분 안에 같은 문서 이름으로 `CORV-WS-0377`과 `CORV-LT-1102`에서 비슷한 경보 두 개가 더 들어옵니다.

### 2단계 — 경보 대기열에서 선별 { #step-triage }

분석가 **a.nguyen**(SOC 8개월 차)이 대기열을 엽니다. 세 경보가 관찰 대상 `Invoice_88231.docm`을 공유하니 TheHive가 **비슷한 경보**로 표시합니다. 첫 경보를 확인합니다. Word가 창을 숨긴 채 인코딩된 PowerShell을 띄우는 건 Corvel 소프트웨어가 하는 일이 아니고, 메일 게이트웨이를 보니 그 첨부 파일이 달린 메일이 14번 배달됐습니다. **검증된** 경보입니다 — 이제야 사건이 됩니다. 첫 경보를 사건 템플릿 *Phishing wave – attachments*로 **가져오고**, 나머지 두 경보는 같은 사건에 **합칩니다**. 같은 사고를 더 많은 장비에서 본 것이기 때문입니다. TheHive가 사건 **#2026-1214**를 만들고, 제목은 `[Phish-Attach] Office application spawned PowerShell on CORV-WS-0412`이며, 템플릿의 심각도, TLP, 태그, 작업이 붙습니다.

### 3단계 — 사건 템플릿이 할 일을 펼쳐 놓는다 { #step-template }

사건 템플릿이 곧 플레이북입니다. Corvel의 템플릿을 내보내면 이런 모양입니다(단순화).

```json
{
  "name": "phishing-wave-attachments",
  "displayName": "Phishing wave – attachments",
  "titlePrefix": "[Phish-Attach]",
  "severity": 3, "tlp": 2, "pap": 2,
  "tags": ["phishing", "attachment"],
  "tasks": [
    {"order": 0, "group": "1 Delivery",      "title": "Scope the wave: all recipients, senders, subjects, attachment hashes", "mandatory": true},
    {"order": 1, "group": "1 Delivery",      "title": "Purge the message from all mailboxes and block the sender",           "mandatory": true},
    {"order": 2, "group": "2 Exploitation",  "title": "Find who opened the attachment and whether macros ran",               "mandatory": true},
    {"order": 3, "group": "3 Installation",  "title": "Analyse the document and the dropped payload (sandbox or static)",    "mandatory": false},
    {"order": 4, "group": "3 Installation",  "title": "Check persistence on affected hosts (scheduled tasks, run keys)",     "mandatory": true},
    {"order": 5, "group": "4 C2",            "title": "Identify C2 domains/IPs; search all hosts for contact; block",        "mandatory": true},
    {"order": 6, "group": "5 Actions",       "title": "Look for credential theft, lateral movement or data access",          "mandatory": true},
    {"order": 7, "group": "6 Response",      "title": "Isolate and reimage affected hosts; reset affected users' passwords",  "mandatory": true},
    {"order": 8, "group": "6 Response",      "title": "Share IOCs with the TIP and notify users who received the email",     "mandatory": false}
  ]
}
```

한 줄씩: <strong>`name`/`displayName`</strong>은 템플릿 이름입니다. <strong>`titlePrefix`</strong>는 이 템플릿으로 만든 모든 사건에 붙어, 대기열에서 사건 종류가 한눈에 보이게 합니다. <strong>`severity`, `tlp`, `pap`, `tags`</strong>는 분석가가 바꿀 수 있는 기본값입니다. **작업**마다 **`order`**(순서), **`group`** — 여기서는 사이버 킬 체인의 단계(전달, 익스플로잇, 설치, 명령·제어, 목표 행동)와 대응 묶음 — 조사 질문이나 조치를 적은 **`title`**, 그리고 **`mandatory`**(필수) 표시가 있습니다. 묶음 덕분에 분석가는 각 질문이 **공격의 어느 단계**에 있는지 알고, 검토자는 어떤 단계를 건너뛰었는지 알아챕니다. 필수 작업은 사건을 닫기 전에 끝내야(또는 명시적으로 닫아야) 하고, 깊은 악성코드 분석 같은 선택 작업은 가치가 있을 때 합니다.

### 4단계 — 사건과 작업 배정 { #step-assign }

TheHive에서는 **사건**에 담당자를 정하고, **작업**마다 또 담당자를 정할 수 있습니다. 서로 달라도 됩니다. 많은 IMS는 사건 단위로만 배정합니다. 사건을 맡은 사람이 모든 단계를 해야 하고, 한 단계를 할 줄 모르면 사건이 멈춥니다. 작업 단위 배정은 이걸 바꿉니다.

| 작업 | 담당 | 이유 |
| --- | --- | --- |
| 사건 담당 | a.nguyen | 경보를 검증했고 조율을 맡음 |
| 1. 유입 범위 파악 | a.nguyen | 메일 게이트웨이 검색 — 매일 하는 일 |
| 2. 삭제와 차단 | a.nguyen | 일상 업무, 플레이북에 스크립트 있음 |
| 3. 누가 열었나 / 매크로 실행됐나? | a.nguyen | 프로세스 이벤트에 대한 SIEM 검색 |
| 4. 문서와 페이로드 분석 | **r.patel** | 선임 분석가. a.nguyen에게 악성코드 분석은 처음 |
| 5. 지속성 점검 | a.nguyen | 작업 4에서 나온 r.patel의 지표로 |
| 6. C2 식별과 검색 | **r.patel** → a.nguyen | r.patel이 페이로드에서 C2를 뽑고, a.nguyen이 전체 장비 검색 |
| 7. 자격 증명 탈취, 내부 확산 | **r.patel** | 인증 로그 경험이 필요 |
| 8. 격리, 재설치, 비밀번호 초기화 | a.nguyen | IT에 요청하고 작업에서 추적 |
| 9. IOC 공유, 사용자 알림 | a.nguyen | 선택 작업, 수행함 |

둘이 **동시에** 일합니다. r.patel이 문서를 샌드박스에서 터뜨려 보는 동안 a.nguyen은 메일을 지우고 누가 열었는지 찾습니다. 이점은 구체적입니다.

- **일하면서 배우기.** a.nguyen은 작업 4의 r.patel 작업 로그를 읽습니다. 사건이 몇 개 쌓이면 그 로그가 단계별 안내서가 되고, 다음 달에는 r.patel의 검토를 받으며 작업 4를 직접 맡습니다. **티어 없는** SOC가 "어려운" 일을 위한 별도 티어 없이 사람을 키우는 방식입니다.
- **업무량 나누기.** 팀장은 사람별 사건 수뿐 아니라 사람별 열린 작업 수를 보고, 사건 통째가 아니라 작업 하나만 옮길 수 있습니다.
- **교대 인수인계.** 17:00에 a.nguyen이 인계합니다. 일이 담당자와 로그가 있는 작업으로 쪼개져 있으니 인계가 정확합니다.

```text
Case #2026-1214 [Phish-Attach] – handover 17:00 a.nguyen -> j.kowalski (night shift)
Done:     T1 scope (14 recipients, 3 opened), T2 purge + block, T3 openers confirmed (3 hosts)
          T4 r.patel: payload = downloader; C2 domains in observables (IOC, sighted)
In prog:  T5 persistence: CORV-WS-0412 done (task found + removed), 0377 and LT-1102 pending -> reassigned to j.kowalski
          T8 reimage: ticket IT-55821 raised, 0412 isolated; 0377 and LT-1102 isolation approved, not yet done
Waiting:  T7 r.patel back 08:00 – no lateral movement found so far (see task log)
Watch:    proxy/DNS for the 3 C2 domains – search saved as "case-2026-1214-c2"
```

한 줄씩: 줄마다 작업을 번호로 부르니 야간 분석가는 바로 그 작업들을 열어 로그를 읽습니다. **Done**은 다시 하지 말 일, **In progress**는 무엇을 넘겼는지(사건 통째가 아니라 작업)를 보여 줍니다. **Waiting**은 누구를 언제까지 기다리는지, **Watch**는 저장된 검색을 가리킵니다.

### 5단계 — 관찰 대상: 넣기, 표시하기, 서로 잇기 { #step-observables }

관찰 대상은 조사 중에 찾은 흥미로운 조각입니다. TheHive에는 기본 유형(`ip`, `domain`, `fqdn`, `url`, `hash`, `filename`, `mail`, `mail-subject`, `hostname`, `user-agent`, `registry`, `other` 등)이 있고 직접 추가할 수도 있습니다. 같은 유형의 값 여러 개를 **한 줄에 하나씩** 붙여 넣으면 한 번에 만들어집니다. 샌드박스 보고서에 도메인이 열두 개쯤 나올 때 아주 편합니다.

의미가 있는 표시 두 가지:

- **IOC** — 이 값이 악성 활동을 가리킨다고 본다는 뜻입니다. 모든 관찰 대상이 IOC는 아닙니다. 피해자의 호스트 이름과 사용자 이름은 사건에서 중요한 *데이터*지만 침해 지표는 아닙니다.
- **Sighted** — 이 값이 **우리 환경에서 실제로 보였다**는 뜻입니다(호스트가 그 도메인을 조회했다, 메일함이 그 메일을 받았다). 위협 보고서에 나왔지만 Corvel에 한 번도 나타나지 않은 IOC는 IOC이지만 sighted는 아닙니다.

분석 작업이 끝난 뒤 사건 #2026-1214의 관찰 대상:

| 유형 | 값 | IOC | Sighted | 이유 |
| --- | --- | --- | --- | --- |
| mail | `billing@supplier-payments.example` | ✔ | ✔ | 메일 14통 모두의 발신자 |
| mail-subject | `Overdue invoice 88231 – action required` | ✔ | ✔ | 유입 메일의 제목 |
| filename | `Invoice_88231.docm` | ✔ | ✔ | 첨부 파일 |
| hash | `C41E7B09A8D3F2650B1E9C4D7A2F8E3B60C5D1A9F7E2B4C08D3A6F1E5B9C2D70` | ✔ | ✔ | 첨부 파일의 SHA-256(가상 값) |
| domain | `docs-invoice-portal.example` | ✔ | ✔ | 매크로가 여기서 페이로드를 받음(호스트 3대) |
| domain | `cdn-sync-updates.example` | ✔ | ✔ | C2, 호스트 2대가 연락 |
| domain | `telemetry-stat.example` | ✔ | ✔ | 예비 C2, 호스트 1대가 연락 |
| ip | `203.0.113.45` | ✔ | ✔ | 첫 번째 C2 도메인이 가리킨 주소 |
| hostname | `CORV-WS-0412`, `CORV-WS-0377`, `CORV-LT-1102` | — | ✔ | 영향받은 호스트(데이터이지 IOC 아님) |
| other | `m.alvarez`, `d.osei`, `k.lindqvist` | — | ✔ | 문서를 연 사용자 |

도메인 세 개는 한 칸에 한 줄씩 붙여 넣고 **IOC**와 **sighted**를 켰습니다. 매크로가 이 도메인들에 연락하게 되어 있었고, DNS 로그를 보니 실제로 연락했습니다 — 보고서에 나온 이름이 아니라 **우리 환경에서 진행 중인 침해 시도**의 일부입니다. 만약 a.nguyen이 아직 Corvel에서 보이지 않은 캠페인에 대한 외부 보고서의 도메인을 넣고 있었다면 **sighted**는 꺼 둡니다.

*sighted* 칸을 정직하게 채우려고, 그녀는 전체 호스트의 DNS 로그에서 세 도메인을 검색했습니다. Zeek DNS 데이터에 대한 Kibana 질의 언어(Kibana Query Language, KQL)로:

```text
event.dataset : "zeek.dns" and dns.question.name : ("docs-invoice-portal.example" or "cdn-sync-updates.example" or "telemetry-stat.example")
```

토큰별로: `event.dataset : "zeek.dns"`는 Zeek의 DNS 로그 기록만 남깁니다. `and`는 두 조건을 모두 요구합니다. `dns.question.name : ( ... or ... )`는 질의한 이름 필드가 세 이름 중 하나와 맞는 것을 찾습니다. 결과를 표로 보면:

```text
@timestamp               source.ip      dns.question.name             dns.answers.data
2026-12-03 09:31:09.884  10.20.4.112    docs-invoice-portal.example   198.51.100.23
2026-12-03 09:31:14.120  10.20.4.112    cdn-sync-updates.example      203.0.113.45
2026-12-03 09:38:52.301  10.20.4.77     docs-invoice-portal.example   198.51.100.23
2026-12-03 09:39:01.947  10.20.4.77     cdn-sync-updates.example      203.0.113.45
2026-12-03 09:44:30.512  10.20.9.15     docs-invoice-portal.example   198.51.100.23
2026-12-03 09:44:36.003  10.20.9.15     telemetry-stat.example        203.0.113.88
```

내부 주소 세 개(영향받은 호스트 세 대)가 각각 문서를 연 지 몇 초 만에 페이로드 도메인에서 파일을 받고, 이어서 C2 도메인에 연락했습니다 — sighted이고, 시각은 타임라인에도 들어갑니다. (KQL 자체는 이 기초 파트의 SIEM 섹션에서 제대로 배웁니다.)

<strong>사건끼리 잇기(Correlation)</strong>가 장기적인 보상입니다. 관찰 대상이 유형과 함께 저장되니, 같은 값이 **다른 사건이나 경보**에 나오면 TheHive가 보여 줍니다. 3주 뒤 새 경보에 `cdn-sync-updates.example`이 들어 있으면 TheHive가 곧바로 사건 #2026-1214와 이어 주고, 분석가는 이미 알아낸 모든 것을 가지고 시작합니다. IOC로 표시한 관찰 대상은 MISP 같은 **위협 인텔리전스 플랫폼으로 내보낼** 수도 있습니다 — 위협 인텔리전스 플랫폼 섹션에서 다룹니다.

### 6단계 — Cortex: 분석기와 대응기 { #step-cortex }

**Cortex**는 TheHive가 불러 쓰는 별도 엔진입니다. 모듈은 두 종류입니다.

- **분석기**는 관찰 대상을 받아 정보를 돌려줍니다. 평판 서비스, WHOIS와 패시브 DNS, 위치 정보, 샌드박스 실행, 내부 조회(이 사용자가 VIP 목록에 있나? 자산 소유자는 누구지?), 그리고 여러분의 TIP. 결과는 전체 보고서와 짧은 <strong>분류 라벨(Taxonomy)</strong>로 옵니다. 분류 라벨은 관찰 대상 옆에 색깔 라벨로 보이는 한 줄 요약입니다.
- **대응기**는 사건, 작업, 경보, 관찰 대상을 받아 **무언가를 합니다**. 알림 메일 보내기, 프록시 차단 목록에 도메인 넣기, IT 티켓 열기, 엔드포인트에서 증거 수집 작업 시작하기.

a.nguyen이 도메인 세 개를 골라 `domain` 유형에 켜 둔 분석기를 돌립니다. 돌아온 라벨은 이렇게 생겼습니다.

```text
docs-invoice-portal.example   [CorvelTIP:Match="no"]  [Whois:Age="4 days"]  [Reputation:Score="malicious 9/72"]
cdn-sync-updates.example      [CorvelTIP:Match="no"]  [Whois:Age="4 days"]  [PassiveDNS:IPs="203.0.113.45"]
telemetry-stat.example        [CorvelTIP:Match="no"]  [Whois:Age="11 days"] [Reputation:Score="unknown 0/72"]
```

라벨 하나하나가 **분류 라벨**입니다. 형식은 `namespace:predicate="value"`이고, 수준에 따라 색이 다릅니다 — **info**(파랑), **safe**(초록), **suspicious**(주황), **malicious**(빨강). 첫 줄을 가로로 읽으면: 우리 TIP은 본 적이 없고, 도메인은 **나흘 전에 등록됐고**("공급업체 포털"이라기엔 강한 의심 신호), 평판 서비스 하나가 악성으로 봅니다. 세 번째 도메인은 어디서나 **unknown**입니다 — 평판이 없다는 건 무죄라는 뜻이 아니고, 위의 DNS 증거가 더 무겁습니다.

그다음 프록시 차단 목록에 도메인을 넣는 **대응기**를 돌리고, 수신자 14명에게 경고 메일을 보내는 대응기도 돌립니다. 실행할 때마다 사건에 기록되니, 타임라인에 누가 언제 무엇을 막았는지 남습니다.

**[주의]** **외부** 서비스에 묻는 분석기는 여러분이 무엇을 보고 있는지 드러냅니다. Cortex에서는 관리자가 분석기마다 **최대 TLP와 PAP**를 정할 수 있어서, TLP:RED나 PAP:RED로 표시된 관찰 대상은 외부 서비스로 나가지 않습니다. 이 한도를 일부러 정해 두세요. 조회 하나가 왜 공격자에게 눈치를 줄 수 있는지는 이 과정의 분석 OPSEC 섹션이 설명합니다.

### 7단계 — 사건 닫기 { #step-close }

**필수** 작업이 모두 끝나면 사건이 끝난 것입니다. TheHive에서 닫을 때 묻는 것:

- **해결 상태** — *True positive*(진짜 양성), *False positive*(오탐), *Indeterminate*(판단 불가), *Duplicated*(중복), *Other*(기타)
- **영향 상태** — *With impact*(영향 있음), *No impact*(영향 없음), *Not applicable*(해당 없음)
- **요약** — 사건의 짧은 이야기

Corvel은 분류 체계(앞 페이지에서 설명)의 **사용자 정의 필드**도 요구합니다. 결과, 최초 접근, ATT&CK 최초 기법, 행위자 유형, 영향받은 속성, 탐지 출처. 종결 메모:

```text
Resolution: True positive          Impact: With impact
Initial access: Email/phishing     ATT&CK initial: T1566.001
Actor type: External               Attributes: Integrity (code executed), Confidentiality (none confirmed)
Detection source: SIEM rule R0142 (Office -> PowerShell)

Summary:
14 users received "Overdue invoice 88231" from billing@supplier-payments.example with a macro-enabled
Word attachment. 3 users opened it and enabled macros (CORV-WS-0412, CORV-WS-0377, CORV-LT-1102).
The macro ran encoded PowerShell that downloaded a downloader from docs-invoice-portal.example and
created a scheduled task for persistence (T1053.005); 2 hosts reached C2 at cdn-sync-updates.example,
1 at telemetry-stat.example. No credential theft or lateral movement found. Emails purged (14/14),
sender and 3 domains blocked, 3 hosts isolated and reimaged, 3 passwords reset. Time from first alert
to containment of all hosts: 3 h 52 min. Recommendation: block macros in documents from the internet
for the finance group (currently exempt).
```

한 줄씩: 첫 묶음은 **분류**입니다 — 영향 있는 진짜 양성, 어떻게 들어왔나, 누가, 무엇이 영향받았나, 어떻게 알아챘나. 요약은 **전달 경로**, **탐지 방법**, **영향**, **영향받은 시스템**을 말한 뒤 무엇을 했고 얼마나 걸렸는지 쓰고, 권고로 끝납니다. 1년 뒤 이 메모만 읽어도 사고를 이해할 수 있습니다.

같은 종결을 API로 할 수도 있습니다. 예를 들어 마지막 작업이 끝나면 SOAR가 닫는 식입니다.

```bash
curl -s -X PATCH "https://thehive.corvel.example/api/v1/case/~8237064" \
  -H "Authorization: Bearer $THEHIVE_API_KEY" -H "Content-Type: application/json" \
  -d '{"status": "TruePositive", "impactStatus": "WithImpact", "summary": "14 users received ..."}'
```

`PATCH`는 준 필드만 고칩니다. `status`를 종결 값으로 바꾸면 사건이 닫히고, `impactStatus`와 `summary`가 종결을 채웁니다.

### 8단계 — 종결 기록이 지표가 된다 { #step-metrics }

종결 시 분류를 가볍게 보지 마세요. 몇 달이 지나면 그것이 **조직이 자신에 대해 가진 최고의 위협 인텔리전스**가 됩니다. 어떤 공격이 흔하고, 어떤 공격이 피해를 내고, 어떤 통제가 잡아내는지. 위 필드로 센 Corvel의 11월 종결:

| 사건 템플릿 | 사건 수 | 진짜 양성 | 영향 있음 | 봉쇄까지 중앙값 | 주된 최초 접근 |
| --- | --- | --- | --- | --- | --- |
| Phishing wave – attachments | 9 | 6 | 2 | 3.5시간 | 메일(매크로 문서) |
| Phishing – credential harvest | 14 | 11 | 3 | 1.2시간 | 메일(링크) |
| Endpoint malware | 22 | 9 | 4 | 5.1시간 | 이동식 매체 3, 웹 다운로드 6 |
| Suspicious sign-in | 31 | 5 | 1 | 0.8시간 | 유효 계정(훔친 자격 증명) |

읽어 보면: 매크로 문서가 영향 있는 사고를 두 건 냈고, 둘 다 Corvel의 매크로 차단 정책에서 예외인 재무팀에서 나왔습니다 — 예외를 없앨 근거입니다. 엔드포인트 악성코드는 봉쇄가 가장 오래 걸리는데, 그 플레이북의 격리 승인 단계를 가리킵니다. 그리고 이 숫자는 **위협 인텔리전스 팀**에 피드백으로 돌아갑니다. 보고서가 바깥에 있다고 말하는 것이 아니라 실제로 Corvel에 닿는 것이 무엇인지.

## 어떤 IMS에든 요구할 것 { #ims-checklist }

TheHive는 여러 선택지 중 하나입니다. 무엇을 쓰든 다음 시험을 통과해야 합니다.

| 요구 사항 | 이렇게 시험하세요 |
| --- | --- |
| **쓰기 편한 화면** | 시험 기간에 분석가 두 명이 실제 지난 사건 다섯 개를 처리해 보게 하세요. 클릭 수와 시간을 세세요. 화면이 사람을 괴롭게 만들면 나머지는 의미가 없습니다. |
| **검증된 경보로만 사건 만들기** | 경보 대기열이 사건과 분리돼 있고, 무시/가져오기/합치기가 각각 한 번에 됩니다. |
| **경보 맥락을 필드로 파싱** | SIEM 경보가 호스트, 사용자, 규칙, 지표를 이미 필드와 관찰 대상에 담은 채 도착합니다 — 복사 없음. |
| **플레이북이 작업을 이끔** | 사건 종류를 고르면 작업이 자동으로 생기고, 작업은 필수·선택으로, 묶음으로 나눌 수 있습니다. |
| **작업 단위 배정** | 사건 하나에 담당자 둘, 동시 작업, 깔끔한 인계. |
| **찾는 즉시 — 가능하면 자동으로 — 넣는 관찰 대상** | 한꺼번에 입력, 유형 있는 값, IOC/sighted 표시, 다른 사건과 잇기, TIP로 내보내기. |
| **분류와 함께 닫기** | 여러분 분류 체계와 맞는 필수 종결 필드. |
| **지표 내보내기** | 스프레드시트 없이 월간 보고서를 만들 수 있을 만큼 좋은 대시보드나 API. |

최소한 IMS는 **맞춤 업무 흐름**, **맞춤 지표**, 그리고 분석가가 따라가며 메모를 달 수 있는 **단계로 쪼갠 플레이북**을 지원해야 합니다. SOC 도구 중 고르는 데 시간과 돈을 더 써야 할 것이 하나 있다면 바로 이것입니다. 좋은 IMS는 팀의 업무 과정이 자연스럽게 이어진 일부가 됩니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    TheHive는 활발하게 개발되고 있고 학습용으로도 실제 SOC에서도 여전히 흔한 선택입니다. 그 구조 — 경보, 템플릿으로 만든 사건, 로그가 딸린 작업, IOC·sighted 표시가 있는 유형별 관찰 대상, Cortex를 통한 보강과 대응, 분류와 함께 닫기 — 는 여전히 보안 IMS의 표준 모양입니다. 작업 단위 배정, 경보 맥락을 필드로 파싱하기, 분류와 함께 닫기는 여전히 좋은 IMS 운영과 답답한 운영을 가르는 습관입니다.

!!! info "[변경됨] 바뀐 점"
    - **라이선스 방식.** TheHive 4는 오픈소스였고 더 이상 유지되지 않습니다. TheHive 5 이후는 **StrangeBee**가 라이선스를 두고 개발합니다. 무료 **Community** 판은 비상업적 용도(학습, 학술 연구, 홈랩)용이고, 신청해서 받은 라이선스 키를 활성화해야 합니다(없으면 5.3 이상 인스턴스는 읽기 전용이 됩니다). 유료 판은 **Gold**(작은 내부 팀), **Platinum**(크고 분산된 팀, 클러스터링, 더 많은 연동), **ONE**(Platinum에 자동화 추가)입니다. 처음 설치하면 14일 Platinum 체험판이 붙습니다. 라이선스에는 사용자, 조직, Cortex 서버, MISP 서버 수 한도가 있습니다.
    - **TheHive 6와 TheHive Flow(2026년 10월).** TheHive 6가 **TheHive Flow**를 더했습니다. 경보 선별, 관찰 대상 보강, 사건 상향을 처리하는 내장 로우코드 오케스트레이션 엔진이고, 모든 실행을 기록하는 Automation 탭이 있으며, ONE 판에서 쓸 수 있습니다. 그 전에도 5.x 계열은 SOC 기능을 계속 더했습니다. **5.6**(2026년 2월)은 포털, 전체 검색, 공유 보기와 필터를, **5.7**(2026년 4월)은 MFA 강제, 대소문자 구분 없는 관찰 대상 유형, 작업의 *처리 시간(Time to handle)* KPI, 여러 관찰 대상에 한 번에 대응기 실행을, **5.8**(2026년 9월)은 경보·사건·작업의 기본 **SLA 추적**을 더했습니다.
    - **AI 연결.** StrangeBee는 AI 비서와 에이전트가 Model Context Protocol로 사건을 읽고 다룰 수 있게 하는 **TheHive MCP 서버**를 내놓았고(2026년 7월 정식 출시), ONE 판은 내장 AI 기능을 내세웁니다. AI가 쓴 사건 요약은 분석가가 확인하는 초안으로 다루세요.
    - **Cortex 4**(2025년 11월)는 Elasticsearch 8을 지원하고, 분석기·대응기 목록은 계속 늘고 있습니다(예: Microsoft Entra ID 조회). TheHive의 옛 v0 API는 지원 중단 예정(deprecated)이니, 스크립트는 API v1을 써야 합니다(Python 클라이언트 thehive4py 2.0이 v1용입니다).
    - **이제 많은 SOC가 XDR이나 SIEM 콘솔 안에서 사건을 처리합니다.** 이런 콘솔은 경보를 자동으로 사고로 묶어 주고, 별도 IMS는 주로 여러 도구에 걸친 사건, 규제상 기록 보관, 멀티테넌트 업무(MSSP)에 씁니다. 이 페이지의 개념은 둘 다에 적용됩니다. DFIR-IRIS 같은 오픈소스 대안도 작은 팀에서 여전히 인기가 있습니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **회사 SOC에 Community 판을 깔지 마세요.** 비상업적 용도로만 허가돼 있습니다. 회사의 실제 운영에는 유료 라이선스가 필요합니다. 도구를 중심으로 업무 과정을 짜기 전에 비용을 계획하세요.
    - **TheHive 4나 옛 Cortex 버전을 돌리지 마세요.** 유지보수가 끝났습니다. 사고 데이터로 가득한 지원 끝난 사건 시스템은 매력적인 표적입니다. TheHive 5.x/6는 정기적으로 패치하세요 — 2026년 릴리스 노트에는 보안 수정이 여러 번 들어 있습니다.
    - **분석기가 새지 않게 하세요.** 외부 분석기마다 최대 TLP/PAP를 정하고, 민감한 내부 파일은 절대 공개 샌드박스에 올리지 마세요.
    - **MFA와 역할 설계를 건너뛰지 마세요.** IMS에는 여러분 약점에 대한 가장 민감한 기록이 있습니다. MFA를 강제하고(이제 기본 기능), 최소 권한 역할을 주고, 서비스 계정 API 키는 권한을 좁게 두세요.
    - **종결 필드 없이 닫지 마세요.** "종결 – 완료"라고만 적힌 사건은 아무것도 가르쳐 주지 않습니다. 필수 필드, 제대로 된 요약, 분류가 사건을 지표로 바꿉니다.

## 확인 문제 { #quiz }

### 문제 1

피싱 조사 중에 관찰 대상 다섯 개를 넣습니다. 수신자의 호스트 이름, 발신자 주소, 업체의 캠페인 보고서에서 가져온 도메인 두 개(Corvel 호스트 중 조회한 곳 없음), 그리고 DNS 로그상 호스트 세 대가 연락한 도메인 하나. 각각 **IOC**와 **sighted** 표시를 어떻게 하고, 왜 중요할까요?

??? success "정답과 해설"
    **수신자 호스트 이름:** IOC 끔(피해자이지 지표가 아님), sighted 켬(우리 환경에 있음). **발신자 주소:** IOC 켬, sighted 켬(메일이 우리 메일함에 닿았음). **업체 보고서의 도메인 두 개:** IOC 켬, sighted **끔** — 악성으로 보지만 Corvel에서 보인 적이 없음. **호스트 세 대가 연락한 도메인:** IOC 켬, sighted 켬. 이 표시들이 이후 결정을 이끌기 때문에 중요합니다. 무엇을 지표로 TIP에 내보낼지(IOC), 그리고 우리 환경이 **실제로 노출됐는지**(sighted) — 지표와 보고에도, 그리고 새 경보에서 이 값을 보고 우리가 정말 당했는지 알아야 하는 다음 분석가에게도.

### 문제 2

여러분 SOC의 IMS는 사건 단위 배정만 됩니다. 새내기 분석가가 악성코드 사건을 맡았는데 페이로드를 분석해 본 적이 없어, 사건이 세 시간째 그대로입니다. TheHive 구조에서 배운 것으로 문제를 설명하고, 도구를 바꾸는 경우와 바꾸지 않는 경우 각각 해결책을 말해 보세요.

??? success "정답과 해설"
    문제: 사건 단위 배정에서는 사건 담당자가 모든 단계를 끝내야 하므로, 낯선 단계 하나가 사건 전체를 막습니다 — 봉쇄가 늦어지고, 새내기가 체계적으로 배울 길도 없습니다. **해결 1(도구):** **작업 단위 배정**을 지원하는 IMS를 써서 페이로드 분석 작업은 선임에게 주고, 새내기는 나머지 작업을 동시에 계속한 뒤 선임의 작업 로그를 읽고 그 단계를 배웁니다. **해결 2(같은 도구, 과정):** 어려운 단계를 전문가가 맡는 **연결된 하위 사건이나 자식 티켓**으로 쪼개거나, 상향 규칙("30분 넘게 막힌 작업은 팀 채널에 올린다")을 두고, 플레이북 단계마다 문서화된 방법 안내를 링크하세요. 어느 쪽이든 교대 때 일이 멈추지 않도록 인계를 작업 단위로 하세요.

### 문제 3

동료가 시간을 아끼려고 모든 사건을 해결 상태("TP"/"FP")만 적고 닫자고 제안합니다. 종결 기록이 무엇을 위해 있는지를 근거로 찬성이나 반대 의견을 내 보세요.

??? success "정답과 해설"
    반대입니다. 해결 상태만으로는 진짜 경보가 몇 개였는지는 알지만, **무슨 일이** 있었는지, 공격자가 **어떻게** 들어왔는지, **무엇이** 영향받았는지, **어떻게** 탐지했는지, 봉쇄에 **얼마나** 걸렸는지는 모릅니다. 그 종결 필드와 요약이 월간 지표를 만들고(예: 매크로 문서가 매크로 예외인 재무팀에서만 영향 있는 사고를 냈다는 발견), 방어 투자의 근거가 되고, 실제로 조직에 닿는 것을 위협 인텔리전스 팀에 알려 줍니다. 종결을 빠르게 하려면 필드를 짧은 선택 목록으로 만들고, 일부는 자동으로 채우고(시각, 탐지 출처, 템플릿), 요약은 작업 로그에서 미리 채워 분석가가 고치게 하세요 — 하지만 필드를 없애지는 마세요.

## 관련 레퍼런스 { #related }

- [사고 관리 시스템과 플레이북 — 섹션 개요](index.md)
- [사고 관리 시스템과 플레이북](ims-playbooks.md) — IMS 고르기와 플레이북 쓰기
- [사고 분류](categorisation.md) — 이 페이지에서 쓴 종결 필드
- [티어형과 티어 없는 SOC](../soc-foundations/soc-structure.md) — 작업 단위 배정이 티어 없는 팀에 맞는 이유
- [분석 OPSEC, TLP와 PAP](../analysis-opsec/opsec-tlp-pap.md) — 조회가 드러내는 것과 TLP/PAP로 제한하기
- [자동화 대 오케스트레이션과 SOAR](../automation/automation-vs-orchestration-soar.md) — 보강과 대응 자동화
- [사건을 잘 닫기](../quality-review/documentation-classification.md) — 종결 시 문서화와 분류
- [피싱 전달](../../../adversary/phishing-delivery.md) — 피싱 첨부 파일과 링크가 작동하는 방식
