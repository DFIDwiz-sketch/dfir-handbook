---
title: "SOAR와 SOC 도구 지도 — 자동화 대 오케스트레이션, SOAR 플랫폼과 그것이 더해 주는 가치, SIEM·TIP·IMS·SOAR가 맞물리는 방식, 그리고 지식 저장소"
tags:
  - training
  - blue-team
  - soc
  - soar
  - automation
  - knowledge-management
---

# SOAR와 SOC 도구 지도 — 자동화 대 오케스트레이션, SOAR 플랫폼과 그것이 더해 주는 가치, SIEM·TIP·IMS·SOAR가 맞물리는 방식, 그리고 지식 저장소 { #soar-tool-map }

!!! abstract "이 페이지에서 다루는 것"
    SIEM 섹션의 마지막 페이지이자, SOC 핵심 도구 묶음의 마지막 도구입니다. 먼저 <strong>자동화(Automation)</strong>(사람이 하던 일 하나를 소프트웨어가 대신 하는 것)와 <strong>오케스트레이션(Orchestration)</strong>(자동화된 일들을 조건을 붙여 하나의 업무 흐름으로 엮는 것)의 차이를 봅니다. 작은 동작 목록과 업무 흐름 하나를 한 줄씩 읽으면서요. 그리고 SOC가 얻는 여섯 가지 **이점**을 가상의 전후 비교표로 봅니다. 이어서 **SOAR 플랫폼** 지형입니다. 보안 전용 제품, 이제 SIEM이나 XDR 안에 SOAR가 들어간 플랫폼, 무료 범용 업무 흐름 도구(Node-RED, StackStorm, n8n, Huginn, Airflow), 그리고 TheHive용 Cortex — 각 제품의 2026년 상태까지. 페이지의 가운데는 **SOAR가 더해 주는 가치**입니다. 흔한 플레이북 단계 일곱 개(스팸 물결 범위 파악, 도메인 차단, C2 보강, 감염 호스트 격리, 비밀번호 강제 재설정, 패시브 DNS·WHOIS·GeoIP 조회, 재설치 요청 보내기)를 각각 입력·동작·출력·안전장치로 나눠 보고, 이어서 명령·제어(C2) 경보 하나를 경보 JSON부터 사건에 적힌 메모까지 **처음부터 끝까지 보강하는 흐름**을 시간표와 모든 결정과 함께 따라갑니다. 다음은 **SOC 도구 지도**입니다. SIEM, 사고 관리 시스템, 위협 인텔리전스 플랫폼, SOAR 플랫폼이 서로 데이터를 어떻게 주고받는지("무엇을 찾을지"와 "무엇이 보였는지"), 그리고 지표 하나가 이 고리를 한 바퀴 도는 모습을 따라갑니다. 그다음은 잊기 쉬운 도구, **지식 저장소와 코드 저장소**입니다. 위키, OneNote, SharePoint, Confluence, git — 성공의 일곱 가지 열쇠, 위키 구성 예, 저장소 구성 예, 짧은 커밋 이력까지. 섹션 정리에서 네 도구를 하나로 묶습니다. 2026년 관점에서는 SOAR가 SIEM/XDR로 흡수되는 흐름, 에이전트형 AI SOC 플랫폼, D3·Google·Splunk·Palo Alto의 제품 변화, n8n의 성장, 문서의 코드화(Docs-as-Code)를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Harbourline Logistics), 호스트 이름, 계정, 경보·사건 번호, API 엔드포인트, JSON 필드, 도메인(`.example`), IP 주소(문서용과 사설 대역), 시간, 건수와 모든 수치는 설명용 가상 값입니다. 제품 이름은 시장을 설명하려고만 썼고, 추천하려는 뜻은 없습니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. **자동화**는 사람이 손으로 하던 특정한 일 하나를 이제 스크립트나 소프트웨어가 한다는 뜻입니다 — "이 IP 평판 조회", "이 계정 비활성화". **오케스트레이션**은 한 단계 위입니다. **자동화된 일들을 조건 로직을 붙여 업무 흐름으로 엮습니다**("평판이 나쁘고 호스트가 일반 PC면 격리, 아니면 티켓 열기"). 가장 쉬운 생각법: **SOAR가 플레이북을 대신 실행해 준다**.
2. 이점은 구체적입니다. **표준화된 대응**(플레이북이 매번 똑같이 실행됨), **즉각적인 대응 시간**, **피로는 줄이면서 더 많은 경보 처리**, 새 분석가의 **빠른 적응**, **중요한 일에 집중**, 그리고 하루에 쉰 번씩 같은 복사·붙여넣기를 안 해도 되는 **더 행복한 분석가**.
3. **SOAR**는 **Security Orchestration, Automation and Response**(보안 오케스트레이션·자동화·대응)의 줄임말입니다. 통합 코드(각 도구 API로 연결하는 커넥터) + 업무 흐름 엔진 + 보통은 사건 화면입니다. 제품은 전용 SOAR 플랫폼부터 SIEM·XDR 묶음 안에 들어간 SOAR까지 있고, 무료 범용 업무 흐름 도구(Node-RED, StackStorm, n8n, Huginn, Airflow)는 보안용 기성 연동만 없을 뿐 같은 오케스트레이션을 합니다. **Cortex**는 TheHive에 클릭 한 번 보강을 줍니다.
4. SOAR가 가장 큰 가치를 내는 곳은 흔한 플레이북의 **첫 조사 단계** 자동화입니다. 스팸 물결 범위 파악, 도메인 차단, C2 도메인 보강, 감염 PC 격리, 피싱 후 비밀번호 강제 재설정, 패시브 DNS·WHOIS·GeoIP 조회, 헬프데스크에 재설치 요청 보내기. 모두 "경보에서 필드를 꺼내고, API를 부르고, 답에 따라 행동"입니다.
5. SOAR 플랫폼은 이걸 <strong>로우코드·노코드(Low-code/No-code)</strong>로 만듭니다. 각 단계가 시각적 업무 흐름의 상자 하나이고 입력·출력·조건이 있습니다. 기본 제공 동작이 대부분의 직접 코딩을 대신합니다 — 분석가 대부분이 프로그래머가 아니니 이게 중요합니다.
6. SOC의 네 핵심 도구는 하나의 시스템입니다. **SIEM**은 로그와 경보를 모으고 검색합니다. **TIP**은 SIEM에 **무엇을 찾을지** 알려 주고 **무엇이 보였는지**를 돌려받습니다. 경보는 **IMS**(또는 SIRP)의 **사건**이 되어 분석가에게 배정되고 분석가는 플레이북을 따릅니다. **SOAR**는 **API**로 이 모두에 연결해 보강하고 행동합니다. 그래서 사람이 사건을 열 때 맥락이 이미 있습니다.
7. SOC에는 **나머지 모든 것**을 둘 곳도 필요합니다. 비정형·반정형 정보(신입 교육 자료, 훈련, 회의록, 작업 방법)를 둘 **지식 저장소**와, 스크립트·규칙·플레이북 코드를 둘 **버전 관리 코드 저장소**(git).
8. 가장 좋은 지식 도구는 팀이 **실제로 쓰는** 도구입니다. 실시간 공동 편집, 쉬운 검색, 버전 이력과 댓글, 자동 동기화, 낮은 학습 부담, 서식 있는 글과 그림, 문서 변경 알림을 보세요. 조금이라도 귀찮으면 사람들은 기록을 멈춥니다.

## SOC에서 왜 중요한가 { #why }

SOC는 늘 사람이 모자랍니다. 경보 양은 해마다 늘고, 공격자는 더 빨라지고, 분석가가 IP 주소 하나를 브라우저 탭 하나에서 다른 네 개로 복사하는 데 쓰는 한 시간은 생각하는 데 쓰지 못한 한 시간입니다. 자동화는 SOC가 그 시간을 되사는 방법이고, 오케스트레이션은 플레이북의 지루한 단계들이 **매번, 같은 순서로, 몇 초 안에** — 일요일 새벽 3시에도 — 일어나게 만드는 방법입니다.

SIEM, TIP, IMS, SOAR가 어떻게 연결되는지 이해하는 것도 그만큼 중요합니다. 많은 SOC가 네 도구를 다 갖고도 섬처럼 따로 돌립니다. 지표는 TIP에 있는데 SIEM에 가지 않고, 경보는 손으로 사건 시스템에 다시 입력하고, 보강은 브라우저에서 손으로 합니다. 도구는 그 사이로 데이터가 흐를 때에만 값을 합니다. 그리고 신입 분석가가 왔을 때, 선배를 10분마다 붙잡지 않고도 "여기서는 이렇게 한다"를 배우게 해 주는 게 지식 저장소입니다.

## 자동화와 오케스트레이션 { #automation-orchestration }

### 주방 비유 — 그리고 기술적 실체 { #kitchen }

바쁜 식당 주방을 떠올려 보세요. 푸드 프로세서, 밥솥, 식기세척기는 각자 요리사가 손으로 하던 **일 하나**를 합니다. 그게 **자동화**입니다. 이제 주방장 — 또는 주방 전체가 따르는 레시피 카드 — 이 이렇게 말한다고 해 봅시다. "밥을 안쳐. 밥이 다 되면 접시에 담아. 7번 테이블이 맵게 주문했으면 고추를 넣어. 그다음 내보내." 기계들은 그대로입니다. 새로운 건 그 기계들을 잇는 **순서와 결정**입니다. 그게 **오케스트레이션**입니다.

다시 SOC로 돌아옵시다. 자동화는 API 호출 하나를 재사용할 수 있는 동작으로 감싼 것입니다. 오케스트레이션은 그런 동작 여러 개를 순서대로 실행하고, 한 동작의 출력을 다음 동작에 넘기고, 결과에 따라 갈라지는 업무 흐름입니다.

### 작은 동작 목록 { #action-library }

Harbourline Logistics의 자동화된 동작 다섯 개입니다. 각각 SOAR가 기본으로 주거나 팀이 한 번 만들어 둔 작은 통합 코드입니다.

```text
lookup_domain_reputation(domain)      -> {verdict, score, first_seen}
lookup_passive_dns(domain)            -> [{ip, first_seen, last_seen}, ...]
get_asset_info(hostname)              -> {owner, department, criticality, os}
isolate_host(hostname, reason)        -> {status, edr_action_id}
create_ticket(queue, summary, body)   -> {ticket_id}
```

한 줄씩:

- `lookup_domain_reputation(domain)` — 도메인을 받아 평판 서비스에 물어봅니다. 판정(`malicious`, `suspicious`, `unknown`, `clean`), 점수, 처음 보인 날짜를 돌려줍니다. 이것만으로도 분석가가 웹페이지를 열고 도메인을 붙여넣는 수고를 덜어 줍니다.
- `lookup_passive_dns(domain)` — 그 도메인이 그동안 가리켰던 IP 주소들을 돌려줍니다. 도메인이 이리저리 옮겨 다니는지 볼 수 있습니다.
- `get_asset_info(hostname)` — 자산 목록(또는 CMDB)에 이 PC의 주인, 부서, 중요도, 운영체제를 묻습니다.
- `isolate_host(hostname, reason)` — EDR에게 이 호스트를 EDR 자체의 관리 통로만 남기고 네트워크에서 끊으라고 합니다. 이건 **대응 동작**입니다. 환경을 바꿉니다.
- `create_ticket(queue, summary, body)` — 다른 팀의 대기열(예: 헬프데스크)에 티켓을 엽니다.

하나하나가 자동화입니다. 이 중 어느 것도 판단하지는 않습니다.

### 같은 동작들을 오케스트레이션하면 { #orchestrated-workflow }

이제 오케스트레이션입니다. "C2(명령·제어) 비컨 의심" 경보 유형을 위한 업무 흐름을, 많은 SOAR 플랫폼이 시각 편집기 뒤에 저장하는 것과 비슷한 간단한 YAML 비슷한 형식으로 써 보면:

```yaml
workflow: c2-beacon-triage
trigger: siem.alert.rule_name == "Possible C2 beacon"
steps:
  - rep   = lookup_domain_reputation(alert.destination.domain)
  - pdns  = lookup_passive_dns(alert.destination.domain)
  - asset = get_asset_info(alert.host.name)
  - add_note(case, rep, pdns, asset)
  - if rep.verdict == "malicious" and asset.criticality != "high":
      - approval = request_approval(role: "tier2", timeout: 15m)
      - if approval == "approved":
          - isolate_host(alert.host.name, reason: case.id)
  - else:
      - set_case_priority(case, "medium")
```

한 줄씩 읽어 보면:

- `workflow:` — 이름. 분석가와 로그가 이 흐름을 가리킬 수 있게 합니다.
- `trigger:` — 무엇이 이 흐름을 시작하나. 규칙 이름이 "Possible C2 beacon"인 SIEM 경보입니다. 경보가 도착하는 순간 흐름이 시작됩니다.
- `rep = ...` — 첫 동작: 도메인 평판. 결과를 `rep`라는 변수에 담습니다.
- `pdns = ...` — 두 번째 동작: 같은 도메인의 패시브 DNS.
- `asset = ...` — 세 번째 동작: 출발지 호스트의 주인과 중요도.
- `add_note(...)` — 세 결과를 모두 사건에 적습니다. 분석가는 사건을 여는 순간 이걸 봅니다.
- `if rep.verdict == "malicious" and asset.criticality != "high":` — **결정**입니다. 도메인이 나쁜 것으로 알려져 있고 **그리고** 호스트가 중요 서버가 아닐 때만(중요 서버 격리는 사람이 업무 영향을 따져야 하니까) 흐름이 더 나아갑니다.
- `request_approval(role: "tier2", timeout: 15m)` — <strong>사람 관문(Human Gate)</strong>. 흐름이 멈추고 2단계(Tier 2) 분석가에게 승인을 요청합니다. 15분 안에 답이 없으면 격리하지 않습니다.
- `isolate_host(...)` — 승인 뒤에만 실행되고, 사건 ID를 이유로 기록합니다. 그래서 EDR 자체 로그가 사건을 가리킵니다.
- `else: set_case_priority(case, "medium")` — 그 밖의 경우엔 우선순위만 정하고 사건을 사람에게 남깁니다.

"SOAR가 플레이북을 대신 실행해 준다"는 게 바로 이 뜻입니다. C2 플레이북의 앞쪽 몇 단계 — 순수한 조회 단계 — 는 사람이 보기 전에 끝나고, 위험한 단계는 사람의 결정을 기다립니다.

### 여섯 가지 이점을 구체적으로 { #benefits }

| 이점 | 뜻 | Harbourline 예(가상) |
| --- | --- | --- |
| 표준화된 대응 | 플레이북이 매번 같은 단계를 같은 순서로 실행 | 이전: 피싱 사건 10건 중 3건이 "누가 또 받았나?" 검색을 빠뜨림. 이후: 10건 모두 포함 |
| 즉각적인 대응 시간 | 경보가 도착하는 순간 단계가 시작 | 손 조회 평균 9분 걸리던 보강이 40초 만에 준비 |
| 더 많은 처리량, 적은 피로 | 지치지 않고 분석가 1인당 더 많은 경보 처리 | 근무 1회당 분석가 1인의 피싱 신고 처리: 18 → 45건 |
| 빠른 적응 | 신입이 맥락이 채워진 안내형 사건을 따라감 | 신입이 혼자 피싱 사건을 닫기까지 5주 → 2주 |
| 집중 | 사람이 조회가 아니라 판단에 시간을 씀 | 근무 시간 중 도구 사이 데이터 복사 비율: 약 35% → 약 10% |
| 더 행복한 분석가 | 반복 작업은 줄고, 흥미로운 일은 늘고 | 분류 당번에서 빼 달라는 요청 감소(내부 설문) |

이 이점이 광고 문구가 아니라 진짜인 이유: 자동화가 없애는 일은 **매번 똑같은** 일 — 같은 조회, 같은 검색, 같은 티켓 칸 — 입니다. 사람은 똑같은 반복에 약하고(피곤하면 단계를 빼먹고, IP 주소를 잘못 칩니다), 컴퓨터는 그 일에 강합니다. 사람에게 남는 건 판단이 필요한 부분이고, 그게 분석가가 원래 하고 싶은 일입니다.

!!! tip "[보충] 처음부터 자동화하지 말아야 할 것"
    **읽기 전용** 동작(조회, 검색, 보강, 메모)부터 시작하세요. 아무것도 망가뜨릴 수 없고, 시간 절약의 대부분을 줍니다. **쓰기** 동작(차단, 격리, 비활성화, 삭제)은 입력 검증이 갖춰지고 승인 관문이나 확실한 허용 목록이 생긴 뒤에 더하세요. 잘못된 경보를 먹고 돌아가는 차단 동작은 어떤 공격자보다 빨리 업무 시스템을 멈출 수 있습니다.

## SOAR 플랫폼 { #soar-platforms }

자동화 수요가 커지면서 SOAR라는 제품 범주가 생겼습니다. 이 범주를 중심으로 새 회사들이 세워졌고, 기존 보안 업체들도 앞다퉈 이 기능을 붙였습니다 — 어떤 곳은 다른 회사 SOAR에 자기 상표를 붙여 팔고(화이트 라벨), 어떤 곳은 SOAR 업체를 통째로 샀습니다. 지금은 거의 모든 큰 보안 플랫폼에 어떤 형태든 오케스트레이션이 들어 있습니다.

### 지형과 2026년 상태 { #landscape }

| 제품(2022년 무렵 흔히 나열되던 것) | 정체 | 2026년 상태(구매 전 확인 필요) |
| --- | --- | --- |
| Splunk SOAR(옛 Phantom) | 보안 전용 SOAR | 2024년 Splunk 인수 이후 Cisco 소속. Splunk Enterprise Security와 함께 판매 |
| Palo Alto Networks Cortex XSOAR(옛 Demisto) | 보안 전용 SOAR | Palo Alto는 **Cortex AgentiX**를 XSOAR의 에이전트형 진화로 내세움. Cortex XSIAM에도 자동화 내장 |
| Siemplify | 보안 전용 SOAR | 2022년 Google이 인수. 지금은 **Google Security Operations**의 SOAR 부분 |
| Swimlane | 보안 전용, 로우코드 자동화 | 여전히 독립 회사. AI 자동화 플랫폼으로 홍보 |
| FortiSOAR | Fortinet의 SOAR | Fortinet Security Fabric의 일부로 계속 판매 |
| NetWitness Orchestrator | NetWitness 플랫폼과 함께 제공되던 SOAR | NetWitness는 업체로 계속 존재. 현재 구성은 확인 필요 |
| D3 XGEN SOAR | 보안 전용 SOAR | D3 Security는 이제 AI SOC 플랫폼(Morpheus)을 앞세움 |
| Rapid7 Komand | 보안 전용 SOAR | **Rapid7 InsightConnect**가 됨 |
| IBM Node-RED | 무료 흐름 기반 프로그래밍 도구(보안 전용 아님) | 오픈 소스, OpenJS Foundation 프로젝트 |
| StackStorm | 무료 이벤트 기반 자동화("운영용 IFTTT") | 오픈 소스, Linux Foundation 프로젝트 |
| n8n | 직접 설치 가능한 업무 흐름 자동화(fair-code 라이선스) | 널리 쓰임. AI 에이전트 업무 흐름에도 많이 쓰임 |
| Huginn | 무료, 직접 설치하는 감시·행동 에이전트 | 오픈 소스, 커뮤니티 관리 |
| Apache Airflow | 무료 업무 흐름 스케줄러(데이터 파이프라인) | 오픈 소스, 아주 활발. 실시간 경보 대응이 아니라 일괄 파이프라인용 |
| Cortex(TheHive용) | 무료 분석기·대응기 엔진 | 오픈 소스. TheHive와 MISP에 연결 |

이 표에서 가져갈 것 두 가지. 첫째, 이름과 주인이 빨리 바뀝니다. 몇 년 전 제품 목록에는 이름이 바뀌었거나 합쳐졌거나 새로 만들어진 제품이 여러 개 섞여 있습니다. 둘째, "보안 SOAR"와 "범용 업무 흐름 도구"의 구분이 중요합니다. 보안 SOAR는 **수백 개의 기성 커넥터**(EDR, 방화벽, 이메일 게이트웨이, TIP, IMS)와 사건 화면, 증거 처리 같은 보안 전용 기능을 함께 줍니다. Node-RED나 n8n 같은 범용 도구는 같은 업무 흐름 엔진을 주지만 커넥터는 직접 만들거나 설정해야 합니다. 홈랩이나 개발자가 있는 작은 팀이면 괜찮지만, 분석가들로 이루어진 SOC에게는 더 어렵습니다.

### 배움용 도구로서의 Node-RED { #node-red }

Node-RED는 모든 SOAR가 속에서 무엇을 하는지 이해하기 좋은 도구입니다. 흐름(Flow)은 선으로 이어진 <strong>노드(Node)</strong>들의 집합입니다. 메시지 객체(`msg`)가 선을 따라 이동하고, 각 노드가 `msg.payload`를 읽거나 바꿉니다. 아주 작은 보강 흐름을 내보내면 이렇게 생겼습니다.

```text
[http in: POST /alert] -> [function: extract domain] -> [http request: GET reputation API]
      -> [switch: payload.verdict] --"malicious"--> [http request: POST case note]
                                    --other-------> [debug]
```

- `http in` — Node-RED가 SIEM이 `/alert`로 경보를 POST하기를 기다립니다.
- `function: extract domain` — JavaScript 세 줄로 `msg.domain = msg.payload.destination.domain`을 설정합니다.
- `http request` — 그 도메인으로 평판 API를 부릅니다.
- `switch` — 판정에 따라 갈라집니다. 오케스트레이션의 조건 로직입니다.
- 악성 갈래는 사건 시스템에 메모를 POST하고, 나머지는 디버그 로그로만 갑니다.

상용 SOAR는 `http request`와 `function` 상자를 이름 붙은 기성 동작("VirusTotal: Domain Reputation", "TheHive: Add Task Log")으로 바꾸고, 자격 증명 관리, 감사 로그, 사건 화면을 더합니다. 하지만 모양은 똑같습니다.

### Cortex와 TheHive { #cortex }

사건 시스템이 TheHive라면, 짝꿍인 **Cortex**가 완전한 SOAR 없이도 자동화를 줍니다. <strong>분석기(Analyzer)</strong>는 관찰 대상(IP, 도메인, 해시, URL, 이메일 주소)을 받아 보고서를 돌려줍니다 — 평판, WHOIS, 패시브 DNS, 샌드박스 결과. <strong>대응기(Responder)</strong>는 행동을 합니다 — 도메인 차단, 알림 보내기. TheHive에서 분석가가 관찰 대상을 누르고 "Run analyzers"를 고르면, 결과가 `VT:Score=0/94` 같은 짧은 요약 태그와 함께 관찰 대상에 붙습니다. 완전히 자동으로 촉발되는 오케스트레이션이라기보다는 "버튼 한 번의 자동화"지만, 손 조회 대부분을 없애 줍니다. TheHive 자체는 기초 파트 앞쪽, 사고 관리 섹션에서 다뤘습니다.

## SOAR가 더해 주는 가치 { #value-adds }

아무 플레이북이나 잡고 각 단계마다 물어보세요. 이건 정말 사람이 필요한가, 아니면 "경보에서 필드를 읽고, API를 부르고, 답에 따라 행동"인가? 놀랄 만큼 많은 단계가 후자입니다. 일곱 개를 같은 방식으로 나눠 봅니다.

### 1. 스팸 — 이메일 물결의 범위를 로그로 확인 { #va-spam }

- **경보에서 얻는 입력:** 보낸 사람 `billing@invoice-portal.example`, 제목 `Overdue invoice 4471`, 메시지 ID.
- **동작:** 지난 24시간 동안 그 발신자나 그 제목의 모든 메시지를 이메일 게이트웨이 로그(또는 SIEM)에서 검색.
- **출력:** "수신자 37명, 35통 배달, 2통 격리. 사용자 4명이 링크를 클릭(프록시 로그 기준)". 이제 사건의 범위가 나왔습니다.
- **안전장치:** 읽기 전용 — 자동으로 돌려도 안전합니다. 후속 동작(메일함에서 메시지 지우기)은 승인을 받으세요.
- **ATT&CK:** 피싱(Phishing), T1566(.001 첨부 파일, .002 링크).

### 2. 웹 익스플로잇 — 자동 도메인 차단 { #va-block }

- **입력:** IDS나 프록시 경보에서 익스플로잇을 내려준 도메인.
- **동작:** 프록시나 DNS 방화벽의 API로 그 도메인을 차단 목록에 넣기.
- **출력:** 차단 ID와 만료 시각을 사건에 기록.
- **안전장치:** **쓰기** 동작입니다. 업무에 꼭 필요한 도메인과 회사 자체 도메인의 허용 목록과 대조하세요. 공유 호스팅이나 CDN 도메인 전체를 막지 마세요. 만료 시간을 두고, 누가 또는 무엇이 승인했는지 기록하세요.
- **ATT&CK:** 드라이브 바이 감염(Drive-by Compromise), T1189. 서버 쪽 익스플로잇이면 공개 애플리케이션 익스플로잇(Exploit Public-Facing Application), T1190.

### 3. 명령·제어 — 도메인 보강 { #va-c2 }

- **입력:** 비컨 의심 통신의 목적지 도메인.
- **동작:** 평판 서비스(VirusTotal 등), TIP, 패시브 DNS, WHOIS 조회.
- **출력:** 판정, 처음 보인 날짜, 등록 기관과 등록 후 경과 기간, 관련 IP, TIP 일치 항목과 그 맥락.
- **안전장치:** 읽기 전용이지만, 내부 데이터(내부 호스트 이름, 파일, 이메일)를 **절대** 공개 서비스에 보내지 마세요. 파일이 아니라 해시와 도메인을 조회하세요.
- **ATT&CK:** 애플리케이션 계층 프로토콜(Application Layer Protocol), T1071(.001 웹 프로토콜).

### 4. 바이러스 탐지 — 네트워크에서 격리 { #va-isolate }

- **입력:** 백신이나 EDR 경보의 호스트 이름.
- **동작:** EDR 네트워크 격리.
- **출력:** 격리 확인, 동작 ID. 사용자에게 무슨 일인지 알려 주는 메시지.
- **안전장치:** 서버나 중요 자산은 승인 없이 자동 격리하지 마세요. 그 호스트가 아직 같은 기기인지 확인하세요(DHCP와 호스트 이름 재사용). 속도 제한을 두세요(1분 안에 호스트 50대를 격리하려 한다면 멈추고 사람을 부르세요 — 감염 50건보다 잘못된 규칙일 가능성이 훨씬 큽니다).

### 5. 피싱 — 비밀번호 강제 재설정 { #va-reset }

- **입력:** 피싱 페이지에 자격 증명을 입력한 사용자(피싱 URL로 POST한 프록시 로그, 또는 본인 신고).
- **동작:** ID 제공자(IdP)에서 비밀번호를 만료시키고 활성 세션과 갱신 토큰(Refresh Token)을 폐기.
- **출력:** 재설정 시각, 폐기된 세션. 사용자에게 새 비밀번호를 정하고 MFA 재확인을 예상하라고 안내.
- **안전장치:** 그 계정이 비상용(Break-glass) 계정이나 서비스 계정이 아닌지 확인하세요. 곧 걸려 올 전화를 이해할 수 있게 헬프데스크에 알려 두세요.
- **ATT&CK:** 유효한 계정(Valid Accounts), T1078 — 공격자가 훔친 비밀번호로 다음에 할 일.

!!! tip "[보충] 이제 비밀번호 재설정만으로는 부족합니다"
    요즘 클라우드 ID 환경에서는 훔친 **세션 쿠키나 토큰**이 세션까지 폐기하지 않는 한 비밀번호를 바꾼 뒤에도 계속 동작합니다. 중간자(Adversary-in-the-Middle) 피싱 키트가 바로 그 토큰을 훔칩니다(ATT&CK 웹 세션 쿠키 탈취(Steal Web Session Cookie), T1539). 2026년의 피싱 플레이북은 세션을 폐기하고, 공격자가 추가한 새 MFA 수단이나 받은편지함 규칙이 있는지 보고, 최근 로그인을 검토해야 합니다 — 모두 자동화할 수 있습니다.

### 6. 보강 — 패시브 DNS, IP 주소, WHOIS, GeoIP { #va-enrich }

- **입력:** 경보 속 모든 외부 IP나 도메인.
- **동작:** 조회 묶음. 패시브 DNS(해석 이력), WHOIS/RDAP(등록자, 등록 기관, 생성일), ASN(그 IP를 가진 네트워크), GeoIP(대략적인 위치).
- **출력:** 사건 안의 작은 맥락 표 — 예: "도메인 생성 3일 전, 등록 기관 X, ASN 64500(호스팅 업체)에 호스팅, IP 위치는 다른 나라".
- **안전장치:** GeoIP는 대략치로 보세요(VPN과 클라우드 호스팅으로 쉽게 속일 수 있음). WHOIS는 일부가 가려져 있다고 생각하세요(개인정보 보호 서비스는 정상).

### 7. 복구 — 재설치 요청 작성·전송 { #va-rebuild }

- **입력:** 사건에서 감염이 확인된 호스트.
- **동작:** 헬프데스크 시스템에 호스트 이름, 주인, 사건 참조, 표준 "재설치 후 복원" 안내가 담긴 티켓 만들기.
- **출력:** 사건과 연결된 티켓 번호. 사건은 그 티켓이 닫히기를 기다립니다.
- **안전장치:** 재설치 요청을 보내기 **전에** 증거(메모리, 필요하면 디스크 이미지)를 수집했는지 확인하세요. 다시 설치한 PC에는 증거가 남아 있지 않습니다.

### 플랫폼이 이걸 로우코드로 만드는 방법 { #low-code }

SOAR의 시각 편집기에서는 이 단계 하나하나가 **상자**입니다. 입력을 정하고(예: "도메인 = 경보의 `destination.domain` 필드"), 출력에 이름을 붙이고(`rep`), 상자를 화살표로 잇습니다. **조건 상자**는 앞 상자의 출력을 읽어 갈래를 고릅니다. 대부분의 상자는 업체나 커뮤니티가 준 **기성 동작**입니다. "Domain Reputation"을 고르고, 설정된 연결을 고르고, 입력 필드를 이어 주면 끝입니다. 직접 코드는 빈틈에만 필요합니다. SOAR가 문턱을 낮춘 이유가 이겁니다. Python 스크립트를 한 번도 못 써 본 분석가도 동작하는 보강 흐름을 만들 수 있습니다.

## 실제 예제: C2 경보 하나를 처음부터 끝까지 보강하기 { #worked-example }

Harbourline의 SIEM이 화요일 02:13:41에 이 경보를 띄웁니다.

```json
{
  "alert_id": "SIEM-2026-118204",
  "rule_name": "Possible C2 beacon",
  "@timestamp": "2026-11-17T02:13:41Z",
  "host": { "name": "WS-FIN-0217", "ip": "10.20.6.44" },
  "user": { "name": "hli.tran" },
  "destination": { "domain": "cdn-sync.update-check.example", "ip": "203.0.113.57", "port": 443 },
  "beacon": { "connections": 288, "interval_seconds": 300, "jitter_pct": 4 }
}
```

필드별로:

- `alert_id` — SIEM의 ID. 사건에 복사되어 두 시스템이 서로를 찾을 수 있게 합니다.
- `rule_name` — 업무 흐름의 시작 조건.
- `@timestamp` — 규칙이 울린 시각(UTC).
- `host.name`, `host.ip` — 내부 업무용 PC. `WS-FIN`은 재무 부서를 뜻하는 것 같습니다.
- `user.name` — 로그인해 있던 사람.
- `destination.*` — 외부 도메인, 그 IP(문서용 대역), 포트 443(HTTPS).
- `beacon.connections: 288`, `interval_seconds: 300`, `jitter_pct: 4` — 약 5분마다 연결이 288번(288 × 5분 = 24시간), 흔들림은 4%뿐. 아주 규칙적이고 밤낮없는 통신은 악성코드가 조종자에게 안부를 묻는(Check-in) 전형적인 모습입니다(ATT&CK 애플리케이션 계층 프로토콜: 웹 프로토콜, T1071.001). 진짜 사람은 24시간 동안 5분마다 웹을 보지 않습니다.

앞 절의 업무 흐름이 실행됩니다. SOAR의 실행 로그:

```text
02:13:42  trigger matched   workflow=c2-beacon-triage  case=HL-CASE-3391 created
02:13:43  step rep          lookup_domain_reputation  -> verdict=malicious score=87 first_seen=2026-11-12
02:13:44  step pdns         lookup_passive_dns        -> 203.0.113.57 (2026-11-12..now), 198.51.100.23 (2026-11-12)
02:13:44  step asset        get_asset_info            -> owner=hli.tran dept=Finance criticality=medium os=Windows 11
02:13:45  step whois        lookup_whois              -> created=2026-11-11 registrar=Example Registrar privacy=yes
02:13:45  step tip          tip_search                -> 1 match: event "Loader campaign targeting logistics" (confidence 70)
02:13:46  step note         add_note                  -> note added to HL-CASE-3391
02:13:46  decision          verdict=malicious AND criticality!=high -> request approval
02:13:46  step approval     request_approval(tier2)   -> paged: on-call tier 2
02:19:10  step approval     -> approved by k.osei
02:19:12  step isolate      isolate_host(WS-FIN-0217) -> status=isolated edr_action_id=EDR-77120
02:19:13  step notify       send_user_message         -> hli.tran notified
02:19:14  workflow end      duration=5m32s (human wait 5m24s)
```

로그 읽기:

- **02:13:42** — 경보 1초 뒤, 사건이 생겼습니다. 아무도 아무것도 입력하지 않았습니다.
- **02:13:43~45** — 3초 동안 조회 다섯 번. 이걸 손으로 하면 — 평판 사이트, 패시브 DNS 도구, CMDB, WHOIS, TIP을 열고 매번 복사·붙여넣기 — 경보 하나에 보통 몇 분이 걸립니다.
- 답이 분명한 이야기를 합니다. 도메인은 **6일 전에 등록**됐고, 5일 전에 처음 보였고, 벌써 IP 두 개 사이를 옮겨 다녔고, 물류 회사를 노리는 로더(Loader) 캠페인에 관한 TIP 이벤트와 일치합니다. 호스트는 평범한 재무팀 PC입니다.
- **02:13:46** — 메모가 사건에 들어갔고, 결정 규칙이 "악성이고 중요 자산 아님"이라고 하니 혼자 행동하지 않고 승인을 요청합니다.
- **02:19:10** — 당직 분석가가 휴대폰으로 메모를 읽고 승인했습니다. 이 전체 사슬에서 사람이 쓴 시간은 읽고 결정하는 약 5분뿐입니다.
- **02:19:12** — EDR이 호스트를 격리하고, 동작 ID가 사건에 들어갑니다.
- **02:19:14** — 경보에서 봉쇄까지 총 5분 32초, 그중 기계가 쓴 시간은 8초.

다음 날 아침 분석가가 HL-CASE-3391을 열면 보이는 것:

```text
[SOAR enrichment] destination cdn-sync.update-check.example
  Reputation: MALICIOUS (87/100), first seen 2026-11-12
  WHOIS: created 2026-11-11 (6 days), privacy-protected
  Passive DNS: 203.0.113.57 (current), 198.51.100.23 (2026-11-12)
  TIP: matches "Loader campaign targeting logistics" (confidence 70)
Asset: WS-FIN-0217, owner hli.tran, Finance, criticality medium
Action: isolated 02:19 UTC by SOAR after approval (k.osei), EDR-77120
Next playbook steps (manual): collect triage package, find initial access, search for other hosts contacting 203.0.113.57 / 198.51.100.23
```

사람이 손대기 전에 사건이 절반은 처리돼 있습니다. 남은 단계 — 로더가 어떻게 들어왔는지 찾기, 다른 피해자 찾기, 제거 방법 결정 — 는 판단이 필요한 단계들입니다. 그리고 마지막 줄을 보세요. 업무 흐름이 플레이북의 **다음 수동 단계**까지 사건에 적어 둡니다. 그래서 신입 분석가도 무엇을 할지 압니다.

## SOC 도구 전체를 한데 모으면 { #tool-map }

이 파트에서 도구 네 개를 만났습니다. 이렇게 맞물립니다.

```text
                        ┌──────────────────────────────────────────┐
                        │                  SOAR                    │
                        │  (connects to everything through APIs:   │
                        │   enrichment, actions, case updates)     │
                        └───▲──────────────▲──────────────▲────────┘
                            │ API          │ API          │ API
   logs & alerts       ┌────┴────┐   alerts/incidents  ┌──┴──────┐
 ───────────────────►  │  SIEM   │ ──────────────────► │   IMS   │
 (endpoints, network,  │         │   for triage        │ (SIRP)  │
  cloud, security      └──▲───┬──┘                     └──▲──────┘
  tools)                  │   │                           │
          "what to look   │   │ "what was seen"           │ indicators from
           for" (IOCs,    │   │ (sightings)               │ closed cases
           watch lists)   │   ▼                           │
                       ┌──┴──────┐ ◄──────────────────────┘
                       │   TIP   │
                       └─────────┘
```

화살표 하나씩:

- **로그와 경보 → SIEM.** 모든 데이터 소스 — 엔드포인트, 네트워크 센서, 클라우드 서비스, 그리고 보안 도구들의 경보 — 가 SIEM에 도착하고, 거기서 검색·상관 분석·경보가 이루어집니다.
- **TIP → SIEM: "무엇을 찾을지".** TIP이 지표와 감시 목록(도메인, IP, 해시 — 맥락과 만료일 포함)을 SIEM으로 보내고, SIEM은 들어오는 로그와 과거 로그에 대조합니다.
- **SIEM → TIP: "무엇이 보였는지".** 지표가 일치하면 SIEM(또는 SOAR)이 TIP에 <strong>목격(Sighting)</strong>을 기록합니다. 그래서 TIP은 어떤 지표가 남의 보고서가 아니라 우리 환경에서 살아 있는지 알게 됩니다.
- **SIEM → IMS: 분류할 경보와 사고.** 사람이 봐야 할 경보는 경보 데이터가 붙은 사건이 됩니다(IMS에서 분류하는 경우). 어떤 SOC는 SIEM에서 분류하고 진짜 사고만 올립니다.
- **IMS → TIP.** 닫힌 사건에서 확인된 지표가 TIP으로 들어갑니다. 그래서 그 지표를 쓰는 다음 공격은 자동으로 잡힙니다.
- **SOAR ↔ 전부.** SOAR는 SIEM에서 경보를 읽고, SIEM을 검색하고, TIP에 묻고 갱신하고, IMS에 사건을 만들고 갱신하고, 보안 도구(EDR, 방화벽, 이메일 게이트웨이, ID 제공자)를 불러 행동합니다. 그게 그림 한가운데의 <strong>이벤트 보강(Event Enrichment)</strong> — 자동으로 모은 맥락을 분석가가 일하는 자리에 놓아 주는 것 — 입니다.

### 지표 하나가 고리를 한 바퀴 도는 모습 { #indicator-loop }

실제 예제의 도메인을 따라가 봅시다.

1. **TIP → SIEM.** 11월 15일, TIP이 `update-check.example` 하위 도메인들을 지표로 담은 공유 이벤트 "Loader campaign targeting logistics"를 받습니다. 30일 만료를 붙여 SIEM 감시 목록으로 보냅니다.
2. **SIEM.** 11월 17일 02:13, WS-FIN-0217에 대해 C2 규칙이 울립니다. 감시 목록 일치가 경보 심각도를 올립니다.
3. **SIEM → IMS.** 경보가 사건 HL-CASE-3391이 됩니다.
4. **SOAR.** 보강, 승인, 격리(위와 같음).
5. **SIEM → TIP.** SOAR가 TIP 지표에 목격을 더합니다. "Harbourline에서 2026-11-17에 호스트 1대에서 봄".
6. **IMS → TIP.** 사건을 닫을 때 분석가가 패시브 DNS에서 나온 두 번째 IP(`198.51.100.23`)와 로더 파일 해시를 맥락과 함께 새 속성으로 넣고, 합의된 TLP로 커뮤니티에 다시 공유합니다.
7. **TIP → SIEM.** 새 지표가 SIEM으로 — 그리고 그 공유 이벤트를 받는 모든 파트너에게 — 흘러갑니다.

이 고리가 도구 네 개를 두는 이유 전부입니다. 인텔리전스가 탐지를 더 낫게 만들고, 탐지가 사건을 만들고, 사건이 인텔리전스를 만들고, 자동화가 사람이 손으로 데이터를 옮기지 않아도 이 고리를 계속 돌립니다.

!!! tip "[보충] 2026년 플랫폼 안의 도구 지도"
    2026년 제품 상당수에서는 이 상자 서너 개가 하나의 플랫폼입니다. 사건 관리, 위협 인텔리전스, 자동화가 내장된 SIEM(흔히 XDR이나 "SecOps 플랫폼"으로 부름). 그림 속 **기능과 데이터 흐름**은 여전히 올바른 생각법입니다. 다만 네 도구 사이의 API가 아니라 한 제품 안에서 일어날 뿐입니다. 그런 플랫폼을 평가할 때는 화살표 하나하나를 확인하세요. 외부 인텔리전스를 받아들일 수 있나, 목격을 기록하나, 지표를 내보낼 수 있나, 우리의 다른 도구를 부를 수 있나?

## 지식 저장소와 코드 저장소 { #knowledge-base }

SIEM, TIP, IMS, SOAR는 각각 **정형** 데이터 — 이벤트, 지표, 사건, 업무 흐름 — 를 담습니다. 하지만 SOC는 그 어디에도 맞지 않는 정보도 많이 만듭니다. 신입 안내서, 훈련 자료, "프록시 로그는 이렇게 검색한다", 회의록, 네트워크의 특이점, 발표 자료, 사고 후 교훈. 그리고 **코드** — 스크립트, 파서, 탐지 규칙, 플레이북 코드 — 도 만들고, 이건 시간에 따라 추적해야 합니다.

### 두 종류의 저장소 { #two-stores }

| 필요 | 흔한 도구 | 이런 도구를 쓰는 이유 |
| --- | --- | --- |
| 비정형·반정형 글 — 안내서, 메모, 훈련, 작업 방법 | OneNote, SharePoint, 위키(Confluence, MediaWiki, Wiki.js), 마크다운 도구(HackMD 등) | 쓰고 고치기 쉽고, 서식 있는 글과 그림, 검색 |
| 코드와 엄격한 버전 관리가 필요한 모든 것 — 스크립트, 규칙, 파서, 플레이북 내보내기 | Git(GitHub, GitLab, Bitbucket, 또는 직접 운영하는 서버) | 모든 변경이 누가·언제·왜와 함께 기록. 합치기 전 검토. 어떤 버전으로든 되돌리기 |

대부분의 SOC는 결국 둘을 섞어 씁니다. 글은 공동 메모 도구나 위키에, 코드와 엄격한 버전 관리가 필요한 파일은 git(또는 버전 관리를 켠 SharePoint)에.

### 성공의 일곱 가지 열쇠 { #keys }

1. **실시간 공동 편집** — 사고나 회의 중에 여러 분석가가 같은 페이지에 동시에 쓰고 서로의 변경을 봅니다.
2. **쉬운 검색** — "메일함 감사 로그는 어떻게 뽑지?"를 10초 안에 못 찾으면 분석가는 동료에게 묻고, 지식 저장소는 죽습니다.
3. **버전 관리와 댓글** — 누가 왜 절차를 바꿨는지 보고, 잘못된 편집을 되돌릴 수 있습니다.
4. **자동 동기화** — 모두가 같은 최신 버전을 봅니다. "내 사본"과 "네 사본"이 없습니다.
5. **낮은 학습 부담** — 페이지 하나 추가하는 데 교육이 필요하면 안 됩니다.
6. **서식 있는 글과 그림** — 콘솔 화면 캡처, 그림, 표.
7. **문서 변경 알림** — 절차의 주인이나 구독자가 바뀐 걸 알게 됩니다.

이 모든 것 위에 있는 규칙: **사람들이 쓰고 싶을 만큼 간단해야 합니다.** 페이지 하나 추가하는 데 클릭이 열 번 들고 아무도 이해 못 하는 양식이 붙어 있으면, 분석가들은 배운 걸 기록하지 않게 되고 목적 자체가 사라집니다. OneNote가 인기인 이유(회의 메모가 참석자 모두에게 바로 동기화되고, 운영할 인프라가 없음)와 마크다운 위키가 기술 팀에게 인기인 이유(쓰기 빠르고, 서식 쉽고, git에 두기 쉬움)가 여기 있습니다.

### 예: SOC 위키 구성 { #wiki-layout }

```text
SOC Wiki
├── 00-Start-Here
│   ├── New analyst checklist (accounts, tools, first-week reading)
│   └── Who to call (escalation contacts, on-call rota link)
├── Environment
│   ├── Network overview (diagram, segments, egress points)
│   ├── Log sources (what we collect, retention, known gaps)
│   └── Crown-jewel systems (owners, normal behaviour)
├── How-To
│   ├── Searching proxy logs in the SIEM
│   ├── Pulling a triage package with the EDR
│   └── Submitting a sample to the internal sandbox
├── Playbook notes (links to IMS playbooks + lessons learned)
├── Training (recorded sessions, lab guides)
└── Meetings (weekly SOC sync, post-incident reviews)
```

왜 이런 모양인가: 첫 폴더는 신입의 첫날 질문(계정, 도구, 첫 주 읽을거리, 누구에게 연락할지)에 답하고, "Environment"는 "여기서 정상은 뭐지?"에 답하고, "How-To"는 플레이북에 들어가지 않는 절차를 담고, 교훈은 그것이 고쳐야 할 플레이북 옆에 둡니다. 자산 목록, 네트워크 구성도, 상부 보고 연락처 자체는 SOC 기초 섹션의 분석가가 꼭 알아야 할 문서 부분에서 다뤘습니다.

### 예: 코드 저장소 { #repo-layout }

```text
soc-code/
├── detections/          # SIEM rules and Sigma files, one file per use case
├── parsers/             # custom log parsing configs
├── soar/                # exported SOAR workflows (YAML/JSON)
├── scripts/             # helper scripts (triage collection, IOC extraction)
├── tests/               # sample events used to test detections
└── README.md            # how to contribute, review rules
```

폴더별로: `detections/`는 활용 사례 하나당 규칙 파일 하나, `parsers/`는 직접 만든 로그 파싱 설정, `soar/`는 내보낸 SOAR 업무 흐름, `scripts/`는 도우미 스크립트(분류 자료 수집, IOC 추출), `tests/`는 탐지를 시험할 표본 이벤트, `README.md`는 기여 방법과 검토 규칙입니다.

그리고 `git log --oneline`으로 본 짧은 이력:

```text
a41c9e2 detections: c2-beacon - raise jitter threshold to 10% after FP review (HL-CASE-3307)
7d02b18 soar: c2-beacon-triage - add WHOIS step and tier2 approval gate
3e9f5a0 parsers: fw-edge - fix time zone (device logs local time, not UTC)
c18b7d4 scripts: ioc-extract - defang output by default
```

한 줄씩:

- `a41c9e2` — 짧은 커밋 ID. 그다음 영역(`detections`), 항목(`c2-beacon`), 무엇을 바꿨는지, 그리고 계기가 된 사건까지 포함한 **이유**. 몇 달 뒤에도 누구든 왜 임계값이 10%인지 알 수 있습니다.
- `7d02b18` — 이 페이지 예제의 SOAR 업무 흐름 변경 자체도 버전 관리됩니다. 새 승인 관문이 문제를 일으키면 검토하거나 되돌릴 수 있습니다.
- `3e9f5a0` — 이유와 함께 기록된 파서 수정. 예전 이벤트들이 왜 한 시간씩 어긋나 보였는지 설명해 줍니다.
- `c18b7d4` — 안전한 동작(무력화한 지표, Defanged Indicator)을 기본값으로 만든 스크립트 변경.

`rule_final_v3_REALLYFINAL.txt` 같은 파일로 가득한 공유 드라이브는 이런 이력을 절대 줄 수 없습니다.

## SIEM과 자동화: 섹션 정리 { #section-summary }

| 도구 | 담는 것 | SOC에서의 역할 | 주요 연결 |
| --- | --- | --- | --- |
| SIEM | 모든 소스의 로그와 경보 | 검색, 시각화, 경보. 어떤 데이터가 있고 어떻게 읽는지 알아야 함 | TIP에서 감시 목록을 받음. IMS로 경보를 보냄. SOAR가 질의 |
| TIP | 맥락이 붙은 위협 정보 | 지표와 인텔리전스 보관. SIEM에 무엇을 찾을지 알려 줌 | SIEM과 IMS가 질의하고 더함(목격, 새 지표) |
| IMS / SIRP | 사건 | 경보가 추적되는 사고가 되어 분석가에게 배정되고 분석가는 플레이북을 따름 | SIEM에서 경보를 받음. SOAR가 보강·갱신 |
| SOAR | 업무 흐름과 연동 | 대응 시간을 줄이는 자동화: 즉각적인 맥락 수집과 보강, 승인된 행동 | API로 위 모두와 보안 도구에 연결 |
| 지식 저장소와 git | 글, 절차, 코드 | 팀이 아는 것과 만든 것을 지킴 | 플레이북과 사건에서 링크 |

SOC가 이 도구들을 다 갖고 있는데 서로 대화하지 않는다면, 가장 큰 이득은 새 도구가 아니라 **이미 가진 도구 사이의 더 나은 데이터 흐름**에서 나오는 경우가 많습니다. 대응 시간과 하루하루의 업무 질이 좋아지는 곳이 바로 거기입니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    자동화(일 하나)와 오케스트레이션(로직으로 엮은 일들)의 차이, 이점 목록, 그리고 "읽기 전용 보강부터 시작하고 위험한 동작에는 관문을 둬라"는 오늘날 SOAR가 설계되고 팔리는 방식 그대로입니다. 일곱 가지 가치 사례는 여전히 실제 SOC에서 가장 흔한 자동화이고, 피싱 분류와 보강이 맨 위에 있습니다. 네 도구의 데이터 흐름 — TIP이 SIEM을 먹이고, SIEM이 사건 시스템을 먹이고, 목격이 되돌아가고, SOAR가 API로 모두를 잇는 것 — 은 여전히 올바른 머릿속 그림이고, 지식 저장소와 git은 여전히 좋은 팀이 아는 것을 지키는 방법입니다.

!!! info "[변경됨] 바뀐 점"
    - **SOAR가 더 큰 플랫폼 안으로 들어가고 있습니다.** 업계 분석가들은 점점 SOAR를 독립 범주가 아니라 SIEM, XDR, "SecOps 플랫폼" 제품 안의 기능으로 봅니다. Splunk SOAR는 2024년 인수 이후 Cisco 포트폴리오의 일부이고, 옛 Siemplify는 Google Security Operations 안의 SOAR이며, Microsoft Sentinel은 자동화 규칙과 Logic Apps 플레이북을 쓰면서 통합 Defender 포털로 옮겨 가고 있습니다(Azure 포털 관리는 2027년 3월 31일 종료 예정).
    - **에이전트형 AI SOC 플랫폼.** 2025년부터 업체들은 고정된 순서도를 따르는 대신 조사 단계를 스스로 계획하고 실행하는 AI 에이전트를 붙였습니다. Palo Alto Networks는 2025년 말 Cortex XSOAR의 에이전트형 후속으로 **Cortex AgentiX**를 내놓았고, D3 Security는 이제 AI SOC 플랫폼(Morpheus)을 앞세우며, 여러 신생 회사가 1단계 분류용 "AI SOC 분석가"를 팝니다. 예측 가능하고 감사할 수 있어야 하는 행동에는 여전히 고정된(결정론적) 플레이북을 씁니다.
    - **노코드·범용 자동화가 커졌습니다.** 로우코드 보안 자동화 플랫폼(Tines, Torq, Swimlane 등)이 큰 묶음 제품과 경쟁하고, n8n 같은 범용 도구는 AI 에이전트 업무 흐름을 만드는 데 인기를 얻었습니다 — 같은 "업무 흐름 엔진 + 커넥터" 발상에, 이제 언어 모델이 단계로 들어간 것입니다.
    - **TheHive와 Cortex 라이선스.** TheHive 5는 StrangeBee의 상용 제품이고, 무료 Community 판은 비상업적 용도용입니다. Cortex는 여전히 오픈 소스입니다. "무료" 도구로 운영 SOC를 세우기 전에 라이선스 조건을 확인하세요.
    - **지식 저장소가 Docs-as-Code가 되고 AI로 검색됩니다.** 많은 팀이 절차를 마크다운으로 git에 두고(코드처럼 검토), 위키를 AI 도우미에 연결해 분석가가 평범한 말로 물어볼 수 있게 합니다. 그래서 위키의 **정확성과 최신성**이 더 중요해졌습니다. AI 도우미는 낡은 절차도 자신 있게 되풀이합니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **안전장치 없이 쓰기 동작을 자동화하지 마세요.** 차단, 격리, 비활성화, 삭제에는 입력 검증, 허용 목록, 속도 제한, 영향이 큰 자산에 대한 승인 관문, 되돌리는 방법이 필요합니다. 그렇지 않으면 잘못된 경보 하나나 오염된 피드 하나로 장애가 날 수 있습니다.
    - **AI 에이전트도 같은 한계 없이 행동하게 두지 마세요.** "호스트 격리"를 부를 수 있는 에이전트는 입력이 덜 예측 가능한 SOAR 동작입니다. 권한을 좁히고, 모든 행동을 기록하고, 위험한 것은 사람이 승인하게 하세요.
    - **조회 실패를 "깨끗함"으로 다루지 마세요.** 시간 초과나 사용량 제한 오류는 재시도나 사람에게 가야지, 절대 업무 흐름의 정상 갈래로 가면 안 됩니다.
    - **내부 데이터를 공개 서비스에 자동으로 보내지 마세요.** 서비스가 비공개이고 승인된 것이 아니라면 파일이나 이메일이 아니라 해시와 도메인을 조회하세요.
    - **자동화 계정에 넓고 영구적인 권한을 주지 마세요.** 방화벽과 EDR을 바꿀 수 있는 SOAR 서비스 계정은 최고의 표적입니다. 최소 권한, 비밀값은 볼트(Vault)에, 모든 행동은 기록.
    - **비밀번호만 재설정하고 끝내지 마세요.** 세션과 토큰도 폐기하고, 공격자가 추가한 MFA 수단과 메일함 규칙도 확인하세요.
    - **자격 증명이나 민감한 사건 데이터를 위키에 두지 마세요.** 지식 저장소는 널리 공유되고 AI 도구가 색인하는 경우가 많습니다. 비밀값은 볼트에, 사건 증거는 사건 시스템에 두세요.

## 확인 문제 { #quiz }

### 문제 1

동료가 말합니다. "우리 피싱은 자동화했어요 — SOAR가 발신자 평판을 확인하거든요." 이건 자동화인가요, 오케스트레이션인가요? 무엇이 있어야 오케스트레이션이 되고, 어느 단계에 사람을 남겨야 하나요?

??? success "정답과 해설"
    평판 조회 하나는 **자동화**입니다. 일 하나를 사람 대신 소프트웨어가 하는 것이죠. 여러 자동화된 일이 **조건 로직과 함께 업무 흐름으로 엮일 때** **오케스트레이션**이 됩니다. 예: 발신자·제목·URL 추출 → 메일 로그에서 모든 수신자 검색(물결 범위 파악) → URL과 발신자 평판 확인 → 프록시 로그에서 누가 클릭했는지 확인 → 누군가 클릭하고 자격 증명을 제출했으면 **그때** 세션 폐기와 비밀번호 강제 재설정 → 모든 것을 사건에 기록. 읽기 전용 단계는 자동으로 돌려도 됩니다. **쓰기** 단계 — 모든 메일함에서 메시지 지우기, 비밀번호 재설정, 도메인 차단 — 에는 검증이 있어야 하고, 영향이 큰 경우(임원, 많은 사용자, 공유되거나 업무에 중요한 도메인)에는 **사람 승인 관문**이 있어야 합니다.

### 문제 2

TIP에 지표가 4,000개 있고 SIEM에는 감시 목록이 있는데, 지난 1년 동안 TIP에 기록된 목격은 0건이고, 분석가들은 닫힌 사건의 지표를 스프레드시트에 붙여넣고 있습니다. SOC 도구 지도로 보면 무엇이 고장 났고, 무엇부터 고치겠어요?

??? success "정답과 해설"
    도구 사이의 데이터 흐름이 끊겨 있습니다. 목격 0건은 SIEM이 1년 동안 아무것도 맞추지 못했거나(가능하지만 드묾), 더 그럴듯하게는 **일치 결과가 TIP에 다시 기록되지 않는다**는 뜻입니다. "무엇이 보였는지" 화살표가 없어서 TIP은 어떤 지표가 우리 환경에서 살아 있는지 모릅니다. 스프레드시트는 **IMS → TIP** 화살표도 없다는 뜻입니다. 사건에서 확인된 지표가 TIP에 가지 않으니 SIEM 감시 목록에도 가지 않고, 같은 인프라를 쓰는 다음 공격이 자동으로 잡히지 않습니다. 먼저 고칠 것: (1) TIP → SIEM 전송이 실제로 되는지 확인(지표가 들어 있나, 최신인가, 만료되나?), (2) SIEM 일치를 TIP에 목격으로 자동 기록(SOAR 단계나 기본 연동), (3) 사건을 닫을 때 확인된 지표를 맥락과 함께 TIP으로 보내는 단계 추가. 목표는 이 페이지의 고리 전체를 사람이 데이터를 옮기지 않고 돌게 하는 것입니다.

### 문제 3

새 SOC 책임자가 팀의 OneNote 노트를, 모든 페이지에 14개 필드 양식을 쓰고 게시 전에 승인을 받아야 하는 강력한 문서 관리 시스템으로 바꾸려 합니다. 어떤 위험이 생기고, 대신 무엇을 제안하겠어요?

??? success "정답과 해설"
    위험은 지식 저장소를 아무도 안 쓰게 되는 것입니다. 지식 도구의 가장 중요한 성질은 **사람들이 쓰고 싶을 만큼 간단한 것**입니다. 페이지 추가가 느리고 관료적이면 분석가들은 배운 걸 기록하지 않고 다시 동료에게 묻게 되고, 사람이 떠나면 지식도 떠납니다. 제안: 비정형 메모에는 부담 없는 도구(실시간 공동 편집, 쉬운 검색, 자동 동기화, 서식 있는 글과 그림, 낮은 학습 부담)를 유지하고, 편집이 보이도록 **버전 이력과 변경 알림**을 더하고, 정말 통제가 필요한 것 — 스크립트, 탐지 규칙, SOAR 업무 흐름 내보내기, 공식 절차 — 만 **git**에 두세요. git에서는 합치기 전 검토가 일상 메모를 느리게 하지 않으면서 통제를 줍니다.

## 관련 레퍼런스 { #related }

- [SIEM·활용 사례·SOAR — 섹션 개요](index.md)
- [SIEM과 활용 사례](siem-use-cases.md) — SIEM이 하는 일과 활용 사례를 쓰고 시험하는 법
- [Kibana와 KQL로 검색하기](kibana-kql.md) — SIEM 직접 검색
- [사고 관리 시스템과 플레이북](../incident-management/ims-playbooks.md) — SOAR가 실행하는 플레이북
- [TheHive](../incident-management/thehive.md) — 사건, 관찰 대상, Cortex 분석기
- [TIP 기능·업무 흐름·피드](../cti-platforms/tip-features-feeds.md) — TIP 쪽에서 본 "무엇을 찾을지 / 무엇이 보였는지" 고리
- [MISP](../cti-platforms/misp.md) — 이벤트, 속성, 목격, 공유
- [자동화 대 오케스트레이션과 SOAR](../automation/automation-vs-orchestration-soar.md) — 운영 개선 파트에서 다루는, 무엇을 자동화할지 정하기
- [자동화 활용 사례와 도구](../automation/use-cases-tools.md) — 보강, 차단, 4-eyes 원칙을 더 깊이
- [SOC 문서와 지표](../soc-foundations/soc-info-docs-metrics.md) — 지식 저장소가 담아야 할 문서
