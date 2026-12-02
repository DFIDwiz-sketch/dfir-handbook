---
title: "SOAR 활용 사례와 도구 — 조회와 보강, 두 사람 확인과 추적성을 갖춘 차단, 실시간 샘플·정보 수집, Kansa, 경보와 사건 관리, Node-RED, 직접 만드는 스크립트"
tags:
  - training
  - blue-team
  - soc
  - automation
  - soar
  - incident-response
  - soc-operations
---

# SOAR 활용 사례와 도구 — 조회와 보강, 두 사람 확인과 추적성을 갖춘 차단, 실시간 샘플·정보 수집, Kansa, 경보와 사건 관리, Node-RED, 직접 만드는 스크립트 { #use-cases-tools }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지에서 SOAR 활용 사례 범주의 지도를 그렸습니다. 이 페이지는 그 범주를 하나씩 예제와 함께 따라가고, 무료 프레임워크부터 직접 만든 스크립트까지 쓸 수 있는 도구를 살펴봅니다. <strong>조회와 보강</strong>: IDS 경보의 IP를 모든 데이터 출처에 한꺼번에 보내 결과를 사건에 다시 적는 과정, 아낀 시간, 그리고 관찰값/분석기 모델(TheHive와 Cortex처럼)이 돌아가는 방식. <strong>차단 조치</strong>: C2 도메인 → 프록시 차단, 콜백 IP → 방화벽 차단, 감염 → 호스트 격리와 계정 잠금, 스팸 폭탄 → 메일 규칙. 변경 관리가 왜 반대하는지, <strong>두 사람 확인 원칙(four-eyes rule)</strong>과 <strong>추적성(traceability)</strong>이 어떻게 SOC가 이 권한을 지키게 해 주는지, 차단 요청 기록과 차단 장부 예제. <strong>샘플과 정보 수집</strong>: 휘발성 호스트 데이터를 왜 빨리 잡아야 하는지, 어떤 수집은 악성코드 탐지 뒤 무조건 오케스트레이션해도 안전한지, `Get-NetTCPConnection`과 `Get-DnsClientCache` 출력을 한 줄씩 읽기. <strong>Kansa</strong>: PowerShell 실시간 대응(live response) 프레임워크의 모듈 목록과 명령줄, PowerShell 원격(remoting) 요구 사항, CIM/WMI 대안, 그리고 우리의 수집이 남기는 로그 흔적(4624 유형 3, 4688, 4104, WinRM). <strong>경보와 사건 관리</strong>: 입력 단계의 깔끔한 필드 매핑, 조사 중 분석기를 이용한 보강, 출력 단계에서 <strong>종료 코드(closure code)</strong>가 일으키는 조치(재설치 티켓, 지표 신뢰도 낮추기, 차단 목록 정리). <strong>Node-RED</strong>: 도커 명령 한 줄로 띄우는 흐름 기반 도구와 작은 보강 흐름. <strong>직접 만드는 스크립트</strong>: SOAR가 왜 "GUI가 붙은 스크립트"인지, 그리고 완성된 Python 보강 스크립트를 출력과 함께 한 줄씩. 2026년 관점에서는 EDR 실시간 대응과 Velociraptor, Node-RED 5, AI 에이전트, API 키 관리를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Saltbush Freight), 호스트 이름, 사용자 이름, 도메인, IP, 해시, 티켓 번호, API 주소, 소요 시간과 모든 수치는 설명용 가상 값(`.example`, 문서용·사설 IP)입니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. <strong>보강(enrichment)</strong>은 가장 흔하고 가장 안전한 SOAR 활용입니다. 사건에서 원자 단위 관찰값(IP, 도메인, URL, 해시, 사용자, 호스트)을 꺼내 **모든 곳에 한꺼번에** — 평판, 위협 인텔 일치, 샌드박스, 사용자 디렉터리, 자산·취약점 데이터, SIEM — 물어보고, 답을 사건에 다시 적습니다.
2. 사건 관리 도구 안의 보강 버튼(관찰값에 분석기 돌리기)은 **자동화이지, 꼭 오케스트레이션은 아닙니다.** 클릭을 줄여 주지만 결정은 여전히 분석가가 합니다.
3. **차단 조치**는 가장 값지면서 가장 위험한 활용입니다. 봉쇄를 빠르게 해 주지만, 오탐 하나가 장애가 됩니다. SOC가 직접 차단해도 되는지는 조직마다 다르게 정합니다.
4. 차단 권한은 **두 사람 확인 원칙**(밀어 넣기 전에 두 사람이 동의), **추적성**(모든 차단에 사람, 사건, 적어 둔 이유가 붙음), **만료와 검토**로 안전하게 지킵니다. 그래야 차단 목록을 몇 년 뒤에도 관리할 수 있습니다.
5. 감염된 호스트의 **휘발성 데이터**(네트워크 연결, DNS 캐시, 실행 중인 프로세스, 열린 파일, 메모리)는 금방 사라집니다. 수집은 읽기만 하고 기계를 거의 건드리지 않으니, 보통 **어떤 악성코드 탐지 뒤에든 자동으로 오케스트레이션**해도 됩니다.
6. **Kansa**는 모듈식 PowerShell 실시간 대응 프레임워크로, **PowerShell 원격**을 통해 여러 호스트에서 netstat, 자동 실행 항목(autoruns), DNS 캐시, ARP, 프로세스, 서비스, 프리페치, UserAssist, WMI 데이터 등을 모아 CSV나 JSON으로 내놓습니다. 우리의 수집도 로그를 남기고, 공격자는 같은 원격 기능을 악용합니다.
7. **사건 관리**에서 자동화는 **입력** 때 모든 구조화 필드를 채우고, **조사** 중에 보강과 병렬 단계를 제공하고, **출력** 때 **종료 코드**에 따라 행동해야 합니다(재설치 티켓, 오탐이 반복된 지표의 신뢰도 낮추기, 차단 목록에서 빼자고 제안하기).
8. **자동화는 SOAR만의 것이 아닙니다.** SOAR는 미리 써 둔 연동이 붙은, GUI 달린 스크립트입니다. **Node-RED** 같은 무료 흐름 도구나 **Python과 PowerShell** 스크립트로 같은 일을 할 수 있고, 이 언어들을 배우면 그 언어로 쓰인 수많은 보안 도구를 읽고 고칠 수 있게 됩니다.

## SOC에서 왜 중요한가 { #why }

앞 페이지의 범주들은, 그게 아껴 주는 시간과 일으킬 수 있는 실수를 직접 보기 전까지는 추상적입니다. 하루 40개 경보를 분류하면서 경보마다 조회에 6분을 쓰는 분석가는 하루 네 시간을 복사·붙여넣기에 잃습니다. EDR 탐지 30초 뒤에 호스트의 네트워크 연결을 잡아 오는 플레이북은, 그게 없었다면 패킷 캡처와 역공학이 필요했을 조사를 통째로 아껴 줍니다. 그리고 추적성 없는 차단 버튼은 3년 뒤, 아무도 감히 지우지 못하는 주소 4,000개짜리 방화벽 그룹을 만들어 냅니다.

활용 사례를 이 정도 깊이로 알면 세 가지를 할 수 있습니다. 가장 효과가 큰 자동화를 고르고, 첫 사고가 나기 *전에* 안전장치를 설계하고, SOAR 예산이 없다면 가장 쓸모 있는 부분을 무료 도구로 직접 만드는 것.

## 조회와 보강 { #enrichment }

보강은 거의 언제나 SOC가 가장 먼저 자동화하는 일입니다. 이유가 뻔하니까요. 평판 사이트 다섯 곳이 모두 API를 갖고 있는데, 왜 IP를 손으로 다섯 번 복사해 넣어야 할까요? 이 방식에서 플랫폼은 여러 종류의 <strong>원자 단위 관찰값(atomic observable)</strong>을 입력(보통 경보, 또는 사건 관리 시스템에 입력된 관찰값)에서 뽑아내고, 가진 모듈마다 돌려서, 답을 다시 넣습니다.

보강이 흔히 다루는 것:

- **평판 확인**: IP, 도메인, URL, 파일 해시.
- **위협 인텔리전스 일치**: 이 값이 우리 위협 인텔 플랫폼에 있나, 어떤 캠페인, 출처, 신뢰도로?
- **샌드박스**: 파일 샘플을 보내고 판정과 행동을 받아 오기.
- **사용자 속성 확인**: 이름, 직책, 부서, 관리자, 그룹 소속, 특권 계정인지.
- **장치 정보**: 주인, 역할, 중요도, OS, 마지막 네트워크 스캔, 열린 취약점.
- **SIEM 검색**: 조직 안에서 이 값과 통신한 다른 곳이 있나? 처음 본 건 언제인가?

**예제 — IDS 경보 하나를 병렬로 보강하기.** Saltbush Freight의 네트워크 IDS가 내부 호스트에 익스플로잇 킷(exploit kit) 랜딩 페이지가 전달됐다는 경보를 냅니다.

```text
2026-11-19T08:41:12Z ids02 alert sid=2901551 rev=3 "EXPLOIT-KIT landing page pattern"
  src_ip=203.0.113.88 src_port=80 dest_ip=10.20.7.33 dest_port=51544 proto=TCP
  http_host=promo.weekly-deals.example http_uri=/l/7f2a.php
```

필드별로 보면, 출발지 `203.0.113.88`의 80 포트(웹 서버)가 내부 PC `10.20.7.33`에게 응답을 보냈고, 그 응답이 `promo.weekly-deals.example`의 `/l/7f2a.php` 페이지였으며, 그 내용이 익스플로잇 킷 랜딩 페이지 패턴(시그니처 2901551)에 맞았다는 뜻입니다.

분석가가 이 경보를 사건 관리 도구에 받아들입니다. 플레이북이 관찰값 — `203.0.113.88`(IP), `promo.weekly-deals.example`(도메인), `10.20.7.33`(내부 호스트) — 을 뽑아, 각각을 그 종류를 받는 모든 모듈에 **동시에** 보냅니다. 몇 초 뒤 사건에 이런 메모가 붙습니다.

```text
ENRICHMENT  case IR-4502  (completed in 6.4 s, 9 modules, 0 errors)
-- 203.0.113.88 (external IP) --
  reputation:        malicious (87/100), tags: exploit-kit, malvertising
  threat intel:      match - campaign "WEEKLY-DEALS EK", source: ISAC feed, confidence 70, added 2026-11-12
  passive DNS:       9 domains in last 14 days, all *.weekly-deals.example / *.deal-promo.example
  geo/ASN:           AS64500 "Example Hosting" (hosting provider)
-- promo.weekly-deals.example (domain) --
  registered:        2026-11-10 (9 days old)   registrar: example-registrar
  web category:      uncategorised
-- 10.20.7.33 (internal host) --
  asset:             wks-ops-033.saltbush.example, owner: m.cole (Operations), criticality: medium
  vulnerabilities:   2 open - browser 3 versions behind (high), PDF reader (medium)
  EDR:               online, no detections in last 24 h
-- SIEM: who else talked to 203.0.113.88 in 7 days? --
  2 hosts: wks-ops-033 (08:41 today), wks-hr-012 (yesterday 16:20)
```

분석가처럼 읽어 봅시다. IP는 평판이 나쁘고 **동시에** 위협 인텔의 알려진 캠페인과 일치하며, 그 IP에 붙은 도메인들은 생긴 지 며칠밖에 안 됐고, 호스팅 업체에 있습니다. 이 경보는 아마 진짜입니다. 내부 호스트의 브라우저는 세 버전 뒤처져 있어서 익스플로잇 킷이 먹힐 수 있었던 이유가 설명됩니다(익스플로잇 킷은 브라우저를 노립니다 — ATT&CK **T1189** Drive-by Compromise에서 **T1203** Exploitation for Client Execution으로 이어지는 흐름). EDR에는 아직 아무것도 없으니, 다음 질문은 공격이 실패했는지 조용히 성공했는지입니다. 그리고 가장 중요한 건 SIEM 줄입니다. **두 번째 호스트** `wks-hr-012`가 어제 같은 IP에 접속했습니다. 아무도 묻지 않았다면 발견하지 못했을 사실이죠. 이제 분석가는 조회가 아니라 판단(두 호스트 확인)에 시간을 씁니다.

계산해 보면, 이 조회 아홉 개를 손으로 하면 Saltbush 분석가에게 약 6분이 걸립니다. 그런 조회가 필요한 경보가 하루 35건이면 **하루 210분**이 돌아옵니다.

### 관찰값/분석기 모델 { #analyzers }

보강 기능을 품고 있는 사건 관리 도구도 있습니다. TheHive와 그 짝인 Cortex 엔진이 이 모델의 대표적인 예입니다. 분석가가 사건에 **관찰값(observable)**(IP, 도메인, 해시 등)을 추가하고, 그 위에 <strong>분석기(analyzer)</strong>를 하나 이상 돌립니다. 분석기 하나하나는 그 값을 서비스 하나(평판 사이트, 샌드박스, WHOIS 조회)에 보내고 결과를 **JSON**으로 돌려주는 작은 프로그램이고, 도구는 그걸 짧은 보고서로 보여 주거나 태그나 새 관찰값으로 바꿀 수 있습니다. 이건 **자동화**이지 꼭 오케스트레이션은 아닙니다. 분석기는 요청받을 때 일 하나를 하고, 그 뒤로 저절로 이어지는 건 없습니다.

!!! tip "[보충] 보강에는 OPSEC 측면이 있다"
    외부 조회는 매번 우리의 관찰값을 남에게 보냅니다. 도메인 평판 조회는 보통 무해하지만, 파일을 올리거나, 회사 IP에서 공격자의 URL을 직접 열거나, 제출물을 공개하는 서비스에 묻는 건 표적 공격자에게 신호를 줄 수 있습니다. 분석기 하나하나를 알고 설정하세요(업로드 전에 해시 조회, 기본은 사설 샌드박스, 접속은 출처가 드러나지 않는 연결로) — [분석 OPSEC](../analysis-opsec/passive-osint-failures.md#failure-submission) 참고.

## 대응: 차단 조치 { #blocking }

SOAR의 가장 좋은 쓰임 중 하나는 봉쇄(containment) 단계에서 분석가가 **빠르고 확실하게 행동**하게 해 주는 것입니다. 흔한 짝:

| 탐지 | 자동 대응 | 끊어 내는 ATT&CK 행동 |
| --- | --- | --- |
| 호스트가 악성 도메인으로 비콘(C2)을 보냄 | 웹 프록시 / DNS 필터에 도메인 차단 반영 | **T1071.001** Web Protocols, **T1071.004** DNS |
| 악성 IP로 콜백 | 호스트 방화벽이나 네트워크 방화벽에 차단 반영 | **T1071** Application Layer Protocol, **T1095** Non-Application Layer Protocol |
| 단말 악성코드 감염 | EDR로 호스트 격리, 사용자 계정 비활성화나 잠금, 비밀번호 강제 재설정 | **T1021** 측면 이동과 훔친 **T1078** Valid Accounts 사용을 막음 |
| 스팸이나 피싱 폭탄 | 메일 게이트웨이에 발신자, 제목 패턴, URL 차단 규칙 반영 | **T1566** Phishing |

플레이북이 사용자의 Active Directory 계정을 비활성화하면 도메인 컨트롤러에 **이벤트 4725**("사용자 계정이 비활성화되었습니다")가 남고, 강제 잠금이나 로그인 실패 누적으로 인한 잠금은 **4740**("사용자 계정이 잠겼습니다")으로 나타납니다. 이 번호들은 두 가지로 중요합니다. 봉쇄 단계가 실제로 일어났다는 **증거**(사건에 적어 두세요)이고, 동시에 관리자 계정을 빼앗은 공격자가 방어자나 피해자의 계정을 직접 비활성화하기도 하니(**T1531** Account Access Removal), SOC 플레이북이나 티켓으로 설명되지 않는 4725는 그 자체로 경보를 낼 가치가 있습니다.

### 업무 쪽이 반대하는 이유, 그리고 이 권한을 지키는 법 { #four-eyes }

많은 조직이 차단을 **변경 관리(change control)** 아래에 둡니다. 요청, 승인, 정해진 작업 시간. 보안 쪽에서 보면 너무 느립니다. 비콘이 한 시간 돌면 데이터가 한 시간 새어 나가니까요. 업무 쪽에서 보면, 업무에 꼭 필요한 서비스를 실수로 막으면 공격보다 큰 손해일 수 있고, 그 말도 틀리지 않습니다. SOC가 직접 차단을 밀어 넣어도 되는지는 조직마다 정해야 합니다. 대응 속도가 중요하니 그 신뢰를 얻을 가치는 충분하고, SOC 쪽 정책 몇 가지가 그걸 안전하게 만들어 줍니다.

- **두 사람 확인 원칙(four-eyes rule)**: 버튼을 누르기 전에 두 사람(분석가와 다른 분석가나 근무 조장)이 이 차단이 문제를 일으키지 않는다고 동의합니다. SOAR 승인 단계를 쓰면 클릭 한 번이 더 늘 뿐입니다.
- **추적성**: 모든 차단에 **밀어 넣은 사람**과 그 뒤의 **사건**이 붙습니다. 이게 없으면 나중에 아무도 목록을 관리하지 못하고, 차단 이력을 되짚지도 못합니다.
- **그때 적어 둔 이유**: 분석가가 왜 막았는지 코멘트를 남깁니다. "IR-4471의 C2, 샌드박스로 확인"은 2년 뒤에도 뜻이 통하지만, "나쁜 IP"는 아닙니다.
- **만료와 검토**: 특히 IP는 나중에 무고한 사용자에게 다시 배정됩니다. 차단은 만료되거나 검토되어야 합니다.
- **안전 검사**: 올바른 값, 공인 주소, 우리 것 아님, 핵심 허용 목록에 없음, 속도 제한([입력 검사](automation-vs-orchestration-soar.md#input-checks) 참고).

**예제 — 차단 요청, 그리고 장부.** 플레이북이 이런 기록을 준비하고 두 번째 승인자를 요청합니다.

```json
{
  "request_id": "BLK-2026-1187",
  "type": "domain",
  "value": "promo.weekly-deals.example",
  "targets": ["web-proxy", "dns-filter"],
  "case": "IR-4502",
  "requested_by": "a.nguyen",
  "reason": "Exploit-kit landing domain; TI campaign match (conf 70); 2 internal hosts reached it",
  "guard_checks": {"valid": true, "own_domain": false, "critical_allowlist": false, "blocks_last_hour": 3},
  "expires": "2027-02-17",
  "approved_by": "r.patel",
  "approved_at": "2026-11-19T08:52:30Z"
}
```

필드별로: `request_id`는 차단 자체의 고유 번호, `type`/`value`/`targets`는 무엇을 어디서 막는지 정확히 말합니다. `case`와 `requested_by`가 추적성이고, `reason`은 나중에도 뜻이 통할 코멘트입니다. `guard_checks`는 안전 검사가 돌았고 통과했다는 기록, `expires`는 검토를 미리 박아 둔 것, `approved_by`는 두 번째 눈입니다. 그다음 SOAR가 차단을 반영하고 기록을 저장합니다. 몇 달 뒤 SOC는 **차단 장부**를 볼 수 있습니다.

| 요청 | 값 | 사건 | 요청자 / 승인자 | 만료 | 상태 |
| --- | --- | --- | --- | --- | --- |
| BLK-2026-1187 | `promo.weekly-deals.example` | IR-4502 | a.nguyen / r.patel | 2027-02-17 | 유효 |
| BLK-2026-1120 | `198.51.100.23` | IR-4471 | j.okafor / a.nguyen | 2027-01-30 | 유효 |
| BLK-2026-0954 | `192.0.2.140` | IR-4310 | r.patel / s.tran | 2026-11-01 | **만료 — 삭제됨** |

사용자가 어떤 사이트가 막혔다고 전화하면, 헬프데스크는 몇 초 만에 해당 줄과 사건과 이유를 찾을 수 있습니다.

## 대응: 샘플과 정보 수집 { #sample-gathering }

SOAR로 **실시간 사고 대응(live incident response)** 작업도 시작할 수 있습니다. 감염된 기계의 정보는 **휘발성**입니다. 연결은 끊기고, DNS 캐시는 만료되고, 악성 프로세스는 종료되고, 파일은 지워집니다. 처음 몇 분 안에 기계의 상태를 잡아 두느냐가, 문제를 바로 이해하느냐 아니면 며칠 동안 악성코드를 역공학하고 패킷 캡처를 뒤지느냐를 가를 수 있습니다.

플레이북은 직접 만든 스크립트를 돌리거나, 장치에 이미 있는 EDR이나 다른 에이전트를 불러서 결과를 SOC로 보낼 수 있습니다. 흔한 수집 항목:

- 파일 샘플과 해시 조회
- 실행 중인 프로세스와 서비스
- 네트워크 연결(netstat에 해당)
- DNS 캐시
- 자동 실행 항목(autoruns, 지속성 위치)
- 열린 파일과 핸들
- 레지스트리 스냅샷
- 메모리 이미지
- Windows 이벤트 로그 내려받기

수집은 무언가를 바꾸지 않고 **읽기만** 하므로 **기계를 거의 건드리지 않습니다.** 그래서 보통 **어떤 악성코드 탐지 뒤에든** 의도치 않은 결과의 위험이 아주 적게 자동으로 돌도록 오케스트레이션할 수 있습니다. (전체 메모리 이미지는 "가볍다"의 예외입니다. 크고, 바쁜 서버를 느리게 할 수 있으니 운영 서버에는 크기 제한이나 승인을 둘 만합니다.)

**예제 — 수집 두 개는 이렇게 생겼다.** 09:03에 `wks-ops-033`에서 EDR 경보가 울립니다. 30초 뒤 플레이북이 호스트에서 PowerShell 기본 명령 두 개를 돌려 결과를 붙였습니다. 먼저 네트워크 연결:

```text
PS> Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess

LocalAddress LocalPort RemoteAddress  RemotePort OwningProcess
------------ --------- -------------  ---------- -------------
10.20.7.33       51602 10.20.0.10            445           4
10.20.7.33       51611 10.20.0.20            443        6120
10.20.7.33       51644 203.0.113.91          443        7788
```

`Get-NetTCPConnection`은 TCP 연결 목록을 보여 주고, `-State Established`는 살아 있는 연결만 남기고, `Select-Object`는 보여 줄 열을 고릅니다. 줄별로 읽으면, 첫 줄은 내부 파일 서버로 가는 SMB(445 포트)이고 주인은 PID 4(System 프로세스 — SMB에서는 정상)입니다. 둘째 줄은 PID 6120이 내부 서버로 가는 HTTPS입니다. 셋째 줄은 어제 익스플로잇 킷 IP와 같은 호스팅 대역의 **외부** 주소로 가는 HTTPS이고, 주인은 PID **7788**입니다. 이 PID가 실마리입니다. 다음 수집(프로세스)이 그게 무엇인지 보여 줍니다.

두 번째, DNS 캐시:

```text
PS> Get-DnsClientCache | Select-Object Entry,Data,TimeToLive

Entry                           Data          TimeToLive
-----                           ----          ----------
fileserver01.saltbush.example   10.20.0.10          1102
promo.weekly-deals.example      203.0.113.88          41
upd.cdn-sync.example            203.0.113.91         287
```

`Get-DnsClientCache`는 호스트가 최근 이름 풀이한 이름(`Entry`), 그 결과 주소(`Data`), 그리고 그 항목이 몇 초 더 남아 있는지(`TimeToLive`)를 보여 줍니다. 둘째 줄은 이 호스트가 익스플로잇 킷 도메인을 풀이했다는 확인이고, 셋째 줄은 **새** 도메인 `upd.cdn-sync.example`이 PID 7788이 통신하는 바로 그 주소로 풀린다는 걸 드러냅니다. 2단계 C2일 가능성이 매우 높습니다. 익스플로잇 킷 항목의 TTL이 41초라는 점을 눈여겨보세요. 1분만 늦었어도 그 증거는 캐시에서 사라졌을 겁니다. 이 수집을 자동화하는 이유가 바로 그겁니다.

## Kansa { #kansa }

SOAR 플랫폼이 필요한 걸 수집하지 못한다면, 그걸 해 주는 무료 프로젝트들이 있습니다. 오래되고 자주 언급되는 것 하나가 **Kansa**입니다. **전부 PowerShell로 쓰인 모듈식 사고 대응 프레임워크**죠. SOAR 엔진(또는 분석가)이 호스트 하나나 여러 대를 대상으로 돌리면, 모듈마다 한 종류의 데이터를 모아 잘 정리된 PowerShell 객체로 돌려주고, Kansa가 그걸 파일로 씁니다.

모듈이 다루는 것: netstat, 자동 실행 항목, DNS 캐시, ARP, 프로세스, 서비스, 로컬 사용자, 프리페치 목록, UserAssist, WMI 최근 앱 데이터, 핸들, 이벤트 로그, 그 밖의 고급 아티팩트. 설정 파일(`Modules\Modules.conf`)이 어떤 모듈을 어떤 순서로 돌릴지 정합니다. 대략 <strong>휘발성 순서(order of volatility)</strong>대로, 오래 걸리는 작업은 맨 뒤에.

분석용 PC에서 흔히 돌리는 모습:

```powershell
.\kansa.ps1 -TargetList .\hosts.txt -ModulePath .\Modules\ -OutputFormat json -ThrottleLimit 20 -Verbose
```

- `.\kansa.ps1` — Kansa 폴더에서 실행하는 본체 스크립트.
- `-TargetList .\hosts.txt` — 한 줄에 호스트 이름 하나씩 적은 텍스트 파일(한 대만이면 `-Target wks-ops-033`).
- `-ModulePath .\Modules\` — 모듈과 `Modules.conf`가 있는 곳.
- `-OutputFormat json` — 기본값 CSV 대신 JSON으로 결과를 써서, SIEM이나 사건에 바로 넣을 수 있게.
- `-ThrottleLimit 20` — 동시에 몇 대에서 수집할지.
- `-Verbose` — 진행 상황 출력.

결과는 시간이 찍힌 새 폴더에, 모듈마다 하위 폴더 하나, 호스트마다 파일 하나로 떨어집니다.

```text
Output_20261119090412\
    Netstat\     wks-ops-033-Netstat.json   wks-hr-012-Netstat.json
    DNSCache\    wks-ops-033-DNSCache.json  wks-hr-012-DNSCache.json
    ProcsWMI\    wks-ops-033-ProcsWMI.json  ...
    PrefetchListing\ ...
```

모든 호스트의 데이터가 같은 모양이라 쌓아서 비교하기(stacking) 쉽습니다. "호스트 200대 중 단 한 대에만 있는 프로세스 이름은?"이 `ProcsWMI` 폴더에 대한 간단한 조회 하나로 끝납니다.

**요구 사항과 대안.** Kansa는 대상에 **PowerShell 원격**(WinRM, HTTP는 TCP 5985, HTTPS는 5986)이 켜져 있고, 그걸 쓸 수 있는 계정이 있어야 합니다. 원격을 쓸 수 없는 곳에서는 **CimSweep** 프로젝트가 **WMI/CIM** 호출로 비슷한 수집을 합니다.

### 우리의 수집도 흔적을 남긴다 — 그리고 공격자도 같은 길을 쓴다 { #footprint }

원격 수집은 원격 로그온 + 원격 코드 실행이라, 대상의 로그에 공격자의 것과 똑같이 나타납니다.

| 이벤트 | 여기서의 뜻 | 공격자에게 왜 중요한가 |
| --- | --- | --- |
| **4624** 로그온 유형 **3**(네트워크) | 수집 계정이 네트워크로 로그온함 | 측면 이동하는 공격자도 같은 이벤트를 만듦(**T1021.006** Windows Remote Management) |
| **4688** / Sysmon **1**, 프로세스 `wsmprovhost.exe` | 우리 PowerShell을 돌리려고 WinRM 호스트 프로세스가 시작됨 | `wsmprovhost.exe`가 도구를 띄우는 건 대표적인 측면 이동 헌팅 대상 |
| PowerShell **4104**(스크립트 블록 로깅) | 실행된 모듈 코드가 통째로 기록됨 | 공격자는 피하려 하고, 방어자는 이걸로 헌팅함 |
| WinRM Operational 로그, 예: 이벤트 **91** | 원격 셸 세션이 만들어짐 | 침입자의 세션에도 똑같은 증거 |

실무에서 두 가지가 따라옵니다. **문서화된 전용 수집 계정을 쓰세요**(그리고 SIEM에서 그 활동에 태그를 다세요). 그래야 헌팅할 때 우리 수집과 침입자를 구분할 수 있습니다. 그리고 수집 계정이 상시 도메인 관리자가 되게 **절대** 두지 마세요. 그 계정을 빼앗기면 공격자에게 이미 완성된 측면 이동 도구를 주는 셈입니다.

## 경보와 사건 관리 { #case-management }

SOAR는 사건 관리 시스템(IMS, incident management system)에서의 일을 훨씬 매끄럽게 만들 수 있습니다. 세부는 도구마다 다르지만, 거의 모든 IMS가 세 단계에서 덕을 봅니다.

**입력 — 경보가 들어올 때.** 경보는 SIEM에서 여러 형태(syslog, CSV, 키-값 쌍, JSON)로 옵니다. 요구 사항은 모든 필드가 사건의 **올바른 구조화 필드**에 들어가는 것이지, 설명란에 텍스트 덩어리로 들어가는 게 아닙니다. 전과 후:

```text
BEFORE  description: "ALERT sid=2901551 src=203.0.113.88:80 dst=10.20.7.33:51544 host=promo.weekly-deals.example
                      uri=/l/7f2a.php user=? asset=?"

AFTER   rule: EXPLOIT-KIT landing page pattern (2901551)   severity: high
        src_ip: 203.0.113.88    dest_ip: 10.20.7.33    dest_host: wks-ops-033
        user: m.cole (Operations)    asset_criticality: medium
        observables: [ip 203.0.113.88] [domain promo.weekly-deals.example] [host wks-ops-033]
```

구조화된 필드는 검색하고, 세고, 보강하고, 지표에 넣을 수 있습니다. 상자 안의 텍스트는 그럴 수 없습니다.

**조사 — 분석가가 일하는 동안.** 분석가는 새로 찾은 **관찰값**(예를 들어 DNS 캐시에서 발견한 C2 도메인)을 사건을 떠나지 않고 자동화에 넘겨 보강할 수 있어야 합니다. 위에서 본 분석기 모델이죠. 그리고 IMS 플레이북에는 흔히 **병렬 경로**가 있으니, 자동화할 수 있는 경로는 자동화해야 합니다. 피싱 플레이북에 경로가 셋(메시지 분석, 다른 수신자 찾기, 누가 클릭했는지 확인) 있고 그중 둘을 스크립트로 할 수 있다면, 둘은 스크립트에 맡기고 분석가는 나머지 하나를 맡으면 됩니다.

**출력 — 사건이 닫힐 때.** **종료 코드**가 조치를 일으킬 수 있습니다.

| 종료 코드 | 자동 후속 조치 |
| --- | --- |
| 정탐 — 호스트 침해됨 | 호스트 정보를 뽑아 헬프데스크 시스템에 재설치(re-image) 요청을 올리고, 사용자 자격 증명 재설정을 예약 |
| 정탐 — 봉쇄됨, 피해 없음 | 연결된 하위 경보 닫기, 사건 번호와 함께 지표를 위협 인텔에 추가 |
| 오탐 — 정상 지표 | 위협 인텔에서 그 지표에 "정확도 낮음" 태그를 달아, 다음 경보가 낮은 단계에서 시작하게 |
| 오탐 — 반복 | 같은 도메인/해시/IP가 30일 안에 오탐을 N번 이상 냈으면, 팀에 **차단 목록에서 뺄지** 규칙을 튜닝할지 검토하는 작업을 생성 |

**예제 — 반복 오탐 계수기.** Saltbush의 플레이북은 간단한 카운트를 유지합니다.

```text
on case_closed(case):
    if case.closure_code == "false_positive":
        for ind in case.indicators:
            ind.fp_count_30d += 1
            ind.confidence = max(ind.confidence - 10, 10)
            if ind.fp_count_30d >= 5:
                open_task(team="detection", title="Review " + ind.value + ": 5 FPs in 30 days",
                          suggestion="remove from deny list or add context to rule")
```

한 줄씩: 사건이 닫힐 때, 종료 코드가 오탐이면, 그 사건의 지표마다 30일 오탐 수를 하나 올리고, 신뢰도를 10 낮추되 10 밑으로는 내리지 않습니다. 30일 안에 다섯 번째가 되면 탐지 팀에 검토 작업을 만듭니다. 삭제를 **제안**만 하고 자동으로 지우지 않는다는 점이 중요합니다. 오탐 다섯 번은 너무 빨리 닫힌 정탐 다섯 개일 수도 있으니까요.

## Node-RED { #node-red }

SOAR식 작업에 의외로 잘 맞는 또 하나의 무료 선택지가 **Node-RED**입니다. IBM에서 처음 만들어졌고 지금은 OpenJS Foundation 아래의 오픈소스 프로젝트인 **흐름 기반 프로그래밍(flow-based programming)** 도구입니다. 스스로를 하드웨어 장치, API, 온라인 서비스를 서로 엮는 도구라고 소개합니다. 보안이 아니라 IoT를 염두에 두고 만들어졌지만, 기본 노드와 외부 노드로 SOC에 필요한 대부분 — HTTP와 API 호출, 이메일, SSH/SFTP, 파일, JSON 처리, 일정 실행 — 을 할 수 있습니다. 노드 사이에서 메시지는 **JSON**으로 오갑니다.

시험해 보기도 쉽습니다. 리눅스 기계에 도커가 있다면:

```bash
docker run -it -p 1880:1880 -v node_red_data:/data --name mynodered nodered/node-red
```

- `docker run -it` — 컨테이너를 대화형으로 시작해서 터미널에서 로그를 봅니다.
- `-p 1880:1880` — 편집기의 웹 포트를 엽니다. 그다음 브라우저에서 `http://localhost:1880`을 엽니다.
- `-v node_red_data:/data` — 흐름과 설정을 이름 붙인 볼륨에 저장해 재시작해도 남게 합니다.
- `--name mynodered` — 컨테이너 이름.
- `nodered/node-red` — 공식 이미지.

가장 작은 보강 흐름을 노드별로 보면:

```text
[http in: POST /enrich] -> [function: validate + build request] -> [http request: GET reputation API]
      -> [switch: msg.payload.score >= 80 ?] --yes--> [email: SOC on-call] --> [http response]
                                             --no---> [http response]
```

**function** 노드는 몇 줄짜리 JavaScript입니다.

```javascript
const ip = (msg.payload && msg.payload.ip) || "";
const ok = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && !/^(10\.|192\.168\.|127\.)/.test(ip);
if (!ok) { msg.statusCode = 400; msg.payload = {error: "invalid or private IP"}; return [null, msg]; }
msg.url = "https://rep.example/api/v1/ip/" + ip;
return [msg, null];
```

1행은 들어온 JSON에서 `ip` 필드를 읽습니다(없으면 빈 문자열). 2행은 그게 IPv4 주소처럼 생겼고 사설 주소가 아닌지 확인합니다(안전 검사를 단순화한 것. 실제 흐름이라면 172.16/12, 우리 대역, IPv6도 다뤄야 합니다). 3행: 올바르지 않으면 HTTP 400 응답을 만들어 **두 번째** 출구(곧장 응답으로)로 내보내고 흐름을 멈춥니다. 4행은 평판 API 주소를 만들고, 5행은 메시지를 **첫 번째** 출구로 HTTP 요청 노드에 보냅니다. 그다음 **switch** 노드가 점수가 높으면 이메일로 보내고, 모든 경우 호출한 쪽에 답을 돌려줍니다.

!!! tip "[보충] 편집기를 잠가라"
    비밀번호 없이 노출된 Node-RED 편집기는 거기 닿는 누구에게나 원격 코드 실행입니다(function 노드가 코드를 돌리니까요). 설정에서 `adminAuth`를 켜고, TLS 뒤에 두고, 인터넷에 내놓지 말고, API 키는 흐름 텍스트가 아니라 자격 증명(credentials)이나 환경 변수에 두세요.

## 직접 만드는 스크립트 { #diy }

기억하세요. **자동화는 SOAR만의 것이 아닙니다.** SOAR는 기술 혁명이 아닙니다. 사람들이 몇 년씩 해 오던 걸 보통 팀도 쉽게 하게 만든 것이죠. GUI 밑에서 SOAR는 코드를 돌리고, 어떤 함수를 언제 돌릴지 정하는 논리가 그걸 잇습니다. SOAR가 더해 준 가치는 흔한 벤더 장비용으로 **미리 써 둔 작은 함수들**과, 그걸 쉬운 흐름 제어로 잇는 **캔버스**였습니다. GUI와 미리 만든 함수가 직접 스크립트를 짜는 **문턱을 낮춰** 주지만, SOAR가 하는 건 모두 스크립트로 할 수 있습니다.

분석가에게 가장 쓸모 있는 건 **PowerShell**과 **Python**입니다. 둘 다 배우는 데 시간이 걸리지만 비교적 친절하고, 라이브러리가 방대하고, 코드 공유 사이트에 예제가 셀 수 없이 많아서 흔한 상황은 대부분 기존 조각을 이어 붙여 만들 수 있습니다. 그리고 수많은 보안 도구가 이 언어들로 쓰여 있으니(Kansa는 순수 PowerShell입니다), 배우면 그 도구들을 **이해하고 고칠** 수도 있게 됩니다.

**예제 — 작은 Python 보강 스크립트.** IP를 받아 검사하고, Saltbush의 자산 목록 내보내기 파일과 평판 API에서 찾아본 뒤, 사건에 바로 붙일 요약을 출력합니다.

```python
#!/usr/bin/env python3
import csv, ipaddress, json, os, sys, urllib.request

API = "https://rep.example/api/v1/ip/"
KEY = os.environ.get("REP_API_KEY")

def check_ip(text):
    ip = ipaddress.ip_address(text)
    if ip.is_private or ip.is_reserved or ip.is_loopback:
        return ip, "internal"
    return ip, "external"

def asset_lookup(ip, path="assets.csv"):
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if row["ip"] == str(ip):
                return row
    return None

def reputation(ip):
    req = urllib.request.Request(API + str(ip), headers={"X-API-Key": KEY})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r)
    except Exception as e:
        return {"error": str(e)}

if __name__ == "__main__":
    try:
        ip, scope = check_ip(sys.argv[1])
    except (IndexError, ValueError):
        sys.exit("usage: enrich.py <ip-address>")
    result = {"ip": str(ip), "scope": scope}
    if scope == "internal":
        result["asset"] = asset_lookup(ip) or "not in inventory"
    else:
        result["reputation"] = reputation(ip)
    print(json.dumps(result, indent=2))
```

차근차근 보면:

- `import ...` — 표준 라이브러리만 씁니다. 자산 목록을 읽는 `csv`, 검사하는 `ipaddress`, 입출력용 `json`, 환경 변수용 `os`, 인자용 `sys`, HTTP용 `urllib.request`. 따로 설치할 게 없습니다.
- `API`와 `KEY` — (가상의) 평판 API 주소, 그리고 **환경 변수**에서 읽는 API 키. 키를 스크립트에 절대 적지 않기 위해서입니다.
- `check_ip` — `ipaddress.ip_address(text)`는 올바른 IPv4/IPv6 주소가 아니면 `ValueError`를 일으킵니다. 이게 우리의 입력 검사입니다. 사설, 예약, 루프백 주소는 `internal`, 나머지는 `external`로 표시합니다.
- `asset_lookup` — 자산 목록 CSV를 열어 각 줄을 사전(dictionary)으로 읽고(`DictReader`), `ip` 열이 같은 줄을 돌려줍니다. 없으면 `None`.
- `reputation` — 키를 헤더에 넣은 요청을 만들고, 최대 5초 기다리고(`timeout=5`), JSON 답을 해석합니다. **어떤** 실패든(시간 초과, HTTP 오류, 잘못된 JSON) 멈추지 않고 `error` 항목을 돌려줍니다. 그래서 조회 실패는 "error"로 보이지, 절대 조용히 "깨끗함"으로 취급되지 않습니다.
- 본체 — 첫 번째 인자를 읽고, 없거나 잘못됐으면 사용법을 출력하고 끝냅니다. 내부 IP는 자산 조회를 하고(`10.x`를 인터넷 평판 서비스에 물어봐야 의미가 없고, 내부 주소 체계만 새어 나갑니다), 외부 IP는 평판 조회를 합니다. 결과는 들여쓰기한 JSON으로 출력돼, 사건에 붙여 넣거나 보내기에 딱 맞습니다.

실행하면:

```text
$ export REP_API_KEY=...redacted...
$ python3 enrich.py 203.0.113.88
{
  "ip": "203.0.113.88",
  "scope": "external",
  "reputation": {
    "score": 87,
    "tags": ["exploit-kit", "malvertising"],
    "first_seen": "2026-11-09"
  }
}
$ python3 enrich.py 10.20.7.33
{
  "ip": "10.20.7.33",
  "scope": "internal",
  "asset": {"ip": "10.20.7.33", "hostname": "wks-ops-033", "owner": "m.cole", "criticality": "medium"}
}
$ python3 enrich.py 10.20.7
usage: enrich.py <ip-address>
```

세 번째 실행이 입력 검사가 일하는 모습입니다. `10.20.7`은 완전한 IP가 아니라서 아무 조회도 하지 않고 멈춥니다. 서른 줄 남짓으로 보강 플레이북의 핵심이 생겼습니다. 정기 작업으로 돌리거나 사건 관리 도구의 웹훅에서 부르면, 라이선스 하나 없이 첫 번째 SOAR 활용 사례를 만든 셈입니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    보강은 여전히 가장 먼저, 가장 안전하게 자동화할 일입니다. 두 사람 승인, 추적성, 만료를 갖춘 차단은 여전히 모범 실무이고, 악성코드 탐지 뒤 휘발성 데이터를 자동 수집하는 건 표준이 됐습니다. 종료 코드로 후속 조치를 일으키는 기능은 요즘 사건 관리 도구에 기본으로 들어 있습니다. 그리고 SOAR는 GUI가 붙은 스크립트라서 Python과 PowerShell을 알면 플랫폼 없이도 자동화할 수 있다는 점은 그 어느 때보다 맞는 말입니다. 대부분의 플랫폼이 이제 플레이북 안에서 Python으로 들어갈 수 있게 해 주니까요.

!!! info "[변경됨] 바뀐 점"
    - **직접 만든 원격 수집은 상당 부분 EDR 실시간 대응으로 대체됐습니다.** 대부분의 EDR/XDR 제품이 클릭 한 번이나 API 호출로 호스트 격리, 프로세스 종료, 파일 가져오기, 실시간 대응 셸을 제공하므로, SOAR 플레이북은 보통 PowerShell 원격 대신 EDR을 부릅니다. 여러 호스트에 걸친 개방형·대규모 수집에는 이제 **Velociraptor**가 흔한 무료 선택지입니다. **Kansa**는 여전히 동작하고 배우기에 좋은 도구지만, 저장소에 최근 몇 년간 변화가 거의 없고(마지막 커밋이 2022년) 훨씬 옛 PowerShell 버전을 기준으로 쓰였으니, 의지하기 전에 시험해 보세요.
    - **Node-RED 5.0**이 2026년 6월 나왔습니다(다크 테마가 들어간 새 편집기, 더 많은 TLS 옵션). Node.js 22.9 이상이 필요하고 도커 이미지는 Node.js 24 기반이라, 아주 오래된 라즈베리 파이 하드웨어는 더 이상 지원되지 않습니다.
    - **보강 결과 요약은 이제 AI 에이전트가 많이 합니다.** 모듈 출력이 벽처럼 쌓이는 대신, 많은 플랫폼이 짧은 서술("IP가 알려진 캠페인과 일치, 어제 다른 호스트도 접속함")과 원본 결과 링크를 내놓습니다. 원본 결과는 꼭 붙여 두세요. 요약은 틀릴 수 있습니다.
    - **TheHive의 무료 라이선스는 비상업용입니다.** 관찰값/분석기 모델은 그대로이고 Cortex는 여전히 오픈소스지만, 운영 SOC에서 TheHive를 쓰기 전에 라이선스를 확인하세요.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **스크립트, 흐름, 플레이북에 API 키를 박아 넣지 말 것.** 자동화를 상시 도메인 관리자 계정으로 돌리지도 마세요. 비밀 저장소나 환경 변수를 쓰고, 서비스 계정마다 실제로 하는 조치만 할 수 있게 권한을 좁히세요.
    - **수집이 된다는 이유로 PowerShell 원격을 모두에게 열어 두지 말 것.** WinRM은 수집 호스트와 수집 계정으로만 제한하고, HTTPS(5986)나 Kerberos를 쓰고, 기록하세요. 같은 통로가 측면 이동의 단골 경로입니다(T1021.006).
    - **사람, 사건, 이유가 붙지 않은 자동 차단을 넣지 말 것.** 1년 안에 차단 목록을 관리할 수 없게 됩니다.
    - **오탐이 났다고 차단 목록 항목을 자동으로 지우지 말 것.** 세고, 작업을 만들고, 사람이 정합니다.
    - **Node-RED든 어떤 자동화 편집기든 인증 없이 인터넷에 노출하지 말 것.** 코드 실행 표면입니다.

## 확인 문제 { #quiz }

### 문제 1

한 분석가가 보강은 "클릭 몇 번 아껴 줄 뿐"이라 자동화할 가치가 없다고 말합니다. 이 페이지의 IDS 예제를 써서, 보강이 아껴 주는 클릭보다 더 값진 이유 두 가지를 대세요.

??? success "정답과 해설"
    첫째, **규모에서 오는 시간**입니다. 조회 아홉 개에 경보당 약 6분, 하루 35건이면 하루 210분 — 세 시간이 넘는 분석가 시간 — 이 판단하는 일로 돌아옵니다. 둘째, **사람이 찾아볼 생각을 못 하는 걸 찾아 줍니다.** 자동 SIEM 검색이 전날 같은 IP에 접속한 두 번째 호스트(`wks-hr-012`)를 드러냈습니다. 바쁜 분석가가 손으로 평판을 확인하면 "IP가 나쁘다"에서 멈추고, 그 IP와 또 누가 통신했는지는 묻지 않는 경우가 많습니다. 보강은 분류를 **일관되게**(누가 근무하든, 얼마나 지쳤든 모든 경보가 같은 확인을 받음) 만들고, 결과를 구조화해서 사건에 넣어 지표와 나중의 검색에 쓰일 수 있게 해 줍니다.

### 문제 2

우리 SOC가 SOAR로 도메인과 IP 차단을 직접 밀어 넣을 권한을 받았습니다. 3년 뒤에도 차단 목록이 정확하고 이 권한을 빼앗기지 않도록 어떤 통제를 두겠습니까?

??? success "정답과 해설"
    반영 전 **두 사람 승인**(분석가 + 다른 분석가나 근무 조장). 플레이북 안의 **안전 검사**(올바른 공인 값, 우리 것 아님, 핵심 허용 목록에 없음, 속도 제한/회로 차단기). **추적성**: 모든 차단 기록에 요청자, 승인자, 사건 번호, 시각. 그때 적은 **이유**. **만료일**(재배정되는 IP는 더 짧게)과 유효 차단의 **정기 검토**. 사용자가 사이트가 막혔다고 할 때 헬프데스크가 검색할 수 있는 **장부**, 그리고 문서화된 **되돌리기** 방법. 덧붙여, 매달 업무 쪽에 차단 건수와 실수로 되돌린 건수를 보고하면, 그 권한을 준 신뢰를 지키는 근거가 됩니다.

### 문제 3

노트북에서 EDR 경보가 울립니다. 어떤 수집을 자동으로 오케스트레이션하고, 어떤 건 승인을 위해 남겨 두겠습니까? 그리고 수집 자체가 노트북 로그에 무엇을 남깁니까?

??? success "정답과 해설"
    **자동**(읽기 전용, 거의 안 건드림, 휘발성): 네트워크 연결, DNS 캐시, 명령줄이 포함된 실행 중인 프로세스와 서비스, 자동 실행/지속성 위치, 탐지된 파일 샘플과 해시, 최근 관련 이벤트 로그. 대략 휘발성 순서대로(연결과 DNS 캐시 먼저) 모읍니다. **승인 또는 제한**: 바쁜 운영 서버의 전체 메모리 이미지(크기와 성능), 그리고 호스트를 **바꾸는** 모든 것 — 격리, 프로세스 종료, 파일 삭제 — 은 수집이 아니라 대응 조치입니다. **흔적**: 수집 계정의 네트워크 로그온(**4624** 유형 3), PowerShell 원격을 쓰면 `wsmprovhost.exe`의 프로세스 생성(**4688**/Sysmon 1), 모듈 코드가 담긴 PowerShell **4104** 스크립트 블록 이벤트, **91** 같은 WinRM 운영 이벤트. EDR 실시간 대응 기능을 쓰면 대신 EDR 자체의 감사 로그에 남습니다. 이 이벤트들을 공격자의 측면 이동(T1021.006)과 구분할 수 있도록 문서화된 전용 수집 계정을 쓰세요.

## 관련 레퍼런스 { #related }

- [자동화, 오케스트레이션, SOAR](automation-vs-orchestration-soar.md) — 앞 페이지: 정의, 세 질문, 플레이북 따라가기, 플랫폼 고르기
- [로그 보강](../detection-fidelity/log-enrichment.md) — 보강이 무엇을 어디에 더하나
- [안전하게 조사하기 — 수동 출처와 흔한 OPSEC 실패](../analysis-opsec/passive-osint-failures.md) — 조회와 제출의 OPSEC 측면
- [대응 방식 고르기](../intrusion-response/choosing-response.md) — 언제 막을지, 막기 전에 먼저 검색하기
- [로그인 이벤트](../important-events/logins.md) — 4624 로그온 유형과 관련 이벤트
- [파레토 튜닝과 빠른 차선](../alert-tuning/pareto-fast-lanes.md) — 시간 × 양으로 자동화 고르기
- [블루팀 플레이북과 조사](../../../blueteam/index.md)
