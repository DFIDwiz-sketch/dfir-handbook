---
title: "사고 관리 시스템과 플레이북 — SOC 데이터 정리, IMS 고르기, 시스템 관점, 중요한 기능, 제대로 작동하는 플레이북 쓰기"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - playbooks
---

# 사고 관리 시스템과 플레이북 — SOC 데이터 정리, IMS 고르기, 시스템 관점, 중요한 기능, 제대로 작동하는 플레이북 쓰기 { #ims-playbooks }

!!! abstract "이 페이지에서 다루는 것"
    앞 섹션은 "경보가 공격이라면 사건을 만들고 조사하라"로 끝났습니다. 이 페이지는 <strong>그 사건이 어디에 살고 어떻게 처리되는지</strong>를 다룹니다. 먼저 SOC가 정리해야 할 여섯 종류의 데이터와 그걸 담는 도구 — <strong>사고 관리 시스템(Incident Management System, IMS)</strong>, 위협 인텔리전스 플랫폼, SIEM, SOAR, 지식 베이스와 코드 저장소 — 를 보고, 피싱 사건 하나가 이 도구들 사이에 어떻게 나뉘어 담기는지 따라갑니다. 그다음 <strong>IMS</strong> 자체. 팀이 IMS를 구하는 세 곳(일반 티켓 시스템, SIEM 내장, 보안 전용), 그 선택이 왜 그렇게 중요한지, 그리고 가중치를 둔 시험 평가표와 직접 해 보는 시험 시나리오. <strong>시스템 관점</strong> — 경보가 들어오고, 경보 필드로 사건이 하나씩 채워지고, TIP와 SOAR가 연결되고, 관찰 대상(Observable)이 시간을 넘어 사건끼리 이어지고, 닫힌 사건과 지표가 나가는 흐름. 그리고 사소해 보이지만 분석가가 도구를 좋아하느냐 싫어하느냐를 가르는 <strong>기능</strong>들. 후반부는 <strong>플레이북(Playbook)</strong>입니다. SOC가 이 단어로 뜻하는 것, 필수·선택 단계를 갖춘 악성 메일 대량 유입 플레이북을 단계별로 쓰기(KQL 프록시 검색, Exchange Online 삭제 명령, 이벤트 4724 설명 포함), 그리고 <strong>제대로 작동하는 플레이북을 만드는</strong> 5단계 방법 — 엔드포인트 악성코드 플레이북에 적용하고, 측정한 단계별 시간으로 고쳐 보기. 2026년 관점에서는 XDR·SIEM 콘솔로 옮겨 간 사건 관리, TheHive 라이선스 변화, CACAO 플레이북 표준, CISA 플레이북, NIST SP 800-61r3, 사건 속 AI를 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사 이름, 호스트 이름, 사용자 이름, 도메인(모두 `.example`), IP(문서용·사설 대역), 사건 번호, 점수, 시각, 건수는 설명용 가상 값입니다. 공개 도구, 제품, 표준, 회사 이름은 그것이 무엇인지 설명하려고 쓴 것입니다. 실제로 쓰기 전에 최신 내용을 확인하세요.

## 한눈에 보는 핵심 8가지 { #key-points }

1. SOC는 여섯 종류의 데이터를 정리해야 합니다. <strong>경보 대기열과 사고 추적</strong>, <strong>위협 인텔리전스</strong>, <strong>로그 데이터</strong>(검색, 상관 분석, 경보), <strong>조사 작업의 자동화</strong>, <strong>코드</strong>, <strong>정형화되지 않은 지식</strong>. 보통 각각 자기 도구가 있습니다 — IMS, TIP, SIEM, SOAR, 코드 저장소, 지식 베이스. 다만 여러 기능을 합친 제품도 많습니다.
2. <strong>사고 관리 시스템</strong>(보안 사고 대응 플랫폼, Security Incident Response Platform, SIRP라고도 함)은 사고를 기록하고, 조사하고, 끝까지 처리하는 곳입니다. SOC의 사건 파일이죠.
3. 팀은 IMS를 <strong>일반 티켓 소프트웨어</strong>, <strong>SIEM에 들어 있는 사건 기능</strong>, <strong>보안 전용 제품</strong>(상용이나 오픈소스) 중에서 구합니다. 보안 전용 도구가 보통 가장 잘 맞습니다. 관찰 대상, 위협 인텔리전스, 플레이북을 알아듣기 때문입니다.
4. IMS 선택은 <strong>아주 중요한 결정</strong>입니다. 분석가는 하루 종일 그 안에서 삽니다. 실제 시나리오로 직접 시험해 보세요. 벤더의 약속이나 가격표가 결정하게 두지 마세요.
5. <strong>시스템 관점</strong>에서 보면 경보가 (SIEM이나 보안 도구에서) 들어와 그 필드로 사건이 만들어지고, <strong>SOAR</strong>가 보강하고 <strong>TIP</strong>와 이어지며, <strong>분류까지 마친 닫힌 사건과 지표</strong>의 모음으로 나갑니다. 관찰 대상은 시간을 넘어 사건들을 서로 묶어 줍니다.
6. 보기보다 중요한 기능: <strong>플레이북 중심 업무 흐름</strong>, 자동화 연동, 스크린샷과 표를 넣을 수 있는 서식 있는 메모, <strong>TIP 연동</strong>, 키보드로 빠르게 입력하기, 내장 지식 베이스, 업무 흐름 맞춤화, <strong>일괄 처리</strong>.
7. <strong>플레이북</strong>은 한 종류의 경보나 사건에 대응할 때 기대되는 행동의 묶음입니다. 신입이든 경력자든 모든 분석가를 완전하고 일관된 대응으로 이끌고, 필수 단계와 선택 단계가 있으며, 필수 단계가 끝나면 사건을 닫습니다.
8. 좋은 플레이북은 <strong>계획</strong>하고(무엇을 이루려 하나?), <strong>고르고 순서를 정하고</strong>(봉쇄는 앞쪽에, 지나치게 세세하지 않게), <strong>필수와 선택</strong>으로 나누고, <strong>IMS나 SOAR에 넣고</strong>, 실제 사건 결과를 보고 <strong>계속 고칩니다</strong>.

## SOC에서 왜 중요한가 { #why }

탐지 도구가 이야기의 끝은 아닙니다. 경보가 사건이 되면 SOC가 하는 모든 일 — 누가 맡았고, 무엇을 찾았고, 무엇을 언제 막았고, 왜 닫았는지 — 을 어딘가에 기록해야 합니다. 그 "어딘가"가 채팅 메시지, 개인 메모, 이메일에 흩어져 있으면, 분석가가 교대하고 나면 아무도 사건을 이어받지 못하고, 같은 도메인이 석 달 전 사건에도 나왔는지 아무도 모르고, 경영진에게 SOC가 어떻게 하고 있는지 보여 줄 지표도 아무도 만들지 못합니다. IMS가 그 "어딘가", 즉 SOC의 기억입니다.

플레이북은 다른 문제를 풉니다. <strong>일관성</strong>입니다. 같은 피싱 공격을 처리하는 두 분석가가 서로 다른 대응을 내놓아서는 안 됩니다. 그중 하나는 누가 클릭했는지 확인하는 걸 잊었다면 더더욱. 플레이북은 팀의 모범 사례를 사건 안의 체크리스트로 바꿔서, 대응이 누가 사건을 집었느냐에 달리지 않게 합니다. 그래서 팀 전체 — 특히 새 분석가 — 를 같은 수준으로 끌어올립니다.

## SOC 데이터 정리 { #data-organisation }

SOC를 운영하려면 엄청난 양의 데이터를 저장하고 정리해야 합니다. 흔한 보안 운영 조직에는 이런 것들이 필요합니다.

1. <strong>경보 대기열과 진행 중인 사고의 추적·관리</strong>
2. <strong>위협 인텔리전스 수집, 정리, 갱신</strong>
3. <strong>로그 데이터 관리</strong> — 시각화, 상관 분석, 검색, 경보
4. <strong>조사 작업의 자동화</strong>
5. <strong>코드 저장소</strong>
6. <strong>정형화되지 않은 데이터 저장</strong> — 팀이 아는 나머지 전부

비유 하나. 병원을 떠올려 보세요. <strong>환자 기록</strong>은 입원부터 퇴원까지 환자를 따라갑니다(IMS). <strong>검사실 데이터베이스</strong>는 수천 건의 과거 사례로 쌓인, 어떤 검사 결과가 어떤 병을 뜻하는지에 대한 지식입니다(TIP). <strong>병동의 모니터</strong>는 모든 환자를 늘 지켜보다가 선을 넘으면 삑 소리를 냅니다(SIEM). <strong>자동 검사 장비</strong>는 검체가 도착하자마자 일상적인 검사를 돌립니다(SOAR). <strong>진료 지침</strong>은 흉통이나 뇌졸중 의심 때 무엇을 할지 알려 줍니다(지식 베이스 안의 플레이북). 각자 다른 종류의 정보를 담고, 함께 있어야 의사가 환자를 잘 치료합니다.

### 데이터를 담는 도구 { #tools }

| 도구 | 다른 이름 | 담는 것과 하는 일 |
| --- | --- | --- |
| <strong>사고 관리 시스템(IMS)</strong> | 보안 사고 대응 플랫폼(SIRP), 사건 관리 | 사건이 된 경보, 사고 상태, 누가 무엇을 맡았는지, 메모와 취한 조치, 사건마다 연결된 지표를 추적 |
| <strong>위협 인텔리전스 플랫폼(TIP)</strong> | — | 침해 지표(IP, 도메인, 해시) *그리고* 더 높은 수준의 인텔리전스: 적이 누구이고, 무엇을, 어떻게, 왜 하는지 |
| <strong>SIEM</strong> | 보안 정보·이벤트 관리 | 모든 소스의 로그 수집, 색인, 검색, 상관 분석, 경보. 스스로 데이터를 만들지는 않지만 모든 걸 보기 때문에 흔히 가장 좋은 단일 정보원 |
| <strong>SOAR</strong> | 보안 오케스트레이션·자동화·대응 | 흔한 작업을 자동화하고 도구 사이의 업무 흐름을 조율. 예: 백신이 호스트를 잡으면 자동으로 그 호스트에서 데이터를 모으고 점검을 돌림 |
| <strong>지식 베이스와 코드 저장소</strong> | 위키, 문서 사이트, Git | 다른 데 안 맞는 모든 것: 신입 안내 문서, 사례 연구, 플레이북, 활용 사례, 스크립트, 직접 만든 프로그램 |

**[정정]** 이것들은 *기능*이지, 반드시 별개의 제품은 아닙니다. 여러 기능을 합친 제품이 많습니다. 사건 관리가 들어 있는 SIEM, IMS이기도 한 SOAR 플랫폼, 경보·사건·자동화를 다 하는 XDR 콘솔. 따로 떨어진 상자로 생각하면 각 일에 무엇이 필요한지 이해하기 좋지만, 여러분 SOC에서는 상자 두세 개가 같은 화면일 수 있습니다.

### 실제 예제: 사건 하나가 여섯 곳에 { #case-across-tools }

Corvel Logistics의 받은편지함 40개에 피싱 메일이 도착합니다. 정보가 하나하나 어디에 담기는지 봅시다.

| 정보 | 사는 곳 | 왜 거기인가 |
| --- | --- | --- |
| 경보 "사용자 신고 피싱: `billing@velvet-cdn.example`의 'Invoice overdue'"와 사건을 열기로 한 분석가의 결정 | <strong>IMS</strong>, 사건 `2026-1187` | 사건은 무슨 일이 있었고 무엇을 했는지의 기록 |
| 발신 주소, 링크 도메인 `login-portal.velvet-cdn.example`, IP `203.0.113.88`, 첨부 파일 해시 | 사건의 관찰 대상으로 <strong>IMS</strong>에, <strong>그리고</strong> 지표로 <strong>TIP</strong>에 | 사건은 이번 조사에 필요하고, TIP는 다음 조사를 위해 보관하고 공유함 |
| 메일 로그(누가 받았나), 프록시 로그(누가 클릭했나), 로그인 로그(누구의 계정이 쓰였나) | <strong>SIEM</strong> | 검색 가능한 로그가 있는 곳 |
| 도메인 나이와 평판 자동 조회, 메일 수신자 자동 검색 | <strong>SOAR</strong>, 결과는 사건에 다시 기록 | 기계가 몇 초 만에 하는 기계적인 단계 |
| 모든 메일함에서 메시지를 한꺼번에 지우는 스크립트 | <strong>코드 저장소</strong> | 버전 관리되고, 검토되고, 재사용 가능 |
| 피싱 플레이북, 그리고 "우리 진짜 청구 플랫폼의 메일과 가짜를 구별하는 법" 메모 | <strong>지식 베이스</strong> | 모든 분석가를 위한 참고 자료 |

## 사고 관리 시스템 { #ims }

IMS는 사고가 났을 때 블루팀이 조사와 취한 조치를 기록하는 곳입니다. 팀은 보통 세 곳 중 하나에서 IMS를 구합니다.

| 선택지 | 그런 종류의 예 | 강점 | 약점 |
| --- | --- | --- | --- |
| <strong>1. 일반 티켓 소프트웨어</strong> | IT 헬프데스크가 쓰는 티켓 시스템 | 이미 라이선스가 있고, IT가 익숙하고, IT 팀으로 넘기기 쉬움 | 관찰 대상, IOC, 플레이북이 뭔지 모름. 보안 데이터가 너무 많은 사람에게 보일 수 있음 |
| <strong>2. SIEM(또는 XDR) 내장</strong> | SIEM의 "cases"나 "incidents" 기능 | 경보가 맥락을 다 달고 바로 들어옴, 화면 하나 | 그 SIEM에 묶임. 메모, 작업, 지표가 약할 수 있음. SIEM 밖의 데이터는 어색하게 들어감 |
| <strong>3. 보안 전용 IMS</strong> | 상용 SIRP/SOAR 제품, TheHive나 DFIR-IRIS 같은 오픈소스 도구 | 보안 업무용으로 설계: 관찰 대상, TIP로 IOC 보내기, 플레이북 작업, 연동 | 운영하고 돈 낼 도구가 하나 더 늘어남. 품질 차이가 큼 |

전용 보안 시스템이 <strong>대개 가장 잘 맞습니다.</strong> 일반 티켓 기능에 더해 보안 팀에 필요한 기능 — 사건에 IOC를 기록하고 TIP와 연동하는 것 같은 — 이 있기 때문입니다. 상용은 선택지가 많으니 원하는 업무 흐름, 연동, 요구 사항에 따라 고르고, 오픈소스는 선택지가 적지만 예산이 적은 팀에게 좋은 것도 있습니다.

### 선택이 왜 그렇게 중요한가 { #choice }

보안 담당자들이 모인 방에서 자기 IMS가 어떠냐고 물으면, 신난 대답은 드뭅니다. 완벽한 시스템은 없지만, 어떤 건 특정 작업을 분명히 더 잘하고 쓰기도 훨씬 편합니다. 분석가는 IMS를 <strong>매일, 하루 종일</strong> 쓰니 잘못 고르면 몇 년간 고생합니다. 그리고 <strong>상용이 오픈소스보다 자동으로 낫지 않습니다</strong> — 양쪽 다 화면이 괴롭거나 한계가 심각한 도구가 있습니다. 그래서 규칙이 둘 나옵니다.

- <strong>철저히 시험하세요.</strong> 모든 후보를 여러분의 시나리오로 돌려 보세요. 많은 문제가 실제로 써 봐야 드러납니다.
- <strong>뭐든 된다고 약속하는 벤더에게 경영진이 흔들리게 두지 마세요.</strong> 시연은 순조로운 길만 보여 줍니다. 분석가는 나머지 모든 길 위에서 살게 됩니다.

### 실제 예제: 시험 평가표 { #scorecard }

Corvel은 후보 세 개를 각 2주씩, 분석가 세 명이 같은 시험 시나리오로 써 봅니다. 기준마다 1–5점을 매기고 중요도로 가중치를 둡니다.

| 기준 | 가중치 | A: IT 헬프데스크 티켓 | B: SIEM 내장 사건 | C: 보안 IMS |
| --- | --- | --- | --- | --- |
| 일상 사건 작업 속도(키보드 입력, 이동) | 5 | 3 | 3 | 4 |
| 플레이북/작업 흐름 | 4 | 2 | 2 | 5 |
| 관찰 대상과 TIP 연동 | 4 | 1 | 3 | 5 |
| 메모: 서식, 스크린샷, 표 | 3 | 4 | 2 | 4 |
| 자동화(SOAR/API) 연동 | 3 | 2 | 4 | 4 |
| 지표와 분류 | 3 | 3 | 2 | 4 |
| 일괄 처리 | 2 | 3 | 4 | 4 |
| 접근 통제(보안 사건을 일반 IT와 분리) | 3 | 1 | 4 | 5 |
| 운영 비용과 수고 | 2 | 5 | 4 | 2 |
| <strong>가중 합계</strong>(가중치 × 점수의 합, 145점 만점) | | <strong>72</strong> | <strong>92</strong> | <strong>125</strong> |

이 점수를 만든 시험 시나리오 — 모두 실제 분석가가 하는 일입니다.

1. <strong>잘못된 규칙:</strong> 부주의한 규칙이 10분 만에 사건 120개를 엽니다. 같은 사유로, 한 번의 조작으로 모두 닫으세요. (A는 데이터베이스 스크립트가 필요했고, B와 C는 화면에서 됐습니다.)
2. <strong>바쁜 사건:</strong> 보고서의 지표 35개를 사건에 붙여 넣어, IP/도메인/해시로 인식되는지, 그중 무엇이 예전 사건에 나왔는지 봅니다.
3. <strong>키보드만:</strong> 마우스를 건드리지 않고 사건을 만들고, 모든 필드를 채우고, 작업을 추가하고 — 시간을 잽니다.
4. <strong>인계:</strong> 분석가 1이 사건을 절반쯤 처리합니다. 다음 교대의 분석가 2가 2분 안에 어디까지 왔는지 이해해야 합니다.
5. <strong>스크린샷:</strong> 프로세스 트리 스크린샷을 메모에 붙이고, 한 줄을 강조하고, 한 달 뒤에도 잘 보이는지 확인합니다.
6. <strong>보고서:</strong> 지난달 사건을 분류별로, 닫는 데 걸린 시간 중앙값과 함께 뽑습니다.
7. <strong>사생활 시험:</strong> IT 헬프데스크 사용자가 내부자 조사 사건을 볼 수 없는지 확인합니다.

평가표가 하는 일을 보세요. "시연이 좋아 보였어요"를 경영진에게 방어할 수 있는 증거로 바꾸고, 분석가가 얼마나 자주 체감할지에 따라 기준에 가중치를 줍니다.

## 시스템 관점 { #systems-view }

하나의 시스템으로 보면 IMS는 SOC 도구들의 한가운데 있습니다.

```text
   SIEM / security tools                                   Threat Intelligence Platform
   (alerts triaged in the SIEM,                              ^            |
    or sent to the IMS for triage)                     IOCs  |            | known context,
            |                                                |            v earlier sightings
            v                                     +-----------------------------+
      alert fields  --------------------------->  |  INCIDENT MANAGEMENT SYSTEM |  ------> closed cases
                                                  |  case -> tasks -> notes     |          and metrics
                       automated actions and      |  observables across time    |
            SOAR  <------- context --------------> +-----------------------------+
```

- <strong>입력:</strong> 보안 도구에서 바로 오거나 SIEM을 거친 경보 로그. 그 필드들이 <strong>사건</strong>(또는 "티켓", 여러분 SOC가 사고 하나를 부르는 이름)의 첫 세부 사항이 됩니다.
- <strong>배정:</strong> 사건은 통째로, 또는 <strong>하위 작업/플레이북 단계별로</strong> 분석가에게 배정됩니다(같은 사건의 단계를 서로 다른 분석가가 맡게 해 주는 도구도 있습니다).
- <strong>연동:</strong> 사건의 관찰 대상(예: 악성 도메인)이 <strong>TIP로 보내지고</strong>, <strong>SOAR</strong> 플랫폼이 그걸 가져가 보강과 추가 맥락을 모아 결과를 사건에 다시 씁니다.
- <strong>사건 처리:</strong> 분석가가 플레이북의 모든 작업을 처리하고, 사고 대응이 필요한지 정하고, 한 일을 자세히 기록합니다.
- <strong>출력:</strong> 분류와 <strong>지표</strong>가 붙은 <strong>닫힌 사건</strong>의 모음.
- <strong>시간을 넘어:</strong> IMS는 <strong>관찰 대상을 시간을 넘어 사건과 연결</strong>합니다. 서로 다른 사건의 같은 도메인, 해시, 사용자가 이어져서 패턴이 보이게 됩니다.

### 실제 예제: 경보에서 사건으로, 필드별로 { #alert-to-case }

SIEM이 이 경보를 올립니다(단순화한 JSON).

```json
{"rule.name":"Fake browser update: script execution after IDS hit",
 "rule.severity":"high","@timestamp":"2026-12-02T06:24:05Z",
 "host.name":"WS-OPS-061","user.name":"m.oduya","source.ip":"10.10.14.61",
 "destination.ip":"203.0.113.47","url.domain":"update-check.velvet-cdn.example",
 "file.hash.sha256":"5d1e...a07c","process.name":"wscript.exe",
 "threat.technique.id":["T1189","T1204.002","T1059.007"],
 "alert.link":"https://siem.corvel.example/alerts/8841203"}
```

IMS가(직접, 또는 SOAR를 거쳐) 이것을 사건으로 바꿉니다.

```text
Case 2026-1192   "Fake browser update: script execution on WS-OPS-061"
  Severity:      High                      (from rule.severity)
  Created:       2026-12-02 06:24 UTC      (from @timestamp)
  Template:      Endpoint malware          (chosen by rule name -> playbook tasks added automatically)
  Assignee:      unassigned -> j.okoro (tier 1, took it at 06:31)
  Tags:          T1189, T1204.002, T1059.007, fake-update
  Source link:   https://siem.corvel.example/alerts/8841203
  Observables:   hostname  WS-OPS-061                       (ioc: no)
                 user      m.oduya                          (ioc: no)
                 ip        203.0.113.47                     (ioc: yes, seen in 1 other case: 2026-0981)
                 domain    update-check.velvet-cdn.example  (ioc: yes, new)
                 hash      5d1e...a07c                      (ioc: yes, new)
  Tasks:         from the "Endpoint malware" playbook (see below)
```

연결을 읽어 봅니다. 경보 필드마다 사건 필드가 채워집니다(심각도는 `rule.severity`에서, 생성 시각은 `@timestamp`에서). 규칙 이름이 알맞은 플레이북 작업을 추가하는 <strong>사건 템플릿</strong>을 고릅니다. 관찰 대상은 유형(호스트 이름, 사용자, IP, 도메인, 해시)이 붙고 <strong>IOC인지 아닌지 표시</strong>됩니다 — 내부 호스트와 사용자 이름은 관찰 대상(검색에 유용)이지만 공유할 지표는 아닙니다. `seen in 1 other case: 2026-0981` 줄이 "시간을 넘는 관찰 대상" 기능입니다. 같은 IP가 10월 사건에도 나왔으니, 분석가는 이제 그 사건을 열어 봐야 합니다. 마지막으로 `yes`로 표시된 IOC는 분석가가 확인하면 TIP로 보내집니다.

## 중요한 IMS 기능 { #features }

사고 관리 시스템은 제각각이고, 여러분의 주 도구 중 하나가 될 테니 — 실제로 쓰는 게 즐거워야 합니다. 벤더 슬라이드에서는 중요해 보이지 않지만 매일 큰 차이를 만드는 기능들입니다.

| 기능 | 중요한 이유 |
| --- | --- |
| <strong>플레이북 중심 업무 흐름</strong> | 분석가, 특히 신입을 정해진 길 위에 두어서 올바른 조치가 논리적인 순서로 일어나게 함 |
| <strong>자동화 연동</strong>(또는 자동화 플랫폼의 일부) | 쉽게 자동화되는 플레이북 단계를 사람이 사건을 열기도 전에 처리해 둠 |
| <strong>서식 있는 메모, 본문 속 그림과 표</strong> | 일반 텍스트보다 메모 쓰기와 읽기가 훨씬 쉬움. 한 줄을 빨갛게 강조한 본문 속 스크린샷은 나중에 분석을 읽는 사람에게 귀중함 |
| <strong>지표 데이터베이스/TIP 연동</strong> | 필수. 없으면 도메인이나 해시를 사건에 묶거나 예전 등장을 찾는 일이 복잡하거나 불가능 |
| <strong>빠른 키보드 이동</strong> | 마우스 없이 필드에서 필드로 Tab으로 넘어가는 것은 사소해 보이지만, 사건 수천 건이 쌓이면 엄청난 시간을 아낌 |
| <strong>내장 지식 베이스/위키</strong> | 분석가가 필요한 바로 그 자리 — 사건 안 — 에 참고 정보를 둠 |
| <strong>업무 흐름 맞춤화</strong> | 도구가 여러분의 상태값과 절차에 맞춰 휘어야지, 그걸 정해 버리면 안 됨 |
| <strong>일괄 닫기/열기/수정</strong> | 규칙이 잘못 울려서 사건 100개가 열렸을 때, 하나씩 손으로 닫는 것만큼 괴로운 일은 없음 |

**[보충]** 목록에 세 가지를 더하세요. <strong>사건별 접근 통제</strong>(내부자·인사 사건은 소수만 볼 수 있어야 함), <strong>감사 이력</strong>(누가 언제 무엇을 바꿨나 — 사건이 법적 증거가 될 수 있음), <strong>믿을 만한 API</strong>(SOAR, 스크립트, 보고 도구가 사건을 읽고 쓸 수 있게).

## 플레이북 { #playbooks }

"플레이북"은 SOC마다 뜻이 다릅니다. 사고 대응 계획 전체를 부르는 곳도, SOAR의 자동화 흐름을 부르는 곳도 있습니다. 여기서는 <strong>한 종류의 경보나 사건에 대응할 때 기대되는 행동의 묶음</strong>을 뜻합니다. 플레이북은 흔히 IMS나 SOAR 플랫폼에 구현되고, 이런 특징이 있습니다.

- 분석과 종결을 위한 <strong>필수 단계와 선택 단계</strong>를 담고 있습니다.
- 분석가를 <strong>표준화되고 완전한 분석</strong>으로 이끕니다. 팀에 (또는 보안 자체에) 새로 온 분석가도, 스스로 그 단계를 떠올릴 수 있든 없든 필요한 길로 안내됩니다.
- <strong>사건 종류마다 다릅니다</strong> — 피싱 플레이북과 악성코드 플레이북은 다릅니다.

분석가가 IMS에서 사건을 자기에게 배정하면, 사실상 그 플레이북을 이루는 <strong>잘게 쪼갠 단계들의 묶음</strong>을 자기에게 배정하는 것입니다. 모든 단계가 모든 상황에 맞지는 않으니 필수와 선택으로 표시하고, 필수 단계가 모두 끝나면 사건을 닫을 수 있습니다. (TheHive를 비롯한 몇몇 도구는 같은 사건의 개별 단계를 서로 다른 분석가가 맡게 해 줍니다.)

비유: 비행기 조종사의 <strong>체크리스트</strong>. 조종사는 전문가지만 이륙 전 체크리스트를 매번 읽습니다. 단계를 몰라서가 아니라, 압박과 피로 속에서는 전문가도 빠뜨리기 때문입니다. 플레이북은 SOC의 체크리스트입니다.

### 실제 예제: 악성 메일 대량 유입 플레이북 { #email-playbook }

피싱 플레이북의 가장 단순한 형태는 발생 뒤 네 가지 조치입니다. <strong>모든 URL 차단 → 프록시 로그에서 클릭 확인 → 피해자 비밀번호 재설정 → 받은편지함에서 메일 삭제</strong>. Corvel의 플레이북 정의로 전부 써 보면 이렇습니다(읽기 쉬운 구조로. 대부분의 IMS와 SOAR 도구가 비슷한 걸 저장합니다).

```yaml
playbook: Malicious email wave
applies_to: case template "Phishing - multiple recipients"
attack_mapping: [T1566.001, T1566.002]
steps:
  - id: 1
    name: Collect indicators from the email
    mandatory: true
    detail: sender, reply-to, subject, sending IP, every URL and domain, attachment names and SHA-256
  - id: 2
    name: Block all URLs and domains
    mandatory: true
    detail: proxy / DNS block list; record the block reference in the case
  - id: 3
    name: Find all recipients
    mandatory: true
    detail: message trace by sender + subject + time window; attach the list
  - id: 4
    name: Check proxy logs for clicks
    mandatory: true
    detail: search proxy and DNS logs for the domains from step 1, from first delivery time onwards
  - id: 5
    name: Check for credential submission or execution
    mandatory: true
    detail: POST requests to the phishing site; sign-ins after the click; process creation after attachment open
  - id: 6
    name: Reset passwords and revoke sessions for victims
    mandatory: true
    condition: any user who clicked and submitted, or whose account shows suspicious sign-in
  - id: 7
    name: Delete the email from all inboxes
    mandatory: true
  - id: 8
    name: Submit attachment to sandbox
    mandatory: false
  - id: 9
    name: Notify users who reported it and thank them
    mandatory: false
  - id: 10
    name: Push confirmed IOCs to the TIP
    mandatory: true
```

단계를 풀어 보면: 1 메일에서 지표 모으기(발신자, 회신 주소, 제목, 발송 IP, 모든 URL과 도메인, 첨부 파일 이름과 SHA-256), 2 모든 URL과 도메인 차단(프록시/DNS 차단 목록, 차단 기록 번호를 사건에 남김), 3 모든 수신자 찾기, 4 프록시 로그에서 클릭 확인, 5 자격 증명 제출이나 실행 확인, 6 피해자 비밀번호 재설정과 세션 취소, 7 모든 받은편지함에서 메일 삭제, 8 첨부 파일 샌드박스 제출(선택), 9 신고자에게 알리고 감사 인사(선택), 10 확인된 IOC를 TIP로. 중요한 부분을 한 줄씩 봅니다.

- <strong>`applies_to`</strong> — 이 플레이북을 자동으로 불러오는 사건 템플릿.
- <strong>`attack_mapping`</strong> — ATT&CK <strong>T1566.001</strong>(Phishing: Spearphishing Attachment)과 <strong>T1566.002</strong>(Phishing: Spearphishing Link). 이 플레이북을 쓴 사건을 기법별로 셀 수 있습니다.
- <strong>순서</strong> — 차단(2단계)이 클릭 찾기(4단계)보다 먼저입니다. 봉쇄를 앞에. 링크가 열려 있는 1분 1분이 누군가 클릭할 또 한 번의 기회입니다.
- <strong>`mandatory`와 선택</strong> — 첨부 파일이 없는 사건도 있으니 샌드박스 제출(8단계)은 선택이고, 신고자 감사(9단계)는 좋은 습관이지만 종결을 막아서는 안 됩니다.
- 6단계의 <strong>`condition`</strong> — 조건에 맞는 사용자에게만 적용됩니다. 해당자가 없으면 분석가는 "해당 없음: 클릭한 사람 없음"이라고 기록합니다.

두 단계를 구체적으로 해 봅니다. <strong>4단계</strong>, Kibana Query Language로 한 프록시 검색:

```text
event.dataset : "proxy" and url.domain : ("login-portal.velvet-cdn.example" or "velvet-cdn.example")
```

토큰별로: `event.dataset : "proxy"`는 검색을 프록시 로그로 한정, `and`는 두 조건이 다 맞아야 함, `url.domain : (... or ...)`는 두 도메인 중 하나에 맞음. 시간 범위는 첫 배달 시각부터로 돌립니다. 결과는 이런 모습입니다.

```text
@timestamp            user.name   source.ip     http.request.method  url.full                                                    http.response.status_code
2026-12-02 09:14:22   t.okafor    10.10.6.71    GET                  https://login-portal.velvet-cdn.example/inv/7731            200
2026-12-02 09:15:03   t.okafor    10.10.6.71    POST                 https://login-portal.velvet-cdn.example/inv/7731/verify     302
2026-12-02 09:41:50   r.vance     10.10.4.23    GET                  https://login-portal.velvet-cdn.example/inv/7731            200
```

두 사용자가 클릭했습니다. `t.okafor`는 `/verify`로 <strong>POST</strong>까지 보냈고 리다이렉트(302)를 받았습니다. 로그인 양식을 제출했을 때의 전형적인 모습이니 6단계가 그에게 적용됩니다. `r.vance`는 페이지만 열었습니다.

<strong>7단계</strong>, 메일 삭제를 Exchange Online(Microsoft Purview) PowerShell로:

```powershell
New-ComplianceSearch -Name "Case2026-1187" -ExchangeLocation All `
  -ContentMatchQuery 'from:billing@velvet-cdn.example AND subject:"Invoice overdue" AND received>=2026-12-02'
Start-ComplianceSearch -Identity "Case2026-1187"
New-ComplianceSearchAction -SearchName "Case2026-1187" -Purge -PurgeType SoftDelete
```

한 줄씩: `New-ComplianceSearch`는 사건 이름을 붙인 검색을 정의합니다. 모든 메일함(`-ExchangeLocation All`)에서 발신자, 제목, 날짜가 맞는 것. `Start-ComplianceSearch`는 그걸 실행합니다(지우기 전에 결과 건수를 확인하세요 — 3단계의 수신자 목록과 맞아야 합니다). `New-ComplianceSearchAction ... -Purge -PurgeType SoftDelete`는 일치한 메시지를 메일함에서 지웁니다(SoftDelete는 일정 기간 복구할 수 있게 남겨서, 검색 조건이 잘못됐을 때 더 안전합니다). 많은 이메일 보안 제품이 같은 동작을 버튼으로 제공합니다. 플레이북에는 여러분 SOC가 쓰는 쪽을 적어 두세요.

<strong>6단계</strong>는 확인할 수 있는 흔적을 남깁니다. 온프레미스에서 관리자나 헬프데스크가 비밀번호를 재설정하면 도메인 컨트롤러에 이벤트 <strong>4724</strong>("An attempt was made to reset an account's password", 계정 비밀번호 재설정 시도)가 기록됩니다. 누가(`Subject`) 누구의(`Target`) 비밀번호를 재설정했는지 담깁니다. 방어자는 이걸로 재설정이 실제로 일어났는지 확인합니다 — 그리고 탈취하려는 계정의 비밀번호를 재설정하는 공격자를 지켜봅니다(ATT&CK <strong>T1098</strong>, Account Manipulation). 클라우드 디렉터리에서는 같은 동작이 아이덴티티 제공자의 감사 로그에 나타납니다. 공격자가 이미 세션을 갖고 있다면 비밀번호 재설정만으로는 부족합니다. 세션과 갱신 토큰도 취소하세요.

## 제대로 작동하는 플레이북 만들기 { #creating-playbooks }

5단계 방법입니다.

1. <strong>꼼꼼한 계획.</strong> 단계를 적기 전에 속도를 늦추고 문제를 쪼개 보세요. *이런 종류의 문제라면 어떤 조치를 할 수 있을까?* 넓게 떠올려 보세요. 대응 조치 목록이 도움이 됩니다. 예를 들어 오픈소스 RE&CT 프레임워크는 대응 조치를 단계별(준비, 식별, 봉쇄, 제거, 복구, 교훈)로 정리해 둡니다.
2. <strong>가장 좋은 단계와 순서 고르기</strong> — 팀의 의견을 들으며. 그냥 *하나의* 답이 아니라, 결과에 이르는 가장 빠르거나 가장 좋은 길을 원합니다. 빠른 봉쇄를 깊은 분석보다 앞에 두세요. 올바른 방향을 가리킬 만큼은 자세하게, 하지만 <strong>지나치게 정의하지 마세요</strong>. 실제 상황에 맞지 않을 만큼 세세한 플레이북은 관리할 수 없게 되고 결국 무시됩니다.
3. <strong>무엇이 필수이고 무엇이 선택인지 정하기.</strong> 상황마다 다르니 필수 단계도 가끔은 해당되지 않겠지만, 표시해 두면 좋은 증거 수집과 분석을 장려합니다.
4. <strong>IMS나 SOAR 플랫폼에 단계 입력.</strong> 이제 팀이 시험해 볼 수 있는 초안 플레이북입니다.
5. <strong>돌리고, 재고, 계속 고치기.</strong> 실제 사건에 플레이북을 쓰고 측정하세요. 단계를 얼마나 빨리 처리하나? 하나여야 할 단계가 여럿이거나 그 반대는 없나? 빠뜨린 건 없나? 계속 물으세요. *이게 여전히 팀에 가장 좋은 방식으로 도움이 되고 있나?*

### 실제 예제: 엔드포인트 악성코드 플레이북 만들기 { #malware-playbook }

<strong>1단계 — 떠올리기.</strong> EDR이나 백신이 워크스테이션에서 악성코드를 잡았을 때 할 수 있는 모든 조치를 팀이 적습니다.

```text
isolate host via EDR | check if file was quarantined | get process tree | hash lookup in TIP
sandbox the sample | identify initial delivery (email? web? USB?) | search for hash on other hosts
search for C2 domain/IP in proxy & DNS | check user's recent sign-ins | reset user password
collect memory image | full disk image | re-image host | notify user's manager
block hash in EDR | block C2 domain | check persistence (services, tasks, run keys)
write IOCs to TIP | report to vendor
```

(EDR로 호스트 격리, 파일이 격리 보관됐는지 확인, 프로세스 트리 확보, TIP에서 해시 조회, 샘플 샌드박스, 첫 전달 경로 찾기(메일? 웹? USB?), 다른 호스트에서 해시 검색, 프록시·DNS에서 C2 도메인/IP 검색, 사용자의 최근 로그인 확인, 비밀번호 재설정, 메모리 이미지, 전체 디스크 이미지, 재설치, 관리자에게 알림, EDR에서 해시 차단, C2 도메인 차단, 지속성 확인(서비스, 예약 작업, Run 키), TIP에 IOC 기록, 벤더에 보고.)

<strong>2·3단계 — 고르고, 순서 정하고, 표시하기.</strong> 팀이 합치고, 버리고, 순서를 정합니다.

| # | 단계 | 필수? | 왜 여기인가 |
| --- | --- | --- | --- |
| 1 | EDR 판정 확인: 막혔나/격리됐나, 아니면 실행됐나? | 예 | 사건이 얼마나 심각한지 결정 |
| 2 | 실행됐다면: EDR로 <strong>호스트 격리</strong> | 예(실행됐다면) | 봉쇄가 먼저 |
| 3 | 프로세스 트리와 부모 확보: 어떻게 들어왔나? | 예 | 전달 경로(메일, 웹, USB)를 찾음 |
| 4 | EDR에서 해시 차단, 프록시/DNS에서 C2 도메인·IP 차단 | 예 | 확산과 콜백을 멈춤 |
| 5 | 모든 호스트와 로그에서 해시와 C2 지표 검색 | 예 | 범위 파악: 한 대인가 여러 대인가? |
| 6 | 지속성 확인(서비스 7045, 예약 작업 4698, Run 키) | 예(실행됐다면) | 정리할지 재설치할지 결정 |
| 7 | 샘플 샌드박스 | 아니요 | 프로세스 트리가 불분명할 때 유용 |
| 8 | 메모리 이미지 | 아니요 | 표적 공격이 의심될 때만 |
| 9 | 호스트 재설치, 자격 증명이 노출됐을 수 있으면 비밀번호 재설정 | 예(실행됐다면) | 복구 |
| 10 | IOC를 TIP로, 사건 분류 | 예 | 다음 사건과 지표에 재료를 댐 |

버린 것: "전체 디스크 이미지"(법적 사건에만 — 별도 플레이북으로), "관리자에게 알림"(소통 계획으로 옮김), "벤더에 보고"(10단계의 선택 메모로).

<strong>4단계 — IMS에 입력.</strong> 위의 사건 `2026-1192`가 쓴 바로 그 "Endpoint malware" 사건 템플릿으로.

<strong>5단계 — 재고 고치기.</strong> 사건 20건 뒤의 단계별 소요 시간 중앙값:

| 단계 | 중앙값(분) | "해당 없음"으로 건너뜀 | 관찰 |
| --- | --- | --- | --- |
| 1 판정 확인 | 2 | 0/20 | 괜찮음 |
| 3 프로세스 트리 | 9 | 0/20 | 괜찮음 |
| 4 차단 | 6 | 0/20 | 분석가가 지표를 손으로 복사함 — <strong>SOAR로 자동화</strong> |
| 5 호스트 전반 범위 파악 | 21 | 0/20 | 가장 느림, 검색 네 개를 따로 함 — <strong>저장된 검색 하나로 합침</strong> |
| 6 지속성 | 14 | 13/20 | 악성코드가 실행 전에 막혀서 대부분 건너뜀 — 괜찮음, 조건부로 유지 |
| 7 샌드박스 | 11 | 16/20 | 잘 안 씀 — 선택으로 유지 |
| — | — | — | <strong>빠진 것:</strong> 3건에서 "사용자 브라우저에 저장된 비밀번호가 노출됐는지 확인"이 필요했음 — <strong>선택 단계로 추가</strong> |

플레이북 2판은 4단계를 자동화하고, 5단계를 저장된 검색 하나로 합치고, 빠진 단계를 더합니다. 살아 있는 문서의 고리가 이렇게 돕니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    SOC 데이터의 여섯 종류와 IMS, TIP, SIEM, SOAR, 지식 베이스의 일은 그대로이고, IMS는 여전히 SOC의 기억입니다. 경보가 들어오고, 작업을 거쳐 사건이 처리되고, 분류된 닫힌 사건과 지표가 나가며, 관찰 대상이 시간을 넘어 사건을 잇습니다. 고르는 법에 대한 조언 — 분석가가 그 안에서 산다, 직접 시험하라, 시연을 사지 마라 — 도 그 어느 때보다 맞습니다. 필수·선택 단계를 갖춘 기대 행동 묶음으로서의 플레이북, 그리고 계획·순서·표시·구현·수정으로 만드는 방식은 여전히 SOC가 대응을 일관되게 만드는 방법입니다.

!!! info "[변경됨] 바뀐 점"
    - **사건 관리가 SIEM과 XDR 콘솔 안으로 들어갔습니다.** 많은 SOC가 이제 XDR이나 SIEM의 사고 대기열(예: Microsoft Defender XDR과 Microsoft Sentinel, 또는 다른 XDR·"자율 SOC" 플랫폼의 사건 기능)에서 사건을 처리하고, 거기서 경보가 자동으로 사고로 묶입니다. 여러 벤더를 함께 쓰거나 사건 데이터를 엄격히 분리해야 하는 SOC에서는 독립형 SIRP가 여전히 흔합니다.
    - **TheHive가 라이선스를 바꿨습니다.** TheHive 4는 오픈소스였고, TheHive 5 이후는 StrangeBee가 라이선스 등급을 두고 개발합니다. 무료 Community 판은 비상업적 용도(학습, 연구, 홈랩)용이고 신청해서 활성화해야 합니다. 상업적으로 쓰려면 유료 Gold, Platinum, 또는 (버전 6부터) ONE 라이선스가 필요하며, ONE에는 TheHive Flow 자동화 기능이 들어 있습니다. 작은 팀에서는 DFIR-IRIS 같은 오픈소스 대안이 인기입니다. 이 섹션의 [TheHive 페이지](thehive.md)에서 자세히 다룹니다.
    - **플레이북에 표준 형식이 생겼습니다.** OASIS CACAO Security Playbooks 버전 2.0(Committee Specification, 2023년 11월)은 도구를 넘어 플레이북을 기술하고, 공유하고, 실행하는 기계가 읽을 수 있는 방식을 정의합니다. 아직 채택은 제한적이지만, 조직과 제품 사이에서 플레이북을 나누는 방향입니다.
    - **공개된 플레이북이 있습니다.** CISA는 연방 사고·취약점 대응 플레이북을 공개하는데, 계획을 세울 때 좋은 출발점입니다. NIST SP 800-61 Revision 3(2025년 4월)은 사고 대응을 CSF 2.0 기능으로 짜고, 조직이 이런 절차를 유지하기를 기대합니다.
    - **AI가 사건 속으로 들어왔습니다.** 대부분의 사건 관리·SOAR 제품이 이제 AI로 사건 요약을 만들고, 다음 단계를 제안하고, 보고서 초안을 쓰며, 일부는 플레이북 단계를 AI 에이전트로 돌립니다. 글쓰기는 빨라지지만, 사건 기록에는 여전히 실제로 무엇을 했는지 확인하는 사람이 필요합니다.
    - **RE&CT는 살아 있는 표준이 아니라 목록입니다.** RE&CT 대응 조치 목록은 아이디어를 떠올릴 때 여전히 쓸모 있지만, 업데이트가 얼마나 활발한지는 확실하지 않습니다. 단계를 베끼기 전에 현재 도구와 대조해 보세요.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **접근 통제 없이 IT의 일반 티켓 시스템에서 보안 사건을 처리하지 마세요.** 내부자, 인사, 임원 사건 — 그리고 침입의 세부 내용 — 은 헬프데스크 티켓을 읽을 수 있는 모든 사람이 읽어서는 안 됩니다. IT 계정을 탈취한 공격자도 포함해서요.
    - **승인 규칙 없이 자동화된 플레이북 단계가 큰 영향을 주는 조치를 하게 두지 마세요.** 서버 격리, 임원 계정 비활성화, 회사 전체 메일 삭제는 발동 조건의 정확도가 아주 높지 않은 한 사람의 승인 단계(4-eyes)를 거쳐야 합니다.
    - **지나치게 세세한 플레이북을 쓰지 마세요.** 30단계짜리 플레이북은 건너뛰어집니다. 단계는 결과 중심으로 두고, 방법은 지식 베이스의 안내 페이지로 연결하세요.
    - **"플레이북 완료"를 "사건 이해 완료"로 여기지 마세요.** 체크리스트는 최소한을 보장할 뿐 생각을 대신하지 않습니다. 분석가는 단계가 덮지 못하는 것을 계속 물어야 합니다.
    - **검색이 무엇에 걸리는지 세어 보기 전에 메일을 지우지 마세요.** 먼저 검색 결과를 수신자 목록과 대조하세요. 너무 넓은 조건은 회사 전체의 정상 메일을 지울 수 있습니다.
    - **살아 있는 악성 링크를 사건 메모에 그대로 붙이지 마세요.** 아무도 실수로 클릭하지 않게 무력화(Defang)하세요(예: `hxxps://login-portal[.]velvet-cdn[.]example`). 위협 인텔리전스 섹션에서 다룹니다.

## 확인 문제 { #quiz }

### 문제 1

관리자가 돈을 아끼려고 보안 사건을 IT 헬프데스크의 티켓 시스템에서 처리하자고 합니다. 동의하기 전에 시험하거나 확인할 것 네 가지와 각각이 중요한 이유를 말하세요.

??? success "정답과 해설"
    (1) <strong>접근 통제</strong> — 보안 사건(특히 내부자·인사 사건, 진행 중인 침입의 세부)을 헬프데스크 직원과, 공격자가 탈취할 수 있는 일반 IT 계정에게서 숨길 수 있나? (2) <strong>관찰 대상과 TIP 연동</strong> — IP, 도메인, 해시를 유형이 있는 필드로 저장하고, 같은 지표가 나온 예전 사건을 찾고, 확인된 IOC를 TIP로 보낼 수 있나? 없으면 시간을 넘어 사건을 잇는 게 거의 불가능합니다. (3) <strong>플레이북/작업 흐름</strong> — 사건 템플릿이 필수·선택 작업을 추가하고, 필수 작업이 끝나야만 사건이 닫히게 할 수 있나? (4) <strong>일괄 처리와 키보드 속도</strong> — "잘못된 규칙" 시나리오(사건 120개를 한 번에 닫기)와 키보드만 쓰는 시험을 돌려 보세요. 분석가가 매일 체감할 것들입니다. 그 밖에 시험할 만한 것: 스크린샷이 들어가는 서식 있는 메모, SOAR용 API, 지표와 분류, 감사 이력. 시연이나 가격만으로 정하지 말고, 결과를 다른 대안과 점수로 비교하세요.

### 문제 2

악성 메일 대량 유입 플레이북에서 "모든 URL과 도메인 차단"이 왜 "프록시 로그에서 클릭 확인"보다 먼저인가요? 그리고 "비밀번호 재설정"은 왜 조건부인가요?

??? success "정답과 해설"
    차단을 먼저 하는 것은 <strong>분석보다 봉쇄 먼저</strong>입니다. 클릭을 찾는 동안에도 더 많은 수신자가 메일을 열 수 있고, 링크에 닿을 수 있는 1분 1분이 자격 증명을 도둑맞을 또 한 번의 기회입니다. 차단은 빠르고, 되돌릴 수 있고, 위험이 낮으니 먼저 합니다. 그다음 클릭 검색이 차단 *전에* 누가 노출됐는지 알려 줍니다. 비밀번호 재설정이 <strong>조건부</strong>인 이유는, 클릭하고 자격 증명을 제출했거나(예: 피싱 사이트로 POST를 보내고 리다이렉트를 받음) 그 뒤 계정에 수상한 로그인이 보이는 사용자에게만 의미가 있기 때문입니다. 수신자 40명 전원의 비밀번호를 재설정하면 이득 없이 업무만 방해합니다. 조건이 맞으면 비밀번호를 재설정하고 <strong>그리고</strong> 세션과 토큰을 취소하고, 재설정을 확인합니다(예: 이벤트 4724나 아이덴티티 제공자의 감사 로그).

### 문제 3

사건 20건 뒤, 엔드포인트 악성코드 플레이북이 이렇게 나왔습니다. 5단계(범위 파악)가 중앙값 21분, 7단계(샌드박스)는 20건 중 16건에서 건너뜀, 3건은 플레이북에 없는 단계가 필요했음. 무엇을 바꾸고, 무엇은 바꾸지 *않겠습니까*?

??? success "정답과 해설"
    바꿀 것: <strong>5단계를 빠르게</strong> — 왜 느린지 찾고(여기서는 검색 네 개를 따로 함), 저장된 검색 하나로 합치거나 SOAR로 자동화해서 호스트 전반의 범위 파악이 몇 분이면 끝나게 합니다. <strong>빠진 단계를 추가</strong> — 20건 중 3건에만 필요했으니 짧은 안내 링크와 함께 선택 단계로. 바꾸지 않을 것: <strong>7단계는 선택으로 유지</strong> — 16번 건너뛴 것이 바로 "선택"의 뜻이고, 프로세스 트리가 불분명할 때는 여전히 값어치가 있습니다. 지우지도, 필수로 만들지도 마세요. 또 필수 단계 중 늘 "해당 없음"으로 표시되는 게 있는지 확인하고, 있다면 조건부로 바꾸세요. 변경은 새 플레이북 버전으로 기록해서 전후 사건을 비교할 수 있게 하세요.

## 관련 레퍼런스 { #related }

- [사고 관리 시스템과 플레이북 — 섹션 개요](index.md)
- [사고 분류](categorisation.md) — 다음 페이지: VERIS, 연방 체계, 무엇을 측정할지
- [시그니처 경보와 이상 징후 경보](../events-alerts/signatures-anomalies-workflow.md) — 앞 섹션: 경보가 사건이 될 때
- [SOC를 굴리는 것들](../soc-foundations/soc-info-docs-metrics.md) — 시스템인 SOC, 그 문서와 지표
- [자동화, 오케스트레이션, SOAR](../automation/automation-vs-orchestration-soar.md) — 플레이북 단계 자동화하기
- [SOAR 활용 사례와 도구](../automation/use-cases-tools.md) — 보강, 4-eyes 차단, 추적 가능성
- [사건을 잘 닫기](../quality-review/documentation-classification.md) — 종결 시 문서화와 분류
- [대응 고르기](../intrusion-response/choosing-response.md) — 무시부터 재구축까지
- [이메일, 웹, 호스트 봉쇄](../containment/smtp-proxy-waf-host.md) — 피싱 플레이북이 쓰는 차단
- [이메일 공격과 링크 평가](../investigation/email-links-phishing.md) — 피싱 자체 조사하기
