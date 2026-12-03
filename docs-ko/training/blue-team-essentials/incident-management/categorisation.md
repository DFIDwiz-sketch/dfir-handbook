---
title: "사고 분류 — 지표를 만드는 이유, VERIS와 4A, 미국 연방 체계와 가중 사고 점수, 끝을 생각하며 분류하기"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - metrics
---

# 사고 분류 — 지표를 만드는 이유, VERIS와 4A, 미국 연방 체계와 가중 사고 점수, 끝을 생각하며 분류하기 { #categorisation }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지는 닫힌 사건이 "분류와 지표를 달고" 사고 관리 시스템에서 나가는 것으로 끝났습니다. 이 페이지는 그 분류를 다룹니다. <strong>나중에 숫자가 진짜 질문에 답할 수 있도록 사고에 이름표를 붙이는 방법</strong>입니다. 주요 선택지를 비교합니다. 자세한 체계(<strong>VERIS</strong>), 중간 수준 체계(공격 벡터, 영향 분류, 가중 국가 점수 체계를 갖춘 <strong>미국 연방 사고 통보 지침</strong>), 그리고 많은 팀이 쓰는 자체 분류나 도구 기본 분류 — 그리고 자세함과 쓰기 편함 사이의 맞바꿈. VERIS의 <strong>4A</strong>(행위자 Actor, 행위 Action, 자산 Asset, 속성 Attribute)를 주요 값과 함께 설명하고, 가상의 비즈니스 이메일 침해(BEC) 사고 하나를 단순화한 VERIS 기록으로 쓰고 한 줄씩 읽고, 사고 두 개를 더 나란히 분류합니다. 같은 세 사고에 연방 체계의 영향 분류와 공격 벡터를 적용하고, 가상의 가중치로 바꾼 <strong>가중 점수</strong>를 단계별로 계산합니다. 마지막은 <strong>끝을 생각하며 분류하기</strong>입니다. 질문을 먼저 정하고, 그다음 숫자, 조치 임계값, 조치를 정하는 것 — 종결 양식과 임계값이 있는 월간 보고서로 풀어 보고 — 그리고 분석가끼리 분류를 일관되게 유지하는 법. 2026년 관점에서는 VERIS와 2026년 침해 보고서, CISA 지침과 아직 확정되지 않은 CIRCIA 규칙, NIST SP 800-61r3, NIS2와 SEC 규칙, 호주의 랜섬웨어 지불 신고와 ASD의 C1–C6 사고 등급을 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사 이름, 호스트 이름, 사용자 이름, 도메인(모두 `.example`), 사건 번호, 점수, 가중치, 시각, 건수는 설명용 가상 값입니다. 공개 체계, 기관, 법률, 보고서 이름은 그것이 무엇인지 설명하려고 쓴 것입니다. 실제로 쓰기 전에, 특히 법적 신고 규정은 최신 내용을 확인하세요. 법률 자문이 아닙니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. <strong>분류가 지표의 원천입니다.</strong> 사건을 닫을 때 기록하지 않은 것은 나중에 셀 수 없습니다. 그래서 분류 기능은 IMS 요구 사항 목록에서 높은 자리에 있습니다.
2. 체계는 많습니다. <strong>VERIS</strong>(Vocabulary for Event Recording and Incident Sharing)는 아주 자세하고, <strong>미국 연방 사고 통보 지침</strong>은 중간 수준이며, 많은 팀이 자체 체계나 도구에 들어 있는 분류를 씁니다.
3. <strong>단순한 체계</strong>는 빠르고 쉽지만 추세를 가릴 수 있고, <strong>자세한 체계</strong>는 조치로 이어지는 지표를 주지만 선택지가 너무 많아 분석가마다 다르게 채웁니다. 대개 <strong>중간쯤</strong>이 가장 잘 맞습니다.
4. VERIS는 모든 사고를 <strong>4A</strong>로 설명합니다. <strong>행위자(Actor)</strong>(누구의 행동이 자산에 영향을 줬나 — 외부, 내부, 협력사), <strong>행위(Action)</strong>(무엇을 했나 — 악성코드, 해킹, 사회공학, 오용, 물리, 실수, 환경), <strong>자산(Asset)</strong>(무엇이 영향을 받았나), <strong>속성(Attribute)</strong>(어떻게 영향을 받았나 — 기밀성/소유, 무결성/진본성, 가용성/효용). Verizon의 연례 침해 보고서가 이걸로 만들어집니다.
5. <strong>미국 연방 체계</strong>는 *무엇이* 일어났고 *어떻게*(공격 벡터) 일어났는지, 그리고 <strong>영향</strong>(기능, 정보, 복구 가능성)을 기록하고, 점수 체계가 가중치를 둔 답을 <strong>0–100점</strong>과 baseline부터 emergency까지의 우선순위 등급으로 바꿉니다.
6. 표준을 꼭 쓸 필요는 없습니다. 자체 체계도 <strong>여러분에게 도움이 된다면</strong> 괜찮습니다. 다만 표준은 아이디어를 주고, 다른 조직과 <strong>비교(Benchmarking)</strong>하기 쉽게 해 줍니다.
7. <strong>끝을 생각하며 시작하세요.</strong> 어떤 질문에 답해야 하는지, 어떤 숫자가 답하는지, <strong>조치 임계값</strong>이 무엇인지, 넘으면 <strong>무엇을 할지</strong> 정하세요. 추적하는 모든 지표에는 분명한 목적이 있어야 합니다.
8. 흔한 질문: 어떤 <strong>공격 방법</strong>이 통하고 있나(성공한 전달 벡터), 우리가 <strong>과부하</strong>인가(대기열 길이, 업무량), <strong>피싱</strong>은 어떤가(신고, 차단, 사고), <strong>체류 시간(Dwell Time)</strong>은 얼마인가(확인까지와 봉쇄까지 걸린 시간), 팀이 <strong>잘하고 있나</strong>(치명적 사고의 수와 영향).

## SOC에서 왜 중요한가 { #why }

연말을 상상해 보세요. 경영진이 묻습니다. "내년 예산을 이메일 보안에 쓸까요, 패치에 쓸까요?" 닫힌 사건마다 "악성코드"나 "피싱 — 종결"만 적혀 있다면 답할 수 없습니다. 사건마다 공격자가 <strong>어떻게</strong> 들어왔고, <strong>무엇에</strong> 닿았고, <strong>얼마나 나빴는지</strong> 기록돼 있다면 답은 질의 한 번 거리입니다. 어쩌면 피싱이 사건 수는 더 많았어도, 실제 피해를 낸 사고의 60%는 패치 안 된 인터넷 노출 시스템에서 시작됐을 수도 있죠.

분류는 SOC가 <strong>배우는</strong> 방법이기도 합니다. 분류 자체를 위해 기록하는 게 아닙니다. 다음번에 더 잘하려고 메모하는 것입니다. 공격자에게 무엇이 통하고 있는지, 우리 방어에서 무엇이 통하고(또는 안 통하고) 있는지, 팀이 어떻게 하고 있는지. 그리고 SOC 바깥에서는 분류가 <strong>의무 신고</strong>로 이어집니다. 규제 기관과 정부 기관은 흔히 몇 시간 안에, 자기들의 분류로 사고를 보고하라고 요구합니다. 맞는 필드를 이미 기록하고 있는 SOC는 빨리 답할 수 있습니다.

## 분류 체계 고르기 { #frameworks }

| | 단순/자체 | 중간: 미국 연방 체계 | 자세함: VERIS |
| --- | --- | --- | --- |
| <strong>무엇을 기록하나</strong> | 분류 한두 개("피싱", "악성코드", "정책 위반") | 무엇, 어떻게(공격 벡터), 영향(기능, 정보, 복구 가능성), 그리고 점수용으로 위치, 활동, 행위자, 잠재 영향 | 4A와 각각의 많은 하위 필드(종류, 벡터, 동기, 데이터 유형), 그리고 타임라인, 발견, 영향 |
| <strong>사건당 속도</strong> | 몇 초 | 1–2분 | 몇 분, 복잡한 사건은 더 |
| <strong>분석가 간 일관성</strong> | 높음(선택지가 적음) | 중간 | 가장 어려움 — 선택지가 많아 다르게 채우기 쉬움 |
| <strong>추세 분석</strong> | 약함 — "악성코드가 늘었다" | 영향과 벡터에 좋음 | 아주 좋음 — 누가, 어떻게, 무엇을, 자산의 어떤 성질을 |
| <strong>다른 조직과 비교</strong> | 어려움(우리만의 단어) | 미국 정부와 협력 기관에 좋음 | 좋음 — 공개 침해 데이터와 같은 어휘 |

비유: 의사의 진단 코드. "아픔"이라고만 쓴 메모는 빠르지만 공중 보건에 쓸모가 없고, 코드가 7만 개인 체계는 정확하지만 새벽 3시에 모두가 똑같이 채우지는 못합니다. 대부분의 병원은 표준 중 실용적인 일부를 씁니다. 사고 분류도 똑같습니다.

**[보충]** 많은 조직이 자체 체계를 만들거나 도구에 딸려 온 분류를 그냥 씁니다. 여러분에게 도움이 된다면 괜찮습니다. 대가는 다른 조직과 비교하기가 어려워진다는 것입니다. 그러니 자체 체계라도 VERIS나 연방 지침의 필드 이름과 값 목록을 할 수 있는 만큼 빌려 오세요.

## VERIS와 4A { #veris }

VERIS — <strong>Vocabulary for Event Recording and Incident Sharing</strong>(이벤트 기록과 사고 공유를 위한 어휘) — 는 가장 포괄적인 사고 분류 체계 중 하나이고, Verizon의 연례 데이터 침해 조사 보고서(Data Breach Investigations Report, DBIR)가 데이터를 모으는 형식입니다. 핵심 생각은 모든 사고를 네 가지 질문, 즉 <strong>4A</strong>에 답해서 설명할 수 있다는 것입니다.

| A | 질문 | 주요 값(최상위) |
| --- | --- | --- |
| <strong>행위자(Actor)</strong> | <strong>누구의</strong> 행동이 자산에 영향을 줬나? | <strong>외부(External)</strong>(신뢰 관계 없음), <strong>내부(Internal)</strong>(직원, 계약자), <strong>협력사(Partner)</strong>(공급업체, 서비스 제공자) — 각각 *종류*(예: 조직범죄, 국가, 일반 사용자, 시스템 관리자)와 *동기*(금전, 첩보, 이념, 원한, 재미, 편의 등) |
| <strong>행위(Action)</strong> | <strong>무엇이</strong> 자산에 영향을 줬나? | <strong>악성코드(Malware)</strong>, <strong>해킹(Hacking)</strong>, <strong>사회공학(Social)</strong>, <strong>오용(Misuse)</strong>(정당한 접근의 남용), <strong>물리(Physical)</strong>, <strong>실수(Error)</strong>, <strong>환경(Environmental)</strong> — 각각 *종류*(예: 랜섬웨어, 훔친 자격 증명 사용, 피싱, 데이터 취급 부주의)와 *벡터*(어떻게 들어왔나: 메일 첨부, 웹 애플리케이션, VPN 등) |
| <strong>자산(Asset)</strong> | <strong>어떤</strong> 자산이 영향을 받았나? | 유형별 *종류* — <strong>S</strong> 서버(예: `S - Mail`, `S - Database`), <strong>U</strong> 사용자 장비(예: `U - Laptop`), <strong>N</strong> 네트워크, <strong>M</strong> 매체, <strong>P</strong> 사람(예: `P - Finance`), <strong>T</strong> 단말, <strong>E</strong> 임베디드 — 그리고 *호스팅*, *소유*, *관리*(온프레미스인지 클라우드인지, 누구 소유인지, 누가 관리하는지) |
| <strong>속성(Attribute)</strong> | <strong>어떻게</strong> 영향을 받았나? | <strong>기밀성/소유(Confidentiality/Possession)</strong>(데이터가 드러났거나, 드러나지 않았어도 통제를 잃음), <strong>무결성/진본성(Integrity/Authenticity)</strong>(무언가 바뀌었거나, 가짜가 진짜처럼 제시됨), <strong>가용성/효용(Availability/Utility)</strong>(닿을 수 없거나, 닿아도 쓸모없음 — 예: 암호화됨) |

속성은 일부러 <strong>짝</strong>으로 되어 있습니다. *소유*는 도둑맞은 암호화 노트북을 덮습니다. 읽을 수 있는 데이터가 없어도 통제는 잃었으니까요. *진본성*은 가짜 청구서를 덮습니다. 아무것도 "바뀌지" 않았지만, 가짜가 진짜로 제시됐습니다. *효용*은 랜섬웨어를 덮습니다. 파일은 그대로 있지만 쓸모가 없습니다.

각 A 안에는 더 자세히 쓰고 싶을 때 쓰는 하위 선택지가 있습니다. 예를 들어 <strong>action/malware</strong> 아래에는 <strong>종류(variety)</strong>(어떤 악성코드인지)와 <strong>벡터(vector)</strong>(어떻게 전달됐는지)를 적을 수 있습니다. 전체 스키마는 공개돼 있습니다. VERIS를 그대로 쓰지 않더라도 무엇을 추적할지, 이미 만들어진 값 목록을 얻는 훌륭한 원천입니다.

### 실제 예제: 비즈니스 이메일 침해를 VERIS 기록으로 { #veris-record }

앞 페이지의 사건 `2026-1187`은 이렇게 결론 났습니다. 피싱 메일 때문에 `t.okafor`가 가짜 로그인 페이지에 비밀번호를 넣었고, 공격자가 호스팅 업체 IP에서 그의 메일함에 로그인해 결제 관련 메일을 숨기는 규칙을 만들고, 공급업체를 사칭한 "새 계좌 정보"를 매입 채무 담당에게 보냈습니다. 매입 채무 담당 직원이 공급업체에 전화해 확인한 덕분에 송금 전에 사기를 잡았습니다.

단순화한 VERIS 기록(실제 기록에는 필드가 더 있습니다):

```json
{
  "incident_id": "corvel-2026-1187",
  "timeline": {"incident": {"year": 2026, "month": 12, "day": 2}},
  "actor": {"external": {"variety": ["Organized crime"], "motive": ["Financial"]}},
  "action": {
    "social":  {"variety": ["Phishing"], "vector": ["Email"], "target": ["Finance"]},
    "hacking": {"variety": ["Use of stolen creds"], "vector": ["Web application"]}
  },
  "asset": {"assets": [{"variety": "S - Mail"}, {"variety": "P - Finance"}],
            "cloud": ["External Cloud Asset(s)"]},
  "attribute": {
    "confidentiality": {"data_disclosure": "Yes", "data": [{"variety": "Credentials"}]},
    "integrity": {"variety": ["Alter behavior", "Misrepresentation"]}
  },
  "discovery_method": {"internal": {"variety": ["Reported by employee"]}}
}
```

한 줄씩 봅니다.

- <strong>`actor.external`</strong> — 공격자는 Corvel과 신뢰 관계가 없었습니다. `variety: Organized crime`(조직범죄)과 `motive: Financial`(금전)은 사기 조직을 나타냅니다.
- <strong>`action.social`</strong> — 메일(`vector`)로 전달된 피싱(`variety`), 재무 직원을 노림(`target`).
- <strong>`action.hacking`</strong> — 그다음 공격자가 <strong>훔친 자격 증명</strong>을 <strong>웹 애플리케이션</strong>(웹메일)에 썼습니다. 사고에는 보통 <strong>행위가 하나 이상</strong> 있고, VERIS는 각각을 기록합니다.
- <strong>`asset`</strong> — 메일 서버(`S - Mail`)와 재무 담당자(`P - Finance`, 사회공학이 사람을 노렸기 때문). `cloud`는 메일함이 클라우드 서비스라는 것을 나타냅니다.
- <strong>`attribute.confidentiality`</strong> — 데이터가 드러났음(`Yes`): <strong>자격 증명</strong>.
- <strong>`attribute.integrity`</strong> — `Alter behavior`(사람이 조종당해 무언가를 함 — 비밀번호 입력, 계좌 정보 변경)와 `Misrepresentation`(가짜 메시지를 진짜처럼 제시).
- <strong>`discovery_method`</strong> — 내부에서 발견, 직원이 신고.

ATT&CK로 보면 같은 사고는 <strong>T1566.002</strong>(Phishing: Spearphishing Link) → <strong>T1078.004</strong>(Valid Accounts: Cloud Accounts) → <strong>T1564.008</strong>(Hide Artifacts: Email Hiding Rules) → <strong>T1534</strong>(Internal Spearphishing) 또는 외부 사기입니다. 두 체계는 서로를 보완합니다. ATT&CK는 <strong>공격자의 단계</strong>를 자세히 설명하고, VERIS는 <strong>사고 전체</strong> — 누가, 무엇을, 어떤 자산에, 어떤 성질을 — 를 세기 좋게 설명합니다.

### 실제 예제: 사고 세 개를 나란히 { #veris-three }

| | `2026-1187` BEC | `2026-1201` 랜섬웨어 | `2026-1210` 개인 클라우드로 데이터 복사 |
| --- | --- | --- | --- |
| <strong>행위자</strong> | 외부 — 조직범죄 — 금전 | 외부 — 조직범죄 — 금전 | 내부 — 일반 사용자 — 편의 |
| <strong>행위</strong> | 사회공학: 피싱(메일), 해킹: 훔친 자격 증명 사용(웹 애플리케이션) | 해킹: 취약점 공격(VPN), 악성코드: 랜섬웨어(직접 설치) | 오용: 데이터 취급 부주의, 승인되지 않은 우회 |
| <strong>자산</strong> | `S - Mail`, `P - Finance` | `S - File`, `S - Database`, `U - Desktop` | `S - File`, 개인 클라우드 저장소(Corvel 것 아님) |
| <strong>속성</strong> | 기밀성(자격 증명), 무결성(행동 변경, 허위 표시) | 가용성/효용(파일 암호화 — 사용 불가), 기밀성(암호화 전 데이터 탈취) | 기밀성: 데이터 노출 *가능성*(개인 계정 속 고객 목록) |
| <strong>발견</strong> | 내부 — 직원 신고 | 내부 — 암호화 시작 뒤 EDR 경보 | 내부 — DLP 경보 |

이 표가 분류 하나로는 못 하는 질문에 답하는 걸 보세요. 셋 중 둘은 돈을 노린 외부 범죄자였고, 악성코드가 관련된 건 하나뿐이었고, 랜섬웨어는 피싱이 아니라 <strong>취약한 VPN</strong>으로 들어왔고, 내부자 사건은 <strong>악의가 아니라 편의</strong>였습니다 — 그러니 해결책은 징계 절차보다 승인된 파일 공유 도구 쪽입니다.

## 미국 연방 사고 통보 체계 { #us-federal }

또 다른 방법은 연방 정보보안 현대화법(FISMA)에 따라 보고되는 사고를 위한 미국 정부 체계입니다. 연방 민간 기관은 <strong>연방 사고 통보 지침(Federal Incident Notification Guidelines)</strong>에 따라 CISA(사이버보안·기반시설보안청. 그 사고 대응 팀을 예전에는 US-CERT라고 불렀습니다)에 사고를 보고합니다. 중간 수준의 자세함으로, <strong>무엇이</strong> 일어났는지, <strong>어떻게</strong>(공격 벡터), 그리고 <strong>영향</strong>을 기록합니다.

<strong>영향 분류</strong>(사고마다 분류별로 값 하나):

| 기능 영향(조직이 아직 무엇을 할 수 있나?) | 정보 영향(정보에 무슨 일이 있었나?) | 복구 가능성(복구에 무엇이 필요한가?) |
| --- | --- | --- |
| No impact(영향 없음) | No impact(영향 없음) | Regular — 기존 자원으로 예측 가능 |
| No impact to services(서비스 영향 없음) | Suspected but not identified(의심되나 확인 안 됨) | Supplemented — 추가 자원으로 예측 가능 |
| Minimal impact to non-critical services(비핵심 서비스에 미미한 영향) | Privacy data breach(개인정보 유출) | Extended — 예측 불가, 추가 자원과 외부 도움 필요 |
| Minimal impact to critical services(핵심 서비스에 미미한 영향) | Proprietary information breach(독점 정보 유출) | Not recoverable — 예: 데이터 영구 손실이나 공개 노출 |
| Significant impact to non-critical services(비핵심 서비스에 큰 영향) | Destruction of non-critical systems(비핵심 시스템 파괴) | |
| Denial of non-critical services(비핵심 서비스 마비) | Critical systems data breach(핵심 시스템 데이터 유출) | |
| Significant impact to critical services(핵심 서비스에 큰 영향) | Core credential compromise(핵심 자격 증명 침해) | |
| Denial of critical services / loss of control(핵심 서비스 마비/통제 상실) | Destruction of critical system(핵심 시스템 파괴) | |

<strong>공격 벡터</strong>(사고가 어떻게 일어났나): 알 수 없음(unknown), <strong>소모(attrition)</strong>(무차별 대입 — 예: 비밀번호 추측, 서비스 거부), <strong>웹(web)</strong>(웹사이트나 웹 애플리케이션에서), <strong>이메일/피싱(email/phishing)</strong>, <strong>외부/이동식 매체(external/removable media)</strong>, <strong>사칭/스푸핑(impersonation/spoofing)</strong>, <strong>부적절한 사용(improper usage)</strong>(허가받은 사용자의 사용 정책 위반), <strong>장비 분실·도난(loss or theft of equipment)</strong>, 기타(other).

### 가중 사고 점수 { #nciss }

CISA는 <strong>국가 사이버 사고 점수 체계(National Cyber Incident Scoring System, NCISS)</strong>로 사고 세부를 우선순위로 바꿉니다. 여러 분류마다 정해진 목록에서 답을 고르고, 답마다 점수가 있고, 분류마다 <strong>가중치</strong>가 있어서, <strong>가중 산술 평균</strong>으로 <strong>0–100점</strong>을 내고, 그것을 우선순위 등급 — <strong>baseline, low, medium, high, severe, emergency</strong> — 에 대응시킵니다. 분류는 이렇습니다.

| 분류 | 묻는 것 |
| --- | --- |
| <strong>기능 영향</strong> | 위 표와 같음 |
| <strong>관찰된 활동</strong> | 공격자가 어디까지 왔나: 준비, 접촉, 네트워크에 자리 잡음, 효과를 냄 |
| <strong>관찰된 활동의 위치</strong> | 업무용 DMZ와 업무 네트워크부터, 핵심 시스템 네트워크를 거쳐, 안전 시스템까지 |
| <strong>행위자 특성</strong> | 누가 배후로 보이고 얼마나 실력이 있나 |
| <strong>정보 영향</strong> | 위 표와 같음 |
| <strong>복구 가능성</strong> | 위 표와 같음 |
| <strong>부문 간 의존성</strong> | 영향받은 시스템에 다른 부문이 기대고 있나 |
| <strong>잠재 영향</strong> | 얼마나 나빠질 수 있나 |

분류가 기업에 그대로 들어맞지는 않지만, <strong>방식</strong>은 옮겨 쓸 수 있습니다. 분류를 고르고, 여러분에게 중요한 정도로 가중치를 주고, 매번 똑같이 계산되는 숫자를 얻는 것. Corvel은 자체(가상) 가중치와 답 점수로 이렇게 바꿔 씁니다.

```text
score = 0.20 * functional_impact      # 0 none ... 100 denial of critical services
      + 0.20 * information_impact     # 0 none ... 100 destruction of critical system
      + 0.15 * recoverability         # 0 regular, 30 supplemented, 70 extended, 100 not recoverable
      + 0.15 * observed_activity      # 20 prepare, 40 engage, 70 presence, 100 effect
      + 0.15 * location               # 30 business network ... 100 safety / OT systems
      + 0.05 * actor                  # 40 insider, 60 organised crime, 90 nation-state
      + 0.05 * cross_sector           # 0 none ... 100 customers' operations depend on it
      + 0.05 * potential_impact       # 0 ... 100
bands:  >= 80 emergency | 65-79 severe | 50-64 high | 35-49 medium | 20-34 low | < 20 baseline
```

한 줄씩: 각 줄은 한 분류의 답(Corvel 척도로 0–100점)에 가중치를 곱합니다. 기능 영향(0.20, 영향 없음 0점 ~ 핵심 서비스 마비 100점), 정보 영향(0.20), 복구 가능성(0.15, regular 0 · supplemented 30 · extended 70 · 복구 불가 100), 관찰된 활동(0.15, 준비 20 · 접촉 40 · 자리 잡음 70 · 효과 100), 위치(0.15, 업무 네트워크 30 ~ 안전/OT 시스템 100), 행위자(0.05, 내부자 40 · 조직범죄 60 · 국가 90), 부문 간 의존성(0.05), 잠재 영향(0.05). 가중치의 합이 1.0이라서 결과는 0–100 사이에 머뭅니다. 마지막 줄은 점수를 우선순위 구간(80 이상 emergency, 65–79 severe, 50–64 high, 35–49 medium, 20–34 low, 20 미만 baseline)에 대응시킵니다. 세 사고를 계산하면:

| 분류(가중치) | `2026-1187` BEC | `2026-1201` 랜섬웨어 | `2026-1210` 개인 클라우드 |
| --- | --- | --- | --- |
| 기능(0.20) | 10 → 2.0 | 80 → 16.0 | 0 → 0.0 |
| 정보(0.20) | 50 → 10.0 | 70 → 14.0 | 60 → 12.0 |
| 복구 가능성(0.15) | 30 → 4.5 | 70 → 10.5 | 0 → 0.0 |
| 관찰된 활동(0.15) | 70 → 10.5 | 100 → 15.0 | 100 → 15.0 |
| 위치(0.15) | 30 → 4.5 | 30 → 4.5 | 30 → 4.5 |
| 행위자(0.05) | 60 → 3.0 | 60 → 3.0 | 40 → 2.0 |
| 부문 간(0.05) | 0 → 0.0 | 0 → 0.0 | 0 → 0.0 |
| 잠재 영향(0.05) | 40 → 2.0 | 70 → 3.5 | 30 → 1.5 |
| <strong>합계</strong> | <strong>36.5 — medium</strong> | <strong>66.5 — severe</strong> | <strong>35.0 — medium</strong> |

칸마다 "답 점수 → 답 × 가중치"입니다. 랜섬웨어는 가중치가 큰 분류 여러 개(기능 영향, 복구 가능성, 효과 달성)를 한꺼번에 건드려서 <strong>severe</strong>에 들어갑니다. BEC와 내부자 사건은 서로 다른 이유로 둘 다 <strong>medium</strong>에 들어갑니다 — 그래서 합계만큼이나 분해한 내역이 중요합니다.

**[주의]** 가중 점수는 가중치만큼만 좋습니다. 가중치마다 왜 그렇게 정했는지 적어 두고, 점수를 비교할 수 있게 척도를 적어도 1년은 고정하고, 사업이 바뀌면 다시 검토하세요(예: OT 현장이 생기면 "위치"가 훨씬 중요해집니다).

## 분류를 잘하는 요령 { #tips }

<strong>끝을 생각하며 시작하세요.</strong> 무엇을 기록할지 정하기 전에, 무엇을 알고 싶을지 정하세요. 질문마다:

1. 어떤 <strong>숫자</strong>가 답하나?
2. 그 숫자의 <strong>조치 임계값</strong>은 무엇인가 — 그리고 비정상을 알아보려면 "정상"이 어떤지 알고 있나?
3. 임계값을 넘으면 어떤 <strong>조치</strong>를 하나?

할 수 있다고 숫자를 보고하지 마세요. 추적하는 모든 지표에는 분명한 목적이 있어야 합니다.

| 답하고 싶은 질문 | 분류하고 추적할 것 | 임계값 → 조치 예 |
| --- | --- | --- |
| 어떤 공격 방법이 통하고 있나? | <strong>성공한 전달 벡터</strong>(확인된 사고의 최초 접근) | 한 벡터가 두 달 동안 확인된 사고의 40% 넘게 차지 → 그걸 막는 통제에 예산 |
| 우리가 과부하인가? | <strong>평균 대기열 길이</strong>, 교대당 분석가 1인당 사건 수 | 2주 동안 교대 시점 대기열 중앙값 50 초과 → 시끄러운 상위 규칙 튜닝 또는 인력 추가 |
| 피싱은 어떤가? | <strong>신고된</strong>, <strong>차단된</strong> 메일과 <strong>피싱 사고</strong> | 신고 메일 1,000건당 사고가 3개월 연속 증가 → 메일 필터링과 교육 재검토 |
| 체류 시간은 얼마인가? | <strong>확인까지 걸린 시간</strong>과 <strong>봉쇄까지 걸린 시간</strong> | high 사건의 봉쇄 시간 중앙값 4시간 초과 → 플레이북과 승인 절차 재검토 |
| 보안 팀이 잘하고 있나? | <strong>치명적 사고의 수와 영향</strong> | severe/emergency 사고 발생 → 교훈 회의 의무 개최 |

### 실제 예제: 종결 양식과 월간 보고서 { #closure-form }

Corvel의 IMS는 사건을 닫기 전에 이 필드들을 요구합니다. 일관되게 채울 만큼 적고, 위 질문에 답할 만큼 풍부합니다.

```text
Outcome:            True positive (incident) | True positive (no impact) | Benign true positive | False positive
Initial access:     Email/phishing | Web | Exploited vulnerability (internet-facing) | Valid account (stolen creds)
                    | Removable media | Supply chain / partner | Insider (improper usage) | Unknown
ATT&CK initial technique:  (picklist, e.g. T1566.002, T1190, T1078.004)
Actor type:         External | Internal | Partner | Unknown
Attributes affected: [ ] Confidentiality  [ ] Integrity  [ ] Availability
Detection source:   SIEM rule | EDR | IDS | User report | Third party | Threat hunt
Severity score:     (calculated from the weighted form, 0-100)
Times (auto):       created, acknowledged, contained, closed
```

한 줄씩: <strong>Outcome</strong>(결과)은 진짜 사고를 세 종류의 사고 아님과 구분합니다(영향 없는 진짜 양성 — 예: 막힌 공격, 무해한 진짜 양성 — 규칙은 맞았지만 허가된 활동, 오탐 — 규칙이 틀림). <strong>Initial access</strong>(최초 접근)는 두 체계에서 빌린 짧은 선택 목록입니다. <strong>ATT&CK</strong> 필드는 새 단어를 만들지 않고 정밀함을 더합니다. <strong>Actor type</strong>(행위자 유형)과 <strong>Attributes</strong>(영향받은 속성)는 간소화한 VERIS입니다. <strong>Detection source</strong>(탐지 출처)는 어떤 도구가 제값을 하는지 알려 줍니다. <strong>Severity score</strong>(심각도 점수)는 가중 양식에서 나옵니다. <strong>Times</strong>(시각)은 자동으로 기록되니 체류 시간 지표에 추가 수고가 들지 않습니다.

이 필드만으로 만든 11월 보고서:

| 지표 | 11월 | 정상 범위(지난 6개월) | 임계값 | 조치 발동? |
| --- | --- | --- | --- | --- |
| 확인된 사고 | 11 | 6–12 | — | — |
| 최초 접근: 취약점 공격 | 11건 중 5건(45%) | 10–25% | 두 달 연속 40% 초과 | <strong>주시</strong>(첫 달 초과) |
| 최초 접근: 이메일/피싱 | 11건 중 3건 | 30–50% | — | — |
| 신고 1,000건당 피싱 사고 | 4.1 | 3–6 | 3개월 연속 증가 | 아니요 |
| 확인까지 시간 중앙값(high) | 12분 | 8–15분 | 30분 초과 | 아니요 |
| 봉쇄까지 시간 중앙값(high) | 5.5시간 | 2–4시간 | 4시간 초과 | <strong>예 → 악성코드 플레이북의 승인 단계 재검토</strong> |
| severe/emergency 사고 | 1(랜섬웨어) | 0–1 | 1건이라도 | <strong>예 → 교훈 회의 일정 잡음</strong> |
| 탐지 출처: 사용자 신고 | 11건 중 4건 | 2–4 | — | — |

보고서가 숫자만 보여 주지 않습니다. 줄마다 정상이 무엇이고, 선이 어디이고, 넘으면 무슨 일이 일어나는지 말합니다.

### 분류를 일관되게 유지하기 { #consistency }

자세한 체계도 분석가마다 다르게 채우면 실패합니다. 도움이 되는 습관:

- <strong>값마다 정의가 붙은 짧은 선택 목록</strong>("유효한 계정: 공격자가 다른 곳에서 얻은 진짜 자격 증명으로 로그인함").
- 종결 시 <strong>필수 필드</strong>, 하지만 가능한 한 적게. 더 쓰고 싶은 사람을 위한 선택 세부.
- <strong>"알 수 없음"은 허용, "기타"는 감시.</strong> "기타"가 상위 분류가 되면 선택 목록에 뭔가 빠진 것입니다.
- <strong>평가자 간 일치 점검:</strong> 분기마다 분석가 두 명이 같은 닫힌 사건 20건을 따로 분류해 봅니다. 필드 일치가 약 80%보다 낮으면 정의를 다듬으세요.
- 심각도 높은 사건은 사건 품질 검토의 일부로 <strong>종결 시 검토</strong>.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    분류는 여전히 SOC 지표의 원천이고, 자세함과 쓰기 편함 사이의 맞바꿈이 여전히 어떤 체계가 통할지 정합니다. VERIS는 여전히 유지되고 있고 여전히 Verizon 침해 보고서의 바탕이며, 미국 연방 통보 지침은 여전히 같은 공격 벡터와 영향 분류를 쓰고 CISA는 여전히 점수 체계로 사고를 평가합니다. "끝을 생각하며 시작하라 — 질문, 숫자, 임계값, 조치"는 여전히 무엇을 추적할지 고르는 올바른 방법입니다.

!!! info "[변경됨] 바뀐 점"
    - **VERIS는 2026년 침해 보고서에서도 살아 있습니다.** Verizon의 2026년 DBIR은 3만 1천 건이 넘는 사고(그중 2만 2천 건 이상이 확인된 침해)를 VERIS로 정규화해 분석했습니다(스키마와 문서는 VERIS 프로젝트의 GitHub와 웹사이트). 최초 접근 벡터 1위는 취약점 공격(31%)으로 피싱(16%)과 자격 증명 남용(13%)을 앞섰고, 침해의 48%에 제3자가 관련됐습니다 — 바로 분류가 답하려고 있는 "어떤 방법이 통하고 있나" 질문입니다.
    - **US-CERT는 이제 그냥 CISA입니다.** 연방 통보 지침(2017년 4월부터 시행)은 CISA가 발행합니다. 기관은 여전히 식별 후 1시간 안에 보고하고, CISA는 점수 체계로 계산한 위험 등급을 돌려줍니다.
    - **의무 신고가 늘고 있고, 각자의 분류가 있습니다.** 미국에서는 핵심 기반 시설을 위한 CIRCIA 규칙(해당 사고 72시간, 몸값 지불 24시간)이 2025년 10월 기한을 넘겼고, CISA가 2026년 10월 1일 최종 규칙을 백악관 검토로 보냈지만 이 페이지를 쓰는 시점에는 아직 공포되지 않았습니다. 상장사는 사고가 중대하다고 판단한 뒤 4영업일 안에 SEC에 Form 8-K로 보고합니다(2023년부터). EU의 NIS2 지침은 중대한 사고에 대해 24시간 안 조기 경고와 72시간 안 통보를 요구합니다. 호주에서는 사이버보안법 2024(Cyber Security Act 2024)에 따라 2025년 5월 30일부터 랜섬웨어·사이버 갈취 지불을 72시간 안에 신고해야 하고(매출 기준을 넘는 기업과 핵심 기반 시설 주체), 기존의 핵심 기반 시설 사고 신고도 그대로 있습니다. 이런 제도에 필요한 필드는 기한이 지난 뒤가 아니라 분류 시점에 기록하세요.
    - **ASD는 사고를 C1부터 C6까지 매깁니다.** 호주 ASD의 ACSC는 대응한 사고마다 C1(가장 심각)부터 C6까지 등급을 매기는데, <strong>효과</strong>(성공하지 못한 낮은 수준의 활동부터 필수 시스템 마비까지)와 영향받은 조직의 <strong>중요도</strong>(일반 시민부터 연방 정부, 규제 대상 핵심 기반 시설, 국가적으로 중요한 시스템까지)를 합쳐서 정합니다. 2025–26년에 1,500건 넘는 사고에 대응했습니다. 여러분 자체의 두 축 매트릭스를 만들 때 좋은 본보기입니다.
    - <strong>NIST SP 800-61r3(2025년 4월)</strong>가 원래의 국가 점수 방식을 설명했던 2012년 지침을 대체했습니다. 사고 대응을 CSF 2.0에 묶고, 분류 체계는 각 조직에 맡깁니다.
    - **ATT&CK ID는 관리가 필요합니다.** 종결 양식에 ATT&CK 기법을 기록한다면, 버전 19(2026년 4월)가 Defense Evasion을 Stealth와 Defense Impairment로 나누고 일부 ID를 교체했습니다(예: T1562 Impair Defenses가 T1685와 관련 기법으로 바뀜). 연도끼리 비교하기 전에 옛 값을 매핑하세요.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **필드 40개짜리 종결 양식을 만들지 마세요.** 분석가는 서두르거나 짐작할 것이고, 데이터는 정직하게 채운 짧은 양식보다 나빠집니다.
    - **매핑 없이 연중에 분류를 바꾸지 마세요.** 추세선이 소리 없이 끊깁니다. 옛 값에서 새 값으로 가는 매핑 표를 두세요.
    - **내부 분류를 법적 정의와 혼동하지 마세요.** 규정 속 "사고"(와 그 시계)는 여러분 IMS보다 더 일찍 또는 늦게 시작될 수 있습니다. 신고 시계가 언제 시작되는지 정할 때 법무·준법 부서를 참여시키세요.
    - **가중 점수를 객관적 진실로 다루지 마세요.** 점수에는 선택이 담겨 있습니다. 그 선택을 문서로 남기고, 분석가가 이유를 적고 덮어쓸 수 있게 하세요.
    - **사고만 세지 마세요.** 분류된 무해한 진짜 양성과 오탐은 어떤 규칙을 튜닝할지 알려 줍니다. 이 과정의 운영 개선 파트가 바로 그 숫자 위에 세워집니다.

## 확인 문제 { #quiz }

### 문제 1

이 사고를 VERIS의 4A로 분류해 보세요. 계약자의 노트북을 차 안에서 도둑맞았고, 디스크는 전체 암호화돼 있으며 데이터에 접근한 흔적은 없습니다.

??? success "정답과 해설"
    <strong>행위자:</strong> 외부(도둑, 신원 미상, 아마도 금전 동기). <strong>행위:</strong> 물리 — 도난(벡터: 차량에서). <strong>자산:</strong> `U - Laptop`, 조직 소유·관리(또는 계약자 회사 소유 — 소유를 기록). <strong>속성:</strong> <strong>기밀성/소유</strong> — *소유*를 잃었지만(조직이 더 이상 장비를 통제하지 못함), 디스크가 암호화돼 있었으니 데이터 노출은 "No"나 "Unknown". <strong>가용성/효용</strong> — 계약자가 장비를 쓸 수 없음. VERIS가 기밀성을 *소유*와 짝지은 이유가 바로 이것입니다. 아무도 읽지 않았어도 통제를 잃을 수 있습니다. 미국 연방 체계에서는 공격 벡터가 <strong>장비 분실·도난</strong>, 정보 영향은 아마 <strong>영향 없음</strong>이나 <strong>의심되나 확인 안 됨</strong>입니다.

### 문제 2

SOC가 이메일 보안 제품을 갱신할 가치가 있는지 알고 싶어 합니다. "끝을 생각하며 시작하기"로 질문, 숫자, 임계값, 조치를 정하고, 필요한 분류 필드를 말해 보세요.

??? success "정답과 해설"
    <strong>질문:</strong> 이 제품이 비용을 정당화할 만큼 피싱을 잘 막고 있나? <strong>숫자:</strong> 제품이 막은 메일, 제품이 <strong>놓쳐서</strong> 사용자가 신고한 피싱 메일, 월별·신고 1,000건당 <strong>피싱 사고</strong>(사용자가 클릭해서 뭔가 일어난 사건), 배달부터 삭제까지 걸린 시간. <strong>임계값:</strong> 예를 들어 놓친 피싱이 3개월 동안 메일함 1,000개당 X건 초과, 또는 피싱이 확인된 사고의 정해진 비율 넘게 최초 접근 벡터로 남는 경우. <strong>조치:</strong> 임계값 아래 → 갱신, 위 → 대안을 평가하거나 통제(링크 재작성, 첨부 파일 샌드박스)를 더하고 다시 측정. <strong>종결 시 필요한 필드:</strong> 결과, 최초 접근(이메일/피싱), 탐지 출처(사용자 신고 대 제품 대 다른 도구), 메일이 배달됐는지 막혔는지, 시각(배달, 신고, 삭제). 모든 사건에 "최초 접근"과 "탐지 출처"가 없으면 이 질문에 답할 수 없습니다.

### 문제 3

여러분 팀은 SIEM에 들어 있는 분류("Malware", "Phishing", "Suspicious activity", "Other")만 씁니다. 이제 "Other"가 닫힌 사건의 38%입니다. 이것이 무엇을 말해 주고, 무엇을 바꾸겠습니까?

??? success "정답과 해설"
    선택 목록이 실제 일과 맞지 않는다는 뜻입니다. 사건의 큰 부분을 설명할 수 없으니 이 분류로 만든 지표는 믿을 수 없고, "Other" 속에 숨은 추세는 보이지 않습니다. 단계: (1) "Other" 사건 50건을 표본으로 뽑아 묶어 보세요 — 계정 침해, 정책 위반, 취약점 공격, 무해한 활동 같은 반복되는 유형이 나올 겁니다. (2) 답해야 할 질문 — 결과, 최초 접근 벡터, 행위자 유형, 영향받은 속성, 탐지 출처 — 중심으로 짧은 체계를 다시 짜고, 값 목록은 VERIS와 연방 지침에서 빌립니다. (3) 값마다 정의를 달고 "알 수 없음"을 "기타"와 분리합니다. (4) 추세를 비교할 수 있게 옛 분류를 새 분류에 매핑합니다. (5) 한 분기 뒤 평가자 간 일치 점검을 하고 "기타"가 작게 유지되는지 지켜봅니다.

## 관련 레퍼런스 { #related }

- [사고 관리 시스템과 플레이북 — 섹션 개요](index.md)
- [사고 관리 시스템과 플레이북](ims-playbooks.md) — 앞 페이지: 분류가 기록되는 곳
- [SOC를 굴리는 것들](../soc-foundations/soc-info-docs-metrics.md) — 목표·질문·지표와 MTTD/MTTR 계산
- [사건을 잘 닫기](../quality-review/documentation-classification.md) — 종결 시 분류와 정직한 귀속
- [SOC 자동화, 지표, 문제](../soc-life/automation-metrics-issues.md) — 도움이 되는 지표와 역효과를 내는 지표
- [침입에 대응하기](../intrusion-response/dwell-type-motivation.md) — 체류 시간, 침입 유형, 공격자 동기
- [사이버 킬 체인, 심층 방어, NIST IR](../mental-models/kill-chain-did-nist-ir.md) — 사고 대응 모델
