---
title: "MISP — 이벤트, 속성, 태그·택소노미·갤럭시, 상관 분석, 공유, 그리고 분석가 업무 흐름과 자동화 흐름"
tags:
  - training
  - blue-team
  - soc
  - threat-intel
  - cti
  - misp
---

# MISP — 이벤트, 속성, 태그·택소노미·갤럭시, 상관 분석, 공유, 그리고 분석가 업무 흐름과 자동화 흐름 { #misp }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지는 어떤 위협 인텔리전스 플랫폼이든 해야 할 일을 설명했습니다. 이 페이지는 그 일을 실제로 하는 도구 하나를 보여 줍니다. CERT, ISAC, 기업 사이 공유의 사실상 표준이 된 무료 오픈소스 TIP, **MISP**입니다. 먼저 **왜 MISP인가** — 대량 지표 저장, 웹 화면과 REST API, 분류와 공유, 유연한 데이터 모델, 쉬운 가져오기·내보내기, TheHive 연동 — 와 각 기능이 SOC에 무슨 뜻인지 봅니다. 그다음 꼭 알아야 할 **용어**: **이벤트(Event)**, **속성(Attribute)**(카테고리, 유형, 설명, IDS 표시), **객체(Object)**, **등장 기록(Sighting)**, **태그(Tag)**, **택소노미(Taxonomy)**, <strong>갤럭시(Galaxy)</strong>를, 진짜처럼 만든 이벤트 JSON으로 필드별로 풀어 봅니다. 이어서 두 가지 **업무 흐름** — 분석가가 이벤트를 만들고 게시하는 흐름, 그리고 구독한 피드가 흘러 들어오는 동안 SIEM·SOAR·사건 관리 시스템이 API를 쓰는 흐름 — 과 두 가지 그림을 봅니다. **상관 분석**(공유된 해시 하나로 묶인 피싱 이벤트 두 개, 그래서 한 번 한 귀속 판단이 두 번 쓰임)과 조직 간 **공유**(배포 수준, 그리고 TLP 태그가 왜 접근 통제가 아닌지)입니다. 그다음 실제 예제로 가상의 협력 기관 보고서에서 **이벤트를 만들고**, 태그를 붙이고, <strong>자유 텍스트 가져오기(Free-text Import)</strong>로 속성을 넣고(무력화된 입력, 자동 유형 판별, 카테고리 바로잡기), 외부 OSINT 피드와의 **상관 분석** 화면과 **이벤트 목록**을 보고, **restSearch**와 PyMISP로 조회하고, **등장 기록**을 남기고, **Suricata** 규칙을 내보내 한 줄씩 풀어 봅니다. 짧은 요약으로 TIP와 사고 관리 시스템을 하나로 묶습니다. 2026년 관점에서는 MISP 2.5와 3.0 미리보기, 분석가 데이터, 워크플로, STIX 2.1 변환, TLP:CLEAR와 ATT&CK 갤럭시, 피해야 할 함정을 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사(Corvel), 협력 기관, 캠페인과 악성코드 이름, 호스트 이름, 사용자 이름, 도메인(모두 `.example`, 로그와 기계용 필드 밖의 지표는 무력화해서 표기), IP 주소(문서용과 사설 대역), 해시(줄였거나 분명히 가짜인 값), 이벤트 번호, API 키, 시각, 건수는 설명용 가상 값입니다. MISP의 메뉴와 필드 이름은 일반적으로 보이는 대로 설명했고, 정확한 표기는 버전마다 조금씩 다릅니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. **MISP**는 지표와 위협 정보를 **저장하고 공유**하려고 만든 무료 오픈소스 위협 인텔리전스 플랫폼입니다. 대량 저장, 웹 화면, 완전한 **REST API**(그리고 **PyMISP** Python 라이브러리), 분류, 공유, 유연한 데이터 모델, 쉬운 가져오기·내보내기, **TheHive** 연동을 제공합니다.
2. **이벤트**는 맥락으로 이어진 정보를 담는 그릇입니다 — 보고서 하나, 악성코드 분석 하나, 사고 하나. MISP의 모든 것은 이벤트에 매달려 있습니다.
3. **속성**은 이벤트 안의 데이터 한 조각입니다 — 해시, 파일 이름, URL, 도메인, IP, 보고서 링크, 메모, 파일. 각각 **카테고리**(어떤 역할인가), **유형**(md5, sha256, domain, link, text…), **설명(comment)**, 그리고 탐지에 써도 안전한지 알려 주는 **IDS 표시**를 가집니다.
4. **분류**: **태그**는 이벤트와 속성에 맥락을 더하고, **택소노미**는 미리 만든 태그 묶음(TLP, PAP, 킬 체인, 확신도)이고, **갤럭시**는 **클러스터(Cluster)** — 위협 행위자, 악성코드, 도구, ATT&CK 기법 — 를 붙이고, **등장 기록**은 속성이 얼마나 자주 보였는지, 또는 오탐으로 표시됐는지를 셉니다.
5. 분석가 흐름: **이벤트 만들기 → 속성 넣기 → 태그와 분류(갤럭시) → 검토하고 게시**. 자동화 흐름: SIEM, SOAR, 사건 관리 시스템이 API로 속성을 **조회하고 밀어 넣고**, **구독한 피드**가 외부 이벤트를 내려받고, 실시간 트래픽에서 하나라도 걸리면 경보가 됩니다.
6. **상관 분석**이 MISP의 핵심 무기입니다. 같은 값이 두 이벤트에 나타나면 MISP가 잇습니다 — 그래서 한쪽에서 한 작업(귀속, 분류)을 다른 쪽에 다시 쓰고, 새 인프라를 알려진 행위자에 묶을 수 있습니다.
7. **공유**: 조직마다 자기 MISP를 돌리고, 고른 이벤트를 다른 곳과 동기화합니다. 데이터를 누가 받을지는 **배포(Distribution)** 설정이 정하고, **TLP 태그**는 사람들에게 어떻게 다룰지만 알려 줍니다.
8. **TIP**(지표와 인텔리전스)와 **사고 관리 시스템**(사건)을 함께 쓰면, SOC가 시간에 걸쳐 사고들을 잇고 무엇이 우리를 위협하는지 — 그리고 방어 예산을 어디에 쓸지 — 볼 수 있습니다.

## SOC에서 왜 중요한가 { #why }

조직에 따로 위협 인텔리전스 팀이 있더라도, 여러분은 언젠가 거의 틀림없이 TIP에 지표를 넣게 되고, 매주 TIP에 질의하게 됩니다. 그때 가장 만날 가능성이 높은 게 MISP입니다. 국가 CERT, ISAC, 많은 기업이 MISP를 돌리고, 세상에서 공유되는 지표 데이터의 상당 부분이 MISP 인스턴스 사이를 오갑니다. 용어를 알면 협력 기관의 이벤트를 제대로 읽을 수 있고("이 속성 막아도 안전한가?"), 우리 발견을 남들이 쓸 수 있는 형태로 넣을 수 있고, SIEM과 사건 관리 시스템에 연결해서 매칭이 맨 값이 아니라 맥락과 함께 오게 만들 수 있습니다.

두 번째 이유도 있습니다. MISP는 좋은 TIP 설계가 어떤 모습인지 또렷하게 보여 줍니다. MISP의 데이터 모델은 **값**(속성), **그 역할**(카테고리), **그 맥락**(설명, 태그, 갤럭시), **탐지에 써도 안전한지**(IDS 표시), **누가 받아도 되는지**(배포), **아직 보이는지**(등장 기록)를 따로 나누게 만듭니다. 이렇게 생각하는 습관이 들면 다른 모든 TIP와 피드를 훨씬 날카롭게 평가하게 됩니다.

## 왜 MISP인가: 중요한 기능들 { #features }

MISP가 스스로 내세우는 기능 목록은 깁니다. 주요 기능이 실무에서 무슨 뜻인지 정리하면 이렇습니다.

| 기능 | 하는 일 | SOC에 중요한 이유 |
| --- | --- | --- |
| **지표 데이터베이스** | 악성코드 샘플, 사고, 공격자, 인텔리전스에 대한 기술·비기술 정보를 대량으로 저장 | "우리나, 우리와 공유하는 누군가가 이걸 본 적 있나?"를 한곳에서 물을 수 있음 |
| **자동 상관 분석** | 이벤트 사이의 같은 속성을 잇고, **CIDR 대역**과 <strong>퍼지 해시(Fuzzy Hash)</strong>(예: ssdeep — "비슷한" 파일)도 맞춰 봄. 속성별로 상관 분석을 끌 수 있음 | 따로 떨어진 사건들에서 캠페인이 드러나고, 비슷한 악성코드 빌드가 이어짐 |
| **유연한 데이터 모델(객체)** | 관련 속성을 템플릿 **객체**로 묶고(이름·크기·해시가 든 "file" 객체, 발신자·제목·첨부가 든 "email" 객체) 객체끼리 연결 | 평평한 목록이 아니라 악성코드 설정과 복잡한 구조도 저장 |
| **내장 공유** | 여러 배포 모델, 공유 그룹, 속성 단위 배포로 MISP 인스턴스 사이에 이벤트를 동기화 | ISAC, CERT, 협력 기관과 자동으로 교환 |
| **웹 화면** | 이벤트를 만들고 고치고 함께 작업, 상관 관계 그래프, 필터와 <strong>경고 목록(Warninglist)</strong> | API 없이도 분석가가 일할 수 있고, 경고 목록이 거의 확실히 정상인 값을 표시해 줌 |
| **가져오기** | 대량·일괄 가져오기, **자유 텍스트 가져오기**(보고서를 붙여 넣으면 MISP가 유형을 판별), OpenIOC, CSV, STIX, MISP JSON | 20쪽짜리 보고서를 구조화된 속성으로 바꾸는 데 몇 분 |
| **내보내기** | IDS 규칙(Suricata, Snort, Zeek), CSV, 일반 텍스트, STIX 1/2, MISP JSON 등 | 센서와 SIEM에 바로 공급 |
| **제안(Proposal)** | 남이 소유한 이벤트의 속성에 변경을 제안 | 남의 데이터를 직접 고치지 않고 동료 교정 |
| **피드** | MISP 형식 피드와 다른 OSINT·제3자 피드를 가져옴. 몇 개는 기본으로 들어 있음 | TIP를 채우고 외부 데이터와 상관 분석 |
| **게시 위임** | 다른 조직에 대신 게시해 달라고 맡김(가명처럼) | 우리 이름을 밝히지 않고 민감한 발견을 공유 |
| **API와 PyMISP** | 완전한 REST API, 이벤트·속성을 가져오고 넣고 고치고, 샘플을 다루고, 검색하는 PyMISP Python 라이브러리 | SIEM, SOAR, 스크립트가 필요한 모든 걸 자동화 |
| **택소노미** | 로컬 또는 공유 분류 체계. 표준 체계가 다수 내장(TLP, PAP, ENISA, Europol, CSIRT 사건 분류, 확신도 척도) | 모두가 걸러 볼 수 있는 일관된 라벨 |
| **갤럭시** | 위협 행위자, 악성코드 계열, RAT, 랜섬웨어, 도구, **MITRE ATT&CK** 어휘를 클러스터로 붙임 | 이벤트를 공통 용어로 된 "무엇"과 "누구"에 연결 |
| **확장 모듈** | 속성을 보강하는 Python 모듈(패시브 DNS, WHOIS, 샌드박스, 평판 서비스)이나 새 형식 가져오기·내보내기 | 필요하면 자체 모듈로 그 자리에서 보강 |
| **등장 기록** | 속성이 보였다고 기록. **오탐** 등장 기록과 **만료** 등장 기록도 있음 | 지표가 살아 있는지, 시끄러운지, 폐기됐는지 받는 쪽에 알려 줌 |
| **서명·암호화된 알림** | PGP 및/또는 S/MIME으로 보호한 이메일 알림 | 새 공유 이벤트 알림이 전송 중에 새지 않음 |
| **TheHive 연동** | TheHive가 MISP 이벤트를 경보로 가져오고, 사건을 MISP 이벤트로 내보냄 | 사건 관리 시스템과 TIP가 서로를 채움 |

비유하자면, 앞 페이지의 TIP가 도서관이었다면 MISP는 **도서관 상호 대출망**까지 운영하는 도서관입니다. 회원 도서관마다 자기 장서를 갖되, 고른 책을 자동으로 주고받고, 책마다 누가 빌려도 되는지 도장을 찍어 둡니다.

## MISP 용어 { #terminology }

### 이벤트 { #events }

**이벤트**는 MISP의 모든 것이 모이는 중심 객체입니다. 읽은 보고서, 분석한 악성코드 샘플, 추적하고 싶은 사고마다 이벤트를 하나씩 만듭니다. 이벤트마다 고유한 숫자 **ID**(우리 인스턴스 안에서만 쓰는 번호)와 **UUID**(전 세계에서 유일해서 공유돼도 정체성이 유지됨)가 있습니다. 이벤트에 담기는 것:

- **날짜(Date)** — 우리가 입력한 날이 아니라 *활동이나 보고서*의 날짜.
- **정보(Info)** — 한 줄 제목. 관례상 원본 보고서의 제목을 씁니다.
- **위협 수준(Threat level)** — High, Medium, Low, Undefined.
- **분석 상태(Analysis)** — Initial, Ongoing, Completed.
- **배포(Distribution)** — 누가 이 이벤트를 받을 수 있는지(공유 부분에서 설명).
- **조직 / 생성 조직(Org / creator org)** — 누가 소유하고 누가 처음 만들었는지.
- **게시됨(Published)** — 동기화와 알림을 위해 내보냈는지.

### 속성 { #attributes }

**속성**은 이벤트에서 추적하는 데이터 하나하나입니다. 흔한 지표 같은 값(해시, 파일 이름, URL, 도메인, IP)뿐 아니라 외부 글 링크, 설명 텍스트, 첨부 파일 자체도 속성이 될 수 있습니다. 속성마다 이런 것이 있습니다.

- **유형(type)** — 데이터 형식: `md5`, `sha1`, `sha256`, `filename`, `domain`, `hostname`, `ip-src`, `ip-dst`, `url`, `user-agent`, `email-src`, `email-subject`, `mime-type`, `link`, `text` 외에도 아주 많습니다(`filename|sha256` 같은 복합 유형은 값 두 개를 한 번에 담습니다).
- **카테고리(category)** — 값이 맡은 역할: `Payload delivery`(페이로드 전달), `Payload installation`(페이로드 설치), `Network activity`(네트워크 활동), `Artifacts dropped`(떨어뜨린 흔적), `Persistence mechanism`(지속성 메커니즘), `External analysis`(외부 분석), `Attribution`(귀속) 등.
- **설명(comment)** — 맥락을 담은 짧은 자유 텍스트("매크로 실행 뒤 쓰이는 C2").
- **IDS 표시(`to_ids`)** — "이 값은 자동 탐지에 써도 된다". 악성코드 해시: 예. 그 악성코드를 다룬 뉴스 기사 링크: 아니오.
- 자기만의 **배포** 설정 — 이벤트보다 좁게 둘 수 있습니다.

**여러 이벤트에 걸쳐 같은 속성이 있으면 상관 분석으로 강조됩니다** — MISP 가치의 대부분이 이 기능에서 나옵니다.

**객체**는 함께 속하는 속성들을 템플릿으로 묶습니다. `file` 객체(파일 이름, 크기, md5, sha256), `domain-ip` 객체, `email` 객체, `url` 객체 같은 것들이죠. 객체가 있어야 "*이* 파일 이름의 해시가 *이것*"이라고 말할 수 있습니다. 그렇지 않으면 서로 상관없는 값들로 남습니다.

### 분류: 등장 기록, 태그, 택소노미, 갤럭시 { #classification }

- **등장 기록** — 속성이 얼마나 자주 보였는지 세고, **오탐**이나 **만료**로 표시하는 방법입니다. 지난주 열 개 조직이 "봤다"고 기록했다면, 원래 이벤트보다 그게 훨씬 많은 걸 알려 줍니다.
- **태그** — 이벤트(와 속성)에 맥락을 더하는 라벨: `tlp:amber`, `PAP:GREEN`, `malware:lanternloader`, 또는 아무 로컬 태그.
- **택소노미** — 뜻이 정해진 미리 만든 태그 묶음. 모두가 같은 말을 쓰게 해 줍니다. `tlp`, `PAP`, `kill-chain`, `admiralty-scale`(출처 신뢰도와 정보 신빙성), `estimative-language`(가능성과 확신도), 업종별 사건 분류 등.
- **갤럭시** — 항목(**클러스터**)을 이벤트에 붙일 수 있는 더 큰 지식 창고: 위협 행위자, 악성코드 계열, 도구, 랜섬웨어, **MITRE ATT&CK** 기법. 클러스터는 자기 설명, 동의어(같은 행위자를 다른 업체가 부르는 이름), 참고 자료를 갖고 있습니다.

비유: **이벤트**는 사건 서류철, **속성**은 그 안의 증거물, **객체**는 함께 속한 증거물을 담은 증거 봉투, **태그**는 서류철에 붙인 색깔 스티커, **택소노미**는 공식 스티커 세트, **갤럭시**는 백과사전 항목을 가리키는 상호 참조("참고: 피싱 링크, T1566.002"), **등장 기록**은 그 뒤로 각 증거물을 누가 봤는지 적은 방문자 기록부입니다.

### 이벤트의 속 모습 { #event-json }

가상 이벤트를 MISP JSON 형식으로 내보낸 것을 줄여 보면 이렇습니다.

```json
{
  "Event": {
    "id": "412",
    "uuid": "5f0c1d2e-0a41-4f3b-9c6e-0b7f2e3a9d41",
    "date": "2026-11-18",
    "info": "LanternLoader invoice campaign targets logistics firms",
    "threat_level_id": "2",
    "analysis": "2",
    "distribution": "1",
    "published": true,
    "Orgc": { "name": "Northgate-Freight-CERT" },
    "Tag": [
      { "name": "tlp:green" },
      { "name": "misp-galaxy:mitre-attack-pattern=\"Spearphishing Link - T1566.002\"" }
    ],
    "Attribute": [
      { "type": "url", "category": "Payload delivery",
        "value": "http://docs-invoice-portal.example/inv/88231.docm",
        "to_ids": true, "comment": "Link in invoice-themed email" },
      { "type": "sha256", "category": "Payload installation",
        "value": "5b90d1e4…a3c8", "to_ids": true, "comment": "synchelper.exe second stage" },
      { "type": "domain", "category": "Network activity",
        "value": "cdn-sync-updates.example", "to_ids": true, "comment": "HTTPS C2, 30-minute beacon" },
      { "type": "link", "category": "External analysis",
        "value": "https://blog.northgate-freight.example/lanternloader-analysis",
        "to_ids": false, "comment": "Source report" }
    ]
  }
}
```

필드별로 봅시다. `id` 412는 로컬 번호, `uuid`는 전역 정체성입니다. `date`는 캠페인 날짜, `info`는 보고서 제목입니다. `threat_level_id` 2는 **Medium**(1 High, 2 Medium, 3 Low, 4 Undefined), `analysis` 2는 **Completed**(0 Initial, 1 Ongoing), `distribution` 1은 **This community only**(공유 부분에서 설명)입니다. `published: true`는 내보냈다는 뜻이고, `Orgc`는 **생성** 조직입니다. `Tag` 아래를 보면 이벤트에 TLP:GREEN이 붙어 있고, 스피어피싱 링크에 해당하는 ATT&CK 기법 클러스터에 연결돼 있습니다. 각 `Attribute`에서 유형/카테고리 짝이 서로 다른 일을 하는 게 보입니다. URL은 `Payload delivery`, 해시는 `Payload installation`, 도메인은 `Network activity`, 보고서 링크는 `External analysis`이고 `to_ids: false`입니다 — 협력 기관 블로그에 센서가 경보를 울리길 바랄 일은 절대 없으니까요. JSON 안의 값은 **진짜 값**(무력화하지 않은 값)이라는 점에 주목하세요. 이건 기계용 형식입니다. MISP는 내보내거나 보여 줄 때 여러분이 고른 곳에서만 무력화합니다.

## MISP 업무 흐름 { #workflow }

분석가가 MISP를 쓰는 주된 방법은 두 가지입니다.

**직접(분석가 사용):**

1. 새 이벤트를 만듭니다.
2. 모든 지표, 링크, 파일, 메모를 속성으로 넣습니다.
3. 태그와 다른 분류(갤럭시)를 붙입니다.
4. 이벤트를 검토하고, 원하면 다른 조직에 게시합니다.

**다른 SOC 도구를 통해 간접적으로(자동 사용):**

- **SIEM, SOAR, 사건 관리 시스템**이 API로 속성을 조회하거나 이벤트에 새 속성을 밀어 넣습니다. 예를 들어 분석가가 TheHive에서 사건을 닫으면, TheHive가 MISP 이벤트를 만들고 사건의 관찰 대상으로 속성을 채울 수 있습니다.
- **구독한 피드**가 외부 이벤트와 속성을 자동으로 내려받습니다.
- 그 값 중 하나라도 **실시간 트래픽**에 보이면 경보가 됩니다 — SIEM은 `to_ids` 표시가 된 속성과 맞춰 봅니다.

```text
    Analyst ──create/tag/publish──►  ┌────────────┐  ◄──sync──►  Partner / ISAC MISP
    Feeds ──────scheduled fetch────► │    MISP    │
    TheHive ◄──alerts / ──export───► │  (events,  │ ──IDS export──► Suricata / Zeek
    SOAR ───────lookup / sighting──► │ attributes)│ ──restSearch──► SIEM lookup lists
                                     └────────────┘
```

## 그림으로 보는 상관 분석 { #correlation-illustrated }

몇 주 간격으로 입력한 피싱 이벤트 두 개(가상):

```text
Event 1  (2026-10-21)                          Event 2  (2026-11-18)
 Attributes:                                    Attributes:
  ip-src    192.0.2.61                           ip-src    198.51.100.23
  domain    shipments-notify[.]example           domain    docs-invoice-portal[.]example
  filename  shipment_received.xls                filename  invoice_88231.docm
  sha256    9e4c…71ad   <────── same value ─────► sha256    9e4c…71ad
 Classifications:                               Classifications:
  Tags:     kill-chain:Delivery, trojan          Tags:     kill-chain:Delivery
  Galaxy:   threat actor "Copper Lantern"
```

두 이벤트는 발신 IP도, 도메인도, 파일 이름도 다릅니다 — 서로 관련 있어 보이는 게 없습니다. 그런데 속성 하나, **파일 해시**가 똑같습니다. 이벤트 2의 속성을 넣는 순간 MISP는 그 해시가 이벤트 1에 이미 있다고 강조해 줍니다. 덕분에 분석가는 두 이벤트를 묶고, 파일 이름과 출처가 달라도 **같은 행위자의 같은 캠페인일 가능성이 높다**고 결론 내릴 수 있습니다.

보상은 이렇습니다. 이벤트 1은 이미 "Copper Lantern"으로 귀속된 트로이목마 전달로 분류돼 있었습니다. 이벤트 2를 넣는 분석가는 그 작업을 반복할 필요가 없고 — 새로 관찰한 인프라(`docs-invoice-portal[.]example`, `198.51.100.23`)를 곧바로 같은 그룹에 **귀속**해서 차단과 헌팅에 더할 수 있습니다.

**[주의] 상관 분석은 단서이지 증거가 아닙니다.** *무엇이* 맞았는지 확인하세요. 악성 문서의 해시라면 강한 증거입니다. 하지만 서로 상관없는 이벤트 여럿에 들어 있는 공유 값 — 공개 DNS 리졸버, 클라우드 업체 IP, 악성코드가 우연히 함께 묶어 온 정상 설치 파일의 해시, `invoice.pdf` 같은 흔한 파일 이름 — 은 아닙니다. MISP의 **경고 목록**(상위 도메인, 공개 리졸버, 클라우드 대역 같은 알려진 정상 값 목록)이 이런 걸 표시해 주고, 잡음만 만드는 속성은 상관 분석을 끌 수 있습니다.

## 그림으로 보는 공유 { #sharing-illustrated }

MISP는 공유를 위해 설계됐고, 위협 인텔리전스는 친구와 함께할 때 더 좋습니다. 조직마다 자기 MISP 인스턴스를 돌리고, 어떤 이벤트를 공유할지 정하고, 자기 인스턴스를 다른 곳과 연결합니다. 그러면 동기화가 양방향으로 돌 수 있습니다.

```text
  ┌──────────────┐        shared events         ┌──────────────┐
  │  Org-1 MISP  │  ◄──────── push / pull ────►  │  Org-2 MISP  │
  │  local-only  │                               │  local-only  │
  │  events stay │                               │  events stay │
  └──────────────┘                               └──────────────┘
```

이벤트나 속성을 누가 받을지는 **배포** 수준이 정합니다.

| 수준 | 이름 | 받는 곳 |
| --- | --- | --- |
| 0 | Your organisation only | 아무도 받지 않음. 우리 조직 밖으로 나가지 않음 |
| 1 | This community only | 우리 MISP 인스턴스에 있는 조직들 |
| 2 | Connected communities | 우리 인스턴스의 조직들, 그리고 우리 인스턴스와 직접 연결된 인스턴스의 조직들 |
| 3 | All communities | 연결된 인스턴스 네트워크 전체로 퍼짐 |
| 4 | Sharing group | 이름을 붙여 정의한 조직·인스턴스 목록 |
| 5 | Inherit event | (속성 전용) 이벤트와 같게 |

중요한 점 두 가지. 첫째, 이벤트는 <strong>게시(Publish)</strong>해야만 움직입니다 — 만드는 것과 공유하는 것은 다릅니다. 둘째, 자주 오해하는 부분입니다.

**[정정] TLP 태그는 배포를 통제하지 않습니다.** 이벤트에 `tlp:red`를 붙이면 *사람들에게* 어떻게 다룰지 알려 줄 뿐, MISP가 동기화하는 걸 막지는 않습니다. 데이터가 어디로 갈지는 **배포**가 정합니다. TLP:RED가 붙었는데 배포가 "All communities"인 이벤트는 사방으로 퍼집니다 — 둘 다 의도적으로 정하세요. (어떤 곳은 동기화에 걸러 내기 규칙을 넣어서, 예를 들어 `tlp:red` 이벤트는 절대 밀어 보내지 않게 합니다. 그건 확인해야 할 설정이지, 기본값이라고 믿을 수 있는 게 아닙니다.)

## 실제 예제: 이벤트 만들기 { #create-event }

Corvel의 분석가가 가상의 협력 기관 보고서 *"LanternLoader invoice campaign targets logistics firms"*를 읽습니다. Northgate Freight의 CERT가 2026-11-18에 TLP:CLEAR로 낸 보고서입니다. 분석가는 이걸 Corvel의 MISP에 기록합니다.

### 1단계 — 이벤트 추가 { #step-event }

**Event Actions → Add Event**에서 이렇게 채웁니다.

```text
Date:          2026-11-18          (the report's date, not today's)
Distribution:  This community only (start narrow; widen later if wanted)
Threat Level:  Medium
Analysis:      Completed           (the partner's analysis is finished)
Event Info:    LanternLoader invoice campaign targets logistics firms
```

각 선택의 이유: **날짜**는 타임라인의 닻입니다 — "오늘" 날짜로 넣은 이벤트는 옛 캠페인을 새것처럼 보이게 합니다. **배포**는 좁게 시작합니다. 넓히기는 쉽지만 한 번 공유한 걸 되돌릴 수는 없으니까요. **위협 수준**은 Corvel에 대한 위험을 반영합니다(물류 업종, 재무팀이 표적). **제목**은 원본 보고서 제목을 쓰는 관례를 따라서 다른 사람이 찾을 수 있게 합니다.

### 2단계 — 태그 붙이기 { #step-tags }

이벤트 메타데이터에서 **Tags** 옆의 <strong>+</strong>를 누르고, **tlp** 택소노미 라이브러리를 골라 **tlp:clear**를 고릅니다(공개 정보. 옛 MISP 버전과 안내서에서는 `tlp:white`라고 부릅니다). 태그는 택소노미 설정에 정해진 색으로 나타납니다. PAP 택소노미에서 `PAP:GREEN`(능동적이지만 침입적이지 않은 조치 허용 — 예: 차단)도 붙이고, **Galaxies**에서 **Spearphishing Link(T1566.002)**, **User Execution: Malicious File(T1204.002)**, <strong>Scheduled Task(T1053.005)</strong>의 ATT&CK 클러스터를 붙입니다.

### 3단계 — 자유 텍스트 가져오기로 속성 넣기 { #step-freetext }

보고서에 여러 유형의 지표가 들어 있으니, 하나씩 넣는 대신 **자유 텍스트 가져오기 도구**(Event Actions → Populate from… → Freetext Import)를 씁니다. 한 줄에 하나씩 — 보고서에 찍힌 그대로, 무력화된 채로 붙여 넣습니다.

```text
hxxp://docs-invoice-portal[.]example/inv/88231.docm
cdn-sync-updates[.]example
203.0.113[.]45
5b90d1e4c2a7f03e9b18d6a44f0e2c7b91d35a6e0f8c4b27d1e9a03f6c5ba3c8
SyncHelperTask
https://blog.northgate-freight.example/lanternloader-analysis
```

**Submit**을 누르면 MISP가 값을 복원하고, 줄마다 유형과 카테고리를 제안합니다. 검토 화면(간단히)과 분석가가 바로잡은 내용:

| 값(저장되는 형태) | 판별된 유형 | 제안된 카테고리 | 바로잡은 카테고리 | IDS | 붙인 설명 |
| --- | --- | --- | --- | --- | --- |
| `http://docs-invoice-portal.example/inv/88231.docm` | url | Network activity | **Payload delivery** | ✔ | 청구서 메일 속 링크 |
| `cdn-sync-updates.example` | domain | Network activity | Network activity | ✔ | HTTPS C2, 30분 비컨 |
| `203.0.113.45` | ip-dst | Network activity | Network activity | ✔ | C2 해석 결과 |
| `5b90…a3c8` | sha256 | Payload delivery | **Payload installation** | ✔ | synchelper.exe |
| `SyncHelperTask` | text | Other | **Persistence mechanism** | ✘ | 예약 작업 이름 |
| `https://blog.northgate-freight.example/…` | link | External analysis | External analysis | ✘ | 원본 보고서 |

한 줄씩 왜 바로잡았는지 봅시다. URL은 악성 문서를 전달하므로 역할이 막연한 네트워크 활동이 아니라 **페이로드 전달**입니다. 해시는 전달된 문서가 아니라 **설치된** 2단계 파일입니다. 작업 이름은 **지속성 메커니즘**입니다 — 헌팅에는 쓸모 있지만, 자유 문자열은 자동 탐지에 안전한 값이 아니므로 text로 두고 IDS는 끕니다. 보고서 링크는 **외부 분석**이고 IDS를 꺼서 어떤 센서도 협력 기관 블로그에 경보를 울리지 않게 합니다. 그다음 **Submit attributes**를 누르면 확정되고, **상관 분석**이 곧바로 돕니다.

### 4단계 — 상관 분석 검토 { #step-correlation }

Corvel의 MISP는 외부 OSINT 피드를 구독하고 있습니다(룩셈부르크 국가 CERT인 CIRCL이 잘 알려진 무료 피드를 내고, 그 밖에도 여러 피드가 MISP에 기본으로 들어 있습니다). 구독하면 이벤트 수백 개가 속성과 함께 내려옵니다. 이벤트 412 화면의 상관 분석 열과 **상관 관계 그래프**에는 이제 이렇게 나옵니다.

```text
Event 412  LanternLoader invoice campaign targets logistics firms
 ├─ sha256 5b90…a3c8      ── also in ──► Event 184 (OSINT feed)   "LanternLoader loader analysis"
 │                         ── also in ──► Event 149 (OSINT feed)   "Q4 commodity loaders roundup"
 ├─ domain cdn-sync-updates.example ──► Event 703 (Corvel)          "Case 2026-1142 phishing — finance"
 └─ ip-dst 203.0.113.45   ── also in ──► Event 244 (OSINT feed)   "Copper Lantern infrastructure, Oct 2026"
```

다른 이벤트 네 개가 이 이벤트와 값을 공유합니다. 세 개는 피드에서 왔고(그래프에서 다른 아이콘으로 표시), 하나는 Corvel 자신의 닫힌 사건입니다. 분석가가 하나씩 들어가 봅니다. 이벤트 244는 그 IP를 "Copper Lantern" 클러스터에 귀속하고, 이벤트 703은 그 도메인이 이미 사건 2026-1142에서 Corvel 재무팀을 쳤다는 걸 보여 줍니다. 2분 만에 협력 기관 보고서, 공개 분석, 내부 사고 — 서로를 전혀 언급하지 않았던 셋 — 를 이었습니다.

### 5단계 — 이벤트 목록 { #events-list }

메인 **이벤트 목록**에 새 이벤트가 피드에서 온 이벤트들 사이에 보입니다(간단히).

```text
Published  Org                    ID   Clusters                       Tags                 #Attr  Date        Info
   ✔       Corvel                 412  T1566.002, T1204.002, T1053.005 tlp:clear PAP:GREEN    6   2026-11-18  LanternLoader invoice campaign targets logistics firms
   ✔       CIRCL OSINT feed       244  Copper Lantern                  tlp:clear             41   2026-10-30  Copper Lantern infrastructure, Oct 2026
   ✔       CIRCL OSINT feed       184  LanternLoader                   tlp:clear osint       17   2026-10-12  LanternLoader loader analysis
   ✘       Corvel                 703  —                               tlp:amber              9   2026-11-21  Case 2026-1142 phishing — finance
```

열 읽는 법: **Org**는 정보의 출처(여기서는 피드나 Corvel), **Clusters**는 갤럭시 분류, **Tags**는 택소노미와 다른 라벨, **#Attr**는 속성 수입니다. **Published** 표시를 보면 이벤트 703은 아직 내부용이고 게시되지 않았습니다 — TLP:AMBER 사건 기록으로는 올바른 상태입니다.

## 실제 예제: 다른 도구에서 MISP 쓰기 { #api }

### restSearch로 값 조회하기 { #restsearch }

SIEM이나 SOAR는 **restSearch** 엔드포인트로 "이 값 알려진 거야?"라고 묻습니다.

```bash
curl -s -X POST "https://misp.corvel.example/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"returnFormat": "json", "value": "203.0.113.45", "to_ids": 1, "includeEventTags": 1}'
```

- `-X POST …/attributes/restSearch` — (이벤트 전체가 아니라) **속성**을 검색합니다.
- `Authorization: ${MISP_KEY}` — MISP는 이 헤더에 API 키를 그대로 받습니다("Bearer" 없이). 키는 환경 변수나 비밀 저장소에 두세요.
- `Accept` / `Content-Type` — JSON으로 보내고 받습니다.
- 본문: `returnFormat`은 json, `value`는 찾을 값, `to_ids: 1`은 탐지용으로 표시된 속성만, `includeEventTags: 1`은 부모 이벤트의 태그를 붙여서 답에 TLP와 갤럭시 맥락이 함께 오게 합니다.

줄인 응답:

```json
{ "response": { "Attribute": [
  { "id": "90812", "event_id": "412", "type": "ip-dst", "category": "Network activity",
    "value": "203.0.113.45", "to_ids": true, "comment": "C2 resolution",
    "Event": { "info": "LanternLoader invoice campaign targets logistics firms", "org_id": "1" },
    "Tag": [ { "name": "tlp:clear" }, { "name": "PAP:GREEN" } ] },
  { "id": "55120", "event_id": "244", "type": "ip-dst", "category": "Network activity",
    "value": "203.0.113.45", "to_ids": true, "comment": "Copper Lantern C2 node" } ] } }
```

두 이벤트에서 두 건이 걸렸습니다 — SOAR 플레이북은 두 이벤트 제목, 설명, 취급 태그를 경보에 붙일 수 있습니다.

PyMISP로 Python에서 같은 검색을 하면 이렇습니다.

```python
import os
from pymisp import PyMISP

misp = PyMISP("https://misp.corvel.example", os.environ["MISP_KEY"], ssl=True)
hits = misp.search(controller="attributes", value="203.0.113.45", to_ids=True, pythonify=True)
for a in hits:
    print(a.event_id, a.type, a.category, a.value, a.comment)
```

`PyMISP(...)`는 URL과 키로 접속하고 TLS 인증서를 검증합니다(`ssl=True`). `search(controller="attributes", …)`가 restSearch 호출입니다. `pythonify=True`는 날 JSON 대신 Python 객체를 돌려줍니다. 반복문은 걸린 것마다 한 줄씩 찍습니다.

```text
412 ip-dst Network activity 203.0.113.45 C2 resolution
244 ip-dst Network activity 203.0.113.45 Copper Lantern C2 node
```

### 등장 기록 남기기 { #sighting }

Corvel의 SIEM이 실시간 트래픽에서 그 IP를 확인하면, SOAR가 등장 기록을 남깁니다.

```bash
curl -s -X POST "https://misp.corvel.example/sightings/add" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"value": "203.0.113.45", "type": "0", "source": "corvel-siem"}'
```

`type`의 `"0"`은 일반 등장 기록("봤다"), `"1"`은 **오탐**, `"2"`는 **만료**입니다. 속성의 등장 횟수가 올라가고 — 등장 기록을 공유한다면 — 협력 기관들도 그 지표가 살아 있다는 걸 봅니다.

### 탐지 규칙 내보내기 { #ids-export }

MISP는 `to_ids` 속성을 IDS 규칙으로 바꿀 수 있습니다 — 예를 들어 restSearch에 `"returnFormat": "suricata"`를 주면 됩니다. C2 도메인에 대한 규칙을, MISP가 만드는 것과 같은 모양으로 간단히 쓰면 이렇습니다.

```text
alert dns any any -> any any (msg:"MISP e412 Domain: cdn-sync-updates.example"; dns.query; content:"cdn-sync-updates.example"; nocase; endswith; classtype:trojan-activity; sid:4000412; rev:1; reference:url,misp.corvel.example/events/view/412;)
```

토큰별로 봅시다.

- `alert dns any any -> any any` — 어떤 주소·포트에서 어떤 주소·포트로 가는 DNS 트래픽이든 경보를 올립니다.
- `msg:"MISP e412 Domain: …"` — 경보 문구. MISP 이벤트 번호가 들어 있어서 분석가가 곧장 그 맥락으로 넘어갈 수 있습니다.
- `dns.query;` — DNS 요청의 질의 이름을 검사합니다(Suricata의 "스티키 버퍼(Sticky Buffer)").
- `content:"cdn-sync-updates.example"; nocase;` — 대소문자를 무시하고 이 문자열이 들어 있어야 합니다.
- `endswith;` — 그리고 이 문자열로 끝나야 합니다. 그래서 `cdn-sync-updates.example.other.example` 같은 게 우연히 걸리지 않습니다.
- `classtype:trojan-activity;` — 우선순위에 쓰는 분류.
- `sid:4000412; rev:1;` — 고유 규칙 번호와 개정 번호(MISP가 설정 가능한 기준값에서 만들어 냅니다).
- `reference:url,…` — 이벤트로 돌아가는 링크.

규칙이 발동하면 Suricata는 `eve.json` 로그에 경보를 씁니다. 예를 들면:

```json
{"timestamp":"2026-12-02T14:08:00.118+0000","event_type":"alert","src_ip":"10.20.6.41","dest_ip":"10.20.0.53","proto":"UDP",
 "alert":{"signature_id":4000412,"signature":"MISP e412 Domain: cdn-sync-updates.example","category":"A Network Trojan was detected"},
 "dns":{"query":[{"rrname":"cdn-sync-updates.example","rrtype":"A"}]}}
```

`src_ip`는 노트북, `dest_ip`는 내부 리졸버입니다(경보가 나가는 길의 질의를 본 것). `alert.signature`에는 MISP 이벤트 번호가 들어 있고, `dns.query.rrname`은 물어본 이름을 보여 줍니다. 이 탐지는 Corvel의 누구도 손으로 쓰지 않았습니다 — 협력 기관의 이벤트에서, `to_ids` 표시가 붙은 채로, 자동으로 내보내진 것입니다. 바로 그래서 IDS 표시와 카테고리가 정확해야 합니다. 보고서 링크에 IDS를 켜 뒀다면 협력 기관 블로그에 대한 규칙이 생겼을 겁니다.

**[보충]** 지표 기반 규칙은 인프라가 바뀌기 전까지만 잡습니다. 같은 이벤트의 행동 정보 — 예약 작업, Office가 스크립트 해석기를 띄우는 것 — 는 그보다 오래가는 탐지에 담아야 합니다(분석 파트의 탐지 규칙 섹션이 MISP로 공유하는 Sigma 규칙을 다룹니다).

## 요약: TIP와 IMS를 함께 { #summary }

이 섹션과 앞 섹션을 통틀어, 두 도구가 SOC의 데이터를 정리합니다.

- **지표와 인텔리전스는 TIP에 삽니다.** 대부분의 지표는 다른 도구와의 API 연동으로 **자동으로** 들어오고 나가야 하고, **수동 이벤트**는 개별 분석과 보고서를 바탕으로 만듭니다.
- **사고는 사고 관리 시스템**(IMS, 보안 사고 대응 플랫폼이라고도 부름)에 삽니다. 정확도가 높거나 선별을 거친 경보는 모두 사건이 되고, 사건은 대기열에 들어가 분석가에게 배정됩니다. 분석가는 여기서 아주 많은 시간을 보냅니다 — 신중하게 고르세요 — 그리고 이상적으로는 **자동화와 TIP에 연동**돼야 합니다.

둘을 함께 쓰면 SOC가 모든 사고를 추적하고, 사고들 사이의 세부를 이어 더 높은 수준의 그림을 얻을 수 있습니다. 시간이 지나면 그 그림이 우리가 마주하는 위협의 종류, 그들이 쓰는 전술과 기법, 그래서 **방어 예산을 어디에 먼저 써야 하는지**를 보여 줍니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    MISP는 여전히 가장 널리 쓰이는 오픈소스 TIP이고 CERT, ISAC, 협력 기관 공유의 공용어입니다. 핵심 모델 — 이벤트, 카테고리·유형·IDS 표시를 가진 속성, 객체, 태그와 택소노미, 갤럭시, 등장 기록, 배포 수준, 동기화, PyMISP를 포함한 REST API — 는 그대로이고, 분석가 업무 흐름(만들기, 넣기, 분류, 게시)과 상관 분석 동작도 설명한 대로입니다. TheHive와 MISP는 여전히 양방향으로 연동됩니다.

!!! info "[변경됨] 바뀐 점"
    - **MISP 2.5와 3.0 미리보기.** 2.5 계열(2024년부터)은 화면과 백그라운드 처리를 크게 손봤고 2026년 내내 자주 갱신됐습니다(2026년 10월 2.5.50). 새 대시보드와 현대화된 테마도 들어왔습니다. 2026년 10월 프로젝트는 새 화면, 값마다 하나씩 있는 페이지, 공유 가능한 그래프를 갖춘 **MISP 3.0** 얼리 액세스를 발표했고, 데이터 모델·API·동기화는 호환되게 유지한다고 했습니다. 옛 안내서의 화면과 메뉴 이름은 다를 수 있다고 생각하세요.
    - **분석가 데이터(Analyst Data).** 2024년부터 분석가가 어떤 요소(이벤트, 속성, 객체)에든 **메모, 의견, 관계**를 붙일 수 있습니다. 그래서 반대 의견("이 IP는 공유 호스팅 — 확신도 낮음")이 사라지지 않고 데이터와 함께 다닙니다.
    - **워크플로(Workflows).** MISP에는 이벤트나 속성이 만들어지거나 고쳐지거나 게시될 때 동작을 실행하는 내장 워크플로 엔진이 있습니다(예: TLP 태그 없는 이벤트의 게시를 막거나, SOAR로 웹훅 보내기).
    - **STIX 2.1 변환이 성숙했습니다.** misp-stix 라이브러리가 양방향으로 변환하고, 2026년 말부터는 MISP 고유 내용을 정식 STIX 확장으로 담아서 OpenCTI 같은 STIX 기반 도구와 주고받을 때 손실이 줄었습니다.
    - **TLP 2.0.** MISP tlp 택소노미에 `tlp:clear`와 `tlp:amber+strict`가 있습니다. 새 이벤트에는 `tlp:white` 대신 이걸 쓰세요.
    - **ATT&CK 갤럭시 갱신.** ATT&CK v19(2026년 4월)가 Defense Evasion을 Stealth와 Defense Impairment로 나눴습니다. 새 이벤트가 현재 클러스터를 쓰도록 갤럭시를 갱신하세요.
    - **AI 보조가 들어왔습니다.** MISP는 2026년에 첫 AI 보조 분석 연동을 넣었고, misp-modules 모음도 계속 커지고 있습니다(보강, LLM 기반 도우미). AI가 제안한 속성과 분류는 확인하기 전까지 제안으로만 다루세요.
    - **사건 관리 대안.** TheHive(이제 StrangeBee가 라이선스)와 함께, CIRCL의 오픈소스 사건 관리 도구 **FlowIntel**이 MISP와 연동됩니다(FlowIntel 3.0, 2026년).

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **TLP 태그로 공유를 막는다고 믿지 마세요.** 데이터가 어디로 갈지는 배포와 공유 그룹이 정합니다. 게시 전에 둘 다 확인하세요.
    - **맥락 정보에 IDS 표시를 켜 두지 마세요.** 보고서 링크, 텍스트 메모, 정상 서비스, 공유 인프라에 `to_ids`가 켜져 있으면 무해한 트래픽에 울리는 IDS 규칙과 SIEM 매칭이 됩니다.
    - **모든 상관 분석을 믿지 마세요.** 경고 목록을 쓰고, *무엇이* 맞았는지 확인하고, 잡음만 만드는 값은 상관 분석을 끄세요.
    - **입력한 날짜로 이벤트 날짜를 매기지 마세요.** 활동이나 보고서 날짜를 쓰세요. 아니면 타임라인과 만료 로직이 틀어집니다.
    - **내부 사건 세부를 실수로 게시하지 마세요.** 사건 기록은 "Your organisation only"(또는 IMS)에 두고, 정리한 이벤트를 따로 공유하세요. 사용자 이름, 내부 호스트 이름, 피해자 세부 정보는 커뮤니티 이벤트에 들어가면 안 됩니다.
    - **패치 안 한 MISP를 인터넷에 내놓지 마세요.** MISP 새 판에는 보안 수정이 자주 들어갑니다. 협력 기관의 TLP:AMBER 데이터로 가득한 채 노출되고 오래된 TIP는 심각한 유출을 기다리는 것과 같습니다. 접근을 제한하고, MFA를 쓰고, 패치하세요.
    - **만료를 잊지 마세요.** 감쇠(decaying)·만료 기능이나 등장 기록을 써서 오래된 지표가 더는 경보를 몰고 오지 않게 하세요.

## 확인 문제 { #quiz }

### 문제 1

새 피싱 이벤트를 넣었더니, 첨부 파일 해시가 지난달 협력 기관이 공유한 — 이미 행위자 클러스터로 귀속된 — 이벤트에도 있다고 MISP가 보여 줍니다. 무엇을 결론 내릴 수 있고, 그걸 믿기 전에 무엇을 확인해야 하고, 무엇을 얻나요?

??? success "정답과 해설"
    두 이벤트가 **같은 캠페인일 가능성이 높다**고 결론 내릴 수 있습니다 — 악성 문서의 해시가 같다는 건 강한 증거입니다 — 그리고 협력 기관의 귀속과 분류가 우리 이벤트에도 맞을 가능성이 높습니다. 믿기 전에 확인할 것: **무엇이** 맞았는지(정말 악성 문서의 해시인가, 정상 파일이나 흔한 값은 아닌가? 경고 목록에 있나?), 협력 기관 이벤트의 **확신도와 날짜**, 다른 값이나 행동도 들어맞는지. 얻는 것: 협력 기관의 분석을 반복하지 않고 **재사용**하고, 우리 쪽 새 인프라(발신 IP, 도메인)를 그 행위자에 **귀속**해서 차단과 헌팅에 더하고, **등장 기록**을 남겨 협력 기관에 캠페인이 아직 살아 있다고 알릴 수 있습니다.

### 문제 2

동료가 내부 사고로 이벤트를 만들고, `tlp:red` 태그를 붙이고, 배포를 "All communities"로 두고 게시했습니다. 무슨 일이 생기고, 어떻게 설정했어야 할까요?

??? success "정답과 해설"
    **TLP 태그는 동기화를 막지 않습니다** — 막는 건 배포입니다. "All communities"에 게시까지 했으니 MISP는 연결된 인스턴스로 이벤트를 밀어 보내고, 내부 세부 정보까지 공유 네트워크 전체로 퍼질 수 있습니다. (우리 인스턴스에 `tlp:red`를 막는 동기화 필터가 있을 때만 로컬에 남는데, 그걸 가정할 수는 없습니다.) 처음부터 배포를 <strong>"Your organisation only"</strong>로(몇몇 지정된 협력 기관이 봐야 한다면 꼼꼼히 정의한 **공유 그룹**으로) 만들고, 검토 전까지 **게시하지 말았어야** 합니다. 그리고 넓게 공유할 게 있다면, 협력 기관에 필요한 지표와 맥락만 담은 **따로 정리한** 이벤트를 만들어 `tlp:amber`나 `tlp:green` 같은 알맞은 TLP를 붙여야 합니다.

### 문제 3

자유 텍스트 가져오기가 이런 것들을 제안합니다. 보안 업체 분석 블로그 URL(카테고리 External analysis), 악성코드가 C2로 쓰는 도메인, 예약 작업 이름. 각각의 카테고리와 IDS 표시 여부를 고르고, IDS 표시를 잘못하면 무슨 일이 생기는지 설명해 보세요.

??? success "정답과 해설"
    **업체 블로그 URL:** 유형 `link`, 카테고리 **External analysis**, **IDS 끔** — 지표가 아니라 맥락입니다. IDS를 켜면 내보낸 Suricata 규칙이나 SIEM 목록이 누군가 그 블로그를 읽을 때마다 경보를 울립니다. **C2 도메인:** 유형 `domain`, 카테고리 **Network activity**, **IDS 켬** — 센서가 맞춰 봐야 할 바로 그 값입니다(만료와 설명을 붙여서). IDS를 끄면 SIEM과 IDS 내보내기에서 빠져서 진짜 비컨을 놓칩니다. **예약 작업 이름:** 유형 `text`(또는 알맞은 객체의 일부), 카테고리 **Persistence mechanism**, 자동 네트워크·지표 매칭용 **IDS 끔** — 호스트 데이터를 헌팅할 단서입니다. Windows 이벤트 **4698**("예약 작업이 만들어짐" — 개체 접근 감사가 켜져 있을 때 Security 로그에 남고, 누가 어떤 작업을 만들었고 무엇을 실행하는지 기록합니다. 재부팅해도 살아남기 때문에 공격자가 예약 작업을 아주 좋아합니다)과 EDR의 작업 원격 측정으로 찾을 대상이지, IDS가 맞춰 볼 수 있는 값이 아닙니다. IDS 내보내기에 표시하면 의미 없거나 시끄러운 규칙이 생깁니다.

## 관련 레퍼런스 { #related }

- [위협 인텔리전스 플랫폼 — 섹션 개요](index.md)
- [사이버 위협 인텔리전스란 무엇인가](cti-definitions.md) — 지표는 관찰 대상에 맥락을 더한 것
- [위협 인텔리전스 플랫폼, 기능과 피드](tip-features-feeds.md) — 모든 TIP가 해야 할 일, 무력화, 피드 측정
- [TheHive](../incident-management/thehive.md) — MISP 이벤트를 경보로 가져오고 사건을 내보내는 사건 관리 시스템
- [분석 OPSEC, TLP와 PAP](../analysis-opsec/opsec-tlp-pap.md) — 공유받은 MISP 데이터의 취급과 PAP에 따른 조치
- [Sigma와 탐지 공유](../detection-rules/sigma-sharing.md) — MISP로 행동 기반 규칙 공유하기
- [고통의 피라미드와 ATT&CK](../mental-models/pyramid-attack-summary.md) — 행동이 지표보다 오래가는 이유
- [위협 인텔리전스](../../../threat-intel/index.md) — 이 사이트의 행위자 프로필
