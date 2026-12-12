---
title: "Module 1: AI 위협 지형도와 킬체인 가속화"
tags:
  - training
  - blue-team
  - soc
  - ai
  - ja3
---

# Module 1. AI 위협 지형도와 킬체인 가속화: 자율 정찰 및 고속 취약점 무기화 대응 { #ai-threat-landscape }

**강의 시간:** 60분 (이론 40분 + 실습 20분) · 확장 실습(Lab 1-B)은 과제 또는 심화 시간용

| 항목 | 내용 |
|---|---|
| 대상 | 보안 입문자 ~ 주니어 SOC 분석가 |
| 관련 MITRE ATT&CK | `TA0043 (Reconnaissance)`, `T1595.002 (Vulnerability Scanning)`, `T1190 (Exploit Public-Facing Application)` |
| 과정 개요 | [AI 가속 공격 대응 SOC 과정](index.md) |

## 0. 시작하기 전에 { #before-you-start }

### 0.1. 이 강의를 마치면 할 수 있는 것 { #learning-goals }

1. AI가 공격 속도를 어떻게 바꿨는지, 그리고 왜 "패치를 빨리 하는 것"이 가장 중요한 방어가 되었는지 설명할 수 있다.
2. **N-day 취약점**, **패치 디핑(Patch Diffing)**, **저속·분산 스캐닝**이 무엇인지 자기 말로 설명할 수 있다.
3. **User-Agent**와 <strong>TLS 지문(JA3/JA4)</strong>이 서로 맞지 않을 때 왜 의심해야 하는지 이해한다.
4. 예시 로그를 보고 어떤 필드가 탐지에 중요한지 짚어낼 수 있다.
5. 로컬 실습 환경에서 정상 브라우저와 자동화 스크립트의 트래픽 차이를 직접 눈으로 확인할 수 있다.

### 0.2. 미리 알면 좋은 것 (몰라도 괜찮습니다) { #prerequisites }

| 알면 좋은 개념 | 한 줄 설명 |
|---|---|
| IP 주소 | 인터넷에서 컴퓨터를 찾아가는 '집 주소' |
| 포트(Port) | 한 집 안의 '방 번호'. 웹은 보통 80(HTTP), 443(HTTPS) |
| HTTP 요청/응답 | 브라우저가 "이 페이지 주세요"라고 요청하고, 서버가 "여기요(200)" 또는 "없어요(404)"라고 답하는 대화 |
| 로그(Log) | 시스템이 남기는 '일기장'. 누가, 언제, 무엇을 요청했는지 기록 |
| SIEM | 여러 장비의 로그를 한곳에 모아 검색·분석하는 시스템 (예: Splunk) |

처음 보는 단어가 많을 수 있습니다. 페이지 끝의 [부록 A. 용어집](#glossary)에 전부 정리해 두었으니, 막힐 때마다 펼쳐 보세요.

## 1. 도입: 왜 지금 'AI 해킹'이 게임 체인저인가? { #intro }

### 1.1. 직관적 비유: 수동 자물쇠공 vs 자율 드론 군단 { #drone-analogy }

과거의 사이버 공격은 숙련된 도둑(해커)이 건물 주변을 며칠씩 맴돌며 창문이 열려 있는지 하나씩 확인하는 <strong>'수동 침입'</strong>에 가까웠습니다. 도둑 한 명이 하루에 확인할 수 있는 창문 수에는 한계가 있었죠.

AI 시대의 공격은 수천 대의 <strong>'자율 주행 드론 군단'</strong>을 띄우는 것과 같습니다.

- 드론은 건물 설계도(공개된 소스코드, API 문서)를 순식간에 읽습니다.
- 새로 발견된 잠금장치 결함(N-day 취약점)을 여는 만능열쇠를 현장에서 즉석으로 만듭니다.
- 경비원(보안 장비)의 눈에 띄지 않도록 한 대 한 대는 천천히, 하지만 전체로는 동시다발적으로 움직입니다.

여기서 중요한 포인트는 <strong>"도둑이 더 똑똑해졌다"보다 "도둑이 지치지 않고, 동시에 수천 곳에 있을 수 있게 됐다"</strong>는 점입니다. 공격 기술 자체가 새롭다기보다 **속도와 규모**가 바뀌었습니다.

### 1.2. 먼저 알아야 할 개념: 킬체인(Kill Chain)이란? { #kill-chain }

**사이버 킬체인**은 공격이 보통 거치는 단계를 순서대로 정리한 모델입니다(록히드 마틴이 제안).

| 단계 | 이름 | 쉽게 말하면 | AI가 미치는 영향 |
|---|---|---|---|
| 1 | 정찰 (Reconnaissance) | 목표물을 살펴보기 | 크게 빨라짐 (이번 강의 핵심) |
| 2 | 무기화 (Weaponization) | 공격 도구 만들기 | 크게 빨라짐 (이번 강의 핵심) |
| 3 | 전달 (Delivery) | 공격 도구를 보내기 | 피싱 문구가 더 자연스러워짐 |
| 4 | 악용 (Exploitation) | 취약점을 실제로 공격 | 자동화로 대량 시도 |
| 5 | 설치 (Installation) | 악성코드 심기 | |
| 6 | 명령·제어 (C2) | 원격 조종 통로 만들기 | |
| 7 | 목표 달성 (Actions on Objectives) | 데이터 탈취, 서비스 마비 등 | |

<strong>'킬체인 가속화'</strong>란 특히 1~2단계(정찰·무기화)에 걸리던 시간이 AI 덕분에 크게 줄어드는 현상을 말합니다. 방어자에게 좋은 소식도 있습니다. 킬체인의 **어느 한 단계에서라도 끊으면** 공격은 실패합니다. 이번 강의는 가장 앞 단계인 **정찰을 일찍 포착**하는 방법에 집중합니다.

!!! info "MITRE ATT&CK과의 관계"
    킬체인이 '큰 흐름'이라면, MITRE ATT&CK은 각 단계에서 공격자가 쓰는 '구체적인 기술'을 번호로 정리한 사전입니다. 예를 들어 `T1595.002`는 "취약점 스캐닝"이라는 기술의 고유 번호입니다. SOC에서는 탐지 룰에 이 번호를 붙여서 "우리가 어떤 기술을 탐지할 수 있는지"를 관리합니다.

### 1.3. N-day와 0-day의 차이 { #n-day-vs-0-day }

| 구분 | 의미 | 비유 |
|---|---|---|
| **0-day (제로데이)** | 제조사도 아직 모르는, 패치가 없는 취약점 | 아무도 모르는 비밀 뒷문 |
| **N-day (엔데이)** | 이미 공개되고 패치도 나왔지만, 아직 패치하지 않은 곳이 남아 있는 취약점 | 리콜 공지가 나왔는데 아직 수리를 안 받은 자동차 |

많은 사람이 "해킹 = 0-day"라고 생각하지만, 실제 대형 사고의 상당수는 **N-day**, 즉 "고칠 방법은 있었는데 아직 안 고친" 곳에서 일어납니다. AI가 위험한 이유는 바로 이 **"패치 공개 → 실제 공격" 사이의 시간**을 줄이기 때문입니다.

### 1.4. 최근 위협 동향: Time-to-Exploit의 붕괴 { #time-to-exploit }

<strong>Time-to-Exploit(TTE)</strong>은 취약점이 공개된 시점부터 공격자가 실제로 쓸 수 있는 공격 코드가 나오기까지 걸리는 시간입니다.

![과거에는 패치 공개부터 공격 코드 등장까지 수일에서 수주가 걸려 방어자가 패치할 시간이 넉넉했다. 현재는 수시간에서 수일로 줄어 그 시간이 짧아졌다. 2026년 12월 ASD 정보보안 매뉴얼은 악용이 감지되면 1시간 안에 임시 완화하고 24시간 안에 근본 조치하도록 권고한다.](figures/time-to-exploit.svg)

호주신호정보국(ASD)은 이미 수년 전부터, 인터넷에 노출된 서비스의 취약점이 공개되면 **48시간 안에, 때로는 24시간 안에** 악성 코드가 만들어질 수 있다고 안내해 왔습니다([ASD 패치 지침](https://www.cyber.gov.au/sites/default/files/2026-10/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf)). 그리고 2026년 12월 3일, ASD 산하 ACSC는 **AI 기반 공격 도구가 호주 조직을 상대로 실제로 쓰이고 있으며, 조직이 탐지·대응하는 속도보다 빠른 경우가 많다**고 경고하는 권고문을 냈습니다. 같은 날 개정된 정보보안 매뉴얼(ISM)은 패치 기한을 시간 단위로 다시 정했습니다. 악용이 감지되면 **1시간 안에 임시 완화**하라는 기준이 대표적입니다(3.1절 참고).

#### 사례 연구: NemesIIS — AI가 찾고, 몇 시간 만에 악용된 취약점 { #nemesiis }

**NemesIIS**(CVE-2026-142748)는 'Nemesis'와 'IIS'를 합친 이름입니다. 구형 ASP.NET(.NET Framework)이 페이지를 실행 중에 컴파일하는 과정에 있는 **코드 주입** 취약점으로, 인증 없이 **HTTP 요청 하나**로 IIS 서버에서 코드를 실행할 수 있습니다(CVSS 9.8). 기본 설치된 IIS에 ASP.NET만 켜져 있어도 공격이 가능하고, Exchange OWA·RD Web Access·WSUS 같은 제품도 노출됩니다. 최신 ASP.NET Core는 해당되지 않습니다.

| 날짜 (2026년 12월) | 일어난 일 |
|---|---|
| 2일 | Searchlight Cyber가 OpenAI와 함께 Microsoft에 보고. **AI 도구로 찾은 취약점**으로, 보안 연구자 Kevin Beaumont는 "실제로 큰 영향을 준 첫 AI 보조 취약점"이라고 평가 |
| 8일 | Microsoft가 .NET Framework 보안 업데이트 배포, 취약점 공개 |
| 9일 | 공개 **몇 시간 만에** 실제 악용 시작. 미국 CISA가 '실제 악용 취약점(KEV)' 목록에 추가. ACSC도 호주 조직에 경보 |
| 9~10일 | Bitdefender: AI 에이전트 프레임워크가 몇 시간 안에 공격에 가세했고, 분석한 피해 조직 약 7곳 중 1곳에서 에이전트 활동 의심. Huntress: 약 2,900개 조직의 서버 3,200여 대에서 악용 관찰 |

이 사례는 이 과정이 경고하는 흐름을 한 번에 보여 줍니다. **AI가 취약점 발견을 앞당기고, 공개 → 악용이 몇 시간으로 줄고, 공격 자체도 AI 에이전트가 자동화**합니다. 3.1절의 "1시간 안에 임시 완화" 기준이 왜 필요한지도 여기서 드러납니다. 대응은 업데이트 설치 후 **재부팅**, 인터넷에 노출된 IIS부터 패치, 그리고 패치만으로는 이미 침투한 공격자가 사라지지 않으므로 로그를 거슬러 확인하는 것입니다. 공격 뒤 서버에서 보이는 흔적은 [Module 3](module-3.md#nemesiis-lineage)에서 다룹니다.

!!! warning "강사 참고: NemesIIS를 특정 기업 침해의 원인으로 말하지 마세요"
    Bitdefender는 Guardian Australia에 최근 호주 공격 **일부**가 AI 도구로 NemesIIS를 악용했다고 높은 확신을 밝혔고, 호주 기업 대상 공격의 31%가 AI 주도라고 추정했습니다. 하지만 같은 보도에서도 이번 주 공개된 침해 중 이 취약점이 쓰인 것이 있는지는 분명하지 않다고 했습니다. 시간 순서도 맞지 않습니다. 울워스의 첫 침해 공개(12월 4일)는 NemesIIS 공개(12월 8일)보다 앞섭니다.

#### 호주의 최근 사례 (2026년 12월 11일 기준 공개 보도) { #australian-cases }

| 기업 | 무슨 일이 있었나 |
|---|---|
| **울워스(Woolworths)** | 12월 4일, 회원·고객 기록 약 1,400만 건이 담긴 데이터베이스 침해를 공개. 일주일도 안 돼 두 번째 공격을 받았고, 12월 8일부터 온라인 쇼핑을 중단 ([Al Jazeera](https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount)) |
| **호주 우체국(Australia Post)** | 12월 4일 사고 확인, 12월 8일 공개. 고객 약 500만 명(이름·주소·연락처, 배송 요청사항 포함)과 전·현직 임직원 약 33만 5천 명(급여 정보 포함)의 정보가 유출. 고객 정보는 **외부 공급업체를 통해** 접근됨 ([ABC](https://www.abc.net.au/news/2026-12-08/australia-post-hack-exposes-data-of-5-million-australians/107477284), [BleepingComputer](https://www.bleepingcomputer.com/news/security/australia-post-discloses-data-breach-affecting-5-million-customers/)) |
| **메가포트(Megaport)** | 12월 8일 주식 거래 정지. 12월 9일 ASX 공시에서 AI 컴퓨팅 자회사 Latitude.sh의 서버 20대에 접근이 있었고 그중 5대가 침해됐다고 발표. 핵심 네트워크는 영향 없음 ([Reuters via WHTC](https://whtc.com/2026/12/08/australias-megaport-says-20-servers-accessed-in-cybersecurity-incident/)) |
| 그 밖에 | Dan Murphy's, Coles, Monash IVF, Flight Centre 등도 비슷한 시기에 사고 공개 |

정부 반응도 이례적이었습니다. 토니 버크 내무부 장관은 해커들이 AI 도구로 취약점을 찾고 악용하는 능력이 예전과 비교할 수 없을 만큼 커졌고, 기업들은 앞으로도 쉴 새 없이 공격받게 될 것이라고 말했습니다. ([Yahoo News](https://www.yahoo.com/news/world/articles/australia-warns-era-cyberattacks-11-063913567.html))

**공급망에 주목하세요.** 호주 우체국은 외부 공급업체를 통해, 메가포트는 인수한 자회사의 인프라에서 침해가 일어났습니다. ASD의 12월 3일 권고문도 공격자가 AI 도구로 목표 조직이 쓰는 **별도의 외부 서비스(호스팅 학습 플랫폼, 웹 호스팅 등)를 먼저 뚫어** 들어온 호주 사례를 소개했습니다. 2.2절의 OSINT 정찰과 3.1절의 공격표면관리가 우리 회사 서버만이 아니라 **협력업체와 자회사까지** 봐야 하는 이유입니다.

!!! warning "강사 참고: 'AI 때문'이라고 단정하지 마세요"
    정부와 ASD는 AI 기반 공격 전반을 경고했지만, 침해당한 기업들이 자기 사고의 원인을 AI라고 직접 밝힌 것은 아닙니다. 전 ASD 국장 레이철 노블(Rachel Noble)도 울워스 측에서 AI 관여를 확인할 포렌식 정보는 나오지 않았다고 짚었습니다. 수업에서는 "AI가 공격 속도와 규모를 키우고 있다는 경고는 공식적이지만, **개별 사고의 원인은 아직 조사 중**"이라고 구분해서 전달하세요. 조사가 진행 중인 사안이므로 강의 직전에 최신 내용을 다시 확인하세요.

### 1.5. 블루팀의 핵심 과제 { #blue-team-challenge }

이제 방어자는 <strong>"알려진 나쁜 IP를 차단하는 것"</strong>만으로는 버틸 수 없습니다. 공격자는 IP를 수백 개씩 바꿔 쓰기 때문입니다. 대신 <strong>"어떻게 행동하는가(Behavior)"</strong>와 <strong>"어떤 도구로 접속했는가(Fingerprint)"</strong>를 보고 일찍 알아채야 합니다.

비유하자면, 얼굴(IP)은 마스크로 계속 바꿀 수 있지만 <strong>걸음걸이(행동 패턴)</strong>와 <strong>지문(TLS 핑거프린트)</strong>은 쉽게 바꾸기 어렵다는 뜻입니다.

!!! abstract "한 줄 정리"
    AI는 공격을 '새롭게'보다 **'빠르고 크게'** 만들었고, 그래서 방어자는 IP가 아니라 행동과 지문을 봐야 한다.

## 2. 공격 전략 해부: AI는 정찰과 초기 침투를 어떻게 바꾸는가? { #attack-strategy }

!!! note
    이 장은 방어자가 "적이 어떻게 움직이는지" 이해하기 위한 개념 설명입니다. 실제 공격 방법을 가르치는 내용이 아닙니다.

### 2.1. N-day 취약점의 초고속 무기화 (Automated Patch Diffing) { #patch-diffing }

#### 패치 디핑이란? { #what-is-patch-diffing }

소프트웨어 회사가 보안 패치를 내면 <strong>"고치기 전 코드"</strong>와 <strong>"고친 후 코드"</strong>가 둘 다 세상에 존재하게 됩니다. 두 코드를 나란히 놓고 **무엇이 바뀌었는지(diff)** 보면, 거꾸로 <strong>"원래 어디가 약했는지"</strong>가 드러납니다. 아주 단순화한 예시를 볼게요.

```python
# 패치 전 (취약)
def get_file(filename):
    return open("/var/www/files/" + filename).read()

# 패치 후 (수정됨)
def get_file(filename):
    if ".." in filename or filename.startswith("/"):   # ← 새로 추가된 검사
        raise ValueError("허용되지 않는 경로")
    return open("/var/www/files/" + filename).read()
```

새로 추가된 한 줄을 보면 "예전에는 `..`을 넣어 상위 폴더로 빠져나갈 수 있었구나(경로 조작 취약점)"라는 것을 알 수 있습니다. 과거에는 숙련된 분석가가 이런 차이를 수천 줄의 코드에서 찾아내는 데 오랜 시간이 걸렸지만, LLM은 이 작업을 크게 단축할 수 있습니다.

#### AI 에이전트가 이 과정을 자동화하는 흐름 { #automation-flow }

1. **패치 모니터링:** AI 에이전트가 주요 벤더(VPN, 방화벽, 웹 서버, CMS 등)의 보안 권고문과 GitHub 커밋을 실시간으로 감시합니다.
2. **코드 차분(Diff) 분석:** 패치 전후 코드를 LLM에 넣어, 어떤 입력값이 검증되지 않았는지(예: SQL 인젝션, 인증 우회, 원격 코드 실행) 파악합니다.
3. **PoC(개념증명) 자동 생성 및 검증:** AI가 공격 시험 코드를 만들고, 자체 테스트 환경(Docker 컨테이너 등)에서 통하는지 확인한 뒤 실제 공격에 투입합니다.

#### 방어자 관점에서 얻을 교훈 { #defender-lessons }

- 패치가 공개된 순간, **공격자에게도 '정답지'가 공개된 것**과 같습니다.
- 따라서 "이번 주말에 패치하자"는 판단이 예전보다 훨씬 위험해졌습니다.
- VPN, 방화벽, 원격 접속 게이트웨이처럼 **인터넷에 바로 노출된 장비**가 가장 먼저 노려집니다.

### 2.2. 자율형 문맥 정찰 (Autonomous Context-Aware Recon) { #context-aware-recon }

| 구분 | 전통적 스캐너 (Nmap, Masscan 등) | AI 정찰 에이전트 |
|---|---|---|
| 비유 | 동네 모든 집 초인종을 1초에 100번씩 누르기 | 이 집에 누가 사는지 미리 조사하고, 뒷문 하나만 조용히 확인하기 |
| 속도 | 매우 빠르고 시끄러움 | 일부러 느리게, 조용하게 |
| 대상 | 무차별 (모든 포트, 모든 경로) | 맞춤형 (성공 가능성 높은 곳만) |
| 탐지 난이도 | 쉬움 (WAF/IPS가 바로 잡음) | 어려움 (정상 사용자와 비슷해 보임) |

#### ① 오픈소스 인텔리전스(OSINT) 결합 { #osint }

**OSINT**는 누구나 볼 수 있는 공개 정보를 모아 분석하는 것입니다. AI 에이전트는 다음 정보를 조합합니다.

- **GitHub 저장소:** 실수로 올라간 설정 파일, 내부 API 주소
- **채용 공고:** "Spring Boot 2.x, Jenkins 경험자 우대" → 이 회사가 어떤 소프트웨어를 쓰는지 노출
- **공개 API 문서:** 어떤 엔드포인트(주소)가 있는지 지도처럼 보여 줌

이렇게 모은 정보로 <strong>"이 회사에서 가장 뚫릴 가능성이 높은 특정 주소"</strong>만 정밀하게 두드립니다.

!!! tip "방어 팁"
    우리 회사의 채용 공고, GitHub, 기술 블로그를 **공격자의 눈으로** 한 번 읽어 보세요. 굳이 공개할 필요 없는 버전 정보나 내부 시스템 이름이 있다면 정리하는 것도 방어입니다.

#### ② 저속·분산 스캐닝 (Low-and-Slow Distributed Scanning) { #low-and-slow }

많은 보안 장비는 **"한 IP에서 1분에 60번 넘게 요청하면 차단"** 같은 **임계치(Threshold) 규칙**을 씁니다. AI 에이전트는 이 규칙을 숫자로 우회합니다.

![전통적 스캔은 IP 1개가 분당 6,000회를 보내 IP당 분당 60회 임계치를 넘어 즉시 차단된다. 저속·분산 스캔은 IP 300개가 각각 분당 2회만 보내 임계치 미만으로 통과하지만, 합계는 분당 600회다.](figures/distributed-scan.svg)

전체적으로는 분당 600번이나 두드리고 있는데, **IP 하나하나만 보면** 평범한 방문자처럼 보입니다. 그래서 "IP별로 세는" 방식의 탐지는 이 공격을 놓칩니다. 해결책은 **IP가 아닌 다른 기준(예: TLS 지문)으로 묶어서 세는 것**이며, 이것이 3장의 핵심입니다.

!!! abstract "한 줄 정리"
    공격자는 패치를 '정답지'로 쓰고, IP를 쪼개 '평범한 손님'처럼 위장한다.

## 3. 블루팀/SOC 방어 및 탐지 전략 { #defence }

### 3.1. 예방적 아키텍처 (Preventive Controls) { #preventive-controls }

#### ① 공격표면관리 (ASM, Attack Surface Management) { #asm }

**공격표면**이란 "외부에서 공격할 수 있는 모든 지점"입니다. 집으로 치면 현관문, 창문, 차고 문, 개구멍까지 전부 포함됩니다. ASM은 이것들을 **빠짐없이 목록화하고, 필요 없는 문은 닫는 활동**입니다.

실무에서 자주 발견되는 '잊힌 문'들:

- 개발자가 테스트용으로 만들고 지우지 않은 서버 (`test.회사.com.au`, `dev-api.회사.com.au`)
- 서비스를 종료했지만 아직 살아 있는 옛날 API (`/api/v1/...`)
- 외부에 열려 있으면 안 되는 관리 포트 (원격 데스크톱 3389, 데이터베이스 3306 등)

**입문자가 시작할 수 있는 ASM 체크리스트**

- [ ] 우리 회사 도메인의 서브도메인 목록 만들기 (인증서 투명성 로그 검색 서비스인 crt.sh 등에서 우리 도메인 검색)
- [ ] 각 서브도메인이 누구 담당인지, 아직 필요한지 확인
- [ ] 외부에서 열려 있는 포트 목록과 "열려 있어야 하는 이유" 대조
- [ ] 이 작업을 한 번이 아니라 **정기적으로(예: 매주)** 반복

#### ② 긴급 패치 우선순위화 (ASD 기준) { #essential-eight-patching }

**Essential Eight**는 ASD가 2017년부터 권장해 온 8가지 핵심 보안 대책으로, 호주 기업·기관 보안의 기본 기준이었습니다. 8가지는 애플리케이션 통제, 애플리케이션 패치, Office 매크로 설정, 사용자 애플리케이션 강화, 관리자 권한 제한, 운영체제 패치, 다중 인증(MFA), 정기 백업입니다. 기존 Essential Eight는 인터넷에 노출된 서비스의 치명적 취약점을 **48시간 안에** 패치하라고 했습니다.

!!! info "2026년에 바뀐 두 가지"
    - **ASD Essentials:** 2026년 10월 15일, ASD는 Essential Eight의 후속 프레임워크인 **ASD Essentials**를 발표했습니다(엔터프라이즈 IT·OT·클라우드 장으로 구성). 전환 기간 동안은 규제기관이 바꾸기 전까지 Essential Eight 의무도 그대로 유효합니다.
    - **ISM 2026년 12월판:** 12월 3일 개정된 정보보안 매뉴얼(ISM)은 예전 패치 관련 통제 17개를 없애고, **시간 단위 대응 기한**으로 바꿨습니다.

**ISM 2026년 12월판의 취약점 대응 기한**

| 상황 | 자산 | 임시 완화 | 근본 조치(패치) |
|---|---|---|---|
| 우리 조직에 대한 **악용이 감지되거나 강하게 의심됨** | 모든 자산 | **1시간** | 24시간 |
| 작동하는 공격 코드가 있음 | 인터넷 노출 | **4시간** | 24시간 |
| 작동하는 공격 코드가 있음 | 그 외 | 24시간 | 48시간 |
| 공격 코드는 없지만 치명적(Critical) | 인터넷 노출 | **4시간** | 48시간 |
| 공격 코드는 없지만 치명적 | 그 외 | — | 7일 |
| 공격 코드 없음, 치명적 아님 | 인터넷 노출 | — | 7일 |
| 공격 코드 없음, 치명적 아님 | 그 외 | — | 2주 |

악용이 감지되거나 의심될 때는 영향받은 시스템에서 **침해 흔적(IoC)도 조사**해야 합니다. (출처: [ASD ISM 2026년 12월 변경 사항](https://www.cyber.gov.au/sites/default/files/2026-11/ISM%20December%202026%20changes%20(December%202026).pdf), 표 정리는 [Streamline](https://streamline.business/ism-december-2026-patching-timeframes/) 참고)

!!! question "왜 기한이 이렇게 짧아졌을까?"
    1.4절의 .NET 사례처럼, 패치가 나오고 몇 시간 만에 악용이 시작되는 일이 실제로 벌어지고 있기 때문입니다. 예전 "48시간 규칙"은 이제 인터넷 노출 자산의 **근본 조치** 기한이 되었고, 그 전에 **몇 시간 안에 임시 완화**부터 하라는 것이 새 기준입니다.

!!! tip "임시 완화(Mitigation)란?"
    패치를 바로 못 하더라도 공격 경로부터 막는 조치입니다. 예를 들어 ① 해당 기능 비활성화, ② WAF에 임시 차단 룰 추가, ③ 외부 접근을 VPN 뒤로 숨기기 등이 있습니다. 1시간·4시간 기한을 지키려면 **누가, 어떤 승인 절차로 임시 완화를 하는지** 미리 정해 두어야 합니다.

### 3.2. SOC 핵심 탐지 포인트 (Detection Engineering) { #detection-engineering }

AI 에이전트가 IP를 분산하고 속도를 늦추더라도, **HTTP 프로토콜과 TLS 암호화 연결 과정에는 자동화 도구 특유의 흔적**이 남습니다.

#### ① TLS 핑거프린트(JA3/JA4) 이상치 탐지 { #tls-fingerprint }

**먼저, TLS 핸드셰이크란?** HTTPS로 접속할 때 브라우저와 서버는 본격적인 대화 전에 <strong>"우리 어떤 방식으로 암호화할까?"</strong>를 정하는 인사를 나눕니다. 이것이 **TLS 핸드셰이크**이고, 이때 클라이언트가 먼저 보내는 메시지를 **Client Hello**라고 합니다. Client Hello에는 지원하는 TLS 버전, 암호화 방식 목록(Cipher Suites)과 그 **순서**, 확장 기능 목록(Extensions), 지원하는 타원곡선 종류 등이 들어 있습니다.

**핵심은 이 조합이 프로그램마다 다르다는 것입니다.** Chrome은 Chrome만의 조합, Python `requests`는 Python만의 조합, `curl`은 curl만의 조합을 보냅니다. 사람마다 악수할 때 손을 잡는 세기와 흔드는 횟수가 다른 것과 같습니다.

**JA3**는 이 조합을 한 줄로 이어 붙인 뒤 MD5 해시(32자리 문자열)로 만든 <strong>"TLS 지문"</strong>입니다.

![Client Hello에서 TLS 버전, 암호화 방식, 확장 기능, 타원곡선, 포인트 형식 다섯 값을 꺼낸다. 쉼표와 하이픈으로 한 줄 문자열을 만들고, MD5 해시를 거쳐 32자리 JA3 지문이 된다.](figures/ja3-fingerprint.svg)

**User-Agent 위조가 들키는 이유**

- **User-Agent**는 HTTP 요청 안에 들어가는 **자기소개 문장**입니다. "저는 Windows에서 돌아가는 Chrome 131입니다"라고 적혀 있죠. 이건 **텍스트 한 줄**이라 누구나 마음대로 바꿀 수 있습니다.
- 하지만 **TLS 지문**은 실제로 사용하는 프로그램(라이브러리)이 만들어 내는 것이라, User-Agent 문장만 바꿔서는 달라지지 않습니다.

![같은 요청 안에서 HTTP 계층의 User-Agent는 저는 Chrome 131입니다라고 말하지만, TLS 계층의 JA3/JA4는 python-requests의 지문을 보인다. 둘이 맞지 않으면 탐지 포인트이며, 오탐을 줄이려면 행위 분석과 함께 판단한다.](figures/ua-ja3-mismatch.svg)

비유하자면, 명찰에는 "의사"라고 적혀 있는데 병원 출입증 지문은 외부인으로 나오는 상황입니다.

**JA4는 왜 나왔나?** 2023년경부터 Chrome은 TLS 확장 기능의 **순서를 접속할 때마다 무작위로 섞기** 시작했습니다. 그러면 JA3 값이 매번 달라져서, 정상 Chrome 사용자도 "처음 보는 지문"처럼 보이는 문제가 생깁니다. **JA4**는 목록을 **정렬한 뒤** 지문을 만들어 이 문제를 해결하고, 사람이 읽기 쉬운 형식(예: `t13d1516h2_...`)을 씁니다. 새로 구축하는 환경이라면 **JA4를 우선 검토**하는 것이 좋습니다.

!!! warning "한계도 알아 두세요"
    - 공격자가 브라우저의 TLS 지문을 **흉내 내는 라이브러리**를 쓰면 JA3/JA4만으로는 구분이 어려워집니다.
    - 반대로 정상적인 사내 스크립트나 모니터링 도구도 Python/Go 지문을 가집니다.
    - 그래서 TLS 지문은 **단독 판단 근거가 아니라 여러 신호 중 하나**로 써야 합니다. 아래 ②번 행위 분석과 **반드시 함께** 보세요.

#### ② 비정상 API/URI 에러율 상관분석 { #error-rate }

**HTTP 상태 코드 기초**

| 코드 | 의미 | 쉬운 해석 |
|---|---|---|
| 200 | OK | "여기 있어요" (성공) |
| 301/302 | Redirect | "저쪽으로 가세요" |
| 401 | Unauthorized | "로그인하고 오세요" |
| 403 | Forbidden | "있긴 한데 당신은 못 봐요" |
| 404 | Not Found | "그런 거 없어요" |
| 429 | Too Many Requests | "너무 자주 오시네요" (속도 제한) |
| 500 | Server Error | "서버가 고장났어요" |

**정상 사용자 vs 자동화 정찰의 차이**

- 정상 사용자는 화면에 보이는 **링크를 클릭**하며 이동하므로, 존재하지 않는 주소(404)나 권한 없는 주소(403)를 연달아 요청할 일이 거의 없습니다.
- 또한 브라우저는 페이지 하나를 열 때 CSS, JavaScript, 이미지, favicon 같은 **부가 파일도 함께** 요청합니다.
- 반면 정찰 도구는 부가 파일 없이 `/admin`, `/.env`, `/api/v1/debug` 같은 **민감한 경로만 콕콕 찔러 보기** 때문에 4xx 에러가 몰려서 나옵니다.

**판단 기준:** 여러 IP에서 분산되어 들어오더라도 **같은 JA3/JA4 지문**을 가진 클라이언트들이 관리자 경로나 민감한 파일 경로에 대해 **높은 401/403/404 비율**을 보인다면 AI 분산 스캔을 의심합니다.

!!! danger "특히 위험한 신호"
    4xx 에러들 사이에 <strong>200(성공)</strong>이 섞여 있다면, 정찰 도구가 **뭔가를 찾아냈다**는 뜻일 수 있습니다. 이때는 우선순위를 즉시 높이세요.

### 3.3. 실무 텔레메트리 및 탐지 룰 아티팩트 { #artifacts }

!!! note "먼저 알아 둘 현실적인 전제"
    HTTPS 트래픽은 암호화되어 있기 때문에, 네트워크 중간에서 패킷만 보는 Zeek은 **TLS 지문(`ssl.log`)은 볼 수 있지만, 그 안의 URL·User-Agent·상태 코드(`http.log`)는 볼 수 없습니다.** 둘을 함께 보려면 ① TLS를 해독하는 지점(리버스 프록시, 로드밸런서, WAF) 뒤에서 수집하거나, ② TLS 지문과 HTTP 정보를 함께 기록해 주는 WAF/CDN 로그를 쓰는 등의 구성이 필요합니다. 아래 예시는 이런 **결합(enrichment)이 이미 되어 있다고 가정**한 것입니다.

#### ① 가상 로그 샘플 (Zeek `http.log` + `ssl.log` 결합 JSON) { #log-sample }

`User-Agent`를 최신 Chrome으로 위조했지만, 실제로는 Python 기반 자동화 에이전트가 민감한 API 경로를 탐색하다 `403` 에러를 유발한 로그 예시입니다.

```json
{
  "ts": "2026-12-10T14:22:05.112Z",
  "uid": "C8xK9p2L1mN4qR7t",
  "id.orig_h": "185.220.101.44",
  "id.resp_h": "10.0.10.25",
  "id.resp_p": 443,
  "method": "GET",
  "host": "api.target-corp.com.au",
  "uri": "/api/v2/internal/config.json",
  "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "status_code": 403,
  "ja3": "b32309a26951912be7dba376398abc3b",
  "ja3_known_client": "python-requests"
}
```

**필드별 읽는 법**

| 필드 | 뜻 | 이 로그에서 주목할 점 |
|---|---|---|
| `ts` | 이벤트 발생 시각 (UTC) | 시드니 시간으로 바꾸면 +10/+11시간 |
| `uid` | Zeek이 연결마다 붙이는 고유 ID | `http.log`와 `ssl.log`를 **이어 붙이는 열쇠** |
| `id.orig_h` | 출발지 IP (요청한 쪽) | Tor 출구 노드로 자주 보고되는 대역 → 평판 조회 필요 |
| `id.resp_h` / `id.resp_p` | 목적지 IP / 포트 | 내부 서버 10.0.10.25의 443(HTTPS) |
| `host` | 접속하려는 도메인 | 외부 공개 API 서버 |
| `uri` | 요청한 경로 | `/internal/config.json` — **이름부터 내부용**, 외부인이 알 이유가 없음 |
| `user_agent` | 자기소개 문장 | Chrome이라고 주장 |
| `status_code` | 서버 응답 | 403 — 존재는 하지만 차단됨 (경로가 실제로 있다는 정보 노출) |
| `ja3` | TLS 지문 | Python 계열 지문 |
| `ja3_known_client` | 지문을 알려진 목록과 대조한 결과 | **User-Agent(Chrome)와 불일치** ← 핵심 증거 |

!!! example "분석가의 사고 흐름"
    "Chrome이라더니 지문은 Python이네 → 내부용 설정 파일을 직접 찔렀네 → 403이니 파일은 존재한다는 뜻 → 같은 지문으로 다른 요청도 있었나?"

#### ② Splunk SPL 탐지 쿼리 { #spl-query }

단일 IP가 아닌 **JA3 해시 기준**으로 집계해 분산형 AI 스캔을 잡아내는 쿼리입니다.

!!! info "원본 쿼리에서 고친 점"
    원본은 `by uid, host`로 묶었는데, `ssl.log` 이벤트에는 `host` 필드가 없어서 http와 ssl 이벤트가 서로 다른 그룹으로 갈라지고, 그 결과 조건에 맞는 결과가 거의 나오지 않습니다. 또 연결(uid)마다 센 IP 수를 다시 더하면(`sum`) 같은 IP가 중복으로 세어집니다. 아래는 이를 고친 버전입니다.

```spl
index=zeek (sourcetype=zeek:http OR sourcetype=zeek:ssl) earliest=-1h
| eventstats values(ja3) as conn_ja3 by uid
| search sourcetype=zeek:http
| where isnotnull(conn_ja3)
| where match(user_agent, "Chrome/|Edg/|Firefox/|Safari/")
| lookup automation_ja3_list ja3 as conn_ja3 OUTPUT client_name
| where isnotnull(client_name)
| eval is_4xx = if(status_code>=400 AND status_code<500, 1, 0)
| stats count as total_requests, sum(is_4xx) as total_4xx, dc(id.orig_h) as src_ip_count, values(client_name) as client, values(uri) as sample_uris by conn_ja3, host
| eval error_ratio = round((total_4xx / total_requests) * 100, 2)
| where error_ratio > 60 AND total_requests > 15
| sort - error_ratio
| table host, conn_ja3, client, src_ip_count, total_requests, total_4xx, error_ratio, sample_uris
```

**한 줄씩 해설**

| 줄 | 하는 일 |
|---|---|
| 1 | 최근 1시간 동안의 Zeek HTTP 로그와 SSL 로그를 가져옵니다. |
| 2 | 같은 연결(uid)에 속한 SSL 이벤트의 JA3 값을 HTTP 이벤트에도 붙여 줍니다. (두 로그를 잇는 핵심 단계) |
| 3 | JA3가 붙었으니 HTTP 이벤트만 남깁니다. |
| 4 | JA3가 없는 연결(평문 HTTP 등)은 제외합니다. |
| 5 | User-Agent가 '브라우저'라고 주장하는 요청만 남깁니다. |
| 6 | 팀이 관리하는 **자동화 도구 JA3 목록**(CSV 룩업)과 대조해 도구 이름을 붙입니다. |
| 7 | 목록에 있는 자동화 지문만 남깁니다. → "브라우저라 주장하지만 지문은 자동화 도구"인 요청만 남음 |
| 8 | 4xx면 1, 아니면 0을 표시합니다. |
| 9 | **JA3 + 대상 호스트** 기준으로 묶어서 총 요청 수, 4xx 수, 서로 다른 출발지 IP 수를 셉니다. |
| 10 | 4xx 비율(%)을 계산합니다. |
| 11 | 에러율 60% 초과 + 요청 15건 초과만 경보 대상으로 남깁니다. |
| 12~13 | 에러율 높은 순으로 정렬해 표로 보여 줍니다. |

!!! tip "왜 룩업 테이블을 쓰나요?"
    해시 값을 쿼리에 직접 박아 두면, 새 도구가 나올 때마다 쿼리를 고쳐야 합니다. `automation_ja3_list.csv` 같은 파일(컬럼: `ja3`, `client_name`)을 따로 관리하면 쿼리는 그대로 두고 목록만 업데이트하면 됩니다.

!!! tip "`src_ip_count`가 핵심인 이유"
    이 값이 크면(예: 50개 이상) "같은 도구가 여러 IP로 흩어져서 들어왔다", 즉 **분산 스캔**이라는 강력한 증거가 됩니다. IP별 임계치로는 절대 볼 수 없는 숫자입니다.

#### ③ Sigma 룰 (YAML) — 범용 SIEM 적용용 { #sigma-rule }

**Sigma**는 탐지 룰을 특정 SIEM에 종속되지 않는 공통 형식(YAML)으로 쓰는 표준입니다. 한 번 써 두면 변환 도구로 Splunk, Elastic, Microsoft Sentinel 등의 쿼리로 바꿀 수 있습니다. <strong>"탐지 룰의 공용어"</strong>라고 생각하면 됩니다.

!!! info "원본 룰에서 고친 점"
    Sigma의 `proxy` 로그 분류에서 표준 필드 이름은 `c-useragent`(User-Agent), `sc-status`(상태 코드), `cs-host`(호스트)입니다. 원본의 `user_agent`, `status_code` 대신 표준 이름으로 바꾸었고, 날짜 형식도 최신 규격(`YYYY-MM-DD`)으로 맞췄습니다. `ja3`는 표준 필드가 아니므로 환경에 맞게 필드 매핑을 설정해야 합니다.

```yaml
title: Potential Automated AI Recon via User-Agent and TLS JA3 Mismatch
id: 7a9f3c1e-4b2d-4e8a-9c5f-1d2e3f4a5b6c
status: experimental
description: |
    Detects HTTP requests that claim to be a mainstream browser in the User-Agent
    while presenting a TLS JA3 fingerprint of a scripting library, combined with
    4xx client error responses. Requires logs enriched with the JA3 field.
references:
    - https://github.com/salesforce/ja3
    - https://github.com/FoxIO-LLC/ja4
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.reconnaissance
    - attack.t1595.002
logsource:
    category: proxy
    # Note: 'ja3' is not a standard proxy field.
    # Requires a TLS-terminating reverse proxy/WAF that logs JA3,
    # or Zeek http.log + ssl.log joined on uid.
detection:
    selection_browser_ua:
        c-useragent|contains:
            - 'Chrome/'
            - 'Edg/'
    selection_automation_ja3:
        ja3:
            - 'b32309a26951912be7dba376398abc3b' # course example: Python requests family
            - 'e7d705a3286e19ea42f587b344ee6865' # course example: Go net/http family
    selection_client_error:
        sc-status:
            - 401
            - 403
            - 404
    condition: all of selection_*
falsepositives:
    - Legitimate internal monitoring scripts or synthetic uptime checkers
    - Authorized vulnerability scanners (e.g., Qualys, Tenable)
level: medium
```

**구조 읽는 법**

| 항목 | 뜻 |
|---|---|
| `title` / `description` | 무엇을 탐지하는 룰인지 |
| `id` | 룰의 고유 번호(UUID). 버전 관리용 |
| `status: experimental` | 아직 검증 중인 룰 → 운영 투입 전 충분히 테스트 |
| `logsource` | 어떤 종류의 로그에 적용하는지 |
| `detection` | 조건들. `selection_*`은 각각의 조건 묶음 |
| `condition: all of selection_*` | 세 조건(브라우저 UA + 자동화 JA3 + 4xx)이 **모두** 맞아야 경보 |
| `falsepositives` | 정상인데 걸릴 수 있는 경우 (튜닝 힌트) |
| `level` | 심각도 |

!!! warning "해시 값 주의"
    위 JA3 값들은 **강의용 예시**입니다. 실제 Python `requests`나 Go 클라이언트의 JA3는 Python/OpenSSL/Go **버전에 따라 달라집니다.** 운영 환경에서는 반드시 자기 환경에서 직접 수집한 값([Lab 1-B](#lab-1b) 참고)이나 신뢰할 수 있는 위협 인텔리전스로 교체하세요.

**한 걸음 더: "횟수"는 Sigma 상관 룰로.** 위 기본 룰은 **요청 한 건 한 건**을 봅니다. 그런데 우리가 정말 잡고 싶은 것은 "같은 지문으로 **여러 번**" 에러가 나는 패턴이죠. Sigma 2.0의 **상관(Correlation) 룰**로 이런 집계를 표현할 수 있습니다.

```yaml
title: Repeated Browser-UA / Automation-JA3 Mismatch Errors per Host
correlation:
    type: event_count
    rules:
        - 7a9f3c1e-4b2d-4e8a-9c5f-1d2e3f4a5b6c
    group-by:
        - ja3
        - cs-host
    timespan: 1h
    condition:
        gte: 15
level: high
```

→ "1시간 안에 같은 JA3 + 같은 호스트 조합으로 위 룰이 15번 이상 걸리면 심각도 high로 경보"라는 뜻입니다.

#### ④ 오탐(False Positive) 튜닝 팁 { #fp-tuning }

**오탐**이란 정상 활동을 공격으로 잘못 판단하는 것입니다. 오탐이 많으면 분석가가 경보에 무뎌져서(경보 피로), 정작 진짜 공격을 놓치게 됩니다.

- **사내 헬스체크/모니터링 봇 예외 처리:** 사내 DevOps 팀이 Python으로 만든 서비스 상태 점검 스크립트가 이 룰에 걸릴 수 있습니다. 사내 모니터링 서버의 **고정 IP 대역**과 **전용 커스텀 헤더**(예: `X-Internal-HealthCheck`)를 **함께** 조건으로 걸어 예외 처리하세요. 헤더 하나만으로 예외를 주면 공격자도 그 헤더를 흉내 낼 수 있습니다.
- **검색엔진 크롤러 필터링:** Googlebot, Bingbot 등은 **역방향 DNS(rDNS) 조회**로 진짜 공식 크롤러인지 확인한 뒤 예외 처리합니다. User-Agent에 "Googlebot"이라고 적혀 있다는 것만으로 믿으면 안 됩니다. (이것도 텍스트 한 줄이라 위조할 수 있습니다.)
- **승인된 취약점 스캐너:** Qualys, Tenable 등 회사가 계약한 스캐너는 **스캔 일정과 출발지 IP**를 미리 공유받아 예외 목록에 넣습니다.

**튜닝 작업 순서 (입문자용)**

1. 룰을 **경보 없이 기록만 하는 모드**로 1~2주 돌려 봅니다.
2. 걸린 결과를 "진짜 의심 / 사내 정상 / 외부 정상"으로 분류합니다.
3. 사내 정상·외부 정상은 **가능한 한 좁은 조건**으로 예외 처리합니다. (예: "Python이면 전부 예외" ❌ → "모니터링 서버 IP + 전용 헤더 + 특정 경로만 예외" ✅)
4. 예외를 추가한 이유와 날짜를 **문서로 남깁니다.** 나중에 그 예외가 공격 통로가 되지 않도록 정기적으로 다시 검토합니다.

### 3.4. 경보가 울렸을 때: 초동 대응(Triage) 체크리스트 { #triage }

| 순서 | 확인할 것 | 왜? |
|---|---|---|
| 1 | 출발지 IP들의 평판 조회 (AbuseIPDB, VirusTotal, Tor 출구 노드 목록 등) | 이미 악성으로 알려진 곳인지 |
| 2 | 해당 JA3/JA4가 사내 자산·도구 목록에 있는가? | 사내 스크립트라면 오탐 |
| 3 | 요청한 경로 목록 확인 (`sample_uris`) | 민감 경로 위주라면 정찰 가능성 ↑ |
| 4 | 4xx 사이에 <strong>2xx(성공)</strong>가 섞여 있는가? | 섞여 있다면 무언가 노출됐을 수 있음 → **즉시 상향 보고** |
| 5 | 같은 지문이 **다른 호스트**도 두드리고 있는가? | 회사 전체를 훑고 있는지 확인 |
| 6 | 조치 제안: WAF에서 해당 지문에 차단 또는 챌린지(CAPTCHA) 적용, 노출된 경로 점검 요청 | 정찰 단계에서 킬체인 끊기 |
| 7 | 티켓에 근거(쿼리, 스크린샷, 시간대)를 남기고 선임에게 에스컬레이션 | 다음 분석가가 이어받을 수 있게 |

!!! abstract "한 줄 정리"
    노출을 줄이고(ASM) 빨리 막고 고치는 것(몇 시간 안에 임시 완화, 이후 패치)이 1순위, 그다음은 **"브라우저라고 말하지만 악수는 스크립트처럼 하는"** 접속을 지문과 행동으로 묶어서 잡는 것.

## 4. 실습 가이드 (Lab 1): 정상 트래픽 vs 자동화 정찰 지문 비교 { #lab-1 }

!!! danger "주의"
    모든 실습은 외부 인터넷이 아닌 <strong>본인의 로컬 가상 환경(localhost / 격리된 Docker 네트워크)</strong>에서만 수행해야 합니다. 허가받지 않은 시스템에 스캔을 보내는 것은 불법이 될 수 있습니다.

**실습 목표:** 로컬 테스트 웹 서버를 띄운 뒤, ① 일반 브라우저(정상)와 ② User-Agent를 위조한 Python 자동화 정찰 스크립트(무해한 시뮬레이션)의 트래픽 차이를 `tshark`(Wireshark의 명령줄 버전)로 캡처해 비교합니다.

### 사전 준비물 { #lab-prereqs }

| 도구 | 용도 | 설치 확인 명령 |
|---|---|---|
| Docker | 테스트 웹 서버 실행 | `docker --version` |
| tshark (Wireshark) | 패킷 캡처 | `tshark --version` |
| Python 3 + requests | 정찰 시뮬레이션 | `python3 -c "import requests; print(requests.__version__)"` |
| 웹 브라우저 | 정상 트래픽 생성 | — |

```bash
# Ubuntu/Debian 예시
sudo apt install -y tshark
pip install requests
```

| OS | 루프백 인터페이스 이름 |
|---|---|
| Linux | `lo` |
| macOS | `lo0` |
| Windows | WSL2(Ubuntu) 안에서 실습 권장 |

!!! info "루프백(loopback)이란?"
    내 컴퓨터가 자기 자신에게 보내는 트래픽이 지나가는 가상의 통로입니다. `127.0.0.1`(= localhost)로 보내는 모든 요청이 여기를 지나갑니다.

### Step 1: 테스트용 로컬 웹 서버 실행 (Docker) { #lab-step-1 }

```bash
docker run -d --name lab1-web -p 8080:80 nginx:alpine
```

- `-d`: 백그라운드로 실행
- `--name lab1-web`: 컨테이너 이름 지정 (나중에 지울 때 사용)
- `-p 8080:80`: 내 컴퓨터의 8080번 포트를 컨테이너의 80번 포트로 연결

**확인:** 브라우저에서 `http://localhost:8080`에 접속해 "Welcome to nginx!"가 보이면 성공입니다.

### Step 2: 패킷 캡처 시작 (별도 터미널) { #lab-step-2 }

**새 터미널 창**을 열고 루프백 인터페이스에서 HTTP 요청과 응답 코드를 실시간으로 봅니다. (macOS는 `-i lo0`)

```bash
tshark -i lo -f "tcp port 8080" -Y "http" -T fields -e ip.src -e http.request.method -e http.request.uri -e http.user_agent -e http.response.code
```

| 옵션 | 뜻 |
|---|---|
| `-i lo` | 루프백 인터페이스에서 캡처 |
| `-f "tcp port 8080"` | **캡처 필터**: 8080 포트 트래픽만 수집 |
| `-Y "http"` | **표시 필터**: 그중 HTTP 메시지만 화면에 출력 |
| `-T fields -e ...` | 필요한 칸(출발지 IP, 메서드, 경로, User-Agent, 응답 코드)만 골라서 출력 |

"권한이 없다(permission denied)"는 오류가 나면 `sudo tshark ...`로 실행하거나, 사용자를 `wireshark` 그룹에 추가하세요.

### Step 3-A: 정상 브라우저 트래픽 만들기 { #lab-step-3a }

브라우저에서 `http://localhost:8080`을 강력 새로고침(++ctrl+shift+r++ / ++cmd+shift+r++)합니다. tshark 화면에 다음과 비슷한 결과가 나옵니다.

```text
127.0.0.1   GET   /              Mozilla/5.0 ... Chrome/1xx.0.0.0 ...
127.0.0.1                                                              200
127.0.0.1   GET   /favicon.ico   Mozilla/5.0 ... Chrome/1xx.0.0.0 ...
127.0.0.1                                                              404
```

**관찰 포인트:** 브라우저는 페이지를 열면서 **자동으로 `/favicon.ico`(탭 아이콘)도 요청**합니다. 실제 웹사이트라면 CSS, JS, 이미지 요청도 줄줄이 따라옵니다. 이것이 "사람이 브라우저로 방문한" 자연스러운 모습입니다.

### Step 3-B: 무해한 자동화 정찰 시뮬레이션 스크립트 실행 { #lab-step-3b }

아래 코드를 `recon_sim.py`로 저장해 실행합니다. Chrome인 척 위장해 존재하지 않는 민감 경로들을 탐색합니다. **대상은 반드시 내 컴퓨터(127.0.0.1)로만** 두세요.

```python
import requests
import time

# Lab target: your own machine (localhost) only!
target = "http://127.0.0.1:8080"

# Spoofed browser header (only the self-description text says Chrome)
headers = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"
}

# Sensitive paths attackers commonly probe
paths = ["/", "/admin", "/.env", "/api/v1/users", "/backup.zip", "/config.json"]

print("[*] Starting automated recon simulation...")
for path in paths:
    resp = requests.get(f"{target}{path}", headers=headers, timeout=5)
    print(f"Path: {path:<15} | Status: {resp.status_code}")
    time.sleep(0.5)  # mimic a slow scan (0.5 s between requests)
```

```bash
python3 recon_sim.py
```

| 경로 | 공격자가 노리는 것 |
|---|---|
| `/admin` | 관리자 로그인 페이지 |
| `/.env` | 개발자가 실수로 올린 환경설정 파일 (DB 비밀번호, API 키 등이 들어 있는 경우가 많음) |
| `/api/v1/users` | 인증 없이 사용자 목록이 나오는 옛날 API |
| `/backup.zip` | 서버에 방치된 백업 파일 |
| `/config.json` | 설정 파일 |

### Step 4: 예상 출력 결과 및 분석 포인트 { #lab-step-4 }

```text
127.0.0.1   GET   /             Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          200
127.0.0.1   GET   /admin        Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          404
127.0.0.1   GET   /.env         Mozilla/5.0 ... Chrome/131.0.0.0
127.0.0.1                                                          404
...
```

요청 줄과 응답 줄이 따로 찍히는 이유는 tshark가 요청 패킷과 응답 패킷을 각각 한 줄씩 출력하기 때문입니다. 요청 줄에는 응답 코드 칸이 비고, 응답 줄에는 메서드·경로 칸이 빕니다.

**정상 vs 자동화 비교표 (직접 채워 보세요)**

| 관찰 항목 | 정상 브라우저 (3-A) | 정찰 스크립트 (3-B) |
|---|---|---|
| User-Agent | Chrome | Chrome (위조) |
| 부가 리소스 요청 (favicon, CSS 등) | 있음 | **없음** |
| 요청 간격 | 불규칙 (사람이 클릭) | **0.5초로 일정** |
| 요청 경로의 성격 | 화면에 링크된 곳 | **민감 경로 위주** |
| 4xx 비율 | 낮음 | **높음 (6건 중 5건)** |

**분석 확인:** `User-Agent`만 보면 둘 다 Chrome입니다. 하지만 행동을 보면 정찰 스크립트는 부가 리소스 요청 없이, 일정한 간격으로, 민감한 경로만 직접 호출하며 연속적인 `404`를 일으킵니다. 이번 실습은 평문 HTTP라 TLS 지문은 볼 수 없지만, HTTPS 환경이었다면 여기에 **JA3/JA4 불일치**까지 증거로 더해집니다. 이것을 직접 확인하는 것이 Lab 1-B입니다.

### Step 5: 실습 환경 정리 { #lab-step-5 }

```bash
docker rm -f lab1-web
```

tshark는 ++ctrl+c++로 종료합니다.

### Lab 1-B (심화 / 과제): HTTPS에서 TLS 지문 직접 비교하기 { #lab-1b }

**목표:** 같은 User-Agent를 쓰더라도 브라우저, `curl`, Python의 **TLS 지문이 서로 다르다**는 것을 직접 확인합니다. 3.3절에서 "해시 값은 자기 환경에서 직접 수집하라"고 한 바로 그 작업입니다.

!!! note "권장 환경"
    Wireshark/tshark **4.2 이상** (JA4 필드 지원). 버전이 낮으면 JA3만 출력될 수 있습니다.

**① 테스트용 인증서 만들고 HTTPS 서버 실행**

```bash
mkdir -p ~/lab1-tls && cd ~/lab1-tls
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 1 -subj "/CN=localhost"
openssl s_server -accept 8443 -cert cert.pem -key key.pem -www
```

`-www` 옵션은 접속하면 간단한 상태 페이지를 돌려주는 테스트용 HTTPS 서버를 띄웁니다.

**② 별도 터미널에서 Client Hello만 캡처** (macOS는 `-i lo0`)

```bash
tshark -i lo -f "tcp port 8443" -Y "tls.handshake.type == 1" -T fields -e frame.time_relative -e tls.handshake.ja3 -e tls.handshake.ja4
```

`tls.handshake.type == 1`은 "Client Hello 메시지만"이라는 뜻입니다.

**③ 세 가지 클라이언트로 각각 2~3번씩 접속**

```bash
# (1) Browser: open https://localhost:8443 → accept the certificate warning (Advanced → Proceed)

# (2) curl (User-Agent spoofed as Chrome)
curl -sk -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" https://localhost:8443/ -o /dev/null

# (3) Python requests (User-Agent spoofed as Chrome)
python3 -c "import requests, urllib3; urllib3.disable_warnings(); requests.get('https://localhost:8443/', headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36'}, verify=False)"
```

`-k`와 `verify=False`는 직접 만든 테스트 인증서를 신뢰하도록 하는 실습용 옵션입니다. 실제 서비스에서는 쓰지 마세요.

**④ 결과 기록표**

| 클라이언트 | JA3 (접속할 때마다 같은가?) | JA4 (접속할 때마다 같은가?) |
|---|---|---|
| 브라우저 (Chrome/Edge) | | |
| curl | | |
| Python requests | | |

**예상 관찰 결과**

- 세 클라이언트 모두 User-Agent는 Chrome이지만, **curl과 Python의 지문은 브라우저와 다릅니다.**
- Chrome/Edge는 접속할 때마다 **JA3가 바뀌지만 JA4는 그대로**일 가능성이 높습니다. 3.2절에서 배운 "확장 순서 무작위화"와 "JA4가 나온 이유"를 직접 확인하는 순간입니다.
- curl과 Python은 같은 버전이라면 매번 **같은 값**이 나옵니다. 여기서 얻은 값이 여러분 환경의 <strong>"자동화 도구 지문 목록"</strong>의 출발점입니다.

**⑤ 정리:** 서버 터미널에서 ++ctrl+c++, 필요하면 `rm -rf ~/lab1-tls`.

### 실습 문제 해결 { #troubleshooting }

| 증상 | 원인 / 해결 |
|---|---|
| tshark에 아무것도 안 찍힘 | 인터페이스 이름 확인 (`tshark -D`로 목록 보기), macOS는 `lo0` |
| `permission denied` | `sudo` 사용 또는 `wireshark` 그룹 추가 후 재로그인 |
| `port is already allocated` | 8080을 다른 프로그램이 사용 중 → `-p 8081:80`으로 바꾸고 스크립트도 수정 |
| `ModuleNotFoundError: requests` | `pip install requests` |
| JA4 칸이 비어 있음 | Wireshark 버전이 낮음 → 4.2 이상으로 업데이트 |
| 브라우저 결과가 안 보임 | 브라우저가 이전 연결을 재사용 중 → 시크릿 창으로 다시 접속 |

## 5. 마무리 점검: 실무 시나리오 퀴즈 { #quiz }

**Q1. AI 기반 공격자가 기존 WAF의 '단일 IP당 분당 요청 수 제한(Rate Limiting)'을 우회하기 위해 주로 사용하는 정찰 방식은 무엇인가요?**

- A) 단일 고성능 서버에서 초당 10,000회 SYN Flood 전송
- B) 다수의 프록시/클라우드 IP에 분산하여 저속(Low-and-Slow)으로 맞춤형 경로 탐색
- C) 모든 패킷의 출발지 IP를 `127.0.0.1`로 변조
- D) 평문 Telnet 프로토콜만 집중 스캔

**Q2. SOC 분석가가 Zeek 로그를 분석하던 중 `User-Agent`는 최신 Edge 브라우저인데, `ssl.log`의 JA3 해시가 `python-requests` 라이브러리로 식별되었습니다. 이 현상이 의미하는 바는?**

- A) 사용자의 Windows 운영체제가 업데이트되지 않았다.
- B) 정상적인 사내 웹 브라우저 트래픽이다.
- C) 자동화 스크립트 또는 AI 에이전트가 탐지를 피하기 위해 HTTP 헤더를 위조했을 가능성이 높다.
- D) 웹 서버의 SSL 인증서가 만료되었다.

**Q3. 최근 대형 침해 사고의 배경으로 거론되는 'Time-to-Exploit 단축'에 대응하기 위한 블루팀의 가장 효과적인 예방 전략은?**

- A) 모든 직원의 비밀번호를 매주 변경한다.
- B) 외부 인터넷에 노출된 자산(ASM)을 최소화하고, 치명적 취약점은 몇 시간 안에 임시 완화한 뒤 48시간 안에 패치한다.
- C) 방화벽 로그 저장 기간을 1일로 줄인다.
- D) 내부망 PC의 바탕화면 배경을 통일한다.

**Q4. 정상적인 Chrome 사용자인데도 접속할 때마다 JA3 해시가 계속 바뀌는 현상이 관찰되었습니다. 가장 적절한 해석과 대응은?**

- A) 사용자가 해킹당했으므로 즉시 계정을 잠근다.
- B) Chrome이 TLS 확장 순서를 무작위로 섞기 때문이며, 확장을 정렬해 계산하는 JA4 사용을 검토한다.
- C) 네트워크 장비가 고장 났으므로 교체한다.
- D) JA3는 쓸모없으므로 TLS 지문 분석을 완전히 중단한다.

**Q5. 새로 배포한 탐지 룰이 매일 아침 사내 DevOps 팀의 Python 헬스체크 스크립트를 경보로 잡고 있습니다. 가장 적절한 조치는?**

- A) 룰 자체를 비활성화한다.
- B) User-Agent에 "health"가 들어가면 모두 예외 처리한다.
- C) 모니터링 서버의 고정 IP 대역과 전용 커스텀 헤더를 함께 조건으로 하는 좁은 예외를 추가하고, 그 이유를 문서화한다.
- D) DevOps 팀에 스크립트 사용을 금지시킨다.

??? success "정답 및 해설 (펼치기)"
    **Q1 정답: B**
    AI 에이전트는 수백 개 IP에 요청을 나눠서, IP 하나하나는 임계치 아래에 머물게 만듭니다. 그래서 IP 단위가 아니라 TLS 지문(JA3/JA4)이나 행위 패턴으로 묶어서 봐야 합니다.
    *오답 풀이:* A는 너무 시끄러워서 오히려 바로 차단됩니다. C처럼 출발지를 127.0.0.1로 바꾸면 응답을 돌려받을 수 없어 정찰이 성립하지 않습니다. D는 Rate Limiting 우회와 관계가 없습니다.

    **Q2 정답: C**
    User-Agent는 텍스트 한 줄이라 쉽게 위조되지만, TLS 핸드셰이크에서 만들어지는 지문(JA3)은 실제 사용한 프로그램의 특성을 드러냅니다. 둘이 맞지 않는다는 것 자체가 위장의 증거입니다.
    *오답 풀이:* A와 D는 TLS 지문 불일치와 무관합니다. B는 정상 Edge라면 브라우저 지문이 나와야 하므로 맞지 않습니다. (단, 사내 스크립트일 가능성은 3.4절 체크리스트 2번으로 확인해야 합니다.)

    **Q3 정답: B**
    패치가 공개되면 공격 코드가 빠르게 뒤따르므로, 불필요한 외부 노출을 줄이고(ASM) 인터넷에 노출된 장비의 치명적 취약점은 몇 시간 안에 임시 완화하고 48시간 안에 패치하는 것(ASD ISM 2026년 12월판 기준)이 최우선 방어선입니다.
    *오답 풀이:* A는 Time-to-Exploit과 관계가 적습니다. C는 오히려 사고 조사를 불가능하게 만듭니다. D는 보안과 무관합니다.

    **Q4 정답: B**
    Chrome은 지문이 고정되는 것을 막으려고 TLS 확장 순서를 섞습니다. JA4는 목록을 정렬한 뒤 계산하므로 같은 브라우저라면 안정적인 값을 줍니다.
    *오답 풀이:* A는 정상 동작을 공격으로 오판한 것입니다. D는 과잉 반응입니다. JA3는 여전히 자동화 도구 식별 등에 쓸모가 있고, 한계를 알고 보완하면 됩니다.

    **Q5 정답: C**
    예외는 최대한 좁게 걸어야 공격자가 악용할 틈이 줄어듭니다. IP와 헤더를 함께 조건으로 걸고, 왜 예외를 줬는지 기록해 두면 나중에 재검토할 수 있습니다.
    *오답 풀이:* A는 진짜 공격까지 놓치게 됩니다. B는 공격자가 User-Agent에 "health"만 넣으면 통과하게 됩니다. D는 업무를 막는 비현실적인 조치입니다.

## 부록 A. 용어집 { #glossary }

| 용어 | 쉬운 설명 |
|---|---|
| **0-day (제로데이)** | 제조사도 모르는, 패치가 없는 취약점 |
| **4xx 에러** | 클라이언트 쪽 문제로 요청이 실패했다는 응답 (401, 403, 404 등) |
| **ASD** | Australian Signals Directorate, 호주신호정보국. 호주의 사이버 보안 총괄 기관 |
| **ASM** | Attack Surface Management, 공격표면관리. 외부에 노출된 모든 자산을 찾고 관리하는 활동 |
| **C2 (Command & Control)** | 공격자가 감염된 시스템을 원격 조종하는 통로 |
| **Diff (디프)** | 두 버전의 코드에서 바뀐 부분만 보여 주는 것 |
| **Essential Eight** | ASD가 2017년부터 권장해 온 8가지 핵심 보안 대책. 2026년 10월 ASD Essentials로 이어짐 |
| **ASD Essentials** | 2026년 10월 발표된 Essential Eight의 후속 프레임워크 (엔터프라이즈 IT·OT·클라우드) |
| **ISM** | Information Security Manual. ASD가 정기적으로 개정하는 정보보안 통제 지침 |
| **JA3** | TLS Client Hello 정보를 MD5 해시로 만든 클라이언트 지문 |
| **JA4** | JA3의 후속. 목록을 정렬해 계산하고 사람이 읽기 쉬운 형식의 지문 |
| **LLM** | Large Language Model, 거대언어모델 |
| **MITRE ATT&CK** | 공격자의 기술을 번호로 정리한 전 세계 공용 사전 |
| **N-day (엔데이)** | 공개되고 패치도 나왔지만 아직 적용 안 된 곳이 남은 취약점 |
| **OSINT** | Open Source Intelligence. 공개된 정보를 모아 분석하는 것 |
| **PoC** | Proof of Concept, 개념증명. "이 취약점이 실제로 통한다"를 보여 주는 시험 코드 |
| **Rate Limiting** | 일정 시간 안의 요청 횟수를 제한하는 것 |
| **rDNS** | 역방향 DNS. IP 주소로 도메인 이름을 거꾸로 찾는 조회 |
| **Sigma** | SIEM 종류에 상관없이 쓸 수 있는 탐지 룰 공통 형식 |
| **SIEM** | 여러 장비의 로그를 모아 검색·분석·경보하는 시스템 |
| **SOC** | Security Operations Center, 보안관제센터 |
| **SPL** | Splunk Processing Language, Splunk의 검색 언어 |
| **TLS 핸드셰이크** | 암호화 통신을 시작하기 전 암호화 방식을 정하는 '인사' 과정 |
| **Time-to-Exploit** | 취약점 공개부터 실제 공격 코드 등장까지 걸리는 시간 |
| **User-Agent** | HTTP 요청에 담기는 '저는 어떤 브라우저입니다'라는 자기소개 문장 |
| **WAF** | Web Application Firewall, 웹 공격을 막는 방화벽 |
| **Zeek** | 네트워크 트래픽을 분석해 종류별 로그(`http.log`, `ssl.log` 등)를 만들어 주는 오픈소스 도구 |
| **오탐 (False Positive)** | 정상 활동을 공격으로 잘못 판단하는 것 |
| **임계치 (Threshold)** | "이 숫자를 넘으면 경보"라는 기준 값 |
| **킬체인 (Kill Chain)** | 공격이 거치는 단계를 순서대로 정리한 모델 |
| **패치 디핑 (Patch Diffing)** | 패치 전후 코드를 비교해 원래 취약점을 알아내는 기법 |

## 부록 B. 강사용 진행 가이드 (60분) { #instructor-guide }

| 시간 | 내용 | 비고 |
|---|---|---|
| 00–05분 | 0장 학습 목표, 1.1 드론 비유 | 청중에게 "최근 들은 해킹 뉴스" 질문으로 시작 |
| 05–15분 | 1.2 킬체인, 1.3 N-day, 1.4 Time-to-Exploit과 호주 사례 | 사례는 강의 직전 최신 보도 재확인, "AI 경고"와 "개별 사고 원인"을 구분해서 설명 |
| 15–25분 | 2장 공격 전략 (패치 디핑 예시 코드, 분산 스캔 그림) | 분산 스캔 숫자를 칠판에 직접 계산 |
| 25–40분 | 3장 방어·탐지 (ISM 대응 기한, JA3/JA4, 로그 읽기, SPL/Sigma 개요) | 쿼리는 한 줄씩 깊게 들어가기보다 흐름 위주로 |
| 40–55분 | Lab 1 (Step 1~5) | 사전에 Docker 이미지 미리 받아 두기 (`docker pull nginx:alpine`) |
| 55–60분 | 퀴즈 Q1~Q5, 질의응답 | Lab 1-B는 과제로 안내 |

## 참고 자료 { #references }

- [ASD — Information Security Manual December 2026 changes](https://www.cyber.gov.au/sites/default/files/2026-11/ISM%20December%202026%20changes%20(December%202026).pdf)
- [Streamline — The December 2026 ISM vulnerability timeframes, in one table](https://streamline.business/ism-december-2026-patching-timeframes/)
- [Microsoft Source Asia — Security fundamentals are now on AI time (ASD 12월 3일 경고 언급)](https://news.microsoft.com/source/asia/2026/12/10/security-fundamentals-are-now-on-ai-time/)
- [iTWire — ASD statement on active exploitation of a .NET vulnerability](https://itwire.com/business-it-news/security/asds-acsc-the-patch-now-people-has-issued-a-new-statement-as-hackers-hit-australian-net-servers)
- [ABC News — Australia Post hack exposes data of 5 million Australians (2026-12-08)](https://www.abc.net.au/news/2026-12-08/australia-post-hack-exposes-data-of-5-million-australians/107477284)
- [BleepingComputer — Australia Post discloses data breach affecting 5 million customers](https://www.bleepingcomputer.com/news/security/australia-post-discloses-data-breach-affecting-5-million-customers/)
- [Reuters via WHTC — Australia's Megaport says 5 of 20 servers compromised (2026-12-09)](https://whtc.com/2026/12/08/australias-megaport-says-20-servers-accessed-in-cybersecurity-incident/)
- [Al Jazeera — Cyberattacks hit Australia's top grocer as AI-enabled hacks mount (2026-12-09)](https://www.aljazeera.com/news/2026/12/9/cyberattacks-hit-australias-top-grocer-as-ai-enabled-hacks-mount)
- [Yahoo News — Australia warns of 'new era' in cyberattacks (2026-12-10)](https://www.yahoo.com/news/world/articles/australia-warns-era-cyberattacks-11-063913567.html)
- [ASD — Essential Eight maturity model and ISM mapping](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model-ism-mapping)
- [ASD — Patching applications and operating systems](https://www.cyber.gov.au/sites/default/files/2026-10/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf)
- [JA3 (Salesforce)](https://github.com/salesforce/ja3)
- [JA4+ (FoxIO)](https://github.com/FoxIO-LLC/ja4)
- [MITRE ATT&CK T1595.002 — Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [Woolworths Group 사이버 사고 공지](https://woolworthsgroup.com.au/au/en/cyber-incident.html)
- [BleepingComputer — Woolworths discloses data breach affecting up to 14 million Australians (2026-12-04)](https://bleepingcomputer.com/news/security/woolworths-discloses-data-breach-affecting-14-million-australians)
- [The New Daily — Woolies, Dan's, Monash IVF: Can Aussie businesses protect customer data? (2026-12-07)](https://www.thenewdaily.com.au/themoneyedition/ai-and-technology/2026/12/07/wooloworths-dan-murphys-monash-ivf-can-aussie-businesses-protect-customer-data)
- [Huntress — Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Tenable — CVE-2026-142748 (NemesIIS) FAQ](https://securityboulevard.com/2026/12/cve-2026-142748-nemesiis-frequently-asked-questions-about-remote-code-execution-in-microsoft-iis-and-asp-net-framework/)
