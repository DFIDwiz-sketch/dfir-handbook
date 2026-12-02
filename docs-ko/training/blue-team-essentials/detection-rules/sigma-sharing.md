---
title: "Sigma로 분석 규칙 공유하기 — 로그 규칙이 왜 옮겨 다니지 못하나, 규칙 형식, 탐지와 조건, SIEM 쿼리로 변환, 자동화된 공유"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - sigma
  - siem
---

# Sigma로 분석 규칙 공유하기 — 로그 규칙이 왜 옮겨 다니지 못하나, 규칙 형식, 탐지와 조건, SIEM 쿼리로 변환, 자동화된 공유 { #sigma-sharing }

!!! abstract "이 페이지에서 다루는 것"
    앞의 두 페이지는 좋은 탐지를 쓰는 이야기였습니다. 무엇을 시험할지, 어떤 발동 모양을 쓸지. 이 페이지는 좋은 규칙이 생긴 **다음** — 또는 다른 누군가가 가진 좋은 규칙을 가져오고 싶을 때 — 의 이야기입니다. 먼저 네트워크 시그니처(Snort/Suricata)와 파일 시그니처(YARA)는 매일 공유되는데, 로그 탐지는 왜 거의 공유되지 못했는지 설명합니다. 이유는 셋입니다. <strong>필드 이름이 다르고, 데이터 소스와 형식이 다르고, 공통 언어가 없었기</strong> 때문입니다. 이어서 로그 이벤트용 공개·벤더 중립 규칙 형식인 **Sigma**를 소개하고, 완성된 규칙 하나를 **한 줄씩** 뜯어봅니다. 메타데이터, <strong>로그 소스(log source)</strong>(category, product, service), <strong>탐지(detection)</strong>(선택 블록, 목록, 수식어), <strong>조건(condition)</strong> 논리. 예제 탐지 세 개 — 관리 공유 접근(Windows **5140**), 백신 시그니처 키워드, PsExec 방식의 서비스 생성(**7045**, **7036**, Sysmon **1**) — 를 샘플 이벤트에 대어 봅니다. 그다음 지금 쓰는 도구(sigma-cli와 pySigma)로 Splunk와 Elasticsearch 쿼리로 **실제로 변환한 결과**를 보고, <strong>처리 파이프라인(processing pipeline)</strong>이 일반 필드 이름을 우리 필드 이름으로 어떻게 바꾸는지, 무차별 대입을 잡는 **상관 규칙(correlation rule)**, 그리고 위협 인텔리전스 플랫폼과 "코드로서의 탐지" 파이프라인으로 규칙 공유를 자동화하는 법을 봅니다. 마지막으로 분석 규칙 설계 섹션 전체를 정리하고, 2026년 관점과 확인 문제로 마무리합니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Saltbush Freight), 호스트 이름, 계정, 인덱스·필드 이름, ID와 모든 수치는 설명용 가상 값(`.example`, 문서용·사설 IP)입니다. 변환된 쿼리는 sigma-cli 3.x로 실제로 만든 결과이며, 버전에 따라 모양이 조금 다를 수 있습니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. 네트워크 탐지와 파일 탐지는 쉽게 옮겨 다닙니다. 누구에게나 똑같이 보이니까요. 패킷은 패킷이고 파일은 파일입니다. 로그 탐지는 그렇지 못했습니다. **같은 이벤트**가 **다른 필드 이름**으로, **다른 에이전트와 형식**을 거쳐, 자기만의 쿼리 언어를 가진 **다른 SIEM**에 들어가기 때문입니다.
2. **Sigma**는 로그 이벤트를 위한 공개·범용 규칙 형식입니다. Snort/Suricata 규칙이 트래픽에, YARA 규칙이 파일에 해 주는 일을 로그에 해 줍니다. 논리는 한 번만 쓰고, 변환기가 도구마다 쿼리로 바꿔 줍니다.
3. Sigma 규칙은 평문 **YAML** 파일이고 네 부분으로 되어 있습니다. **메타데이터**(title, id, status, description, author, tags, level…), **logsource**(category / product / service), **detection**(이름 붙인 필드 값 선택 블록), **condition**(그것들을 묶는 논리).
4. 한 선택 블록 안에서 서로 다른 필드는 **AND**, 목록 안의 값들은 **OR**입니다. `|contains`, `|endswith`, `|re`, `|cidr` 같은 <strong>수식어(modifier)</strong>가 값이 일치하는 방식을 바꿉니다. 조건에는 `and`, `or`, `not`, 괄호, `1 of …`, `all of …`를 씁니다.
5. 변환은 두 층입니다. <strong>백엔드(backend)</strong>가 논리를 쿼리 언어(Splunk SPL, Elasticsearch Lucene/EQL/ES|QL 등)로 바꾸고, **처리 파이프라인**이 Sigma의 일반 필드 이름과 로그 소스를 **우리** 필드 이름과 인덱스에 맞춥니다. 파이프라인은 우리 SOC만 쓸 수 있는 부분입니다.
6. 옛 변환기 **sigmac**은 은퇴했습니다. 지금은 **pySigma**(파이썬 라이브러리)와 **sigma-cli**(`sigma convert -t <대상> -p <파이프라인> rule.yml`)를 씁니다.
7. Sigma의 부수 효과는 공유만큼 중요합니다. 필드 이름에 대한 <strong>부족 지식(tribal knowledge)</strong>을 없애고, 분석가가 첫날부터 규칙을 쓸 수 있게 하고, 태그로 **ATT&CK 커버리지**를 셀 수 있게 하고, Git·코드 리뷰·테스트에 자연스럽게 들어맞습니다(**코드로서의 탐지(detection as code)**).
8. 공유된 규칙은 자동으로 도착할 수 있습니다(예: MISP 같은 위협 인텔리전스 플랫폼의 Sigma 객체). 하지만 경보를 울리게 하기 전에 모든 규칙은 **검토, 필드 매핑 확인, 우리 데이터에서의 과거 시험**을 거쳐야 합니다.

## SOC에서 왜 중요한가 { #why }

모든 SOC가 같은 공격자 행동에 대한 탐지를 씁니다. PsExec 방식의 횡적 이동, 자격 증명 덤프, 수상한 PowerShell, 지워진 로그. 공통 언어가 없으면 팀마다 규칙을 하나하나 새로 발명하고, 각자 실수를 하고, 그 지식은 한 SIEM 안에, 한 사람 머릿속에 갇혀 있습니다. 그 사람이 떠나거나 SIEM을 바꾸면 규칙을 다시 만들어야 합니다.

Sigma는 분석가인 여러분에게 세 가지를 실제로 바꿔 줍니다. 첫째, 경험 많은 엔지니어가 어떤 기법을 어떻게 탐지하는지 읽고 배울 수 있는, 그리고 우리 환경에 맞게 고쳐 쓸 수 있는 거대한 공개 규칙 모음이 생깁니다. 둘째, Sigma 규칙이 들어 있는 위협 보고서는 며칠이 아니라 몇 분 만에 동작하는 검색으로 바뀝니다. 셋째, 우리 규칙이 옮길 수 있고 검토할 수 있는 텍스트 파일이 됩니다. SIEM을 바꿔도 살아남고, 자동으로 시험할 수 있고, "우리 규칙 중 횡적 이동을 다루는 게 몇 개지?" 같은 질문에 일주일짜리 엑셀 작업이 아니라 명령 한 줄로 답할 수 있습니다.

## 로그 분석 규칙은 왜 공유하기 어려운가 { #why-hard }

### 패킷과 파일은 어디서나 같지만, 로그는 아니다 { #same-everywhere }

연구자가 Suricata 규칙을 공개하면 세상의 모든 센서가 같은 패킷 바이트를 읽으니 그 규칙은 어디서나 통합니다. YARA 규칙도 파일의 바이트가 똑같으니 어느 복사본에서나 통합니다. 로그 이벤트는 다릅니다. 로그는 일어난 일에 대한 **설명**이고, 제품·에이전트·SIEM마다 자기 말로 설명합니다.

요리법을 생각해 보세요. "양파 200 g을 볶는다"는 어느 부엌에서나 됩니다. 양파는 양파니까요. 이게 패킷·파일 시그니처입니다. 이제 "둘째 칸 왼쪽에서 세 번째 병을 꺼낸다"라고 쓴 요리법을 상상해 보세요. 그걸 쓴 부엌에서만 통합니다. SIEM 규칙 상당수가 이렇게 쓰여 있습니다. 한 배포 환경에만 있는 인덱스 이름, 필드 이름, 파싱 선택을 가리키니까요.

### 걸림돌 1 — 같은 SIEM이라도 필드 이름이 다르다 { #field-names }

다음은 **같은** Windows 이벤트 — **5140**, "네트워크 공유 개체에 접근함" — 이 세 조직에서 어떻게 보일 수 있는지입니다. 5140은 누군가 공유 폴더에 연결할 때 파일 서버에 기록되고, 공유 이름, 계정, 출발지 주소를 남깁니다. 공격자에게 왜 중요하냐면, `ADMIN$`이나 `C$`에 연결하는 게 수많은 원격 실행 도구의 첫 단계이고, 다른 컴퓨터로 악성 파일을 복사하는 첫 단계이기 때문입니다(**T1021.002**, Remote Services: SMB/Windows Admin Shares).

| 의미 | A사 (Splunk, Windows 애드온) | B사 (Elastic, Winlogbeat → ECS) | C사 (에이전트로 syslog 전송, 자체 파싱) |
| --- | --- | --- | --- |
| 이벤트 ID | `EventCode=5140` | `event.code: 5140` | `evt_id=5140` |
| 공유 이름 | `ShareName` | `winlog.event_data.ShareName` | `share` |
| 계정 | `SubjectUserName` / `user` | `user.name` | `user` |
| 출발지 IP | `IpAddress` / `src` | `source.ip` | `src_ip` |
| 저장 위치 | `source="WinEventLog:Security"` | `winlog.channel: Security` | `index=wineventlog` |

A사용으로 쓴 규칙은 `EventCode`와 `ShareName`을 가리킵니다. B사 검색창에 붙여 넣으면 문법부터 맞지 않고, 손으로 옮기면 엉뚱한 필드를 써서 아무 소리 없이 영영 안 걸릴 수도 있습니다.

### 걸림돌 2 — 데이터 소스와 형식이 다르다 { #formats }

SIEM에 닿기도 전에, 이벤트는 XML(Windows 기본 이벤트 전달), JSON(Winlogbeat, 여러 클라우드 에이전트), 또는 한 줄짜리 syslog(NXLog 같은 에이전트)로 수집될 수 있습니다. 수집기가 어떤 필드를 파싱할지, 이름을 뭐라고 붙일지, `%%1537` 같은 값을 글자로 풀지, 중첩 필드를 `EventData.ShareName`으로 둘지 그냥 `ShareName`으로 둘지를 정합니다. 어떤 조직은 5140이 시끄럽다고 아예 수집하지 않으니, 그걸 기대는 규칙은 거기서 절대 울릴 수 없습니다.

### 걸림돌 3 — 공통 언어도 없고, 만들 동기도 없다 { #no-language }

SIEM마다 쿼리 언어도, 규칙 내보내기 형식도 따로입니다. 한 벤더의 규칙을 다른 제품에 들여오는 건 그냥 안 됩니다. 벤더들은 이걸 고칠 이유가 별로 없습니다. 규칙이 제품 사이를 자유롭게 오가면 고객도 쉽게 떠날 수 있으니까요. 그래서 오랫동안 로그 탐지 논리는 말로 공유됐습니다("서비스 이름이 PSEXESVC인 7045를 찾아라"). 그리고 모두가 그걸 다시 타이핑했습니다.

## Sigma: 로그 탐지를 위한 공통 언어 { #sigma }

**Sigma**는 Florian Roth와 Thomas Patzke가 시작했고 지금은 GitHub의 SigmaHQ 커뮤니티가 관리하는 오픈소스 프로젝트입니다. 스스로를 짧게 소개하는 말이 "Snort가 네트워크 트래픽에, YARA가 파일에 하는 일을 로그 파일에 하겠다"입니다. Sigma가 정하는 것은 세 가지입니다.

- **규칙 형식** — "이런 종류의 로그에서, 이 필드들이 이런 값인 이벤트를 찾아라"를 말하는 범용적이고 사람이 읽기 쉬운 방법
- **변환 도구** — 규칙을 특정 SIEM이나 도구의 쿼리로 바꿔 줌
- **공개 규칙 저장소** — 커뮤니티가 검토한 규칙 수천 개, 로그 소스별로 정리되고 ATT&CK 기법 태그가 붙어 있음

부엌 비유로 돌아가면, Sigma는 요리법을 재료 이름으로 씁니다("양파", "Security 로그의 공유 이름"). 그리고 부엌마다 번역 카드를 줍니다("이 부엌에서 양파는 3번 병"). 요리사(분석가)는 요리법을 한 번만 쓰고, 번역 카드(처리 파이프라인)는 병이 어디 있는지 아는 사람이 부엌마다 한 번 씁니다.

이걸로 얻는 것:

- **재사용과 공유.** 규칙 하나를 지원되는 어느 SIEM으로든 변환할 수 있고, 다른 조직과, 위협 보고서로, 위협 인텔리전스 플랫폼으로 나눌 수 있습니다.
- **부족 지식이 줄어듦.** 지금은 SIEM에서 쓸 만한 규칙을 쓰려면 어느 인덱스, 어느 sourcetype, 어느 필드에 값이 있는지 정확히 알아야 하는 경우가 많습니다. 그 지식은 엔지니어 한두 명에게만 있죠. Sigma에서는 한 사람이 필드 매핑을 관리하고, 나머지는 모두 범용 언어로 규칙을 씁니다.
- **첫날부터 생산적.** Sigma를 아는 분석가는 새 직장에서도 바로 규칙을 쓸 수 있습니다. 환경별 세부 사항은 파이프라인에 들어 있으니까요.
- **벤더와 인텔리전스의 배포.** 보안 벤더와 연구자가 자기 SIEM 스크린샷 대신 누구나 변환할 수 있는 규칙을 공개할 수 있습니다.
- **잴 수 있는 커버리지.** 모든 규칙에 ATT&CK 태그가 있으니, 전술·기법별 커버리지 세기가 텍스트 파일에 대한 간단한 검색이 됩니다.

## Sigma 규칙 형식 { #rule-format }

Sigma 규칙은 **YAML** 파일입니다. 들여쓰기한 평문이라 읽기 쉽고, 차이를 비교하기 쉽고, Git에 넣기 쉽습니다. 논리적으로 네 부분이 있습니다. 메타데이터, 로그 소스, 탐지, 조건. Saltbush Freight가 쓰는 완성된 규칙을 보고, 한 줄씩 설명하겠습니다.

```yaml
title: Admin Share Access by a User Account
id: 0b6a3c5e-4f1d-4a7e-9c2b-7d1e8f9a0c11
status: experimental
description: Detects a user account (not a computer account) connecting to the ADMIN$ or C$ administrative share
references:
    - https://wiki.saltbush.example/detections/admin-share
author: Saltbush Freight SOC
date: 2026-11-30
tags:
    - attack.lateral-movement
    - attack.t1021.002
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 5140
        ShareName|endswith:
            - '\ADMIN$'
            - '\C$'
    filter_computer_accounts:
        SubjectUserName|endswith: '$'
    condition: selection and not filter_computer_accounts
falsepositives:
    - Administrators using remote management tools from approved admin workstations
level: medium
```

### 1부 — 메타데이터 { #metadata }

| 줄 | 하는 일 |
| --- | --- |
| `title:` | 사람이 읽는 짧은 이름. 대부분의 SIEM에서 이게 경보 이름이 되니, 무슨 일이 일어났는지 말해 주게 쓰세요. |
| `id:` | 규칙을 영원히 가리키는 무작위 UUID. 제목이 바뀌어도 그대로입니다. 다른 규칙(상관 규칙, 필터, 새 버전)이 이걸로 참조합니다. |
| `status:` | 규칙이 얼마나 성숙했는지. 현재 값: `stable`, `test`, `experimental`, `deprecated`, `unsupported`. 많은 SOC가 `experimental` 규칙은 처음엔 낮은 심각도나 헌팅용 검색으로만 배포합니다. |
| `description:` | 한두 문장: 무엇을 탐지하고 왜 중요한지. |
| `references:` | 아이디어의 출처 — 보고서, 블로그, 우리 위키 페이지. |
| `author:` / `date:` | 누가 언제 썼는지(바뀌면 `modified:`를 더함). |
| `tags:` | 분류. `attack.lateral-movement`는 ATT&CK 전술, `attack.t1021.002`는 기법입니다. "횡적 이동을 다루는 규칙이 몇 개?"에 답할 수 있게 해 주는 게 이 부분입니다. |
| `falsepositives:` | 알려진 정상 원인 — 경보를 분류하는 분석가에게 주는 선물. |
| `level:` | 심각도: `informational`, `low`, `medium`, `high`, `critical`. |

### 2부 — 로그 소스 { #logsource }

`logsource` 블록은 규칙이 **어떤 로그**에 적용되는지를 세 단계의 자세함으로 말합니다.

| 키 | 뜻 | 예 |
| --- | --- | --- |
| `category` | 제품과 상관없는 로그의 **종류** | `process_creation`, `firewall`, `proxy`, `dns`, `antivirus`, `webserver` |
| `product` | 한 **제품이나 플랫폼**의 모든 로그 | `windows`, `linux`, `aws`, `azure`, `zeek` |
| `service` | 그 제품 로그의 **일부** | `security`, `system`, `sysmon`, `powershell`(Windows), `sshd`, `auditd` |

`product: windows` + `service: security`는 "Windows Security 이벤트 로그"라는 뜻입니다. 그냥 꼬리표가 아닙니다. 변환기는 이걸로 **어디를 검색할지** 정합니다. 예를 들어 Splunk에서는 `source="WinEventLog:Security"`를, Elastic에서는 `winlog.channel: Security`를 붙입니다. `process_creation` 같은 `category`는 일부러 일반적으로 둔 것입니다. 그게 Sysmon 이벤트 1인지, Windows 4688인지, EDR의 프로세스 테이블인지는 파이프라인이 정합니다. Sigma가 규칙 하나를 여러 도구에서 돌게 하는 방법이 바로 이것입니다.

### 3·4부 — 탐지와 조건 { #detection-part }

`detection` 블록에는 **이름 붙인 검색 블록**들(여기서는 `selection`과 `filter_computer_accounts` — 이름은 마음대로 정합니다)과, 그것들을 묶는 `condition` 하나가 들어 있습니다.

- `selection`은 `EventID`가 5140**이고** `ShareName`이 `\ADMIN$` **또는** `\C$`로 끝나는 Security 이벤트에 걸립니다. 두 필드는 AND, 목록 안의 두 값은 OR입니다.
- `filter_computer_accounts`는 `SubjectUserName`이 `$`로 끝나는 이벤트에 걸립니다. Active Directory에서 컴퓨터 계정은 달러 기호로 끝납니다(`SBF-FS01$`). 컴퓨터는 정당한 이유로 관리 공유를 늘 건드리니 빼는 겁니다.
- `condition: selection and not filter_computer_accounts` — selection에 걸리면 경보하되, filter에 걸리는 건 뺍니다. 쉬운 말로: **기계가 아닌 사람이 관리 공유에 연결했다.**

이벤트 네 개에 대 봅시다.

| # | 이벤트 | `ShareName` | `SubjectUserName` | 걸리나? | 이유 |
| --- | --- | --- | --- | --- | --- |
| 1 | 10.20.4.37에서 온 SBF-FS01의 5140 | `\\*\ADMIN$` | `j.okafor` | **예** | selection 참, filter 거짓 |
| 2 | 10.20.0.11에서 온 SBF-FS01의 5140 | `\\*\C$` | `SBF-BKP01$` | 아니요 | filter가 컴퓨터 계정을 뺌 |
| 3 | SBF-FS01의 5140 | `\\*\Finance` | `j.okafor` | 아니요 | 일반 공유라 selection 거짓 |
| 4 | SBF-FS01의 5145 | `\\*\ADMIN$` | `j.okafor` | 아니요 | 이벤트 ID가 다름(5145는 파일 단위의 자세한 접근 확인) |

1번 이벤트는 원격 실행 도구가 서비스 실행 파일을 복사하기 직전에 하는 바로 그 행동이라 볼 가치가 있습니다. 특히 출발지가 관리용 점프 호스트가 아니라 평범한 워크스테이션이라면 더 그렇습니다.

!!! tip "[보충] 필터를 selection 안에 넣지 않고 이름 붙인 블록으로 따로 두는 이유"
    제외 조건을 이름이 분명한 자기 블록(`filter_…`)에 두면 검토하는 사람 눈에 잘 띕니다. 필터는 모두 사각지대입니다(훔친 컴퓨터 계정을 쓰는 공격자는 여기서 안 보입니다). 그러니 찾기 쉽고, 이유를 대기 쉽고, 다시 살펴보기 쉬워야 합니다. Sigma 2는 기존 규칙을 고치지 않고 제외 조건을 더하는 별도의 <strong>필터 규칙(filter rule)</strong>도 지원합니다. 커뮤니티 규칙을 가져다 쓰면서 우리 환경에 맞게 튜닝해야 할 때 쓸모 있습니다.

## 탐지와 조건의 패턴 { #conditions }

### 기본 부품 { #building-blocks }

| 이렇게 쓰면 | 이런 뜻 |
| --- | --- |
| `Field: value` | 필드가 값과 같음(기본은 대소문자 무시) |
| `Field: [a, b, c]`(목록) | 필드가 a **또는** b **또는** c |
| 한 selection 안의 두 필드 | 둘 다 맞아야 함(**AND**) |
| `Field|contains: x` | 값 어딘가에 x가 있음 |
| `Field|startswith:` / `|endswith:` | 값이 x로 시작함 / 끝남 |
| `Field|contains|all: [a, b]` | 값에 a**와** b가 둘 다 있음 |
| `Field|re: '…'` | 정규 표현식 일치 |
| `Field|cidr: 10.0.0.0/8` | IP가 그 범위 안에 있음 |
| `Field|windash: ' -enc '` | `-enc`와 `/enc`(그리고 비슷한 대시 변형)를 모두 잡음 |
| `Field|exists: true` | 필드가 아예 있음 |
| 필드 이름 없는 그냥 목록 | **키워드**: 이벤트 어디에든 이 문자열 중 하나가 있음 |
| `condition: a and not b` | `and`, `or`, `not`, 괄호로 하는 불리언 논리 |
| `condition: 1 of selection_*` | 이름이 `selection_`으로 시작하는 블록 중 하나 이상 |
| `condition: all of them` | 모든 블록이 맞아야 함 |

`*` 와일드카드는 값 안에도 쓸 수 있지만(`'*\psexesvc.exe'`), 대개 수식어 쪽이 더 읽기 쉽습니다.

### 예제 1 — selection 빼기 filter (5140) { #ex-5140 }

위에서 본 규칙입니다. 선택 블록 하나와 제외 블록 하나를 `and not`으로 묶었습니다. 공개 저장소에서 가장 흔한 모양입니다.

### 예제 2 — 백신 시그니처에 대한 키워드 OR 일치 { #ex-av }

```yaml
title: Hacktool Signature Name in Antivirus Alert
status: test
logsource:
    category: antivirus
detection:
    selection:
        Signature|contains:
            - 'Mimikatz'
            - 'Rubeus'
            - 'Cobalt'
            - 'Impacket'
            - 'PowerSploit'
    condition: selection
level: high
```

한 줄씩: 로그 소스는 어떤 백신 제품이든(`category: antivirus`)이니, 파이프라인이 우리가 수집하는 백신/EDR 로그로 연결해 줍니다. selection은 `Signature` 필드(백신 엔진이 붙인 탐지 이름)에 공격 도구 이름 다섯 개 중 하나가 들어 있는지 묻습니다. 목록이니 **아무거나 하나**면 됩니다. 백신이 이미 막았는데 왜 신경 쓰냐고요? 해킹 도구 탐지는 — 아무 애드웨어 탐지와 달리 — 대개 사람이 이미 그 컴퓨터 위에 있고, 자격 증명을 훔치거나(**T1003**, OS Credential Dumping) 옆으로 움직이려 한다는 뜻이기 때문입니다. 차단은 이야기의 끝이 아니라 단서입니다.

| 백신 로그의 Signature 값 | 걸리나? |
| --- | --- |
| `HackTool:Win64/Mimikatz.D` | 예 — `Mimikatz` 포함 |
| `Trojan:Win32/Impacket.A!dha` | 예 — `Impacket` 포함 |
| `PUA:Win32/Toolbar.Example` | 아니요 |

### 예제 3 — 같은 일을 보는 여러 방법 중 `1 of` (PsExec) { #ex-psexec }

PsExec 방식 도구는 `ADMIN$`로 서비스 실행 파일을 복사하고, 대상 컴퓨터에 서비스를 만들고, 그 서비스를 시작합니다(**T1569.002**, System Services: Service Execution. 공유 부분은 **T1021.002**). 고전적인 PsExec 서비스 이름은 `PSEXESVC`입니다. System 로그의 두 이벤트가 이걸 기록합니다.

- **7045** — "시스템에 서비스가 설치됨." 새 서비스가 만들어질 때 서비스 제어 관리자가 남기며, `ServiceName`, `ImagePath`, `ServiceType`, `StartType`, `AccountName`이 들어 있습니다. 공격자에게 중요한 이유: 서비스를 만드는 건 원격 컴퓨터에서 SYSTEM 권한으로 코드를 돌리는 빠른 방법이고, 지속성에도 쓰입니다(**T1543.003**).
- **7036** — "*X* 서비스가 *실행/중지* 상태가 됨." 모든 서비스마다 아주 흔하게 생기니, 여기서는 특정 이름과 묶을 때만 쓸모 있습니다. `param1`에 서비스 이름이 들어 있습니다.

```yaml
title: PsExec-Style Service Installation
status: test
logsource:
    product: windows
    service: system
detection:
    service_installation:
        EventID: 7045
        ServiceName: 'PSEXESVC'
        ImagePath|endswith: '\PSEXESVC.exe'
    service_running:
        EventID: 7036
        param1: 'PSEXESVC'
    condition: 1 of service_*
level: high
```

`1 of service_*`는 "두 블록 중 아무거나 걸리면"이라는 뜻입니다. 7045를 놓쳤어도(로그가 넘어가 지워졌거나, 서비스가 이미 있었거나) 7036이 시작을 잡아 줍니다.

같은 활동을 보는 세 번째 방법은 **Sysmon 이벤트 1**(프로세스 생성: `Image`, `CommandLine`, `ParentImage`, 해시…)에서 `services.exe`가 `PSEXESVC.exe`를 띄운 걸 보는 것입니다. 지금의 Sigma에서는 **규칙 하나에 로그 소스 하나**이므로, 이건 별도 규칙이 됩니다.

```yaml
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\services.exe'
        Image|endswith: '\PSEXESVC.exe'
    condition: selection
```

`category: process_creation`을 쓰니까, 같은 규칙이 Sysmon 1에서도, (명령줄 감사를 켠) Windows 4688에서도, EDR 프로세스 데이터에서도 돌 수 있습니다. 파이프라인이 어디로 연결하느냐에 달렸죠. 단, 이름을 바꾼 복사본(`-r` 옵션, 또는 `PAExec`나 Impacket의 `smbexec` 같은 비슷한 도구)은 정확한 이름 비교를 빠져나갑니다. "`C:\Windows\`에 있고 `ADMIN$`로 쓰인 실행 파일로 만든 새 서비스" 같은 짝 규칙이나 서비스 이름에 대한 새 값 규칙([규칙 논리 종류](rule-logic-types.md#new-term) 참고)이 그 빈틈을 메웁니다.

## 규칙을 경보 쿼리로 변환하기 { #conversion }

### 변환의 두 층 { #layers }

```text
  Sigma rule (written once, generic)
          |
          v
  [ processing pipeline ]   <- YOUR field names, indexes, log source mapping
          |                    (written once per environment, by the SOC)
          v
  [ backend ]               <- target query language: Splunk SPL, Lucene,
          |                    EQL, ES|QL, KQL, grep... (written by the community)
          v
  Ready-to-run query  -->  saved as a scheduled search / detection rule  -->  alerts
```

**백엔드**는 쿼리 언어의 문법을 압니다. AND, OR, 와일드카드, 역슬래시 이스케이프를 어떻게 쓰는지. **처리 파이프라인**은 우리 환경을 압니다. 우리 Splunk에서는 `EventID`를 `EventCode`라 부르고, Security 로그는 `source="WinEventLog:Security"`이고, `process_creation`은 Sysmon 1이라는 것. 흔한 구성(Splunk Windows 애드온, Splunk CIM, Elastic ECS, Sysmon)에는 커뮤니티 파이프라인이 있고, 우리만의 구성은 작은 YAML 파일로 직접 씁니다.

2022년 무렵 대부분의 강좌는 YAML 설정 파일을 쓰는 단일 변환 스크립트 **sigmac**을 썼습니다. 이제 그건 은퇴했고, 변환 라이브러리인 **pySigma**와 그 명령줄 도구인 **sigma-cli**로 바뀌었습니다. 백엔드와 파이프라인은 플러그인으로 설치합니다.

### sigma-cli로 실제 변환해 보기 { #sigma-cli }

도구와 필요한 플러그인을 설치합니다(패키지 저장소에 접근 가능한 파이썬 환경).

```bash
pip install sigma-cli
sigma plugin install splunk
sigma plugin install elasticsearch
sigma list targets
sigma list pipelines
```

한 줄씩: CLI 설치. Splunk 백엔드 설치(Splunk용 파이프라인도 같이 따라옴). Elasticsearch 백엔드 설치(Lucene, EQL, ES|QL 등). 쓸 수 있는 대상(쿼리 언어) 목록 보기. 쓸 수 있는 파이프라인 목록 보기. `sigma list pipelines` 출력의 일부는 이렇게 생겼습니다.

```text
| Identifier     | Priority | Processing Pipeline                                   | Backends                    |
| ecs_windows    | 20       | Elastic Common Schema (ECS) Windows log mappings ... | elasticsearch, eql, lucene  |
| splunk_windows | 20       | Splunk Windows log source conditions                  | splunk_spl2, splunk         |
| splunk_cim     | 20       | Splunk CIM Data Model Mapping                         | splunk_spl2, splunk         |
| sysmon         | 10       | Generic Log Sources to Sysmon Transformation          | all                         |
```

**관리 공유 규칙을 Splunk용으로 변환:**

```bash
sigma convert -t splunk -p splunk_windows admin_share.yml
```

- `sigma convert` — 변환을 실행합니다.
- `-t splunk` — 대상(백엔드): Splunk SPL.
- `-p splunk_windows` — 파이프라인: Windows 로그마다 맞는 `source=`를 붙이고 `EventID`를 `EventCode`로 바꿈.
- `admin_share.yml` — 규칙 파일(규칙이 든 폴더도 됨).

출력:

```text
Parsing Sigma rules
source="WinEventLog:Security" EventCode=5140 ShareName IN ("*\\ADMIN$", "*\\C$") NOT SubjectUserName="*$"
```

조각조각 읽어 봅시다. `source="WinEventLog:Security"`는 로그 소스와 파이프라인에서 왔습니다. `EventCode=5140`은 `EventID: 5140`의 이름을 바꾼 것입니다. `ShareName IN ("*\\ADMIN$", "*\\C$")`는 목록인데, `|endswith`가 앞쪽 `*`로 바뀌었습니다(역슬래시는 SPL에 맞게 이스케이프됨). `NOT SubjectUserName="*$"`는 필터입니다. Splunk에 붙여 넣고 예약 경보로 저장할 수 있는 유효한 검색입니다. (`-f savedsearches`를 주면 바로 배포할 수 있는 Splunk `savedsearches.conf` 형식으로 써 줍니다.)

**PsExec 규칙을 Splunk용으로:**

```text
source="WinEventLog:System" (EventCode=7045 ServiceName="PSEXESVC" ImagePath="*\\PSEXESVC.exe") OR (EventCode=7036 param1="PSEXESVC")
```

`1 of service_*`가 괄호 묶음 두 개 사이의 `OR`가 됐습니다. 각 묶음 안에서는 필드끼리 AND입니다.

**관리 공유 규칙을 Elasticsearch용으로(Lucene, ECS 필드 이름):**

```bash
sigma convert -t lucene -p ecs_windows admin_share.yml
```

```text
winlog.channel:Security AND ((event.code:5140 AND (winlog.event_data.ShareName:(*\\ADMIN$ OR *\\C$))) AND (NOT user.name:*$))
```

같은 논리, 다른 세상입니다. 파이프라인이 로그 소스를 `winlog.channel:Security`로, `EventID`를 `event.code`로, `ShareName`을 `winlog.event_data.ShareName`으로, `SubjectUserName`을 ECS 필드 `user.name`으로 바꿨습니다. 누구도 이 이름들을 외울 필요가 없었습니다.

**우리만의 필드 이름(자체 파이프라인).** Saltbush Freight의 예전 Windows 데이터는 syslog 에이전트를 거쳐 짧은 필드 이름으로 `wineventlog` 인덱스에 들어옵니다. 작은 파일 하나가 그걸 설명합니다.

```yaml
name: Saltbush Freight Windows field names
priority: 30
transformations:
  - id: saltbush_index
    type: add_condition
    conditions:
      index: wineventlog
    rule_conditions:
      - type: logsource
        product: windows
  - id: saltbush_fields
    type: field_name_mapping
    mapping:
      EventID: evt_id
      ShareName: share
      SubjectUserName: user
```

한 줄씩: 이름과 `priority`(파이프라인은 우선순위 숫자가 낮은 것부터 돕니다). 첫 번째 변환은 로그 소스가 Windows인 모든 규칙에 `index=wineventlog` **조건을 더합니다**. 두 번째 변환은 Sigma의 필드 이름을 Saltbush의 필드 이름으로 **바꿉니다**. 그러면:

```bash
sigma convert -t splunk -p saltbush_pipeline.yml admin_share.yml
```

```text
index="wineventlog" evt_id=5140 share IN ("*\\ADMIN$", "*\\C$") NOT user="*$"
```

이게 부엌 비유의 "번역 카드"입니다. 탐지 엔지니어 한 명이 이걸 관리하면, 커뮤니티 규칙도 분석가가 쓴 규칙도 모두 이 환경에 맞게 제대로 변환됩니다.

### 상관 규칙: Sigma로 쓰는 무차별 대입 탐지 { #correlation }

명세 버전 2부터 Sigma는 [규칙 논리 종류](rule-logic-types.md)에서 본 기준값·순서 모양을, 다른 규칙을 `name`으로 가리키는 **상관 규칙**으로 표현할 수 있습니다.

```yaml
title: Failed Logon
name: failed_logon
status: test
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    condition: selection
level: low
---
title: Many Failed Logons from One Source
status: test
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - IpAddress
    timespan: 5m
    condition:
        gte: 20
level: medium
```

첫 번째 문서는 **4625**("계정 로그온 실패")에 대한 평범한 규칙입니다. 4625는 로그온을 거절한 시스템에 기록되고 `TargetUserName`, `IpAddress`, `LogonType`, 실패 코드가 들어 있습니다. 공격자가 비밀번호를 추측할 때 이 이벤트가 쏟아집니다(**T1110**). `name: failed_logon` 덕분에 다른 규칙이 이걸 가리킬 수 있습니다. `---`는 두 번째 YAML 문서, 즉 상관 규칙의 시작입니다. `type: event_count`(이벤트 개수를 셈), `rules`(어떤 기본 규칙), `group-by: IpAddress`(출발지 주소별로 셈), `timespan: 5m`(5분 단위로), `condition: gte: 20`(20건 이상). 다른 종류로는 `value_count`(서로 다른 값 개수 — 비밀번호 스프레이 모양)와 `temporal` / `temporal_ordered`(여러 규칙이 함께, 또는 순서대로 울림)가 있습니다. Splunk용으로 변환하면:

```text
source="WinEventLog:Security" EventCode=4625

| bin _time span=5m
| stats count as event_count by _time IpAddress

| search event_count >= 20
```

SPL 완전 초보를 위해 풀면: 첫 줄은 4625 이벤트를 모두 찾습니다. `bin _time span=5m`은 이벤트마다 시간을 5분 단위 칸으로 내림합니다. `stats count as event_count by _time IpAddress`는 칸마다, 출발지 IP마다 이벤트를 세고 그 수를 `event_count`라고 부릅니다. `search event_count >= 20`은 기준값 이상인 줄만 남깁니다. 결과 한 줄은 이렇게 보입니다.

```text
_time                 IpAddress      event_count
2026-11-30 02:15:00   198.51.100.23  147
```

### 믿기 전에 시험하라 { #testing }

변환된 쿼리가 돌아간다고 좋은 탐지가 되는 건 아닙니다. 우리 규칙이든 커뮤니티 규칙이든, 켜기 전에:

1. **필드 매핑을 확인합니다.** 맞는 이벤트가 **분명히** 있는 기간(또는 실습 환경에서 일부러 만든 이벤트)에 쿼리를 돌립니다. 있는 걸 아는데 결과가 0건이면 조용한 네트워크가 아니라 매핑이나 수집의 빈틈입니다.
2. **30일치 과거 데이터에 돌립니다.** 앞 페이지들에서 봤듯이 경보 폭발을 막는 방법입니다. 걸린 건수를 세고, 표본을 읽고, 근거 있는 필터를 더합니다.
3. **린트(lint)합니다.** `sigma check`가 문법과 관례를 검사합니다(태그 검사에 ATT&CK 데이터를 내려받으므로 인터넷 접근이 필요).
4. **심각도는 우리가 정합니다.** 커뮤니티의 `high`가 우리 환경에서는 `low`일 수 있고, 그 반대일 수도 있습니다.

## 분석 규칙 공유 자동화 { #automation }

규칙이 그냥 텍스트라면, 텍스트를 나르는 어떤 통로로든 옮겨 다닐 수 있습니다. GitHub 저장소, 위협 보고서, 그리고 <strong>위협 인텔리전스 플랫폼(TIP)</strong>. 널리 쓰이는 오픈소스 TIP인 MISP에는 **Sigma 객체**라는 전용 타입이 있어서, 규칙을 그 규칙이 속한 지표·보고서와 같은 이벤트에 붙일 수 있습니다. 그 피드를 구독한 사람은 인텔리전스와 함께 규칙도 받습니다.

Saltbush Freight의 현실적인 흐름:

```text
 Partner CERT publishes MISP event  ──>  SOC's MISP syncs it (with a Sigma object)
                                                   |
                                                   v
                     script pulls new Sigma objects via the MISP API
                                                   |
                                                   v
             Git pull request into the detections repo  (rule + source + intel link)
                                                   |
                    CI pipeline: sigma check → sigma convert (Saltbush pipeline)
                                 → run against 30 days of history → report hit count
                                                   |
                                                   v
           Detection engineer reviews, tunes filters, sets level → merge → deploy to SIEM
```

풀어 쓰면: 협력 CERT가 MISP 이벤트를 공개하면 우리 MISP가 그걸(Sigma 객체와 함께) 동기화합니다. 스크립트가 MISP API로 새 Sigma 객체를 꺼내 탐지 저장소에 Git 풀 리퀘스트로 올립니다(규칙 + 출처 + 인텔리전스 링크). CI 파이프라인이 `sigma check` → 우리 파이프라인으로 `sigma convert` → 30일치 과거 데이터에 실행 → 걸린 건수 보고를 합니다. 마지막으로 탐지 엔지니어가 검토하고, 필터를 튜닝하고, 심각도를 정한 뒤 병합하고 SIEM에 배포합니다.

자동화하는 것: 운반, 변환, 린트, 과거 시험. 사람이 남아서 하는 것: 이 규칙이 여기서 말이 되는지 판단하기, 오탐 부담 검토하기, 배포 승인하기. 밖에서 받은 규칙을 검토 없이 자동으로 배포하면, 실수 — 또는 악의적이거나 일부러 시끄럽게 만든 규칙 — 이 곧장 경보 대기열에 떨어집니다.

!!! tip "[보충] 코드로서의 탐지"
    규칙을 Git에 두고 자동 검사를 거치게 하는 방식을 보통 **코드로서의 탐지**라고 부릅니다. 규칙마다 이력(누가 무엇을 왜 바꿨는지), 풀 리퀘스트를 통한 동료 검토, 자동 테스트(반드시 걸려야 하는 나쁜 샘플 이벤트, 절대 걸리면 안 되는 정상 샘플 이벤트), 반복 가능한 배포가 생깁니다. 규칙, 메타데이터, 테스트가 모두 텍스트라서 Sigma와 잘 맞습니다.

## 섹션 정리: 분석 규칙 설계, 시험, 공유 { #summary }

이 페이지로 분석 규칙 설계 섹션이 끝납니다. 세 페이지에 걸친 핵심을 모으면:

- **구체성은 다이얼입니다.** 분석 규칙은 더 느슨하게도 더 빡빡하게도 쓸 수 있습니다. 너무 느슨하면 오탐, 너무 빡빡하면 미탐입니다.
- **목록 대조**(위협 인텔리전스, 일회성 지표, 허용·거부 목록)는 정확하지만 딱 목록만큼만 좋습니다.
- **패턴**(정규 표현식)은 구조를 잡으니 인프라가 바뀌어도 살아남습니다.
- **메타데이터** — 빈도, 급증, 평탄, 새 값, 순서 — 는 값이 아니라 행동을 잡습니다.
- **통계와 머신러닝**은 이상 탐지에 강합니다. 누군가 특징을 이해하고 있다면요.
- **켜기 전 과거 검색**이 새 규칙이 대기열을 덮치지 않게 막아 줍니다.
- **Sigma**는 이 모든 것을 일반화하고, 문서화하고, 공유하게 해 줍니다.

이 모든 것의 밑바닥에는 이런 사실이 있습니다. 오탐은 실패의 신호가 아니라 정상 상태입니다. 그러니 가장 좋은 무기는 보강과, 규칙을 제대로 만들 충분한 시간입니다. 그리고 규칙이 잘 돌기 시작하면 **문서로 남기세요** — 목적, 데이터, 알려진 오탐을. 그래야 그 지식이 분석가 한 사람의 머릿속에만 있지 않습니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    Sigma가 푸는 문제는 그대로입니다. 필드 이름, 형식, 쿼리 언어는 여전히 제품마다 다르고, 로그 탐지가 옮겨 다니려면 여전히 번역이 필요합니다. 네 부분 규칙 구조(메타데이터, logsource, detection, condition), 필드끼리는 AND·목록 안은 OR인 선택 블록, `1 of` / `all of` 조건, 두 층 변환(백엔드 + 필드 매핑)은 정확히 지금 Sigma가 동작하는 방식입니다. Windows 이벤트 **5140**, **5145**, **7045**, **7036**, **4625**와 Sysmon **1**은 설명한 대로 동작합니다. ATT&CK **T1021.002**, **T1569.002**, **T1543.003**, **T1003**, **T1110**은 현재 쓰입니다. MISP는 여전히 Sigma 객체를 지원합니다.

!!! info "[변경됨] 바뀐 점"
    - **sigmac은 사라졌습니다.** 변환은 **pySigma**와 **sigma-cli**로 하고, 백엔드와 파이프라인은 버전이 따로 붙는 플러그인입니다(Splunk SPL과 SPL2, Elasticsearch Lucene/EQL/ES|QL, Microsoft Sentinel/Defender KQL, 그리고 커뮤니티 백엔드로 훨씬 더 많이). 강좌에 나오는 옛 sigmac 설정 파일과 명령줄은 더 이상 맞지 않습니다.
    - **명세 버전 2**(2024년 공개)가 **상관 규칙**(이벤트 개수, 값 개수, 시간·순서 조합), 우리 환경용 제외를 위한 **필터 규칙**, 그리고 하이픈을 쓰는 전술 태그(`attack.lateral-movement`) 같은 관례를 더했습니다.
    - **Sigma를 기본 지원하는 제품이 늘었습니다.** 여러 SIEM, 데이터 레이크, EDR 제품이 Sigma 규칙을 직접 가져오거나 돌릴 수 있고, Sigma 중심의 코드로서의 탐지 파이프라인이 흔해졌습니다.
    - **AI 도움.** 보고서에서 Sigma 규칙 초안을 쓰거나 Sigma와 각 제품 쿼리 사이를 번역하는 데 LLM 코파일럿을 많이 씁니다. 초안으로는 쓸모 있지만, 필드 이름과 수식어를 자신 있게 지어내기도 합니다. AI가 쓴 규칙도 똑같이 검토와 과거 시험이 필요합니다.
    - **클라우드·신원 로그**(Entra ID, AWS CloudTrail, Okta, Microsoft 365)용 규칙이 공개 저장소에 많이 늘었습니다. 공격이 옮겨 간 곳을 반영한 것입니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **sigmac 시절 안내(`sigmac -t splunk -c config.yml`)를 따르지 말 것.** 파이프라인과 함께 sigma-cli를 쓰세요.
    - **변환된 쿼리가 돌아간다고 동작한다고 믿지 말 것.** 필드 매핑이 틀리면 문법은 맞지만 절대 안 걸리는 쿼리가 나옵니다. 가장 위험한 종류의 미탐입니다. 분명히 걸려야 하는 이벤트로 시험하세요.
    - **공유받은 규칙을 자동 배포하지 말 것.** 검토하고, 우리 파이프라인으로 변환하고, 과거 데이터로 시험한 뒤 켜세요. 가능하면 Git과 CI를 거쳐서.
    - **`status: experimental`이나 커뮤니티의 `level`을 우리 환경의 판정으로 받아들이지 말 것.**
    - **한 규칙에 로그 소스를 여러 개 넣지 말 것.** 로그 소스마다 규칙을 하나씩 쓰고, 태그나 상관 규칙으로 이으세요.

## 확인 문제 { #quiz }

### 문제 1

협력 기관이 PsExec 탐지에 쓰는 Splunk 검색을 보내 왔습니다. `index=win sourcetype=wineventlog EventCode=7045 Service_Name=PSEXESVC`. 우리 SOC는 Elastic을 씁니다. 이 검색이 우리에게 그냥 통하지 않을 이유 세 가지를 들고, Sigma였다면 어떻게 도움이 됐을지 설명하세요.

??? success "정답과 해설"
    (1) **쿼리 언어**: SPL 문법(`index=`, `sourcetype=`)은 Elastic에서 유효하지 않습니다. (2) **필드 이름**: 그쪽의 `EventCode`와 `Service_Name`은 우리 쪽에서는 `event.code`와 `winlog.event_data.ServiceName`(Winlogbeat/ECS 기준)이거나, 자체 구성이면 또 다른 이름입니다. (3) **데이터 소스와 파싱**: 그쪽의 인덱스, sourcetype, 에이전트 선택은 우리 환경에 없습니다. System 로그를 같은 곳에 모으지 않을 수도 있습니다. (4) 그쪽 논리가 우리가 공유하지 않는 파싱 선택(예: 필드 이름의 밑줄)에 기대고 있을 수도 있습니다.

    Sigma였다면 범용 규칙(`logsource: product: windows, service: system`, `EventID: 7045`, `ServiceName: PSEXESVC`)을 보냈을 겁니다. 우리는 `sigma convert -t lucene -p ecs_windows`(또는 우리 파이프라인)로 변환하고, 백엔드와 파이프라인이 우리 필드 이름으로 된 올바른 Elastic 쿼리를 만들어 줍니다. 그다음 분명히 걸려야 하는 이벤트와 30일치 과거 데이터로 시험하면 됩니다.

### 문제 2

이 규칙을 읽고, 쉬운 말로 무엇을 탐지하는지, 아래 이벤트 중 무엇이 걸리는지, 사각지대 하나를 말하세요.

```yaml
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\winword.exe'
            - '\excel.exe'
    selection_child:
        Image|endswith:
            - '\powershell.exe'
            - '\cmd.exe'
    condition: all of selection_*
```

이벤트: (가) `winword.exe` → `powershell.exe`, (나) `excel.exe` → `splwow64.exe`, (다) `explorer.exe` → `cmd.exe`, (라) `excel.exe` → `cmd.exe`.

??? success "정답과 해설"
    **Word나 Excel이 PowerShell이나 cmd를 띄우는 것**을 탐지합니다. 악성 매크로나 문서 익스플로잇의 고전적인 신호입니다(**T1204.002**, User Execution: Malicious File, 이어서 **T1059.001** / **T1059.003**). `all of selection_*`는 두 블록이 모두 맞아야 한다는 뜻입니다. 부모가 Word **또는** Excel**이고**, 자식이 PowerShell **또는** cmd.

    걸리는 것: <strong>(가)</strong>와 **(라)**. (나)는 자식이 인쇄 도우미라 목록에 없어서, (다)는 부모가 탐색기라서 안 걸립니다. 사각지대: 다른 Office 앱(`powerpnt.exe`, `outlook.exe`), 다른 자식(`wscript.exe`, `mshta.exe`, `rundll32.exe`, `pwsh.exe`), 간접 사슬(Office → WMI를 통한 `wmiprvse.exe`, 또는 예약 작업)은 다루지 않습니다. 이름을 바꾼 실행 파일도 `Image|endswith`를 빠져나갑니다(`OriginalFileName` 확인이 도움이 됨).

### 문제 3

관리자가 Sigma 규칙이 들어 있는 MISP 피드를 구독해서 "규칙이 자동으로 켜지게 해서 늘 보호받자"고 합니다. 무엇을 권하고, 왜 그런가요?

??? success "정답과 해설"
    **운반, 변환, 시험**은 자동화하되 **배포**는 자동화하지 않습니다. 좋은 설계: MISP API로 새 Sigma 객체를 꺼내 Git 브랜치에 올리고, CI가 `sigma check`를 돌리고, 우리 처리 파이프라인으로 변환하고, 30일치 과거 데이터에 쿼리를 돌려 걸린 건수와 샘플 이벤트를 보고합니다. 그다음 탐지 엔지니어가 논리, 필드 매핑(가능하면 분명히 걸려야 하는 시험 이벤트로), 오탐 부담, 심각도를 검토하고 병합·배포합니다.

    이유: 공유된 규칙이 우리가 수집하지 않는 필드나 로그 소스를 쓸 수 있고(소리 없는 미탐), 우리 환경에서는 너무 시끄러울 수 있고(대기열 폭주와 경보 피로), 심각도가 우리 위험과 안 맞을 수 있습니다. 또 바깥 콘텐츠를 자동 배포하면 실수한 규칙이나 악의적인 규칙이 운영을 흔들 수 있습니다. 검토가 품질과 신뢰를 지키고, 자동화는 그래도 수고의 대부분을 덜어 줍니다.

## 관련 레퍼런스 { #related }

- [규칙 논리 종류](rule-logic-types.md) — 앞 페이지: 목록, 기준값, 새 값·순서 규칙
- [로그 속성으로 경보하기](alerting-methods-regex.md) — 규칙 안에서 무엇을 시험하나, 정규식
- [로그 형식과 구조](../log-pipeline/formats-structure.md) — 같은 이벤트가 XML, JSON, syslog에서 왜 다르게 보이나
- [보강·정규화·저장](../log-pipeline/enrichment-normalization-storage.md) — 공통 필드 모델
- [방화벽과 개체 접근 이벤트](../important-events/firewall-object-access.md) — 개체·공유 접근
- [서비스, 예약 작업, USB 이벤트](../important-events/services-tasks-usb.md) — 7045와 7036
- [탐지 정확도와 로그 보강](../detection-fidelity/index.md)
- [PsExec와 SMB 횡적 이동](../../../adversary/psexec-smb.md) · [위협 인텔리전스](../../../threat-intel/index.md)
