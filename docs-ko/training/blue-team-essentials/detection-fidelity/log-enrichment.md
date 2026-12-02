---
title: "로그 보강 — 특징이 적은 로그를 많은 로그로, 무엇을 더할까, SIEM은 어떻게 더하나, 자산·사용자·도메인 맥락"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - enrichment
  - siem
---

# 로그 보강 — 특징이 적은 로그를 많은 로그로, 무엇을 더할까, SIEM은 어떻게 더하나, 자산·사용자·도메인 맥락 { #log-enrichment }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지에서 어떤 로그(HTTP, EDR)는 쓸모 있는 필드를 가득 안고 들어오고, 어떤 로그(DNS, 방화벽)는 거의 빈손으로 들어온다는 걸 봤습니다. 이 페이지는 그 해법인 <strong>보강(enrichment)</strong>을 다룹니다. SIEM이나 그 앞의 파이프라인이 로그에 이미 있는 필드를 가지고 더 많은 정보를 찾아 붙여서, 필드 하나를 여러 개로 만드는 일입니다. 다루는 내용: **보강이 왜 SIEM의 가장 중요한 일 중 하나인지**와 모르는 도메인의 보강 전후 모습. 탐지에 쓰는 **보강 메뉴** — 도메인 순위, 분류, 생성일, 여기서 처음 본 때, 평판, GeoIP, ASN, 무작위성, 취약점 정보, 사용자 맥락, 파일 이름과 해시, 필드 길이, "우리 호스트 몇 대가 거기 가나" — 각각이 무엇을 더해 주고 어떻게 속일 수 있는지. **무작위성(엔트로피)을 손으로 계산**하고, 같은 계산을 짧은 Python 스크립트로 한 줄씩 풀어 보기 — 평범한 긴 이름이 무작위 이름보다 점수가 높게 나오는 반전까지. **보강 하나로는 부족한 이유**와 여러 보강을 점수로 묶는 예. **SIEM이 보강하는 방법**(룩업, 파이프라인 필터 플러그인, 참조 집합, 맵 파일, 워치리스트, enrich 프로세서, REST 호출)과 파이프라인 설정 한 줄씩 풀이. 취약점 스캐너, 자산 목록, 디렉터리에서 오는 **자산과 사용자 보강**을 RDP 로그온 이벤트(**4624**)의 보강 전후로 보기. 보강이 답을 즉시 주는 고전적인 **경보 뜬 도메인 두 개** 예. 그리고 함정들(오래된 데이터, 공유 호스팅, 조회가 새는 문제, 빈 필드). 섹션을 마무리하며 정확도 사슬 전체를 한눈에 정리하고, 2026년 관점과 확인 문제로 끝납니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Saltbush Freight), 호스트 이름, 계정, 도메인, IP, 해시, 점수, 모든 수치는 설명용 가상 값(`.example`, 문서용·사설 IP)입니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. **보강**은 SIEM(또는 그 앞의 파이프라인)이 로그에 이미 있는 필드를 바탕으로 정보를 더하는 것입니다. **특징이 적은 로그를 특징이 많은 로그로** 바꾸고, 정확도 높은 분석 규칙을 훨씬 쉽게 쓰게 해 줍니다.
2. 애초에 SIEM을 두는 큰 이유 중 하나입니다. 들어온 그대로 로그를 쌓기만 하는 SIEM은 아주 비싼 검색창일 뿐입니다.
3. 탐지에 흔히 쓰는 보강: **도메인 순위, 분류, 생성일, 우리 환경에서 처음 본 때, 평판(도메인/IP/파일), GeoIP, ASN, 무작위성, 취약점 정보, 사용자 맥락, 파일 이름과 해시, 필드 길이, 같은 목적지에 가는 내부 출발지 수.**
4. **보강 하나로 결정되는 건 없습니다.** 새 도메인, 외국 IP, 무작위처럼 보이는 이름은 정상 트래픽에도 흔합니다. 가치는 **조합**에 있고, 규칙이 정탐과 오탐을 가를 조건을 더 갖게 해 준다는 데 있습니다.
5. 모든 SIEM은 보강할 수 있습니다. 이름만 다릅니다. 룩업, 필터 플러그인, 참조 집합, 맵 파일, 워치리스트, enrich 프로세서. 내장 기능이 맞지 않으면 룩업 테이블, 작은 REST 서비스, 스크립트로 됩니다.
6. **자산과 사용자 맥락**은 위협 맥락만큼 중요합니다. 호스트 중요도, 담당자, OS, 마지막 취약점 스캔과 열린 CVE. 사용자의 그룹, 역할, 위치, 계정 종류. 분류 우선순위가 그 자리에서 바뀝니다.
7. 보강도 속일 수 있습니다. 오래된 데이터, 공유 호스팅과 CDN, VPN 때문에 엉뚱한 곳을 가리키는 GeoIP, 악성 콘텐츠를 품은 인기 사이트, 소스가 죽었을 때의 빈 필드. 판결이 아니라 증거로 다루세요.
8. 좋은 규칙을 쓰기 어려울 때는 이렇게 물으세요. **"이 로그 안에 딱 한 가지 정보가 있다면 정탐과 오탐을 가를 수 있을까? 그게 뭐지?"** 그리고 그걸 보강으로 더할 방법을 찾으세요.

## SOC에서 왜 중요한가 { #why }

보강이 없으면 모든 경보가 같은 잡일로 시작합니다. 도메인 찾아보기, 나이 확인하기, IP 소유자와 나라 확인하기, `10.20.4.33`이 누구 노트북인지 알아내기, 사용자가 관리자인지 확인하기, 마지막 취약점 스캔 보기. 하나하나 1~2분씩, 그것도 다 다른 도구에서. 대기열 경보 50건에 곱하면, 보강은 분류하는 분석가와 복사·붙여넣기 하는 분석가의 차이가 됩니다.

보강은 사람이 얼마나 빨리 일하느냐만 바꾸는 게 아니라 **규칙**이 할 수 있는 일도 바꿉니다. 규칙은 존재하는 필드만 시험할 수 있습니다. "7일 안에 만들어졌고, 내부 호스트 한 대만 조회했고, 상위 백만 목록에 없는 도메인의 DNS 조회"는 날것의 DNS 로그로는 쓸 수 없고, 보강된 로그로는 쉽게 씁니다. 앞 페이지들이 계속 "보강하고, 그다음에 분석 규칙"이라고 한 이유입니다.

## 보강이란 무엇인가 { #what }

전화가 왔는데 화면에 번호만 뜬다고 해 봅시다. `+61 2 5550 1234`. 받을 수도 안 받을 수도 있지만 아는 게 거의 없습니다. 이번엔 같은 전화에 발신자 정보가 "Bayside 의원 — 내 주치의 — 올해 4번 통화"라고 뜬다고 해 봅시다. 아니면 "모르는 업체, 어제 처음 나타난 번호, 312명이 사기로 신고". 번호는 그대로입니다. 바뀐 건 무언가가 **번호를 찾아보고** 그에 대한 사실을 붙였다는 것뿐입니다. 두 번째 버전이면 1초 만에 결정할 수 있습니다.

로그 보강이 바로 그겁니다. SIEM이 이벤트의 **파싱된 필드**를 가지고 추가 단계 — 테이블, 데이터베이스, 서비스 조회 — 를 돌린 뒤, 답을 이벤트에 새 필드로 저장합니다(또는 옆에 보여 줍니다). 특징 하나가 여러 개가 됩니다.

Saltbush Freight에서 아무도 들어 본 적 없는 사이트의 DNS 조회를 봅시다.

**보강 전:**

```text
ts        = 2026-11-20T09:14:03Z
src_ip    = 10.20.6.18
query     = unknownsite-4471.example
qtype     = A
answer    = 198.51.100.77
```

누가 물었는지, 무슨 이름인지, 어떤 IP가 돌아왔는지 압니다. 나쁜지 판단하려면 손으로 대여섯 번 찾아봐야 합니다.

**보강 후:**

```text
ts                       = 2026-11-20T09:14:03Z
src_ip                   = 10.20.6.18
query                    = unknownsite-4471.example
qtype                    = A
answer                   = 198.51.100.77
-- enrichment --
src.host                 = SBF-WS-0577            <- DHCP / asset inventory
src.user                 = SBF\t.nguyen           <- logon correlation
src.user.department      = Logistics              <- directory
domain.rank              = unranked               <- top-sites list
domain.category          = Uncategorized          <- web-filter category feed
domain.created           = 2026-11-18 (2 days)    <- registration data (RDAP)
domain.first_seen_org    = 2026-11-20T09:14:03Z   <- our own DNS history: this is the first time
domain.org_clients_30d   = 1                      <- how many internal hosts looked it up
domain.label_entropy     = 3.58                   <- computed randomness
domain.ti_match          = none                   <- threat-intel lists
answer.geo.country       = (country code)          <- GeoIP database
answer.as.number         = 64500                  <- ASN database
answer.as.org            = Example Budget Hosting <- ASN database
```

더해진 필드를 우리말로 읽으면: 출발 호스트와 사용자(DHCP·자산 목록과 로그온 연계에서), 사용자 부서(디렉터리에서), 도메인 순위(상위 사이트 목록에서 — 순위 없음), 분류(웹 필터 분류 피드에서 — 미분류), 생성일(등록 정보 RDAP에서 — 이틀 전), 우리 조직에서 처음 본 때(우리 DNS 기록에서 — 지금이 처음), 30일간 조회한 내부 호스트 수(1대), 계산한 무작위성, 위협 인텔리전스 일치(없음), 답 IP의 나라(GeoIP), ASN 번호와 소유 조직(값싼 호스팅 업체).

이제 규칙이든 사람이든 한눈에 봅니다. 갓 만든 도메인, 여기선 처음 봄, 클라이언트 한 대, 순위 없음, 미분류, 값싼 호스팅. 하나하나는 아무것도 증명하지 않지만, 합치면 "이건 지금 봐라"라고 말합니다. 바로 악성이라고 판단할 수 있을 때도 있습니다. 그리고 이 추가 필드는 사람만이 아니라 분석 규칙 *안에서도* 쓸 수 있습니다.

## 보강 메뉴 { #menu }

흔한 탐지용 보강이 각각 무엇을 더해 주는지, 보통 어디서 오는지, 어떻게 속일 수 있는지입니다.

| 보강 | 흔한 출처 | 예시 값 | 왜 도움이 되나 | 어떻게 속이나 |
| --- | --- | --- | --- | --- |
| **도메인 순위** | 공개 상위 사이트 목록(예: Tranco, Cloudflare Radar 순위, 리졸버 기반 목록) | `rank = 48` / `unranked` | 아주 인기 있는 도메인은 공격자가 등록한 경우가 드묾. 순위 없음이 더 흥미로움 | 인기 플랫폼(파일 공유, 코드 호스팅, 클라우드 저장소, 단축 URL)은 순위도 높고 악용도 많이 됨 |
| **도메인 분류** | 프록시 / 보안 웹 게이트웨이, 웹 필터 피드 | `Entertainment`, `Newly Registered`, `Malicious` | 분류만으로도 정책과 규칙을 만들 수 있음("미분류" + 실행 파일 다운로드) | 새 사이트에는 분류가 늦게 붙고, 틀리기도 함 |
| **도메인 생성일** | RDAP로 받는 등록 정보, 상용 도메인 인텔리전스 | `created = 2 days ago` | 피싱·C2 도메인 상당수가 등록 며칠 안에 쓰임 | 정상적인 새 마케팅 사이트, 제품 출시. 어떤 공격자는 도메인을 몇 달 "숙성"시킴 |
| **본 적 있나?** | 우리 DNS/프록시 기록 | `first_seen_org = today` | "여기서 처음 봄"은 가장 강한 일반 신호 중 하나 | 정상적인 새 사이트도 처음 갈 땐 똑같이 보임 |
| **평판(도메인/IP/파일)** | 위협 인텔리전스 피드, 다중 엔진 검사기, 벤더 클라우드 | `38/70 engines`, `risk = high` | 이미 알려진 악성은 빨리 판정 | 모름 ≠ 안전. 새 악성코드는 아직 평판이 없음. 잘못 등재되기도 함 |
| **GeoIP** | GeoIP 데이터베이스 | 나라, 도시, 좌표 | 로그온이나 관리 트래픽에서 예상 밖의 나라 | VPN, 클라우드 리전, 이동 통신사 때문에 사람이 "다른 곳"에 있는 것처럼 보임. 데이터베이스는 대략적 |
| **ASN**(자율 시스템 번호, Autonomous System Number) | ASN 데이터베이스 | `AS64500 Example Budget Hosting` | IP를 *누가* 갖고 있나: 큰 클라우드, 가정용 ISP, 방탄 호스팅 | 큰 클라우드에는 우리 협력사와 공격자가 함께 삶 |
| **무작위성 측정** | 계산(엔트로피, 숫자 비율, n-gram 점수) | `entropy = 3.58` | 알고리즘으로 만든 도메인(DGA)은 무작위처럼 보임 | 짧은 이름은 점수가 낮고, 긴 사람 이름은 높게 나올 수 있음(아래 참고) |
| **취약점 정보** | 취약점 스캐너 | `CVE-xxxx-yyyy open, last scan 3 days ago` | 그 버그가 *있는* 호스트에 대한 익스플로잇 시도는 급함. 없는 호스트라면 훨씬 덜 급함 | 오래된 스캔. 스캐너도 놓침 |
| **사용자 맥락** | 디렉터리, 인사 시스템 | 부서, 직함, 그룹, 상사 | "재무팀 사용자가 관리 도구 실행"과 "IT 관리자가 관리 도구 실행"은 완전히 다름 | 그룹 구성원은 바뀜. 공용 계정과 서비스 계정 |
| **파일 이름과 해시** | EDR, 파일 목록, 샌드박스 | `invoice.pdf.exe`, SHA-256, 서명자, 흔한 정도 | 경로 하나를 "서명 없음, 장치 한 대에서만 봄, 14분 전 등장"으로 바꿈 | 빌드할 때마다 해시가 바뀜. 이름을 바꾼 정상 도구 |
| **필드 길이** | 계산 | `query_length = 63`, `uri_length = 2048` | 아주 긴 이름/URI는 터널링이나 인코딩된 데이터를 암시 | CDN과 추적용 URL도 김 |
| **같은 목적지에 가는 출발지 수** | 우리 로그 집계 | `org_clients_30d = 1` | 드문 목적지는 주목할 가치가 있고, 모두가 가는 목적지는 아마 업무용 | 한 사람을 노린 표적 공격도 "드물게" 보이지만, 한 사람의 취미 사이트도 그럼 |

마지막 열의 패턴이 핵심 교훈입니다. **보강 하나하나에는 다 정상적인 설명이 있습니다.** 힘은 보강끼리, 그리고 이미 수상한 무언가와 조합할 때 나옵니다.

### 예제: 무작위성을 손으로 재기 { #entropy }

<strong>도메인 생성 알고리즘(DGA, Domain Generation Algorithm)</strong>을 쓰는 악성코드는 무작위처럼 보이는 이름을 잔뜩 만듭니다(ATT&CK **T1568.002**, Dynamic Resolution: Domain Generation Algorithms). 그래서 "이 이름이 얼마나 무작위인가?"는 인기 있는 보강입니다. 보통 쓰는 측정값은 <strong>섀넌 엔트로피(Shannon entropy)</strong>입니다. 글자 하나가 평균적으로 몇 비트만큼 "뜻밖"인가를 잽니다.

```text
H = - sum over each distinct character c of  p(c) * log2(p(c))
    where p(c) = (times c appears) / (length of the string)
```

우리말로: 서로 다른 글자마다, 그 글자가 문자열에서 차지하는 비율을 구하고, 그 비율에 비율의 log(밑 2)를 곱하고, 다 더한 뒤 부호를 뒤집습니다. 같은 글자만 반복된 문자열의 엔트로피는 0이고, 모든 글자가 다른 문자열의 엔트로피는 log2(길이)입니다.

레이블 세 개(`.example` 앞부분)를 한 단계씩 계산해 봅시다.

**`mail`** — 네 글자, 모두 다름. 각각 p = 1/4.
H = −4 × (1/4 × log2(1/4)) = −4 × (0.25 × −2) = **2.00**.

**`streamhall`** — 열 글자: `s t r e a m h a l l`. `a`와 `l`은 두 번, `s t r e m h`는 한 번씩.
- p = 0.1인 글자 여섯 개: 각각 −0.1 × log2(0.1) = 0.1 × 3.32 = 0.332 → 6 × 0.332 = 1.993
- p = 0.2인 글자 두 개: 각각 −0.2 × log2(0.2) = 0.2 × 2.32 = 0.464 → 2 × 0.464 = 0.929
- H = 1.993 + 0.929 = **2.92**

**`xk7q9vz2mf`** — 열 글자, 모두 다름. H = log2(10) = **3.32**.

여기까진 좋습니다. 무작위 이름이 점수가 더 높습니다. 이제 반전입니다. **`mediacheck-update`**(열일곱 글자, 사람이 읽을 수 있는 이름)는 **3.45**로, 무작위 열 글자 이름보다 *더 높습니다*. 그냥 더 길고 서로 다른 글자를 많이 쓰기 때문입니다. 엔트로피는 길이에 따라 커집니다. 그래서 무작위성 검사는 길이, 숫자 비율, 사전·n-gram 측정("진짜 단어처럼 보이나?")과 함께 쓰고, 엔트로피 기준값 하나만으로는 오탐이 납니다.

### 같은 계산을 짧은 스크립트로 { #script }

SIEM에 무작위성 함수가 없으면, 작은 스크립트 — 예약된 룩업, 파이프라인 단계, REST 서비스로 돌림 — 로 필드를 더할 수 있습니다.

```python
import math
import sys
from collections import Counter

def shannon_entropy(text):
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())

def features(domain):
    label = domain.split(".")[0]
    digits = sum(ch.isdigit() for ch in label)
    return {
        "domain": domain,
        "label_length": len(label),
        "entropy": round(shannon_entropy(label), 2),
        "digit_ratio": round(digits / len(label), 2),
    }

for name in sys.argv[1:]:
    print(features(name))
```

한 줄씩:

- `import math`, `import sys`, `from collections import Counter` — 로그 함수, 명령줄 인자 접근, 항목마다 몇 번 나오는지 세는 도우미.
- `def shannon_entropy(text):` — 엔트로피 함수 정의.
- `counts = Counter(text)` — 글자마다 셉니다. `mail`이면 `{'m':1,'a':1,'i':1,'l':1}`.
- `total = len(text)` — 문자열 길이.
- `return -sum((n / total) * math.log2(n / total) for n in counts.values())` — 위의 공식. 개수 `n`마다 비율 × log2(비율)을 더하고 부호를 뒤집음.
- `def features(domain):` — 도메인 하나에 대한 보강 필드를 만듦.
- `label = domain.split(".")[0]` — 첫 번째 레이블을 가져옴(`xk7q9vz2mf.example`에서 `xk7q9vz2mf`). 실제 도구라면 공개 접미사(public suffix) 라이브러리로 등록 가능한 이름을 제대로 찾아야 합니다.
- `digits = sum(ch.isdigit() for ch in label)` — 숫자 개수.
- `return { ... }` 블록 — 새 필드들: 길이, 소수 둘째 자리로 반올림한 엔트로피, 숫자 비율.
- `for name in sys.argv[1:]: print(features(name))` — 명령줄로 받은 도메인마다 실행.

실행하면:

```text
$ python3 domain_features.py mail.example streamhall.example xk7q9vz2mf.example q3v8h2kz7w1p9t4x.example mediacheck-update.example
{'domain': 'mail.example', 'label_length': 4, 'entropy': 2.0, 'digit_ratio': 0.0}
{'domain': 'streamhall.example', 'label_length': 10, 'entropy': 2.92, 'digit_ratio': 0.0}
{'domain': 'xk7q9vz2mf.example', 'label_length': 10, 'entropy': 3.32, 'digit_ratio': 0.3}
{'domain': 'q3v8h2kz7w1p9t4x.example', 'label_length': 16, 'entropy': 4.0, 'digit_ratio': 0.44}
{'domain': 'mediacheck-update.example', 'label_length': 17, 'entropy': 3.45, 'digit_ratio': 0.0}
```

출력 읽기: `mediacheck-update`는 엔트로피가 `xk7q9vz2mf`보다 높지만 숫자 비율이 0입니다. 정말 무작위처럼 보이는 이름은 엔트로피도 높고 *그리고* 숫자 비율도 높습니다. 약한 특징 둘을 합치면 어느 하나보다 잘 가릅니다. 이 섹션 전체의 주제죠.

### 하나로는 부족하다: 보강 조합하기 { #combining }

보강을 조합하는 간단한 방법은 점수제입니다. 신호마다 점수를 더하고, 기준을 넘으면 규칙이 울리거나 심각도를 올립니다. Saltbush Freight는 DNS 조회에 이걸 씁니다.

| 신호(보강에서) | 점수 |
| --- | --- |
| 도메인이 최근 30일 안에 생성됨 | +3 |
| 상위 백만 목록에 순위 없음 | +1 |
| 내부 호스트가 처음으로 조회함 | +2 |
| 30일간 내부 호스트 1대만 조회 | +1 |
| 분류가 "Uncategorized"나 "Newly Registered" | +1 |
| 레이블 엔트로피 ≥ 3.5 **그리고** 숫자 비율 ≥ 0.25 | +2 |
| 위협 인텔리전스 일치 | +5 |
| 내부 허용 목록에 있는 도메인 | −10 |

규칙: **7점 이상**이면 경보, 4~6점이면 "주목"(경보는 없고 조사할 때 보임)으로 기록.

그날 아침 조회 세 건:

| 도메인 | 신호 | 점수 | 결과 |
| --- | --- | --- | --- |
| `unknownsite-4471.example` | 새것(+3), 순위 없음(+1), 처음 봄(+2), 호스트 한 대(+1), 미분류(+1), 엔트로피 3.58이고 숫자 비율 0.25(+2) | **10** | 경보 |
| `springsale-bayside.example`(협력사의 새 판촉 사이트) | 새것(+3), 순위 없음(+1), 처음 봄(+2). 전 직원 메일 후 호스트 40대, "Shopping"으로 분류됨 | **6** | 주목만 |
| `streamhall.example`(거대한 외국 동영상 사이트) | 순위 48, 2004년 생성, 매주 봄, 분류됨 | **0** | 아무것도 없음 |

신호 하나만으로는 좋은 규칙이 안 됐을 겁니다. "새 도메인"만 보면 협력사 사이트에서 울리고, "순위 없음"만 보면 수천 건에서 울리고, "무작위처럼 보임"만 보면 `mediacheck-update`에서 울립니다. 합치니 맞는 도메인이 맨 위로 올라옵니다. 요즘 SIEM의 <strong>위험 기반 경보(risk-based alerting)</strong>도 같은 생각입니다.

## SIEM의 보강 기능 { #siem }

모든 SIEM은 보강할 수 있습니다. 이름만 다릅니다. 흔한 방식들입니다.

| 플랫폼 / 도구 | 기능 이름 | 무엇인가 |
| --- | --- | --- |
| Splunk | 룩업(CSV, KV 스토어, 외부 스크립트), 보안 앱의 자산·신원 프레임워크 | 필드를 테이블이나 스크립트 출력과 맞춰 보고 열을 더함 |
| Logstash / Elastic | 필터 플러그인(`geoip`, `translate`, `dns`, `elasticsearch`, `http`, `jdbc_streaming` 등), Elasticsearch enrich 프로세서 | 수집 시점에 데이터베이스, 사전, 다른 인덱스, 웹 서비스에서 필드를 더함 |
| QRadar | 참조 집합 / 맵 / 테이블(reference sets/maps/tables) | 규칙과 검색이 대조할 수 있는 목록과 키-값 테이블 |
| ArcSight | 맵 파일(map files), 액티브 리스트 | 커넥터나 매니저에 올려서 값을 더하거나 시험하는 테이블 |
| McAfee(현 Trellix) ESM | 데이터 보강 소스(data enrichment sources) | 데이터베이스, 파일, 웹 소스에서 정기적으로 가져와 룩업으로 씀 |
| AlienVault(현 LevelBlue) USM | 플러그인과 내장 위협 인텔리전스 연동 | 지원하는 소스의 파싱과 보강 |
| Microsoft Sentinel | 워치리스트(watchlists), 위협 인텔리전스 테이블, `externaldata` | 질의 시점에 분석 규칙에 조인하는 테이블 |

내장 기능이 딱 맞지 않아도 거의 언제나 방법이 있습니다. 데이터를 정기적으로 **룩업 테이블**에 올리거나, 파이프라인이 직접 만든 작은 **REST API**(예: Python)를 부르게 하거나, SIEM이 **명령**이나 스크립트를 실행하게 하면 됩니다. 뜻이 있는 곳에 길이 있습니다.

### 예제: 수집 시점에 보강하는 파이프라인 { #pipeline }

Saltbush Freight는 방화벽과 DNS 로그를 검색 클러스터에 넣기 전에 Logstash를 거치게 합니다. 이 필터 블록이 GeoIP, ASN, 자산 중요도를 더합니다.

```text
filter {
  geoip {
    source => "[destination][ip]"
    target => "destination"
  }
  geoip {
    source                => "[destination][ip]"
    target                => "destination"
    default_database_type => "ASN"
  }
  translate {
    source          => "[source][ip]"
    target          => "[source][asset][criticality]"
    dictionary_path => "/etc/logstash/lookups/asset_criticality.yml"
    fallback        => "unknown"
    refresh_interval => 3600
  }
}
```

한 줄씩:

- `filter { ... }` — Logstash 파이프라인에서 이벤트를 바꾸는 단계(`input`과 `output` 사이).
- `geoip {` — GeoIP 필터 플러그인.
- `source => "[destination][ip]"` — 조회할 IP가 든 필드(Elastic Common Schema 필드 `destination.ip`).
- `target => "destination"` — 결과를 넣을 곳. ECS에서는 `destination.geo.country_iso_code`, `destination.geo.city_name`, `destination.geo.location` 등이 채워집니다.
- `default_database_type => "ASN"`이 붙은 두 번째 `geoip` 블록 — 같은 IP를 ASN 데이터베이스에서 조회. `destination.as.number`와 `destination.as.organization.name`이 채워집니다.
- `translate {` — 사전 조회 플러그인.
- `source => "[source][ip]"` — 조회할 내부 IP.
- `target => "[source][asset][criticality]"` — 새로 만들 필드.
- `dictionary_path => ".../asset_criticality.yml"` — `ip: 값` 쌍이 든 파일. 자산 목록에서 매일 밤 내보냄. 예: `"10.20.1.10": "crown-jewel"`.
- `fallback => "unknown"` — 사전에 IP가 없을 때 쓸 값. 필드를 비워 두는 대신 `unknown`을 명시하면, 규칙이 "모르는 자산"을 의도적으로 다룰 수 있습니다. 그 자체를 수상하게 보는 경우도 많습니다.
- `refresh_interval => 3600` — 한 시간마다 파일을 다시 읽어서, 재시작 없이 새 자산 목록을 반영.

파이프라인을 나온 방화벽 이벤트는 이렇게 생깁니다.

```text
source.ip                          = 10.20.1.10
source.asset.criticality           = crown-jewel
destination.ip                     = 203.0.113.80
destination.port                   = 443
destination.geo.country_iso_code   = (country code)
destination.as.number              = 64511
destination.as.organization.name   = Example Residential Broadband
event.action                       = allow
```

이제 규칙이 "핵심 자산(crown-jewel) 서버가 가정용 인터넷 ASN으로 나가는 연결을 허용받음"이라고 말할 수 있습니다. IP 두 개와 포트 하나뿐인 원래 줄로는 불가능했던 일입니다. (서버가 가정용 인터넷 회선과 통신하는 건 리버스 셸이나, 공격자 자신의 컴퓨터로 데이터를 빼돌리는 고전적인 신호입니다.)

!!! tip "[보충] 수집 시점이냐 검색 시점이냐"
    **수집 시점**에 보강하면 *이벤트가 일어난 그때* 사실이었던 것(그 IP의 주인, 그 노트북의 사용자, 그 도메인의 분류)이 기록되고 규칙도 빠릅니다. **검색 시점**에 보강하면 늘 최신 데이터를 쓰고 저장 공간이 안 들지만, 역사를 다시 쓸 수 있습니다. 내년에 보면 작년 이벤트에 내년의 노트북 주인이 표시됩니다. 흔한 분배는 이렇습니다. 신원, 자산, GeoIP는 수집 시점에, 빨리 바뀌는 위협 인텔리전스는 검색 시점에(또는 둘 다). [로그 파이프라인 섹션](../log-pipeline/enrichment-normalization-storage.md)에서 더 깊이 다룹니다.

## 자산과 사용자 보강 { #asset-user }

이 데이터가 SIEM *안에* 있든 그때그때 조회하든, SIEM은 **우리 자산과 사용자**에 대한 사실을 이벤트에 붙여야 합니다. 침해에 어떤 사용자 이름이 얽혔는지 아는 것도 좋지만, 그 사람이 어느 그룹에 있는지, 어디에 앉는지, 어떤 종류의 호스트였는지, 마지막 취약점 스캔이 무엇을 찾았는지, 그 시스템이 사업에 얼마나 중요한지까지 알면 훨씬 낫습니다.

주요 출처 세 가지:

- **취약점 스캐너** — 알려진 취약점, 열린 포트, 마지막 스캔 날짜, CVE 번호와 세부 내용.
- **자산 목록 / CMDB** — 호스트 이름, MAC 주소, 중요도, OS, 장치 종류, 담당자, 위치.
- **디렉터리(Active Directory / 클라우드 신원)** — 사용자와 호스트 속성, 그룹 구성원, 직함, 부서, 상사, 물리적 위치, 계정 종류(사람, 서비스, 관리자).

### 예제: RDP 로그온, 보강 전과 후 { #rdp-example }

Windows 이벤트 **4624**("계정이 성공적으로 로그온했습니다")는 로그온이 성공할 때마다, 로그온을 *받은* 컴퓨터에 기록됩니다. `LogonType`이 방법을 알려 줍니다. **2**는 키보드 앞에서 대화형, **3**은 네트워크(파일 공유 등), **10**은 RemoteInteractive(원격 데스크톱). 공격자가 신경 쓰는 이유: 유효한 자격 증명을 손에 넣으면(ATT&CK **T1078**, Valid Accounts) RDP는 기계 사이를 옮겨 다니는 가장 좋아하는 방법 중 하나이고(**T1021.001**, Remote Services: Remote Desktop Protocol), 옮길 때마다 목적지에 4624 유형 10이 남기 때문입니다.

**보강 전**(단순화):

```text
EventID:            4624
Computer:           SBF-SQL02.sbf.example
TargetUserName:     p.osei
TargetDomainName:   SBF
LogonType:          10
IpAddress:          10.20.7.41
WorkstationName:    SBF-WS-0921
```

필드별로: `Computer` — 로그온을 받은 기계. `TargetUserName`/`TargetDomainName` — 로그온한 계정. `LogonType` 10 — 원격 데스크톱. `IpAddress`와 `WorkstationName` — 연결이 어디서 왔나.

사용자가 서버에 RDP로 접속했습니다. 괜찮은 걸까요? 알 수가 없습니다.

**보강 후:**

```text
EventID:                         4624
Computer:                        SBF-SQL02.sbf.example
TargetUserName:                  p.osei
LogonType:                       10
IpAddress:                       10.20.7.41
-- asset enrichment (destination) --
dest.asset.role:                 Production database (payroll)
dest.asset.criticality:          crown-jewel
dest.asset.owner:                Database Team
dest.vuln.last_scan:             2026-11-17
dest.vuln.critical_open:         1  (remote code execution in an unpatched service)
-- asset enrichment (source) --
src.asset.hostname:              SBF-WS-0921
src.asset.type:                  Standard laptop
src.asset.assigned_user:         p.osei
-- user enrichment --
user.title:                      Payroll Officer
user.department:                 Finance
user.groups:                     Finance-Users, Payroll-App-Users
user.admin_groups:               none
user.rdp_to_this_host_90d:       0
```

더해진 것을 우리말로: 목적지는 급여 운영 데이터베이스이고 핵심 자산, 담당은 DB팀, 마지막 스캔은 11월 17일, 패치 안 된 서비스에 원격 코드 실행 취약점 하나가 열려 있음. 출발지는 `p.osei`에게 지급된 일반 노트북. 사용자는 재무팀 급여 담당자이고, 관리자 그룹 없음, 90일간 이 호스트로 RDP한 적 0번.

이제 분석가도(규칙도) 봅니다. 관리자 권한도 없고 **이력도 없는** 재무팀 사용자가 방금 **핵심 자산인 급여 데이터베이스 서버**에 대화형으로 로그인했고, 그 서버에는 열린 심각한 취약점까지 있습니다. 급여 담당자는 급여 *응용 프로그램*을 쓰지, 데이터베이스 서버에 RDP로 들어가지 않습니다. 이건 곧장 대기열 맨 위로 갑니다. 첫 질문도 저절로 나옵니다. `p.osei`가 지금 정말 SBF-WS-0921 앞에 있나? 그 노트북은 무엇을 하고 있었나?

같은 이벤트인데 `user.groups`에 `DB-Admins`가 있고, `user.rdp_to_this_host_90d`가 23이고, 열린 변경 티켓이 있다면? 거의 확실히 일상 업무입니다. **날것의 이벤트는 같은데 우선순위는 정반대**, 그걸 전적으로 보강이 결정했습니다.

## 간단한 도메인·IP 예 { #domain-example }

보강이 왜 중요한지 보여 주는 고전적인 예입니다. DNS 조회 두 건이 경보를 띄웠습니다. 각각이 받은 IP가 위협 인텔리전스 피드 하나에서 "악성"으로 표시돼 있었기 때문입니다. 아주 흔한 상황이죠. 보강이 없으면 가진 건 이게 다입니다.

| | 조회 A | 조회 B |
| --- | --- | --- |
| 도메인 | `streamhall.example` | `mediacheck-update.example` |
| IP | `198.51.100.23` | `203.0.113.142` |

…그리고 누군가 어디선가, 알 수 없는 이유로 두 IP를 다 나쁘다고 했다는 사실뿐. 어느 쪽을 먼저 조사하겠습니까? 알 방법이 없습니다. 이제 보강을 더해 봅니다.

| | 조회 A | 조회 B |
| --- | --- | --- |
| 도메인 | `streamhall.example` | `mediacheck-update.example` |
| IP | `198.51.100.23` | `203.0.113.142` |
| 생성일 | 2004-10-21 | 하루 전 |
| 상위 사이트 순위 | 48 | 순위 없음 |
| 분류 | 엔터테인먼트 / 동영상 | 악성 / 원치 않는 프로그램 |
| 위험도 | 최소 | 높음 |
| ASN | 대형 콘텐츠 전송 네트워크 | 작은 가상 서버 호스팅 |
| 30일간 내부 호스트 수 | 212 | 1 |

답이 바로 나옵니다. **B**입니다. 조회 A는 세계에서 가장 많이 찾는 동영상 사이트 중 하나인데, 분석가 대부분이 살아 본 적 없는 나라에서 인기라서 보강 없이는 이름만으로는 아무 의미가 없었습니다. 그 IP는 공유 콘텐츠 전송 네트워크(CDN)에 있고, 거기서는 나쁜 입주자 하나 때문에 주소 대역 전체가 등재될 수 있습니다. 피드가 그걸 표시한 이유죠. 조회 B는 하루 됐고, 순위 없고, 악성으로 분류됐고, 호스트 한 대만 갔습니다. 새로 등록된 악성코드 배포나 C2 도메인과 딱 맞습니다(그걸 등록하는 행위는 ATT&CK **T1583.001**, Acquire Infrastructure: Domains). 보강이 아니었다면 각각 몇 분씩 손으로 찾아봐야 했을, 특징 적은 로그 두 줄에서 바로 답을 줬습니다.

보강이 **피드**에 대해 말해 주는 것도 보세요. 큰 CDN 주소에 대한 IP 평판 일치는 약한 증거입니다. 이 예에서 나오는 좋은 튜닝 결과는, 다른 수상한 점이 함께 있지 않으면 큰 CDN/클라우드 ASN에 대한 IP만의 위협 인텔리전스 일치는 심각도를 낮추는 규칙입니다.

## 함정 { #pitfalls }

- **오래된 데이터.** 3월에 마지막으로 내보낸 자산 목록, 지난 분기의 취약점 스캔, 한 번도 업데이트 안 한 GeoIP 데이터베이스. 틀린 보강은 없는 것보다 나쁩니다. 사람들이 믿으니까요. 가능하면 보강 필드에 "기준 날짜"를 같이 기록하세요.
- **공유 인프라.** CDN, 큰 클라우드, 공유 호스팅은 서로 관계없는 수천 개 사이트를 같은 IP에 둡니다. 거기서는 IP 평판과 GeoIP의 의미가 훨씬 작고, 도메인 수준 보강이 더 중요합니다.
- **인기 있다 ≠ 안전하다.** 상위 도메인에는 공격자가 매일 악용하는 파일 공유, 코드 저장소, 양식 작성기, 클라우드 저장소가 들어 있습니다. "순위 있음"은 *등록 기반* 위협에 대한 의심을 낮출 뿐, 큰 플랫폼에 올라간 콘텐츠에 대한 의심을 낮추지 않습니다.
- **조회가 샌다.** 모든 내부 도메인, 해시, IP를 외부 서비스에 보내면, 바깥사람(자기 인프라를 지켜보는 공격자 포함)에게 우리가 무엇을 조사하는지 알려 줄 수 있고, 내부 이름이 샐 수도 있습니다. 피드의 로컬 사본과 제출 내용을 공유하지 않는 서비스를 고르세요. [분석 OPSEC](../analysis-opsec/opsec-tlp-pap.md)을 보세요.
- **빈 필드.** 보강 소스가 죽으면 필드가 빈칸이 됩니다. 빈칸을 "경보"(더 안전)로 볼지 "경보 안 함"(더 조용)으로 볼지 명시적으로 정하고, 보강 소스 자체도 감시하세요.
- **비용과 호출 제한.** 유료 API는 분당 조회 수를 제한하는 경우가 많고, 모든 DNS 질의를 외부로 보강하면 비싸고 느립니다. 양이 많을 때는 로컬(캐시된 목록, 데이터베이스)로 보강하고, 이미 흥미로운 소수의 이벤트에만 외부 서비스를 부르세요.

## 탐지 정확도 사슬 한눈에 보기 { #summary }

이 페이지로 섹션이 마무리되니, 사슬 전체를 정리합니다.

```text
 1. TOOL       pick the sensor that sees the most security-relevant fields
 2. LOGGING    turn on every useful field (command lines, script blocks, full URLs)
 3. FORMAT     choose structured output so parsing is reliable; monitor parse health
 4. ENRICH     add context: threat (reputation, age, rank), environment (asset, user,
               vulnerability), computed (entropy, length, prevalence)
 5. ANALYTIC   now write the rule - on field-rich, parsed, enriched data -
               with as few conditions as the separation allows
```

우리말로: 1. 도구 — 보안에 쓸모 있는 필드를 가장 많이 보는 센서를 고른다. 2. 로깅 — 쓸모 있는 필드를 전부 켠다(명령줄, 스크립트 블록, 전체 URL). 3. 형식 — 파싱이 믿을 만하도록 구조화된 출력을 고르고, 파싱 상태를 감시한다. 4. 보강 — 맥락을 더한다. 위협(평판, 나이, 순위), 환경(자산, 사용자, 취약점), 계산(엔트로피, 길이, 흔한 정도). 5. 분석 규칙 — 이제 규칙을 쓴다. 필드가 풍부하고, 파싱되고, 보강된 데이터 위에, 가를 수 있는 한 가장 적은 조건으로.

정리하면:

- 필드가 많은 로그일수록 좋은 분석 규칙을 쓰기 쉽다.
- 파싱은 무엇보다 중요하다. 파싱 안 된 필드는 시험할 수 없는 필드다.
- 보강은 이미 가진 정보에 데이터와 맥락을 더해 준다. 특징이 많든 적든 거의 모든 로그가 어떤 식으로든 보강의 덕을 본다.
- 필드가 풍부하고, 파싱되고, 보강된 데이터에 분석 규칙을 적용할 때 정확도 높은 탐지의 가능성이 가장 크다.

### 물어야 할 질문 하나 { #the-question }

규칙이 시끄럽거나 어떻게 써야 할지 모르겠을 때 이렇게 물으세요. **"이 로그 안에 딱 한 가지 정보가 들어 있다면 정탐과 오탐을 가를 수 있을까? 그게 뭐지?"** 그리고 그걸 보강으로 만들어 낼 방법을 찾으세요. Saltbush Freight의 예 세 가지입니다.

| 고전하는 규칙 | 빠진 한 조각 | 그걸 주는 보강 |
| --- | --- | --- |
| "서버에서 밖으로 나가는 SSH"가 백업 작업에 울림 | "이 목적지가 우리 백업 대상 중 하나인가?" | 서버 역할별로 승인된 SSH 목적지 룩업 테이블 |
| "새 나라에서 로그온"이 출장 직원에게 울림 | "이 사람이 출장 중인 걸 알고 있나?" | 사용자 기준으로 조인한 출장 예약 피드나 인사 시스템 표시 |
| "실행 파일 다운로드"가 소프트웨어 업데이트에 울림 | "우리가 쓰는 벤더가 서명한 파일인가?" | EDR / 파일 목록의 서명자와 흔한 정도 |

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    SIEM의 핵심 업무로서의 보강, 보강 메뉴, "하나로는 결정되지 않는다", 분류에서의 자산·사용자 맥락, 수집 시점과 검색 시점의 맞교환, "무엇이 있으면 정탐과 오탐을 가를 수 있나?"라는 질문은 모두 기본이고 바뀌지 않았습니다. Windows **4624**와 로그온 유형 2/3/10, ATT&CK **T1078**, **T1021.001**, **T1568.002**, **T1583.001**은 현재 쓰입니다. Logstash의 `geoip`와 `translate` 필터는 현재 8.x 버전에서 ECS 필드 이름으로 위와 같이 동작합니다.

!!! info "[변경됨] 바뀐 점"
    - **Alexa 순위는 사라졌습니다.** Alexa의 상위 사이트 서비스는 2022년 5월에 문을 닫았습니다. 탐지 팀은 이제 연구용으로 만든 **Tranco** 목록, **Cloudflare Radar** 도메인 순위, 또는 DNS 제공업체의 리졸버 기반 인기도 데이터 같은 대안을 씁니다. Alexa API를 부르는 옛 규칙이나 스크립트는 그냥 실패합니다.
    - **WHOIS는 대부분 RDAP로 넘어갔습니다.** ICANN은 2025년 1월, 일반 최상위 도메인의 레지스트리와 등록 대행자가 옛 43번 포트 WHOIS 서비스를 운영해야 하는 의무를 끝냈습니다. 이제 등록 정보는 **RDAP**(HTTPS 위의 구조화된 JSON)로 옵니다. 개인정보 가림 때문에 소유자 정보는 대개 숨겨져 있지만, 생성일은 여전히 쓸모 있는 필드입니다. WHOIS 텍스트를 파싱하는 보강은 바꾸세요.
    - **SIEM 제품들의 주인이 바뀌었습니다.** IBM은 2024년에 QRadar SaaS 사업을 Palo Alto Networks에 팔았고(고객은 Cortex XSIAM으로 옮겨지는 중), ArcSight는 OpenText의 일부가 됐고, McAfee ESM은 Trellix ESM으로 이어지고, AlienVault USM은 LevelBlue에 있습니다. 보강 *방식* 자체는 그대로지만, 현재 제품 이름과 로드맵을 확인하세요.
    - **보강은 대부분 내장됐습니다.** 요즘 SIEM/XDR 플랫폼은 위협 인텔리전스, 신원, 자산, 파일의 흔한 정도 보강을 기본으로 제공하고, 엔터티 중심 화면(이 사용자/호스트에 대해 아는 모든 것)이 손으로 만든 룩업의 상당수를 대신했습니다.
    - **AI 도우미가 즉석에서 보강합니다.** SOC 코파일럿과 분류 에이전트가 맥락(평판, 소유자, 관련 경보)을 모아 사건에 요약해 넣습니다. 쓸모 있지만, 출처가 보이고 확인할 수 있어야 하며, 위의 함정을 전부 물려받습니다.
    - DNS 보안 업체의 **"새로 관측된 도메인(newly observed domain)" 피드**가 이제 흔하고 값싼 보강이 됐고, **보호 DNS** 서비스는 갓 생긴 도메인을 정책으로 막는 경우가 늘었습니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **보강 하나로 경보하지 말 것**("도메인 30일 미만", "IP가 X국", "엔트로피 > 3.5"). 각각 정상적인 설명이 많습니다. 조합하세요.
    - **CDN이나 큰 클라우드 주소에 대한 IP 평판 일치를 강한 증거로 보지 말 것.** 도메인과 ASN을 확인하세요.
    - **내부 데이터를 공개 조회 서비스에 함부로 보내지 말 것.** 내부 도메인 이름, 내부 파일의 해시, 조사 대상이 샐 수 있습니다.
    - **보강 실패가 조용히 지나가게 두지 말 것.** 소스를 감시하고 빈 필드를 어떻게 다룰지 정하세요.
    - **없어진 서비스에 기대지 말 것**(Alexa API, WHOIS 텍스트 파싱). 현재 순위 목록과 RDAP로 옮기세요.

## 확인 문제 { #quiz }

### 문제 1

DNS 규칙이 질의한 도메인의 레이블 엔트로피가 3.4를 넘을 때마다 경보를 냅니다. 일주일 뒤 보니 경보 대부분이 길고 읽을 수 있는 마케팅·소프트웨어 업데이트 이름입니다. 왜 그런지 설명하고, 보강을 써서 규칙을 다시 설계하세요.

??? success "정답과 해설"
    섀넌 엔트로피는 문자열 길이와 서로 다른 글자 수에 따라 커집니다. 그래서 `mediacheck-update`(3.45) 같은 길고 읽을 수 있는 이름이 `xk7q9vz2mf`(3.32) 같은 짧은 무작위 이름보다 점수가 높습니다. 엔트로피 기준값 하나만 쓰면 긴 정상 이름에 불리하게 치우칩니다. 전형적인 보강 하나짜리 규칙이죠.

    더 나은 설계는 약한 신호 여럿을 조합합니다. 엔트로피 **그리고** 높은 숫자 비율(또는 낮은 사전/n-gram 점수), **그리고** 순위 없는 도메인, **그리고** 환경에서 최근에 처음 봤거나 호스트 한 대만 감, 선택적으로 **그리고** 새로 등록된 도메인. 점수제나 위험 점수를 써서 어느 하나만으로는 경보가 안 나게 하고, 알려진 업데이트/CDN 도메인 허용 목록을 더합니다. 목표는 각각에 정상적인 설명이 있지만 한꺼번에 다 맞는 일은 드문 특징 여러 개입니다.

### 문제 2

분석가가 4624 이벤트를 받았습니다. `LogonType 10`, 사용자 `j.wallace`, 목적지 `SBF-HR01`, 출발지 `10.20.9.12`. 원하는 자산·사용자 보강을 나열하고, 이걸 긴급하게 만드는 조합 하나와 일상 업무로 만드는 조합 하나를 설명하세요.

??? success "정답과 해설"
    4624는 목적지에서의 로그온 성공이고, 유형 10은 원격 데스크톱입니다. 공격자가 유효한 자격 증명을 가지면(T1078) 흔히 쓰는 내부 이동 방법(T1021.001)입니다.

    쓸모 있는 보강: **목적지** — 역할, 중요도, 담당자, OS, 마지막 취약점 스캔과 열린 심각한 문제. **출발지** — 호스트 이름, 장치 종류, 지급된 사용자, 특권 관리 워크스테이션인지. **사용자** — 직함, 부서, 그룹 구성원(특히 관리자 그룹), 계정 종류(사람/서비스/관리자), 상사, 위치, 이력("최근 90일간 이 호스트에 RDP").

    **긴급**: 사용자가 관리자 그룹 없는 마케팅팀이고, 어떤 서버에도 RDP한 적이 없고, 출발지는 다른 사람에게 지급된 노트북이고, SBF-HR01은 인사 기록을 가진 핵심 자산. **일상**: 사용자가 HR-Systems-Admins 그룹에 있고, 자기 관리 워크스테이션에서 이 호스트로 일주일에 몇 번씩 RDP하고, 유지 보수 변경 티켓이 열려 있음. 날것의 이벤트는 같고, 우선순위는 보강이 정합니다.

### 문제 3

위협 인텔리전스 피드 때문에 하루 300건의 DNS 조회가 경보를 냅니다. 받은 IP가 "악성"이라서입니다. 그런데 거의 다 인기 웹사이트로 밝혀집니다. 보강을 이용해 무슨 일이 일어나는지 설명하고, 이 탐지를 쓸모 있게 만드는 방법을 말하세요.

??? success "정답과 해설"
    표시된 IP는 아마 **공유 인프라** — 큰 콘텐츠 전송 네트워크, 클라우드 플랫폼, 공유 호스팅 — 일 겁니다. 거기서는 나쁜 입주자 하나 때문에 주소가 등재되고, 관계없는 인기 도메인 수천 개가 같은 IP로 풀립니다. IP 평판만으로는 이걸 가를 수 없습니다.

    쓸모 있게 만들려면 일치할 때마다 **ASN**(큰 CDN/클라우드인가?), **도메인 순위·나이·분류**, 도메인에 가는 **내부 호스트 수**로 보강합니다. 그다음: 큰 CDN/클라우드 ASN에 대한 IP만의 일치는 다른 신호와 함께가 아니면 낮은 심각도로 둡니다. 도메인 자체가 새것이거나, 순위 없거나, 미분류이거나, 표시됐다면 심각도를 올립니다. 공유 인프라에는 IP 지표보다 도메인·URL 수준 지표를 우선합니다. 분석 결과를 인텔리전스 출처에 돌려주거나 피드의 가중치를 조정합니다. 위의 도메인 두 개 예와 똑같습니다. 보강이 "어느 쪽이 중요한가"에 바로 답해 줍니다.

## 관련 레퍼런스 { #related }

- [로그 특징](log-features.md) — 앞 페이지: 어떤 로그가 어떤 필드를 담나
- [탐지 결과, 민감도와 특이도](sensitivity-specificity.md) — 가르는 정보가 진짜 해법인 이유
- [보강, 정규화, 저장](../log-pipeline/enrichment-normalization-storage.md) — 수집 시점 대 검색 시점 보강과 공통 스키마
- [도메인 신호](../dns/domain-signals.md) · [DNS 악용](../dns/dns-abuse.md)
- [악성 HTTP와 평판](../http-analysis/evil-http-and-reputation.md)
- [로그인 이벤트(4624, 4625)](../important-events/logins.md)
- [분석 OPSEC, TLP와 PAP](../analysis-opsec/opsec-tlp-pap.md)
- [자산 목록, 취약점, 패치](../endpoint-defense/inventory-vulns-patching.md)
