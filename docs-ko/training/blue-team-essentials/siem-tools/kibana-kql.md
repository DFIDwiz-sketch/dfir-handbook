---
title: "Kibana와 KQL로 검색하기 — SIEM으로서의 Elastic Stack, Discover 화면, Kibana Query Language 단계별 익히기, 그리고 Lucene·ES|QL 비교"
tags:
  - training
  - blue-team
  - soc
  - siem
  - kibana
  - kql
  - elastic
---

# Kibana와 KQL로 검색하기 — SIEM으로서의 Elastic Stack, Discover 화면, Kibana Query Language 단계별 익히기, 그리고 Lucene·ES|QL 비교 { #kibana-kql }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지는 어떤 SIEM이든 하는 일을 설명했습니다. 이 페이지는 하나를 직접 만져 봅니다. 여기서는 실습용 SIEM으로 쓰고, 실제 SOC에서도 널리 쓰이는 **Elastic Stack**입니다. 먼저 **구조**를 봅니다 — 에이전트와 Beats가 수집하고, Logstash(또는 수집 파이프라인)가 파싱하고 보강하고, **Elasticsearch**가 모든 로그를 **인덱스(Index)** 안의 JSON <strong>문서(Document)</strong>로 저장하고, **Kibana**가 웹 화면 역할을 합니다. 그리고 각 필드가 어떻게 <strong>매핑(Mapping)</strong>됐는지(keyword, text, 숫자, IP, 날짜)가 왜 쿼리가 무엇에 맞을지를 결정하는지 봅니다. 다음은 **Discover** 화면을 조각조각: 시간 선택기, 데이터 뷰, 검색창, 상위 값이 보이는 필드 목록, 히스토그램, 문서 표, 그리고 화면이 실제로 어떻게 보이는지 짧은 검색 과정. 이 페이지의 중심은 <strong>Kibana Query Language(KQL)</strong>입니다. 가상의 Zeek, Sysmon, Windows 데이터로 처음부터 배웁니다. 자유 텍스트, 필드 일치, 범위, `and`/`or`/`not`과 우선순위, 값 목록, 구문(Phrase), 와일드카드, "필드가 있나", 이스케이프, 중첩 필드 — 쿼리마다 토큰 하나하나 쪼개고 돌아오는 결과까지 봅니다. 이어서 실제 **조사** 예제에서 경보 하나(재무 워크스테이션의 인코딩된 PowerShell)를 DNS, 연결, HTTP, TLS 데이터로 KQL 쿼리 아홉 개를 이어 가며 따라갑니다. 마지막으로 KQL을 **Lucene**(정규식, 퍼지, 범위 문법), **ES|QL**(세고, 묶고, 조인하는 파이프 언어)과 비교하고, 같은 질문을 세 언어로 답해 보고, Microsoft의 Kusto Query Language와 이름이 겹치는 문제를 설명합니다. 2026년 관점에서는 Kibana 9, ES|QL의 성장, AI 도우미, 그리고 여전히 분석가를 넘어뜨리는 함정을 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 조직(Harbourline Logistics), 호스트 이름, 사용자 이름, 도메인(모두 `.example`), IP 주소(문서용과 사설 대역), 프로세스 이름, 해시, 건수, 시각은 설명용 가상 값입니다. 필드 이름은 Elastic 통합(Integration)이 일반적으로 쓰는 Elastic Common Schema(ECS)를 따랐습니다. 여러분 파이프라인의 필드 이름은 다를 수 있으니 항상 필드 목록을 확인하세요. Kibana 메뉴는 일반적으로 보이는 대로 설명했고, 정확한 표기는 버전마다 조금씩 다릅니다.

## 한눈에 보는 핵심 8가지 { #key-points }

1. **Elastic Stack**은 여느 SIEM처럼 동작합니다. **수집기**(Elastic Agent, Beats, syslog)가 로그를 보내고, <strong>Logstash나 수집 파이프라인(Ingest Pipeline)</strong>이 파싱·필터링·보강하고, **Elasticsearch**가 로그 하나하나를 **인덱스**(대략 테이블) 안의 JSON **문서**로 저장하고, **Kibana**가 검색하고 시각화합니다.
2. <strong>데이터 뷰(Data View)</strong>(옛 버전에서는 **인덱스 패턴(Index Pattern)**)는 Kibana에 어느 인덱스를 검색할지 알려 줍니다. 예: `logs-zeek*`, `*`. 무엇보다 먼저 알맞은 데이터 뷰와 알맞은 **시간 범위**를 고르세요. "결과 없음"의 대부분이 이 둘 중 하나 때문입니다.
3. **Discover**가 주 검색 화면입니다. 시간 선택기, 데이터 뷰, 검색창, **필드 목록**(필드를 누르면 상위 5개 값, 열로 추가), **히스토그램**(드래그해서 시간 확대), **문서 표**(행을 펼치면 모든 필드).
4. **KQL 기본:** `term`은 모든 기본 필드를 검색, `field:value`는 필드 하나를 검색, `field > 1024`는 범위, `and`·`or`·`not`으로 조합, `field:(a or b)`는 짧은 목록, 따옴표는 **구문**, `*`는 와일드카드, `field:*`는 "그 필드가 있다".
5. **`and`가 `or`보다 먼저 묶입니다.** `a or b and c`는 `a or (b and c)`입니다. 둘을 섞을 때는 꼭 괄호를 쓰세요.
6. 쿼리가 무엇에 맞는지는 **필드 매핑**에 달렸습니다. **keyword** 필드는 값 전체가 정확히 같아야 맞고(대개 대소문자 구분), **text** 필드는 낱말 단위로 맞고, **숫자·IP·날짜**는 범위가 됩니다(IP는 `10.20.0.0/16` 같은 CIDR도). 쿼리 결과가 없으면 아무 일도 없었다고 결론 내리기 전에 매핑부터 확인하세요.
7. KQL에는 **정규식이 없고** 퍼지 일치도 없습니다. `/정규식/`과 `~`가 필요하면 검색창을 **Lucene**으로 바꾸세요. 세기, 묶기, 통계, 조인이 필요하면 이제 Discover에 들어 있는 파이프 쿼리 언어 **ES|QL**을 씁니다.
8. Kibana의 KQL은 Microsoft의 **Kusto Query Language**(이것도 KQL이라 부르고, Sentinel과 Defender에서 씀)가 **아닙니다**. 세 글자는 같지만 완전히 다른 언어입니다.

## SOC에서 왜 중요한가 { #why }

선별(Triage) 판단 하나하나가 검색 위에 서 있습니다. "이 경보가 진짜인가?"는 "이 호스트가 그 전 10분 동안 무엇을 했나?", "다른 호스트도 그 도메인에 접속했나?"가 되고, 이것들이 하나하나 쿼리입니다. 쿼리를 빠르고 정확하게 쓰는 분석가는 몇 분 안에 답합니다. 그렇지 못한 분석가는 도움을 기다리거나, 더 나쁘게는 필드 이름이 틀렸거나 대소문자가 안 맞았거나 괄호 없는 `or` 때문에 조용히 아무것도 못 찾은 쿼리를 믿어 버립니다.

Elastic Stack은 가장 널리 쓰이는 SIEM 플랫폼 중 하나입니다. Elastic Security로도 쓰이고, 다른 제품 밑의 엔진으로도 쓰입니다. 그리고 많은 분석가가 처음 배우는 쿼리 언어가 KQL입니다. 여러분 SOC가 다른 SIEM을 쓰더라도, 여기서 익히는 습관 — 데이터와 시간을 먼저 고르기, 자유 텍스트가 아니라 필드로 맞추기, 필드 유형 알기, 불리언 논리를 명시적으로 묶기, 결과 0건이 정말 무슨 뜻인지 확인하기 — 은 모든 쿼리 언어에 그대로 통합니다.

## SIEM으로서의 Elastic Stack { #elastic-stack }

### 구성 요소 { #pieces }

```text
 Endpoints / servers ──► Elastic Agent / Beats ─┐
 Zeek, firewall, DNS ──► syslog / files ────────┼─► Logstash or ingest pipelines ─► Elasticsearch ◄─► Kibana ◄── analyst
 Cloud services ───────► API integrations ──────┘     (parse, filter, enrich)        (store, index)    (search, visualise, alert)
```

- **수집.** **Elastic Agent**(지금의 단일 에이전트, Fleet으로 중앙 관리)나 예전의 가벼운 **Beats**(Windows 이벤트 로그용 Winlogbeat, 로그 파일용 Filebeat, 네트워크 데이터용 Packetbeat)가 호스트에서 돌며 이벤트를 보냅니다. 네트워크 장비는 대신 syslog를 보내는 경우가 많습니다.
- **처리.** **Logstash**는 로그를 받아 파싱하고(글자를 필드로 쪼개기), 필요 없는 걸 거르고, 나머지를 보강하는(GeoIP, 자산 조회) 별도의 처리 서버입니다. 요즘은 같은 일을 Elasticsearch **수집 파이프라인**에서 하는 경우가 많습니다. 앞 페이지에서 본 SIEM의 가운데 — "수집, 파싱, 필터링, 보강" — 입니다.
- **저장.** **Elasticsearch**는 분산 검색 엔진입니다. 전통적인 데이터베이스처럼 행과 열로 저장하지 않고, 로그 하나하나를 **인덱스** 안의 JSON **문서**로 저장합니다. 인덱스는 대략 테이블과 비슷합니다. 요즘 배포는 시간이나 크기에 따라 자동으로 새 기반 인덱스로 넘어가는 <strong>데이터 스트림(Data Stream)</strong>을 씁니다.
- **화면.** **Kibana**는 분석가가 쓰는 웹 화면입니다. 검색용 Discover, 대시보드와 시각화, 그리고 Elastic Security의 경보·규칙·타임라인·사건.

비유: 도서관. 수집기는 배달 트럭, Logstash는 책마다 라벨과 청구 기호를 붙이는 분류실, Elasticsearch는 어떤 낱말이든 바로 찾는 거대한 색인 카드가 딸린 서가, Kibana는 열람실의 검색 단말기입니다. 여러분은 주로 단말기 앞에 앉아 있겠지만, 책을 못 찾을 때는 그게 아예 배달이 안 됐는지, 잘못 분류됐는지, 다른 이름으로 꽂혔는지 아는 게 도움이 됩니다.

### 문서는 어떻게 생겼나 { #document }

파싱을 거쳐 Elasticsearch에 들어간 Zeek DNS 로그 기록 하나입니다.

```json
{
  "@timestamp": "2026-11-18T02:11:43.512Z",
  "event.dataset": "zeek.dns",
  "source.ip": "10.20.4.37",
  "source.port": 61230,
  "destination.ip": "10.20.0.10",
  "destination.port": 53,
  "network.transport": "udp",
  "dns.question.name": "cdn-sync.tallowmere.example",
  "dns.question.type": "A",
  "dns.response_code": "NOERROR",
  "dns.resolved_ip": ["198.51.100.23"],
  "host.name": "fin-ws-022",
  "zeek.session_id": "CjX4t21pQm8Hr0aB7"
}
```

- `@timestamp` — 질의가 일어난 때, UTC.
- `event.dataset` — 어떤 종류의 로그인가. 데이터 뷰 하나에 여러 종류가 섞여 있을 때 검색을 한 종류로 좁히는 가장 빠른 방법이 이 필드로 거르는 것(`event.dataset: zeek.dns`)입니다.
- `source.*` / `destination.*` — 묻는 쪽(워크스테이션)과 답하는 쪽(53번 포트의 내부 리졸버).
- `dns.question.name`과 `dns.question.type` — 물어본 이름과 레코드 유형(`A` = IPv4 주소).
- `dns.response_code` — `NOERROR`면 이름이 있다는 뜻, `NXDOMAIN`이면 없다는 뜻.
- `dns.resolved_ip` — 답. 목록입니다. 필드 하나가 값을 여러 개 담을 수 있고, 쿼리는 그중 **하나라도** 맞으면 일치합니다.
- `zeek.session_id` — 이 거래에 대한 Zeek의 고유 ID(원본 Zeek 로그의 `uid`). 같은 ID가 연결 하나에 대한 DNS, 연결, HTTP, SSL 기록을 하나로 묶어 줍니다.

### 필드 유형이 일치 여부를 정한다 { #field-types }

Elasticsearch는 필드를 저장할 때 **유형**(**매핑**)을 줍니다. 유형에 따라 쿼리 동작이 바뀝니다.

| 유형 | 필드 예 | 쿼리가 맞는 방식 | 조심할 점 |
| --- | --- | --- | --- |
| `keyword` | `host.name`, `user.name`, `event.dataset`, `dns.question.name` | **값 전체가 정확히** 같아야 | 대개 대소문자 구분: `FIN-WS-022` ≠ `fin-ws-022`, `cdn`만으로는 `cdn-sync.tallowmere.example`에 안 맞음 |
| `text` | `message`, 흔히 `*.text` 하위 필드 | 분석(소문자로 바꾸고 공백·구두점으로 쪼갬)을 거친 **낱말 단위** | 대소문자 무시. 하지만 무엇이 "낱말"인지는 분석기가 정함. 문장에는 좋고 정확한 값에는 약함 |
| `wildcard` | 흔히 `process.command_line`, `url.original` | 값 전체, 단 문자열 어디에든 `*`를 효율적으로 | 대소문자 구분 |
| `long` / `integer` / `float` | `destination.port`, `source.bytes`, `http.response.status_code` | 정확한 숫자와 범위 | 숫자가 글자로 저장되면 범위가 깨짐 |
| `ip` | `source.ip`, `destination.ip` | 정확한 IP, 범위, **CIDR**(`10.20.0.0/16`) | `keyword`가 아니라 `ip`로 매핑됐을 때만 |
| `date` | `@timestamp` | 범위와 날짜 계산 | 시간대 — Kibana는 기본으로 브라우저 시간대로 보여 줌 |

Discover의 필드 목록은 필드마다 유형을 작은 아이콘으로 보여 줍니다(예: text/keyword는 `t`, 숫자는 `#`, 주소는 지구본이나 IP 아이콘, 날짜는 시계). 낯선 필드에 쿼리를 쓰기 전에 한 번 보세요.

## Discover 화면 { #discover }

### 화면의 구성 { #discover-parts }

```text
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ [Data view: logs-zeek* ▼]  [ KQL ▸ event.dataset: zeek.dns            ]  [Last 24 hours ▼] [Refresh] │
├────────────────────┬─────────────────────────────────────────────────────────────────┤
│ Field list         │  4,812 hits                                                     │
│  Selected fields   │  ▁▁▂▂▁▁▁▁▂▃▅▃▂▂▁▁▁▁▁▂▂▂▁▁   (histogram, one bar per 30 minutes)  │
│   host.name        │ ─────────────────────────────────────────────────────────────── │
│   dns.question.name│  > Nov 18, 2026 @ 02:11:43.512  fin-ws-022  cdn-sync.tallowmere… │
│  Available fields  │  > Nov 18, 2026 @ 02:11:40.077  fin-ws-022  login.harbourline…   │
│   @timestamp       │  > Nov 18, 2026 @ 02:10:58.903  hr-ws-008   www.example…         │
│   source.ip        │  ...                                                            │
│   ...              │                                                                 │
└────────────────────┴─────────────────────────────────────────────────────────────────┘
```

- **시간 선택기**(오른쪽 위). 시간 범위를 먼저 고르세요. 결과 건수, 히스토그램, 표 모두가 이 범위로 제한됩니다. 빠른 선택("Last 24 hours")이나 절대 시작·끝 시각을 씁니다.
- **데이터 뷰**(왼쪽 위). 어느 인덱스를 검색할지. 보통 데이터 종류마다 하나(Windows, Zeek, 방화벽, 백신). `*`나 넓은 패턴은 전부를 검색하지만 더 느립니다.
- **검색창.** KQL(또는 Lucene)을 쓰는 곳. 옆의 언어 전환 버튼으로 바꿉니다. ES|QL 모드로 바꾸면 검색창이 쿼리 편집기로 바뀝니다.
- **필드 목록**(왼쪽). 일치하는 문서에서 찾은 모든 필드. 필드를 누르면 현재 결과의 **상위 5개 값**이 보이고 열로 추가(`+`)할 수 있습니다. 값 옆의 돋보기 아이콘을 누르면 타이핑 없이 "이 값인 것" 또는 "이 값이 아닌 것" 필터가 붙습니다.
- **히스토그램.** 시간에 따라 몇 개 문서가 맞았는지. 막대 여러 개를 가로질러 드래그하면 시간 선택기가 그 구간으로 확대됩니다. 급증 구간을 보는 가장 빠른 방법입니다.
- **문서 표.** 문서 하나가 한 행. 열을 고르지 않으면 행마다 필드 이름이 강조된 문서 전체가, 열을 고르면 그 필드만 보입니다. 행 왼쪽의 작은 화살표로 펼치면 모든 필드를 표나 원본 JSON으로 볼 수 있습니다.
- **필터**(검색창 아래의 알약 모양). 값을 클릭하거나 "Add filter"로 붙습니다. 쿼리와 AND로 묶이고, 고정·비활성·부정할 수 있습니다. **[보충]** 필터는 잊어버리기 쉽습니다. 결과가 이상하게 적으면 예전에 붙인 필터 알약이 남아 있는지 보세요.

### 짧은 검색 과정 { #discover-session }

질문을 받았습니다. "지난 24시간 동안 `tallowmere.example` 이름을 조회한 내부 호스트는?"

1. 시간 선택기 → **Last 24 hours**. 데이터 뷰 → `logs-zeek*`.
2. 검색창: `dns.question.name: *.tallowmere.example` → Enter. 결과 건수는 **37 hits**, 히스토그램은 02:00–03:00 사이에 막대가 몰려 있습니다.
3. 필드 목록에서 `source.ip`를 누릅니다. 상위 값이 뜹니다.

    ```text
    Top 5 values in 37 records
    10.20.4.37     91.9%
    10.20.6.112     8.1%
    ```

4. `source.ip`, `host.name`, `dns.question.name`을 열로 추가합니다. 이제 표가 보고서처럼 읽힙니다. `fin-ws-022`가 34번, `hr-ws-008`이 3번 조회.
5. 02:00–03:00 막대들을 드래그해 확대하고 순서를 읽습니다.

동작 다섯 번으로 답과 다음 질문(`hr-ws-008`은 이것과 무슨 관계인가?)을 함께 얻었습니다.

## Kibana Query Language 단계별 익히기 { #kql }

아래 예제들은 Harbourline의 데이터에 돌립니다. Zeek 로그(`event.dataset` 값 `zeek.conn`, `zeek.dns`, `zeek.http`, `zeek.ssl`), Sysmon 이벤트, Windows Security 이벤트. 예제마다 쿼리, 각 부분이 하는 일, 돌아오는 결과를 봅니다.

### 1. 자유 텍스트 검색 { #kql-free-text }

```text
powershell
```

- 필드 이름 없이 낱말 하나만 쓰면 **기본 필드** — 기본값으로는 검색 가능한 모든 필드 — 를 검색합니다.
- 결과: 검색 가능한 텍스트 필드 어디에든 `powershell`이라는 낱말이 있는 모든 문서. 프로세스 이벤트, 스크립트 블록 로그, 어쩌면 제목에 "powershell"이 들어간 다운로드 페이지의 프록시 로그까지.
- 언제 쓰나: 낯선 것을 처음 냄새 맡아 볼 때. 언제 안 쓰나: 거의 나머지 전부. 느리고, 의도하지 않은 필드에서 맞고, keyword 필드에서는 **값 전체**가 `powershell`일 때만 맞습니다. 그래서 `process.name: powershell.exe`는 이 방법으로는 **안 찾아집니다**. 필드 이름을 쓰는 습관을 들이세요.

### 2. 필드와 값 { #kql-field }

```text
event.code: 1
```

- `event.code` — 필드, `:` — "맞는다", `1` — 값.
- Sysmon 데이터에서 이벤트 코드 **1**은 <strong>Process Create(프로세스 생성)</strong>입니다. Sysmon은 프로세스가 시작될 때마다 이걸 쓰고, 실행 파일 경로, 전체 명령줄, 부모 프로세스, 사용자, 해시, 프로세스 GUID를 남깁니다. 공격자에게 중요한 이유: 호스트에서 하는 거의 모든 행동 — 스크립트, 도구, 운영체제 내장 바이너리 악용(Living off the Land) — 이 프로세스를 시작하기 때문에, 대부분의 호스트 조사가 이 이벤트에서 출발합니다.
- 결과: 시간 범위 안의 모든 프로세스 생성 이벤트 — 바쁜 네트워크라면 수백만 건. 조건을 더 붙이세요.

```text
host.name: fin-ws-022 and process.name: powershell.exe
```

- 필드 일치 두 개를 `and`로 묶었습니다. 둘 다 참이어야 합니다.
- 결과: 워크스테이션 하나의 PowerShell 프로세스 이벤트 — 예를 들어 **6 hits**.

### 3. 범위 { #kql-ranges }

```text
destination.port > 1024
```

- `>` — 보다 큼. `>=`, `<`, `<=`도 있습니다. 숫자, IP, 날짜에 됩니다.
- 결과: 높은 포트(임시 포트와 비표준 서비스)로 간 연결.

```text
event.dataset: zeek.conn and source.bytes >= 10000000
```

- 연결을 시작한 쪽이 10MB 이상 보낸 Zeek 연결 기록. (Zeek 원본 `conn.log`에서는 `orig_bytes`이고, Elastic 통합이 `source.bytes`로 매핑합니다.)
- 결과 예:

    | @timestamp | source.ip | destination.ip | destination.port | source.bytes |
    | --- | --- | --- | --- | --- |
    | 02:14:07 | 10.20.4.37 | 203.0.113.80 | 443 | 48,211,904 |
    | 11:02:51 | 10.20.9.15 | 10.20.0.40 | 445 | 22,901,773 |

    두 번째 행은 워크스테이션이 SMB로 내부 파일 서버에 복사한 것 — 정상. 첫 번째는 앞 페이지의 46MB 업로드입니다.

```text
@timestamp >= "2026-11-18T02:00:00" and @timestamp < "2026-11-18T03:00:00"
```

- 쿼리 안에 쓴 시간 범위. 보통은 시간 선택기가 편하고, 이건 저장된 쿼리나 규칙에서 쓸모가 있습니다. 날짜 값은 따옴표로 감싸세요.

### 4. and, or, not으로 조합하기 { #kql-boolean }

```text
event.code: 4625 and not user.name: svc-scanner
```

- Windows 이벤트 **4625**는 **로그온 실패**입니다. `not`은 원래 로그온 실패를 일으키게 돼 있는 취약점 스캐너 계정을 뺍니다.
- 결과: 나머지 모두의 로그온 실패.

```text
event.code: 4625 or event.code: 4624 and source.ip: 198.51.100.45
```

- **함정.** `and`가 `or`보다 먼저 묶이므로 이건 `event.code: 4625 or (event.code: 4624 and source.ip: 198.51.100.45)` — 어디서든 일어난 **모든** 로그온 실패에, IP 하나에서 온 성공을 더한 것입니다. 원하던 몇 건 대신 수천 건이 나옵니다.

```text
(event.code: 4625 or event.code: 4624) and source.ip: 198.51.100.45
```

- 괄호를 넣으면: 실패**와** 성공, 단 198.51.100.45에서 온 것만. Windows 이벤트 **4624**는 로그온 성공입니다. 이 쿼리가 답하는 질문 — "이 외부 주소가 여러 번 실패한 뒤 성공했나?" — 은 성공한 비밀번호 추측 공격(**T1110.001**)의 전형적인 신호이므로 결과의 순서를 봅니다.

    | @timestamp | event.code | user.name | source.ip | winlog.event_data.LogonType |
    | --- | --- | --- | --- | --- |
    | 01:52:10 | 4625 | m.tran | 198.51.100.45 | 10 |
    | 01:52:13 | 4625 | m.tran | 198.51.100.45 | 10 |
    | ...(실패 41건 더) | | | | |
    | 01:54:58 | 4624 | m.tran | 198.51.100.45 | 10 |

    로그온 유형 **10**은 RemoteInteractive(RDP)입니다. 같은 외부 주소에서 RDP로 실패가 잔뜩 이어지다 성공했다면 닫을 경보가 아니라 사고입니다.

- **[보충]** KQL 키워드는 대소문자를 가리지 않습니다. `and`, `AND`, `And` 모두 됩니다. Lucene은 대문자여야 합니다.

### 5. 필드 하나에 값 목록 { #kql-lists }

```text
http.response.status_code: (200 or 404)
```

- `http.response.status_code: 200 or http.response.status_code: 404`의 줄임입니다.
- 결과: HTTP 로그의 성공 요청과 찾을 수 없음 응답.

```text
event.code: (4728 or 4732 or 4756)
```

- 앞 페이지의 "보안 그룹에 구성원 추가" 이벤트 세 가지(전역, 로컬, 유니버설 그룹).

```text
destination.port: (4444 or 8443 or 1337) and not destination.ip: 10.0.0.0/8
```

- 감시 포트 목록, 바깥으로 나가는 것만. `10.0.0.0/8`은 CIDR 표기이고, `destination.ip`가 `ip` 필드로 매핑돼 있어서 됩니다.

### 6. 구문과 따옴표 { #kql-phrases }

```text
message: "failed password for invalid user"
```

- 따옴표는 <strong>구문(Phrase)</strong>을 만듭니다. text 필드에서는 낱말들이 **붙어서, 그 순서대로** 나와야 합니다. 따옴표 없이 `message: failed password for invalid user`라고 쓰면 그중 아무 낱말이나 들어간 문서가 맞고, Linux 인증 로그에서는 거의 전부가 됩니다.
- 결과: 서버에 없는 사용자 이름으로 시도한 SSH — 스캐닝과 추측의 전형적인 신호.

```text
user_agent.original: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
```

- keyword 필드에서 따옴표는 값에 공백이나 `(`, `)`, `;`, `:` 같은 특수 문자가 있어도 이스케이프 없이 쓰게 해 줄 뿐입니다. 여전히 값 전체가 정확히 같아야 하므로, 정확히 이 문자열인 사용자 에이전트에만 맞습니다 — 실제 브라우저 문자열은 더 깁니다. 일부만 맞추려면 와일드카드(다음)를 쓰세요.

### 7. 와일드카드 { #kql-wildcards }

```text
dns.question.name: *.tallowmere.example
```

- `*`는 글자 몇 개든 맞습니다. `tallowmere.example`의 아무 하위 도메인이든 조회한 기록이 나옵니다.

```text
process.command_line: *-enc* or process.command_line: *-Enc* or process.command_line: *-EncodedCommand*
```

- PowerShell은 Base64로 인코딩한 명령을 실행하는 매개변수를 줄여서(`-e`, `-enc`, `-EncodedCommand`, 대소문자 아무렇게나) 받아 줍니다. 무엇을 실행하는지 숨기는 흔한 방법입니다(**T1059.001** PowerShell, **T1027.010** Command Obfuscation). 명령줄 일치는 대개 대소문자를 구분하므로 패턴 하나로는 부족해서, 흔한 표기들을 나열했습니다. 그래도 `-ENC`나 `-e`는 놓칩니다. 튼튼하게 헌팅하려면 Lucene 정규식이나 ES|QL의 `TO_LOWER`(아래)를 쓰거나, 파이프라인이 소문자로 바꿔 둔 필드에 기대세요.
- **[주의]** **따옴표 안의** 와일드카드는 글자 그대로입니다. `"*-enc*"`는 별표 문자를 찾습니다. 앞쪽 와일드카드(`*.tallowmere.example`)는 기본으로 허용되지만 큰 keyword 필드에서는 느립니다.

### 8. 필드가 있나? { #kql-exists }

```text
event.dataset: zeek.ssl and not tls.client.server_name: *
```

- `field: *`는 필드가 어떤 값으로든 있는 문서, `not field: *`는 없는 문서에 맞습니다.
- 결과: **서버 이름(SNI)이 없는** TLS 세션 — IP 주소로 바로 접속한 클라이언트. 대부분의 브라우저는 항상 SNI를 보내므로, 이 짧은 목록은 IP로 바로 통신하는 악성코드(HTTPS 위의 **T1071.001** Web Protocols)를 찾아볼 가치가 있습니다.

### 9. 특수 문자 이스케이프 { #kql-escaping }

KQL은 `\ ( ) : < > " *`와 공백을 문법으로 봅니다. 따옴표 없는 값에서 이걸 글자 그대로 쓰려면 앞에 역슬래시를 붙이거나, 값을 따옴표로 감쌉니다(따옴표 안에서는 `"`와 `\`만 이스케이프).

```text
process.executable: "C:\\Users\\Public\\svchost.exe"
```

- 따옴표 안에서 Windows 경로의 역슬래시는 각각 `\\`로 씁니다.
- 결과: `C:\Users\Public\`에서 `svchost.exe`라는 이름으로 도는 프로세스 — 진짜 `svchost.exe`는 `C:\Windows\System32\`에 있으므로 전형적인 위장입니다(**T1036.005** Match Legitimate Resource Name or Location).

### 10. 중첩 필드 { #kql-nested }

```text
user.names: { first: "Kofi" and last: "Osei" }
```

- **nested**(객체 목록)로 매핑된 필드에서 중괄호는 두 조건이 **같은 객체 안에서** 모두 참이어야 한다는 뜻입니다. ECS 로그 데이터는 nested 매핑을 거의 쓰지 않아서 주로 자체 인덱스에서 만나게 됩니다. 문법을 보고 놀라지 않도록 넣었습니다.

### KQL 요약표 { #kql-cheatsheet }

| 원하는 것 | KQL |
| --- | --- |
| 어디든 낱말 하나 | `mimikatz` |
| 필드가 값과 같음 | `host.name: fin-ws-022` |
| 공백이나 기호가 있는 값 | `user_agent.original: "curl/8.5.0"` |
| 숫자 범위 | `source.bytes >= 10000000` |
| CIDR | `source.ip: 10.20.4.0/24` |
| 여러 값 중 하나 | `event.code: (4624 or 4625)` |
| 두 조건 모두 | `a and b` |
| 둘 중 하나 | `(a or b)` — `and`와 섞을 때는 항상 괄호 |
| 빼기 | `not user.name: svc-scanner` |
| 와일드카드 | `dns.question.name: *.tallowmere.example` |
| 필드 있음 / 없음 | `tls.client.server_name: *` / `not tls.client.server_name: *` |
| 역슬래시가 든 경로 그대로 | `process.executable: "C:\\Users\\Public\\svchost.exe"` |

## 실제 조사: 경보 하나, 쿼리 아홉 개 { #investigation }

경보: 11월 18일 02:10:52, "`fin-ws-022`에서 인코딩된 PowerShell 명령줄". 데이터 뷰: 호스트 데이터는 `logs-windows*`, 네트워크 데이터는 `logs-zeek*`. 시간 선택기: 01:30–03:30.

**Q1 — 경보 확인.**

```text
host.name: fin-ws-022 and event.code: 1 and process.name: powershell.exe
```

02:10:52에 이벤트 하나가 나옵니다. 펼쳐 보면 핵심 필드는:

```text
process.command_line: powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi...
process.parent.name:  WINWORD.EXE
user.name:            k.osei
process.entity_id:    {6a1f3c22-9b0e-6743-1a02-000000001f00}
```

- `-nop`(프로필 안 읽음), `-w hidden`(숨긴 창), `-enc`(인코딩된 명령)가 함께 있으면 강한 악성 패턴입니다. 부모가 **Word**입니다. 문서가 PowerShell을 띄웠다는 것 — 악성 매크로의 모양입니다(**T1566.001** Spearphishing Attachment → **T1204.002** Malicious File → **T1059.001** PowerShell).

**Q2 — 그 PowerShell이 또 무엇을 띄웠나?**

```text
host.name: fin-ws-022 and event.code: 1 and process.parent.entity_id: "{6a1f3c22-9b0e-6743-1a02-000000001f00}"
```

- 자식 프로세스는 부모의 고유 프로세스 ID(Sysmon의 ProcessGuid)로 찾습니다. 이름으로 맞추는 것보다 안전합니다. 이벤트 두 개가 나옵니다. `cmd.exe /c whoami /groups`와 `rundll32.exe C:\Users\k.osei\AppData\Local\Temp\ws32.dll,Start` — 정찰(**T1033** System Owner/User Discovery)과 떨어뜨린 DLL 실행(**T1218.011** Rundll32).

**Q3 — 바로 뒤에 이상한 이름을 조회했나?**

```text
event.dataset: zeek.dns and source.ip: 10.20.4.37 and not dns.question.name: (*.harbourline.example or *.microsoft.com or *.windowsupdate.com)
```

- 내부와 흔한 업데이트 트래픽을 뺍니다. 평범한 이름 몇 개 사이에 `cdn-sync.tallowmere.example` → `198.51.100.23`이 02:11:43에 처음 보입니다.

**Q4 — 그 이름을 또 누가 물었나?**

```text
event.dataset: zeek.dns and dns.question.name: *.tallowmere.example
```

- 위의 Discover 과정에서 본 대로: `fin-ws-022`(34번)와 `hr-ws-008`(3번). 확인할 두 번째 호스트.

**Q5 — 그 주소로 간 연결.**

```text
event.dataset: zeek.conn and destination.ip: 198.51.100.23
```

- 10.20.4.37에서 443번 포트로 60초마다 몇백 바이트씩 가는 연결 — 규칙적인 **비컨(Beacon)** 패턴입니다(**T1071.001** Web Protocols).

**Q6 — TLS는 어떻게 생겼나?**

```text
event.dataset: zeek.ssl and destination.ip: 198.51.100.23
```

- `tls.client.server_name: cdn-sync.tallowmere.example`, 하루 전에 발급된 인증서. 처음 보는 도메인에 갓 발급된 인증서는 약하지만 쓸모 있는 또 하나의 신호입니다.

**Q7 — 평문 HTTP도 있었나(예: DLL 다운로드)?**

```text
event.dataset: zeek.http and destination.ip: 198.51.100.23
```

- 02:10:58에 `GET /s/ws32.png` 하나, `http.response.status_code: 200`, 응답 본문 약 180KB, 감지된 MIME 유형 `application/x-dosexec` — `.png` 이름으로 위장한 실행 파일(**T1105** Ingress Tool Transfer).

**Q8 — `hr-ws-008`도 무언가 실행했나?**

```text
host.name: hr-ws-008 and event.code: 1 and process.parent.name: (WINWORD.EXE or EXCEL.EXE or OUTLOOK.EXE)
```

- Office 프로그램이 자식 프로세스를 띄운 것. 01:30–03:30에는 아무것도 없습니다. 시간 선택기를 7일로 넓히면 이틀 전의 이벤트 하나가 나옵니다 — Excel에서 띄운 PowerShell. 사고가 경보가 말한 것보다 크고 오래됐습니다.

**Q9 — 두 호스트의 대용량 업로드.**

```text
event.dataset: zeek.conn and source.ip: (10.20.4.37 or 10.20.6.112) and source.bytes > 10000000
```

- 02:14:07에 `fin-ws-022`에서 203.0.113.80으로 간 46MB 업로드가 나옵니다 — 유출 가능성(목적지에 따라 **T1041** Exfiltration Over C2 Channel 또는 **T1567**).

짧은 쿼리 아홉 개로 경보가 "이상한 명령줄 하나"에서 전달, 실행, C2 도메인과 IP, 내려받은 페이로드, 데이터 업로드 가능성까지 있는 두 호스트 침해로 커졌습니다. 단계마다 앞 결과에서 찾은 값으로 방향을 틀었습니다(Pivot). 이것이 SIEM 업무의 일상 리듬입니다.

## KQL, Lucene, ES|QL 비교 { #compare }

### Lucene 쿼리 문법 { #lucene }

Kibana 검색창은 Elasticsearch `query_string` 밑에 있는 예전 문법인 **Lucene**으로 바꿀 수 있습니다. 비슷해 보이지만 중요한 차이가 있습니다.

| 필요한 것 | KQL | Lucene |
| --- | --- | --- |
| 불리언 연산자 | `and`, `or`, `not`(대소문자 무관) | `AND`, `OR`, `NOT`(대문자) 또는 `+` / `-` |
| 값 빼기 | `not user.name: svc-scanner` | `-user.name:svc-scanner` |
| 범위 | `destination.port >= 1024 and destination.port <= 2048` | `destination.port:[1024 TO 2048]` |
| 한쪽 열린 범위 | `source.bytes > 10000000` | `source.bytes:>10000000` 또는 `source.bytes:{10000000 TO *]` |
| 정규식 | 지원 안 함 | `dns.question.name:/[a-z0-9]{20,}\.tallowmere\.example/` |
| 퍼지 일치 | 지원 안 함 | `user.name:k.oseii~1` |
| 필드 있음 | `field: *` | `_exists_:field` |

위의 Lucene 정규식을 조각조각: `/.../`는 정규식 표시, `[a-z0-9]{20,}`는 소문자나 숫자가 20개 이상 이어진 것 — 알고리즘으로 만든 하위 도메인이나 터널링 하위 도메인의 모양, `\.tallowmere\.example`은 점을 이스케이프한 상위 도메인. **[주의]** Lucene 정규식은 값 **전체**에 맞아야 하고(앞뒤가 고정됨), 큰 keyword 필드에 정규식을 돌리면 비쌉니다. 시간 범위와 데이터 뷰부터 좁히세요.

### ES|QL { #esql }

**ES|QL**(Elasticsearch Query Language)은 **파이프** 언어입니다. 소스 하나를 두고, 명령들이 앞 결과를 차례로 바꿔 나갑니다. 공장의 생산 라인 같습니다. KQL이 못 하는 일 — 세기, 묶기, 계산, 정렬, 조회 데이터와 조인 — 을 합니다. "어느 호스트가 `tallowmere.example`을 가장 많이 조회했고, 각각 언제 시작했나?"라는 질문은:

```text
FROM logs-zeek*
| WHERE event.dataset == "zeek.dns" AND dns.question.name LIKE "*.tallowmere.example"
| STATS lookups = COUNT(*), first_seen = MIN(@timestamp) BY host.name
| SORT lookups DESC
| LIMIT 10
```

- `FROM logs-zeek*` — 소스 인덱스(데이터 뷰를 고르는 것과 비슷).
- `| WHERE ...` — 맞는 행만 남김. 같다는 `==`, 조합은 `AND`, `LIKE`에서 와일드카드는 `*`.
- `| STATS ... BY host.name` — 호스트별로 묶고, 각 묶음의 행 수(`COUNT(*)`)와 가장 이른 시각(`MIN(@timestamp)`)을 구해 `lookups`, `first_seen`이라는 이름을 붙임.
- `| SORT lookups DESC` — 큰 것부터.
- `| LIMIT 10` — 최대 10행.

Discover에 나오는 결과 표:

| lookups | first_seen | host.name |
| --- | --- | --- |
| 34 | 2026-11-18T02:11:43.512Z | fin-ws-022 |
| 3 | 2026-11-16T09:47:02.118Z | hr-ws-008 |

`hr-ws-008`의 `first_seen`을 보세요. 경보 호스트보다 이틀 **앞섭니다** — Q8이 먼 길을 돌아 찾은 단서를 한 번에 보여 줍니다.

그리고 KQL이 애먹었던 대소문자 무관 인코딩 PowerShell 헌팅은:

```text
FROM logs-windows*
| WHERE event.code == "1" AND process.name == "powershell.exe"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE cmd LIKE "* -e *" OR cmd LIKE "* -enc*" OR cmd LIKE "*-encodedcommand*"
| STATS runs = COUNT(*) BY host.name, process.parent.name
```

- `EVAL cmd = TO_LOWER(...)`는 소문자로 바꾼 새 열을 만들어서, 패턴 한 벌로 모든 대소문자 조합을 덮습니다.
- 마지막 `STATS`는 호스트와 부모 프로세스 표를 줍니다. 어떤 부모(Word? 관리 에이전트?)가 몇 개 호스트에서 인코딩된 PowerShell을 띄우는지 한눈에 보입니다.

### 언제 무엇을 쓰나 { #which }

| 상황 | 알맞은 것 |
| --- | --- |
| Discover에서 빠른 거르기, 대시보드, 대부분의 탐지 규칙 쿼리 | **KQL** |
| 정규식, 퍼지 일치, 오래된 저장 검색의 `_exists_`가 필요할 때 | **Lucene** |
| 세기, 상위 N개, 처음·마지막 본 때, 통계, 조회 인덱스와 조인, 보고서용 표 만들기 | **ES\|QL** |
| Elastic Security에서 순서 있는 이벤트(같은 호스트에서 A 다음 B) | **EQL**(Event Query Language) — 참고로만 |

### 또 다른 KQL { #kusto }

**[정정]** "KQL"은 뜻이 둘입니다. Microsoft Sentinel, Defender XDR 고급 헌팅, Azure Data Explorer는 **Kusto Query Language**를 쓰고, 이것도 KQL이라고 줄여 부릅니다. Kibana의 KQL보다 ES|QL에 훨씬 가까운 파이프 언어입니다.

```text
SecurityEvent
| where EventID == 4625
| summarize failures = count() by TargetAccount, IpAddress
| order by failures desc
```

채용 공고나 동료나 블로그가 "KQL"이라고 하면 어느 쪽인지 확인하세요. 생각하는 방식 — 필드, 필터, 묶기 — 은 옮겨 가지만 문법은 아닙니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    Kibana의 Discover 화면과 Kibana Query Language는 설명한 대로 동작합니다. 시간 선택기, 데이터 뷰, 상위 값이 보이는 필드 목록, 히스토그램, 펼칠 수 있는 문서, 그리고 `field:value`, 범위, `and`/`or`/`not`, 값 목록, 와일드카드, `field: *`. KQL은 여전히 검색창, 대시보드, 그리고 많은 Elastic Security 탐지 규칙의 기본 쿼리 언어이고, Elastic Stack의 구조 — 수집기, 처리, Elasticsearch 저장, Kibana 화면 — 도 원리상 그대로입니다.

!!! info "[변경됨] 바뀐 점"
    - **인덱스 패턴이 데이터 뷰가 됐습니다**(Kibana 8.0). 옛 안내서와 화면 캡처는 "index pattern"이라고 하지만 같은 개념입니다.
    - 새 배포에서는 <strong>Elastic Agent와 통합(Integration)</strong>이 개별 Beats와 Logstash 모듈을 대부분 대신하고, Logstash가 하던 파싱의 상당 부분을 **수집 파이프라인**이 합니다. 데이터는 `logs-zeek.dns-default` 같은 **데이터 스트림**에 저장됩니다.
    - **ES|QL이 일급 언어가 됐습니다.** 2024년에 정식 출시됐고, Discover에 ES|QL 모드가 있고, ES|QL로 탐지 규칙과 시각화를 만들 수 있습니다. **LOOKUP JOIN**(조회 인덱스로 결과 보강)은 2025년 8.19와 9.1 버전에서 정식 출시됐고, 9.2에서 여러 필드 조인과 더 유연한 조인 조건이 추가됐습니다. 세기와 묶기가 필요한 헌팅에는 이제 ES|QL이 자연스러운 선택입니다.
    - **Kibana 9.x**(2025년 4월부터)가 현재 주 버전 계열이고, 화면 일부의 탐색 구조가 새로 바뀌었습니다. 옛 자료의 메뉴 이름은 다를 수 있습니다.
    - **AI 도우미.** Elastic의 AI Assistant와 다른 SIEM의 비슷한 도구들이 자연어 질문을 KQL이나 ES|QL 쿼리로 바꾸고 결과를 설명해 줍니다. 초안 작성은 빨라지지만 필드 이름을 지어낼 수 있습니다. 항상 필드 목록과 맞춰 보세요.
    - **스키마가 하나로 모이고 있습니다.** ECS가 OpenTelemetry 시맨틱 규약으로 합쳐지고 있어서, 시간이 지나며 일부 필드 이름이 바뀔 수 있습니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **0건을 믿지 마세요.** "결과 없음"은 데이터 뷰가 틀렸거나, 시간 범위가 짧거나, 잊어버린 필터 알약이 있거나, 우리 파이프라인의 필드 이름이 다르거나, keyword 필드의 대소문자가 안 맞아서일 수 있습니다. 무슨 일이 없었다고 결론 내리기 전에, 있다고 아는 값으로 쿼리를 먼저 시험하세요.
    - **괄호 없이 `and`와 `or`를 섞지 마세요.** 우선순위 함정은 의도보다 훨씬 많은(또는 적은) 결과를 조용히 돌려줍니다.
    - **중요한 헌팅을 자유 텍스트 검색에 맡기지 마세요.** 느리고, 정확한 값으로 맞추는 keyword 필드를 놓칩니다. 필드 이름을 쓰세요.
    - **대소문자를 무시한다고 가정하지 마세요.** keyword와 wildcard 필드는 대개 대소문자를 구분하고, 공격자는 일부러 섞어 씁니다(`PoWeRsHeLl -EnC`). ES|QL `TO_LOWER`, Lucene 정규식, 정규화된 필드를 쓰세요.
    - **사고 중에 운영 SIEM에서 몇 달치에 범위 제한 없는 정규식이나 앞쪽 와일드카드 검색을 돌리지 마세요.** 시간과 데이터 뷰부터 좁히지 않으면 모두의 SIEM을 느리게 만들 수 있습니다.
    - **두 KQL을 헷갈리지 마세요.** Kusto 쿼리를 Kibana에 붙여 넣으면(또는 반대로) 실패하거나, 더 나쁘게는 일부만 다른 뜻으로 해석됩니다.

## 확인 문제 { #quiz }

### 문제 1

동료가 한 사용자의 로그온 실패와 성공을 보려고 `event.code: 4625 or event.code: 4624 and user.name: m.tran`을 돌렸더니 결과가 18,000건 나왔습니다. 이유를 설명하고 올바른 쿼리를 쓰세요.

??? success "정답과 해설"
    KQL에서는 **`and`가 `or`보다 먼저 묶입니다.** 그래서 이 쿼리는 `event.code: 4625 or (event.code: 4624 and user.name: m.tran)`, 즉 **누구든 모든 로그온 실패**(이벤트 4625)에 m.tran의 로그온 성공(이벤트 4624)을 더한 것입니다. 그래서 수천 건이 나왔습니다. 올바른 쿼리: `(event.code: 4625 or event.code: 4624) and user.name: m.tran`, 더 짧게는 `event.code: (4624 or 4625) and user.name: m.tran`. 그다음 결과를 시간 순서로 읽으세요. 4625 실패가 줄줄이 이어지다 4624 성공이 나오고, 특히 낯선 출발 IP이거나 로그온 유형 10(RDP)이나 3(네트워크)이면 성공한 비밀번호 추측 공격(T1110.001)을 의심합니다.

### 문제 2

Sysmon 데이터에서 지난 7일 동안 `process.name: PowerShell.exe`를 검색했더니 0건입니다. 그런데 PowerShell은 모든 컴퓨터에서 돈다는 걸 알고 있습니다. 가능한 이유 세 가지와 각각 확인하는 법을 말해 보세요.

??? success "정답과 해설"
    (1) **대소문자와 정확한 일치:** `process.name`은 **keyword** 필드라서 값 전체가 정확히, 그리고 대개 대소문자까지 같아야 맞습니다 — 저장된 값은 아마 `powershell.exe`일 겁니다. 필드 목록에서 `process.name`을 눌러 저장된 그대로의 상위 값을 보거나, `process.name: powershell.exe`로 검색해 확인합니다. (2) **데이터 뷰나 필드 이름이 틀림:** 데이터 뷰에 Sysmon 인덱스가 안 들어 있거나, 파이프라인이 이름을 다른 필드(예: `process.executable`이나 `winlog.event_data.Image`만)에 저장할 수 있습니다. 데이터 뷰 선택을 확인하고, 아는 값을 자유 텍스트로 검색해 어느 필드에 들어 있는지 봅니다. (3) **시간이나 필터:** 시간 선택기가 생각과 다른 범위일 수 있고, 고정된 필터 알약(예: `host.name: dc01`)이 아직 붙어 있을 수 있습니다. 시간 선택기와 필터 줄을 확인합니다. 그리고 (4) 데이터가 아예 안 들어오고 있을 수도 있습니다 — 그 기간에 `event.code: 1` 같은 넓은 쿼리로 결과가 있는지 확인합니다.

### 문제 3

"지난 30일 동안 목적지 포트 4444로 가장 많이 연결한 워크스테이션 열 대는 어디이고, 각각 처음 연결한 때는 언제인가?"에 답해야 합니다. 어떤 쿼리 언어가 가장 알맞고, 쿼리는 어떻게 생겼을까요?

??? success "정답과 해설"
    **ES|QL**입니다. 질문에 **묶기, 세기, 최솟값, 정렬**이 필요한데, KQL은 걸러 낼 수만 있지 계산은 못 합니다. 시간 선택기를 지난 30일로 두고:

    ```text
    FROM logs-zeek*
    | WHERE event.dataset == "zeek.conn" AND destination.port == 4444
    | STATS connections = COUNT(*), first_seen = MIN(@timestamp) BY source.ip
    | SORT connections DESC
    | LIMIT 10
    ```

    `WHERE`가 4444번 포트로 간 Zeek 연결 기록만 남기고, `STATS ... BY source.ip`가 내부 호스트마다 한 행으로 건수와 가장 이른 시각을 주고, `SORT`와 `LIMIT`이 상위 열 개를 줍니다. (IP 대신 호스트 이름이 필요하면, 파이프라인이 보강해 둔 `host.name`으로 묶거나 자산 인덱스와 lookup join을 씁니다.) 이벤트를 **찾는** 첫 단계로는 KQL이 알맞지만(`event.dataset: zeek.conn and destination.port: 4444`), 표 자체는 ES|QL의 일입니다. 4444번 포트는 일부 원격 접근·익스플로잇 프레임워크의 흔한 기본값이라 결과가 있다면 살펴볼 가치가 있습니다.

## 관련 레퍼런스 { #related }

- [SIEM·활용 사례·SOAR — 섹션 개요](index.md)
- [SIEM과 활용 사례](siem-use-cases.md) — SIEM이 하는 일과 활용 사례를 만들고 시험하는 법
- [데이터 소스와 중앙 집중화](../defensible-network/data-sources-centralisation.md) — 데이터가 SIEM에 오는 길
- [로그 형식과 구조](../log-pipeline/formats-structure.md) — JSON, syslog, 그리고 구조가 검색에 중요한 이유
- [보강, 정규화, 저장](../log-pipeline/enrichment-normalization-storage.md) — 공통 스키마와 필드 정규화
- [프로세스 생성 이벤트](../important-events/process-creation.md) — Sysmon 이벤트 1과 Windows 4688 자세히
- [로그인 이벤트](../important-events/logins.md) — 4624와 4625 풀이
- [DNS 로그 수집과 조사](../dns/collection-and-investigation.md) — Zeek DNS 로그 읽기
- [경보 방법과 정규식](../detection-rules/alerting-methods-regex.md) — 탐지를 위한 정규식
