---
title: "2.14강 — 실습 가이드: 로그 집계와 분석"
tags:
  - training
  - network-forensics
  - logs
  - elastic
---

# 2.14강 — 실습 가이드: 로그 집계와 분석 { #lab-log-aggregation }

!!! abstract "이번 회차의 범위"
    - 출처가 다른 로그 네 가지(방화벽 syslog, Zeek `dns.log`·`conn.log`, 파일 서버 `auth.log`의 중앙 사본과 로컬 사본)를 한 Elastic Stack에 모아 하나의 사건으로 엮기
    - 넣은 만큼 들어왔는지 세기, 그리고 [주의] **시간대가 없는 로그**를 다른 로그와 맞추기
    - 의심 주소 하나로 피벗: DNS → 연결 → 방화벽 → 내부 이동 → 서버 로그
    - 박자(비컨), 큰 전송, 측면 이동, 로그 조작(중앙 사본과 로컬 사본의 차이), 범위 산정
    - **Windows 단말 로그 더하기**: syslog로 전달된 이벤트의 두 시각(일어난 시각·보낸 시각), DNS 조회 앞뒤의 시간 맥락 피벗, 인코딩된 명령줄, 프로세스 ID로 잇는 부모·자식, 재부팅의 모양, 시작 프로그램 폴더 지속성과 닮은 이름, 이벤트 ID 4688·4624·7036·7045·1074·6005·6006
    - 결과를 사실, 가설, 필요한 증거, 한계로 나눠 쓰기

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 2.13강에서 띄운 **Elasticsearch·Logstash·Kibana 9.4.3**으로 얻었습니다. 실습 데이터는 한 사무실 구간의 **하루(2026-11-04, UTC)**&#8203;를 흉내 내도록 Python으로 **직접 조립**한 다섯 파일입니다. 방화벽은 **한국 표준시(UTC+9)로 시각을 적고 시간대 표시가 없는** RFC 3164 모양, Zeek 로그는 UTC의 JSON, 파일 서버의 `auth.log`는 UTC의 RFC 3339 시각입니다. 주소는 사설·문서용 주소, 도메인은 예시용이고, 공격자 행동과 계정 이름은 모두 지어낸 것입니다. SOF-ELK 가상 머신 대신 같은 버전의 Elastic Stack에 직접 만든 Logstash 설정으로 넣었기 때문에, SOF-ELK의 대시보드 대신 Kibana Discover와 ES|QL을 씁니다. 8단계(Windows 단말 로그)는 나중에 덧붙인 단계로, 데이터와 실행 환경은 [9절 첫머리](#windows-endpoint)에 따로 적었습니다. 7단계의 방화벽 차단 기록(8.1절)도 나중에 덧붙였고, 셸 도구로 분석했습니다.

## 1. 상황 { #scenario }

**(가상 사례)** 재무팀 파일 서버 `fs-01`(`10.10.0.30`)의 관리자가 "어제 오후에 서버가 잠깐 느렸고, 로그에는 이상한 게 없다"고 합니다. 그런데 보안팀은 같은 날 외부 주소 `203.0.113.66`이 위협 정보 목록에 올라온 것을 봤어요. 손에 있는 것은 이렇습니다.

| 출처 | 파일 | 형식 | 시각 |
| --- | --- | --- | --- |
| 경계 방화벽 `fw-edge-01` | `fw/2026/fw-edge-01.log` | syslog(RFC 3164), 키=값 | **지역 시각(UTC+9), 시간대 표시 없음** |
| 사내 센서의 Zeek | `zeek/dns.log`, `zeek/conn.log` | JSON | UTC(유닉스 시각) |
| 중앙 로그 서버에 모인 `fs-01`의 인증 로그 | `auth/central/fs-01-auth.log` | syslog(RFC 3339 시각) | UTC |
| `fs-01`에서 직접 복사한 인증 로그 | `auth/local/fs-01-auth.log` | 같음 | UTC |

목표는 2.12강의 말 그대로, **모든 데이터를 한곳에 두고** 의심 주소 하나로 사건 전체를 따라가는 것입니다.

**그림 1-1. 이번 실습의 순서** (위에서 아래로)

```mermaid
flowchart TD
    A["1단계 · 넣고 세기<br/>원본 줄 수 = 문서 수?"] --> B["2단계 · 시간 맞추기<br/>시간대 없는 방화벽 로그"]
    B --> C["3단계 · 의심 주소로 피벗<br/>DNS → 연결 → 방화벽"]
    C --> D["4단계 · 박자와 큰 전송"]
    D --> E["5단계 · 내부 이동과 서버 로그"]
    E --> F["6단계 · 중앙 사본 대 로컬 사본"]
    F --> G["7단계 · 범위 산정"]
    G --> W["8단계 · Windows 단말 로그<br/>프로세스 사슬과 지속성"]
    W --> H["사실 · 가설 · 필요한 증거 · 한계"]
```

**읽는 법:** 위에서 아래로 진행합니다. 1~2단계는 "분석할 준비가 됐나"를 확인하는 단계예요. 여기서 틀리면 뒤의 모든 결론이 흔들립니다.

## 2. 1단계: 넣고 세기 { #ingest }

받자마자 원본의 해시와 줄 수를 남깁니다.

```bash
sha256sum fw/2026/*.log zeek/*.log auth/*/*.log
wc -l fw/2026/*.log zeek/*.log auth/*/*.log
```

**(직접 실행 결과, 해시는 앞 16자리)**

```text
6f9526a8acc2b08d  fw/2026/fw-edge-01.log       677줄
fd21ddc200aa18a7  zeek/dns.log                 485줄
1d448214ede60f8c  zeek/conn.log                678줄
71e794f8ef083805  auth/central/fs-01-auth.log    9줄
9689ab5a2d490055  auth/local/fs-01-auth.log      3줄
```

Logstash 설정의 요점은 이렇습니다(전체는 2.13강의 설정과 같은 모양).

- 방화벽: syslog 앞부분을 grok으로 떼고, 나머지 `SRC=… DST=… DPT=…`를 **`kv` 필터**(키=값 쌍을 필드로 나눔)로 `fw.SRC`, `fw.DST` 같은 필드로 만듭니다. 경로의 `2026`을 연도로 붙입니다(2.13강 2.3절).
- Zeek: `json` 코덱으로 읽고 `ts`(유닉스 시각)를 `@timestamp`로.
- `auth.log`: `TIMESTAMP_ISO8601`로 시각을 읽고, SSH 로그인 줄에서 사용자와 출발 주소를 뽑습니다. 중앙 사본과 로컬 사본은 **다른 색인**에 넣습니다.

색인별 문서 수를 원본과 맞춥니다.

```text
GET /_cat/indices/lab14-*?v&h=index,docs.count&s=index
```

**(직접 실행 결과)**

```text
index                docs.count
lab14-auth-central            9
lab14-auth-local              3
lab14-fw                    677
lab14-fw-assumed-utc        677
lab14-zeek-conn             678
lab14-zeek-dns              485
```

모두 원본 줄 수와 같습니다. 방화벽 색인이 둘인 이유는 다음 단계에서 설명해요.

!!! warning "[주의] 넣는 과정에서 직접 만난 두 가지"
    - **`clone` 필터의 표시가 바뀌었다.** 방화벽 로그를 두 가지 시간대 가정으로 동시에 넣으려고 `clone` 필터로 복사본을 만들고 `[type]`으로 갈랐는데, 처음에는 1,354건이 전부 한 색인으로 갔습니다. Logstash 9의 ECS 호환 모드에서 `clone`은 복사본의 표시를 `type`이 아니라 **`tags`**에 넣기 때문이었어요. 조건을 `if "fw_kst" in [tags]`로 고쳐 해결했습니다. 2.13강 2.2절처럼, 오래된 설정 예제를 그대로 쓰면 이런 차이로 결과가 조용히 틀어질 수 있습니다. 문서 수를 세는 습관이 이걸 잡아냈어요.
    - **와일드카드로 색인을 지울 수 없다.** 다시 넣으려고 `DELETE /lab14-*`를 보내자 `Wildcard expressions or all indices are not allowed`라는 오류가 났습니다. Elasticsearch 8부터 기본 설정(`action.destructive_requires_name`)이 실수로 많은 색인을 지우는 것을 막기 때문이에요. 이름을 하나씩 적어 지웠습니다. 증거 저장소로서는 반가운 기본값입니다.

## 3. 2단계: 시간 맞추기 { #time-alignment }

방화벽 로그의 한 줄을 봅니다.

```text
Nov  4 14:14:07 fw-edge-01 kernel: ACCEPT OUT IN=lan OUT=wan SRC=10.10.4.21 DST=203.0.113.66 PROTO=TCP SPT=… DPT=443
```

시각에 **연도도 시간대도 없습니다**. 연도는 경로로 해결했지만, 시간대는 로그 안에서 알 방법이 없어요. 그래서 같은 로그를 두 가지 가정으로 넣었습니다. `lab14-fw-assumed-utc`는 "UTC라고 가정", `lab14-fw`는 "장비 설정 문서에 적힌 한국 표준시(`Asia/Seoul`)". 어느 쪽이 맞는지는 **다른 출처의 같은 사건**과 맞대어 확인합니다. `10.10.4.21` → `203.0.113.66`의 첫 기록을 세 곳에서 찾았습니다.

```text
FROM lab14-fw-assumed-utc, lab14-fw METADATA _index
| WHERE fw.SRC == "10.10.4.21" AND fw.DST == "203.0.113.66"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY _index
```

**(직접 실행 결과)**

```text
       first_seen       |       n       |       _index
2026-11-04T14:14:07.000Z|114            |lab14-fw-assumed-utc
2026-11-04T05:14:07.000Z|114            |lab14-fw
```

같은 질의를 Zeek `conn.log`에 하면 첫 연결은 **2026-11-04T05:14:07Z**였습니다(3단계 결과). UTC로 가정한 쪽은 **정확히 9시간** 어긋나고, `Asia/Seoul`로 넣은 쪽은 초까지 맞아요. 건수(114건)도 Zeek의 연결 수와 같았습니다. 그러니 이 방화벽은 한국 표준시로 기록한다는 가정이 **두 독립된 출처의 대조로 뒷받침**됩니다.

!!! tip "ES|QL의 예약어"
    처음에 열 이름을 `first`, `last`로 썼더니 `no viable alternative at input 'first ='`라는 구문 오류가 났습니다(직접 실행 결과). ES|QL에서 `first`, `last`는 예약어라 `first_seen`처럼 다른 이름을 써야 합니다.

**조사에서의 의미:** 시간대가 없는 로그는 **반드시 다른 출처와 대조해** 시간대를 정하고, 그 근거(어떤 사건을 기준으로 몇 시간 차이였나)를 보고서에 적으세요. 대조 없이 UTC로 넣었다면, 이 사건의 방화벽 기록은 실제보다 9시간 **늦게**, 즉 서버 관리자가 말한 "오후"와 전혀 다른 시각에 놓였을 것입니다. 9시간 차이가 아니라 몇 분 차이라면 시간대가 아니라 **장비 시계의 오차**일 수 있고, 그 경우는 따로 기록합니다.

이후 단계에서는 `lab14-fw`(한국 표준시로 바로잡은 쪽)만 씁니다.

## 4. 3단계: 의심 주소로 피벗 { #pivot }

위협 정보의 주소 `203.0.113.66`에서 출발합니다. 먼저 누가 그 주소와 연결했는지.

```text
FROM lab14-zeek-conn | WHERE id.resp_h == "203.0.113.66"
| STATS conns = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), max_out = MAX(orig_bytes) BY id.orig_h
```

**(직접 실행 결과)**

```text
     conns     |       first_seen       |       last_seen        |    max_out    |   id.orig_h
114            |2026-11-04T05:14:07.000Z|2026-11-04T23:53:53.507Z|48211907       |10.10.4.21
98             |2026-11-04T07:40:02.000Z|2026-11-04T23:50:11.166Z|419            |10.10.5.17
```

두 PC가 그 주소와 통신했습니다. 그 주소를 어떻게 알았는지 DNS로 봅니다.

```text
FROM lab14-zeek-dns | WHERE query == "beacon.example.org"
| STATS n = COUNT(*), first_seen = MIN(@timestamp) BY id.orig_h
```

(그 전에 `answers`에 `203.0.113.66`이 든 질의를 찾아 이름이 `beacon.example.org`임을 확인했습니다.)

**(직접 실행 결과)**

```text
       n       |       first_seen       |   id.orig_h
19             |2026-11-04T05:14:06.600Z|10.10.4.21
1              |2026-11-04T07:40:01.700Z|10.10.5.17
```

두 PC 모두 첫 연결 **0.3~0.4초 전**에 `beacon.example.org`를 조회했습니다. 이름 → 주소 → 연결의 순서가 초 단위로 이어져요. 그런데 `10.10.4.21`은 연결이 114번인데 DNS 조회는 19번뿐입니다. TTL이 300초라면 10분마다 연결할 때마다 다시 물어야 할 텐데 그렇지 않으니, 프로그램이 이름의 답을 **자체적으로 더 오래 기억**하는 것으로 보입니다(가설). 2.6강에서 본 리졸버 캐시와는 다른, 클라이언트 쪽의 동작이에요. 그래서 DNS 기록만으로 비컨의 횟수를 세면 적게 셉니다.

같은 피벗을 Kibana에서도 해 봤습니다. 데이터 뷰를 `lab14-*`(UTC로 가정한 방화벽 색인은 제외)로 잡고, KQL로 세 출처의 필드 이름을 한꺼번에 걸었어요.

```text
fw.SRC:"10.10.4.21" or id.orig_h:"10.10.4.21" or ssh_src_ip:"10.10.4.21"
```

![Kibana Discover에서 10.10.4.21로 세 출처를 한꺼번에 거른 결과. 방화벽 원본의 13:00:00(지역 시각)이 04:00 UTC 줄에 놓여 있다](../../../assets/network-forensics/kibana-lab14-pivot.png){ loading=lazy }

**그림 4-1. 한 주소로 세 출처를 엮은 Discover(직접 실행 결과).** 시간 범위는 2026-11-04 04:00~09:00 UTC, 오래된 순서입니다. 같은 04:00:00에 Zeek의 DNS(`answers 203.0.113.30`), 방화벽(`event.original`이 지역 시각 `Nov 4 13:00:00`인 줄), Zeek의 연결이 나란히 놓였어요. 시간대를 바로잡았기 때문에 가능한 모습입니다. 히스토그램의 06:00 무렵 막대가 유난히 높은 것은 5단계의 SSH 시도와 로그인 때문입니다.

**조사에서의 의미:** 출처마다 **같은 뜻의 필드 이름이 다릅니다**(`fw.SRC`, `id.orig_h`, `ssh_src_ip`). 하나만 걸면 나머지 출처가 빠져요. 실제 환경에서는 해석 단계에서 ECS의 `source.ip` 같은 공통 이름으로 맞춰 두면 이런 피벗이 훨씬 쉬워집니다(2.13강 2.2절).

## 5. 4단계: 박자와 큰 전송 { #beacon-exfil }

`10.10.4.21` → `203.0.113.66`의 작은 연결(1,000바이트 미만)들의 간격을 계산했습니다(ES|QL로 시각을 뽑아 Python으로 계산).

**(직접 실행 결과)**

```text
n 113 mean 599.9 s, stdev 1.7 s, min 597.1, max 603.0
```

평균 **600초**, 표준편차 1.7초. 2.4강에서 본 것처럼 사람이 아니라 프로그램의 **비컨** 박자입니다. 그리고 하나만 크기가 달랐어요.

```text
FROM lab14-zeek-conn | WHERE id.orig_h == "10.10.4.21" AND id.resp_h == "203.0.113.66"
| SORT orig_bytes DESC | KEEP @timestamp, orig_bytes, resp_bytes, duration | LIMIT 3
```

**(직접 실행 결과)**

```text
       @timestamp       |  orig_bytes   |  resp_bytes   |     duration
2026-11-04T06:47:31.000Z|48211907       |5120           |412.0
2026-11-04T09:24:04.259Z|420            |218            |0.3824181854724884
2026-11-04T15:44:14.688Z|420            |231            |0.4622810482978821
```

06:47:31(UTC)에 `10.10.4.21`이 **약 46MB를 보내고** 5KB만 받은 연결이 412초 동안 이어졌습니다. 평소의 비컨(400바이트 안팎)과 전혀 다른, **바깥으로 많이 보낸** 모양이에요(2.8강 복습 문제 4의 질의와 같은 생각). HTTPS(443)라 내용은 보이지 않습니다.

## 6. 5단계: 내부 이동과 서버 로그 { #lateral }

`10.10.4.21`이 바깥 말고 **사내 어디와** 통신했는지 봅니다.

```text
FROM lab14-zeek-conn | WHERE id.orig_h == "10.10.4.21" AND id.resp_h != "203.0.113.66" AND id.resp_h LIKE "10.*"
| KEEP @timestamp, id.resp_h, id.resp_p, duration, orig_bytes, resp_bytes
```

**(직접 실행 결과)**

```text
       @timestamp       |   id.resp_h   |   id.resp_p   |   duration    |  orig_bytes   |  resp_bytes
2026-11-04T06:02:12.000Z|10.10.0.30     |22             |1520.0         |5120           |90311
```

06:02:12에 **파일 서버 `10.10.0.30`의 SSH(22)**&#8203;로 연결해 1,520초(약 25분) 머물렀습니다. 이제 파일 서버의 인증 로그(중앙 사본)를 봅니다.

```text
FROM lab14-auth-central | KEEP @timestamp, syslog_msg | SORT @timestamp
```

**(직접 실행 결과)**

```text
2026-11-04T01:05:02.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 51022 ssh2
2026-11-04T02:30:40.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 51190 ssh2
2026-11-04T06:01:50.000Z|Failed password for svc_backup from 10.10.4.21 port 52200 ssh2
2026-11-04T06:01:54.000Z|Failed password for svc_backup from 10.10.4.21 port 52201 ssh2
2026-11-04T06:01:59.000Z|Failed password for svc_backup from 10.10.4.21 port 52202 ssh2
2026-11-04T06:02:12.400Z|Accepted password for svc_backup from 10.10.4.21 port 52203 ssh2
2026-11-04T06:09:03.000Z|svc_backup : TTY=pts/2 ; PWD=/srv/finance ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/.c.tgz /srv/finance
2026-11-04T06:27:40.000Z|Disconnected from user svc_backup 10.10.4.21 port 52203
2026-11-04T08:15:00.000Z|Accepted publickey for admin_kim from 10.10.1.12 port 52011 ssh2
```

네트워크 기록과 서버 로그가 맞물립니다.

- 06:01:50~59, `10.10.4.21`에서 **백업용 서비스 계정 `svc_backup`**의 비밀번호 실패 3번, 06:02:12.4에 **성공**. Zeek의 연결 시작(06:02:12.0)과 0.4초 차이입니다.
- 06:09:03, 그 계정이 `sudo`로 root가 되어 **`/srv/finance`를 `/tmp/.c.tgz`로 압축**했습니다(점으로 시작하는 숨김 파일 이름).
- 06:27:40 연결 종료. Zeek의 연결 시작 + 1,520초 = 06:27:32로, 8초 안에서 맞습니다.
- 그리고 20분 뒤인 06:47:31에 `10.10.4.21`이 바깥으로 46MB를 보냈습니다(4단계).

평소의 관리자 접속(`admin_kim`, 공개 키, `10.10.1.12`)과 견주면, 비밀번호로, 서비스 계정으로, 처음 보는 PC에서 들어온 이 접속은 기준선에서 크게 벗어나요.

## 7. 6단계: 중앙 사본 대 로컬 사본 { #central-vs-local }

서버 관리자는 "로그에 이상한 게 없다"고 했습니다. 관리자가 본 것은 서버의 **로컬** `auth.log`였어요. 두 사본을 셉니다.

```text
FROM lab14-auth-central, lab14-auth-local METADATA _index | STATS n = COUNT(*) BY _index
```

**(직접 실행 결과)**

```text
       n       |      _index
3              |lab14-auth-local
9              |lab14-auth-central
```

로컬 사본에는 3줄, 중앙 사본에는 9줄. 로컬에 남은 세 줄은 `admin_kim`의 평범한 로그인뿐이었습니다. 중앙 사본에서 사라진 줄을 KQL로 세면:

```text
FROM lab14-auth-central | WHERE KQL("ssh_src_ip:10.10.4.21 or syslog_msg:*svc_backup*") | STATS n = COUNT(*)
```

**(직접 실행 결과)** `6`

`10.10.4.21`과 `svc_backup`에 관련된 **여섯 줄이 정확히 로컬에서만 빠졌습니다.** 2.12강 3절의 실험과 같은 모양이에요. 관리자가 "이상한 게 없다"고 본 이유가 이것입니다. 이 차이 자체가 "공격자가 무엇을 숨기려 했나"를 보여 주는 증거이고, 서버를 켜 둔 채라면 2.12강 3.2절처럼 로그 데몬이 열어 둔 지워진 원본 파일(`/proc/<PID>/fd`)도 확인할 가치가 있습니다.

## 8. 7단계: 범위 산정 { #scoping }

3단계에서 `203.0.113.66`과 통신한 PC가 **둘**이었습니다. `10.10.5.17`을 봅니다.

- 07:40:01.7 `beacon.example.org` 조회 → 07:40:02 첫 연결 → 그 뒤로 10분마다 98번(3단계 결과).
- 최대 전송 419바이트: 큰 전송은 **없었습니다**.
- `10.10.0.30`을 비롯한 사내 주소로의 연결은 **0건**이었습니다(5단계와 같은 질의를 `10.10.5.17`로 바꿔 직접 실행한 결과).

즉 `10.10.5.17`은 **같은 비컨을 07:40부터 시작한 두 번째 감염 PC**로 보이고, 이 데이터 범위 안에서는 자료를 보낸 흔적이 없습니다. 이 PC는 아직 "초기 단계"일 수 있어 우선순위가 높아요. 지금 격리하면 `10.10.4.21`에서 일어난 일(내부 이동, 대량 전송)을 막을 수 있을지 모릅니다.

### 8.1 차단 기록에만 보이는 PC { #deny-only-host }

**(가상, 이어서)** 범위 산정을 마무리하려는데, 방화벽 담당자가 "허용 기록 말고 **차단(DROP) 기록은 별도 파일로 남긴다**"고 알려 줍니다. 지금까지 본 `fw-edge-01.log`에는 허용된 연결만 있었어요. 차단 기록 `fw/2026/fw-edge-01-deny.log`를 받아 봅니다.

!!! note "이 단계의 데이터와 환경"
    이 파일도 Python으로 **직접 조립**했고(397줄), 형식은 허용 기록과 같은 RFC 3164 모양에 **한국 표준시, 시간대 표시 없음**이에요. 이번에는 Elastic Stack 대신 셸 도구(`grep`, `awk`, `sort`, `uniq`)로 분석했고, **(직접 실행 결과)**&#8203;는 2026-12-10에 얻었습니다. 무선 구간 `10.10.8.0/24`는 사내 Zeek 센서가 보지 않는 구간이고, 이 구간에서는 바깥으로 443에 직접 나가는 것이 정책상 막혀 있다는 설정이에요.

받자마자 해시와 줄 수를 남기고(1단계와 같아요), 먼저 차단의 방향부터 나눠 봅니다.

```bash
sha256sum fw/2026/fw-edge-01-deny.log
awk '{print $6, $7}' fw/2026/fw-edge-01-deny.log | sort | uniq -c
```

- `awk '{print $6, $7}'`: 공백으로 나눈 6번째와 7번째 칸, 즉 `DROP`과 방향(`IN`/`OUT`)만 뽑아요. syslog 머리말의 날짜는 `Nov  4`처럼 공백이 두 칸이지만, `awk`는 연속 공백을 하나로 보니 칸 번호가 흔들리지 않아요.

**(직접 실행 결과)**

```text
cd719a77430e9f26…  fw/2026/fw-edge-01-deny.log
    260 DROP IN
    137 DROP OUT
```

들어오는 차단(`DROP IN`) 260줄은 인터넷 쪽에서 방화벽 바깥 주소로 들어오려던 스캔이에요. 어느 조직에나 있는 배경 잡음이라, 여기서는 **나가려다 막힌 것**(`DROP OUT`)에 집중합니다. 사내 PC가 밖으로 나가려다 막혔다는 건, 그 PC 안의 무언가가 밖으로 나가고 싶어 했다는 뜻이니까요.

```bash
grep 'DROP OUT' fw/2026/fw-edge-01-deny.log | grep -oE 'SRC=\S+ DST=\S+ PROTO=\S+' | sort | uniq -c | sort -rn
```

**(직접 실행 결과)**

```text
    123 SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP
      7 SRC=10.10.3.23 DST=192.0.2.53 PROTO=UDP
      5 SRC=10.10.3.17 DST=192.0.2.53 PROTO=UDP
      2 SRC=10.10.2.30 DST=192.0.2.53 PROTO=UDP
```

아래 세 줄은 사무실 PC가 사내 리졸버 대신 바깥 DNS 서버(`192.0.2.53`)에 직접 물으려다 막힌 것으로, 2.9강의 "리졸버 우회"가 정책에 걸린 모습이에요. 확인할 가치는 있지만 이 사건과는 별개로 보입니다. 눈에 띄는 건 맨 위, **처음 보는 주소 `10.10.8.44`가 C2 주소 `203.0.113.66`으로 123번** 나가려다 막힌 기록이에요.

**이 PC는 왜 지금까지 안 보였을까요?** 3단계에서 `203.0.113.66`과 연결한 PC를 Zeek `conn.log`에서 찾았을 때는 `10.10.4.21`과 `10.10.5.17` 둘뿐이었어요. 무선 구간은 Zeek 센서 밖이고, 연결이 방화벽에서 막혀 성립하지 않았으니 허용 기록에도 없습니다. **차단 기록에만** 남은 거예요.

123줄이 123번의 시도는 아니에요. TCP는 SYN에 답이 없으면 같은 출발지 포트로 다시 보냅니다(재전송). 시도 수는 **출발지 포트의 수**로 셉니다.

```bash
grep 'SRC=10.10.8.44 DST=203.0.113.66' fw/2026/fw-edge-01-deny.log | grep -oE 'SPT=[0-9]+' | sort -u | wc -l
grep 'SRC=10.10.8.44' fw/2026/fw-edge-01-deny.log | head -3
```

**(직접 실행 결과)**

```text
41
Nov  4 16:55:03 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
Nov  4 16:55:04 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
Nov  4 16:55:06 fw-edge-01 kernel: DROP OUT IN=wlan OUT=wan SRC=10.10.8.44 DST=203.0.113.66 PROTO=TCP SPT=53925 DPT=443
```

시도는 41번이고, 한 번의 시도가 0초, 1초, 3초에 세 줄을 남겨요(첫 SYN과 재전송 두 번). 각 시도의 **첫 줄만** 골라 간격을 재면 박자가 보입니다.

```bash
grep 'SRC=10.10.8.44' fw/2026/fw-edge-01-deny.log | awk '{split($3,a,":"); s=a[1]*3600+a[2]*60+a[3];
  match($0,/SPT=[0-9]+/); p=substr($0,RSTART+4,RLENGTH-4);
  if(!(p in seen)){seen[p]=1; if(prev!=""){d=s-prev; n++; sum+=d; sq+=d*d; if(min==""||d<min)min=d; if(d>max)max=d} prev=s}}
  END{m=sum/n; printf "attempts %d  intervals %d  mean %.1f s  sd %.1f s  min %d  max %d\n", n+1, n, m, sqrt(sq/n-m*m), min, max}'
```

- `split($3,a,":")`와 다음 계산: `16:55:03` 같은 시각을 자정부터의 초로 바꿔요(이 데이터는 하루 안이라 날짜는 무시해도 돼요).
- `if(!(p in seen))`: 처음 보는 출발지 포트일 때만, 즉 **각 시도의 첫 SYN**만 계산에 넣어요. 재전송을 빼지 않으면 1초·2초 간격이 섞여 박자가 흐려집니다.

**(직접 실행 결과)**

```text
attempts 41  intervals 40  mean 600.0 s  sd 1.4 s  min 598  max 602
```

평균 **600초**, 표준편차 1.4초. 4단계에서 본 `10.10.4.21`의 비컨(평균 599.9초, 표준편차 1.7초)과 같은 박자예요. 시각은 한국 표준시(2단계에서 근거를 확인한 것과 같은 방화벽)이니 UTC로는 **07:55:03부터 14:35 무렵까지**예요. 같은 악성코드가 **세 번째 PC**에도 있을 가능성이 높습니다(가설).

**조사에서의 의미:**

- **막혔다고 안심할 일이 아니에요.** 연결이 막혀 자료가 나가지 못했을 수는 있지만, 감염 자체는 그대로예요. 오히려 다른 길(프록시, 다른 C2 주소, DNS 터널)을 찾고 있을 수 있어요. 무선 구간이 프록시를 쓰게 돼 있다면 **프록시 로그**에서 같은 이름이나 주소를 찾아봅니다.
- **허용 기록만 모으는 수집은 이런 PC를 통째로 놓칩니다.** 차단 기록이 별도 파일이거나 기본으로 꺼져 있는 장비가 많으니, 수집 계획에 차단 기록이 들어 있는지 확인하세요(2.12강의 "보내지 않은 로그는 없다").
- **센서가 보는 범위가 곧 감염 범위가 아니에요.** 2.9강 11.5절의 "리졸버가 더 많이 묻는다"와 같은 교훈이에요. DNS도 마찬가지로, 무선 구간의 질의는 Zeek에 없으니 리졸버 자체의 로그에서 `10.10.8.44`의 `beacon.example.org` 조회를 찾아 감염 시각을 좁힙니다.
- 다음 할 일: DHCP 기록으로 `10.10.8.44`가 어느 기기인지(무선이라 개인 기기일 수도 있어요), 무선 컨트롤러의 접속 기록, 그 기기의 단말 증거.

!!! info "[보충] 프록시 로그에서 볼 것: 이름 없이 IP 주소로 바로 보내는 POST (확인: 2026-12-14)"
    위에서 "프록시 로그에서 같은 이름이나 주소를 찾아본다"고 했는데, 주소 하나를 모를 때도 프록시 로그에서 먼저 걸러 볼 모양이 있어요. **호스트 이름 없이 IP 주소로 바로 가는 요청, 특히 POST**예요.

    - 사람이 쓰는 브라우저는 거의 언제나 **이름**으로 사이트에 가요. URL 칸에 `http://203.0.113.66/...`처럼 IP 주소가 바로 들어 있다면, DNS 조회 없이 주소를 박아 둔 프로그램일 가능성이 커요. DNS 기록에도 남지 않으니(2.9강) 프록시 로그가 거의 유일한 흔적이에요.
    - 그중 **POST**는 무언가를 **보낸** 요청이라 더 눈여겨봐요. 같은 PC에서 같은 주소로 규칙적인 박자로 가면 비컨일 가능성이 커요.
    - 모두 나쁜 건 아니에요. 프린터·장비의 펌웨어 확인, 일부 업데이트 프로그램, 사내 장비 관리 콘솔도 IP로 가요. 그래서 "IP로 갔다"는 **목록을 좁히는 기준**이지, 그 자체로 결론은 아니에요.

    아래는 이 상자를 위해 **지어낸** Squid 기본 형식(1.3강) 로그 8줄이에요. 8.1절의 데이터와 이어지도록, 직접 443이 막힌 `10.10.8.44`가 14:40(UTC)부터 프록시를 거쳐 나갔다고 **가정**했어요. 실습 데이터에는 프록시 로그가 없어요.

    **(예시 출력, `access.log` 지어낸 줄)**

    ```text
    1793803200.412    188 10.10.8.44 TCP_MISS/200 412 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793803203.105     95 10.10.3.17 TCP_MISS/200 18342 GET http://news.example/today - HIER_DIRECT/198.51.100.20 text/html
    1793803241.770   5210 10.10.3.23 TCP_TUNNEL/200 6120 CONNECT mail.example.com:443 - HIER_DIRECT/198.51.100.40 -
    1793803322.006     61 10.10.2.30 TCP_MISS/200 931 GET http://192.0.2.10/firmware/check.xml - HIER_DIRECT/192.0.2.10 text/xml
    1793803800.398    201 10.10.8.44 TCP_MISS/200 412 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793804045.219     77 10.10.3.17 TCP_MISS/200 2210 POST http://forms.example/feedback - HIER_DIRECT/198.51.100.25 text/html
    1793804400.511    193 10.10.8.44 TCP_MISS/200 1874 POST http://203.0.113.66/api/v2/sync - HIER_DIRECT/203.0.113.66 application/octet-stream
    1793804510.002  15022 10.10.8.44 TCP_TUNNEL/200 38211 CONNECT 203.0.113.66:443 - HIER_DIRECT/203.0.113.66 -
    ```

    ```bash
    grep -E ' [A-Z]+ ([a-z]+://)?[0-9]+(\.[0-9]+){3}[:/]' access.log | awk '{print $3, $6, $7}' | sort | uniq -c | sort -rn
    ```

    - `[A-Z]+ `: 6번째 칸의 메서드(`GET`, `POST`, `CONNECT`) 뒤에
    - `([a-z]+://)?`: `http://`가 있거나(보통 요청) 없고(`CONNECT`는 `주소:포트`만 적어요)
    - `[0-9]+(\.[0-9]+){3}[:/]`: 바로 IPv4 주소가 오고 `:`이나 `/`로 이어지는 줄만 골라요. 이름에 숫자가 섞인 `cdn2.example` 같은 줄은 걸리지 않아요.

    **(직접 실행 결과, 위 예시 줄에 대해)**

    ```text
          3 10.10.8.44 POST http://203.0.113.66/api/v2/sync
          1 10.10.8.44 CONNECT 203.0.113.66:443
          1 10.10.2.30 GET http://192.0.2.10/firmware/check.xml
    ```

    `10.10.8.44`의 POST 세 번은 정확히 600초 간격(14:40:00, 14:50:00, 15:00:00 UTC)이라 방화벽에서 막힌 박자와 같고, 마지막 POST만 응답이 커요(1,874바이트). 이어서 같은 주소로 `CONNECT`가 열렸어요. `CONNECT` 안은 암호화라 내용은 안 보이지만, 크기(38,211바이트)와 지속 시간(15초)은 남아요. `10.10.2.30`의 펌웨어 확인은 GET이고 장비 관리 쪽 주소라, 확인 목록에는 올리되 우선순위는 낮아요.

## 9. 8단계: Windows 단말 로그 더하기 { #windows-endpoint }

여기까지는 네트워크 쪽 기록만으로 사건을 따라왔어요. 그런데 7단계까지 오고 나면 꼭 남는 질문이 있어요. **`beacon.example.org`를 조회한 것은 `10.10.4.21`의 어떤 프로그램이었나?** 네트워크 기록은 "어느 PC가"까지는 알려 주지만 "그 PC 안의 무엇이"는 알려 주지 못해요. 그 답은 단말(endpoint) 쪽 로그에 있습니다.

**(가상 사례, 이어서)** 보안팀이 확인해 보니, 재무팀 PC들에는 Windows 이벤트를 syslog로 보내는 에이전트가 깔려 있었고 그 기록이 중앙 로그 서버에 하루 치 남아 있었습니다. 다만 **`10.10.4.21` 한 대에만** 깔려 있었어요(`10.10.5.17`에는 없음). 이번 단계에서는 이 기록을 같은 Elastic Stack에 넣고, 네트워크에서 찾은 시각을 실마리로 단말 안에서 무슨 일이 있었는지 따라갑니다.

!!! note "이 단계의 실습 데이터와 환경"
    이번 단계의 데이터도 Python으로 **직접 조립**했습니다. `win/fin-pc-21.log`(571줄)와 `dhcp/dhcp-leases.log`(3줄) 두 파일이에요. Windows 이벤트를 한 줄짜리 syslog로 바꿔 보내는 **Snare 같은 에이전트의 모양을 단순화해 직접 정한 형식**이라, 실제 제품의 필드 순서나 이름과 똑같지는 않습니다. 이번에는 Logstash 대신 **Elasticsearch의 수집 파이프라인(ingest pipeline)**&#8203;으로 해석했고, **(직접 실행 결과)**&#8203;는 2026-12-09에 Elasticsearch 9.4.3(공식 Docker 이미지)으로 얻었습니다. Kibana 화면은 이번에 띄우지 못해서, Kibana에서 하는 부분은 **방법만 설명**하고 같은 일을 ES|QL로 직접 실행해 보였어요.

**그림 9-1. 8단계의 흐름** (위에서 아래로)

```mermaid
flowchart TD
    A["9.1 · 에이전트 로그 넣기<br/>이벤트 시각과 보낸 시각을 따로"] --> B["9.2 · PC 이름과 IP 잇기<br/>DHCP 기록"]
    B --> C["9.3 · 시간 맥락 피벗<br/>DNS 조회 앞뒤 30초"]
    C --> D["9.4 · 인코딩된 명령줄 풀기"]
    D --> E["9.5 · 프로세스 ID로 부모·자식 잇기<br/>정찰 명령"]
    E --> F["9.6 · 서비스 기록이 몰린 곳<br/>재부팅과 늦게 온 이벤트"]
    F --> G["9.7 · 시작 프로그램 폴더와 닮은 이름"]
    G --> H["9.8 · 방화벽·Zeek과 합친 타임라인"]
```

**읽는 법:** 9.1과 9.2는 "넣은 기록을 믿고 다른 기록과 이을 수 있나"를 확인하는 준비 단계예요. 1~2단계에서 방화벽 로그를 넣을 때와 같은 질문을 단말 로그에도 똑같이 던집니다.

### 9.1 에이전트 로그 넣기: 시각이 두 개다 { #agent-ingest }

**목표:** syslog로 전달된 Windows 이벤트를 Elasticsearch에 넣고, 넣은 만큼 들어왔는지 확인합니다.

**왜 중요한가:** Windows 이벤트를 Windows 밖으로 보내는 방법은 크게 셋이에요. 2.11강에서 본 **Windows 이벤트 전달(WEF, Windows Event Forwarding)**&#8203;은 Windows끼리 이벤트를 모으는 기본 기능이고, **Winlogbeat**(또는 Elastic Agent) 같은 배송 도구는 이벤트를 구조가 살아 있는 JSON으로 바로 Elasticsearch에 보내요. 그리고 이번 데이터처럼 **Snare 같은 에이전트**는 이벤트 하나를 syslog 한 줄로 펴서 보냅니다. 마지막 방식은 어떤 syslog 수신 서버로도 받을 수 있어 흔하지만, 한 줄로 펴는 과정에서 무엇이 남고 무엇이 바뀌는지 직접 확인해야 해요.

그럼 질문 하나. 이 한 줄에는 시각이 몇 개 있을까요?

```text
<14>Nov  4 14:13:42 FIN-PC-21 MSWinEventLog	1	Security	481420	Wed Nov 04 14:13:41.220 2026	4688	Microsoft-Windows-Security-Auditing	CORP\ywoo	N/A	Success Audit	FIN-PC-21	Process Creation	NewProcessId=0x2a18	NewProcessName=C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE	ParentProcessId=0x1c4c	…
```

답은 **두 개**예요. 맨 앞 syslog 머리말의 `Nov  4 14:13:42`는 **에이전트가 이 줄을 보낸 시각**이고, 탭으로 나뉜 다섯 번째 칸의 `Wed Nov 04 14:13:41.220 2026`은 **Windows가 이벤트를 기록한 시각**입니다. 평소에는 1초도 차이 나지 않아서 같은 값처럼 보이지만, 둘은 뜻이 달라요. 비유하자면 편지 봉투의 **우체국 소인**과 편지 본문 맨 위에 쓴 **작성 날짜**의 차이예요. 보통은 쓰자마자 부치니 같은 날이지만, 서랍에 넣어 뒀다 며칠 뒤 부치면 둘이 벌어지죠. 비유가 안 맞는 곳도 있어요. 편지의 작성 날짜는 쓴 사람이 마음대로 적을 수 있지만, 이벤트 시각은 그 PC의 시계가 기록한 값이라 **PC 시계가 틀리면 함께 틀립니다**(2.11강의 4616). 소인 쪽(머리말)도 에이전트가 붙인 값이지 수신 서버가 확인한 값이 아니에요(2.10강 3.4절).

두 시각 모두 **시간대 표시가 없습니다.** 2단계와 같은 방법으로, 이 PC에서 3단계의 DNS 조회(05:14:06.6 UTC)와 가장 가까운 기록을 나중에(9.3절) 대조해 **한국 표준시**로 확인했어요. 그래서 두 시각을 모두 `Asia/Seoul`로 해석합니다.

**접근 방법:** 수집 파이프라인을 하나 만들고, 그 파이프라인을 거쳐 한 줄씩 넣습니다. 파이프라인의 핵심만 한 줄씩 볼게요.

```json
{"dissect": {"field": "message",
  "pattern": "<%{syslog.pri}>%{hdr.mon->} %{hdr.day} %{hdr.time} %{host.name} MSWinEventLog\t%{win.criticality}\t%{win.channel}\t%{win.record_id}\t%{win.time_str}\t%{event.code}\t%{win.provider}\t%{user.name}\t%{win.sid_type}\t%{win.event_type}\t%{win.computer}\t%{win.category}\t%{win.eventdata_raw}"}},
{"kv": {"field": "win.eventdata_raw", "field_split": "\t", "value_split": "=", "target_field": "win.data"}},
{"date": {"field": "win.time_str", "formats": ["EEE MMM dd HH:mm:ss.SSS yyyy"], "timezone": "Asia/Seoul", "target_field": "@timestamp"}},
{"set": {"field": "hdr.full", "value": "2026 {{hdr.mon}} {{hdr.day}} {{hdr.time}}"}},
{"date": {"field": "hdr.full", "formats": ["yyyy MMM d HH:mm:ss"], "timezone": "Asia/Seoul", "target_field": "agent_sent"}}
```

- **`dissect`**: 정규식 대신 "모양"으로 자르는 처리기예요. grok(2.13강 2.1절)보다 빠르고 단순하지만, 모양이 조금만 달라도 실패합니다. `%{hdr.mon->}`의 `->`는 "뒤따르는 공백이 여러 개여도 하나로 본다"는 뜻이에요. syslog 머리말의 날짜는 한 자리 날짜 앞에 공백을 하나 더 넣기 때문에(`Nov  4`) 이게 없으면 4일부터 9일까지의 줄이 모두 실패합니다. 마지막 `%{win.eventdata_raw}`는 남은 칸을 통째로 받아요.
- **`kv`**: 남은 칸의 `이름=값` 쌍을 탭(`\t`)으로 나눠 `win.data.NewProcessId` 같은 필드로 만듭니다. 명령줄에 공백이 들어 있어서 공백을 구분자로 쓰면 안 돼요.
- **첫 번째 `date`**: 이벤트 시각을 `@timestamp`로. **타임라인의 기준은 이쪽**입니다.
- **`set` + 두 번째 `date`**: 머리말에는 연도가 없어서 연도를 붙인 뒤 `agent_sent`라는 별도 필드에 넣어요. 버리지 않고 남기는 이유는 9.6절에서 보입니다.

**결과:** 원본 줄 수와 문서 수를 맞춥니다.

```bash
wc -l win/fin-pc-21.log
```

```text
GET /_cat/indices/lab14-win?v&h=index,docs.count
```

**(직접 실행 결과)** 원본 `571` 줄, 색인 `lab14-win`의 `docs.count`도 `571`. 파이프라인 오류도 0건이었습니다. 이벤트 종류별로 세어 보면 이 하루에 무엇이 있는지 감이 와요.

```text
FROM lab14-win | STATS n = COUNT(*) BY event.code, win.channel | SORT n DESC
```

**(직접 실행 결과)**

```text
       n       |  event.code   |  win.channel
---------------+---------------+---------------
484            |4688           |Security
79             |7036           |System
3              |4624           |Security
1              |6006           |System
1              |6009           |System
1              |6005           |System
1              |1074           |System
1              |7045           |System
```

이번 실습에 나오는 이벤트 ID의 뜻은 이렇습니다.

| 이벤트 ID | 로그 | 뜻 | 이번 실습에서 보는 것 |
| --- | --- | --- | --- |
| 4688 | Security | 새 프로세스가 만들어졌다 | 프로세스 이름, 명령줄, 부모 프로세스 |
| 4624 | Security | 계정이 로그온에 성공했다 | 로그온 유형(2 = 키보드 앞 로그온, 7 = 잠금 해제) |
| 7036 | System | 서비스가 "실행 중"이나 "중지됨" 상태로 바뀌었다 | 한꺼번에 몰리는 시점 |
| 7045 | System | 새 서비스가 설치됐다 | 서비스 이름, 실행 파일 경로, 실행 계정 |
| 1074 | System | 어떤 프로세스나 사용자가 종료·재시작을 시작했다 | 누가, 왜 재시작했나 |
| 6006 / 6005 | System | 이벤트 로그 서비스가 멈췄다 / 시작됐다 | 정상 종료와 부팅의 경계 |
| 6009 | System | 부팅 때 운영 체제 버전 정보를 남긴다 | 부팅 시점의 보조 표시 |

!!! warning "[주의] 4688에 명령줄이 없다면"
    4688의 명령줄(`Process Command Line`)은 **기본으로 비어 있습니다.** 그룹 정책의 *Include command line in process creation events* 설정을 켜야 채워져요. 그리고 4688 자체도 감사 정책 *Audit Process Creation*이 켜져 있어야 남습니다. 이 실습은 둘 다 켜진 환경을 가정했어요. 실제 사건에서 명령줄이 비어 있다면 "공격자가 지웠다"가 아니라 "처음부터 기록하지 않았다"일 가능성부터 확인합니다. 또 하나, 부모 프로세스의 **이름**(`Creator Process Name`)은 Windows 10·Server 2016부터 생긴 필드라 그보다 오래된 시스템에는 부모의 ID만 있어요. 실제 XML에서 부모 ID의 필드 이름은 `ProcessId`인데, 이 연습 형식에서는 헷갈리지 않게 `ParentProcessId`로 바꿔 적었습니다.

!!! info "[보충] 에이전트 세 가지를 견주면 (확인: 2026-12-09)"
    | | Snare 같은 syslog 에이전트 | Winlogbeat·Elastic Agent | WEF(+수집기에서 배송) |
    | --- | --- | --- | --- |
    | 보내는 모양 | 한 줄 텍스트 | 구조가 살아 있는 JSON | Windows 이벤트 그대로 |
    | 받는 쪽 | 아무 syslog 수신 서버 | Elasticsearch·Logstash | Windows 수집기(Forwarded Events) |
    | 해석 부담 | 받는 쪽이 칸을 잘라야 함 | 거의 없음 | 수집기에서 다시 배송 필요 |
    | 시각 | 이벤트 시각과 보낸 시각을 직접 가려야 함 | `@timestamp`는 이벤트 시각, `event.created`는 에이전트가 읽은 시각 | `TimeCreated`, 전송 지연은 2.11강 3.2절 |

    Elastic의 공통 스키마(ECS)는 정상이라면 **`@timestamp` < `event.created` < `event.ingested`** 순서가 된다고 설명합니다. 이 순서가 뒤집혀 있다면 시계나 해석을 의심할 근거가 돼요. Winlogbeat는 다시 시작하면 **마지막으로 보낸 이벤트 다음부터 이어서** 보냅니다(`registry_file`). 즉 에이전트가 멈춰 있던 동안의 이벤트는 사라지지 않고 **나중에 한꺼번에** 도착할 수 있어요. 9.6절에서 이 현상을 직접 봅니다. 출처: [ECS event 필드](https://www.elastic.co/docs/reference/ecs/ecs-event), [Winlogbeat 설정](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options).

### 9.2 PC 이름과 IP 잇기 { #host-ip-mapping }

**목표:** Windows 로그의 `FIN-PC-21`과 네트워크 로그의 `10.10.4.21`이 같은 기계라는 근거를 확보합니다.

**왜 중요한가:** 3단계에서 출처마다 같은 뜻의 필드 이름이 다르다는 걸 봤죠. 단말 로그에는 더 큰 차이가 있어요. Windows 이벤트는 기계를 **이름**으로 부르고, Zeek과 방화벽은 **IP 주소**로 부릅니다. 이 둘을 잇는 근거 없이 "이 PC가 그 주소였다"고 쓰면, 주소가 바뀌는 환경(DHCP)에서는 엉뚱한 PC를 지목할 수 있어요.

**명령과 결과:**

```bash
grep -E "10\.10\.4\.21|10\.10\.5\.17" dhcp/dhcp-leases.log
```

**(직접 실행 결과)**

```text
2026-11-03T23:41:07Z lease ACK 10.10.4.21 to 00:50:56:9a:41:21 hostname=FIN-PC-21 duration=86400
2026-11-03T23:52:40Z lease ACK 10.10.5.17 to 00:50:56:9a:51:17 hostname=FIN-PC-17 duration=86400
```

- `lease ACK 10.10.4.21 to 00:50:56:9a:41:21`: DHCP 서버가 이 MAC 주소에 `10.10.4.21`을 빌려주기로 확정했다는 뜻이에요.
- `hostname=FIN-PC-21`: 그 기계가 스스로 밝힌 이름입니다.
- `2026-11-03T23:41:07Z`와 `duration=86400`: 하루(86,400초) 동안 유효하니 **11-04 23:41:07 UTC까지** 이 주소가 이 기계의 것이에요.

**해석:** 사건 시각(05:14~06:47)은 임대 기간 안이라 `FIN-PC-21` = `10.10.4.21`로 놓을 수 있습니다. 다만 [주의] 23:41 이후는 임대가 갱신됐는지 이 파일로는 알 수 없어요. 이 데이터에는 갱신 기록이 없지만, 보통 PC는 임대 기간의 절반쯤에 갱신을 요청하니 **갱신 기록이 빠진 것**인지 확인이 필요합니다. 이번 단계 끝(9.6절)의 23:5x 사건을 `10.10.4.21`로 쓸 때는 이 한계를 적어 둬요. `hostname`도 기계가 주장한 값이라, 더 단단한 근거가 필요하면 자산 관리 기록(MAC 주소 ↔ 장비)과 대조합니다.

### 9.3 시간 맥락 피벗: DNS 조회 앞뒤 30초 { #time-context-pivot }

**목표:** 3단계에서 찾은 첫 DNS 조회 시각(05:14:06.6 UTC) 앞뒤의 단말 기록을 보고, 그 조회 직전에 PC에서 무슨 프로그램이 시작됐는지 찾습니다.

**왜 중요한가:** 단말 로그는 하루 571줄이고, 그중 484줄이 "프로세스가 시작됐다"예요. 이름으로 수상한 것을 찾으려면 무엇을 찾을지 미리 알아야 하는데, 우리는 아직 몰라요. 하지만 **언제**는 알죠. 네트워크에서 찾은 시각 하나를 단말 로그에 그대로 꽂아 그 **주변**을 보는 것, 이걸 시간 맥락 피벗이라고 부르겠습니다. 비유하면 CCTV에서 "차가 나간 시각"을 알면 하루 치 영상을 다 보지 않고 그 시각 앞뒤 1분만 돌려 보는 것과 같아요. 비유가 안 맞는 곳: CCTV는 한 화면에 모든 게 찍히지만, 로그는 **기록하도록 설정된 것만** 남습니다. 앞뒤에 아무것도 없다고 해서 아무 일도 없었다는 뜻이 아니에요.

**Kibana에서 하는 방법:** Discover의 클래식 모드에서 DNS 기록 한 줄을 펼치고 **View surrounding documents**(주변 문서 보기)를 고르면 그 문서 앞뒤의 문서가 시간순으로 나옵니다. 여기서 중요한 점 하나. Elastic 문서에 따르면 이 화면에서는 **고정(pin)한 필터만 유지**됩니다. 그래서 "`FIN-PC-21`이거나 `10.10.4.21`인 것만" 같은 조건은 미리 필터로 만들어 **Pin across all apps**로 고정해 두어야 주변 문서에도 적용돼요. 고정한 필터는 Discover, Lens, 대시보드를 오가도 따라다니지만, 새 탭에서 열거나 세션이 바뀌면 사라지고 저장되지도 않습니다. 또 이 기능은 **ES|QL 모드에서는 쓸 수 없어요**(확인: 2026-12-09, [Discover 문서](https://www.elastic.co/docs/explore-analyze/discover/inspect-documents), [필터 고정](https://www.elastic.co/docs/explore-analyze/dashboards/using)).

**ES|QL로 같은 일을 하기:** 시각을 직접 범위로 겁니다.

```text
FROM lab14-win
| WHERE @timestamp >= "2026-11-04T05:13:36.600Z" AND @timestamp <= "2026-11-04T05:14:36.600Z"
| SORT @timestamp
| KEEP @timestamp, win.data.NewProcessId, win.data.ParentProcessId, win.data.NewProcessName
```

- 1행: 단말 로그 색인에서.
- 2행: DNS 조회 시각 05:14:06.6에서 **앞뒤 30초**. 범위를 너무 좁히면 원인이 되는 프로세스가 빠지고, 너무 넓히면 잡음에 묻혀요. 30초로 시작해 필요하면 넓힙니다.
- 3행: 시간순으로.
- 4행: 시각, 새 프로세스 ID, 부모 프로세스 ID, 새 프로세스 경로만.

**(직접 실행 결과)**

```text
       @timestamp       |NewProcessId|ParentProcessId|                     NewProcessName
------------------------+------------+---------------+------------------------------------------------------------------
2026-11-04T05:13:41.220Z|0x2a18      |0x1c4c         |C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
2026-11-04T05:14:03.510Z|0x1f30      |0x2a18         |C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
2026-11-04T05:14:04.000Z|0x7e0       |0x221c         |C:\Windows\System32\conhost.exe
2026-11-04T05:14:05.930Z|0x2f84      |0x1f30         |C:\Users\ywoo\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe
2026-11-04T05:14:06.120Z|0x0d6c      |0x1f30         |C:\Windows\System32\cmd.exe
2026-11-04T05:14:06.140Z|0x23f0      |0x0d6c         |C:\Windows\System32\conhost.exe
2026-11-04T05:14:06.310Z|0x2b5c      |0x0d6c         |C:\Windows\System32\ipconfig.exe
2026-11-04T05:14:06.890Z|0x0f18      |0x0d6c         |C:\Windows\System32\whoami.exe
2026-11-04T05:14:07.400Z|0x2db8      |0x0d6c         |C:\Windows\System32\net.exe
2026-11-04T05:14:19.720Z|0x13a4      |0x0d6c         |C:\Windows\System32\ARP.EXE
```

(필드 이름의 `win.data.` 접두어는 줄였습니다.)

**해석:** 먼저 시간대 확인부터요. 한국 표준시로 해석했을 때 DNS 조회(05:14:06.6) 바로 앞뒤에 프로세스가 몰려 있습니다. UTC로 해석했다면 이 줄들은 14:14에 놓여 DNS와 9시간 떨어졌을 거예요. 9.1절에서 미뤄 둔 시간대 확인이 이것입니다.

그리고 흐름이 보여요. 질문 하나 할게요. 여기서 **가장 이상한 줄**은 무엇일까요? 엑셀이 열린 것(05:13:41)은 평범하고, 같은 날 01:20에도 엑셀이 열렸어요. 이상한 건 **엑셀이 PowerShell의 부모**라는 점입니다(`powershell.exe`의 부모 ID `0x2a18` = 엑셀의 ID). 사람이 엑셀을 쓰다가 PowerShell을 띄울 일은 거의 없으니, 문서 안의 매크로가 실행됐다는 가설로 이어져요. 그리고 22초 뒤 PowerShell이 다시 두 개를 띄웁니다. **시작 프로그램 폴더 안의 실행 파일**과 `cmd.exe`. 그 0.7초 뒤가 DNS 조회예요.

05:14:04의 `conhost.exe`(부모 `0x221c`)는 이 사슬과 부모가 달라서 **다른 일**입니다. 시간만 가깝다고 한 사슬로 묶으면 안 돼요. 그래서 다음 절에서 부모·자식 관계로 확인합니다.

[주의] 이 표만으로 "DNS를 조회한 것은 `MsEdgeUpdateHelper.exe`다"라고 쓸 수는 없어요. 4688은 프로세스가 **시작했다**는 기록이지 그 프로세스가 **무엇을 했는지**의 기록이 아니기 때문입니다. PowerShell, 새 실행 파일, `cmd`, `net view` 모두 그 순간 살아 있었어요. 어떤 프로세스가 DNS를 물었는지 직접 보려면 **Sysmon의 이벤트 22(DNS 질의)**나 이벤트 3(네트워크 연결) 같은 기록이 있어야 합니다(9.8절의 [보충]).

### 9.4 인코딩된 명령줄 풀기 { #decode-encoded-command }

**목표:** PowerShell의 `-enc` 뒤에 붙은 긴 문자열이 무슨 명령인지 확인합니다.

**왜 중요한가:** `-enc`(`-EncodedCommand`)는 명령을 **UTF-16LE로 바꾼 뒤 Base64로 인코딩한** 문자열을 받는 정상 옵션이에요. 따옴표나 특수 문자를 안전하게 넘기려고 관리 도구도 씁니다. 하지만 사람이 읽을 수 없게 만든다는 점 때문에 공격 도구도 아주 좋아해요. 그러니 "`-enc`가 있다 = 악성"이 아니라, **풀어서 읽어 봐야** 판단할 수 있습니다.

먼저 원래 명령줄을 꺼냅니다.

```text
FROM lab14-win | WHERE win.data.CommandLine LIKE "*-enc*" | KEEP win.data.CommandLine
```

**(직접 실행 결과, 가운데 줄임)**

```text
powershell.exe -NoP -W Hidden -enc JABkAD0AIgAkAGUAbgB2ADoAQQBQAFAARABBAFQAQQBcAE0AaQBjAHIAbwBz…
```

옵션도 하나씩 읽어 볼게요. `-NoP`는 `-NoProfile`(사용자 프로필 스크립트를 읽지 않음), `-W Hidden`은 `-WindowStyle Hidden`(창을 숨김)의 줄임이에요. PowerShell은 옵션 이름을 겹치지 않는 데까지 줄여 써도 받아 줍니다. "창을 숨긴 채, 읽을 수 없는 명령을 실행"하는 조합이라는 점이 이미 수상하죠.

풀기는 두 단계예요. Base64를 풀고, 그 결과를 UTF-16LE로 읽습니다.

```bash
echo 'JABkAD0AIgAk…(전체 문자열)' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

- `base64 -d`: Base64를 바이트로 되돌립니다.
- `iconv -f UTF-16LE -t UTF-8`: 그 바이트를 UTF-16LE로 해석해 터미널이 읽을 수 있는 UTF-8로 바꿔요. 이 단계를 빼면 글자 사이마다 빈 바이트(`\x00`)가 끼어 `$.d.=."...`처럼 보입니다. 인코딩된 문자열이 `JAB`, `SQB`, `aQBl`처럼 **두 글자마다 `A`가 끼는** 모양이면 UTF-16LE를 의심하세요. 영문자 뒤의 빈 바이트가 Base64에서 `A`로 나타나기 때문이에요.

같은 일을 CyberChef에서는 *From Base64* 다음에 *Decode text*(UTF-16LE)를 잇는 레시피로 할 수 있어요.

**(직접 실행 결과)** 읽기 쉽게 `;`에서 줄을 나눴습니다.

```text
$d="$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup";
Copy-Item "$env:TEMP\~x81.tmp" "$d\MsEdgeUpdateHelper.exe";
Start-Process "$d\MsEdgeUpdateHelper.exe";
cmd.exe /c "ipconfig /all & whoami /all & net view & arp -a"
```

한 줄씩 보면:

1. `$d`에 **현재 사용자의 시작 프로그램 폴더** 경로를 담습니다. 이 폴더의 프로그램은 사용자가 로그온할 때마다 자동으로 실행돼요.
2. 임시 폴더의 `~x81.tmp`(확장자를 숨긴 파일)를 그 폴더에 **`MsEdgeUpdateHelper.exe`라는 이름으로** 복사합니다. 엑셀 매크로가 먼저 임시 파일을 떨어뜨려 두었다는 가설과 맞아요.
3. 복사한 파일을 바로 실행합니다.
4. `cmd.exe /c`로 정찰 명령 넷을 차례로 실행합니다. `&`는 "앞 명령이 끝나면 다음 명령"이라는 뜻이에요.

**해석:** 이 디코딩 결과는 9.3절의 4688 순서(실행 파일 시작 → `cmd` 시작)와 정확히 맞습니다. 두 증거가 서로를 뒷받침하는 거예요. 그리고 이 명령은 **관리자 권한이 필요 없는** 방법만 씁니다. 시작 프로그램 폴더는 사용자 자신의 폴더니까요. 그래서 9.7절에서 서비스 설치(7045) 쪽에 공격자의 흔적이 없는 것도 설명이 됩니다.

### 9.5 프로세스 ID로 부모·자식 잇기 { #process-tree }

**목표:** `cmd.exe`가 실제로 무엇을 실행했는지, 프로세스 ID로 확인합니다.

**왜 중요한가:** 9.3절에서 시간만으로 묶으면 다른 일(`conhost.exe` `0x7e0`)이 섞일 수 있다는 걸 봤어요. 4688에는 새 프로세스의 ID(`NewProcessId`)와 그 프로세스를 만든 부모의 ID가 함께 있어서, 이 둘을 이으면 **누가 누구를 낳았는지**를 시각과 무관하게 따라갈 수 있습니다. 두 ID 모두 **16진수**로 적혀 있어요. 작업 관리자는 10진수로 보여 주니, 살아 있는 시스템과 맞춰 볼 때는 바꿔야 합니다(`0x0d6c` = 3436).

그런데 질문 하나. 프로세스 ID는 PC 안에서 **영원히 하나뿐**일까요?

```text
FROM lab14-win | WHERE win.data.NewProcessId == "0x1f30"
| KEEP @timestamp, win.data.NewProcessName, win.data.ParentProcessName
```

**(직접 실행 결과)**

```text
       @timestamp       |                 win.data.NewProcessName                 |               win.data.ParentProcessName
------------------------+---------------------------------------------------------+---------------------------------------------------------
2026-11-04T03:58:41.000Z|C:\Windows\System32\SearchProtocolHost.exe               |C:\Windows\System32\SearchIndexer.exe
2026-11-04T05:14:03.510Z|C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe|C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE
```

아니에요. Windows는 끝난 프로세스의 ID를 **다시 씁니다.** 같은 `0x1f30`이 03:58에는 검색 색인 도우미였고, 05:14에는 PowerShell이었어요. 그래서 "부모 ID가 `0x1f30`인 것"만 찾으면 서로 다른 두 프로세스의 자식이 섞일 수 있습니다. 비유하면 **식당의 번호표**예요. 7번 손님이 나가면 7번 표는 다음 손님에게 갑니다. "7번 손님이 시킨 음식"을 찾으려면 번호와 함께 **그 손님이 앉아 있던 시간**을 알아야 하죠. 비유가 안 맞는 곳: 번호표는 순서대로 돌지만, 프로세스 ID는 순서 없이 아무 빈 번호나 받을 수 있어요.

그래서 자식을 찾을 때는 **부모 ID + 부모가 시작한 시각 이후**라는 조건을 함께 겁니다.

```text
FROM lab14-win
| WHERE win.data.ParentProcessId == "0x0d6c" AND @timestamp >= "2026-11-04T05:14:06.120Z"
| SORT @timestamp
| KEEP @timestamp, win.data.NewProcessId, win.data.CommandLine
```

- 2행의 앞 조건: 부모가 `cmd.exe`(`0x0d6c`)인 것.
- 2행의 뒤 조건: 그 `cmd.exe`가 시작된 05:14:06.120 이후만. 프로세스 종료(4689)까지 기록돼 있다면 "종료 시각 전까지"로 끝도 막는 게 가장 정확해요. 이 데이터에는 4689가 없어서 시작 쪽만 막았습니다.

**(직접 실행 결과)**

```text
       @timestamp       |NewProcessId|                 win.data.CommandLine
------------------------+------------+-------------------------------------------------------
2026-11-04T05:14:06.140Z|0x23f0      |\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1
2026-11-04T05:14:06.310Z|0x2b5c      |ipconfig  /all
2026-11-04T05:14:06.890Z|0x0f18      |whoami  /all
2026-11-04T05:14:07.400Z|0x2db8      |net  view
2026-11-04T05:14:19.720Z|0x13a4      |arp  -a
```

`conhost.exe`는 콘솔 프로그램(`cmd`)이 뜰 때 함께 붙는 창 관리 프로세스라 정상이에요. 나머지 넷이 디코딩한 명령과 그대로 맞습니다. 명령줄의 공백이 두 칸(`ipconfig  /all`)인 것도 눈여겨보세요. `cmd`가 `/c`로 받은 명령을 다시 조립해 실행할 때 흔히 보이는 모양으로 알려져 있어요. 이 데이터는 그 모양을 흉내 내 만든 것이라, 실제 환경에서는 자기 시스템에서 한 번 재현해 보고 단서로 쓰세요.

그럼 이 정찰 명령들은 각각 무엇을 알려 줄까요?

- `ipconfig /all`: 이 PC의 주소, DNS 서버, 도메인 이름. "나는 어디에 있나".
- `whoami /all`: 지금 계정과 속한 그룹, 권한. "나는 누구이고 무엇을 할 수 있나".
- `net view`: 같은 네트워크에서 보이는 공유 컴퓨터 목록. "옆에 누가 있나".
- `arp -a`: 최근에 통신한 이웃 주소. 파일 서버 `10.10.0.30`처럼 자주 쓰는 서버가 여기 보입니다.

`arp -a`만 12초 늦게 실행된 것은 앞의 `net view`가 네트워크를 훑느라 시간이 걸렸기 때문으로 보여요(가설).

**그림 9-2. 프로세스 ID로 이은 사슬** (위에서 아래로 부모 → 자식)

```mermaid
flowchart TD
    X["explorer.exe 0x1c4c"] --> E["EXCEL.EXE 0x2a18<br/>05:13:41 budget_review_Q4.xlsm"]
    E --> P["powershell.exe 0x1f30<br/>05:14:03 -NoP -W Hidden -enc …"]
    P --> M["MsEdgeUpdateHelper.exe 0x2f84<br/>05:14:05 시작 프로그램 폴더"]
    P --> C["cmd.exe 0x0d6c<br/>05:14:06"]
    C --> I["ipconfig /all"]
    C --> W["whoami /all"]
    C --> N["net view"]
    C --> A["arp -a"]
    M -.->|"0.7초 뒤 DNS 조회<br/>(어느 프로세스인지는 미확인)"| D["beacon.example.org"]
```

**무엇을 봐야 하나:** 실선은 4688의 부모·자식 관계로 **확인한** 연결이고, 점선은 시각만 가까운 **추정**이에요. 사슬의 꼭대기가 사용자의 `explorer.exe`라는 점은 "사용자가 직접 문서를 열었다"는 뜻이고, 원격 침입이 아니라 **문서를 통한 감염**이라는 가설을 뒷받침합니다.

### 9.6 서비스 기록이 몰린 곳: 재부팅과 늦게 온 이벤트 { #reboot-and-late-events }

**목표:** 하루 타임라인에서 기록이 갑자기 몰린 곳을 찾고, 그게 무슨 뜻인지 해석합니다. 그리고 에이전트가 늦게 보낸 이벤트를 가려냅니다.

**왜 중요한가:** 타임라인에서 막대가 튀는 곳은 눈에 잘 띄지만, 그게 공격인지 일상인지는 내용을 봐야 알아요. 서비스 상태 변경(7036)이 몇십 개씩 몰리는 것은 대개 **부팅**입니다. 부팅 때는 수십 개의 서비스가 줄지어 시작하니까요. 재부팅은 공격자에게도 의미가 있어요. 지속성(persistence)이 제대로 동작하는지는 재부팅 뒤에야 드러나기 때문입니다.

**로그 스케일 타임라인 읽기:** 하루를 1분 단위로 세면 474개의 분에 기록이 있고, 한 분의 기록 수는 중앙값이 1개, 최대가 32개예요(직접 실행 결과). Kibana의 히스토그램이나 Lens 막대그래프를 보통(선형) 눈금으로 그리면 32짜리 막대 옆에서 1~2짜리 막대는 거의 바닥에 붙어 보입니다. 세로축을 **로그(log) 눈금**으로 바꾸면 1, 10, 100이 같은 간격으로 놓여서, 작은 막대 사이의 차이도 보여요. 같은 숫자를 두 눈금으로 그려 봤습니다.

```text
FROM lab14-win
| WHERE (@timestamp >= "2026-11-04T05:10:00Z" AND @timestamp < "2026-11-04T05:20:00Z") OR @timestamp >= "2026-11-04T23:53:00Z"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS n = COUNT(*) BY minute | SORT minute
```

**(직접 실행 결과, 막대는 같은 숫자로 Python에서 그림)**

```text
minute(UTC)   n  linear                                    log
05:10      1  #                                         ########
05:12      1  #                                         ########
05:13      2  ##                                        #############
05:14     10  ############                              ###########################
05:15      1  #                                         ########
05:17      1  #                                         ########
05:18      1  #                                         ########
23:54     14  ##################                        ###############################
23:55      1  #                                         ########
23:56     32  ########################################  ########################################
23:57     13  ################                          ##############################
23:58      5  ######                                    ####################
23:59      1  #                                         ########
```

선형 눈금에서 05:14(공격 사슬, 10건)는 23:56(32건)의 3분의 1 높이라 쉽게 지나치지만, 로그 눈금에서는 23:56과 거의 비슷한 높이로 튀어 올라요. 평소 1분에 1건인 PC에서 10건은 **열 배**니까요. [주의] 로그 눈금은 0을 그릴 수 없어서 기록이 없는 분은 빈칸으로 보이고, 막대 높이의 차이가 실제 차이보다 작아 보입니다. 비교할 때는 숫자를 함께 보세요. Lens라면 세로축 설정에서 눈금(scale) 종류를 바꿀 수 있습니다.

이제 23:5x를 들여다볼게요.

```text
FROM lab14-win | WHERE @timestamp >= "2026-11-04T23:50:00Z"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS svc_starts = COUNT(*) WHERE event.code == 7036 AND win.data.param2 == "running",
        svc_stops  = COUNT(*) WHERE event.code == 7036 AND win.data.param2 == "stopped",
        other      = COUNT(*) WHERE event.code != 7036
  BY minute | SORT minute
```

- `STATS … COUNT(*) WHERE 조건`: 한 번의 집계에서 조건마다 따로 셉니다. 7036의 `param2`가 서비스의 새 상태(`running`/`stopped`)예요. 7036의 메시지는 "*%1* 서비스가 *%2* 상태가 되었다"라는 모양이고, `param1`이 서비스 이름입니다.

**(직접 실행 결과)**

```text
  svc_starts   |   svc_stops   |     other     |         minute
---------------+---------------+---------------+------------------------
0              |0              |1              |2026-11-04T23:51:00.000Z
0              |12             |2              |2026-11-04T23:54:00.000Z
0              |0              |1              |2026-11-04T23:55:00.000Z
30             |0              |2              |2026-11-04T23:56:00.000Z
13             |0              |0              |2026-11-04T23:57:00.000Z
0              |0              |5              |2026-11-04T23:58:00.000Z
0              |0              |1              |2026-11-04T23:59:00.000Z
```

23:54에 서비스 12개가 멈추고, 23:56~57에 43개가 시작합니다. 전형적인 **재부팅** 모양이에요. 그럼 재부팅이라는 걸 7036 말고 무엇으로 확인할 수 있을까요? 7036이 아닌 기록(`other`)을 보면 됩니다.

```text
FROM lab14-win
| WHERE @timestamp >= "2026-11-04T23:54:00Z" AND @timestamp < "2026-11-04T23:58:00Z" AND event.code != 7036
| KEEP @timestamp, agent_sent, event.code | SORT @timestamp
```

**(직접 실행 결과)**

```text
       @timestamp       |       agent_sent       |  event.code
------------------------+------------------------+---------------
2026-11-04T23:54:05.000Z|2026-11-04T23:54:05.000Z|7045
2026-11-04T23:54:30.000Z|2026-11-04T23:54:30.000Z|1074
2026-11-04T23:55:02.000Z|2026-11-04T23:57:30.000Z|6006
2026-11-04T23:56:29.000Z|2026-11-04T23:57:30.000Z|6005
2026-11-04T23:56:29.500Z|2026-11-04T23:57:30.000Z|6009
```

순서가 깔끔해요. 7045(새 서비스 설치) → 1074(재시작 시작) → 6006(이벤트 로그 서비스 정지 = 정상 종료) → 6005·6009(이벤트 로그 서비스 시작 = 부팅). 1074의 내용은 `C:\Windows\System32\msiexec.exe`가 사용자 `CORP\ywoo`를 대신해 `restart`를 시작했고, 이유는 `Application: Installation (Planned)`였어요(직접 실행 결과). 설치 프로그램이 "설치를 마치려면 재시작"한, 계획된 재부팅입니다. 만약 6006 없이 6005만 있고 6008("이전 시스템 종료가 예기치 않았다")이 있다면 전원이 갑자기 꺼진 경우예요.

그런데 **`agent_sent` 열**이 이상하죠? 6006은 23:55:02에 일어났는데 23:57:30에 보내졌어요. 2분 28초 늦게요. 왜 그럴까요?

답은 에이전트도 **서비스 중 하나**라는 데 있어요. 종료 과정에서 에이전트 서비스가 멈춘 뒤(23:54:41)에 일어난 이벤트는 보낼 주체가 없습니다. 부팅 뒤 에이전트가 다시 시작하면(23:57:28) 그동안 Windows 로그에 쌓인 이벤트를 한꺼번에 보내요. 늦게 온 정도를 셉니다.

```text
FROM lab14-win
| EVAL delay_s = DATE_DIFF("milliseconds", @timestamp, agent_sent) / 1000.0
| EVAL phase = CASE(agent_sent >= "2026-11-04T23:57:30Z" AND @timestamp < "2026-11-04T23:57:30Z", "backlog", "normal")
| STATS n = COUNT(*), min_delay = MIN(delay_s), max_delay = MAX(delay_s) BY phase
```

- 2행: 이벤트 시각에서 보낸 시각까지의 차이를 초로.
- 3행: 에이전트가 다시 켜진 뒤 보냈지만 그 전에 일어난 이벤트를 `backlog`(밀린 것)로 표시.
- 4행: 두 무리의 건수와 지연의 최소·최대.

**(직접 실행 결과)**

```text
       n       |   min_delay   |   max_delay   |     phase
---------------+---------------+---------------+---------------
521            |-0.14          |1.7            |normal
50             |3.0            |167.395        |backlog
```

평소 521건은 2초 안에 왔고, 밀린 50건은 3초에서 **167초**까지 늦었어요. 평소 쪽의 최솟값이 **음수(-0.14초)**인 것도 눈여겨보세요. 보낸 시각이 일어난 시각보다 이를 수는 없죠. 머리말의 시각은 **초 단위까지만** 있어서(14:13:42), 소수점 아래가 있는 이벤트 시각(14:13:41.220)보다 최대 1초 가까이 앞서 보일 수 있기 때문이에요. 정밀도가 다른 두 시각을 빼면 이런 일이 생깁니다.

**[주의] 보낸 시각으로 정렬하면 생기는 일:** 머리말 시각만 남기는 수신 설정이었다면 어땠을까요? 밀린 이벤트 50건이 모두 23:57:30~32의 2초 안에 몰려, 종료(6006)와 부팅(6005)과 서비스 시작이 **같은 초**에 일어난 것처럼 보입니다. 같은 초 안에서는 순서도 보장되지 않아요. "6006이 23:57:30에 있었다"를 그대로 믿으면 "에이전트가 켜진 뒤에 시스템이 꺼졌다"는 엉뚱한 해석이 나옵니다. 그래서 9.1절에서 이벤트 시각을 `@timestamp`로 삼고 보낸 시각은 따로 남겼어요. 둘 다 있어야 "언제 일어났나"와 "언제 알 수 있었나"를 모두 답할 수 있습니다. 실시간 탐지라면 후자도 중요해요. 이 50건은 일어나고 최대 3분 가까이 지나서야 중앙에서 볼 수 있었으니까요.

### 9.7 시작 프로그램 폴더와 닮은 이름 { #startup-persistence }

**목표:** 9.4절에서 본 시작 프로그램 폴더의 실행 파일이 재부팅 뒤 실제로 다시 실행됐는지 확인하고, 이름이 비슷한 정상 프로그램과 구별합니다.

**왜 중요한가:** 공격자는 PC가 재부팅돼도 다시 돌아올 길, 즉 **지속성(persistence)**을 만들어 둡니다. 시작 프로그램 폴더(`…\Start Menu\Programs\Startup`)는 가장 오래되고 단순한 방법이에요. 관리자 권한이 필요 없고, 사용자가 로그온할 때마다 `explorer.exe`가 그 폴더의 프로그램을 실행합니다. 그리고 들키지 않으려고 **정상 프로그램과 닮은 이름**을 붙이죠. 여기서는 Microsoft Edge의 업데이트 프로그램을 흉내 냈어요.

이름에 `EdgeUpdate`가 들어간 실행을 모두 모아 봅니다.

```text
FROM lab14-win | WHERE win.data.NewProcessName LIKE "*EdgeUpdate*"
| STATS n = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
  BY win.data.NewProcessName, win.data.ParentProcessName
```

- `LIKE "*EdgeUpdate*"`: 경로 어디에든 `EdgeUpdate`가 있으면. 이름 일부로 넓게 잡고, 차이는 결과에서 봅니다.
- `BY` 두 필드: **경로와 부모의 조합**별로 따로 셉니다. 이름이 비슷해도 이 조합이 다르면 다른 것이에요.

**(직접 실행 결과, 경로는 줄여 적음)**

```text
 n |       first_seen        |        last_seen        | NewProcessName                                                        | ParentProcessName
---+-------------------------+-------------------------+-----------------------------------------------------------------------+----------------
 9 | 2026-11-04T01:17:12.000Z| 2026-11-04T23:59:10.000Z| C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe  | …\svchost.exe
 1 | 2026-11-04T05:14:05.930Z| 2026-11-04T05:14:05.930Z| C:\Users\ywoo\…\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe   | …\powershell.exe
 1 | 2026-11-04T23:58:25.300Z| 2026-11-04T23:58:25.300Z| C:\Users\ywoo\…\Start Menu\Programs\Startup\MsEdgeUpdateHelper.exe   | …\explorer.exe
```

세 줄을 하나씩 견줘 볼게요.

- **정상 업데이트 프로그램**은 `C:\Program Files (x86)\…`, 즉 **관리자만 쓸 수 있는** 프로그램 폴더에 있고, 부모가 `svchost.exe`(예약 작업)이며, 하루 종일 몇 시간마다 **규칙적으로** 실행돼요. 실행 계정은 `SYSTEM`이었습니다.
- **흉내 낸 파일**은 **사용자 프로필 안**, 그것도 시작 프로그램 폴더에 있어요. 진짜 Edge 업데이트 프로그램이 사용자의 시작 프로그램 폴더에 있을 이유는 없습니다. 첫 실행의 부모는 PowerShell(9.4절의 `Start-Process`)이고,
- **두 번째 실행**은 재부팅 뒤 사용자가 로그온한 23:58:10(4624, 로그온 유형 2)의 15초 뒤, 부모가 **`explorer.exe`**예요. 시작 프로그램 폴더가 동작하는 방식 그대로입니다. **지속성이 실제로 동작했다**는 근거예요.

이름으로 구별하는 습관도 정리해 둘게요. ① **경로**: 시스템 프로그램이 사용자 폴더, 임시 폴더, `ProgramData`의 엉뚱한 곳에 있으면 의심. ② **부모**: 업데이트 프로그램의 부모가 `explorer.exe`나 `powershell.exe`라면 어색함. ③ **철자**: `MicrosoftEdgeUpdate`와 `MsEdgeUpdateHelper`처럼 그럴듯하게 덧붙이거나 글자 하나를 바꾸는(`0`과 `O`, `rn`과 `m`) 경우. ④ **박자**: 정상 업데이트는 예약된 박자, 흉내 낸 것은 로그온 직후 한 번. ⑤ 실제 조사에서는 디스크에서 파일을 확보해 **디지털 서명과 해시**를 확인합니다. 이름은 공격자가 마음대로 붙일 수 있지만 서명은 그렇지 않으니까요.

그럼 **7045(새 서비스 설치)**는 어땠을까요? 하루에 딱 한 건, 재부팅 25초 전이었어요.

```text
FROM lab14-win | WHERE event.code == 7045
| KEEP @timestamp, win.data.ServiceName, win.data.ImagePath, win.data.StartType, win.data.AccountName
```

**(직접 실행 결과)**

```text
       @timestamp       |  win.data.ServiceName   |            win.data.ImagePath             |win.data.StartType|win.data.AccountName
------------------------+-------------------------+-------------------------------------------+------------------+--------------------
2026-11-04T23:54:05.000Z|ExampleVPN Tunnel Service|"C:\Program Files\ExampleVPN\tunnelsvc.exe"|auto start        |LocalSystem
```

서비스 설치는 공격자가 아주 좋아하는 지속성·원격 실행 방법이라 7045는 늘 확인할 가치가 있어요. 하지만 이 한 건은 ① 관리자 전용 프로그램 폴더의 경로, ② 곧바로 이어진 `msiexec.exe`의 "설치를 위한 계획된 재시작"(1074), ③ 재부팅 뒤 23:57:41에 그 서비스가 정상적으로 시작(7036)한 흐름으로 보아 **소프트웨어 배포의 흔적**일 가능성이 높습니다(가설). 확인은 IT 부서의 배포 기록과 그 실행 파일의 서명으로 해요. 그리고 9.4절에서 본 것처럼, 이 공격의 명령은 애초에 관리자 권한이 필요한 서비스 설치를 쓰지 않았습니다. "7045가 없으니 지속성이 없다"가 아니라, **사용자 수준의 지속성**은 7045에 나타나지 않는다는 점을 기억하세요.

### 9.8 방화벽·Zeek과 합친 타임라인 { #combined-timeline }

**목표:** 단말 로그에서 찾은 것을 3~7단계의 네트워크 기록과 한 줄의 시간축에 놓습니다.

**접근 방법:** 3단계에서처럼 Kibana라면 데이터 뷰를 `lab14-*`로 잡고 KQL에 필드를 모두 OR로 걸면 돼요. 이번에는 이름이 하나 더 늘어납니다.

```text
fw.SRC:"10.10.4.21" or id.orig_h:"10.10.4.21" or ssh_src_ip:"10.10.4.21" or host.name:"FIN-PC-21"
```

마지막 조건이 9.2절의 근거(DHCP 임대)로 이은 PC 이름이에요. 이 조건을 필터로 만들어 **고정**해 두면 9.3절의 주변 문서 보기에서도 유지됩니다.

아래 표는 이번 단계의 **직접 실행 결과**(Windows)와 앞 단계들의 **직접 실행 결과**(DNS, 연결, 방화벽, 서버 로그)를 시간순으로 합친 것입니다. 시각은 모두 UTC예요.

| 시각(UTC) | 출처 | 사건 |
| --- | --- | --- |
| 05:13:41.2 | Windows 4688 | `explorer.exe` → `EXCEL.EXE`가 `Downloads\budget_review_Q4.xlsm`을 연다 |
| 05:14:03.5 | Windows 4688 | `EXCEL.EXE` → `powershell.exe -NoP -W Hidden -enc …` |
| 05:14:05.9 | Windows 4688 | `powershell.exe` → 시작 프로그램 폴더의 `MsEdgeUpdateHelper.exe` |
| 05:14:06.1~19.7 | Windows 4688 | `powershell.exe` → `cmd.exe` → `ipconfig`, `whoami`, `net view`, `arp -a` |
| 05:14:06.6 | Zeek DNS | `10.10.4.21`이 `beacon.example.org` 조회 → `203.0.113.66` |
| 05:14:07 | Zeek 연결·방화벽 | `10.10.4.21` → `203.0.113.66:443` 첫 연결, 방화벽 허용(지역 시각 14:14:07) |
| 05:14 ~ 23:53 | Zeek 연결 | 600초 박자의 비컨 |
| 06:01:50 ~ 06:27:40 | 서버 로그·Zeek | `svc_backup`으로 `fs-01` SSH 로그인, `sudo tar` |
| 06:47:31 | Zeek 연결 | `203.0.113.66`으로 약 46MB 전송 |
| 23:53:53 | Zeek 연결 | 이 데이터의 마지막 비컨 |
| 23:54:05 ~ 23:56:29 | Windows 7045·1074·6006·6005 | 배포 설치, 계획된 재시작, 종료와 부팅 |
| 23:58:10 | Windows 4624 | 사용자 로그온(유형 2) |
| 23:58:25.3 | Windows 4688 | `explorer.exe` → `MsEdgeUpdateHelper.exe` (지속성 동작) |

**해석:** 네트워크만 볼 때는 "05:14에 비컨이 시작됐다"였던 이야기가, 단말 로그를 더하자 "**05:13:41에 사용자가 내려받은 엑셀 파일을 열었고, 22초 뒤 매크로로 보이는 동작이 PowerShell을 거쳐 시작 프로그램 폴더에 실행 파일을 심고 실행했으며, 그 1초 안에 비컨이 시작됐다**"로 바뀌었어요. 그리고 하루 끝에는 재부팅 뒤에도 그 파일이 다시 실행됐습니다.

몇 가지는 여전히 **보이지 않아요.** 이게 관찰의 한계입니다.

- **06:02의 SSH를 만든 프로세스가 없다.** 이 시간대에 `ssh.exe`나 `plink.exe` 같은 4688이 없어요. 이미 실행 중인 프로그램(예: `MsEdgeUpdateHelper.exe`)이 **새 프로세스를 만들지 않고 직접** 연결했다면 4688에는 아무것도 남지 않습니다. 프로세스와 연결을 잇는 기록(Sysmon 이벤트 3, Windows 필터링 플랫폼의 5156)이 필요해요.
- **06:47의 46MB를 보낸 프로세스도 모른다.** 같은 이유예요.
- **재부팅 뒤의 비컨은 데이터 밖이다.** 23:58:25에 다시 실행된 파일이 비컨을 재개했는지는, Zeek 데이터가 23:59:59(UTC)에서 끝나서 보이지 않아요. 비컨이 첫 연결 전에 600초를 기다린다면 00:08 무렵일 테니, **다음 날 데이터를 요청**해야 합니다.
- **`10.10.5.17`(`FIN-PC-17`)에는 에이전트가 없었다.** 두 번째 감염 PC의 감염 경로는 이 데이터로는 알 수 없어요.

!!! info "[보충] 프로세스와 네트워크를 잇는 기록 (확인: 2026-12-09)"
    Sysinternals의 **Sysmon**은 프로세스 생성(이벤트 1, 명령줄과 해시 포함), 네트워크 연결(이벤트 3, 기본은 꺼져 있음), 파일 생성(이벤트 11), **DNS 질의(이벤트 22, 어느 프로세스가 어떤 이름을 물었나)**를 기록합니다. 이번 실습에 Sysmon이 있었다면 9.3절의 "DNS를 조회한 프로세스"를 추정이 아니라 사실로 쓸 수 있었고, 이벤트 11로 시작 프로그램 폴더에 파일이 **만들어진 순간**도 볼 수 있었을 거예요. 확인한 시점의 최신 버전은 v15.22(2026-09-10)이고, 별도로 내려받아 설치하는 도구입니다. 출처: [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

## 10. 정리해서 쓰기 { #report }

- **관찰(사실):** 시각은 모두 UTC.
    - `10.10.4.21`은 05:14:06.6에 `beacon.example.org`를 조회해 `203.0.113.66`을 받았고, 05:14:07부터 23:53까지 그 주소의 443번으로 114번 연결했다. 작은 연결의 간격은 평균 599.9초, 표준편차 1.7초였다.
    - 06:01:50~59에 `10.10.4.21`에서 `fs-01`로 `svc_backup` 계정의 비밀번호 실패가 3번 있었고, 06:02:12에 로그인에 성공했다(중앙 로그와 Zeek 연결이 0.4초 차이로 일치). 06:09:03에 그 계정이 `sudo`로 `/srv/finance`를 `/tmp/.c.tgz`로 압축했고, 06:27:40에 연결이 끝났다.
    - 06:47:31에 `10.10.4.21`이 `203.0.113.66`으로 48,211,907바이트를 보내고 5,120바이트를 받는 연결이 412초 동안 있었다.
    - `fs-01`의 로컬 `auth.log`에는 위 SSH·sudo 관련 6줄이 없고, 중앙 로그 서버의 사본에는 있다.
    - `10.10.5.17`은 07:40:01.7에 같은 이름을 조회하고 07:40:02부터 같은 주소로 10분 간격 연결 98번을 했다. 큰 전송은 없었다.
    - 방화벽 차단 기록에는 무선 구간의 `10.10.8.44`가 07:55:03부터 14:35 무렵까지 `203.0.113.66:443`으로 41번(재전송 포함 123줄) 나가려다 막힌 기록이 있다. 시도 간격은 평균 600.0초, 표준편차 1.4초다. 이 주소는 Zeek 기록과 방화벽 허용 기록에는 없다.
    - 방화벽 로그는 한국 표준시로 기록되며, 이 해석은 Zeek 연결과의 대조(첫 연결의 초까지 일치, 건수 일치)로 확인했다.
    - DHCP 기록에서 `10.10.4.21`은 11-03 23:41:07부터 하루 동안 `FIN-PC-21`(MAC `00:50:56:9a:41:21`)에 임대됐다.
    - `FIN-PC-21`의 Windows 로그(4688)에서 05:13:41.2에 `EXCEL.EXE`가 `budget_review_Q4.xlsm`을 열었고, 05:14:03.5에 그 엑셀을 부모로 `powershell.exe -NoP -W Hidden -enc …`가 시작됐다. 디코딩한 명령은 임시 파일을 사용자 시작 프로그램 폴더에 `MsEdgeUpdateHelper.exe`로 복사·실행하고 `ipconfig /all`, `whoami /all`, `net view`, `arp -a`를 실행하는 내용이었으며, 프로세스 ID로 이은 4688 기록이 이와 일치했다.
    - 23:54:05에 서비스 `ExampleVPN Tunnel Service`가 설치(7045)됐고, 23:54:30에 `msiexec.exe`가 계획된 재시작을 시작(1074)했다. 23:55:02에 정상 종료(6006), 23:56:29에 부팅(6005)했다. 23:58:10 사용자 로그온(4624, 유형 2) 15초 뒤 `explorer.exe`를 부모로 `MsEdgeUpdateHelper.exe`가 다시 실행됐다.
    - 에이전트가 멈춰 있던 동안의 이벤트 50건은 부팅 뒤 3~167초 늦게 전송됐다.
- **해석(가설):**
    - `10.10.4.21`은 05:14 무렵부터 `203.0.113.66`을 C2로 쓰는 악성코드에 감염됐다.
    - 공격자는 `10.10.4.21`을 거쳐 `svc_backup`의 비밀번호를 맞히고(3번 실패 뒤 성공: 추측이거나 다른 곳에서 얻은 비밀번호) 파일 서버에 들어가, 재무 자료를 압축한 뒤 `10.10.4.21`로 가져가 바깥으로 보냈을 수 있다(06:47의 46MB). 압축 파일이 `10.10.4.21`로 옮겨진 경로와 46MB가 그 압축 파일인지는 아직 확인되지 않았다.
    - 공격자는 `fs-01`의 로컬 로그에서 흔적을 지웠다.
    - `10.10.5.17`은 같은 악성코드의 두 번째 감염이다.
    - `10.10.8.44`는 같은 악성코드의 세 번째 감염이며, 직접 443 연결이 막혀 C2와 통신하지 못했을 수 있다(다른 경로를 썼는지는 미확인).
    - 감염 경로는 사용자가 내려받은 매크로 문서이고, 매크로가 PowerShell을 거쳐 사용자 수준의 지속성(시작 프로그램 폴더)을 만들었다. `MsEdgeUpdateHelper.exe`가 비컨을 보내는 프로그램이다(DNS 조회 0.7초 전에 시작, 다른 후보도 있음).
    - 7045 한 건과 재부팅은 소프트웨어 배포에 따른 것이다.
- **더 필요한 증거:**
    - `fs-01`의 `/tmp/.c.tgz` 존재 여부와 크기, 해시. 켜져 있다면 로그 데몬의 열린 파일 핸들(지워진 원본 로그). 셸 기록.
    - `10.10.4.21`과 `10.10.5.17`의 단말 증거: 감염 경로, `beacon.example.org`를 조회한 프로세스, `fs-01`에서 받은 파일.
    - `svc_backup` 계정의 비밀번호가 어디에 쓰이고 저장돼 있었는지(다른 서버, 스크립트, 설정 파일).
    - 프록시·TLS 협상 기록(`203.0.113.66` 연결의 서버 이름, 인증서), 하루 전후의 로그(감염이 언제 시작됐나).
    - 방화벽의 시간대 설정 문서(대조로 얻은 결론의 확인).
    - `FIN-PC-21`의 `budget_review_Q4.xlsm`, 임시 폴더의 `~x81.tmp`, 시작 프로그램 폴더의 `MsEdgeUpdateHelper.exe`(해시, 서명, 만들어진 시각), 그리고 프로세스와 연결을 잇는 기록(Sysmon 이벤트 3·22 등). 문서를 어디서 받았는지(메일, 프록시 로그).
    - 다음 날(11-05 UTC) Zeek·방화벽 기록: 재부팅 뒤 비컨이 다시 시작됐는지.
    - IT 부서의 소프트웨어 배포 기록(7045와 재시작의 확인), DHCP 임대 갱신 기록.
    - `10.10.8.44`: DHCP와 무선 컨트롤러 기록(어느 기기인가), 리졸버 질의 로그(`beacon.example.org` 첫 조회 시각), 프록시 로그(다른 경로로 나갔나), 단말 증거.
- **관찰의 한계:**
    - 443번 통신이라 내용은 보지 못했다. "46MB가 재무 자료"는 시각과 크기에 기댄 추론이다.
    - SSH 연결(06:02~06:27) 안에서 무엇이 오갔는지는 서버 로그의 `sudo` 한 줄 외에는 모른다.
    - `fs-01` 로그의 출처 주소와 시각은 중앙 서버가 받은 값이며, 수신 시각·송신 주소 같은 2.10강 3.4절의 정보는 이 데이터에 없다.
    - Windows 로그는 4688(프로세스 시작)과 일부 시스템 이벤트뿐이라, 어떤 프로세스가 DNS를 조회하고 SSH와 46MB 전송 연결을 만들었는지는 보이지 않는다.
    - `10.10.5.17`(`FIN-PC-17`)에는 에이전트가 없어 단말 쪽 기록이 없다.
    - 이 데이터는 연습용으로 조립했다.

## 11. 정리 { #summary }

- 네 출처의 로그를 한 Elastic Stack에 모으고, **원본 줄 수와 문서 수가 같은지**부터 확인했습니다. 그 습관이 `clone` 필터의 ECS 동작 차이를 잡아냈습니다.
- 시간대가 없는 방화벽 로그는 두 가정으로 넣고 Zeek과 대조해, **UTC 가정이 정확히 9시간 어긋나고 한국 표준시 가정이 초까지 맞는** 것으로 시간대를 정했습니다.
- 의심 주소 하나로 DNS(이름) → Zeek(연결) → 방화벽(허용) → 사내 이동(SSH) → 서버 로그(로그인, `sudo tar`) → 큰 전송(46MB)을 이었고, 출처마다 다른 필드 이름을 KQL 하나에 함께 걸었습니다.
- 600초 박자의 비컨, 처음 보는 PC에서 서비스 계정으로 들어온 비밀번호 로그인, 로컬에서만 사라진 여섯 줄, 07:40에 시작한 두 번째 감염 PC를 찾았습니다.
- 방화벽 **차단 기록**에서만, Zeek 센서 밖 무선 구간의 세 번째 PC(`10.10.8.44`)가 같은 600초 박자로 C2에 나가려다 막힌 것을 찾았습니다. 재전송 줄을 빼고 출발지 포트로 시도 수(41번)를 셌습니다.
- 8단계에서 syslog로 전달된 Windows 이벤트를 수집 파이프라인으로 넣으며 **일어난 시각과 보낸 시각을 따로** 남겼고, DHCP 기록으로 PC 이름과 주소를 이었습니다. DNS 조회 앞뒤 30초의 시간 맥락 피벗으로 엑셀 → PowerShell(인코딩된 명령) → `cmd` → 정찰 명령의 사슬을 찾고, 프로세스 ID 재사용에 주의하며 부모·자식을 이었습니다. 서비스 기록이 몰린 곳을 계획된 재부팅으로 해석하고, 늦게 온 이벤트 50건과 재부팅 뒤 다시 실행된 시작 프로그램 폴더의 닮은 이름 파일을 확인했습니다.
- 결과를 사실, 가설, 필요한 증거, 한계로 나눠 썼습니다.

## 복습 문제 { #review }

**문제 1. (기본)** 1단계에서 "원본 줄 수와 문서 수가 같은지"를 확인한 것이 이 실습에서 실제로 어떤 문제를 잡아냈나요? 그리고 SOF-ELK를 썼다면 무엇을 추가로 의심해야 하나요?

??? success "정답과 해설"
    방화벽 로그를 두 시간대 가정으로 나눠 넣으려 했는데 1,354건이 전부 한 색인에 들어간 것을 세는 단계에서 알아챘습니다. Logstash 9의 ECS 모드에서 `clone` 필터가 복사본 표시를 `type`이 아니라 `tags`에 넣기 때문이었어요(2절의 [주의]). 세지 않았다면 한 색인에 두 시간대의 같은 기록이 섞여 모든 시각 분석이 엉망이 됐을 것입니다. SOF-ELK라면 Filebeat 9의 규칙(1,024바이트보다 작은 파일은 읽지 않음, 첫 1,024바이트가 같은 파일은 중복으로 건너뜀, 2.13강 4.1절)도 의심합니다. 예를 들어 이 실습의 로컬 `auth.log`(3줄)는 1,024바이트보다 작아 아예 안 들어갔을 수 있어요.

**문제 2. (변경된 조건)** 방화벽 로그를 UTC 가정(`lab14-fw-assumed-utc`)으로만 넣고 분석했다면, 이 사건의 타임라인에서 무엇이 어떻게 달라졌을까요?

??? success "정답과 해설"
    방화벽 기록이 실제보다 **9시간 늦게** 놓입니다. `10.10.4.21` → `203.0.113.66`의 첫 기록이 05:14가 아니라 14:14 UTC로 보여, Zeek(05:14)·DNS(05:14)와 어긋나요. 그러면 ① "방화벽은 이 통신을 9시간 뒤에야 봤다"거나 "두 기록은 서로 다른 통신이다" 같은 잘못된 해석이 생기고, ② 46MB 전송(06:47)에 해당하는 방화벽 기록이 15:47에 놓여 SSH 로그인(06:02)과의 선후 관계가 뒤틀리며, ③ 방화벽만 있는 다른 사건(Zeek이 없는 구간)은 시각 전체가 틀립니다. 그래서 시간대가 없는 출처는 다른 출처와 대조해 정하고, 그 근거를 적어야 합니다(3절).

**문제 3. (해석)** 3단계에서 `10.10.4.21`의 연결은 114번인데 DNS 조회는 19번뿐이었습니다. 이것을 어떻게 해석하고, 조사에 어떤 영향이 있나요?

??? success "정답과 해설"
    TTL이 300초인데 10분마다 연결하면서 매번 묻지 않았으니, 프로그램이 이름의 답을 **자체적으로 더 오래 기억**하거나 주소를 직접 쓰는 것으로 보입니다(가설). 영향: ① DNS 기록만으로 비컨 횟수나 활동 기간을 세면 적게, 짧게 봅니다. ② 공격자가 이름의 주소를 바꿔도 이 프로그램은 한동안 옛 주소로 갈 수 있어, DNS 싱크홀만으로는 즉시 끊기지 않을 수 있어요. ③ 그래서 DNS(이름)와 연결 기록(주소)을 함께 봐야 하고, 차단은 이름과 주소 양쪽에 겁니다. 리졸버 캐시(2.6강)는 리졸버 쪽의 동작이라 여기서는 원인이 아닙니다. 이 데이터는 클라이언트와 리졸버 사이를 본 것이니까요.

**문제 4. (흔한 오해)** "`fs-01`의 로컬 `auth.log`에 이상한 기록이 없으니, 파일 서버는 침해되지 않았다." 이 실습의 결과로 반박하세요.

??? success "정답과 해설"
    6단계에서 로컬 사본은 3줄, 중앙 사본은 9줄이었고, 빠진 6줄은 정확히 `10.10.4.21`과 `svc_backup`에 관련된 줄(실패 3번, 성공, `sudo tar`, 연결 종료)이었습니다. 로컬 로그가 깨끗한 것은 **누군가 지웠기 때문**이고, 그 차이 자체가 침해와 은폐의 증거예요(2.12강 3절). 또 Zeek의 연결 기록(06:02:12, 22번, 1,520초)이라는 **네트워크 쪽 독립된 증거**도 같은 이야기를 합니다. 서버의 로그 하나만 보고 결론 내리지 않고, 중앙 사본과 네트워크 기록을 함께 봅니다.

**문제 5. (적용)** 4단계의 46MB 전송이 정말 `/srv/finance`의 압축 파일인지 확인하려면, 이 데이터 외에 무엇이 필요하고 어떤 순서로 보겠습니까?

??? success "정답과 해설"
    ① `fs-01`의 `/tmp/.c.tgz`가 남아 있다면 **크기와 해시**(46MB 언저리인가). 지워졌다면 디스크 포렌식으로 흔적을 찾습니다. ② `fs-01`에서 `10.10.4.21`로 그 파일이 어떻게 옮겨졌는지: SSH 연결의 `resp_bytes`가 90,311바이트뿐이라 이 SSH 세션으로 46MB가 옮겨지지는 않았어요. 그러니 **다른 경로**(다른 연결, SMB, 다른 시각의 SCP)를 Zeek `conn.log`에서 06:09~06:47 사이 `10.10.0.30` ↔ `10.10.4.21`로 찾습니다. 이 데이터에서는 그 사이 `10.10.0.30`이 끼인 연결이 **0건**이었어요(직접 실행 결과). 그렇다면 이 센서가 보지 못하는 경로(같은 스위치 안의 통신, 다른 구간)나, 파일이 아직 서버에만 있을 가능성도 생각합니다. ③ `10.10.4.21`의 단말에서 그 파일이나 흔적, 06:47의 연결을 만든 프로세스. ④ 프록시나 TLS 가로채기 기록이 있다면 06:47 연결의 내용이나 크기 정보. 이 조각들이 맞물릴 때까지는 "46MB = 재무 자료"를 가설로 둡니다.

**문제 6. (해석)** 피벗에서 KQL을 `fw.SRC:"10.10.4.21"` 하나로만 걸었다면 무엇이 빠지나요? 실제 환경이라면 어떻게 이 문제를 줄이겠습니까?

??? success "정답과 해설"
    방화벽 기록만 남고, 같은 PC의 Zeek DNS·연결(`id.orig_h`)과 서버 로그의 출발 주소(`ssh_src_ip`)가 **모두 빠집니다**. 출처마다 같은 뜻의 필드 이름이 달랐기 때문이에요(4절). 줄이는 방법: ① 해석 단계(Logstash)에서 ECS 같은 **공통 필드 이름**(`source.ip`, `destination.ip`, `destination.port`, `user.name`)으로 맞춘다. ② 그게 안 되면 피벗할 때 필드를 모두 OR로 걸거나 필드 없이 값만으로 넓게 검색한다. ③ 데이터 뷰마다 어떤 필드가 같은 뜻인지 정리해 둔다. 2.13강 복습 문제 7의 형식 충돌처럼, 이름이 같아도 뜻이 다른 필드에도 주의합니다.

**문제 7. (적용)** 이 사건의 보고를 받은 책임자가 "두 PC를 지금 바로 격리할까요, 아니면 더 지켜볼까요?"라고 묻습니다. 이 실습의 결과로 어떤 판단 근거를 주겠습니까?

??? success "정답과 해설"
    근거: ① `10.10.4.21`은 C2와 하루 종일 통신하고, 서비스 계정으로 파일 서버에 들어가 자료를 압축했으며, 46MB를 바깥으로 보낸 것으로 보입니다. 피해가 **이미 진행된** PC예요. ② `10.10.5.17`은 07:40부터 같은 비컨을 시작했지만 큰 전송과 내부 이동 흔적은 이 데이터에 없습니다. **초기 단계**라 지금 막으면 더 큰 피해를 막을 수 있습니다. ③ `svc_backup` 계정은 공격자가 알고 있으니 **비밀번호 교체와 사용처 점검**이 필요합니다. ④ 다만 격리하면 공격자가 알아챌 수 있고, 단말의 메모리 증거가 사라질 수 있으니, 격리 전에 메모리와 디스크 증거를 확보할지, 두 PC를 동시에 격리할지(하나만 하면 다른 쪽이 경고가 될 수 있음)를 함께 정해야 합니다. 판단 자체는 책임자의 몫이고, 조사자는 사실·가설·위험을 분명히 전합니다.

**문제 8. (기본)** 9.1절의 한 줄에는 시각이 두 개 있었습니다. 각각 무엇이고, 타임라인의 기준(`@timestamp`)으로 어느 쪽을 써야 하나요? 다른 쪽은 왜 버리지 않았나요?

??? success "정답과 해설"
    머리말의 `Nov  4 14:13:42`는 **에이전트가 줄을 보낸 시각**, 다섯 번째 칸의 `Wed Nov 04 14:13:41.220 2026`은 **Windows가 이벤트를 기록한 시각**입니다. 타임라인은 일어난 순서를 보여야 하니 **이벤트 시각**을 `@timestamp`로 씁니다. 보낸 시각을 `agent_sent`로 남긴 이유는 ① 에이전트가 멈췄다 다시 켜질 때처럼 **늦게 온 이벤트**를 가려내고(9.6절의 50건, 최대 167초), ② 실시간 탐지에서 "언제 알 수 있었나"를 답하며, ③ 두 값의 차이가 비정상적이면(음수가 크거나 몇 시간씩 벌어지면) PC 시계 조작이나 해석 오류를 의심하는 근거가 되기 때문이에요. 단, 머리말은 초 단위라 1초 안쪽의 음수 차이(-0.14초)는 정밀도 차이일 뿐입니다.

**문제 9. (흔한 오해)** "부모 프로세스 ID가 `0x1f30`인 4688을 모두 찾으면 PowerShell이 실행한 것을 전부 볼 수 있다." 무엇이 문제인가요?

??? success "정답과 해설"
    Windows는 끝난 프로세스의 ID를 **다시 씁니다.** 이 데이터에서도 `0x1f30`은 03:58에는 `SearchProtocolHost.exe`, 05:14에는 `powershell.exe`였어요(9.5절). 부모 ID만으로 찾으면 서로 다른 프로세스의 자식이 섞일 수 있습니다. 부모 ID와 함께 **부모가 시작한 시각 이후**(그리고 종료 기록 4689가 있다면 **종료 전까지**)라는 시간 조건을 걸고, 가능하면 부모의 이름(`ParentProcessName`)도 함께 확인해야 해요. Sysmon처럼 프로세스마다 고유한 GUID를 주는 기록이 있으면 이 문제를 피할 수 있습니다.

**문제 10. (변경된 조건)** 수신 서버가 syslog 머리말의 시각만 남기고 본문의 이벤트 시각을 버리도록 설정돼 있었다면, 23:54~23:58의 재부팅 구간은 타임라인에서 어떻게 보였을까요? 그리고 9.3절의 05:14 분석에는 영향이 있었을까요?

??? success "정답과 해설"
    재부팅 구간: 에이전트가 멈춘 동안의 이벤트 50건이 모두 **23:57:30~32의 2초**에 몰립니다. 정상 종료(6006, 실제 23:55:02), 부팅(6005, 실제 23:56:29), 서비스 시작 30여 건이 같은 초에 놓이고 같은 초 안의 순서도 보장되지 않아, "종료와 부팅이 동시에 일어났다"거나 "에이전트가 켜진 뒤 시스템이 꺼졌다" 같은 엉뚱한 해석이 생겨요. 05:14 분석: 평소 지연이 2초 안쪽이라 순서는 대체로 맞았겠지만, 머리말이 **초 단위**라 05:14:05.93(실행 파일)과 05:14:06.12(`cmd`)와 DNS(05:14:06.6) 사이의 소수점 아래 순서는 잃습니다. "DNS 조회 0.7초 전에 시작"이라는 근거가 "같은 초쯤"으로 약해져요.

**문제 11. (해석)** 이 데이터에는 7045가 한 건뿐이고 그것도 정상 배포로 보였습니다. 동료가 "서비스 설치가 없으니 공격자는 지속성을 만들지 않았다"고 말합니다. 어떻게 답하겠습니까?

??? success "정답과 해설"
    7045는 **서비스**가 설치될 때만 남고, 서비스 설치에는 관리자 권한이 필요해요. 이 공격은 디코딩한 명령(9.4절)에서 보듯 **사용자 자신의 시작 프로그램 폴더**에 파일을 두는, 권한이 필요 없는 지속성을 썼습니다. 그 근거로 재부팅 뒤 로그온 15초 만에 `explorer.exe`가 `MsEdgeUpdateHelper.exe`를 다시 실행한 4688이 있어요(9.7절). 지속성은 시작 프로그램 폴더 외에도 레지스트리의 Run 키, 예약 작업, WMI 구독 등 여러 방법이 있고 각각 남는 기록이 다릅니다. "특정 이벤트가 없다"는 "그 방법은 안 썼다(또는 기록되지 않았다)"까지만 말해 줘요.

**문제 12. (흔한 오해)** "`10.10.8.44`는 방화벽에서 다 막혔으니 피해가 없다. 대응 목록에서 빼도 된다." 8.1절의 결과로 반박하세요.

??? success "정답과 해설"
    막힌 것은 **연결**이지 **감염**이 아니에요. 600초 박자(평균 600.0초, 표준편차 1.4초)가 `10.10.4.21`의 비컨과 같아, 같은 악성코드가 그 PC에서 돌고 있을 가능성이 높아요. 그리고 ① 직접 443이 막혔을 뿐 **다른 경로**(프록시, 다른 C2 주소, DNS 터널)로 나갔을 수 있으니 프록시 로그와 리졸버 로그를 확인해야 하고, ② 무선 구간은 Zeek 센서 밖이라 **사내 이동**이 있었어도 지금 데이터로는 안 보이며, ③ 공격자가 설정을 바꾸면(프록시 사용 등) 언제든 통신이 열릴 수 있어요. 또 "차단 기록을 받지 않았다면 이 PC를 아예 몰랐다"는 점이 수집 계획의 빈틈이에요. 대응 목록에 넣고, DHCP·무선 컨트롤러 기록으로 기기를 찾아 단말 증거를 확보합니다.

**문제 13. (적용)** 8.1절 [보충] 상자처럼, 프록시 로그에서 "IP 주소로 바로 가는 POST"를 걸렀더니 서른 곳이 나왔습니다. 어떤 순서로 좁혀 가겠습니까? 그리고 이 필터가 **놓치는** 경우는 무엇인가요?

??? success "정답과 해설"
    좁히는 순서의 예: ① **출발지 PC별로** 묶어, 한 PC가 한 주소로 여러 번 보낸 것부터 봐요. ② 그 시각들의 **간격**을 재요(2.4강 6절). 600초처럼 규칙적이면 비컨 후보예요. ③ 목적지 주소가 **사내 장비나 알려진 업체**(프린터, 관리 콘솔, 업데이트 서버)인지 자산 목록과 대조해 빼요. ④ 남은 주소를 방화벽 차단 기록(8.1절), DNS 기록, 위협 정보와 맞춰 봐요. ⑤ 응답 크기와 `Content-Type`의 변화(평소와 다른 큰 응답)를 봐요.

    놓치는 경우: **IPv6 주소**(`[2001:db8::1]`처럼 대괄호로 적혀 정규식에 안 걸려요), 이름을 쓰되 그 이름이 **DNS 없이 hosts 파일**로 풀리는 경우, 정상 서비스의 이름을 빌려 쓰는 경우(클라우드 저장소, 메신저 API), 그리고 **`CONNECT`로 연 터널 안의 POST**(TLS라 메서드가 안 보여요. 이 필터에는 `CONNECT 주소:443`으로만 걸려요). 또 프록시를 거치지 않고 직접 나가는 통신은 애초에 프록시 로그에 없어요. 8.1절의 `10.10.8.44`가 바로 그 예예요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Elasticsearch·Logstash·Kibana 9.4.3(공식 Docker 이미지, `kv`·`clone`·`date`·`grok` 필터, ES|QL), Playwright(화면 캡처), Python 3.13(데이터 조립과 간격 계산). 실행 결과는 2026-11-05에 얻었습니다.
- 실습 데이터: 직접 조립. SHA-256 앞 16자리 `fw-edge-01.log` 6f9526a8acc2b08d, `dns.log` fd21ddc200aa18a7, `conn.log` 1d448214ede60f8c, 중앙 `fs-01-auth.log` 71e794f8ef083805, 로컬 `fs-01-auth.log` 9689ab5a2d490055.
- Elastic, [Logstash kv 필터](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-kv), [clone 필터](https://www.elastic.co/docs/reference/logstash/plugins/plugins-filters-clone) (ECS 호환 모드의 동작), [ES|QL](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql), [`action.destructive_requires_name`](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/index-management-settings).
- 8단계(Windows 단말 로그): Elasticsearch 9.4.3(공식 Docker 이미지, 수집 파이프라인의 `dissect`·`kv`·`date` 처리기, ES|QL), Python 3(데이터 조립, 막대 그리기), `base64`·`iconv`(디코딩). 실행 결과는 2026-12-09에 얻었습니다. 실습 데이터 SHA-256 앞 16자리: `fin-pc-21.log` a02e0d21b443f93a, `dhcp-leases.log` 57d47e72eced9a57.
- 7단계 차단 기록(8.1절): Python 3(데이터 조립), GNU `grep`·`awk`·`sort`·`uniq`. 실행 결과는 2026-12-10에 얻었습니다. 실습 데이터 SHA-256 앞 16자리: `fw-edge-01-deny.log` cd719a77430e9f26.
- Microsoft, [이벤트 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)(필드와 명령줄 기록 설정), [명령줄 프로세스 감사](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing), [이벤트 7036](https://learn.microsoft.com/en-us/archive/technet-wiki/1356.windows-server-2008-troubleshoot-event-id-7036-basic-service-operations), [서비스 생성과 7045](https://learn.microsoft.com/en-us/archive/blogs/nathangau/using-scom-to-detect-service-creation), [이벤트 6008](https://learn.microsoft.com/en-us/archive/blogs/yongrhee/how-to-troubleshoot-an-event-id-6008-the-previous-system-shutdown-at-time-on-date-was-unexpected), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). 확인: 2026-12-09.
- Elastic, [Discover에서 주변 문서 보기](https://www.elastic.co/docs/explore-analyze/discover/inspect-documents), [필터 고정](https://www.elastic.co/docs/explore-analyze/dashboards/using), [ECS event 필드](https://www.elastic.co/docs/reference/ecs/ecs-event), [Winlogbeat 설정](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options), [dissect 처리기](https://www.elastic.co/docs/reference/enrich-processor/dissect-processor). 확인: 2026-12-09.
- 이 실습의 개념은 2.4강(비컨 박자), 2.6~2.9강(DNS), 2.8강(Zeek), 2.10강(syslog의 시각), 2.11강(Windows 이벤트 로그), 2.12강(중앙 사본), 2.13강(Elastic Stack)을 바탕으로 합니다.
- 프록시 로그 상자(8.1절)와 문제 13: 예시 로그는 직접 지어냈고, `grep -E`·`awk`·`sort`·`uniq`로 2026-12-14에 실행했어요.

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 데이터와 시나리오는 직접 만들었고, 사례는 가상입니다.
