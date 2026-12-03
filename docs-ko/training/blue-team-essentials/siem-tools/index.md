---
title: SIEM·활용 사례·SOAR
tags:
  - training
  - blue-team
  - soc
  - siem
  - soar
  - kibana
---

# SIEM·활용 사례·SOAR { #siem-tools }

!!! abstract "한 줄 요약"
    **기초 파트**의 여섯 번째 섹션입니다. 이제 SOC에는 사건을 둘 집(사고 관리 시스템)과 인텔리전스를 둘 집(위협 인텔리전스 플랫폼)이 있습니다. 이 섹션은 마지막 두 핵심 도구를 다룹니다. 먼저 **SIEM** — 모든 로그를 모아 두고 SOC가 검색·경보·보고하는 곳 — 이 시스템으로서 하는 일, 중요한 기능, 고르는 법, 그리고 로그 더미를 탐지로 바꿔 주는 문서화된 결과물인 <strong>활용 사례(Use Case)</strong>를 쓰고 시험하고 관리하는 법. 이어서 **Kibana와 KQL**로 직접 검색하기, 마지막으로 **SOAR를 통한 자동화와 오케스트레이션**, 그리고 SOC의 모든 도구가 어떻게 맞물리는지.

## 읽는 순서 { #reading-order }

| # | 페이지 | 핵심 |
| --- | --- | --- |
| 1 | [SIEM과 활용 사례 — SIEM이 하는 일, 중요한 기능, 제품 고르기, 그리고 활용 사례를 쓰고 시험하고 관리하기](siem-use-cases.md) | 시스템으로 본 SIEM — 로그가 들어오고, 안에서 수집·파싱·필터링·보강·색인, 검색·시각화·경보·보고서가 나감 — 방화벽 syslog 한 줄을 모든 단계에서 필드별로 따라가기(시간대 함정, 숫자 필드, DHCP·GeoIP 보강, T1048/T1567), 오래 만족할지를 정하는 기능과 시범 사용에서 각각 시험하는 법, 제품 지형과 가중 도입 검증 점수표, 활용 사례 대 규칙(4625, 4771/4776, T1110.001/.003, 스프레이가 "사용자당 10번"을 빠져나가는 이유), "특권 그룹에 구성원 추가"로 처음부터 끝까지 따라가는 다섯 단계 — 4728/4732/4756 풀이, `net group`/`net localgroup` 실습 시뮬레이션, 이벤트 XML 필드별 풀이, Sigma 규칙 한 줄씩(T1098.007), 30일 과거 데이터 시험과 제외 대 보강, 고장 난 감사 정책을 잡아낸 재시험 기록, 채워 넣은 문서 필드, 활용 사례 데이터베이스와 ATT&CK 커버리지 표, 2026년 관점(Cisco–Splunk, QRadar SaaS의 Palo Alto 이전, Exabeam–LogRhythm, 클라우드 네이티브·데이터 레이크 SIEM, Sentinel의 Defender 포털 이전, AI 에이전트, 탐지 코드화, 노출 검증, ATT&CK v19/v20), 확인 문제 |
| 2 | [Kibana와 KQL로 검색하기 — SIEM으로서의 Elastic Stack, Discover 화면, Kibana Query Language 단계별 익히기, 그리고 Lucene·ES\|QL 비교](kibana-kql.md) | SIEM으로서의 Elastic Stack — Agent/Beats, Logstash나 수집 파이프라인, Elasticsearch 문서·인덱스·데이터 스트림, Kibana(도서관 비유), Zeek DNS 문서 필드별 풀이, 필드 매핑(keyword, text, wildcard, 숫자, ip, date)이 일치 여부를 정하는 이유, 짧은 검색 과정으로 보는 Discover 화면(시간 선택기, 데이터 뷰, 상위 값, 히스토그램 확대, 필터 알약), 처음부터 배우는 KQL — 자유 텍스트, field:value, 범위와 CIDR, and/or/not과 우선순위 함정, 값 목록, 구문, 와일드카드와 대소문자, 필드 있음, Windows 경로 이스케이프, 중첩 필드 — Sysmon 이벤트 1, 4624/4625(로그온 유형 10), 4728/4732/4756과 요약표, Word가 띄운 인코딩된 PowerShell에서 두 호스트 침해까지 쿼리 아홉 개로 따라가는 조사(T1566.001, T1204.002, T1059.001, T1027.010, T1218.011, T1071.001, T1105, T1036.005, T1041/T1567), Lucene(정규식, 퍼지, 범위, `_exists_`)과 ES\|QL(FROM/WHERE/EVAL/STATS/SORT/LIMIT, TO_LOWER) 비교와 언제 무엇을 쓸지, Kibana KQL 대 Microsoft Kusto, 2026년 관점(데이터 뷰, Elastic Agent와 데이터 스트림, ES\|QL 정식 출시와 LOOKUP JOIN, Kibana 9, AI 도우미, ECS의 OpenTelemetry 통합), 확인 문제 |
| 3 | [SOAR와 SOC 도구 지도 — 자동화 대 오케스트레이션, SOAR 플랫폼과 그것이 더해 주는 가치, SIEM·TIP·IMS·SOAR가 맞물리는 방식, 그리고 지식 저장소](soar-tool-map.md) | 자동화(일 하나) 대 오케스트레이션(조건으로 엮은 일들) — 동작 다섯 개와 2단계 승인 관문이 있는 C2 분류 업무 흐름 한 줄씩 읽기, 가상 전후 비교표로 보는 여섯 가지 이점, 2026년 상태를 붙인 SOAR 지형(Splunk SOAR, Cortex XSOAR에서 AgentiX로, Google SecOps 안의 Siemplify, Swimlane, FortiSOAR, D3, InsightConnect)과 무료 업무 흐름 도구(Node-RED 흐름 풀이, StackStorm, n8n, Huginn, Airflow), TheHive용 Cortex, 입력·동작·출력·안전장치로 나눈 일곱 가지 가치(스팸 물결 범위 T1566, 도메인 차단 T1189/T1190, C2 보강 T1071.001, 격리, 세션 폐기까지 포함한 비밀번호 재설정 T1078/T1539, 패시브 DNS·WHOIS·GeoIP, 재설치 요청), SOAR 실행 로그와 사건 메모로 보는 C2 경보 하나의 처음부터 끝까지 보강, SIEM–TIP–IMS–SOAR 도구 지도와 지표 하나가 고리를 도는 모습, 지식 저장소와 git — 일곱 가지 열쇠, 위키 구성, 저장소 구성, 커밋 이력 한 줄씩, 섹션 정리표, 2026년 관점(SOAR의 SIEM/XDR 흡수, 에이전트형 AI SOC 플랫폼, 노코드 도구, TheHive 라이선스, Docs-as-Code), 확인 문제 |

!!! success "섹션 완료"
    SIEM·활용 사례·SOAR 섹션을 마쳤습니다. 기초 파트의 다음은 [**적을 알기**](../know-your-enemy/index.md)입니다. 누가 왜 조직을 공격하는지(국가 지원 그룹, 조직범죄와 랜섬웨어, 핵티비스트, 청부 해커와 내부자), 기회주의적 공격 대 표적 공격, 업체들이 위협 그룹에 이름을 붙이는 방식, 그리고 사례 연구까지 — 네트워크 파트 앞의 마지막 기초 섹션입니다.

## 꼭 기억할 것 { #must-know }

1. SIEM은 로그를 받고, 파싱하고, 거르고, 보강하고, 색인한 다음 검색·시각화·경보·보고를 제공한다. 대부분의 고장은 가운데 단계에 숨어 있다.
2. 오래 만족할지를 정하는 기능: 빠른 검색, 좋은 쿼리 언어, 어떤 형식이든 쉬운 파싱, 유연한 경보.
3. 우리 데이터로 시범 사용해서 고르고, 가격은 내년 물량으로 계산하라.
4. 활용 사례는 문서화된, 행동으로 이어지는 결과물이다 — 규칙에 이유, 데이터 소스, 대응, 오탐 처리, 요구 사항을 더한 것. 규칙만으로는 활용 사례가 아니다.
5. 다섯 단계: 조건 정의, 데이터 소스 찾기, 진짜 양성 시험, 과거 데이터로 오탐 시험, 문서화.
6. 주기적으로 다시 시험하라. 조용한 규칙은 고장 난 규칙일 수 있다. 중요한 활용 사례에는 데이터 소스 상태 점검을 짝지어라.
7. 모든 활용 사례를 같은 필드로 한 데이터베이스에 두고 ATT&CK에 매핑하라. 그래야 "무엇을 덮고 있나?"에 답할 수 있다.
8. KQL에서는 데이터 뷰와 시간을 먼저 고르고, 필드 이름을 쓰고, `and`/`or`를 섞을 땐 괄호를 치고, 0건을 믿기 전에 필드 유형과 대소문자를 확인하라. 세기·묶기·조인은 ES|QL, 정규식은 Lucene.
9. 자동화는 일 하나, 오케스트레이션은 로직으로 엮은 일들. 읽기 전용 보강부터 자동화하고, 쓰기 동작(차단, 격리, 재설정)에는 검증과 승인 관문을 둬라.
10. SIEM, TIP, IMS, SOAR는 하나의 시스템이다. TIP은 무엇을 찾을지 말하고, SIEM은 무엇이 보였는지 알리고, 경보는 사건이 되고, 사건은 TIP을 먹이고, SOAR가 모두를 잇는다. 나머지는 사람들이 실제로 쓰는 지식 저장소에, 코드는 git에.

## 관련 레퍼런스 { #related }

- [Blue Team Essentials](../index.md) — 과정 전체
- [위협 인텔리전스 플랫폼](../cti-platforms/index.md) — 앞 섹션: CTI, TIP, MISP
- [로그 파이프라인·SIEM](../log-pipeline/index.md) — 호스트 파트에서 더 깊이 다루는 수집, 형식, 보강, 저장
- [탐지 규칙 설계와 Sigma](../detection-rules/index.md) — 운영 개선 파트의 규칙 로직과 Sigma
- [자동화와 SOAR](../automation/index.md) — 운영 개선 파트에서 더 깊이 다루는 자동화
- [업무 효율화](../micro-automation/index.md) — 분석가 일상 업무를 위한 작은 자동화
