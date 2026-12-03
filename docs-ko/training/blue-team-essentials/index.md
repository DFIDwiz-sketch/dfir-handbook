---
title: Blue Team Essentials
tags:
  - training
  - blue-team
---

# Blue Team Essentials { #blue-team-essentials }

!!! abstract "이 섹션의 성격"
    보안 운영 팀이 어떻게 일하는지(임무, 조직, 데이터 소스, 경보, 사고 관리, 위협 인텔리전스, SIEM과 SOAR, 그리고 맞서는 공격자)와 SOC 분석가가 매일 보는 데이터(DNS, HTTP, 이메일, 엔드포인트 로그 등)를 **"왜 필요한가 → 무엇인가 → 실제로 어떻게 생겼나 → SOC에서 언제 쓰나"** 순서로 정리합니다. 최근 바뀐 도구·기법·위협 환경은 **[변경됨]**, 흔히 틀리게 알려졌거나 옛 방식대로 하면 위험한 부분은 **[주의]**/**[정정]**, 실무에 꼭 필요한 내용은 <strong>[보충]</strong>으로 표시합니다.

## 주제 { #topics }

<div class="grid cards" markdown>

-   :material-shield-home:{ .lg .middle } **SOC 기초와 임무**

    ---

    SOC는 무엇을 위해 있나: 업계 현황과 SOC 일이 힘든 이유, 조직이 공격받는 이유, 체류 시간과 얼마나 빨라야 충분한지, 보안 운영과 현대적 방어 사고방식, 한 문장 임무 — 그리고 SOC 임무와 위험 성향, SOC 조직 방식, SOC가 굴러가는 데 필요한 문서와 지표.

    [:octicons-arrow-right-24: SOC 기초와 임무](soc-foundations/index.md)

-   :material-lan-check:{ .lg .middle } **방어 가능한 네트워크와 데이터 소스**

    ---

    SOC의 이벤트는 어디서 오나: 네트워크를 방어 가능하게 만드는 것, 모니터링의 두 면 — 네트워크 보안 모니터링과 엔드포인트·애플리케이션 모니터링 — 과 클라우드, 이어서 한쪽만으로 충분한지, 흔한 모니터링 데이터 소스, 모든 것을 SIEM에 모으기.

    [:octicons-arrow-right-24: 방어 가능한 네트워크와 데이터 소스](defensible-network/index.md)

-   :material-bell-ring:{ .lg .middle } **이벤트·경보·사고**

    ---

    SOC가 데이터로 하는 일: 이벤트·경보·사고의 정의, 얼마나 모을지, 이벤트가 SIEM에서 경보가 되는 과정과 보안 도구의 경보 로그가 도착하는 방식, 성공적인 분류의 모습과 어디서 분류할지 — 이어서 두 종류의 경보인 시그니처와 이상 징후, 그리고 그에 맞춘 업무 흐름.

    [:octicons-arrow-right-24: 이벤트·경보·사고](events-alerts/index.md)

-   :material-clipboard-list:{ .lg .middle } **사고 관리 시스템과 플레이북**

    ---

    사건이 사는 곳과 처리되는 방식: SOC가 데이터를 정리하는 방법, 사고 관리 시스템 고르고 쓰기, 제대로 작동하는 플레이북, 사고 분류 체계(VERIS와 미국 연방 체계)와 무엇을 측정할지, 그리고 실제 예로 보는 TheHive.

    [:octicons-arrow-right-24: 사고 관리 시스템과 플레이북](incident-management/index.md)

-   :material-database-eye:{ .lg .middle } **위협 인텔리전스 플랫폼**

    ---

    사이버 위협 인텔리전스가 정말 무엇인지: 인텔리전스, 위협, CTI의 정의, 의도·능력·기회, 지표에 맥락이 필요한 이유 — 이어서 위협 인텔리전스 플랫폼과 그 기능·업무 흐름, 무력화한 지표, 피드, 그리고 실제 예로 보는 MISP.

    [:octicons-arrow-right-24: 위협 인텔리전스 플랫폼](cti-platforms/index.md)

-   :material-magnify-expand:{ .lg .middle } **SIEM·활용 사례·SOAR**

    ---

    SOC의 중앙 로그 저장소와 전동 공구: 시스템으로 본 SIEM의 일, 중요한 기능과 고르는 법, 활용 사례 쓰기·시험하기·관리하기 — 이어서 Kibana와 KQL로 검색하기, SOAR를 통한 자동화와 오케스트레이션.

    [:octicons-arrow-right-24: SIEM·활용 사례·SOAR](siem-tools/index.md)

-   :material-account-alert:{ .lg .middle } **적을 알기**

    ---

    누가 왜 조직을 공격하나: 국가 지원 그룹, 랜섬웨어 조직, 핵티비스트, 청부 해커와 내부자, 기회주의적 공격 대 표적 공격과 그 차이가 우선순위를 정하는 이유, 업체들이 위협 그룹에 이름을 붙이는 방식과 별칭 관리 — 이어서 ATT&CK에 매핑한 사례 연구.

    [:octicons-arrow-right-24: 적을 알기](know-your-enemy/index.md)

-   :material-dns:{ .lg .middle } **DNS**

    ---

    DNS 구조와 레코드, 기록 수집과 안전한 조사, 도메인 신호, 비인가 DNS·터널링·블록체인 DNS·IDN, 암호화 DNS, 그리고 수상한 DNS 기록 판별표.

    [:octicons-arrow-right-24: DNS](dns/index.md)

-   :material-web:{ .lg .middle } **HTTP**

    ---

    웹 서버와 웹셸, URL 해부와 피싱 속임수, GET·POST와 로그, 그 밖의 메서드(CONNECT·HEAD·OPTIONS·PUT·DELETE·TRACE), 요청 헤더 읽기, 실제 악성 요청 판정 연습(익스플로잇 킷, URL 속 URL), 응답 헤더와 응답 코드, 새 HTTP 표준(HTTP/2·HTTP/3·QUIC·웹소켓), 확인 문제와 해설.

    [:octicons-arrow-right-24: HTTP](http/index.md)

-   :material-shield-search:{ .lg .middle } **HTTP(S) 분석과 공격**

    ---

    HTTP가 쓰이는 공격 단계, 자동·수동 분석 고르기, URL 평판 조회와 OPSEC, 그리고 이어서 피싱·샌드박스·헤더와 내용 분석·파일 추출·HTTPS 분석.

    [:octicons-arrow-right-24: HTTP(S) 분석과 공격](http-analysis/index.md)

-   :material-email-search:{ .lg .middle } **SMTP·이메일**

    ---

    메일이 거쳐 가는 서버들(MUA·MTA·MDA)과 포트, SMTP 대화와 봉투·헤더 주소, 헤더 읽기, SPF 결과, DKIM 서명, DMARC 일치·정책·보고서, 분석 체크리스트.

    [:octicons-arrow-right-24: SMTP·이메일](email/index.md)

-   :material-lan:{ .lg .middle } **기타 네트워크 프로토콜**

    ---

    IP를 장비로 바꾸고 몰래 꽂은 장비를 찾는 DHCP, 그리고 옆으로 이동·유출에 쓰이는 SMB, SSH, RDP/VNC, PowerShell 원격, FTP, ICMP, 원격 접속 도구, 그리고 "안전한" 프로토콜이 없는 이유와 네트워크 파트 정리.

    [:octicons-arrow-right-24: 기타 네트워크 프로토콜](other-protocols/index.md)

-   :material-laptop-account:{ .lg .middle } **엔드포인트 공격**

    ---

    전달 이후 호스트 위에서 벌어지는 일: 엔드포인트가 네트워크보다 많이 보는 이유, 최초 침투(서비스 측 vs 클라이언트 측)와 각각이 남기는 증거, 그리고 실행·지속성·정보 탐색·권한 상승·자격 증명 덤프·옆으로 이동·수집·유출.

    [:octicons-arrow-right-24: 엔드포인트 공격](endpoint-attacks/index.md)

-   :material-shield-lock:{ .lg .middle } **엔드포인트 방어**

    ---

    호스트의 심층 방어를 단계별로: 소프트웨어 인벤토리와 네트워크 스캔, 지속적인 취약점 스캔과 패치, 익스플로잇 보호와 ASR 규칙, Credential Guard, 호스트 방화벽과 백신, 애플리케이션 제어, FIM과 지속성 찾기, PAW, 권한과 특권, EDR, DLP, UEBA, 감사 정책.

    [:octicons-arrow-right-24: 엔드포인트 방어](endpoint-defense/index.md)

-   :material-microsoft-windows:{ .lg .middle } **Windows 로그**

    ---

    Windows가 이벤트를 만드는 방식: 공급자, Event Log 서비스, 채널과 `.evtx` 파일, 감사 정책, Sysmon과 사용자 채널, 이벤트 메타데이터(수준, 공급자, 이벤트 ID, 작업 범주, 키워드), 한 이벤트의 일반·쉬운 보기·XML 보기, System과 EventData/UserData 칸별 해석, 템플릿과 설명 문구, SOC가 모아야 할 채널.

    [:octicons-arrow-right-24: Windows 로그](windows-logging/index.md)

-   :material-linux:{ .lg .middle } **Linux 로그**

    ---

    Linux와 장비가 로그를 남기는 방식: "syslog"의 세 가지 뜻(형식, 데몬, 네트워크 프로토콜), RFC 3164와 RFC 5424 헤더, 자유 문장 파싱, UDP/TCP/TLS 전송, rsyslog·syslog-ng 설정, facility·severity와 PRI 값, 그리고 `/var/log` 아래 로그 파일, systemd 저널, 명령줄 로깅.

    [:octicons-arrow-right-24: Linux 로그](linux-logging/index.md)

-   :material-text-box-search:{ .lg .middle } **꼭 알아야 할 이벤트**

    ---

    분석가가 칸 단위로 읽을 줄 알아야 하는 이벤트: 4624/4625 로그온과 로그온 유형, Status/SubStatus 실패 코드, 4648 명시적 자격 증명, Linux SSH·데스크톱 로그인과 여러 모양의 실패, 이어서 프로세스 생성, 방화벽과 개체 접근, 서비스, 예약 작업, USB, 계정 변경, Defender, PowerShell, Kerberos.

    [:octicons-arrow-right-24: 꼭 알아야 할 이벤트](important-events/index.md)

-   :material-pipe:{ .lg .middle } **로그 파이프라인·SIEM**

    ---

    이벤트가 호스트에서 검색창까지 어떻게 오고 오는 길에 무엇이 바뀌는지: 파이프라인 블록과 지연, 에이전트 vs 에이전트리스 수집, Windows 이벤트 전달, 업체·서드파티 에이전트, rsyslog 전달, 로그 형식과 구조, 보강과 상관 분석, 정규화와 공통 정보 모델, 분류, 저장 계층과 로그 수명 주기.

    [:octicons-arrow-right-24: 로그 파이프라인·SIEM](log-pipeline/index.md)

-   :material-file-search:{ .lg .middle } **파일 분석**

    ---

    이름을 믿지 않고 수상한 파일의 정체 알아내기: 바이트와 헥스 덤프, `file` 명령, 매직 바이트, 중첩 파일과 카빙, 폴리글랏, 유니코드와 인코딩, 그리고 `strings`, 안전하게 다루기, 위험한 파일 종류(실행 파일, 스크립트, Office, RTF, PDF), 해시와 코드 서명, 빠른 분류, 눈으로 살펴보기, 악성 스크립트, 그림 속에 숨긴 데이터.

    [:octicons-arrow-right-24: 파일 분석](file-analysis/index.md)

-   :material-alert-decagram:{ .lg .middle } **경보 분류와 우선순위**

    ---

    분석 파트의 시작: 실무에서 "위험하다"의 뜻, 킬 체인과 공격 수명 주기로 보는 거의 끝나 가는 공격과 목표까지의 거리, 유출·파괴·민감한 대상·표적 공격자 알아보기, 실제 경보 대기열의 우선순위 매기기.

    [:octicons-arrow-right-24: 경보 분류와 우선순위](alert-triage/index.md)

-   :material-brain:{ .lg .middle } **분석가의 지각과 기억**

    ---

    경보 검증이 보기보다 어려운 이유: Heuer의 분석 심리학, 필터로서의 지각, 잘 안 바뀌는 마음가짐, 기대한 것만 보는 눈, SOC의 압박이 부르는 섣부른 종결, 기억과 경험의 한계.

    [:octicons-arrow-right-24: 분석가의 지각과 기억](analyst-cognition/index.md)

-   :material-sitemap:{ .lg .middle } **보안 사고 모델**

    ---

    분석가의 모델 연장통: 캡슐화와 OODA 루프, 사이버 킬 체인과 캠페인, 심층 방어, NIST CSF와 사고 대응 주기, 위협 인텔리전스 수준·주기·F3EAD, 다이아몬드 모델, 공격 트리, 위협 모델링, 고통의 피라미드, MITRE ATT&CK.

    [:octicons-arrow-right-24: 보안 사고 모델](mental-models/index.md)

-   :material-head-cog:{ .lg .middle } **구조화된 분석 기법**

    ---

    분석을 믿을 만하게 만드는 방법: 시스템 1과 시스템 2 사고, "데이터가 더 필요한가?"와 진단력 있는 증거, 구조화된 분석 기법의 네 갈래, 가설 세우기와 확증 편향, 경쟁 가설 분석, 링크 분석과 이벤트 매트릭스.

    [:octicons-arrow-right-24: 구조화된 분석 기법](structured-analysis/index.md)

-   :material-magnify-scan:{ .lg .middle } **조사 질문과 분석**

    ---

    맞는 질문에서 조사 시작하기: 네 가지 질문, 네트워크·호스트·대안 데이터 출처 고르기, OSINT, 데이터 꺼내기, 그리고 네트워크 이벤트를 계층별로 분석하기, 이메일 링크와 피싱 평가하기, 표적 공격과 비즈니스 이메일 침해 알아보기.

    [:octicons-arrow-right-24: 조사 질문과 분석](investigation/index.md)

-   :material-incognito:{ .lg .middle } **분석 OPSEC**

    ---

    공격자에게 눈치채이지 않고 조사하기: 분석가 OPSEC이 무엇이고 왜 표적 공격에서 가장 필요한지, 신호등 프로토콜과 허용 행동 프로토콜, 수동 출처, 검색 대 스캔, 공개 IOC 제출, 추적되지 않는 연결, Tor, 섣부른 차단.

    [:octicons-arrow-right-24: 분석 OPSEC](analysis-opsec/index.md)

-   :material-shield-alert:{ .lg .middle } **침해 발견 후 대응**

    ---

    침해가 확인된 뒤 할 일: 체류 시간, 침해 유형, 단기·장기 백도어, 공격자 동기, 비즈니스 위험, 공격자에 대해 아는 것, 그리고 대응 방식 고르기, 기회주의형·표적형 대응, 흔한 실수, 대역 외 통신.

    [:octicons-arrow-right-24: 침해 발견 후 대응](intrusion-response/index.md)

-   :material-clipboard-check:{ .lg .middle } **품질 관리와 사건 검토**

    ---

    잘 마무리하고 더 나아지기: 속도 대 품질, 좋은 사건 기록, 분석의 완전성, 종결 사건 분류와 정직한 귀속, 그리고 도전 분석(사전 부검, 구조화된 자기 비판, What If?, 레드팀과 Team A/B)과 정기적인 동료 검토.

    [:octicons-arrow-right-24: 품질 관리와 사건 검토](quality-review/index.md)

-   :material-account-heart:{ .lg .middle } **SOC 생활 개선**

    ---

    운영 개선 파트의 시작: SOC에 대한 기대와 현실, 번아웃과 이직의 눈덩이 효과, 좋은 스트레스와 나쁜 스트레스, 그리고 스스로를 강화하는 고리로서의 SOC 인적 자본 모델(기술, 권한 위임, 창의성, 성장) — 그 고리를 옳은 방향으로 미는 법, 자동화의 전제 조건, 운영 효율, 진실을 말하는 지표 고르기.

    [:octicons-arrow-right-24: SOC 생활 개선](soc-life/index.md)

-   :material-bullseye-arrow:{ .lg .middle } **탐지 정확도와 로그 보강**

    ---

    탐지의 네 가지 결과, 민감도 대 특이도(일상 용어로, 그리고 숫자로), 규칙의 선 긋기, 차단이 왜 놓침을 받아들여야 하는지, 더 풍부한 로그 특징과 보강이 어떻게 규칙을 민감하면서도 특이하게 만드는지.

    [:octicons-arrow-right-24: 탐지 정확도와 로그 보강](detection-fidelity/index.md)

-   :material-function-variant:{ .lg .middle } **탐지 규칙 설계와 Sigma**

    ---

    필드를 탐지로 바꾸기: 목록 대조와 위협 인텔리전스 고리, 긍정·부정 특징, 메타데이터 기준값, 조각별로 읽고 시험하는 정규 표현식, 특징 순위, 쉬운 말로 푼 머신러닝, 규칙 논리 종류(목록, 기준값, 새 값 규칙, 순서 규칙), Sigma로 규칙 공유하기.

    [:octicons-arrow-right-24: 탐지 규칙 설계와 Sigma](detection-rules/index.md)

-   :material-tune-variant:{ .lg .middle } **경보 튜닝과 오탐 줄이기**

    ---

    눈을 가리지 않고 대기열을 감당할 만하게 유지하기: 맞는 경보 수, 양과 정확도 지도와 손잡이, 생성 속도 대 분류 속도, 경보 피로, 벤더 규칙 묶음을 기본값에서 줄이기 대 0에서 올리기, 나쁜 경보의 종류와 고치는 법, 파레토 튜닝과 자동화 빠른 차선.

    [:octicons-arrow-right-24: 경보 튜닝과 오탐 줄이기](alert-tuning/index.md)

-   :material-robot:{ .lg .middle } **자동화와 SOAR**

    ---

    돌아보기를 효율로 바꾸기: 자동화 대 오케스트레이션, 어떤 작업을 자동화할지 정하기, SOAR의 실체와 플랫폼 고르기, 승인 관문이 있는 플레이북을 단계별로 따라가기, 활용 사례 범주(보강, 차단, 샘플 수집, 사건 관리), Kansa와 Node-RED부터 직접 만든 스크립트까지의 도구, 자동화의 역설.

    [:octicons-arrow-right-24: 자동화와 SOAR](automation/index.md)

-   :material-lightning-bolt:{ .lg .middle } **업무 효율화와 마이크로 자동화**

    ---

    SOAR가 손대지 않는 작은 일을 위한 마이크로 자동화: 반복 동작 세기, 양식 채우기 프로필, 이메일 템플릿과 텍스트 확장기, 스마트 키워드와 오른쪽 클릭 조회, 양식 내용 캐싱, 불편한 웹 페이지를 고치는 사용자 스크립트, AutoIt 데스크톱 자동화 — 그리고 모든 확장 프로그램이 던지는 신뢰 문제.

    [:octicons-arrow-right-24: 업무 효율화와 마이크로 자동화](micro-automation/index.md)

-   :material-lan-disconnect:{ .lg .middle } **침해 봉쇄**

    ---

    침해가 확인된 뒤 확산 막기: 호스트 기반 대 네트워크 기반 봉쇄와 겹쳐 쌓는 법, 차단 유형별 위험, 권한 위임의 덫과 조치할 수 있는 신뢰를 얻는 전략 — 그리고 스위치 포트와 VLAN부터 방화벽, DNS 응답 정책 영역, 이메일, 프록시, WAF, 호스트까지 모든 층의 봉쇄.

    [:octicons-arrow-right-24: 침해 봉쇄](containment/index.md)

-   :material-school:{ .lg .middle } **분석가 성장**

    ---

    경보 대기열 밖에서 성장하기: 자기 평가표로 보는 기술·소프트 스킬 영역, 콘퍼런스, CTF 대회, 팟캐스트, 분리된 회사 네트워크를 흉내 내는 처음 꾸리는 홈랩 — 그리고 소프트 스킬, 가면 증후군, 아이젠하워 매트릭스, 의도적 연습, 숙달에 실제로 걸리는 시간.

    [:octicons-arrow-right-24: 분석가 성장](analyst-growth/index.md)

</div>

!!! success "과정 완료"
    **네트워크, 호스트, 분석, 운영 개선 파트를 모두 마쳤습니다.** 네트워크 파트 완료(DNS, HTTP, HTTP(S) 분석, 이메일, 기타 프로토콜). 호스트 파트 완료(엔드포인트 공격, 엔드포인트 방어, Windows 로그, Linux 로그, 꼭 알아야 할 이벤트, 로그 파이프라인·SIEM, 파일 분석). 분석 파트 완료(경보 분류, 지각과 기억, 보안 사고 모델, 구조화된 분석 기법, 조사 질문, 분석 OPSEC, 침해 발견 후 대응, 품질 관리와 사건 검토). 운영 개선 파트 완료(SOC 생활 개선, 탐지 정확도와 로그 보강, 탐지 규칙 설계와 Sigma, 경보 튜닝, 자동화와 SOAR, 업무 효율화, 침해 봉쇄, 분석가 성장).

    이제 네트워크 파트 **앞에** <strong>기초 파트</strong>를 추가하고 있습니다. SOC 임무와 조직, 방어 가능한 네트워크와 데이터 소스, 이벤트와 경보, 사고 관리, 위협 인텔리전스 플랫폼, SIEM과 SOAR, 적을 알기. 완료: **SOC 기초와 임무**(SOC 업무의 현재, SOC 임무와 위험 성향, SOC 구조, SOC를 굴리는 정보·문서·지표). 완료: **방어 가능한 네트워크와 데이터 소스**(방어 가능한 네트워크와 모니터링의 두 면, 네트워크 대 엔드포인트 데이터와 SIEM으로 모으기). 완료: **이벤트·경보·사고**(이벤트·경보·사고의 정의, 얼마나 모을지, 이벤트와 경보의 로그 흐름, 분류와 어디서 분류할지, 시그니처·이상 징후 경보와 그에 맞춘 업무 흐름). 완료: **사고 관리 시스템과 플레이북**(사고 관리 시스템과 플레이북, 사고 분류, 실제 예로 보는 TheHive). 완료: **위협 인텔리전스 플랫폼**(사이버 위협 인텔리전스란 무엇인가, TIP 기능·요구 사항·무력화한 지표·업무 흐름·제품과 피드, 실제 예로 보는 MISP). 완료: **SIEM·활용 사례·SOAR**(SIEM과 활용 사례, Kibana와 KQL로 검색하기, SOAR·자동화와 SOC 도구가 맞물리는 방식). 진행 중: **적을 알기**(완료: 누가 어떻게 우리를 공격하나 — 공격자 유형, 기회주의적 대 표적 공격, 위협 그룹 이름 붙이기, 사례 연구 — Mirai, Colonial Pipeline 랜섬웨어 공격, 유출된 Conti 플레이북).

!!! note "이 섹션에 대하여"
    개인 학습 노트이며 어떤 기관의 공식 지침도 아닙니다.
