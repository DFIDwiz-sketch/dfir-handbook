---
title: "Module 4: 자율형 내부 확산(Lateral Movement)과 고속 데이터 유출 탐지"
tags:
  - training
  - blue-team
  - soc
  - ai
  - active-directory
  - zeek
  - exfiltration
---

# Module 4. 자율형 내부 확산(Lateral Movement)과 고속 데이터 유출 탐지 { #lateral-exfil }

**강의 시간:** 90분 (이론 55분 + 실습 35분)

| 항목 | 내용 |
|---|---|
| 대상 | 보안 입문자 ~ 주니어 SOC 분석가 |
| 관련 MITRE ATT&CK 전술 | `TA0006 (Credential Access)`, `TA0007 (Discovery)`, `TA0008 (Lateral Movement)`, `TA0011 (Command and Control)`, `TA0010 (Exfiltration)` |
| 관련 기술 | `T1558.003 (Kerberoasting)`, `T1550.002 (Pass the Hash)`, `T1550.003 (Pass the Ticket)`, `T1021.002 (SMB/Windows Admin Shares)`, `T1021.006 (WinRM)`, `T1071.001 (Web Protocols)`, `T1567.002 (Exfiltration to Cloud Storage)`, `T1048 (Exfiltration Over Alternative Protocol)` |
| 핵심 텔레메트리 | Windows 보안 4769·4624·4648·7045, Zeek `conn.log`·`ssl.log`·`dns.log`, DB 감사 로그 |
| 과정 개요 | [AI 가속 공격 대응 SOC 과정](index.md) · 이전 모듈: [Module 3](module-3.md) |

## 0. 시작하기 전에 { #before-you-start }

### 0.1. 이 강의를 마치면 할 수 있는 것 { #learning-goals }

1. 공격자가 직원 PC 한 대에서 **고객 DB까지 가는 경로**와, AI가 그 경로를 어떻게 빨리 찾는지 설명할 수 있다.
2. **Kerberoasting, Pass-the-Hash**의 원리와 Windows 로그(4769·4624)에 남는 흔적을 설명할 수 있다.
3. **C2 비커닝**을 변동계수(CV)로 찾고, 업무 시간에만 통신하는 AI 적응형 비커닝을 놓치지 않는 방법을 안다.
4. <strong>PCR(보낸 양과 받은 양의 비율)</strong>로 암호화된 트래픽에서도 대량 유출을 찾을 수 있다.
5. 유출이 의심될 때 **무엇부터 막고, 무엇을 확인해 신고 판단에 쓰는지** 알고 초동 대응할 수 있다.

### 0.2. 먼저 알아야 할 용어 { #terms }

| 용어 | 쉬운 설명 | 비유 |
|---|---|---|
| **Active Directory (AD)** | 회사의 계정·PC·권한을 한곳에서 관리하는 Windows 시스템 | 건물 전체 출입 관리 명부 |
| **도메인 컨트롤러 (DC)** | AD를 실제로 운영하며 로그인을 확인하는 서버 | 출입 관리실 |
| **Kerberos** | AD에서 쓰는 로그인 방식. 비밀번호 대신 '티켓'을 주고받음 | 놀이공원 입장권 |
| **TGT / TGS** | 로그인할 때 받는 기본 티켓 / 특정 서비스용 이용권 | 자유이용권 / 놀이기구별 탑승권 |
| **SPN과 서비스 계정** | DB·백업 같은 서비스를 실행하는 전용 계정과 그 서비스의 고유 이름표 | 놀이기구를 운영하는 직원의 명찰 |
| **NTLM 해시** | Windows가 비밀번호를 변환해 저장한 값. 이것만으로도 로그인할 수 있는 경우가 있음 | 카드키 안의 자기 띠 |
| **lsass.exe** | 로그인한 사용자의 자격증명을 메모리에 들고 있는 Windows 프로세스 | 열쇠 보관함 |
| **횡이동 (Lateral Movement)** | 처음 뚫은 PC에서 다른 PC·서버로 옮겨 가는 것 | 로비에서 다른 층으로 이동 |
| **C2 / 비커닝** | 공격자의 원격 조종 서버 / 감염 PC가 "명령 있나요?" 하고 주기적으로 보내는 신호 | 무전기 정기 교신 |
| **지터 (Jitter)** | 비커닝 간격에 일부러 섞는 무작위 변동 | 교신 시각을 조금씩 흔들기 |
| **Zeek `conn.log`** | 네트워크 연결 하나하나의 요약 기록(누가, 어디로, 얼마나 주고받았나) | 통화 내역서 |
| **`orig_bytes` / `resp_bytes`** | 연결을 시작한 쪽이 보낸 바이트 / 상대가 돌려준 바이트 | 내가 한 말의 양 / 상대가 한 말의 양 |
| **스테이징 (Staging)** | 빼낼 데이터를 한곳에 모아 압축·암호화해 두는 것 | 트럭에 싣기 전에 상자에 담기 |
| **이그레스 (Egress)** | 회사 안에서 밖으로 나가는 트래픽 | 건물 출구 |

---

## 1. 강의 개요: 내부망 침투 이후 "왕관의 보석"을 지키는 법 { #overview }

### 1.1. 비유: 로비 침입자 vs 자율형 내부 침투 에이전트 { #analogy }

Module 1~3이 공격자가 건물 외벽(경계 장비)이나 현관(피싱·신원)을 뚫고 **1층 로비(일반 직원 PC)에 들어온 순간**까지를 다뤘다면, Module 4는 그다음입니다. **로비에 들어온 침입자가 지하 3층 금고(고객 DB, 핵심 영업비밀)를 찾아가 금괴를 싣고 나가는 과정**입니다.

| | 과거의 수동 해커 | AI 자율형 내부 확산 에이전트 |
|---|---|---|
| 길 찾기 | 사내 지도를 손으로 뒤지고 열쇠를 하나씩 맞춰 봄. 며칠~몇 주 | 장악 즉시 권한 관계를 **그래프로 계산**해 "누구 계정을 뺏으면 두 번 만에 DB 관리자 권한에 닿는지" 최단 경로를 찾음 |
| 반출 | 한꺼번에 큰 파일 전송 → 쉽게 들킴 | 경비 교대 시간(업무 시간 트래픽)에 맞춰 조금씩, 택배 상자(정상 클라우드 트래픽)에 숨겨 반출 |
| 방어자에게 주어진 시간 | 이상 징후를 눈치챌 시간이 충분 | 매우 짧음 |

### 1.2. 숫자로 보는 '돌파 시간(Breakout Time)' { #breakout-time }

**돌파 시간**은 공격자가 첫 PC를 장악한 뒤 **다른 시스템으로 옮겨 가기 시작할 때까지** 걸리는 시간입니다. 방어자에게는 "피해가 한 대에서 끝나느냐, 회사 전체로 번지느냐"를 가르는 골든타임입니다.

CrowdStrike의 2026 글로벌 위협 보고서에 따르면, 2025년 범죄 조직(eCrime)의 **평균 돌파 시간은 29분**으로 전년보다 65% 빨라졌고, **가장 빠른 사례는 27초**였습니다. 한 침해 사례에서는 **초기 침투 4분 만에** 데이터 유출이 시작되었습니다. 같은 보고서는 AI를 활용하는 공격 그룹의 활동이 1년 새 89% 늘었다고 밝혔습니다.

29분이면 사람이 경보를 보고, 티켓을 열고, 선임에게 묻는 사이에 끝날 수 있는 시간입니다. 그래서 이 모듈의 탐지는 <strong>"유출이 끝난 뒤 알아채기"가 아니라 "횡이동과 스테이징 단계에서 끊기"</strong>를 목표로 합니다.

### 1.3. 호주 대형 침해 사례와의 연결 { #australian-context }

2026년 12월 울워스(약 1,400만 건)와 호주 우체국(고객 약 500만 명, 전·현직 직원 약 33만 5천 명) 사고는 **공격자가 대규모 고객 데이터 저장소에 닿으면 피해 규모가 어디까지 커지는지**를 보여 줍니다([Module 1](module-1.md#australian-cases) 참고).

!!! warning "원문에서 고친 점"
    원문은 이 사고들의 핵심 교훈이 "초기 침투부터 DB 도달·대량 추출까지의 시간이 극단적으로 짧았다"는 것이라고 했습니다. 하지만 2026년 12월 기준으로 **두 회사 모두 공격자가 어떻게 들어왔고 내부에서 얼마나 빨리 움직였는지는 공개하지 않았습니다.** 호주 우체국은 고객 정보가 외부 공급업체를 통해 접근되었다고만 밝혔습니다. 그래서 돌파 시간 수치는 CrowdStrike의 업계 통계로 대신했고, 호주 사례는 "DB에 닿았을 때의 피해 규모"를 보여 주는 예로만 썼습니다.

---

## 2. AI 기반 내부 확산 및 은밀한 데이터 유출 메커니즘 { #attack-mechanics }

### 2.1. 자율형 내부 정찰과 최단 공격 경로 계산 { #attack-path }

침투 직후 공격 에이전트는 AD·Entra ID의 계정, 그룹, 권한, 로그인 세션 정보를 모아 <strong>"누가 무엇에 접근할 수 있는지"를 그래프(점과 선의 지도)</strong>로 만듭니다. 이 분야의 대표 도구인 **BloodHound**는 원래 방어자와 모의해킹 팀이 위험한 권한 경로를 찾으려고 쓰는 오픈소스 도구인데, 공격자도 똑같이 씁니다. 여기에 LLM 의사결정 에이전트를 붙이면 경로 계산과 다음 행동 선택까지 자동으로 이어집니다.

![공격 경로. Tier 2 직원 PC인 FIN-WS-042가 감염되면, ① Kerberoasting과 오프라인 크래킹으로 Tier 1의 svc_mssql_prod 비밀번호를 얻고, ② 그 서비스 계정으로 Tier 0의 고객 DB CUST-DB-01에 바로 접속한다. 점선은 Pass-the-Hash나 관리자 자격증명 재사용으로 도메인 컨트롤러로 가는 다른 길이다. AI 에이전트는 이런 경로를 몇 초 만에 계산하므로 ①·② 화살표 자체를 끊어야 한다.](figures/attack-path-tiers.svg)

!!! tip "방어자도 같은 지도를 그려야 합니다"
    공격자가 몇 초 만에 계산하는 경로를, 우리는 미리 계산해 **지워 둘** 수 있습니다. BloodHound 같은 도구로 "일반 사용자 → Tier 0"까지 이어지는 경로를 정기적으로 점검하고, 가장 짧은 경로부터 끊는 것이 효과적인 예방입니다.

#### 자격증명 탈취와 재사용 기법 { #credential-techniques }

**① Kerberoasting (`T1558.003`)**

| 단계 | 무슨 일이 일어나나 | 왜 가능한가 |
|---|---|---|
| 1 | 공격자가 일반 직원 계정으로 DC에 "DB 서비스 쓸 거니 이용권(TGS) 주세요"라고 요청 | AD 설계상 **로그인한 사용자라면 누구나** 서비스 티켓을 요청할 수 있음 |
| 2 | DC가 TGS를 발급. 이 티켓은 **그 서비스 계정의 비밀번호로 만든 키**로 암호화되어 있음 | 서비스가 티켓을 풀 수 있게 하려는 정상 설계 |
| 3 | 공격자는 여러 서비스의 티켓을 한꺼번에 받아 **회사 밖 GPU 서버**로 가져감 | 티켓은 그냥 데이터라 복사 가능 |
| 4 | 비밀번호 후보를 대입해 티켓이 풀리는지 시험(오프라인 크래킹) | 회사 네트워크에는 **로그인 실패 기록이 남지 않음** |
| 5 | 풀리면 서비스 계정 비밀번호 획득 → DB 접근 | 서비스 계정은 비밀번호가 약하고 잘 안 바뀌는 경우가 많음 |

특히 티켓이 오래된 <strong>RC4 방식(`0x17`)</strong>으로 암호화되면 AES보다 훨씬 빨리 풀 수 있어서, 공격 도구는 일부러 RC4 티켓을 요청합니다.

**② Pass-the-Hash / Pass-the-Ticket (`T1550.002` / `.003`)**

호텔 마스터키의 금속 모양(평문 비밀번호)을 몰라도, 카드키 안의 자기 띠 데이터(NTLM 해시나 Kerberos 티켓)만 복제하면 옆방 문이 열리는 것과 같습니다. 공격자는 감염된 PC의 `lsass.exe` 메모리에서 뽑아낸 해시·티켓만으로 다른 서버에 로그인합니다. 그래서 **관리자가 일반 PC에 로그인하는 습관** 하나가 회사 전체를 위험하게 만듭니다(3.1절 계층화 모델).

**③ 정상 원격 관리 기능 악용 (`T1021`)**

별도 해킹 도구 없이, 관리자가 매일 쓰는 Windows 원격 기능으로 옆 서버로 건너갑니다(Module 3의 LotL과 같은 원리).

| 기능 | 포트 | 정상 용도 | 남는 흔적 |
|---|---|---|---|
| **SMB** (파일 공유, 원격 서비스 생성) | 445 | 파일 공유, 원격 관리 | 대상의 4624 Logon Type 3, 원격 서비스 설치 7045 (PsExec류) |
| **WinRM** (원격 PowerShell) | 5985 / 5986 | 원격 관리 자동화 | 대상의 `wsmprovhost.exe` 프로세스, 4624 Type 3 |
| **RDP** (원격 데스크톱) | 3389 | 원격 접속 | 대상의 4624 Logon Type 10, RDP 연결 로그 |

### 2.2. 지능형 C2 비커닝의 진화 { #beaconing }

내부망에 들어온 악성 에이전트는 외부의 공격자 서버(C2)에서 다음 명령을 받기 위해 주기적으로 짧은 신호를 보냅니다. 이것이 <strong>비커닝(Beaconing)</strong>입니다.

![C2 비커닝의 세 가지 모양을 24시간 축에 그린 그림. 고정 간격은 60초마다 똑같이 통신해 간격이 자로 잰 듯하므로 바로 탐지된다. 지터는 60초 ± 20% 무작위로 불규칙해 보이지만 24시간 계속되어 변동계수로 탐지된다. AI 적응형은 업무 시간 09시부터 18시에만 통신하고 밤에는 동면해, 야간 공백 때문에 단순 변동계수는 놓치므로 공백을 빼고 계산해야 한다.](figures/beaconing-patterns.svg)

**AI 적응형 비커닝의 특징**

1. **업무 시간 동기화:** 사내 웹 트래픽이 많은 오전 9시~오후 6시에는 통신하고, 트래픽이 거의 없는 새벽에는 몇 시간씩 완전히 멈춰(Sleep) **야간 이상치 탐지**를 피합니다.
2. **정상 통신 위장 (Malleable C2):** 헤더, URI 경로, 데이터 구조를 Microsoft Teams, Slack, CDN 업데이트 트래픽처럼 꾸밉니다. 이렇게 겉모습을 설정 파일로 바꿀 수 있는 C2를 **Malleable C2**라고 합니다.

!!! example "실습에서 확인할 함정"
    AI 적응형 비커닝은 밤사이 15시간 가까이 조용하기 때문에, 간격 전체로 변동계수(CV)를 계산하면 값이 크게 튀어 **"불규칙하다 = 사람 같다"로 잘못 판단**됩니다. [Lab 4](#lab-4)에서 직접 계산해 보면 단순 CV는 6.698이었지만, **1시간 넘는 공백을 빼고 계산하면 0.147**로 기계적인 주기가 드러났습니다.

### 2.3. 고속·은밀 데이터 유출 기법 { #exfiltration }

수백 GB의 고객 DB를 한 번에 FTP로 보내면 방화벽 대역폭 경보에 바로 걸립니다. 그래서 공격자는 **모으고(스테이징), 줄이고(압축), 숨기고(암호화), 나눠서** 보냅니다.

![고객 DB가 밖으로 나가는 두 갈래 길. 핵심 고객 DB 서버에서 덤프한 데이터를 중간 스테이징·점프 호스트에 모아 압축하고 암호화한 뒤 반출한다. A는 S3, OneDrive, GitHub, Dropbox 같은 정상 클라우드 API를 악용해 HTTPS 443 업로드로 위장하는 길로, PCR이 +1에 가깝고 대용량 업로드가 회사 소유가 아닌 버킷이나 테넌트로 향하는 것으로 탐지한다. B는 DNS나 HTTPS 터널링으로 수천 개의 작은 조각을 쿼리와 헤더에 실어 천천히 보내는 길로, 비정상적으로 긴 서브도메인과 한 도메인으로의 대량 질의로 탐지한다.](figures/exfil-paths.svg)

| 기법 | 어떻게 하나 | 왜 어렵나 | ATT&CK |
|---|---|---|---|
| **스테이징·압축** | DB에서 `SELECT * INTO OUTFILE`, 백업 파일(`.bak`, `.sql.gz`)을 만들어 한 호스트에 모으고 압축·암호화 | 내부 이동이라 경계 장비에 안 보임 | T1074, T1560 |
| **클라우드 스토리지 경유** | AWS S3, Azure Blob, OneDrive, Google Drive, GitHub 공식 API로 **공격자 소유** 버킷·계정에 업로드 | 목적지 IP가 전부 "Amazon/Microsoft 정상 IP"로 보임 | T1567.002 |
| **분할 전송** | 수십 MB씩 쪼개 업무 시간 웹 트래픽 사이에 섞어 전송 | 한 번의 전송량은 평범해 보임 | T1030 |
| **DNS 터널링** | 데이터를 잘게 쪼개 `aGVsbG8.attacker-domain.example` 같은 서브도메인 질의에 실어 보냄 | DNS는 거의 모든 곳에서 허용됨 | T1048, T1071.004 |

### 2.4. MITRE ATT&CK 매핑 { #attack-mapping }

| 전술 | 기술 ID | 기술명 | 이 모듈에서의 행위 |
|---|---|---|---|
| **Discovery** | `T1087.002` / `T1069.002` / `T1482` | Domain Account / Domain Groups / Domain Trust Discovery | AD 계정·그룹·신뢰 관계를 모아 공격 그래프 작성 |
| **Credential Access** | `T1558.003` | Kerberoasting | 서비스 계정 TGS를 대량 요청해 오프라인 크래킹 |
| **Credential Access** | `T1003.001` | OS Credential Dumping: LSASS Memory | 감염 PC 메모리에서 해시·티켓 추출 |
| **Lateral Movement** | `T1021.002` / `.006` / `.001` | Remote Services: SMB / WinRM / RDP | 탈취한 계정으로 인접 서버에 원격 실행·접속 |
| **Lateral Movement** | `T1550.002` / `.003` | Pass the Hash / Pass the Ticket | 평문 비밀번호 없이 해시·티켓 재사용 |
| **Collection** | `T1074` / `T1560` | Data Staged / Archive Collected Data | 덤프를 한곳에 모아 압축·암호화 |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | HTTPS로 위장한 적응형 지터 비커닝 |
| **Exfiltration** | `T1567.002` | Exfiltration to Cloud Storage | S3·OneDrive 등 정상 클라우드 API로 대량 유출 |
| **Exfiltration** | `T1048` / `T1030` | Alternative Protocol / Data Transfer Size Limits | DNS 터널링, 쪼개서 보내기 |

---

## 3. 블루팀 예방 아키텍처 및 탐지 전략 { #defence }

### 3.1. 예방 아키텍처: 로비에 들어와도 금고 문은 안 열리게 { #prevention }

**① 마이크로 세그멘테이션 (Micro-segmentation)**

직원 PC 대역(User VLAN)에서 DB 서버 대역과 도메인 컨트롤러로 가는 관리 포트(SMB 445, RDP 3389, WinRM 5985/5986, SSH 22)와 <strong>DB 포트(MSSQL 1433, PostgreSQL 5432, MySQL 3306 등)</strong>를 방화벽과 호스트 방화벽에서 막습니다. 관리는 반드시 승인된 **점프 서버(Bastion)·PAM**을 거치게 합니다. 직원 PC끼리의 SMB·RDP도 대부분의 회사에서는 필요 없으니 막습니다.

**② 계층화 관리 모델 (Tiered Administration)**

| 계층 | 무엇이 있나 | 원칙 |
|---|---|---|
| **Tier 0** | 도메인 컨트롤러, Entra Connect, PKI, 핵심 고객 DB | Tier 0 관리자 계정은 Tier 0 시스템에만 로그인 |
| **Tier 1** | 웹·WAS·애플리케이션 서버 | Tier 1 관리자 계정은 Tier 1에만 |
| **Tier 2** | 직원 PC | 일반 PC 지원 계정은 Tier 2에만 |

**철칙:** 상위 계층의 관리자 계정은 **절대 하위 계층 PC에 로그인하지 않습니다.** 그래야 직원 PC가 감염되어도 그 메모리(`lsass.exe`)에 Tier 0 자격증명이 남지 않아, Pass-the-Hash로 금고까지 가는 길이 끊깁니다.

**③ 자격증명 보호**

| 통제 | 무엇을 막나 |
|---|---|
| **Windows LAPS** | PC마다 로컬 관리자 비밀번호를 다르게, 자동으로 바꿈 → 한 대의 해시로 다른 PC에 못 들어감 |
| **Credential Guard** | `lsass` 비밀을 가상화로 격리 → 메모리에서 해시·티켓 추출을 어렵게 함 |
| **Protected Users 그룹** | 관리자 계정이 NTLM·RC4를 쓰지 못하게 하고 자격증명 캐시를 줄임 |
| **NTLM 사용 축소** | Pass-the-Hash가 기대는 NTLM 인증 자체를 줄여 나감 |

**④ Kerberoasting 방어: 서비스 계정 강화와 RC4 퇴출**

- **gMSA(Group Managed Service Account)로 전환:** Windows가 사람이 외울 필요 없는 긴 무작위 비밀번호를 자동으로 만들고 주기적으로 바꿉니다. 오프라인 크래킹이 사실상 불가능해집니다.
- gMSA로 못 바꾸는 계정은 **25자 이상의 무작위 비밀번호**를 쓰고, 필요 없는 SPN은 지웁니다.
- **RC4 퇴출:** Microsoft는 Kerberos에서 RC4를 퇴출하고 있습니다. 2026년 1월 업데이트로 DC에 RC4 사용을 알려 주는 감사 이벤트(KDCSVC 201~209)가 추가되었고, **2026년 4월 업데이트부터는 암호화 방식을 따로 지정하지 않은 계정에 대해 DC가 AES만 쓰는 것이 기본값**이 되었습니다(2026년 7월 감사 모드 종료). 그래도 RC4를 명시적으로 허용해 둔 오래된 계정은 남아 있을 수 있으니 점검이 필요합니다.

!!! note "AES라도 비밀번호가 약하면 뚫립니다"
    RC4를 막으면 크래킹이 훨씬 느려지지만, AES로 암호화된 티켓도 **약한 비밀번호라면** 결국 풀립니다. RC4 퇴출과 gMSA·긴 비밀번호는 함께 가야 합니다.

**⑤ 클라우드 이그레스 통제와 DLP**

- **DB·백엔드 서버는 인터넷으로 직접 나가지 못하게** 기본 차단합니다. 꼭 필요한 업데이트·API는 목적지를 지정한 허용 목록으로만 엽니다.
- **회사 소유가 아닌 클라우드로의 업로드 차단:** 프록시·SWG·CASB에서 개인 Dropbox, 개인 Google Drive, 회사 소유가 아닌 S3 버킷으로의 업로드를 막습니다. Microsoft 365라면 <strong>테넌트 제한(Tenant Restrictions v2)</strong>으로 회사 테넌트가 아닌 OneDrive·SharePoint 로그인을 막을 수 있습니다.

!!! info "원문에서 고친 점: 테넌트 제한의 범위"
    원문은 테넌트 제한으로 S3·Dropbox·개인 Google Drive까지 막는다고 했지만, Microsoft의 Tenant Restrictions는 **Microsoft Entra·Microsoft 365 테넌트에만** 적용됩니다. AWS S3는 프록시 정책(버킷 이름·계정 기준)이나 VPC 엔드포인트 정책으로, 다른 클라우드 저장소는 SWG·CASB 정책으로 따로 막아야 합니다.

### 3.2. SOC 핵심 탐지: 네트워크·인증·DB 교차 헌팅 { #detection }

#### ① Zeek `conn.log`로 유출 찾기: PCR (Producer/Consumer Ratio) { #pcr }

HTTPS는 암호화되어 내용을 볼 수 없지만, <strong>얼마나 보내고 얼마나 받았는지(방향과 양)</strong>는 보입니다. 이걸 하나의 숫자로 만든 것이 PCR입니다.

```text
PCR = (orig_bytes - resp_bytes) / (orig_bytes + resp_bytes)
```

![PCR 눈금. PCR은 보낸 바이트에서 받은 바이트를 뺀 값을 둘의 합으로 나눈 것으로, −1은 받기만 함, 0은 균형, +1은 보내기만 함이다. Lab 4에서 계산한 값으로 웹 서핑과 다운로드는 −0.9953, 업데이트 확인은 −0.52, C2 비커닝은 +0.40, 650MB 유출은 +0.9999이며, 화상 통화는 개념 예시로 0 근처다.](figures/pcr-scale.svg)

| PCR 값 | 의미 | 예 |
|---|---|---|
| **−1에 가까움** | 받기만 함 (다운로드형) | 웹 서핑, 동영상, 파일 다운로드 |
| **0 근처** | 주고받는 양이 비슷 | 화상 통화, 채팅 |
| **+1에 가까움** | 보내기만 함 (업로드형) | **대량 데이터 유출**, 백업 전송, 대용량 파일 업로드 |

!!! warning "PCR을 쓸 때 주의할 점"
    - **정상 업로드도 +1입니다.** 백업, 개발자의 `git push`, 영상 업로드도 PCR이 높습니다. 그래서 PCR은 <strong>"얼마나 많이 + 어디서 + 어디로"</strong>와 함께 봐야 합니다(4.6절 튜닝).
    - **`conn.log`는 연결이 끝날 때 기록됩니다.** 몇 시간째 이어지는 업로드는 끝나기 전까지 안 보일 수 있으므로, 긴 연결을 중간에 기록해 주는 설정·패키지를 함께 검토하세요.
    - **비커닝도 PCR이 양수입니다.** Lab 4에서 비커닝은 +0.40이었습니다. 작은 요청을 보내고 더 작은 응답을 받기 때문입니다. PCR만 보고 "유출"이라 단정하지 말고 총량을 함께 보세요.
    - **쪼개 보내면 연결 하나하나는 평범해 보입니다.** 20MB씩 50번 보내면 어느 연결도 눈에 띄지 않으므로, 일정 시간 창 안의 **합계**로 PCR과 총량을 계산해야 합니다(4.2절 SPL ①).

#### ② C2 비커닝 통계 헌팅 { #beacon-stats }

지터가 섞여 있어도, 수십~수백 번 쌓인 연결 기록을 **통계로 묶으면** 정체가 드러납니다.

| 지표 | 계산 방법 | 비커닝이면 |
|---|---|---|
| **연결 빈도** | 같은 출발지(`id.orig_h`) → 같은 목적지(`id.resp_h`) 연결 수 | 하루 수십~수천 회 |
| **간격의 변동계수 (CV)** | 연결 간격의 `표준편차 ÷ 평균` | 낮음 (예: 0.25 미만). 사람의 웹 서핑은 보통 1 근처 이상 |
| **페이로드 크기 일관성** | `orig_bytes`의 평균·표준편차 | 매번 거의 같은 작은 크기 |
| **시간 분포** | 시간대별 연결 수 | 고정·지터형: 24시간 일정 / 적응형: 업무 시간에만, 매일 같은 모양 |

!!! tip "AI 적응형 비커닝 잡기"
    1. 간격을 계산할 때 **1시간 이상 공백은 빼고**(세션 단위로 나눠) CV를 구합니다. Lab 4와 아래 SPL ②가 이 방식입니다.
    2. **매일 같은 시각에 시작하고 같은 시각에 멈추는** 패턴 자체를 봅니다. 사람은 매일 정확히 9시에 시작해 6시에 멈추지 않습니다.
    3. 오픈소스 도구 **RITA**(Active Countermeasures)는 Zeek 로그로 비커닝 점수를 자동 계산해 주므로, 직접 쿼리를 만들기 전에 써 볼 만합니다.

#### ③ 인증 로그: 자격증명 탈취와 횡이동 { #auth-logs }

| 이벤트 | 어디서 | 의심 패턴 |
|---|---|---|
| **4769** (Kerberos 서비스 티켓 요청) | 도메인 컨트롤러 | 한 계정·IP가 짧은 시간(예: 5분)에 **여러 서비스 계정**의 티켓을 요청, 특히 `TicketEncryptionType` = **`0x17`(RC4)** |
| **4624** (로그인 성공) | 대상 서버·PC | 직원 PC 대역에서 다른 직원 PC·서버로 <strong>Logon Type 3(네트워크)·10(원격 데스크톱)</strong>이 여러 대에 걸쳐 발생. Pass-the-Hash는 흔히 `AuthenticationPackageName` = `NTLM`인 Type 3로 나타남 |
| **4648** (명시적 자격증명으로 로그인) | 출발 PC | 다른 계정 이름으로 원격 서버에 접속 시도 |
| **7045** (새 서비스 설치, 시스템 로그) | 대상 서버 | PsExec류 원격 실행 도구가 만드는 임시 서비스 |
| **Sysmon 3** | 출발 PC | 직원 PC가 445·5985·3389로 여러 내부 호스트에 연결 |
| **KDCSVC 201~209** (시스템 로그) | 도메인 컨트롤러 | RC4 의존 계정·장치 (2026년 1월 이후 업데이트) — 공격 탐지보다 **RC4 퇴출 점검**용 |

!!! info "2026년 4월 이후 RC4 티켓의 의미"
    DC가 AES를 기본으로 쓰게 된 뒤로는 정상 환경에서 `0x17` 티켓이 크게 줄어듭니다. 그만큼 **남아 있는 `0x17` 요청은 더 강한 신호**가 됩니다. 반대로 공격자가 AES 티켓으로 Kerberoasting을 하면 암호화 방식으로는 안 보이므로, <strong>"한 계정이 짧은 시간에 서로 다른 서비스 티켓을 몇 개나 요청했나"</strong>라는 수량 기준을 함께 써야 합니다.

#### ④ DB 감사 로그 { #db-audit }

웹 애플리케이션 서비스 계정은 평소 `WHERE customer_id = ?`처럼 **한 번에 한 건씩** 조회합니다. 다음은 이 패턴에서 벗어난 신호입니다.

- 조건 없는 대량 조회: `SELECT * FROM customers`, 반환 행 수(`RowsReturned`)가 평소의 수천~수만 배
- 덤프·백업 명령: `pg_dump`, `mysqldump`, `BACKUP DATABASE`, `bcp`
- **평소와 다른 출발지:** 애플리케이션 서버가 아닌 **직원 PC 대역**에서 서비스 계정으로 접속
- 평소와 다른 시간: 새벽, 주말

!!! abstract "1~3장 한 줄 정리"
    AI는 금고까지의 **최단 경로를 몇 초 만에 계산**하고, **업무 시간에 숨어** 통신하며, **정상 클라우드로 위장해** 반출한다. 그래서 경로 자체를 끊고(세그멘테이션·계층화·gMSA), **인증(4769·4624)·네트워크(PCR·CV)·DB 감사**를 교차해서 본다.

---

## 4. 실무 텔레메트리 및 탐지 룰 아티팩트 { #artifacts }

### 4.1. 가상 연쇄 침해 로그 (Kerberoasting → DB 대량 조회 → S3 유출) { #log-sample }

침투한 공격자가 **① Kerberoasting으로 DB 서비스 계정 탈취 → ② 직원 PC에서 운영 DB를 직접 대량 조회 → ③ 외부 S3 버킷으로 1.2GB 업로드**하는 흐름입니다. (IP는 문서용 예약 대역을 썼고, 핵심 필드만 남겨 단순화했습니다.)

```json
[
  {
    "Timestamp": "2026-12-11T04:10:02Z",
    "LogSource": "WinEventLog:Security",
    "EventID": 4769,
    "Computer": "DC01.corp.local",
    "TargetUserName": "alex.kim@CORP.LOCAL",
    "ServiceName": "svc_mssql_prod",
    "IpAddress": "::ffff:10.10.20.45",
    "TicketEncryptionType": "0x17",
    "Status": "0x0"
  },
  {
    "Timestamp": "2026-12-11T04:28:15Z",
    "LogSource": "DB_Audit_Log",
    "Hostname": "CUST-DB-01.corp.local",
    "DbUser": "svc_mssql_prod",
    "ClientIP": "10.10.20.45",
    "Query": "SELECT customer_id, full_name, email, phone, address, dob FROM prod_crm.customers;",
    "RowsReturned": 4850000
  },
  {
    "Timestamp": "2026-12-11T04:35:40Z",
    "LogSource": "Zeek:conn",
    "uid": "C9zP4m1K8nQ2wR5v",
    "id.orig_h": "10.10.20.45",
    "id.resp_h": "198.51.100.210",
    "id.resp_p": 443,
    "proto": "tcp",
    "service": "ssl",
    "duration": 142.8,
    "orig_bytes": 1288490188,
    "resp_bytes": 48210,
    "conn_state": "SF"
  },
  {
    "Timestamp": "2026-12-11T04:35:40Z",
    "LogSource": "Zeek:ssl",
    "uid": "C9zP4m1K8nQ2wR5v",
    "server_name": "attacker-drop-bucket-2026.s3.ap-southeast-2.amazonaws.com"
  }
]
```

**읽는 법: 네 개의 로그가 하나의 이야기가 됩니다**

| 시각 | 로그 | 단서 | 의미 |
|---|---|---|---|
| 04:10 | 4769 | 일반 직원 계정이 `svc_mssql_prod`의 티켓을 <strong>RC4(`0x17`)</strong>로 요청 | Kerberoasting 지문 |
| 04:28 | DB 감사 | 18분 뒤 <strong>같은 IP(10.10.20.45)</strong>에서 `svc_mssql_prod`로 접속, 조건 없이 **485만 행** 조회 | 크래킹 성공 → 직원 PC에서 운영 DB에 직접 접속 (세그멘테이션 미비) |
| 04:35 | Zeek conn | 같은 PC가 외부로 **약 1.2GB 송신, 48KB 수신** → PCR **+0.9999** | 대량 업로드 |
| 04:35 | Zeek ssl | 같은 `uid`의 SNI가 **회사 소유가 아닌 S3 버킷** | 목적지가 Amazon 정상 도메인이어도 "누구의 버킷인가"가 핵심 |

!!! info "원문 로그에서 고친 점"
    - <strong>4769의 `ServiceName`</strong>에는 SPN(`MSSQLSvc/CUST-DB-01…:1433`)이 아니라 **서비스 계정 이름**(`svc_mssql_prod`)이 기록됩니다. 그래서 탐지 룰도 계정 이름을 기준으로 씁니다.
    - **`server_name`(SNI)은 Zeek `conn.log`가 아니라 `ssl.log`의 필드**입니다. 두 로그는 `uid`로 이어 붙입니다(아래 SPL ①).

### 4.2. Splunk SPL ① — PCR 기반 대량 유출 헌팅 { #spl-pcr }

!!! info "이 쿼리를 고친 과정"
    - 처음 원문은 `conn.log`에서 바로 `server_name`을 꺼냈는데, 이 필드는 `ssl.log`에 있어 항상 비어 있었습니다. 지금은 `uid`로 두 로그를 한 줄로 묶습니다.
    - **이 페이지의 이전 쿼리**는 연결 하나에 50MB가 넘는 것만 먼저 골랐습니다. 개정 원문의 지적대로, 이렇게 하면 1GB를 20MB씩 50번 나눠 보내는 <strong>분할 유출(T1030)</strong>은 한 건도 걸리지 않습니다. 지금은 **합계를 먼저 낸 뒤** PCR과 기준을 적용합니다. Lab 4의 `10.10.20.52`가 바로 이 경우입니다.
    - 개정 원문은 출발지·**목적지 IP**별로 합계를 냈지만, 여기서는 출발지·**SNI**별로 묶었습니다. S3 같은 클라우드 저장소는 같은 버킷이라도 연결마다 다른 IP로 응답할 수 있어, IP별로 묶으면 합계가 다시 잘게 쪼개지기 때문입니다(Lab 4 과제 3).

```spl
index=zeek (sourcetype="zeek:conn" OR sourcetype="zeek:ssl") earliest=-1h
| eval orig_bytes=tonumber(orig_bytes), resp_bytes=tonumber(resp_bytes)
| stats values(id.orig_h) as src_ip, values(id.resp_h) as dst_ip, values(proto) as proto,
        max(orig_bytes) as orig_bytes, max(resp_bytes) as resp_bytes,
        values(server_name) as sni by uid
| where proto="tcp" AND isnotnull(orig_bytes) AND isnotnull(resp_bytes)
| fillnull value="(no SNI)" sni
| stats count as sessions, dc(dst_ip) as dst_ips, max(orig_bytes) as largest_conn,
        sum(orig_bytes) as total_orig, sum(resp_bytes) as total_resp by src_ip, sni
| eval pcr = round((total_orig - total_resp) / (total_orig + total_resp), 4)
| eval upload_mb = round(total_orig / 1048576, 2), largest_mb = round(largest_conn / 1048576, 2)
| where upload_mb > 100 AND pcr > 0.85
| sort - upload_mb
| table src_ip, sni, sessions, dst_ips, largest_mb, upload_mb, pcr
```

| 줄 | 하는 일 |
|---|---|
| 1 | `conn`·`ssl` 로그를 함께, 최근 1시간 치만 가져옴 |
| 2 | Zeek이 값을 못 쟀을 때 쓰는 `-`를 숫자로 바꿈(바꿀 수 없으면 빈 값) |
| 3~5 | **`uid`별로 한 줄**로 합침: `conn`의 주소·바이트 + `ssl`의 SNI |
| 6 | TCP이고 바이트 값이 있는 연결만 남김 |
| 7 | SNI가 없는 연결도 버려지지 않게 이름표를 붙임 (`stats … by`는 묶는 값이 빈 줄을 버림) |
| 8~9 | <strong>출발지 + SNI</strong>별로 연결 수, 목적지 IP 수, 가장 큰 연결 하나, 송수신 **합계** |
| 10~12 | 합계로 PCR을 계산하고, 100MB 넘게 보냈고 PCR 0.85 넘는 것만 |

`sessions`가 많은데 `largest_mb`가 작으면 분할 유출, `dst_ips`가 여러 개면 목적지 IP를 바꿔 가며 보낸 경우입니다.

!!! tip "시간 창은 두 가지로"
    1시간 창은 빠른 대량 유출을 잡습니다. 하루에 걸쳐 조금씩 내보내는 저속 유출은 같은 쿼리를 `earliest=-24h`로 돌리고 기준을 따로(예: 500MB) 잡으세요. `conn.log`는 연결이 **끝날 때** 기록된다는 점(3.2절)도 함께 기억하세요.

### 4.3. Splunk SPL ② — C2 비커닝 (주기적 반복 통신) { #spl-beacon }

```spl
index=zeek sourcetype="zeek:conn" proto="tcp" id.resp_p IN (80, 443, 8080, 8443) earliest=-24h
| sort 0 id.orig_h, id.resp_h, _time
| streamstats current=f last(_time) as prev_time by id.orig_h, id.resp_h
| eval delta = _time - prev_time
| where isnotnull(delta) AND delta > 5 AND delta < 3600
| stats count as beacon_count, avg(delta) as avg_interval, stdev(delta) as stdev_interval,
        avg(orig_bytes) as avg_sent_bytes by id.orig_h, id.resp_h
| eval cv = round(stdev_interval / avg_interval, 3)
| where beacon_count >= 30 AND cv < 0.25 AND avg_sent_bytes < 5000
| sort cv
```

| 줄 | 하는 일 |
|---|---|
| 2~4 | 같은 출발지·목적지 쌍마다 시간순으로 정렬하고, 바로 앞 연결과의 간격(`delta`) 계산 |
| 5 | 5초 미만(같은 페이지의 연속 요청)과 <strong>1시간 이상(야간 공백)</strong>은 제외 → 적응형 비커닝도 잡힘 |
| 6~8 | 간격의 평균·표준편차로 CV 계산 |
| 9 | 30회 이상, CV 0.25 미만, 평균 송신 5KB 미만 → 작고 규칙적인 반복 통신 |

!!! note "`conn_state=\"SF\"` 조건을 넣을까?"
    개정 원문은 정상적으로 끝난 연결(`conn_state="SF"`)만 보도록 조건을 넣었습니다. 스캔이나 실패한 연결의 노이즈가 줄어드는 장점이 있지만, 연결을 RST로 끊는 C2(`RSTO`, `RSTR` 등)는 빠집니다. 처음에는 조건 없이 돌려 결과를 비교한 뒤 정하세요.

### 4.4. Splunk SPL ③ — 직원 PC에서 여러 대로 퍼지는 원격 로그인 { #spl-lateral }

```spl
index=windows source="WinEventLog:Security" EventCode=4624 Logon_Type IN (3, 10) earliest=-1h
| where cidrmatch("10.10.20.0/24", Source_Network_Address)
| stats dc(host) as dest_hosts, values(host) as hosts, values(Authentication_Package) as auth
        by Source_Network_Address, Account_Name
| where dest_hosts >= 3
| sort - dest_hosts
```

직원 PC 대역(예시 `10.10.20.0/24`)에서 1시간 안에 **세 대 이상**에 네트워크·원격 데스크톱 로그인이 일어난 계정을 찾습니다. `auth`에 `NTLM`이 보이면 Pass-the-Hash 가능성도 함께 확인하세요. IT 지원팀 계정과 관리 도구 서버는 4.6절처럼 기준선으로 분리합니다.

!!! warning "필드 이름은 환경마다 다릅니다"
    Zeek·Windows 로그를 어떤 애드온으로 수집하느냐에 따라 소스타입·필드 이름(`Logon_Type` vs `LogonType` 등)이 다릅니다. 먼저 `| head 5`로 실제 이름을 확인한 뒤 맞춰 쓰세요.

### 4.5. Sigma 룰 — Kerberoasting 의심 RC4 티켓 요청 { #sigma }

!!! info "원문 룰에서 고친 점"
    `status`를 `production`에서 `experimental`로(실제 환경 검증 전이므로), 날짜·태그를 최신 형식으로 바꿨습니다. 컴퓨터 계정이 **요청한** 티켓도 제외하는 조건을 추가했고, 원문 설명에 있던 "짧은 시간에 여러 건"은 단일 이벤트 룰로는 표현할 수 없어 아래 상관 룰로 분리했습니다.

```yaml
title: Kerberos Service Ticket Requested with RC4 Encryption
id: 9c1e5b3a-7d2f-4e8b-a1c6-3f9d2e7b4a8c
status: experimental
description: |
    Detects Kerberos service ticket requests (Event ID 4769) that use RC4-HMAC
    (0x17) for a user service account. Attack tools request RC4 on purpose
    because it is much faster to crack offline (Kerberoasting).
references:
    - https://attack.mitre.org/techniques/T1558/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.credential-access
    - attack.t1558.003
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
        Status: '0x0'
    filter_machine_service:
        ServiceName|endswith: '$'
    filter_krbtgt:
        ServiceName: 'krbtgt'
    filter_machine_requester:
        TargetUserName|contains: '$@'
    condition: selection and not 1 of filter_*
falsepositives:
    - Legacy applications or service accounts explicitly configured to allow only RC4
level: medium
```

**여러 건이 몰릴 때만 심각도를 올리는 상관 룰 (Sigma 2.0)**

```yaml
title: Many Distinct Service Tickets Requested with RC4 from One Source
correlation:
    type: value_count
    rules:
        - 9c1e5b3a-7d2f-4e8b-a1c6-3f9d2e7b4a8c
    group-by:
        - IpAddress
    timespan: 5m
    condition:
        field: ServiceName
        gte: 5
level: high
```

→ "같은 IP에서 5분 안에 **서로 다른 서비스 계정 5개 이상**의 RC4 티켓을 요청하면 high"라는 뜻입니다. AES로 Kerberoasting하는 경우까지 보려면, 같은 상관 룰을 `TicketEncryptionType` 조건 없이 4769 전체에 걸고 기준을 높게(예: 20개 이상) 잡습니다.

### 4.6. 오탐(False Positive) 튜닝 팁 { #fp-tuning }

| 오탐 원인 | 왜 걸리나 | 튜닝 방법 |
|---|---|---|
| **공식 백업 서버·클라우드 동기화** | 야간 백업이 S3·Azure로 나가 PCR +0.95 이상 | 백업 서버 IP와 **회사 소유 버킷·테넌트**(예: `corp-official-backup` 버킷)만 허용 목록에 넣고, **직원 PC 대역이나 DB 서버에서 직접** 외부 클라우드로 나가는 대량 업로드는 예외 없이 고위험 유지 |
| **개발자 `git push`, 디자인팀 대용량 업로드** | 업무상 정상 업로드 | 사용자 그룹·목적지(회사 GitHub 조직, 회사 클라우드)를 기준선으로 분리, 금액(용량) 기준을 그룹별로 다르게 |
| **Windows Update, 백신, Teams·Slack Keep-Alive** | 일정한 주기의 정상 통신 → 비커닝처럼 보임 | 검증된 벤더 도메인·ASN은 기준선에서 제외(Lab 4의 허용 목록). 대신 **만든 지 30일 안 된 신규 도메인(NRD)**, **SNI 없이 IP로 직접 연결**에 가중치 |
| **RC4만 지원하는 오래된 애플리케이션** | 4769 `0x17`이 매일 같은 서비스로 발생 | 해당 서비스 계정 목록을 관리하며 AES 전환을 추진하고, 전환 전까지는 **그 계정 + 그 요청 출발지** 조합만 예외 |
| **IT 지원팀의 원격 접속** | SPL ③에 매일 걸림 | IT 지원 계정·점프 서버를 기준선으로 분리하되, **업무 시간 외·처음 보는 대상**은 계속 경보 |

---

## 5. 실습 가이드 (Lab 4): Python으로 C2 비커닝과 PCR 유출 헌팅 { #lab-4 }

!!! danger "안전 수칙"
    이 실습은 네트워크에 아무것도 보내지 않습니다. 내 PC에서 **가짜 `conn.log` 데이터**를 만들고, 통계 분석으로 숨은 비커닝·유출 호스트를 찾아내는 블루팀 헌팅 연습입니다. Python 3만 있으면 됩니다.

### 실습 목표 { #lab-goal }

이틀 치 모의 네트워크 기록에서 다음을 구분합니다.

| 출발지 → 목적지 | 정체 | 찾아야 할 것 |
|---|---|---|
| 10.10.20.11 → 192.0.2.50 | 정상 웹 서핑 | 오탐 없이 통과 |
| 10.10.20.30 → 192.0.2.80 | 정상 업데이트 확인 (15분 주기) | 주기적이지만 **허용 목록**으로 걸러짐 |
| 10.10.20.45 → 198.51.100.88 | 고전적 지터 비커닝 (60초 ± 20%) | 비커닝 탐지 |
| 10.10.20.77 → 198.51.100.99 | **AI 적응형 비커닝** (업무 시간에만) | 단순 CV로는 놓치고, 공백을 빼면 탐지 |
| 10.10.20.45 → 203.0.113.99 | 650MB 유출 | PCR로 탐지 |
| 10.10.20.52 → 203.0.113.120 | <strong>분할 유출</strong> (20MB × 33번) | 연결 하나는 작아도 **합계**로 탐지 |

### Step 1: 스크립트 작성 (`lab4_beacon_exfil_hunt.py`) { #lab-step-1 }

```python
"""Lab 4: hunt C2 beaconing and bulk exfiltration in mock Zeek conn.log data (benign, offline)."""
import random
import statistics
from collections import defaultdict

random.seed(42)  # same "random" data every run, so your output matches the guide
HOUR, DAY = 3600, 86400
logs = []


def conn(src, dst, ts, orig_bytes, resp_bytes, sni):
    logs.append({"orig_h": src, "resp_h": dst, "ts": ts,
                 "orig_bytes": orig_bytes, "resp_bytes": resp_bytes, "sni": sni})


# 1. Build two days of mock conn.log records (RFC 5737 documentation IPs)
for day in range(2):
    base = day * DAY
    # [Normal] staff web browsing during business hours: irregular, big downloads
    t = base + 9 * HOUR
    while t < base + 17 * HOUR:
        conn("10.10.20.11", "192.0.2.50", t, random.randint(600, 2000),
             random.randint(200_000, 900_000), "news.example.com")
        t += random.expovariate(1 / 600)          # people click at random moments

    # [Normal, periodic] software update check every 15 min, all day (false-positive trap)
    t = base
    while t < base + DAY:
        conn("10.10.20.30", "192.0.2.80", t, 380, 1_200, "update.vendor.example")
        t += 900 + random.uniform(-15, 15)

    # [Threat 1] classic jitter beacon: every 60 s +/- 20 %, around the clock
    t = base
    while t < base + DAY:
        conn("10.10.20.45", "198.51.100.88", t, random.randint(410, 430), 180,
             "cdn-sync-check.example.net")
        t += 60 * random.uniform(0.8, 1.2)

    # [Threat 2] AI adaptive beacon: business hours only (09:00-18:00), silent overnight
    t = base + 9 * HOUR
    while t < base + 18 * HOUR:
        conn("10.10.20.77", "198.51.100.99", t, random.randint(500, 540), 220,
             "teams-presence.example.org")
        t += 300 * random.uniform(0.75, 1.25)

# [Threat 3] bulk exfiltration: 650 MB upload to an external bucket
conn("10.10.20.45", "203.0.113.99", DAY + 4 * HOUR, 681_574_400, 32_400, "exfil-bucket.s3.example.org")

# [Threat 4] chunked exfiltration (T1030): 33 uploads of 20 MB each, a few minutes apart
t = DAY + 13 * HOUR
for _ in range(33):
    conn("10.10.20.52", "203.0.113.120", t, 20 * 1024 * 1024, random.randint(9_000, 12_000),
         "staging-sync.s3.example.org")
    t += random.uniform(120, 300)

ALLOWLIST_SNI = {"update.vendor.example"}   # verified vendor service (tuning)

# 2. Group by (source, destination)
flows = defaultdict(list)
for row in logs:
    flows[(row["orig_h"], row["resp_h"])].append(row)


def cv(values):
    """Coefficient of variation: stdev / mean. Lower = more machine-like."""
    return statistics.stdev(values) / statistics.mean(values)


print(f"{'source -> destination':<30} {'conns':>5} {'PCR':>8} {'CV(all)':>8} {'CV(<1h)':>8}  verdict")
for (src, dst), recs in sorted(flows.items()):
    recs.sort(key=lambda r: r["ts"])
    sent = sum(r["orig_bytes"] for r in recs)
    recv = sum(r["resp_bytes"] for r in recs)
    pcr = (sent - recv) / (sent + recv)
    sni = recs[0]["sni"]

    verdicts = []
    # Detection A: bulk exfiltration (>= 100 MB sent and PCR > 0.85)
    if sent > 100 * 1024 * 1024 and pcr > 0.85:
        verdicts.append(f"CRITICAL exfil {sent / 1048576:.0f} MB")
        biggest = max(r["orig_bytes"] for r in recs)
        if biggest < 50 * 1024 * 1024:   # a per-connection 50 MB filter would never see this
            verdicts.append(f"chunked: largest single conn {biggest / 1048576:.0f} MB")

    cv_all = cv_session = None
    if len(recs) >= 30:
        deltas = [b["ts"] - a["ts"] for a, b in zip(recs, recs[1:])]
        cv_all = cv(deltas)                                   # naive: every gap
        cv_session = cv([d for d in deltas if 5 < d < HOUR])  # drop overnight gaps
        small = statistics.mean(r["orig_bytes"] for r in recs) < 5000
        # Detection B: regular, small, repeated connections
        if cv_session < 0.25 and small:
            if sni in ALLOWLIST_SNI:
                verdicts.append("periodic, but allowlisted vendor")
            else:
                note = " (missed by naive CV)" if cv_all >= 0.25 else ""
                verdicts.append("HIGH beacon" + note)

    fmt = lambda x: f"{x:8.3f}" if x is not None else f"{'-':>8}"
    print(f"{src + ' -> ' + dst:<30} {len(recs):>5} {pcr:+8.4f} {fmt(cv_all)} {fmt(cv_session)}  "
          f"{'; '.join(verdicts) or 'ok'}")
```

**코드 구조 이해하기**

| 부분 | 하는 일 | 실제 SOC에서는 |
|---|---|---|
| `random.seed(42)` | 무작위 데이터를 매번 똑같이 만들어 결과를 비교할 수 있게 | — |
| `conn(...)` 호출들 | 이틀 치 연결 기록 생성 | Zeek `conn.log` |
| `flows` 묶기 | 출발지·목적지 쌍별로 모음 | SPL의 `by id.orig_h, id.resp_h` |
| 탐지 A | 흐름 **합계**로 100MB 넘게 보내고 PCR > 0.85. 가장 큰 연결이 50MB 미만이면 "chunked" 표시 | SPL ① |
| `cv_all` vs `cv_session` | 모든 간격의 CV vs **1시간 넘는 공백을 뺀** CV | SPL ②의 `delta < 3600` |
| `ALLOWLIST_SNI` | 검증된 벤더 서비스 제외 | 4.6절 튜닝 |

### Step 2: 실행 { #lab-step-2 }

```bash
python3 lab4_beacon_exfil_hunt.py
```

### Step 3: 실행 결과와 분석 { #lab-step-3 }

실제로 실행하면 다음과 같이 출력됩니다.

```text
source -> destination          conns      PCR  CV(all)  CV(<1h)  verdict
10.10.20.11 -> 192.0.2.50        112  -0.9953    5.325    0.931  ok
10.10.20.30 -> 192.0.2.80        193  -0.5190    0.065    0.065  periodic, but allowlisted vendor
10.10.20.45 -> 198.51.100.88    2882  +0.4002    0.115    0.115  HIGH beacon
10.10.20.45 -> 203.0.113.99        1  +0.9999        -        -  CRITICAL exfil 650 MB
10.10.20.52 -> 203.0.113.120      33  +0.9990    0.275    0.275  CRITICAL exfil 660 MB; chunked: largest single conn 20 MB
10.10.20.77 -> 198.51.100.99     218  +0.4057    6.698    0.147  HIGH beacon (missed by naive CV)
```

| 줄 | 해석 |
|---|---|
| 웹 서핑 | PCR −0.9953(받기만 함), 공백을 빼도 CV 0.931(사람처럼 불규칙) → 정상 |
| 업데이트 확인 | CV 0.065로 비커닝보다 더 규칙적이지만 **허용 목록**에 있어 경보 대신 표시만 → 튜닝 없이는 오탐 |
| 지터 비커닝 | 60초 ± 20%인데도 CV 0.115 → 무작위를 섞어도 통계에는 '기계'로 보임 |
| 650MB 유출 | 연결 한 번에 PCR +0.9999 → 대량 업로드 |
| **분할 유출** | 20MB씩 33번, 합계 660MB, PCR +0.9990 → 탐지. 가장 큰 연결이 20MB라 **연결 하나에 50MB 필터를 먼저 걸었다면 한 건도 안 걸림** |
| **AI 적응형 비커닝** | 모든 간격으로 계산하면 CV **6.698**(밤 공백 때문)로 놓침. **1시간 넘는 공백을 빼면 0.147** → 탐지 |

!!! info "원문 실습에서 고친 점"
    원문 스크립트의 비커닝 데이터(간격 55·66·58·63·56초)로 실제 CV를 계산하면 원문에 적힌 0.095가 아니라 **0.079**입니다. 또 원문은 정상 웹 서핑의 PCR이 출력된다고 했지만 스크립트에는 그 출력이 없었습니다. 위 스크립트는 모든 흐름의 PCR과 CV를 출력하고, 원문에 없던 **적응형 비커닝**과 <strong>주기적인 정상 통신(오탐 함정)</strong>을 추가했습니다. 이번 개정 원문을 반영해 <strong>분할 유출</strong> 흐름도 추가했습니다(개정 원문 실습은 40MB × 3번, 여기서는 원문 퀴즈의 20MB 단위에 맞춤).

### Step 4: 직접 바꿔 보기 (과제) { #lab-step-4 }

1. `ALLOWLIST_SNI`를 빈 집합(`set()`)으로 바꾸고 다시 실행해 보세요. 업데이트 확인 흐름이 어떻게 판정되나요? 허용 목록이 없을 때 SOC가 겪을 문제를 생각해 보세요.
2. 적응형 비커닝의 간격을 `300 * random.uniform(0.25, 1.75)`로 넓혀 보세요. CV가 0.25를 넘으면 놓치게 됩니다. 이때 <strong>"매일 같은 시각에 시작·종료"</strong>라는 시간 패턴으로 잡는 코드를 추가해 보세요.
3. 분할 유출의 목적지를 연결마다 IP 10개로 돌려 보세요(`conn("10.10.20.52", f"203.0.113.{120 + _ % 10}", t, …`). S3처럼 한 버킷이 여러 IP로 응답하는 상황입니다. 출발지·목적지 IP로 묶으면 IP마다 60~80MB라 모두 `ok`로 놓칩니다. 이어서 `flows`의 묶음 키를 `(row["orig_h"], row["sni"])`로 바꿔 다시 잡히는지 확인하세요. SPL ①이 IP가 아니라 SNI로 묶는 이유입니다.

---

## 6. 침해 발생 시 SOC 초동 대응 플레이북 { #response }

내부 확산과 유출 징후가 보이면 <strong>추가 유출 차단(Egress Block)</strong>이 최우선입니다.

| 순서 | 조치 | 구체적으로 | 왜 |
|---|---|---|---|
| 1 | **격리와 반출 경로 차단** (목표: 몇 분 안) | 침해 호스트(`10.10.20.45`)를 EDR로 네트워크 격리. 동시에 경계 방화벽·프록시에서 C2 IP(`198.51.100.88`)와 유출 목적지(버킷 도메인)를 **회사 전체**에서 차단 | 같은 C2를 쓰는 다른 감염 PC도 함께 끊기 위해 |
| 2 | **증거 보존** | 격리 전후로 메모리·프로세스 증거 확보(Module 3), Zeek·방화벽·DB 감사 로그 보존 기간 연장 | 범위 산정과 신고 판단의 근거 |
| 3 | **자격증명 무효화** | 탈취된 서비스 계정(`svc_mssql_prod`)과 사용자 계정 비밀번호 변경, 해당 서비스를 새 비밀번호로 재시작. 가능하면 **gMSA로 전환** | 크래킹된 비밀번호와 기존 티켓을 못 쓰게 |
| 3-2 | **Tier 0 침해가 의심되면** | 도메인 관리자 권한까지 갔다면 `krbtgt` 계정 비밀번호를 **두 번** 재설정. 첫 재설정이 모든 DC에 복제된 것을 확인하고, **최대 티켓 수명(기본 10시간) 이상** 기다린 뒤 두 번째 진행 | 위조된 TGT(골든 티켓)까지 무효화 |
| 4 | **내부 확산 경로 추적** | 침해 호스트에서 나간 SMB(445)·WinRM(5985)·RDP(3389) 연결과 4624·7045 로그로 **거쳐 간 모든 서버** 목록을 만들어 점검 | 공격자가 다른 곳에 남긴 발판 제거 |
| 5 | **유출 범위 산정** | DB 감사 로그의 쿼리·반환 행 수·컬럼(이름, 주소, 생년월일, 운전면허·여권·Medicare 번호, 카드 정보 포함 여부)과 Zeek·방화벽의 실제 송신량을 대조 | "무엇이, 몇 건, 누구의 정보가" 나갔는지 확정 |
| 6 | **신고 판단** | 호주: 개인정보 침해 신고 제도(NDB)에 따라 **30일 안에 평가**를 마치고, 심각한 피해 가능성이 있는 '신고 대상 침해'라면 **가능한 한 빨리** OAIC와 당사자에게 통지. 한국: 개인정보 보호법상 유출 통지·신고 기한(72시간) 확인 | 법적 의무. 5번의 범위 산정이 핵심 근거 |

!!! info "원문에서 고친 점: '비밀번호 두 번 변경'"
    원문은 서비스 계정 비밀번호를 "2회 연속 변경하는 것이 실무 표준"이라고 했지만, **두 번 재설정은 `krbtgt` 계정의 원칙**입니다. 도메인 컨트롤러가 `krbtgt`의 직전 비밀번호까지 기억하기 때문에, 위조 티켓을 완전히 무효화하려면 두 번 바꿔야 합니다. 일반 서비스 계정은 **한 번 재설정하고 서비스를 새 비밀번호로 재시작**하면 되며, 더 근본적으로는 gMSA로 바꾸는 것이 좋습니다.

!!! warning "`krbtgt` 두 번째 재설정까지 기다리는 이유"
    도메인 컨트롤러는 `krbtgt`의 현재·직전 비밀번호 두 개로 티켓을 확인합니다. 첫 재설정 직후 곧바로 두 번째를 하면 아직 유효한 정상 티켓까지 한꺼번에 무효가 되어, 사용자와 서비스가 줄줄이 인증에 실패할 수 있습니다. 그래서 Microsoft 포리스트 복구 가이드는 두 재설정 사이에 기본 최대 티켓 수명인 **10시간 이상**(정책에서 수명을 늘렸다면 그보다 길게)을 두라고 합니다. 공격자가 위조 티켓으로 지금 활동 중이라 즉시 끊어야 한다면 짧은 간격으로 두 번 바꾸는 선택지도 있지만, 전사적인 재인증과 서비스 재시작을 감수해야 하므로 미리 계획하고 결정해야 합니다.

!!! note "호주의 신고 기한 논의"
    울워스·호주 우체국 사고 이후 호주 정부는 조직이 데이터 침해를 신고해야 하는 기한을 줄이는 개인정보법 개정을 제안했다고 밝혔습니다. 강의 시점의 최신 기준을 OAIC에서 확인하세요.

!!! abstract "4~6장 한 줄 정리"
    **4769 → DB 감사 → conn·ssl**을 같은 IP·시간으로 잇는다. 비커닝은 **공백을 뺀 CV**로, 유출은 **PCR + 총량 + 목적지 소유자**로 본다. 대응은 **반출 차단 → 증거 보존 → 자격증명 → 경로 추적 → 범위 산정 → 신고**.

---

## 7. 마무리 점검: 실무 시나리오 퀴즈 { #quiz }

**Q1. 내부 DB 점프 서버에서 외부 클라우드 IP로 향하는 세션의 PCR이 `+0.995`로 측정되었습니다. 이 수치가 의미하는 것은?**

- A) 외부 서버에서 대용량 보안 업데이트를 내려받았다.
- B) 내부 호스트가 받은 양보다 보낸(업로드) 양이 압도적으로 많아 대량 유출이 의심된다.
- C) 정상적인 사내 메신저 음성 통화다.
- D) 방화벽이 모든 패킷을 차단해 통신이 실패했다.

**Q2. 일반 사용자 계정이 짧은 시간에 여러 서비스 계정의 TGS 티켓을 RC4(`0x17`)로 요청하고 있습니다(4769). 어떤 공격이며, 가장 근본적인 예방책은?**

- A) SQL 인젝션이며, 웹 방화벽을 재부팅한다.
- B) Kerberoasting이며, 서비스 계정을 gMSA로 바꾸거나 25자 이상 무작위 비밀번호를 쓰고, RC4를 퇴출한다.
- C) DDoS이며, 회선 대역폭을 두 배로 늘린다.
- D) DNS 스푸핑이며, 직원 브라우저 캐시를 지운다.

**Q3. AI 기반 C2 에이전트가 고정 주기 대신 무작위 지터를 섞어 통신합니다. 네트워크 메타데이터에서 이를 찾는 가장 효과적인 방법은?**

- A) 패킷 하나의 크기만 눈으로 확인한다.
- B) 같은 출발지-목적지 쌍의 연결 간격으로 변동계수(CV)를 구하고, 작은 페이로드의 반복성을 통계로 헌팅한다.
- C) 회사의 모든 443 포트를 영구 차단한다.
- D) 파일 해시 차단 목록에 IP 주소를 등록한다.

**Q4. 비커닝 탐지 쿼리를 돌렸더니 한 PC의 통신이 CV 6.7로 "불규칙"하게 나왔습니다. 그런데 이 PC는 매일 정확히 오전 9시에 통신을 시작해 오후 6시에 멈춥니다. 가장 적절한 판단은?**

- A) CV가 높으니 사람이 쓰는 정상 통신이다.
- B) 밤사이 긴 공백이 CV를 부풀렸을 수 있다. 1시간 이상 공백을 빼고 CV를 다시 계산하고, 매일 같은 시각에 시작·종료하는 패턴을 AI 적응형 비커닝으로 의심한다.
- C) CV는 쓸모없으니 이 PC를 분석에서 제외한다.
- D) 오후 6시 이후 통신이 없으니 안전하다.

**Q5. Kerberoasting으로 서비스 계정이 탈취된 것이 확인되었습니다. 주니어 분석가가 "서비스 계정 비밀번호를 두 번 바꾸고, krbtgt는 그대로 두겠다"고 합니다. 가장 올바른 설명은?**

- A) 맞다. 서비스 계정은 항상 두 번 바꿔야 한다.
- B) 서비스 계정은 한 번 재설정하고 서비스를 새 비밀번호로 재시작하면 되며(가능하면 gMSA로 전환), 두 번 재설정은 공격자가 Tier 0까지 갔을 때 `krbtgt`에 적용하는 원칙이다.
- C) 비밀번호는 바꿀 필요 없고 PC만 재설치하면 된다.
- D) krbtgt만 한 번 바꾸면 모든 것이 해결된다.

**Q6. Zeek에서 암호화된 HTTPS 업로드의 전송량과 목적지 도메인(SNI)을 함께 보려고 합니다. 어떻게 해야 하나요?**

- A) `dns.log`와 `ftp.log`를 MAC 주소로 결합한다.
- B) 바이트는 `conn.log`, SNI(`server_name`)는 `ssl.log`에 있으므로 두 로그를 연결 고유 ID `uid`로 결합한다.
- C) `http.log`와 `dhcp.log`를 `user_agent`로 결합한다.
- D) `conn.log` 하나에서 `server_name`을 바로 조회한다.

**Q7. 공격자가 1GB DB 덤프를 20MB씩 50번 나눠 외부 S3 버킷으로 올렸습니다. 이것을 놓치지 않는 쿼리 설계는?**

- A) 연결 하나의 `orig_bytes`가 50MB를 넘는 것만 먼저 거른다.
- B) 일정 시간 창 안에서 출발지별(가능하면 출발지 + SNI별)로 송수신 바이트를 **먼저 합산한 뒤** PCR과 총량 기준을 적용한다.
- C) PCR이 −0.9 이하인 연결만 본다.
- D) 443 포트를 쿼리에서 뺀다.

??? success "정답 및 해설 (펼치기)"
    **Q1 정답: B**
    PCR이 +1에 가까울수록 보낸 양이 압도적이라는 뜻입니다. 다만 백업 같은 정상 업로드도 높으므로, 출발지(점프 서버)와 목적지(회사 소유 여부), 총량을 함께 확인합니다.
    *오답 풀이:* A는 다운로드라 PCR이 −1에 가깝습니다. C는 0 근처입니다. D는 주고받은 바이트가 거의 없습니다.

    **Q2 정답: B**
    Kerberoasting은 일반 권한으로 받은 티켓을 밖에서 크래킹하는 공격이라, 크래킹이 불가능할 만큼 강한 비밀번호(gMSA)와 RC4 퇴출이 근본 대책입니다.
    *오답 풀이:* A·C·D는 다른 공격이고 대책도 맞지 않습니다.

    **Q3 정답: B**
    지터를 섞어도 수십 번 이상 쌓인 간격의 CV는 낮게 나옵니다(Lab 4에서 60초 ± 20%의 CV는 0.115).
    *오답 풀이:* A는 통계가 아닙니다. C는 업무를 마비시킵니다. D는 해시와 IP를 혼동한 것입니다.

    **Q4 정답: B**
    Lab 4에서 본 것처럼 적응형 비커닝은 야간 공백 때문에 단순 CV가 6.698까지 올라가지만, 공백을 빼면 0.147로 기계적인 주기가 드러납니다.
    *오답 풀이:* A는 바로 그 함정에 빠진 판단입니다. C·D는 근거 없이 위협을 놓칩니다.

    **Q5 정답: B**
    두 번 재설정은 DC가 직전 비밀번호를 기억하는 `krbtgt`를 위한 원칙입니다. 서비스 계정은 한 번 바꾸고 재시작하면 됩니다.
    *오답 풀이:* A는 원칙을 잘못 적용했습니다. C는 탈취된 비밀번호를 그대로 둡니다. D는 탈취된 서비스 계정을 그대로 둡니다.

    **Q6 정답: B**
    Zeek은 연결의 바이트 통계는 `conn.log`에, TLS의 SNI는 `ssl.log`에 따로 기록하고, 두 로그는 같은 연결이면 같은 `uid`를 가집니다(4.1절 로그).
    *오답 풀이:* A·C는 엉뚱한 로그와 필드입니다. D의 `conn.log`에는 `server_name` 필드가 없습니다.

    **Q7 정답: B**
    연결 하나는 20MB로 평범해 보이므로, 합계를 먼저 내야 1GB가 드러납니다(SPL ①, Lab 4의 `10.10.20.52`). S3는 연결마다 IP가 바뀔 수 있어 목적지 IP보다 SNI로 묶는 편이 낫습니다.
    *오답 풀이:* A는 분할 유출을 한 건도 못 잡습니다. C는 다운로드를 찾는 조건입니다. D는 유출 경로를 통째로 버립니다.

## 부록 A. 용어집 { #glossary }

| 용어 | 쉬운 설명 |
|---|---|
| **Active Directory (AD)** | 회사의 계정·PC·권한을 관리하는 Windows 시스템 |
| **BloodHound** | AD 권한 관계를 그래프로 그려 공격 경로를 보여 주는 오픈소스 도구 |
| **C2 (Command & Control)** | 공격자가 감염 PC를 원격 조종하는 서버·통로 |
| **CV (변동계수)** | 표준편차를 평균으로 나눈 값. 낮을수록 규칙적 |
| **DLP** | 민감한 데이터가 밖으로 나가는 것을 막는 기술·정책 |
| **gMSA** | Windows가 긴 비밀번호를 자동으로 만들고 바꿔 주는 서비스 계정 |
| **Kerberoasting** | 서비스 티켓을 받아 밖에서 서비스 계정 비밀번호를 크래킹하는 공격 |
| **krbtgt** | AD에서 모든 Kerberos 기본 티켓(TGT)을 서명하는 특수 계정 |
| **LAPS** | PC마다 다른 로컬 관리자 비밀번호를 자동 관리하는 Windows 기능 |
| **Malleable C2** | 통신 모양을 설정으로 바꿔 정상 서비스처럼 꾸밀 수 있는 C2 |
| **마이크로 세그멘테이션** | 네트워크를 작게 나눠 꼭 필요한 통신만 허용하는 설계 |
| **NDB 제도** | 호주 개인정보 침해 신고 제도(Notifiable Data Breaches) |
| **Pass-the-Hash / Ticket** | 비밀번호 대신 해시·티켓을 재사용해 로그인하는 기법 |
| **PCR** | 보낸 양과 받은 양의 균형을 −1~+1로 나타낸 값 |
| **RITA** | Zeek 로그로 비커닝을 찾아 주는 오픈소스 도구 |
| **SNI** | HTTPS 연결 시작 때 접속하려는 도메인 이름을 알려 주는 값 (Zeek `ssl.log`의 `server_name`) |
| **스테이징** | 빼낼 데이터를 한곳에 모아 압축·암호화하는 단계 |
| **계층화 관리 모델** | 관리자 계정을 Tier 0·1·2로 나눠 섞이지 않게 하는 원칙 |
| **돌파 시간 (Breakout Time)** | 첫 PC 장악부터 다른 시스템으로 옮겨 가기까지 걸리는 시간 |

## 부록 B. 강사용 진행 가이드 (90분) { #instructor-guide }

| 시간 | 내용 | 비고 |
|---|---|---|
| 00–10분 | 0장 용어, 1장 비유와 돌파 시간 | "29분 안에 우리 SOC는 무엇을 할 수 있나?" 질문 |
| 10–25분 | 2.1 공격 경로 그림, Kerberoasting 단계표, PtH | 단계표를 놀이공원 비유로 함께 읽기 |
| 25–35분 | 2.2 비커닝 그림, 2.3 유출 그림 | 적응형 비커닝의 '야간 공백' 강조 |
| 35–50분 | 3장 예방(세그멘테이션, 계층화, gMSA·RC4, 이그레스)과 탐지(PCR, CV, 4769·4624, DB 감사) | RC4 퇴출 일정은 강의 시점 기준으로 재확인 |
| 50–55분 | 4.1 로그 네 건을 표로 함께 읽기 | `uid`로 conn·ssl 잇는 법 |
| 55–80분 | Lab 4 (Step 1~3), Step 4 일부 | 과제 2번(시간 패턴)은 토론으로 |
| 80–90분 | 6장 대응 순서, 퀴즈 | Q4·Q5로 함정 복습 |

## 참고 자료 { #references }

- [CrowdStrike — 2026 Global Threat Report press release (2026-02-24)](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
- [Microsoft Windows Server Blog — Beyond RC4 for Windows authentication (2025-12-03)](https://www.microsoft.com/windows-server/blog/2025/12/03/beyond-rc4-for-windows-authentication/)
- [Microsoft Support — How to manage Kerberos KDC usage of RC4 (CVE-2026-20833, KB5073381)](https://support.microsoft.com/help/5073381)
- [MITRE ATT&CK T1558.003 — Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [MITRE ATT&CK T1567.002 — Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/)
- [Microsoft Learn — Group Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)
- [Microsoft Learn — Tenant restrictions v2](https://learn.microsoft.com/en-us/entra/external-id/tenant-restrictions-v2)
- [Zeek — conn.log documentation](https://docs.zeek.org/en/master/logs/conn.html)
- [Active Countermeasures — RITA](https://github.com/activecm/rita)
- [OAIC — Notifiable data breaches](https://www.oaic.gov.au/privacy/notifiable-data-breaches)
- [Mediaweek — Aus Post hacked as Woolies goes dark (2026-12)](https://www.mediaweek.com.au/australia-post-data-breach-woolworths-online-shutdown)
- [ChannelNews — Woolworths, Australia Post cyber attacks expose 19 million records (2026-12)](https://www.channelnews.com.au/woolworths-australia-post-cyber-attacks-expose-19-million-records-which-retailer-will-be-next/)
