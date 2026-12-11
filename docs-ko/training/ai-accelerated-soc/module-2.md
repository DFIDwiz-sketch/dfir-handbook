---
title: "Module 2: 초정교화 사회공학 및 신원(Identity) 탈취 대응"
tags:
  - training
  - blue-team
  - soc
  - ai
  - identity
  - entra-id
---

# Module 2. 초정교화 사회공학 및 신원(Identity) 탈취 대응: ITDR과 토큰 재사용 헌팅 { #identity }

**강의 시간:** 90분 (이론 60분 + 실습 30분)

| 항목 | 내용 |
|---|---|
| 대상 | 보안 입문자 ~ 주니어 SOC 분석가 |
| 관련 MITRE ATT&CK 전술 | `TA0001 (Initial Access)`, `TA0006 (Credential Access)`, `TA0003 (Persistence)`, `TA0005 (Defense Evasion)` |
| 관련 기술 | `T1566 (Phishing)`, `T1557 (Adversary-in-the-Middle)`, `T1539 (Steal Web Session Cookie)`, `T1550.004 (Web Session Cookie)`, `T1528 (Steal Application Access Token)`, `T1098.005 (Device Registration)`, `T1556.006 (Multi-Factor Authentication)`, `T1564.008 (Email Hiding Rules)` |
| 핵심 키워드 | AiTM, OAuth 디바이스 코드 피싱, FIDO2/WebAuthn, 토큰 보호(Token Protection), SessionId, ITDR, 악성 사서함 규칙 |
| 과정 개요 | [AI 가속 공격 대응 SOC 과정](index.md) · 이전 모듈: [Module 1](module-1.md) |

## 0. 시작하기 전에 { #before-you-start }

### 0.1. 이 강의를 마치면 할 수 있는 것 { #learning-goals }

1. SMS·OTP·앱 푸시 같은 일반 MFA가 **AiTM 피싱과 디바이스 코드 피싱 앞에서 왜 뚫리는지** 설명할 수 있다.
2. **FIDO2/패스키**가 피싱을 막는 원리(출처 바인딩)를 그림으로 설명할 수 있다.
3. Entra ID 로그에서 **같은 SessionId가 다른 ASN·다른 브라우저에서 쓰이는 패턴**을 찾는 탐지 쿼리를 읽고 고칠 수 있다.
4. 침해 직후 공격자가 남기는 <strong>지속성 흔적(MFA 기기, 사서함 규칙)</strong>을 알고, 올바른 순서로 대응할 수 있다.
5. 로컬 실습에서 Python 스크립트로 정상 사용자와 침해 계정을 구분할 수 있다.

### 0.2. 먼저 알아야 할 신원(Identity) 용어 { #identity-basics }

이 모듈은 "로그인"이 실제로 어떻게 동작하는지 알아야 이해가 쉽습니다. 처음 보는 용어라면 아래 표를 먼저 읽어 보세요.

| 용어 | 쉬운 설명 | 비유 |
|---|---|---|
| **IdP (Identity Provider)** | 로그인을 대신 처리해 주는 '신원 확인 서버'. Microsoft Entra ID, Okta, Google Workspace 등 | 아파트 관리사무소 |
| **SSO (Single Sign-On)** | 한 번 로그인하면 Outlook, Teams, SharePoint 등을 다시 로그인 없이 쓰는 것 | 관리사무소 확인 한 번으로 단지 내 모든 시설 이용 |
| **MFA (다중 인증)** | 비밀번호 + 추가 확인(SMS 코드, 앱 승인, 보안키 등) | 열쇠 + 지문 |
| **세션 쿠키** | 로그인이 끝났다는 증표. 브라우저가 들고 다니며, 이게 있으면 다시 로그인하지 않음 | 입주민 출입 팔찌 |
| **액세스 토큰** | 특정 서비스(예: 메일)를 쓸 수 있다는 단기 허가증. 보통 1시간 안팎 유효 | 오늘 하루 헬스장 이용권 |
| **리프레시 토큰** | 액세스 토큰이 만료되면 새로 받아 오는 장기 허가증 | 이용권 재발급 카드 |
| **PRT (Primary Refresh Token)** | Windows 등 Entra 등록 기기가 받는 '기기용 마스터 토큰'. 이걸로 여러 앱에 자동 로그인 | 입주민 차량 등록증 |
| **ASN (자율시스템번호)** | IP 주소가 어느 회사·통신사 소속인지 나타내는 번호. 예: Telstra 1221 | IP의 '소속 통신사 번호' |
| **조건부 액세스 (Conditional Access)** | "회사 관리 기기에서만", "호주에서만" 같은 조건을 걸어 로그인을 허용·차단하는 Entra 기능 | 출입 규칙표 |

!!! tip "이 모듈의 핵심 한 문장"
    공격자에게 진짜 필요한 것은 비밀번호가 아니라 **세션 쿠키와 토큰**입니다. 이게 있으면 MFA를 다시 거치지 않고 바로 들어갈 수 있기 때문입니다.

---

## Part 1: 공격 메커니즘 해부와 예방 아키텍처 { #part-1 }

## 1. 강의 개요 및 위협 지형도 { #overview }

### 핵심 명제: "공격자는 더 이상 벽을 부수고 들어오지(Break in) 않는다. 정문으로 로그인(Log in)한다." { #log-in-not-break-in }

예전에는 회사 네트워크를 방화벽이라는 '성벽'으로 둘러싸고 지켰습니다. 하지만 클라우드(Microsoft 365, Google Workspace)와 원격 근무가 일반화되면서 직원들은 집, 카페, 공항 어디서든 인터넷으로 바로 회사 서비스에 로그인합니다. 성벽 안팎의 구분이 흐려진 것이죠. 그래서 이제는 <strong>"누가 로그인했는가(신원, Identity)"</strong>가 사실상 마지막 방어선이 되었습니다.

생성형 AI와 **서비스형 피싱(PhaaS, Phishing-as-a-Service)** 키트가 결합하면서 상황은 더 어려워졌습니다.

- **문법 오류로 피싱을 구별하던 시대는 끝났습니다.** AI가 자연스러운 문장, 회사 말투, 현지 표현까지 맞춰 줍니다.
- **피싱 키트를 '구독'해서 씁니다.** 기술이 부족한 범죄자도 월 사용료만 내면 AiTM 피싱 사이트를 바로 운영할 수 있습니다. (Tycoon 2FA, EvilProxy 같은 PhaaS와 오픈소스 도구 Evilginx가 대표적입니다.)
- **일반 MFA(SMS, OTP, 앱 푸시)도 우회됩니다.** 뒤에서 볼 AiTM과 디바이스 코드 피싱은 MFA를 '깨는' 게 아니라, 피해자가 MFA를 **정상적으로 통과하게 놔둔 뒤 그 결과물을 가로챕니다.**

### 초보자를 위한 비유: 아파트 출입 보안의 3단계 진화 { #apartment-analogy }

| 단계 | 공격 | 아파트로 비유하면 | 대표 대책 |
|---|---|---|---|
| 1 | **비밀번호 탈취** | 현관 열쇠를 몰래 복제 | 지문·OTP 도어락 추가 = 일반 MFA |
| 2 | **딥페이크 보이스 피싱(Vishing)** | 관리사무소(IT 헬프데스크)에 입주민 목소리를 흉내 내 전화해 *"지문 센서가 고장 났으니 내 새 폰으로 출입 등록을 바꿔 달라"*고 속임 | 신원 확인 절차 강화 |
| 3 | **AiTM 세션 탈취(토큰 재사용)** | 입주민이 열쇠와 지문을 정상적으로 통과한 직후 받는 <strong>'입주민 출입 팔찌(세션 쿠키)'</strong>를 문 앞에서 몰래 복제. 팔찌만 차고 있으면 경비원(서버)은 다시 신분증을 묻지 않음 | 팔찌를 그 사람 몸(기기)에만 붙게 만들기 = 토큰 보호, FIDO2 |

### 실제로 있었던 일 { #real-cases }

- **헬프데스크 사칭:** 2023년 미국 MGM 리조트 침해는 공격자가 직원을 사칭해 IT 헬프데스크에 전화를 걸어 계정 접근을 얻어 낸 것으로 널리 보도되었습니다(공격 그룹 'Scattered Spider'). 기술보다 **사람과 절차**가 뚫린 사례입니다.
- **디바이스 코드 피싱:** Microsoft는 2025년 2월, 'Storm-2372'로 명명한 그룹이 디바이스 코드 피싱으로 정부·기업 계정을 탈취하고 있다고 경고했습니다. 피해자는 진짜 Microsoft 사이트에서 로그인했습니다.
- **AiTM 피싱 키트:** 서비스형 AiTM 키트는 Microsoft 365와 Google 계정을 노리는 피싱의 주력 도구가 되었고, 보안 업체들이 매년 대규모 캠페인을 보고하고 있습니다.

---

## 2. AI 기반 초정교화 사회공학 메커니즘 (Human Layer) { #human-layer }

### 2.1. 문맥 인지형 스피어 피싱과 스레드 하이재킹 { #thread-hijacking }

**스레드 하이재킹**은 이미 오가고 있는 진짜 이메일 대화에 공격자가 끼어드는 수법입니다. 받는 사람 입장에서는 "어제 주고받던 그 메일의 답장"이라 의심하기 어렵습니다.

1. **초기 침투 및 맥락 수집:** 보안이 약한 협력업체나 내부 직원의 메일 계정을 먼저 탈취합니다.
2. **LLM 기반 맥락 학습:** 탈취한 사서함에서 최근 송장(Invoice), 프로젝트 일정, 계약서 관련 대화를 뽑아 LLM에 넣고, 보낸 사람의 말투·호칭·자주 쓰는 표현(예: 호주식 "Cheers", "No worries")을 흉내 냅니다.
3. **믿을 만한 답장 발송:** 진행 중인 실제 대화에 "계좌가 바뀌었습니다, 이번 송장부터는 새 계좌로 부탁드립니다" 같은 답장을 자연스럽게 끼워 넣습니다.

!!! example "왜 위험한가: BEC(비즈니스 이메일 침해)"
    이렇게 송금 계좌를 바꾸게 하는 사기를 <strong>BEC(Business Email Compromise)</strong>라고 합니다. 악성 첨부파일도, 이상한 링크도 없는 '평범한 업무 메일'이라 메일 보안 장비가 잡기 어렵습니다. 그래서 **계좌 변경 요청은 메일이 아니라 미리 알고 있는 전화번호로 확인**하는 절차가 가장 효과적인 방어입니다.

### 2.2. 이메일 보안 게이트웨이(SEG) 우회 기법 { #seg-evasion }

<strong>SEG(Secure Email Gateway)</strong>는 메일이 받은편지함에 도착하기 전에 악성 링크·첨부파일을 검사하는 장비입니다. 공격자는 이 검사를 피하려고 다음과 같은 방법을 씁니다.

| 기법 | 어떻게 피하나 | 방어 포인트 |
|---|---|---|
| **Quishing (QR코드 피싱)** | 악성 URL을 글자가 아닌 이미지·PDF 안의 QR코드로 숨김. URL 필터가 글자를 못 읽고, 직원은 보안 통제가 약한 **개인 스마트폰**으로 스캔 | QR 이미지 분석 기능, "메일 속 QR로 로그인하지 않기" 교육 |
| **안티봇(Anti-Bot) & 동적 미끼** | Cloudflare Turnstile 같은 CAPTCHA로 보안 업체의 자동 검사기를 막고, 데이터센터 IP·헤드리스 브라우저(화면 없는 자동화 브라우저)가 오면 정상 사이트로 돌려보냄 | 클릭 시점 재검사(Time-of-click), 사용자 신고 버튼 |
| **정상 서비스 악용** | 피싱 링크를 SharePoint, Google Docs, Dropbox 같은 믿을 만한 도메인 뒤에 둠 | 도메인 평판만 믿지 않기 |

### 2.3. 실시간 딥페이크 Vishing과 헬프데스크 기만 { #deepfake-vishing }

**Vishing**은 Voice + Phishing, 즉 전화로 하는 피싱입니다.

1. 공격자는 유튜브, 링크드인 영상, 음성사서함 안내 멘트 등에서 목표 인물의 **짧은 음성**을 모읍니다. 최근 음성 합성 기술은 몇십 초 분량만으로도 그럴듯한 목소리를 만들어 냅니다.
2. **발신번호를 바꿔(스푸핑)** 내부 번호나 본인 휴대폰 번호처럼 보이게 하고 IT 헬프데스크에 전화합니다.
3. 공항·도로 같은 **배경 소음**을 깔아 합성 음성의 어색함을 감추고, "지금 출장 중인데 급하다"며 압박합니다.
4. 목표는 **기존 MFA 초기화**나 **임시 액세스 패스(TAP, Temporary Access Pass)** 발급입니다. TAP은 MFA 기기를 잃어버린 직원이 새 기기를 등록할 수 있게 해 주는 Entra ID의 임시 비밀번호인데, 공격자 손에 들어가면 공격자 기기가 '정식 MFA 기기'로 등록됩니다.

!!! warning "헬프데스크는 '사람 MFA'다"
    아무리 강한 MFA를 써도, 헬프데스크가 전화 한 통에 MFA를 초기화해 주면 소용이 없습니다. 헬프데스크 절차가 곧 MFA의 일부라고 생각해야 합니다(4.3절).

---

## 3. MFA를 무력화하는 신원 탈취 기술 해부 (Protocol Layer) { #protocol-layer }

### 3.1. AiTM (Adversary-in-the-Middle) 역방향 프록시 { #aitm }

<strong>역방향 프록시(Reverse Proxy)</strong>는 원래 웹 서버 앞에서 요청을 대신 받아 전달해 주는 정상적인 기술입니다. AiTM 피싱 키트는 이걸 악용해 **피해자와 진짜 로그인 서버(IdP) 사이에 투명하게 끼어들어**, 로그인 과정 전체를 실시간으로 중계합니다.

![AiTM 흐름. 피해자가 피싱 링크를 누르면 AiTM 프록시가 진짜 로그인 서버의 화면을 받아 주소만 바꿔 보여 준다. 피해자가 입력한 아이디, 비밀번호, MFA 승인은 모두 진짜 서버로 그대로 전달되고, 진짜 서버가 발급한 세션 쿠키를 프록시가 복사해 탈취한다. 이후 공격자는 주거용 프록시 IP에서 훔친 쿠키로 접속하며, 비밀번호와 MFA를 다시 묻지 않는다.](figures/aitm-flow.svg)

그림의 핵심은 **⑩번**입니다. 피해자는 진짜 비밀번호를 넣고 진짜 MFA를 승인했기 때문에, 진짜 서버는 정상적으로 세션 쿠키를 발급합니다. 프록시는 그 쿠키를 피해자에게 넘겨주기 전에 **복사**해 둡니다. 피해자는 ⑪번에서 진짜 Microsoft 365 화면으로 넘어가니 아무것도 눈치채지 못합니다.

**탈취 대상이 되는 대표 쿠키·토큰**

| 플랫폼 | 쿠키·토큰 이름 | 의미 |
|---|---|---|
| Microsoft Entra ID | `ESTSAUTH`, `ESTSAUTHPERSISTENT`, OAuth 액세스/리프레시 토큰 | 로그인 세션 쿠키와 API 토큰 |
| Okta | `sid`, `idx` | Okta 세션 쿠키 |
| Google | `SID`, `HSID`, `SSID` 등 | Google 계정 세션 쿠키 |

**공격 인프라의 2단 구조 (2-Tier)**

| 단계 | 역할 | 어디서 오나 |
|---|---|---|
| **Tier 1 (키트 중계)** | 피싱 페이지를 띄우고 로그인을 중계하며 쿠키를 탈취 | 클라우드 VPS → **데이터센터 ASN** (예: M247, DigitalOcean) |
| **Tier 2 (오퍼레이터 콘솔)** | 훔친 쿠키로 실제 메일함을 열람·조작 | 피해자 국가의 **주거용 프록시** → 가정용 통신사 ASN (예: 호주라면 Telstra, Optus) |

공격자가 Tier 2에서 주거용 프록시를 쓰는 이유는 "호주 직원이 호주 가정 인터넷에서 접속한 것처럼" 보이게 하려는 것입니다. 하지만 이 구조 때문에 **탐지 신호**가 생깁니다.

!!! danger "핵심 탐지 신호: Cross-Tier ASN Pivot"
    <strong>같은 세션(SessionId)</strong>이 몇 분 만에 **데이터센터 ASN → 주거용 ASN**으로 바뀌고, 브라우저·OS까지 달라진다면 AiTM 토큰 재사용을 강하게 의심해야 합니다. 정상 사용자가 몇 분 사이에 클라우드 서버에서 집으로 '이동'하며 운영체제까지 바꾸는 일은 거의 없기 때문입니다.

### 3.2. OAuth 디바이스 코드 피싱 { #device-code-phishing }

스마트 TV나 회의실 장비처럼 키보드·브라우저가 불편한 기기는 <strong>디바이스 코드 흐름(Device Authorization Grant, RFC 8628)</strong>으로 로그인합니다. TV에 "microsoft.com/devicelogin 에서 코드 ABCD-1234를 입력하세요"라고 뜨고, 사용자가 휴대폰으로 그 코드를 입력하면 TV가 로그인되는 방식이죠. 완전히 정상적인 표준입니다. 공격자는 이 흐름에서 **'TV' 자리에 자기 스크립트를 넣습니다.**

![디바이스 코드 피싱 흐름. 공격자 스크립트가 Microsoft Entra ID에 디바이스 코드를 요청해 ABCD-1234를 받고, 토큰이 나왔는지 계속 확인한다. 공격자는 피해자에게 microsoft.com/devicelogin에서 코드를 입력하라는 피싱 메일을 보낸다. 피해자가 진짜 Microsoft 사이트에서 로그인과 MFA를 마치면, 토큰이 공격자에게 발급된다. URL 필터와 FIDO2 모두 진짜 도메인이라 통과한다.](figures/device-code-flow.svg)

**왜 특히 위험한가**

- 피해자는 <strong>진짜 공식 도메인(`microsoft.com/devicelogin`)</strong>에 접속합니다. URL 필터도, 피해자의 눈도 속지 않은 것처럼 느낍니다.
- 로그인은 진짜 사이트에서 일어나므로 **FIDO2 보안키도 정상 통과**합니다. FIDO2는 "가짜 사이트"를 막는 기술이지 "진짜 사이트에서 남의 기기를 승인하는 것"까지 막지는 못합니다.
- 코드는 보통 15분 정도만 유효해서, 공격자는 "Teams 회의 참가 코드" 같은 핑계로 **지금 바로** 입력하게 유도합니다.

!!! tip "가장 확실한 방어"
    대부분의 직원은 디바이스 코드 로그인을 쓸 일이 없습니다. Entra 조건부 액세스의 **인증 흐름(Authentication flows)** 조건으로 Device code flow를 전사 차단하고, 회의실 장비처럼 꼭 필요한 기기만 별도 그룹으로 예외를 주세요(4.2절).

### 3.3. 침투 직후 지속성 확보 (Post-Compromise Persistence) { #persistence }

훔친 세션 쿠키는 언젠가 만료됩니다. 그래서 공격자는 들어오자마자 **나중에도 다시 들어올 수 있는 장치**를 만들어 둡니다. 이것을 <strong>지속성(Persistence)</strong>이라고 합니다.

| 수법 | 무엇을 하나 | 왜 위험한가 | ATT&CK |
|---|---|---|---|
| **악성 보조 MFA 등록** | 공격자의 Authenticator 앱이나 인터넷 전화번호를 피해자 계정의 MFA 수단으로 추가 | 비밀번호만 다시 알아내면 공격자 폰으로 MFA 통과 | T1556.006 |
| **불량 기기 등록 (Rogue Device)** | 공격자 기기를 Entra ID에 회사 기기처럼 등록 | 그 기기가 PRT를 받아 여러 앱에 자동 로그인 | T1098.005 |
| **은밀한 사서함 규칙** | `invoice`, `wire`, `security`, `phishing` 같은 단어가 든 메일을 자동으로 '읽음' 처리하고 `RSS Feeds`, `Deleted Items` 같은 잘 안 보는 폴더로 이동 | 거래처의 "계좌 바뀐 거 맞나요?" 확인 메일이나 보안팀 경고를 피해자가 못 보게 숨김 | T1564.008 |
| **OAuth 앱 동의** | 피해자 이름으로 악성 앱에 "메일 읽기" 권한을 승인 | 비밀번호를 바꿔도 앱 권한은 그대로 남음 | T1528 |

---

## 4. 블루팀 예방 아키텍처 (Preventive Engineering) { #prevention }

### 4.1. 피싱 저항형 MFA: FIDO2 / WebAuthn / 패스키 { #fido2 }

**FIDO2**는 비밀번호 대신 **공개키 암호**로 로그인하는 표준이고, 브라우저 쪽 규격이 **WebAuthn**, 이를 쓰기 쉽게 만든 것이 <strong>패스키(Passkey)</strong>입니다. 하드웨어 보안키(YubiKey 등), Windows Hello, 휴대폰 패스키가 모두 여기에 해당합니다.

핵심은 <strong>출처 바인딩(Origin Binding)</strong>입니다.

![FIDO2 출처 바인딩. 진짜 사이트 login.microsoftonline.com에 접속하면 브라우저가 origin을 서명할 데이터에 넣고, 이 도메인용 패스키가 있으므로 서명에 성공해 로그인된다. 피싱 사이트 login-m365-auth[.]com에 접속하면 origin이 피싱 도메인으로 들어가고, 이 도메인용 패스키가 없으므로 서명할 수 없어 프록시가 중계할 것이 없다.](figures/fido2-origin-binding.svg)

1. 패스키는 등록할 때 **어떤 도메인용인지**가 함께 저장됩니다. (예: `login.microsoftonline.com` 전용)
2. 사용자가 피싱 사이트(`login-m365-auth[.]com`)에서 로그인하려 하면, **브라우저가 주소창의 실제 도메인을 서명할 데이터(`clientDataJSON`)에 직접 넣습니다.** 이 값은 웹페이지가 마음대로 바꿀 수 없습니다.
3. 보안키·패스키는 이 도메인용 키가 없으니 서명을 만들지 않습니다. 설령 어떤 식으로 서명이 만들어지더라도, 진짜 서버가 `origin` 값이 자기 도메인이 아님을 보고 거부합니다.

즉 **사람은 비슷한 주소에 속아도, 브라우저와 보안키는 속지 않습니다.** 그래서 FIDO2는 AiTM을 구조적으로 막습니다. 다만 3.2절의 디바이스 코드 피싱은 진짜 사이트에서 일어나므로 FIDO2만으로는 못 막는다는 점을 기억하세요.

### 4.2. 토큰 보호와 조건부 액세스 { #token-protection }

| 통제 | 무엇을 하나 | 막아 주는 공격 | 알아 둘 한계 |
|---|---|---|---|
| **토큰 보호 (Token Protection)** | 토큰을 발급받은 <strong>기기의 하드웨어 키(TPM)</strong>와 암호학적으로 묶음. 훔친 토큰을 다른 PC에 넣어도 그 기기 키가 없어 거부됨 | 토큰 재사용 | 지원 플랫폼·앱이 제한적(주로 등록된 Windows 기기의 네이티브 앱부터 지원). 도입 전 Microsoft 최신 지원 범위 확인 필요 |
| **준수 기기 요구 (Require compliant device)** | Intune 같은 MDM에 등록되고 보안 기준을 만족한 회사 기기에서만 토큰 발급 | 공격자의 프록시 서버·개인 PC에서의 접속 | 개인 기기(BYOD) 정책을 따로 설계해야 함 |
| **Device code flow 차단** | 조건부 액세스의 **인증 흐름(Authentication flows)** 조건으로 디바이스 코드 로그인 차단 | 디바이스 코드 피싱 | 회의실 장비 등 꼭 필요한 기기는 별도 그룹으로 예외 |
| **지속적 액세스 평가 (CAE)** | 계정 비활성화·비밀번호 변경·세션 폐기 같은 중요한 사건이 생기면 지원 앱(Exchange, SharePoint, Teams 등)이 **거의 실시간으로** 토큰을 다시 확인 | 폐기된 토큰이 만료 때까지 계속 쓰이는 문제 | CAE를 지원하지 않는 앱은 기존 액세스 토큰이 만료될 때까지(보통 60~90분) 유효할 수 있음 |
| **피싱 저항형 MFA 강제** | 조건부 액세스의 <strong>인증 강도(Authentication strength)</strong>로 FIDO2·Windows Hello·인증서만 허용 | AiTM | 모든 직원에게 보안키·패스키 배포 계획 필요 |

### 4.3. 딥페이크 Vishing 및 헬프데스크 방어 통제 { #helpdesk-controls }

- **목소리는 신원 확인 수단이 아니다 (Zero Trust Voice):** 목소리, 사번, 생년월일, 직속 상사 이름처럼 **인터넷이나 OSINT로 알아낼 수 있는 정보**는 본인 확인에 쓰지 않습니다.
- **대역 외 검증 (OOB, Out-of-Band):** MFA 초기화 요청이 오면 ① 티켓 등록 → ② **헬프데스크가 HR 시스템에 등록된 번호로 직접 다시 전화**하거나 직속 매니저가 사내 메신저로 교차 승인 → ③ 필요하면 화상 통화로 신분증 대조. "전화 건 사람이 알려 준 번호"로 다시 거는 것은 검증이 아닙니다.
- **고위험 계정 분리:** 임원, 글로벌 관리자 계정의 MFA 초기화 권한은 일반 Tier 1 헬프데스크에서 빼고, 별도 승인 절차를 둡니다.
- **TAP 발급 모니터링:** Entra 감사 로그에서 TAP 발급과 신규 MFA 등록 이벤트를 경보로 걸어 둡니다.

!!! abstract "Part 1 한 줄 정리"
    AiTM은 **FIDO2**로, 디바이스 코드 피싱은 **Device code flow 차단**으로, 헬프데스크 기만은 **대역 외 검증 절차**로 막는다. 그리고 뚫렸을 때를 대비해 **토큰 보호·준수 기기·CAE**로 훔친 토큰의 가치를 떨어뜨린다.

---

## Part 2: 텔레메트리 분석, 탐지 룰 및 대응 (Deep Blue Layer) { #part-2 }

## 5. 신원 위협 탐지(ITDR) 핵심 텔레메트리 { #itdr-telemetry }

<strong>ITDR(Identity Threat Detection and Response)</strong>은 신원(계정·토큰·MFA)을 노리는 공격을 탐지하고 대응하는 분야입니다. SOC 분석가가 AiTM과 토큰 탈취를 추적할 때 가장 먼저 봐야 할 것은 **연결 가능한 식별자(Linkable Identifiers)**, 즉 여러 로그를 '같은 로그인'으로 묶어 주는 ID입니다.

!!! info "왜 SessionId가 핵심인가"
    Entra ID에서 한 번 로그인하면 그 로그인에서 이어지는 모든 토큰 갱신·앱 접속에 <strong>같은 `SessionId`</strong>가 붙습니다. 공격자가 피해자의 쿠키를 훔쳐 쓰면 **공격자의 접속에도 피해자의 `SessionId`가 그대로 찍힙니다.** 그래서 "한 SessionId 안에서 IP·ASN·브라우저가 갑자기 바뀌는 것"을 찾으면 토큰 재사용이 드러납니다.

| 플랫폼 | 핵심 로그 소스 | 꼭 봐야 할 필드 | 분석 포인트 |
|---|---|---|---|
| **Microsoft Entra ID** | `SigninLogs` (사용자가 직접 한 로그인)<br>`AADNonInteractiveUserSignInLogs` (앱이 백그라운드로 토큰을 갱신한 기록)<br>`AuditLogs` (MFA 등록, 기기 등록 등 설정 변경) | `SessionId`, `UniqueTokenIdentifier`, `AutonomousSystemNumber`, `IPAddress`, `UserAgent`, `DeviceDetail.isCompliant`, `AuthenticationProtocol` | 같은 `SessionId`가 짧은 시간에 다른 ASN(데이터센터 → 주거용)이나 다른 OS·브라우저에서 쓰이는지 |
| **Okta** | System Log | `authenticationContext.externalSessionId`, `client.ipAddress`, `securityContext.asNumber`, `eventType` (`user.session.start`, `user.mfa.factor.activate`) | 같은 세션에서 IP·ASN 급변, 로그인 직후 새 MFA 팩터 등록 |
| **Exchange Online** | 통합 감사 로그 (Sentinel에서는 `OfficeActivity`) | `Operation` (`New-InboxRule`, `Set-InboxRule`), `Parameters` (`MoveToFolder`, `MarkAsRead`, `DeleteMessage`) | 수상한 로그인 후 10~30분 안에 숨김 규칙이 생겼는지 |

!!! warning "비대화형 로그를 빼먹지 마세요"
    공격자가 훔친 토큰으로 메일을 읽을 때는 사람이 로그인 화면을 거치지 않으므로, 기록이 `SigninLogs`가 아니라 <strong>`AADNonInteractiveUserSignInLogs`</strong>에 남는 경우가 많습니다. 두 테이블을 반드시 함께 보세요.

## 6. 실무 텔레메트리 및 탐지 룰 아티팩트 { #artifacts }

### 6.1. 가상 침해 로그 샘플 (Entra ID + Exchange Online) { #log-sample }

피해자(`alex.kim@corp.com.au`)가 AiTM 피싱에 당한 뒤 **① 데이터센터(Tier 1)에서 로그인 → ② 2분 뒤 주거용 프록시(Tier 2)에서 같은 `SessionId`로 토큰 재사용 → ③ 3분 뒤 악성 사서함 규칙 생성**으로 이어지는 예시입니다. (IP는 문서용 예약 대역을 썼고, 로그는 설명을 위해 핵심 필드만 남겨 단순화했습니다.)

```json
[
  {
    "TimeGenerated": "2026-12-11T01:10:05Z",
    "LogType": "SigninLogs",
    "UserPrincipalName": "alex.kim@corp.com.au",
    "SessionId": "99a8b7c6-4411-4e22-8899-aabbccddeeff",
    "IPAddress": "203.0.113.44",
    "AutonomousSystemNumber": 9009,
    "ASName": "M247 (cloud VPS)",
    "Location": "NL",
    "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    "DeviceIsCompliant": false,
    "ResultType": "0"
  },
  {
    "TimeGenerated": "2026-12-11T01:12:18Z",
    "LogType": "AADNonInteractiveUserSignInLogs",
    "UserPrincipalName": "alex.kim@corp.com.au",
    "SessionId": "99a8b7c6-4411-4e22-8899-aabbccddeeff",
    "IPAddress": "198.51.100.91",
    "AutonomousSystemNumber": 1221,
    "ASName": "Telstra (residential)",
    "Location": "AU",
    "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0",
    "DeviceIsCompliant": false,
    "ResultType": "0"
  },
  {
    "TimeGenerated": "2026-12-11T01:15:40Z",
    "LogType": "OfficeActivity",
    "UserId": "alex.kim@corp.com.au",
    "ClientIP": "198.51.100.91",
    "Operation": "New-InboxRule",
    "Parameters": [
      { "Name": "Name", "Value": "." },
      { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;wire;security" },
      { "Name": "MarkAsRead", "Value": "True" },
      { "Name": "MoveToFolder", "Value": "RSS Feeds" }
    ]
  }
]
```

**읽는 법: 세 개의 로그가 하나의 이야기가 됩니다**

| 단서 | 1번 로그 | 2번 로그 | 의미 |
|---|---|---|---|
| `SessionId` | `99a8…` | **같음** | 같은 로그인 세션이 이어진 것 |
| ASN | 9009 (M247, 데이터센터) | 1221 (Telstra, 가정용) | 2분 만에 데이터센터 → 가정집? |
| 국가 | NL | AU | 2분 만에 네덜란드 → 호주? |
| UserAgent | Windows / Chrome | **Linux / Firefox** | 운영체제와 브라우저가 통째로 바뀜 |
| 기기 준수 | false | false | 회사 관리 기기가 아님 |

그리고 3번 로그에서 **2번과 같은 IP**가 사서함 규칙을 만들었습니다. 규칙 이름은 `.`처럼 눈에 안 띄게 짓고, 송금·보안 관련 메일을 읽음 처리해 RSS 폴더로 숨깁니다. 전형적인 **AiTM → 토큰 재사용 → BEC 준비** 흐름입니다.

### 6.2. Microsoft Sentinel KQL 탐지 쿼리 { #kql }

<strong>KQL(Kusto Query Language)</strong>은 Microsoft Sentinel과 Defender에서 쓰는 검색 언어입니다. 위에서 아래로 데이터를 걸러 가는 방식(파이프 `|`)이라 Splunk SPL과 비슷하게 읽으면 됩니다.

#### ① 토큰 재사용 & Cross-Tier ASN Pivot 탐지 (AiTM 핵심 룰) { #kql-token-replay }

같은 `SessionId`가 30분 안에 서로 다른 ASN과 서로 다른 브라우저·OS에서 쓰였고, 그중 비관리 기기가 있는 경우를 찾습니다.

!!! info "원본 쿼리에서 고친 점"
    - `SigninLogs`의 `DeviceDetail`은 구조화된 값(dynamic)이지만 `AADNonInteractiveUserSignInLogs`에서는 문자열입니다. 두 테이블을 그대로 `union`하면 열 이름이 `DeviceDetail_dynamic`, `DeviceDetail_string`처럼 갈라져 원본의 `DeviceDetail.isCompliant`가 비어 버립니다. 그래서 테이블마다 먼저 같은 형태로 맞춘 뒤 합쳤습니다.
    - 원본의 `CompliantStates has "false"`는 기기 정보가 아예 비어 있는 경우(개인 PC 등)를 놓칩니다. "준수(true)가 아닌 값이 하나라도 있는가"로 바꿨습니다.

```kql
let lookback = 1h;
let Interactive = SigninLogs
    | where TimeGenerated > ago(lookback)
    | project TimeGenerated, UserPrincipalName, SessionId, ResultType,
              AutonomousSystemNumber, IPAddress, UserAgent,
              IsCompliant = tostring(DeviceDetail.isCompliant);
let NonInteractive = AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(lookback)
    | project TimeGenerated, UserPrincipalName, SessionId, ResultType,
              AutonomousSystemNumber, IPAddress, UserAgent,
              IsCompliant = tostring(parse_json(DeviceDetail).isCompliant);
union Interactive, NonInteractive
| where ResultType == "0"
| where isnotempty(SessionId)
| summarize
    DistinctASNs = dcount(AutonomousSystemNumber),
    ASNList = make_set(AutonomousSystemNumber),
    IPList = make_set(IPAddress),
    DistinctUAs = dcount(UserAgent),
    UAList = make_set(UserAgent),
    CompliantStates = make_set(IsCompliant),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by UserPrincipalName, SessionId
| where DistinctASNs >= 2 and DistinctUAs >= 2
| where datetime_diff('minute', LastSeen, FirstSeen) <= 30
| where array_length(set_difference(CompliantStates, dynamic(["true"]))) > 0
| project FirstSeen, LastSeen, UserPrincipalName, SessionId, ASNList, IPList, UAList, CompliantStates
```

| 단계 | 하는 일 |
|---|---|
| `let Interactive` / `let NonInteractive` | 두 로그인 테이블에서 필요한 열만 꺼내고, 기기 준수 여부를 같은 형식(문자열)으로 맞춤 |
| `union` | 두 테이블을 하나로 합침 |
| `ResultType == "0"` | 성공한 로그인만 (`0` = 성공) |
| `summarize ... by UserPrincipalName, SessionId` | **사용자 + 세션 단위**로 묶어 ASN 수, 브라우저 수, 기기 상태, 처음·마지막 시각을 계산 |
| `DistinctASNs >= 2 and DistinctUAs >= 2` | 네트워크와 브라우저가 **둘 다** 바뀐 세션만 |
| `datetime_diff(...) <= 30` | 30분 안에 일어난 변화만 |
| `set_difference(...)` | 준수 기기(`true`)가 아닌 접속이 하나라도 섞인 세션만 |

#### ② OAuth 디바이스 코드 로그인 탐지 { #kql-device-code }

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber,
          AppDisplayName, SessionId, Location
```

디바이스 코드 로그인은 **평소에 거의 없어야 정상**입니다. 결과가 나오면 ① 그 사용자가 회의실 장비나 CLI 도구(예: `az login --use-device-code`)를 실제로 쓰는 사람인지, ② 로그인 직후 같은 `SessionId`가 낯선 IP에서 쓰였는지 확인하세요. Device code flow를 차단했다면 이 쿼리는 "차단 정책이 실제로 지켜지는지" 확인하는 용도가 됩니다.

#### ③ 숨김 사서함 규칙 탐지 { #kql-inbox-rule }

```kql
OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend P = tostring(Parameters)
| where P has_any ("RSS Feeds", "RSS Subscriptions", "Conversation History", "Deleted Items")
     or (P has "MarkAsRead" and P has "True")
     or P has "DeleteMessage"
| project TimeGenerated, UserId, ClientIP, Operation, P
```

### 6.3. Splunk SPL 탐지 쿼리 (세션 탈취 + 악성 사서함 규칙 상관분석) { #spl }

!!! info "원본 쿼리에서 고친 점"
    원본은 로그인 로그와 Exchange 감사 로그를 `SessionId`로 묶었는데, Exchange의 사서함 규칙 이벤트에는 Entra 로그인과 같은 `SessionId`가 들어 있지 않아서 둘이 연결되지 않습니다. 또 `asn_count >= 2 OR 사서함 규칙`이라는 조건은 평범한 규칙 하나만 만들어도 경보가 울립니다. 아래는 **사용자 + 시간 범위**로 묶고, "세션 이상 **그리고** 사서함 규칙"이 둘 다 있을 때만 경보하도록 고친 버전입니다.

```spl
(index=azure sourcetype="azure:aad:signin") OR
(index=o365 sourcetype="o365:management:activity" Operation IN ("New-InboxRule","Set-InboxRule"))
earliest=-1h
| eval user=lower(coalesce(userPrincipalName, UserPrincipalName, UserId))
| eval is_signin=if(sourcetype=="azure:aad:signin", 1, 0)
| eval asn=coalesce(autonomousSystemNumber, AutonomousSystemNumber)
| eval ua=coalesce(userAgent, UserAgent)
| stats dc(eval(if(is_signin==1, asn, null()))) as asn_count,
        dc(eval(if(is_signin==1, ua, null()))) as ua_count,
        values(eval(if(is_signin==1, asn, null()))) as asns,
        sum(eval(if(is_signin==0, 1, 0))) as rule_count,
        values(Parameters{}.Value) as rule_values
        by user
| where asn_count>=2 AND ua_count>=2 AND rule_count>=1
| table user, asn_count, asns, ua_count, rule_count, rule_values
```

!!! warning "필드 이름은 환경마다 다릅니다"
    Splunk에서 Entra 로그를 어떤 애드온으로 수집하느냐에 따라 인덱스·소스타입·필드 이름(`userPrincipalName` vs `properties.userPrincipalName` 등)이 다릅니다. 위 쿼리는 **구조**를 보여 주는 예시이므로, 자기 환경에서 `| head 5`로 실제 필드 이름을 먼저 확인한 뒤 맞춰 쓰세요.

### 6.4. Sigma 룰 — 은밀한 악성 사서함 규칙 탐지 { #sigma }

!!! info "원본 룰에서 고친 점"
    날짜 형식을 최신 규격(`YYYY-MM-DD`)으로, 태그를 최신 표기(`attack.defense-evasion`)로 바꾸고 해당 기술 번호(`T1564.008`, Email Hiding Rules)를 추가했습니다. `DeleteMessage` 조건도 넣었습니다.

```yaml
title: Suspicious Exchange Online Inbox Rule Hiding Security or Financial Emails
id: 3f8e1a2b-9c4d-4f5e-8a1b-2c3d4e5f6a7b
status: experimental
description: |
    Detects inbox rules that mark messages as read, delete them, or move them to
    rarely viewed folders such as RSS Feeds or Conversation History. Attackers
    commonly create these after an AiTM compromise to hide replies about payments
    or security alerts.
references:
    - https://attack.mitre.org/techniques/T1564/008/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.defense-evasion
    - attack.t1564.008
logsource:
    product: m365
    service: exchange
detection:
    selection_op:
        Operation:
            - 'New-InboxRule'
            - 'Set-InboxRule'
    selection_hide:
        Parameters|contains:
            - 'MarkAsRead'
            - 'DeleteMessage'
            - 'RSS Feeds'
            - 'RSS Subscriptions'
            - 'Conversation History'
            - 'Deleted Items'
    condition: selection_op and selection_hide
falsepositives:
    - Users filing newsletters or notifications into folders they rarely read
level: high
```

### 6.5. 오탐(False Positive) 튜닝 팁 { #fp-tuning }

| 오탐 원인 | 왜 걸리나 | 튜닝 방법 |
|---|---|---|
| **사내 Wi-Fi ↔ LTE/5G 전환** | 같은 세션에서 ASN이 바뀜 | 기기가 회사 관리(`isCompliant == true`)이고 브라우저·OS가 그대로면 정상 이동으로 보고 제외 |
| **회사 VPN 켜고 끄기** | VPN 출구 IP의 ASN으로 바뀜 | 회사 VPN 출구 IP 대역을 '신뢰 위치(Named location)'로 등록해 예외 |
| **같은 브라우저의 버전 업데이트** | UserAgent 문자열이 살짝 바뀜 | 버전 번호를 빼고 'OS + 브라우저 종류'만 비교 |
| **뉴스레터 정리 규칙** | `MarkAsRead` + 다른 폴더 이동 | 규칙의 키워드가 송금·보안 관련(`invoice`, `payment`, `bank`, `security`, `password`)인지, 직전에 수상한 로그인이 있었는지 함께 보기 |

!!! tip "세 가지가 겹치면 신뢰도가 크게 올라갑니다"
    **ASN 변경 + 브라우저·OS 변경 + 비관리 기기**가 한 세션에서 동시에 나타나면 정상 사용으로 설명하기가 매우 어렵습니다. 여기에 **로그인 직후 숨김 사서함 규칙이나 새 MFA 등록**까지 붙으면 즉시 대응 단계로 넘어가세요. 다만 어떤 조합도 100%는 아니므로, 아래 8장의 대응 전에 사용자에게 다른 채널(전화)로 확인하는 절차를 함께 두는 것이 좋습니다.

---

## 7. 실습 가이드 (Lab 2): AiTM 세션 탈취 로그 헌팅 { #lab-2 }

!!! danger "안전 수칙"
    이 실습은 실제 인증 서버에 아무것도 보내지 않습니다. 내 PC에서 <strong>가짜 로그(JSON 형태의 데이터)</strong>를 만들고, Python 탐지 스크립트로 침해 계정을 찾아내는 블루팀 분석 연습입니다.

### 실습 목표 { #lab-goal }

정상 사용자 2명(그중 1명은 네트워크 전환으로 오탐을 유발하는 경우)과 AiTM 침해 사용자 1명의 로그를 분석해, **침해 계정만 정확히 골라내고**, 이어서 **숨김 사서함 규칙과 연결**합니다.

### 사전 준비물 { #lab-prereqs }

Python 3만 있으면 됩니다. 추가 패키지는 필요 없습니다.

```bash
python3 --version
```

### Step 1: 탐지 스크립트 작성 (`lab2_itdr_hunt.py`) { #lab-step-1 }

```python
"""Lab 2: hunt for AiTM token replay in mock sign-in logs (benign, offline)."""
from collections import defaultdict
from datetime import datetime, timedelta

# 1. Mock sign-in logs: normal user, network switch (false-positive trap), AiTM victim
signins = [
    # [Normal] office network, managed laptop
    {"ts": "09:00:01", "user": "alice@corp.com", "sid": "S-101", "asn": 1221, "ua": "Win11/Chrome", "compliant": True},
    {"ts": "09:05:10", "user": "alice@corp.com", "sid": "S-101", "asn": 1221, "ua": "Win11/Chrome", "compliant": True},

    # [Normal, looks suspicious] managed laptop switches to a phone hotspot:
    # the ASN changes, but the device is managed and the browser is identical
    {"ts": "09:10:00", "user": "bob@corp.com", "sid": "S-202", "asn": 1221, "ua": "MacOS/Safari", "compliant": True},
    {"ts": "09:12:30", "user": "bob@corp.com", "sid": "S-202", "asn": 4804, "ua": "MacOS/Safari", "compliant": True},

    # [AiTM compromise] cloud VPS (ASN 9009) sign-in, then 2 minutes later the same
    # session from a residential proxy (ASN 1221) with a different OS/browser, unmanaged
    {"ts": "09:15:00", "user": "alex.kim@corp.com", "sid": "S-999", "asn": 9009, "ua": "Win10/Chrome", "compliant": False},
    {"ts": "09:17:15", "user": "alex.kim@corp.com", "sid": "S-999", "asn": 1221, "ua": "Linux/Firefox", "compliant": False},
]

# Mock Exchange audit events (inbox rules)
mailbox_events = [
    {"ts": "09:40:00", "user": "alice@corp.com", "op": "New-InboxRule",
     "params": {"From": "newsletter@shop.example", "MoveToFolder": "Newsletters"}},
    {"ts": "09:20:40", "user": "alex.kim@corp.com", "op": "New-InboxRule",
     "params": {"SubjectOrBodyContainsWords": ["invoice", "wire", "security"],
                "MarkAsRead": True, "MoveToFolder": "RSS Feeds"}},
]

HIDE_FOLDERS = {"RSS Feeds", "RSS Subscriptions", "Deleted Items", "Conversation History", "Archive"}


def t(hhmmss):
    return datetime.strptime(hhmmss, "%H:%M:%S")


# 2. Group sign-ins by SessionId
sessions = defaultdict(lambda: {"user": "", "asns": set(), "uas": set(),
                                "compliant": set(), "first": None, "last": None})
for log in signins:
    s = sessions[log["sid"]]
    s["user"] = log["user"]
    s["asns"].add(log["asn"])
    s["uas"].add(log["ua"])
    s["compliant"].add(log["compliant"])
    ts = t(log["ts"])
    s["first"] = ts if s["first"] is None else min(s["first"], ts)
    s["last"] = ts if s["last"] is None else max(s["last"], ts)

print("=== Step 1: SessionId correlation ===")
suspects = {}
for sid, d in sessions.items():
    asn_changed = len(d["asns"]) >= 2
    ua_changed = len(d["uas"]) >= 2
    unmanaged = False in d["compliant"]
    within_30m = (d["last"] - d["first"]) <= timedelta(minutes=30)
    if asn_changed and ua_changed and unmanaged and within_30m:
        suspects[d["user"]] = d
        print(f"[HIGH] Possible token replay (AiTM): {d['user']} ({sid})")
        print(f"       ASNs={sorted(d['asns'])}  UAs={sorted(d['uas'])}")
    elif asn_changed:
        print(f"[INFO] {d['user']} ({sid}): ASN changed, but managed device and same browser -> filtered out")
    else:
        print(f"[OK]   {d['user']} ({sid}): nothing unusual")

# 3. Did a hiding inbox rule follow within 30 minutes of the suspicious session?
print("\n=== Step 2: inbox rule correlation ===")
for ev in mailbox_events:
    p = ev["params"]
    hides = p.get("MarkAsRead") is True or p.get("MoveToFolder") in HIDE_FOLDERS
    d = suspects.get(ev["user"])
    if d and hides and timedelta(0) <= t(ev["ts"]) - d["last"] <= timedelta(minutes=30):
        gap = int((t(ev["ts"]) - d["last"]).total_seconds() // 60)
        print(f"[CRITICAL] {ev['user']}: hiding inbox rule {gap} min after token replay")
        print(f"           keywords={p.get('SubjectOrBodyContainsWords')}  folder={p.get('MoveToFolder')}")
        print("           Action: disable account, revoke sessions, remove rogue MFA/devices, delete rule")
    else:
        print(f"[OK]   {ev['user']}: {ev['op']} -> folder '{p.get('MoveToFolder')}' (not linked to a suspicious session)")
```

**코드 구조 이해하기**

| 부분 | 하는 일 | 실제 SOC에서는 |
|---|---|---|
| `signins` 목록 | 로그인 로그 6건 (사용자 3명) | `SigninLogs` + `AADNonInteractiveUserSignInLogs` |
| `mailbox_events` 목록 | 사서함 규칙 생성 2건 | `OfficeActivity` |
| `sessions` 묶기 | SessionId별로 ASN·브라우저·기기 상태·시간을 모음 | KQL의 `summarize ... by SessionId` |
| Step 1 판정 | ASN 변경 + 브라우저 변경 + 비관리 기기 + 30분 이내 → HIGH | 6.2절 ① 쿼리 |
| Step 2 판정 | HIGH 사용자에게 30분 안에 숨김 규칙이 생겼으면 → CRITICAL | 6.3절 SPL 상관분석 |

### Step 2: 실행 { #lab-step-2 }

```bash
python3 lab2_itdr_hunt.py
```

### Step 3: 실행 결과와 분석 { #lab-step-3 }

실제로 실행하면 다음과 같이 출력됩니다.

```text
=== Step 1: SessionId correlation ===
[OK]   alice@corp.com (S-101): nothing unusual
[INFO] bob@corp.com (S-202): ASN changed, but managed device and same browser -> filtered out
[HIGH] Possible token replay (AiTM): alex.kim@corp.com (S-999)
       ASNs=[1221, 9009]  UAs=['Linux/Firefox', 'Win10/Chrome']

=== Step 2: inbox rule correlation ===
[OK]   alice@corp.com: New-InboxRule -> folder 'Newsletters' (not linked to a suspicious session)
[CRITICAL] alex.kim@corp.com: hiding inbox rule 3 min after token replay
           keywords=['invoice', 'wire', 'security']  folder=RSS Feeds
           Action: disable account, revoke sessions, remove rogue MFA/devices, delete rule
```

| 사용자 | 결과 | 이유 |
|---|---|---|
| alice | 정상 | 같은 네트워크, 같은 브라우저, 회사 기기. 뉴스레터 정리 규칙도 수상한 세션과 무관 |
| bob | **오탐으로 걸러짐** | ASN은 바뀌었지만 회사 관리 기기이고 브라우저가 그대로 → 핫스팟 전환 |
| alex.kim | **CRITICAL** | 데이터센터 → 가정용 ASN, Windows/Chrome → Linux/Firefox, 비관리 기기, 그리고 3분 뒤 송금·보안 메일을 숨기는 규칙 |

### Step 4: 직접 바꿔 보기 (과제) { #lab-step-4 }

1. bob의 두 번째 로그를 `"ua": "Linux/Firefox", "compliant": False`로 바꾸고 다시 실행해 보세요. 어떤 결과가 나오나요? 이것이 현실에서 "진짜 침해"와 어떻게 구분될 수 있을지 생각해 보세요.
2. alex.kim의 사서함 규칙 시각을 `"09:55:00"`으로 바꾸면 CRITICAL이 사라집니다. 왜일까요? 30분 기준을 60분으로 늘리면 어떤 장단점이 있을까요?
3. `mailbox_events`에 `"op": "Set-InboxRule"`, `"params": {"DeleteMessage": True}` 같은 이벤트를 추가하고, `hides` 조건을 고쳐서 탐지되게 만들어 보세요.

---

## 8. 침해 발생 시 SOC 초동 대응 플레이북 { #containment }

AiTM이나 디바이스 코드 피싱 침해가 확인되면 **비밀번호 변경만으로는 절대 충분하지 않습니다.** 공격자는 비밀번호가 아니라 **토큰**과 **지속성 장치**를 가지고 있기 때문입니다.

!!! info "원본 순서에서 바꾼 점"
    원본은 "세션 폐기 → MFA 제거 → 비밀번호 변경" 순서였습니다. 하지만 공격자가 비밀번호를 알고 몰래 등록한 MFA까지 갖고 있다면, 세션을 끊은 직후 **다시 로그인할 수 있는 틈**이 생깁니다. 그래서 먼저 **계정 로그인 자체를 막고** 정리한 뒤, 마지막에 다시 여는 순서로 바꿨습니다.

| 순서 | 조치 | 예시 (Microsoft Graph PowerShell / Exchange Online PowerShell) | 왜 |
|---|---|---|---|
| 1 | **계정 로그인 차단** | `Update-MgUser -UserId $upn -AccountEnabled:$false` | 정리하는 동안 공격자가 새로 로그인하지 못하게 |
| 2 | **모든 세션·리프레시 토큰 폐기** | `Revoke-MgUserSignInSession -UserId $upn` | 훔친 쿠키·토큰 무효화. CAE를 지원하지 않는 앱의 액세스 토큰은 만료(보통 60~90분)까지 남을 수 있음 |
| 3 | **악성 MFA 수단·불량 기기 제거** | `Get-MgUserAuthenticationMethod -UserId $upn`, `Get-MgUserRegisteredDevice -UserId $upn`로 침해 시점 이후 추가된 것 확인 후 삭제 | 공격자의 '예비 열쇠' 제거 |
| 4 | **비밀번호 재설정** | 강한 임시 비밀번호로 변경 후 다음 로그인 시 변경 강제 | 공격자가 아는 비밀번호 무효화 |
| 5 | **지속성 흔적 청소** | `Get-InboxRule -Mailbox $upn` → `Remove-InboxRule`, `Get-Mailbox $upn`의 `ForwardingSmtpAddress`·`DeliverToMailboxAndForward` 값으로 외부 전달 설정 확인, 엔터프라이즈 앱 동의(OAuth Consent) 철회 | 비밀번호를 바꿔도 남는 장치 제거 |
| 6 | **피해 범위 조사 (BEC·2차 확산)** | 침해 시간 동안 보낸 메일(`Sent Items`), 열람·다운로드한 SharePoint/OneDrive 파일을 감사 로그에서 추출 | 거래처·동료에게 보낸 사칭 메일을 빨리 알리고 막기 위해 |
| 7 | **계정 재활성화 + 피싱 저항형 MFA 재등록** | 본인 확인(대역 외 검증) 후 FIDO2/패스키 등록, 1~2주 강화 모니터링 | 같은 수법으로 다시 당하지 않게 |

!!! tip "SOAR로 자동화한다면"
    1~2단계(차단과 세션 폐기)는 고신뢰 탐지가 울리면 **자동으로**, 3~7단계는 분석가가 확인한 뒤 실행하는 **Human-in-the-loop** 구조가 일반적입니다. 자동 차단은 빠르지만 오탐이면 정상 직원의 업무를 막기 때문입니다.

!!! abstract "Part 2 한 줄 정리"
    **SessionId로 묶고 → ASN·브라우저·기기 상태가 한꺼번에 바뀌는지 보고 → 직후 사서함 규칙·MFA 등록이 있는지 확인**한다. 침해가 확인되면 **막고 → 끊고 → 예비 열쇠 제거 → 비밀번호 → 흔적 청소 → 범위 조사 → 다시 연다.**

---

## 9. 마무리 점검: 실무 시나리오 퀴즈 { #quiz }

**Q1. 직원이 SMS OTP와 앱 푸시(숫자 일치) MFA를 모두 쓰고 있었는데도 AiTM 역방향 프록시 공격에 계정을 탈취당했습니다. 이를 암호학적으로 막을 수 있는 가장 효과적인 MFA 방식과 그 원리는?**

- A) SMS 코드를 6자리에서 8자리로 늘린다.
- B) FIDO2 / WebAuthn(패스키)을 도입한다. 브라우저가 접속 도메인(`origin`)을 서명 데이터에 넣으므로 피싱 도메인에서는 서명이 나오지 않는다.
- C) 비밀번호 변경 주기를 30일로 줄인다.
- D) 로그인할 때 보안 질문(어머니 성함 등)을 3개 추가한다.

**Q2. Entra ID 로그에서 `SessionId`가 같은데 2분 만에 ASN이 `M247`(데이터센터)에서 `Telstra`(가정용)로 바뀌고, `UserAgent`도 `Windows/Chrome`에서 `Linux/Firefox`로 바뀌었습니다. 기기는 둘 다 비관리 기기입니다. 이 현상이 강하게 시사하는 공격은?**

- A) 단순 무차별 대입 공격(Brute Force)
- B) 직원의 정상적인 사내 Wi-Fi → 5G 전환
- C) AiTM 2단 인프라를 이용한 세션 토큰 탈취 및 재사용(Token Replay)
- D) SQL 인젝션 공격

**Q3. AiTM 침해가 확인된 계정에 대해 주니어 분석가가 '비밀번호 변경'만 하고 티켓을 닫았습니다. 이 대응이 치명적으로 불완전한 이유는?**

- A) 이미 탈취된 세션 토큰이 바로 무효화되지 않을 수 있고, 공격자가 몰래 등록한 MFA 기기나 숨김 사서함 규칙이 그대로 남아 다시 들어올 수 있기 때문이다.
- B) 비밀번호를 바꾸면 메일 서버가 자동으로 재부팅되기 때문이다.
- C) 비밀번호 변경은 감사 로그에 남지 않기 때문이다.
- D) FIDO2 보안키가 자동으로 초기화되기 때문이다.

**Q4. 회사가 전 직원에게 FIDO2 보안키를 배포했습니다. 그런데도 한 직원이 "Teams 회의 코드를 microsoft.com/devicelogin 에 입력해 달라"는 메일에 속아 계정을 탈취당했습니다. 가장 효과적인 추가 대책은?**

- A) FIDO2 보안키를 더 비싼 모델로 바꾼다.
- B) 조건부 액세스의 인증 흐름 조건으로 Device code flow를 차단하고, 꼭 필요한 기기만 예외로 둔다.
- C) microsoft.com 도메인을 URL 필터에서 차단한다.
- D) 직원에게 비밀번호를 더 길게 만들라고 안내한다.

**Q5. 헬프데스크에 CFO 목소리로 전화가 와서 "출장 중에 폰을 잃어버렸다, MFA를 초기화해 달라"고 합니다. 발신번호도 CFO 휴대폰 번호로 떠 있습니다. 가장 적절한 대응은?**

- A) 목소리와 발신번호가 맞으니 바로 초기화한다.
- B) 사번과 생년월일을 물어보고 맞으면 초기화한다.
- C) 전화를 끊고, HR 시스템에 등록된 번호로 직접 다시 걸거나 직속 매니저의 교차 승인을 받는 대역 외 검증 후 처리한다. 임원 계정이면 별도 승인 절차로 넘긴다.
- D) 임시 액세스 패스(TAP)를 문자로 보내 준다.

??? success "정답 및 해설 (펼치기)"
    **Q1 정답: B**
    FIDO2/WebAuthn의 출처 바인딩은 사용자가 피싱 사이트에 속더라도 브라우저와 보안키가 도메인 불일치를 확인해 서명을 만들지 않으므로, AiTM 프록시가 중계할 것이 없습니다.
    *오답 풀이:* A·C·D는 모두 사용자가 피싱 사이트에 입력하면 그대로 중계될 수 있는 정보입니다.

    **Q2 정답: C**
    데이터센터(Tier 1 키트 중계)에서 가정용 프록시(Tier 2 오퍼레이터)로 같은 세션이 옮겨 가며 OS·브라우저까지 바뀌는 것은 전형적인 AiTM 토큰 재사용 패턴입니다.
    *오답 풀이:* B는 회사 관리 기기에서 같은 브라우저로 일어나는 것이 보통입니다. A와 D는 세션 재사용과 관계가 없습니다.

    **Q3 정답: A**
    공격자는 비밀번호가 아니라 토큰과 지속성 장치를 갖고 있습니다. 대응은 **로그인 차단 → 세션 폐기 → 악성 MFA·기기 제거 → 비밀번호 재설정 → 사서함 규칙·OAuth 앱 정리 → 피해 범위 조사 → 재활성화** 순서로 완료해야 합니다.
    *오답 풀이:* B·C·D는 사실이 아닙니다.

    **Q4 정답: B**
    디바이스 코드 피싱은 피해자가 진짜 Microsoft 사이트에서 로그인하므로 FIDO2도 정상 통과합니다. 흐름 자체를 막는 것이 가장 확실합니다.
    *오답 풀이:* A는 원리상 효과가 없습니다. C는 정상 업무를 마비시킵니다. D는 비밀번호와 무관한 공격입니다.

    **Q5 정답: C**
    목소리와 발신번호는 모두 위조될 수 있고, 사번·생년월일은 OSINT로 알아낼 수 있습니다. 공격자가 통제하지 못하는 채널로 다시 확인하는 것이 핵심입니다.
    *오답 풀이:* A·B는 딥페이크와 스푸핑에 그대로 뚫립니다. D는 공격자에게 MFA 등록 권한을 넘겨주는 것과 같습니다.

## 부록 A. 용어집 { #glossary }

| 용어 | 쉬운 설명 |
|---|---|
| **AiTM (Adversary-in-the-Middle)** | 피해자와 진짜 서버 사이에 끼어들어 로그인을 중계하며 세션 쿠키를 훔치는 공격 |
| **ASN** | IP 주소가 속한 통신사·회사를 나타내는 번호 |
| **BEC (Business Email Compromise)** | 거래처·임원을 사칭해 송금을 유도하는 이메일 사기 |
| **CAE (Continuous Access Evaluation)** | 계정 비활성화 같은 중요한 변화가 생기면 지원 앱이 거의 실시간으로 토큰을 다시 확인하는 기능 |
| **조건부 액세스 (Conditional Access)** | 조건(기기, 위치, 위험도 등)에 따라 로그인을 허용·차단하는 Entra 기능 |
| **디바이스 코드 흐름** | TV처럼 입력이 불편한 기기가 다른 기기에서 코드를 입력받아 로그인하는 OAuth 표준(RFC 8628) |
| **FIDO2 / WebAuthn / 패스키** | 공개키 암호와 출처 바인딩으로 피싱에 강한 로그인 방식 |
| **IdP** | 로그인을 처리하는 신원 확인 서버 (Entra ID, Okta 등) |
| **ITDR** | 신원(계정·토큰·MFA)을 노리는 공격을 탐지하고 대응하는 분야 |
| **KQL** | Microsoft Sentinel·Defender에서 쓰는 검색 언어 |
| **OOB (대역 외 검증)** | 요청이 들어온 채널이 아닌 다른 채널로 본인을 확인하는 것 |
| **PhaaS** | 피싱 키트를 구독형 서비스로 파는 것 |
| **PRT (Primary Refresh Token)** | Entra에 등록된 기기가 받는 기기용 마스터 토큰 |
| **Quishing** | QR코드를 이용한 피싱 |
| **SEG** | 메일이 도착하기 전에 악성 여부를 검사하는 이메일 보안 게이트웨이 |
| **SessionId** | 한 번의 로그인에서 이어지는 모든 활동에 붙는 세션 ID |
| **SOAR** | 보안 대응 절차를 자동화하는 플랫폼 |
| **TAP (Temporary Access Pass)** | MFA 기기를 새로 등록할 수 있게 해 주는 Entra의 임시 비밀번호 |
| **토큰 보호 (Token Protection)** | 토큰을 발급받은 기기의 하드웨어 키와 묶어 다른 기기에서 못 쓰게 하는 기능 |
| **토큰 재사용 (Token Replay)** | 훔친 세션 쿠키·토큰을 공격자 기기에서 다시 쓰는 것 |
| **Vishing** | 전화로 하는 피싱 |

## 부록 B. 강사용 진행 가이드 (90분) { #instructor-guide }

| 시간 | 내용 | 비고 |
|---|---|---|
| 00–10분 | 0장 용어, 1장 "Log in, not break in", 아파트 비유 | 용어 표를 먼저 같이 읽기 |
| 10–25분 | 2장 사회공학 (스레드 하이재킹, Quishing, 딥페이크 Vishing) | "우리 회사 헬프데스크는 어떻게 본인 확인하나?" 질문 |
| 25–45분 | 3장 AiTM·디바이스 코드·지속성 | AiTM 그림의 ⑩번에서 멈추고 "MFA는 성공했는데 왜 뚫렸나?" 토론 |
| 45–60분 | 4장 예방 (FIDO2, 조건부 액세스, 헬프데스크) | FIDO2가 디바이스 코드 피싱은 못 막는다는 점 강조 |
| 60–75분 | 5~6장 텔레메트리와 탐지 룰 | 6.1 로그 3건을 표로 함께 읽기 |
| 75–85분 | Lab 2 (Step 1~3) | Python만 있으면 됨. Step 4는 과제 |
| 85–90분 | 8장 대응 순서, 퀴즈 | Q3로 대응 순서 복습 |

## 참고 자료 { #references }

- [Microsoft Learn — Conditional Access: Authentication flows (device code flow)](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
- [Microsoft Learn — Token protection in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection)
- [Microsoft Learn — Continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation)
- [Microsoft Learn — Revoke-MgUserSignInSession](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.users.actions/revoke-mgusersigninsession)
- [Microsoft Security Blog — Storm-2372 conducts device code phishing campaign (2025-02)](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [IETF RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)
- [W3C — Web Authentication (WebAuthn)](https://www.w3.org/TR/webauthn-3/)
- [MITRE ATT&CK T1557 — Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/)
- [MITRE ATT&CK T1564.008 — Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/)
