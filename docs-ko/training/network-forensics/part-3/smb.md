---
title: "3.9강 — SMB: 버전, 명령, 세션의 흐름"
tags:
  - training
  - network-forensics
  - smb
  - windows
---

# 3.9강 — SMB: 버전, 명령, 세션의 흐름 { #smb }

!!! abstract "이번 회차의 범위"
    - SMB가 무엇이고, Windows 네트워크에서 왜 어디에나 있는지
    - SMB1에서 SMB 3.1.1까지의 버전(dialect)과 포트(445, 139), 그리고 협상(negotiate)에서 정해지는 것: 버전, 서명, 암호화 방식
    - 세션의 층: 연결 → 세션(SessionId, 계정) → 트리(TreeId, 공유) → 열린 파일(FileId)
    - SMB2/3의 명령 19개와, 조사자가 꼭 알아야 할 것: **CREATE가 열기·만들기·지우기 예약까지 한다**, 이름 바꾸기는 SET_INFO다
    - 연습 파일 서버에서 평범한 세션 하나를 tshark와 Zeek로 처음부터 끝까지 읽기(직접 실행)
    - 조건을 붙인 예: 암호화가 필수인 공유, SMB1로 접속하려는 시도(직접 실행)
    - 평소의 소음과 눈여겨볼 모양, 그리고 서버 쪽 이벤트(5140, 5145, 4624, 7045)
    - [변경됨] 서명 기본 요구, 게스트 접속 차단, SMB over QUIC, SMBv1의 퇴장

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 새벽(KST)에 얻었습니다. [3.8강](windows-domain-exchange.md)에서 만든 연습 네트워크(리눅스 네트워크 네임스페이스를 브리지 하나로 이은 것)에 파일 서버 `fs01`(`10.10.1.20`)을 하나 더 붙였어요. 파일 서버는 Samba 4.19.5의 `smbd`를 **도메인에 가입하지 않은 단독 서버**로 돌렸고, 사용자 PC `pc15`(`10.10.6.15`)에서는 Samba 4.19.5의 `smbclient`로 접속했습니다. 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2와 Zeek 9.0.1(공식 Docker 이미지)이에요. 공유, 파일, 계정, 비밀번호는 모두 연습용으로 지어낸 **(가상 사례)**&#8203;입니다. 도구가 찍는 시각은 UTC예요. 캡처의 첫 패킷은 2026-12-09 19:49:32 UTC, 한국 시각으로 2026-12-10 04:49:32입니다. Windows 서버가 아닌 Samba라서 Windows와 다른 점은 그때그때 밝혀 둘게요.

## 1. 상황: 관리자 PC의 445번으로 들어간 515MB { #situation }

**(가상 사례)** [3.5강](lab-lateral-movement.md)의 목요일 새벽으로 돌아가요. 플로우로 찾은 사실은 이랬습니다. 02:11에 관리자 PC `10.10.5.12`가 서버 네 대(`.10`, `.20`, `.40`, `.50`)의 445번에 차례로 짧게 연결했어요. 02:40부터 11분 동안 데이터베이스 서버 `10.10.1.50`이 관리자 PC의 445번으로 연결 다섯 개를 열고 약 515MB를 **보냈습니다**. 03:20에는 사용자 PC `10.10.6.23`이 같은 관리자 PC의 445번에 연결해 비슷한 양을 **받아 갔어요**.

플로우는 여기까지 말해 줍니다. 누가 누구에게, 언제, 얼마나. 그런데 보고서를 쓰려면 다음 질문에 답해야 해요. 데이터베이스 서버는 관리자 PC의 **어느 공유**에 썼을까요? `C$` 같은 관리 공유일까요, 누군가 새로 만든 공유일까요? **어떤 계정**으로 접속했을까요? 다섯 개의 연결은 **파일 다섯 개**였을까요? 파일 이름은요? 사용자 PC가 받아 간 것은 그 파일들과 **같은 것**일까요?

이 질문들의 답은 SMB 패킷 안에 있습니다. 이번 회차에서는 SMB 세션 하나를 처음부터 끝까지 읽는 법을 익혀요. 그 회사의 패킷은 남아 있지 않으니, 연습 파일 서버를 만들어 평범한 업무 세션을 직접 캡처하고 읽어 볼 거예요. 다음 회차(3.10강)에서는 같은 방법으로 세션에서 파일을 되살립니다.

## 2. 왜 필요할까? { #why }

SMB(Server Message Block)는 Windows의 **파일 공유 프로토콜**이에요. 탐색기에서 `\\서버\공유`를 여는 일, 프린터로 인쇄하는 일, 도메인 PC가 그룹 정책을 받아 오는 일(3.8강의 `SYSVOL`), 원격 관리 도구가 다른 컴퓨터에 명령을 내리는 일까지 모두 SMB 위에서 일어납니다. 회사 내부망에서 가장 흔한 프로토콜 가운데 하나예요.

그래서 공격자에게도 SMB는 가장 편한 길입니다. 계정 하나만 있으면 별도 도구 없이 다른 컴퓨터의 파일을 읽고, 자기 도구를 올리고, 서비스를 만들어 실행할 수 있어요. 내부 이동(lateral movement), 데이터 수집, 랜섬웨어의 암호화까지 SMB를 거치는 경우가 많습니다. 그러니 조사자는 SMB 세션에서 **누가(계정), 어디에(공유), 무엇을(파일), 어떻게(읽기, 쓰기, 이름 바꾸기, 지우기)** 했는지 읽어 낼 수 있어야 해요.

다만 SMB는 HTTP처럼 "요청 한 줄에 파일 이름 하나"로 생긴 프로토콜이 아니에요. 번호(ID)로 서로를 가리키는 층이 있고, 같은 명령이 여러 의미로 쓰이며, 버전에 따라 서명과 암호화가 달라집니다. 이 구조를 모르면 패킷을 보고도 "파일을 지웠다"를 놓치거나, 다른 세션의 같은 번호를 같은 파일로 착각해요. 이번 회차는 그 구조를 차례로 봅니다.

## 3. SMB의 버전과 포트 { #dialects }

### 3.1 SMB1에서 SMB 3.1.1까지 { #dialect-history }

SMB의 버전은 **dialect**(방언)라고 불러요. 클라이언트와 서버가 연결 처음에 "나는 이 방언들을 말할 줄 알아"를 주고받고, 둘 다 아는 가장 높은 것을 고릅니다. 버전마다 조사자가 알아 둘 변화를 정리하면 이래요.

| 버전(dialect) | 처음 쓰인 Windows | 조사자가 알아 둘 변화 |
| --- | --- | --- |
| SMB1(CIFS, `NT LM 0.12`) | Windows NT 시절부터 | 명령이 많고 복잡해요. 서명은 선택, 암호화는 없습니다. 2017년의 대규모 웜들이 SMB1의 취약점(MS17-010)을 썼어요 |
| 2.0.2 | Windows Vista SP1, Server 2008 | 명령을 19개로 줄였어요. 여러 요청을 한 패킷에 묶어 보내는 **compounding**이 생겼고, 서명은 HMAC-SHA256 |
| 2.1 | Windows 7, Server 2008 R2 | 캐시 권한인 **lease**, 더 큰 전송 단위 |
| 3.0 | Windows 8, Server 2012 | **암호화**(AES-128-CCM)가 처음 들어왔어요. 서명은 AES-CMAC, 연결 여러 개를 함께 쓰는 다중 채널 |
| 3.0.2 | Windows 8.1, Server 2012 R2 | 작은 개선. SMB1을 기능 단위로 지울 수 있게 됐어요 |
| 3.1.1 | Windows 10, Server 2016 | **사전 인증 무결성**(pre-authentication integrity, SHA-512)으로 협상이 중간에 바뀌지 않았는지 확인해요. 암호 방식 AES-128-GCM. Windows 11과 Server 2022부터 AES-256과 AES-GMAC 서명 |

표에서 기억할 것은 두 가지예요. 첫째, **암호화는 3.0부터** 있어요. 그 전 버전으로 오간 SMB는 내용이 모두 보입니다. 둘째, 버전 번호는 협상 패킷에 16진수로 적혀요. `0x0202`는 2.0.2, `0x0210`은 2.1, `0x0300`은 3.0, `0x0302`는 3.0.2, `0x0311`은 3.1.1입니다. 2026년의 회사 네트워크에서 `0x0202`나 SMB1이 협상되는 연결이 보이면, 아주 오래된 기기(복합기, 스캐너, 오래된 NAS, 산업용 장비)이거나 누군가 일부러 낮은 버전을 고른 것이니 기기부터 확인해 볼 만해요.

### 3.2 포트: 445와 139 { #ports }

SMB는 두 가지 길로 다녀요. 하나는 **TCP 445**로 바로 가는 길(direct hosting)이고, Windows 2000부터 기본입니다. 다른 하나는 옛 **NetBIOS** 위로 가는 길이에요. 이름 찾기에 UDP 137, 데이터그램에 UDP 138, 세션에 TCP 139를 씁니다. 지금은 대부분 445만 쓰지만, NetBIOS를 끄지 않은 네트워크에서는 137·138의 브로드캐스트가 계속 보이고 오래된 기기는 139로 붙어요. 그리고 2026년에는 세 번째 길이 생겼습니다. **SMB over QUIC**은 UDP 443을 써요(9절).

**[주의] 포트만 보고 SMB라고 단정하지 않기.** 445는 공격자가 터널이나 다른 서비스를 숨기는 데 쓸 수도 있고, 반대로 SMB가 다른 포트로 갈 수도 있어요(9절의 대체 포트). Zeek는 포트가 아니라 내용으로 프로토콜을 알아보기 때문에, `conn.log`의 `service` 칸에 `smb`가 있는지로 확인하는 습관을 들이세요.

### 3.3 협상에서 정해지는 것 { #negotiation }

연결 처음의 NEGOTIATE 요청과 응답에서 정해지는 것은 세 가지예요.

- **버전.** 클라이언트가 아는 버전 목록을 보내고, 서버가 하나를 골라 답합니다.
- **서명(signing).** 메시지마다 세션 키로 만든 서명을 붙여, 중간에서 내용을 바꾸지 못하게 해요. 서버와 클라이언트가 각각 "서명할 줄 안다(enabled)", "서명을 요구한다(required)"를 알립니다. **서명은 내용을 숨기지 않아요.** 서명된 SMB에서도 파일 이름과 데이터가 그대로 보입니다.
- **암호화(encryption).** 3.0 이상에서 쓸 수 있고, 3.1.1에서는 어떤 암호 방식을 쓸지도 여기서 정해요. 암호화를 실제로 켤지는 서버 설정(서버 전체 또는 공유별)이나 클라이언트의 요구에 달려 있어서, 협상에서 암호 방식이 정해졌다고 곧 암호화된다는 뜻은 아니에요.

**조사에서의 의미.** 협상 응답 한 쌍만 보면 이 연결에서 **무엇을 볼 수 있을지**가 정해집니다. 3.0 미만이면 암호화가 없으니 전부 보여요. 3.x에서 암호화가 켜졌다면 세션 설정까지만 보이고 그 뒤는 덩어리입니다(6.1절). 이 판단을 먼저 하고 나서 세부로 들어가면 헛수고가 줄어요.

### 3.4 협상이 두 번 오갈 때, 그리고 응답에 실린 시각 { #negotiate-upgrade }

캡처를 열면 협상이 **두 번** 오가는 연결을 자주 만나요. SMB1도 함께 말할 줄 아는 클라이언트는 처음에 **SMB1 형식의 협상 요청** 하나에 `NT LM 0.12`와 `SMB 2.002`, `SMB 2.???` 같은 이름을 함께 실어 보냅니다. SMB2를 아는 서버는 여기에 버전 칸이 `0x02FF`인 SMB2 협상 응답으로 답해요. `0x02FF`는 실제 버전이 아니라 "SMB2 이상으로 다시 협상하자"는 **와일드카드**예요. 그러면 클라이언트가 SMB2 형식의 NEGOTIATE를 다시 보내고, **두 번째 응답**에 실제로 쓸 버전이 적힙니다. 그래서 첫 응답의 `0x02FF`를 보고 "2.x로 연결됐다"고 적으면 틀려요. 반대로 서버가 첫 요청에 SMB1 응답(`NT LM 0.12`)으로 답했다면 그 연결은 정말 SMB1입니다. SMB1을 지운 최신 Windows 클라이언트는 처음부터 SMB2 NEGOTIATE를 보내니 이 단계가 없어요.

정해지는 버전은 **양쪽이 모두 아는 것 중 가장 높은 것**이라서, 낮은 쪽이 결과를 정합니다. Windows 7 클라이언트와 Server 2016 사이는 2.1, Windows 10과 Server 2012 R2 사이는 3.0.2가 돼요. 거꾸로 생각하면 협상 요청의 **버전 목록**은 클라이언트가 무엇인지 알려 주는 단서예요. Windows는 버전대마다 정해진 목록을 보내는데, 목록의 구성이나 순서가 Windows와 다르면 Samba, 리눅스 커널의 SMB 클라이언트, NAS, 복합기, 공격 도구 같은 **Windows가 아닌 구현**일 수 있어요. NTLM 인증 메시지의 컴퓨터 이름 칸과 운영체제 버전 칸(있다면)과 함께 보면 판단이 단단해집니다.

협상 **응답**에는 시각도 두 개 실려요. **SystemTime**은 응답을 보낸 순간 **서버의 시계**이고, **ServerStartTime**은 서버의 SMB 서비스가 시작된 시각이에요(둘 다 Windows FILETIME 형식). Wireshark에서는 각각 `Current Time`(`smb2.current_time`)과 `Boot Time`(`smb2.boot_time`)으로 보여요. SystemTime과 캡처 시각의 차이로 서버 시계가 얼마나 틀렸는지 알 수 있어서, 그 서버의 이벤트 로그 시각을 네트워크 타임라인에 맞출 때 보정값이 됩니다. ServerStartTime은 서버가 언제 재부팅했는지의 단서가 될 수 있지만, 많은 구현(최신 Windows와 Samba 포함)이 이 칸을 `0`으로 보내니 값이 있을 때만 씁니다.

## 4. 세션의 층: 연결, 세션, 트리, 파일 { #session-flow }

**비유: 도서관.** 도서관 건물에 들어가면(TCP 연결) 먼저 안내 데스크에서 어떤 언어로 이야기할지 정해요(NEGOTIATE). 회원증을 보여 주면 **출입증 번호**를 받습니다(SESSION_SETUP, SessionId). 그 출입증으로 특정 **열람실**에 들어가 열람실 번호표를 받아요(TREE_CONNECT, TreeId). 열람실에서 책을 꺼내면 **대출 번호**가 붙습니다(CREATE, FileId). 그 뒤로는 "대출 번호 7번 책의 30쪽부터 읽을게요"처럼 번호로만 말해요(READ, WRITE). 다 보면 반납하고(CLOSE), 열람실을 나오고(TREE_DISCONNECT), 출입증을 돌려줍니다(LOGOFF).

**비유가 안 맞는 곳.** 첫째, 이 번호들은 **그 연결과 세션 안에서만** 의미가 있어요. 다른 세션의 TreeId `0x1`은 전혀 다른 공유일 수 있고, 파일을 닫으면 그 FileId는 다시 쓰일 수 있습니다. 그래서 파일은 번호가 아니라 **CREATE 요청에 적힌 이름**으로 추적해야 해요. 둘째, 도서관과 달리 "책 꺼내기"(CREATE)가 열기, 새로 만들기, 덮어쓰기, **닫을 때 지우기 예약**까지 모두 맡습니다(4.2절). 셋째, 출입증 하나로 여러 열람실에 동시에 들어갈 수 있고, 연결 하나에 세션이 여러 개일 수도 있으며, 요청 여러 개를 한 패킷에 묶어 보내기도 해요.

**그림 1. SMB 세션의 층(이번 회차의 연습 세션 기준)**

```mermaid
flowchart LR
    C["TCP 연결<br/>10.10.6.15 → 10.10.1.20:445"] --> S["세션<br/>SessionId 0x15970c36<br/>계정 jkim (CORP)"]
    S --> T1["트리<br/>TreeId 0x403d1d82<br/>IPC$"]
    S --> T2["트리<br/>TreeId 0x4c7e8da3<br/>projects"]
    T2 --> F1["열린 파일<br/>FileId 11f13ff8-…<br/>design-v3.bin"]
    T2 --> F2["열린 파일<br/>FileId 64da9944-…<br/>meeting-notes.txt"]
```

**무엇을 봐야 하는지:** 계정은 **세션**에, 공유 이름은 **트리**에, 파일 이름은 **열린 파일**(CREATE)에 붙어 있어요. 그래서 READ나 WRITE 패킷 하나만 떼어 보면 누가, 어느 공유의, 어떤 파일을 읽었는지 알 수 없습니다. 위로 거슬러 올라가 FileId → TreeId → SessionId를 이어야 해요. 캡처가 세션 중간부터 시작했다면 이 사슬의 윗부분이 없어서 이름을 못 찾을 수 있습니다.

### 4.1 SMB2/3의 명령 { #commands }

SMB2와 SMB3는 명령이 19개뿐이에요. 패킷의 `Command` 칸(tshark 필드 `smb2.cmd`)에 숫자로 적힙니다.

| 번호 | 명령 | 하는 일 | 조사에서 볼 것 |
| --- | --- | --- | --- |
| 0 | NEGOTIATE | 버전, 서명, 암호 방식 정하기 | 버전과 보안 수준(3.3절) |
| 1 | SESSION_SETUP | 인증(Kerberos 또는 NTLM) | 계정, 도메인, 컴퓨터 이름(NTLM이면 평문) |
| 2 | LOGOFF | 세션 끝내기 | 세션의 끝 |
| 3 | TREE_CONNECT | 공유에 들어가기 | **공유 경로**(`\\서버\공유`), `C$`·`ADMIN$`·`IPC$` |
| 4 | TREE_DISCONNECT | 공유에서 나오기 | 공유 사용의 끝 |
| 5 | CREATE | 파일·폴더·파이프 열기, 만들기, 지우기 예약 | **파일 이름**, 결과(열었나, 만들었나), 시각과 크기 |
| 6 | CLOSE | 닫기 | 지우기 예약이 실제로 실행되는 순간 |
| 7 | FLUSH | 버퍼 비우기 | 드물게 중요 |
| 8 | READ | 읽기 | 읽은 길이와 위치(오프셋) |
| 9 | WRITE | 쓰기 | 쓴 길이와 위치, 그리고 **파이프로 보내는 RPC 요청** |
| 10 | LOCK | 범위 잠금 | 드물게 중요 |
| 11 | IOCTL | 장치 제어(DFS 확인, 파이프 거래, 서버 쪽 복사 등) | 파이프 위의 RPC, 서버 쪽 복사 |
| 12 | CANCEL | 요청 취소 | 드물게 중요 |
| 13 | ECHO | 연결 확인 | 오래 열린 세션의 신호 |
| 14 | QUERY_DIRECTORY | 폴더 목록 보기 | 무엇을 둘러봤나(검색 패턴) |
| 15 | CHANGE_NOTIFY | 폴더 변경 알림 기다리기 | 탐색기 창을 열어 둔 흔적 |
| 16 | QUERY_INFO | 정보 묻기(크기, 시각, 권한) | 파일 정보와 보안 설정 조회 |
| 17 | SET_INFO | 정보 바꾸기 | **이름 바꾸기**, 크기 바꾸기, 시각 바꾸기, 지우기 표시 |
| 18 | OPLOCK_BREAK | 캐시 권한 돌려받기 | 다른 사람이 같은 파일을 연 순간 |

이 표에 **DELETE도 RENAME도 없다**는 것을 눈여겨보세요. SMB1에는 따로 있던 명령들이 SMB2에서는 CREATE와 SET_INFO의 옵션이 됐어요. 그래서 "파일을 지운 명령"을 찾으려고 명령 이름을 검색하면 아무것도 안 나옵니다.

### 4.2 CREATE가 하는 일 { #create }

CREATE 요청에는 파일 이름과 함께 몇 가지 칸이 있어요. 조사자가 읽을 칸은 이것들입니다.

- **Disposition(처분 방식).** 파일이 있을 때와 없을 때 어떻게 할지예요. `1`(Open)은 있으면 열고 없으면 실패, `2`(Create)는 없을 때만 만들기, `3`(Open If)은 있으면 열고 없으면 만들기, `5`(Overwrite If)는 있으면 덮어쓰고 없으면 만들기입니다.
- **Desired Access(원하는 권한).** 읽기, 쓰기, 지우기(`DELETE`, `0x00010000`) 같은 권한을 비트로 적어요.
- **Create Options.** 그중 `Delete On Close`(`0x00001000`)가 켜져 있으면 **닫을 때 지우라**는 뜻이에요. 탐색기와 많은 도구가 파일을 이렇게 지웁니다. 다른 방법으로는 SET_INFO로 "지우기 표시(FileDispositionInformation)"를 붙인 뒤 닫는 방식이 있어요.

CREATE **응답**에는 결과와 파일의 정보가 실려요.

- **Create Action.** `1`이면 원래 있던 파일을 열었다, `2`면 새로 만들었다, `3`이면 덮어썼다는 뜻이에요. "이 파일은 이 세션에서 처음 생겼나?"의 답이 여기 있습니다.
- **네 가지 시각.** 만든 시각(Create), 마지막 접근(Last Access), 마지막 수정(Last Write), 마지막 변경(Last Change, 메타데이터 변경). 디스크 포렌식의 MACB 시각과 같은 것이 **네트워크에서** 보여요.
- **크기**(End Of File)와 **FileId**. 이후의 READ·WRITE·CLOSE는 이 FileId로 이 파일을 가리킵니다.
- **MaximalAccess**(요청에 해당 컨텍스트가 있을 때). 이 계정이 이 파일에 **가질 수 있는 최대 권한**을 서버가 알려 주는 칸이에요. 실제로 무엇을 했는지가 아니라 무엇을 할 수 있었는지라서, "이 계정이 이 공유의 파일을 지우거나 바꿀 수 있었나?"를 판단할 때 씁니다.

**[주의] Follow TCP Stream으로는 파일을 되살릴 수 없어요.** HTTP와 달리 SMB에서는 파일 내용이 READ·WRITE 응답 여러 개에 조각으로 나뉘어 실리고, 조각마다 SMB2 헤더(64바이트)와 명령 구조가 끼어 있어요. 조각의 순서도 파일 오프셋(Offset 칸)으로 정해지지 바이트 흐름의 순서로 정해지지 않습니다. 그래서 TCP 스트림 전체를 저장하면 헤더가 섞인 쓸모없는 덩어리가 나와요. 파일을 꺼내려면 SMB를 이해하는 도구(Wireshark의 Export Objects → SMB, Zeek의 파일 추출)를 써야 하고, 이는 [3.10강](lab-smb-file-recovery.md)에서 다룹니다.

## 5. 작은 예제: 파일 서버의 평범한 세션 { #small-example }

### 5.1 연습 환경과 세션 { #lab-setup }

**목표.** 사용자 `jkim`이 자기 PC(`pc15`)에서 파일 서버의 `projects` 공유를 열어, 파일 하나를 받고, 하나를 올려 이름을 바꾸고, 하나를 지우는 세션을 만들어 캡처합니다. 평범한 업무가 패킷에서 어떻게 보이는지 알아야 나중에 이상한 것을 가려낼 수 있어요.

파일 서버 `fs01`에는 공유가 두 개 있어요. `projects`는 `jkim`과 `yhan`이 쓰는 일반 공유이고, `hr`는 `jkim`만 쓸 수 있으며 **암호화가 필수**인 공유입니다(6.1절에서 씀). 연습 서버는 도메인에 가입하지 않은 단독 서버라서, 사용자는 서버에 만든 로컬 계정으로 **NTLM** 인증을 해요. 도메인 파일 서버라면 보통 Kerberos(3.8강)로 인증하고, NTLM의 사용자 이름 대신 Kerberos의 `cifs/서버` 서비스 티켓 요청이 먼저 보일 거예요.

캡처는 브리지에서 파일 서버 주소만 걸러 받았습니다.

```bash
dumpcap -q -i br-lab -P -f 'host 10.10.1.20' -w smb.pcap
```

- `-i br-lab`: 연습 네트워크의 브리지에서 받아요. 모든 PC와 서버의 트래픽이 지나갑니다.
- `-P`: pcapng가 아닌 pcap 형식으로 저장해요. 다른 도구와 주고받기 편합니다.
- `-f 'host 10.10.1.20'`: 캡처 필터. 파일 서버가 끼어 있는 패킷만 남겨요.
- `-q`, `-w smb.pcap`: 조용히, 이 파일에 씁니다.

세션은 `pc15`에서 이 명령으로 만들었어요.

```sh
smbclient //fs01.corp.example/projects -U 'jkim%Practice-Only-2' --use-kerberos=disabled -c '
  ls;
  cd plans; ls; get design-v3.bin got-design-v3.bin;
  cd ../reports; put meeting-notes.txt meeting-notes.txt;
  rename meeting-notes.txt 2026-12-10-notes.txt;
  del q4-draft.txt;
  ls'
```

- `//fs01.corp.example/projects`: 파일 서버의 `projects` 공유에 접속합니다. 탐색기의 `\\fs01.corp.example\projects`와 같아요.
- `-U 'jkim%Practice-Only-2'`: 연습 계정과 비밀번호예요. 실제 환경에서는 비밀번호를 명령줄에 쓰지 마세요. 프로세스 목록과 셸 기록에 남습니다.
- `--use-kerberos=disabled`: Kerberos를 쓰지 않고 NTLM으로 인증하게 해요. 연습 서버가 도메인에 가입하지 않아서 필요합니다.
- `ls`와 `cd`: 폴더 목록을 보고 옮겨 다녀요. 패킷에서는 CREATE(폴더 열기)와 QUERY_DIRECTORY가 됩니다.
- `get design-v3.bin got-design-v3.bin`: 서버의 파일을 내려받아요(READ).
- `put meeting-notes.txt …`: 내 PC의 파일을 올려요(CREATE와 WRITE).
- `rename …`: 올린 파일의 이름을 바꿔요(SET_INFO).
- `del q4-draft.txt`: 서버의 파일을 지워요(Delete On Close를 붙인 CREATE).

### 5.2 협상과 인증 { #read-negotiate }

**목표.** 이 연결의 버전과 보안 수준, 그리고 누가 인증했는지 확인합니다.

먼저 첫 연결(`tcp.stream==0`)의 SMB 패킷을 순서대로 훑어요.

```bash
tshark -r smb.pcap -Y 'tcp.stream==0 && smb2' -T fields -e frame.number -e _ws.col.Info | head -16
```

- `-Y 'tcp.stream==0 && smb2'`: 첫 번째 TCP 연결의 SMB2 패킷만 보여요.
- `-T fields -e frame.number -e _ws.col.Info`: 프레임 번호와 Wireshark의 Info 칸만 찍습니다.

**(직접 실행 결과)**

```text
4	Negotiate Protocol Request
6	Negotiate Protocol Response
8	Session Setup Request, NTLMSSP_NEGOTIATE
9	Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
10	Session Setup Request, NTLMSSP_AUTH, User: CORP\jkim
11	Session Setup Response
12	Tree Connect Request Tree: \\fs01.corp.example\IPC$
13	Tree Connect Response
14	Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \fs01.corp.example\projects
15	Ioctl Response, Error: STATUS_NOT_FOUND
16	Tree Disconnect Request
17	Tree Disconnect Response
18	Tree Connect Request Tree: \\fs01.corp.example\projects
19	Tree Connect Response
20	Create Request File: 
21	Create Response File: 
```

**해석.** 세션 설정이 두 번 오가요. 첫 응답의 `STATUS_MORE_PROCESSING_REQUIRED`는 오류처럼 보이지만 **"한 번 더 오세요"라는 정상 신호**입니다. NTLM은 세 단계(NEGOTIATE → CHALLENGE → AUTH)라서 꼭 이 순서가 나와요. 그다음 클라이언트가 `IPC$`에 들어가 `FSCTL_DFS_GET_REFERRALS`를 묻습니다. "`projects`가 DFS(여러 서버를 하나의 이름으로 묶는 기능)의 경로인가요?"라는 확인이에요. 연습 서버는 DFS가 아니라서 `STATUS_NOT_FOUND`로 답했고, 클라이언트는 `IPC$`에서 나와 진짜 공유 `projects`에 들어갑니다. **`IPC$` 접속과 DFS 확인은 평범한 접속마다 나오는 소음**이에요.

이제 버전과 보안 수준을 칸으로 뽑아요.

```bash
tshark -r smb.pcap -Y 'tcp.stream==0 && smb2.cmd==0' -T fields -E separator='|' \
  -e frame.number -e smb2.flags.response -e smb2.dialect -e smb2.sec_mode.sign_required \
  -e smb2.negotiate_context.cipher_id -e smb2.negotiate_context.signing_id
```

- `smb2.cmd==0`: NEGOTIATE 요청과 응답.
- `smb2.flags.response`: 응답이면 `True`.
- `smb2.dialect`: 요청에서는 클라이언트가 아는 버전 목록, 응답에서는 서버가 고른 버전.
- `smb2.sec_mode.sign_required`: 서명을 요구하는지.
- `smb2.negotiate_context.cipher_id`, `…signing_id`: 3.1.1의 협상 정보(negotiate context)에 담긴 암호 방식과 서명 방식 번호.

**(직접 실행 결과)**

```text
4|False|0x0210,0x0300,0x0302,0x0311|False|0x0002,0x0001,0x0004,0x0003|0x0002,0x0001,0x0000
6|True|0x0311|False|0x0002|0x0002
```

**해석.** 클라이언트는 2.1, 3.0, 3.0.2, 3.1.1을 제안했고(SMB1과 2.0.2는 처음부터 빼고 왔어요), 서버는 **3.1.1**을 골랐습니다. 암호 방식은 클라이언트가 AES-128-GCM(`0x0002`), AES-128-CCM(`0x0001`), AES-256-GCM(`0x0004`), AES-256-CCM(`0x0003`) 순으로 제안했고 서버가 **AES-128-GCM**을 골랐어요. 서명 방식은 AES-GMAC(`0x0002`)입니다. 그런데 양쪽 모두 서명을 **요구하지 않아요**(`False`). 실제로 이 연결의 SMB2 패킷 98개 중 서명된 것은 5개뿐이었어요. 세션 설정의 마지막 응답과 트리 연결의 요청·응답입니다. 3.1.1은 협상이 바뀌지 않았는지 확인하려고 이 몇 개는 서명하게 해 두고, 나머지는 서명 없이 오갔어요. 그리고 암호 방식이 정해졌지만 이 공유는 암호화를 요구하지 않아서 **내용이 모두 보입니다**. 9절에서 보듯 Windows 11 24H2와 Windows Server 2025의 기본값이라면 서명이 요구됐을 거예요. 연습 서버(Samba 4.19의 단독 서버 기본값)와 다른 점입니다.

마지막으로 누가 인증했는지 봐요.

```bash
tshark -r smb.pcap -Y 'ntlmssp.messagetype==3' -T fields -E separator='|' \
  -e frame.number -e tcp.stream -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ntlmssp.auth.hostname
```

- `ntlmssp.messagetype==3`: NTLM의 세 번째 메시지(AUTH)만. 여기에 사용자 정보가 있어요.
- `ntlmssp.auth.domain`, `…username`, `…hostname`: 클라이언트가 적어 보낸 도메인, 사용자, 컴퓨터 이름.

**(직접 실행 결과)**

```text
10|0|CORP|jkim|PC15
133|1|CORP|jkim|PC15
```

**해석.** 두 연결(0번과 1번) 모두 `CORP\jkim`이 컴퓨터 `PC15`에서 인증했어요. 3.8강에서 본 것처럼 이 세 값은 **클라이언트가 스스로 적어 보내는 값**이라, 도구에 따라 바꿔 넣을 수 있습니다. 컴퓨터 이름은 출발지 주소의 DHCP 기록과, 사용자 이름은 서버의 로그온 기록(4624)과 맞대어 확인해요.

### 5.3 명령의 흐름 읽기 { #read-commands }

**목표.** 세션 안에서 일어난 일을 한 줄씩 늘어놓고, 계정·공유·파일을 이어 봅니다.

Info 칸은 사람이 읽기 좋지만, 표로 다루려면 칸을 따로 뽑는 게 좋아요. 요청만, 그리고 소음이 많은 CLOSE(6), QUERY_DIRECTORY(14), QUERY_INFO(16)는 빼고 봅니다.

```bash
tshark -r smb.pcap \
  -Y 'tcp.stream==0 && smb2.flags.response==0 && smb2.cmd!=6 && smb2.cmd!=14 && smb2.cmd!=16' \
  -T fields -E separator='|' -e frame.number -e smb2.cmd -e smb2.sesid -e smb2.tid \
  -e smb2.fid -e smb2.filename -e smb2.write_length -e smb2.read_length
```

- `smb2.flags.response==0`: 요청만 남겨요. 요청에 이름과 길이가 들어 있습니다.
- `smb2.cmd!=6 && …`: 목록 보기와 정보 묻기, 닫기를 빼서 줄을 줄여요. 실제 조사에서는 이것들도 의미가 있으니 따로 한 번 봅니다.
- `smb2.sesid`, `smb2.tid`, `smb2.fid`: 세션, 트리, 열린 파일의 번호(그림 1의 사슬).
- `smb2.filename`: CREATE의 파일 이름, SET_INFO에서는 바꾼 뒤의 이름.
- `smb2.write_length`, `smb2.read_length`: 쓰고 읽은 길이.

**(직접 실행 결과)**

```text
4|0|0x0000000000000000|0x00000000||||
8|1|0x0000000000000000|0x00000000||||
10|1|0x0000000015970c36|0x00000000||||
12|3|0x0000000015970c36|0x00000000||||
14|11|0x0000000015970c36|0x403d1d82|ffffffff-ffff-ffff-ffff-ffffffffffff|||
16|4|0x0000000015970c36|0x403d1d82||||
18|3|0x0000000015970c36|0x00000000||||
20|5|0x0000000015970c36|0x4c7e8da3||||
28|5|0x0000000015970c36|0x4c7e8da3||||
34|5|0x0000000015970c36|0x4c7e8da3||plans||
38|5|0x0000000015970c36|0x4c7e8da3||plans||
46|5|0x0000000015970c36|0x4c7e8da3||plans||
52|5|0x0000000015970c36|0x4c7e8da3||plans\design-v3.bin||
56|8|0x0000000015970c36|0x4c7e8da3|11f13ff8-0000-0000-9cb1-110e00000000|||307200
76|5|0x0000000015970c36|0x4c7e8da3||reports||
80|5|0x0000000015970c36|0x4c7e8da3||reports\meeting-notes.txt||
82|9|0x0000000015970c36|0x4c7e8da3|64da9944-0000-0000-67dd-4a1600000000||3600|
87|5|0x0000000015970c36|0x4c7e8da3||reports\meeting-notes.txt||
89|17|0x0000000015970c36|0x4c7e8da3|3ea1aa05-0000-0000-ddc0-dc5e00000000|reports\2026-12-10-notes.txt||
93|5|0x0000000015970c36|0x4c7e8da3||reports||
97|5|0x0000000015970c36|0x4c7e8da3||reports\q4-draft.txt||
105|5|0x0000000015970c36|0x4c7e8da3||reports||
113|5|0x0000000015970c36|0x4c7e8da3||reports||
119|4|0x0000000015970c36|0x4c7e8da3||||
```

**해석.** 한 줄씩 사슬을 이어 볼게요.

- 4~10번: 협상(0)과 세션 설정(1). 10번부터 SessionId `0x…15970c36`이 붙어요. 이 번호가 곧 `jkim`입니다(5.2절의 10번 프레임).
- 12~16번: `IPC$`(TreeId `0x403d1d82`)에 들어가 DFS를 묻고(11), 나와요(4). IOCTL의 FileId가 모두 `f`인 것은 "특정 파일이 아님"이라는 뜻이에요.
- 18번: `projects`에 들어가요. 이후 모든 줄의 TreeId `0x4c7e8da3`가 `projects`입니다.
- 52번 → 56번: `plans\design-v3.bin`을 열고(5), FileId `11f13ff8-…`로 307,200바이트를 읽었어요(8). **READ 줄에는 파일 이름이 없다**는 것을 보세요. 이름은 52번의 CREATE에만 있고, 53번 응답이 돌려준 FileId로 이어집니다.
- 80번 → 82번: `reports\meeting-notes.txt`를 만들고(5), 다른 FileId로 3,600바이트를 썼어요(9). 이 파일은 사용자 PC에서 서버로 **올라간** 것입니다.
- 87번 → 89번: 같은 파일을 다시 열고 SET_INFO(17)로 이름을 `reports\2026-12-10-notes.txt`로 바꿨어요. 이 줄의 `smb2.filename`은 **바뀐 뒤의 이름**이에요. Info 칸에는 `SMB2_FILE_RENAME_INFO … NewName:…`으로 보입니다.
- 97번: `reports\q4-draft.txt`를 여는 CREATE 하나뿐이에요. 명령 이름만 보면 지운 흔적이 없습니다. 이 요청을 자세히 열어 보면 원하는 권한이 `0x00010000`(DELETE), Create Options가 `0x00001000`(Delete On Close)이에요. **닫는 순간 지워지는 열기**입니다.
- 119번: 공유에서 나와요.

Wireshark는 FileId와 이름의 연결을 대신 기억해 줘서, Info 칸의 56번 READ에 `File: plans\design-v3.bin`을 붙여 보여 줘요. 하지만 이건 **같은 캡처에 그 CREATE가 있을 때만** 됩니다. 세션이 캡처보다 먼저 시작됐다면 READ에는 FileId만 남아요. 그때는 같은 FileId의 다른 요청(QUERY_INFO의 응답에 이름이 실리는 경우가 있어요)이나 서버 쪽 기록(5145)으로 이름을 찾아야 합니다.

**그림 2. 연습 세션의 흐름**

```mermaid
sequenceDiagram
    participant P as pc15<br/>10.10.6.15
    participant F as fs01<br/>10.10.1.20
    P->>F: NEGOTIATE (2.1, 3.0, 3.0.2, 3.1.1 제안)
    F-->>P: 3.1.1, AES-128-GCM, 서명 요구 안 함
    P->>F: SESSION_SETUP (NTLMSSP_NEGOTIATE)
    F-->>P: 한 번 더 (CHALLENGE)
    P->>F: SESSION_SETUP (AUTH, jkim, PC15)
    F-->>P: 성공, SessionId
    P->>F: TREE_CONNECT IPC$ 후 DFS 확인
    P->>F: TREE_CONNECT projects
    F-->>P: TreeId
    P->>F: CREATE design-v3.bin
    F-->>P: FileId, 크기, 네 가지 시각
    P->>F: READ 307200바이트
    P->>F: CREATE와 WRITE meeting-notes.txt
    P->>F: SET_INFO 이름 바꾸기
    P->>F: CREATE q4-draft.txt (Delete On Close)
    P->>F: CLOSE, TREE_DISCONNECT
```

**무엇을 봐야 하는지:** 계정은 세 번째 왕복(AUTH)에서, 공유는 TREE_CONNECT에서, 파일 이름은 CREATE에서 딱 한 번씩 나와요. 그 뒤로는 번호만 오갑니다. 그리고 "올리기", "받기", "이름 바꾸기", "지우기"는 각각 WRITE, READ, SET_INFO, CREATE의 옵션으로 나타나요.

### 5.4 파일의 시각과 크기 { #macb }

**목표.** CREATE 응답에서 파일의 시각과 크기를 읽고, 그 값이 무엇을 말하는지 판단합니다.

```bash
tshark -r smb.pcap -Y 'frame.number==53' -O smb2 \
  | grep -E "Create Action|Create:|Last |End Of File|File Id"
```

- `-Y 'frame.number==53'`: 52번 CREATE 요청의 응답이에요.
- `-O smb2`: SMB2 층만 자세히 펼칩니다.
- `grep -E …`: 결과, 네 가지 시각, 크기, FileId 줄만 남겨요.

**(직접 실행 결과)**

```text
        Create Action: The file existed and was opened (1)
        Create: Nov  2, 2026 10:15:00.000000000 UTC
        Last Access: Dec  9, 2026 19:48:13.228309100 UTC
        Last Write: Nov  2, 2026 10:15:00.000000000 UTC
        Last Change: Nov  2, 2026 10:15:00.000000000 UTC
        End Of File: 307200
            File Id: 11f13ff8-0000-0000-9cb1-110e00000000
```

**해석.** 이 파일은 원래 있었고(Create Action 1), 마지막 수정은 2026-11-02 10:15(UTC), 크기는 307,200바이트예요. 이 크기는 56번 READ의 길이와 같아서 **파일 전체를 한 번에 읽었다**고 볼 수 있습니다. 같은 방법으로 80번의 응답(81번)을 보면 Create Action이 `2`(새로 만듦)여서, `meeting-notes.txt`가 이 세션에서 처음 생겼다는 것을 알 수 있어요.

시각을 읽을 때 조심할 점이 있어요. Last Access(19:48:13)는 이 세션(19:49:32)보다 1분쯤 앞서요. 연습을 준비하며 제가 서버에서 이 파일을 읽은 시각입니다. 이처럼 마지막 접근 시각은 **누가 무엇으로 읽었든** 바뀌고, 운영체제 설정에 따라 아예 갱신되지 않거나 늦게 갱신되기도 해서 증거로는 약해요. 그리고 "만든 시각"은 서버의 파일 시스템과 설정에 따라 실제와 다를 수 있습니다. 연습 서버(Samba)는 만든 시각을 수정 시각과 같게 알려 줬어요. 네트워크에서 본 시각은 **서버가 그 순간 알려 준 값**이라는 점을 기억하고, 가능하면 서버 디스크의 기록과 맞대어 보세요.

### 5.5 Zeek로 보기 { #zeek-view }

tshark로 한 세션을 깊이 읽었다면, 수많은 세션을 한꺼번에 훑을 때는 Zeek가 편해요. 같은 pcap을 Zeek에 넣으면 SMB와 관련된 로그가 여러 개 생깁니다.

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 zeek -C -r ../smb.pcap
```

- `docker run --rm -v "$PWD":/w -w /w/z`: 현재 폴더를 컨테이너의 `/w`로 붙이고, 하위 폴더 `z`에서 실행해 로그를 거기에 모아요.
- `zeek -C -r ../smb.pcap`: pcap을 읽어요. `-C`는 체크섬 오류를 무시합니다(캡처 장비의 오프로딩 때문에 흔해요).

결과로 `conn.log`, `ntlm.log`, `smb_mapping.log`, `smb_files.log`, `files.log`가 생겼어요. 먼저 공유 접속 기록입니다.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h path share_type < smb_mapping.log
```

- `-u -D "%H:%M:%S"`: 시각을 UTC의 시:분:초로 바꿔 찍어요.

**(직접 실행 결과)**

```text
19:49:32	10.10.6.15	\\\\fs01.corp.example\\IPC$	PIPE
19:49:32	10.10.6.15	\\\\fs01.corp.example\\projects	DISK
19:49:35	10.10.6.15	\\\\fs01.corp.example\\IPC$	PIPE
19:49:35	10.10.6.15	\\\\fs01.corp.example\\hr	DISK
```

다음은 파일 동작 기록이에요.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h id.resp_h action name size prev_name < smb_files.log
```

**(직접 실행 결과)**

```text
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	<share_root>	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	plans	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	plans\\design-v3.bin	307200	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\meeting-notes.txt	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\meeting-notes.txt	3600	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_RENAME	reports\\2026-12-10-notes.txt	3600	reports\\meeting-notes.txt
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\q4-draft.txt	22	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_DELETE	reports\\q4-draft.txt	22	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
```

마지막으로 인증과 파일 전송 기록입니다.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h username hostname domainname server_nb_computer_name server_dns_computer_name success < ntlm.log
zeek-cut -u -D "%H:%M:%S" ts source is_orig filename mime_type seen_bytes total_bytes < files.log
```

**(직접 실행 결과)**

```text
19:49:32	10.10.6.15	jkim	PC15	CORP	FS01	vm	T
19:49:35	10.10.6.15	jkim	PC15	CORP	FS01	vm	T
19:49:32	SMB	F	plans\\design-v3.bin	-	307200	307200
19:49:32	SMB	T	reports\\meeting-notes.txt	text/plain	3600	-
```

**해석.**

- `smb_mapping.log`는 TREE_CONNECT를 한 줄씩 남겨요. 공유 경로와 종류(`DISK`는 파일 공유, `PIPE`는 `IPC$`)가 있어서 **"누가 어느 공유에 들어갔나"**&#8203;의 목록이 됩니다. 계정은 이 로그에 없으니 같은 `uid`(연결 번호)의 `ntlm.log`나 `kerberos.log`와 이어요.
- `smb_files.log`는 파일 동작을 남깁니다. 이름 바꾸기는 `SMB::FILE_RENAME`과 `prev_name`(이전 이름)으로, 지우기는 `SMB::FILE_DELETE`로 정리돼 있어서 tshark에서 옵션을 뜯어보던 일을 대신해 줘요. 다만 **읽기와 쓰기를 구별하지 않고** 모두 `FILE_OPEN`으로 남습니다. 무엇을 읽고 썼는지는 `files.log`의 `is_orig`로 가려요. `F`는 응답 쪽(서버 → 클라이언트, 내려받기), `T`는 요청 쪽(클라이언트 → 서버, 올리기)이에요.
- `files.log`의 `seen_bytes`와 `total_bytes`가 같으면 파일 전체가 지나간 거예요. 올린 파일은 `total_bytes`가 `-`인데, 쓰는 쪽에서는 전체 크기를 미리 알려 주지 않기 때문입니다. 해시 칸은 기본 설정에서 비어 있어요. 해시를 남기고 파일을 꺼내는 설정은 3.10강에서 다룹니다.
- `ntlm.log`의 `server_dns_computer_name`이 `vm`인 것은 연습 서버를 돌린 컨테이너의 운영체제 호스트 이름이 그대로 실렸기 때문이에요. 서버가 NTLM CHALLENGE에 자기 이름들을 적어 보내는데, 공유 경로에 쓴 이름(`fs01.corp.example`)과 다를 수 있습니다. 실제 조사에서는 이 칸으로 **주소 뒤의 진짜 서버 이름**을 확인하기도 해요.
- `hr`의 줄은 `smb_mapping.log`에는 있지만 `smb_files.log`와 `files.log`에는 하나도 없어요. 이유는 6.1절에서 봅니다.

## 6. 조건을 붙인 예제 { #conditions }

### 6.1 암호화가 필수인 공유 { #encrypted-share }

**조건.** 같은 사용자가 이번에는 `smb encrypt = required`로 설정한 `hr` 공유에 들어가 파일 하나를 받았어요. 두 번째 연결(`tcp.stream==1`)입니다.

```bash
tshark -r smb.pcap -Y 'tcp.stream==1 && smb2 && frame.number>=141' -T fields -e frame.number -e _ws.col.Info
```

**(직접 실행 결과)** (가운데 19줄은 같은 모양이라 줄였어요)

```text
141	Tree Connect Request Tree: \\fs01.corp.example\hr
142	Tree Connect Response
143	Encrypted SMB3
144	Encrypted SMB3
145	Encrypted SMB3
...
166	Encrypted SMB3
167	Encrypted SMB3
```

**해석.** 협상, 세션 설정, 그리고 `hr`로의 TREE_CONNECT까지는 평문이에요. 142번 응답의 공유 플래그에 `Encrypted data required: True`가 있고, 그 뒤 143번부터는 모든 SMB 패킷(24개)이 `Encrypted SMB3`, 곧 **변환 헤더(transform header)**&#8203;로 감싼 암호문입니다. 어떤 파일을 열었는지, 얼마나 읽었는지, 지웠는지 이름을 바꿨는지 알 수 없어요. Zeek의 `smb_files.log`와 `files.log`에 `hr`의 기록이 없던 이유입니다.

그래도 남는 것이 있어요. 143번을 펼치면 이렇게 보입니다.

```bash
tshark -r smb.pcap -Y 'frame.number==143' -O smb2 | sed -n '/SMB2 Transform/,$p' | head -14
```

**(직접 실행 결과)**

```text
    SMB2 Transform Header
        ProtocolId: 0xfd534d42
        Signature: f1a33684ae3ed48c52a5fcbad9785777
        Nonce: 0100000000000000eda1a40600000000
        Message size: 121
        Reserved: 0000
        Flags: 0x0001, Encrypted
            .... .... .... ...1 = Encrypted: True
        Session Id: 0x00000000080e9378 Acct:jkim Domain:CORP Host:PC15
            [Account: jkim]
            [Domain: CORP]
            [Host: PC15]
            [Authenticated in Frame: 134]
    Encrypted SMB3 data
```

변환 헤더에는 **SessionId**와 **암호문 크기**(Message size)가 평문으로 있어요. 대괄호 안의 계정, 도메인, 컴퓨터 이름은 헤더에 실린 값이 아니라, Wireshark가 같은 SessionId의 세션 설정(134번)을 기억해 붙여 준 것입니다. 이렇게 대괄호로 표시된 칸은 패킷에 없는 값이지만 표시 필터로는 그대로 걸러져요. 예를 들어 `smb2.acct == "jkim"`은 암호화된 패킷까지 포함해 그 계정의 세션에 속한 패킷을 모두 보여 줍니다. 대신 Wireshark가 세션 설정을 보지 못한 캡처(세션 중간부터 잡은 캡처)에서는 이 칸이 비어요. 정리하면 암호화된 공유에서도 **누가(세션 설정), 어느 공유에(TREE_CONNECT), 언제, 얼마나 주고받았는지(크기와 시각)**&#8203;는 보여요. 공유 단위가 아니라 서버 전체에 암호화를 걸었다면 TREE_CONNECT부터 암호화되어 공유 이름도 사라지고, 계정까지만 남습니다.

### 6.2 SMB1으로 접속하려 하면 { #smb1-refused }

**조건.** 클라이언트가 SMB1만 쓰도록 강제해 같은 서버에 접속을 시도했어요. 오래된 기기나 오래된 도구가 이런 모양입니다.

```bash
smbclient //fs01.corp.example/projects -U 'jkim%Practice-Only-2' --use-kerberos=disabled \
  --option='client min protocol=NT1' -m NT1 -c 'ls'
```

- `--option='client min protocol=NT1'`, `-m NT1`: 가장 낮은 버전과 가장 높은 버전을 모두 SMB1(`NT1`)로 묶어요.

**(직접 실행 결과)** (클라이언트 화면)

```text
smbXcli_negprot_smb1_done: No compatible protocol selected by server.
Protocol negotiation to server fs01.corp.example (for a protocol between NT1 and NT1) failed: NT_STATUS_INVALID_NETWORK_RESPONSE
```

**(직접 실행 결과)** (`tshark -r smb.pcap -Y 'tcp.stream==2 && smb' -O smb | grep -E "Dialect|Selected Index|Requested"`)

```text
        Requested Dialects
            Dialect: NT LANMAN 1.0
                Buffer Format: Dialect (2)
            Dialect: NT LM 0.12
                Buffer Format: Dialect (2)
        Selected Index: -1, server does not support any of the listed dialects
```

**해석.** 클라이언트는 SMB1의 방언 두 개를 제안했고, 서버는 `Selected Index: -1`, 곧 "아는 게 없다"로 답했어요. Samba는 4.11부터 서버와 클라이언트의 최소 버전 기본값이 SMB 2.0.2라서 SMB1을 받지 않습니다. Zeek의 `conn.log`에는 이 연결이 `service` 칸이 빈 짧은 연결(보낸 66바이트, 받은 41바이트)로만 남았어요. **실패한 SMB1 시도는 Zeek의 SMB 로그에 나오지 않으니**, SMB1을 쓰는 기기를 찾으려면 tshark로 `smb`(SMB1) 필터를 걸거나, 9절의 Windows 이벤트(SmbClient의 32000, 32002)를 봐야 해요.

## 7. 소음과 신호 { #noise-and-signals }

### 7.1 평소의 소음 { #noise }

도메인 네트워크의 SMB는 대부분 **사람이 하지 않은 일**이에요. 아래는 걸러 두고 시작할 만한 반복입니다.

- **그룹 정책.** 도메인 PC는 90분마다(여기에 0~30분의 무작위 지연) 도메인 컨트롤러의 `SYSVOL` 공유에서 `GPT.INI`를 읽어 정책이 바뀌었는지 확인해요. 로그온 스크립트는 `NETLOGON`에서 읽습니다.
- **`IPC$`와 DFS 확인.** 5.2절에서 본 것처럼 공유에 들어갈 때마다 나와요.
- **공유 목록과 프린터.** 탐색기에서 서버를 열면 `IPC$` 위의 `srvsvc` 파이프로 공유 목록을 묻고, 인쇄하면 `spoolss` 파이프를 써요.
- **폴더 변경 알림.** 탐색기 창을 열어 둔 동안 CHANGE_NOTIFY가 계속 걸려 있어요.
- **자동 동기화.** 폴더 리디렉션, 오프라인 파일, 백업 에이전트, 백신의 업데이트 공유처럼 정해진 시각에 정해진 경로를 읽고 쓰는 일.

거르는 방법은 간단해요. `smb_mapping.log`에서 공유 경로별로 세고, `smb_files.log`에서 이름별로 세어 **매일 같은 시각, 같은 모양**으로 나오는 것을 먼저 알아 둡니다. 3.4강에서 플로우의 평소 모양을 그림으로 본 것과 같은 생각이에요.

### 7.2 눈여겨볼 모양 { #signals }

하나만으로 침해라고 말할 수 있는 것은 없어요. 아래 모양이 **겹칠수록** 더 들여다봅니다.

- **평소와 다른 방향.** SMB의 평소 방향은 "PC → 서버"예요. PC끼리, 또는 **서버에서 PC로** 가는 445는 드물어요. 1절의 "데이터베이스 서버 → 관리자 PC"가 이 경우입니다.
- **관리 공유.** `C$`, `ADMIN$` 같은 관리 공유(이름 끝이 `$`인 숨은 공유)에 사람 계정이 접속하는 일은 많지 않아요. 원격 관리 도구는 `ADMIN$`에 실행 파일을 올리고 `IPC$`의 `svcctl` 파이프로 서비스를 만들어 실행합니다. Zeek는 이 RPC 호출을 `dce_rpc.log`에 `svcctl`과 작업 이름(`CreateServiceW` 등)으로 남겨요. 대상 컴퓨터에는 서비스 설치 기록(7045, 4697)이 남습니다.
- **짧은 시간의 여러 대상.** 한 출발지가 몇 분 안에 여러 컴퓨터의 445에 차례로 짧게 붙는 모양. 1절의 02:11처럼 접근 권한을 확인하거나 퍼지는 모양일 수 있어요.
- **실패의 반복.** `STATUS_LOGON_FAILURE`(인증 실패), `STATUS_ACCESS_DENIED`(권한 없음), `STATUS_BAD_NETWORK_NAME`(없는 공유)이 여러 계정이나 여러 공유 이름에 걸쳐 반복되면 추측과 탐색이에요.
- **대량의 읽기, 대량의 쓰기와 이름 바꾸기.** 업무 시간 밖에 한 세션에서 많은 파일을 읽으면 수집, 같은 파일을 읽고(READ) 같은 크기로 쓰고(WRITE) 확장자를 바꾸는(SET_INFO) 일이 수천 번 반복되면 **랜섬웨어의 암호화**를 의심해요.
- **이상한 계정.** 평소 그 서버를 쓰지 않던 계정, NTLM의 도메인 칸이 도메인 이름이 아닌 **컴퓨터 이름**인 로컬 계정, 서비스 계정의 대화형 사용.
- **엉뚱한 컴퓨터에서 쓰인 계정.** NTLM 인증 메시지에는 계정과 함께 **컴퓨터 이름**이 실려요. 평소 자기 PC에서만 접속하던 계정이 다른 PC나 서버의 이름(또는 출발지 IP)으로 나타나면, 훔친 비밀번호 해시로 인증하는 **pass-the-hash**를 의심할 수 있어요. 관리자 계정이 짧은 시간에 여러 출발지에서 보이는 경우도 마찬가지예요. 출발지 컴퓨터의 4624(로그온 유형 9 등)나 4648 기록과 맞춰 봅니다.
- **공유 전체를 훑는 클라이언트.** 한 세션에서 QUERY_DIRECTORY가 폴더마다 이어지고, 열었다 닫는 FileId가 수백·수천 개 나오면 공유를 통째로 둘러보거나(정찰) 복사하는 모양이에요. 다만 백신의 네트워크 드라이브 검사, 백업과 색인 서비스도 똑같이 보이니, 그 계정과 출발지가 그런 서비스인지 먼저 확인하세요.

### 7.3 서버 쪽 기록 { #server-events }

네트워크에서 본 것은 서버의 이벤트 로그로 맞대어 확인해요. 감사 정책이 켜져 있어야 남는다는 점은 3.8강과 같습니다.

| 이벤트 | 기록 위치 | 뜻 | 조사에서의 쓰임 |
| --- | --- | --- | --- |
| 4624 | 보안 | 로그온 성공. SMB 접속은 **로그온 유형 3**(네트워크) | 계정, 출발지 주소, 인증 방식(Kerberos/NTLM) |
| 5140 | 보안 | 네트워크 공유에 접근함(File Share 감사) | 공유 이름, 계정, 출발지 주소. TREE_CONNECT와 짝 |
| 5145 | 보안 | 공유 안의 파일·폴더에 대한 접근 권한을 확인함(Detailed File Share 감사) | **상대 경로와 요청한 권한**(쓰기, 지우기 등). 양이 매우 많아요 |
| 5142, 5143, 5144 | 보안 | 공유를 추가, 변경, 삭제함 | 공격자가 만든 임시 공유 |
| 7045 | 시스템 | 서비스가 설치됨(Service Control Manager) | `svcctl`로 만든 원격 서비스의 이름과 실행 경로 |
| 4697 | 보안 | 서비스가 설치됨(Security System Extension 감사) | 7045와 같은 일을 보안 로그에서 |

5145는 암호화된 SMB에서도 서버 안에서 남기 때문에, 6.1절처럼 네트워크에서 파일 이름이 사라졌을 때 **가장 중요한 보충 기록**이에요. 대신 양이 아주 많아서 상시로 켜 두지 않는 회사가 많습니다. 켜져 있는지부터 확인하세요.

## 8. 실제 조사에서의 해석 { #in-practice }

1절의 목요일 새벽을, 플로우만 있는 지금 상태와 SMB 패킷이나 서버 기록이 있을 때로 나눠 정리해 볼게요.

**① 관찰한 사실.** 2026-11-12 02:11에 관리자 PC `10.10.5.12`가 서버 네 대의 445번에 1초 안팎의 연결을 하나씩 열었어요(각각 7~9KB). 02:40부터 02:51까지 데이터베이스 서버 `10.10.1.50`이 관리자 PC의 445번으로 연결 다섯 개를 열었고, 데이터베이스 쪽이 보낸 양이 약 515MB였습니다. 03:20부터는 사용자 PC `10.10.6.23`이 관리자 PC의 445번으로 연결을 열어 관리자 PC 쪽에서 비슷한 양을 받았어요.

**② 가설.** 관리자 PC를 손에 넣은 누군가가 02:11에 서버들의 관리 공유에 접근할 수 있는지 확인하고, 데이터베이스 서버에서 관리자 PC의 공유로 자료를 **밀어 넣은** 뒤(서버에서 PC로의 SMB 쓰기), 사용자 PC에서 그것을 **가져갔을** 수 있어요. 연결 다섯 개와 비슷한 크기로 보아 파일 여러 개를 나눠 옮겼을 가능성도 있습니다. 하지만 플로우만으로는 이것이 백업 작업이나 관리자의 정당한 작업이 아니라고 말할 수 없어요.

**③ 추가 증거가 필요한 결론.** 패킷이 있다면 이번 회차의 방법으로 답을 채웁니다. 협상 응답으로 버전과 암호화 여부를 먼저 보고, 세션 설정에서 **계정**(NTLM이면 사용자·도메인·컴퓨터 이름, Kerberos면 3.8강처럼 `cifs/` 서비스 티켓의 계정)을, TREE_CONNECT에서 **공유 경로**(`\\10.10.5.12\C$`인지, 새로 만든 공유인지)를, CREATE에서 **파일 이름**과 Create Action(새로 만들었나)을, WRITE 길이의 합으로 **파일별 크기**를 확인해요. 03:20의 세션에서 같은 이름의 파일을 같은 크기로 READ했다면 "데이터베이스 서버에서 온 파일이 사용자 PC로 갔다"를 말할 수 있고, 3.10강의 방법으로 파일을 꺼내 해시를 비교하면 더 단단해집니다. 패킷이 없거나 암호화돼 있다면 관리자 PC의 보안 로그에서 그 시각의 4624(유형 3, 출발지 `10.10.1.50`과 `10.10.6.23`)로 계정을, 5140으로 공유를, 5145(켜져 있다면)로 파일 경로를, 5142로 공유를 새로 만들었는지를 찾아요. 02:11의 짧은 연결들은 대상 서버들의 4624와 5140, 그리고 7045로 "들어가 보기만 했는지, 서비스를 만들었는지"를 가립니다.

SMB를 볼 때의 확인 순서를 정리하면 이래요.

1. `conn.log`의 `service`로 SMB 연결을 모으고, 방향(누가 열었나)과 크기로 평소와 다른 것을 고릅니다.
2. 협상 응답에서 버전과 암호화 여부를 봐요. 무엇을 볼 수 있을지가 여기서 정해집니다.
3. 세션 설정에서 계정을, TREE_CONNECT에서 공유를 확인해요(`ntlm.log`, `kerberos.log`, `smb_mapping.log`).
4. CREATE의 이름과 옵션, Create Action으로 파일 동작을, READ·WRITE 길이로 양을 봅니다(`smb_files.log`, `files.log`).
5. FileId와 SessionId는 그 세션 안에서만 이어요. 세션을 넘어서는 이름과 시각으로 잇습니다.
6. 서버의 4624, 5140, 5145, 7045로 맞대어 확인하고, 볼 수 없었던 부분(암호화, 캡처 전에 시작된 세션)을 보고서에 적어요.

## 9. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] SMB 서명이 기본으로 요구된다** (확인: 2026-12-09). Windows 11 24H2와 Windows Server 2025부터 들어오고 나가는 모든 SMB 연결에 서명이 기본으로 요구돼요. 그 전에는 도메인 컨트롤러의 `SYSVOL`·`NETLOGON` 접속 정도만 서명을 요구했습니다. 서명은 내용을 숨기지 않으니 **파일 이름과 데이터는 여전히 보여요**. 다만 5.2절처럼 `sign_required`가 `False`인 연결이 최신 Windows 사이에서 보인다면, 누군가 정책을 낮췄거나 오래된 기기가 끼어 있다는 뜻일 수 있어요. [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening).
- **[변경됨] 게스트 접속 차단과 클라이언트 쪽 통제** (확인: 2026-12-09). Windows 11 24H2부터 Pro 에디션도 게스트 접속과 게스트로의 대체(guest fallback)를 허용하지 않아요. 같은 문서에 따르면 SMB 클라이언트가 NTLM을 쓰지 않도록 막을 수 있고(기본은 꺼짐), 허용할 최소·최대 버전을 정할 수 있습니다. 또 클라이언트가 445·443·5445가 아닌 **다른 포트**로 접속할 수 있게 됐어요. 그래서 "445만 보면 된다"는 가정은 점점 약해지고, Zeek의 `service` 칸처럼 내용으로 알아보는 방법이 중요해집니다.
- **[변경됨] SMB over QUIC** (확인: 2026-12-09). Windows Server 2025부터 모든 에디션에서 쓸 수 있어요(2022에서는 Azure Edition만). UDP 443 위의 TLS 1.3 터널 안으로 인증을 포함한 SMB 전체가 들어가서, 네트워크에서는 **QUIC 연결만** 보입니다. 클라이언트는 보통 TCP가 실패하거나 명시적으로 요청할 때 QUIC을 써요. 이 연결에서는 계정도 공유도 보이지 않으니, 서버의 이벤트와 SMB 서버 로그가 거의 유일한 기록이 됩니다. [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic).
- **[주의] 암호화는 여전히 기본이 아니다** (확인: 2026-12-09). 서명과 달리 암호화는 관리자가 서버나 공유에 켜야 하고, 클라이언트가 요구하도록 설정할 수도 있어요. 회사가 민감한 공유에 암호화를 켰다면 6.1절처럼 그 공유의 파일 이름은 네트워크에서 사라집니다. 사고가 나기 전에 5140·5145 감사를 켜 두도록 권할 이유예요.
- **[변경됨] SMBv1의 퇴장** (확인: 2026-12-09). Windows 11과 Windows Server 2019~2025는 새로 설치하면 SMBv1이 없어요. Windows 10 Home·Pro(1709)는 SMBv1 클라이언트가 남아 있지만, 합계 15일 동안 쓰지 않으면 스스로 지워집니다. `Microsoft-Windows-SmbClient/Security` 로그의 32002는 SMB1 협상 응답을 받았다는 기록이고, 32000은 이 컴퓨터가 SMB1을 쓸 수 없는데 상대가 SMB1로 답했다는 기록이에요. 그리고 **Windows Server 2028 Preview에는 SMBv1이 아예 없어서 설치하거나 켤 수도 없습니다.** [SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows)(2026-11-18 갱신).
- **[보충] 연습 서버(Samba)의 기본값** (확인: 2026-12-10, 직접 실행). Samba는 4.11부터 서버와 클라이언트의 최소 버전 기본값이 SMB 2.0.2예요(6.2절). 이번 연습의 Samba 4.19 단독 서버는 서명을 요구하지 않았고, 암호화는 설정한 공유(`hr`)에만 걸렸습니다. 리눅스 기반 NAS도 비슷한 기본값을 쓰는 경우가 많으니, Windows의 기본값이 회사의 모든 SMB 서버에 해당한다고 가정하지 마세요. [Samba 4.11.0 Release Notes](https://www.samba.org/samba/history/samba-4.11.0.html).

## 10. 정리 { #summary }

- SMB는 Windows의 파일 공유이자 그룹 정책, 인쇄, 원격 관리의 통로예요. 내부 이동과 자료 수집, 랜섬웨어가 자주 지나갑니다.
- 버전은 협상에서 정해져요. 3.0부터 암호화가 있고, 3.1.1은 사전 인증 무결성을 더했습니다. 협상 응답을 먼저 보면 이 연결에서 무엇을 볼 수 있을지 알 수 있어요.
- 서명은 위조를 막을 뿐 내용을 숨기지 않아요. 암호화는 TREE_CONNECT 이후(공유 단위) 또는 세션 설정 이후(서버 단위)를 덩어리로 만듭니다.
- 계정은 세션 설정에, 공유는 TREE_CONNECT에, 파일 이름은 CREATE에 한 번씩 나오고, 그 뒤로는 번호(SessionId, TreeId, FileId)만 오가요. 번호는 그 세션 안에서만 의미가 있습니다.
- 지우기는 Delete On Close를 붙인 CREATE(또는 SET_INFO의 지우기 표시), 이름 바꾸기는 SET_INFO예요. CREATE 응답에는 Create Action과 네 가지 시각, 크기가 있습니다.
- Zeek의 `smb_mapping.log`는 공유 접속을, `smb_files.log`는 열기·이름 바꾸기·지우기를, `files.log`는 전송 방향과 크기를 남겨요. 암호화된 부분과 실패한 SMB1 시도는 남지 않습니다.
- 네트워크에서 본 것은 서버의 4624(유형 3), 5140, 5145, 7045로 맞대어 확인해요.

## 복습 문제 { #review }

**문제 1. (협상 읽기)** 2026년에 잡은 패킷에서 사용자 PC와 사무실 복합기 사이의 SMB 협상 응답에 `Dialect: 0x0202`가 적혀 있어요. 이 연결에 대해 무엇을 말할 수 있고, 무엇을 확인하면 좋을까요?

??? success "정답과 해설"
    SMB 2.0.2로 협상됐으니 **암호화가 없는** 연결이에요. 오간 파일 이름과 내용이 모두 보입니다(스캔한 문서가 그대로 있을 수 있으니 pcap을 조심해서 다뤄요). 2.0.2를 고른 것은 복합기 쪽이 그보다 높은 버전을 모르기 때문일 가능성이 커요. 확인할 것은 그 기기의 펌웨어와 설정(더 높은 버전을 켤 수 있는지), 그리고 최신 Windows가 서명을 요구하는 환경이라면 그 기기 때문에 정책을 낮춘 곳이 없는지예요. 기기가 아닌 PC끼리 2.0.2가 나왔다면 누군가 일부러 낮은 버전을 골랐을 수 있으니 더 들여다봅니다.

**문제 2. (번호의 함정)** 한 pcap에 연결이 두 개 있어요. 연결 A에서 FileId `0000000a-…`로 2MB를 READ했고, 연결 B에서도 같은 FileId `0000000a-…`로 2MB를 READ했습니다. 동료가 "같은 파일을 두 번 받아 갔네"라고 해요. 맞을까요?

??? success "정답과 해설"
    번호만으로는 말할 수 없어요. FileId는 **그 세션 안에서만** 의미가 있어서, 다른 연결의 같은 번호는 전혀 다른 파일일 수 있습니다. 서버가 번호를 단순하게 매기면 이런 일이 흔해요. 각 연결에서 그 FileId를 돌려준 **CREATE 응답**을 찾아 요청의 파일 이름과 TreeId의 공유 경로를 확인해야 해요. 이름과 공유, 크기, 수정 시각이 같다면 같은 파일일 가능성이 크고, 3.10강처럼 두 세션에서 꺼낸 파일의 해시가 같으면 확정할 수 있습니다.

**문제 3. (지운 흔적)** 사용자가 "그 파일은 지운 적이 없다"고 해요. 그날의 SMB 캡처에서 그 파일 이름으로 된 요청은 CREATE 하나와 CLOSE 하나뿐이에요. 지웠는지 어떻게 확인할까요?

??? success "정답과 해설"
    CREATE 요청을 펼쳐 **Desired Access에 DELETE(`0x00010000`)**&#8203;가 있는지, **Create Options에 Delete On Close(`0x00001000`)**&#8203;가 켜져 있는지 봐요. 둘 다 있고 이어서 CLOSE가 성공했다면 닫는 순간 지워진 거예요. 다른 방법으로 지우는 경우는 그 사이에 SET_INFO로 지우기 표시(FileDispositionInformation)를 붙인 요청이 있어요. Zeek의 `smb_files.log`라면 `SMB::FILE_DELETE`로 바로 보입니다. 그다음 세션의 계정과 컴퓨터 이름을 확인하고, 서버의 5145(지우기 권한 요청)가 있다면 함께 봐요. 다만 "그 사용자가 했다"고 말하려면 그 시각에 그 PC를 누가 쓰고 있었는지도 확인해야 합니다.

**문제 4. (암호화된 세션)** 파일 서버로의 SMB 세션이 협상과 세션 설정 직후부터 전부 `Encrypted SMB3`예요. TREE_CONNECT도 보이지 않습니다. 이 세션에서 알 수 있는 것과 없는 것은 무엇이고, 무엇으로 채울까요?

??? success "정답과 해설"
    TREE_CONNECT까지 암호화됐으니 **서버 단위의 암호화**예요. 알 수 있는 것은 출발지와 목적지, 시각, 협상된 버전과 암호 방식, 세션 설정의 계정(NTLM이면 사용자·도메인·컴퓨터 이름, Kerberos면 Kerberos 기록의 계정), 그리고 변환 헤더의 SessionId와 메시지 크기로 본 주고받은 양과 리듬이에요. 알 수 없는 것은 공유 이름, 파일 이름, 동작의 종류예요. 서버의 5140(공유)과 5145(파일 경로와 권한), 4624(로그온)로 채우고, 서버의 파일 시스템 기록과 단말의 기록도 봅니다.

**문제 5. (랜섬웨어의 모양)** 새벽 3시, 한 PC에서 파일 서버로 간 SMB 세션 하나에서 5분 동안 같은 모양이 4,000번 반복돼요. CREATE → READ(전체 크기) → WRITE(같은 크기) → SET_INFO(이름 끝에 `.locked`를 붙임) → CLOSE. 무엇을 먼저 하고, 무엇을 확인할까요?

??? success "정답과 해설"
    파일을 읽고 같은 크기로 다시 쓴 뒤 확장자를 바꾸는 반복은 **랜섬웨어가 공유 폴더를 암호화하는** 전형적인 모양이에요. 지금 진행 중이라면 먼저 그 PC를 네트워크에서 떼거나 그 세션의 계정을 막아 피해를 멈추는 대응을 요청합니다. 그다음 세션 설정의 계정과 컴퓨터 이름, 시작 시각과 첫 파일, 영향을 받은 공유와 파일 목록(`smb_files.log`의 `SMB::FILE_RENAME`과 `prev_name`)을 정리해요. 같은 계정이 다른 서버에도 같은 일을 했는지, 그 PC에 무엇이 처음 들어왔는지(이메일, 원격 접속, 3.5강의 방법으로 거슬러 오르기)도 확인합니다. 이름 바꾸기 목록은 복구 범위를 정하는 데 그대로 쓰여요.

**문제 6. (플로우와 패킷)** 1절의 "데이터베이스 서버 → 관리자 PC 445, 약 515MB"에 대해, 플로우만으로 말할 수 있는 것과 SMB 패킷이 있어야 말할 수 있는 것을 나눠 보세요.

??? success "정답과 해설"
    플로우만으로: 데이터베이스 서버가 관리자 PC의 SMB 포트로 연결을 **열었고**, 데이터베이스 쪽이 약 515MB를 **보냈다**는 것(3.5강의 양방향 보기), 시각과 연결 수, 그리고 이 방향이 평소에 없다는 것. 이것만으로도 "서버에서 관리자 PC로 대량 쓰기"라는 강한 단서예요. 패킷이 있어야 말할 수 있는 것: 프로토콜이 정말 SMB인지(`service`), 어떤 **계정**으로, 어느 **공유**에(관리 공유인지 새 공유인지), 어떤 **이름**의 파일을 몇 개, 각각 얼마나 썼는지, 암호화되어 있었는지. 그리고 사용자 PC가 03:20에 받아 간 것이 **같은 파일**인지(이름, 크기, 3.10강의 해시 비교)도 패킷이 있어야 확인할 수 있어요. 패킷이 없다면 관리자 PC의 4624, 5140, 5145로 일부를 채웁니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Samba 4.19.5(Ubuntu 24.04 패키지, 단독 파일 서버 `smbd`와 `smbclient`), dumpcap·tshark 4.2.2, Zeek 9.0.1(공식 Docker 이미지). 실행 결과는 2026-12-10 새벽(KST)에 얻었습니다.
- Microsoft, [\[MS-SMB2\]: Server Message Block (SMB) Protocol Versions 2 and 3](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2), 그중 [1.7 Versioning and Capability Negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fac3655a-7eb5-4337-b0ab-244bbcd014e8)(버전, 서명과 암호 방식). 확인: 2026-12-09.
- Microsoft, [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic), [SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows). 확인: 2026-12-09.
- Microsoft, [Event 5145](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145), [Audit Detailed File Share](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-detailed-file-share), [Event 5144](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5144). 확인: 2026-12-09.
- Zeek, [SMB Logs (plus DCE-RPC, Kerberos, NTLM)](https://docs.zeek.org/en/master/reference/logs/smb.html). 확인: 2026-12-09.
- Wireshark Wiki, [SMB2](https://wiki.wireshark.org/SMB2). 확인: 2026-12-09.
- Samba, [Samba 4.11.0 Release Notes](https://www.samba.org/samba/history/samba-4.11.0.html)(최소 버전 기본값 SMB2_02). 확인: 2026-12-09.
- 이 사이트의 [Zeek](../../../network/zeek/index.md), [Wireshark와 tshark](../../../network/wireshark-tshark.md). 이 시리즈의 [2.8강 Zeek](../part-2/zeek.md), [2.11강 Windows 이벤트 로그](../part-2/windows-event-logs.md), [3.5강](lab-lateral-movement.md), [3.8강](windows-domain-exchange.md).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 연습 파일 서버, 스크립트, 캡처는 직접 만들고 실행했으며, 사례와 주소, 계정은 가상입니다.
