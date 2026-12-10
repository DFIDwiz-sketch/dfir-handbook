---
title: "3.7강 — FTP: 두 개의 연결, 능동·수동 모드, FTPS·SFTP"
tags:
  - training
  - network-forensics
  - ftp
  - file-transfer
---

# 3.7강 — FTP: 두 개의 연결, 능동·수동 모드, FTPS·SFTP { #ftp }

!!! abstract "이번 회차의 범위"
    - FTP가 **명령용 연결과 데이터용 연결을 따로** 쓰는 이유와, 그것이 조사에 주는 장점과 함정
    - 제어 연결의 명령(USER, PASS, PASV, PORT, RETR, STOR 등)과 세 자리 응답 코드 읽기
    - 수동 모드(PASV, EPSV)와 능동 모드(PORT, EPRT): 누가 데이터 연결을 여는가
    - 연습 서버로 세션을 직접 잡고 tshark로 명령과 파일을 꺼내기(직접 실행)
    - [주의] 능동 모드에서 서버가 20번이 아닌 포트로 연결하면 Wireshark가 데이터 연결을 알아보지 못한다(직접 확인, 소스 확인)
    - 같은 세션을 Zeek와 플로우로 보기. Zeek의 `ftp.log`가 **기본으로 남기지 않는 것**
    - FTPS(AUTH TLS)를 걸면 무엇이 사라지는지, 그리고 SFTP·SCP는 FTP가 아니라는 것

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 새벽(KST)에 얻었습니다. 루프백 장치에 사설 주소 두 개(`10.10.1.30`, `10.10.6.40`)를 붙여 서버와 클라이언트를 흉내 냈어요. 서버는 파이썬 pyftpdlib 2.2.0, 클라이언트는 파이썬 3.13의 표준 라이브러리 `ftplib`, 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2와 Zeek 9.0.1(공식 Docker 이미지), 플로우는 nfpcapd·nfdump 1.7.3, 인증서는 OpenSSL 3.0.13으로 만들었습니다. 사례는 **(가상 사례)**&#8203;이고, 계정과 비밀번호는 연습용으로 지어낸 것이에요.

## 1. 상황: 새벽의 FTP 연결 { #situation }

**(가상 사례)** 설계 도면을 협력업체와 주고받는 오래된 사내 FTP 서버(`10.10.1.30`)가 있어요. 플로우를 보던 동료가 묻습니다. "새벽에 사용자 PC `10.10.6.40`이 이 서버의 21번 포트로 접속했는데, 21번 연결은 몇 KB밖에 안 돼. 그런데 그 직후에 두 컴퓨터 사이에 처음 보는 높은 포트끼리의 연결이 여러 개 있어. 이게 다 뭐야?"

이 질문에 답하려면 FTP가 **연결 하나로 일하지 않는다**는 걸 알아야 해요. 21번 연결이 작았던 건 그 연결로는 **명령만** 오갔기 때문이고, 높은 포트끼리의 연결들이 실제 **파일**을 날랐을 가능성이 큽니다. 이번 회차는 그 구조를 이해하고, 같은 모양의 세션을 직접 만들어 패킷, Zeek 로그, 플로우로 차례로 읽어 봐요.

## 2. 왜 아직 FTP를 알아야 하나 { #why-ftp }

브라우저는 이미 FTP를 버렸습니다(9절). 그런데 조사자는 왜 FTP를 알아야 할까요?

첫째, **아직 많이 남아 있어요**. 복합기의 "스캔해서 FTP로 보내기", 공장 설비와 오래된 업무 시스템, 웹 호스팅의 파일 올리기, 협력업체와의 대량 파일 교환에서 여전히 쓰입니다. 둘째, **공격자도 씁니다**. 훔친 자료를 공격자의 FTP 서버로 올리거나, 감염된 PC가 FTP로 명령과 파일을 주고받는 일이 있어요. MITRE ATT&CK에도 파일 전송 프로토콜을 통신 수단으로 쓰는 기법(T1071.002)과 암호화되지 않은 프로토콜로 빼내는 기법(T1048.003)이 따로 있습니다. 셋째, **조사자에게는 고마운 프로토콜**이에요. 평문이라서 패킷만 있으면 계정 이름, 비밀번호, 파일 이름, 파일 내용까지 그대로 보입니다. 이렇게 많은 걸 보여 주는 프로토콜은 이제 드물어요.

## 3. 두 개의 연결 { #two-connections }

**비유: 창고에 전화로 주문하기.** 창고에 전화를 걸어 "3번 선반의 상자를 보내 주세요"라고 말하면(명령), 상자는 전화선이 아니라 **따로 출발하는 트럭**으로 와요(데이터). 전화는 주문하고 "보냈습니다", "받았습니다"를 확인하는 데만 씁니다. 상자를 여러 개 주문하면 트럭도 여러 번 오고요. FTP의 제어 연결(control connection)과 데이터 연결(data connection)이 이 관계입니다.

**비유가 안 맞는 곳.** 트럭이 어디로 갈지는 보통 주문하는 사람이 정하죠. FTP에서는 **누가 트럭을 보내느냐(누가 데이터 연결을 여느냐)**&#8203;가 모드에 따라 바뀝니다. 그리고 FTP의 트럭은 상자 **한 개만** 싣고 다녀요. 파일 하나, 목록 하나마다 새 데이터 연결이 열리고, 다 보내면 닫힙니다.

**실제 원리.** 클라이언트는 서버의 **TCP 21**로 제어 연결을 엽니다. 이 연결로 사람이 읽을 수 있는 영어 단어 명령(`USER`, `RETR` 등)을 보내고, 서버는 세 자리 숫자로 시작하는 응답을 돌려줘요. 파일이나 디렉터리 목록을 옮길 때마다 **두 번째 TCP 연결**이 따로 열립니다. 그 연결의 주소와 포트는 제어 연결 안의 대화로 정해져요. 바로 이 점 때문에 방화벽, NAT, 그리고 분석 도구 모두가 FTP를 까다로워합니다. 제어 연결의 **내용을 읽어야** 다음 연결이 어디로 열릴지 알 수 있거든요.

**그림 1. 제어 연결과 데이터 연결 (수동 모드, 파일 하나 내려받기)**

```mermaid
sequenceDiagram
    participant C as 클라이언트<br/>10.10.6.40
    participant S as 서버<br/>10.10.1.30
    C->>S: 제어 연결 TCP 21 열기
    S-->>C: 220 인사
    C->>S: USER, PASS
    S-->>C: 230 로그인 성공
    C->>S: PASV
    S-->>C: 227 (10,10,1,30,195,85) = 포트 50005
    C->>S: 데이터 연결 TCP 50005 열기
    C->>S: RETR plan-v2.bin (제어 연결로)
    S-->>C: 125 전송 시작 (제어 연결로)
    S->>C: 파일 내용 (데이터 연결로)
    S-->>C: 226 전송 완료 (제어 연결로)
```

**무엇을 봐야 하는지:** 파일 내용을 실은 화살표(아래에서 두 번째)만 데이터 연결이고, 나머지는 모두 제어 연결이에요. 그리고 데이터 연결의 **포트 50005는 제어 연결 안의 227 응답에만** 적혀 있습니다. 제어 연결을 못 읽으면 50005번 연결이 FTP의 일부라는 걸 알 수 없어요.

### 3.1 제어 연결의 명령과 응답 { #commands }

조사에서 자주 보는 명령과 응답만 추렸어요. 명령은 대소문자를 가리지 않고, 줄 끝은 CRLF입니다.

| 명령 | 뜻 | 조사에서의 의미 |
| --- | --- | --- |
| `USER`, `PASS` | 계정 이름, 비밀번호 | 평문이면 그대로 보임. 보고서에서는 가림 |
| `AUTH TLS` | 이제부터 TLS로 암호화 | 이 뒤의 명령은 보이지 않음(7절) |
| `CWD`, `PWD` | 디렉터리 이동, 현재 위치 | 파일의 전체 경로를 알려면 필요 |
| `TYPE I`, `TYPE A` | 이진(바이너리), 문자(ASCII) 전송 | ASCII면 줄바꿈이 바뀌어 해시가 달라질 수 있음 |
| `PASV`, `EPSV` | 수동 모드 요청 | 응답(227, 229)에 데이터 포트 |
| `PORT`, `EPRT` | 능동 모드: 여기로 연결해 달라 | 인자에 클라이언트의 주소와 포트 |
| `LIST`, `NLST`, `MLSD` | 디렉터리 목록 | 목록 자체가 데이터 연결로 옴. 그 시점에 있던 파일이 보임 |
| `RETR` | 내려받기 | 서버 → 클라이언트로 파일 |
| `STOR`, `APPE`, `STOU` | 올리기, 이어 붙이기, 고유 이름으로 올리기 | 클라이언트 → 서버로 파일 |
| `DELE`, `RNFR`/`RNTO`, `MKD`, `RMD` | 삭제, 이름 바꾸기, 디렉터리 만들기·지우기 | 흔적 지우기나 준비 작업 |
| `REST`, `SIZE` | 이어받기 위치, 파일 크기 | 끊긴 전송을 이어서 받는 경우 |

응답 코드는 첫 자리로 대략 읽어요. **1xx**는 "시작했다, 더 기다려라"(125, 150), **2xx**는 "끝났다, 성공"(200, 226 전송 완료, 227 수동 모드 주소, 229 확장 수동 모드, 230 로그인 성공), **3xx**는 "다음 정보가 필요하다"(331 비밀번호를 보내라), **4xx**는 "일시적 실패, 다시 해 볼 수 있다"(425 데이터 연결 실패, 421 서비스 종료), **5xx**는 "영구 실패"(530 로그인 실패, 550 파일 없음·권한 없음)예요. 조사에서는 **226이 있었는지**가 중요합니다. `RETR` 명령만 있고 226이 없다면 전송이 끝나지 않았을 수 있어요.

### 3.2 수동 모드: 클라이언트가 데이터 연결을 연다 { #passive }

`PASV`를 보내면 서버가 데이터용 포트를 하나 열고 `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`로 알려 줍니다. 앞의 네 숫자가 주소, 뒤의 두 숫자가 포트예요. 포트는 **p1 × 256 + p2**로 계산합니다. 예를 들어 `(10,10,1,30,195,85)`는 `10.10.1.30`의 195 × 256 + 85 = **50005**번이에요. 그러면 클라이언트가 그 포트로 연결을 엽니다(그림 1).

IPv6와 NAT 때문에 나온 확장판이 `EPSV`예요(RFC 2428). 응답은 `229 Entering Extended Passive Mode (|||6446|)`처럼 **포트만** 담고, 주소는 제어 연결과 같은 것을 씁니다. 주소가 대화 안에 없으니 NAT 장비가 내용을 고쳐 쓸 필요가 없어요.

수동 모드는 클라이언트가 바깥으로 연결을 여는 형태라 클라이언트 쪽 방화벽과 잘 맞아서, 오늘날 대부분의 클라이언트가 기본으로 씁니다. 대신 서버는 높은 포트 여러 개를 받아 줘야 하니, 서버 관리자는 보통 **수동 모드 포트 범위**를 정해 두어요(이번 연습 서버는 50000~50010).

### 3.3 능동 모드: 서버가 데이터 연결을 연다 { #active }

`PORT h1,h2,h3,h4,p1,p2`를 보내면 클라이언트가 자기 쪽에 포트를 열어 두고 "여기로 연결해 달라"고 알리는 거예요. 서버가 그 주소와 포트로 **거꾸로** 연결을 엽니다. RFC 959는 서버 쪽 데이터 포트의 기본값을 제어 포트 바로 아래(L-1), 즉 21번 서버라면 **20번**으로 정해요. `EPRT |1|10.10.6.40|46195|`처럼 주소 종류를 함께 적는 확장판도 있습니다.

**그림 2. 능동 모드에서 데이터 연결이 열리는 방향**

```mermaid
sequenceDiagram
    participant C as 클라이언트<br/>10.10.6.40
    participant S as 서버<br/>10.10.1.30
    C->>S: PORT 10,10,6,40,137,187 (제어 연결로)
    Note over C: 포트 35259에서 기다림
    S->>C: 데이터 연결 열기<br/>서버의 어떤 포트 → 클라이언트 35259
    S-->>C: 200 (제어 연결로)
    C->>S: RETR plan-v2.bin
    S->>C: 파일 내용 (데이터 연결로)
    S-->>C: 226 전송 완료
```

**무엇을 봐야 하는지:** 데이터 연결의 화살표가 **서버에서 클라이언트로** 향해요. 방화벽 기록이나 플로우에서 이 연결만 보면 "서버가 사용자 PC로 먼저 연결했다"는, 보통이라면 수상한 방향으로 보입니다. FTP 능동 모드라는 걸 알면 자연스러운 일이에요. 반대로, 외부 서버에서 사내 PC로 들어오는 연결을 "능동 FTP겠지"라고 넘기려면 그 직전에 PC가 그 서버의 21번에 `PORT`를 보냈는지 확인해야 합니다. 서버의 출발 포트가 20번이 아닐 수도 있다는 점은 5절에서 직접 봐요.

**`PORT`의 포트는 왜 1024 이상일까.** 능동 모드에서 클라이언트가 알려 주는 포트는 거의 언제나 1024 이상이에요(그림 2의 35259처럼). 이유는 두 가지예요. 첫째, 유닉스 계열에서 1024 미만 포트는 관리자 권한이 있어야 열 수 있는 **특권 포트**라서, 보통의 FTP 클라이언트 프로그램은 운영체제가 내주는 높은 임시 포트에서 기다립니다. 둘째, 서버 쪽에서도 막아요. `PORT`는 "이 주소의 이 포트로 연결해 달라"는 요청이라, 다른 컴퓨터의 주소와 포트를 적으면 FTP 서버를 **대신 연결해 주는 발판**으로 쓸 수 있거든요(FTP bounce 공격). 그래서 FTP 보안 권고(RFC 2577)는 서버가 1024 미만 포트로는 데이터 연결을 열지 말라고 권해요. 거꾸로, 캡처에서 `PORT`의 주소가 클라이언트 자신이 아니거나 포트가 `25`, `80`, `445` 같은 잘 알려진 포트라면 정상 전송이 아니라 **발판으로 쓰려는 시도**를 의심합니다.

### 3.4 캡처 필터: 포트로 잡을까, 주소로 잡을까 { #capture-filter }

FTP를 잡을 캡처 필터(BPF, [1.7강](../part-1/bpf.md))를 정할 때 두 모드의 차이가 그대로 드러나요.

- **`tcp port 21`만 걸면** 제어 연결만 남아요. 명령과 파일 이름, 계정은 보이지만 **파일 내용은 하나도** 남지 않습니다.
- **`tcp port 21 or tcp port 20`** 은 RFC 959의 기본값대로 능동 모드 데이터가 서버의 20번에서 나올 때만 맞아요. 수동 모드의 데이터 연결은 서버의 높은 포트(이번 연습 서버는 50000~50010)로 가니 모두 빠집니다. 5절의 연결 목록으로 따져 보면, 이번 캡처에서 이 필터에 걸리는 건 제어 연결 두 개(스트림 0, 4)뿐이에요. 연습 서버가 능동 모드 연결도 20번이 아닌 포트(40123, 55019)에서 열었기 때문에 데이터 연결 다섯 개가 모두 빠져요.
- **서버 주소로 잡기(`host 10.10.1.30`)** 가 가장 확실해요. 4.1절에서 이 방법을 썼습니다. 포트와 모드에 상관없이 그 서버가 오간 모든 연결이 남아요. 서버를 모르거나 서버가 여럿이라면 의심 클라이언트의 주소로 잡아도 됩니다.
- 양이 너무 많아 좁혀야 한다면 **제어 포트와 서버의 수동 모드 포트 범위**를 함께 거는 방법이 있어요(`tcp port 21 or tcp portrange 50000-50010`). 다만 서버 설정을 알아야 하고, 능동 모드는 여전히 놓칠 수 있으니 주소 조건을 함께 쓰는 편이 안전합니다.

요약하면 FTP는 **포트가 아니라 주소로** 잡아요. 데이터 연결의 포트는 제어 연결 안의 대화로 그때그때 정해지기 때문이에요.

## 4. 작은 예제: 연습 서버로 세션 하나 잡기 { #small-example }

### 4.1 준비와 캡처 { #capture }

**목표.** 1절의 상황과 같은 모양의 세션을 직접 만들어 패킷으로 잡습니다. 세션은 두 번 열어요. 첫 번째는 수동 모드로 비밀번호를 한 번 틀린 뒤 로그인해서 목록을 보고, 도면 파일을 내려받고, 보고서를 올립니다. 두 번째는 능동 모드로 목록을 보고 같은 도면을 내려받아요.

??? note "mkfiles.py, ftpd.py, client.py (연습용 파일, 서버, 클라이언트)"
    ```python
    # 연습용 파일: 서버에 둘 200KB짜리 "도면"과 올려 보낼 작은 보고서
    import os, random
    random.seed(37)
    os.makedirs('srv/scans', exist_ok=True)
    open('srv/scans/plan-v2.bin', 'wb').write(bytes(random.getrandbits(8) for _ in range(204800)))
    open('report.txt', 'w').write('weekly report (practice file)\n' * 200)
    ```

    ```python
    # 연습용 FTP 서버(가상 사례): 10.10.1.30:21, 계정 하나, 수동 모드 포트 50000~50010
    # python ftpd.py      -> 평문 FTP
    # python ftpd.py tls  -> 명시적 FTPS(AUTH TLS 필수, 데이터 연결도 암호화)
    import os, sys
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
    from pyftpdlib.servers import FTPServer
    tls = len(sys.argv) > 1 and sys.argv[1] == 'tls'
    auth = DummyAuthorizer()
    auth.add_user('scanner', 'practice-only', os.path.abspath('srv'), perm='elradfmw')
    h = TLS_FTPHandler if tls else FTPHandler
    if tls:
        h.certfile, h.keyfile = 'cert.pem', 'key.pem'
        h.tls_control_required = h.tls_data_required = True
    h.authorizer = auth
    h.passive_ports = range(50000, 50011)
    h.banner = 'practice ftp ready'
    FTPServer(('10.10.1.30', 21), h).serve_forever()
    ```

    ```python
    # 연습용 FTP 클라이언트(가상 사례): 10.10.6.40 -> 10.10.1.30
    # 세션 1: 수동 모드. 로그인 한 번 실패한 뒤 LIST, RETR, STOR
    # 세션 2: 능동 모드. LIST, RETR (평문 FTP일 때만)
    import ftplib, io, ssl, sys, time
    tls = len(sys.argv) > 1 and sys.argv[1] == 'tls'
    def session(pasv, wrong_first=False):
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE   # 연습용 자체 서명 인증서
            f = ftplib.FTP_TLS(context=ctx, source_address=('10.10.6.40', 0))
        else:
            f = ftplib.FTP(source_address=('10.10.6.40', 0))
        f.connect('10.10.1.30', 21)
        if wrong_first and not tls:
            try: f.login('scanner', 'wrong-password')
            except ftplib.error_perm as e: print('login failed:', e)
        f.login('scanner', 'practice-only')      # FTP_TLS는 USER 전에 AUTH TLS를 보냄
        if tls: f.prot_p()                       # PBSZ 0 + PROT P: 데이터 연결도 암호화
        f.set_pasv(pasv)
        f.cwd('scans'); f.retrlines('LIST')
        buf = io.BytesIO(); f.retrbinary('RETR plan-v2.bin', buf.write)
        print('downloaded', len(buf.getvalue()), 'bytes,', 'passive' if pasv else 'active')
        if pasv:
            with open('report.txt', 'rb') as r: f.storbinary('STOR report.txt', r)
        f.quit()
    session(True, wrong_first=True)
    time.sleep(2)
    if not tls: session(False)
    ```

```bash
ip addr add 10.10.1.30/32 dev lo
ip addr add 10.10.6.40/32 dev lo
python3 -m venv ftpvenv && ftpvenv/bin/pip install pyftpdlib pyopenssl
ftpvenv/bin/python mkfiles.py
dumpcap -q -i lo -f 'host 10.10.1.30' -P -w ftp.pcap &
ftpvenv/bin/python ftpd.py &
ftpvenv/bin/python client.py
```

- `ip addr add … dev lo` 두 줄: 루프백 장치에 서버용, 클라이언트용 사설 주소를 붙입니다. 한 컴퓨터 안에서 두 컴퓨터처럼 보이게 하는 연습용 설정이에요. 관리자 권한이 필요합니다.
- `python3 -m venv …`: 연습용 가상 환경을 만들고 FTP 서버 라이브러리(pyftpdlib)와 TLS에 필요한 pyOpenSSL을 설치해요.
- `mkfiles.py`: 서버에 둘 200KB(204,800바이트) 도면 파일과 올려 보낼 보고서를 만듭니다. 난수 씨앗이 고정이라 같은 파일이 나와요.
- `dumpcap … -f 'host 10.10.1.30' -P -w ftp.pcap &`: 루프백에서 서버 주소가 들어간 패킷만 잡아 pcap 형식(`-P`)으로 저장합니다. tcpdump가 있다면 `tcpdump -i lo -w ftp.pcap host 10.10.1.30`도 같아요.
- `ftpd.py &`: 연습 서버를 띄웁니다. 21번 포트를 쓰려면 관리자 권한이 필요해요.
- `client.py`: 두 세션을 차례로 실행합니다. 끝나면 서버와 dumpcap을 멈춰요.

**(직접 실행 결과)** (클라이언트 출력)

```text
login failed: 530 Authentication failed.
-rw-r--r--   1 root     root       204800 Dec 09 19:14 plan-v2.bin
downloaded 204800 bytes, passive
-rw-r--r--   1 root     root       204800 Dec 09 19:14 plan-v2.bin
-rw-r--r--   1 root     root         6000 Dec 09 19:14 report.txt
downloaded 204800 bytes, active
```

목록의 시각(`Dec 09 19:14`)은 서버 프로세스의 시간대(UTC)로 찍힌 파일 수정 시각이에요. KST로는 12월 10일 04:14입니다. 두 번째 목록에는 첫 세션에서 올린 `report.txt`가 보여요.

### 4.2 제어 연결 읽기 { #read-control }

```bash
tshark -r ftp.pcap -Y ftp -T fields -E separator='|' \
  -e tcp.stream -e ip.src -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg
```

- `-Y ftp`: FTP 제어 연결로 해석된 패킷만 남깁니다.
- `-T fields -e …`: 필요한 칸만 뽑아요. `tcp.stream`은 TCP 연결마다 붙는 번호, 나머지는 명령, 인자, 응답 코드, 응답 문장이에요.
- `-E separator='|'`: 칸을 `|`로 나눕니다.

**(직접 실행 결과)** (첫 세션, 스트림 0)

```text
0|10.10.1.30|||220|practice ftp ready
0|10.10.6.40|USER|scanner||
0|10.10.1.30|||331|Username ok, send password.
0|10.10.6.40|PASS|wrong-password||
0|10.10.1.30|||530|Authentication failed.
0|10.10.6.40|USER|scanner||
0|10.10.1.30|||331|Username ok, send password.
0|10.10.6.40|PASS|practice-only||
0|10.10.1.30|||230|Login successful.
0|10.10.6.40|CWD|scans||
0|10.10.1.30|||250|"/scans" is the current directory.
0|10.10.6.40|TYPE|A||
0|10.10.1.30|||200|Type set to: ASCII.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,89).
0|10.10.6.40|LIST|||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|TYPE|I||
0|10.10.1.30|||200|Type set to: Binary.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,85).
0|10.10.6.40|RETR|plan-v2.bin||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|TYPE|I||
0|10.10.1.30|||200|Type set to: Binary.
0|10.10.6.40|PASV|||
0|10.10.1.30|||227|Entering passive mode (10,10,1,30,195,86).
0|10.10.6.40|STOR|report.txt||
0|10.10.1.30|||125|Data connection already open. Transfer starting.
0|10.10.1.30|||226|Transfer complete.
0|10.10.6.40|QUIT|||
0|10.10.1.30|||221|Goodbye.
```

**결과.** 세션 전체가 그대로 읽혀요. 틀린 비밀번호(`wrong-password`)와 맞는 비밀번호가 **둘 다 평문으로** 보이고, 530 다음에 230으로 로그인에 성공했습니다. `scans` 폴더에서 목록을 보고(LIST), 도면을 내려받고(RETR), 보고서를 올렸어요(STOR). 세 번 모두 226으로 끝났습니다. 데이터 연결마다 `PASV`를 새로 보냈고, 포트는 195 × 256 + 89 = 50009, 195 × 256 + 85 = 50005, 195 × 256 + 86 = 50006이에요.

**해석.** 실제 사건에서 이 출력은 강한 증거예요. 다만 두 가지를 조심합니다. 첫째, 이 내용은 **비밀번호를 포함한 증거**입니다. 보고서와 공유 자료에서는 비밀번호를 가리고, 원본은 접근을 제한해 보관하세요. 둘째, 틀린 비밀번호 한 번은 오타일 수도 있어요. 짧은 시간에 530이 수십, 수백 번 이어지면 비밀번호 대입 공격의 모양입니다.

### 4.3 데이터 연결과 파일 꺼내기 { #extract-files }

Wireshark/tshark는 `227` 응답을 읽고 그 포트로의 연결을 **FTP 데이터**로 표시해 줘요. 어떤 데이터 연결이 무슨 명령의 결과인지도 붙여 줍니다.

```bash
tshark -r ftp.pcap -Y ftp-data -T fields -e tcp.stream -e ftp-data.setup-method \
  -e ftp-data.command -e ftp-data.current-working-directory | sort -u
mkdir exp && tshark -r ftp.pcap -q --export-objects ftp-data,exp
ls -l exp && sha256sum exp/* srv/scans/plan-v2.bin
```

- 첫 명령: FTP 데이터로 인식된 연결마다 어떤 방식(PASV/PORT)으로 만들어졌고, 어떤 명령의 결과이며, 그때 작업 폴더가 어디였는지 봅니다. `sort -u`로 연결마다 한 줄씩 남겨요.
- `--export-objects ftp-data,exp`: FTP 데이터 연결의 내용을 파일로 꺼내 `exp` 폴더에 저장합니다. 파일 이름은 `RETR`/`STOR`의 인자를 씁니다.
- `sha256sum`: 꺼낸 파일과 서버의 원본을 비교해요.

**(직접 실행 결과)** (해시는 앞 16자리)

```text
1	PASV	LIST	scans
2	PASV	RETR plan-v2.bin	scans
3	PASV	STOR report.txt	scans
-rw-r--r-- 1 root root 204800 Dec  9 19:15 plan-v2.bin
-rw-r--r-- 1 root root   6000 Dec  9 19:15 report.txt
bf98133a9a99b78e  exp/plan-v2.bin
a644b37e94734137  exp/report.txt
bf98133a9a99b78e  srv/scans/plan-v2.bin
```

**결과.** 첫 세션의 데이터 연결 세 개(스트림 1~3)가 모두 FTP 데이터로 인식됐고, 내려받은 도면과 올린 보고서가 원본과 **같은 해시**로 꺼내졌어요. 도면은 2진 전송(`TYPE I`)이라 바이트 하나 바뀌지 않았습니다. `TYPE A`(ASCII)로 옮긴 파일은 줄바꿈이 바뀔 수 있어서 원본과 해시가 다를 수 있다는 점도 기억해 두세요.

그런데 뭔가 빠졌어요. 두 번째 세션(능동 모드)에서도 도면을 한 번 더 내려받았는데, 위 목록에는 **스트림 1~3만** 있습니다.

## 5. 조건을 붙인 예제: 능동 모드에서 도구가 놓친 연결 { #active-mode-trap }

**목표.** 두 번째 세션의 데이터 연결이 왜 빠졌는지 확인하고, 직접 파일을 꺼냅니다.

```bash
tshark -r ftp.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields \
  -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport
```

- 필터: SYN만 있고 ACK가 없는 패킷, 즉 **연결을 시작한 패킷**만 남깁니다. 누가 누구에게 연결을 열었는지 한눈에 보여요.

**(직접 실행 결과)**

```text
0	10.10.6.40	36811	10.10.1.30	21
1	10.10.6.40	33909	10.10.1.30	50009
2	10.10.6.40	36771	10.10.1.30	50005
3	10.10.6.40	52881	10.10.1.30	50006
4	10.10.6.40	34909	10.10.1.30	21
5	10.10.1.30	40123	10.10.6.40	46195
6	10.10.1.30	55019	10.10.6.40	35259
```

**결과.** 스트림 5와 6은 **서버가 클라이언트로** 연 연결이에요. 두 번째 세션의 `PORT 10,10,6,40,180,115`(= 46195)와 `PORT 10,10,6,40,137,187`(= 35259)에 맞습니다. 그런데 서버의 출발 포트가 20이 아니라 **40123과 55019**예요. 이 연습 서버(pyftpdlib)는 능동 모드 연결을 임의의 포트에서 엽니다.

**왜 tshark가 놓쳤을까?** Wireshark의 FTP 해석기 소스(`epan/dissectors/packet-ftp.c`)를 보면, `PORT` 명령을 만났을 때 **"서버의 20번 포트 ↔ 클라이언트가 알려 준 포트"**&#8203;를 FTP 데이터 연결로 등록해요. 서버 쪽 포트를 RFC 959의 기본값 20으로 못 박아 둔 거예요. 이번 서버처럼 다른 포트에서 연결하면 등록한 짝과 맞지 않아 그냥 TCP로 남습니다. 4.2.2 판과 2026-12-09의 최신 소스가 모두 이렇게 되어 있었어요. 실제 서버 프로그램 중에도 설정에 따라 20번을 쓰지 않는 것이 있으니, 능동 모드 세션에서는 이 함정을 늘 의심해야 합니다.

**직접 꺼내기.** 도구가 못 알아봐도 내용은 패킷에 있어요. TCP 스트림을 이어 붙여 그대로 파일로 만듭니다.

```bash
tshark -r ftp.pcap -q -z follow,tcp,raw,6 | sed -n '/^Node 1:/,/^=====/p' | sed '1d;$d' \
  | tr -d '\t\n' | python3 -c 'import sys,binascii; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))' \
  > active-retr.bin
ls -l active-retr.bin && sha256sum active-retr.bin
```

- `-z follow,tcp,raw,6`: 스트림 6의 내용을 순서대로 이어 16진수로 찍습니다. 머리말 다음에 `Node 0:`, `Node 1:` 줄이 오고, 그 뒤부터 내용이에요.
- `sed -n '/^Node 1:/,/^=====/p' | sed '1d;$d'`: `Node 1:` 줄부터 마지막 구분선까지 고른 뒤, 그 두 줄을 지워 **내용 줄만** 남깁니다.
- `tr -d '\t\n'`: 줄바꿈과 탭을 지워 16진수를 한 줄로 잇습니다. 이 방식은 **한쪽만 데이터를 보낸 연결**에서만 맞아요. 양쪽이 모두 보냈다면 Node 1이 보낸 줄은 탭으로 시작하니 그 줄을 따로 걸러야 합니다.
- `python3 -c …unhexlify…`: 16진수를 원래 바이트로 바꿔 파일로 씁니다.

**(직접 실행 결과)**

```text
-rw-r--r-- 1 root root 204800 Dec  9 19:15 active-retr.bin
bf98133a9a99b78e
```

크기와 해시가 원본과 같아요. 두 번째 세션에서도 **같은 도면**을 내려받았다는 게 확인됐습니다.

**해석.** 도구의 "내보내기" 목록은 **도구가 알아본 것**의 목록이지 **패킷에 있는 것**의 목록이 아니에요. 이번처럼 능동 모드에서 서버가 20번이 아닌 포트를 쓰면, 내보내기만 믿은 보고서는 "도면을 한 번 내려받았다"고 적게 됩니다. 실제로는 두 번이었는데요. 제어 연결의 `RETR`/`STOR`와 226 응답의 수를 세고, 내보낸 파일의 수와 맞대어 보는 습관이 이런 빠짐을 잡아 줘요.

## 6. 같은 세션을 Zeek와 플로우로 보면 { #zeek-and-flows }

### 6.1 Zeek { #zeek }

```bash
docker run --rm -v "$PWD":/w -w /w zeek/zeek:9.0.1 sh -c \
  'zeek -C -r ftp.pcap && zeek-cut user password command arg reply_code data_channel.passive data_channel.orig_h data_channel.resp_h data_channel.resp_p < ftp.log'
```

- `zeek -C -r ftp.pcap`: pcap을 읽어 로그를 만듭니다. `-C`는 체크섬 검사를 끄는 옵션이에요(루프백 캡처는 체크섬이 비어 있는 경우가 많음).
- `zeek-cut …`: `ftp.log`에서 필요한 칸만 꺼내요. `data_channel.*`은 Zeek가 계산한 데이터 연결의 주소와 포트입니다.

**(직접 실행 결과)**

```text
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50009
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50005
scanner	<hidden>	RETR	ftp://10.10.1.30/./scans/plan-v2.bin	226	-	-	-	-
scanner	<hidden>	PASV	-	227	T	10.10.6.40	10.10.1.30	50006
scanner	<hidden>	STOR	ftp://10.10.1.30/./scans/report.txt	226	-	-	-	-
scanner	<hidden>	PORT	10,10,6,40,180,115	200	F	10.10.1.30	10.10.6.40	46195
scanner	<hidden>	PORT	10,10,6,40,137,187	200	F	10.10.1.30	10.10.6.40	35259
scanner	<hidden>	RETR	ftp://10.10.1.30/./scans/plan-v2.bin	226	-	-	-	-
```

**결과.** Zeek는 두 번의 `RETR`를 **모두** 기록했고, 능동 모드의 데이터 연결도 알아봤어요(`conn.log`에서 스트림 5, 6에 해당하는 연결의 서비스가 `ftp-data`로 나옴). Zeek는 `PORT`의 데이터 연결을 "서버 주소 → 클라이언트 주소:포트"로만 기다리고 서버 쪽 포트는 따지지 않기 때문으로 보여요. 비밀번호 칸은 기본으로 `<hidden>`입니다.

그런데 이 로그에는 **로그인 실패가 없어요**. `USER`, `PASS`, `LIST`, `CWD`도 없습니다. Zeek의 `ftp.log`는 기본으로 `FTP::logged_commands`에 든 명령만 남기는데, 9.0.1에서 그 목록은 `APPE, DELE, RETR, STOR, STOU, ACCT, PORT, PASV, EPRT, EPSV`였어요(직접 확인). 로그인 실패를 보려면 목록을 넓히는 스크립트를 함께 줍니다.

```bash
printf 'redef FTP::logged_commands += { "USER", "PASS" };\n' > log-login.zeek
docker run --rm -v "$PWD":/w -w /w zeek/zeek:9.0.1 sh -c \
  'mkdir -p l && cd l && zeek -C -r ../ftp.pcap ../log-login.zeek && zeek-cut user password command arg reply_code reply_msg < ftp.log | head -4'
```

- `redef FTP::logged_commands += { … }`: 기록할 명령 목록에 `USER`와 `PASS`를 더하는 Zeek 스크립트 한 줄이에요.
- `mkdir -p l && cd l`: 앞의 로그를 덮어쓰지 않게 다른 폴더에서 실행합니다.

**(직접 실행 결과)**

```text
scanner	-	USER	scanner	331	Username ok, send password.
scanner	<hidden>	PASS	<hidden>	530	Authentication failed.
scanner	<hidden>	USER	scanner	331	Username ok, send password.
scanner	<hidden>	PASS	<hidden>	230	Login successful.
```

이제 530이 보여요. 이미 운영 중인 Zeek 로그로 조사한다면, **그 Zeek가 어떤 설정이었는지**에 따라 로그인 실패가 처음부터 기록되지 않았을 수 있다는 걸 기억하세요. "ftp.log에 530이 없다"는 "로그인 실패가 없었다"가 아니에요. Zeek 로그 전반은 [Zeek](../../../network/zeek/index.md)와 [2.8강](../part-2/zeek.md)을 보세요.

### 6.2 플로우 { #flows }

같은 pcap을 플로우로 바꾸면 어떻게 보일까요? 1절의 동료가 본 것이 바로 이 모습이에요.

```bash
mkdir flows && TZ=UTC nfpcapd -r ftp.pcap -w flows -t 300
TZ=Asia/Seoul nfdump -R flows -q -B -O tstart -o 'fmt:%ts %td %sa %sp %da %dp %ipkt %opkt %ibyt %obyt'
```

- `nfpcapd -r ftp.pcap -w flows`: pcap에서 플로우 파일을 만듭니다([3.3강](nfcapd-nfdump.md)).
- `-B`: 두 방향을 한 줄로 합쳐요. `%ibyt`는 왼쪽이 오른쪽으로 보낸 바이트, `%obyt`는 반대 방향입니다([3.5강 6.2절](lab-lateral-movement.md#bidirectional)).

**(직접 실행 결과)**

```text
2026-12-10 04:14:56.739     00:00:03.009       10.10.6.40  36811       10.10.1.30     21       22       25     1321     1958
2026-12-10 04:14:59.745     00:00:00.001       10.10.1.30  50009       10.10.6.40  33909        4        4      284      216
2026-12-10 04:14:59.747     00:00:00.000       10.10.1.30  50005       10.10.6.40  36771        7        7   205172      372
2026-12-10 04:14:59.748     00:00:00.000       10.10.1.30  50006       10.10.6.40  52881        3        5      164     6268
2026-12-10 04:15:01.749     00:00:00.004       10.10.6.40  34909       10.10.1.30     21       16       17      981     1315
2026-12-10 04:15:01.751     00:00:00.000       10.10.1.30  40123       10.10.6.40  46195        5        3      403      164
2026-12-10 04:15:01.752     00:00:00.000       10.10.1.30  55019       10.10.6.40  35259        9        6   205276      320
```

**결과.** 21번 연결 두 개는 둘 다 수 KB예요. 파일은 높은 포트끼리의 연결 두 개(셋째 줄과 일곱째 줄)에 약 205KB씩 실려 있습니다. 파일 크기 204,800바이트에 IP·TCP 헤더가 더해진 양이에요. 넷째 줄의 6,268바이트(`%obyt`, 오른쪽 클라이언트가 보낸 양)는 올린 보고서(6,000바이트)예요.

**해석.** 플로우만으로도 세 가지는 말할 수 있어요. ① 21번 제어 연결이 있었던 시각과 길이, ② 그 직후 **같은 두 주소 사이**에 짧은 연결들이 있었고 그중 두 개가 약 200KB를 서버에서 클라이언트로 날랐다는 것, ③ 한 연결이 약 6KB를 클라이언트에서 서버로 날랐다는 것. 하지만 **파일 이름, 계정, 성공 여부는 없어요**. 그리고 두 가지를 조심해야 합니다. 수동 모드 줄들은 `-B`가 서버를 왼쪽에 두었지만 실제로 연결을 연 쪽은 클라이언트예요(양쪽 포트가 모두 1024 이상이라 `-B`가 추측하지 못함). 능동 모드 줄들은 서버가 연결을 열었고요. 플로우로는 이 둘을 구별하기 어렵고, Zeek의 `conn.log`(SYN을 보고 연 쪽을 `orig`로 적음)나 패킷이 필요합니다. 또 데이터 연결의 포트는 제어 연결 **안의 대화**로 정해지니, 같은 두 주소 사이의 시각이 겹치는 높은 포트 연결을 "FTP 데이터일 가능성이 큰 것"으로 묶는 것까지가 플로우의 한계예요.

## 7. FTPS와 SFTP { #ftps-sftp }

### 7.1 FTPS: FTP에 TLS를 씌운 것 { #ftps }

FTPS는 FTP의 명령과 데이터를 **TLS로 감싼** 것입니다(RFC 4217). 두 가지 방식이 있어요.

- **명시적(explicit) FTPS**: 평소처럼 21번에 접속한 뒤 `AUTH TLS` 명령으로 TLS를 시작합니다. 그다음 `PBSZ 0`, `PROT P`로 데이터 연결도 암호화하겠다고 정해요. 오늘날 FTPS라고 하면 보통 이 방식입니다.
- **암시적(implicit) FTPS**: 처음부터 TLS로 접속하는 옛 방식이에요. 관례적으로 **990번**(제어)을 씁니다.

조사자에게 FTPS가 의미하는 건 간단합니다. `AUTH TLS` **이후의 명령이 보이지 않아요**. 계정, 파일 이름, 그리고 결정적으로 **`PASV`/`PORT`로 정해지는 데이터 포트**도요. 그러니 데이터 연결을 제어 연결과 이을 근거가 내용에서 사라집니다. 방화벽도 같은 이유로 데이터 포트를 미리 알 수 없어서, FTPS 서버는 수동 모드 포트 범위를 정해 두고 그 범위를 통째로 열어 두는 경우가 많아요.

### 7.2 직접 확인: `AUTH TLS` 이후 { #ftps-capture }

4절의 서버와 클라이언트를 `tls` 인자로 다시 실행했어요. 인증서는 연습용 자체 서명 인증서입니다(`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=ftp.example.com`). 클라이언트는 수동 모드 세션 하나만 실행해요.

```bash
tshark -r ftps.pcap -Y ftp -T fields -E separator='|' -e tcp.stream -e ip.src \
  -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg
tshark -r ftps.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e tcp.stream -e tcp.dstport
tshark -r ftps.pcap -Y 'tls.handshake.type==2' -T fields -e tcp.stream -e tls.handshake.extensions.supported_version
```

- 첫째: 4.2절과 같은 명령으로 FTP 제어 연결을 읽습니다.
- 둘째: 연결마다 목적지 포트를 봐요.
- 셋째: 서버의 TLS 응답(ServerHello)에서 실제로 고른 TLS 판을 봅니다. `0x0304`는 TLS 1.3이에요.

**(직접 실행 결과)**

```text
0|10.10.1.30|||220|practice ftp ready
0|10.10.6.40|AUTH|TLS||
0|10.10.1.30|||234|AUTH TLS successful.
```

```text
0	21
1	50009
2	50009
3	50009
```

```text
0	0x0304
1	0x0304
2	0x0304
3	0x0304
```

**결과.** 읽히는 명령은 `AUTH TLS`와 그 응답 234까지예요. 그 뒤로는 제어 연결과 데이터 연결 세 개 모두 TLS 1.3입니다. 데이터 연결 세 개는 모두 서버의 50009번으로 갔는데, 그 번호를 알려 준 `227` 응답은 암호화되어 보이지 않아요. tshark의 `--export-objects ftp-data`는 **아무 파일도** 꺼내지 못했습니다. Zeek도 제어 연결은 `ftp,ssl`, 데이터 연결 세 개는 그냥 `ssl`로만 적었어요. 남은 단서는 연결의 시각, 순서, 크기입니다. 데이터 연결 하나가 서버에서 약 207KB를 받아 갔다는 것(`conn.log`의 `resp_bytes` 207,474)은 4절의 도면 크기와 맞아요.

### 7.3 SFTP와 SCP는 FTP가 아니다 { #sftp }

이름 때문에 헷갈리지만 **SFTP는 FTP와 관계가 없어요**. SSH 연결(보통 TCP 22) 안에서 돌아가는 별개의 파일 전송 프로토콜(SSH File Transfer Protocol)입니다. 연결이 **하나**뿐이고, 명령과 파일이 모두 그 안에서 암호화돼요. 제어와 데이터가 나뉘지 않으니 FTP처럼 데이터 포트를 따라갈 일도 없고, 볼 수 있는 것은 SSH 연결 하나의 시각, 길이, 양방향 바이트입니다. SCP도 SSH 위에서 돌아가요. 그리고 OpenSSH 9.0(2022년 4월)부터 `scp` 명령은 기본으로 **SFTP 프로토콜**을 씁니다(9절).

그래서 3.4강의 토요일 새벽처럼 SSH(22)로 큰 양이 나간 연결을 봤다면, 그것이 대화형 셸이었는지, SFTP/SCP로 파일을 보낸 것이었는지는 **모양**으로 추론해야 해요. 한 방향으로 크고, 대화형의 작고 꾸준한 패킷이 아니라면 파일 전송 쪽에 무게가 실립니다. 확인은 양쪽 끝의 기록(셸 기록, SSH 서버 로그, 단말의 프로세스 기록)으로 합니다.

## 8. 실제 조사에서의 해석 { #in-practice }

1절의 상황으로 돌아가요. 패킷이 있었다고 하고, 4~6절에서 본 결과를 사건 보고의 형태로 정리하면 이렇습니다.

**① 관찰한 사실.** 12월 10일 04:14:56(KST), `10.10.6.40`이 `10.10.1.30:21`에 FTP로 접속했어요. 계정 `scanner`로 한 번 로그인에 실패(530)한 뒤 3초 후 성공(230)했고, `scans` 폴더의 목록을 본 뒤 `plan-v2.bin`(204,800바이트)을 내려받고 `report.txt`(6,000바이트)를 올렸습니다. 2초 뒤 새 세션에서 능동 모드로 같은 파일을 한 번 더 내려받았어요. 내려받은 파일은 두 번 모두 서버 원본과 SHA-256이 같았습니다.

**② 가설.** 계정 비밀번호를 아는 사람이 새벽에 도면을 가져갔을 수 있어요. 비밀번호를 한 번 틀린 것은 기억에 의존한 사람의 접속일 수도, 여러 비밀번호를 시험해 본 흔적일 수도 있습니다. 같은 파일을 연달아 두 번 받은 것은 사람의 손보다는 **스크립트나 자동화 도구**의 모양에 가까워요(세션 사이 2초, 명령 사이 1밀리초 안팎).

**③ 추가 증거가 필요한 결론.** "도면이 유출됐다"고 쓰려면 이 파일이 그 뒤 어디로 갔는지(그 PC의 다음 연결, 외부 전송), 그 시각에 그 PC를 누가 쓰고 있었는지(PC의 로그온 기록), `scanner` 계정이 원래 무엇에 쓰이는지(복합기 스캔용 계정이라면 사람이 쓸 이유가 없음)를 확인해야 해요. FTP 서버 자체의 접속 기록(xferlog 같은 전송 로그)이 있다면 패킷의 결과와 맞대어 봅니다. 그리고 `report.txt`를 **올린** 것도 잊지 마세요. 사건에서 "가져간 것"만큼 "놓고 간 것"도 중요합니다.

조사에서 자주 쓰는 확인 순서를 정리하면 다음과 같아요.

1. 제어 연결에서 `RETR`, `STOR`, `APPE`, `DELE`, `RNFR`/`RNTO`를 모두 찾고, 각각 **226으로 끝났는지** 봅니다.
2. 내보낸 파일의 수가 1의 성공한 전송 수와 맞는지 봅니다. 안 맞으면 5절처럼 놓친 데이터 연결을 찾아요.
3. 꺼낸 파일의 해시를 남기고, `TYPE A`로 옮긴 파일은 줄바꿈 차이를 감안합니다.
4. 비밀번호는 보고서에서 가리고, 원본 pcap과 로그는 접근을 제한해 보관해요.
5. FTPS나 SFTP라면 내용 대신 시각, 순서, 크기로 추론하고, 서버 쪽 로그를 요청합니다.

## 9. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] 브라우저는 FTP를 버렸다** (확인: 2026-12-09). Chrome은 86에서 시험판부터 FTP를 끄기 시작해 88부터는 사실상 쓸 수 없게 했고, 95에서 완전히 제거했어요. Firefox는 88에서 기본으로 끄고 90(2021년 7월)에서 제거했습니다. 이유로 평문 전송의 위험과 HTTPS 중심의 웹을 들었어요. 그래서 오늘날 FTP 트래픽은 **사람이 브라우저로 만든 것이 아니라** 전용 클라이언트, 스크립트, 장비, 그리고 악성 코드가 만든 것일 가능성이 큽니다. [Chrome 95의 지원 중단과 제거](https://developer.chrome.com/blog/deps-rems-95), [Mozilla: Stopping FTP support in Firefox 90](https://blog.mozilla.org/security/2021/07/20/stopping-ftp-support-in-firefox-90/).
- **[변경됨] `scp`는 이제 SFTP다** (확인: 2026-12-09). OpenSSH 9.0(2022-04-08)부터 `scp` 명령은 옛 scp/rcp 프로토콜 대신 **SFTP 프로토콜**을 기본으로 씁니다. 네트워크에서는 둘 다 SSH 연결 하나로 보이니 플로우로는 차이가 없지만, 서버 쪽 로그(sftp-server의 기록 등)를 찾을 때는 이 차이를 알아 두세요. [OpenSSH 9.0 release notes](https://www.openssh.org/txt/release-9.0).
- **[주의] Wireshark의 능동 모드 가정** (확인: 2026-12-09). 5절에서 본 대로 Wireshark의 FTP 해석기는 `PORT` 명령의 데이터 연결을 서버의 **20번 포트**에서 오는 것으로 등록해요. 이 작업 환경의 4.2.2와 2026-12-09의 최신 소스 모두 같았습니다. 능동 모드 세션에서 내보내기 결과가 `RETR`/`STOR`의 수보다 적다면 이 가정을 의심하세요. [packet-ftp.c (Wireshark 소스)](https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-ftp.c).
- **[보충] ATT&CK에서의 FTP** (확인: 2026-12-09). FTP·FTPS·TFTP·SMB 같은 파일 전송 프로토콜을 명령 통신에 쓰는 것은 T1071.002(Application Layer Protocol: File Transfer Protocols), 암호화되지 않은 프로토콜로 자료를 빼내는 것은 T1048.003으로 정리돼 있어요. [T1071.002](https://attack.mitre.org/techniques/T1071/002/), [T1048.003](https://attack.mitre.org/techniques/T1048/003/).

## 10. 정리 { #summary }

- FTP는 **제어 연결(TCP 21)**&#8203;과 전송마다 새로 열리는 **데이터 연결**을 따로 써요. 데이터 연결의 포트는 제어 연결 안의 `227`/`229`(수동) 또는 `PORT`/`EPRT`(능동)로 정해집니다.
- 수동 모드는 클라이언트가, 능동 모드는 **서버가** 데이터 연결을 열어요. 능동 모드의 서버 → 클라이언트 연결은 수상해 보이지만 정상일 수 있고, 반대로 그렇게 넘기려면 직전의 `PORT`를 확인해야 합니다.
- 평문 FTP는 계정, 비밀번호, 파일 이름, 파일 내용을 모두 보여 줘요. 꺼낸 파일은 해시로 확인하고, 비밀번호는 보고서에서 가립니다.
- 도구의 내보내기 목록은 **도구가 알아본 것**이에요. Wireshark는 능동 모드의 서버 포트를 20으로 가정해서, 다른 포트를 쓴 데이터 연결을 놓쳤습니다. 명령과 226의 수를 세어 맞대어 봐요.
- Zeek의 `ftp.log`는 기본으로 일부 명령만 남겨요. 로그인 실패(530)는 기본 설정에서 보이지 않습니다.
- 플로우는 "작은 21번 연결 + 같은 두 주소 사이의 짧은 높은 포트 연결들"이라는 모양까지 보여 주고, 파일 이름과 성공 여부는 보여 주지 않아요.
- FTPS는 `AUTH TLS` 이후를 감춰서 데이터 연결을 잇는 근거도 사라지고, SFTP·SCP는 FTP와 별개인 SSH 위의 프로토콜이에요. 둘 다 시각, 순서, 크기로 추론하고 서버 로그로 확인합니다.

## 복습 문제 { #review }

**문제 1. (포트 계산)** 제어 연결에 `227 Entering Passive Mode (198,51,100,7,78,52)`라는 응답이 있어요. 클라이언트는 어디로 데이터 연결을 열까요? 그리고 `229 Entering Extended Passive Mode (|||40021|)`이었다면요?

??? success "정답과 해설"
    227은 앞의 네 숫자가 주소, 뒤의 두 숫자가 포트예요. 포트는 78 × 256 + 52 = **20,020**이니, 클라이언트는 `198.51.100.7:20020`으로 연결합니다. 229는 포트만 담고 주소는 **제어 연결의 서버 주소**를 그대로 써요. 그러니 제어 연결이 향한 서버 주소의 **40021**번으로 연결합니다. 플로우에서 데이터 연결을 찾을 때 이 계산으로 목적지 포트를 미리 알 수 있어요.

**문제 2. (방향)** 방화벽 기록에 외부 주소 `203.0.113.50`의 출발 포트 20에서 사내 PC `10.10.6.12`의 높은 포트로 들어온 연결이 있어요. 동료는 "외부에서 PC로 침입한 연결"이라고 해요. 무엇을 확인해야 할까요?

??? success "정답과 해설"
    FTP **능동 모드**의 데이터 연결일 수 있어요. 직전에 그 PC가 `203.0.113.50:21`에 제어 연결을 열었는지, 그 제어 연결 안에 `PORT 10,10,6,12,p1,p2`(또는 `EPRT`)가 있었고 p1 × 256 + p2가 들어온 연결의 목적지 포트와 같은지 확인하세요. 그렇다면 PC가 요청한 정상적인 FTP 동작이에요(그 FTP 사용 자체가 정상인지는 별개의 질문이지만요). 제어 연결이 없거나 포트가 맞지 않는다면 다른 설명을 찾아야 합니다. 출발 포트가 20이 아니어도 능동 모드일 수 있다는 점(5절)도 기억하세요.

**문제 3. (내보내기의 빠짐)** FTP 세션의 제어 연결에는 226으로 끝난 `RETR`가 다섯 번 있는데, `--export-objects ftp-data`로 꺼낸 파일은 세 개예요. 어떤 원인을 의심하고, 어떻게 확인할까요?

??? success "정답과 해설"
    먼저 능동 모드(`PORT`/`EPRT`)로 열린 데이터 연결을 의심해요. 서버가 20번이 아닌 포트에서 연결했다면 Wireshark가 FTP 데이터로 등록하지 못합니다(5절). SYN 패킷으로 연결 목록을 뽑아 `PORT`의 포트와 맞는 연결을 찾고, `follow,tcp,raw`로 내용을 꺼내세요. 그 밖에 캡처에서 패킷이 빠졌거나(데이터 연결의 일부가 없음), 같은 이름의 파일이 덮어써졌을 가능성도 확인합니다. 같은 이름의 파일을 두 번 받으면 내보낸 폴더에서 하나로 보일 수 있으니 파일 수만이 아니라 **연결마다** 확인하는 게 안전해요.

**문제 4. (Zeek의 기본값)** 운영 중인 Zeek의 `ftp.log`를 일주일치 뒤졌는데 응답 코드 530이 하나도 없어요. "이 기간에 FTP 로그인 실패는 없었다"고 써도 될까요?

??? success "정답과 해설"
    안 돼요. Zeek 9.0.1의 기본 설정에서 `ftp.log`는 `FTP::logged_commands`에 든 명령(`RETR`, `STOR`, `PORT`, `PASV` 등)만 남기고, `USER`/`PASS`는 남기지 않습니다(6.1절에서 직접 확인). 그러니 로그인 실패가 있었어도 기록되지 않았을 수 있어요. 그 Zeek의 설정(`local.zeek` 등)을 확인하고, 패킷이나 FTP 서버의 로그로 확인해야 합니다. "로그에 없다"를 말하기 전에 **그 로그가 무엇을 남기도록 설정돼 있었는지**를 먼저 봐요.

**문제 5. (FTPS)** 플로우에 사내 PC에서 외부 서버의 21번으로 간 작은 연결과, 이어서 같은 서버의 높은 포트로 간 연결 몇 개가 있어요. 패킷을 보니 21번 연결은 `AUTH TLS` 뒤로 TLS예요. 어떤 판단을 할 수 있고, 무엇은 할 수 없나요?

??? success "정답과 해설"
    명시적 FTPS 세션이라는 것, 그리고 이어진 높은 포트 연결들이 **데이터 연결일 가능성이 크다**는 것(같은 두 주소, 시각이 이어짐, 수동 모드 포트 범위로 보이는 포트)까지는 말할 수 있어요. 각 데이터 연결의 크기와 방향으로 "약 몇 MB를 내려받았다/올렸다"도 추정할 수 있습니다. 하지만 계정, 파일 이름, 명령, 성공 여부는 알 수 없어요. 데이터 포트를 알려 준 `227` 응답도 암호화돼 있어서, 높은 포트 연결이 이 세션의 데이터 연결이라는 것도 엄밀히는 추정입니다. 확인은 서버 쪽 로그나 단말의 기록으로 해요.

**문제 6. (SFTP)** 동료가 "SFTP는 FTP의 보안 버전이니까 21번 포트와 데이터 연결을 보면 되겠지"라고 말해요. 무엇이 틀렸나요?

??? success "정답과 해설"
    SFTP는 FTP의 보안 버전이 아니라 **SSH 위에서 돌아가는 별개의 프로토콜**이에요. 보통 TCP 22의 SSH 연결 **하나**로 명령과 파일을 모두 주고받고, 데이터 연결을 따로 열지 않습니다. 21번 포트도 쓰지 않아요. FTP에 TLS를 씌운 것은 FTPS입니다. SFTP 전송은 22번 연결 하나의 시각, 길이, 방향별 바이트로 추론하고, SSH 서버의 로그로 확인해요. 그리고 OpenSSH 9.0부터는 `scp`도 SFTP 프로토콜을 쓰니, 22번의 큰 전송은 둘 중 무엇이든 될 수 있습니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: pyftpdlib 2.2.0, 파이썬 3.13 `ftplib`, dumpcap·tshark 4.2.2, Zeek 9.0.1(공식 Docker 이미지), nfpcapd·nfdump 1.7.3, OpenSSL 3.0.13. 실행 결과는 2026-12-10 새벽(KST)에 얻었습니다.
- RFC 959, [File Transfer Protocol (FTP)](https://www.rfc-editor.org/rfc/rfc959)(명령, 응답, 기본 데이터 포트 L-1). RFC 2428, [FTP Extensions for IPv6 and NATs](https://www.rfc-editor.org/rfc/rfc2428)(EPRT, EPSV, 229). RFC 4217, [Securing FTP with TLS](https://www.rfc-editor.org/rfc/rfc4217). 확인: 2026-12-09.
- Wireshark, [packet-ftp.c](https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-ftp.c)(`PORT`의 데이터 연결 등록). 확인: 2026-12-09.
- Zeek, [FTP 분석기와 `ftp.log`](https://docs.zeek.org/en/master/scripts/base/protocols/ftp/main.zeek.html)(`FTP::logged_commands`). 확인: 2026-12-09.
- OpenSSH, [Release 9.0](https://www.openssh.org/txt/release-9.0). Chrome, [Deprecations and removals in Chrome 95](https://developer.chrome.com/blog/deps-rems-95). Mozilla, [Stopping FTP support in Firefox 90](https://blog.mozilla.org/security/2021/07/20/stopping-ftp-support-in-firefox-90/). 확인: 2026-12-09.
- MITRE ATT&CK, [T1071.002](https://attack.mitre.org/techniques/T1071/002/), [T1048.003](https://attack.mitre.org/techniques/T1048/003/). 확인: 2026-12-09.
- 이 사이트의 [Wireshark와 tshark](../../../network/wireshark-tshark.md), [Zeek](../../../network/zeek/index.md). 이 시리즈의 [2.8강 Zeek](../part-2/zeek.md), [3.3강](nfcapd-nfdump.md), [3.5강](lab-lateral-movement.md).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 연습 서버, 클라이언트, 캡처는 직접 만들고 실행했으며, 사례와 주소, 계정은 가상입니다.
