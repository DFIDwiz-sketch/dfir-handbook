---
title: "3.8강 — Windows 도메인 트래픽과 Exchange·Outlook"
tags:
  - training
  - network-forensics
  - windows
  - kerberos
  - exchange
---

# 3.8강 — Windows 도메인 트래픽과 Exchange·Outlook { #windows-domain-exchange }

!!! abstract "이번 회차의 범위"
    - 도메인과 작업 그룹의 차이, 그리고 도메인 PC가 도메인 컨트롤러와 나누는 대화(DNS SRV, CLDAP, Kerberos, LDAP, SMB, RPC)
    - 네트워크에서 Kerberos 읽기: 누가(cname), 무엇을(sname), 어떤 오류로(25, 24 …), 어떤 암호 방식으로(23 = RC4) 받았나
    - NTLM이 대신 쓰이는 경우와, NTLM 메시지에 평문으로 남는 것
    - 연습용 도메인(Samba AD)에서 "평범한 아침"과 "수요일 밤"을 재현해 tshark와 Zeek로 비교하기(직접 실행)
    - 같은 일이 도메인 컨트롤러의 Windows 이벤트(4768, 4769, 4771, 4776, 4624, 5140)로는 어떻게 남는지
    - Outlook과 Exchange: MAPI over HTTP, Outlook Anywhere, OWA, EWS, ActiveSync가 네트워크에서는 모두 HTTPS로만 보이는 이유와, 서버 로그로 가르는 법
    - [변경됨] RC4와 NTLMv1의 정리, Outlook Anywhere의 퇴장, 새 Outlook

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 새벽(KST)에 얻었습니다. 리눅스 네트워크 네임스페이스 세 개를 브리지 하나로 이어 컴퓨터 세 대를 흉내 냈어요. 도메인 컨트롤러 `dc01`(`10.10.1.10`)은 Samba 4.19.5의 Active Directory 도메인 컨트롤러, 사용자 PC `pc15`(`10.10.6.15`)와 `pc23`(`10.10.6.23`)은 MIT Kerberos 1.20.1, OpenLDAP 2.6.10의 `ldapsearch`, Samba 4.19.5의 `smbclient`·`rpcclient`·`net`을 썼습니다. 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2와 Zeek 9.0.1(공식 Docker 이미지)입니다. 도메인 `corp.example`, 계정, 비밀번호는 모두 연습용으로 지어낸 **(가상 사례)**&#8203;예요. Windows가 아닌 Samba로 만든 도메인이라 Windows 도메인과 다른 점은 그때그때 밝혀 둡니다. Exchange는 실행하지 않았고, 8절의 로그 줄은 **(예시 출력)**&#8203;입니다.

## 1. 상황: 수요일 밤의 LDAP { #situation }

**(가상 사례)** [3.4강](lab-visual-flow-analysis.md)과 [3.5강](lab-lateral-movement.md)의 회사로 돌아가요. 수요일 21시 5분, 사용자 PC `10.10.6.23`이 도메인 컨트롤러(`10.10.1.10`)의 389번 포트로 여섯 번 연결했고, 응답은 한 번에 80KB에서 400KB였어요. 그 직후 여러 서버의 445번을 훑었습니다. 플로우를 같이 보던 동료가 고개를 갸웃해요. "LDAP는 PC가 원래 늘 쓰는 거잖아. 389랑 445가 이상한 거야?"

맞는 말이에요. 도메인에 가입한 Windows PC는 하루 종일 도메인 컨트롤러와 이야기합니다. 그래서 "어느 포트에 연결했다"만으로는 아무것도 말할 수 없어요. 이번 회차에서는 **도메인의 평소 대화**가 어떤 모양인지 알아 두고, 같은 포트 안에서 **평소와 다른 것**을 무엇으로 가려내는지 봅니다. 그 회사에는 패킷이 남아 있지 않았으니, 연습용 도메인을 만들어 평범한 로그온과 "수요일 밤"과 닮은 행동을 직접 재현해 패킷으로 읽어 볼 거예요.

## 2. 왜 필요할까? { #why }

Windows 회사 네트워크에서 내부 트래픽의 큰 부분은 **도메인 업무**예요. 로그온, 그룹 정책, 이름 찾기, 계정 정보 조회, 파일 공유가 모두 도메인 컨트롤러를 거칩니다. 공격자도 이 길을 좋아해요. 계정 하나를 손에 넣으면 그 계정으로 디렉터리를 조회하고, 서비스 티켓을 요청하고, 공유 폴더를 엽니다. 특별한 도구 없이 운영체제에 원래 있는 기능과 프로토콜로 움직이니, **포트와 프로토콜만 봐서는 정상 업무와 구별이 안 돼요**.

그래서 조사자에게 필요한 건 세 가지입니다. ① 평소 대화의 모양(누가, 언제, 얼마나 자주, 얼마나 크게), ② 이 프로토콜들에서 **평문으로 남는 칸**이 무엇인지(Kerberos의 계정과 서비스 이름, NTLM의 사용자와 컴퓨터 이름, DNS와 CLDAP), ③ 네트워크에서 보이지 않는 것을 채워 줄 **서버 쪽 기록**(도메인 컨트롤러의 이벤트 로그)이요. 이번 회차는 이 세 가지를 차례로 봅니다.

## 3. 도메인과 작업 그룹 { #domain-workgroup }

**비유: 관리사무소가 있는 아파트와 단독주택.** 작업 그룹(workgroup)은 단독주택 동네예요. 집마다 자기 열쇠와 자기 손님 명단을 따로 관리합니다. 옆집에 들어가려면 그 집 주인이 따로 만든 열쇠가 있어야 해요. 도메인(domain)은 관리사무소가 있는 아파트 단지입니다. 주민 명단과 출입 권한을 관리사무소가 한곳에서 관리하고, 각 집은 "관리사무소가 확인해 준 사람"을 믿어요.

**비유가 안 맞는 곳.** 실제 도메인의 관리사무소(도메인 컨트롤러, domain controller)는 열쇠를 나눠 주는 대신 **시간 제한이 있는 표**를 발급합니다(4.1절의 Kerberos). 그리고 관리사무소가 여러 개일 수 있고, 서로 명단을 계속 복제(replication)해요. 한 곳이 꺼져도 다른 곳이 일을 이어받습니다.

**실제 원리.** 도메인에 가입한 컴퓨터는 로그온, 그룹 정책 적용, 계정 확인을 도메인 컨트롤러에 맡겨요. 계정 정보는 Active Directory(AD)라는 디렉터리 데이터베이스에 있고, 컴퓨터들은 DNS로 도메인 컨트롤러를 찾아 Kerberos로 인증하고 LDAP로 디렉터리를 조회합니다. 작업 그룹의 컴퓨터는 각자의 로컬 계정으로 인증하고(주로 NTLM), 이웃을 찾을 때는 NetBIOS 이름 서비스나 LLMNR, mDNS 같은 브로드캐스트·멀티캐스트 방식을 씁니다.

**조사에서의 의미.** 도메인으로 운영하는 회사에서 **작업 그룹 방식으로만 움직이는 기기**가 보이면 질문을 던질 차례예요. 누구의 기기인가요? 개인 노트북, 외부 업체의 기기, 관리되지 않는 장비일 수 있습니다. 도메인의 보안 정책과 업데이트, 백신 관리를 받지 않으니 그 자체로 위험이에요. 거꾸로 도메인 PC인데 도메인 컨트롤러와의 대화가 갑자기 끊겼다면 네트워크 문제, 또는 누군가 그 PC를 도메인 밖에서 쓰고 있다는 신호일 수 있습니다.

## 4. 도메인 PC와 도메인 컨트롤러의 대화 { #dc-conversations }

도메인 PC가 도메인 컨트롤러와 나누는 대화를 쓰임새별로 정리했어요. 포트는 기본값입니다.

| 쓰임새 | 프로토콜 | 포트 | 평문으로 보이는 것 | 조사에서의 의미 |
| --- | --- | --- | --- | --- |
| 도메인 컨트롤러 찾기 | DNS(SRV 레코드) | UDP/TCP 53 | 질의 이름 `_ldap._tcp.dc._msdcs.<도메인>` 등 | 어느 도메인에 속하려는 기기인지 |
| "살아 있나요?" | CLDAP(UDP 위의 LDAP) | UDP 389 | 질의와 응답 전체 | 도메인 이름, 사이트, 도메인 컨트롤러 이름 |
| 인증 | Kerberos | TCP/UDP 88 | 계정, 서비스 이름, 오류 코드, 암호 방식 | 누가 언제 무엇에 접근하려 했나(4.1절) |
| 비밀번호 변경 | Kerberos kpasswd | TCP/UDP 464 | 요청이 있었다는 사실 | 비밀번호 변경 시각 |
| 디렉터리 조회 | LDAP | TCP 389(636은 TLS) | 연결 직후의 인증 단계 정도(4.3절) | 응답의 크기와 횟수 |
| 전역 카탈로그 | LDAP | TCP 3268(3269는 TLS) | 위와 같음 | 숲(forest) 전체를 찾는 조회 |
| 그룹 정책, 로그온 스크립트 | SMB | TCP 445 | 서명만 하는 경우 파일 경로 | `SYSVOL`, `NETLOGON` 공유의 `GPT.INI` 등 |
| 원격 관리 기능 호출 | DCE/RPC | TCP 135 다음 동적 포트(49152~65535), 또는 SMB 위의 이름 있는 파이프 | 인터페이스와 작업 이름(암호화하지 않았다면) | 계정 목록(SAMR), 복제 요청(DRSUAPI) 등 |
| 시간 맞추기 | NTP(Windows Time) | UDP 123 | 전체 | Kerberos는 시계가 5분 넘게 어긋나면 실패 |
| PowerShell AD 모듈 | AD Web Services | TCP 9389 | 거의 없음 | 관리 도구 사용의 흔적 |

**그림 1. 도메인 PC가 아침에 하는 일(이번 회차의 연습 도메인 기준)**

```mermaid
sequenceDiagram
    participant P as 사용자 PC<br/>10.10.6.15
    participant D as 도메인 컨트롤러<br/>10.10.1.10
    P->>D: DNS: _ldap._tcp.dc._msdcs.corp.example SRV?
    D-->>P: dc01.corp.example:389
    P->>D: CLDAP: 살아 있나요? (UDP 389)
    D-->>P: 도메인, 사이트, DC 이름, 역할
    P->>D: Kerberos AS-REQ (jkim)
    D-->>P: 오류 25: 사전 인증이 필요해요
    P->>D: AS-REQ + 비밀번호로 만든 사전 인증
    D-->>P: AS-REP: TGT
    P->>D: TGS-REQ: cifs/dc01 표 주세요
    D-->>P: TGS-REP: 서비스 티켓
    P->>D: SMB: SYSVOL의 GPT.INI 읽기
    P->>D: TGS-REQ: ldap/dc01 표 주세요
    D-->>P: TGS-REP
    P->>D: LDAP: 내 계정 정보 조회(암호화됨)
```

**무엇을 봐야 하는지:** 실제 일(SMB, LDAP)을 하기 **전에** 매번 Kerberos의 TGS 요청이 먼저 나와요. 그래서 Kerberos 기록만 모아도 "이 계정이 어떤 서비스를 쓰려고 했는지"의 목록이 생깁니다. 그리고 첫 AS 요청이 **오류 25로 끝나는 것은 정상**이에요. 클라이언트가 처음엔 사전 인증 없이 물어보고, 도메인 컨트롤러가 "사전 인증을 붙여서 다시 오라"고 답하는 순서입니다.

### 4.1 Kerberos 한눈에 { #kerberos }

**비유: 놀이공원의 손목 밴드와 탑승권.** 입구 매표소에서 신분을 확인받으면 **손목 밴드**(TGT, Ticket Granting Ticket)를 받아요. 놀이기구를 탈 때마다 매표소에 손목 밴드를 보여 주고 그 기구의 **탑승권**(서비스 티켓)을 받습니다. 놀이기구 직원은 탑승권만 보고 태워 줘요. 매표소에 따로 전화하지 않습니다.

**비유가 안 맞는 곳.** 진짜 탑승권은 아무나 읽을 수 있지만, Kerberos의 서비스 티켓은 **그 서비스 계정의 비밀번호에서 만든 키로 암호화**돼 있어요. 서비스는 자기 키로 풀어 보는 것으로 진짜인지 확인합니다. 바로 이 점이 약점이 되기도 해요. 도메인 사용자라면 누구나 어떤 서비스의 티켓이든 요청할 수 있고, 받은 티켓을 들고 나가 **오프라인에서 비밀번호를 대입해 풀어 볼 수** 있거든요. 이것을 Kerberoasting이라고 부릅니다. 서비스 계정의 비밀번호가 약하고 티켓이 오래된 RC4 방식으로 암호화돼 있으면 특히 위험해요.

**실제 원리와 보이는 칸.** Kerberos 메시지에는 암호화된 부분과 평문 부분이 섞여 있어요. 조사자에게 중요한 평문 칸은 이렇습니다.

| 메시지 | 번호(`msg-type`) | 평문으로 보이는 것 |
| --- | --- | --- |
| AS-REQ / AS-REP | 10 / 11 | 계정 이름(cname), 영역(realm), 클라이언트가 제안한 암호 방식 |
| TGS-REQ / TGS-REP | 12 / 13 | 요청한 서비스 이름(sname). 응답에는 계정 이름과 **티켓의 암호 방식** |
| KRB-ERROR | 30 | 오류 코드, 계정 이름, 서비스 이름 |

TGS 요청에서 계정 이름은 암호화된 부분 안에 있어서 요청만 봐서는 누구인지 알 수 없어요. **응답(TGS-REP)**&#8203;에는 계정 이름이 평문으로 들어 있습니다. 그래서 이번 회차에서는 응답과 오류만 골라 읽어요.

자주 보는 오류 코드(RFC 4120)와 암호 방식 번호입니다.

| 코드 | 이름 | 뜻 |
| --- | --- | --- |
| 6 | `KDC_ERR_C_PRINCIPAL_UNKNOWN` | 그런 계정이 없음. 짧은 시간에 많으면 계정 이름 추측 |
| 13 | `KDC_ERR_BADOPTION` | 요청한 옵션을 줄 수 없음(예: 위임이 허용되지 않음) |
| 18 | `KDC_ERR_CLIENT_REVOKED` | 계정이 비활성화되었거나 잠김 |
| 23 | `KDC_ERR_KEY_EXPIRED` | 비밀번호 만료 |
| 24 | `KDC_ERR_PREAUTH_FAILED` | **비밀번호가 틀림**. 많으면 대입 공격 |
| 25 | `KDC_ERR_PREAUTH_REQUIRED` | 사전 인증을 붙여 다시 오라. **보통은 정상** |
| 37 | `KRB_AP_ERR_SKEW` | 시계가 너무 어긋남 |
| 52 | `KRB_ERR_RESPONSE_TOO_BIG` | UDP로는 너무 크니 TCP로 다시 |

암호 방식(`etype`)은 **17**(AES128), **18**(AES256), **23**(RC4-HMAC)을 주로 봐요. 23은 오래된 방식이라 요즘 도메인에서는 줄어드는 추세이고(10절), **서비스 티켓이 23으로 나간 기록**은 Kerberoasting을 의심할 단서가 됩니다.

### 4.2 NTLM: Kerberos를 못 쓸 때 { #ntlm }

NTLM은 Kerberos보다 오래된 **도전-응답(challenge-response)** 방식이에요. 클라이언트가 "NTLM으로 하자"(NEGOTIATE), 서버가 무작위 값을 던지고(CHALLENGE), 클라이언트가 비밀번호에서 만든 값으로 응답합니다(AUTHENTICATE). 이 세 메시지는 따로 연결을 열지 않고 SMB, HTTP, LDAP 같은 프로토콜 **안에** 실려 다녀요. 도메인 계정이라면 서버는 응답이 맞는지 도메인 컨트롤러에 다시 물어봅니다.

조사자에게 반가운 점은 마지막 AUTHENTICATE 메시지에 **사용자 이름, 도메인 이름, 클라이언트 컴퓨터 이름이 평문으로** 들어 있다는 거예요. 반대로 조심할 점도 있어요. 같은 메시지에 비밀번호에서 만든 응답 값이 들어 있어서, 이것을 오프라인에서 대입 공격하는 데 쓸 수 있습니다. NTLM이 담긴 pcap은 비밀번호를 담은 pcap처럼 다뤄야 해요.

도메인에서는 보통 Kerberos를 쓰는데, 다음 경우에 NTLM으로 내려갑니다. **IP 주소로 접속할 때**(Kerberos는 서비스 이름으로 티켓을 찾는데 IP 주소로는 그 이름을 만들 수 없음), 도메인 컨트롤러에 닿지 못할 때, 로컬 계정으로 로그온할 때, 서비스 이름(SPN)이 등록되지 않은 대상일 때요. 그래서 "평소 이름으로 접속하던 PC가 갑자기 IP 주소로 여러 서버에 NTLM 인증을 했다"는 건 사람이 아니라 도구가 움직였다는 단서가 되기도 합니다.

### 4.3 LDAP, RPC, SMB { #ldap-rpc-smb }

**LDAP**(Lightweight Directory Access Protocol)는 디렉터리를 조회하는 프로토콜이에요. Windows 클라이언트는 도메인 컨트롤러에 LDAP로 접속할 때 보통 Kerberos로 인증하고, 그 뒤의 대화에 **서명과 암호화**(SASL의 무결성·기밀성 보호)를 겁니다. 그래서 네트워크에서는 "LDAP 연결이 있었고 인증을 시작했다"까지만 보이고, **무엇을 찾았는지(필터)와 무엇을 받았는지(결과)는 보이지 않아요**. 남는 건 연결의 시각, 횟수, 그리고 응답의 크기입니다. 3.4강에서 플로우의 응답 크기(80~400KB)에 주목한 이유가 이거예요. 예외는 **CLDAP**이에요. 도메인 컨트롤러를 찾는 UDP 389의 짧은 질의는 평문이라 필터와 응답이 다 보입니다.

**DCE/RPC**는 다른 컴퓨터의 기능을 원격으로 부르는 방법이에요. TCP 135의 엔드포인트 매퍼(endpoint mapper)에게 "이 기능은 몇 번 포트에 있나요?"라고 물은 뒤 높은 포트로 다시 연결하거나, SMB 연결 안의 **이름 있는 파이프**(named pipe, 예: `\pipe\samr`, `\pipe\lsarpc`, `\pipe\netlogon`)를 통해 부릅니다. 계정 목록 조회(SAMR), 도메인 정보 조회(LSARPC), 그리고 도메인 컨트롤러끼리의 복제(DRSUAPI)가 모두 RPC예요. 도메인 컨트롤러가 **아닌** 컴퓨터가 복제 요청(`DRSGetNCChanges`)을 보낸다면, 비밀번호 해시를 통째로 빼 가는 공격(DCSync)의 모양이니 꼭 확인해야 합니다.

**SMB**는 3.9강에서 자세히 다뤄요. 도메인 업무에서는 그룹 정책 파일이 든 `SYSVOL` 공유와 로그온 스크립트가 든 `NETLOGON` 공유를 주로 읽습니다. Windows는 그룹 정책을 기본적으로 90분마다(0~30분의 무작위 지연을 더해) 다시 확인해서, 도메인 PC마다 `GPT.INI`를 읽는 짧은 SMB 연결이 하루 종일 되풀이돼요. 조사할 때는 이 반복을 걸러 내고 나머지를 보는 게 첫걸음입니다.

## 5. 작은 예제: 평범한 아침 { #small-example }

### 5.1 연습 도메인 준비 { #lab-setup }

**목표.** 도메인 컨트롤러 한 대, 사용자 PC 두 대짜리 도메인을 만들고, `pc15`에서 사용자 `jkim`이 하는 평범한 아침 일을 패킷으로 잡습니다. 6절에서는 같은 캡처에 `pc23`의 "수요일 밤"을 이어서 담아요.

```bash
apt install samba samba-ad-dc krb5-user smbclient ldap-utils dnsutils libsasl2-modules-gssapi-mit
ip link add br-lab type bridge && ip link set br-lab up
mk() {   # 네임스페이스 하나 = 컴퓨터 한 대
  ip netns add $1; ip link add $2 type veth peer name $2-br; ip link set $2 netns $1
  ip link set $2-br master br-lab; ip link set $2-br up
  ip -n $1 addr add $3/16 dev $2; ip -n $1 link set lo up; ip -n $1 link set $2 up
}
mk dc veth-dc 10.10.1.10; mk pc15 veth-pc 10.10.6.15; mk x23 veth-x 10.10.6.23
samba-tool domain provision --realm=CORP.EXAMPLE --domain=CORP --server-role=dc \
  --dns-backend=SAMBA_INTERNAL --host-name=dc01 --host-ip=10.10.1.10 --adminpass='Practice-Only-1' \
  --option='interfaces=lo veth-dc' --option='bind interfaces only=yes'
ip netns exec dc samba -i &
samba-tool user create jkim 'Practice-Only-2'
samba-tool user create yhan 'Practice-Only-4'
samba-tool user create svc-report 'Practice-Only-3'
samba-tool spn add MSSQLSvc/db01.corp.example:1433 svc-report
```

- `apt install …`: Samba의 도메인 컨트롤러와 클라이언트 도구, MIT Kerberos 클라이언트(`kinit`, `kvno`), `ldapsearch`와 그 Kerberos 인증 모듈을 설치합니다.
- `ip link add br-lab type bridge`: 가상 스위치(브리지)를 하나 만들어요. 캡처는 이 브리지에서 합니다.
- `mk …` 세 줄: 네트워크 네임스페이스(network namespace)는 한 리눅스 안에 **따로 노는 네트워크 공간**을 만드는 기능이에요. 공간마다 가상 랜선(veth) 한 쌍을 만들어 한쪽은 공간 안에, 다른 쪽은 브리지에 꽂고 주소를 붙입니다. 결과적으로 컴퓨터 세 대가 스위치 하나에 물린 모양이 돼요.
- `samba-tool domain provision …`: 도메인 `corp.example`(NetBIOS 이름 `CORP`)과 도메인 컨트롤러 `dc01`을 만듭니다. Samba 내장 DNS를 쓰고, `veth-dc`에서만 듣게 했어요.
- `ip netns exec dc samba -i &`: 도메인 컨트롤러 공간 안에서 Samba를 실행합니다.
- `samba-tool user create …`: 연습 계정 세 개를 만들어요. `svc-report`는 보고서 데이터베이스를 돌리는 **서비스 계정**이라는 설정입니다.
- `samba-tool spn add …`: `svc-report`에 서비스 이름(SPN, Service Principal Name) `MSSQLSvc/db01.corp.example:1433`을 붙여요. "db01의 1433번 SQL 서비스는 이 계정으로 돈다"는 뜻이고, 이 이름으로 서비스 티켓을 요청할 수 있게 됩니다.

그 밖에 DNS에 `db01`(`10.10.1.50`), `pc15`, `pc23`의 A 레코드를 넣었고, 디렉터리가 너무 비어 있지 않도록 연습용 사용자 300명과 컴퓨터 40대(`PC01`~`PC40`)를 LDIF 파일로 한꺼번에 넣었어요. 두 PC 공간에는 `/etc/netns/<이름>/` 아래에 따로 `resolv.conf`(DNS 서버 = `10.10.1.10`)와 `krb5.conf`, `samba/smb.conf`를 두었습니다. `ip netns exec`는 이 폴더의 파일을 그 공간 안의 `/etc`처럼 보이게 해 줘요. 이 작업 환경에서만 필요했던 손질이 두 가지 있었어요. Docker가 넣어 둔 방화벽 규칙이 브리지 안의 통신을 막아서 `iptables -I DOCKER-USER -i br-lab -o br-lab -j ACCEPT`로 열었고, `samba-tool`과 Samba의 보조 스크립트가 배포판 기본 파이썬(3.12)으로 돌아야 해서 그렇게 맞췄습니다.

??? note "pc15와 pc23의 krb5.conf, 그리고 두 장면의 스크립트"
    ```ini
    [libdefaults]
    	default_realm = CORP.EXAMPLE
    	dns_lookup_realm = false
    	dns_lookup_kdc = true
    	dns_uri_lookup = false
    	rdns = false
    	udp_preference_limit = 1
    ```

    `dns_lookup_kdc = true`는 도메인 컨트롤러를 DNS SRV로 찾게 하고, `udp_preference_limit = 1`은 Kerberos를 처음부터 TCP로 보내게 해요(티켓이 커서 UDP로는 오류 52가 나기 쉬움). `rdns = false`와 `dns_uri_lookup = false`는 캡처에 쓸데없는 DNS 질의가 덜 섞이게 합니다.

    ```sh
    #!/bin/sh
    # 평범한 아침(가상 사례): pc15(10.10.6.15)에서 jkim이 하는 일
    export KRB5CCNAME=/tmp/krb5cc_jkim
    dig +short _ldap._tcp.dc._msdcs.corp.example SRV           # 1) 도메인 컨트롤러 찾기(DNS SRV)
    net ads lookup -S dc01.corp.example > /dev/null            # 2) 도메인 컨트롤러에 "살아 있나요?"(CLDAP)
    echo 'wrong-password'  | kinit jkim > /dev/null 2>&1        # 3) 비밀번호를 한 번 틀림
    sleep 2
    echo 'Practice-Only-2' | kinit jkim > /dev/null 2>&1        #    다시 로그온(TGT 받기)
    kvno cifs/dc01.corp.example > /dev/null                   #    (연습 환경 보정, 본문 5.1절 참고)
    smbclient -N //dc01.corp.example/sysvol --use-kerberos=required \
      -c 'cd corp.example/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}; get GPT.INI /dev/null' > /dev/null 2>&1   # 4) 그룹 정책 버전 확인
    ldapsearch -N -Q -LLL -Y GSSAPI -H ldap://dc01.corp.example -b dc=corp,dc=example \
      '(sAMAccountName=jkim)' memberOf > /dev/null              # 5) 내 계정 정보 조회
    ```

    ```sh
    #!/bin/sh
    # 수요일 밤의 재현(가상 사례): pc23(10.10.6.23)에서 yhan의 자격 증명으로 하는 일
    export KRB5CCNAME=/tmp/krb5cc_yhan
    echo 'Practice-Only-4' | kinit yhan > /dev/null 2>&1        # 1) TGT 받기
    B='-N -Q -LLL -Y GSSAPI -H ldap://dc01.corp.example -b dc=corp,dc=example'
    ldapsearch $B '(objectClass=user)' sAMAccountName > /dev/null                      # 2) 모든 사용자
    ldapsearch $B '(objectClass=computer)' dNSHostName > /dev/null                    #    모든 컴퓨터
    ldapsearch $B '(&(objectClass=user)(servicePrincipalName=*))' servicePrincipalName > /dev/null   # 3) SPN이 있는 계정
    kvno MSSQLSvc/db01.corp.example:1433 > /dev/null            # 4) 그 서비스의 티켓 요청
    rpcclient -U 'CORP\yhan%Practice-Only-4' 10.10.1.10 -c 'enumdomusers' > /dev/null   # 5) IP 주소로 SAMR 사용자 목록
    ```

    ```sh
    #!/bin/sh
    # 캡처와 두 장면 실행(작업 환경용). br-lab 브리지에서 잡는다.
    rm -f /tmp/krb5cc_jkim /tmp/krb5cc_yhan
    dumpcap -q -i br-lab -P -w domain.pcap > dumpcap.log 2>&1 & DP=$!
    sleep 2
    ip netns exec pc15 sh morning.sh
    sleep 5
    ip netns exec x23 sh evening.sh
    sleep 2; kill $DP; sleep 1
    ```

아침 스크립트의 각 줄은 이런 뜻이에요.

- `dig … SRV`: "이 도메인의 LDAP 서버(도메인 컨트롤러)는 어디인가요?"를 DNS로 묻습니다. Windows도 같은 SRV 레코드를 찾아요.
- `net ads lookup`: 찾은 도메인 컨트롤러에 CLDAP로 짧게 물어 도메인과 역할 정보를 받아요. Windows의 "DC 찾기(DC locator)"가 보내는 질의와 같은 종류입니다.
- `kinit jkim` 두 번: 처음엔 틀린 비밀번호, 2초 뒤 맞는 비밀번호로 TGT를 받아요. Windows에서는 로그온 화면에서 비밀번호를 넣는 순간에 해당합니다.
- `kvno cifs/…`: 파일 공유 서비스의 티켓을 먼저 받아 둡니다. **이 연습 환경에서만 필요한 보정**이에요. Samba 4.19의 `smbclient`가 직접 이 티켓을 요청하면 응답의 계정 이름이 익명(`WELLKNOWN/ANONYMOUS`)으로 찍히는 것을 보고, 읽는 사람이 헷갈리지 않도록 MIT 도구로 미리 받게 했어요.
- `smbclient … get GPT.INI`: 그룹 정책의 버전 파일을 읽습니다. 도메인 PC가 그룹 정책을 확인할 때 하는 일이에요.
- `ldapsearch -Y GSSAPI …`: Kerberos로 인증해 자기 계정의 그룹 정보를 조회합니다. `-N`은 서버 이름을 역방향 DNS로 바꾸지 말라는 옵션이에요(연습 DNS에 역방향 레코드가 없음).

**(직접 실행 결과)** (`net ads lookup`의 응답, 일부)

```text
Information for Domain Controller: 10.10.1.10

Response Type: LOGON_SAM_LOGON_RESPONSE_EX
GUID: 8a7e0a2a-297a-4ac8-8a65-e0a4d4b84555
Flags:
	Is a PDC:                                   yes
	Is a GC of the forest:                      yes
	Is an LDAP server:                          yes
	Supports DS:                                yes
	Is running a KDC:                           yes
	Is running time services:                   yes
Forest: corp.example
Domain: corp.example
Domain Controller: dc01.corp.example
Pre-Win2k Domain: CORP
Pre-Win2k Hostname: DC01
Server Site Name: Default-First-Site-Name
Client Site Name: Default-First-Site-Name
```

CLDAP 한 번의 응답에 도메인 이름, 도메인 컨트롤러의 이름과 역할(인증 서버, 시간 서버, 전역 카탈로그), **사이트 이름**이 다 들어 있어요. 이 질의와 응답은 암호화되지 않으니, 처음 보는 기기가 이 질의를 보냈다면 "이 기기는 이 도메인을 찾고 있었다"고 말할 수 있습니다.

### 5.2 Kerberos 읽기 { #read-kerberos }

```bash
tshark -r domain.pcap -Y 'kerberos.msg_type == 11 || kerberos.msg_type == 13 || kerberos.msg_type == 30' \
  -T fields -E separator='|' -e frame.time_relative -e ip.dst -e kerberos.msg_type \
  -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype -e kerberos.error_code
```

- 필터: AS-REP(11), TGS-REP(13), KRB-ERROR(30)만 고릅니다. 계정 이름이 평문으로 들어 있는 **응답 쪽**이에요(4.1절).
- `ip.dst`: 응답이 간 곳, 즉 요청한 PC입니다.
- `kerberos.CNameString`, `kerberos.SNameString`: 계정 이름과 서비스 이름. 이름이 여러 조각이면 쉼표로 이어져요(`krbtgt,CORP.EXAMPLE`은 `krbtgt/CORP.EXAMPLE`).
- `kerberos.etype`: 메시지 안 여러 곳의 암호 방식 번호를 모아 보여 줘요(6.2절에서 자세히).
- `kerberos.error_code`: 오류 번호입니다.

**(직접 실행 결과)** (캡처 시작 2026-12-10 04:33:41 KST, 시각은 시작부터의 초)

```text
0.054986000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|25
0.065652000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|24
2.076008000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|25
2.087844000|10.10.6.15|11|jkim|krbtgt,CORP.EXAMPLE|18,18,18|
2.096432000|10.10.6.15|13|jkim|cifs,dc01.corp.example|18,18,18|
2.136399000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE||13
2.166076000|10.10.6.15|13|jkim|ldap,dc01.corp.example|18,18,18|
7.186541000|10.10.6.23|30|yhan|krbtgt,CORP.EXAMPLE|18|25
7.198520000|10.10.6.23|11|yhan|krbtgt,CORP.EXAMPLE|18,18,18|
7.210546000|10.10.6.23|13|yhan|ldap,dc01.corp.example|18,18,18|
7.260782000|10.10.6.23|13|yhan|MSSQLSvc,db01.corp.example:1433|18,23,18|
```

**결과.** 위의 일곱 줄이 `pc15`의 아침이에요. 첫 `kinit`은 오류 **25**(사전 인증 필요, 정상)에 이어 **24**(비밀번호 틀림)로 끝났고, 2초 뒤의 `kinit`은 다시 25를 거쳐 **AS-REP(11)**, 즉 TGT를 받았습니다. 그다음 파일 공유(`cifs/dc01`)와 디렉터리(`ldap/dc01`)의 서비스 티켓(13)을 차례로 받았어요. 2.136초의 오류 **13**(`BADOPTION`)은 `smbclient`가 "다른 서버에 넘겨줄 수 있는 TGT"(위임용)를 하나 더 달라고 했다가 거절당한 기록입니다. 이 연습 클라이언트의 동작이고, 거절된 게 정상이에요(도메인 컨트롤러에 위임이 허용돼 있지 않음).

**해석.** 오류 줄이 다 사건은 아니에요. 25는 거의 모든 로그온에 붙고, 13은 클라이언트 프로그램의 습관일 수 있습니다. 눈여겨볼 것은 **24가 몇 번, 어떤 계정들에, 얼마나 짧은 간격으로** 나왔는지예요. 한 계정에 24가 수십 번이면 비밀번호 대입, 여러 계정에 24가 한두 번씩 고르게 퍼져 있으면 흔한 비밀번호 하나로 많은 계정을 시험하는 공격(password spraying)의 모양입니다. 그리고 비밀번호를 한 번 틀린 뒤 곧 성공한 `jkim`의 경우는 사람의 오타와 구별이 안 되니, 이것 하나로는 아무 결론도 내리지 않아요.

### 5.3 Zeek로 보면 { #zeek-view }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek -C -r ../domain.pcap && zeek-cut id.orig_h request_type client service success error_msg cipher < kerberos.log'
```

- `-w /w/z`: 로그를 `z` 폴더에 만듭니다(미리 만들어 둔 빈 폴더).
- `zeek-cut …`: `kerberos.log`에서 요청한 PC, 요청 종류(AS/TGS), 계정, 서비스, 성공 여부, 오류, 티켓 암호 방식(`cipher`)을 꺼내요.

**(직접 실행 결과)**

```text
10.10.6.15	AS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	F	KDC_ERR_PREAUTH_FAILED	-
10.10.6.15	AS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	cifs/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	F	KDC_ERR_BADOPTION	-
10.10.6.15	AP	/CORP.EXAMPLE	cifs/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	ldap/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	AS	yhan/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	TGS	yhan/CORP.EXAMPLE	ldap/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	TGS	yhan/CORP.EXAMPLE	MSSQLSvc/db01.corp.example:1433	T	-	rc4-hmac
```

**결과.** tshark와 같은 이야기를 한 줄에 한 거래로 정리해 줘요. 달라진 점이 두 가지 있어요. 첫째, 오류 **25가 하나도 없습니다**. Zeek의 Kerberos 스크립트는 기본으로 "사전 인증이 필요하다" 오류를 로그에서 빼요(`KRB::ignored_errors`). 로그가 너무 시끄러워지기 때문이에요. 다만 스크립트의 주석은, **사전 인증이 꺼진 계정**을 찾아다니며 그 응답을 오프라인에서 풀려는 공격(AS-REP roasting)을 잡으려면 이 오류를 남기도록 바꾸라고 권합니다. 둘째, `AP` 줄이 하나 생겼어요. SMB 연결 **안에서** 서비스 티켓을 내민 순간(AP-REQ)을 Zeek가 따로 적은 것이고, 이때의 계정 이름은 암호화된 부분에 있어서 비어 있습니다.

## 6. 조건을 붙인 예제: 수요일 밤의 재현 { #evening }

**목표.** `pc23`에서 `yhan`의 자격 증명으로 "계정과 컴퓨터를 모두 조회하고, 서비스 계정을 찾아 티켓을 받고, IP 주소로 계정 목록을 뽑는" 일을 하고, 그게 네트워크에서 아침과 어떻게 다르게 보이는지 봅니다. 공격 도구는 쓰지 않았어요. 모두 리눅스의 평범한 관리 도구입니다. 바로 그 점이 요점이에요.

### 6.1 LDAP: 내용은 안 보이고 크기는 보인다 { #ldap-sealed }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  "zeek-cut id.orig_h id.resp_p proto service orig_bytes resp_bytes < conn.log | awk '\$2==389 || \$2==445' | sort"
```

- `conn.log`에서 389(LDAP, CLDAP)와 445(SMB) 연결만 골라, 보낸 바이트(`orig_bytes`)와 받은 바이트(`resp_bytes`)를 봅니다.

**(직접 실행 결과)**

```text
10.10.6.15	389	tcp	-	1766	560
10.10.6.15	389	udp	ldap_udp	67	138
10.10.6.15	389	udp	ldap_udp	68	140
10.10.6.15	445	tcp	gssapi,krb,smb	3372	1941
10.10.6.23	389	tcp	-	1769	26708
10.10.6.23	389	tcp	-	1770	4046
10.10.6.23	389	tcp	-	1799	1403
10.10.6.23	445	tcp	gssapi,ntlm,smb,dce_rpc	3078	13960
```

**결과.** `pc15`의 LDAP 조회(자기 계정 하나)는 560바이트를 받았어요. `pc23`의 세 번은 26,708바이트(`objectClass=user`로 347개. 컴퓨터 계정도 user 클래스를 물려받아서 사용자 306개에 컴퓨터 41개가 함께 나와요), 4,046바이트(컴퓨터 41개), 1,403바이트(SPN이 있는 계정 3개: `krbtgt`, `svc-report`, `DC01$`)입니다. 개수는 같은 질의를 따로 다시 실행해 셌어요. 보낸 쪽 바이트는 거의 같아요(약 1.7KB). 대부분이 Kerberos 티켓을 담은 인증 단계이기 때문입니다. 즉 **질문은 비슷한 크기, 답은 크게 다른 크기**예요. 연습 도메인은 300명 남짓이지만, 수천 명 규모의 실제 도메인이라면 "모든 사용자"의 응답은 수 MB가 됩니다. 3.4강의 80~400KB짜리 여섯 번이 바로 이런 모양이었어요.

그럼 무엇을 찾았는지는 볼 수 있을까요?

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek-cut id.orig_h opcode result argument < ldap.log; zeek-cut id.orig_h scope result_count filter < ldap_search.log; zeek-cut analyzer_kind analyzer_name id.orig_h id.resp_p < analyzer.log'
```

**(직접 실행 결과)**

```text
10.10.6.15	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.15	base	1	(&(NtVer=0x00000006)(AAC=00:00:00:00))
10.10.6.15	base	1	(&(NtVer=0x00000006)(AAC=00:00:00:00))
protocol	LDAP_TCP	10.10.6.15	389
protocol	LDAP_TCP	10.10.6.23	389
protocol	LDAP_TCP	10.10.6.23	389
protocol	LDAP_TCP	10.10.6.23	389
```

**결과.** `ldap.log`에는 네 연결 모두 "GSSAPI(Kerberos)로 인증을 시작했다"는 줄 하나씩만 있어요. `ldap_search.log`에 남은 검색은 `pc15`의 **CLDAP** 질의 두 개뿐입니다(평문이라 필터가 보임). 인증이 끝난 뒤의 TCP LDAP는 암호화돼서, Zeek의 LDAP 분석기가 해석하다 포기했다는 기록이 `analyzer.log`에 연결마다 남았어요. 같은 이유로 `conn.log`의 `service` 칸도 비어 있었습니다. Wireshark로 열어도 이 부분은 `SASL GSS-API Privacy: payload`로만 보여요.

**해석.** 이게 Windows 도메인의 현실입니다. 디렉터리를 몽땅 긁어 가는 도구도, 자기 계정을 확인하는 Outlook도 네트워크에서는 "Kerberos로 인증한 LDAP 연결"이에요. 가를 수 있는 단서는 **응답의 크기와 횟수, 시각, 그리고 출발지**입니다. 평소 그 PC가 LDAP로 받는 양의 분포를 알고 있다면, 수십 배 큰 응답이 몰려 있는 시간대를 찾을 수 있어요. 무엇을 조회했는지는 도메인 컨트롤러 쪽에서 LDAP 조회를 기록하도록 설정해 두었거나(진단 로깅, 이벤트 1644 등), 단말의 프로세스 기록이 있어야 알 수 있습니다.

### 6.2 RC4로 나간 서비스 티켓 { #spn-ticket }

5.2절 결과의 마지막 줄을 다시 봐요. `yhan`이 `MSSQLSvc/db01.corp.example:1433`의 티켓을 받았고, `etype`이 `18,23,18`입니다. 세 값이 각각 어디에 있는지 메시지를 펼쳐 봤어요.

```bash
tshark -r domain.pcap -Y 'kerberos.msg_type == 13 && kerberos.SNameString contains "MSSQL"' -O kerberos \
  | sed -n '/^        ticket/,/^        enc-part/p'
```

- `-O kerberos`: Kerberos 부분만 펼쳐서 보여 줍니다.
- `sed -n '/^        ticket/,/^        enc-part/p'`: 그중 티켓(`ticket`) 부분만 잘라 봐요.

**(직접 실행 결과)** (암호문 줄은 생략)

```text
        ticket
            tkt-vno: 5
            realm: CORP.EXAMPLE
            sname
                name-type: kRB5-NT-PRINCIPAL (1)
                sname-string: 2 items
                    SNameString: MSSQLSvc
                    SNameString: db01.corp.example:1433
            enc-part
                etype: eTYPE-ARCFOUR-HMAC-MD5 (23)
                kvno: 2
```

**결과.** 티켓 자체가 **RC4(23)**&#8203;로 암호화돼 있어요. 나머지 두 18은 응답 앞쪽의 보호 정보(이 Samba 도메인 컨트롤러가 붙이는 FAST 관련 데이터)와, 클라이언트만 풀 수 있는 응답 본문의 암호 방식이었습니다. 같은 `yhan`이 받은 `ldap/dc01`의 티켓은 AES256(18)이었는데 왜 이것만 RC4일까요? `svc-report` 계정에 **지원하는 암호 방식**(`msDS-SupportedEncryptionTypes`)이 따로 적혀 있지 않았기 때문이에요. 이 Samba 4.19 도메인 컨트롤러는 그런 서비스 계정의 티켓을 RC4로 발급했습니다. Windows 도메인도 오랫동안 비슷하게 동작했고, 2022년 이후 여러 단계로 이 기본값을 AES 쪽으로 옮기는 중이에요(10절).

**해석.** RC4 티켓은 AES 티켓보다 오프라인에서 훨씬 빨리 대입해 볼 수 있어서, 공격 도구들은 일부러 RC4만 지원한다고 말하며 티켓을 요청하기도 합니다. 그래서 조사에서는 이렇게 봐요. ① 평소 그 계정이 그 서비스를 쓰는가(보고서 담당자가 아닌 사용자가 SQL 서비스 티켓을?), ② 짧은 시간에 **여러 SPN**의 티켓을 연달아 받았는가, ③ 그 직전에 SPN이 있는 계정을 찾는 LDAP 조회가 있었는가(6.1절의 1,403바이트짜리 세 번째 조회), ④ 티켓이 RC4였는가. 이번 재현은 넷 다 해당하지만, 이것만으로 "비밀번호가 뚫렸다"고 할 수는 없어요. 티켓을 받는 것까지는 정상적인 Kerberos 동작이고, 대입은 공격자의 컴퓨터에서 일어나 네트워크에 흔적이 남지 않거든요. 다음 단서는 **그 서비스 계정이 이후 평소와 다른 곳에서 로그온했는가**입니다.

### 6.3 IP 주소로 부른 SAMR과 NTLM { #ntlm-samr }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek-cut id.orig_h username hostname domainname success < ntlm.log; zeek-cut id.orig_h path share_type < smb_mapping.log; zeek-cut id.orig_h named_pipe endpoint operation < dce_rpc.log'
```

- `ntlm.log`: NTLM 인증의 사용자, 컴퓨터 이름, 도메인, 성공 여부.
- `smb_mapping.log`: SMB로 연결한 공유(`\\서버\공유`)와 종류.
- `dce_rpc.log`: SMB 안의 이름 있는 파이프로 부른 RPC 작업들.

**(직접 실행 결과)**

```text
10.10.6.23	yhan	PC23	CORP	T
10.10.6.15	\\\\dc01.corp.example\\IPC$	PIPE
10.10.6.15	\\\\dc01.corp.example\\sysvol	DISK
10.10.6.23	\\\\10.10.1.10\\IPC$	PIPE
10.10.6.23	\\pipe\\samr	samr	SamrConnect5
10.10.6.23	\\pipe\\samr	samr	SamrEnumerateDomainsInSamServer
10.10.6.23	\\pipe\\samr	samr	SamrLookupDomainInSamServer
10.10.6.23	\\pipe\\samr	samr	SamrOpenDomain
10.10.6.23	\\pipe\\samr	samr	SamrEnumerateUsersInDomain
10.10.6.23	\\pipe\\samr	samr	SamrCloseHandle
10.10.6.23	\\pipe\\samr	samr	SamrCloseHandle
```

**결과.** `pc15`는 공유에 **이름**(`\\dc01.corp.example\sysvol`)으로 접속해 Kerberos를 썼고, `pc23`은 **IP 주소**(`\\10.10.1.10\IPC$`)로 접속해 **NTLM**을 썼어요. `ntlm.log`에는 사용자 `yhan`, 컴퓨터 `PC23`, 도메인 `CORP`가 평문에서 그대로 옮겨졌습니다. 그리고 `IPC$` 공유의 `\pipe\samr`로 "도메인 목록 → 도메인 열기 → **사용자 목록 나열**"이라는 RPC 작업이 차례로 불렸어요. 이 연결이 받은 13,960바이트의 대부분이 사용자 목록입니다. SMB 서명만 하고 암호화는 하지 않은 연결이라 작업 이름까지 보였어요. SMB 암호화가 켜져 있었다면 `dce_rpc.log`는 비어 있었을 겁니다(3.9강).

**해석.** 6.1절에서 LDAP로 이미 사용자 목록을 받았는데 SAMR로 또 받은 건 사람의 행동으로는 어색해요. 여러 방법을 차례로 시도하는 **자동화된 조사 도구**의 모양에 가깝습니다. IP 주소로 접속해 NTLM이 쓰인 것도 같은 방향의 단서예요. 하지만 이 역시 관리 스크립트가 할 수 있는 일이니, 그 PC에서 그 시각에 어떤 프로세스가 이 연결을 만들었는지(단말의 프로세스·네트워크 기록)로 확인해야 합니다.

## 7. 도메인 컨트롤러의 이벤트로 보면 { #dc-events }

네트워크에서 본 일들이 Windows 도메인 컨트롤러라면 Security 로그에 어떻게 남을지 정리했어요. 이 연습 도메인은 Samba라 Windows 이벤트 로그를 만들지 않습니다. 아래는 **Windows 도메인 컨트롤러에서 해당 감사 정책이 켜져 있을 때**의 대응이에요.

| 네트워크에서 본 것 | 이벤트 ID | 이벤트의 뜻과 볼 칸 |
| --- | --- | --- |
| AS-REP(TGT 발급) | **4768** | Kerberos 인증 티켓(TGT)을 요청함. 계정, 클라이언트 주소, 결과 코드(0x0 = 성공), 암호 방식 |
| 오류 24(비밀번호 틀림) | **4771** | Kerberos 사전 인증 실패. 실패 코드 **0x18**(= 24)이 비밀번호 틀림. 계정과 클라이언트 주소로 대입 공격을 셉니다 |
| 오류 6(없는 계정) 등 | **4768** | 실패한 TGT 요청도 4768에 결과 코드(예: 0x6)로 남아요 |
| TGS-REP(서비스 티켓) | **4769** | Kerberos 서비스 티켓을 요청함. 서비스 이름과 **티켓 암호 방식**. **0x17**(= 23, RC4)이면서 평소 쓰지 않는 서비스라면 Kerberoasting 점검 대상 |
| NTLM 인증(6.3절) | **4776** | 도메인 컨트롤러가 계정의 자격 증명 확인을 시도함(NTLM). 계정과 **요청한 컴퓨터 이름**(Workstation) |
| 서버에 실제로 로그온 | **4624** | 로그온 성공(대상 서버의 로그). 로그온 유형 **3** = 네트워크 로그온, 인증 패키지(Kerberos/NTLM), 원격 주소 |
| 로그온 실패 | **4625** | 로그온 실패(대상 서버의 로그). 실패 이유와 원격 주소 |
| 공유 접근 | **5140** | 네트워크 공유에 접근함(`\\*\SYSVOL`, `\\*\IPC$` 등). 파일 공유 감사가 켜져 있어야 함 |
| 공유 안의 파일 접근 확인 | **5145** | 공유의 개별 파일·파이프 접근 확인(예: `samr`). 양이 많아 보통은 필요한 서버에만 켭니다 |

**[주의]** 이 이벤트들은 감사 정책(고급 감사 정책의 "Kerberos 인증 서비스", "Kerberos 서비스 티켓 작업", "자격 증명 유효성 검사", "파일 공유" 등)이 켜져 있어야 남아요. 그리고 4768·4769·4771·4776은 **인증을 처리한 도메인 컨트롤러**에, 4624·4625·5140은 **접속당한 서버**에 남습니다. 도메인 컨트롤러가 여러 대면 그 사건의 인증이 어느 컨트롤러로 갔는지부터 찾아야 해요. 네트워크 쪽의 Kerberos 기록(5.3절)이 그 길잡이가 됩니다. 이벤트 로그를 모으고 옮기는 방법은 [2.11강](../part-2/windows-event-logs.md)을 보세요.

## 8. Exchange와 Outlook { #exchange-outlook }

### 8.1 창구는 여러 개, 문은 하나 { #access-paths }

**비유: 우체국의 여러 창구.** 우편물 찾기, 소포 보내기, 주소 변경이 창구마다 따로 있지만, 손님은 모두 **같은 정문**으로 들어갑니다. 밖에서 정문만 지켜보면 누가 어느 창구에 갔는지 알 수 없어요. Exchange도 같습니다. 접근 방법은 여러 가지인데, 오늘날에는 거의 모두 **HTTPS 443번**이라는 같은 문을 써요.

**비유가 안 맞는 곳.** 우체국 정문의 경비는 손님의 모습이라도 봅니다. TLS로 감싼 HTTPS에서는 바깥에서 볼 수 있는 게 접속한 주소와 서버 이름(SNI), 그리고 오간 양과 시각뿐이에요. 안쪽의 URL 경로(어느 창구인지)는 보이지 않습니다.

| 접근 방법 | 누가 쓰나 | 서버 쪽 URL 경로 | 메모 |
| --- | --- | --- | --- |
| MAPI over HTTP | Windows용 Outlook(클래식) | `/mapi/emsmdb/`, `/mapi/nspi/` | 오늘날의 기본. 2014년에 나옴 |
| Outlook Anywhere(RPC over HTTP) | 옛 Outlook | `/rpc/rpcproxy.dll` | 물러나는 중(10절) |
| Outlook on the web(OWA) | 브라우저 | `/owa/` | 웹 메일 |
| Exchange Web Services(EWS) | Mac용 Outlook 일부, 연동 프로그램, 스크립트 | `/EWS/Exchange.asmx` | 메일함을 프로그램으로 읽는 통로 |
| Exchange ActiveSync(EAS) | 휴대폰 메일 앱 | `/Microsoft-Server-ActiveSync` | 기기 ID가 남음 |
| 자동 검색(Autodiscover) | 모든 클라이언트 | `/autodiscover/autodiscover.xml` 등 | 처음 설정과 주기적인 확인 |

예전에는 사내의 Outlook이 RPC로 Exchange에 **직접**(TCP 135와 동적 포트) 붙었어요. 그때는 내부 패킷에서 메일 내용 일부를 꺼낼 수도 있었습니다. RPC 메시지 안의 데이터가 **0xA5와 XOR**하는 단순한 방식으로만 가려져 있었거든요. Microsoft의 명세도 이건 보안 기능이 아니라 "쉽게 읽히지 않게 하는 정도"라고 적고 있어요. XOR은 같은 값으로 한 번 더 하면 원래대로 돌아옵니다.

```bash
python3 -c "
b = 'Subject: Q4 supplier list'.encode()
x = bytes(c ^ 0xA5 for c in b)
print(x.hex(' '))
print(bytes(c ^ 0xA5 for c in x).decode())
"
```

**(직접 실행 결과)**

```text
f6 d0 c7 cf c0 c6 d1 9f 85 f4 91 85 d6 d0 d5 d5 c9 cc c0 d7 85 c9 cc d6 d1
Subject: Q4 supplier list
```

지금은 이 데이터가 HTTPS 안에 들어 있어서, TLS를 풀 수 있는 위치(TLS 검사 프록시나 서버 자신)가 아니면 이 XOR까지 갈 일이 없어요. MAPI over HTTP의 요청 본문도 같은 형식의 버퍼를 나르기 때문에, TLS를 푼 뒤에도 이렇게 가려진 부분을 만날 수 있다는 정도만 기억해 두세요.

### 8.2 관측 위치에 따라 보이는 것 { #where-you-look }

사내 랜에서 잡으면 Outlook과 Exchange 사이의 HTTPS, Exchange 서버와 도메인 컨트롤러 사이의 많은 LDAP·Kerberos(Exchange는 AD를 아주 많이 조회해요), Exchange 서버끼리의 연결이 보입니다. 인터넷 경계나 DMZ에서 잡으면 바깥 메일 서버와의 SMTP(25번), 바깥에서 들어오는 OWA·ActiveSync·Outlook의 HTTPS가 보여요. Microsoft 365를 쓰는 회사라면 클라이언트의 메일 트래픽이 아예 회사 서버를 거치지 않고 바로 Microsoft로 나갑니다.

메일 프로토콜 자체도 짚어 둘게요. 서버끼리는 SMTP 25번, 클라이언트가 메일을 보낼 때는 587번(STARTTLS로 암호화를 시작)이나 465번(처음부터 TLS), 받을 때는 IMAP 143/993이나 POP3 110/995를 씁니다. STARTTLS는 상대가 지원하지 않으면 **암호화 없이 계속하는** 설정이 흔해서, 경계에서 평문 메일과 평문 인증(`AUTH LOGIN`, `AUTH PLAIN`은 Base64일 뿐)을 만날 수 있어요. 또 메일 클라이언트의 "보안 암호 인증(SPA)"은 SMTP·IMAP·POP 안에서 **NTLM**을 쓰는 방식이라, 암호화되지 않은 연결이라면 4.2절의 NTLM 메시지(사용자, 도메인, 컴퓨터 이름)가 메일 프로토콜 안에서 보입니다.

**VPN으로 들어온 사용자는 어디서 보이나.** 재택이나 출장 중인 직원은 VPN으로 들어와 도메인 컨트롤러, 파일 서버, Exchange를 써요. 이 트래픽은 인터넷 경계에서는 **VPN 장비와의 암호화된 터널 하나**로만 보이고(3.2강 6.1절), 터널이 풀리는 **VPN 장비 안쪽**에서야 Kerberos, LDAP, SMB, HTTPS가 하나하나 보입니다. 그런데 이때 출발지는 사용자의 집 주소가 아니라 VPN 장비가 나눠 준 **사내 주소 풀**의 주소예요. 그래서 4.1절의 Kerberos 기록이나 7절의 이벤트에 VPN 주소 풀의 주소가 보이면, VPN 장비의 접속 기록(누가, 언제, 어느 바깥 주소에서 들어와 어떤 내부 주소를 받았는지)으로 **사람과 바깥 주소**를 이어 붙여야 해요. 수집 지점을 설계할 때 VPN 장비 안쪽을 빠뜨리면, 원격 사용자의 도메인 활동은 어디에도 남지 않습니다.

**[주의] 비컨처럼 보이는 Outlook.** Outlook과 휴대폰 메일 앱은 새 메일 알림을 받으려고 서버에 오래 열어 두는 요청을 되풀이해요. 플로우로 보면 **같은 서버로 일정한 간격의 연결**이 하루 종일 이어집니다. 비컨 탐지([비코닝과 C2 탐지](../../../network/beaconing-c2.md))를 돌리면 Exchange나 Microsoft 365가 상위에 올라오는 게 보통이니, 알려진 메일 서버로의 규칙적인 연결은 따로 분류해 두세요.

### 8.3 서버 로그로 창구를 가른다 { #exchange-logs }

네트워크에서는 모두 443이지만, Exchange 서버 안에는 창구별 기록이 남아요. 첫째, **IIS 로그**(W3C 형식)에 요청마다 URL 경로, 사용자 이름, 클라이언트 주소, User-Agent, 상태 코드가 남습니다. 둘째, Exchange 설치 폴더의 `Logging\HttpProxy\` 아래에 **프로토콜별 폴더**(Mapi, OWA, EWS, EAS, RpcHttp, Autodiscover 등)로 프런트엔드가 요청을 어디로 넘겼는지가 남아요. 셋째, 메일이 오간 기록은 **메시지 추적 로그**(message tracking log)에 있습니다.

**(예시 출력)** (IIS 로그, 필드: `date time s-ip cs-method cs-uri-stem s-port cs-username c-ip cs(User-Agent) sc-status time-taken`)

```text
2026-11-11 12:31:07 10.10.1.30 POST /mapi/emsmdb/ 443 CORP\jkim 10.10.6.15 Microsoft+Office/16.0+(Windows+NT+10.0;+Microsoft+Outlook+16.0) 200 31
2026-11-11 12:31:44 10.10.1.30 POST /Microsoft-Server-ActiveSync/default.eas 443 jkim@corp.example 198.51.100.24 Outlook-iOS-Android/1.0 200 1205
2026-11-11 12:47:52 10.10.1.30 POST /EWS/Exchange.asmx 443 CORP\yhan 10.10.6.23 python-requests/2.32 200 2214
```

첫 줄은 사내 PC의 Outlook(MAPI over HTTP), 둘째 줄은 바깥에서 들어온 휴대폰 앱(ActiveSync)이에요. 셋째 줄은 사용자 PC에서 **스크립트의 User-Agent**로 EWS를 부른 기록입니다. EWS는 메일함을 프로그램으로 읽어 내기 좋은 통로라, 사람이 쓰는 클라이언트가 아닌 User-Agent, 평소 쓰지 않는 계정, 짧은 시간의 많은 요청이 겹치면 메일함 내용을 빼 가는 모양일 수 있어요. 물론 User-Agent는 마음대로 바꿀 수 있으니, 시각과 출발지, 같은 시각의 다른 기록과 함께 봅니다.

## 9. 실제 조사에서의 해석 { #in-practice }

6절의 재현 결과를 사건 보고의 형태로 정리하면 이렇습니다.

**① 관찰한 사실.** 2026-12-10 04:33:48(KST) 무렵, `10.10.6.23`이 계정 `yhan`으로 TGT를 받은 뒤 1초가 안 되는 사이에 도메인 컨트롤러와 LDAP 연결 세 개(응답 26,708, 4,046, 1,403바이트)를 맺었어요. 이어서 `MSSQLSvc/db01.corp.example:1433`의 서비스 티켓을 받았고, 그 티켓은 RC4로 암호화돼 있었습니다. 곧이어 `\\10.10.1.10\IPC$`에 NTLM으로 접속해 SAMR로 도메인 사용자 목록을 나열했어요(응답 13,960바이트).

**② 가설.** `yhan`의 자격 증명을 가진 누군가(또는 `pc23`에서 돌던 프로그램)가 도메인의 계정, 컴퓨터, 서비스 계정을 조사하고, 서비스 계정 하나의 티켓을 받아 오프라인 대입을 준비했을 수 있어요. 사람의 손으로는 어려운 속도와 순서라 자동화 도구일 가능성이 큽니다.

**③ 추가 증거가 필요한 결론.** "서비스 계정이 뚫렸다"고 쓰려면 그 계정 `svc-report`가 **이후** 평소와 다른 컴퓨터에서 로그온했는지(4624, 4768), 그 계정의 권한으로 무엇이 일어났는지를 봐야 해요. "yhan의 계정이 도용됐다"고 쓰려면 그 시각에 `pc23`을 누가 쓰고 있었는지(로그온 기록), 연결을 만든 프로세스가 무엇인지(단말의 기록)를 확인합니다. 그리고 도메인 컨트롤러의 4769 기록에서 같은 계정이 **다른 SPN들**의 RC4 티켓도 받았는지 찾아 범위를 넓혀요. 당장의 대응으로는 `svc-report`의 비밀번호를 길고 무작위한 것으로 바꾸고 AES만 쓰도록 설정하는 것을 권고할 수 있습니다.

도메인 트래픽을 볼 때의 확인 순서를 정리하면 이래요.

1. 평소의 반복(그룹 정책의 `GPT.INI`, 시간 동기화, 로그온 직후의 정해진 순서)을 먼저 걸러 냅니다.
2. Kerberos의 오류 24·6·18을 계정별·출발지별로 세어 대입과 추측을 찾습니다.
3. TGS 요청의 **서비스 이름** 목록을 출발지별로 만들고, 평소 쓰지 않던 서비스와 RC4 티켓을 표시해요.
4. NTLM이 쓰인 연결을 따로 모아, 왜 Kerberos가 아니었는지(IP 주소 접속, 로컬 계정 등) 확인합니다.
5. LDAP는 내용 대신 응답의 크기와 횟수를, RPC는 작업 이름(보인다면)을 봐요. 도메인 컨트롤러가 아닌 곳에서 온 복제 요청은 바로 올립니다.
6. 네트워크에서 본 시각과 계정으로 도메인 컨트롤러와 대상 서버의 이벤트(4768, 4769, 4771, 4776, 4624, 5140)를 찾아 맞대어 봐요.
7. **사내 웹도 잊지 마세요.** SharePoint 같은 문서 공유 사이트, 사내 위키, 업무 시스템은 도메인 계정으로 로그인하는 경우가 많아요. 이런 사이트가 HTTP(암호화 없음)로 열려 있거나 Basic 인증(Base64일 뿐)을 쓰면 계정과 비밀번호가 네트워크에 그대로 지나가고, NTLM 인증을 쓰면 4.2절의 NTLM 메시지가 HTTP 머리말(`Authorization: NTLM …`) 안에 실려 오프라인 대입의 재료가 돼요. 또 공격자는 사내 문서 검색으로 "password", "비밀번호", "접속 정보" 같은 단어를 찾아 문서에 적힌 자격 증명을 모읍니다. 그래서 의심 출발지가 사내 웹 서버로 보낸 요청(1부의 프록시 로그, 2부의 HTTP 분석과 웹 서버 로그)에서 **검색어와 내려받은 문서**를 확인하세요.

## 10. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] Kerberos의 RC4 정리** (확인: 2026-12-09). 2022년 11월 8일 이후의 Windows 업데이트(CVE-2022-37966 대응)로, 암호 방식이 따로 정해지지 않은 계정의 기본값이 RC4에서 AES 쪽으로 바뀌었어요. Windows Server 2025의 도메인 컨트롤러는 RC4로 된 TGT를 발급하지 않습니다. Microsoft 문서는 더 나아가 도메인 컨트롤러가 "기본으로 지원한다고 가정하는 암호 방식"에서 RC4를 빼는 변경을 2026년 2분기 말까지 하겠다는 계획과, 이를 대비하는 안내(KB5073381, CVE-2026-20833)를 적고 있어요. 그래서 오래된 서비스 계정이 남은 도메인에서는 6.2절 같은 RC4 티켓이 아직 나올 수 있고, 정리된 도메인에서는 **RC4 티켓 자체가 이상 징후**가 됩니다. [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos).
- **[변경됨] NTLMv1의 제거와 NTLM 단계적 중단** (확인: 2026-12-09). NTLMv1은 Windows 11 24H2와 Windows Server 2025에서 제거됐어요. NTLMv1에서 파생된 자격 증명을 쓰는 싱글 사인온 차단은 2025년 8월부터 감사 모드로 들어왔고, 2026년 10월 13일 보안 업데이트부터는 레지스트리 값이 없으면 **차단(Enforce)**&#8203;이 기본이 됐습니다(Credential Guard가 꺼진 경우, 이벤트 4024·4025는 `Microsoft-Windows-NTLM/Operational`). NTLM 전체에 대해서는 2026년 1월 29일 글에서 ① 지금 쓸 수 있는 강화된 NTLM 감사, ② 2026년 하반기의 대체 기능(IAKerb, Local KDC), ③ 다음 주요 Windows Server 릴리스에서 네트워크 NTLM을 기본으로 끄는 3단계를 밝혔어요. NTLM이 줄수록 4.2절의 NTLM 기록은 **더 눈에 띄는 단서**가 됩니다. [KB5066470](https://support.microsoft.com/help/5066470), [Advancing Windows security: disabling NTLM by default](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526).
- **[변경됨] Outlook Anywhere(RPC over HTTP)의 퇴장** (확인: 2026-12-09). Exchange Online은 2017년 10월 31일부터 RPC over HTTP를 지원하지 않고 MAPI over HTTP를 씁니다. 설치형은 Exchange 2016·2019의 지원이 2025년 10월에 끝났고, 2025년 7월 1일에 나온 Exchange Server Subscription Edition(SE)으로 옮겨 가는 중이에요. Microsoft는 SE의 첫 누적 업데이트(CU1)부터 Outlook Anywhere를 걷어 내겠다고 예고했는데, 2026-12-09 기준 빌드 목록에는 아직 CU1이 없고 RTM의 보안 업데이트(최신 2026년 12월 8일)만 있어요. 그래서 설치형 서버의 IIS 로그에서 `/rpc/rpcproxy.dll`을 아직 만날 수 있습니다. [RPC over HTTP end of support in Microsoft 365](https://learn.microsoft.com/en-us/troubleshoot/exchange/administration/rpc-over-http-end-of-support), [Exchange Server build numbers and release dates](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates), [Exchange Server 2019 수명 주기](https://learn.microsoft.com/en-us/lifecycle/products/exchange-server-2019), [Exchange Server Roadmap Update](https://techcommunity.microsoft.com/blog/exchange/exchange-server-roadmap-update/4132742).
- **[변경됨] 새 Outlook은 설치형 Exchange에 붙지 않는다** (확인: 2026-12-09). Windows용 새 Outlook은 설치형(on-premises) Exchange 계정을 지원하지 않아요. Exchange Online(Microsoft 365) 계정만 됩니다. 사내 Exchange를 쓰는 회사에서 새 Outlook이 보인다면, 그 PC의 메일 트래픽은 사내 서버가 아닌 Microsoft 365로 가고 있을 거예요. [Accounts in the new Outlook for Windows](https://learn.microsoft.com/deployoffice/outlook/get-started/supported-account-types).
- **[보충] Zeek의 LDAP 분석기** (확인: 2026-12-10, 직접 실행). Zeek 9.0.1에는 LDAP 분석기가 있어 `ldap.log`와 `ldap_search.log`를 만들지만, 6.1절처럼 SASL로 암호화된 뒤의 LDAP는 해석하지 못하고 `analyzer.log`에 실패를 남겼어요. 평문 LDAP와 CLDAP(도메인 컨트롤러 찾기)만 내용이 남는다고 생각하면 됩니다.

## 11. 정리 { #summary }

- 도메인 PC는 DNS SRV로 도메인 컨트롤러를 찾고, CLDAP로 확인하고, Kerberos로 인증한 뒤 SMB(그룹 정책)와 LDAP(디렉터리)를 씁니다. 이 반복이 평소의 모양이에요.
- Kerberos에서 평문으로 남는 것은 계정 이름, 서비스 이름, 오류 코드, 암호 방식이에요. 오류 25는 보통 정상, 24는 비밀번호 틀림, 6은 없는 계정입니다.
- 서비스 티켓의 암호 방식 23(RC4)은 Kerberoasting을 의심할 단서예요. 다만 티켓을 받는 것 자체는 정상 동작이라, 이후 그 서비스 계정의 행동으로 확인합니다.
- NTLM은 IP 주소 접속, 로컬 계정 등에서 쓰이고, 사용자·도메인·컴퓨터 이름이 평문으로 남아요. 응답 값은 오프라인 대입에 쓰일 수 있으니 pcap을 조심해서 다룹니다.
- 도메인 LDAP는 보통 암호화돼서 내용 대신 **응답의 크기와 횟수**로 판단해요. CLDAP는 평문입니다.
- 네트워크에서 본 것은 도메인 컨트롤러의 4768·4769·4771·4776과 대상 서버의 4624·5140으로 맞대어 확인합니다. 감사 정책이 켜져 있어야 남아요.
- Exchange의 여러 접근 방법은 네트워크에서는 모두 HTTPS 443이에요. 어느 창구였는지는 IIS 로그와 HttpProxy 로그의 URL 경로로 가릅니다.

## 복습 문제 { #review }

**문제 1. (오류 코드)** 도메인 컨트롤러로 가는 Kerberos 기록에서 한 PC가 5분 동안 서로 다른 계정 120개에 대해 각각 AS 요청을 한 번씩 보냈고, 응답은 오류 24가 117개, AS-REP가 3개예요. 무슨 일일 가능성이 크고, 다음에 무엇을 확인할까요?

??? success "정답과 해설"
    여러 계정에 같은(흔한) 비밀번호 하나를 시험하는 **password spraying**의 모양이에요. 계정마다 한 번씩만 시도해서 계정 잠금을 피하는 방식입니다. 성공한 **3개 계정**이 가장 중요해요. 그 계정들이 이후 어디에 로그온했는지(4624, 4768·4769의 출발지), 무엇을 했는지 바로 확인하고 비밀번호를 바꾸게 합니다. 출발지 PC에서 무엇이 이 요청을 만들었는지도 확인해요. 참고로 Windows 도메인 컨트롤러라면 이 117번은 4771(실패 코드 0x18)로 남습니다.

**문제 2. (25는 정상일까)** 동료가 Kerberos 오류 목록을 보여 주며 "모든 로그온마다 PREAUTH_REQUIRED 오류가 나요. 도메인 컨트롤러가 고장 난 것 아닌가요?"라고 물어요. 어떻게 설명할까요? 그리고 Zeek의 `kerberos.log`에는 왜 그 오류가 없을까요?

??? success "정답과 해설"
    정상 순서예요. 많은 클라이언트가 처음 AS 요청을 사전 인증 없이 보내고, 도메인 컨트롤러가 "사전 인증을 붙여 다시 오라"(오류 25)고 답하면, 그때 비밀번호로 만든 사전 인증을 붙여 다시 보냅니다. 5.2절에서도 로그온마다 25가 먼저 나왔어요. Zeek는 이 오류가 너무 흔해서 기본 설정(`KRB::ignored_errors`)에서 로그에 남기지 않아요. 다만 사전 인증이 꺼진 계정을 찾는 공격(AS-REP roasting)을 보려면 이 오류를 남기도록 설정을 바꾸는 게 좋다고 스크립트 주석이 권합니다.

**문제 3. (RC4 티켓)** 4769 이벤트를 모아 보니 한 사용자 계정이 밤 11시에 2분 동안 서로 다른 서비스 이름 14개의 티켓을 받았고, 그중 11개의 티켓 암호 방식이 0x17이에요. 어떤 판단을 할 수 있고, 어떤 판단은 아직 못 하나요?

??? success "정답과 해설"
    짧은 시간에 여러 SPN의 RC4 티켓을 모은 건 **Kerberoasting 시도**의 전형적인 모양이에요. 그 계정이 평소 그 서비스들을 쓰지 않고, 직전에 SPN이 있는 계정을 찾는 LDAP 조회(크기로만 보일 것)가 있었다면 더 강해집니다. 하지만 **비밀번호가 실제로 풀렸는지**는 알 수 없어요. 대입은 공격자의 컴퓨터에서 오프라인으로 일어나 흔적이 남지 않거든요. 그래서 그 11개(가능하면 14개 전부) 서비스 계정의 이후 로그온을 감시하고, 비밀번호를 길고 무작위한 것으로 바꾸며 AES만 쓰도록 설정하는 조치를 함께 권합니다.

**문제 4. (NTLM의 출현)** 평소에는 Kerberos만 보이던 사용자 PC가 어느 날 밤 서버 열 대의 445번에 **IP 주소**로 접속해 NTLM으로 인증했어요. `ntlm.log`의 hostname 칸에는 그 PC의 이름이 아닌 `WIN-7Q3K…` 같은 처음 보는 이름이 적혀 있습니다. 무엇을 생각해 볼 수 있을까요?

??? success "정답과 해설"
    IP 주소로 접속하면 Kerberos 티켓을 고를 서비스 이름을 만들 수 없어서 NTLM으로 내려가요(4.2절). 그래서 사람이 탐색기에서 이름으로 여는 것보다 **도구가 주소 목록을 돌며 접속하는** 모양에 가깝습니다. 그리고 NTLM 메시지의 컴퓨터 이름은 **클라이언트가 스스로 적어 보내는 값**이라, 처음 보는 이름이라면 그 PC 안에서 다른 도구가 자기 기본값으로 이름을 채웠거나, 같은 주소를 쓰는 다른 기기(가상 머신 등)일 수 있어요. 출발지 주소의 MAC 주소와 DHCP 기록, 그 PC의 프로세스 기록, 대상 서버들의 4624(로그온 유형 3, 인증 패키지 NTLM)를 확인합니다.

**문제 5. (LDAP의 크기)** 3.4강의 플로우에서 `10.10.6.23`이 21시 5분에 도메인 컨트롤러의 389번으로 여섯 번 연결해 80~400KB를 받았어요. 패킷은 없습니다. 이 사실만으로 말할 수 있는 것과 없는 것을 나눠 보세요.

??? success "정답과 해설"
    말할 수 있는 것: 근무 시간이 아닌 때에, 사용자 PC가 도메인 컨트롤러에서 평소(자기 계정 확인 수준이면 수백 바이트에서 수 KB)보다 **훨씬 큰** 응답을 짧은 시간에 여러 번 받았다는 것. 디렉터리를 넓게 조회했을 가능성이 크다는 것까지요. 말할 수 없는 것: 무엇을 조회했는지(사용자? 그룹? SPN?), 어떤 계정으로 했는지, 어떤 프로그램이 했는지. 6.1절처럼 패킷이 있어도 내용은 암호화돼 있었을 거예요. 계정은 같은 시각의 Kerberos 기록(TGS-REP의 `ldap/…` 요청)이나 도메인 컨트롤러의 4769로, 프로그램은 단말의 기록으로 채웁니다.

**문제 6. (Exchange의 창구)** 경계에서 잡은 패킷에 외부 주소 `203.0.113.77`이 회사 메일 서버의 443번으로 밤새 수백 번 접속한 기록이 있어요. 동료는 "OWA 무차별 대입이다"라고 합니다. 패킷만으로 그렇게 말할 수 있을까요? 무엇을 확인해야 하나요?

??? success "정답과 해설"
    말할 수 없어요. HTTPS라 패킷에서는 주소, 서버 이름, 시각, 양만 보여서 OWA인지, ActiveSync인지, EWS인지, 자동 검색인지 가를 수 없습니다. 휴대폰 메일 앱의 정상적인 반복 접속도 이런 모양이에요. 메일 서버의 **IIS 로그**와 **HttpProxy 로그**에서 그 주소의 요청을 찾아 URL 경로(`/owa/auth.owa`, `/Microsoft-Server-ActiveSync`, `/EWS/Exchange.asmx` 등), 사용자 이름, 상태 코드(실패가 반복되는지), User-Agent를 봐야 해요. 실패한 로그인이 많은 계정에 걸쳐 있다면 그때 대입 공격이라고 말할 수 있습니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Samba 4.19.5(Ubuntu 24.04 패키지, AD 도메인 컨트롤러와 `smbclient`·`rpcclient`·`net`), MIT Kerberos 1.20.1, OpenLDAP `ldapsearch` 2.6.10, dumpcap·tshark 4.2.2, Zeek 9.0.1(공식 Docker 이미지). 실행 결과는 2026-12-10 새벽(KST)에 얻었습니다.
- RFC 4120, [The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120)(메시지 종류, 오류 코드). 확인: 2026-12-09.
- Microsoft, [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)(4768, 4769의 암호 방식 칸, RC4 계획). 확인: 2026-12-09.
- Microsoft, [KB5066470: NTLMv1 변경](https://support.microsoft.com/help/5066470), [Advancing Windows security: disabling NTLM by default](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526). 확인: 2026-12-09.
- Microsoft, [MS-OXCRPC 3.1.4.1.1.3 Obfuscation Algorithm](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcrpc/1395a1f7-9ffe-41a0-8649-e99dc310b27b)(0xA5 XOR), [MS-OXCMAPIHTTP Execute 요청 본문](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmapihttp/445b11cb-71e5-4933-989c-2bb47f9dae19). 확인: 2026-12-09.
- Microsoft, [RPC over HTTP end of support in Microsoft 365](https://learn.microsoft.com/en-us/troubleshoot/exchange/administration/rpc-over-http-end-of-support), [Exchange Server build numbers and release dates](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates), [Exchange Server 2019 lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/exchange-server-2019), [Exchange Server Roadmap Update](https://techcommunity.microsoft.com/blog/exchange/exchange-server-roadmap-update/4132742). 확인: 2026-12-09.
- Microsoft, [Exchange Server Client Connectivity Diagnostic](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/exchange/exchangeserver/exchange-server-client-connectivity-diagnostic)(`Logging\HttpProxy\` 아래 프로토콜별 폴더), [Accounts in the new Outlook for Windows](https://learn.microsoft.com/deployoffice/outlook/get-started/supported-account-types). 확인: 2026-12-09.
- 이 사이트의 [Zeek](../../../network/zeek/index.md), [Wireshark와 tshark](../../../network/wireshark-tshark.md), [비코닝과 C2 탐지](../../../network/beaconing-c2.md). 이 시리즈의 [2.8강 Zeek](../part-2/zeek.md), [2.11강 Windows 이벤트 로그](../part-2/windows-event-logs.md), [3.4강](lab-visual-flow-analysis.md), [3.5강](lab-lateral-movement.md).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 연습 도메인, 스크립트, 캡처는 직접 만들고 실행했으며, 사례와 주소, 계정은 가상입니다.
