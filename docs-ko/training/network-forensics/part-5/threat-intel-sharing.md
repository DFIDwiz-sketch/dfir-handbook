---
title: "5.11강 — 위협 정보 공유: ISAC·ISAO, TLP 2.0, STIX·TAXII·MISP"
tags:
  - training
  - network-forensics
  - threat-intelligence
  - incident-response
---

# 5.11강 — 위협 정보 공유: ISAC·ISAO, TLP 2.0, STIX·TAXII·MISP { #threat-intel-sharing }

!!! abstract "이번 회차의 범위"
    - 왜 공유하고, 공유하면 무엇이 위험한가: 5.10강의 "우리 정보 지키기"와 균형 잡기
    - 공유하는 곳: 조직 안, 업종별 **ISAC**, 틀로서의 **ISAO**, 나라별 공유 체계, 비공식 커뮤니티
    - 공유 범위 표시 **TLP 2.0**(CLEAR, GREEN, AMBER, AMBER+STRICT, RED)과 행동 범위 표시 PAP
    - 실습(직접 실행): 보고서 초안에서 **내부 정보 걸러 내기** → **STIX 2.1** 번들 만들기와 검증 → **TAXII 2.1** 서버로 보내기 → 받는 쪽에서 **지표를 필터·서명으로 바꿔** 자기 pcap 검사하기 → 찾은 것을 **되돌려 주기** → 같은 내용을 **MISP** 이벤트로
    - 공유 품질: 맥락, 유효 기간, 오탐 경고, 피드백

!!! note "실습 환경과 표기"
    공유할 내용은 [5.9강](lab-protocol-reversing.md) 경로 B의 원격 제어 도구(`Hz8qe`)에서 얻은 지표예요. 협력사 pcap(`partner511.pcap`)은 이 페이지의 `mk511.py`가 만든 **훈련용 데이터**&#8203;이고, TAXII 서버는 OASIS가 공개한 최소 구현 medallion 3.0.0을 한 컴퓨터 안(127.0.0.1)에 띄운 실습용 서버예요. 도구는 파이썬 3.13, stix2 3.0.2, stix2-validator 3.3.2, stix2-patterns 2.1.2, taxii2-client 2.3.0, PyMISP 3.0.0, tshark 4.2.2, Suricata 7.0.3이에요. **(직접 실행 결과)**&#8203;는 2026-12-14(KST)에 얻었고, 시각은 한국 시간이에요(STIX 안의 시각은 표준대로 UTC). 회사·사람·주소는 모두 가상이고, 사례는 **(가상 사례)**&#8203;예요.

## 1. 상황: 이번엔 우리가 돌려줄 차례 { #situation }

**(가상 사례)** 5.9강에서 우리는 업계 공유 채널에 올라온 해시 하나로 시작해 두 표본을 분석했어요. 그 서명을 센서에 넣었더니 **2026-12-09 10:12**, 재무팀 PC 한 대에서 `Hz8qe` 통신이 잡혔어요. 10:31에 격리했고, 사건 번호는 IR-2026-1209예요.

보안팀 박지현 님이 공유 채널에 올릴 초안을 썼어요. 그런데 몇 가지가 걸려요.

- 이 초안을 **그대로** 올려도 될까? 우리 내부 정보가 너무 많지 않나?
- 도메인·IP는 누구에게나 줘도 되지만, **프로토콜 구조로 만든 서명**&#8203;까지 다 공개해도 될까?
- "우리 회사가 당했다"는 사실은 어디까지 알려도 될까?
- 받는 쪽이 사람 손을 거치지 않고 **바로 장비에 넣을 수 있는 형식**&#8203;은?

이번 강의는 이 질문에 답해요. 먼저 공유의 배경과 규칙을 보고(2~5절), 실습에서 초안을 실제로 걸러 공유 형식으로 만들고, 협력사 입장에서 받아 써 본 뒤 결과를 되돌려 받아요(6~11절).

## 2. 왜 공유하나, 무엇이 위험한가 { #why-share }

공격자는 **같은 도구와 기반 시설로 여러 조직**&#8203;을 노려요. 한 곳이 먼저 알아챈 것이 다른 곳에는 **조기 경보**&#8203;가 돼요. 5.9강이 바로 그런 경우였어요. 남이 올린 해시가 우리 탐지로 이어졌어요.

하지만 5.10강에서 봤듯이 우리가 만든 정보는 **공격자에게도 아주 값져요.** 공유가 넓을수록 공격자 손에 들어갈 가능성도 커지고, 그러면 공격자는 바로 도구와 기반 시설을 바꿔요. 그래서 공유는 늘 **"얼마나 넓게"**&#8203;를 함께 정해야 해요.

[고통의 피라미드](investigator-opsec.md#protect-intel)를 다시 보면 기준이 생겨요.

| 지표 | 공격자가 바꾸기 | 공유 범위의 경향 |
| --- | --- | --- |
| 해시, IP, 도메인 | 쉬움 | 넓게 빨리. 이미 바뀌었을 수 있으니 **날짜와 유효 기간**&#8203;을 꼭 붙여요 |
| 네트워크 흔적, 프로토콜 구조 | 귀찮음~어려움 | 탐지에 아주 값지지만 새면 공격자가 도구를 고쳐요. **범위를 좁혀요** |
| 피해 사실, 내부 구조 | (공격자 정보가 아니라 **우리** 정보) | 꼭 필요한 곳에만, 이름을 빼고 |

공유에는 다른 위험도 있어요. 피해 사실이 알려지면 평판·법적 문제가 생길 수 있고, 내부 주소나 계정 이름이 섞여 나가면 공격자에게 정찰 자료를 준 셈이에요. 반대로 **아무것도 공유하지 않으면** 같은 공격자가 이웃 회사를 거쳐 다시 우리에게 와요. 그래서 "공유하느냐 마느냐"가 아니라 **무엇을, 누구에게, 어떤 규칙으로**&#8203;가 문제예요.

## 3. 공유하는 곳 { #where }

### 3.1 조직 안 { #internal }

가장 먼저, 가장 많이 공유하는 곳은 **우리 조직 안**&#8203;이에요. 보안 관제, 시스템 관리, 네트워크 팀, 법무, 경영진이 같은 사건을 보고 있어도 각자 아는 게 달라요. 다만 5.10강에서 본 것처럼 **사내 통신이 감시당할 수 있다**&#8203;는 전제로, 사건 정보는 꼭 알아야 하는 사람에게만 줘요.

### 3.2 ISAC: 업종별 정보 공유·분석 센터 { #isac }

**ISAC**(Information Sharing and Analysis Center)은 같은 **업종**&#8203;의 조직들이 위협 정보를 나누는 모임이에요.

- 출발은 미국이에요. 1998년 대통령 결정 지침 63호(PDD-63)가 **핵심 기반 시설** 분야별로 위협과 취약점 정보를 나눌 조직을 만들 바탕을 놓았고, 곧 ISAC 개념이 생겼어요.
- 지금은 금융, 전력, 의료, 항공, 자동차, 해운, 소매 등 업종마다 ISAC이 있어요. 미국 ISAC들의 협의체인 National Council of ISACs의 회원 목록에는 확인 시점(2026-12-14)에 26곳이 있어요(ISAC 이름이 아닌 단체 두 곳 포함).
- 협의체 사이트가 ISAC을 알아보거나 참여하려는 사람의 좋은 출발점이에요.
- 어떤 곳은 24시간 경보를 운영하고, 취약점과 공격 집단의 변화를 빠르게 알려요. 정부 기관보다 **민첩**&#8203;하려고 해요. 빠르게 움직이는 공격 집단을 상대할 때 이 점이 중요해요.
- 업종별이라서 CVE 같은 전체 대상 프로그램보다 초점이 좁아요. 같은 업종이라 **같은 공격자, 같은 시스템**&#8203;을 만날 가능성이 커요.
- 가장 값진 건 아마 **관계**&#8203;예요. 같은 업종의 다른 회사 담당자와 "얼굴을 아는 사이"가 되면, 사건이 터졌을 때 전화 한 통으로 확인할 수 있어요.

### 3.3 ISAO: 공유 조직을 만드는 틀 { #isao }

**ISAO**(Information Sharing and Analysis Organization)는 이름이 거의 같아 헷갈리지만 성격이 달라요.

- 2015년 미국 행정 명령 13691호로 생겼어요. 정해진 조직들의 목록이라기보다 **정보 공유 모임을 만들고 운영하는 틀**&#8203;이에요.
- 핵심 기반 시설 분야에 묶이지 않아요. 지역, 공급망, 특정 기술을 쓰는 회사들처럼 **어떤 공통점으로든** 모일 수 있어요.
- 비정부 조직인 ISAO 표준 조직(ISAO SO)이 자율 지침을 만들고, 그 지침을 따르면 누구든 ISAO를 꾸릴 수 있어요. 미국 CISA는 ISAC을 **업종에 기반한 ISAO의 한 종류**&#8203;로 설명해요.

### 3.4 다른 나라의 공유 체계 { #other-countries }

ISAC과 ISAO는 미국에서 나온 개념이지만, 비슷한 체계가 여러 나라에 있어요. 우리 조직이 실제로 참여할 수 있는 곳을 알아 두세요.

- **[보충] 한국**: 한국인터넷진흥원(KISA)의 **C-TAS**(사이버 위협 정보 분석·공유 시스템)가 2014년부터 기업에 위협 정보를 제공해요. 2021년 개편으로 모든 기업에 열렸고, 2026년 8월에는 기업이 등록한 IP·도메인·소프트웨어에 맞춰 위협을 알려 주는 맞춤형 알림을 시범 운영한다고 발표했어요. 금융 분야는 금융보안원이 금융회사들과 침해 위협 정보를 나눠요.
- **[보충] 호주**: 호주 신호국(ASD)의 **CTIS**(Cyber Threat Intelligence Sharing)는 정부와 업계가 위협 정보를 **기계 속도로** 주고받는 양방향 플랫폼이에요. ASD의 사이버 보안 파트너십 프로그램 참여 기관이 쓸 수 있고, Microsoft Sentinel과 Splunk Enterprise Security용 연동이 나와 있어요.
- **[보충] 국가 CERT와 FIRST**: 각 나라의 침해 대응 팀(CERT/CSIRT)과, 이들의 국제 모임인 FIRST도 중요한 통로예요. 아래 TLP 표준을 관리하는 곳이 FIRST예요.

### 3.5 비공식 커뮤니티 { #community }

좋은 관계가 꼭 큰 조직이나 정해진 분류 체계에서만 생기는 건 아니에요. 디지털 포렌식 분야는 생각보다 **좁아서**, 활동하다 보면 금방 서로 알게 돼요.

- **Digital Forensics Discord Server**: Andrew Rathbun이 운영하는 채팅 서버로, 많은 실무자와 업체 담당자가 드나들어요. 2020년 Forensic 4:cast 시상에서 "DFIR Resource of the Year"를 받았어요.
- 자격증 기관이나 교육 과정의 동문 메일링 리스트, 지역 보안 모임, 콘퍼런스도 좋은 통로예요.

비공식 채널일수록 **무엇을 어디까지 말해도 되는지**&#8203;를 스스로 지켜야 해요. 다음 절의 TLP가 그 공통 언어예요.

## 4. TLP 2.0: 얼마나 더 퍼뜨려도 되나 { #tlp }

**TLP**(Traffic Light Protocol)는 정보를 **받은 사람이 그 정보를 누구에게까지 다시 전해도 되는지**&#8203;를 나타내는 표시예요. 보안 분야에서 시작했지만 보안이나 사고 대응에만 쓰는 건 아니고, 여러 나라와 업종에서 쓰도록 일부러 일반적으로 정의했어요. FIRST가 관리하는 현재 판은 **TLP 2.0**&#8203;이에요.

| 표시 | 받은 사람이 다시 전할 수 있는 범위 |
| --- | --- |
| **TLP:RED** | 받은 **본인만**. 더 이상 아무에게도 전하지 않아요. 회의에서 나온 정보라면 그 자리에 있던 사람까지 |
| **TLP:AMBER+STRICT** | 받은 사람의 **조직 안**&#8203;에서, 알아야 하는 사람에게만 |
| **TLP:AMBER** | 받은 사람의 조직 안 **과 그 고객**&#8203;에게, 알아야 하는 사람에게만 |
| **TLP:GREEN** | 받은 사람이 속한 **커뮤니티** 안의 동료·협력 조직까지. 공개된 채널에는 안 돼요 |
| **TLP:CLEAR** | 제한 없음. 공개해도 돼요(저작권 규칙은 따름) |

용어도 정해져 있어요.

- **커뮤니티**: 목표와 관행, 비공식적 신뢰를 나누는 집단이에요. 한 나라나 한 업종의 보안 실무자 전체처럼 넓을 수 있어요. 커뮤니티가 정해지지 않았다면 **사이버 보안·방어 커뮤니티**&#8203;로 봐요.
- **조직**: 공식 회원 자격과 공통 정책으로 묶인 집단이에요. 정보 공유 조직의 회원 전체처럼 넓을 수도 있지만, 그보다 넓은 경우는 드물어요.
- **고객**: 조직에서 보안 서비스를 받는 사람이나 기관이에요. TLP:AMBER에는 기본으로 들어가요. 국가 책임을 진 팀이라면 이해관계자와 관할 대상도 포함돼요.

쓰는 법도 정해져 있어요.

- 표시에는 **공백이 없어야** 하고, 대문자로 써요(`TLP:AMBER+STRICT`). 번역해도 **표시는 그대로** 둬요.
- 메시지에서는 정보 바로 앞에 붙이고, 이메일이면 **제목**&#8203;에도 넣어요. 문서라면 **모든 쪽의 머리말과 꼬리말**&#8203;에 넣어요.
- 색도 정해져 있어요(검은 글자에 빨강 `#FF2B2B`, 호박색 `#FFC000`, 초록 `#33FF00`, 흰색 `#FFFFFF`). 시력이 낮은 사람도 읽을 수 있게 대비를 높인 값이에요.

!!! warning "[변경] TLP 1.0에서 달라진 점"
    2022년 8월부터 TLP 2.0이 기준이고 1.0은 폐기됐어요. 예전의 **TLP:WHITE**&#8203;는 **TLP:CLEAR**&#8203;로 바뀌었고, AMBER에서 고객까지 갈 수 없게 좁힌 **TLP:AMBER+STRICT**&#8203;가 새로 생겼어요. 오래된 보고서나 도구에서 WHITE를 보면 CLEAR로 읽으면 돼요.

몇 가지를 꼭 기억하세요.

- TLP는 **다시 전할 범위**&#8203;를 말할 뿐, 비밀 등급이나 사용 허락이 아니에요. 그래서 TLP:RED를 받았어도 보통 **자기 조직을 지키는 데 쓸 수는** 있어요. 다만 그 쓰임이 남에게 정보를 알리는 결과가 되면 안 되고, 애매하면 보낸 쪽에 물어요(복습 문제 2).
- 정부나 군 출신이라면 익숙한 배포 제한 방식이에요. 민간 기업에서 일하는 사람도 이 표시를 알아야 더 넓은 보안 커뮤니티와 정보를 주고받을 수 있어요.
- TLP는 **약속**&#8203;이지 기술적 통제가 아니에요. 지키게 만드는 건 플랫폼의 접근 권한, 그리고 무엇보다 **신뢰 관계**&#8203;예요. 실습 9절의 TAXII 서버가 그 차이를 보여 줘요.
- 정해진 TLP보다 더 넓게 전하고 싶으면 **처음 보낸 쪽의 허락**&#8203;을 받아요.

!!! tip "[보충] PAP: 그 정보로 무엇을 해도 되나"
    TLP가 "누구에게 전해도 되나"라면, **PAP**(Permissible Actions Protocol)는 "**그 정보로 어떤 행동을 해도 되나**"를 표시해요. MISP 분류 체계 기준으로 PAP:RED는 외부에서 알아챌 수 없는 수동적 행동만(우리 로그 검색 등), PAP:AMBER는 제3자 서비스로 확인하는 정도(whois 조회 등), PAP:GREEN은 차단이나 핑 같은 능동적 행동까지, PAP:CLEAR는 제한 없음이에요. 5.10강에서 본 "조사 행동이 공격자에게 보이는" 문제를 받는 쪽에 미리 알려 주는 셈이에요.

## 5. 실습 1: 공유하기 전에 걸러 내기 { #lab-scrub }

박지현 님의 초안이에요. 공유 채널이 영어를 써서 영어로 썼어요.

??? example "draft511.txt — 공유 초안(내부용, 이대로 보내면 안 됨)"
    ```text
    IR-2026-1209 / Hz8qe RAT - draft for the logistics sharing group (internal, do not send as is)
    Author: Jihyun Park <jhpark@corp.example>, SOC, ext. 4417

    Summary
    On 2026-12-09 10:12 KST our Suricata sensor (sensor-core-02) raised "LAB59 B: Hz8qe header followed by zlib"
    for WS-0658 (10.10.6.58, user yhan, Finance). The host resolved sync.helpdesk-portal.example via our resolver
    10.10.1.53 and connected to 198.51.100.214:18443. EDR isolated the host at 10:31. The dropper came from
    http://dl1.mirror-hub.example:8642/b.exe (192.0.2.140). A second download attempt went to
    dl2.mirror-hub.example (203.0.113.66) and dl3.mirror-hub.example (198.51.100.23).
    Sandbox runs (10.99.0.37, gateway 10.99.0.1) reproduced the same traffic on 2026-12-04.

    Network indicators
    - C2: sync.helpdesk-portal.example -> 198.51.100.214, TCP 18443, heartbeat every 300 s
    - Delivery: dl1/dl2/dl3.mirror-hub.example, TCP 8642/8643, Server: HFS 2.3m
    - Payload: offset 0 "Hz8qe" (48 7a 38 71 65), LE total length, LE raw length, zlib 78 9c at offset 13
    - Host info in first message: hostname, OS, CPU MHz, memory MB, user, time, version "Hz8qe-1.4"

    Detection
    Suricata sid 5900011-5900013 (see attached sample-b.rules). Proxy logs on proxy01.corp.example show no other hosts.

    Still open
    - Unknown initial access (phishing suspected; mail from hr-notice@corp-payroll.example under review)
    - Legal has not yet cleared sharing the victim's department
    ```

사람 눈으로만 보면 놓치기 쉬워서, 내부 정보로 보이는 것을 **표시만** 해 주는 작은 스크립트를 썼어요. 지우는 건 사람이 정해요.

??? example "scrub511.py — 내보내면 안 될 것 찾기"
    ```python
    """Flag things that should not leave the organisation before a report is shared.
    It only points; a person decides. Usage: scrub511.py FILE [internal-domain ...]"""
    import ipaddress, re, sys

    path, internal = sys.argv[1], [d.lower() for d in sys.argv[2:]] or ['corp.example']
    CHECKS = [
        ('ticket', re.compile(r'\bIR-\d{4}-\d{4}\b')),
        ('phone/ext', re.compile(r'\bext\. ?\d+\b')),
        ('user', re.compile(r'\buser (\w+)')),
        ('hostname', re.compile(r'\b(?:WS|LT|SRV)-\d{3,4}\b|\b[a-z]+-[a-z]+-\d{2}\b')),
        ('email', re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+')),
        ('ipv4', re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')),
        ('fqdn', re.compile(r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', re.I)),
    ]

    INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                     ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16')]

    def is_internal_name(name):
        n = name.lower()
        return any(n == d or n.endswith('.' + d) for d in internal)

    for ln, line in enumerate(open(path, encoding='utf-8'), 1):
        seen, hits = set(), []
        for kind, rx in CHECKS:
            for m in rx.finditer(line):
                val = m.group(1) if kind == 'user' else m.group(0)
                if val in seen:
                    continue
                if kind == 'ipv4':
                    if any(ipaddress.ip_address(val) in n for n in INTERNAL_NETS):
                        verdict = 'REMOVE  private address'
                    else:
                        continue          # public addresses are candidate indicators
                elif kind == 'email':
                    dom = val.split('@', 1)[1]
                    verdict = 'REMOVE  internal email' if is_internal_name(dom) else 'CHECK   external email (indicator?)'
                    seen.add(dom)
                elif kind == 'fqdn':
                    if not is_internal_name(val):
                        continue          # external names are candidate indicators
                    verdict = 'REMOVE  internal name'
                else:
                    verdict = 'REMOVE  ' + kind
                seen.add(val)
                hits.append((m.start() + 1, verdict, val))
        for col, verdict, val in sorted(hits):
            print(f'{ln:3}:{col:<3} {verdict:38} {val}')
    ```

**(직접 실행 결과)**

```text
$ python3 $S/scrub511.py draft511.txt corp.example
  1:1   REMOVE  ticket                         IR-2026-1209
  2:22  REMOVE  internal email                 jhpark@corp.example
  2:49  REMOVE  phone/ext                      ext. 4417
  5:46  REMOVE  hostname                       sensor-core-02
  6:5   REMOVE  hostname                       WS-0658
  6:14  REMOVE  private address                10.10.6.58
  6:26  REMOVE  user                           yhan
  7:1   REMOVE  private address                10.10.1.53
 10:15  REMOVE  private address                10.99.0.37
 10:35  REMOVE  private address                10.99.0.1
 19:75  REMOVE  internal name                  proxy01.corp.example
 22:57  CHECK   external email (indicator?)    hr-notice@corp-payroll.example
```

스크립트가 찾은 것들이에요.

- 사건 번호, 내선 번호, 작성자의 **회사 메일**: 공격자가 보면 사회공학이나 피싱 대상이 돼요.
- 센서 이름 `sensor-core-02`, 프록시 `proxy01.corp.example`: **우리의 탐지 구조**&#8203;를 알려 줘요.
- 감염 PC `WS-0658`, 주소 `10.10.6.58`, 사용자 `yhan`: **피해자**&#8203;를 특정해요.
- 리졸버 `10.10.1.53`, 샌드박스 `10.99.0.37`·`10.99.0.1`: 받는 쪽에는 쓸모가 없고, 우리 내부 구조만 드러내요.
- `hr-notice@corp-payroll.example`은 **외부** 주소라 "확인"으로 표시됐어요. 피싱 발신자라면 값진 지표지만 초안에도 "검토 중"이라고 돼 있어요. **확인되지 않은 지표는 확인된 것처럼 내보내지 않아요.** 넣는다면 확신도가 낮다고 분명히 적어요.

그리고 스크립트가 **놓친 것**&#8203;도 있어요. 이게 사람의 검토가 필요한 이유예요.

- 작성자 이름 `Jihyun Park`과 부서 `Finance`: 이름과 부서만으로도 피해자를 좁힐 수 있어요. 마지막 줄의 "법무팀이 피해 부서 공개를 아직 승인하지 않음"과도 정면으로 부딪쳐요.
- "EDR isolated the host at 10:31": 우리가 **19분 만에 격리**&#8203;한다는 대응 능력과, EDR을 쓴다는 사실을 알려 줘요. 공격자에게는 "다음엔 더 빨리 움직여야 한다"는 정보예요.
- "Proxy logs ... show no other hosts": 우리가 무엇을 어디까지 봤는지 알려 줘요.

반대로 **남겨야 할 것**&#8203;은 공격자 쪽 정보예요. C2·배포 서버의 이름과 주소, 포트, 프로토콜 특징, 관찰 시각이에요. 받는 쪽이 자기 네트워크를 검사하는 데 필요한 건 이것뿐이에요.

## 6. 공유 형식: STIX, TAXII, MISP { #formats }

이메일 본문에 지표를 적어 보내면 받는 쪽은 그걸 다시 손으로 옮겨야 하고, 그 과정에서 오타와 누락이 생겨요. 그래서 **기계가 읽는 형식**&#8203;을 써요.

- **STIX 2.1**(Structured Threat Information Expression): 위협 정보를 JSON **객체**&#8203;로 나타내는 OASIS 표준(2021년 6월)이에요.
    - 도메인 객체(SDO): `indicator`, `malware`, `identity`, `note`, `campaign` 등
    - 관계 객체(SRO): `relationship`(예: 지표가 악성코드를 *가리킴*), `sighting`(그 지표를 *실제로 봤음*)
    - 관찰 객체(SCO): `domain-name`, `ipv4-addr`, `network-traffic` 등. 지표의 **패턴**&#8203;은 이 객체들로 써요(예: `[domain-name:value = 'x.example']`)
    - **표시 정의**(`marking-definition`): TLP 같은 공유 규칙을 객체마다 붙여요
- **TAXII 2.1**(Trusted Automated Exchange of Intelligence Information): STIX를 **HTTPS로 주고받는** 규약이에요. 서버에 **API 루트**&#8203;가 있고, 그 아래 **컬렉션**&#8203;에 객체를 올리고(POST) 가져가요(GET). `added_after`로 새로 들어온 것만 받을 수 있어요.
- **MISP**: 오픈 소스 위협 정보 공유 플랫폼이에요. **이벤트** 안에 **속성**(attribute)을 모으고, 속성마다 "탐지에 써도 되나"(`to_ids`)와 **배포 범위**(distribution)를 정해요. TLP는 **태그**(`tlp:amber`)로 붙여요. 서버끼리 연결해 이벤트를 동기화하고, STIX로 내보내기·가져오기도 돼요.

## 7. 실습 2: STIX 번들 만들기 { #lab-stix }

걸러 낸 내용을 STIX 2.1 **번들**&#8203;로 만들어요. 핵심은 **객체마다 TLP를 따로** 붙인다는 거예요.

- 기반 시설 지표(C2·배포 서버의 이름과 주소)와 악성코드 이름: **TLP:GREEN**. 업계 커뮤니티 누구나 바로 막을 수 있게요.
- 프로토콜 구조 서명(Suricata 규칙): **TLP:AMBER**. 탐지에 가장 값지지만, 공개되면 공격자가 고칠 수 있으니 받는 조직과 그 고객 안에서만요.
- 우리가 실제로 그 서명에 걸렸다는 **목격**(sighting, 우리 조직 이름 포함): **TLP:AMBER+STRICT**. 받는 조직 안에서만요.
- IP가 들어간 지표에는 **유효 기간**(`valid_until`, 30일)을 붙였어요. IP는 금방 바뀌고, 다른 사람에게 넘어가요(10절에서 직접 봐요).

!!! info "[보충] stix2 라이브러리의 TLP 상수는 1.0이에요"
    파이썬 stix2 라이브러리에 들어 있는 `TLP_WHITE`, `TLP_GREEN` 같은 상수는 STIX 2.1 본문에 정의된 **TLP 1.0** 표시예요. TLP 2.0은 OASIS가 따로 공개한 **확장 정의**(`extension-definition--60a3c5c5-…`)와 고정된 표시 ID 다섯 개로 나타내요. 아래 스크립트는 그 ID를 그대로 써요. 받는 쪽 도구가 어느 쪽을 이해하는지 미리 확인하세요.

??? example "mkstix511.py — 객체마다 TLP를 붙인 STIX 2.1 번들"
    ```python
    """Build the STIX 2.1 bundle we share about Hz8qe (deterministic ids and times).
    Each object carries its own TLP 2.0 marking. Usage: mkstix511.py OUT.json"""
    import json, sys, uuid
    import stix2

    NS = uuid.UUID('6f1c5b2e-511a-4c11-9e11-000000000511')
    def sid(kind, name):   # repeatable, but shaped as UUIDv4 as STIX recommends for SDO/SRO ids
        return f'{kind}--{uuid.UUID(bytes=uuid.uuid5(NS, name).bytes, version=4)}'
    T0, T1 = '2026-12-10T06:00:00.000Z', '2027-01-09T00:00:00.000Z'      # 15:00 KST share, 30-day IP validity

    EXT = 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'  # OASIS TLP 2.0 extension
    TLP_IDS = {'clear': '94868c89-83c2-464b-929b-a1a8aa3c8487', 'green': 'bab4a63c-aed9-4cf5-a766-dfca5abac2bb',
               'amber': '55d920b0-5e8b-4f79-9ee9-91f868d9b421', 'amber+strict': '939a9414-2ddd-4d32-a0cd-375ea402b003',
               'red': 'e828b379-4e03-4974-9ac4-e53a884c97c1'}
    def tlp(level):
        return stix2.MarkingDefinition(id='marking-definition--' + TLP_IDS[level], created='2022-10-01T00:00:00.000Z',
                                       name='TLP:' + level.upper(),
                                       extensions={EXT: {'extension_type': 'property-extension', 'tlp_2_0': level}})
    GREEN, AMBER, STRICT = tlp('green'), tlp('amber'), tlp('amber+strict')

    me = stix2.Identity(id=sid('identity', 'corp-soc'), created=T0, modified=T0, name='CORP-EXAMPLE SOC',
                        identity_class='organization', sectors=['transportation'], object_marking_refs=[GREEN])
    common = dict(created_by_ref=me.id, created=T0, modified=T0)

    rat = stix2.Malware(id=sid('malware', 'hz8qe'), name='Hz8qe', is_family=True, malware_types=['remote-access-trojan'],
                        description='RAT with a custom binary protocol (magic "Hz8qe", zlib body) over TCP 18443.',
                        object_marking_refs=[GREEN], **common)

    def ind(key, name, desc, pattern, level, until=None, ptype='stix', kind='malicious-activity'):
        extra = {'valid_until': until} if until else {}
        return stix2.Indicator(id=sid('indicator', key), name=name, description=desc, pattern=pattern, pattern_type=ptype,
                               valid_from=T0, indicator_types=[kind], object_marking_refs=[level], **extra, **common)

    c2_dom = ind('c2-domain', 'Hz8qe C2 domain', 'Name the implant resolves from its config file.',
                 "[domain-name:value = 'sync.helpdesk-portal.example']", GREEN)
    c2_ip = ind('c2-ip', 'Hz8qe C2 address and port', 'Seen 2026-12-04 to 2026-12-09; short-lived, check the date.',
                "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '198.51.100.214'"
                " AND network-traffic:dst_port = 18443]", GREEN, until=T1)
    dl_dom = ind('dl-domains', 'Hz8qe delivery hosts', 'HFS web servers on TCP 8642/8643 serving b.exe and cfg.txt.',
                 "[domain-name:value = 'dl1.mirror-hub.example' OR domain-name:value = 'dl2.mirror-hub.example'"
                 " OR domain-name:value = 'dl3.mirror-hub.example']", GREEN)
    dl_ip = ind('dl-ips', 'Hz8qe delivery addresses', 'Addresses of the delivery hosts on 2026-12-04.',
                "[ipv4-addr:value = '192.0.2.140' OR ipv4-addr:value = '203.0.113.66' OR ipv4-addr:value = '198.51.100.23']",
                GREEN, until=T1)
    rule = ind('wire-rule', 'Hz8qe wire format (Suricata)', 'Matches the message header, independent of address and port.',
               'alert tcp any any -> any any (msg:"Hz8qe header followed by zlib"; flow:established; '
               'content:"Hz8qe"; offset:0; depth:5; content:"|78 9c|"; offset:13; depth:2; '
               'classtype:trojan-activity; sid:5900011; rev:1;)', AMBER, ptype='suricata')
    rels = [stix2.Relationship(id=sid('relationship', i.id), relationship_type='indicates', source_ref=i.id,
                               target_ref=rat.id, object_marking_refs=[i.object_marking_refs[0]], **common)
            for i in (c2_dom, c2_ip, dl_dom, dl_ip, rule)]
    seen = stix2.Sighting(id=sid('sighting', 'ws-hit'), sighting_of_ref=rule.id, where_sighted_refs=[me.id],
                          first_seen='2026-12-09T01:12:00Z', last_seen='2026-12-09T01:31:00Z', count=1,
                          object_marking_refs=[STRICT], **common)

    objs = [GREEN, AMBER, STRICT, me, rat, c2_dom, c2_ip, dl_dom, dl_ip, rule, *rels, seen]
    bundle = stix2.Bundle(objs, id=sid('bundle', 'hz8qe-2026-12-10'), allow_custom=True)
    open(sys.argv[1], 'w').write(bundle.serialize(pretty=True) + '\n')
    for o in objs:
        m = o.get('object_marking_refs')
        lvl = next(x.name for x in (GREEN, AMBER, STRICT) if m and x.id == m[0]) if m else '-'
        print(f"{o.type:19} {lvl:17} {o.get('name', o.get('relationship_type', ''))}")
    ```

**(직접 실행 결과)**

```text
$ $PY $S/mkstix511.py bundle511.json
marking-definition  -                 TLP:GREEN
marking-definition  -                 TLP:AMBER
marking-definition  -                 TLP:AMBER+STRICT
identity            TLP:GREEN         CORP-EXAMPLE SOC
malware             TLP:GREEN         Hz8qe
indicator           TLP:GREEN         Hz8qe C2 domain
indicator           TLP:GREEN         Hz8qe C2 address and port
indicator           TLP:GREEN         Hz8qe delivery hosts
indicator           TLP:GREEN         Hz8qe delivery addresses
indicator           TLP:AMBER         Hz8qe wire format (Suricata)
relationship        TLP:GREEN         indicates
relationship        TLP:GREEN         indicates
relationship        TLP:GREEN         indicates
relationship        TLP:GREEN         indicates
relationship        TLP:AMBER         indicates
sighting            TLP:AMBER+STRICT  
```

번들에 들어간 TLP:GREEN 표시 정의와, IP 지표 하나를 보면 이래요.

**(직접 실행 결과)**

```text
$ jq '.objects[] | select(.name == "TLP:GREEN" or .name == "Hz8qe C2 address and port")' bundle511.json
{
  "type": "marking-definition",
  "spec_version": "2.1",
  "id": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
  "created": "2022-10-01T00:00:00.000Z",
  "name": "TLP:GREEN",
  "extensions": {
    "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d": {
      "extension_type": "property-extension",
      "tlp_2_0": "green"
    }
  }
}
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--99c1e82c-4dd4-4a1f-821c-80e5bbf4c8e6",
  "created_by_ref": "identity--aec4c2f1-946e-46f8-a144-5fb331201c02",
  "created": "2026-12-10T06:00:00.000Z",
  "modified": "2026-12-10T06:00:00.000Z",
  "name": "Hz8qe C2 address and port",
  "description": "Seen 2026-12-04 to 2026-12-09; short-lived, check the date.",
  "indicator_types": [
    "malicious-activity"
  ],
  "pattern": "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '198.51.100.214' AND network-traffic:dst_port = 18443]",
  "object_marking_refs": [
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb"
  ],
  "pattern_type": "stix",
  "pattern_version": "2.1",
  "valid_from": "2026-12-10T06:00:00Z",
  "valid_until": "2027-01-09T00:00:00Z"
}
```

- 표시 정의는 TLP 2.0 확장의 **고정 ID**(`bab4a63c-…`)를 써요. 받는 쪽 도구는 이 ID만 보고 TLP:GREEN임을 알아요.
- 지표의 `object_marking_refs`가 그 ID를 가리켜요. 이 지표 하나에 붙은 공유 규칙이에요.
- 패턴은 "목적지가 `198.51.100.214`**이고** 포트가 18443인 통신"이에요. 주소만 쓰지 않고 **포트까지** 묶은 데는 이유가 있어요(10절).
- `valid_from`·`valid_until`: 이 지표를 언제부터 언제까지 믿을지예요. 설명(`description`)에도 "관찰 기간과 짧게 쓰이는 주소"라고 적었어요.

## 8. 실습 3: 보내기 전에 검증하기 { #lab-validate }

받는 쪽 도구가 번들을 거부하거나, 더 나쁘게는 **조용히 잘못 읽으면** 곤란해요. OASIS의 stix2-validator로 검사해요.

**(직접 실행 결과)**

```text
$ $V/stix2_validator bundle511.json
================================================================================
[-] Results for: bundle511.json
[+] STIX JSON: Valid
```

통과했어요. 이번에는 흔히 하는 실수 세 가지를 일부러 넣은 `bad511.json`이에요. ① 패턴 안의 IP 하나에 따옴표를 빠뜨렸고, ② 목격의 `last_seen`을 `first_seen`보다 앞으로 적었고, ③ 관찰 객체 이름 `domain-name`을 `domain`으로 잘못 썼어요.

**(직접 실행 결과)**

```text
$ $V/stix2_validator bad511.json
================================================================================
[-] Results for: bad511.json
[X] STIX JSON: Invalid
    [X] indicator--53dc1867-0b10-4a5c-aff9-363eb9285c89: Pattern failed to validate: FAIL: Error found at line 1:59. mismatched input '.113' expecting ']'.
    [X] sighting--3eed027f-64f2-4c7b-8392-fdda7d7e985e: 'last_seen' (2026-12-08T01:31:00Z) must be later than or equal to 'first_seen' (2026-12-09T01:12:00Z)
```

①과 ②는 오류로 잡았지만 ③은 아무 말이 없어요. ③만 넣은 `bad511b.json`으로 다시 보면 이래요.

**(직접 실행 결과)**

```text
$ $V/stix2_validator bad511b.json | tail -1
[+] STIX JSON: Valid
$ $V/stix2_validator --strict-types bad511b.json | tail -2 | cut -c1-150
[+] STIX JSON: Valid
    [!] Warning: indicator--cfcbd230-b434-4fd5-985b-9ae0f14b6d3c: Pattern failed to validate: 'domain' is not a valid stix observable type.
```

기본 검사는 **통과**&#8203;시키고, `--strict-types`를 줘야 "`domain`은 STIX 관찰 객체가 아니다"라는 **경고**&#8203;가 나와요. STIX는 사용자 정의 객체를 허용하기 때문에, 기본 검사는 모르는 이름을 오류로 보지 않아요. 이런 지표는 받는 쪽에서 **아무것도 걸리지 않는** 조용한 실패로 끝나요. 공유하기 전에는 `--strict-types`까지 돌려 보세요.

## 9. 실습 4: TAXII 서버로 보내기 { #lab-taxii }

공유 모임이 TAXII 2.1 서버를 운영한다고 해요. 컬렉션은 두 개예요.

- `community`: TLP:CLEAR·GREEN. 회원 누구나 읽어요.
- `members`: TLP:AMBER·AMBER+STRICT. 원래는 정식 회원 조직만 읽게 권한을 나눠야 해요.

??? example "실습 서버 설정(medallion, 메모리 저장소)"
    ```json
    {
      "backend": {"module": "medallion.backends.memory_backend", "module_class": "MemoryBackend", "filename": "/tmp/p5/511/taxii/data511.json"},
      "users": {"corp-soc": "Lab-511-soc", "partner-soc": "Lab-511-partner"},
      "taxii": {"max_page_size": 100}
    }
    ```

    ```json
    {
      "/discovery": {
        "title": "Logistics sharing group (lab)",
        "description": "TAXII 2.1 server for lesson 5.11",
        "default": "http://127.0.0.1:5511/isac/",
        "api_roots": ["http://127.0.0.1:5511/isac/"]
      },
      "isac": {
        "information": {"title": "Logistics sharing group", "versions": ["application/taxii+json;version=2.1"], "max_content_length": 9765625},
        "status": [],
        "collections": [
          {"id": "5110c0de-0000-4000-8000-00000000000a", "title": "community (TLP:CLEAR/GREEN)", "can_read": true, "can_write": true,
           "media_types": ["application/stix+json;version=2.1"], "objects": [], "manifest": []},
          {"id": "5110c0de-0000-4000-8000-00000000000b", "title": "members (TLP:AMBER, AMBER+STRICT)", "can_read": true, "can_write": true,
           "media_types": ["application/stix+json;version=2.1"], "objects": [], "manifest": []}
        ]
      }
    }
    ```

먼저 서버가 무엇을 제공하는지 봐요. 모든 요청에 `Accept: application/taxii+json;version=2.1` 헤더와 계정을 붙여요.

**(직접 실행 결과)**

```text
$ curl -s -u corp-soc:Lab-511-soc -H "$H" http://127.0.0.1:5511/taxii2/ | jq .
{
  "api_roots": [
    "http://127.0.0.1:5511/isac/"
  ],
  "default": "http://127.0.0.1:5511/isac/",
  "description": "TAXII 2.1 server for lesson 5.11",
  "title": "Logistics sharing group (lab)"
}
$ curl -s -u corp-soc:Lab-511-soc -H "$H" $API/collections/ | jq -c '.collections[] | {id, title, can_read, can_write}'
{"id":"5110c0de-0000-4000-8000-00000000000a","title":"community (TLP:CLEAR/GREEN)","can_read":true,"can_write":true}
{"id":"5110c0de-0000-4000-8000-00000000000b","title":"members (TLP:AMBER, AMBER+STRICT)","can_read":true,"can_write":true}
```

**탐색**(`/taxii2/`)이 API 루트를 알려 주고, API 루트의 `collections/`가 컬렉션 목록과 읽기·쓰기 권한을 알려 줘요. 이제 객체의 TLP를 보고 컬렉션을 골라 올리는 스크립트로 보내요. TLP 표시가 없거나 **TLP:RED인 객체는 아예 보내지 않게** 했어요.

??? example "pub511.py — TLP에 따라 컬렉션을 골라 보내기"
    ```python
    """Publish a STIX bundle to a TAXII 2.1 server, choosing the collection from each object's TLP marking.
    Usage: pub511.py BUNDLE.json API_ROOT_URL USER PASSWORD"""
    import json, sys
    from taxii2client.v21 import ApiRoot

    bundle, url, user, pw = sys.argv[1:5]
    objs = json.load(open(bundle))['objects']
    TLP2 = {'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487': 'TLP:CLEAR',      # well-known TLP 2.0 ids
            'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb': 'TLP:GREEN',
            'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421': 'TLP:AMBER',
            'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003': 'TLP:AMBER+STRICT',
            'marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1': 'TLP:RED'}
    names = {**TLP2, **{o['id']: o['name'] for o in objs if o['type'] == 'marking-definition'}}
    ROUTE = {'TLP:CLEAR': 'community', 'TLP:GREEN': 'community', 'TLP:AMBER': 'members', 'TLP:AMBER+STRICT': 'members'}

    root = ApiRoot(url, user=user, password=pw)
    coll = {c.title.split()[0]: c for c in root.collections}
    batches = {k: [] for k in coll}
    for o in objs:
        if o['type'] == 'marking-definition':
            dest = ROUTE[o['name']]
        else:
            level = names.get((o.get('object_marking_refs') or ['none'])[0], 'no TLP marking')
            if level not in ROUTE:
                sys.exit(f'refusing to publish {o["id"]}: {level}')
            dest = ROUTE[level]
        batches[dest].append(o)
    for name, items in batches.items():
        st = coll[name].add_objects(json.dumps({'objects': items}))
        if not items: continue
        print(f'{name:9} {coll[name].id}  sent {len(items):2}  status {st.status}  success {st.success_count}  failure {st.failure_count}')
    ```

**(직접 실행 결과)**

```text
$ $PY $S/pub511.py bundle511.json $API/ corp-soc Lab-511-soc
community 5110c0de-0000-4000-8000-00000000000a  sent 11  status complete  success 11  failure 0
members   5110c0de-0000-4000-8000-00000000000b  sent  5  status complete  success 5  failure 0
```

GREEN 객체 11개(표시 정의 포함)는 `community`로, AMBER·AMBER+STRICT 객체 5개는 `members`로 갔어요. 서버는 **상태 자원**(status)으로 몇 개가 성공했는지 돌려줘요.

받는 쪽에서 직접 꺼내 보면 TAXII의 동작이 보여요. 지표만(`match[type]=indicator`), 한 번에 두 개씩(`limit=2`) 달라고 했어요.

**(직접 실행 결과)**

```text
$ curl -s -D - -o /tmp/env511.json -u partner-soc:Lab-511-partner -H "$H" "$API/collections/5110c0de-0000-4000-8000-00000000000a/objects/?match%5Btype%5D=indicator&limit=2" | grep -i '^x-taxii\|^content-type'
X-TAXII-Date-Added-First: 2026-12-14T06:49:29.314413Z
X-TAXII-Date-Added-Last: 2026-12-14T06:49:29.314413Z
Content-Type: application/taxii+json;version=2.1
$ jq '{more, next, objects: [.objects[] | {type, name}]}' /tmp/env511.json
{
  "more": true,
  "next": "d3a120d5-744a-40d9-8fcf-190f5efc0044",
  "objects": [
    {
      "type": "indicator",
      "name": "Hz8qe C2 domain"
    },
    {
      "type": "indicator",
      "name": "Hz8qe C2 address and port"
    }
  ]
}
```

- 응답은 객체를 담은 **봉투**(envelope)예요. `more: true`와 `next` 값은 "더 있으니 이 값으로 다음 쪽을 달라"는 뜻이에요.
- `X-TAXII-Date-Added-First/Last` 헤더는 이 객체들이 **서버에 들어온 시각**&#8203;이에요(STIX의 `created`와 다른 값). 다음에는 `added_after`에 이 시각을 넣어 새로 들어온 것만 받아요.

!!! warning "TLP를 지키게 하는 건 서버 권한이에요"
    이 실습 서버(medallion)는 컬렉션별 읽기·쓰기 여부만 있고 **계정별 권한이 없어서**, 협력사 계정도 `members`를 읽을 수 있어요. TLP 표시는 객체에 붙어 있지만 **서버가 대신 지켜 주지 않아요.** 실제 공유 플랫폼을 고를 때는 컬렉션·그룹별 접근 통제가 TLP 범위와 맞는지 확인하세요.

## 10. 실습 5: 받는 쪽에서 써 보기 { #lab-receive }

**(가상 사례)** 이제 협력사 보안팀이 돼 봐요. 12월 11일 아침, TAXII 서버에서 지표를 받아 자기 네트워크 기록(`partner511.pcap`)을 검사해요.

??? example "mk511.py — 협력사 pcap 생성(훈련용, 결정적)"
    ```python
    """Lesson 5.11 partner dataset (deterministic, seed 511): one morning at a partner company.
    partner511.pcap: a laptop talks to the Hz8qe C2 through the shared domain, which now points to a new IP;
    another PC visits an unrelated shop site that now sits on the old C2 IP. Training data only."""
    import datetime, random, struct, sys, zlib
    sys.path.insert(0, __file__.rsplit('/', 1)[0])
    from pcapw import Pcap, Session, udp, dns_msg

    random.seed(511)
    KST = datetime.timezone(datetime.timedelta(hours=9))
    def T(hms):
        h, m, s = hms.split(':')
        return datetime.datetime(2026, 12, 11, int(h), int(m), 0, tzinfo=KST).timestamp() + float(s)
    def rnd(n): return bytes(random.getrandbits(8) for _ in range(n))
    GWMAC, DNS = '00:1c:7f:30:00:01', '10.30.0.53'
    PCS = {'10.30.4.21': '3c:52:82:4a:02:15', '10.30.4.35': '3c:52:82:4a:02:23', '10.30.5.12': '3c:52:82:4a:05:0c'}

    def dns(t, ip, port, qid, name, answers, ttl):
        udp(pc, t, PCS[ip], GWMAC, ip, DNS, port, 53, dns_msg(qid, name))
        udp(pc, t + 0.012, GWMAC, PCS[ip], DNS, ip, 53, port, dns_msg(qid, name, answers=answers, ttl=ttl), ttl=64)

    def client_hello(sni):
        ext_sni = struct.pack('!HHHBH', 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni.encode()
        ext = ext_sni + struct.pack('!HHH', 10, 4, 2) + b'\x00\x1d' + struct.pack('!HHB', 11, 2, 1) + b'\x00'
        body = b'\x03\x03' + rnd(32) + b'\x20' + rnd(32) + struct.pack('!H', 4) + b'\xc0\x2f\xc0\x30' + b'\x01\x00'
        body += struct.pack('!H', len(ext)) + ext
        hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
        return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs

    def server_hello():
        body = b'\x03\x03' + rnd(32) + b'\x00' + b'\xc0\x2f' + b'\x00' + struct.pack('!H', 0)
        hs = b'\x02' + struct.pack('!I', len(body))[1:] + body
        return b'\x16\x03\x03' + struct.pack('!H', len(hs)) + hs

    def appdata(n): return b'\x17\x03\x03' + struct.pack('!H', n) + rnd(n)

    pc = Pcap(sys.argv[1])
    cli = lambda ip, p: (PCS[ip], ip, p, 128)
    srv = lambda ip, p, ttl=52: (GWMAC, ip, p, ttl)

    # ordinary browsing
    dns(T('08:40:11'), '10.30.5.12', 53011, 0x5101, 'intranet.partner.example', ['10.30.1.10'], 600)
    dns(T('08:40:40'), '10.30.5.12', 53012, 0x5102, 'www.example.com', ['192.0.2.30'], 300)
    # 10.30.4.35 visits a shop site that is hosted on the IP the C2 used a week ago
    dns(T('08:41:02'), '10.30.4.35', 53021, 0x5201, 'www.bakery-shop.example', ['198.51.100.214'], 3600)
    s = Session(pc, T('08:41:02.2'), cli('10.30.4.35', 51544), srv('198.51.100.214', 443))
    s.send(True, client_hello('www.bakery-shop.example')); s.send(False, server_hello())
    s.send(True, appdata(412)); s.send(False, appdata(5120)); s.close()

    # 10.30.4.21: the RAT resolves the shared C2 name, which now points to a new address
    C2 = '203.0.113.205'
    dns(T('08:44:10'), '10.30.4.21', 53031, 0x5301, 'sync.helpdesk-portal.example', [C2], 120)
    MAGIC = b'Hz8qe'
    def frame(raw): z = zlib.compress(raw); return MAGIC + struct.pack('<II', 13 + len(z), len(raw)) + z
    def pad(x, n): return x.encode().ljust(n, b'\x00')
    login = (b'\x01' + pad('LT-OPS-0217', 64) + pad('Windows 11 Pro 24H2 (26100)', 96) + struct.pack('<IIB', 2496, 16384, 1) +
             pad('mjlee', 32) + pad('2026-12-11 08:44', 24) + pad('Hz8qe-1.5', 16))
    s1 = Session(pc, T('08:44:10.2'), cli('10.30.4.21', 50233), srv(C2, 18443, 47))
    s1.send(True, frame(login)); s1.send(False, frame(b'\x81' + struct.pack('<I', 300)))
    start = s1.t
    for k in (1, 2):
        s1.t = start + 300 * k; s1.send(True, frame(b'\x02'))
    s1.close()
    pc.close()
    ```

받은 지표를 사람이 옮겨 적지 않고, **STIX 패턴은 tshark 필터로**, Suricata 지표는 **규칙 파일로** 바꿔요. 이 변환기는 이번 번들에 나온 모양의 패턴만 다루는 실습용이에요. 실제로는 패턴의 모든 문법(`AND`, `OR`, 관찰 간 조건, 시간 조건)을 다뤄야 해요.

??? example "recv511.py — 받은 지표를 필터와 규칙으로 바꾸기"
    ```python
    """Partner side: pull indicators from the TAXII collections, turn STIX patterns into tshark filters
    and Suricata-type indicators into a rules file. Usage: recv511.py API_ROOT_URL USER PASSWORD RULES_OUT"""
    import sys
    from taxii2client.v21 import ApiRoot, as_pages
    from stix2patterns.pattern import Pattern

    url, user, pw, rules_out = sys.argv[1:5]
    FIELD = {('domain-name', 'value'): 'dns.qry.name', ('ipv4-addr', 'value'): 'ip.addr',
             ('network-traffic', 'dst_ref.value'): 'ip.dst', ('network-traffic', 'dst_port'): 'tcp.dstport'}

    objs = []
    for c in ApiRoot(url, user=user, password=pw).collections:
        for page in as_pages(c.get_objects, per_request=50, type='indicator'):
            objs += page.get('objects', [])
    rules = []
    for o in sorted(objs, key=lambda x: x['name']):
        if o['pattern_type'] == 'suricata':
            rules.append(o['pattern']); print(f"{o['name']:30} -> {rules_out}"); continue
        ins = Pattern(o['pattern']).inspect()
        if 'network-traffic' in ins.comparisons:      # AND of all comparisons inside one observation
            parts = [f"{FIELD[('network-traffic', '.'.join(map(str, p)))]} == {v.strip(chr(39))}"
                     for p, op, v in ins.comparisons['network-traffic'] if '.'.join(map(str, p)) != 'dst_ref.type']
            flt = ' && '.join(parts)
        else:                                           # OR of values
            parts = []
            for otype, comps in ins.comparisons.items():
                for p, op, v in comps:
                    f = FIELD[(otype, '.'.join(map(str, p)))]
                    parts.append(f'{f} == "{v.strip(chr(39))}"' if f == 'dns.qry.name' else f'{f} == {v.strip(chr(39))}')
            flt = ' || '.join(parts)
        until = o.get('valid_until', '-')[:10]
        print(f"{o['name']:30} until {until:10}  {flt}")
    open(rules_out, 'w').write('\n'.join(rules) + '\n')
    ```

**(직접 실행 결과)**

```text
$ $PY $S/recv511.py $API/ partner-soc Lab-511-partner partner511.rules
Hz8qe C2 address and port      until 2027-01-09  ip.dst == 198.51.100.214 && tcp.dstport == 18443
Hz8qe C2 domain                until -           dns.qry.name == "sync.helpdesk-portal.example"
Hz8qe delivery addresses       until 2027-01-09  ip.addr == 192.0.2.140 || ip.addr == 203.0.113.66 || ip.addr == 198.51.100.23
Hz8qe delivery hosts           until -           dns.qry.name == "dl1.mirror-hub.example" || dns.qry.name == "dl2.mirror-hub.example" || dns.qry.name == "dl3.mirror-hub.example"
Hz8qe wire format (Suricata)   -> partner511.rules
```

필터로 검사해요.

**(직접 실행 결과)**

```text
$ tshark -r partner511.pcap -t ad -Y 'dns.qry.name == "sync.helpdesk-portal.example" || dns.qry.name == "dl1.mirror-hub.example" || dns.qry.name == "dl2.mirror-hub.example" || dns.qry.name == "dl3.mirror-hub.example"' -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e dns.qry.name -e dns.a
24	Dec 11, 2026 08:44:10.000000000 KST	10.30.4.21	10.30.0.53	sync.helpdesk-portal.example	
25	Dec 11, 2026 08:44:10.012000000 KST	10.30.0.53	10.30.4.21	sync.helpdesk-portal.example	203.0.113.205
$ tshark -r partner511.pcap -Y 'ip.dst == 198.51.100.214 && tcp.dstport == 18443' | wc -l
0
$ tshark -r partner511.pcap -Y 'ip.addr == 192.0.2.140 || ip.addr == 203.0.113.66 || ip.addr == 198.51.100.23' | wc -l
0
```

- **도메인 지표가 걸렸어요.** 08:44:10에 `10.30.4.21`이 `sync.helpdesk-portal.example`을 물었어요. 그런데 답이 `198.51.100.214`가 아니라 **`203.0.113.205`**&#8203;예요. 공격자가 그사이 **C2 주소를 옮겼어요.**
- 그래서 **IP+포트 지표는 0건**&#8203;이에요. 배포 서버 IP도 0건이에요. 이름만 받았어도 찾았을 것을, IP만 받았다면 놓쳤을 거예요.

이번에는 AMBER로 받은 프로토콜 구조 서명이에요.

**(직접 실행 결과)**

```text
$ rm -rf sur; mkdir sur; suricata -r partner511.pcap -S partner511.rules -l sur -k none --runmode single >/dev/null 2>&1; sed -E "s/ \[\*\*\] \[1:[0-9:]+\] / /; s/ \[\*\*\] \[Classification[^]]*\] \[Priority: [0-9]\]//" sur/fast.log
12/11/2026-08:44:10.231000  Hz8qe header followed by zlib {TCP} 10.30.4.21:50233 -> 203.0.113.205:18443
12/11/2026-08:44:10.248000  Hz8qe header followed by zlib {TCP} 203.0.113.205:18443 -> 10.30.4.21:50233
12/11/2026-08:49:10.265000  Hz8qe header followed by zlib {TCP} 10.30.4.21:50233 -> 203.0.113.205:18443
12/11/2026-08:54:10.265000  Hz8qe header followed by zlib {TCP} 10.30.4.21:50233 -> 203.0.113.205:18443
12/11/2026-08:54:10.282000  Hz8qe header followed by zlib {TCP} 10.30.4.21:50233 -> 203.0.113.205:18443
12/11/2026-08:54:10.297000  Hz8qe header followed by zlib {TCP} 203.0.113.205:18443 -> 10.30.4.21:50233
```

주소와 포트에 상관없이 **새 C2 주소의 통신을 잡았어요.** 메시지는 네 개(첫 등록, 서버 응답, 하트비트 두 번)인데 경보는 여섯 건이에요. 5.8강·5.9강에서 본 것처럼 **연결이 끝날 때** 마지막 메시지가 다시 검사된 것으로 보여요(08:54:10.282와 .297, 연결 종료 시점). 경보 수를 메시지 수로 읽지 말아요. 고통의 피라미드 그대로예요. 공격자는 IP를 금방 바꿨지만, **프로토콜은 그대로**&#8203;였어요.

!!! question "IP만 따로 찾아보면?"
    지표 목록에 IP만 있는 공유 정보도 많아요. 그런 식으로 `198.51.100.214`만 검색하면 어떻게 될까요?

**(직접 실행 결과)**

```text
$ tshark -r partner511.pcap -Y 'ip.addr == 198.51.100.214 && (tcp.flags == 0x002 || tls.handshake.type == 1)' -T fields -e frame.number -e ip.src -e tcp.dstport -e tls.handshake.extensions_server_name
7	10.30.4.35	443	
10	10.30.4.35	443	www.bakery-shop.example
$ tshark -r partner511.pcap -Y 'dns.a == 198.51.100.214' -T fields -e frame.number -e dns.qry.name -e dns.resp.ttl
6	www.bakery-shop.example	3600
```

**걸려요.** 하지만 `10.30.4.35`가 **443번**&#8203;으로 접속했고, SNI는 `www.bakery-shop.example`, DNS도 그 이름이 이 주소를 가리켜요. 그 주소는 이미 다른 사람(빵집 웹사이트)에게 넘어간 것으로 보여요. 클라우드·호스팅 주소는 이렇게 **며칠 만에 주인이 바뀌어요.** IP만 공유받아 바로 막았다면 이 직원은 빵집 사이트에 못 들어가고, 보안팀은 오탐을 쫓느라 시간을 썼을 거예요. 그래서 공유하는 쪽은 IP에 **포트·기간·맥락**&#8203;을 붙이고, 받는 쪽은 **날짜**&#8203;를 보고 써야 해요.

## 11. 실습 6: 되돌려 주기 { #lab-feedback }

공유는 한 방향이면 금방 시들어요. 협력사는 찾은 것을 되돌려 줘요.

- **새 지표**: 새 C2 주소 `203.0.113.205:18443`(TLP:GREEN, 유효 기간 포함)
- **목격** 두 건: 도메인 지표와 구조 서명을 실제로 봤다는 사실. `where_sighted_refs`를 **비워서** 어느 조직에서 봤는지는 밝히지 않았어요(익명 목격).
- **메모**(note): 원래 IP 지표에 "`198.51.100.214`는 이제 무관한 사이트, IP만으로 막지 말고 포트까지 볼 것"

??? example "back511.py — 협력사의 회신 번들"
    ```python
    """Partner side: report back what was found, as STIX 2.1. Usage: back511.py OUT.json"""
    import json, sys, uuid
    import stix2

    NS = uuid.UUID('6f1c5b2e-511a-4c11-9e11-0000000005b1')
    def sid(kind, name): return f'{kind}--{uuid.UUID(bytes=uuid.uuid5(NS, name).bytes, version=4)}'
    T = '2026-12-11T02:30:00.000Z'                                       # 11:30 KST
    GREEN = 'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb'
    ORIG = json.load(open(sys.argv[2]))['objects']                      # the bundle we received
    ref = {o['name']: o['id'] for o in ORIG if o['type'] == 'indicator'}
    rat = next(o['id'] for o in ORIG if o['type'] == 'malware')

    them = stix2.Identity(id=sid('identity', 'partner'), created=T, modified=T, name='PARTNER-EXAMPLE SOC',
                          identity_class='organization', sectors=['transportation'], object_marking_refs=[GREEN])
    c = dict(created_by_ref=them.id, created=T, modified=T, object_marking_refs=[GREEN])
    new_ip = stix2.Indicator(id=sid('indicator', 'c2-ip-2'), name='Hz8qe C2 address and port (new)',
                             description='sync.helpdesk-portal.example resolved here on 2026-12-11.',
                             pattern="[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '203.0.113.205'"
                                     " AND network-traffic:dst_port = 18443]",
                             pattern_type='stix', valid_from='2026-12-10T23:44:10Z', valid_until='2027-01-10T00:00:00Z',
                             indicator_types=['malicious-activity'], **c)
    rel = stix2.Relationship(id=sid('relationship', 'new-ip'), relationship_type='indicates', source_ref=new_ip.id, target_ref=rat, **c)
    # anonymous sightings: no where_sighted_refs, so the sighting does not name the victim
    s1 = stix2.Sighting(id=sid('sighting', 'dom'), sighting_of_ref=ref['Hz8qe C2 domain'], count=1,
                        first_seen='2026-12-10T23:44:10Z', last_seen='2026-12-10T23:44:10Z', **c)
    s2 = stix2.Sighting(id=sid('sighting', 'wire'), sighting_of_ref=ref['Hz8qe wire format (Suricata)'], count=1,
                        first_seen='2026-12-10T23:44:10Z', last_seen='2026-12-10T23:54:10Z', **c)
    note = stix2.Note(id=sid('note', 'old-ip'), abstract='198.51.100.214 now hosts an unrelated site',
                      content='On 2026-12-11 www.bakery-shop.example resolved to 198.51.100.214 (TCP 443). '
                              'Match on address and port 18443 only; a bare-IP block would hit this site.',
                      object_refs=[ref['Hz8qe C2 address and port']], **c)
    objs = [them, new_ip, rel, s1, s2, note]
    open(sys.argv[1], 'w').write(stix2.Bundle(objs, id=sid('bundle', 'reply'), allow_custom=True).serialize(pretty=True) + '\n')
    for o in objs: print(f"{o.type:13} {o.get('name') or o.get('abstract') or o.get('relationship_type') or ''}")
    ```

**(직접 실행 결과)**

```text
$ $PY $S/back511.py reply511.json bundle511.json
identity      PARTNER-EXAMPLE SOC
indicator     Hz8qe C2 address and port (new)
relationship  indicates
sighting      
sighting      
note          198.51.100.214 now hosts an unrelated site
$ $V/stix2_validator reply511.json | tail -1
[+] STIX JSON: Valid
$ $PY $S/pub511.py reply511.json $API/ partner-soc Lab-511-partner
community 5110c0de-0000-4000-8000-00000000000a  sent  6  status complete  success 6  failure 0
```

우리 쪽에서는 지난번 보낸 직후 시각을 `added_after`로 넣어 **새로 들어온 것만** 받아요.

**(직접 실행 결과)**

```text
$ echo $AFTER
2026-12-14T06:49:30.359147Z
$ curl -s -u corp-soc:Lab-511-soc -H "$H" "$API/collections/5110c0de-0000-4000-8000-00000000000a/objects/?match%5Btype%5D=sighting,note,indicator&added_after=$AFTER" | jq -r '.objects[] | [.type, .created_by_ref[0:18], (.name // .abstract // ("of " + .sighting_of_ref[0:22] + "  count " + (.count|tostring)))] | @tsv'
indicator	identity--9c68f864	Hz8qe C2 address and port (new)
sighting	identity--9c68f864	of indicator--cfcbd230-b4  count 1
sighting	identity--9c68f864	of indicator--c80180ac-b9  count 1
note	identity--9c68f864	198.51.100.214 now hosts an unrelated site
```

모두 협력사의 `identity`가 만든 객체예요. 목격 두 건은 우리 도메인 지표(`cfcbd230…`)와 구조 서명(`c80180ac…`)을 가리켜요. 이제 우리는 **우리 서명이 다른 곳에서도 통한다**&#8203;는 것과, **C2가 옮겨 갔다**&#8203;는 것을 알게 됐어요. 바로 우리 쪽 DNS·방화벽 기록에서 `203.0.113.205`를 찾아볼 차례예요. 이런 **피드백**&#8203;이 공유 관계를 살아 있게 해요.

## 12. 실습 7: 같은 내용을 MISP로 { #lab-misp }

공유 모임이 MISP를 쓴다면 같은 내용을 **이벤트**&#8203;로 만들어요. 서버 없이 PyMISP로 JSON만 만들어 봤어요.

??? example "mkmisp511.py — MISP 이벤트 JSON 만들기"
    ```python
    """The same share as a MISP event (offline JSON, no server needed). Usage: mkmisp511.py OUT.json"""
    import json, sys, uuid
    from pymisp import MISPEvent

    ev = MISPEvent()
    ev.uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, 'lab511/hz8qe'))
    ev.info = 'Hz8qe RAT: C2, delivery hosts and wire signature'
    ev.date = '2026-12-10'
    ev.distribution = 2              # 0 org only, 1 this community, 2 connected communities, 3 all, 4 sharing group
    ev.threat_level_id = 2           # medium
    ev.analysis = 2                  # completed
    ev.add_tag('tlp:green')
    ev.add_attribute('domain', 'sync.helpdesk-portal.example', category='Network activity', to_ids=True, comment='C2')
    ev.add_attribute('ip-dst|port', '198.51.100.214|18443', category='Network activity', to_ids=True,
                     comment='C2 2026-12-04..09, short-lived')
    for h in ('dl1', 'dl2', 'dl3'):
        ev.add_attribute('hostname', f'{h}.mirror-hub.example', category='Network activity', to_ids=True, comment='delivery')
    ev.add_attribute('url', 'http://dl1.mirror-hub.example:8642/b.exe', category='Payload delivery', to_ids=True)
    rule = ev.add_attribute('snort', open(sys.argv[2]).read().strip(), category='Network activity', to_ids=True,
                            distribution=1, comment="wire format, this instance only")
    rule.add_tag('tlp:amber')
    for i, a in enumerate(ev.attributes):
        a.uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f'lab511/attr/{i}'))
    open(sys.argv[1], 'w').write(ev.to_json(indent=2) + '\n')
    for a in ev.attributes:
        tags = ','.join(t.name for t in a.tags) or '-'
        print(f'{a.type:12} to_ids={str(a.to_ids):5} dist={("inherit" if a.get("distribution") is None else a.distribution)!s:8} {tags:9} {a.value[:60]}')
    ```

**(직접 실행 결과)**

```text
$ $PY $S/mkmisp511.py misp511.json hz8qe.rules
domain       to_ids=True  dist=inherit  -         sync.helpdesk-portal.example
ip-dst|port  to_ids=True  dist=inherit  -         198.51.100.214|18443
hostname     to_ids=True  dist=inherit  -         dl1.mirror-hub.example
hostname     to_ids=True  dist=inherit  -         dl2.mirror-hub.example
hostname     to_ids=True  dist=inherit  -         dl3.mirror-hub.example
url          to_ids=True  dist=inherit  -         http://dl1.mirror-hub.example:8642/b.exe
snort        to_ids=True  dist=1        tlp:amber alert tcp any any -> any any (msg:"Hz8qe header followed by 
$ jq -c '{info, date, distribution, tags: [.Tag[].name], attributes: (.Attribute | length)}' misp511.json
{"info":"Hz8qe RAT: C2, delivery hosts and wire signature","date":"2026-12-10","distribution":"2","tags":["tlp:green"],"attributes":7}
```

- 이벤트에는 `tlp:green` 태그와 배포 범위 **2**(연결된 커뮤니티까지)를 줬어요. 기반 시설 지표는 연결된 다른 MISP 서버로도 퍼져도 돼요.
- 구조 서명 속성에는 `tlp:amber` 태그와 배포 범위 **1**(이 커뮤니티, 즉 이 MISP 서버의 회원 조직)을 따로 줬어요. 속성의 범위가 이벤트보다 좁으면 **좁은 쪽**&#8203;이 적용돼요. MISP에서 Suricata 규칙은 보통 `snort` 형식 속성에 담아요.
- 배포 범위 값은 0(우리 조직만), 1(이 커뮤니티), 2(연결된 커뮤니티), 3(모든 커뮤니티), 4(공유 그룹)이고, 속성에서 값을 주지 않으면 이벤트를 따라요(5, 상속).
- `to_ids=True`는 "이 값을 **탐지 규칙으로 바로 써도 된다**"는 뜻이에요. 샌드박스 게이트웨이 같은 참고용 값은 아예 빼거나, 넣더라도 `to_ids=False`로 둬서 받는 쪽 장비가 막지 않게 해요.

!!! tip "MISP 경고 목록"
    MISP에는 공용 DNS, 큰 CDN, 클라우드 주소, 인기 도메인처럼 **지표로 쓰면 오탐이 나기 쉬운 값**&#8203;의 목록(warninglists)이 있어요. 속성이 이 목록에 걸리면 경고를 보여 줘요. 10절의 빵집 사례처럼, 공유하기 전과 받은 뒤에 한 번씩 확인하는 습관을 들이세요.

## 13. 좋은 공유의 조건 { #quality }

실습에서 본 것을 정리하면, 받는 쪽이 **바로, 안전하게** 쓸 수 있는 공유는 이래요.

| 조건 | 왜 | 실습에서 |
| --- | --- | --- |
| **맥락** | "이 IP가 나쁘다"만으로는 막을지 감시할지 정할 수 없어요 | 이름, 설명, 관계(지표 → 악성코드) |
| **시간** | 기반 시설은 금방 바뀌어요 | `valid_from`·`valid_until`, 관찰 기간 |
| **정밀도** | 넓은 지표는 오탐을 부르고, 오탐이 쌓이면 공유 자체를 안 믿게 돼요 | IP에 포트를 묶음, 빵집 오탐 |
| **확신도** | 확인 안 된 지표를 확인된 것처럼 보내면 안 돼요 | 피싱 발신자는 보류 |
| **공유 규칙** | 받는 쪽이 어디까지 전해도 되는지 알아야 해요 | 객체마다 TLP |
| **검증** | 조용한 실패를 막아요 | `--strict-types` |
| **피드백** | 지표가 맞는지, 바뀌었는지 알려 줘요 | 목격, 메모, 새 지표 |

## 14. 2026년 기준 보충 { #updates-2026 }

- **[보충] STIX의 TLP 2.0**: 7절에서 봤듯이 STIX 2.1 본문의 TLP 표시는 1.0이고, 2.0은 OASIS 공용 객체 저장소의 확장으로 쓰여요. 파이썬 stix2 라이브러리에는 확인 시점에 2.0 상수가 들어 있지 않아서(관련 요청이 열려 있음), 이 강의처럼 ID를 직접 써야 해요.
- **[보충] 미국의 정보 공유 법적 보호**: 기업이 정부·다른 기업과 위협 정보를 나눌 때 법적 보호를 주던 미국 사이버 보안 정보 공유법(2015)은 2025년 9월 말 효력이 끊긴 뒤 **단기 연장**&#8203;만 이어졌고, 2026년 10월 기준으로 장기 재승인은 의회에서 막혀 있다고 보도됐어요. 미국 기관과 정보를 나눈다면 그때의 법적 상태를 법무팀과 확인하세요.
- **[보충] 자산 맞춤형 공유**: KISA C-TAS의 맞춤형 알림처럼, 공유 체계가 "모두에게 같은 목록"에서 "**우리 자산과 관련된 것만**"으로 바뀌는 추세예요. 받는 쪽 소음이 줄지만, 자산 목록을 공유 기관에 맡겨야 하니 그 자체도 TLP 수준으로 다룰 정보예요.

## 15. 정리 { #summary }

- 공유는 **조기 경보**&#8203;를 주고받는 일이지만, 우리 정보가 공격자에게 갈 위험도 커져요. **무엇을, 누구에게, 어떤 규칙으로**&#8203;를 정해요.
- ISAC은 업종별 공유 센터, ISAO는 어떤 공통점으로든 만들 수 있는 공유 조직의 틀이에요. 나라별 체계(KISA C-TAS, ASD CTIS 등)와 비공식 커뮤니티도 중요한 통로예요.
- **TLP 2.0**: RED(본인만), AMBER+STRICT(조직 안), AMBER(조직과 고객), GREEN(커뮤니티), CLEAR(공개). WHITE는 CLEAR가 됐어요. TLP는 약속이고, 지키게 만드는 건 권한과 신뢰예요.
- 보내기 전에 **내부 정보를 걸러요.** 도구는 표시만 하고, 이름·부서·대응 능력 같은 건 사람이 찾아요.
- STIX 2.1로 객체마다 TLP와 유효 기간을 붙이고, 검증은 `--strict-types`까지, TAXII로 주고받아요.
- 받은 지표는 **날짜와 맥락**&#8203;을 보고 써요. 공격자는 IP를 금방 바꾸고, 그 IP는 금방 남의 것이 돼요. 바꾸기 어려운 **구조 지표**&#8203;가 오래 살아남아요.
- 찾은 것을 **되돌려 주세요.** 목격과 메모가 공유 관계를 살아 있게 해요.

## 복습 문제 { #review }

**문제 1. (TLP)** TLP:AMBER로 받은 보고서를, 우리 회사가 보안 관제를 맡고 있는 고객사에 전해도 될까요? TLP:AMBER+STRICT였다면요?

??? success "정답과 해설"
    TLP:AMBER는 받은 조직과 **그 고객**&#8203;에게, 알아야 하는 사람에게 전할 수 있어요. 보안 서비스를 받는 고객사라면 **전해도 돼요.** TLP:AMBER+STRICT는 **조직 안**&#8203;으로만 좁힌 표시라 고객사에는 **안 돼요.** 꼭 필요하면 처음 보낸 쪽의 허락을 받아요.

**문제 2. (TLP:RED)** TLP:RED로 받은 C2 주소를 우리 방화벽 차단 목록에 넣어도 될까요?

??? success "정답과 해설"
    TLP는 **다시 전하는 범위**&#8203;를 정할 뿐이라, 우리 조직을 지키는 데 쓰는 건 보통 괜찮아요. 다만 차단 목록이 다른 회사와 공유되는 목록이라면 그건 다시 전하는 셈이에요. 또 차단 자체가 공격자에게 보이는 행동이니 PAP 표시가 있다면 따르고, 없다면 보낸 쪽에 물어봐요(5.10강의 너무 이른 차단).

**문제 3. (걸러 내기)** 초안에서 내부 IP와 호스트 이름을 다 지웠어요. "EDR isolated the host at 10:31" 같은 문장은 그대로 둬도 될까요?

??? success "정답과 해설"
    빼는 게 좋아요. 탐지에서 격리까지 **19분**&#8203;이라는 대응 속도와 **EDR을 쓴다**&#8203;는 사실을 알려 줘요. 받는 쪽의 탐지에는 도움이 안 되고, 공격자에게는 다음 공격을 얼마나 빨리 끝내야 하는지 알려 줘요. 걸러 내기 도구는 이런 문장을 못 찾으니 사람이 읽어야 해요.

**문제 4. (검증)** 협력사가 "번들을 넣었는데 아무 경보도 없어요. 깨끗한가 봐요"라고 해요. 무엇을 먼저 의심할까요?

??? success "정답과 해설"
    **조용한 실패**&#8203;부터 의심해요. 8절의 `domain:value`처럼 기본 검사를 통과하지만 아무것도 걸리지 않는 패턴일 수 있어요. `--strict-types`로 검사하고, 받는 쪽 도구가 그 패턴 형식(STIX, Suricata 등)과 TLP 표시 방식(1.0/2.0)을 실제로 이해하는지, 알려진 양성 데이터(이번 실습의 pcap 같은 것)로 시험해 봐요.

**문제 5. (지표의 수명)** 10절에서 IP 지표는 0건, IP만 검색하면 엉뚱한 사이트가 걸렸어요. 공유하는 쪽과 받는 쪽은 각각 무엇을 해야 할까요?

??? success "정답과 해설"
    **공유하는 쪽**: IP에 포트·프로토콜을 묶고, 관찰 기간과 `valid_until`을 붙이고, 가능하면 도메인과 구조 지표를 함께 줘요. **받는 쪽**: 지표의 날짜와 유효 기간을 보고, 오래된 IP는 차단보다 **감시**&#8203;에 쓰고, 걸리면 SNI·DNS·포트로 맥락을 확인해요. 오탐이면 메모로 알려 줘요.

**문제 6. (목격 공유)** 우리도 그 서명에 걸렸다는 사실을 공유 모임에 알리고 싶지만, 회사 이름은 밝히고 싶지 않아요. 어떻게 할까요?

??? success "정답과 해설"
    STIX `sighting`에서 `where_sighted_refs`를 **비우면** 어느 조직에서 봤는지 밝히지 않고 "목격 1건"만 알릴 수 있어요(11절). 다만 `created_by_ref`가 우리 `identity`를 가리키면 누가 만들었는지는 보여요. 완전히 숨기려면 공유 모임이 대신 올려 주는 방식(익명 제출)이 있는지 확인해요. 회사 이름을 넣는다면 TLP:AMBER+STRICT처럼 좁은 표시를 붙여요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, stix2 3.0.2, stix2-validator 3.3.2, stix2-patterns 2.1.2, medallion 3.0.0, taxii2-client 2.3.0, PyMISP 3.0.0, tshark 4.2.2, Suricata 7.0.3. 실행 결과는 2026-12-14(KST)에 얻었습니다.
- FIRST, [Traffic Light Protocol (TLP) 2.0](https://www.first.org/tlp/). 확인: 2026-12-14.
- OASIS, [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html), [TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html). 확인: 2026-12-14.
- OASIS, [cti-stix-common-objects: TLP 2.0 확장 정의](https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications/tlp-2.0). 확인: 2026-12-14.
- OASIS, [cti-python-stix2 이슈 583(TLP 2.0 상수 요청)](https://github.com/oasis-open/cti-python-stix2/issues/583). 확인: 2026-12-14.
- OASIS, [medallion(TAXII 2.1 서버)](https://github.com/oasis-open/cti-taxii-server), [stix2-validator](https://github.com/oasis-open/cti-stix-validator). 확인: 2026-12-14.
- MISP Project, [misp-taxonomies(TLP, PAP)](https://github.com/MISP/misp-taxonomies), [misp-warninglists](https://github.com/MISP/misp-warninglists). 확인: 2026-12-14.
- National Council of ISACs, [Member ISACs](https://www.nationalisacs.org/member-isacs-3). 확인: 2026-12-14.
- CISA, [Frequently Asked Questions About ISAOs](https://www.cisa.gov/isao-faq). 확인: 2026-12-14.
- 바이라인네트워크, [KISA 맞춤형 위협 알림 시범 운영](https://byline.network/2026/08/5-444/)(2026-08). 확인: 2026-12-14.
- Australian Signals Directorate, [Join the Cyber Threat Intelligence Sharing service through Sentinel or Splunk Enterprise Security](https://www.cyber.gov.au/blog/join-the-cyber-threat-intelligence-sharing-service-through-sentinel-or-splunk-enterprise-security). 확인: 2026-12-14.
- Roll Call, [Cyber information sharing law stuck in Senate stalemate](https://rollcall.com/2026/10/09/cyber-information-sharing-law-stuck-in-senate-stalemate/)(2026-10-09). 확인: 2026-12-14.
- [Digital Forensics Discord Server](https://github.com/Digital-Forensics-Discord-Server). 확인: 2026-12-14.
- 이 시리즈의 [5.8강](protocol-reversing.md)(지표 만들기), [5.9강](lab-protocol-reversing.md)(Hz8qe 분석과 서명), [5.10강](investigator-opsec.md)(우리 정보 지키기, 고통의 피라미드).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습은 이 페이지의 스크립트로 직접 실행했습니다. 사례와 이름, 주소는 가상입니다.
