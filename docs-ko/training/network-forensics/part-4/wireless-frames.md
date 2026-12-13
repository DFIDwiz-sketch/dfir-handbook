---
title: "4.6강 — 802.11 프레임 읽기: 관리·제어·데이터 프레임, 주소 네 개와 ToDS/FromDS"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.6강 — 802.11 프레임 읽기: 관리·제어·데이터 프레임, 주소 네 개와 ToDS/FromDS { #wireless-frames }

!!! abstract "이번 회차의 범위"
    - 802.11 프레임의 생김새: 이더넷 머리를 대신하는 2계층 머리, **Frame Control** 필드(종류, 세부 종류, 플래그)
    - 프레임의 세 종류: **관리**(비컨, 프로브, 인증, 연결), **제어**(RTS, CTS, ACK), **데이터**. 각각 조사에서 어떤 가치가 있는지
    - 관리 프레임 보호(802.11w, PMF)로도 **보호할 수 없는** 프레임들, 태그 매개변수(SSID, 채널, RSN)
    - **ToDS/FromDS 비트와 주소 네 개**: 같은 MAC이 두 칸에 나오는 이유, 기기끼리의 통신이 **두 번** 잡히는 이유
    - WPA2-PSK의 키 구조(PSK → PMK → PTK, GTK)와 **4방향 핸드셰이크**, Wireshark·tshark로 복호화하기
    - 실습: 가짜 AP 채널에 고정해 잡은 40초 캡처에서 연결 과정 읽기, 키 없이 알 수 있는 것과 키로 푼 내용 비교, 키를 손으로 계산해 검증하기(직접 실행)
    - [주의] 핸드셰이크를 못 잡은 기기의 트래픽은 비밀번호가 있어도 풀리지 않아요(직접 확인)

!!! note "실습 환경과 표기"
    4.5강과 같이 이 작업 환경에는 **무선 카드가 없어요.** 실습 캡처는 파이썬 3.13, scapy 2.8.0, cryptography 51.0.1로 **실제 WPA2 키 계산과 CCMP 암호화를 거친** 802.11 프레임을 만들었고, 분석은 tshark·editcap·capinfos 4.2.2와 airdecap-ng 1.7로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-13 오후(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소·비밀번호는 모두 지어낸 것이에요.

## 1. 상황: 채널 11에 귀를 고정하다 { #situation }

**(가상 사례)** 4.5강에서 보안팀은 3층 조사 캡처에서 자산 목록에 없는 `CORP-WiFi`(채널 11, PSK, BSSID `b8:27:eb:5a:07:c3`)를 찾았어요. 그날(11월 18일) 정오 무렵, 보안팀은 두 번째 USB 어댑터를 **채널 11에 고정**하고 그 AP 근처에서 다시 잡기 시작했습니다. 아래는 그 캡처의 첫 40초(12:10:00~12:10:40 KST)예요.

오후에 탕비실 정수기 옆 콘센트에 꽂힌 작은 장비(Raspberry Pi)를 찾았고, 그 옆 게시판에는 "**네트워크 보안 점검 중: 임시 와이파이 비밀번호 `Welcome2CorpWiFi`**"라는 안내문이 붙어 있었어요. 장비의 `hostapd.conf`에도 같은 비밀번호가 있었습니다. 이번 회차에서는 802.11 프레임의 구조를 익힌 뒤, 이 비밀번호로 낮에 잡은 캡처를 풀어서 **누가 붙어서 무엇을 했는지** 확인해요.

## 2. 802.11 프레임의 생김새 { #frame-layout }

802.11은 **2계층 프레임 형식**이에요. 유선에서 이더넷 머리가 하던 일을 무선에서는 802.11 머리가 맡고, 그 안에 IP 패킷이 들어갑니다. 이 변환은 **무선 카드 드라이버**가 해요. 그래서 관리 모드에서 tcpdump나 Wireshark로 잡으면 드라이버가 이미 이더넷 모양으로 바꿔 준 뒤라, 그 트래픽이 무선을 탔다는 사실조차 알 수 없어요(4.5강 6.7절). **어떤 방식으로 잡은 캡처인지**가 해석을 바꾸는 이유예요.

모니터 모드 캡처에서 데이터 프레임 하나는 이렇게 생겼어요.

```text
[radiotap]  수신 정보: 채널, 속도, 신호 세기 (공중에는 없고 캡처 장비가 붙임)
[802.11 MAC 머리]
  Frame Control (2바이트)  ← 종류·세부 종류·플래그
  Duration/ID   (2바이트)
  Address 1     (6바이트)
  Address 2     (6바이트)
  Address 3     (6바이트)
  Sequence Control (2바이트)  ← 순서 번호(SN)와 조각 번호(FN)
  Address 4     (6바이트, ToDS와 FromDS가 모두 1일 때만)
  (QoS Control 2바이트, QoS 데이터일 때)
[보안 머리]  CCMP 머리 8바이트 (암호화된 경우)
[본문]  LLC/SNAP + IP 패킷 … (암호화된 경우 통째로 암호문)
[MIC 8바이트]  (CCMP)
[FCS 4바이트]  (카드가 넘겨줄 때만)
```

### 2.1 Frame Control { #frame-control }

맨 앞 2바이트인 **Frame Control**에 받는 쪽이 이 프레임을 어떻게 다룰지가 거의 다 들어 있어요.

| 필드 | 뜻 | Wireshark 필드 |
| --- | --- | --- |
| Type | 0 관리, 1 제어, 2 데이터 | `wlan.fc.type` |
| Subtype | 종류 안의 세부 종류(비컨, ACK, QoS 데이터 등) | `wlan.fc.subtype` |
| ToDS / FromDS | 프레임이 **어느 구간**을 지나는지(6절) | `wlan.fc.tods`, `wlan.fc.fromds`, 둘을 합친 `wlan.fc.ds` |
| More Fragments, Retry | 조각이 더 있음, 다시 보낸 프레임 | `wlan.fc.frag`, `wlan.fc.retry` |
| Power Management, More Data | 절전 모드 진입, AP에 쌓인 데이터가 더 있음 | `wlan.fc.pwrmgt`, `wlan.fc.moredata` |
| Protected | 본문이 **암호화됨** | `wlan.fc.protected` |
| +HTC/Order | 확장 제어 필드 있음 | `wlan.fc.order` |

Wireshark는 종류와 세부 종류를 합친 `wlan.fc.type_subtype`을 제공해요. 조사에서 자주 쓰는 값은 이래요.

| 종류 | 세부 종류 | `wlan.fc.type_subtype` |
| --- | --- | --- |
| 관리 | 연결 요청 / 응답 | `0x0000` / `0x0001` |
| 관리 | 프로브 요청 / 응답 | `0x0004` / `0x0005` |
| 관리 | 비컨 | `0x0008` |
| 관리 | 연결 해제(Disassociation) | `0x000a` |
| 관리 | 인증 / 인증 해제(Deauthentication) | `0x000b` / `0x000c` |
| 관리 | 액션 | `0x000d` |
| 제어 | RTS / CTS / ACK | `0x001b` / `0x001c` / `0x001d` |
| 데이터 | 데이터 / Null / QoS 데이터 / QoS Null | `0x0020` / `0x0024` / `0x0028` / `0x002c` |

Info 열 끝의 `Flags=.p.....T` 같은 표시는 플래그를 한 글자씩 보여 줘요. 플래그 바이트의 높은 비트부터 Order, **Protected(`p`)**, More Data, Power Mgmt, Retry, More Fragments, **FromDS(`F`)**, **ToDS(`T`)** 순서이고, 꺼진 비트는 `.`으로 표시돼요. `.p.....T`는 "암호화됨, 기기에서 AP로"라는 뜻이에요.

## 3. 관리 프레임 { #management }

관리 프레임은 이름 그대로 무선망을 **운영**하는 프레임이에요. AP가 자기 이름과 능력을 알리는 비컨, 기기가 아는 망을 찾는 프로브 요청, 붙고 떨어지는 인증·연결·인증 해제·연결 해제가 여기에 속해요. 누가 AP에 붙을 수 있고 계속 붙어 있을지를 정하므로, 해당 BSS에 붙었거나 붙으려는 기기와 관련 있어요.

조사에서 관리 프레임이 중요한 이유는 이래요.

- **보통 암호화되지 않아요.** 내용이 없어도 누가 언제 어떤 망에 붙었다 떨어졌는지가 남아요.
- **위치를 좁힐 수 있어요.** 여러 지점에서 잰 신호 세기나 직접 돌아다니며 그린 신호 지도로 AP와 기기의 위치를 추정해요.
- **공격자도 읽어요.** 망이 어떤 보안 방식과 속도를 지원하는지가 비컨과 프로브 응답에 다 있어요.
- **공격자가 위조해요.** 인증 해제 프레임을 위조해 기기를 떨어뜨리거나, 비컨을 흉내 내 가짜 AP를 만드는 공격이 모두 관리 프레임을 이용해요(4.7강).

### 3.1 보호할 수 없는 관리 프레임 { #pmf-limits }

802.11w(PMF, Protected Management Frames)는 일부 관리 프레임에 암호화나 무결성 검사를 더해요. 하지만 **연결 전과 4방향 핸드셰이크 도중에 쓰는 프레임은 아직 키가 없으니 보호할 수 없어요.** 802.11w로도 보호되지 않는 세부 종류는 이래요.

- 비컨, 프로브 요청, 프로브 응답
- 인증, 연결 요청, 연결 응답
- ATIM(애드혹 절전 알림), 스펙트럼 관리 액션 프레임

PMF가 지키는 것은 **연결된 뒤의** 인증 해제·연결 해제, 그리고 "강건한(robust)" 액션 프레임이에요. 그래서 PMF를 켜면 4.7강의 인증 해제 위조 공격이 어려워지지만, 비컨을 흉내 내는 가짜 AP는 여전히 가능해요. 10절의 보충도 함께 보세요.

### 3.2 SSID와 태그 매개변수 { #tags }

비컨과 프로브 응답 같은 관리 프레임 본문은 **고정 필드**(타임스탬프, 비컨 간격, 능력 정보) 뒤에 **태그 매개변수**가 이어져요. 태그 하나는 `번호(1바이트) + 길이(1바이트) + 값` 구조라, 모르는 태그를 만나도 건너뛸 수 있어요.

| 태그 번호 | 이름 | 조사에서 보는 것 |
| --- | --- | --- |
| 0 | SSID | 망 이름. 숨긴 망은 길이 0 또는 0으로 채운 값(4.5강) |
| 1, 50 | Supported Rates, Extended Supported Rates | 지원 속도. 장비 종류를 짐작하는 단서 |
| 3 | DS Parameter Set | **현재 채널** |
| 5 | TIM | 비컨에만. 절전 중인 기기에 쌓인 데이터 표시 |
| 7 | Country | 국가 코드와 허용 채널·출력 |
| 45, 61 / 191 / 255 | HT / VHT / 확장(HE·EHT) | 802.11n/ac/ax/be 능력 |
| **48** | **RSN** | **보안 방식**: 그룹·쌍 암호(CCMP 등), 키 관리(PSK, 802.1X, SAE), PMF 지원·필수 |
| 221 | Vendor Specific | 제조사 확장: 옛 WPA(1), WPS, WMM 등 |

비컨은 보통 **102.4ms마다**(1초에 약 10번) 나가서 캡처에서 가장 흔한 프레임이에요. SSID를 숨겨도 연결 과정의 프로브 응답과 연결 요청에 이름이 평문으로 들어가므로, 숨기기는 보안 기능이 아니에요(4.5강 6.5절). 공격자는 인증 해제 프레임을 위조해 기기를 잠깐 떨어뜨린 뒤 다시 붙는 과정을 엿듣는 식으로 이름을 알아내기도 해요.

비컨의 고정 필드 중 **타임스탬프(TSF)**는 AP 무선부의 마이크로초 단위 타이머예요. 보통 무선이 켜진 뒤로 계속 늘어나서, 장비가 **언제 켜졌는지** 짐작하는 단서가 됩니다. 다만 장비와 드라이버에 따라 다시 맞춰지거나 바뀔 수 있으니, 다른 기록과 맞춰 보는 용도로만 써요.

## 4. 제어 프레임: 공중을 나눠 쓰는 규칙 { #control }

**비유: 무전기로 하는 회의.** 유선 이더넷은 모두가 한 방에 앉아 이야기하는 회의와 같아요. 말하면서 들을 수 있으니, 동시에 말을 시작하면 바로 알아차리고 잠깐 멈췄다 다시 해요(CSMA/CD, 충돌 **감지**). 무선은 **무전기**예요. 말하는 동안에는 남의 말을 못 듣고, 방 반대편 사람(AP에는 들리지만 나에게는 안 들리는 기기, "숨은 노드" 문제)의 목소리는 애초에 안 들려요. 그래서 **말하기 전에 허락을 받고, 다 들었으면 "받았음"이라고 답하는** 규칙을 써요(CSMA/CA, 충돌 **회피**).

이 규칙에 쓰는 것이 제어 프레임이에요.

- **RTS(Request to Send)**: "지금부터 이만큼 보낼게요." 받는 쪽(RA)과 보내는 쪽(TA) 주소가 있어요.
- **CTS(Clear to Send)**: "보내세요." 주소는 **받는 쪽(RA) 하나**뿐이에요. 이걸 들은 주변 기기는 그동안 조용히 해요.
- **ACK**: "받았어요." 역시 **RA 하나**뿐이에요. 유니캐스트 프레임마다 바로 뒤에 붙어요. 브로드캐스트는 ACK가 없어요.

제어 프레임은 **암호화되지 않고**, 특정 SSID나 BSSID에 속하지 않고 **채널 단위**로 오가요. 그 채널을 쓰는 모든 기기와 AP가 함께 지키는 규칙이기 때문이에요. 내용 자체의 증거 가치는 낮지만, 채널 혼잡, RTS/CTS를 남용하는 서비스 거부 같은 **다른 활동의 흔적**을 보여 줘요. ACK와 CTS에는 보낸 쪽 주소가 없어서, Wireshark의 Source 열이 비어 있는 것도 이 때문이에요.

## 5. 데이터 프레임과 단 하나의 보호 비트 { #data }

데이터 프레임이 무선망의 존재 이유예요. 본문에 LLC/SNAP 머리와 IP 패킷이 들어가고, 대부분의 네트워크 포렌식 작업이 결국 여기에 모여요. 요즘은 대부분 **QoS 데이터**(`0x0028`)로 보내요. 이 회차의 실습 캡처는 단순하게 만들려고 일반 데이터(`0x0020`)로 만들었으니, 실제 캡처에서는 두 값을 함께 거르세요(`wlan.fc.type == 2`).

데이터 프레임은 암호화될 수 있는 **유일한 프레임 종류**예요(PMF로 보호하는 관리 프레임은 예외). 그런데 머리에는 "암호화됨"을 뜻하는 **Protected 비트 하나**만 있어요. 이 비트만으로는 WEP인지 WPA(TKIP)인지 WPA2·WPA3(CCMP·GCMP)인지 알 수 없어서, 보안 방식은 **비컨과 프로브 응답의 RSN 태그**(옛 WPA는 221번 제조사 태그)로 판단해요. 아주 오래된 도구 중에는 보호 비트가 켜진 프레임을 모두 WEP로 표시하는 것도 있으니, 그런 도구는 최신 도구로 바꾸세요.

!!! tip "보안 머리로 짐작하기"
    보호 비트 바로 뒤의 보안 머리에도 단서가 있어요. WEP는 4바이트 IV, TKIP와 CCMP는 **ExtIV 비트(4번째 바이트의 0x20)**가 켜진 8바이트 머리를 써요. Wireshark는 CCMP 머리를 `CCMP parameters`로 풀어 보여 주고, 그 안의 **PN(패킷 번호)**은 보내는 쪽과 키마다 1씩 늘어나요. 그래도 정확한 판단은 RSN 태그로 해요.

## 6. ToDS/FromDS와 주소 네 개 { #addresses }

### 6.1 AP는 프레임을 "다시 써서" 전달해요 { #reframing }

**비유: 회사 우편실.** 같은 BSS의 두 기기는 서로 직접 주고받지 않아요. A가 B에게 보내는 편지는 먼저 **우편실(AP)**로 가고, 우편실이 **새 봉투에 옮겨 담아** B에게 보내요. 그래서 공중에는 같은 편지가 **두 번** 지나갑니다. 한 번은 A → AP 구간(**ToDS**: 분배 시스템 쪽으로), 한 번은 AP → B 구간(**FromDS**: 분배 시스템에서)이에요. 봉투를 바꿀 때 주소 칸의 내용도 바뀌어요.

**비유가 안 맞는 곳.** 진짜 우편실은 원래 편지를 그대로 옮기지만, AP는 **암호화도 다시 해요.** A → AP 구간은 A의 키로, AP → B 구간은 B의 키로 암호화하므로 공중의 두 암호문은 전혀 달라 보여요. 키 없이는 같은 내용인지조차 모를 수 있어요.

관리 모드로 B에서 잡으면 이 ICMP 요청은 평범하게 한 번 보이고, 보낸 A가 무선 기기라는 것도 알 수 없어요. 모니터 모드로 잡으면 **두 구간이 모두 잡혀서** 패킷이 중복된 것처럼 보여요. ToDS/FromDS를 보지 않으면 "같은 패킷이 두 번 왔다"고 잘못 해석하기 쉬워요.

### 6.2 주소 칸의 의미 { #address-table }

802.11 머리에는 주소 칸이 **항상 세 개 이상** 있고, AP끼리 프레임을 넘기는 WDS(메시 등)에서는 네 개를 써요. 각 칸에 무엇이 들어가는지는 **ToDS와 FromDS 비트가 정해요.** 같은 칸 번호라도 상황에 따라 뜻이 다르니, 칸 번호가 아니라 **뜻(RA, TA, DA, SA, BSSID)**으로 생각하세요.

| ToDS | FromDS | `wlan.fc.ds` | 상황 | Address 1 | Address 2 | Address 3 | Address 4 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 0 | `0x00` | 관리·제어 프레임, IBSS(애드혹) | DA | SA | BSSID | 없음 |
| 1 | 0 | `0x01` | 기기 → AP | **BSSID**(=RA) | SA(=TA) | DA | 없음 |
| 0 | 1 | `0x02` | AP → 기기 | DA(=RA) | **BSSID**(=TA) | SA | 없음 |
| 1 | 1 | `0x03` | AP → AP(WDS, 메시) | RA | TA | DA | SA |

- **RA/TA**(받는 무선, 보내는 무선)는 **이번 구간**을 실제로 주고받는 무선 장치예요. ACK는 TA에게 돌아가요.
- **DA/SA**(최종 목적지, 처음 보낸 곳)는 **끝과 끝**이에요. IP 패킷의 출발지·목적지에 해당하는 2계층 주소예요.
- AP가 자기 자신과 통신하면(예: AP의 로그인 페이지) **같은 MAC이 두 칸에** 나와요. AP → 기기면 AP의 MAC이 Address 2(BSSID=TA)와 Address 3(SA)에, 기기 → AP면 Address 1(BSSID=RA)과 Address 3(DA)에 있어요. 유선에서는 볼 일이 없는 모습이라 처음에는 헷갈려요.

Wireshark는 칸 번호 대신 뜻으로 된 필드를 만들어 줘요: `wlan.ra`, `wlan.ta`, `wlan.da`, `wlan.sa`, `wlan.bssid`, 그리고 어느 칸이든 맞추는 `wlan.addr`. 필터와 열에는 이 이름을 쓰세요.

## 7. 관리 모드와 모니터 모드, 그리고 복호화 { #decryption }

### 7.1 무엇이 보이나 { #what-you-see }

- **관리 모드**: 망에 붙은(비밀번호를 아는) 기기에서 잡은 것이라, 드라이버가 암호를 푼 뒤의 **이더넷 모양** 트래픽이 보여요. 802.11 머리, 관리·제어 프레임은 보이지 않아요.
- **모니터 모드, 키 없음**: 모든 프레임이 보이지만 암호화된 데이터 프레임은 Wireshark에 그냥 `Data`로만 나와요. 알 수 있는 것은 **주소, 시각, 크기, 방향**뿐이에요. 그것만으로도 꽤 많이 짐작할 수 있어요(8.5절).
- **모니터 모드, 키 있음**: 나중에라도 비밀번호(PSK)나 PMK를 얻으면, 그때 잡아 둔 캡처를 풀 수 있어요. 그래서 공격자는 키 없이도 캡처를 **보관해 두고**, 비밀번호를 추측·사회공학 등으로 얻은 뒤에 풀기도 해요. 조사자에게도 똑같이 적용돼요. 이번 사건처럼 장비를 압수해 설정 파일에서 비밀번호를 얻으면 낮에 잡은 캡처를 풀 수 있어요.
- **모니터 모드, 암호 없는 망**: 내용까지 그대로 보여요. 802.11 머리와 IP 이상의 계층을 함께 볼 수 있어요.

### 7.2 WPA2-PSK의 키 구조 { #key-hierarchy }

```text
비밀번호(PSK, 8~63자) + SSID
   │ PBKDF2-HMAC-SHA1, 4096회
   ▼
PMK (256비트)  ← WPA2-PSK에서는 그 망의 모든 기기가 같음
   │ + AP 주소 + 기기 주소 + ANonce(AP 난수) + SNonce(기기 난수)
   │   (4방향 핸드셰이크에서 교환)
   ▼
PTK = KCK(핸드셰이크 MIC용) | KEK(GTK 전달용) | TK(데이터 암호화용)   ← 기기와 연결마다 다름

GTK (그룹 키) : AP가 정해서 핸드셰이크 3번째 메시지에 KEK로 감싸 보냄. 브로드캐스트·멀티캐스트용, 모든 기기가 같음
```

PMK는 핸드셰이크에서 만들어지는 게 아니라 **비밀번호와 SSID만으로** 정해져요. 핸드셰이크에서 새로 만드는 것은 **PTK**이고, 여기에 두 난수가 들어가요. 그래서 비밀번호를 알아도 **그 기기의 핸드셰이크(난수)를 잡지 못했으면 그 기기의 TK를 계산할 수 없어요.** 4방향 핸드셰이크는 이렇게 흘러가요.

| 메시지 | 방향 | 내용 | Key Information(이번 실습) |
| --- | --- | --- | --- |
| M1 | AP → 기기 | ANonce | `0x008a` |
| M2 | 기기 → AP | SNonce, 기기의 RSN 태그, **MIC**(KCK로 계산) | `0x010a` |
| M3 | AP → 기기 | ANonce, RSN 태그와 **GTK**(KEK로 암호화), MIC, 키 설치 지시 | `0x13ca` |
| M4 | 기기 → AP | 확인, MIC | `0x030a` |

M2의 MIC는 KCK로 계산하므로, 비밀번호 후보를 하나씩 넣어 MIC가 맞는지 보면 **오프라인으로 비밀번호를 추측**할 수 있어요. 이것이 WPA2-PSK 공격의 핵심이고 4.7강에서 다뤄요. 이번 실습 8.7절에서는 같은 계산으로 압수한 비밀번호가 맞는지 확인해요.

### 7.3 Wireshark와 tshark로 풀기 { #wireshark-keys }

- **Wireshark**: Edit → Preferences → Protocols → IEEE 802.11 → "Enable decryption" 확인 → Decryption keys의 Edit에서 키 추가.
  - `wpa-pwd`: `비밀번호:SSID` 형식(예: `Welcome2CorpWiFi:CORP-WiFi`). Wireshark가 PMK를 계산해요.
  - `wpa-psk`: PMK 64자리 16진수. SSID를 몰라도 되고, 비밀번호 대신 PMK만 알려 줄 때 써요.
- **tshark**: 같은 설정을 명령줄에서 줘요.

```sh
tshark -r 캡처.pcap -o wlan.enable_decryption:TRUE \
  -o 'uat:80211_keys:"wpa-pwd","비밀번호:SSID"'
```

- **airdecap-ng**(aircrack-ng 묶음): 푼 결과를 802.11 머리를 뗀 **이더넷 모양 pcap**으로 따로 저장해요. 다른 도구(Zeek, NetworkMiner 등)에 넘기기 좋아요.

Wireshark 공식 안내는 복호화하려는 세션의 **핸드셰이크 네 메시지가 모두 있어야** 한다고 말하고, `eapol` 필터로 찾아보라고 권해요.

## 8. 실습: 가짜 AP 채널 11 캡처 읽기 { #lab }

### 8.1 실습 데이터 { #lab-data }

??? note "실습 데이터의 구성(답)"
    - 가짜 AP `CORP-WiFi`, BSSID `b8:27:eb:5a:07:c3`, 채널 11, WPA2-PSK(CCMP), PMF 없음, AP 주소 10.66.0.1
    - 회사 노트북 V1 `00:23:4a:11:22:33`(4.5강의 그 노트북, 10.66.0.23), 다른 노트북 V2 `00:23:4a:55:66:77`(10.66.0.24)
    - V2가 +2.31초에, V1이 +10.52초에 붙음(프로브 → 인증 → 연결 → 4방향 핸드셰이크)
    - V1이 AP의 "로그인 페이지"를 열고 회사 계정을 넣음. 그 뒤 V1이 V2에 ping 두 번

??? example "mk46.py (실습 캡처 만들기, scapy와 cryptography 필요)"
    ```python
    #!/usr/bin/env python3
    """mk46.py (lab 4.6, hypothetical case): a fixed-channel (11) monitor-mode capture of the unknown
    'CORP-WiFi' AP from lesson 4.5. Two laptops join it with WPA2-PSK (real 4-way handshake, real CCMP),
    one opens a login page on the AP and pings the other.
    Usage: python3 mk46.py OUTDIR   (needs scapy and cryptography)"""
    import sys, os, random, struct, hmac, hashlib
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Auth, Dot11AssoReq,
                           Dot11AssoResp, Dot11Elt, Dot11EltRates, Dot11EltDSSSet, Dot11EltRSN, AKMSuite,
                           RSNCipherSuite, IP, TCP, ICMP, ARP, PcapWriter, raw)

    random.seed(46)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    SSID, PASS = b'CORP-WiFi', b'Welcome2CorpWiFi'    # as found in the seized device's hostapd.conf
    AP = 'b8:27:eb:5a:07:c3'
    V1, V2 = '00:23:4a:11:22:33', '00:23:4a:55:66:77'
    IP_AP, IP_V1, IP_V2 = '10.66.0.1', '10.66.0.23', '10.66.0.24'
    T0 = 1794971400.0                                  # 2026-11-18 03:10:00 UTC = 12:10 KST
    TSF0 = 10032400000                                 # AP's TSF timer (microseconds since its radio came up) at T0
    mac = lambda m: bytes.fromhex(m.replace(':', ''))

    # ---------- WPA2-PSK key hierarchy ----------
    PMK = hashlib.pbkdf2_hmac('sha1', PASS, SSID, 4096, 32)
    def prf(key, label, data, nbytes):
        out, i = b'', 0
        while len(out) < nbytes:
            out += hmac.new(key, label + b'\x00' + data + bytes([i]), hashlib.sha1).digest()
            i += 1
        return out[:nbytes]
    def ptk(aa, spa, anonce, snonce):
        a, s = mac(aa), mac(spa)
        data = min(a, s) + max(a, s) + min(anonce, snonce) + max(anonce, snonce)
        p = prf(PMK, b'Pairwise key expansion', data, 48)
        return p[:16], p[16:32], p[32:48]                 # KCK, KEK, TK

    RSN_IE = bytes.fromhex('30140100000fac040100000fac040100000fac020000')   # CCMP / CCMP / PSK, no PMF
    GTK = bytes(random.getrandbits(8) for _ in range(16))

    def eapol_key(info, replay, nonce, mic_key=None, data=b''):
        body = struct.pack('!BHHQ', 2, info, 16, replay) + nonce + b'\0' * 16 + b'\0' * 8 + b'\0' * 8 + b'\0' * 16 + struct.pack('!H', len(data)) + data
        frame = struct.pack('!BBH', 2, 3, len(body)) + body
        if mic_key:
            mic = hmac.new(mic_key, frame, hashlib.sha1).digest()[:16]
            frame = frame[:81] + mic + frame[97:]
        return frame

    SNAP = lambda ethertype: b'\xaa\xaa\x03\x00\x00\x00' + struct.pack('!H', ethertype)

    # ---------- frame helpers ----------
    pkts = []
    def emit(t, frame, dbm):
        p = RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=2, ChannelFrequency=2462,
                     ChannelFlags=0x00a0, dBm_AntSignal=dbm + random.randint(-2, 2)) / frame
        p.time = t
        pkts.append(p)
    SIG = {AP: -41, V1: -55, V2: -63}
    seqs = {}
    def sc(m):
        seqs[m] = (seqs.get(m, random.randint(0, 3000)) + 1) % 4096
        return seqs[m] << 4
    def ack(t, ra):
        emit(t + 0.00004, Dot11(type=1, subtype=13, addr1=ra), -50)

    def mgmt(t, sub, a1, a2, body):
        emit(t, Dot11(type=0, subtype=sub, addr1=a1, addr2=a2, addr3=AP, SC=sc(a2)) / body, SIG[a2])
        if a1 != 'ff:ff:ff:ff:ff:ff':
            ack(t, a2)

    pn = {}
    def data(t, src, dst, payload, key, ds, rts=False, keyid=0):
        """One 802.11 data frame. ds='to' (station -> AP) or 'from' (AP -> station). Encrypts with CCMP."""
        if ds == 'to':
            a1, a2, a3, fc = AP, src, dst, 0x01
        else:
            a1, a2, a3, fc = dst, AP, src, 0x02
        tx = a2
        pn[(tx, a1)] = pn.get((tx, a1), 0) + 1
        p = pn[(tx, a1)]
        seq = sc(tx)
        hdr = bytes([0x08, fc | 0x40]) + struct.pack('<H', 0) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', seq)
        aad = bytes([0x08, fc | 0x40]) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', seq & 0x000f)
        pnb = p.to_bytes(6, 'big')
        nonce = b'\x00' + mac(a2) + pnb
        ccmp_hdr = bytes([pnb[5], pnb[4], 0, 0x20 | (keyid << 6), pnb[3], pnb[2], pnb[1], pnb[0]])
        enc = AESCCM(key, tag_length=8).encrypt(nonce, payload, aad)
        if rts:
            emit(t - 0.0004, Dot11(type=1, subtype=11, addr1=a1, addr2=a2), SIG[a2])
            emit(t - 0.0002, Dot11(type=1, subtype=12, addr1=a2), SIG[a1] if a1 in SIG else -50)
        emit(t, Dot11(hdr) / (ccmp_hdr + enc), SIG[tx])
        if a1 != 'ff:ff:ff:ff:ff:ff':                         # group-addressed frames are never ACKed
            ack(t, tx)

    def eapol_frame(t, src, dst, eap, ds):
        fc = 0x01 if ds == 'to' else 0x02
        a1, a2, a3 = (AP, src, AP) if ds == 'to' else (dst, AP, AP)
        hdr = bytes([0x08, fc]) + struct.pack('<H', 0) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (SNAP(0x888e) + eap), SIG[a2])
        ack(t, a2)

    def ies():
        return (Dot11Elt(ID='SSID', info=SSID) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]) /
                Dot11EltDSSSet(channel=11) / Dot11Elt(ID=48, info=RSN_IE[2:]))

    def join(t, sta):
        """Probe, open authentication, association, 4-way handshake. Returns (TK, end time)."""
        mgmt(t, 4, AP, sta, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=SSID) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
        mgmt(t + 0.002, 5, sta, AP, Dot11ProbeResp(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100, cap='ESS+privacy') / ies())
        mgmt(t + 0.010, 11, AP, sta, Dot11Auth(algo=0, seqnum=1, status=0))
        mgmt(t + 0.012, 11, sta, AP, Dot11Auth(algo=0, seqnum=2, status=0))
        mgmt(t + 0.020, 0, AP, sta, Dot11AssoReq(cap='ESS+privacy', listen_interval=10) / Dot11Elt(ID='SSID', info=SSID) /
             Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]) / Dot11Elt(ID=48, info=RSN_IE[2:]))
        mgmt(t + 0.023, 1, sta, AP, Dot11AssoResp(cap='ESS+privacy', status=0, AID=random.randint(1, 20)) /
             Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
        anonce = bytes(random.getrandbits(8) for _ in range(32))
        snonce = bytes(random.getrandbits(8) for _ in range(32))
        kck, kek, tk = ptk(AP, sta, anonce, snonce)
        eapol_frame(t + 0.030, AP, sta, eapol_key(0x008a, 1, anonce), 'from')
        eapol_frame(t + 0.034, sta, AP, eapol_key(0x010a, 1, snonce, kck, RSN_IE), 'to')
        kd = RSN_IE + bytes([0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]) + GTK
        kd += b'\xdd' + b'\0' * ((8 - (len(kd) + 1) % 8) % 8)
        eapol_frame(t + 0.038, AP, sta, eapol_key(0x13ca, 2, anonce, kck, aes_key_wrap(kek, kd)), 'from')
        eapol_frame(t + 0.042, sta, AP, eapol_key(0x030a, 2, b'\0' * 32, kck), 'to')
        return tk, t + 0.05

    # ---------- the capture ----------
    t = T0
    while t < T0 + 40:                                         # beacons
        emit(t, Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff', addr2=AP, addr3=AP, SC=sc(AP)) /
             Dot11Beacon(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100, cap='ESS+privacy') / ies(), SIG[AP])
        t += 0.1024

    TK = {}
    TK[V2], _ = join(T0 + 2.31, V2)
    TK[V1], t = join(T0 + 10.52, V1)

    L = lambda pkt: SNAP(0x0800) + raw(pkt)
    # V1 asks who 10.66.0.1 is, then opens the "login page" on the AP itself
    t += 0.3
    data(t, V1, 'ff:ff:ff:ff:ff:ff', SNAP(0x0806) + raw(ARP(op=1, hwsrc=V1, psrc=IP_V1, pdst=IP_AP)), TK[V1], 'to')
    # the AP repeats the broadcast to every station, encrypted with the group key (GTK, key ID 1)
    data(t + 0.0012, V1, 'ff:ff:ff:ff:ff:ff', SNAP(0x0806) + raw(ARP(op=1, hwsrc=V1, psrc=IP_V1, pdst=IP_AP)), GTK, 'from', keyid=1)
    data(t + 0.003, AP, V1, SNAP(0x0806) + raw(ARP(op=2, hwsrc=AP, psrc=IP_AP, hwdst=V1, pdst=IP_V1)), TK[V1], 'from')
    sp, s, a = 51022, 1000, 9000
    def tcp(t, flags, payload=b'', up=True, rts=False):
        global s, a
        if up:
            pkt = IP(src=IP_V1, dst=IP_AP, id=random.randint(1, 65535)) / TCP(sport=sp, dport=80, flags=flags, seq=s, ack=a if 'A' in flags else 0, window=64240) / payload
            data(t, V1, AP, L(pkt), TK[V1], 'to')
            s += len(payload) + (1 if 'S' in flags or 'F' in flags else 0)
        else:
            pkt = IP(src=IP_AP, dst=IP_V1, id=random.randint(1, 65535)) / TCP(sport=80, dport=sp, flags=flags, seq=a, ack=s, window=64240) / payload
            data(t, AP, V1, L(pkt), TK[V1], 'from', rts=rts)
            a += len(payload) + (1 if 'S' in flags or 'F' in flags else 0)
    t += 0.5
    tcp(t, 'S'); tcp(t + 0.004, 'SA', up=False); tcp(t + 0.006, 'A')
    tcp(t + 0.010, 'PA', b'GET / HTTP/1.1\r\nHost: 10.66.0.1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: text/html\r\n\r\n')
    page = ('<html><head><title>CORP-WiFi Sign-in</title></head><body><h2>CORP-WiFi</h2>'
            '<p>Network security update. Sign in again with your company account.</p>'
            '<form method="post" action="/login"><input name="username"><input name="password" type="password">'
            '<button>Sign in</button></form>' + '<!-- pad -->' * 40 + '</body></html>').encode()
    tcp(t + 0.016, 'PA', b'HTTP/1.1 200 OK\r\nServer: lighttpd\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n' % len(page) + page, up=False, rts=True)
    tcp(t + 0.020, 'A')
    t += 9.4                                                   # the user types for a few seconds
    body = b'username=dwkang&password=Sales%232026%21'
    tcp(t, 'PA', b'POST /login HTTP/1.1\r\nHost: 10.66.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    tcp(t + 0.005, 'PA', b'HTTP/1.1 302 Found\r\nLocation: http://10.66.0.1/ok\r\nContent-Length: 0\r\n\r\n', up=False)
    tcp(t + 0.008, 'FA'); tcp(t + 0.010, 'FA', up=False); tcp(t + 0.012, 'A')

    # V1 pings V2 through the AP: each packet crosses the air twice
    t += 2.0
    for i in range(2):
        req = IP(src=IP_V1, dst=IP_V2) / ICMP(type=8, id=0x4401, seq=i + 1) / (b'abcdefghijklmnopqrstuvwabcdefghi')
        rep = IP(src=IP_V2, dst=IP_V1) / ICMP(type=0, id=0x4401, seq=i + 1) / (b'abcdefghijklmnopqrstuvwabcdefghi')
        data(t, V1, V2, L(req), TK[V1], 'to')
        data(t + 0.0015, V1, V2, L(req), TK[V2], 'from')
        data(t + 0.0040, V2, V1, L(rep), TK[V2], 'to')
        data(t + 0.0055, V2, V1, L(rep), TK[V1], 'from')
        t += 1.0

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/rogue-ch11_monitor.pcap', linktype=127, sync=True)
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'frames')
    ```

```sh
cd ~/lab46                    # mk46.py와 verify46.py를 여기에 둬요
python3 mk46.py data          # scapy와 cryptography가 있는 파이썬으로
md5sum data/*.pcap
capinfos data/rogue-ch11_monitor.pcap
```

**(직접 실행 결과)** 두 번 실행해도 같은 파일이 나왔어요.

```text
476 frames
fb5a22d2ff03b9d18a763396d9dc6610  data/rogue-ch11_monitor.pcap
File type:           Wireshark/tcpdump/... - pcap
Number of packets:   476
Capture duration:    39.936025 seconds
First packet time:   2026-11-18 03:10:00.000000
Last packet time:    2026-11-18 03:10:39.936025
```

capinfos는 UTC로 보여 줘요. 12:10 KST에 시작한 캡처예요.

### 8.2 프레임 종류별로 세기 { #frame-census }

```sh
tshark -r data/rogue-ch11_monitor.pcap -T fields -e wlan.fc.type -e wlan.fc.type_subtype -e _ws.col.Info \
  | awk -F'\t' '{split($3,a,","); print $1"\t"$2"\t"a[1]}' | sed -E 's/ +SN=.*//' | sort | uniq -c | sort -k3
```

**(직접 실행 결과)**

```text
      2 0	0x0000	Association Request
      2 0	0x0001	Association Response
      2 0	0x0004	Probe Request
      2 0	0x0005	Probe Response
    391 0	0x0008	Beacon frame
      4 0	0x000b	Authentication
      1 1	0x001b	Request-to-send
      1 1	0x001c	Clear-to-send
     41 1	0x001d	Acknowledgement
     22 2	0x0020	Data
      2 2	0x0020	Key (Message 1 of 4)
      2 2	0x0020	Key (Message 2 of 4)
      2 2	0x0020	Key (Message 3 of 4)
      2 2	0x0020	Key (Message 4 of 4)
```

- 476개 중 391개(82%)가 **비컨**이에요. 40초 동안 102.4ms마다 하나씩이니 딱 맞아요.
- 프로브·인증·연결·핸드셰이크가 **두 벌**이니 두 기기가 붙었어요.
- EAPOL(핸드셰이크)은 Wireshark가 `Key (Message n of 4)`로 따로 보여 주지만, 802.11로는 **데이터 프레임**이에요(종류 2).
- 데이터 프레임은 22개뿐이고 모두 암호화돼 있어요. 다음 절에서 하나씩 봐요.
- RTS와 CTS는 한 쌍뿐이에요(166, 167번). AP가 큰 데이터 프레임(168번, 956바이트)을 보내기 직전에 "보낼게요 / 보내세요"를 주고받았어요. CTS에는 RA만 있어서 Source 열이 비어 있어요(`tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number>=166 && frame.number<=169'`).

```text
  166  11.385600 RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (TA) → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 31 Request-to-send, Flags=........
  167  11.385800              → RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (RA) 802.11 25 Clear-to-send, Flags=........
  168  11.386000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 956 Data, SN=536, FN=0, Flags=.p....F.
  169  11.386040              → RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (RA) 802.11 25 Acknowledgement, Flags=........
```

### 8.3 비컨의 태그 읽기 { #lab-beacon }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number==1' -O wlan.mgt
tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number<=2' -T fields -e frame.time_epoch -e wlan.fixed.timestamp
```

**(직접 실행 결과, 일부)**

```text
    Fixed parameters (12 bytes)
        Timestamp: 10032400000
        Beacon Interval: 0.102400 [Seconds]
        Capabilities Information: 0x0011
            .... .... .... ...1 = ESS capabilities: Transmitter is an AP
            .... .... ...1 .... = Privacy: Data confidentiality required
    Tagged parameters (46 bytes)
        Tag: SSID parameter set: "CORP-WiFi"
        Tag: Supported Rates 1(B), 2(B), 5.5(B), 11(B), 6, 9, 12, 18, [Mbit/sec]
        Tag: DS Parameter set: Current Channel: 11
        Tag: RSN Information
            Group Cipher Suite: 00:0f:ac (Ieee 802.11) AES (CCM)
            Pairwise Cipher Suite List 00:0f:ac (Ieee 802.11) AES (CCM)
            Auth Key Management (AKM) List 00:0f:ac (Ieee 802.11) PSK
            RSN Capabilities: 0x0000

1794971400.000000000	10032400000
1794971400.102400000	10032502400
```

- RSN 태그: 암호는 CCMP, 키 관리는 **PSK**, RSN Capabilities `0x0000`이니 **PMF를 지원하지도 요구하지도 않아요.** 인증 해제 위조에 그대로 노출된 AP예요(4.7강).
- 능력 정보의 Privacy 비트와 RSN 태그가 함께 "WPA2"를 말해요. Privacy 비트만 보면 WEP와 구분이 안 돼요.
- **타임스탬프(TSF)** `10032400000`µs는 약 2시간 47분 12초예요. 이 AP의 무선이 12:10에서 그만큼 전, 즉 **09:22 KST쯤** 켜졌다는 뜻이에요. 출근 시간 무렵 누군가 장비를 꽂았다는 가설을 세우고, 출입 기록·CCTV와 맞춰 볼 수 있어요. TSF는 장비에 따라 다시 맞춰질 수 있으니 결론이 아니라 **가설의 출발점**이에요.

### 8.4 한 기기의 연결 과정 { #lab-join }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'wlan.addr==00:23:4a:11:22:33 && frame.number < 148'
```

**(직접 실행 결과)**

```text
  124  10.520000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 56 Probe Request, SN=237, FN=0, Flags=........, SSID="CORP-WiFi"
  125  10.520040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  126  10.522000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 97 Probe Response, SN=528, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
  128  10.530000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 45 Authentication, SN=238, FN=0, Flags=........
  129  10.530040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  130  10.532000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 45 Authentication, SN=529, FN=0, Flags=........
  132  10.540000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 82 Association Request, SN=239, FN=0, Flags=........, SSID="CORP-WiFi"
  133  10.540040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  134  10.543000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 51 Association Response, SN=530, FN=0, Flags=........
  137  10.550000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 EAPOL 146 Key (Message 1 of 4)
  139  10.554000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 EAPOL 168 Key (Message 2 of 4)
  140  10.554040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  141  10.558000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 EAPOL 202 Key (Message 3 of 4)
  143  10.562000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 EAPOL 146 Key (Message 4 of 4)
  144  10.562040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
```

- 순서는 **프로브 → 인증(개방형, 2개) → 연결 요청·응답 → EAPOL M1~M4**이고, 모두 합쳐 **42ms**예요.
- 125, 129번처럼 ACK는 **받는 쪽 주소(RA) 하나**만 있어요. V1이 보낸 프레임에 AP가 답한 ACK라 RA가 V1이에요. AP가 보낸 프레임(126, 130번 등)의 ACK는 RA가 AP라서 이 필터에 걸리지 않았어요(127, 131번).
- 여기의 "인증"은 802.11의 **개방형 인증**(형식적인 절차)이에요. 진짜 비밀번호 확인은 4방향 핸드셰이크에서 일어나요.
- 핸드셰이크가 M4까지 끝났다는 것은 **V1이 맞는 비밀번호를 넣었다**는 뜻이에요. 틀린 비밀번호면 AP가 M2의 MIC 검사에서 거절해 M3가 나오지 않아요.

### 8.5 키 없이 데이터 프레임 보기 { #lab-no-key }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e frame.time_relative -e wlan.fc.ds -e wlan.ta -e wlan.ra -e frame.len -e _ws.col.Info
```

**(직접 실행 결과, 시각은 소수점 아래 셋째 자리까지 줄임)**

```text
148	10.870	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	91	Data, SN=242, FN=0, Flags=.p.....T
150	10.871	0x02	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	91	Data, SN=533, FN=0, Flags=.p....F.
151	10.873	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	91	Data, SN=534, FN=0, Flags=.p....F.
158	11.370	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=243, FN=0, Flags=.p.....T
160	11.374	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	103	Data, SN=535, FN=0, Flags=.p....F.
162	11.376	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=244, FN=0, Flags=.p.....T
164	11.380	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	212	Data, SN=245, FN=0, Flags=.p.....T
168	11.386	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	956	Data, SN=536, FN=0, Flags=.p....F.
170	11.390	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=246, FN=0, Flags=.p.....T
263	20.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	253	Data, SN=247, FN=0, Flags=.p.....T
265	20.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	175	Data, SN=537, FN=0, Flags=.p....F.
267	20.778	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=248, FN=0, Flags=.p.....T
269	20.780	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	103	Data, SN=538, FN=0, Flags=.p....F.
271	20.782	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=249, FN=0, Flags=.p.....T
293	22.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	123	Data, SN=250, FN=0, Flags=.p.....T
295	22.771	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	123	Data, SN=539, FN=0, Flags=.p....F.
297	22.774	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	123	Data, SN=2582, FN=0, Flags=.p.....T
299	22.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	123	Data, SN=540, FN=0, Flags=.p....F.
311	23.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	123	Data, SN=251, FN=0, Flags=.p.....T
313	23.771	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	123	Data, SN=541, FN=0, Flags=.p....F.
315	23.774	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	123	Data, SN=2583, FN=0, Flags=.p.....T
317	23.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	123	Data, SN=542, FN=0, Flags=.p....F.
```

키가 없어도 이만큼 말할 수 있어요.

- **148~151번**: V1이 보낸 프레임 하나를 AP가 **브로드캐스트로 다시 뿌리고**(150번, RA `ff:ff:ff:ff:ff:ff`, ACK 없음), 곧바로 V1에게 답했어요. 연결 직후의 브로드캐스트와 그 응답이니 **ARP 요청과 응답**일 가능성이 커요.
- **158~170번**: 작은 프레임 셋(103바이트)이 오가고, 그다음 **V1이 212바이트를 보내자 AP가 956바이트로** 답했어요. TCP 연결 수립 뒤 요청과 응답, 즉 웹 페이지 하나쯤으로 보여요. 상대가 **AP 자신**일 수도, AP 너머일 수도 있어요. 키 없이 Address 3(DA)를 보면 구분할 수 있어요(다음 절).
- **약 9.4초 뒤 263번**: V1이 253바이트를 보내고 AP가 175바이트로 답한 뒤 연결이 닫혀요. 페이지를 읽고 무언가를 **입력해 보낸** 모습이에요.
- **293~317번**: 크기가 같은 프레임(123바이트) 네 개가 1초 간격으로 두 번. V1 → AP → V2 → AP → V1 순서라, **V1과 V2가 AP를 거쳐 주고받은** 요청·응답(ping처럼)이에요. 공중에는 한 번 왕복이 **네 프레임**으로 보여요.

### 8.6 복호화하고 다시 보기 { #lab-decrypt }

```sh
K=(-o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","Welcome2CorpWiFi:CORP-WiFi"')
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e wlan.fc.ds -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'urlencoded-form' -T fields \
  -e frame.number -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value
```

**(직접 실행 결과)**

```text
148	0x01			ARP	Who has 10.66.0.1? Tell 10.66.0.23
150	0x02			ARP	Who has 10.66.0.1? Tell 10.66.0.23
151	0x02			ARP	10.66.0.1 is at b8:27:eb:5a:07:c3
158	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [SYN] Seq=0 Win=64240 Len=0
160	0x02	10.66.0.1	10.66.0.23	TCP	80 → 51022 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
162	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
164	0x01	10.66.0.23	10.66.0.1	HTTP	GET / HTTP/1.1 
168	0x02	10.66.0.1	10.66.0.23	HTTP	HTTP/1.1 200 OK  (text/html)
170	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=110 Ack=854 Win=64240 Len=0
263	0x01	10.66.0.23	10.66.0.1	HTTP	POST /login HTTP/1.1  (application/x-www-form-urlencoded)
265	0x02	10.66.0.1	10.66.0.23	HTTP	HTTP/1.1 302 Found 
267	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [FIN, ACK] Seq=260 Ack=926 Win=64240 Len=0
269	0x02	10.66.0.1	10.66.0.23	TCP	80 → 51022 [FIN, ACK] Seq=926 Ack=261 Win=64240 Len=0
271	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=261 Ack=927 Win=64240 Len=0
293	0x01	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
295	0x02	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
297	0x01	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 295)
299	0x02	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64
311	0x01	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=2/512, ttl=64
313	0x02	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=2/512, ttl=64
315	0x01	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=2/512, ttl=64 (request in 313)
317	0x02	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=2/512, ttl=64

263	/login	username,password	dwkang,Sales#2026!
```

8.5절의 짐작이 모두 맞았어요.

- 150번 브로드캐스트도 풀렸어요. 이 프레임은 V1의 키가 아니라 **그룹 키(GTK)**로 암호화돼 있고, GTK는 핸드셰이크 M3로 전달되므로 Wireshark가 거기서 얻었어요.
- 웹 페이지는 **AP 자신**(10.66.0.1)이 내보낸 "CORP-WiFi Sign-in" 페이지였고, V1의 사용자는 **회사 계정** `dwkang`과 비밀번호를 넣었어요(263번). 가짜 AP는 처음부터 이걸 노린 장비였어요.
- ping은 요청과 응답이 각각 **두 번씩** 보여요(293/295, 297/299). 두 번째 줄은 중복 전송이 아니라 **다른 구간**이에요.

주소 칸으로 확인해 봐요.

```sh
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'http || icmp || arp' -T fields \
  -e frame.number -e wlan.fc.ds -e wlan.ra -e wlan.ta -e wlan.da -e wlan.sa -e wlan.bssid -e _ws.col.Info
```

**(직접 실행 결과, 일부)**

```text
150	0x02	ff:ff:ff:ff:ff:ff	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Who has 10.66.0.1? Tell 10.66.0.23
164	0x01	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	GET / HTTP/1.1 
168	0x02	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	b8:27:eb:5a:07:c3	HTTP/1.1 200 OK  (text/html)
293	0x01	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	00:23:4a:55:66:77	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
295	0x02	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
```

(열 순서: 번호, ds, RA, TA, DA, SA, BSSID)

- **164번(ToDS)**: RA와 DA가 모두 AP예요. 목적지가 AP 자신이라 **같은 MAC이 두 칸**에 있어요. 키가 없어도 이 프레임의 DA(Address 3)는 평문이니, 8.5절에서 "상대가 AP 자신인가"를 여기서 확인할 수 있어요.
- **168번(FromDS)**: TA, SA, BSSID가 모두 AP예요.
- **293번과 295번**: SA는 둘 다 V1, DA는 둘 다 V2예요(끝과 끝은 같음). RA/TA만 달라요. 293번은 V1 → AP 구간, 295번은 AP → V2 구간이에요. IP 머리의 TTL도 둘 다 64로 같아요. AP는 **라우터가 아니라 다리(bridge)** 역할이라 TTL을 줄이지 않아요.

### 8.7 키를 손으로 계산해 검증하기 { #lab-verify }

Wireshark가 무엇을 하는지 직접 확인해 봐요. verify46.py는 한 기기의 핸드셰이크에서 난수를 꺼내 PMK → PTK를 계산하고, **M2의 MIC가 맞는지** 본 뒤 그 기기의 데이터 프레임을 CCMP로 풀어요.

??? example "verify46.py (핸드셰이크에서 키 계산, scapy와 cryptography 필요)"
    ```python
    #!/usr/bin/env python3
    """verify46.py (lab 4.6): rebuild the WPA2-PSK keys by hand from one station's 4-way handshake,
    check the MIC of message 2, then decrypt that station's CCMP data frames.
    Usage: python3 verify46.py CAPTURE PASSPHRASE SSID STATION_MAC   (needs scapy and cryptography)"""
    import sys, hmac, hashlib, struct
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from scapy.all import rdpcap, Dot11

    cap, passphrase, ssid, sta = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode(), sys.argv[4].lower()
    mac = lambda m: bytes.fromhex(m.replace(':', ''))

    def prf(key, label, data, nbytes):
        out, i = b'', 0
        while len(out) < nbytes:
            out += hmac.new(key, label + b'\x00' + data + bytes([i]), hashlib.sha1).digest()
            i += 1
        return out[:nbytes]

    # 1) collect EAPOL-Key frames of this station (LLC/SNAP ethertype 0x888e)
    eapol = []
    frames = rdpcap(cap)
    for n, p in enumerate(frames, 1):
        d = p[Dot11]
        if d.type == 2 and sta in (d.addr1, d.addr2):
            body = bytes(d.payload)
            if body[6:8] == b'\x88\x8e':
                eapol.append((n, d, body[8:]))
    (n1, d1, m1), (n2, d2, m2) = eapol[0], eapol[1]
    ap = d1.addr2
    info1, info2 = struct.unpack('!H', m1[5:7])[0], struct.unpack('!H', m2[5:7])[0]
    print(f'M1 frame {n1}: key info 0x{info1:04x}, M2 frame {n2}: key info 0x{info2:04x}, AP {ap}')
    anonce, snonce = m1[17:49], m2[17:49]

    # 2) PSK -> PMK -> PTK (KCK | KEK | TK)
    pmk = hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)
    a, s = mac(ap), mac(sta)
    ptk = prf(pmk, b'Pairwise key expansion',
              min(a, s) + max(a, s) + min(anonce, snonce) + max(anonce, snonce), 48)
    kck, kek, tk = ptk[:16], ptk[16:32], ptk[32:48]
    print('PMK', pmk.hex())
    print('KCK', kck.hex(), ' TK', tk.hex())

    # 3) the MIC in M2 is HMAC-SHA1(KCK, whole EAPOL frame with the MIC field zeroed)[:16]
    mic = m2[81:97]
    calc = hmac.new(kck, m2[:81] + b'\0' * 16 + m2[97:], hashlib.sha1).digest()[:16]
    print('M2 MIC in frame', mic.hex(), '| calculated', calc.hex(), '|', 'MATCH' if mic == calc else 'NO MATCH (wrong passphrase?)')
    if mic != calc:
        sys.exit(1)

    # 4) decrypt this station's unicast CCMP frames (protected bit set, not group-addressed)
    for n, p in enumerate(frames, 1):
        d = p[Dot11]
        raw = bytes(d)
        if d.type != 2 or not raw[1] & 0x40 or d.addr1 == 'ff:ff:ff:ff:ff:ff' or sta not in (d.addr1, d.addr2):
            continue
        fc, a1, a2, a3, sc = raw[0:2], raw[4:10], raw[10:16], raw[16:22], raw[22:24]
        h = raw[24:32]                                         # CCMP header: PN0 PN1 rsvd keyid PN2 PN3 PN4 PN5
        pn = bytes([h[7], h[6], h[5], h[4], h[1], h[0]])
        nonce = b'\x00' + a2 + pn                              # priority 0 (non-QoS) + transmitter + PN
        aad = bytes([fc[0] & 0x8f, fc[1] & 0xc7]) + a1 + a2 + a3 + bytes([sc[0] & 0x0f, 0])
        try:
            plain = AESCCM(tk, tag_length=8).decrypt(nonce, raw[32:], aad)
        except Exception:
            print(f'{n:4} decrypt failed')
            continue
        ds = {1: 'ToDS  ', 2: 'FromDS'}[raw[1] & 3]
        ethertype = plain[6:8].hex()
        text = plain[8 + 40:8 + 90].split(b'\r\n')[0] if ethertype == '0800' and plain[8 + 9] == 6 else b''
        print(f'{n:4} {ds} PN={int.from_bytes(pn, "big"):<3} ethertype 0x{ethertype} {len(plain) - 8:4} bytes  {text.decode(errors="replace")}')
    ```

```sh
python3 verify46.py data/rogue-ch11_monitor.pcap Welcome2CorpWiFi CORP-WiFi 00:23:4a:11:22:33
python3 verify46.py data/rogue-ch11_monitor.pcap Welcome2Corp CORP-WiFi 00:23:4a:11:22:33   # 틀린 비밀번호
```

**(직접 실행 결과)**

```text
M1 frame 137: key info 0x008a, M2 frame 139: key info 0x010a, AP b8:27:eb:5a:07:c3
PMK bad41d26404650217cc847fa5b2b37337328a1192898ab305c5f11c6e03b1959
KCK 1e4c565d8b567cbf3c6cfbe594443c64  TK e07246dbe453e8dea30c40b81dcc8e5e
M2 MIC in frame 4359f8d53bce4aac29c1be5779d572ae | calculated 4359f8d53bce4aac29c1be5779d572ae | MATCH
 148 ToDS   PN=1   ethertype 0x0806   28 bytes  
 151 FromDS PN=1   ethertype 0x0806   28 bytes  
 158 ToDS   PN=2   ethertype 0x0800   40 bytes  
 160 FromDS PN=2   ethertype 0x0800   40 bytes  
 162 ToDS   PN=3   ethertype 0x0800   40 bytes  
 164 ToDS   PN=4   ethertype 0x0800  149 bytes  GET / HTTP/1.1
 168 FromDS PN=3   ethertype 0x0800  893 bytes  HTTP/1.1 200 OK
 170 ToDS   PN=5   ethertype 0x0800   40 bytes  
 263 ToDS   PN=6   ethertype 0x0800  190 bytes  POST /login HTTP/1.1
 265 FromDS PN=4   ethertype 0x0800  112 bytes  HTTP/1.1 302 Found
 267 ToDS   PN=7   ethertype 0x0800   40 bytes  
 269 FromDS PN=5   ethertype 0x0800   40 bytes  
 271 ToDS   PN=8   ethertype 0x0800   40 bytes  
 293 ToDS   PN=9   ethertype 0x0800   60 bytes  
 299 FromDS PN=6   ethertype 0x0800   60 bytes  
 311 ToDS   PN=10  ethertype 0x0800   60 bytes  
 317 FromDS PN=7   ethertype 0x0800   60 bytes  

M1 frame 137: key info 0x008a, M2 frame 139: key info 0x010a, AP b8:27:eb:5a:07:c3
PMK 8a8b03c32e00557d5063fa4c351858ef2224558ccd753659cbb79b377caf5286
KCK 87eeca83cafef84cf100930c5cdf19d5  TK c42bfa803adb725ccea0838203f558c1
M2 MIC in frame 4359f8d53bce4aac29c1be5779d572ae | calculated d173b7cc4e052d836d1c2f2f94625233 | NO MATCH (wrong passphrase?)
```

- 압수한 비밀번호로 계산한 MIC가 캡처의 MIC와 **일치**해요. 장비 설정 파일의 비밀번호가 **그 시각 실제로 쓰인** 비밀번호라는 독립된 확인이에요. 틀린 비밀번호는 MIC가 맞지 않아요. 공격자가 비밀번호를 추측할 때 쓰는 것도 바로 이 검사예요(4.7강).
- V1의 TK로는 V1이 보내거나 받은 유니캐스트 프레임만 풀려요. 295번과 297번(AP ↔ V2 구간)은 **V2의 TK**로 암호화돼 있어 목록에 없어요. 150번 브로드캐스트도 GTK로 암호화돼 있어 빠졌어요.
- **PN**은 보내는 쪽마다 따로 1부터 늘어나요(V1 → AP는 1~10, AP → V1은 1~7). 같은 키에서 PN이 거꾸로 가거나 되풀이되면 재전송 공격이나 키 재설치(4.7강)를 의심해요.

### 8.8 [주의] 핸드셰이크를 놓치면 { #lab-missing-handshake }

센서를 V1이 붙은 **뒤에** 켰다면 어떻게 될까요? V1의 핸드셰이크(136~145번)를 지운 캡처로 확인해 봐요.

```sh
editcap -r data/rogue-ch11_monitor.pcap nohs.pcap 1-136 146-476
tshark -r nohs.pcap "${K[@]}" -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e wlan.fc.ds -e wlan.ta -e wlan.ra -e _ws.col.Protocol -e _ws.col.Info
```

**(직접 실행 결과, 일부)** (프레임 번호는 지운 만큼 당겨졌어요)

```text
139	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=242, FN=0, Flags=.p.....T
141	0x02	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	ARP	Who has 10.66.0.1? Tell 10.66.0.23
142	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	802.11	Data, SN=534, FN=0, Flags=.p....F.
 …
254	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=247, FN=0, Flags=.p.....T
 …
284	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=250, FN=0, Flags=.p.....T
286	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
288	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 286)
290	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	802.11	Data, SN=540, FN=0, Flags=.p....F.
```

- 비밀번호가 맞아도 **V1이 주고받은 프레임은 하나도 풀리지 않아요.** 로그인 정보가 든 POST(254번)도 `Data`로만 남아요.
- 반면 **V2의 구간**(286, 288번)은 풀려요. V2의 핸드셰이크는 캡처에 남아 있으니까요.
- 141번 브로드캐스트도 풀려요. GTK는 모든 기기가 같아서, **V2의 M3에서 얻은 GTK**로 V1이 보낸 ARP의 브로드캐스트 구간을 풀 수 있었어요.
- 교훈: 무선 증거를 잡을 때는 **연결 시작부터** 잡거나, 이미 붙은 기기가 다시 연결하도록(재연결, 로밍) 기다려야 해요. 공격자가 인증 해제 프레임을 위조해 재연결을 강제하는 이유도 이거예요(4.7강). 조사자가 운영 중인 망에서 같은 일을 하는 것은 업무 중단을 부르니, 반드시 승인을 받아요.

### 8.9 이더넷 모양으로 풀어 다른 도구에 넘기기 { #lab-airdecap }

```sh
airdecap-ng -e CORP-WiFi -p Welcome2CorpWiFi data/rogue-ch11_monitor.pcap
tshark -r data/rogue-ch11_monitor-dec.pcap | sed -n '1,2p;14,17p'
```

**(직접 실행 결과, 일부)**

```text
Total number of WPA data packets        22
Number of decrypted WPA  packets        21

    1   0.000000 00:23:4a:11:22:33 → Broadcast    ARP 57 Who has 10.66.0.1? Tell 10.66.0.23
    2   0.003000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 ARP 57 10.66.0.1 is at b8:27:eb:5a:07:c3
   14  11.900000   10.66.0.23 → 10.66.0.24   ICMP 89 Echo (ping) request  id=0x4401, seq=1/256, ttl=64
   15  11.901500   10.66.0.23 → 10.66.0.24   ICMP 89 Echo (ping) request  id=0x4401, seq=1/256, ttl=64
   16  11.904000   10.66.0.24 → 10.66.0.23   ICMP 89 Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 15)
   17  11.905500   10.66.0.24 → 10.66.0.23   ICMP 89 Echo (ping) reply    id=0x4401, seq=1/256, ttl=64
```

- 결과 파일은 **이더넷 pcap**이라 Zeek, NetworkMiner 같은 도구에 바로 넣을 수 있어요.
- 대신 802.11 머리가 사라져서, ping이 **같은 패킷 두 번**처럼 보여요. ToDS/FromDS가 없으니 왜 두 번인지 이 파일만으로는 알 수 없어요. 원본 모니터 모드 캡처를 함께 보관하고, 보고서에 이 중복의 이유를 적어 두세요.
- 22개 중 21개만 풀었어요. 빠진 1개는 GTK로 암호화된 브로드캐스트(150번)예요. 이 환경의 airdecap-ng 1.7에서는 그 프레임을 풀지 않았어요. 도구마다 결과가 다를 수 있으니 **개수를 맞춰 보는** 습관을 들이세요.

## 9. 실제 조사에서의 해석 { #in-practice }

- **사건 정리.** 09:22 KST쯤 켜진 것으로 보이는 가짜 AP가, 게시판의 "임시 비밀번호"로 기기를 끌어들인 뒤 회사 계정을 받는 가짜 로그인 페이지를 띄웠어요. 12:10 이후 40초 동안 노트북 두 대가 붙었고, 그중 `dwkang` 계정이 노출됐어요. 이 계정은 즉시 비밀번호를 바꾸고, 노출 시각 이후의 로그인 기록을 확인합니다.
- **범위 넓히기.** 40초 캡처는 표본이에요. 장비 자체(hostapd·dnsmasq 로그, 웹 서버 로그, 저장된 입력값)를 보존·분석하면 전체 피해자와 시간대를 알 수 있어요. 회사 무선 컨트롤러의 rogue AP 탐지 기록, 노트북의 WLAN 연결 기록(Windows WLAN-AutoConfig 이벤트)도 함께 봐요.
- **같은 망 안의 기기끼리.** 가짜 AP에 붙은 기기들은 서로 통신할 수 있었어요(ping). 공격자가 붙은 기기를 직접 공격했을 가능성도 열어 두고, 해당 노트북들을 점검해요.
- **증거 보존.** 원본 모니터 모드 캡처, 복호화에 쓴 비밀번호와 그 출처(설정 파일 경로·해시), 복호화 도구와 버전, 복호화 결과 파일의 해시를 함께 기록해요. 8.7절처럼 MIC가 맞는 것을 보이면 "이 비밀번호가 이 캡처의 키"라는 주장을 뒷받침할 수 있어요.

## 10. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] WPA3(SAE)는 비밀번호만으로 풀 수 없어요"
    이번 실습의 WPA2-PSK는 PMK가 비밀번호와 SSID로 정해져서, 비밀번호와 핸드셰이크만 있으면 나중에라도 풀 수 있었어요. **WPA3-Personal(SAE)**는 연결마다 다른 PMK를 만들어(전방 비밀성) 비밀번호와 핸드셰이크를 모두 갖고 있어도 풀 수 없어요. Wireshark 위키는 클라이언트나 AP에서 **그 연결의 PMK**를 얻어야 한다고 안내해요(예: `wpa_supplicant`나 `hostapd`를 `-d -K` 옵션으로 실행해 로그에 남기기). 그래도 그 기기와 AP 사이의 트래픽만 풀려요. 조사 대상이 WPA3 망이면, 캡처만으로 내용을 보기는 어렵고 엔드포인트와 AP의 기록이 더 중요해져요.

!!! info "[보충] PMF가 기본이 되어 가요"
    WPA3만 쓰는 망과 6 GHz 대역은 PMF가 **필수**예요(4.5강 8절). 이런 망에서는 연결된 뒤의 인증 해제·연결 해제 프레임이 보호돼서, 위조한 인증 해제로 기기를 떨어뜨리기 어려워요. 다만 3.1절의 목록처럼 연결 전 프레임은 여전히 보호되지 않아요. 비컨에 무결성 검사를 더하는 **비컨 보호(Beacon Protection)**도 Wi-Fi 7 인증에서 요구돼요. 캡처에서는 RSN Capabilities의 MFPC/MFPR 비트로 PMF 지원·필수 여부를 확인해요. 이번 가짜 AP는 `0x0000`이었어요.

!!! info "[보충] Wi-Fi 7의 MLO와 주소"
    Wi-Fi 7(802.11be)의 MLO에서는 한 기기가 여러 링크(대역)를 동시에 쓰고, 기기 전체를 가리키는 **MLD 주소**와 링크마다의 주소가 따로 있어요. 공중의 프레임에는 링크 주소가 보이지만 키 계산에는 MLD 주소가 쓰일 수 있어서, 2025년 Wireshark 질문 게시판에는 MLO 캡처의 WPA3 복호화가 잘 안 된다는 질문과 관련 버그(20533) 안내가 올라와 있어요. 6절의 주소 규칙은 그대로지만, 최신 장비의 캡처에서는 "이 주소가 링크 주소인지 MLD 주소인지"를 한 번 더 확인하세요.

## 11. 정리 { #summary }

- 802.11은 이더넷 머리를 대신하는 2계층 형식이에요. **Frame Control**의 종류·세부 종류·플래그가 프레임의 성격을 정하고, Wireshark의 `wlan.fc.type_subtype`으로 걸러 봐요.
- **관리 프레임**은 대부분 평문이라 연결·해제·검색 기록과 망의 보안 설정(RSN 태그)을 보여 주고, 위조 공격의 도구이기도 해요. PMF로도 비컨, 프로브, 인증, 연결 프레임은 보호할 수 없어요.
- **제어 프레임**(RTS, CTS, ACK)은 채널 단위로 오가는 평문 프레임이에요. CTS와 ACK에는 받는 쪽 주소만 있어요.
- **데이터 프레임**의 암호화는 Protected 비트 하나로만 표시돼요. 보안 방식은 RSN 태그로 판단해요.
- **ToDS/FromDS**가 주소 칸의 뜻을 정해요. 칸 번호 대신 RA/TA/DA/SA/BSSID로 생각하세요. 기기끼리의 통신은 AP를 거치며 **두 번** 잡히고, AP 자신과의 통신에서는 같은 MAC이 두 칸에 나와요.
- WPA2-PSK는 PSK → PMK → (핸드셰이크의 난수) → PTK. **비밀번호와 그 기기의 핸드셰이크**가 있어야 그 기기의 트래픽을 풀 수 있고, 브로드캐스트는 GTK로 풀려요.
- 실습에서 확인한 것: 키 없이도 크기·방향·순서로 ARP, 웹 요청, 입력 전송, 기기 간 ping을 짐작할 수 있었고, 압수한 비밀번호로 풀자 가짜 로그인 페이지와 회사 계정 노출이 드러났어요. MIC 검증으로 비밀번호를 확인했고, 핸드셰이크를 놓친 기기는 풀리지 않았어요.

## 복습 문제 { #review }

**문제 1. (프레임 종류)** 동료가 "EAPOL 프레임은 관리 프레임이니까 `wlan.fc.type==0`으로 걸러 보자"고 해요. 맞을까요?

??? success "정답과 해설"
    아니에요. 4방향 핸드셰이크의 EAPOL 프레임은 802.11로는 **데이터 프레임**(종류 2)이고, 본문의 LLC/SNAP 머리에 이더타입 0x888e가 들어 있어요. 실습의 8.2절에서도 `Key (Message n of 4)`가 `0x0020`(데이터)으로 셌어요. `eapol` 필터를 쓰세요.

**문제 2. (보호 비트)** 오래된 도구가 이 캡처의 데이터 프레임을 모두 "WEP"로 표시했어요. 실제 보안 방식은 어떻게 확인하나요?

??? success "정답과 해설"
    Protected 비트는 "암호화됨"만 알려 주고 방식은 알려 주지 않아요. 비컨이나 프로브 응답의 **RSN 태그(48번)**를 봐요. 이번 AP는 그룹·쌍 암호 CCMP, 키 관리 PSK, 즉 WPA2-PSK였어요. 보조로 보안 머리의 ExtIV 비트(TKIP·CCMP는 켜짐, WEP는 꺼짐)와 Wireshark의 `CCMP parameters` 표시도 확인할 수 있어요.

**문제 3. (주소 칸)** 다음 프레임에서 최종 목적지와 처음 보낸 곳은 누구인가요? `ToDS=0, FromDS=1, Address 1=00:23:4a:55:66:77, Address 2=b8:27:eb:5a:07:c3, Address 3=00:23:4a:11:22:33`

??? success "정답과 해설"
    FromDS(AP → 기기) 프레임이라 Address 1은 DA(=RA), Address 2는 BSSID(=TA), Address 3은 SA예요. 최종 목적지는 V2(`00:23:4a:55:66:77`), 처음 보낸 곳은 V1(`00:23:4a:11:22:33`)이고, 지금 이 구간을 보내는 것은 AP예요. 실습의 295번 프레임(V1 → V2 ping 요청의 두 번째 구간)과 같은 모양이에요.

**문제 4. (중복)** airdecap-ng로 푼 이더넷 pcap을 Zeek에 넣었더니 ping 요청과 응답이 모두 두 번씩 기록됐어요. 보고서에 "패킷 재전송이 있었다"고 써도 될까요?

??? success "정답과 해설"
    안 돼요. 모니터 모드 캡처에서는 기기끼리의 통신이 **기기 → AP(ToDS)**와 **AP → 기기(FromDS)** 두 구간으로 공중을 지나서 둘 다 잡혀요. airdecap-ng가 802.11 머리를 떼면서 그 차이가 사라졌을 뿐이에요. 원본 캡처에서 `wlan.fc.ds`와 RA/TA를 확인하고, 분석 단계에서는 한 구간만 남기는(예: `wlan.fc.ds==0x01`만 쓰기) 식으로 정리하세요. 진짜 재전송이면 802.11의 **Retry 플래그**가 켜지거나 같은 SN이 되풀이돼요.

**문제 5. (복호화의 조건)** 비밀번호를 정확히 알고 있는데 어떤 노트북의 트래픽만 풀리지 않아요. 가능한 원인과 대처는?

??? success "정답과 해설"
    그 노트북의 **4방향 핸드셰이크가 캡처에 없을** 가능성이 커요. PTK에는 그 연결의 두 난수가 들어가서, 비밀번호만으로는 계산할 수 없어요(8.8절). 센서를 그 기기가 붙은 뒤에 켰거나, 채널 호핑 중이라 핸드셰이크를 놓쳤을 수 있어요. 기기가 다시 연결할 때(재부팅, 로밍, 절전 해제)를 기다려 고정 채널로 잡고, `eapol` 필터로 핸드셰이크가 있는지 먼저 확인해요. 망이 WPA3(SAE)라면 비밀번호와 핸드셰이크가 있어도 안 되고, 그 연결의 PMK가 필요해요(10절).

**문제 6. (TSF)** 비컨의 타임스탬프로 "이 장비는 09:22에 설치됐다"고 보고서에 써도 될까요?

??? success "정답과 해설"
    그대로 쓰기는 어려워요. TSF는 무선부가 켜진 뒤 흐른 시간을 보여 주는 경우가 많지만, 장비가 재부팅됐거나 드라이버가 타이머를 다시 맞췄으면 설치 시각과 다를 수 있어요. "비컨 타임스탬프로 보면 무선이 09:22 KST쯤부터 켜져 있었던 것으로 보인다"처럼 **근거와 함께 추정**으로 쓰고, 출입 기록, CCTV, 장비의 부팅 로그(`journalctl --list-boots` 등)로 확인해요.

**문제 7. (가짜 AP의 목적)** 이번 사건에서 공격자는 왜 굳이 PSK 망을 만들고 게시판에 비밀번호를 붙였을까요? 회사 망처럼 802.1X로 만들지 않은 이유를 생각해 보세요.

??? success "정답과 해설"
    802.1X 망을 흉내 내려면 인증 서버와 인증서를 갖춰야 하고, 회사 노트북이 서버 인증서를 검증하도록 설정돼 있으면 연결 자체가 실패해요. PSK 망은 장비 한 대로 쉽게 만들 수 있고, 비밀번호를 "공지"하면 사용자가 스스로 붙어요. 붙은 뒤에는 AP가 곧 웹 서버이자 게이트웨이라, 로그인 페이지를 띄워 회사 계정을 받을 수 있었어요. 4.5강에서 사용자가 받은 "비밀번호를 입력하라"는 창도 이 PSK 망 때문이었어요. 대책은 회사 기기가 회사 SSID에 대해 **802.1X와 서버 인증서 검증만** 허용하도록 무선 프로필을 고정하고, 직원에게 "회사 와이파이는 비밀번호를 묻지 않는다"고 교육하는 거예요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, scapy 2.8.0, cryptography 51.0.1, tshark·editcap·capinfos 4.2.2, airdecap-ng 1.7. 실행 결과는 2026-12-13 오후(KST)에 얻었습니다.
- Wireshark Wiki, [How to Decrypt 802.11](https://wiki.wireshark.org/HowToDecrypt802.11)(핸드셰이크 네 메시지, WPA3의 연결별 PMK). 확인: 2026-12-13.
- Wireshark User's Guide, [IEEE 802.11 WLAN Decryption Keys](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html)(`wpa-pwd`, `wpa-psk` 키 형식). 확인: 2026-12-13.
- Wireshark Q&A, [Is there known way to decrypt WiFi WPA3 with MLO](https://ask.wireshark.org/question/37237/is-there-known-way-to-decrypt-wifi-wpa3-with-mlo/)(2025년 7월, 버그 20533 안내). 확인: 2026-12-13.
- 이 시리즈의 [4.5강](wireless-basics.md)(모드, BSS·ESS, 숨긴 SSID), [4.4강](lab-phishing-smtp.md)(계정 정보를 노리는 피싱), 다음 회차 4.7강(인증 해제, 가짜 AP, 비밀번호 추측, 키 재설치 공격).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 비밀번호는 가상입니다.
