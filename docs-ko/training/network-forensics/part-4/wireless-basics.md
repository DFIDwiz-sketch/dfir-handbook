---
title: "4.5강 — 무선 네트워크 기초: BSS·ESS·IBSS, 모니터 모드와 수집 장비"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.5강 — 무선 네트워크 기초: BSS·ESS·IBSS, 모니터 모드와 수집 장비 { #wireless-basics }

!!! abstract "이번 회차의 범위"
    - 무선이 공격자에게 왜 "약한 고리"인지: 퍼지는 매체, 들키지 않는 엿듣기, 거리
    - 무선 카드의 네 가지 동작 모드(마스터, 관리, 애드혹, 모니터)와 **관리 모드 캡처와 모니터 모드 캡처의 차이**
    - 용어 정리: SSID, BSS와 BSSID, ESS, IBSS
    - 수집 장비 고르기, Linux·Windows·macOS에서 모니터 모드로 잡는 법, 도구들, 무선 컨트롤러 기록의 가치
    - **[변경됨]** AirPcap 단종, macOS `airport` 명령 폐지 예고
    - 실습: 사무실 한 층을 60초 동안 훑은 모니터 모드 캡처에서 네트워크 목록 만들기, **같은 이름의 수상한 AP** 찾기, 숨긴 SSID와 프로브 요청 읽기(직접 실행)
    - [주의] 채널을 옮겨 다니며 잡으면 무엇을 놓치는지(직접 확인)

!!! note "실습 환경과 표기"
    이 작업 환경은 클라우드의 가상 머신이라 **무선 카드가 없어요.** 그래서 실습 캡처는 파이썬 3.13과 scapy 2.8.0으로 802.11 프레임(radiotap 머리 포함)을 직접 만들었고, 분석은 tshark·capinfos 4.2.2로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-12 오후(KST)에 얻었어요. 실제 카드를 모니터 모드로 바꾸는 명령(`iw`, `airmon-ng` 등)은 이 환경에서 **실행하지 못했고**, 공식 문서를 바탕으로 설명합니다. 사례는 **(가상 사례)**&#8203;이고, 네트워크 이름과 주소는 지어낸 것이에요.

## 1. 상황: "회사 와이파이가 가끔 비밀번호를 물어봐요" { #situation }

**(가상 사례)** 11월 17일, 3층 영업팀 직원 몇 명이 헬프데스크에 같은 이야기를 했어요. "노트북이 `CORP-WiFi`에 붙을 때 가끔 **와이파이 비밀번호를 입력하라는 창**이 뜬다. 평소에는 아무것도 안 묻고 그냥 붙는데." 한 명은 "뭔지 몰라서 회사 계정 비밀번호를 넣어 봤다"고 했어요.

`CORP-WiFi`는 회사 계정으로 인증하는 **기업용(802.1X)** 네트워크라, 공유 비밀번호를 묻는 창이 뜰 일이 없어요. 보안팀은 다음 날 오전 11시, 모니터 모드로 바꾼 USB 무선 어댑터 하나를 들고 3층에서 **60초 동안** 주변 무선을 잡았습니다. 이번 회차에서는 무선의 기본 개념을 익힌 뒤, 그 캡처에서 무엇이 보이는지 확인해요. 프레임 구조는 4.6강, 공격의 흔적은 4.7강에서 더 깊이 봅니다.

## 2. 왜 무선은 약한 고리일까 { #why-wireless }

**비유: 사무실 안의 대화와 확성기 방송.** 유선 스위치 네트워크는 각자 자기 책상 전화로 통화하는 것과 비슷해요. 옆 사람 통화를 들으려면 전화선에 손을 대야 하고, 그러면 흔적이 남습니다(2부의 ARP 스푸핑처럼). 무선은 **확성기 방송**이에요. 전파는 벽을 넘어 복도, 주차장, 옆 건물까지 퍼지고, 수신기를 켠 사람은 누구나 들을 수 있어요.

**비유가 안 맞는 곳.** 요즘 무선은 대부분 암호화돼서, 방송을 들어도 **내용**은 알아듣기 어려워요. 하지만 누가 어떤 이름의 네트워크를 찾는지, 어떤 기기가 언제 붙었다 떨어졌는지, 얼마나 주고받는지 같은 **관리 정보**는 대부분 평문으로 공중에 흘러다닙니다.

공격자 입장에서 무선이 매력적인 이유는 이래요.

- **엿듣기는 완전히 수동적이에요.** 모니터 모드 수신기는 아무것도 보내지 않으니, 주변에서 전자적으로 알아챌 방법이 없어요.
- **장비가 싸고 흔해요.** 노트북 내장 카드나 인터넷에서 파는 USB 어댑터와 안테나면 충분해요.
- **건물 안에 들어올 필요가 없어요.** 지향성 안테나를 쓰면 꽤 먼 거리에서도 들을 수 있어요. 가짜 프레임을 **보내는** 공격은 더 가까이 와야 하지만, 도심에서는 반경 100m 안에 카페, 사무실, 주차장이 다 들어옵니다. 작은 장비를 숨겨 두고 멀리서 조종할 수도 있어요.
- **짧은 시간에 끝낼 수 있어요.** 공격이 사용자 불편을 일으키더라도, 사람들이 불평하기 전에 목적을 이룰 수 있어요.

## 3. 무선 카드의 네 가지 동작 모드 { #modes }

| 모드 | 다른 이름 | 하는 일 | 캡처하면 보이는 것 |
| --- | --- | --- | --- |
| 마스터 | 인프라 모드, AP 모드 | 채널과 SSID를 맡아 접속을 허락하고, 누가 언제 얼마나 보낼지 관리 | (AP 자신의 기록) |
| 관리(managed) | 스테이션 모드, 클라이언트 모드 | AP에 붙어 AP의 지시(암호화 방식, 연결 해제 등)를 따름. 노트북과 휴대전화의 기본값 | **이더넷처럼 보이는** 자기 트래픽. 802.11 머리와 관리 프레임은 안 보임 |
| 애드혹(ad-hoc) | IBSS | AP 없이 기기끼리 직접 통신. 프린터·IoT 기기의 초기 설정망, 일부 기기 간 파일 전송 | 해당 기기들의 트래픽 |
| 모니터 | RFMON | **아무것도 보내지 않고** 그 주파수(채널)의 802.11 프레임을 모두 들음 | 주변 모든 AP와 기기의 관리·제어·데이터 프레임과 radiotap 정보(신호 세기, 채널) |

**관리 모드에서 Wireshark를 켜면** 무선 카드가 802.11 프레임을 이더넷 프레임으로 바꿔 운영체제에 넘겨주기 때문에, 유선 캡처와 똑같이 보여요. 자기 PC의 트래픽(암호가 풀린 뒤의)만 보이고, AP가 보내는 비컨이나 다른 사람의 프레임은 보이지 않아요.

**모니터 모드**는 그 반대예요. 주변의 모든 802.11 프레임을 받지만, 암호화된 데이터 프레임은 **암호화된 채로** 보이고(키가 없으면 내용을 못 봄), 한 번에 **한 채널**만 들을 수 있어요. 그래서 모니터 모드 도구는 채널을 빠르게 옮겨 다니거나(채널 호핑), 카드를 여러 장 꽂아 채널마다 하나씩 맡깁니다.

!!! tip "무차별(promiscuous) 모드와 모니터 모드는 달라요"
    무차별 모드는 "**이미 붙은 네트워크** 안에서 내 주소가 아닌 프레임도 받기"이고, 모니터 모드는 "**어느 네트워크에도 붙지 않고** 공중의 프레임을 모두 받기"예요. 무선에서 무차별 모드를 켜도 보통은 남의 트래픽이 보이지 않아요(암호 키가 기기마다 따로이거나 카드가 걸러서).

## 4. 용어 정리: SSID, BSS, ESS, IBSS { #terms }

| 용어 | 뜻 | 예(이번 실습) |
| --- | --- | --- |
| **SSID** | 사람이 보는 네트워크 이름. 최대 32바이트, 같은 이름을 여러 AP가 쓸 수 있음 | `CORP-WiFi` |
| **BSS** (Basic Service Set) | AP 하나와 거기 붙은 기기들의 묶음. 802.11의 기본 단위 | AP `ap-3f-02`와 거기 붙은 노트북 |
| **BSSID** | BSS의 식별자. 인프라 모드에서는 **AP 무선의 MAC 주소** | `00:22:1c:30:02:10` |
| **ESS** (Extended Service Set) | **같은 SSID**로 같은 내부망에 이어진 여러 AP(BSS)의 묶음. 건물 안을 돌아다녀도 끊기지 않게(로밍) | 3층 AP 세 대의 `CORP-WiFi` |
| **IBSS** (Independent BSS) | AP 없이 기기끼리 만든 애드혹 망. BSSID는 무작위로 정한 "로컬 관리" 주소 | `PRN-SETUP-3F` |

두 가지를 기억해 두세요.

- **SSID는 증명이 아니에요.** 누구나 아무 AP에나 `CORP-WiFi`라는 이름을 붙일 수 있어요. 이번 사건의 핵심이 바로 이거예요.
- **AP 한 대가 BSSID를 여러 개** 쓰는 일이 흔해요. 같은 무선으로 `CORP-WiFi`와 `CORP-Guest`를 함께 내보내면서 MAC 주소 끝자리만 바꾸는 식이에요. "BSSID 수 = AP 수"가 아닙니다. 2.4 GHz, 5 GHz(그리고 6 GHz)를 함께 쓰는 AP는 대역마다 BSSID가 또 따로 있어요.

## 5. 수집 장비와 도구 { #gear }

### 5.1 먼저, 법 { #legal }

!!! danger "남의 무선을 잡기 전에"
    다른 사람의 통신 **내용**을 동의 없이 엿듣는 것은 한국의 통신비밀보호법을 비롯해 많은 나라에서 처벌 대상이에요. 일부 나라는 이런 도구와 장비를 **갖고 있는 것**만으로도 문제가 될 수 있어요. 조사는 **자기 조직이 승인한 범위**(장소, 시간, 대상 네트워크)에서만 하고, 승인 문서를 남기세요. 해외 출장에 장비를 가져갈 때는 그 나라의 법을 확인하고, 필요하면 장비의 용도와 이유를 적은 업무 확인서를 챙기세요.

### 5.2 무선 카드 고르기 { #adapter }

- **드라이버가 모니터 모드를 지원하는지**가 첫 번째 조건이에요. 칩셋과 드라이버에 따라 되는 것과 안 되는 것이 갈려요. 사기 전에 확인하세요.
- **Linux**가 가장 편해요. 드라이버 지원이 넓고, `iw`와 libpcap이 기본으로 있어요.
- **USB 어댑터**는 여러 개 꽂아 채널을 나눠 맡길 수 있어서, 조사용으로는 내장 카드보다 쓸모가 많아요. 외장 안테나를 바꿔 끼울 수 있는 고출력 USB 어댑터(Alfa 제품 등)가 조사와 침투 테스트에서 널리 쓰여요.
- 새 대역(6 GHz)과 새 규격(Wi-Fi 6E, Wi-Fi 7)을 잡으려면 카드뿐 아니라 **드라이버의 모니터 모드 지원**도 그 대역에서 되는지 따로 확인해야 해요.

### 5.3 운영체제별로 모니터 모드 켜기 { #enable-monitor }

**Linux.** 아래 명령은 이 환경에 무선 카드가 없어 **실행하지 못했어요.** 장치 이름(`wlan0`, `phy0`)은 시스템마다 달라요.

```sh
iw list | grep -A10 'Supported interface modes'   # 'monitor'가 있어야 해요
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6
sudo dumpcap -i wlan0 -w survey.pcapng              # radiotap 머리가 붙은 802.11 프레임
```

Aircrack-ng 묶음의 `airmon-ng start wlan0`은 이 과정을 한 번에 해 주고, 방해가 되는 프로세스(NetworkManager 등)를 `airmon-ng check kill`로 멈춰 줘요. Wireshark·tshark·dumpcap의 `-I`(`--monitor-mode`) 옵션으로 캡처를 시작하며 모니터 모드를 켤 수도 있어요. 채널을 옮겨 다니려면 Kismet처럼 호핑을 해 주는 도구를 쓰거나, `iw dev wlan0 set channel N`을 반복하는 짧은 스크립트를 함께 돌립니다.

**Windows.** **[변경됨]** 예전에는 Windows에서 802.11 프레임을 잡으려면 AirPcap이라는 전용 USB 어댑터를 썼어요. AirPcap은 2017년 10월 단종이 발표돼 2018년 1월 1일부터 판매가 끝났어요. 지금은 **Npcap**을 설치할 때 "Support raw 802.11 traffic (and monitor mode) for wireless adapters"(`/dot11_support`)를 고르면, 카드와 드라이버가 지원하는 경우 Wireshark의 Capture Options에 **Monitor Mode** 체크 칸이 생겨요. 칸 대신 가로줄이 보이면 그 카드는 지원하지 않는 거예요. Npcap 문서는 모니터 모드를 `WlanHelper.exe`로 켜지 말고 Wireshark에서 켜라고 안내합니다(WlanHelper로 켜면 Wireshark가 이더넷 모드로 잡아 아무것도 안 들어와요).

**macOS.** **[변경됨]** 예전에는 숨겨진 `airport` 명령(`sudo airport en0 sniff 6`)으로 간단히 잡을 수 있었고, 결과는 끝낼 때 `/tmp/airportSniff*.cap`에 써졌어요. macOS 14.4부터 이 명령은 "더 이상 사용되지 않으며 앞으로 제거될 것"이라는 경고만 내고, **무선 진단(Wireless Diagnostics)** 앱이나 `wdutil` 명령을 쓰라고 안내해요. 무선 진단 앱에는 채널을 골라 잡는 스니퍼 창이 있어요. 연결된 AP의 자세한 정보는 Option 키를 누른 채 메뉴 막대의 Wi-Fi 아이콘을 누르면 보여요.

### 5.4 도구들 { #tools }

| 도구 | 쓰임새 |
| --- | --- |
| Wireshark / tshark / dumpcap | 802.11 프레임을 잡고 해석하기. 이 시리즈의 기본 도구 |
| tcpdump | 모니터 모드 인터페이스에서 잡기(`-I`), 간단한 확인 |
| Kismet | 수동적인 무선 감시와 조사. 채널 호핑, 네트워크·기기 목록, GPS를 붙여 지도 만들기 |
| Aircrack-ng 묶음 | `airmon-ng`(모니터 모드), `airodump-ng`(목록과 캡처) 등. 원래 WEP/WPA 점검 도구 |
| 무선 조사(site survey) 도구 | 건물 도면 위에 신호 세기를 그려 사각지대와 **모르는 AP** 찾기(NetSpot, inSSIDer 등) |
| 스펙트럼 분석기 | 802.11이 아닌 전파까지 포함해 주파수 대역의 잡음과 간섭원 찾기 |

!!! note "이 시리즈가 다루는 무선의 범위"
    4.5~4.7강은 **Wi-Fi(802.11)**만 다뤄요. 블루투스·BLE, ZigBee, 휴대전화망(LTE·5G) 같은 다른 무선은 장비와 방법이 따로 있어요. 블루투스·BLE는 Ubertooth One 같은 전용 수신기로 pcap을 만들면 Wireshark로 읽을 수 있으니, 사건에 그런 기기가 얽히면 그 분야의 전문 도구와 인력을 함께 찾으세요.

### 5.5 무선 컨트롤러의 기록 { #controller }

AP가 여러 대인 조직은 보통 **무선 컨트롤러**(또는 클라우드 관리 도구)로 AP를 한꺼번에 관리해요. 큰 조직만 쓰던 것이 이제는 중간 규모에도 흔합니다. 조사관에게 컨트롤러 기록은 금광이에요.

- **불법(rogue) AP 탐지**: 우리 AP가 아닌데 우리 SSID를 내보내는 AP, 유선망에 꽂힌 모르는 AP
- 주변 AP 목록(평소 모습의 기준선)
- 기기 목록과 행동: 어느 기기가 언제 어느 AP에 붙었다 떨어졌는지, **AP를 옮겨 간 기록으로 본 이동 경로**
- AP·기기별 신호 세기, 혼잡이나 간섭 때문에 채널을 바꾼 기록

대부분 syslog로 내보낼 수 있으니, 평소에 중앙 로그 시스템(2부)으로 모아 두면 사건 때 바로 쓸 수 있어요. 60초 캡처는 "지금 이 순간"이고, 컨트롤러 기록은 "지난 몇 주"예요.

## 6. 실습: 3층 60초 조사 캡처 읽기 { #lab }

### 6.1 실습 데이터 { #lab-data }

센서는 채널 1, 6, 11, 36, 44를 **200ms씩 돌아가며** 들었다고 가정해요(1초에 한 바퀴). 3층의 무선 구성은 다음과 같고, 이 표는 **답**이니 처음에는 가려 두고 캡처에서 직접 찾아보세요.

??? note "실습 데이터의 구성(답)"
    - 회사 AP 세 대(`ap-3f-01`~`03`, 채널 1·6·36). 각각 `CORP-WiFi`(802.1X)와 `CORP-Guest`(WPA3-Personal, SAE)를 내보냄
    - 시설팀 CCTV 관리망(채널 44, SSID를 숨김, PSK)
    - 채널 11의 `CORP-WiFi`(PSK). 자산 목록에 없는 AP
    - 채널 11의 애드혹 망 `PRN-SETUP-3F`(암호 없음)
    - 옆 회사의 `NEXTDOOR-5G`(약한 신호)
    - 회사 노트북 한 대(`ap-3f-02`에 붙어 데이터 송수신), 시설팀 태블릿 한 대, 무작위 MAC을 쓰는 휴대전화들

??? example "mk45.py (실습 캡처 만들기, scapy 필요)"
    ```python
    #!/usr/bin/env python3
    """mk45.py (lab 4.5, hypothetical case): a 60-second monitor-mode survey of one office floor with a
    channel-hopping sensor, plus what the same laptop captured on its own interface (managed mode).
    Usage: python3 mk45.py OUTDIR   (needs scapy)"""
    import sys, os, random
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Elt, Dot11EltRates,
                           Dot11EltDSSSet, Dot11EltRSN, AKMSuite, RSNCipherSuite, Dot11QoS, Ether, IP, UDP, TCP, DNS,
                           DNSQR, DNSRR, PcapWriter, conf)

    random.seed(45)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794967200.0                     # 2026-11-18 02:00:00 UTC = 11:00 KST
    FREQ = {1: 2412, 6: 2437, 11: 2462, 36: 5180, 44: 5220}
    HOP = [1, 6, 11, 36, 44]              # the sensor changes channel every 200 ms
    DWELL = 0.2

    def channel_at(t):
        return HOP[int((t - T0) / DWELL) % len(HOP)]

    def radiotap(ch, dbm):
        flags = 0x00a0 if ch < 15 else 0x0140          # 2.4 GHz CCK / 5 GHz OFDM
        return RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=2 if ch < 15 else 12,
                        ChannelFrequency=FREQ[ch], ChannelFlags=flags, dBm_AntSignal=dbm)

    def rsn(akm):
        """akm: 1 = 802.1X, 2 = PSK, 5 = 802.1X-SHA256, 8 = SAE. MFP capable/required follows WPA3 practice."""
        akms = [AKMSuite(suite=a) for a in akm]
        mfp = 0x00c0 if 8 in akm else (0x0080 if 5 in akm else 0)
        return Dot11EltRSN(group_cipher_suite=RSNCipherSuite(cipher=4), nb_pairwise_cipher_suites=1,
                           pairwise_cipher_suites=[RSNCipherSuite(cipher=4)], nb_akm_suites=len(akms),
                           akm_suites=akms, mfp_capable=1 if mfp else 0, mfp_required=1 if mfp == 0x00c0 else 0)

    #        BSSID                SSID            ch  dBm  capability   security
    BSS = [('00:22:1c:30:01:10', 'CORP-WiFi',      1, -48, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:01:11', 'CORP-Guest',     1, -48, 'ESS+privacy', [8]),
           ('00:22:1c:30:02:10', 'CORP-WiFi',      6, -61, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:02:11', 'CORP-Guest',     6, -61, 'ESS+privacy', [8]),
           ('00:22:1c:30:03:10', 'CORP-WiFi',     36, -57, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:03:11', 'CORP-Guest',    36, -57, 'ESS+privacy', [8]),
           ('00:22:1c:30:04:10', '',              44, -66, 'ESS+privacy', [2]),       # hidden SSID
           ('b8:27:eb:5a:07:c3', 'CORP-WiFi',     11, -39, 'ESS+privacy', [2]),       # not in the AP inventory
           ('1a:6f:22:90:3e:01', 'PRN-SETUP-3F',  11, -70, 'IBSS',        None),      # ad-hoc (IBSS)
           ('00:16:b4:71:aa:20', 'NEXTDOOR-5G',   36, -82, 'ESS+privacy', [2])]
    HIDDEN_NAME = 'FAC-CCTV'

    pkts = []
    def add(t, ch, dbm, frame):
        if channel_at(t) == ch:                         # only what the sensor hears on its current channel
            p = radiotap(ch, dbm + random.randint(-3, 3)) / frame
            p.time = t
            pkts.append(p)

    def ies(ssid, ch, sec):
        e = Dot11Elt(ID='SSID', info=ssid.encode()) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96] if ch < 15 else [0x8c, 0x98, 0xb0])
        e /= Dot11EltDSSSet(channel=ch)
        return e / rsn(sec) if sec else e

    seq = {}
    def sc(mac):
        seq[mac] = (seq.get(mac, random.randint(0, 4000)) + 1) % 4096
        return seq[mac] << 4

    # beacons every 102.4 ms
    for bssid, ssid, ch, dbm, cap, sec in BSS:
        t = T0 + random.uniform(0, 0.1)
        ts = random.randint(10**9, 10**11)
        while t < T0 + 60:
            da = 'ff:ff:ff:ff:ff:ff'
            add(t, ch, dbm, Dot11(type=0, subtype=8, addr1=da, addr2=bssid, addr3=bssid, SC=sc(bssid)) /
                Dot11Beacon(timestamp=ts + int((t - T0) * 1e6), beacon_interval=100, cap=cap) / ies(ssid, ch, sec))
            t += 0.1024

    # clients scanning: one sweep across all channels every so often
    CLIENTS = [('00:23:4a:11:22:33', ['CORP-WiFi', 'Home-5G', 'CafeFree_WiFi'], 5.0, -52),   # corp laptop, real MAC
               ('da:a1:19:4e:77:02', [''], 7.0, -63),                                          # phone, randomised MAC
               ('6e:0c:f1:83:15:9b', [''], 9.0, -71),
               ('00:20:67:77:00:42', [HIDDEN_NAME], 3.0, -60)]                                # facilities tablet
    for mac, ssids, every, dbm in CLIENTS:
        t = T0 + random.uniform(0, every)
        while t < T0 + 60:
            src = mac if not mac.startswith(('da', '6e')) else '%02x:%02x:%02x:%02x:%02x:%02x' % (
                (random.randint(0, 255) & 0xfc) | 0x02, *[random.randint(0, 255) for _ in range(5)])
            for ch in HOP:                               # the client visits every channel briefly
                for s in ssids:
                    tp = t + HOP.index(ch) * 0.03 + random.uniform(0, 0.005)
                    add(tp, ch, dbm, Dot11(type=0, subtype=4, addr1='ff:ff:ff:ff:ff:ff', addr2=src, addr3='ff:ff:ff:ff:ff:ff', SC=sc(src)) /
                        Dot11ProbeReq() / Dot11Elt(ID='SSID', info=s.encode()) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
                    for bssid, ssid, bch, bdbm, cap, sec in BSS:   # APs that carry the name answer
                        real = HIDDEN_NAME if (ssid == '' and bssid.endswith('04:10')) else ssid
                        hidden = ssid == '' and cap != 'IBSS'
                        if bch == ch and cap != 'IBSS' and ((s == '' and not hidden) or s == real):   # a hidden AP answers only its own name
                            add(tp + 0.002, ch, bdbm, Dot11(type=0, subtype=5, addr1=src, addr2=bssid, addr3=bssid, SC=sc(bssid)) /
                                Dot11ProbeResp(timestamp=random.randint(10**9, 10**11), beacon_interval=100, cap=cap) / ies(real, ch, sec))
            t += every + random.uniform(-0.7, 0.7)

    # the laptop is associated to ap-3f-02 (channel 6): protected QoS data in both directions
    LAPTOP, AP2 = '00:23:4a:11:22:33', '00:22:1c:30:02:10'
    GW = '00:22:1c:00:00:01'                              # wired gateway MAC behind the AP
    t = T0 + 0.3
    while t < T0 + 60:
        up = random.random() < 0.4
        body = Dot11QoS() / bytes(random.randbytes(random.choice([76, 92, 120, 517, 1380])))
        if up:
            f = Dot11(type=2, subtype=8, FCfield='to_DS+protected', addr1=AP2, addr2=LAPTOP, addr3=GW, SC=sc(LAPTOP)) / body
        else:
            f = Dot11(type=2, subtype=8, FCfield='from_DS+protected', addr1=LAPTOP, addr2=AP2, addr3=GW, SC=sc(AP2)) / body
        add(t, 6, -52 if up else -61, f)
        t += random.expovariate(25)

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/survey-3F_monitor.pcap', linktype=127, sync=True)
    for p in pkts:
        w.write(p)
    w.close()

    # what the laptop itself saw in managed mode: plain Ethernet frames, no 802.11 headers
    m = []
    def eth(t, src, dst, l3):
        p = Ether(src=src, dst=dst) / l3
        p.time = t
        m.append(p)
    LIP, DNS_IP = '10.10.6.44', '10.10.1.53'
    for i, (name, ip) in enumerate([('intranet.corp.example', '10.10.1.80'), ('login.cloud-suite.example', '198.51.100.210')]):
        t = T0 + 12 + i * 9
        q = random.randint(1, 65535); sp = random.randint(40000, 60000)
        eth(t, LAPTOP, GW, IP(src=LIP, dst=DNS_IP) / UDP(sport=sp, dport=53) / DNS(id=q, rd=1, qd=DNSQR(qname=name)))
        eth(t + 0.004, GW, LAPTOP, IP(src=DNS_IP, dst=LIP) / UDP(sport=53, dport=sp) / DNS(id=q, qr=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=ip, ttl=300)))
        cp = random.randint(40000, 60000)
        eth(t + 0.01, LAPTOP, GW, IP(src=LIP, dst=ip) / TCP(sport=cp, dport=443, flags='S', seq=1000))
        eth(t + 0.02, GW, LAPTOP, IP(src=ip, dst=LIP) / TCP(sport=443, dport=cp, flags='SA', seq=5000, ack=1001))
        eth(t + 0.021, LAPTOP, GW, IP(src=LIP, dst=ip) / TCP(sport=cp, dport=443, flags='A', seq=1001, ack=5001))
    w = PcapWriter(OUT + '/laptop-wlan0_managed.pcap', linktype=1, sync=True)
    for p in m:
        w.write(p)
    w.close()
    print(len(pkts), 'monitor frames,', len(m), 'managed frames')
    ```

```sh
cd ~/lab45                    # mk45.py와 survey45.py를 여기에 둬요
python3 mk45.py data          # scapy가 있는 파이썬으로
md5sum data/*.pcap
```

**(직접 실행 결과)**

```text
1573 monitor frames, 10 managed frames
66d96d02e53eec5f182fcea173f9eacb  data/laptop-wlan0_managed.pcap
0a74860898f0b4248d5416ba5c7e08ee  data/survey-3F_monitor.pcap
```

### 6.2 첫눈에: 캡처 형식이 다르다 { #first-look }

```sh
cd ~/lab45/data
capinfos survey-3F_monitor.pcap | grep -E 'encap|Number of packets|First|Last'
capinfos laptop-wlan0_managed.pcap | grep encap
tshark -r survey-3F_monitor.pcap | head -3
```

**(직접 실행 결과)**

```text
File encapsulation:  IEEE 802.11 plus radiotap radio header
Number of packets:   1573
First packet time:   2026-11-18 02:00:00.000442
Last packet time:    2026-11-18 02:00:59.933912
File encapsulation:  Ethernet
    1   0.000000 00:22:1c:30:01:11 → Broadcast    802.11 100 Beacon frame, SN=3063, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
    2   0.026746 00:22:1c:30:01:10 → Broadcast    802.11 103 Beacon frame, SN=336, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
    3   0.102400 00:22:1c:30:01:11 → Broadcast    802.11 100 Beacon frame, SN=3064, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
```

- 조사 캡처의 형식은 **"IEEE 802.11 plus radiotap radio header"**예요. radiotap은 수신한 카드가 붙여 주는 머리로, 채널(주파수), 신호 세기(dBm), 전송 속도 같은 **전파 정보**가 들어 있어요. 이것은 공중을 날아다닌 프레임의 일부가 아니라 **수신기의 관찰 기록**입니다.
- 노트북이 자기 인터페이스에서 잡은 캡처는 그냥 **Ethernet**이에요(3절의 관리 모드).
- 첫 프레임들은 **비컨(Beacon)**이에요. AP가 "여기 이런 네트워크가 있다"고 보통 1초에 10번쯤(BI=100, 약 102.4ms마다) 외치는 관리 프레임입니다.

### 6.3 네트워크 목록 만들기 { #network-list }

비컨에서 BSSID, 채널, 종류(ESS/IBSS), 보안 방식, 평균 신호 세기, SSID를 뽑아 표로 만드는 짧은 스크립트예요. tshark 4.2는 SSID를 16진수로 찍어서(SSID는 아무 바이트나 될 수 있으니까요) 스크립트가 글자로 바꿔요. 숨긴 SSID는 tshark가 `<MISSING>`으로 찍어요.

??? example "survey45.py"
    ```python
    #!/usr/bin/env python3
    """survey45.py: summarise a monitor-mode capture: networks from beacons, and who probed for what.
    Usage: python3 survey45.py capture.pcap"""
    import sys, subprocess
    from collections import defaultdict

    AKM = {'1': '802.1X', '2': 'PSK', '5': '802.1X-SHA256', '8': 'SAE'}

    def fields(flt, *names):
        out = subprocess.run(['tshark', '-r', sys.argv[1], '-Y', flt, '-T', 'fields', '-E', 'separator=/t',
                              *sum((['-e', n] for n in names), [])], capture_output=True, text=True).stdout
        return [line.split('\t') for line in out.splitlines()]

    def ssid(hexstr):
        """tshark 4.2 prints the SSID as hex; an empty (hidden or wildcard) SSID shows as <MISSING>."""
        try:
            return bytes.fromhex(hexstr).decode('utf-8', 'replace')
        except ValueError:
            return ''

    def randomised(mac):
        return int(mac[:2], 16) & 0x02 != 0          # "locally administered" bit

    nets = {}
    sig = defaultdict(list)
    for bssid, ch, ibss, akm, s, dbm in fields('wlan.fc.type_subtype == 0x0008', 'wlan.bssid', 'wlan_radio.channel',
                                                'wlan.fixed.capabilities.ibss', 'wlan.rsn.akms.type', 'wlan.ssid',
                                                'radiotap.dbm_antsignal'):
        sec = '+'.join(AKM.get(a, a) for a in akm.split(',')) if akm else 'open'
        nets[bssid] = (ch, 'IBSS' if ibss == 'True' else 'ESS', sec, ssid(s) or '<hidden>')
        sig[bssid].append(int(dbm))
    print(f'{"BSSID":<18} {"ch":>3} {"type":<4} {"security":<20} {"dBm":>4} {"beacons":>7}  SSID')
    for b, (ch, kind, sec, s) in sorted(nets.items(), key=lambda x: (x[1][3], int(x[1][0]))):
        print(f'{b:<18} {ch:>3} {kind:<4} {sec:<20} {sum(sig[b]) // len(sig[b]):>4} {len(sig[b]):>7}  {s}')

    print()
    probes = defaultdict(set)
    for sa, s in fields('wlan.fc.type_subtype == 0x0004', 'wlan.sa', 'wlan.ssid'):
        probes[sa].add(ssid(s) or '(any)')
    print(f'{"client":<18} {"random?":<7}  probed for')
    for sa, names in sorted(probes.items(), key=lambda x: (randomised(x[0]), x[0])):
        print(f'{sa:<18} {"yes" if randomised(sa) else "no":<7}  {", ".join(sorted(names))}')
    ```

```sh
python3 ../survey45.py survey-3F_monitor.pcap
```

**(직접 실행 결과, 앞부분)**

```text
BSSID               ch type security              dBm beacons  SSID
00:22:1c:30:04:10   44 ESS  PSK                   -67     117  <hidden>
00:22:1c:30:01:11    1 ESS  SAE                   -48     117  CORP-Guest
00:22:1c:30:02:11    6 ESS  SAE                   -61     117  CORP-Guest
00:22:1c:30:03:11   36 ESS  SAE                   -57     117  CORP-Guest
00:22:1c:30:01:10    1 ESS  802.1X+802.1X-SHA256  -48     117  CORP-WiFi
00:22:1c:30:02:10    6 ESS  802.1X+802.1X-SHA256  -62     117  CORP-WiFi
b8:27:eb:5a:07:c3   11 ESS  PSK                   -40     117  CORP-WiFi
00:22:1c:30:03:10   36 ESS  802.1X+802.1X-SHA256  -57     117  CORP-WiFi
00:16:b4:71:aa:20   36 ESS  PSK                   -83     117  NEXTDOOR-5G
1a:6f:22:90:3e:01   11 IBSS open                  -71     118  PRN-SETUP-3F
```

표를 읽어 봐요.

- **ESS `CORP-WiFi`**: 같은 이름의 BSSID가 네 개예요. 그중 셋(`00:22:1c:30:0X:10`)은 주소 앞부분이 같고, 채널 1·6·36에 하나씩, 보안은 **802.1X**(회사 계정 인증)예요. 각 AP는 끝자리가 `:11`인 BSSID로 `CORP-Guest`(SAE, 즉 WPA3-Personal)도 함께 내보내요. **BSSID 6개 = AP 3대**입니다.
- **수상한 `CORP-WiFi`**: `b8:27:eb:5a:07:c3`은 나머지와 완전히 달라요.
    - 보안이 **PSK**(공유 비밀번호)예요. 회사 `CORP-WiFi`는 802.1X인데 이 AP만 비밀번호를 요구합니다. 노트북이 이 AP를 "같은 이름의 네트워크"로 보고 붙으려 하면, 보안 방식이 달라 **비밀번호 입력 창**이 뜰 수 있어요. 1절의 신고 내용과 맞아요.
    - 채널 11은 회사 AP가 쓰지 않는 채널이에요.
    - 신호가 **-40 dBm으로 가장 세요.** 센서 바로 가까이에 있다는 뜻이에요(dBm은 0에 가까울수록 셉니다).
    - 앞 세 바이트 `b8:27:eb`(OUI)는 Wireshark의 제조사 목록에서 **Raspberry Pi Foundation**으로 나와요(`tshark -G manuf | grep -i ^b8:27:eb`). 소형 컴퓨터로 만든 가짜 AP일 가능성이 있어요. 다만 MAC 주소는 바꿀 수 있으니 **단서**일 뿐이에요.
- **숨긴 SSID**: 채널 44의 `00:22:1c:30:04:10`은 비컨에 이름을 비워 보내요. 이름은 6.5절에서 찾아요.
- **IBSS `PRN-SETUP-3F`**: 종류가 IBSS(애드혹)이고 암호가 없어요. 이름으로 보아 새 프린터의 초기 설정망이 켜진 채로 남은 것 같아요. 이번 사건과는 별개지만, 누구나 붙을 수 있는 망이 사무실 안에 있다는 것은 **따로 정리할 일**이에요. BSSID의 첫 바이트 `1a`는 "로컬 관리" 비트가 켜진 무작위 주소인데, IBSS의 BSSID는 원래 이렇게 무작위로 정해요.
- **`NEXTDOOR-5G`**: -83 dBm으로 약해요. 옆 회사의 망으로, 평소 모습의 일부예요.

### 6.4 [주의] 채널을 옮겨 다니면 놓치는 것 { #hopping }

모든 BSSID의 비컨 수가 117개 안팎이에요. 60초 동안 102.4ms마다 비컨을 보냈다면 약 586개여야 하는데, **5분의 1만** 잡혔어요. 센서가 다섯 채널을 200ms씩 돌아가며 들었으니, 한 채널에 머문 시간이 전체의 5분의 1이기 때문이에요.

```sh
tshark -r survey-3F_monitor.pcap -Y 'wlan.fc.type == 2' -T fields -e wlan_radio.channel | sort | uniq -c
tshark -r survey-3F_monitor.pcap -Y 'wlan.fc.type == 2' | head -3
```

**(직접 실행 결과)**

```text
    295 6
    7   0.299558 00:22:1c:00:00:01 → 00:23:4a:11:22:33 802.11 117 QoS Data, SN=1210, FN=0, Flags=.p....F.
    9   0.361779 00:22:1c:00:00:01 → 00:23:4a:11:22:33 802.11 161 QoS Data, SN=1211, FN=0, Flags=.p....F.
   10   0.362573 00:23:4a:11:22:33 → 00:22:1c:00:00:01 802.11 117 QoS Data, SN=0, FN=0, Flags=.p.....T
```

노트북의 데이터 프레임도 센서가 채널 6에 있던 동안의 것만 잡혔어요. **호핑 캡처는 "무엇이 있는지" 훑기에는 좋지만, "무슨 일이 있었는지" 완전히 남기지는 못해요.** 특정 AP나 기기의 대화를 온전히 잡아야 한다면 그 채널에 **고정**하고, 여러 채널이 필요하면 카드를 여러 장 쓰세요.

데이터 프레임의 `Flags`에 있는 `p`는 **Protected**, 즉 암호화됐다는 뜻이에요. `T`는 기기에서 AP 쪽(To DS), `F`는 AP에서 기기 쪽(From DS)이고요. 화살표 양쪽에 AP 주소 대신 `00:22:1c:00:00:01`(유선 쪽 게이트웨이)이 보이는 이유는 802.11 머리의 **주소 네 칸**과 관계가 있어요. 4.6강에서 자세히 봅니다.

### 6.5 숨긴 SSID의 이름 찾기 { #hidden-ssid }

SSID를 숨겨도, 그 망에 붙으려는 기기는 **이름을 넣어 직접 물어봐야** 해요(디렉티드 프로브 요청). 그러면 AP는 이름이 든 프로브 응답을 돌려줍니다.

```sh
tshark -r survey-3F_monitor.pcap -Y 'wlan.bssid == 00:22:1c:30:04:10 && wlan.fc.type_subtype == 0x0005' \
  -T fields -e frame.time_relative -e wlan.da -e wlan.ssid | head -3
python3 -c "print(bytes.fromhex('4641432d43435456').decode())"
```

**(직접 실행 결과)**

```text
4.818332000	00:20:67:77:00:42	4641432d43435456
10.998511000	00:20:67:77:00:42	4641432d43435456
44.807395000	00:20:67:77:00:42	4641432d43435456
FAC-CCTV
```

숨긴 SSID의 이름은 **`FAC-CCTV`**이고, `00:20:67:77:00:42`(시설팀 태블릿)가 그 이름을 물을 때마다 드러났어요. **SSID 숨기기는 보안 기능이 아니에요.** 오히려 그 망을 기억하는 기기들이 어디서든 이름을 외치고 다니게 만들어요.

### 6.6 프로브 요청: 기기가 기억하는 네트워크 { #probes }

survey45.py 출력의 뒷부분이에요.

**(직접 실행 결과, 일부)**

```text
client             random?  probed for
00:20:67:77:00:42  no       FAC-CCTV
00:23:4a:11:22:33  no       CORP-WiFi, CafeFree_WiFi, Home-5G
0e:37:e4:9e:b6:24  yes      (any)
26:c4:b7:0d:0c:10  yes      (any)
3a:15:b1:ef:14:9e  yes      (any)
…
da:6d:5a:55:9c:43  yes      (any)
```

- 회사 노트북 `00:23:4a:11:22:33`은 `CORP-WiFi`뿐 아니라 **`Home-5G`, `CafeFree_WiFi`**까지 이름을 넣어 찾고 있어요. 기기가 예전에 붙었던 네트워크 목록(PNL, Preferred Network List)이 공중에 그대로 흘러나온 거예요. 조사관에게는 "이 기기가 어디에 갔었나"의 단서가 되고, 공격자에게는 그 이름으로 가짜 AP를 띄울 미끼가 됩니다(4.7강).
- 나머지 14개 주소는 모두 **로컬 관리 비트가 켜진 무작위 MAC**이고, 이름 없이(`(any)`) 주변 망을 찾아요. 요즘 휴대전화는 검색할 때마다 MAC을 바꾸기 때문에, 이 14개가 **기기 14대라는 뜻이 아니에요.** 이번 데이터에서는 휴대전화 두 대가 검색할 때마다 주소를 바꾼 결과예요.

### 6.7 모니터 모드 캡처와 관리 모드 캡처 비교 { #monitor-vs-managed }

```sh
tshark -r laptop-wlan0_managed.pcap | head -5
```

**(직접 실행 결과)**

```text
    1   0.000000   10.10.6.44 → 10.10.1.53   DNS 81 Standard query 0xac07 A intranet.corp.example
    2   0.004000   10.10.1.53 → 10.10.6.44   DNS 118 Standard query response 0xac07 A intranet.corp.example A 10.10.1.80
    3   0.010000   10.10.6.44 → 10.10.1.80   TCP 54 40865 → 443 [SYN] Seq=0 Win=8192 Len=0
    4   0.020000   10.10.1.80 → 10.10.6.44   TCP 54 443 → 40865 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0
    5   0.021000   10.10.6.44 → 10.10.1.80   TCP 54 40865 → 443 [ACK] Seq=1 Ack=1 Win=8192 Len=0
```

같은 노트북의 같은 시간대인데, 노트북 자신의 캡처에는 DNS 이름과 IP 주소, TCP 연결이 다 보이고, 공중에서 잡은 모니터 캡처에는 **암호화된 데이터 프레임의 크기와 시각, MAC 주소**만 보여요.

| | 관리 모드(기기 자신) | 모니터 모드(공중) |
| --- | --- | --- |
| 보이는 범위 | 그 기기의 트래픽만 | 그 채널의 모든 AP와 기기 |
| 암호화 | 풀린 뒤라 IP 이상이 다 보임 | 데이터는 암호화된 채(키가 있으면 풀 수 있음) |
| 802.11 관리 정보(비컨, 프로브, 인증·연결) | 안 보임 | 보임 |
| 전파 정보(채널, 신호 세기) | 안 보임 | radiotap에 있음 |
| 잘 맞는 질문 | "이 PC가 무엇을 주고받았나" | "이 공간에 어떤 무선이 있고, 누가 누구에게 붙었나" |

## 7. 실제 조사에서의 해석 { #in-practice }

- **가짜 AP 찾기.** 신호 세기(-40 dBm)를 따라 지향성 안테나나 휴대용 조사 도구를 들고 움직이면 장비의 위치를 좁힐 수 있어요. 무선 컨트롤러의 rogue AP 목록과 유선 스위치의 MAC 주소 표(그 장비가 유선에도 꽂혀 있다면)를 함께 확인합니다. 장비를 찾으면 사진을 찍고, 전원을 끄기 전에 무엇을 보존할지(메모리, 저장 장치) 정해요.
- **피해 범위.** "회사 계정 비밀번호를 넣어 봤다"는 직원의 계정은 노출된 것으로 보고 비밀번호를 바꾸고, 그 계정의 최근 로그인 기록을 확인해요. 가짜 AP에 붙은 기기가 있었다면 그 기기의 트래픽이 공격자 장비를 지났을 수 있어요(4.7강).
- **기준선.** 이번처럼 "평소 모습"(우리 AP의 BSSID, 채널, 보안 방식, 대략의 신호 세기)을 미리 알아야 이상한 것이 보여요. 정기 조사 결과와 컨트롤러의 AP 목록을 기준선으로 보관하세요.
- **한계.** 60초짜리 호핑 캡처는 표본이에요. 가짜 AP가 언제부터 있었는지, 누가 붙었는지는 컨트롤러 기록, 노트북의 무선 연결 기록(Windows의 WLAN-AutoConfig 이벤트 로그 등), 다른 시간대의 캡처로 채워야 해요.

## 8. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] Wi-Fi 7(802.11be)과 6 GHz"
    802.11be(Wi-Fi 7)는 2025년 7월 22일 IEEE 802.11be-2024로 최종 발행됐고, Wi-Fi Alliance의 인증 프로그램은 2024년 1월 시작됐어요. 2.4·5·6 GHz를 동시에 쓰는 **MLO(Multi-Link Operation)**가 인증의 필수 기능이라, 한 기기의 통신이 여러 대역과 채널에 나뉘어 흐를 수 있어요. 한 채널만 듣는 센서로는 대화의 일부만 보일 수 있다는 뜻이에요. 또 6 GHz 대역은 **WPA3나 Enhanced Open(OWE)만** 허용하고 **관리 프레임 보호(PMF)가 필수**예요(암호 없는 망과 WPA2는 안 됨). Wi-Fi 7 망은 여기에 비컨 보호와 GCMP-256까지 요구해요. 관리 프레임을 위조하는 공격이 어려워지는 대신, 분석할 때 보이는 정보도 줄어요(4.6강, 4.7강).

!!! info "[보충] MAC 주소 무작위화"
    요즘 휴대전화와 노트북은 망을 검색할 때 무작위 MAC을 쓰고, 망마다 다른 "개인 주소"를 쓰는 기능도 기본으로 켜져 있는 경우가 많아요. Apple은 연결되지 않은 상태의 검색에 무작위 MAC을 쓰고, 프로브 요청마다 값을 바꾸며, iOS 16.1·macOS 13.1부터는 MAC이 바뀔 때 **순서 번호도 무작위로** 바꾼다고 밝히고 있어요. 그래서 예전처럼 "프로브 요청의 MAC으로 기기를 세거나 따라가기"는 잘 안 돼요. 한편 이번 실습의 노트북처럼 이름을 넣어 찾는 디렉티드 프로브나, 무작위화를 끈 회사 기기는 여전히 많은 것을 드러냅니다.

!!! info "[변경됨] 수집 장비"
    AirPcap 단종(2018년 판매 종료)과 macOS `airport` 명령의 폐지 예고(14.4부터 경고)는 5.3절에 정리했어요. Windows에서는 Npcap의 802.11 지원, macOS에서는 무선 진단 앱이 그 자리를 대신해요.

## 9. 정리 { #summary }

- 무선은 **퍼지는 매체**라, 엿듣기는 완전히 수동적이고 들키지 않으며 건물 밖에서도 가능해요. 그래서 공격자에게 약한 고리예요.
- 카드의 모드는 마스터(AP), 관리(클라이언트), 애드혹(IBSS), 모니터(RFMON) 네 가지예요. **관리 모드 캡처는 이더넷처럼** 자기 트래픽만, **모니터 모드 캡처는 그 채널의 모든 802.11 프레임**을 radiotap 정보와 함께 보여 줘요.
- SSID는 이름일 뿐 증명이 아니에요. BSSID는 AP 무선의 MAC이고, AP 한 대가 여러 개를 쓸 수 있어요. 같은 SSID의 여러 AP가 ESS를 이루고, IBSS는 AP 없는 애드혹 망이에요.
- 모니터 모드는 드라이버 지원이 관건이에요. Linux는 `iw`·`airmon-ng`, Windows는 Npcap의 802.11 지원, macOS는 무선 진단 앱. **[변경됨]** AirPcap은 단종, `airport`는 폐지 예고.
- 무선 컨트롤러의 기록(rogue AP, 기기의 연결·이동, 신호)은 몇 주치 역사를 주니 중앙 로그로 모아 두세요.
- 실습에서 확인한 것: 같은 SSID인데 **보안 방식·채널·제조사 OUI·신호 세기가 다른 AP**는 가짜 AP 후보, 숨긴 SSID는 디렉티드 프로브와 응답에서 드러남, 프로브 요청은 기기의 PNL을 흘림, 무작위 MAC은 기기 수가 아님.
- [주의] 채널 호핑 캡처는 표본이에요. 이번에는 비컨과 데이터의 약 5분의 1만 잡혔어요.

## 복습 문제 { #review }

**문제 1. (모드)** 동료가 노트북에서 Wireshark를 켜고 회사 와이파이에 붙은 채 30분을 잡았는데, 비컨도 다른 사람의 프레임도 하나도 없고 자기 PC의 IP 트래픽만 있다고 해요. 왜 그럴까요? 주변 무선을 보려면 어떻게 해야 하나요?

??? success "정답과 해설"
    카드가 **관리 모드**였기 때문이에요. 관리 모드에서는 카드가 802.11 프레임을 이더넷 프레임으로 바꿔 넘겨주고, 암호가 풀린 자기 트래픽만 보여 줘요. 주변의 비컨, 프로브, 다른 기기의 프레임을 보려면 **모니터 모드**를 지원하는 카드와 드라이버로 모니터 모드를 켜고(Linux의 `iw dev … set type monitor`, Wireshark의 Monitor Mode 체크, `dumpcap -I` 등) 원하는 채널에 맞춰 잡아야 해요. 그리고 그 전에 조사가 승인된 범위인지 확인합니다.

**문제 2. (BSSID 수)** 조사 결과 표에 `CORP-WiFi`와 `CORP-Guest`의 BSSID가 모두 합쳐 12개예요. 보고서에 "3층에 회사 AP가 12대 있다"고 써도 될까요?

??? success "정답과 해설"
    안 돼요. AP 한 대가 SSID마다, 그리고 대역(2.4/5/6 GHz)마다 BSSID를 따로 쓰는 일이 흔해요. 이번 실습에서도 BSSID 6개가 AP 3대였어요(끝자리만 `:10`/`:11`로 다름). 주소의 공통 부분, 채널, 신호 세기를 묶어 보고, 가장 확실하게는 무선 컨트롤러의 AP 목록과 맞춰 봐야 해요.

**문제 3. (가짜 AP)** 같은 `CORP-WiFi`인데 한 BSSID만 의심스럽다고 판단한 근거를 네 가지 들어 보세요. 그중 가장 믿을 만한 것과 가장 약한 것은?

??? success "정답과 해설"
    ① 보안 방식이 PSK(회사 망은 802.1X), ② 회사 AP가 쓰지 않는 채널 11, ③ 다른 AP와 전혀 다른 주소(OUI가 Raspberry Pi Foundation), ④ 센서 가까이에 있음을 뜻하는 가장 센 신호(-40 dBm). 가장 믿을 만한 것은 ①이에요. 회사 설정과 정면으로 어긋나고, 1절의 "비밀번호를 묻는다"는 증상과도 맞아요. 가장 약한 것은 ③이에요. MAC 주소는 소프트웨어로 바꿀 수 있어서 제조사 OUI는 단서일 뿐이에요. 신호 세기도 센서의 위치와 벽에 따라 달라지니 위치를 좁히는 데 쓰고, 판단의 근거로는 보조로만 씁니다.

**문제 4. (숨긴 SSID)** 시설팀이 "CCTV 망은 SSID를 숨겨서 밖에서는 안 보인다"고 말해요. 이번 실습 결과로 어떻게 답할까요?

??? success "정답과 해설"
    숨겨도 그 망을 쓰는 기기(태블릿)가 이름을 넣은 프로브 요청을 보내고, AP가 이름이 든 프로브 응답을 돌려줘서 이름이 드러났어요(`FAC-CCTV`). 게다가 그 태블릿은 회사 밖에서도 그 이름을 외치고 다닐 수 있어요. SSID 숨기기는 보안 기능이 아니니, WPA3 같은 강한 인증과 망 분리로 보호하고, 숨기기에 기대지 말라고 권해요.

**문제 5. (프로브와 무작위 MAC)** 프로브 요청에서 서로 다른 MAC 주소 16개가 나왔어요. "주변에 기기 16대가 있었다"고 할 수 있을까요?

??? success "정답과 해설"
    없어요. 16개 중 14개는 첫 바이트의 로컬 관리 비트가 켜진 **무작위 MAC**이고, 요즘 기기는 검색할 때마다 이런 주소를 새로 만들어요. 이번 데이터에서는 휴대전화 두 대가 만든 주소였어요. 무작위화하지 않은 주소(회사 노트북, 시설팀 태블릿)만 기기 하나로 셀 수 있고, 나머지는 컨트롤러의 연결 기록처럼 다른 근거가 필요해요.

**문제 6. (호핑)** 한 직원의 노트북이 가짜 AP에 붙어 무엇을 주고받았는지 공중에서 잡아 보고 싶어요. 이번처럼 다섯 채널을 도는 센서로 잡으면 될까요?

??? success "정답과 해설"
    충분하지 않아요. 이번 실습에서 호핑 센서는 각 채널에 5분의 1의 시간만 머물러, 비컨도 데이터도 약 5분의 1만 잡혔어요. 가짜 AP의 채널(11)에 **고정**한 카드로 잡아야 대화를 온전히 남길 수 있고, 주변 조사도 계속하려면 카드를 하나 더 써서 호핑을 맡기세요. 그리고 PSK 망이라도 데이터는 암호화돼 있어서, 내용을 보려면 비밀번호와 연결 시작 부분의 4방향 핸드셰이크가 필요해요(4.6강, 4.7강).

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, scapy 2.8.0, tshark·capinfos 4.2.2. 실행 결과는 2026-12-12 오후(KST)에 얻었습니다. 무선 카드가 없는 환경이라 모니터 모드 설정 명령은 실행하지 않았어요.
- Riverbed, [AirPcap NX, Classic, TX End of Availability](https://support.riverbed.com/content/support/eos_eoa/steelcentral-cascade-opnet/AirPcap-NX_Classic-TX.html). 확인: 2026-12-12.
- Npcap, [Npcap Users' Guide](https://npcap.com/guide/npcap-users-guide.html)(802.11 지원과 모니터 모드). 확인: 2026-12-12.
- Apple Developer Forums, [airport -z no longer functions in 14.4](https://developer.apple.com/forums/thread/748397)(`airport` 폐지 경고 문구). 확인: 2026-12-12.
- Apple, [Wi-Fi privacy](https://support.apple.com/guide/security/secb9cb3140c)(플랫폼 보안 안내서, MAC 무작위화). 확인: 2026-12-12.
- Wikipedia, [IEEE 802.11be-2024](https://en.wikipedia.org/wiki/IEEE_802.11be-2024)(발행일, MLO). 확인: 2026-12-12.
- Cisco, [Migrate to Wi-Fi 7 and 6 GHz](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/223061-migrate-to-wi-fi-7-and-6ghz.pdf)(6 GHz와 Wi-Fi 7의 보안 요구 사항). 확인: 2026-12-12.
- 이 시리즈의 [1.11강](../part-1/network-evidence-acquisition.md)(캡처 지점과 장비), [4.3강](networkminer-caploader.md)(MAC 제조사 추정의 함정), 다음 회차 4.6강(802.11 프레임)과 4.7강(무선 공격).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 네트워크 이름, 주소는 가상입니다.
