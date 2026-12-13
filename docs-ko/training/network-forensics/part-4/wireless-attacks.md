---
title: "4.7강 — 무선 공격과 흔적: 인증 해제, 가짜 AP, 키 재설치 공격과 탐지"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.7강 — 무선 공격과 흔적: 인증 해제, 가짜 AP, 키 재설치 공격과 탐지 { #wireless-attacks }

!!! abstract "이번 회차의 범위"
    - 무선 공격의 지형: **오프라인 공격**(RFMON 수집만)과 **온라인 공격**(공격자가 전파를 쏨)의 구분
    - **WPA2-PSK 오프라인 비밀번호 추측**: 공중에 평문으로 흐르는 값과, 공격자에게 없는 단 하나(PSK)
    - **인증 해제 공격**: 위조한 관리 프레임으로 기기를 떨어뜨리기, 재연결을 유도해 핸드셰이크를 수집하기
    - **KRACK**(키 재설치), **RTS/CTS와 RF 서비스 거부**, **가짜 AP(Evil Twin)**
    - 캡처에서 이 공격들을 **탐지**하는 법: 인증 해제 급증, AP를 사칭한 프레임의 신호·순서 번호 불일치, 비컨 공백, 긴 CTS 예약
    - 실습: WIDS 경보가 울린 채널 6의 4분 캡처에서 인증 해제 공격과 CTS 홍수를 찾아내기, 보호된 프레임과 위조된 프레임 구분하기(직접 실행)
    - [주의] 조사자가 같은 기법(인증 해제 등)을 운영 중인 망에서 쓰는 것은 업무 중단과 법적 문제를 부른다는 점

!!! note "실습 환경과 표기"
    4.5·4.6강과 같이 이 작업 환경에는 **무선 카드가 없어요.** 실습 캡처는 파이썬 3.13과 scapy 2.8.0으로 802.11 프레임(radiotap 머리 포함)을 만들었고, 분석은 tshark·capinfos 4.2.2로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-13 오후(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소는 모두 지어낸 것이에요. 이 회차는 공격을 **탐지·해석**하는 관점으로, 공격 도구의 사용법이 아니라 공격이 캡처에 남기는 흔적을 다뤄요.

## 1. 상황: WIDS가 울렸어요 { #situation }

**(가상 사례)** 4.5강과 4.6강의 가짜 AP 사건을 정리하던 11월 18일 낮, 회사 무선 컨트롤러의 WIDS(무선 침입 탐지)가 **"인증 해제(deauthentication) 프레임 급증"** 경보를 올렸어요. 위치는 3층, 채널 6의 정규 AP `ap-3f-02`(`00:22:1c:30:02:10`, `CORP-WiFi`와 `CORP-Guest`를 함께 내보냄) 주변이에요. 컨트롤러의 모니터 라디오가 그 순간 채널 6을 **4분(12:05:00~12:09:00 KST)** 동안 저장했습니다.

이번 회차에서는 무선 공격의 종류를 익힌 뒤, 이 캡처에서 **무슨 공격이 언제 일어났고, 정상 동작과 어떻게 구분하는지** 확인해요. 4.5강에서 가짜 AP를 찾고, 4.6강에서 프레임을 읽고 복호화했다면, 이번에는 **공격 자체의 흔적**을 봅니다.

## 2. 무선 공격의 지형 { #landscape }

공격을 두 축으로 나눠 두면 캡처 해석이 쉬워져요.

- **오프라인 공격**은 **엿듣기만** 해요. 공격자는 모니터 모드로 받기만 하고 아무것도 보내지 않아서, 전자적으로는 탐지할 수 없어요(4.6강 7.1절의 "보관해 두고 나중에 푼다"). 비밀번호 추측이 대표예요.
- **온라인 공격**은 공격자가 **전파를 쏴요.** 프레임을 위조하거나 전파를 어지럽혀요. 흔적이 공중에 남으니 캡처와 WIDS로 탐지할 수 있어요.

이 축으로 주요 공격을 정리하면 이래요.

| 공격 | 성격 | 캡처에 남는 흔적 |
| --- | --- | --- |
| WPA2-PSK 비밀번호 추측 | 오프라인(핸드셰이크 1개면 충분) | 공격 자체는 흔적 없음. 추측에 쓸 4방향 핸드셰이크만 |
| 인증 해제 / 연결 해제 공격 | 온라인 | 위조된 인증 해제·연결 해제 프레임 급증 |
| 재연결 유도 → 핸드셰이크 수집 | 온라인 + 오프라인 | 인증 해제 직후 몰려드는 재연결과 핸드셰이크 |
| KRACK(키 재설치) | 온라인 | 핸드셰이크 메시지 재전송, 같은 키에서 PN(패킷 번호) 되돌아감 |
| RF / RTS·CTS 서비스 거부 | 온라인 | 전 구간 통신 중단, 위조 CTS 홍수, 비정상 채널 변경 |
| 가짜 AP(Evil Twin) | 온라인 | 같은 SSID의 새 BSSID, 센 신호, 다른 OUI(4.5강) |

**공격의 전형적인 흐름.** 실제 무선 공격은 대개 이 순서로 이어져요. ① 모니터 모드로 며칠에서 몇 주 동안 **조용히 정찰**해요(SSID, 보안 방식, 기기 수와 활동 시간). 이 단계는 탐지할 수 없어요. ② PSK 망이라면 모아 둔 핸드셰이크로 오프라인 추측을 하거나, 인증 해제로 재연결을 유도해 핸드셰이크를 새로 얻어요. ③ PSK를 얻으면 그 망에 **직접 붙어 안쪽에서** 공격을 이어 가거나, 사용자를 노린다면 **가짜 AP**를 세워 트래픽을 가로채요. 조사는 이 흐름에 맞춰 WIDS·컨트롤러 기록과 평소 패턴(기준선)을 거슬러 올라가는 방식이 돼요.

**무선의 약점을 노린 공격과, 무선을 통로로만 쓴 공격은 달라요.** 공격자가 정상적으로 무선에 붙은 뒤 웹 서버를 공격했다면, 그 부분은 유선 조사와 방법이 같아요(로그, 플로, 패킷). 이 회차의 방법이 필요한 것은 인증 해제 위조, 가짜 AP, 키 재설치처럼 **802.11 자체의 약점**을 쓴 경우예요.

## 3. WPA2-PSK 오프라인 비밀번호 추측 { #offline-psk }

WPA2의 암호 자체(CCMP)는 현재 수학적으로 안전하다고 봐요. 그래서 공격자는 **기기별 세션 키(PTK)를 만드는 데 쓰는 값들**을 노려요. 4.6강 7.2절에서 봤듯이 PTK는 다음에서 나와요.

- 망 SSID
- 기기의 MAC 주소
- AP의 MAC 주소
- 기기가 보낸 난수(SNonce)
- AP가 보낸 난수(ANonce)

이 다섯 값은 모두 **평문으로** 공중에 흘러요. SSID는 비컨·프로브에, 두 MAC 주소는 모든 프레임의 머리글에, 두 난수는 4방향 핸드셰이크(EAPOL)에 실려요. EAPOL은 802.11로 보면 관리 프레임이 아니라 **데이터 프레임**이지만 암호화되지 않아요(4.6강 8.2절). 공격자에게 없는 것은 관리자가 정한 **PSK(비밀번호) 하나**뿐이에요. 그래서 공격은 이래요. 4방향 핸드셰이크 하나를 잡아 두고, 비밀번호 후보를 하나씩 넣어 PMK → PTK → KCK를 계산한 뒤 **M2의 MIC가 맞는지** 봐요. 맞으면 그게 비밀번호예요. 4.6강 8.7절의 verify46.py가 바로 이 검사(후보 하나)를 했어요. 사전 공격 도구는 같은 검사를 수백만 개 후보로 반복할 뿐이에요.

!!! note "이 회차에서 추측을 실행하지 않는 이유"
    이번 실습의 `CORP-WiFi`는 **802.1X(기업용)** 망이에요. PSK 망과 달리 PMK가 비밀번호에서 나오지 않고 인증 서버가 세션마다 내려 줘서, 사전 공격으로 "비밀번호"를 구하는 방식이 통하지 않아요. 그래서 이 회차는 추측 실행이 아니라 **공격자가 추측에 쓸 재료(핸드셰이크)를 어떻게 모으는지**, 그리고 그 흔적을 보는 데 집중해요. PSK 망의 추측 절차와 MIC 검사는 4.6강 8.7절에서 이미 직접 확인했어요.

!!! tip "[보충] PMKID 공격과 hashcat 22000"
    핸드셰이크를 기다릴 필요 없이, 많은 AP가 **첫 메시지(M1)에 PMKID**를 담아 보내요. PMKID는 PMK와 두 MAC으로 만든 값이라, 공격자는 AP에 연결을 시도하기만 해도 이 값을 얻어 오프라인으로 비밀번호를 추측할 수 있어요(클라이언트가 붙어 있지 않아도 돼요). 요즘 도구는 수집에 hcxdumptool, 변환에 hcxpcapngtool, 추측에 hashcat의 **해시 모드 22000**(PMKID와 EAPOL을 한 줄에 담음)을 써요. 옛 모드 2500/16800과 `.hccapx` 형식은 폐기됐어요. 조사자 입장에서는 캡처의 재연결 요청에 **PMKID가 들어 있는지**가 공격자가 노릴 수 있는 재료인지 판단하는 단서가 돼요.

## 4. 인증 해제 공격 { #deauth }

인증 해제(deauthentication)와 연결 해제(disassociation) 프레임은 **관리 프레임**이라, 802.11w(PMF)를 쓰지 않으면 **암호화도 인증도 되지 않아요**(4.6강 3.1절). 그래서 공격자는 이 프레임을 **위조**해 기기의 동작을 조종할 수 있어요.

- **한 기기를 겨냥**: 출발지를 BSSID(AP), 목적지를 피해 기기로 해서 위조해요. 기기의 무선 드라이버가 이걸 그대로 믿고 망에서 빠져나가요.
- **BSS 전체를 겨냥**: 목적지를 브로드캐스트(`ff:ff:ff:ff:ff:ff`)로 해서 범위 안의 모든 기기가 받게 해요.

떨어진 기기는 다시 붙으려 하지만, 공격자가 계속 쏘면 **의미 있는 시간 동안 연결을 유지하지 못해요.** 구현이 간단하면서도 피해가 커요. 802.11 표준이 이 프레임을 인증할 방법을 주지 않지만, **WIDS는 이런 프레임의 비정상 급증을 보고 경보**를 올려요. 이번 사건의 경보가 바로 이거였어요.

공격자는 인증 해제를 **파괴가 아니라 수집 도구**로도 써요. 조용한 환경에서 핸드셰이크가 자연히 생기기를 기다리기 지루한 공격자는, 기기를 일부러 떨어뜨려 **즉시 재연결(=새 4방향 핸드셰이크)**&#8203;하게 만든 뒤 그 핸드셰이크를 잡아 오프라인 추측에 써요(3절).

## 5. KRACK: 키 재설치 공격 { #krack }

2017년 공개된 KRACK은 WPA2 **구현**의 허점을 노린 온라인 공격이에요. 4방향 핸드셰이크의 메시지를 재전송하게 만들어, 기기가 **이미 쓴 키를 다시 설치**하면서 **난스(nonce)를 되돌려 쓰게** 해요. 난스가 재사용되면 같은 키스트림이 두 번 쓰여 일부 트래픽이 풀리거나 위조돼요. 당시 거의 모든 AP와 기기가 영향을 받았어요.

캡처에서의 흔적은 **핸드셰이크 메시지(특히 M3)의 비정상 재전송**과, 그 뒤 **같은 키에서 PN(패킷 번호)이 되돌아가거나 되풀이되는** 것이에요(4.6강 8.7절에서 PN이 보내는 쪽마다 1씩 는다고 했어요). 대부분의 기기가 패치됐지만, 오래된 기기가 남아 있는 환경에서는 여전히 확인할 가치가 있어요.

## 6. RTS/CTS와 RF 서비스 거부 { #dos }

**전파 자체를 어지럽히는 방해(jamming)**&#8203;는 특정 주파수 대역(예: 2.4GHz)을 잡음으로 덮어 그 대역의 모든 802.11 통신을 막아요. 다만 허가되지 않은 주파수로 송신하거나 방해 전파를 쏘는 것은 **대부분의 나라에서 불법**이에요. RF 방해가 **고의가 아닐** 때도 있어요. 수백 대의 게임기가 2.4GHz를 함께 써서 사무실 무선이 안 되던 실제 사례도 있었어요.

프로토콜을 노린 서비스 거부도 있어요. 4.6강 4절에서 본 CSMA/CA의 **CTS**를 악용해요. 기기는 보내기 전에 RTS로 "이만큼 시간을 쓰겠다"고 알리고, CTS를 받으면 그 시간 동안 채널을 독점해요. CTS를 **본** 다른 기기는 그동안 조용히 해요. 공격자가 **긴 예약 시간을 담은 CTS를 위조해 쏟아부으면**, 받은 기기들은 (있지도 않은 원래 RTS를 못 봤다고 여기고) 그 시간이 끝날 때까지 기다려요. 쉼 없이 쏟아부으면 채널이 사실상 멈춰요.

서비스 거부는 성공하면 금방 드러나요. 아무도 못 쓰니 불만이 따라오고, 영향 지역이 한 곳에 몰려 조사 범위를 좁혀 줘요. 무선 플랫폼은 채널 품질이 나빠지면 **자동으로 채널을 바꾸는데**, 이 변경은 로그에 남아요. 채널 변경이 갑자기 잦아지면 공격을 받고 있으면서 견디는 중일 수 있으니, 이 로그를 챙겨 봐요.

## 7. 가짜 AP(Evil Twin) { #evil-twin }

가짜 AP는 피해자가 믿는 SSID를 흉내 내요. 피해자는 익숙한 이름을 보고 붙지만, 그 BSSID는 공격자 것이에요. 피해자가 붙게 하려고 공격자는 **아주 센 신호**(증폭 안테나)를 써요. 붙은 뒤에는 공격자가 피해자의 **상위 인프라**가 되어 자격 증명을 받고 트래픽을 가로채요. 4.5강과 4.6강의 사건이 바로 이 유형이었어요.

가짜 AP를 만드는 데는 특별한 장비도 필요 없어요. 침투 테스트용 도구 모음(예: Social-Engineer Toolkit)은 노트북을 몇 분 만에 **소프트 AP**로 바꾸고, 자격 증명 수집 같은 기능까지 붙여 줘요. 신호를 키우려고 출력을 높인 USB 어댑터나 증폭기를 쓰기도 하는데, 허용 출력을 넘는 송신은 대부분의 나라에서 **전파 관련 법 위반**이에요. 조사 중에 그런 장비를 찾으면 출력 설정과 안테나도 기록해 두세요.

가짜 AP를 **막기는 거의 불가능**해요. 누구나 AP처럼 행동하는 장비를 둘 수 있고 관리 프레임은 인증되지 않으니까요. 대신 조사자는 **신뢰하는 BSSID 목록**(우리 SSID를 내보내는 정규 AP들)과 **장소별 평소 SSID 목록**을 기준선으로 유지해요. 새 BSSID가 우리 SSID를 내보내거나, 새 망 이름이 갑자기 무더기로 나타나면(SSID를 대량 사칭하는 장비) 가짜 AP를 의심해요. Wi-Fi Pineapple 같은 장비는 기기들의 프로브 요청을 듣고 **그 이름의 망을 즉석에서 만들어** 더 많은 피해자를 끌어들여요(4.5강 6.6절의 프로브가 흘리는 PNL과 연결돼요).

## 8. 실습: WIDS 경보 캡처 읽기 { #lab }

### 8.1 실습 데이터 { #lab-data }

??? note "실습 데이터의 구성(답)"
    - 정규 AP `ap-3f-02`: `CORP-WiFi`(802.1X, PMF 지원) `00:22:1c:30:02:10`, `CORP-Guest`(SAE, PMF 필수) `00:22:1c:30:02:11`, 채널 6, 신호 약 -52 dBm
    - 기기: V1 `00:23:4a:11:22:33`, V2 `00:23:4a:55:66:77`(CORP-WiFi), V3 `00:23:4a:77:88:99`(CORP-WiFi), 휴대전화 G1 `5e:9a:31:c2:07:4d`(무작위 MAC, CORP-Guest)
    - +35초: G1이 **정상적으로** 떠남(PMF로 보호된 연결 해제), +80초 SAE로 돌아옴
    - +72초, +100초: 공격자가 V1·V2를 겨냥해 인증 해제를 위조(두 방향, 매우 센 -36 dBm). 직후 V1·V2가 재연결(4방향 핸드셰이크)
    - +128~150초: 끊임없는 인증 해제. V1·V2는 재연결하지 못하고 프로브만 반복
    - +160초: 브로드캐스트 인증 해제 16개. PMF를 쓰는 V3는 무시
    - +200~204초: 위조 CTS 홍수(예약 32,767µs). 4초간 채널이 멈춤

??? example "mk47.py (실습 캡처 만들기, scapy 필요)"
    ```python
    #!/usr/bin/env python3
    """mk47.py (lab 4.7, hypothetical case): 4 minutes of channel 6 saved by the wireless controller's
    monitor radio when its WIDS raised a deauthentication alert. ap-3f-02 serves CORP-WiFi (802.1X, PMF capable)
    and CORP-Guest (SAE, PMF required). Someone forges deauthentication frames and later floods CTS.
    Usage: python3 mk47.py OUTDIR   (needs scapy)"""
    import sys, os, random, struct
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Auth, Dot11ReassoReq,
                           Dot11AssoResp, Dot11Deauth, Dot11Elt, Dot11EltRates, Dot11EltDSSSet, Dot11EltRSN,
                           AKMSuite, RSNCipherSuite, PcapWriter)

    random.seed(47)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794971100.0                       # 2026-11-18 03:05:00 UTC = 12:05:00 KST
    DUR = 240
    CH, FREQ = 6, 2437
    APW, APG = '00:22:1c:30:02:10', '00:22:1c:30:02:11'      # ap-3f-02: CORP-WiFi, CORP-Guest
    V1, V2, V3 = '00:23:4a:11:22:33', '00:23:4a:55:66:77', '00:23:4a:77:88:99'
    G1 = '5e:9a:31:c2:07:4d'                                   # phone with a randomised MAC on CORP-Guest
    SIG = {APW: -52, APG: -52, V1: -63, V2: -67, V3: -60, G1: -70}
    ATT = -36                                                  # every forged frame arrives this strong
    TSF0 = 3563291000000                                       # ap-3f-02 radio up ~41 days
    mac = lambda m: bytes.fromhex(m.replace(':', ''))
    pkts = []

    def emit(t, frame, dbm, seq_of=None):
        p = RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=12, ChannelFrequency=FREQ,
                     ChannelFlags=0x00a0, dBm_AntSignal=dbm + random.randint(-2, 2)) / frame
        p.time = t
        pkts.append((p, seq_of))

    SEQ0 = {}
    def sc(m):
        """Sequence numbers are filled in after sorting by time, so each radio counts up in time order."""
        SEQ0.setdefault(m, random.randint(0, 4000))
        return 0

    def ack(t, ra, rssi=-55):
        emit(t + 0.00005, Dot11(type=1, subtype=13, addr1=ra, ID=0), rssi)

    def rsn(akm, pmkid=None):
        mfp = 0x00c0 if 8 in akm else (0x0080 if 5 in akm else 0)
        e = Dot11EltRSN(group_cipher_suite=RSNCipherSuite(cipher=4), nb_pairwise_cipher_suites=1,
                        pairwise_cipher_suites=[RSNCipherSuite(cipher=4)], nb_akm_suites=len(akm),
                        akm_suites=[AKMSuite(suite=a) for a in akm], mfp_capable=1 if mfp else 0,
                        mfp_required=1 if mfp == 0x00c0 else 0)
        if pmkid:                                          # station side: one AKM, no PMF, cached PMKID
            body = bytes.fromhex('0100000fac040100000fac040100000fac010000') + b'\x01\x00' + pmkid
            return Dot11Elt(ID=48, info=body)
        return e
    RATES = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]
    def ies(ssid, akm):
        return Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES) / Dot11EltDSSSet(channel=CH) / rsn(akm)
    BSS = {APW: (b'CORP-WiFi', [1, 5]), APG: (b'CORP-Guest', [8])}

    pn = {}
    def qos_data(t, sta, bssid, up, size):
        """Encrypted QoS data between a station and its AP (contents are random: we have no keys for this network)."""
        tx, rx = (sta, bssid) if up else (bssid, sta)
        a1, a2, a3 = (bssid, sta, bssid) if up else (sta, bssid, bssid)
        pn[(tx, rx)] = pn.get((tx, rx), 0) + 1
        p = pn[(tx, rx)].to_bytes(6, 'big')
        ds = 0x01 if up else 0x02
        hdr = bytes([0x88, ds | 0x40]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(tx)) + b'\x00\x00'
        ccmp = bytes([p[5], p[4], 0, 0x20, p[3], p[2], p[1], p[0]])
        emit(t, Dot11(hdr) / (ccmp + random.randbytes(size + 8)), SIG[tx], tx)
        ack(t, tx, SIG[rx])

    def mgmt(t, sub, a1, a2, a3, body, dbm):
        emit(t, Dot11(type=0, subtype=sub, addr1=a1, addr2=a2, addr3=a3, SC=sc(a2)) / body, dbm, a2)
        if a1 != 'ff:ff:ff:ff:ff:ff':
            ack(t, a2, -55)

    def protected_mgmt(t, sub, a1, a2, a3):
        """A PMF-protected unicast management frame (e.g. disassociation): body is CCMP-encrypted."""
        pn[(a2, a1)] = pn.get((a2, a1), 0) + 1
        p = pn[(a2, a1)].to_bytes(6, 'big')
        hdr = bytes([sub << 4, 0x40]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (bytes([p[5], p[4], 0, 0x20, p[3], p[2], p[1], p[0]]) + random.randbytes(2 + 8)), SIG[a2], a2)
        ack(t, a2, -55)

    def eapol_key(t, src, dst, ds, info):
        """A 4-way handshake message whose nonces and MIC we can't know (802.1X keys): random values."""
        body = struct.pack('!BHHQ', 2, info, 16, 1) + random.randbytes(32) + bytes(16 + 8 + 8)
        mic = random.randbytes(16) if info & 0x0100 else bytes(16)
        kd = random.randbytes(56) if info & 0x1000 else b''
        body += mic + struct.pack('!H', len(kd)) + kd
        eap = struct.pack('!BBH', 2, 3, len(body)) + body
        a1, a2, a3 = (APW, src, APW) if ds == 1 else (dst, APW, APW)
        hdr = bytes([0x08, ds]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (b'\xaa\xaa\x03\x00\x00\x00\x88\x8e' + eap), SIG[a2], a2)
        ack(t, a2, -55)

    def rejoin(t, sta):
        """Directed probe, open auth, reassociation with a cached PMKID (no EAP), 4-way handshake."""
        ssid, akm = BSS[APW]
        mgmt(t, 4, APW, sta, APW, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]), SIG[sta])
        mgmt(t + 0.002, 5, sta, APW, APW, Dot11ProbeResp(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100,
                                                         cap='ESS+privacy') / ies(ssid, akm), SIG[APW])
        mgmt(t + 0.010, 11, APW, sta, APW, Dot11Auth(algo=0, seqnum=1, status=0), SIG[sta])
        mgmt(t + 0.012, 11, sta, APW, APW, Dot11Auth(algo=0, seqnum=2, status=0), SIG[APW])
        mgmt(t + 0.020, 2, APW, sta, APW, Dot11ReassoReq(cap='ESS+privacy', listen_interval=10, current_AP=APW) /
             Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]) / rsn([1], PMKID[sta]), SIG[sta])
        mgmt(t + 0.023, 3, sta, APW, APW, Dot11AssoResp(cap='ESS+privacy', status=0, AID=AID[sta]) /
             Dot11EltRates(rates=RATES[:4]), SIG[APW])
        for i, (info, ds) in enumerate([(0x008a, 2), (0x010a, 1), (0x13ca, 2), (0x030a, 1)]):
            eapol_key(t + 0.030 + 0.004 * i, sta if ds == 1 else APW, APW if ds == 1 else sta, ds, info)
        return t + 0.05

    PMKID = {s: random.randbytes(16) for s in (V1, V2)}
    AID = {V1: 3, V2: 5, V3: 7, G1: 2}

    # ---------- schedule ----------
    FLOOD_CTS = (T0 + 200.0, T0 + 204.0)                       # nobody (not even the AP) transmits during the CTS flood
    quiet = lambda t: FLOOD_CTS[0] - 0.003 <= t <= FLOOD_CTS[1] + 0.03
    for bssid in (APW, APG):                                   # beacons (102.4 ms), suppressed while the medium is reserved
        t = T0 + (0.0 if bssid == APW else 0.0031)
        while t < T0 + DUR:
            if not quiet(t):
                ssid, akm = BSS[bssid]
                mgmt(t, 8, 'ff:ff:ff:ff:ff:ff', bssid, bssid, Dot11Beacon(timestamp=TSF0 + int((t - T0) * 1e6),
                     beacon_interval=100, cap='ESS+privacy') / ies(ssid, akm), SIG[bssid])
            t += 0.1024

    # when each station is on the channel (start, end) and talking
    online = {V1: [(0, 72.0), (72.95, 100.0), (101.15, 128.0)], V2: [(0, 72.02), (73.40, 100.02), (101.60, 128.02)],
              V3: [(0, DUR)], G1: [(0, 35.0), (81.0, DUR)]}
    for sta, spans in online.items():
        bssid = APG if sta == G1 else APW
        for a, b in spans:
            t = T0 + a + random.uniform(0.05, 0.4)
            while t < T0 + b:
                if not quiet(t):
                    up = random.random() < 0.45
                    qos_data(t, sta, bssid, up, random.choice([60, 90, 120, 400, 1200, 1400]))
                    if not up and random.random() < 0.5:
                        qos_data(t + 0.0008, sta, bssid, True, 40)
                t += random.expovariate(1 / (0.6 if sta != G1 else 2.5))

    # legitimate baseline: the phone leaves (PMF-protected disassociation), comes back with SAE
    protected_mgmt(T0 + 35.0, 10, APG, G1, APG)
    t = T0 + 80.2
    ssid, akm = BSS[APG]
    mgmt(t, 4, APG, G1, APG, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]), SIG[G1])
    mgmt(t + 0.002, 5, G1, APG, APG, Dot11ProbeResp(timestamp=TSF0 + int(80.2e6), beacon_interval=100, cap='ESS+privacy') / ies(ssid, akm), SIG[APG])
    sae_commit = lambda: struct.pack('<H', 19) + random.randbytes(32) + random.randbytes(64)
    mgmt(t + 0.010, 11, APG, G1, APG, Dot11Auth(algo=3, seqnum=1, status=0) / sae_commit(), SIG[G1])
    mgmt(t + 0.016, 11, G1, APG, APG, Dot11Auth(algo=3, seqnum=1, status=0) / sae_commit(), SIG[APG])
    mgmt(t + 0.020, 11, APG, G1, APG, Dot11Auth(algo=3, seqnum=2, status=0) / (struct.pack('<H', 1) + random.randbytes(32)), SIG[G1])
    mgmt(t + 0.022, 11, G1, APG, APG, Dot11Auth(algo=3, seqnum=2, status=0) / (struct.pack('<H', 1) + random.randbytes(32)), SIG[APG])

    # the attack: forged deauthentication in both directions, one counter for every forged frame
    fseq = 0
    def deauth_burst(t, targets, n=32, reason=7):
        global fseq
        for i in range(n):
            for sta in targets:
                for a1, a2 in ((sta, APW), (APW, sta)):        # "AP -> station" and "station -> AP"
                    emit(t, Dot11(type=0, subtype=12, addr1=a1, addr2=a2, addr3=APW, SC=fseq << 4) / Dot11Deauth(reason=reason), ATT)
                    fseq = (fseq + 1) % 4096
                    t += 0.0021
        return t

    deauth_burst(T0 + 72.0, [V1, V2])
    rejoin(T0 + 72.90, V1); rejoin(T0 + 73.35, V2)
    deauth_burst(T0 + 100.0, [V1, V2])
    rejoin(T0 + 101.10, V1); rejoin(T0 + 101.55, V2)
    t = T0 + 128.0
    while t < T0 + 150.0:                                      # 22 seconds of continuous deauthentication
        t = deauth_burst(t, [V1, V2], n=2) + 0.18
    for k, sta in enumerate((V1, V2)):                         # they keep looking for CORP-WiFi, but never get to associate
        for j in range(4):
            tp = T0 + 129.3 + 5.1 * j + 0.7 * k
            mgmt(tp, 4, 'ff:ff:ff:ff:ff:ff', sta, 'ff:ff:ff:ff:ff:ff', Dot11ProbeReq() / Dot11Elt(ID='SSID', info=b'CORP-WiFi') /
                 Dot11EltRates(rates=RATES[:4]), SIG[sta])
            mgmt(tp + 0.003, 5, sta, APW, APW, Dot11ProbeResp(timestamp=TSF0 + int((tp - T0) * 1e6), beacon_interval=100,
                 cap='ESS+privacy') / ies(*BSS[APW]), SIG[APW])
    t = T0 + 160.0                                             # broadcast deauthentication: V3 (PMF) ignores it
    for i in range(16):
        emit(t, Dot11(type=0, subtype=12, addr1='ff:ff:ff:ff:ff:ff', addr2=APW, addr3=APW, SC=fseq << 4) / Dot11Deauth(reason=7), ATT)
        fseq = (fseq + 1) % 4096
        t += 0.0102

    # CTS flood: each CTS reserves the medium for 32,767 microseconds
    t = FLOOD_CTS[0]
    while t < FLOOD_CTS[1]:
        emit(t, Dot11(type=1, subtype=12, addr1='02:6b:91:4e:a0:17', ID=32767), ATT)
        t += 0.0300

    pkts.sort(key=lambda x: x[0].time)
    seqs = dict(SEQ0)
    w = PcapWriter(OUT + '/ap-3f-02_ch6_wids.pcap', linktype=127, sync=True)
    for p, who in pkts:
        if who:                                                # genuine frames: the radio's own counter
            seqs[who] = (seqs[who] + 1) % 4096
            p[Dot11].SC = seqs[who] << 4
        w.write(p)
    w.close()
    print(len(pkts), 'frames')
    ```

??? example "det47.py (간단한 WIDS식 점검, tshark 사용)"
    ```python
    #!/usr/bin/env python3
    """det47.py (lab 4.7): simple WIDS-style checks on a monitor-mode capture, using tshark for parsing.
      1) deauthentication / disassociation per 10 s, by transmitter -> receiver and reason, protected or not
      2) for management frames that claim to come from an AP: does the sequence number and signal match its beacons?
      3) when each station was last heard transmitting
      4) gaps in each AP's beacons, and CTS frames that reserve the medium for a long time
    Usage: python3 det47.py CAPTURE"""
    import sys, subprocess, statistics
    from collections import Counter, defaultdict

    F = ['frame.time_epoch', 'wlan.fc.type_subtype', 'wlan.ta', 'wlan.ra', 'wlan.seq', 'radiotap.dbm_antsignal',
         'wlan.fixed.reason_code', 'wlan.fc.protected', 'wlan.duration']
    cmd = ['tshark', '-r', sys.argv[1], '-T', 'fields', '-E', 'occurrence=f'] + sum([['-e', f] for f in F], [])
    rows = [dict(zip(F, l.split('\t'))) for l in subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()]
    t0 = float(rows[0]['frame.time_epoch'])
    st = lambda r: int(r['wlan.fc.type_subtype'], 16)
    rel = lambda r: float(r['frame.time_epoch']) - t0

    print('== 1) deauth (0x0c) / disassoc (0x0a) per 10 s')
    bins = Counter()
    for r in rows:
        if st(r) in (0x0a, 0x0c):
            prot = 'protected' if r['wlan.fc.protected'] in ('1', 'True') else 'clear'
            bins[(int(rel(r)) // 10 * 10, hex(st(r)), r['wlan.ta'], r['wlan.ra'], r['wlan.fixed.reason_code'] or '-', prot)] += 1
    for k, n in sorted(bins.items()):
        print(f'+{k[0]:>3}s {k[1]:5} {k[2]} -> {k[3]}  reason {k[4]:6} {k[5]:9} x{n}')

    print('\n== 2) frames claiming to be from an AP vs that AP\'s beacons')
    beacons = defaultdict(list)
    for r in rows:
        if st(r) == 0x08:
            beacons[r['wlan.ta']].append(r)
    for ap, bl in beacons.items():
        med = statistics.median(int(r['radiotap.dbm_antsignal']) for r in bl)
        seqs = [(float(r['frame.time_epoch']), int(r['wlan.seq'])) for r in bl]
        odd = Counter()
        for r in rows:
            if r['wlan.ta'] != ap or st(r) not in (0x0a, 0x0c):
                continue
            t = float(r['frame.time_epoch'])
            near = min(seqs, key=lambda s: abs(s[0] - t))[1]          # SN of the nearest beacon from the same radio
            gap = (int(r['wlan.seq']) - near) % 4096
            sig = int(r['radiotap.dbm_antsignal'])
            odd[('SN far from beacons' if 50 < gap < 4046 else 'SN fits', 'signal off' if abs(sig - med) > 8 else 'signal fits')] += 1
        if odd:
            print(f'{ap}: beacon signal median {med} dBm, beacon SN ~{seqs[len(seqs)//2][1]}')
            for k, n in odd.items():
                print(f'   deauth/disassoc "from" this AP: {k[0]:20} {k[1]:12} x{n}')

    print('\n== 3) stations: last frame they transmitted (data or management)')
    last = {}
    for r in rows:
        if st(r) in (0x0028, 0x0020, 0x0004, 0x0000, 0x0002, 0x000b, 0x000a) and r['wlan.ta'] and r['wlan.ta'] not in beacons:
            last[r['wlan.ta']] = (rel(r), hex(st(r)))
    for s, (t, k) in sorted(last.items(), key=lambda x: x[1]):
        print(f'{s}  last heard +{t:7.2f}s  ({k})')

    print('\n== 4) beacon gaps > 0.5 s, and long CTS reservations')
    for ap, bl in beacons.items():
        for a, b in zip(bl, bl[1:]):
            if rel(b) - rel(a) > 0.5:
                print(f'{ap}: no beacon from +{rel(a):.2f}s to +{rel(b):.2f}s ({rel(b) - rel(a):.2f}s)')
    cts = [r for r in rows if st(r) == 0x1c]
    long = [r for r in cts if int(r['wlan.duration'] or 0) > 10000]
    if cts:
        ras = Counter(r['wlan.ra'] for r in long)
        print(f'CTS frames: {len(cts)}, with duration > 10 ms: {len(long)}, '
              f'from +{rel(long[0]):.2f}s to +{rel(long[-1]):.2f}s, RA {dict(ras)}, duration {long[0]["wlan.duration"]} us')
    ```

```sh
cd ~/lab47                    # mk47.py와 det47.py를 여기에 둬요
python3 mk47.py data          # scapy가 있는 파이썬으로
md5sum data/*.pcap
capinfos data/ap-3f-02_ch6_wids.pcap
```

**(직접 실행 결과)** 두 번 실행해도 같은 파일이 나왔어요.

```text
8122 frames
127e94b93d3e11ea4b7de55d0896beb6  data/ap-3f-02_ch6_wids.pcap
Number of packets:   8122
Capture duration:    239.936463 seconds
First packet time:   2026-11-18 03:05:00.000000
Last packet time:    2026-11-18 03:08:59.936463
                     Number of packets = 8122
```

### 8.2 프레임 종류별로 세기 { #census }

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -T fields -e wlan.fc.type_subtype -e _ws.col.Info \
  | awk -F'\t' '{split($2,a,","); print $1"\t"a[1]}' | sed -E 's/ +SN=.*//' | sort | uniq -c
```

**(직접 실행 결과)**

```text
      4 0x0002	Reassociation Request
      4 0x0003	Reassociation Response
     13 0x0004	Probe Request
     13 0x0005	Probe Response
   4610 0x0008	Beacon frame
      1 0x000a	Disassociate
     12 0x000b	Authentication
   1168 0x000c	Deauthentication
    134 0x001c	Clear-to-send
   1101 0x001d	Acknowledgement
      4 0x0020	Key (Message 1 of 4)
      4 0x0020	Key (Message 2 of 4)
      4 0x0020	Key (Message 3 of 4)
      4 0x0020	Key (Message 4 of 4)
   1046 0x0028	QoS Data
```

- 비컨(`0x0008`)이 4,610개로 가장 많아요. 두 SSID가 각각 102.4ms마다 나가요.
- **인증 해제(`0x000c`)가 1,168개**예요. 정상 망에서는 거의 안 보이는 프레임이 이렇게 많다는 것 자체가 경보의 근거예요.
- 연결 해제(`0x000a`)는 **딱 1개**예요. 뒤에서 보면 이건 정상 동작이에요.
- 재연결 요청·응답(`0x0002`/`0x0003`)이 4쌍, 핸드셰이크(EAPOL, 802.11로는 데이터)가 4벌 있어요. 떨어진 기기가 다시 붙은 자국이에요.
- CTS(`0x001c`)가 134개예요. 보통 RTS 바로 뒤에 한 번씩만 나오는 프레임이라 역시 비정상이에요.

### 8.3 인증 해제 급증 { #lab-deauth }

det47.py의 첫 점검은 인증 해제·연결 해제를 10초 구간, 보낸 쪽 → 받는 쪽, 이유 코드, 보호 여부로 묶어요.

```sh
python3 det47.py data/ap-3f-02_ch6_wids.pcap
```

**(직접 실행 결과, 1번 점검)**

```text
+ 30s 0xa   5e:9a:31:c2:07:4d -> 00:22:1c:30:02:11  reason -      protected x1
+ 70s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x32
+ 70s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x32
+ 70s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+ 70s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+100s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x32
+100s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x32
+100s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+100s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+120s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x22
+120s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x22
+120s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x22
+120s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x22
+130s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x100
+130s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x100
+130s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x100
+130s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x100
+140s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x102
+140s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x102
+140s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x102
+140s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x102
+160s 0xc   00:22:1c:30:02:10 -> ff:ff:ff:ff:ff:ff  reason 0x0007 clear     x16
```

읽는 법이에요.

- 모든 인증 해제가 **AP → 기기**와 **기기 → AP** 두 방향으로 쌍을 이뤄요. 공격자가 양쪽을 다 위조해 확실히 떨어뜨리려는 거예요.
- **이유 코드가 모두 `0x0007`**("Class 3 frame received from nonassociated station")로 똑같아요. 도구가 찍어내는 값이라 다양성이 없어요.
- +72초와 +100초에 짧게 몰리고(겨냥 공격), +120~150초에 끊임없이 쏟아져요(연결 자체를 막는 단계). +160초의 16개는 **브로드캐스트**예요.
- +30초의 연결 해제 1개만 **protected**(PMF로 보호됨)예요. 이것만 진짜고, 나머지 인증 해제는 전부 **clear**(평문 위조)예요.

### 8.4 "AP가 보냈다"는 프레임이 진짜 AP의 것일까 { #lab-spoof }

위조 프레임은 출발지 MAC을 AP로 적지만, **다른 증거까지 똑같이 꾸미지는 못해요.** det47.py의 2번 점검은 AP를 사칭한 인증 해제를, 그 AP의 **비컨**과 비교해요(신호 세기와 순서 번호).

**(직접 실행 결과, 2번 점검)**

```text
00:22:1c:30:02:10: beacon signal median -52 dBm, beacon SN ~3558
   deauth/disassoc "from" this AP: SN far from beacons  signal off   x592
```

- AP의 비컨은 **약 -52 dBm**인데, AP를 사칭한 인증 해제 592개는 신호가 **-52에서 크게 벗어나요**(공격자는 센서 바로 옆 -36 dBm). 같은 라디오가 보냈다면 신호가 이렇게 다를 수 없어요.
- **순서 번호(SN)**&#8203;도 안 맞아요. 진짜 AP는 모든 프레임에 이어지는 SN을 붙이는데(4.6강 2절), 위조 프레임의 SN은 비컨의 SN과 동떨어져 있어요. 공격자가 자기 카운터로 0부터 매겼기 때문이에요.

구체적인 한 장면이에요. +72초 공격 직전의 비컨과 공격 프레임을 나란히 봐요.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'frame.time_relative>71.75 && frame.time_relative<72.02 && (wlan.fc.type_subtype==0x0008 || wlan.fc.type_subtype==0x000c)' \
  -T fields -e frame.number -e frame.time_relative -e wlan.fc.type_subtype -e wlan.ta -e wlan.seq -e radiotap.dbm_antsignal
```

**(직접 실행 결과)**

```text
2313	71.782445000	0x0008	00:22:1c:30:02:10	2968	-53
2314	71.785545000	0x0008	00:22:1c:30:02:11	1697	-54
2319	71.884845000	0x0008	00:22:1c:30:02:10	2969	-54
2320	71.887945000	0x0008	00:22:1c:30:02:11	1698	-50
2325	71.987245000	0x0008	00:22:1c:30:02:10	2971	-51
2326	71.990345000	0x0008	00:22:1c:30:02:11	1699	-51
2327	72.000000000	0x000c	00:22:1c:30:02:10	0	-34
2328	72.002100000	0x000c	00:23:4a:11:22:33	1	-36
2329	72.004200000	0x000c	00:22:1c:30:02:10	2	-37
2330	72.006300000	0x000c	00:23:4a:55:66:77	3	-37
2331	72.008400000	0x000c	00:22:1c:30:02:10	4	-38
2332	72.010500000	0x000c	00:23:4a:11:22:33	5	-38
```

- 2325번 비컨: AP `00:22:1c:30:02:10`, SN **2971**, -51 dBm.
- 바로 뒤 2327번부터의 인증 해제: 같은 AP를 사칭하지만 SN은 **0, 2, 4…**로 새로 시작하고, 신호는 **-34~-38 dBm**이에요. 같은 라디오일 수 없어요.
- SN이 **2씩** 뛰는 것은 공격자가 AP→기기와 기기→AP를 번갈아 찍어내며 한 카운터를 공유하기 때문이에요(홀수 SN은 기기→AP 위조에 갔어요).

### 8.5 공격의 효과: 기기가 떨어졌다 다시 붙는다 { #lab-effect }

인증 해제 직후 V1이 어떻게 됐는지 따라가 봐요.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'wlan.addr==00:23:4a:11:22:33 && !(wlan.fc.type_subtype==0x000c) && !(wlan.fc.type_subtype==0x001d) && frame.time_relative>71.5 && frame.time_relative<73.2' \
  -T fields -e frame.number -e frame.time_relative -e wlan.ta -e wlan.seq -e _ws.col.Info
```

**(직접 실행 결과)**

```text
2311	71.707157000	00:23:4a:11:22:33	759	QoS Data, SN=759, FN=0, Flags=.p.....T
2473	72.900000000	00:23:4a:11:22:33	760	Probe Request, SN=760, FN=0, Flags=........, SSID="CORP-WiFi"
2475	72.902000000	00:22:1c:30:02:10	2980	Probe Response, SN=2980, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
2478	72.910000000	00:23:4a:11:22:33	761	Authentication, SN=761, FN=0, Flags=........
2481	72.912000000	00:22:1c:30:02:10	2982	Authentication, SN=2982, FN=0, Flags=........
2483	72.920000000	00:23:4a:11:22:33	762	Reassociation Request, SN=762, FN=0, Flags=........, SSID="CORP-WiFi"
2485	72.923000000	00:22:1c:30:02:10	2983	Reassociation Response, SN=2983, FN=0, Flags=........
2487	72.930000000	00:22:1c:30:02:10	2984	Key (Message 1 of 4)
2489	72.934000000	00:23:4a:11:22:33	763	Key (Message 2 of 4)
2491	72.938000000	00:22:1c:30:02:10	2985	Key (Message 3 of 4)
2493	72.942000000	00:23:4a:11:22:33	764	Key (Message 4 of 4)
2497	73.076655000	00:22:1c:30:02:10	2987	QoS Data, SN=2987, FN=0, Flags=.p....F.
2499	73.077455000	00:23:4a:11:22:33	765	QoS Data, SN=765, FN=0, Flags=.p.....T
```

- +71.7초까지 V1은 정상으로 데이터를 주고받아요(QoS Data). 72초 공격이 시작되자 뚝 끊겨요.
- +72.9초, V1이 **재연결**을 시작해요: 프로브 → 개방형 인증 → **재연결 요청(Reassociation Request)** → 새 4방향 핸드셰이크. 겨냥 공격이 노린 바로 그 재연결이에요.
- 재연결 요청에는 **PMKID**가 들어 있어요(아래). 802.1X 재인증을 건너뛰는 빠른 로밍(PMK 캐시)이에요. 3절 보충의 PMKID가 여기서 공중에 보여요.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'wlan.fc.type_subtype==0x0002' -O wlan.mgt | grep -E "Current AP|PMKID"
```

**(직접 실행 결과, 일부)**

```text
        Current AP: 00:22:1c:30:02:10 (00:22:1c:30:02:10)
            PMKID Count: 1
            PMKID List
                PMKID: a198125a62a601108eaf206e2a5bbb8d
        Current AP: 00:22:1c:30:02:10 (00:22:1c:30:02:10)
            PMKID Count: 1
```

+128~150초에는 공격이 멈추지 않아서 V1·V2가 **재연결에 성공하지 못하고** 프로브만 되풀이해요. det47.py의 3번 점검은 각 기기가 **마지막으로 전송한** 시각을 보여 줘요.

**(직접 실행 결과, 3번 점검)**

```text
00:23:4a:11:22:33  last heard + 144.60s  (0x4)
00:23:4a:55:66:77  last heard + 145.30s  (0x4)
5e:9a:31:c2:07:4d  last heard + 236.49s  (0x28)
00:23:4a:77:88:99  last heard + 239.94s  (0x28)
```

- V1·V2는 **+144~145초의 프로브 요청**이 마지막이에요. 그 뒤로는 공중에서 사라졌어요. 끊임없는 인증 해제에 밀려 붙지 못한 거예요.
- 반면 V3와 G1은 캡처 끝까지(+236~240초) 멀쩡히 데이터를 보내요. V3는 CORP-WiFi인데도 영향을 받지 않았어요(다음 절).

### 8.6 PMF가 막아 준 것 { #lab-pmf }

+160초의 **브로드캐스트 인증 해제** 16개는 범위 안 모든 기기를 노려요. 그런데 V3(`00:23:4a:77:88:99`)는 바로 다음 순간에도 데이터를 보내요.

**(직접 실행 결과, +160초 부근)**

```text
6139	160.000000000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1152	-35	Deauthentication, SN=1152, FN=0, Flags=........
6140	160.010200000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1153	-38	Deauthentication, SN=1153, FN=0, Flags=........
6141	160.020400000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1154	-36	Deauthentication, SN=1154, FN=0, Flags=........
6155	160.142800000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1166	-38	Deauthentication, SN=1166, FN=0, Flags=........
6156	160.153000000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1167	-36	Deauthentication, SN=1167, FN=0, Flags=........
6165	160.497285000	5e:9a:31:c2:07:4d	00:22:1c:30:02:11	3409	-72	QoS Data, SN=3409, FN=0, Flags=.p.....T
6177	161.062558000	00:23:4a:77:88:99	00:22:1c:30:02:10	2032	-61	QoS Data, SN=2032, FN=0, Flags=.p.....T
```

- V3는 PMF(802.11w)를 쓰는 연결이라, **보호되지 않은 인증 해제를 무시**해요. 그래서 V1·V2가 쫓겨나는 동안에도 붙어 있었어요.
- +35초의 연결 해제 1개(G1)는 **protected**였죠(8.3절). 이건 공격이 아니라 G1이 **정상적으로** 망을 떠난 거예요. +80초에 G1은 **SAE(WPA3)**&#8203;로 다시 붙어요(인증 알고리즘 3, commit/confirm 교환). 보호된 연결 해제와 위조된 인증 해제를 가르는 것이 핵심이에요.

### 8.7 CTS 홍수 { #lab-cts }

det47.py의 4번 점검은 비컨 공백과 긴 CTS 예약을 봐요.

**(직접 실행 결과, 4번 점검)**

```text
00:22:1c:30:02:10: no beacon from +199.99s to +204.08s (4.10s)
00:22:1c:30:02:11: no beacon from +199.99s to +204.09s (4.10s)
CTS frames: 134, with duration > 10 ms: 134, from +200.00s to +203.99s, RA {'02:6b:91:4e:a0:17': 134}, duration 32767 us
```

- +200~204초, 두 SSID의 비컨이 **4.1초 동안 완전히 끊겨요.** 정규 AP조차 전파를 못 탄 거예요.
- 그 구간에 **CTS 134개**가 모두 예약 시간 **32,767µs**(최댓값)로 나와요. 받는 쪽(RA)은 `02:6b:91:4e:a0:17` 하나뿐이고, 이 주소는 캡처 어디에서도 실제로 통신하지 않아요(허공으로의 예약).
- 30ms마다 하나씩이라 예약이 끊기지 않고 이어져요. 4.6강 4절의 CTS가 **방어가 아니라 공격 도구**로 쓰인 모습이에요.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'frame.time_relative>199.9 && frame.time_relative<200.12' \
  -T fields -e frame.number -e frame.time_relative -e wlan.ra -e wlan.duration -e _ws.col.Info
```

**(직접 실행 결과)**

```text
7109	199.987326000	ff:ff:ff:ff:ff:ff	0	Beacon frame, SN=338, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
7110	199.990426000	ff:ff:ff:ff:ff:ff	0	Beacon frame, SN=2986, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
7111	200.000000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7112	200.030000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7113	200.060000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7114	200.090000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
```

200초 직전까지 비컨이 정상으로 나오다가(7109·7110번), CTS가 시작되자 멈춰요. 204초에 CTS가 그치면 비컨이 곧바로 되살아나요.

## 9. 실제 조사에서의 해석 { #in-practice }

- **사건 정리.** 채널 6에서 같은 공격자(항상 -36 dBm)가 12:06부터 V1·V2를 겨냥해 인증 해제로 재연결을 유도했고(핸드셰이크 수집 정황), 이어 연결을 완전히 막은 뒤, 12:08에는 4초간 CTS로 채널을 마비시켰어요. 4.5·4.6강의 가짜 AP와 같은 3층이라, **같은 공격자의 연속 활동**인지 BSSID·신호·시간대로 맞춰 봅니다.
- **정상과 공격 가르기.** 모든 인증 해제가 공격은 아니에요. 이번처럼 **신호 세기와 순서 번호가 AP의 비컨과 어긋나는지**, **PMF로 보호됐는지**, **이유 코드가 획일적인지**로 갈라요. G1의 연결 해제는 정상이었어요.
- **피해와 범위.** V1·V2 사용자는 수십 초~수 분간 망을 못 썼고, 재연결 때 핸드셰이크가 공중에 노출됐어요. 802.1X 망이라 그 핸드셰이크로 바로 비밀번호가 뚫리진 않지만, PMKID·세션 정보가 드러났으니 관련 계정과 인증서 정책을 점검해요.
- **대책.** 회사 SSID에 **PMF 필수**를 적용하면(V3처럼) 인증 해제·연결 해제 위조를 대부분 막아요. CTS·RF 방해는 프로토콜로 막기 어려우니 WIDS 경보, 채널 변경 로그, 스펙트럼 분석으로 **탐지와 위치 추적**에 무게를 둬요. 기준선(신뢰 BSSID, 장소별 SSID, 평소 인증 해제율)을 유지하세요.
- **증거 보존.** 원본 모니터 캡처, WIDS 경보 로그(시각·유형·관련 AP), 컨트롤러의 채널 변경·rogue AP 기록을 함께 보존하고 해시를 남겨요. 위조 판단의 근거(신호·SN 불일치)를 보고서에 수치로 적어 두세요.

## 10. 2026년 기준 보충 { #updates-2026 }

!!! info "[보충] PMF가 인증 해제 공격을 크게 줄였어요"
    이번 실습의 V3가 보여 주듯, **관리 프레임 보호(PMF, 802.11w)**&#8203;를 쓰면 연결된 뒤의 인증 해제·연결 해제가 보호돼서 위조 프레임이 무시돼요. WPA3 전용 망과 6 GHz 대역은 PMF가 **필수**예요(4.5강 8절, 4.6강 10절). 다만 4.6강 3.1절의 목록처럼 **연결 전 프레임**(비컨, 프로브, 인증, 연결)은 여전히 보호되지 않아서, 재연결을 유도하는 다른 길과 가짜 AP는 남아 있어요. 캡처에서는 RSN Capabilities의 MFPC/MFPR 비트로 PMF 지원·필수를 확인해요(4.6강 10절).

!!! info "[보충] 핸드셰이크 없이도 재료를 얻는 PMKID 공격"
    3절에서 봤듯, 클라이언트의 재연결을 기다리거나 유도할 필요 없이 **AP의 M1에 담긴 PMKID**만으로 오프라인 추측 재료를 얻는 공격이 2018년 이후 널리 쓰여요. 그래서 요즘은 "인증 해제로 핸드셰이크를 수집하는" 고전적 패턴이 줄고, **조용히 PMKID만 긁어 가는** 경우가 많아요. 조사에서 인증 해제 급증이 안 보여도 안심할 수 없다는 뜻이에요. 캡처의 재연결 요청과 M1에 PMKID가 있는지 확인하세요.

!!! info "[변경됨] SSID 혼동 공격(CVE-2023-52424)"
    2024년 5월 공개된 **SSID 혼동(SSID Confusion)** 공격은 802.11 표준의 허점을 노려요. 4방향 핸드셰이크가 **SSID를 보호하지 않고**, 세션 키 유도에 SSID가 항상 쓰이지는 않는다는 점을 이용해, 피해자가 믿는 이름의 망에 붙었다고 여기면서 실제로는 다른(신뢰받지 않는) 망에 연결되게 만들어요. 가짜 AP 계열의 새로운 변형이에요. 대책으로는 SSID를 키 유도와 비컨 보호에 포함하는 방향이 논의돼요. 조사에서는 같은 자격 증명으로 서로 다른 SSID/BSSID에 붙은 흔적을 눈여겨보세요.

## 11. 정리 { #summary }

- 무선 공격은 **오프라인**(엿듣기만, 탐지 어려움)과 **온라인**(전파를 쏨, 흔적이 남음)으로 나뉘어요.
- WPA2-PSK 비밀번호 추측에 필요한 다섯 값(SSID, 두 MAC, 두 난수)은 **평문**이라, 핸드셰이크 하나면 오프라인 추측이 가능해요. 공격자에게 없는 것은 PSK뿐이고, 검사 방법은 4.6강 8.7절의 MIC 확인이에요.
- **인증 해제·연결 해제 공격**은 PMF가 없으면 통해요. 위조 프레임은 급증하고, 이유 코드가 획일적이며, **신호 세기와 순서 번호가 진짜 AP의 비컨과 어긋나요.** 공격자는 이를 재연결 유도(핸드셰이크 수집)에도 써요.
- **KRACK**은 핸드셰이크 재전송과 PN 되돌림으로, **CTS·RF 서비스 거부**는 전 구간 중단과 긴 CTS 예약으로, **가짜 AP**는 같은 SSID의 새 BSSID로 드러나요.
- **PMF**를 쓰는 기기는 위조 인증 해제를 무시해요. 캡처에서 **보호된 프레임(정상)과 평문 위조 프레임(공격)**&#8203;을 가르는 것이 해석의 핵심이에요.
- 조사자는 같은 기법을 운영 망에서 함부로 쓰면 안 돼요. 탐지는 WIDS 경보, 채널 변경 로그, 기준선, 그리고 캡처의 신호·SN·PMF 단서로 합니다.

## 복습 문제 { #review }

**문제 1. (오프라인/온라인)** 어떤 공격자가 며칠에 걸쳐 조용히 트래픽만 모았다면, 그 사실을 캡처나 WIDS로 탐지할 수 있을까요?

??? success "정답과 해설"
    사실상 어려워요. 순수한 수동 수집(모니터 모드)은 아무것도 송신하지 않아서 전자적으로는 흔적이 없어요. "안테나를 든 수상한 사람"을 물리적으로 발견하는 정도예요. 탐지할 수 있는 것은 공격자가 전파를 쏘는 **온라인** 단계(인증 해제, 가짜 AP, CTS 홍수)예요.

**문제 2. (위조 판별)** 캡처에 AP `00:22:1c:30:02:10`이 보낸 것으로 된 인증 해제가 수백 개 있어요. 이게 진짜 그 AP가 보낸 것인지 어떻게 확인하나요?

??? success "정답과 해설"
    두 가지를 그 AP의 **비컨과 비교**해요. ① **신호 세기**: 비컨은 -52 dBm 근처인데 인증 해제는 -34~-38 dBm이면 다른 라디오예요. ② **순서 번호(SN)**: 진짜 AP는 이어지는 SN을 붙이는데, 위조 프레임은 비컨 SN과 동떨어진(공격자 카운터로 0부터) 값이에요. 더해서 이유 코드가 획일적이고(`0x0007`), 양방향으로 쌍을 이루는 것도 위조의 특징이에요.

**문제 3. (PMF)** 같은 브로드캐스트 인증 해제를 받았는데 V1·V2는 떨어지고 V3는 멀쩡했어요. 왜일까요?

??? success "정답과 해설"
    V3의 연결이 **PMF(802.11w)**&#8203;를 쓰기 때문이에요. PMF는 연결된 뒤의 인증 해제·연결 해제를 보호해서, 보호되지 않은(위조된) 프레임을 기기가 무시해요. V1·V2는 PMF 없이 붙어 있어서 위조 프레임을 그대로 믿고 떨어졌어요. 대책은 회사 SSID에 PMF 필수를 적용하는 거예요.

**문제 4. (정상 vs 공격)** +35초에 연결 해제가 1개 있는데 이건 공격이 아니라고 했어요. 공격 인증 해제와 어떻게 구분했나요?

??? success "정답과 해설"
    그 연결 해제는 **protected**(PMF로 보호됨)였어요. 위조 프레임은 키가 없어 보호할 수 없으니, 보호된 관리 프레임은 그 기기와 AP가 **정상적으로** 주고받은 것이에요. 실제로 그 휴대전화(G1)는 잠시 뒤 SAE로 다시 붙었어요. 보호 비트(`wlan.fc.protected`)와 이유 코드, 신호를 함께 보면 갈라져요.

**문제 5. (재연결 유도)** 공격자가 "파괴"가 목적이 아니라면서도 인증 해제를 쏘는 이유는 무엇일까요? 캡처의 어떤 흔적으로 그 의도를 짐작하나요?

??? success "정답과 해설"
    기기를 떨어뜨려 **즉시 재연결(새 4방향 핸드셰이크)**&#8203;하게 만들고, 그 핸드셰이크를 잡아 오프라인 비밀번호 추측(또는 PMKID 수집)에 쓰려는 거예요. 캡처에서는 **짧은 인증 해제 버스트 직후 몰려드는 재연결 요청과 핸드셰이크**가 그 흔적이에요(+72초, +100초). 연결을 아예 막는 장시간 홍수(+128초~)와는 패턴이 달라요.

**문제 6. (CTS 홍수)** 어떤 구간에서 4초간 아무 통신도, 심지어 AP의 비컨도 없어요. 무엇을 의심하고 어떻게 확인하나요?

??? success "정답과 해설"
    **CTS를 악용한 서비스 거부**를 의심해요. 그 구간의 CTS 프레임을 보면, 예약 시간(duration)이 비정상적으로 길고(여기서는 최댓값 32,767µs), 실제로 통신하지 않는 한 주소로만 향하며, 쉼 없이 이어져요. 받은 기기들이 그 시간 동안 조용히 하도록 강제되어 채널이 멈춰요. 무선 컨트롤러의 채널 변경 로그와 스펙트럼 기록을 함께 보고, 발생 위치로 장비를 추적해요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, scapy 2.8.0, tshark·capinfos 4.2.2. 실행 결과는 2026-12-13 오후(KST)에 얻었습니다. 무선 카드가 없는 환경이라 공격 도구는 실행하지 않았고, 흔적을 담은 캡처를 직접 만들어 분석했어요.
- Hashcat Wiki, [Cracking WPA/WPA2](https://hashcat.net/wiki/cracking_wpawpa2)(해시 모드 22000, PMKID와 EAPOL, `.hccapx` 폐기). 확인: 2026-12-13.
- Hashcat Forum, [Plugins 2500/2501 and 16800/16801 are deprecated](https://hashcat.net/forum/thread-10253.html)(옛 모드 폐기, 22000으로 통합). 확인: 2026-12-13.
- NVD, [CVE-2023-52424](https://nvd.nist.gov/vuln/detail/CVE-2023-52424)(SSID 혼동 공격, 2024-05-17 공개). 확인: 2026-12-13.
- 이 시리즈의 [4.5강](wireless-basics.md)(모드, 가짜 AP 후보 찾기), [4.6강](wireless-frames.md)(프레임 구조, 4방향 핸드셰이크, MIC 검증). 조사에서는 무선 캡처뿐 아니라 무선 컨트롤러·WIDS·엔드포인트 로그를 함께 봐요. 다음 회차 4.8강(명령줄 도구).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소는 가상입니다.
