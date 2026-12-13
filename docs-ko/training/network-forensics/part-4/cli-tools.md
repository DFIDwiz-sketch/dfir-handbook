---
title: "4.8강 — 명령줄 도구: editcap·ngrep·tcpflow·foremost·tcpstat·scapy로 빠르게 분류하기"
tags:
  - training
  - network-forensics
  - cli
  - tools
---

# 4.8강 — 명령줄 도구: editcap·ngrep·tcpflow·foremost·tcpstat·scapy로 빠르게 분류하기 { #cli-tools }

!!! abstract "이번 회차의 범위"
    - 명령줄 도구를 쓰는 이유: 대용량 캡처, SSH 원격, 파이프로 엮기, 반복 작업 자동화
    - 도구를 네 갈래로 나누기: **거르기·가공**, **찾기**, **통계**, **재구성·추출**
    - **editcap·mergecap·capinfos**(형식 변환, 중복 제거, 시간 잘라내기, 쪼개기)
    - **ngrep**(평문 프로토콜에서 문자열 찾기)과 패킷 경계 한계
    - **tcpflow**(스트림 재조립, `-e http`로 객체 추출), **foremost**(시그니처로 파일 카빙)
    - **tcpstat**(트래픽 통계)과 **gnuplot**으로 전송 급증 찾기, **scapy**로 즉석 파서 만들기
    - **Dshell·tcpxtract·ntopng**은 쓰임과 한계만 소개(이 환경에서 실행하지 않음)
    - 실습: 작은 캡처 하나를 명령줄만으로 분류 — 급증 찾기 → 평문 자격 증명 → 받은 파일 복구 → DNS 정리(직접 실행)

!!! note "실습 환경과 표기"
    이 작업 환경에서 파이썬 3.13과 scapy 2.8.0으로 이더넷 캡처를 만들었고, 분석은 tcpflow 1.6.1, ngrep 1.47, editcap·capinfos 4.2.2, tcpstat 1.5, foremost 1.5.7, gnuplot 6.0으로 했습니다. **(직접 실행 결과)**&#8203;는 2026-12-13 오후(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 이름·주소·자격 증명은 모두 지어낸 것이에요. ntopng·Dshell·tcpxtract는 이 환경에 없어서 설명만 해요.

## 1. 상황: Wireshark를 켜기 전에 { #situation }

**(가상 사례)** 내부 호스트 `10.10.6.23`이 외부와 주고받은 10초짜리 캡처 `case48.pcap`을 받았어요. 용량이 크고 원격 서버에 있어서, 일단 **SSH로 접속해 명령줄만으로** 무슨 일이 있었는지 빠르게 보려고 해요. GUI(Wireshark)로 열기 전에, 명령줄 도구로 **전체 모양을 잡고 → 수상한 지점을 좁히고 → 증거를 뽑아내는** 흐름을 연습해요. 이번 회차는 도구 하나하나를 익히고, 마지막 실습에서 하나로 엮어요. 더 큰 침입 캡처로 이어서 하는 실습은 4.9강에서 다뤄요.

## 2. 왜 명령줄인가 { #why-cli }

GUI 도구는 보기에 좋지만, 다음 상황에서는 명령줄이 훨씬 빨라요.

- **대용량.** 수 기가바이트 캡처를 Wireshark로 통째로 열면 느리거나 멈춰요. 명령줄 도구는 흘려 읽으며(streaming) 처리해요.
- **원격.** 증거가 수집 서버에 있을 때 SSH로 접속해 바로 돌려요. 화면 전송이 필요 없어요.
- **엮기.** 한 도구의 출력을 다른 도구의 입력으로 파이프해 "거른 뒤 찾고 세는" 식으로 조립해요.
- **자동화.** 같은 작업을 수백 개 파일에 반복하거나, 스크립트로 묶어 재현 가능하게 만들어요(4.12강).

많은 도구가 **libpcap**(tcpdump에서 갈라져 나온 캡처·필터 라이브러리) 위에 서 있어서, **BPF(Berkeley Packet Filter)** 문법을 공유해요(`tcp port 21`처럼). 도구를 쓰임새로 네 갈래로 나누면 머릿속이 정리돼요.

| 갈래 | 하는 일 | 이 회차의 도구 |
| --- | --- | --- |
| 거르기·가공 | 캡처를 자르고 바꾸고 합치기 | editcap, mergecap, capinfos |
| 찾기 | 페이로드에서 문자열·바이트 패턴 찾기 | ngrep |
| 통계 | 양·속도·분포 재기 | tcpstat, (tcpdstat), tshark `-z` |
| 재구성·추출 | 스트림 재조립, 파일·객체 뽑아내기 | tcpflow, foremost, scapy |

## 3. 거르기·가공: capinfos, editcap, mergecap { #manipulate }

**capinfos**는 캡처의 신원 확인이에요. 형식, 패킷 수, 시간 범위, 평균 크기 등을 한눈에 줘요.

```sh
capinfos case48.pcap
```

**(직접 실행 결과)**

```text
292 packets
cc14428abc3b05cc2c6fc3107add96dd  data/case48.pcap
File type: Wireshark/tcpdump/... - pcap
Number of packets: 292
Capture duration: 9.825405 seconds
First packet time: 2026-11-18 05:00:00.200000
Last packet time: 2026-11-18 05:00:10.025405
```

**editcap**은 캡처를 가공하는 맥가이버 칼이에요. 자주 쓰는 것들이에요.

- **형식 변환**: `-F pcapng`로 pcap을 pcapng로(또는 반대로). 옛 도구가 pcapng를 못 읽을 때 유용해요(4.3강의 NetworkMiner 무료판).
- **중복 제거**: `-d`(또는 `-D <창>`)로 미러링·중복 수집으로 생긴 같은 패킷을 제거해요.
- **시간 잘라내기**: `-A`(시작)·`-B`(끝)로 특정 시간대만 뽑아요. **주의: 시각은 캡처 장비의 시간대가 아니라 명령을 실행하는 셸의 시간대로 해석돼요**(1.11강·3.5강). 헷갈리면 `TZ=UTC editcap …`으로 못 박으세요.
- **그 밖에**: `-c <n>`로 n개씩 쪼개기, `-s <len>`로 스냅 길이 자르기.

```sh
editcap -F pcapng case48.pcap case48.pcapng          # pcap -> pcapng
editcap -d case48.pcap nodup.pcap                     # 중복 제거
editcap -A "2026-11-18 05:00:00" -B "2026-11-18 05:00:03" case48.pcap ftp-window.pcap
```

**(직접 실행 결과)**

```text
$ editcap -F pcapng case48.pcap case48.pcapng   # convert to pcapng
$ capinfos -t case48.pcapng
File type: Wireshark/... - pcapng

$ editcap -d case48.pcap nodup.pcap        # drop duplicate packets
292 packets seen, 0 packets skipped with duplicate window of 5 packets.

$ editcap -A "2026-11-18 05:00:00" -B "2026-11-18 05:00:03" case48.pcap ftp-window.pcap
$ capinfos -c ftp-window.pcap
Number of packets: 38
Number of packets = 38
```

- 중복이 0개라 그대로예요(이 캡처는 깨끗해요). 실제 미러 포트 수집에서는 꽤 줄어들 때가 있어요.
- 시간 잘라내기로 처음 3초(FTP 구간)만 38개가 남았어요.

**mergecap**은 반대로 여러 캡처를 **시간순으로 합쳐요**(`mergecap -w all.pcap a.pcap b.pcap`). 여러 수집 지점의 캡처를 하나로 보거나(1.11강), 쪼갠 파일을 되돌릴 때 써요. `reordercap`은 뒤섞인 패킷을 시간순으로 다시 정렬해요.

## 4. 찾기: ngrep { #ngrep }

**ngrep**(network grep)은 패킷 **페이로드**에서 정규식이나 16진 패턴을 찾아요. 평문 프로토콜(HTTP, SMTP, FTP 등)에서 자격 증명이나 특정 문자열을 **빠르게** 집어낼 때 좋아요. libpcap 기반이라 BPF 필터도 함께 써요.

```sh
ngrep -I case48.pcap -q -W single 'USER|PASS' 'tcp port 21'
ngrep -I case48.pcap -q -W single 'User-Agent' 'tcp port 80'
```

**(직접 실행 결과)**

```text
$ ngrep -I case48.pcap -q -W single 'USER|PASS' 'tcp port 21'
T 10.10.6.23:51010 -> 203.0.113.50:21 [AP] USER svc-backup..
T 10.10.6.23:51010 -> 203.0.113.50:21 [AP] PASS Autumn2026!archive..

$ ngrep -I case48.pcap -q -W single 'User-Agent' 'tcp port 80'
T 10.10.6.23:52222 -> 198.51.100.80:80 [AP] GET /assets/logo-update.png HTTP/1.1..Host: files.vendor-update.example..User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) InstallerAgent/3.1..Accept: */*....
```

- `-I`는 캡처 파일 읽기, `-q`는 조용히(매칭만), `-W single`은 한 줄로 보기예요. 마지막 인자 `tcp port 21`은 BPF 필터예요.
- FTP 제어 채널에서 **평문 로그인**이 그대로 보여요: 사용자 `svc-backup`, 비밀번호 `Autumn2026!archive`. 출력의 `..`는 줄바꿈(CRLF), `[AP]`는 TCP 플래그(ACK+PSH)예요.
- HTTP 요청에서 `User-Agent: … InstallerAgent/3.1`처럼 **수상한 설치 프로그램**의 흔적도 한 줄로 잡아요.

!!! warning "ngrep의 한계: 패킷 경계"
    ngrep은 **패킷 단위**로 봐요. 찾는 문자열이 두 패킷에 걸쳐 있으면 **매칭하지 못해요.** 그래서 TCP 재조립이 필요한 긴 문자열이나 큰 객체에는 tcpflow를 써요. ngrep은 "평문에서 짧은 표지를 빠르게 훑는" 용도예요.

## 5. 재구성: tcpflow { #tcpflow }

**tcpflow**는 tcpdump와 달리 **TCP 순서 번호를 이해**해서, 각 흐름(flow)을 **방향별로 재조립**해 파일 하나로 저장해요. 출력은 새 pcap이 아니라 그 흐름의 **연속된 데이터(페이로드)**&#8203;예요. HTTP 세션을 재구성하거나, 전송된 파일·악성코드를 뽑거나, 문서화되지 않은 프로토콜을 역분석할 때 써요.

`-e http`를 붙이면 재조립에 더해 **HTTP 객체를 식별해 따로 저장**해요.

```sh
mkdir out && cd out
tcpflow -r ../case48.pcap -e http
ls -S | head
file *HTTPBODY*
```

**(직접 실행 결과)**

```text
$ mkdir out && cd out
$ tcpflow -r ../case48.pcap -e http      # reassemble streams, extract HTTP objects
$ ls -S | head
198.051.100.080.00080-010.010.006.023.52222
198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png
report.xml
203.000.113.050.00021-010.010.006.023.51010
010.010.006.023.52222-198.051.100.080.00080
010.010.006.023.51010-203.000.113.050.00021
010.010.006.023.53000-198.051.100.080.00080
010.010.006.023.53001-198.051.100.080.00080
010.010.006.023.53002-198.051.100.080.00080

$ file *HTTPBODY*
198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png: PNG image data, 240 x 180, 8-bit/color RGB, non-interlaced
```

- 파일 이름은 `출발지.포트-목적지.포트` 꼴이라, 방향마다 파일이 하나씩 생겨요. 가장 큰 파일이 웹 서버 → 호스트 방향(`…80-…52222`)이에요.
- `-e http` 덕분에 HTTP 본문이 `…-HTTPBODY-001.png`로 **따로 추출**됐고, `file`로 보니 **240×180 PNG**예요. 호스트가 받은 바로 그 파일이에요.

## 6. 추출: foremost { #foremost }

tcpflow가 HTTP를 알아서 객체를 뽑았지만, 프로토콜을 모르거나 헤더가 깨진 스트림에서는 **파일 시그니처로 카빙(carving)**&#8203;하는 도구가 필요해요. **foremost**는 바이트 열의 머리·꼬리 시그니처(예: PNG의 `\x89PNG … IEND`)를 찾아 파일을 복원해요.

```sh
foremost -t png -o carved raw/198.051.100.080.00080-010.010.006.023.52222
file carved/png/*.png
```

**(직접 실행 결과)**

```text
$ foremost -t png -o carved raw/198.051.100.080.00080-010.010.006.023.52222
Num	 Name (bs=512)	       Size	 File Offset	 Comment 
0:	00000000.png 	     126 KB 	         83 	  (240 x 180)
Finish: Sun Dec 13 09:50:09 2026
1 FILES EXTRACTED

$ file carved/png/*.png
carved/png/00000000.png: PNG image data, 240 x 180, 8-bit/color RGB, non-interlaced

# the carved file equals the object tcpflow extracted:
$ md5sum carved/png/00000000.png out/*HTTPBODY*.png
449103db7a41d84edc1af8d9aa1dcde5 00000000.png
449103db7a41d84edc1af8d9aa1dcde5 198.051.100.080.00080-010.010.006.023.52222-HTTPBODY-001.png
```

- 재조립한 스트림의 **오프셋 83바이트**(HTTP 헤더 바로 뒤)에서 PNG를 찾아 복원했어요. tcpflow가 뽑은 객체와 **해시가 같아요**(같은 파일).
- **주의: foremost의 빠른 모드 `-q`는 512바이트 블록 경계만 훑어요.** 이 PNG는 오프셋 83에서 시작해 경계에 안 맞아서, `-q`를 쓰면 놓쳐요. 카빙에서는 기본(전수 검색) 모드를 쓰세요.
- tcpflow(프로토콜 인식)와 foremost(시그니처 카빙)는 **상호 보완**이에요. HTTP·FTP처럼 구조를 알면 tcpflow가 깔끔하고, 구조를 모르거나 잘린 데이터에는 foremost가 마지막 보루예요.

## 7. 통계: tcpstat와 gnuplot { #tcpstat }

**tcpstat**은 캡처(또는 실시간 인터페이스)의 **트래픽 통계**를 줘요. 패킷 수, 평균 크기, 표준편차, 초당 비트 등 15가지가 넘어요. 호스트의 `vmstat`에 해당하는 네트워크판이에요(비슷한 `tcpdstat`은 프로토콜별 분해도 줘요).

```sh
tcpstat -r case48.pcap 5                              # 5초마다 요약
tcpstat -r case48.pcap -o "%R\t%n\t%N\n" 1 > rate.data   # 그래프용(초, 패킷수, 바이트)
```

**(직접 실행 결과)**

```text
$ tcpstat -r case48.pcap 5           # summary every 5 s
Time:1794978003	n=232	avg=603.11	stddev=682.80	bps=223873.60
Time:1794978008	n=60	avg=50.50	stddev=21.20	bps=4848.00

$ tcpstat -r case48.pcap -o "%R\t%n\t%N\n" 1 > rate.data   # per-second for plotting
$ cat rate.data
1	38	2033
2	0	0
3	0	0
4	80	56562
5	114	81326
6	0	0
7	10	505
8	10	505
9	20	1010
10	20	1010
```

`-o` 형식 출력을 **gnuplot**에 넘기면 시간에 따른 양을 그림으로 볼 수 있어요. 급증 구간이 데이터 유출·파일 전송의 단서가 돼요.

```sh
gnuplot <<'G'
set terminal pngcairo size 900,420; set output "case48-rate.png"
set xlabel "seconds from start"; set ylabel "packets/s"; set y2label "bytes/s"; set y2tics
plot "rate.data" using 1:2 axes x1y1 with boxes title "packets/s", \
     "rate.data" using 1:3 axes x1y2 with linespoints title "bytes/s"
G
```

**(직접 실행 결과)**

![case48.pcap의 초당 패킷 수(막대)와 초당 바이트(선) 그래프. 1초에 FTP 제어로 38패킷·낮은 바이트, 4~5초에 PNG 다운로드로 80·114패킷과 56KB·81KB로 급증, 7~10초에 작은 배경 트래픽](../../../assets/network-forensics/case48-rate.png){ loading=lazy }

- 1초: FTP 제어 채널(패킷은 있지만 바이트는 작아요).
- **4~5초: 급증**(80 → 114패킷, 56KB → 81KB/s). 바로 PNG 파일을 받은 구간이에요. 통계만으로도 "여기서 큰 전송이 있었다"가 보여요.
- 7~10초: 작은 배경 요청들.

!!! tip "[보충] Wireshark 묶음에 이미 있는 통계"
    tcpstat·tcpdstat을 따로 설치하기 어렵다면, Wireshark 묶음의 **tshark**로도 비슷한 통계를 내요. 예: `tshark -r case48.pcap -q -z io,stat,1`(1초 간격 입출력), `-z conv,tcp`(대화 목록), `-z io,phs`(프로토콜 계층 구조). 이미 깔려 있는 도구라 현장에서 편해요.

## 8. 즉석 파서: scapy { #scapy }

딱 맞는 도구가 없을 때, **scapy**로 몇 줄짜리 파서를 직접 써요. 문서화되지 않은 C2 프로토콜을 뜯거나, HTTP 스트림에서 특정 값만 뽑거나, 캡처에서 원하는 레코드만 정리할 때 좋아요. 아래는 캡처의 **DNS 응답만** 추려 내는 예예요.

??? example "dnsparse48.py (scapy로 DNS 응답 정리)"
    ```python
    #!/usr/bin/env python3
    """dnsparse48.py (lab 4.8): a few lines of scapy to pull every DNS answer out of a capture.
    This is the kind of throwaway parser you write when no ready-made tool fits.
    Usage: python3 dnsparse48.py CAPTURE   (needs scapy)"""
    import sys
    from scapy.all import PcapReader, DNS, DNSRR, IP

    for p in PcapReader(sys.argv[1]):
        if p.haslayer(DNS) and p[DNS].qr == 1 and p[DNS].ancount:       # responses with at least one answer
            who = p[IP].dst if p.haslayer(IP) else '?'
            for i in range(p[DNS].ancount):
                rr = p[DNS].an[i]
                if isinstance(rr, DNSRR):
                    name = rr.rrname.decode(errors='replace').rstrip('.')
                    print(f'{who:14} {name:38} -> {rr.rdata}')
    ```

```sh
python3 dnsparse48.py case48.pcap
```

**(직접 실행 결과)**

```text
$ python3 dnsparse48.py case48.pcap
10.10.6.23     files.vendor-update.example            -> 198.51.100.80
10.10.6.23     ftp.partner-archive.example            -> 203.0.113.50
```

- 호스트가 `files.vendor-update.example`와 `ftp.partner-archive.example`를 찾아 각각 `198.51.100.80`, `203.0.113.50`을 받았어요. 앞서 ngrep·tcpflow로 본 두 외부 통신의 **이름**이 이렇게 드러나요.
- 요점은 "완성된 도구가 없어도 30초면 필요한 파서를 쓸 수 있다"예요. scapy는 공격 도구이자 분석 도구예요.

## 9. 더 알아둘 도구: Dshell, tcpxtract, ntopng { #more-tools }

이 환경에는 없어서 실행하진 않지만, 현장에서 자주 만나는 도구예요.

- **Dshell**: 파이썬 기반 프로토콜 파서 프레임워크예요. `decode -d netflow`로 넷플로우 같은 흐름 요약을, `decode -d ftp --ftp_dump`로 FTP 사용자·비밀번호·받은 파일을 한 번에 뽑는 식이에요. 사건별 파서를 직접 붙일 수 있어요.
- **tcpxtract**: foremost처럼 **시그니처로 파일을 카빙**하되 네트워크 스트림에 맞춰 만든 도구예요. 다만 상위 프로토콜을 모르기 때문에, SMB처럼 파일 내용 사이사이에 프로토콜 머리글이 끼는 경우에는 파일을 온전히 꺼내지 못해요. FTP 데이터 채널처럼 내용이 끊김 없이 이어지는 흐름에 맞아요. 원래 파일 이름도 되살리지 못하고 번호로 저장해요. 요즘은 foremost나 tcpflow `-e`로 대체하는 경우가 많아요.
- **ntopng**: `top`의 네트워크판으로, 인터페이스를 **실시간**으로 관찰해 호스트·흐름별 사용량을 웹 UI로 보여 줘요. 흔히 "기존 캡처 파일은 읽지 않는 실시간 전용 도구라, 사건 전에 미리 깔아 두는 전술 수집 플랫폼에 어울린다"고 소개돼요.

!!! info "[변경됨] ntopng도 pcap 파일을 읽어요 (확인: 2026-12-14)"
    지금의 ntopng는 저장된 pcap도 분석할 수 있어요. 시작할 때 `ntopng -i 캡처.pcap`처럼 인터페이스 자리에 파일을 주거나, 웹 화면의 Developer 메뉴에 있는 **Analyse Pcap File**로 파일을 올리면(2022년 추가, 모든 판에 있음) 그 파일 이름의 인터페이스가 새로 생겨요. 다만 웹으로 올리는 파일은 크기 제한(10MB)이 있고, 주 용도는 여전히 실시간 관찰이에요. 큰 캡처를 깊이 분석할 때는 tshark, Zeek, Arkime(4.10강)가 더 맞아요. 출처: ntop, [HowTo Use ntopng for Pcap Analysis](https://www.ntop.org/howto-use-ntopng-for-pcap-analysis/)(2022-09-15), [ntopng 문서: Pcap Analysis](https://www.ntop.org/guides/ntopng/web_gui/pcap_analysis.html).

!!! tip "[보충] tcpflow로 한 장짜리 요약 보기: `-e netviz`"
    tcpflow 1.6.1에 `-e netviz`를 붙이면 흐름 파일과 함께 **`report.pdf`**가 만들어져요. 시간에 따른 패킷량, 많이 쓰인 출발지·목적지 주소와 포트를 한 장에 그려 줘서, 처음 받은 캡처의 생김새를 훑어볼 때 좋아요(이 환경에서 4.9강 캡처로 생성되는 것을 확인했어요). `tcpflow -r 캡처.pcap -o 출력폴더 -e netviz`

## 10. 실습: 명령줄만으로 분류하기 { #lab }

### 10.1 실습 데이터 { #lab-data }

??? note "실습 데이터의 구성(답)"
    - 내부 호스트 `10.10.6.23`이 DNS로 두 이름을 찾고, FTP(`203.0.113.50:21`)에 **평문**으로 로그인(`svc-backup` / `Autumn2026!archive`)해 `quarterly-report.xlsx`를 요청, 웹 서버(`198.51.100.80:80`)에서 PNG를 받음
    - 그 밖에 작은 배경 HTTP 요청 몇 개

??? example "mk48.py (실습 캡처 만들기, scapy 필요)"
    ```python
    #!/usr/bin/env python3
    """mk48.py (lab 4.8, hypothetical case): a small Ethernet capture to practise the command-line toolkit on.
    An internal host resolves a name, logs in to an FTP server in clear text and downloads a file, and fetches
    a PNG over HTTP from another host. Flows have real TCP sequence numbers so tcpflow and Wireshark reassemble.
    Usage: python3 mk48.py OUTDIR   (needs scapy)"""
    import sys, os, struct, zlib, random
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, PcapWriter, raw

    random.seed(48)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794978000.0                                   # 2026-11-18 05:00:00 UTC = 14:00:00 KST
    HOST, GW = '10.10.6.23', '10.10.6.1'                # internal host and its gateway/resolver
    FTP = '203.0.113.50'                                # external FTP server
    WEB = '198.51.100.80'                               # external web server
    HOSTMAC, GWMAC = '52:54:00:6b:17:23', '52:54:00:00:00:01'
    pkts = []
    def push(t, p):
        p.time = t
        pkts.append(p)

    def png(w, h, rgb):
        """A tiny valid PNG so a carving tool has something real to find."""
        def chunk(typ, data):
            c = typ + data
            return struct.pack('!I', len(data)) + c + struct.pack('!I', zlib.crc32(c) & 0xffffffff)
        ihdr = struct.pack('!IIBBBBB', w, h, 8, 2, 0, 0, 0)
        rnd = random.Random(1)                           # deterministic 'photo-like' pixels that don't compress away
        raw_img = b''.join(b'\x00' + bytes(rnd.getrandbits(8) for _ in range(w * 3)) for _ in range(h))
        return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) +
                chunk(b'IDAT', zlib.compress(raw_img, 9)) + chunk(b'IEND', b''))

    class Flow:
        """A one-direction-aware TCP flow builder with correct seq/ack and a monotonic clock."""
        def __init__(self, t, cip, cport, sip, sport, cmac, smac):
            self.t = t
            self.cip, self.cport, self.sip, self.sport = cip, cport, sip, sport
            self.cmac, self.smac = cmac, smac
            self.cseq, self.sseq = random.randint(1, 2**31), random.randint(1, 2**31)
            self._hs()
        def eth(self, to_server):
            return Ether(src=self.cmac if to_server else self.smac, dst=self.smac if to_server else self.cmac)
        def _emit(self, to_server, flags, payload=b''):
            self.t += random.uniform(0.0008, 0.004)
            if to_server:
                ip = IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, flags=flags,
                                                          seq=self.cseq, ack=self.sseq, window=64240)
            else:
                ip = IP(src=self.sip, dst=self.cip) / TCP(sport=self.sport, dport=self.cport, flags=flags,
                                                          seq=self.sseq, ack=self.cseq, window=64240)
            push(self.t, self.eth(to_server) / ip / payload)
            n = len(payload) + (1 if ('S' in flags or 'F' in flags) else 0)
            if to_server:
                self.cseq = (self.cseq + n) & 0xffffffff
            else:
                self.sseq = (self.sseq + n) & 0xffffffff
        def _hs(self):
            self._emit(True, 'S'); self._emit(False, 'SA'); self._emit(True, 'A')
        def send(self, to_server, payload):              # PSH,ACK + the other side's bare ACK
            self._emit(to_server, 'PA', payload)
            self._emit(not to_server, 'A')
        def close(self):
            self._emit(True, 'FA'); self._emit(False, 'FA'); self._emit(True, 'A')

    def dns(t, name, ip):
        push(t, Ether(src=HOSTMAC, dst=GWMAC) / IP(src=HOST, dst=GW) /
             UDP(sport=random.randint(40000, 60000), dport=53) / DNS(id=random.randint(1, 65535), rd=1, qd=DNSQR(qname=name)))
        push(t + 0.01, Ether(src=GWMAC, dst=HOSTMAC) / IP(src=GW, dst=HOST) /
             UDP(sport=53, dport=random.randint(40000, 60000)) /
             DNS(id=random.randint(1, 65535), qr=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=300, rdata=ip)))

    # --- DNS lookups ---
    dns(T0 + 0.2, 'files.vendor-update.example.', WEB)
    dns(T0 + 0.4, 'ftp.partner-archive.example.', FTP)

    # --- FTP control channel: clear-text login and a RETR ---
    f = Flow(T0 + 1.0, HOST, 51010, FTP, 21, HOSTMAC, GWMAC)
    for line in [(False, b'220 partner-archive FTP ready\r\n'),
                 (True,  b'USER svc-backup\r\n'), (False, b'331 Password required\r\n'),
                 (True,  b'PASS Autumn2026!archive\r\n'), (False, b'230 Login successful\r\n'),
                 (True,  b'TYPE I\r\n'), (False, b'200 Type set to I\r\n'),
                 (True,  b'SIZE quarterly-report.xlsx\r\n'), (False, b'213 20480\r\n'),
                 (True,  b'RETR quarterly-report.xlsx\r\n'), (False, b'150 Opening BINARY mode data connection\r\n'),
                 (False, b'226 Transfer complete\r\n'), (True, b'QUIT\r\n'), (False, b'221 Goodbye\r\n')]:
        f.send(line[0], line[1])
    f.close()

    # --- HTTP download of a PNG from the web host ---
    body = png(240, 180, (0, 0, 0))
    g = Flow(T0 + 4.0, HOST, 52222, WEB, 80, HOSTMAC, GWMAC)
    g.send(True, b'GET /assets/logo-update.png HTTP/1.1\r\nHost: files.vendor-update.example\r\n'
                 b'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) InstallerAgent/3.1\r\nAccept: */*\r\n\r\n')
    resp = (b'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: image/png\r\n'
            b'Content-Length: %d\r\n\r\n' % len(body)) + body
    for i in range(0, len(resp), 1400):                  # server sends the response in MSS-sized segments
        g.send(False, resp[i:i + 1400])
    g.close()

    # --- a little background HTTP so statistics aren't trivial ---
    for k in range(6):
        h = Flow(T0 + 7.0 + k * 0.6, HOST, 53000 + k, WEB, 80, HOSTMAC, GWMAC)
        h.send(True, b'GET /ping?%d HTTP/1.1\r\nHost: files.vendor-update.example\r\n\r\n' % k)
        h.send(False, b'HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n')
        h.close()

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/case48.pcap', linktype=1, sync=True)      # linktype 1 = Ethernet
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'packets')
    ```

```sh
cd ~/lab48                    # mk48.py와 dnsparse48.py를 여기에 둬요
python3 mk48.py data          # scapy가 있는 파이썬으로
md5sum data/*.pcap
```

**(직접 실행 결과)** 두 번 실행해도 같은 파일이 나왔어요.

```text
292 packets
cc14428abc3b05cc2c6fc3107add96dd  data/case48.pcap
```

### 10.2 분류 흐름 { #triage }

증거를 처음 받으면 이 순서로 좁혀요. 각 단계는 앞 절에서 이미 돌려 봤어요.

1. **신원 확인** — `capinfos case48.pcap`로 형식·패킷 수·시간 범위를 봐요(3절).
2. **전체 모양** — `tcpstat` + `gnuplot`으로 **언제 큰 전송이 있었는지** 봐요. 4~5초의 급증이 눈에 띄어요(7절).
3. **빠른 훑기** — `ngrep`으로 평문에서 자격 증명과 수상한 표지를 집어요. FTP 로그인과 설치 프로그램 User-Agent가 나와요(4절).
4. **증거 추출** — 급증 구간의 파일을 복구해요. `tcpflow -e http`로 PNG 객체를, 혹은 `foremost`로 스트림에서 카빙해요. 둘의 해시가 같아 **동일 파일**임을 확인했어요(5·6절).
5. **정리** — `scapy` 한 줄짜리로 DNS 응답을 정리해, 통신한 **외부 이름**을 보고서에 적어요(8절).

### 10.3 한 줄로 엮기 { #pipes }

도구를 파이프로 엮으면 더 빨라요. 예를 들어 **외부로 나간 목적지 IP와 포트**를 세어 보려면 tshark로 뽑아 셸로 집계해요.

```sh
tshark -r data/case48.pcap -Y 'ip.src==10.10.6.23 && tcp.flags.syn==1 && tcp.flags.ack==0' \
  -T fields -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn
```

**(직접 실행 결과)**

```text
      7 198.51.100.80	80
      1 203.0.113.50	21
```

내부 호스트가 처음 연결을 건 **외부 목적지**가 한눈에 정리돼요. 이렇게 "거른 뒤 세는" 조합이 명령줄 분석의 핵심이에요.

## 11. 실제 조사에서의 해석 { #in-practice }

- **분류 먼저, 정밀 분석은 나중.** 명령줄 도구로 "무슨 일이 어디서 언제"를 빠르게 좁힌 뒤, 깊이 볼 부분만 Wireshark·Zeek·NetworkMiner로 넘겨요. 큰 캡처일수록 이 순서가 시간을 아껴요.
- **평문 자격 증명은 바로 처리.** `svc-backup` 계정은 FTP에 평문으로 노출됐으니 비밀번호를 바꾸고, 그 계정의 접근 기록을 확인해요. 평문 FTP 자체를 FTPS·SFTP로 바꾸도록 권고해요.
- **복구한 파일은 보존.** tcpflow·foremost로 뽑은 파일은 원본 캡처와 함께 해시를 남겨요. 두 도구가 같은 해시를 냈다는 점이 복구의 신뢰도를 받쳐 줘요.
- **재현성.** 쓴 명령을 그대로 스크립트로 남기면, 같은 결과를 다시 만들고 동료가 검증할 수 있어요. 여러 파일에 반복할 때는 특히 중요해요(4.12강).

## 12. 정리 { #summary }

- 명령줄 도구는 **대용량·원격·자동화·엮기**에 강해요. 대부분 **libpcap**과 **BPF 필터**를 공유해요.
- **거르기·가공**: capinfos(신원), editcap(변환·중복 제거·시간 잘라내기·쪼개기), mergecap(합치기). 시간 잘라내기는 **셸의 시간대**로 해석되니 `TZ=UTC`로 못 박아요.
- **찾기**: ngrep은 평문에서 빠르게 문자열을 찾지만 **패킷 경계를 넘지 못해요.**
- **재구성·추출**: tcpflow는 TCP를 재조립하고 `-e http`로 객체를 뽑아요. foremost는 **시그니처로 카빙**하되 `-q`는 블록 경계만 보니 주의해요. 둘은 상호 보완이에요.
- **통계**: tcpstat(+tcpdstat, tshark `-z`)로 양·속도를 재고, gnuplot으로 **전송 급증**을 눈으로 찾아요.
- **즉석 파서**: scapy로 몇 줄이면 원하는 레코드를 정리해요. Dshell·tcpxtract·ntopng는 상황에 맞게 골라요.
- 조사 흐름은 **신원 → 전체 모양 → 빠른 훑기 → 추출 → 정리**예요.

## 복습 문제 { #review }

**문제 1. (도구 고르기)** HTTP로 받은 파일을 복구하려는데, 그 파일이 여러 TCP 패킷에 나뉘어 전송됐어요. ngrep으로 파일을 뽑을 수 있을까요?

??? success "정답과 해설"
    어려워요. ngrep은 **패킷 단위**라 패킷 경계를 넘는 데이터를 재조립하지 못해요. TCP 스트림을 재조립하는 **tcpflow**(`-e http`로 객체 추출)나, 시그니처로 카빙하는 **foremost**를 써야 해요. ngrep은 "평문에서 짧은 표지를 빠르게 훑는" 용도예요.

**문제 2. (시간 잘라내기)** `editcap -A "09:00:00" -B "09:05:00"`로 특정 5분을 뽑았는데, 기대한 패킷이 빠졌어요. 가장 흔한 원인은?

??? success "정답과 해설"
    **시간대**예요. editcap의 `-A`·`-B`는 캡처 장비의 시간대가 아니라 **명령을 실행하는 셸의 시간대**로 해석돼요. 캡처가 UTC로 기록됐는데 셸이 KST면 9시간 어긋나요. `TZ=UTC editcap …`으로 시간대를 못 박거나, capinfos로 캡처의 실제 시각을 먼저 확인하세요(3.5강).

**문제 3. (carving)** tcpflow로 뽑은 PNG와 foremost로 카빙한 PNG의 해시가 같았어요. 이게 왜 쓸모 있나요?

??? success "정답과 해설"
    **서로 다른 방법**으로 같은 결과가 나왔다는 **교차 검증**이에요. tcpflow는 HTTP 구조를 이해해 본문을 뽑았고, foremost는 구조를 모른 채 바이트 시그니처로 카빙했어요. 둘의 해시가 같으면 "이 파일이 그 전송의 내용"이라는 주장이 더 탄탄해져요. 보고서에는 두 방법과 해시를 함께 적어요.

**문제 4. (통계)** 자격 증명이나 파일 내용을 보기 전에, tcpstat 같은 **통계 도구부터** 돌리는 이유는?

??? success "정답과 해설"
    **어디를 볼지 좁히기** 위해서예요. 큰 캡처에서 처음부터 모든 패킷을 읽는 건 비효율적이에요. 양·속도 그래프로 **큰 전송이 일어난 시간대**를 먼저 찾으면, 그 구간만 tcpflow·ngrep으로 깊이 보면 돼요. 이번 실습에서도 4~5초의 급증이 PNG 다운로드를 가리켰어요.

**문제 5. (scapy)** "딱 맞는 분석 도구가 없다"는 상황에서 scapy가 왜 답이 되나요?

??? success "정답과 해설"
    문서화되지 않은 프로토콜이나 특이한 추출 요구는 기성 도구로 안 될 때가 많아요. scapy는 패킷을 계층으로 다루는 파이썬 라이브러리라, **몇 줄이면 맞춤 파서**를 쓸 수 있어요. 이번처럼 DNS 응답만 정리하거나, C2 트래픽을 뜯거나, HTTP에서 특정 값만 뽑는 일을 즉석에서 해내요. 같은 이유로 공격자도 즐겨 써요.

**문제 6. (ntopng)** 동료가 "ntopng는 실시간 전용이라 수집해 둔 pcap은 못 본다"고 해요. 맞나요? 200GB짜리 캡처를 ntopng 웹 화면에 올려 분석하려는 계획은 어떤가요?

??? success "정답과 해설"
    예전 설명이고, 지금은 맞지 않아요. ntopng는 `ntopng -i 캡처.pcap`이나 웹 화면의 **Analyse Pcap File**로 저장된 pcap을 읽을 수 있어요(9절 [변경됨]). 하지만 웹으로 올리는 파일은 10MB 제한이 있고, ntopng의 주 용도는 "지금 흐르는 트래픽을 보는" 실시간 관찰이에요. 200GB 캡처라면 먼저 플로·Zeek 로그로 범위를 좁혀 잘라 내거나, tshark·Zeek로 일괄 처리하거나(4.12강), Arkime(4.10강)로 색인하는 편이 맞아요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, scapy 2.8.0, tcpflow 1.6.1, ngrep 1.47, editcap·capinfos 4.2.2, tcpstat 1.5, foremost 1.5.7, gnuplot 6.0. 실행 결과는 2026-12-13 오후(KST)에 얻었습니다.
- Wireshark Documentation, [editcap](https://www.wireshark.org/docs/man-pages/editcap.html)(형식 변환, 중복 제거, 시간·개수로 자르기). 확인: 2026-12-13.
- [tcpflow](https://github.com/simsong/tcpflow)(스트림 재조립, `-e` 후처리). 확인: 2026-12-13.
- [ngrep](https://github.com/jpr5/ngrep)(페이로드 정규식 매칭, 패킷 경계 한계). 확인: 2026-12-13.
- [foremost](https://foremost.sourceforge.net/)(파일 시그니처 카빙). 확인: 2026-12-13.
- [Scapy](https://scapy.net/)(파이썬 패킷 조작·파싱). 확인: 2026-12-13.
- 이 시리즈의 [1.11강](../part-1/network-evidence-acquisition.md)(수집 지점·합치기), [3.5강](../part-3/lab-lateral-movement.md)(시간대와 editcap), 그리고 다음 회차 4.9강(명령줄 침입 분석 실습), 4.10강(Arkime).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 자격 증명은 가상입니다.
