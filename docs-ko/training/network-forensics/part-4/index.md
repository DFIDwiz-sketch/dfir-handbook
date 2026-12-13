---
title: "4부 — 분석 도구, 무선, 전체 패킷 헌팅"
tags:
  - training
  - network-forensics
---

# 4부 — 분석 도구, 무선, 전체 패킷 헌팅 { #part-4 }

!!! abstract "4부에서 다루는 것"
    피싱의 마지막 구간인 **메일(SMTP)**&#8203;부터 시작합니다. 메일이 지나가는 길과 머리글을 읽는 법, SMTP 대화와 첨부(MIME), 인증과 암호화를 익힌 뒤, 캡처에서 파일과 메일을 자동으로 꺼내 주는 도구로 피싱 메일을 찾아요. 이어서 **무선 네트워크**(802.11)의 구조와 프레임, 공격의 흔적을 보고, 명령줄 도구로 큰 캡처를 나눠 읽고 파일을 되살립니다. 마지막으로 **Arkime**로 전체 패킷을 색인해 찾아다니고, 여러 pcap 파일을 스크립트로 한꺼번에 처리하는 방법을 다뤄요.

## 회차 { #lessons }

| 회차 | 주제 | 상태 |
| --- | --- | --- |
| [4.1강](email-path-and-headers.md) | 이메일이 전달되는 길: MUA·MSA·MTA·MX·MDA와 Received 헤더 읽기 | 게시 |
| [4.2강](smtp-dialogue.md) | SMTP 대화 읽기: 명령과 응답, MIME 첨부, 인증, STARTTLS | 게시 |
| [4.3강](networkminer-caploader.md) | 자동 추출 도구: NetworkMiner와 CapLoader | 게시 |
| [4.4강](lab-phishing-smtp.md) | 실습 가이드: 메일 캡처에서 피싱 메일과 위험한 첨부 찾기 | 게시 |
| [4.5강](wireless-basics.md) | 무선 네트워크 기초: BSS·ESS·IBSS, 모니터 모드와 수집 장비 | 게시 |
| [4.6강](wireless-frames.md) | 802.11 프레임 읽기: 관리·제어·데이터 프레임, 주소 네 개와 ToDS/FromDS | 게시 |
| [4.7강](wireless-attacks.md) | 무선 공격과 흔적: 인증 해제, 가짜 AP, 키 재설치 공격과 탐지 | 게시 |
| [4.8강](cli-tools.md) | 명령줄 도구 모음: editcap·ngrep·tcpflow·foremost·tcpstat·scapy | 게시 |
| [4.9강](cli-intrusion-lab.md) | 실습 가이드: 명령줄 도구로 침입 pcap 분석하기 | 게시 |
| [4.10강](arkime.md) | Arkime: 구조, pcap 적재, 검색 문법, Hunt와 Connections | 게시 |
| [4.11강](arkime-lab.md) | 실습: Arkime로 두 센서의 패킷을 따라 침입 재구성하기 | 게시 |
| [4.12강](batch-processing-lab.md) | 실습: 여러 pcap 파일을 한 번에 처리하기 | 게시 |

## 시리즈 처음으로 { #back }

[Network Forensics 첫 페이지](../index.md)
