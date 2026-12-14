---
title: "5부 — 암호화, 프로토콜 리버싱, OPSEC과 인텔리전스"
tags:
  - training
  - network-forensics
---

# 5부 — 암호화, 프로토콜 리버싱, OPSEC과 인텔리전스 { #part-5 }

!!! abstract "5부에서 다루는 것"
    요즘 트래픽은 대부분 **암호화**돼 있어요. 5부는 인코딩과 암호화의 기본 개념에서 출발해, 내용을 볼 수 없는 **TLS** 트래픽에서 핸드셰이크와 인증서, 클라이언트 핑거프린트로 단서를 찾고, 조건이 맞을 때는 복호화하는 방법을 다뤄요. 이어서 **중간자 공격**&#8203;과 기업의 TLS 검사, 설명서가 없는 **악성코드 프로토콜**&#8203;을 뜯어보는 법, 조사하는 쪽이 공격자에게 들키지 않기 위한 **OPSEC**, 찾은 지표를 나누는 **위협 인텔리전스**&#8203;를 보고, 마지막으로 1~5부의 방법을 한 사건에 모두 써 보는 종합 실습으로 마무리해요.

## 회차 { #lessons }

| 회차 | 주제 | 상태 |
| --- | --- | --- |
| [5.1강](encoding-and-encryption.md) | 인코딩과 암호화: Base64, XOR, 대칭·비대칭 암호, Diffie-Hellman과 전방 비밀성 | 게시 |
| [5.2강](tls-handshake.md) | TLS 핸드셰이크 읽기: Client/Server Hello, SNI, 인증서, TLS 1.3과 ECH | 게시 |
| [5.3강](tls-profiling.md) | 암호화된 트래픽 프로파일링: JA3/JA3S·JA4, 크기와 타이밍, 인증서 기록 | 게시 |
| [5.4강](tls-decryption.md) | TLS 복호화: 서버 개인키, 키 로그 파일, Wireshark·tshark, HTTP/2 | 게시 |
| [5.5강](lab-tls-profiling.md) | 실습: 클라이언트 핑거프린트로 HTTPS 트래픽 프로파일링 | 게시 |
| [5.6강](mitm.md) | 중간자(MITM) 공격과 흔적: ARP 스푸핑, 포트 스틸링, 먼저 온 UDP 응답 | 게시 |
| [5.7강](tls-inspection.md) | 기업의 TLS 검사: 가로채기 프록시, 인증서 고정, Certificate Transparency | 게시 |
| [5.8강](protocol-reversing.md) | 문서화되지 않은 프로토콜 분석: 이상한 HTTP 헤더, XOR, 바이너리 프로토콜 | 게시 |
| [5.9강](lab-protocol-reversing.md) | 실습: 악성코드 통신에서 지표와 명령 목록 뽑기 | 게시 |
| [5.10강](investigator-opsec.md) | 조사자의 OPSEC: 공격자가 볼 수 있는 조사 흔적, 너무 이른 차단 | 게시 |
| [5.11강](threat-intel-sharing.md) | 위협 정보 공유: ISAC·ISAO, TLP 2.0, STIX·TAXII·MISP | 게시 |
| [5.12강](lab-comprehensive.md) | 종합 실습: NetFlow·웹 로그·pcap·TLS 복호화로 사건 재구성 | 게시 |

## 시리즈 처음으로 { #back }

[Network Forensics 첫 페이지](../index.md)
