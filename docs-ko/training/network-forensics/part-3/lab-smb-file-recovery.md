---
title: "3.10강 — 실습 가이드: SMB 세션 분석과 파일 복원"
tags:
  - training
  - network-forensics
  - smb
  - lab
---

# 3.10강 — 실습 가이드: SMB 세션 분석과 파일 복원 { #lab-smb-file-recovery }

!!! abstract "이번 회차의 범위"
    - 3.5강의 "목요일 새벽"(데이터베이스 서버 → 관리자 PC → 사용자 PC)을 연습 네트워크에서 작게 재현하고 캡처하기
    - Zeek 로그로 연결, 계정, 공유, 파일 동작을 먼저 훑기
    - tshark의 `--export-objects smb`로 파일 꺼내기, 그리고 꺼낸 파일이 **어느 연결에서 나왔는지** 잃지 않는 방법
    - Zeek의 파일 분석으로 파일을 꺼내고 해시를 남기기, 이름 다시 붙이기
    - 해시로 "올라간 파일"과 "내려간 파일"을 잇기, 꺼낸 파일의 형식 확인하기
    - 조건을 붙인 예: 캡처에 빈틈이 있을 때 두 도구가 어떻게 달라지는지(직접 실행)
    - [주의] 암호화된 SMB와 SMB over QUIC, Zeek의 추출 크기 한도

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-10 새벽(KST)에 얻었습니다. [3.8강](windows-domain-exchange.md)과 [3.9강](smb.md)의 연습 네트워크에 컴퓨터 두 대를 더 붙였어요. 관리자 PC 역할의 `adm02`(`10.10.5.12`)는 Samba 4.19.5의 `smbd` 단독 서버로, 데이터베이스 서버 역할의 `db01`(`10.10.1.50`)과 사용자 PC `pc23`(`10.10.6.23`)은 Samba 4.19.5의 `smbclient`로 흉내 냈습니다. 캡처는 dumpcap 4.2.2, 분석은 tshark 4.2.2, Zeek 9.0.1(공식 Docker 이미지), 7-Zip 23.01이에요. 옮긴 자료는 스크립트로 지어낸 가짜 주문 목록(이메일은 모두 `example.com`)이고, 계정과 비밀번호도 연습용 **(가상 사례)**&#8203;입니다. 도구가 찍는 시각은 UTC예요(캡처는 2026-12-09 20:10:48~20:11:04 UTC, 한국 시각 2026-12-10 05:10). 사건의 515MB를 그대로 옮기면 실습이 무거워서 **약 13.5MB로 줄여** 재현했어요.

## 1. 상황: 이번에는 패킷이 있다면 { #situation }

**(가상 사례)** [3.5강](lab-lateral-movement.md)과 [3.9강](smb.md#in-practice)에서 플로우만으로는 답하지 못한 질문이 남았어요. 목요일 02:40에 데이터베이스 서버 `10.10.1.50`이 관리자 PC `10.10.5.12`의 445번으로 연결 다섯 개를 열고 약 515MB를 보냈고, 03:20에 사용자 PC `10.10.6.23`이 같은 관리자 PC에서 비슷한 양을 받아 갔습니다. 어떤 계정으로, 어느 공유에, 무슨 파일을 옮겼을까요? 사용자 PC가 받아 간 것은 데이터베이스 서버가 올린 것과 **같은 파일**일까요?

이번 회차에서는 "그날 관리자 PC 구간에 패킷 캡처 장비가 있었다면"을 가정하고, 같은 모양의 일을 연습 네트워크에서 다시 일으켜 캡처합니다. 그리고 그 캡처에서 세션을 읽고, **파일을 실제로 꺼내고**, 해시로 두 구간을 잇는 데까지 가 볼 거예요.

## 2. 왜 필요할까? { #why }

3.9강에서 SMB 세션의 **이름과 동작**을 읽는 법을 익혔어요. 하지만 "같은 이름, 같은 크기"는 아직 "같은 파일"이 아닙니다. 공격자는 이름을 마음대로 바꿀 수 있고, 크기가 같은 다른 파일도 얼마든지 있어요. 파일 자체를 꺼내 해시를 비교하면 구간과 구간을 **내용으로** 이을 수 있습니다.

꺼낸 파일은 그 자체로도 증거예요. 이번 재현에서처럼 공격자가 받아 간 뒤 공유의 파일을 지우면, 관리자 PC의 디스크에는 남지 않습니다. 그때 네트워크 캡처가 **유일한 사본**이 될 수 있어요. 파일 형식을 확인하면 무엇을 옮겼는지(압축 파일인지, 문서인지, 실행 파일인지)에 대한 판단도 생깁니다.

대신 꺼내는 과정에서 실수하기 쉬워요. 도구가 파일 하나를 조용히 빠뜨리거나, 꺼낸 파일이 어느 연결에서 나왔는지 잃어버리거나, 캡처의 빈틈 때문에 일부만 꺼내고도 완전한 것처럼 보고하는 일이요. 이번 실습은 이런 함정을 직접 겪어 보는 데도 목적이 있습니다.

## 3. 원리: 파일은 READ와 WRITE 안에 조각으로 있다 { #principle }

**비유: 회의 녹음에서 받아쓰기.** 회의 녹음(패킷 캡처)에는 누가 무엇을 읽어 줬는지가 모두 들어 있어요. 받아쓰는 사람(도구)은 "3쪽부터 5쪽까지 읽겠습니다"(READ 요청의 위치와 길이)와 그다음에 읽어 준 내용(READ 응답의 데이터)을 짝지어, 쪽 번호 순서대로 원고를 다시 만듭니다.

**비유가 안 맞는 곳.** 녹음이 중간에 끊기면 사람은 앞뒤 문맥으로 메울 수 있지만, 도구는 메울 수 없어요. 빈 곳을 0으로 채우거나, 그 파일을 버리거나, 심하면 그 뒤의 모든 내용을 놓칩니다(11절). 그리고 녹음이 암호화돼 있으면 받아쓸 수 없어요.

**실제 원리.** SMB에서 파일의 내용은 두 곳에 실려요. **올리기**(클라이언트 → 서버)는 WRITE **요청**에, **내려받기**(서버 → 클라이언트)는 READ **응답**에 데이터가 있습니다. 각 요청에는 파일 안의 위치(offset)와 길이가 있어서, 도구는 같은 FileId의 조각들을 위치 순서대로 이어 붙여요. 그 FileId가 어떤 이름인지는 CREATE에서 알아냅니다(3.9강 4절). 그 전에 TCP 단계에서 조각난 세그먼트를 순서대로 다시 맞추는 일(재조립, reassembly)이 먼저 필요해요. 이 두 단계 중 어디서든 빠진 것이 있으면 파일이 불완전해집니다.

도구는 두 가지를 씁니다. **tshark**(그리고 Wireshark의 File → Export Objects → SMB)는 pcap을 읽으며 SMB 객체를 폴더에 써 줘요. **Zeek**는 파일 분석 프레임워크로 파일마다 `files.log` 한 줄을 남기고, 설정을 더하면 파일을 꺼내고 해시를 계산합니다. 두 도구는 재조립 방식이 달라서 같은 pcap에서 다른 결과를 낼 수 있어요. 그래서 둘을 함께 쓰고 결과를 맞대어 봅니다.

## 4. 실습 환경과 재현 { #lab-setup }

**그림 1. 재현한 흐름과 캡처 지점**

```mermaid
flowchart LR
    DB["db01 10.10.1.50<br/>데이터베이스 서버"] -- "① 올리기(WRITE), 연결 5개" --> A2["adm02 10.10.5.12<br/>관리자 PC<br/>숨은 공유 stage$"]
    X["pc23 10.10.6.23<br/>사용자 PC"] -- "② 받기(READ)와 지우기, 연결 1개" --> A2
    S(["캡처: 브리지 br-lab<br/>host 10.10.5.12"]) -.- A2
```

**무엇을 봐야 하는지:** 두 화살표 모두 연결을 **연 쪽**에서 관리자 PC로 향해요. 하지만 데이터는 ①에서는 화살표 방향(데이터베이스 → 관리자 PC)으로, ②에서는 **반대 방향**(관리자 PC → 사용자 PC)으로 흐릅니다. 3.5강에서 플로우의 양방향 보기(`-B`)로 구별했던 것을 이번에는 SMB 명령(WRITE와 READ)으로 확인해요.

관리자 PC의 Samba에는 이름이 `$`로 끝나는 공유 `stage$` 하나를 만들고, 그 컴퓨터의 로컬 계정 `opsadmin`만 쓸 수 있게 했어요. 이름 끝의 `$`는 탐색기의 공유 목록에 보이지 않게 하는 관례입니다. 옮길 자료는 가짜 주문 목록 CSV(13,547,176바이트)를 7-Zip으로 **압축 없이(`-mx0`), 비밀번호와 헤더 암호화를 걸어(`-p… -mhe=on`), 3MB씩 다섯 조각(`-v3m`)**&#8203;으로 나눈 `stage.7z.001`~`.005`예요. 자료를 빼내는 쪽이 흔히 쓰는 모양을 흉내 냈습니다.

캡처는 관리자 PC가 끼어 있는 패킷만 받았어요.

```bash
dumpcap -q -i br-lab -P -f 'host 10.10.5.12' -w stage.pcap
```

- `-f 'host 10.10.5.12'`: 관리자 PC 구간에 캡처 장비가 있었다는 가정에 맞춰, 관리자 PC의 트래픽만 남겨요.
- 나머지 옵션은 3.9강 5.1절과 같습니다.

재현 스크립트는 이렇습니다.

```sh
#!/bin/sh
# 3.10 재현(가상 사례): db(10.10.1.50)가 관리자 PC(10.10.5.12)의 stage$ 공유에 분할 압축 파일 다섯 개를 올리고,
# 사용자 PC(10.10.6.23)가 그것을 받아 간 뒤 지운다.
cd /tmp/p3/310/out
for n in 1 2 3 4 5; do
  ip netns exec db smbclient '//10.10.5.12/stage$' -U 'ADM02\opsadmin%Practice-Only-5' --use-kerberos=disabled \
    -c "put stage.7z.00$n" > /dev/null 2>&1
  sleep 2
done
sleep 5
mkdir -p /tmp/p3/310/x23 && cd /tmp/p3/310/x23
ip netns exec x23 smbclient '//10.10.5.12/stage$' -U 'ADM02\opsadmin%Practice-Only-5' --use-kerberos=disabled \
  -c 'prompt off; ls; mget stage.7z.*; del stage.7z.*; ls'
```

- `ip netns exec db …`: 데이터베이스 서버 역할의 네트워크 네임스페이스에서 실행해요. 출발지 주소가 `10.10.1.50`이 됩니다.
- `'//10.10.5.12/stage$'`: 이름이 아닌 **IP 주소**로 접속해요. 3.8강에서 본 것처럼 IP 주소로 접속하면 Kerberos를 쓸 수 없어서 NTLM이 됩니다. 작은따옴표는 셸이 `$`를 변수로 읽지 않게 막아요.
- `-U 'ADM02\opsadmin%…'`: 도메인 계정이 아닌 관리자 PC의 **로컬 계정**이에요. NTLM의 도메인 칸에 컴퓨터 이름(`ADM02`)이 실립니다.
- `for n in 1 2 3 4 5 … put stage.7z.00$n`: 조각 하나마다 **새 연결**을 열어 올려요. 사건의 "연결 다섯 개"를 흉내 낸 것입니다.
- `prompt off; ls; mget stage.7z.*`: 사용자 PC에서 확인 없이 다섯 조각을 모두 받아요.
- `del stage.7z.*; ls`: 받은 뒤 공유의 파일을 **지우고**, 지워졌는지 확인해요.

## 5. 1단계: 연결과 계정 훑기 { #step1-triage }

**목표.** 캡처 안의 SMB 연결을 모두 늘어놓고, 누가 열었는지, 어느 쪽으로 데이터가 흘렀는지, 어떤 계정이었는지 확인합니다.

**왜 중요한가.** 파일을 꺼내기 전에 전체 모양을 알아야 나중에 "꺼낸 파일 수가 맞는지"를 판단할 수 있어요.

**접근 방법.** Zeek로 pcap을 한 번 읽고, `conn.log`와 `ntlm.log`를 봅니다.

```bash
mkdir z && docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 zeek -C -r ../stage.pcap
zeek-cut -u -D "%H:%M:%S" ts id.orig_h id.resp_h id.resp_p service duration orig_bytes resp_bytes missed_bytes < z/conn.log | sort
zeek-cut -u -D "%H:%M:%S" ts id.orig_h username hostname domainname success < z/ntlm.log
```

- 첫 줄: 3.9강 5.5절과 같은 방법으로 Zeek를 돌려 `z` 폴더에 로그를 모아요.
- `orig_bytes`, `resp_bytes`: 연결을 연 쪽과 받은 쪽이 각각 보낸 양이에요.
- `missed_bytes`: 캡처에서 **빠진** 바이트. 0이 아니면 그 연결의 파일은 불완전할 수 있어요(11절).
- `ntlm.log`의 `username`, `hostname`, `domainname`: NTLM AUTH 메시지의 사용자, 컴퓨터, 도메인 이름.

**(직접 실행 결과)**

```text
20:10:48	10.10.1.50	10.10.5.12	445	gssapi,ntlm,smb	0.019225	3147518	1454	0
20:10:50	10.10.1.50	10.10.5.12	445	gssapi,ntlm,smb	0.020133	3147518	1454	0
20:10:52	10.10.1.50	10.10.5.12	445	gssapi,ntlm,smb	0.016963	3147518	1454	0
20:10:54	10.10.1.50	10.10.5.12	445	gssapi,ntlm,smb	0.018508	3147518	1377	0
20:10:57	10.10.1.50	10.10.5.12	445	gssapi,ntlm,smb	0.014459	966289	1377	0
20:11:04	10.10.6.23	10.10.5.12	445	gssapi,ntlm,smb	0.038714	7372	13557647	0
```

```text
20:10:48	10.10.1.50	opsadmin	DB01	ADM02	T
20:10:50	10.10.1.50	opsadmin	DB01	ADM02	T
20:10:52	10.10.1.50	opsadmin	DB01	ADM02	T
20:10:54	10.10.1.50	opsadmin	DB01	ADM02	T
20:10:57	10.10.1.50	opsadmin	DB01	ADM02	T
20:11:04	10.10.6.23	opsadmin	PC23	ADM02	T
```

**해석.** 데이터베이스 서버의 연결 다섯 개는 모두 연 쪽이 많이 보냈어요(약 3MB씩 네 개, 약 0.97MB 하나). 사용자 PC의 연결 하나는 받은 쪽이 13,557,647바이트를 보냈습니다. 곧 **데이터베이스 → 관리자 PC로 올리기**, **관리자 PC → 사용자 PC로 내려받기**예요. 여섯 연결 모두 같은 로컬 계정 `ADM02\opsadmin`으로 인증했고, 컴퓨터 이름은 각각 `DB01`과 `PC23`입니다. 서버(데이터베이스)와 사용자 PC가 관리자 PC의 **로컬 계정 하나를 함께** 쓰는 것은 평소 업무로 설명하기 어려운 모양이에요(3.9강 7.2절). `missed_bytes`가 모두 0이라 캡처에 빠진 데이터는 없어 보입니다.

## 6. 2단계: 공유와 파일 동작 { #step2-share-files }

**목표.** 어느 공유에서, 어떤 이름의 파일이, 어느 방향으로 오갔는지 목록을 만듭니다.

**왜 중요한가.** 이 목록이 3~5단계에서 꺼낸 파일과 맞대어 볼 **기준표**가 돼요.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h path share_type < z/smb_mapping.log
zeek-cut -u -D "%H:%M:%S" ts id.orig_h action name size < z/smb_files.log
zeek-cut -u -D "%H:%M:%S" ts id.orig_h is_orig filename mime_type seen_bytes total_bytes missing_bytes < z/files.log
```

- `smb_mapping.log`: TREE_CONNECT마다 한 줄, 곧 공유 접속 기록이에요.
- `smb_files.log`: 열기, 이름 바꾸기, 지우기 같은 파일 동작이에요.
- `files.log`: 실제로 데이터가 지나간 파일마다 한 줄. `is_orig`가 `T`면 연결을 연 쪽이 보낸 것(올리기), `F`면 받은 쪽이 보낸 것(내려받기)이에요. `mime_type`은 Zeek가 내용의 첫 부분으로 짐작한 형식입니다.

**(직접 실행 결과)** (`smb_mapping.log`)

```text
20:10:48	10.10.1.50	\\\\10.10.5.12\\IPC$	PIPE
20:10:48	10.10.1.50	\\\\10.10.5.12\\stage$	DISK
20:10:50	10.10.1.50	\\\\10.10.5.12\\IPC$	PIPE
20:10:50	10.10.1.50	\\\\10.10.5.12\\stage$	DISK
20:10:52	10.10.1.50	\\\\10.10.5.12\\IPC$	PIPE
20:10:52	10.10.1.50	\\\\10.10.5.12\\stage$	DISK
20:10:55	10.10.1.50	\\\\10.10.5.12\\IPC$	PIPE
20:10:55	10.10.1.50	\\\\10.10.5.12\\stage$	DISK
20:10:57	10.10.1.50	\\\\10.10.5.12\\IPC$	PIPE
20:10:57	10.10.1.50	\\\\10.10.5.12\\stage$	DISK
20:11:04	10.10.6.23	\\\\10.10.5.12\\IPC$	PIPE
20:11:04	10.10.6.23	\\\\10.10.5.12\\stage$	DISK
```

**(직접 실행 결과)** (`smb_files.log`)

```text
20:10:48	10.10.1.50	SMB::FILE_OPEN	stage.7z.001	0
20:10:50	10.10.1.50	SMB::FILE_OPEN	stage.7z.002	0
20:10:52	10.10.1.50	SMB::FILE_OPEN	stage.7z.003	0
20:10:55	10.10.1.50	SMB::FILE_OPEN	stage.7z.004	0
20:10:57	10.10.1.50	SMB::FILE_OPEN	stage.7z.005	0
20:11:04	10.10.6.23	SMB::FILE_OPEN	<share_root>	0
20:11:04	10.10.6.23	SMB::FILE_OPEN	<share_root>	0
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.004	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.001	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.002	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.005	964499
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.003	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.004	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.001	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.002	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.005	964499
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.003	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	<share_root>	0
```

**(직접 실행 결과)** (`files.log`)

```text
20:10:48	10.10.1.50	T	stage.7z.001	application/x-7z-compressed	3145728	-	0
20:10:50	10.10.1.50	T	stage.7z.002	-	3145728	-	0
20:10:52	10.10.1.50	T	stage.7z.003	-	3145728	-	0
20:10:55	10.10.1.50	T	stage.7z.004	-	3145728	-	0
20:10:57	10.10.1.50	T	stage.7z.005	-	964499	-	0
20:11:04	10.10.6.23	F	stage.7z.004	-	3145728	3145728	0
20:11:04	10.10.6.23	F	stage.7z.001	application/x-7z-compressed	3145728	3145728	0
20:11:04	10.10.6.23	F	stage.7z.002	-	3145728	3145728	0
20:11:04	10.10.6.23	F	stage.7z.005	-	964499	964499	0
20:11:04	10.10.6.23	F	stage.7z.003	-	3145728	3145728	0
```

**해석.**

- 모든 연결이 `IPC$`를 거쳐 숨은 공유 **`\\10.10.5.12\stage$`**&#8203;에 들어갔어요. 관리자 PC에 평소 없던 공유라면, Windows였을 때 공유를 만든 기록(5142)이 그 PC의 보안 로그에 있을 거예요.
- 데이터베이스 서버는 연결마다 파일 하나씩, `stage.7z.001`부터 `.005`까지 순서대로 열었어요. 처음 열 때 크기가 0인 것은 **새로 만든 파일**이기 때문입니다(3.9강의 Create Action 2와 같은 뜻).
- 사용자 PC는 한 연결 안에서 다섯 파일을 모두 열어 받고, **곧바로 다섯 개를 모두 지웠어요**(`SMB::FILE_DELETE`). 받는 순서(004, 001, 002, 005, 003)가 이름 순서와 다른 것은 클라이언트가 서버의 폴더 목록 순서대로 받았기 때문이에요.
- `files.log`의 10줄이 기준표입니다. 올리기 5개(`T`), 내려받기 5개(`F`), 모두 `missing_bytes` 0. 꺼낸 파일이 **10개**여야 한다는 뜻이에요.
- `mime_type`이 `application/x-7z-compressed`인 것은 `.001`뿐이에요. 7-Zip의 분할 파일은 첫 조각에만 형식 표시(매직 바이트)가 있고, 나머지는 그냥 데이터 조각이기 때문입니다. 형식으로 파일을 거르는 규칙은 나머지 조각을 놓친다는 점을 기억하세요.

## 7. 3단계: tshark로 파일 꺼내기 { #step3-tshark-export }

**목표.** pcap에서 SMB로 오간 파일을 모두 꺼내고, 꺼낸 개수를 기준표(10개)와 맞춥니다.

**왜 중요한가.** tshark는 대부분의 분석 환경에 이미 있고, Wireshark 화면에서 하는 Export Objects와 같은 기능을 명령으로 할 수 있어요.

**접근 방법.** 먼저 pcap 전체에서 한 번에 꺼내 봅니다.

```bash
mkdir exp && tshark -r stage.pcap -o tcp.reassemble_out_of_order:TRUE -q --export-objects smb,exp
ls exp
```

- `--export-objects smb,exp`: SMB 객체(파일)를 `exp` 폴더에 써요.
- `-q`: 패킷 목록을 찍지 않아요.
- `-o tcp.reassemble_out_of_order:TRUE`: **순서가 뒤바뀐 TCP 세그먼트를 모아 다시 정렬한 뒤** 위로 넘기게 해요. tshark 4.2.2에서 이 설정의 기본값은 `FALSE`입니다(`tshark -G defaultprefs`로 확인). 이유는 아래 해석에 적었어요.

**(직접 실행 결과)**

```text
%5cstage.7z(1).001
%5cstage.7z(1).002
%5cstage.7z(1).003
%5cstage.7z(1).004
%5cstage.7z(1).005
%5cstage.7z.001
%5cstage.7z.002
%5cstage.7z.003
%5cstage.7z.004
%5cstage.7z.005
```

**해석.** 10개, 기준표와 같아요. 그런데 문제가 두 가지 보입니다.

첫째, **이름**. `%5c`는 역슬래시(`\`)를 파일 이름에 쓸 수 있게 바꾼 것이에요. 그리고 같은 이름의 파일이 두 번(올리기와 내려받기) 나오니 두 번째에 `(1)`이 붙었습니다. 어느 쪽이 올리기이고 어느 쪽이 내려받기인지 **이름으로는 알 수 없어요**. Wireshark 화면의 Export Objects 목록에는 패킷 번호와 호스트 칸이 있어 짐작할 수 있지만, tshark는 목록을 보여 주지 않습니다.

둘째, **빠뜨림**. 같은 재현을 처음 캡처했을 때는 이 옵션 없이 꺼냈더니 **10개 중 9개**만 나왔어요. 올리기 연결 하나에 순서가 뒤바뀐 세그먼트가 있었고, 기본 설정의 tshark가 그 연결의 WRITE를 해석하지 못해 파일 하나를 **아무 경고 없이** 빠뜨렸습니다. 옵션을 켜자 10개가 모두 나왔어요. 지금 보여 드린 두 번째 캡처에서는 옵션이 없어도 10개였지만, 이것도 순서가 뒤바뀐 세그먼트가 있었습니다(`tcp.analysis.out_of_order`가 두 연결에서 보였어요). 캡처마다 달라질 수 있으니 **옵션을 켜고, 개수를 기준표와 맞추는 것**을 습관으로 하세요.

이름 문제는 **연결마다 따로 꺼내서** 풀어요. 꺼낸 파일의 폴더 이름이 곧 출처가 됩니다.

```sh
#!/bin/sh
# 연결(TCP 스트림)마다 따로 꺼내서, 어느 연결에서 나온 파일인지 폴더 이름으로 남긴다.
pcap=$1
for s in $(tshark -r "$pcap" -Y 'smb2' -T fields -e tcp.stream | sort -un); do
  tshark -r "$pcap" -Y "tcp.stream==$s" -w "conn-$s.pcap"
  mkdir -p "bystream/stream-$s"
  tshark -r "conn-$s.pcap" -o tcp.reassemble_out_of_order:TRUE -q --export-objects "smb,bystream/stream-$s"
done
```

- `tshark … -e tcp.stream | sort -un`: SMB가 있는 TCP 연결 번호를 중복 없이 뽑아요.
- `-Y "tcp.stream==$s" -w "conn-$s.pcap"`: 그 연결의 패킷만 새 pcap으로 저장합니다. 원본 pcap은 건드리지 않아요.
- `--export-objects "smb,bystream/stream-$s"`: 그 연결에서 나온 파일만 그 연결의 폴더에 써요.

**(직접 실행 결과)** (`sh export-by-stream.sh stage.pcap` 뒤 `find bystream -type f | sort`)

```text
bystream/stream-0/%5cstage.7z.001
bystream/stream-1/%5cstage.7z.002
bystream/stream-2/%5cstage.7z.003
bystream/stream-3/%5cstage.7z.004
bystream/stream-4/%5cstage.7z.005
bystream/stream-5/%5cstage.7z.001
bystream/stream-5/%5cstage.7z.002
bystream/stream-5/%5cstage.7z.003
bystream/stream-5/%5cstage.7z.004
bystream/stream-5/%5cstage.7z.005
```

이제 0~4번 연결(데이터베이스 서버의 올리기)과 5번 연결(사용자 PC의 내려받기)의 파일이 섞이지 않아요. 연결 번호는 `conn.log`나 `tshark -z conv,tcp`로 주소와 시각에 이어서 보고서에 적습니다.

## 8. 4단계: Zeek로 파일 꺼내고 해시 남기기 { #step4-zeek-extract }

**목표.** 같은 pcap에서 Zeek로 파일을 꺼내고, 파일마다 해시를 로그에 남깁니다.

**왜 중요한가.** 도구 하나의 결과만 믿지 않기 위해서예요. 그리고 Zeek는 파일과 연결, 방향, 해시를 **한 줄**로 묶어 주기 때문에 보고서의 표를 만들기 좋습니다.

```bash
mkdir zx && docker run --rm -v "$PWD":/w -w /w/zx zeek/zeek:9.0.1 \
  zeek -C -r ../stage.pcap frameworks/files/extract-all-files frameworks/files/hash-all-files
```

- `frameworks/files/extract-all-files`: Zeek에 들어 있는 정책 스크립트예요. 파일이 보일 때마다 추출 분석기를 붙여 `extract_files/` 폴더에 씁니다.
- `frameworks/files/hash-all-files`: 파일마다 MD5, SHA-1, SHA-256을 계산해 `files.log`에 남겨요. 3.9강에서 해시 칸이 비어 있던 것은 이 스크립트가 기본으로 켜져 있지 않기 때문이었어요.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h is_orig filename seen_bytes sha256 extracted_cutoff < zx/files.log \
  | awk -F'\t' -v OFS='\t' '{$6=substr($6,1,16); print}'
ls zx/extract_files
```

- `extracted_cutoff`: 추출이 크기 한도에서 **잘렸는지**(`T`/`F`). 13절에서 다시 봐요.
- `awk … substr($6,1,16)`: 지면을 위해 SHA-256의 앞 16자리만 보여 줘요. 실제 비교는 전체 값으로 합니다.

**(직접 실행 결과)**

```text
20:10:48	10.10.1.50	T	stage.7z.001	3145728	9228e11d710c6b49	F
20:10:50	10.10.1.50	T	stage.7z.002	3145728	52d3eb3bc2ef98b4	F
20:10:52	10.10.1.50	T	stage.7z.003	3145728	903b8ab8f5f21474	F
20:10:55	10.10.1.50	T	stage.7z.004	3145728	5de75cc3dba8a104	F
20:10:57	10.10.1.50	T	stage.7z.005	964499	976c19b98d10b6b1	F
20:11:04	10.10.6.23	F	stage.7z.004	3145728	5de75cc3dba8a104	F
20:11:04	10.10.6.23	F	stage.7z.001	3145728	9228e11d710c6b49	F
20:11:04	10.10.6.23	F	stage.7z.002	3145728	52d3eb3bc2ef98b4	F
20:11:04	10.10.6.23	F	stage.7z.005	964499	976c19b98d10b6b1	F
20:11:04	10.10.6.23	F	stage.7z.003	3145728	903b8ab8f5f21474	F
```

```text
extract-1796847048.88097-SMB-FwbYRU1YStPBEgQkjl
extract-1796847050.925696-SMB-FxG8FVgVFFMm1Tll2
extract-1796847052.968039-SMB-FUmlLK140uen0aMEy3
extract-1796847055.010732-SMB-FGIgnX1ZkfAPSK6QYf
extract-1796847057.046398-SMB-FsNrTw26fqNWwq8dQ3
extract-1796847064.094657-SMB-Fywe6xbmJhxJDvEA3
extract-1796847064.100437-SMB-FDP8FtW2nzfvHQPVb
extract-1796847064.104712-SMB-FlxHqw4UoNH84Mirm1
extract-1796847064.108469-SMB-FswIFM2PCpzm0NVZ6
extract-1796847064.112089-SMB-F0hvVO2fTPDa57SiV8
```

**해석.** 10개 모두 꺼냈고 잘린 것도 없어요(`F`). 해시를 보면 벌써 답이 보입니다. 사용자 PC가 받은 `stage.7z.004`의 해시는 데이터베이스 서버가 올린 `stage.7z.004`와 같아요. 다섯 쌍이 모두 그렇습니다.

Zeek가 꺼낸 파일의 이름은 `extract-<시각>-<프로토콜>-<파일 ID>`라서 사람이 읽기 어려워요. `files.log`의 `extracted` 칸이 이 이름과 원래 이름을 이어 주니, 그걸로 다시 이름을 붙입니다.

```sh
#!/bin/sh
# Zeek가 꺼낸 파일(extract_files/)을 files.log의 출발지·방향·이름으로 다시 이름 붙인다.
zeek-cut id.orig_h is_orig filename extracted < files.log |
while IFS="$(printf '\t')" read src dir name ext; do
  if [ "$dir" = T ]; then way=up; else way=down; fi
  mkdir -p "named/$src-$way"
  cp "extract_files/$ext" "named/$src-$way/$name"
done
```

- `zeek-cut id.orig_h is_orig filename extracted`: 출발지, 방향, 원래 이름, 꺼낸 파일 이름을 한 줄씩 뽑아요.
- `IFS="$(printf '\t')" read …`: 탭으로 나눠 네 변수에 담습니다.
- `named/<출발지>-up` 또는 `-down`: 연결을 연 쪽의 주소와 방향으로 폴더를 나눠요. 같은 이름의 파일이 서로 덮어쓰지 않습니다.
- `cp`: 원래 추출본은 그대로 두고 복사해요. 원본을 옮기거나 고치지 않는 것은 증거 다루기의 기본입니다.

`zeek-cut`이 있는 컨테이너 안에서 `zx` 폴더를 작업 폴더로 실행했어요(`docker run --rm -v "$PWD":/w -w /w/zx zeek/zeek:9.0.1 sh /w/name-extracted.sh`). 결과로 `named/10.10.1.50-up/`과 `named/10.10.6.23-down/`에 각각 `stage.7z.001`~`.005`가 생겼습니다.

## 9. 5단계: 해시로 두 구간 잇기 { #step5-hash }

**목표.** "데이터베이스 서버가 올린 파일"과 "사용자 PC가 받은 파일"이 같은지 해시로 확인하고, 두 도구의 결과도 서로 맞춰 봅니다.

```bash
cd zx/named
(cd 10.10.1.50-up && sha256sum stage.7z.00?) > up.sha256
(cd 10.10.6.23-down && sha256sum -c ../up.sha256)
```

- 첫 줄: 올라간 파일 다섯 개의 SHA-256 목록을 파일로 만들어요.
- 둘째 줄: 내려간 파일 폴더에서 그 목록으로 검사(`-c`)합니다. 이름이 같은 파일의 해시가 같으면 `OK`예요.

**(직접 실행 결과)**

```text
stage.7z.001: OK
stage.7z.002: OK
stage.7z.003: OK
stage.7z.004: OK
stage.7z.005: OK
```

다음으로 tshark가 꺼낸 내려받기 파일(5번 연결)과 Zeek가 꺼낸 파일을 바이트 단위로 비교해요.

```bash
cd bystream/stream-5
for f in *; do n=${f#%5c}; cmp -s "$f" "../../zx/named/10.10.6.23-down/$n" && echo "$n: identical"; done
```

- `${f#%5c}`: 파일 이름 앞의 `%5c`를 떼어 Zeek 쪽 이름과 맞춰요.
- `cmp -s`: 두 파일이 바이트 단위로 같으면 조용히 성공합니다.

**(직접 실행 결과)**

```text
stage.7z.001: identical
stage.7z.002: identical
stage.7z.003: identical
stage.7z.004: identical
stage.7z.005: identical
```

**해석.** 두 구간이 **내용으로** 이어졌어요. "데이터베이스 서버에서 관리자 PC의 `stage$`로 올라간 다섯 파일이, 약 7초 뒤 사용자 PC로 그대로 내려갔다"고 말할 수 있습니다. 그리고 서로 다른 두 도구가 같은 바이트를 만들어 냈으니, 추출 과정의 오류일 가능성도 줄었어요. 연습이라 데이터베이스 서버 쪽 원본도 가지고 있어서 같은 목록으로 검사해 보니 다섯 개 모두 `OK`였습니다. 실제 사건에서는 데이터베이스 서버의 디스크에서 같은 이름이나 같은 해시의 파일을 찾는 것이 다음 일이 돼요.

## 10. 6단계: 꺼낸 파일 들여다보기 { #step6-inspect }

**목표.** 꺼낸 파일이 무엇인지 형식을 확인하고, 내용을 볼 수 있는지 판단합니다.

**왜 중요한가.** "무엇이 나갔는가"는 피해 범위를 정하는 질문이에요. 다만 꺼낸 파일을 다룰 때는 분석용으로 분리된 환경에서, **실행하지 않고** 봅니다.

```bash
cd zx/named/10.10.6.23-down
file stage.7z.00?
7z l -pX stage.7z.001
```

- `file`: 파일의 첫 바이트(매직 바이트)로 형식을 알려 줘요.
- `7z l -pX stage.7z.001`: 첫 조각으로 분할 압축 파일의 목록을 보려는 시도예요. `-pX`는 아무 비밀번호(`X`)나 넣어 묻지 않고 바로 시도하게 합니다.

**(직접 실행 결과)**

```text
stage.7z.001: 7-zip archive data, version 0.4
stage.7z.002: data
stage.7z.003: data
stage.7z.004: data
stage.7z.005: data
```

```text
Listing archive: stage.7z.001


ERROR: stage.7z.001 : Cannot open encrypted archive. Wrong password?

ERRORS:
Headers Error


Errors: 1
```

**해석.** 첫 조각만 7-Zip 형식으로 알아보고, 나머지는 `data`예요(6절의 `mime_type`과 같은 이유). 목록을 열려고 하니 "암호화된 압축 파일"이라며 실패했습니다. 헤더까지 암호화돼 있어서 **안에 든 파일의 이름조차** 볼 수 없어요.

여기서 네트워크 증거가 말할 수 있는 것은 "비밀번호가 걸린 7-Zip 분할 압축 파일, 다섯 조각의 합 13,547,411바이트"까지입니다. 내용을 알려면 다른 증거가 필요해요. 압축을 만든 컴퓨터(이 재현에서는 데이터베이스 서버)의 **프로세스 생성 기록**(보안 로그 4688이나 Sysmon 이벤트 1)에 `7z.exe`의 명령줄이 남았다면, 거기에 비밀번호(`-p…`)와 압축한 원본 경로가 그대로 있을 수 있어요. 데이터베이스 서버에 남은 원본이나 임시 파일, 그 시각의 데이터베이스 조회 기록도 후보입니다. **비밀번호를 추측해 여는 일**은 조사 범위와 권한을 확인한 뒤에 해요.

**압축이 아닌 파일이었다면.** 꺼낸 파일이 문서나 그림, 실행 파일이라면 몇 가지를 더 봐요.

- **메타데이터.** `exiftool 파일`은 문서의 작성자, 회사 이름, 만든 프로그램, 만든 시각과 수정 시각, 그림의 촬영 기기와 위치 같은 칸을 보여 줘요. "이 문서가 어느 부서에서 나온 것인가"를 판단하거나, 공격자가 가져온 도구의 컴파일 시각을 볼 때 쓸모가 있습니다. 다만 이 칸들은 쉽게 바꿀 수 있으니 단서로만 써요.
- **해시 평판.** 9절에서 구한 SHA-256을 위협 정보 서비스나 회사의 악성 코드 목록에서 **검색**합니다. 알려진 공격 도구라면 이름과 동작이 바로 나와요. 이때 **파일 자체를 올리지는 마세요.** 공개 서비스에 올린 파일은 다른 사람도 내려받을 수 있어서, 회사 자료가 든 파일이라면 그것이 또 하나의 유출이 됩니다. 결과가 없다는 것도 "안전하다"가 아니라 "알려지지 않았다"는 뜻이에요.
- **대체 데이터 스트림(ADS).** NTFS의 파일에는 이름 뒤에 `:스트림이름`을 붙인 숨은 데이터가 딸려 있을 수 있어요. 인터넷에서 내려받은 파일에 Windows가 붙이는 `Zone.Identifier`(어느 영역, 때로는 어느 주소에서 왔는지를 적은 작은 글)가 대표적이에요. SMB는 이 스트림도 그대로 다루기 때문에, CREATE의 파일 이름에 `보고서.docx:Zone.Identifier`처럼 **콜론이 붙은 이름**이 보이면 그 스트림을 읽거나 쓴 거예요(3.9강 4.2절). 내용이 실린 READ나 WRITE가 있으면 원래 내려받은 주소를 알 수도 있어요. 반대로 평범한 파일에 낯선 이름의 스트림을 쓰는 것은 데이터를 숨기는 수법일 수 있습니다.

**작은 파일은 패킷 하나에서도 꺼낼 수 있어요.** 협상 응답의 최대 읽기 크기(`smb2.max_read_size`)보다 작은 파일은 보통 **READ 응답 하나**에 통째로 실려 와요. 그럴 때는 도구가 객체로 알아보지 못해도, 그 응답의 데이터 칸만 꺼내면 됩니다. 예를 들어 `tshark -r 캡처.pcap -Y 'smb2.cmd == 8 && smb2.flags.response == 1 && frame.number == 번호' -T fields -e smb2.read_data`로 16진수를 얻어 [3.7강 5절](ftp.md#active-mode-trap)처럼 파이썬의 `binascii.unhexlify`로 바이트로 바꾸고, CREATE 응답의 End Of File 크기와 맞는지 확인해요. 같은 FileId에 READ가 여러 개라면 offset 순서대로 이어 붙여야 하니 7절과 8절의 도구를 쓰는 편이 안전합니다.

## 11. 조건을 붙인 예: 캡처에 빈틈이 있으면 { #gap }

**조건.** 실제 캡처 장비는 바쁠 때 패킷을 놓쳐요. 이를 흉내 내려고 사용자 PC가 `stage.7z.002`를 받는 도중의 서버 → 사용자 PC 데이터 패킷 다섯 개를 지운 사본을 만들었습니다.

```bash
editcap stage.pcap lossy.pcap 870 872 874 876 878
```

- `editcap 입력 출력 프레임번호…`: 적은 번호의 프레임을 **뺀** 새 파일을 만들어요. 원본 `stage.pcap`은 그대로 둡니다. 지운 다섯 개는 모두 관리자 PC가 보낸 65,160바이트짜리 데이터 패킷이에요.

이 사본으로 4단계(Zeek)와 3단계(tshark)를 다시 했어요.

**(직접 실행 결과)** (Zeek `conn.log`의 사용자 PC 연결: `ts id.orig_h service resp_bytes missed_bytes history`)

```text
20:11:04	10.10.6.23	gssapi,ntlm,smb	13557647	325800	ShADadgFf
```

**(직접 실행 결과)** (Zeek `smb_files.log`에서 사용자 PC의 파일 동작)

```text
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.004	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.001	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.002	3145728
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.005	964499
20:11:04	10.10.6.23	SMB::FILE_OPEN	stage.7z.003	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.004	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.001	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.002	3145728
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.005	964499
20:11:04	10.10.6.23	SMB::FILE_DELETE	stage.7z.003	3145728
```

**(직접 실행 결과)** (Zeek `files.log`에서 사용자 PC가 받은 파일: `ts id.orig_h is_orig filename seen_bytes total_bytes missing_bytes`)

```text
20:11:04	10.10.6.23	F	stage.7z.004	3145728	3145728	0
20:11:04	10.10.6.23	F	stage.7z.001	3145728	3145728	0
20:11:04	10.10.6.23	F	stage.7z.005	964499	964499	0
20:11:04	10.10.6.23	F	stage.7z.003	3145728	3145728	0
```

**(직접 실행 결과)** (tshark `--export-objects smb`, 옵션 켬)

```text
%5cstage.7z(1).001
%5cstage.7z(1).004
%5cstage.7z.001
%5cstage.7z.002
%5cstage.7z.003
%5cstage.7z.004
%5cstage.7z.005
```

**해석.** 같은 빈틈을 두 도구가 다르게 다뤘어요.

- **Zeek.** `conn.log`가 빈틈을 정직하게 알려 줘요. `missed_bytes`가 325,800(65,160 × 5)이고, `history`에 빈틈을 뜻하는 `g`가 생겼습니다. `smb_files.log`에는 다섯 파일을 열고 지운 기록이 그대로 있지만, `files.log`에는 **`stage.7z.002` 줄이 아예 없어요**. 빈틈이 생긴 파일만 빠지고, 그 뒤의 `.005`와 `.003`은 온전히 남았습니다.
- **tshark.** 내려받기 파일이 `.004`와 `.001` **두 개만** 나왔어요. `.002`뿐 아니라 빈틈 **뒤의** `.005`와 `.003`도 사라졌습니다. 빈틈 이후 서버 → 사용자 PC 방향의 재조립이 멈춰서, 그 뒤의 READ 응답을 하나도 해석하지 못했기 때문이에요. 같은 사본에서 READ 요청을 보면, 빈틈 이후의 요청에는 파일 이름(`File: …`)조차 붙지 않았습니다.

여기서 얻는 교훈은 **세 목록을 맞대는 습관**이에요. `smb_files.log`의 "연 파일"(5개)과 `files.log`의 "데이터가 지나간 파일"(4개), 도구가 "꺼낸 파일"(Zeek 4개, tshark 2개)이 다르면, 빠진 것이 무엇이고 왜 빠졌는지 보고서에 적어요. 이 경우 보고서에는 "사용자 PC는 `stage.7z.002`(3,145,728바이트)를 열어 읽고 지웠다. 캡처에 325,800바이트의 빈틈이 있어 이 파일의 내용은 복원하지 못했다. 같은 이름과 크기의 파일이 7초 전 데이터베이스 서버에서 올라왔다(해시 `52d3eb3b…`)"처럼, **확인한 것과 추정한 것을 나눠** 씁니다. 빈틈이 있는 파일을 0으로 채워 꺼낸 뒤 해시를 비교하면 당연히 다르게 나오니, 그것을 "다른 파일"의 증거로 쓰면 안 돼요.

## 12. 실제 조사에서의 해석 { #in-practice }

재현 결과를 사건 보고의 형태로 정리하면 이렇습니다.

**① 관찰한 사실.** 데이터베이스 서버 `10.10.1.50`(NTLM 컴퓨터 이름 `DB01`)이 관리자 PC `10.10.5.12`의 로컬 계정 `ADM02\opsadmin`으로 숨은 공유 `\\10.10.5.12\stage$`에 접속해, 연결 다섯 개로 `stage.7z.001`~`.005`(합계 13,547,411바이트)를 새로 만들어 썼어요. 약 7초 뒤 사용자 PC `10.10.6.23`(`PC23`)이 같은 계정으로 같은 공유에 접속해 다섯 파일을 모두 읽고 곧바로 지웠습니다. 두 구간에서 꺼낸 파일의 SHA-256이 다섯 쌍 모두 같았고, tshark와 Zeek의 추출 결과도 바이트 단위로 같았어요. 첫 조각은 7-Zip 형식이며 헤더가 암호화돼 있어 내용과 안의 파일 이름은 확인하지 못했습니다.

**② 가설.** 데이터베이스 서버에서 자료를 묶어 암호화한 뒤, 관리자 PC의 임시 공유를 **중간 집결지(staging)**&#8203;로 써서 사용자 PC로 옮기고, 흔적을 줄이려 공유의 파일을 지웠을 가능성이 커요. 서버와 사용자 PC가 관리자 PC의 같은 로컬 계정을 쓴 것은 그 계정의 비밀번호가 공격자에게 있다는 뜻일 수 있습니다. 3.5강의 토요일 03:02, 사용자 PC에서 바깥으로 나간 약 530MB의 SSH 전송이 이 파일들의 반출일 수 있어요.

**③ 추가 증거가 필요한 결론.** "고객 정보가 유출됐다"고 쓰려면 압축 안의 내용을 알아야 해요. 데이터베이스 서버의 프로세스 생성 기록(4688, Sysmon 1)에서 압축 명령과 원본 경로를, 데이터베이스의 조회 기록에서 그 시각의 대량 조회를 찾습니다. "토요일의 반출이 이 파일들"이라고 쓰려면 SSH는 암호화돼 있으니 크기와 시각으로만 추론할 수 있고, 사용자 PC의 디스크에서 같은 해시의 파일이나 그 흔적을 찾아 보강해요. 관리자 PC에서는 `stage$` 공유를 만든 기록(5142), 로컬 계정 `opsadmin`의 로그온(4624 유형 3, 출발지 두 곳), 계정이 언제 만들어졌는지(4720)를 확인합니다.

파일 복원을 할 때의 확인 순서를 정리하면 이래요.

1. `conn.log`로 연결의 방향과 양, `missed_bytes`(빈틈)를 먼저 봅니다.
2. `smb_mapping.log`, `smb_files.log`, `files.log`로 "연 파일"과 "데이터가 지나간 파일"의 **기준표**를 만들어요.
3. tshark는 `tcp.reassemble_out_of_order`를 켜고 **연결마다** 꺼내서 출처를 폴더 이름으로 남깁니다.
4. Zeek는 `extract-all-files`와 `hash-all-files`로 꺼내고 해시를 남겨요. 큰 파일은 추출 한도를 확인합니다(13절).
5. 두 도구의 결과를 해시나 `cmp`로 맞대고, 개수를 기준표와 맞춰요.
6. 꺼낸 파일은 원본을 보존한 채 사본으로만 다루고, 실행하지 않고 형식부터 봅니다.
7. 빠진 것, 잘린 것, 열 수 없는 것을 그 이유와 함께 보고서에 적어요.

## 13. 2026년 기준 보충 { #updates-2026 }

- **[주의] Zeek의 추출 크기 한도** (확인: 2026-12-10, 직접 확인). Zeek 9.0.1의 `base/files/extract/main.zeek`에서 `FileExtract::default_limit`의 기본값은 104,857,600바이트(100MB)예요. 이보다 큰 파일은 거기까지만 꺼내지고 `files.log`의 `extracted_cutoff`가 `T`가 됩니다. 3.5강의 사건처럼 연결 하나에 약 100MB씩 옮긴 경우라면 한도에 걸릴 수 있어요. 큰 파일을 다룰 때는 명령줄에 `FileExtract::default_limit=0`(0은 무제한)을 더하고, 디스크 여유를 먼저 확인하세요. 모든 파일을 꺼내는 설정은 디스크를 빨리 채우니 짧게 자른 pcap에만 씁니다.
- **[보충] tshark의 순서 뒤바뀜 재조립** (확인: 2026-12-10, 직접 실행). tshark 4.2.2에서 `tcp.reassemble_out_of_order`의 기본값은 `FALSE`였고, 이 상태에서 순서가 뒤바뀐 세그먼트가 있는 연결의 파일 하나를 경고 없이 빠뜨린 일을 7절에 적었어요. 다른 버전을 쓴다면 `tshark -G defaultprefs | grep reassemble_out_of_order`로 기본값을 확인하세요.
- **[주의] 암호화된 SMB와 SMB over QUIC에서는 꺼낼 수 없다** (확인: 2026-12-09). 3.9강 6.1절처럼 공유나 서버에 SMB 암호화가 걸려 있으면, 패킷에서 파일을 복원할 수 없어요. SMB over QUIC(Windows Server 2025의 모든 에디션)도 마찬가지입니다. 이런 환경에서는 파일 서버의 감사 기록(5145)과 단말의 기록, 디스크가 복원의 주된 원천이 되고, 네트워크에서는 크기와 시각만 남아요. [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic).
- **[보충] Wireshark 화면의 Export Objects** (확인: 2026-12-09). Wireshark의 File → Export Objects 창은 객체마다 Packet(객체가 발견된 패킷 번호), Hostname, Content Type, Size, Filename 칸을 보여 줘요. 몇 개만 꺼낼 때는 이 창의 패킷 번호로 출처를 확인할 수 있지만, 많은 파일을 기록과 함께 꺼낼 때는 7절의 연결별 스크립트가 낫습니다. [Wireshark User's Guide: Export Objects](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html).

## 14. 정리 { #summary }

- SMB에서 올린 파일의 내용은 WRITE 요청에, 내려받은 파일의 내용은 READ 응답에 있어요. 도구는 TCP를 재조립한 뒤 FileId별로 조각을 위치 순서대로 이어 파일을 만듭니다.
- 꺼내기 전에 `conn.log`, `smb_files.log`, `files.log`로 "몇 개가 나와야 하는지" 기준표를 만들어요.
- tshark는 `tcp.reassemble_out_of_order`를 켜고, 연결마다 따로 꺼내 출처를 남깁니다. 같은 이름이 여러 번 나오면 `(1)`이 붙어 방향을 잃기 쉬워요.
- Zeek는 `extract-all-files`와 `hash-all-files`로 파일과 해시를 남기고, `files.log`의 `extracted` 칸으로 이름을 다시 붙여요. 기본 추출 한도는 100MB입니다.
- 해시가 같으면 구간과 구간을 내용으로 이을 수 있어요. 서로 다른 도구의 결과가 같으면 추출 오류의 가능성도 줄어듭니다.
- 캡처의 빈틈은 도구마다 다르게 영향을 줘요. 빠진 것을 찾고, 확인한 것과 추정한 것을 나눠 보고서에 씁니다.

## 복습 문제 { #review }

**문제 1. (기준표)** `smb_files.log`에는 한 사용자 PC가 파일 30개를 연 기록이 있는데, `files.log`에는 그 연결의 줄이 18개뿐이에요. 무엇을 생각해 볼 수 있나요?

??? success "정답과 해설"
    `smb_files.log`는 **연 것**을, `files.log`는 **데이터가 지나간 것**을 남겨요. 그래서 차이는 여러 이유로 생길 수 있습니다. ① 열기만 하고 읽거나 쓰지 않은 파일(폴더, 정보 조회, 지우기용 열기). ② 캡처의 빈틈으로 Zeek가 버린 파일. 그 연결의 `conn.log`에서 `missed_bytes`와 `history`의 `g`를 확인해요. ③ 데이터가 IOCTL의 서버 쪽 복사처럼 네트워크를 지나지 않은 경우. ④ 암호화된 부분. 12개가 각각 어디에 해당하는지 확인해서 보고서에 적어야 "18개만 옮겨졌다"는 잘못된 결론을 피할 수 있어요.

**문제 2. (이름 충돌)** 동료가 `tshark --export-objects smb`로 꺼낸 폴더를 넘겨주며 "`report.docx`와 `report(1).docx`가 있는데, `(1)`이 나중에 받은 거예요"라고 해요. 그대로 믿어도 될까요? 어떻게 확인할까요?

??? success "정답과 해설"
    믿으면 안 돼요. `(1)`은 **같은 이름이 두 번째로 쓰였다**는 뜻일 뿐, 시간 순서나 방향(올리기/내려받기), 연결을 알려 주지 않습니다. 7절처럼 연결마다 pcap을 나눠 따로 꺼내거나, Wireshark 화면의 Export Objects에서 패킷 번호를 확인하거나, Zeek의 `files.log`(시각, 출발지, `is_orig`, 해시)와 두 파일의 해시를 맞대어 출처를 정해요. 두 파일의 해시가 같다면 같은 내용이 두 번 오간 것이고, 다르다면 이름만 같은 다른 파일입니다.

**문제 3. (해시가 다를 때)** 서버로 올라간 `data.bin`과, 한 시간 뒤 다른 PC가 받은 `data.bin`의 크기는 같은데 해시가 달라요. 동료는 "중간에 누가 파일을 바꿨다"고 해요. 그 전에 무엇을 확인해야 할까요?

??? success "정답과 해설"
    먼저 **추출이 온전했는지**를 봐요. 두 연결의 `conn.log`에서 `missed_bytes`가 0인지, `files.log`의 `missing_bytes`와 `extracted_cutoff`가 문제없는지, 다른 도구로 꺼낸 결과와 바이트 단위로 같은지 확인합니다. 빈틈이 있는 추출은 빈 곳이 0으로 채워지거나 잘려서 해시가 다를 수밖에 없어요. 추출이 온전한데도 다르다면 그 사이 공유의 파일을 고친 기록(그 사이의 다른 세션의 WRITE, 서버의 5145)을 찾고, 두 파일을 비교해 어디가 다른지 봐요. 그때 비로소 "바뀌었다"고 말할 수 있습니다.

**문제 4. (형식으로 거르기)** 탐지 규칙이 `files.log`의 `mime_type`이 압축 형식인 파일만 경보를 내도록 돼 있어요. 이번 재현에서 이 규칙은 무엇을 놓쳤을까요?

??? success "정답과 해설"
    다섯 조각 중 **첫 조각(`.001`)만** `application/x-7z-compressed`로 알아봤고 나머지 네 조각은 `mime_type`이 비어 있었어요. 규칙은 조각 하나만 경보하고, 옮겨진 양의 약 77%(나머지 네 조각, 10,401,683바이트)를 놓칩니다. 분할 압축, 암호화된 파일, 앞부분을 바꾼 파일은 형식 판단을 쉽게 피해요. 형식과 함께 **같은 연결이나 같은 계정의 파일들을 묶어** 양과 이름 패턴(`.001`, `.002` …)을 보는 규칙이 필요합니다.

**문제 5. (빈틈 보고)** 11절의 상황에서 보고서에 "사용자 PC는 파일 4개를 받았다"고 쓰면 무엇이 잘못일까요? 올바르게 쓰면 어떻게 될까요?

??? success "정답과 해설"
    `files.log`와 꺼낸 파일이 4개인 것은 **캡처의 빈틈 때문**이지 사용자 PC가 4개만 받았기 때문이 아니에요. `smb_files.log`에는 다섯 파일을 열고 지운 기록이 있고, `conn.log`에는 325,800바이트의 빈틈이 있습니다. 올바르게 쓰면 "사용자 PC는 다섯 파일을 열어 읽고 지웠다. 그중 네 개는 내용을 복원해 해시로 확인했다. `stage.7z.002`는 캡처의 빈틈으로 내용을 복원하지 못했으며, 같은 이름과 크기의 파일이 직전에 데이터베이스 서버에서 올라왔다"처럼 확인한 것과 추정한 것을 나눠요. 또 tshark만 썼다면 2개만 나와서 더 큰 오판을 했을 거라는 점도 기억해 두세요.

**문제 6. (암호화된 압축)** 꺼낸 파일이 헤더까지 암호화된 7-Zip이에요. 상사는 "내용을 모르면 유출 보고를 할 수 없다"고 해요. 네트워크 증거로 말할 수 있는 것과, 내용을 알기 위해 찾아볼 곳을 정리해 보세요.

??? success "정답과 해설"
    네트워크로 말할 수 있는 것: 어느 컴퓨터에서 어느 계정으로, 어느 공유를 거쳐, 어느 컴퓨터로, 언제, 얼마나(13,547,411바이트) 옮겼는지, 파일 형식(비밀번호가 걸린 7-Zip 분할 압축), 두 구간의 파일이 같다는 것(해시). 자료를 압축해 암호화하고 임시 공유를 거쳐 옮긴 뒤 지운 행동 자체가 정상 업무로 보기 어렵다는 판단도 근거와 함께 쓸 수 있어요. 내용을 알기 위해서는 압축을 만든 컴퓨터의 프로세스 생성 기록(4688, Sysmon 1)에서 `7z` 명령줄(비밀번호와 원본 경로가 남을 수 있음), 그 컴퓨터에 남은 원본이나 임시 파일, 데이터베이스의 조회 기록, 압축 직전에 만들어진 파일의 디스크 흔적을 찾습니다. 비밀번호를 찾으면 꺼낸 파일을 열어 내용을 확인할 수 있어요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: Samba 4.19.5(Ubuntu 24.04 패키지, 단독 서버 `smbd`와 `smbclient`), dumpcap·tshark·editcap 4.2.2, Zeek 9.0.1(공식 Docker 이미지), 7-Zip 23.01. 실행 결과는 2026-12-10 새벽(KST)에 얻었습니다.
- Zeek, [File Analysis Framework](https://docs.zeek.org/en/master/frameworks/file-analysis.html), [SMB Logs (plus DCE-RPC, Kerberos, NTLM)](https://docs.zeek.org/en/master/reference/logs/smb.html). 추출 한도 기본값은 Zeek 9.0.1 이미지의 `base/files/extract/main.zeek`에서 직접 확인했습니다. 확인: 2026-12-10.
- Wireshark, [User's Guide: Export Objects](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html), [SMB2 (Wiki)](https://wiki.wireshark.org/SMB2). 확인: 2026-12-09.
- Microsoft, [\[MS-SMB2\]: Server Message Block (SMB) Protocol Versions 2 and 3](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2), [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic). 확인: 2026-12-09.
- 이 사이트의 [Zeek](../../../network/zeek/index.md), [Wireshark와 tshark](../../../network/wireshark-tshark.md). 이 시리즈의 [2.8강 Zeek](../part-2/zeek.md), [3.5강](lab-lateral-movement.md), [3.7강](ftp.md)(도구가 내보낸 파일 수를 기록과 맞대기), [3.9강](smb.md).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 연습 네트워크, 스크립트, 캡처, 자료는 직접 만들고 실행했으며, 사례와 주소, 계정은 가상입니다.
