---
title: "5.1강 — 인코딩과 암호화: Base64, XOR, 대칭·비대칭 암호, Diffie-Hellman과 전방 비밀성"
tags:
  - training
  - network-forensics
  - encryption
  - encoding
---

# 5.1강 — 인코딩과 암호화: Base64, XOR, 대칭·비대칭 암호, Diffie-Hellman과 전방 비밀성 { #encoding-and-encryption }

!!! abstract "이번 회차의 범위"
    - **인코딩**과 **암호화**의 차이: 둘 다 데이터를 바꾸지만, 암호화만 **키**가 있어야 되돌릴 수 있어요
    - Base64 원리(3바이트 → 4글자), 패딩, **URL용 변형(base64url)**, **알파벳을 바꾼 Base64**
    - 강한 암호의 두 조건(알고리즘과 키), 엔트로피
    - 대칭 암호: **스트림 암호**(키스트림과 XOR)와 **블록 암호**(AES, 운용 모드, IV), ECB의 함정
    - 비대칭 암호: 공개키와 개인키, 서명, 대칭 암호와 함께 쓰는 이유
    - **Diffie-Hellman**과 **전방 비밀성(Forward Secrecy)**: 왜 서버 개인키를 손에 넣어도 녹화한 트래픽을 못 푸는지
    - **[정정]** base64url은 `+`·`/` 대신 `-`·`_`를 써요 / **[변경됨]** TLS 1.3과 양자 내성 하이브리드 키 교환
    - 실습: 프록시 로그에 남은 이상한 값 네 종류를 차례로 풀어 보기(Base64 → 바꾼 알파벳 → XOR → 진짜 암호), 엔트로피 비교, ECB와 CBC, DH와 전방 비밀성 실험(직접 실행)

!!! note "실습 환경과 표기"
    이 작업 환경(Ubuntu 24.04)에서 파이썬 3.13, cryptography 50.0.1, OpenSSL 3.0.13, GNU coreutils 9.4(`base64`, `od`, `tr`)로 실행했습니다. **(직접 실행 결과)**&#8203;는 2026-12-14 오전(KST)에 얻었어요. 사례는 **(가상 사례)**&#8203;이고, 호스트 이름·계정·도메인은 모두 지어낸 것이에요. 실습 데이터는 이 페이지의 스크립트로 누구나 똑같이 다시 만들 수 있어요. 5부에서는 이번 회차의 개념을 바탕으로 TLS(5.2~5.5강), 문서화되지 않은 프로토콜(5.8~5.9강)을 다룹니다.

## 1. 상황: 5분마다 찍히는 이상한 값 { #situation }

**(가상 사례)** 12월 8일 오전, 재무팀 PC `10.10.6.41`이 처음 보는 도메인 `cdn-sync.example`에 **5분마다** 요청을 보낸 기록이 프록시 로그에 남았어요. 요청 주소는 `/api/v1/ping?d=...`처럼 생겼고, `d=` 뒤에 의미를 알 수 없는 문자열이 붙어 있어요. 이상한 점은 **버전 번호가 v1 → v2 → v3 → v4로 바뀌면서 문자열 모양도 조금씩 달라진다**는 거예요.

엔드포인트 팀은 그 PC에서 의심 파일을 하나 찾았고, 파일을 분석할 시간은 아직 없어서 `strings` 출력만 먼저 넘겨 주었어요. 우리는 **프록시 로그와 strings 출력만으로** 이 값들이 무엇인지, 어디까지 풀 수 있는지 확인할 거예요.

이걸 풀려면 먼저 "이 문자열이 **인코딩**된 것인지, **암호화**된 것인지"를 구분할 줄 알아야 해요. 그래서 이번 회차는 개념부터 차근차근 짚고, 8절 실습에서 네 종류의 값을 하나씩 풀어 봅니다.

## 2. 인코딩과 암호화는 다르다 { #encoding-vs-encryption }

두 말이 자주 섞여 쓰이지만, 결과는 아주 달라요.

- **인코딩(encoding)**&#8203;은 데이터를 **전송이나 저장에 알맞은 모양으로 바꾸는 것**이에요. 방법이 공개돼 있고 **비밀이 없어요.** 방법만 알면 누구나 되돌릴(디코딩) 수 있어요. 예: 문자 인코딩(ASCII, UTF-8, UTF-16), 바이너리를 글자로 바꾸는 Base64, 압축(gzip, MP3, H.264).
- **암호화(encryption)**&#8203;는 **허락받지 않은 사람이 내용을 못 보게 숨기는 것**이에요. 방법(알고리즘)이 공개돼 있어도 **키**가 없으면 되돌릴 수 없어요.

**비유: 번역과 자물쇠.** 인코딩은 한국어 편지를 영어로 **번역**하는 것과 같아요. 영어를 아는 사람이면 누구나 읽어요. 암호화는 편지를 **자물쇠 달린 상자**에 넣는 거예요. 상자가 어떻게 생겼는지(알고리즘) 다 알아도 열쇠(키)가 없으면 못 열어요.

**비유가 안 맞는 곳.** 실제로는 암호화도 "데이터를 다른 모양으로 바꾼다"는 점에서 넓은 의미의 인코딩에 들어가요. 그래서 "모든 암호화는 인코딩이지만, 모든 인코딩이 암호화는 아니다"라고 정리할 수 있어요. 차이를 만드는 건 **키가 필요한가**예요.

암호화의 구성 요소를 기호로 쓰면 이래요.

| 기호 | 뜻 |
| --- | --- |
| M | 숨기려는 원래 메시지(평문, plaintext) |
| K | 키. 같은 알고리즘이라도 키가 다르면 결과가 달라요 |
| E | 암호화 알고리즘. 평문 → 암호문(ciphertext) |
| D | 복호화 알고리즘. 암호문 → 평문 |

그리고 **D(E(M)) = M**, 즉 "암호화한 것을 복호화하면 원래 메시지가 나온다"가 성립해야 해요. 인코딩도 같은 식이 성립하지만, 거기엔 K가 없어요.

**왜 포렌식에서 중요할까요?** 공격자가 보낸 값이 인코딩이면 우리는 **혼자서** 풀 수 있어요. 암호화면 키를 찾거나(악성코드 분석, 메모리, 설정 파일), 아니면 내용 대신 **크기·시간·빈도** 같은 메타데이터로 판단해야 해요. 어느 쪽인지 빨리 판단하는 게 분석 시간을 크게 줄여요.

## 3. Base64 { #base64 }

### 3.1 원리: 3바이트를 4글자로 { #base64-how }

Base64는 인터넷에서 가장 흔한 인코딩이에요. 메일 첨부(MIME, 4.2강), XML·JSON 안의 바이너리, HTTP 기본 인증 머리글, 웹 요청의 매개변수 등 **글자만 다닐 수 있는 곳에 바이너리를 실을 때** 써요.

방법은 단순해요. 입력을 **3바이트(24비트)**&#8203;씩 끊고, 그걸 **6비트 네 조각**&#8203;으로 나눠, 조각마다 64글자 알파벳에서 한 글자를 골라요. 6비트로 나타낼 수 있는 값이 0~63, 딱 64개이기 때문이에요.

| 번호 | 글자 |
| --- | --- |
| 0~25 | `A`~`Z` |
| 26~51 | `a`~`z` |
| 52~61 | `0`~`9` |
| 62, 63 | `+`, `/` |

예로 4바이트 `1e 08 b6 84`를 손으로 바꿔 볼게요.

| 단계 | 값 |
| --- | --- |
| 바이트 | `1e` `08` `b6` `84` |
| 비트 | `00011110` `00001000` `10110110` `10000100` |
| 6비트씩 | `000111` `100000` `100010` `110110` `100001` `00`+`0000` |
| 번호 | 7, 32, 34, 54, 33, 0 |
| 글자 | `H` `g` `i` `2` `h` `A` |
| 패딩 | 마지막 묶음에 1바이트만 있었으니 `==` 두 개 |
| 결과 | `Hgi2hA==` |

마지막 바이트 `84`는 비트가 2개 남아서, 뒤에 0을 4개 채워 6비트를 만들었어요(`00`+`0000` → 0 → `A`). 그리고 **3바이트 묶음이 몇 바이트 모자랐는지**를 `=`로 표시해요. 1바이트 모자라면 `=` 하나, 2바이트 모자라면 `==` 둘이에요.

결과적으로 Base64 출력은 입력보다 **약 4/3배(133%)** 길어요. 메일 첨부가 원본보다 3분의 1쯤 커지는 이유예요.

**(직접 실행 결과)**

```text
$ printf 'network evidence!' | base64
bmV0d29yayBldmlkZW5jZSE=
$ printf 'network evidence' | base64
bmV0d29yayBldmlkZW5jZQ==
$ printf 'network evidenc' | base64
bmV0d29yayBldmlkZW5j
$ echo 'bmV0d29yayBldmlkZW5j' | base64 -d; echo
network evidenc
$ printf '\x1e\x08\xb6\x84' | base64
Hgi2hA==
```

글자 하나씩 줄이면 패딩이 `=` → `==` → 없음으로 바뀌는 게 보여요. 그리고 패딩이 없어도 `base64 -d`는 문제없이 풀었어요. 글자 수만 알면 몇 바이트가 모자랐는지 계산할 수 있어서, **패딩은 꼭 필요한 게 아니에요.** 그래서 패딩을 아예 빼는 구현도 많아요.

### 3.2 Base64를 알아보는 법 { #base64-spotting }

로그에서 Base64를 의심할 만한 특징은 이래요.

- 글자가 `A-Z a-z 0-9 + /`(또는 `- _`)로만 이뤄져 있어요.
- 길이가 4의 배수이고, 끝에 `=`가 0~2개 붙어요(패딩을 뺀 경우는 예외).
- 자주 보는 시작 모양이 있어요. 평문 `{"`는 `eyJ`로, Windows 실행 파일 첫머리 `MZ`는 `TVq`로, gzip 첫머리 `1f 8b`는 `H4sI`로 시작해요. 이런 모양은 외워 두면 좋아요.

### 3.3 [정정] URL에 쓰는 변형: base64url { #base64url }

표준 Base64의 `+`와 `/`는 URL과 파일 이름에서 특별한 뜻이 있어요(`/`는 경로 구분, `+`는 쿼리 문자열에서 공백으로 바뀌기도 해요). 그래서 RFC 4648 5절은 **`+` 대신 `-`, `/` 대신 `_`**&#8203;를 쓰는 **base64url**&#8203;을 정의해요. 흔히 "`-`가 `/` 대신 쓰인다"고만 설명하기도 하는데, 정확히는 **두 글자가 모두 바뀌고**, 대개 패딩 `=`도 빼요(JWT 토큰이 대표적).

포렌식에서 실제로 걸리는 점은 두 가지예요.

- **`base64 -d`는 base64url을 못 풀어요.** `-`·`_`를 만나면 "invalid input"으로 멈춰요. `tr '_-' '/+'`로 바꾸고 패딩을 채운 뒤 풀어야 해요(8.4절). CyberChef의 **From Base64**&#8203;는 알파벳을 고를 수 있어서 편해요(1.14강).
- **프록시가 `+`를 공백으로 바꿔 기록**&#8203;하거나, 반대로 `%2B`처럼 퍼센트 인코딩으로 남기기도 해요. 디코딩이 이상하면 먼저 URL 디코딩부터 확인하세요.

### 3.4 알파벳을 바꾼 Base64 { #custom-alphabet }

Base64의 알고리즘은 그대로 두고 **64글자 알파벳의 순서만 섞어** 쓰는 공격자도 있어요. 결과물은 여전히 Base64처럼 생겼지만, 표준 알파벳으로 풀면 의미 없는 바이트가 나와요. 알파벳(대응표)을 모르면 풀기 어려우니, 이 대응표가 일종의 "키" 역할을 해요.

하지만 이건 진짜 암호가 아니에요. 대응표는 대개 **악성코드 안에 그대로 들어 있고**(64글자짜리 문자열), 찾기만 하면 `tr` 한 줄로 풀려요. 또 같은 글자는 늘 같은 글자로 바뀌니, 평문 일부를 알면 대응표를 거꾸로 맞춰 갈 수도 있어요. 8.3절에서 직접 해 봐요.

## 4. 강한 암호의 두 조건 { #strength }

암호의 강도는 크게 두 가지에 달려 있어요. **알고리즘의 강도**와 **키의 강도**예요. 둘 중 하나라도 약하면 전체가 약해요.

**알고리즘.** 보내는 사람과 받는 사람만 아는 비공개 알고리즘을 **제한 알고리즘(restricted algorithm)**&#8203;이라고 해요. 이 방식의 안전은 "알고리즘을 아는 사람이 몇 명인가"에 달려 있어서, 한 명이라도 떠나거나 프로그램이 리버싱되면 모두가 알고리즘을 바꿔야 해요. 악성코드의 자체 제작 인코딩이 대부분 이 부류이고, 그래서 **리버싱으로 쉽게 깨져요**(5.8강).

반대로 좋은 암호는 **알고리즘이 공개돼도 안전**해야 해요. 이걸 19세기 말 오귀스트 케르크호프스(Auguste Kerckhoffs)가 정리했다고 해서 **케르크호프스의 원리**라고 불러요. AES, ChaCha20, RSA처럼 널리 쓰는 알고리즘은 전부 공개돼 있고, 수많은 사람이 약점을 찾으려 애써 왔기 때문에 오히려 믿을 수 있어요. 비밀은 **키 하나**&#8203;에만 있어요.

**키.** 키의 강도는 **길이와 무작위성**&#8203;으로 정해져요. 128비트 키는 가능한 값이 2^128개라 다 해 보는 건 현실적으로 불가능해요. 하지만 사람이 정한 비밀번호에서 키를 뽑으면 실제 무작위성은 훨씬 작아져요(4.7강에서 본 WPA2 PSK 사전 공격처럼. 4.6강 8.7절에서는 후보 하나로 그 확인 과정을 직접 해 봤어요). 서로 다른 키가 같은 결과를 내는 경우는 **충돌(collision)**&#8203;이라고 해요.

**엔트로피.** 잘 암호화된 결과는 **무작위 데이터와 구별할 수 없어야** 해요. 결과에 반복이나 치우침이 보이면 그게 곧 약점이에요. 그래서 바이트 분포의 **엔트로피**(바이트당 비트 수, 최대 8.0)를 재 보면 "제대로 된 암호인지, 허술한 인코딩인지"를 가늠할 수 있어요. 다만 **압축된 데이터도 엔트로피가 높다**는 점은 꼭 기억하세요(8.6절).

## 5. 대칭 암호 { #symmetric }

**대칭 암호**&#8203;는 암호화와 복호화에 **같은 키**&#8203;를 써요. 계산이 가벼워서 대량의 데이터를 암호화하는 데 알맞아요. 대신 약점도 분명해요.

- 양쪽이 미리 **같은 키를 안전하게 나눠 가져야** 해요. 키를 어떻게 전달할지가 늘 문제예요.
- 키가 한 번 새면, 그 키로 암호화한 **과거와 미래의 모든 메시지**가 열려요.
- 구성원 한 명이 떠나면 모두가 키를 바꿔야 하고, 바꿔도 예전 키로 암호화된 기록은 여전히 그 사람이 풀 수 있어요.

대칭 암호는 다시 **스트림 암호**&#8203;와 **블록 암호**&#8203;로 나뉘어요.

### 5.1 스트림 암호와 XOR { #stream }

스트림 암호는 **한 바이트(또는 한 비트)씩** 암호화해요. 키(시드)로 **키스트림**이라는 긴 바이트열을 만들고, 평문과 키스트림을 한 바이트씩 **XOR**&#8203;해요.

**XOR**&#8203;은 "두 비트가 다르면 1, 같으면 0"인 연산이에요. 같은 값으로 두 번 XOR하면 원래 값으로 돌아오는 성질이 있어서(`P ⊕ K ⊕ K = P`), 암호화와 복호화가 같은 연산이에요. 이 성질 때문에 **평문 일부를 알면 키스트림이 바로 나와요.** `C ⊕ P = K`이기 때문이에요. 8.4절에서 이걸로 키를 되찾아요.

키스트림을 만드는 방식은 두 가지예요.

- **동기식(synchronous)**: 키스트림이 메시지와 상관없이 키에서만 만들어져요. 제2차 세계대전의 에니그마가 예예요. 양쪽 기계의 회전자·배선 설정(키)이 같아야 했고, 글자를 칠 때마다 회전자가 돌며 키스트림이 바뀌었어요.
- **자기 동기식(self-synchronizing)**: 키스트림이 **앞서 처리한 바이트**&#8203;에서 만들어져요. 예를 들어 첫 바이트를 초기 키와 XOR하고, 그 결과를 다음 바이트의 키로 쓰는 식이에요. 중간 한 바이트가 바뀌면 그 뒤가 줄줄이 망가지니 변조가 티가 나요.

장점은 길이가 제각각인 메시지에 잘 맞고 하드웨어로 빠르게 만들 수 있다는 거예요. 단점은 전송 중 오류나 동기가 어긋나면 뒤쪽 복호화가 깨진다는 거예요.

**[주의] 같은 키스트림을 두 번 쓰면 끝이에요.** 같은 키스트림으로 암호화한 두 암호문을 XOR하면 키가 사라지고 **두 평문의 XOR**&#8203;만 남아요(`C1 ⊕ C2 = P1 ⊕ P2`). 그다음은 평문 추측 게임이에요. 무선 WEP가 이 이유로 무너졌고, 악성코드가 **고정된 짧은 키로 XOR을 반복**&#8203;하는 것도 같은 약점이에요. RC4는 키스트림 앞부분의 치우침 등이 드러나 2015년 RFC 7465로 TLS에서 **사용 금지**&#8203;됐어요. 요즘 쓰는 스트림 암호는 **ChaCha20**&#8203;이에요(TLS 1.3, WireGuard).

### 5.2 블록 암호와 운용 모드 { #block }

블록 암호는 **정해진 크기의 블록**&#8203;을 한 번에 암호화해요. 오늘날 표준인 **AES**&#8203;는 블록이 128비트(16바이트)이고, 키는 128·192·256비트 중 하나예요. 입력이 블록 크기의 배수가 아니면 끝을 **패딩**&#8203;으로 채워요. **[보충]** 흔히 0x00으로 채운다고 설명하지만, 실제로 가장 널리 쓰는 건 **PKCS#7** 패딩이에요(모자란 바이트 수를 값으로 채움, 예: 3바이트 모자라면 `03 03 03`). GCM처럼 스트림처럼 동작하는 모드는 패딩이 아예 필요 없어요.

블록 암호를 그냥 쓰면(같은 키로 블록마다 독립적으로 암호화하면) **같은 평문 블록이 늘 같은 암호문 블록**&#8203;이 돼요. 이 방식을 **ECB** 모드라고 하고, 평문의 무늬가 암호문에 그대로 비쳐요. 8.7절에서 직접 봐요.

그래서 실제로는 **운용 모드(mode of operation)**&#8203;를 써서 블록끼리 엮어요. 핵심 재료는 두 가지예요.

- **초기화 벡터(IV)**&#8203;나 **nonce**: 연결마다 바뀌는 무작위(또는 겹치지 않는) 값이에요. 같은 평문, 같은 키라도 결과가 달라져요. 비밀일 필요는 없고 보통 암호문 앞에 붙여 보내요.
- **피드백**: 앞 블록의 결과를 다음 블록 처리에 섞어요. 블록 암호에 스트림 암호 같은 성질을 더하는 거예요. CBC가 대표적이에요.

요즘 TLS는 **AEAD** 모드인 **AES-GCM**(또는 ChaCha20-Poly1305)만 써요. 암호화와 동시에 **무결성 태그**&#8203;를 붙여, 누가 중간에 바이트 하나만 바꿔도 복호화가 실패해요. 포렌식 관점에서 AES-GCM 결과물은 대개 **nonce 12바이트 + 평문과 같은 길이의 암호문 + 태그 16바이트**&#8203;라서, 길이를 보면 "평문이 대략 몇 바이트였는지" 추정할 수 있어요(8.5절).

## 6. 비대칭 암호(공개키 암호) { #asymmetric }

비대칭 암호는 **서로 짝을 이루는 두 키**&#8203;를 써요. 하나는 공개(**공개키**), 하나는 혼자만 간직(**개인키**)해요. 한쪽 키로 암호화한 것은 다른 쪽 키로만 풀려요.

- **암호화**: 앨리스가 밥의 **공개키**로 메시지를 암호화해 보내면, 밥의 **개인키**&#8203;로만 풀 수 있어요. 미리 비밀 키를 나눠 가질 필요가 없다는 게 가장 큰 장점이에요.
- **서명**: 반대 방향으로 쓰면 **누가 보냈는지** 증명할 수 있어요. 메시지의 해시를 개인키로 서명하면, 공개키를 가진 누구나 "이 개인키 주인이 보낸 것"임을 확인할 수 있어요. TLS 인증서가 이 원리로 동작해요(5.2강).

약점도 있어요.

- **계산이 무거워요.** 같은 강도를 내려면 대칭 키보다 훨씬 긴 키가 필요하고(RSA는 보통 2048비트 이상), 느려요.
- **"이 공개키가 정말 밥의 것인가?"**&#8203;를 믿을 근거가 필요해요. 중간자가 자기 공개키를 밥의 것인 척 내밀면 무너져요(5.6강). 그래서 인증 기관(CA)이 공개키에 서명해 주는 체계(PKI)나, 여러 사람이 서로 보증하는 "신뢰의 그물(web of trust)"을 써요.

그래서 실제 프로토콜(TLS, S/MIME, PGP/GPG)은 **둘을 섞어요.** 무거운 비대칭 암호는 처음에 **짧은 비밀(세션 키)**&#8203;을 합의하는 데만 쓰고, 그 뒤 대량의 데이터는 가벼운 대칭 암호로 암호화해요.

## 7. Diffie-Hellman과 전방 비밀성 { #dh-and-pfs }

### 7.1 문제: 개인키가 새면 과거가 다 열린다 { #pfs-problem }

예전 TLS(1.2까지)에서는 **RSA 키 전송** 방식을 쓸 수 있었어요. 클라이언트가 세션 키의 재료를 만들어 **서버의 공개키로 암호화해 회선으로 보내는** 거예요. 간단하지만 치명적인 약점이 있어요. 누군가 트래픽을 **녹화해 뒀다가** 몇 년 뒤 서버 개인키를 손에 넣으면, 녹화본의 세션 키를 풀어서 **과거의 모든 대화**&#8203;를 읽을 수 있어요.

이 약점을 막는 성질이 **전방 비밀성(Forward Secrecy, FS)**&#8203;이에요(예전엔 "완전 순방향 비밀성, PFS"라고도 불렀어요). 연결마다 **임시(ephemeral) 키**&#8203;를 새로 만들어 쓰고 끝나면 버리기 때문에, 나중에 서버의 장기 개인키가 새도 지나간 연결은 안전해요.

### 7.2 Diffie-Hellman: 비밀을 보내지 않고 같은 비밀 만들기 { #dh }

전방 비밀성의 대표 도구가 **Diffie-Hellman(DH) 키 교환**&#8203;이에요. 핵심은 **비밀 자체는 한 번도 회선에 실리지 않는데 양쪽이 같은 비밀을 얻는다**는 거예요.

1. 둘이 공개된 두 수에 합의해요. 큰 소수 **p**와 그 생성원 **g**. 보통 표준으로 정해진 값을 써요.
2. 앨리스는 비밀 수 **a**, 밥은 비밀 수 **b**&#8203;를 각자 정해요. 이건 아무에게도 안 보내요.
3. 앨리스는 **A = g^a mod p**, 밥은 **B = g^b mod p**&#8203;를 계산해요.
4. A와 B를 **공개적으로** 주고받아요.
5. 앨리스는 **B^a mod p**, 밥은 **A^b mod p**&#8203;를 계산해요. 둘 다 g^(ab) mod p라서 **같은 값 C**&#8203;가 나와요. 이게 공유 비밀이에요.

엿듣는 사람은 p, g, A, B를 다 보지만, A에서 a를 알아내려면 **이산 로그 문제**&#8203;를 풀어야 해요. p가 충분히 크면 현실적으로 풀 수 없어요. 8.8절에서 작은 수로 직접 해 보고, 작은 수에서는 왜 쉽게 깨지는지도 봐요.

**비유: 물감 섞기.** 둘이 공개된 노란 물감(g)에 각자 비밀 색(a, b)을 섞어 상대에게 보내요. 받은 쪽은 거기에 자기 비밀 색을 한 번 더 섞어요. 섞는 순서만 다를 뿐 둘 다 "노랑 + a + b" 색을 얻어요. 섞인 물감에서 원래 색을 분리하기는 어렵기 때문에, 중간에 물감을 본 사람은 같은 색을 못 만들어요.

**비유가 안 맞는 곳.** DH는 **누구와** 키를 만들고 있는지는 보장하지 않아요. 중간자가 양쪽과 각각 DH를 하면 둘 다 중간자와 키를 나눠 가져요. 그래서 TLS는 서버가 자기 DH 공개값에 **인증서의 개인키로 서명**&#8203;해서 "이 값은 진짜 서버가 보낸 것"을 증명해요. 장기 개인키는 **서명**&#8203;에만 쓰이고, 세션 키를 만드는 데는 안 쓰여요. 그래서 나중에 새도 과거 트래픽은 안전한 거예요.

요즘은 소수 대신 **타원 곡선**&#8203;을 쓰는 **ECDHE**(특히 **X25519**)가 기본이에요. 같은 원리를 훨씬 짧은 키(32바이트)로 해내요.

**[보충] 미리 계산하는 공격.** DH의 p와 g는 여러 서버가 같은 값을 돌려 쓰는 경우가 많아요. 2015년 **Logjam** 연구는 512비트 p에 대해 미리 대량 계산을 해 두면 개별 연결의 a, b를 1분 남짓에 구할 수 있음을 보였고, 국가 규모 자원이면 흔히 쓰던 1024비트 p도 위험할 수 있다고 경고했어요. 그래서 지금은 2048비트 이상의 유한체 DH나 타원 곡선 DH를 써요.

### 7.3 포렌식에 주는 의미 { #pfs-forensics }

전방 비밀성은 사용자에게는 좋은 일이지만, 네트워크 포렌식에는 큰 벽이에요.

- **서버 개인키를 받아도 녹화한 pcap을 풀 수 없어요.** 예전에는 "웹 서버 키를 받아서 Wireshark에 넣으면 된다"가 통했지만, ECDHE 연결에서는 안 통해요.
- 푸는 방법은 **연결이 일어날 때** 한쪽 끝에서 세션 키를 **기록**&#8203;해 두는 것뿐이에요. 브라우저의 `SSLKEYLOGFILE`, 서버나 로드밸런서의 키 기록 기능, 또는 회사가 운영하는 TLS 가로채기 프록시가 그 방법이에요. 5.4강과 5.7강에서 자세히 다뤄요.
- 그래서 많은 경우 우리는 **내용 대신 메타데이터**(누가, 언제, 어디로, 얼마나, 어떤 클라이언트로)로 판단해요. 그게 5.2~5.5강의 주제예요.

## 8. 실습: 프록시 로그의 네 가지 값 풀기 { #lab }

### 8.1 실습 데이터 { #lab-data }

아래 스크립트가 프록시 로그 `access51.log`(7줄)와 strings 출력 `strings51.txt`를 만들어요. 파이썬 3와 `cryptography` 패키지만 있으면 돼요(`pip install cryptography`).

??? example "mk51.py — 실습 데이터 생성"
    ```python
    #!/usr/bin/env python3
    """Lesson 5.1 lab data: a proxy log (access51.log) and strings output from the sample (strings51.txt).
    Deterministic (seed 51): every run produces the same files."""
    import base64, random, sys, os

    out = sys.argv[1] if len(sys.argv) > 1 else "."
    rnd = random.Random(51)

    STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    custom = list(STD)
    rnd.shuffle(custom)
    CUSTOM = "".join(custom)
    XKEY = b"\x5a\x13\xc7\x2e"           # 4-byte XOR key

    def b64_custom(data: bytes) -> str:
        s = base64.b64encode(data).decode()
        return s.translate(str.maketrans(STD, CUSTOM))

    def xor(data: bytes, key: bytes) -> bytes:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    host = "host=FIN-WS07;user=jkim;os=Windows 11 23H2;av=on"
    msgs = [
        # (time, scheme, plaintext)
        ("09:14:02", "std",    host.encode()),
        ("09:19:02", "std",    b"beat=1;up=3021"),
        ("09:24:03", "custom", b"beat=2;up=3322"),
        ("09:29:03", "custom", b"cmd=ok;dir C:\\Users\\jkim\\Documents\\Finance"),
        ("09:34:04", "xor",    b"beat=3;up=3623"),
        ("09:39:04", "xor",    b"file=budget-2027-draft.xlsx;size=48213;part=1/3"),
        ("09:44:05", "aes",    None),
    ]
    lines = []
    for t, kind, pt in msgs:
        if kind == "std":
            d = base64.b64encode(pt).decode()
        elif kind == "custom":
            d = b64_custom(pt)
        elif kind == "xor":
            d = base64.urlsafe_b64encode(xor(pt, XKEY)).decode().rstrip("=")
        else:
            # real AES-256-GCM ciphertext (key and nonce fixed so the run is reproducible)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            key = bytes(rnd.getrandbits(8) for _ in range(32))
            nonce = bytes(rnd.getrandbits(8) for _ in range(12))
            ct = nonce + AESGCM(key).encrypt(nonce, b"file=budget-2027-draft.xlsx;size=48213;part=2/3", None)
            d = base64.urlsafe_b64encode(ct).decode().rstrip("=")
        v = {"std": 1, "custom": 2, "xor": 3, "aes": 4}[kind]
        lines.append(f"2026-12-08T{t}+09:00 10.10.6.41 GET 200 "
                     f"http://cdn-sync.example/api/v{v}/ping?d={d} \"Mozilla/5.0 (Windows NT 10.0; Win64; x64)\"")

    with open(os.path.join(out, "access51.log"), "w") as f:
        f.write("\n".join(lines) + "\n")

    # part of the strings output the endpoint team handed over (a 64-character line is hidden in it)
    noise = ["!This program cannot be run in DOS mode.", ".text", ".rdata", "KERNEL32.dll",
             "WinHttpOpen", "WinHttpSendRequest", "cdn-sync.example", "/api/v%d/ping?d=%s",
             "GetComputerNameW", "GetUserNameW", CUSTOM, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
             "host=%s;user=%s;os=%s;av=%s", "beat=%d;up=%u"]
    with open(os.path.join(out, "strings51.txt"), "w") as f:
        f.write("\n".join(noise) + "\n")
    ```

??? example "도우미 스크립트: b64url.sh, xor51.py, ent51.py"
    ```sh
    #!/bin/sh
    # base64url(+패딩 생략)을 표준 base64로 바꿔 디코딩해요
    read d; d=$(echo "$d" | tr '_-' '/+'); while [ $(( ${#d} % 4 )) -ne 0 ]; do d="$d="; done; echo "$d" | base64 -d
    ```

    ```python
    #!/usr/bin/env python3
    """XOR helper.
      xor51.py brute <hex>               try all 256 single-byte keys, show the 3 most readable
      xor51.py known <hex> <known text>  recover key bytes from known plaintext
      xor51.py dec   <hex> <key hex>     decrypt with a repeating key"""
    import sys, string

    def score(b: bytes) -> float:
        ok = sum(1 for c in b if chr(c) in string.ascii_letters + string.digits + " =;:.,-_/\\")
        return ok / len(b)

    cmd, data = sys.argv[1], bytes.fromhex(sys.argv[2])
    if cmd == "brute":
        res = sorted(((score(bytes(c ^ k for c in data)), k) for k in range(256)), reverse=True)[:3]
        for s, k in res:
            print(f"key=0x{k:02x} score={s:.2f} {bytes(c ^ k for c in data)[:24]!r}")
    elif cmd == "known":
        pt = sys.argv[3].encode()
        ks = bytes(a ^ b for a, b in zip(data, pt))
        print("keystream:", ks.hex(" "))
    elif cmd == "dec":
        key = bytes.fromhex(sys.argv[3])
        out = bytes(c ^ key[i % len(key)] for i, c in enumerate(data))
        if all(32 <= c < 127 for c in out):
            print(out.decode())
        else:                      # not readable: show the first bytes only
            print(repr(out[:24]), "...")
    ```

    ```python
    #!/usr/bin/env python3
    """Print byte entropy (bits per byte, max 8.0) and the number of distinct byte values for each file."""
    import sys, math, collections
    for p in sys.argv[1:]:
        b = open(p, "rb").read()
        c = collections.Counter(b)
        h = -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())
        print(f"{p:<22} {len(b):>7} bytes  entropy={h:.2f}  distinct={len(c):>3}")
    ```

먼저 해시를 남기고, 요청이 몇 번, 언제 있었는지 봐요. 긴 값은 잘라서 보여 줬어요.

**(직접 실행 결과)**

```text
$ md5sum access51.log strings51.txt
aba6effa78930d01f17cf58f32c88aa8  access51.log
3104ff3e495fd9ef4f50e4b7f6eb9889  strings51.txt
$ wc -l access51.log
7 access51.log
$ awk '{print $1, $5}' access51.log | sed -E 's|http://cdn-sync.example||; s|\?d=.{0,24}.*|?d=...|'
2026-12-08T09:14:02+09:00 /api/v1/ping?d=...
2026-12-08T09:19:02+09:00 /api/v1/ping?d=...
2026-12-08T09:24:03+09:00 /api/v2/ping?d=...
2026-12-08T09:29:03+09:00 /api/v2/ping?d=...
2026-12-08T09:34:04+09:00 /api/v3/ping?d=...
2026-12-08T09:39:04+09:00 /api/v3/ping?d=...
2026-12-08T09:44:05+09:00 /api/v4/ping?d=...
```

5분 간격이 일정하고, 경로의 버전만 v1 → v4로 바뀌어요. 이제 버전별로 풀어 봐요.

### 8.2 v1: 그냥 Base64 { #lab-v1 }

v1 값은 영문 대소문자와 숫자로만 되어 있고, 두 번째 값은 `=`로 끝나요. 전형적인 Base64예요.

**(직접 실행 결과)**

```text
$ grep -o 'v1/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do echo "$d" | base64 -d; echo; done
host=FIN-WS07;user=jkim;os=Windows 11 23H2;av=on
beat=1;up=3021
```

첫 요청은 **호스트 이름, 사용자, OS, 백신 상태**&#8203;를 보내는 등록 메시지이고, 다음부터는 `beat=` 순번과 가동 시간으로 보이는 값이 담긴 생존 신호(heartbeat)예요. 인코딩일 뿐이니 아무 키 없이 풀렸어요.

### 8.3 v2: 알파벳을 바꾼 Base64 { #lab-v2 }

v2 값도 Base64처럼 생겼는데, 표준 알파벳으로 풀면 쓰레기가 나와요.

**(직접 실행 결과)**

```text
$ grep -o 'v2/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2-
b5G3aEZdn+GsvpM2MB9=
$ grep -o 'v2/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | base64 -d | od -c | head -2
0000000   o 221 267   h   F   ] 237 341 254 276 223   6   0 037
0000016
```

Base64 모양인데 표준으로는 안 풀린다면, 3.4절의 **알파벳 바꾸기**&#8203;를 의심해요. 대응표는 64글자짜리 문자열일 테니 strings 출력에서 **길이가 정확히 64인 줄**&#8203;을 찾고, 그 줄이 64개의 서로 다른 글자로 되어 있는지 확인해요.

**(직접 실행 결과)**

```text
$ awk 'length($0)==64' strings51.txt
I7/EDSxk9ymtMNnvW6cprGU4bJTLFaweC3iBHA5RYXqlVohzsud2ZQ8+O0PKjg1f
$ awk 'length($0)==64' strings51.txt | fold -w1 | sort -u | wc -l
64
```

딱 한 줄이 나왔고, 글자 64개가 모두 달라요. Base64 알파벳의 재배열일 가능성이 높아요. `tr`로 이 알파벳을 표준 알파벳으로 바꾼 뒤 풀어요.

**(직접 실행 결과)**

```text
$ ALPHA=$(awk 'length($0)==64' strings51.txt); STD='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; grep -o 'v2/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do echo "$d" | tr "$ALPHA" "$STD" | base64 -d; echo; done
beat=2;up=3322
cmd=ok;dir C:\Users\jkim\Documents\Finance
```

생존 신호 2번에 이어, 이번엔 **명령 결과**(`cmd=ok;dir ...`)가 담겨 있어요. 공격자가 사용자의 `Documents\Finance` 폴더를 둘러본 흔적이에요. 대응표가 샘플 안에 들어 있었으니, 이것도 결국 인코딩이었어요.

!!! tip "대응표를 못 찾았다면"
    대응표가 압축·난독화돼 strings에 안 보일 수도 있어요. 그럴 땐 평문 일부를 아는 값(예: 생존 신호는 `beat=`로 시작할 것)을 이용해 대응 글자를 하나씩 맞춰 가요. 같은 글자는 늘 같은 글자로 바뀌기 때문에, 메시지가 여러 개 쌓이면 대응표 대부분을 채울 수 있어요.

### 8.4 v3: base64url + XOR { #lab-v3 }

v3 값에는 `_`와 `-`가 있고 패딩이 없어요. **base64url**&#8203;이에요. 그래서 `base64 -d`로 바로 풀면 멈춰요.

**(직접 실행 결과)**

```text
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2-
OHamWmcg_FsqLvQYaCA
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | base64 -d | cat -v
base64: invalid input
8vM-&Zg 
```

`b64url.sh`로 표준 Base64로 바꿔 풀면 14바이트가 나와요. 그런데 읽을 수 있는 글자가 아니에요. 인코딩 위에 뭔가 한 겹이 더 있어요. 가장 흔한 건 XOR이니, 먼저 **한 바이트 키 256개를 모두** 시도해 봐요.

**(직접 실행 결과)**

```text
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1
 38 76 a6 5a 67 20 fc 5b 2a 2e f4 18 68 20
$ H=$(grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py brute $H
key=0x5a score=0.64 b'b,\xfc\x00=z\xa6\x01pt\xaeB2z'
key=0x1d score=0.64 b'%k\xbbGz=\xe1F73\xe9\x05u='
key=0x18 score=0.64 b' n\xbeB\x7f8\xe4C26\xec\x00p8'
```

어떤 키로도 깔끔한 글자가 안 나와요. 한 바이트 키가 아니라는 뜻이에요. 그런데 맨 위 결과(`0x5a`)를 보면 **0, 4, 8, 12번째 글자**(`b`, `=`, `p`, `2`)만 그럴듯해요. 키가 **4바이트마다 반복**&#8203;된다는 강한 힌트예요.

이제 **아는 평문**&#8203;을 써요. strings 출력에 `beat=%d;up=%u`라는 형식 문자열이 있었으니, 생존 신호는 `beat=`로 시작할 거예요. 암호문 앞 5바이트와 `beat=`를 XOR하면 키스트림이 나와요(`C ⊕ P = K`).

**(직접 실행 결과)**

```text
$ H=$(grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py known $H 'beat='
keystream: 5a 13 c7 2e 5a
$ grep -o 'v3/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do H=$(echo "$d" | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py dec $H 5a13c72e; done
beat=3;up=3623
file=budget-2027-draft.xlsx;size=48213;part=1/3
```

키스트림이 `5a 13 c7 2e 5a`, 즉 **`5a13c72e`가 반복**&#8203;되는 4바이트 키예요. 이 키로 v3 두 값을 모두 풀었어요. 두 번째 값은 `budget-2027-draft.xlsx` 파일을 **세 조각 중 첫 조각**&#8203;으로 보낸다는 메시지예요. 이제 사건이 "정찰"에서 **"유출"**&#8203;로 바뀌었어요.

짧은 키를 반복하는 XOR은 이렇게 **키 길이 추정 → 아는 평문**&#8203;으로 풀려요. 메시지마다 같은 키를 쓰니, 하나만 풀면 나머지도 다 풀려요(5.1절의 [주의]).

### 8.5 v4: 진짜 암호 { #lab-v4 }

마지막 v4 값도 base64url이에요. 풀면 75바이트(16진수 150글자)가 나와요. 같은 방법을 써 봐요.

**(직접 실행 결과)**

```text
$ H=$(grep -o 'v4/ping?d=[^ ]*' access51.log | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); echo ${#H}; python3 scripts/xor51.py brute $H
150
key=0x9d score=0.36 b'\x1bRM\xd3q\x15I\xe8K2\x9a\xceL\x83F_\x8a\xb3\xc3\xbb\xa1\x8cO\xc5'
key=0x5f score=0.36 b'\xd9\x90\x8f\x11\xb3\xd7\x8b*\x89\xf0X\x0c\x8eA\x84\x9dHq\x01ycN\x8d\x07'
key=0xe1 score=0.35 b'g.1\xaf\ri5\x947N\xe6\xb20\xff:#\xf6\xcf\xbf\xc7\xdd\xf03\xb9'
$ H=$(grep -o 'v4/ping?d=[^ ]*' access51.log | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py dec $H 5a13c72e
b'\xdc\xdc\x17`\xb6\x9b\x13[\x8c\xbc\xc0}\x8b\r\x1c\xecM=\x99\x08f\x02\x15v' ...
```

한 바이트 키도, v3의 4바이트 키도 안 통해요. 이 값은 **AES-256-GCM으로 진짜 암호화**&#8203;한 것이라(실습 스크립트 참고) 키 없이는 풀 수 없어요. 그래도 알 수 있는 게 있어요.

- **길이.** 75바이트 = nonce 12 + 암호문 47 + 태그 16이라고 보면, 평문은 47바이트예요. v3의 `file=budget-2027-draft.xlsx;size=48213;part=1/3`가 딱 47바이트이니, v4는 **같은 파일의 다음 조각 안내**&#8203;일 가능성이 높아요. 물론 이건 추정이고, 보고서에는 그렇게 적어요.
- **바뀐 시점.** 09:39 → 09:44 사이에 방식이 바뀌었어요. 공격자가 그 사이 모듈을 업데이트했을 수 있으니, 그 시각 전후의 다른 통신(다운로드)을 찾아볼 가치가 있어요.
- **다음 할 일.** 키는 네트워크에 없어요. 엔드포인트 팀에 **메모리 덤프**&#8203;나 샘플 분석을 요청해 키를 찾는 게 맞아요. 네트워크 쪽에서는 v4 이후의 요청 **수·크기·시간**&#8203;으로 유출량을 가늠해요.

### 8.6 엔트로피로 짐작하기 { #lab-entropy }

값이 짧으면 엔트로피를 재도 의미가 약해요(47바이트로는 최대가 log2(47) ≈ 5.6비트). 그래서 64 KiB짜리 CSV 하나를 여러 방식으로 바꿔 비교해 봤어요.

??? example "mkbig51.py — 비교용 파일 만들기"
    ```python
    #!/usr/bin/env python3
    """Build six 64 KiB files for the entropy comparison (seed 51)."""
    import random, base64, zlib, os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    r = random.Random(51)
    rows = ["date,dept,item,amount"]
    while sum(len(x) + 1 for x in rows) < 65536:
        rows.append(f"2026-{r.randint(1,12):02d}-{r.randint(1,28):02d},"
                    f"{r.choice(['FIN','HR','OPS','IT'])},{r.choice(['travel','licence','hardware','training'])},"
                    f"{r.randint(10,9999)}.{r.randint(0,99):02d}")
    plain = ("\n".join(rows) + "\n").encode()[:65536]
    os.makedirs("big", exist_ok=True)
    open("big/plain.csv", "wb").write(plain)
    open("big/base64.txt", "wb").write(base64.b64encode(plain)[:65536])
    open("big/xor4.bin", "wb").write(bytes(c ^ b"\x5a\x13\xc7\x2e"[i % 4] for i, c in enumerate(plain)))
    open("big/gzip.bin", "wb").write(zlib.compress(plain, 9))
    key = bytes(r.getrandbits(8) for _ in range(32)); nonce = bytes(r.getrandbits(8) for _ in range(12))
    open("big/aesgcm.bin", "wb").write(AESGCM(key).encrypt(nonce, plain, None))
    open("big/random.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(65536)))
    ```

**(직접 실행 결과)**

```text
$ python3 scripts/ent51.py big/plain.csv big/base64.txt big/xor4.bin big/gzip.bin big/aesgcm.bin big/random.bin
big/plain.csv            65536 bytes  entropy=4.69  distinct= 40
big/base64.txt           65536 bytes  entropy=5.41  distinct= 55
big/xor4.bin             65536 bytes  entropy=6.49  distinct=129
big/gzip.bin             16201 bytes  entropy=7.98  distinct=256
big/aesgcm.bin           65552 bytes  entropy=8.00  distinct=256
big/random.bin           65536 bytes  entropy=8.00  distinct=256
```

| 파일 | 엔트로피 | 읽는 법 |
| --- | --- | --- |
| 평문 CSV | 4.69 | 쓰는 글자가 40종류뿐이라 낮아요 |
| Base64 | 5.41 | 64종류 글자만 쓰니 이론상 최대 6.0을 넘지 못해요 |
| 4바이트 XOR | 6.49 | 올라가긴 했지만 8에는 한참 못 미쳐요. 평문의 치우침이 그대로 남아 있어요 |
| gzip | 7.98 | **압축도 거의 8이에요** |
| AES-GCM | 8.00 | 무작위와 구별이 안 돼요 |
| 무작위 | 8.00 | 기준값 |

읽는 법을 정리하면 이래요.

- **6 이하**이고 글자 종류가 64개 안쪽이면 Base64 같은 **글자 인코딩**일 가능성이 높아요.
- **6~7.5** 정도면 짧은 키 XOR 같은 **허술한 난독화**&#8203;를 의심해요. 풀어 볼 가치가 있어요.
- **8에 가까우면** 암호화나 **압축**&#8203;이에요. 둘은 엔트로피로 구별이 안 돼요. 압축이면 첫머리 매직 바이트(gzip `1f 8b`, zip `PK`, zlib `78 9c`/`78 da`)가 보이는지 확인하세요.

### 8.7 ECB의 함정 눈으로 보기 { #lab-ecb }

`A` 48글자(블록 세 개)를 같은 키로 ECB와 CBC로 암호화해 16바이트씩 출력했어요.

**(직접 실행 결과)**

```text
$ head -c 48 /dev/zero | tr '\0' 'A' | openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f -nopad | od -An -tx1 -w16
 dd 4b 1a 0b 47 da a7 06 7d 0b 59 d9 5d 58 a6 ae
*
$ head -c 48 /dev/zero | tr '\0' 'A' | openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv 0f0e0d0c0b0a09080706050403020100 -nopad | od -An -tx1 -w16
 15 86 b9 7f 7a e7 54 2a 36 68 a6 ac b0 4d b8 79
 6b 30 c8 a2 5d 47 12 98 b5 10 6b 03 9a 61 f2 f2
 d2 d9 fa 27 57 6c b9 27 3b 6d 1e dc b7 44 87 df
```

ECB는 첫 줄만 나오고 `*`가 찍혔어요. `od`는 **앞 줄과 같은 줄을 `*`로 줄여서** 보여 주는데, 세 블록이 완전히 같았다는 뜻이에요. 평문의 반복이 암호문에 그대로 드러난 거예요. CBC는 IV와 앞 블록이 섞여서 세 블록이 모두 달라요. 패킷이나 파일에서 **16바이트 단위로 같은 덩어리가 반복**&#8203;되는 암호문을 보면 ECB를 의심할 수 있어요.

### 8.8 DH와 전방 비밀성 실험 { #lab-dh }

??? example "dh51.py, pfs51.py"
    ```python
    #!/usr/bin/env python3
    """Diffie-Hellman twice: once with tiny numbers, once with X25519 as used by TLS 1.3."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s

    print("== tiny numbers (p=23, g=5) ==")
    p, g = 23, 5
    a, b = 6, 15                       # secrets only Alice and Bob know
    A, B = pow(g, a, p), pow(g, b, p)  # values sent in the clear
    print(f"public: p={p} g={g} A={A} B={B}")
    print(f"Alice computes B^a mod p = {pow(B, a, p)}, Bob computes A^b mod p = {pow(A, b, p)}")
    # An eavesdropper only sees A and B. With p this small, just try every a.
    print("eavesdropper brute force for a:", [x for x in range(1, p) if pow(g, x, p) == A])

    print("== X25519 ==")
    raw = lambda k: k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    alice = X25519PrivateKey.from_private_bytes(bytes(range(32)))
    bob = X25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    print("Alice public:", raw(alice).hex()[:32] + "...")
    print("Bob public  :", raw(bob).hex()[:32] + "...")
    k1, k2 = alice.exchange(bob.public_key()), bob.exchange(alice.public_key())
    print("same shared secret?", k1 == k2, "/", k1.hex()[:32] + "...")
    ```

    ```python
    #!/usr/bin/env python3
    """Forward secrecy experiment.
    (1) RSA key transport: the client encrypts the session key with the server's public key and SENDS it.
        Anyone who recorded the traffic and later gets the server's private key can recover it.
    (2) Ephemeral ECDH: the session key never crosses the wire, so the server's private key is no help."""
    import os
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import hashes

    server_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    print("== (1) RSA key transport ==")
    session_key = os.urandom(32)
    wire = server_rsa.public_key().encrypt(session_key, oaep)   # what went over the wire (recorded)
    print("encrypted session key on the wire:", len(wire), "bytes")
    stolen = server_rsa                                           # a year later the private key leaks
    print("recorded value + leaked key == session key?", stolen.decrypt(wire, oaep) == session_key)

    print("== (2) ephemeral ECDH ==")
    c_eph, s_eph = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    k_client = c_eph.exchange(s_eph.public_key())
    k_server = s_eph.exchange(c_eph.public_key())
    print("both sides got the same key?", k_client == k_server)
    del c_eph, s_eph                                              # ephemeral keys are thrown away
    print("on the wire: two 32-byte public values only; the session key itself never travelled")
    print("the server's RSA key played no part in this exchange, so leaking it later can't open the recording")
    ```

**(직접 실행 결과)**

```text
$ python3 scripts/dh51.py
== tiny numbers (p=23, g=5) ==
public: p=23 g=5 A=8 B=19
Alice computes B^a mod p = 2, Bob computes A^b mod p = 2
eavesdropper brute force for a: [6]
== X25519 ==
Alice public: 8f40c5adb68f25624ae5b214ea767a6e...
Bob public  : 358072d6365880d1aeea329adf912138...
same shared secret? True / 9663aa1da97e848a914a436d04163dfb...
```

작은 수(p=23)에서는 양쪽이 같은 비밀 2를 얻었지만, 엿듣는 사람도 a=6을 바로 찾아냈어요. p가 작으면 전부 해 보면 되니까요. 실제로 쓰는 X25519에서는 공개값만 오가고, 양쪽은 같은 32바이트 비밀을 얻어요.

**(직접 실행 결과)**

```text
$ python3 scripts/pfs51.py
== (1) RSA key transport ==
encrypted session key on the wire: 256 bytes
recorded value + leaked key == session key? True
== (2) ephemeral ECDH ==
both sides got the same key? True
on the wire: two 32-byte public values only; the session key itself never travelled
the server's RSA key played no part in this exchange, so leaking it later can't open the recording
```

RSA 키 전송에서는 **회선에 실린 256바이트**&#8203;가 세션 키를 품고 있어서, 나중에 새어 나간 개인키로 풀렸어요. 임시 ECDH에서는 세션 키가 회선에 아예 실리지 않았고, 서버의 장기 키는 관여하지 않았어요. 이게 7.3절에서 말한 "서버 키를 받아도 pcap을 못 푸는" 이유예요.

## 9. 실제 조사에서의 해석 { #in-practice }

- **처음 30초에 "인코딩인가, 암호인가"를 판단하세요.** 글자 종류, 길이, `=` 패딩, 엔트로피, 반복 무늬를 보면 대부분 감이 와요. 인코딩이면 바로 풀고, 암호면 메타데이터 분석과 키 확보(엔드포인트·메모리)로 방향을 틀어요.
- **"난독화 ≠ 암호화".** 이번 사례의 v1~v3처럼 악성코드의 상당수는 Base64, 알파벳 바꾸기, 짧은 키 XOR 같은 **허술한 방식**&#8203;을 써요. 평문 일부(형식 문자열, 고정 머리)를 알면 거의 다 풀려요. strings 출력, 샘플 분석 보고서를 꼭 같이 보세요.
- **방식이 바뀐 시점을 기록하세요.** v3 → v4처럼 인코딩이 바뀌면 공격 도구가 업데이트됐을 수 있어요. 그 시각 전후가 중요한 단서예요.
- **풀린 내용은 원본과 함께 남기세요.** 보고서에는 원래 값, 사용한 방법(대응표, 키), 결과, 그리고 그 방법을 다시 실행할 수 있는 명령을 함께 적어요. 다른 사람이 같은 결과를 재현할 수 있어야 증거로서 힘이 있어요.
- **암호화된 값도 길이는 거짓말을 안 해요.** AEAD의 고정 오버헤드(nonce + 태그)를 빼면 평문 길이를 꽤 정확히 알 수 있어요. TLS 레코드 길이로 HTTP 요청·응답 크기를 가늠하는 것도 같은 원리예요(5.3강).

## 10. 2026년 기준 보충 { #updates-2026 }

- **[변경됨] TLS 1.3에서는 전방 비밀성이 필수예요.** TLS 1.3(RFC 8446, 2018)은 RSA 키 전송과 고정 DH를 없애고 임시 (EC)DHE만 남겼어요. 그래서 "서버 개인키로 복호화"는 TLS 1.2 이하의 RSA 키 교환 연결에서만 통해요(5.4강).
- **[변경됨] 양자 내성 하이브리드 키 교환이 기본이 됐어요.** 주요 브라우저가 X25519와 ML-KEM-768을 섞은 **X25519MLKEM768**&#8203;을 기본으로 켜고 있어요(Chrome·Edge 131 이상, Firefox 데스크톱 132 이상, Apple 운영체제 26 이상 등, 2026년 12월 Microsoft 정리 기준). 목적은 지금 녹화해 두고 나중에 양자 컴퓨터로 푸는 **"지금 수집, 나중에 해독(harvest now, decrypt later)"**&#8203;을 막는 거예요. 패킷에서는 Client Hello의 key_share가 1,200바이트 안팎으로 커져서, Client Hello가 **TCP 세그먼트 두 개로 나뉘어** 보일 수 있어요(5.2강).
- **[보충] Base64 표준의 개정 작업**: RFC 4648을 손보는 인터넷 초안(draft-josefsson-rfc4648bis)이 진행 중이에요. base64url의 정의(`-`, `_`)는 그대로예요.
- **[보충] CyberChef**&#8203;는 이번 회차의 거의 모든 작업(Base64 알파벳 선택, XOR, XOR 무차별 대입, 엔트로피, AES 복호화)을 레시피로 할 수 있어요. 명령줄이 익숙하지 않다면 1.14강의 CyberChef 부분을 같이 보세요.

## 11. 정리 { #summary }

- 인코딩은 **키 없이** 되돌릴 수 있고, 암호화는 **키가 있어야** 되돌릴 수 있어요.
- Base64는 3바이트를 4글자로 바꿔요(약 133%). `=`는 모자란 바이트 수 표시이고 빠져도 풀려요. base64url은 `-`·`_`를 써요.
- 알파벳을 바꾼 Base64, 짧은 키 XOR은 **난독화**&#8203;예요. 대응표 찾기, 키 길이 추정, 아는 평문으로 풀려요.
- 좋은 암호는 알고리즘이 공개돼도 안전하고, 비밀은 **키**&#8203;에만 있어요. 결과물은 무작위와 구별이 안 돼요(엔트로피 ≈ 8). 단, **압축도 8에 가까워요.**
- 대칭 암호는 빠르지만 키 전달이 문제이고, 비대칭 암호는 키 전달은 쉽지만 느려요. 그래서 둘을 섞어 써요.
- **DH/ECDHE**&#8203;는 비밀을 보내지 않고 같은 비밀을 만들어요. 그 덕분에 **전방 비밀성**&#8203;이 생기고, 서버 개인키로는 과거 트래픽을 풀 수 없어요.

## 복습 문제 { #review }

**문제 1. (구분)** 어떤 로그 값이 `A-Z a-z 0-9 + /`로만 되어 있고 `==`로 끝나요. 이 값은 암호화된 것일까요?

??? success "정답과 해설"
    **알 수 없어요. 확실한 건 "Base64 인코딩이 돼 있다"는 것뿐이에요.** 먼저 표준 Base64로 풀어 보고, 결과가 읽히면 단순 인코딩이에요. 결과가 바이트 쓰레기라면 그 안에 다른 층(알파벳 바꾸기, XOR, 진짜 암호화, 압축)이 있는 거예요. 결과물의 엔트로피와 매직 바이트를 확인해 다음 단계를 정해요. 겉모양이 Base64라는 건 "글자로 실어 보낼 수 있게 바꿨다"는 뜻일 뿐, 비밀성과는 상관없어요.

**문제 2. (base64url)** `base64 -d`로 풀다가 "invalid input"이 났어요. 값에 `_`와 `-`가 섞여 있고 길이가 4의 배수가 아니에요. 어떻게 해야 하나요?

??? success "정답과 해설"
    **base64url**&#8203;이에요(RFC 4648 5절). `tr '_-' '/+'`로 표준 알파벳으로 바꾸고, 길이가 4의 배수가 될 때까지 `=`를 붙인 뒤 풀어요. CyberChef의 From Base64에서 URL safe 알파벳을 고르는 방법도 있어요. 이건 암호화가 아니라 URL에 안전한 글자로 바꾼 인코딩일 뿐이에요.

**문제 3. (XOR)** 짧은 키로 XOR한 값을 한 바이트 키 무차별 대입으로 풀었더니, 몇 글자 건너 하나씩만 읽을 만한 글자가 나왔어요. 무엇을 알 수 있고, 다음엔 뭘 하나요?

??? success "정답과 해설"
    읽히는 글자의 **간격이 키 길이**&#8203;예요(4글자마다 맞으면 키는 4바이트). 다음엔 **아는 평문**&#8203;을 찾아요. 프로토콜의 고정 머리, 악성코드의 형식 문자열(이번 실습의 `beat=`), 파일 매직 바이트(`MZ`, `PK`, `%PDF`) 등이에요. 암호문과 평문을 XOR하면 키스트림이 나오고, 반복 키라면 그 키로 나머지 메시지도 모두 풀려요.

**문제 4. (엔트로피)** 의심 파일의 엔트로피가 7.98이에요. 암호화됐다고 보고해도 될까요?

??? success "정답과 해설"
    **아직 안 돼요.** **압축된 데이터도 엔트로피가 8에 가까워요.** 먼저 매직 바이트(gzip `1f 8b`, zip `PK\x03\x04`, zlib `78 9c`/`78 da`, 7z `37 7a bc af`)를 확인하고 압축 해제를 시도해요. 그래도 아무 구조가 없으면 암호화일 가능성이 높다고 "추정"으로 적어요. 엔트로피는 판단을 돕는 지표이지 결론이 아니에요.

**문제 5. (전방 비밀성)** 피해 웹 서버의 TLS 개인키를 받았어요. 이걸 Wireshark에 넣으면 지난주 녹화해 둔 HTTPS 트래픽을 모두 볼 수 있나요?

??? success "정답과 해설"
    **대부분 못 봐요.** 개인키로 풀 수 있는 건 **RSA 키 전송**&#8203;을 쓴 TLS 1.2 이하 연결뿐이에요. ECDHE(전방 비밀성)를 쓴 연결, 그리고 **TLS 1.3 연결 전부**&#8203;는 세션 키가 회선에 실리지 않고 서버 개인키는 서명에만 쓰여서, 개인키가 있어도 풀 수 없어요. 앞으로의 트래픽을 보려면 키 기록(SSLKEYLOGFILE, 서버·로드밸런서의 키 기록)이나 TLS 가로채기 같은 방법을 **미리** 마련해야 해요(5.4강, 5.7강).

**문제 6. (ECB)** 암호화된 파일을 16바이트씩 보니 같은 덩어리가 여러 번 반복돼요. 무엇을 의심할 수 있나요?

??? success "정답과 해설"
    **ECB 모드**&#8203;로 암호화했을 가능성이에요. ECB는 같은 평문 블록을 늘 같은 암호문 블록으로 바꾸기 때문에, 평문의 반복(0으로 채운 영역, 같은 레코드 머리 등)이 암호문에 그대로 드러나요. 키 없이 내용을 읽을 수는 없지만, 평문의 구조(어디가 반복되는지, 레코드 크기)를 짐작하는 데 쓸 수 있어요. 공격자가 만든 도구라면 다른 허점(고정 키, 키 하드코딩)도 함께 있을 가능성이 높아요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: 파이썬 3.13, cryptography 50.0.1, OpenSSL 3.0.13, GNU coreutils 9.4. 실행 결과는 2026-12-14 오전(KST)에 얻었습니다.
- S. Josefsson, [RFC 4648 — The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648)(4절 표준 알파벳, 5절 base64url, 3.2절 패딩). 확인: 2026-12-14.
- A. Popov, [RFC 7465 — Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465). 확인: 2026-12-14.
- E. Rescorla, [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)(정적 RSA·DH 제거, 1.2절). 확인: 2026-12-14.
- D. Adrian 외, [Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice](https://weakdh.org/)(Logjam, 2015). 확인: 2026-12-14.
- Microsoft Tech Community, [Browsers and Post-Quantum Cryptography](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454)(브라우저별 X25519MLKEM768 기본 적용 버전, 2026년 12월). 확인: 2026-12-14.
- 이 시리즈의 [1.14강](../part-1/working-environment-tips.md)(CyberChef), [4.2강](../part-4/smtp-dialogue.md)(MIME과 Base64), [4.6강](../part-4/wireless-frames.md)(WPA2 키 유도).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 데이터는 이 페이지의 스크립트로 직접 만들었고, 분석 결과는 이 환경에서 직접 실행해 얻었습니다. 사례와 이름, 주소, 도메인은 가상입니다.
