---
title: "시그니처 경보와 이상 징후 경보 — 각각이 말하는 것, 이상 징후가 오탐을 더 많이 내는 이유, 둘에 맞춘 업무 흐름 설계, 이벤트에서 사건까지의 흐름"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - detection
  - triage
  - ids
---

# 시그니처 경보와 이상 징후 경보 — 각각이 말하는 것, 이상 징후가 오탐을 더 많이 내는 이유, 둘에 맞춘 업무 흐름 설계, 이벤트에서 사건까지의 흐름 { #signatures-anomalies-workflow }

!!! abstract "이 페이지에서 다루는 것"
    앞 페이지에서는 이벤트를 깔때기 아래 분류 대기열까지 따라갔습니다. 이 페이지는 그 대기열의 어떤 경보든 분석가가 가장 먼저 던져야 할 질문을 다룹니다. <strong>"내가 보고 있는 건 어떤 종류의 경보인가?"</strong> 크게 두 종류가 있습니다. <strong>알려진 악성 시그니처(Known-Bad Signature)</strong> 경보는 "알려진 공격처럼 보이는 일이 일어났다"고 말합니다. 여러분의 일은 탐지가 맞았는지 확인하는 것입니다. <strong>이상 징후 기반(Anomaly-Based)</strong> 경보는 "여기서 평소와 다른 일이 일어났지만, 꼭 나쁜 건 아니다"라고 말합니다. 여러분의 일은 두 배입니다. 정말 평소와 다른지 확인하고, *그리고* 악성인지 판단해야 합니다. Suricata 시그니처를 직접 쓰고 한 줄씩 설명하고, 기준선과 가상 숫자를 넣은 이상 징후 규칙 두 개를 의사 논리로 쓰고, 이상 징후 규칙이 왜 오탐을 더 많이 내는지(이상도 대 악성도 그림과 한 달치 가상 결과 집계), 그래도 왜 돌릴 가치가 있는지(제로데이, 시그니처 없는 공격자), 보강과 상관 분석이 어떻게 이상 징후를 높은 정확도로 끌어올리는지 봅니다. 그다음 두 종류에 맞춘 <strong>업무 흐름 설계</strong> — 우선순위, 이상 징후용 별도 경로나 모아서 처리하기, 위험 점수를 계산해 보는 위험 기반 경보 — 를 다루고, IDS 규칙 이름 열 개를 두 진영으로 나누는 연습(Log4Shell, JA3/JA4, curl 사용자 에이전트, IRC 설명 포함), 튜닝을 위해 모든 경보를 추적하는 것까지 포함한 이벤트에서 사건까지의 <strong>큰 흐름</strong>, 그리고 섹션 정리가 이어집니다. 2026년 관점에서는 내장 UEBA와 위험 기반 경보, Sigma 상관 규칙, 가치를 잃은 JA3, ML·AI 이상 탐지, ATT&CK v19/v20을 다룹니다.

!!! note "표기"
    **[보충]** = 꼭 알아야 할 실무 보충, **[정정]** = 흔히 잘못 알려진 내용 정정, **[변경됨]**/**[주의]** = 최근 바뀐 점과 옛 방식대로 하면 위험한 점. 회사 이름, 호스트 이름, 사용자 이름, 도메인(모두 `.example`), IP(문서용·사설 대역), 규칙 이름과 ID, 악성코드 계열 이름, 용량, 시각, 건수는 설명용 가상 값입니다. 공개 도구, 제품, 표준, 취약점, 회사 이름은 그것이 무엇인지 설명하려고 쓴 것입니다. 실제로 쓰기 전에 최신 내용을 확인하세요.

## 한눈에 보는 핵심 8가지 { #key-points }

1. 어떤 경보든 처리하기 전에 <strong>"이건 어떤 종류의 경보인가?"</strong>를 물으세요. 알려진 악성 시그니처 일치인가, 이상 징후인가. 답에 따라 증명해야 할 것이 달라집니다.
2. <strong>시그니처</strong> 경보는 이미 공격에 속한다고 알려진 트래픽, URL, IP, 도메인, 파일, 행위와 일치한 것입니다. "*알려진 공격처럼 보인다*"로 읽으세요. 할 일: <strong>탐지가 맞았는지</strong>(진짜 양성) 아닌지(오탐) 확인.
3. <strong>이상 징후</strong> 경보는 *여러분 환경에서* 평소와 다르거나 달라야 할 일에 울립니다. 새 로그온 위치, 평소와 다른 프로토콜, 큰 업로드 같은 것이죠. "*평소와 다른 일이 있었지만 꼭 나쁜 건 아니다*"로 읽으세요. 할 일: <strong>이상 징후를 확인하고, 그다음 악성인지 판단</strong>.
4. 일반적으로 시그니처 경보가 <strong>진짜 양성일 가능성이 더 높고</strong>, 이상 징후 경보는 <strong>오탐을 더 많이 냅니다</strong>. 평소와 다른 일 중 상당수는 무해하기 때문입니다.
5. 그래도 이상 탐지는 제 몫을 합니다. 악성 활동은 거의 다 *어떤 식으로든* 평소와 다르기 때문에, 이상 징후는 이벤트의 바다를 걸러 주는 쓸모 있는 거름망입니다. 그리고 제로데이, 새 악성코드, 유효한 계정을 쓰는 공격자라면 <strong>이상 징후가 유일한 증거일 수도 있습니다</strong>.
6. 이상 징후 경보의 정확도를 높이는 가장 좋은 방법은 <strong>보강과 상관 분석</strong>입니다. 맥락(누구, 어떤 자산, 어떤 이력)을 더하고, 같은 호스트나 사용자의 다른 활동과 묶으세요.
7. 두 종류에 맞춰 업무 흐름을 짜세요. 대부분은 <strong>알려진 악성 먼저</strong>, 정확도 낮은 이상 징후는 별도 경로로 보내거나 (예를 들어 사용자나 호스트별로) <strong>모아 두었다가</strong> 임계값을 넘으면 처리, 보강·상관 분석된 이상 징후는 일반 경로로.
8. 전체 흐름: 이벤트 → 경보 → 정확도 높은 경보는 바로 사건으로, 낮은 경보는 먼저 보강과 상관 분석을 거침 — 그리고 시끄러운 규칙을 찾아 정기적으로 튜닝할 수 있게 <strong>울리는 모든 경보를 추적</strong>.

## SOC에서 왜 중요한가 { #why }

두 분석가가 "사용자가 새 국가에서 로그인함" 경보를 봅니다. 한 사람은 IP가 호텔 것이고 사용자가 출장 중이라 30초 만에 닫고, 다른 사람은 40분 동안 타임라인을 만듭니다. 둘 다 타당합니다 — 그게 어떤 종류의 경보인지 안다면요. 무해한 이상 징후에 *제대로* 울린 이상 징후 경보는 고장 난 규칙이 아닙니다. 그걸 고장 난 규칙처럼(또는 "반드시" 나쁜 시그니처 탐지처럼) 다루면 시간을 버리거나, 더 나쁘게는 틀린 결론에 닿습니다.

종류를 알면 SOC가 대기열을 설계하는 방식도 바뀝니다. 이상 징후 경보를 시그니처 경보와 섞어서 똑같이 줄 세우면 정확도 낮은 항목이 대기열을 덮고, 확인된 악성코드 경보가 "평소와 다름" 40개 뒤에서 기다립니다. 반대로 이상 징후를 아무도 안 읽는 별도 대기열에 던져 넣으면, 실력 있는 침입자의 유일한 흔적을 잃습니다. 업무 흐름은 경보에 맞아야 합니다.

## 두 종류의 경보 { #two-types }

먼저 비유. 경찰은 두 종류의 정보로 일합니다. <strong>수배 전단</strong>은 범죄를 저지른 것으로 알려진 특정 인물을 보여 줍니다. 경찰관이 눈앞의 사람이 전단과 일치한다고 확신한다면, 분명히 뭔가 잘못된 겁니다. <strong>자율 방범대의 신고</strong>는 "새벽 3시에 12번지 앞에 처음 보는 승합차가 서 있어요" 같은 것입니다. 정말 평소와 다르지만, 긴급 출동한 배관공일 수도 있습니다. 수배 전단이 시그니처, 방범대 신고가 이상 징후입니다. 경찰관이 할 일도 다릅니다. 전단이라면 *정말 그 사람인지 확인*, 신고라면 *정말 평소와 다른 차인지 확인한 다음 왜 거기 있는지 알아내기*.

| | 알려진 악성 시그니처 경보 | 이상 징후 기반 경보 |
| --- | --- | --- |
| <strong>무엇으로 만드나</strong> | 악성으로 알려진 것의 목록이나 설명: 트래픽 속 내용 패턴, URL, IP, 도메인, 파일 해시, 알려진 행위 | 여러분 환경에서 무엇이 정상인지, 또는 정상이어야 하는지에 대한 모델 |
| <strong>예</strong> | 알려진 악성코드 다운로드, 알려진 악성 도메인 접속, 특정 취약점 공격과 일치하는 요청 | 사용자가 새 PC나 예상 밖 위치에서 로그인, 포트에 맞지 않는 프로토콜, 예상 밖 위치로 옮겨진 실행 파일, 큰 파일 업로드 |
| <strong>말하는 것</strong> | "알려진 공격처럼 보이는 일이 일어났다" | "여기서 평소와 다른 일이 일어났다 — 꼭 나쁜 건 아니다" |
| <strong>분석가의 행동</strong> | 탐지가 맞았는지 오탐인지 <strong>확인</strong> | <strong>조사</strong>: 이상 징후를 확인하고 *그리고* 악성인지 판단 |
| <strong>보통의 정확도</strong> | 높은 편 | 낮은 편(보강이나 상관 분석이 없으면) |
| <strong>사각지대</strong> | 새로운 것 전부: 시그니처가 없으면 경보도 없음 | 정상처럼 보이는 공격, 시끄러운 환경 |

### 시그니처의 모습: Suricata 규칙을 한 줄씩 { #signature-rule }

Corvel의 위협 인텔리전스 팀이 가상의 로더 계열 "GreyFinch"에 대한 보고서를 갖고 있습니다. 감염된 호스트는 아주 독특한 HTTP 요청으로 명령·제어(C2) 서버에 체크인합니다. 탐지 엔지니어가 이 규칙을 씁니다(읽기 쉽게 여러 줄로 나눴지만, 규칙 파일에서는 한 줄입니다).

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (
    msg:"LOCAL MALWARE GreyFinch loader C2 check-in";
    flow:established,to_server;
    http.method; content:"POST";
    http.uri; content:"/gate/v2/checkin.php"; endswith;
    http.user_agent; content:"GFUpdater/"; startswith;
    classtype:trojan-activity;
    reference:url,intel.corvel.example/reports/2026-118;
    sid:1000231; rev:1;
    metadata:created_at 2026_11_30, confidence high;
)
```

한 줄씩 봅니다.

- <strong>`alert http $HOME_NET any -> $EXTERNAL_NET any`</strong> — 규칙 머리. `alert`는 동작(경보를 올림. IPS라면 `drop`을 쓸 수 있음). `http`는 포트와 상관없이 Suricata가 HTTP로 알아본 트래픽에서 규칙을 돌린다는 뜻. `$HOME_NET any -> $EXTERNAL_NET any`는 "우리 네트워크의 아무 포트에서 바깥의 아무 포트로" — Suricata 설정에 정한 변수라서, 규칙은 *우리* 호스트가 *밖으로* 말할 때만 울립니다.
- <strong>`msg:"LOCAL MALWARE GreyFinch loader C2 check-in";`</strong> — 경보에 나타나는 문구. 좋은 메시지는 계열과 단계를 밝혀서, 대기열을 읽는 분석가가 무엇을 주장하는지 알게 합니다.
- <strong>`flow:established,to_server;`</strong> — 연결이 맺어진 TCP에서, 클라이언트 → 서버 방향만 봄. 반쯤 열린 스캔이나 서버 응답에 걸리지 않게 합니다.
- <strong>`http.method; content:"POST";`</strong> — *스티키 버퍼*(`http.method`)가 Suricata에게 어디를 볼지 알려 주고, `content`가 찾을 바이트를 줍니다. 메서드가 `POST`여야 합니다.
- <strong>`http.uri; content:"/gate/v2/checkin.php"; endswith;`</strong> — URI가 이 경로로 끝나야 합니다.
- <strong>`http.user_agent; content:"GFUpdater/"; startswith;`</strong> — `User-Agent` 헤더가 `GFUpdater/`로 시작해야 합니다. 세 가지(메서드, 경로, 사용자 에이전트)를 동시에 요구하는 것이 규칙을 <strong>구체적으로</strong> 만듭니다. 아무 웹사이트가 셋 다 맞을 가능성은 아주 낮죠.
- <strong>`classtype:trojan-activity;`</strong> — 분류. 경보에 보이는 기본 우선순위를 정합니다.
- <strong>`reference:url,...;`</strong> — 분석가가 이 규칙이 왜 있는지 읽을 수 있는 곳.
- <strong>`sid:1000231; rev:1;`</strong> — 고유 시그니처 ID(로컬 범위)와 개정 번호.
- <strong>`metadata:...;`</strong> — 자유 형식 태그. 많은 SOC가 여기에 작성일, 신뢰도, ATT&CK 매핑을 적습니다.

규칙이 울리면 EVE JSON 경보는 이렇게 생깁니다(핵심 필드).

```json
{"timestamp":"2026-12-03T10:41:07.311204+0000","event_type":"alert",
 "src_ip":"10.10.18.27","src_port":50122,"dest_ip":"203.0.113.211","dest_port":80,
 "alert":{"signature_id":1000231,"rev":1,"signature":"LOCAL MALWARE GreyFinch loader C2 check-in",
          "category":"A Network Trojan was detected","severity":1},
 "http":{"hostname":"cdn-sync.tallow-media.example","url":"/gate/v2/checkin.php",
         "http_user_agent":"GFUpdater/3.1","http_method":"POST","status":200,"length":64}}
```

<strong>시그니처</strong> 경보에서 분석가의 일은 *확인*입니다. 규칙이 원래 노린 것에 걸렸나? `http` 블록을 보고(세 조건이 정말 다 있나?), 응답을 보고(`status: 200`, 64바이트 응답 — 서버가 대답했음), 호스트를 봅니다(`10.10.18.27`: 이 요청을 만드는 엔드포인트 프로세스가 있나?). 그렇다면 진짜 양성입니다. 감염된 호스트가 조종 서버와 통신하고 있는 것이고, ATT&CK <strong>T1071.001</strong>(Application Layer Protocol: Web Protocols)입니다. 만약 그 "일치"가 보안 벤더의 샌드박스가 샘플을 재생한 것이었거나 연구자의 실험실 VLAN에서 나온 것이라면, *이 환경에서는* 오탐이고 규칙이나 `$HOME_NET` 정의를 조금 고쳐야 할 수 있습니다.

### 이상 징후의 모습: 의사 논리로 쓴 규칙 두 개 { #anomaly-rules }

이상 징후 규칙은 공격을 설명하지 않습니다. <strong>정상</strong>을 설명하고, 거기서 벗어나면 경보를 냅니다. 전형적인 모양 두 가지를 의사 논리로 써 봅니다(어떤 제품의 언어도 아님).

<strong>이상 징후 1 — 새 국가에서의 첫 로그인("새 값(New-Term)" 규칙):</strong>

```text
for each successful sign-in (cloud identity log or VPN):
    countries_seen = distinct(geo.country) for this user over the last 90 days
    if geo.country not in countries_seen:
        alert "First sign-in from new country" (user, country, IP, device, MFA result)
```

한 줄씩: 성공한 로그인(클라우드 아이덴티티 로그나 VPN)마다, 이 사용자가 지난 90일 동안 로그인한 국가 목록을 찾습니다(이것이 <strong>기준선(Baseline)</strong>). 오늘의 국가가 그 목록에 없으면 경보. 경보에는 분석가에게 필요할 맥락 — 사용자, 국가, IP, 장비, 다중 인증(MFA) 통과 여부 — 이 실립니다.

<strong>이상 징후 2 — 호스트의 평소와 다른 업로드 양(통계적 임계값):</strong>

```text
for each internal host, every hour:
    baseline_mean, baseline_sd = mean and standard deviation of hourly outbound bytes
                                 for this host, same hour of day, over the last 30 days
    threshold = baseline_mean + 3 * baseline_sd
    if outbound_bytes_this_hour > threshold and outbound_bytes_this_hour > 200 MB:
        alert "Unusual outbound volume" (host, bytes, top destinations)
```

한 줄씩: 내부 호스트마다 매시간, 지난 30일 동안 같은 시간대의 시간당 외부 전송 바이트로 평균과 표준편차를 구하고, 임계값을 "평균 + 표준편차 × 3"으로 둡니다. 이번 시간의 전송량이 임계값보다 크고 200 MB보다도 크면, 호스트, 바이트, 주요 목적지를 담아 경보. 파일 서버 `SRV-FS-02`의 14:00–15:00에 숫자를 넣어 보면:

| | 값 |
| --- | --- |
| 기준선 평균(지난 30일의 14시대) | 180 MB |
| 기준선 표준편차 | 60 MB |
| 임계값 = 180 + 3 × 60 | 360 MB |
| 이번 시간 실제 외부 전송량 | 2.4 GB |
| 경보? | 예 — 평균의 약 13배 |

"평균보다 표준편차 3배 위"는 흔한 경험칙입니다. 고르게 분포한 데이터라면 정상적인 시간 중 아주 일부만 이걸 넘습니다. `> 200 MB`라는 추가 조건은 기준선이 거의 0인 호스트에서 규칙이 울리지 않게 막습니다(그런 호스트에서는 5 MB 업로드도 "표준편차 40배"가 되지만 아무 의미가 없으니까요).

이제 중요한 부분: <strong>규칙은 어느 쪽이든 맞았습니다.</strong> 호스트는 정말로 2.4 GB를 보냈고, 이상 징후는 진짜입니다. 그게 *악성*인지는 별개의 질문입니다.

- <strong>무해한 결과:</strong> 백업 팀이 이번 주부터 `SRV-FS-02`의 외부 백업 시간을 02:00에서 14:00으로 옮겼고, 목적지는 백업 업체의 알려진 IP 대역이고, 변경 티켓도 있습니다. 진짜 이상 징후지만 공격은 아닙니다. (규칙은 맞았고, *기준선*이 낡은 것입니다.)
- <strong>악성 결과:</strong> 목적지는 Corvel에서 아무도 쓰지 않는 클라우드 저장소 서비스이고, 업로드는 이상한 시각에 서비스 계정이 실행한 `rclone.exe`가 했고, 한 시간 전 EDR이 이 서버에서 자격 증명 덤프를 잡았습니다. 이건 유출입니다 — ATT&CK <strong>T1567.002</strong>(Exfiltration Over Web Service: Exfiltration to Cloud Storage).

이것이 이상 징후 경보의 두 겹 일입니다. <strong>(1) 이상 징후를 확인</strong>(측정이 진짜인가, 기준선이 타당한가?)하고 <strong>(2) 악성인지 판단</strong>(무엇이 이걸 설명하나?)합니다.

## 이상 징후 대 시그니처: 이상 징후가 오탐을 더 많이 내는 이유 { #anomaly-vs-signature }

환경 속 모든 이벤트를 그래프 위에 놓는다고 상상해 보세요. 가로축은 얼마나 <strong>평소와 다른가(Anomaly Score)</strong>, 세로축은 얼마나 <strong>악성인가(Maliciousness)</strong>.

```text
  Maliciousness
       ^
  high |   [ evil but normal-looking ]   |   [ evil AND anomalous ]
       |     (should be ~empty — but     |     the target: true positives
       |      only if you can see the    |
       |      right data)                |
       +---------------------------------+----------------------------------
  low  |   [ neither ]                   |   [ anomalous but harmless ]
       |     the vast majority of        |     false positives for
       |     events                      |     anomaly rules
       +---------------------------------+----------------------------------> Anomaly score
                    normal                               unusual
                                         ^
                                         anomaly rules alert on everything to the right of this line
```

네 칸을 풀어 보면: 왼쪽 위는 "악성이지만 정상처럼 보임"(거의 비어 있어야 하지만, 올바른 데이터를 볼 수 있을 때만), 오른쪽 위는 "악성이면서 평소와 다름"(목표, 진짜 양성), 왼쪽 아래는 "둘 다 아님"(이벤트의 대부분), 오른쪽 아래는 "평소와 다르지만 무해함"(이상 징후 규칙의 오탐). 이상 징후 규칙은 임계값 <strong>오른쪽의 모든 것</strong>에 경보를 냅니다. 오른쪽 위(원하는 것)와 오른쪽 아래(백업, 신입 직원, 출장자, 새 애플리케이션 같은 평소와 다르지만 무해한 것) 둘 다요. 보통 오른쪽 아래 칸이 오른쪽 위 칸보다 훨씬 크기 때문에, 이상 징후 규칙은 오탐을 더 많이 냅니다.

그런데 왜 쓸까요? 대체로 맞는 가정 하나 때문입니다. <strong>악성 활동은 어떤 식으로든 평소와 다르다.</strong> 침입자는 이상한 시각에, 이상한 곳에서 로그온하고, 그 사용자가 한 번도 실행한 적 없는 명령을 실행하고, 아무도 통신하지 않는 목적지와 통신합니다. 그러니 왼쪽 위 칸 — 악성인데 완벽히 정상처럼 보이는 것 — 은 거의 비어 있어야 합니다. 통계적으로 말하면 평소와 다름과 악성은 <strong>약하게 상관되어(Weakly Correlated)</strong> 있습니다. 어떤 이벤트가 평소와 다르다는 걸 알면 나쁠 가능성이 올라갑니다. 평소와 다른 이벤트 대부분이 괜찮은데도요. 그래서 이상 탐지는 <strong>잡음을 줄이는 도구</strong>입니다. 공격을 직접 찾는 게 아니라, 수십억 개의 이벤트를 들여다볼 가치가 가장 큰 수천 개로 줄여 줍니다.

**[정정]** "모든 악성 활동은 평소와 다르다"는 <strong>그것이 평소와 다른 차원을 볼 수 있을 때만</strong> 참입니다. 훔친 계정으로, 사용자의 집이 있는 도시의 VPN 출구에서, 근무 시간에, 기본 내장 도구만으로(Living off the Land) 움직이는 공격자는 여러분이 모으는 모든 데이터 소스에서 정상처럼 보일 수 있습니다. 모으지 않는 소스에서만 평소와 다를 수 있죠(예를 들어 사용자 본인의 일정, 또는 그 계정이 두 장비에서 동시에 인증했다는 사실). 왼쪽 위 칸은 이론적으로 비어 있지만, 현실에서는 데이터나 기준선이 없어서 못 보는 공격들이 들어 있습니다.

### 숫자로 본 한 달의 결과 { #outcomes }

Corvel은 11월 한 달 동안 규칙들의 결과를 집계합니다(가상 숫자).

| 규칙 | 종류 | 경보 | 진짜 양성 | 오탐 | 정밀도(진짜 양성 ÷ 경보) |
| --- | --- | --- | --- | --- | --- |
| GreyFinch C2 체크인 | 시그니처 | 14 | 12 | 2(샌드박스 VLAN) | 86% |
| 알려진 악성 도메인 조회(위협 인텔리전스 목록) | 시그니처 | 96 | 41 | 55(낡은 목록 항목, 공유 호스팅) | 43% |
| 새 국가에서의 첫 로그인 | 이상 징후 | 410 | 3 | 407(출장, 모바일 로밍, VPN 출구) | 0.7% |
| 평소와 다른 외부 전송량 | 이상 징후 | 62 | 1 | 61(백업, 영상 업로드, 패치) | 1.6% |
| 새 국가 **그리고** MFA 푸시 두 번 거부 **그리고** 1시간 안 새 받은편지함 규칙 | 상관된 이상 징후 | 3 | 3 | 0 | 100% |

눈에 띄는 것이 세 가지입니다. 첫째, <strong>시그니처라고 자동으로 깨끗하지 않습니다.</strong> 낡은 항목이 있는 위협 인텔리전스 목록은 잘 만든 행위 규칙보다 시끄러울 수 있습니다. 둘째, 단순한 이상 징후 규칙은 정밀도가 아주 낮지만 — 경보 410개 중 진짜 사고 3건 — 그 3건은 <strong>어떤 시그니처도 잡지 못한 계정 탈취</strong>였습니다. 셋째, 마지막 줄. 같은 "새 국가" 이상 징후가 같은 사용자의 다른 평소와 다른 이벤트와 <strong>상관 분석되자</strong> 완벽하게 정밀해졌습니다.

## 이상 징후 정확도 올리기: 보강과 상관 분석 { #fidelity }

이상 징후 경보를 개선하는 가장 좋은 방법은, 맥락을 더하거나 같은 호스트·사용자의 다른 활동과 묶어서 합친 그림이 무해하다고 보기 어려워질 때까지 만드는 것입니다.

실제 예제 — `c.marsh`(재무 이사)의 "새 국가에서의 첫 로그인" 경보:

```text
Alert:       First sign-in from new country   user=c.marsh   country=NL   ip=198.51.100.230
Enrichment:  ip=198.51.100.230 -> hosting provider ASN, not a residential or mobile network
             HR/travel calendar: c.marsh in office (Brisbane) today
             device: "Unknown browser on Linux" (user normally uses a managed Windows laptop)
Correlation: 07:05 MFA push denied   07:07 MFA push denied   07:12 MFA push approved   (same user)
             07:31 new inbox rule "Archive" -> move messages containing "invoice", "payment" to RSS Feeds folder
```

단계별로 읽어 봅니다. 이상 징후 하나(새 국가)만으로는 약합니다. <strong>보강</strong>이 더해 주는 것: IP가 호스팅 업체 대역에 있다(공격자는 서버와 프록시를 빌립니다. 진짜 출장자는 대부분 호텔, 모바일, 가정 네트워크로 보입니다), 그는 오늘 다른 대륙의 사무실에 있다, 장비가 낯설다. <strong>상관 분석</strong>이 더해 주는 것: MFA 푸시 두 번 거부 뒤 한 번 승인 — MFA 피로 공격(MFA Fatigue)의 신호입니다(ATT&CK <strong>T1621</strong>, Multi-Factor Authentication Request Generation). 그다음 결제 관련 메일을 숨기는 받은편지함 규칙(<strong>T1564.008</strong>, Hide Artifacts: Email Hiding Rules) — 비즈니스 이메일 침해(BEC)의 전형적인 준비 단계입니다. 합치면 정확도 높은 계정 탈취 경보(<strong>T1078.004</strong>, Valid Accounts: Cloud Accounts)가 됩니다. 이상 징후가 문을 열었고, 맥락과 상관 분석이 증명했습니다.

## 두 종류에 맞춘 업무 흐름 설계 { #workflow-design }

분류의 핵심은 가장 위험한 것부터 처리하는 것입니다. 두 종류의 경보는 이렇게 들어맞습니다.

```text
   Malicious-activity signature alerts  -->  more likely to be dangerous: addressed first in most cases
   Anomaly-based alerts                 -->  lower fidelity, more time per alert — but may catch unknown attack types
```

풀어 말하면: 악성 활동 시그니처 경보는 위험할 가능성이 더 높으니 대부분 먼저 처리하고, 이상 징후 기반 경보는 정확도가 낮고 경보당 시간이 더 들지만 알려지지 않은 공격을 잡을 수도 있습니다. SOC가 쓰는 실무 설계는 이렇습니다.

1. <strong>종류별 우선순위.</strong> 알려진 악성 시그니처 탐지(특히 중요한 자산에서)를 먼저 처리하고, 단순한 이상 징후는 보강으로 정확도가 높아지지 않는 한 그다음입니다.
2. <strong>정확도 낮은 이상 징후용 별도 경로.</strong> 자기만의 시간 목표(예: "교대 근무가 끝나기 전 검토")가 있는 대기열에 넣어 주 대기열을 막지 않게 합니다. 위험: 주인 없는 별도 대기열은 아무도 읽지 않는 대기열입니다. 담당자를 정하고 측정하세요.
3. <strong>경보 전에 모으기.</strong> 이상 징후마다 사람에게 보내지 말고 기록해 두었다가, 한 대상(사용자, 호스트)에 이상 징후가 충분히 쌓였을 때만 경보를 냅니다 — "활동이 임계값에 닿으면 처리한다". 이것이 <strong>위험 기반 경보(Risk-Based Alerting)</strong>의 생각입니다.
4. <strong>보강되거나 상관 분석된 이상 징후는 일반 경로로.</strong> 이상 징후가 정확도가 높아질 만큼 맥락을 갖추면(`c.marsh` 예제처럼) 시그니처 탐지처럼 다룹니다.

### 실제 예제: 위험 기반으로 모으기 { #risk-based }

이상 징후 규칙마다 경보를 내는 대신, 그 대상인 사용자나 호스트에 <strong>위험 점수</strong>를 더합니다. 대상의 24시간 이동 창 합계가 임계값(여기선 100)을 넘으면 경보 하나가 울립니다. 점수는 가상이고, 시간을 두고 튜닝합니다.

```text
on anomaly_event(entity, rule, base_score):
    score = base_score
    if entity.is_privileged:          score = score * 1.5
    if entity.asset_criticality == 2: score = score * 1.5
    add (entity, rule, score, time) to risk_index
    total = sum(score) for entity in risk_index over the last 24 hours
    distinct_rules = count(distinct rule) for entity over the last 24 hours
    if total >= 100 and distinct_rules >= 3:
        alert "Risk threshold exceeded" (entity, total, contributing events)
```

한 줄씩: 이상 징후마다 기본 점수가 있고, 특권 계정과 핵심 자산이면 곱절(×1.5)이 붙고, 모든 기여분이 저장되고, 규칙이 그 대상의 지난 24시간을 합산하고, 합계가 100을 넘고 <strong>그리고</strong> 서로 *다른* 규칙이 셋 이상 기여했을 때만 경보를 냅니다(시끄러운 규칙 하나가 혼자 반복해서 울리게 만들 수 없도록).

12월 3일 서비스 계정 `svc-backup`의 위험 이벤트:

| 시각 | 규칙(이상 징후) | 기본 | 곱 | 점수 | 누적 합계 |
| --- | --- | --- | --- | --- | --- |
| 03:12 | 서비스 계정의 대화형 로그온(4624, LogonType 10) | 20 | ×1.5 특권 | 30 | 30 |
| 03:15 | 이 계정에서 처음 보는 프로세스: `rclone.exe` | 20 | ×1.5 | 30 | 60 |
| 03:40 | `SRV-FS-02`의 평소와 다른 외부 전송량 | 25 | ×1.5 핵심 자산 | 37.5 | 97.5 |
| 03:41 | 처음 보는 클라우드 저장소 도메인으로 연결 | 15 | — | 15 | <strong>112.5 → 경보</strong> |

이 넷 중 어느 하나도 혼자서는 사람의 시간을 쓸 가치가 없었을 겁니다. 서비스 계정도 점검 중엔 대화형으로 로그온하기도 하고, 새 도구도 설치되고, 백업은 큽니다. 하지만 30분 안에, 특권 계정 하나가, 핵심 서버에서 함께 일어나면 앞뒤가 맞는 이야기가 됩니다. 서비스 계정의 대화형 사용(<strong>T1078.002</strong>, Valid Accounts: Domain Accounts), 데이터 전송 도구, 클라우드 저장소로의 큰 업로드(<strong>T1567.002</strong>). 정확도 낮은 경보 넷이 정확도 높은 경보 하나로 바뀝니다.

## 연습: 시그니처인가 이상 징후인가? IDS 규칙 이름 나누기 { #rule-names }

IDS 규칙 이름은 그 규칙이 어느 진영인지 알려 주는 경우가 많습니다. 공개 규칙 모음은 분류 접두어로 규칙을 묶습니다. 예를 들어 `MALWARE`, `EXPLOIT`, `PHISHING`(보통 알려진 악성)과 `POLICY`, `INFO`, `CHAT`(보통 "이게 있다", 즉 이상 징후나 정책). 그런 식의 규칙 이름 열 개입니다. 읽어 내려가기 전에 각각 정해 보세요. 알려진 악성인가, 이상 징후인가? 무엇부터 처리하겠습니까?

| # | 규칙 이름 |
| --- | --- |
| 1 | `EXPLOIT Apache Log4j JNDI lookup in HTTP header (CVE-2021-44228)` |
| 2 | `POLICY ZIP archive containing Windows executable in transit` |
| 3 | `POLICY curl User-Agent outbound` |
| 4 | `PHISHING Credential form posting to newly registered domain matching brand list` |
| 5 | `MALWARE JA4 fingerprint associated with known C2 framework default profile` |
| 6 | `POLICY TLS server certificate exchange on unusual port` |
| 7 | `MALWARE Known C2 framework HTTP response matching cloud-mail malleable profile` |
| 8 | `CHAT IRC JOIN command` |
| 9 | `POLICY PDF file containing JavaScript` |
| 10 | `MALWARE GreyFinch loader C2 check-in` |

답과 이유:

- <strong>알려진 악성 시그니처: 1, 4, 5, 7, 10.</strong> 각각 특정한 알려진 공격이나 도구를 설명합니다. <strong>1</strong> — Log4Shell. Log4j 로깅 라이브러리는 `${jndi:ldap://...}` 같은 공격자가 넣은 문자열을 기록할 때, 공격자 서버에서 코드를 가져와 실행해 버렸습니다. 규칙은 HTTP 헤더에서 그 조회 문자열을 찾습니다(ATT&CK <strong>T1190</strong>, Exploit Public-Facing Application). 무엇을 증명하는지 주의하세요. *시도*입니다 — 인터넷 전체를 훑는 스캔은 몇 년이 지난 지금도 이 문자열을 보냅니다. *성공*했는지는 대상이 취약한 Log4j를 돌렸는지, 그 뒤에 외부로 LDAP/RMI 연결을 만들었는지에 달렸습니다. <strong>4</strong> — 알려진 브랜드를 흉내 낸 자격 증명 수집 페이지(<strong>T1566.002</strong>, Phishing: Spearphishing Link, 자격 증명 탈취로 이어짐). <strong>5</strong> — TLS 클라이언트 지문(JA3의 후속인 JA4는 클라이언트가 TLS 연결을 시작하는 방식을 요약합니다)이 C2 프레임워크의 기본 프로필과 일치. 알려진 악성이지만, 정상 소프트웨어가 같은 지문을 가질 수 있어서 들리는 것보다 <strong>정확도가 낮습니다</strong>. <strong>7</strong> — 클라우드 메일 트래픽으로 위장한 C2 프레임워크의 응답 패턴(<strong>T1071.001</strong>, <strong>T1001.003</strong> Data Obfuscation: Protocol or Service Impersonation). <strong>10</strong> — 우리가 쓴 GreyFinch 규칙.
- <strong>이상 징후/정책: 2, 3, 6, 8, 9.</strong> 각각 "이게 있다"고 말할 뿐 "이건 공격이다"라고 말하지 않습니다. <strong>2</strong> — ZIP 안의 실행 파일은 흔한 악성코드 전달 방식이지만, 소프트웨어 업데이트도 그렇게 합니다. <strong>3</strong> — `curl`은 관리자와 스크립트가 매일 씁니다. 공격자도 도구를 내려받는 데 씁니다(<strong>T1105</strong>, Ingress Tool Transfer). <strong>6</strong> — 표준이 아닌 포트의 TLS는 C2일 수도(<strong>T1571</strong>, Non-Standard Port), 설정이 엉망인 애플리케이션일 수도 있습니다. <strong>8</strong> — IRC는 대부분의 회사에서 드물고 한때 봇넷의 전형적인 통로였으니 평소와 다르긴 하지만, 규칙은 "IRC가 있다"고만 말합니다. <strong>9</strong> — PDF 속 JavaScript는 익스플로잇일 수도, 날짜 선택기가 있는 양식일 수도 있습니다.

무엇부터? 알려진 악성 쪽을, 공격의 <strong>진행 정도</strong>로 줄 세웁니다. <strong>10</strong>과 <strong>7</strong>(감염된 호스트가 이미 조종 서버와 통신 중), 그다음 성공의 흔적이 있다면 <strong>1</strong>(웹 서버에서 나간 LDAP 연결이 보이면 치명적), 그다음 <strong>4</strong>(누군가 자격 증명을 제출했나?), 그다음 <strong>5</strong>. 정책 경보는 그 뒤입니다 — 보강이 끌어올리지 않는다면요. `curl`을 한 번도 안 쓰는 서버에서 `curl`이 새로 등록된 도메인의 실행 파일을 내려받는 것은 개발자 노트북의 `curl`과는 전혀 다른 경보입니다.

## 큰 흐름 { #high-level-workflow }

섹션 전체를 한데 모으면:

```text
            EVENTS
              |  analytic rules, signatures, anomaly models, security tools
              v
            ALERTS  ------------------------------------------------------------+
              |                                                                 |  every alert that fires is
     +--------+---------------------+                                           |  counted per rule:
     | high fidelity?               | low fidelity (most anomalies)             |  volume, TP rate, time to close
     | (strong signature, or        |                                           v
     |  enriched + correlated)      v                                    [ rule tracking ]
     |                    enrichment + correlation (context,                   -> regular tuning of
     |                    same host/user, risk aggregation)                       over-active rules
     |                              |
     |                     still suspicious? ----- no ---> close with a reason
     |                              | yes
     v                              v
   CASE in the incident management system  ->  investigate, scope, contain ("if it's an attack, make a case and investigate")
```

1. 일부 이벤트가 경보를 만듭니다.
2. <strong>정확도 높은 경보</strong> — 강한 시그니처, 또는 이미 보강·상관 분석된 이상 징후 — 는 (수동이든 자동이든) <strong>바로 사고 사건을 만들어도</strong> 될 만큼 좋을 수 있습니다.
3. 대부분의 이상 징후 규칙 같은 <strong>정확도 낮은 경보</strong>는 먼저 <strong>추가 맥락과 상관 분석</strong>을 거쳐 진짜인지 확인합니다. 이렇게 하면 오탐이 과정 아래쪽까지 흘러가지 않습니다. 아래로 갈수록 치우는 데 더 큰 수고가 듭니다(잘못 연 사건에는 기록, 통보, 공식 종결이 따라붙으니까요).
4. 경보가 공격이라면 <strong>사건을 만들고 조사합니다.</strong>
5. 그 내내 <strong>울리는 모든 경보를 추적합니다</strong> — 규칙마다 몇 번, 진짜 양성이 몇 번, 닫는 데 얼마나 걸렸는지 — 그래야 지나치게 활발한 규칙을 찾아 튜닝할 수 있습니다. 한 번 하고 끝나는 일이 아니라 정기적인 일입니다.

### 실제 예제: 튜닝 화면 { #tuning-view }

Corvel의 월간 규칙 보고서(가상):

| 규칙 | 울림 | 진짜 양성 | 닫는 데 걸린 시간(중앙값, 분) | 조치 |
| --- | --- | --- | --- | --- |
| 새 국가에서의 첫 로그인 | 410 | 3 | 6 | <strong>직접 경보를 멈추고 위험 점수로 공급</strong>(기본 25). 상관된 버전은 경보로 유지 |
| 알려진 악성 도메인 조회 | 96 | 41 | 9 | <strong>90일 넘은 위협 인텔리전스 항목 만료, 공유 호스팅 IP 일치 제외</strong> |
| 평소와 다른 외부 전송량 | 62 | 1 | 14 | <strong>백업 시간대를 위한 변경 일정 보강 추가, 백업 서버는 하한을 500 MB로</strong> |
| GreyFinch C2 체크인 | 14 | 12 | 22 | <strong>`$HOME_NET`에서 샌드박스 VLAN 제외</strong> |
| `POLICY curl User-Agent outbound` | 1,850 | 0 | 1 | <strong>경보로는 끄고, 서버에 한해 위험 이벤트로 유지</strong> |

튜닝 화면은 앞 페이지의 깔때기를 건강하게 유지하는 방법입니다. 변경 하나하나가 진짜 양성은 버리지 않고 오탐을 줄입니다. 이 과정 뒤쪽의 경보 튜닝 섹션에서 깊이 다룹니다.

## 섹션 정리 { #summary }

이 섹션은 분석가가 흔히 뭉개는 세 가지 — <strong>이벤트, 경보, 사고</strong> — 를 구분하고, 그 사이로 데이터를 따라갔습니다.

- <strong>이벤트 대 경보 대 사고:</strong> 관찰 가능한 일, 주목하라고 표시된 일부, 사람이 판단하는 확인된(또는 임박한) 정책 위반. 도구는 이 단어를 다르게 쓸 수 있습니다.
- <strong>도구 사이의 경보 흐름:</strong> 이벤트 로그는 파싱, 보강, 분석 규칙을 거쳐 SIEM에서 경보가 되고, 보안 도구의 경보 로그는 이미 경보인 채로 도착하며, 대부분의 SOC는 각 도구로 가는 링크를 단 통합 대기열 하나에서 분류합니다.
- <strong>경보 종류:</strong> <strong>시그니처/알려진 악성 목록 기반</strong>(탐지를 확인)과 <strong>이상 징후 기반</strong>(이상 징후를 확인한 다음 악성인지 판단) — 그리고 각각에 다가가는 방법.
- <strong>보강과 상관 분석</strong>은 쓸모 있는 이상 징후를 높은 정확도로 끌어올리고 오탐을 일찍 멈춰서 쓸데없는 일을 없앱니다.
- <strong>경보가 공격이라면, 사건을 만들고 조사하세요.</strong>

이 정의들과 이벤트·경보의 흐름을 이해했으니, 기초 파트는 이 정보와 그로부터 생기는 사고를 관리하는 도구로 넘어갑니다. <strong>사고 관리 시스템과 플레이북</strong>입니다.

## 2026년 관점 { #trends }

!!! success "[2026 현재] 지금도 유효"
    시그니처냐 이상 징후냐는 여전히 경보에 대해 던질 가장 쓸모 있는 첫 질문이고, 분석가의 두 가지 일(탐지 확인, 이상 징후 확인 후 악성 판단)도 그대로입니다. 시그니처는 여전히 정확도가 높은 편이고 새로운 것에 눈이 멀며, 이상 징후는 여전히 시그니처가 없는 것 — 계정 탈취, Living off the Land 활동, 새 악성코드 — 을 더 많은 오탐을 대가로 잡습니다. 보강과 상관 분석은 여전히 이상 징후 정확도를 올리는 주된 방법이고, "알려진 악성 먼저, 이상 징후는 모으거나 별도 경로로"는 여전히 좋은 기본값입니다. 규칙마다 양과 진짜 양성 비율을 추적하는 것은 여전히 튜닝의 바탕입니다.

!!! info "[변경됨] 바뀐 점"
    - **이상 탐지가 이제 플랫폼에 내장돼 있습니다.** 사용자·개체 행위 분석(UEBA)과 머신러닝 이상 탐지 작업이 주요 SIEM과 XDR 제품 안에 들어 있고(예: Microsoft Sentinel의 UEBA, Elastic의 ML 작업), 아이덴티티 플랫폼이 "위험한 로그인"을 스스로 표시합니다. 기준선을 손으로 만드는 SOC는 줄었고, 벤더의 모델이 무엇을 평소와 다르다고 부르는지 이해하고 의심해야 하는 SOC는 늘었습니다.
    - **위험 기반 경보가 주류가 됐습니다.** 정확도 낮은 탐지를 대상별 위험 점수로 모으고 합계로 경보를 내는 방식(Splunk의 위험 기반 경보, Elastic의 개체 위험 점수 같은)이 이제 이상 징후 양을 다루는 표준 방법입니다. 위에서 본 "임계값까지 모으기" 설계 그대로입니다.
    - **Sigma에 상관 규칙이 생겼습니다.** Sigma 명세(버전 2, 2024년)가 상관 규칙 — 여러 규칙에 걸친 이벤트 수, 값 개수, 시간 순서 — 을 추가해서, `c.marsh` 예제 같은 모으고 묶은 탐지를 벤더 중립 형식으로 나눌 수 있게 됐습니다.
    - **JA3는 가치를 많이 잃었습니다.** 주요 브라우저가 TLS 확장의 순서를 무작위로 바꾸기 시작한 뒤로(Chrome은 2023년부터) JA3 지문이 불안정해졌습니다. JA4(와 JA4+ 계열)는 해시할 것을 정렬하기 때문에, 이제 Zeek, Suricata, Security Onion 같은 도구에서 더 흔한 지문입니다. 어느 쪽이든 지문 일치는 중간 정확도의 시그니처로 다루세요.
    - **AI가 양쪽을 다 바꿨습니다.** 벤더는 오탐을 줄인다는 AI·"에이전트형" 탐지를 내세우고, 공격자는 AI로 더 다양한 피싱을 만들고 도구를 바꿔 가며 정확히 일치해야 하는 시그니처를 약하게 만듭니다. 어느 쪽도 지금 보는 경보가 어떤 종류인지 알아야 할 필요를 없애지 못합니다.
    - **ATT&CK는 계속 움직입니다.** 버전 19(2026년 4월)가 Defense Evasion을 Stealth와 Defense Impairment로 나누고 일부 기법 ID를 교체했고, 현재는 v20(2026년 10월)입니다. ATT&CK ID를 담은 규칙 메타데이터는 주기적으로 검토해야 합니다. 이 페이지에 나온 기법들은 영향을 받지 않습니다.

!!! warning "[주의] 옛 방식대로 하면 틀리거나 위험한 것"
    - **시그니처 일치를 확인된 침해로 다루지 마세요.** Log4Shell 시그니처는 성공이 아니라 시도를 증명하고, 위협 인텔리전스 목록은 낡습니다. 모든 시그니처 탐지를 실제로 일어난 일과 대조해 확인하세요.
    - **무해했다고 이상 징후를 고장 난 규칙으로 다루지 마세요.** 무해한 활동에 제대로 울린 이상 징후는 예상된 일입니다. 기준선을 다듬거나 보강을 더하세요. 언젠가 계정 탈취를 잡을 규칙을 그냥 지우지 마세요.
    - **이상 징후를 주인 없는 대기열로 보내지 마세요.** 분리하거나 모은다면, 그 경로에 담당자, 시간 목표, 지표를 주세요.
    - **기준선을 맹신하지 마세요.** 침입자가 이미 있는 동안 배운 기준선은 그들의 활동을 정상으로 여깁니다. 기준선은 조직 개편, 새 애플리케이션, 바뀐 백업 시간 뒤에도 어긋납니다.
    - **벤더의 ML·AI 이상 점수를 블랙박스로 받아들이지 마세요.** 모델이 어떤 특징을 쓰는지 묻고, 여러분 환경에서의 오탐 비율을 확인하고, 확인용 원본 이벤트를 남겨 두세요.

## 확인 문제 { #quiz }

### 문제 1

각 경보가 시그니처 경보인지 이상 징후 경보인지, 닫거나 올리기 전에 무엇을 증명해야 하는지 말해 보세요. (a) "Known GreyFinch C2 check-in from 10.10.18.27", (b) "서비스 계정 `svc-sql`이 처음으로 대화형 로그온함", (c) 공개 웹 서버를 대상으로 한 "`EXPLOIT Log4j JNDI lookup in HTTP header`".

??? success "정답과 해설"
    (a) <strong>시그니처.</strong> 탐지가 맞는지 증명합니다. 요청이 규칙의 조건(메서드, 경로, 사용자 에이전트)을 정말 모두 만족하는지, 서버가 응답했는지, `10.10.18.27`의 엔드포인트 프로세스가 그 요청을 만들었는지 확인하고, 샌드박스나 실험실 호스트가 아닌지 배제합니다. 맞다면 진짜 양성 — 사건을 엽니다. (b) <strong>이상 징후</strong>(처음 보는 행위). 두 가지를 증명합니다. 이상 징후가 진짜인지(로그온이 정말 대화형 — LogonType 2나 10인 4624 — 이고 기준선 기간 중 정말 처음인지), 그다음 악성인지(관리자 워크스테이션에서, 변경 티켓이 있는 계획된 관리자 점검이었나 — 아니면 낯선 호스트에서 와서 낯선 명령이 뒤따랐나?). (c) <strong>시그니처</strong>지만 <strong>시도</strong>를 증명할 뿐입니다. 서버가 취약한 Log4j 버전을 돌리는지, 요청 뒤에 서버가 공격자가 넣은 주소로 외부 LDAP/RMI/DNS 연결을 만들었거나 이상한 자식 프로세스를 띄웠는지 확인해야 합니다. 취약한 구성 요소도 없고 콜백도 없으면 실패한 시도(기록하고, 필요하면 출발지 차단), 콜백이 있으면 성공했을 가능성이 높은 T1190 공격으로 치명적인 사건입니다.

### 문제 2

"평소와 다른 외부 전송량" 규칙이 지난달 경보 62개 중 진짜 양성 1개를 냈고, 분석가들이 끄자고 합니다. 끄는 것이 왜 실수일 수 있는지 설명하고, 가치를 지키면서 잡음을 줄이는 설계 변경 두 가지를 제안하세요.

??? success "정답과 해설"
    그 진짜 양성 하나가 그달 가장 중요한 탐지였을 수 있습니다. 유출에는 시그니처가 없어서 이상 징후가 유일한 증거인 경우가 많습니다. 그리고 백업에 울렸다고 규칙이 "틀린" 것도 아닙니다(이상 징후는 진짜니까요). 끄면 데이터 탈취가 보이지 않게 됩니다. 더 나은 설계: (1) <strong>보강</strong> — 경보를 변경 일정과 알려진 백업 목적지와 묶어서, 예정된 시간대에 알려진 백업 업체로 가는 경보는 억제하거나 낮추고, 백업 서버는 최소 용량을 높이고, (엔드포인트 데이터에서) 프로세스 이름을 더해 `rclone.exe`나 모르는 도구가 눈에 띄게 합니다. (2) <strong>모으기/상관 분석</strong> — 전송량 이상 징후만으로는 경보를 내지 말고 호스트와 계정의 <strong>위험 이벤트</strong>로 만들어, 시간 창 안에 다른 이상 징후(새 프로세스, 서비스 계정의 대화형 로그온, 새 클라우드 저장소 목적지, 앞선 EDR 경보)와 겹칠 때 경보를 냅니다. 그다음 새 버전의 정밀도를 추적해서 변경이 효과가 있었는지 확인합니다.

### 문제 3

"이상도 대 악성도" 그림을 자기 말로 설명하세요. "악성이지만 정상처럼 보이는" 칸이 왜 거의 비어 있어야 하고, 현실에서는 왜 그렇지 않은지, 그 칸에 들어갈 공격의 예를 하나 드세요.

??? success "정답과 해설"
    모든 이벤트를 두 축 위에 놓습니다. 얼마나 평소와 다른가, 얼마나 악성인가. 대부분의 이벤트는 정상이고 무해합니다. 이상 징후 규칙은 평소와 다른 쪽에 경보를 내서, 악성이면서 평소와 다른 이벤트(진짜 양성)와 무해하지만 평소와 다른 이벤트(오탐 — 보통 훨씬 많음)를 둘 다 잡습니다. 그래서 이상 징후 규칙이 더 시끄럽습니다. "악성이지만 정상처럼 보이는" 칸이 거의 비어 있어야 하는 이유는 공격자가 거의 언제나 정상 사용자나 시스템이 하지 않을 *무언가*를 하기 때문입니다 — 다른 시간, 장소, 도구, 목적지, 순서. 현실에서 비어 있지 않은 이유는 모으고 기준선을 만든 차원에서만 이상 징후를 볼 수 있기 때문입니다. 예: 재무 담당자의 훔친 세션 토큰을 가진 공격자가, 사용자가 사는 도시의 가정용 프록시를 거쳐, 근무 시간에, 사용자처럼 브라우저로 메일함을 읽는 경우 — 로그인 위치, 시간, 장비가 모두 정상입니다. 여러분에게 없을 수도 있는 데이터(서로 다른 네트워크에서의 동시 세션 두 개, 평소와 다른 메일함 읽기 양, 새 장비 지문에서 재사용된 토큰)가 있어야 평소와 다르게 보입니다. 교훈: 이상 탐지는 그 뒤에 있는 데이터와 기준선만큼만 좋습니다.

## 관련 레퍼런스 { #related }

- [이벤트·경보·사고 — 섹션 개요](index.md)
- [이벤트·경보·사고: 정의, 수집, 분류](event-alert-collection.md) — 앞 페이지
- [탐지 결과, 민감도와 특이도](../detection-fidelity/sensitivity-specificity.md) — 진짜·거짓 양성과 선을 어디에 그을지
- [규칙 논리 유형](../detection-rules/rule-logic-types.md) — 차단 목록, 임계값, 새 값, 순서 규칙 깊이 보기
- [로그 속성으로 경보하기](../detection-rules/alerting-methods-regex.md) — 위협 인텔리전스 일치, 메타데이터 분석, 머신러닝
- [Sigma로 탐지 규칙 나누기](../detection-rules/sigma-sharing.md) — 벤더 중립 형식으로 규칙 쓰기
- [나쁜 경보의 유형](../alert-tuning/poor-alert-types.md) — 정확도 낮은, 우선순위 낮은, 조치할 수 없는 경보와 고치는 법
- [TLS 지문과 TLS 1.3](../http-analysis/tls-fingerprints-tls13.md) — JA3와 JA4 깊이 보기
- [로그 보강](../detection-fidelity/log-enrichment.md) — 이상 징후 정확도를 올리는 맥락
