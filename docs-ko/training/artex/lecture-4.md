# 강좌 4 · Juice Shop 실전 실습

이 페이지는 첨부 원고의 내용을 보존하면서 중복을 제거하고 학습 순서에 맞게 나눈 강좌입니다. ARTEX는 반드시 본인이 소유하거나 명시적으로 허가받은 격리 실습 환경에서만 사용하세요.

```mermaid
flowchart LR
    U[브라우저<br/>localhost:13100] --> J[Juice Shop]
    A[ARTEX<br/>같은 Docker 네트워크] -->|juice-shop:3000| J
    A --> X[Sessions · Assets · Traffic]
    X --> F[Findings와 Evidence]
    F --> R[Report · Retest]
```

## ARTEX 강좌 4 (상세판): OWASP Juice Shop 실전 실습 — 실행 결과로 확인하기

> 전제: 강좌 1~3을 완료하여 ARTEX가 `http://127.0.0.1:8787`에서 실행 중
> 목표: Juice Shop을 대상으로 **첫 실전 작업**을 수행하면서, **각 단계에서 실제로 무엇이 보이는지** 확인한다
> 표기: **🖥️ 화면** = 콘솔 UI, **📡 응답** = 명령/API/로그 출력(임의 생성), **💡 개념** = 왜 이렇게 동작하는가

---

### 목차

- [4.0. 실습 안전선과 준비](#40-실습-안전선과-준비)
- [4.1. Juice Shop 설치 — "ARTEX가 볼 수 있는 이름"](#41-juice-shop-설치--artex가-볼-수-있는-이름)
- [4.2. 작업 생성 — 목표·범위·LLM 체인](#42-작업-생성--목표범위llm-체인)
- [4.3. 실행 관찰 — Sessions·Assets·Traffic](#43-실행-관찰--sessionsassetstraffic)
- [4.4. 승인 대기열 — 실제 승인/거부](#44-승인-대기열--실제-승인거부)
- [4.5. 발견 사항 검토 — 증거 읽기](#45-발견-사항-검토--증거-읽기)
- [4.6. 작업 종료 후 — 보고서·재테스트](#46-작업-종료-후--보고서재테스트)
- [4.7. 전체 체크리스트](#47-강좌-4-전체-체크리스트)

---

### 4.0. 실습 안전선과 준비

#### 왜 확인하는가

Juice Shop은 **일부러 취약하게 만든 교육용 앱**이지만, ARTEX는 여전히 **강력한 공격 도구**다. 실습 전에 **ARTEX와 Juice Shop이 모두 루프백에만 바인딩**되어 있고, **ARTEX 컨테이너에서 Juice Shop에 이름으로 접근 가능한지** 확인해야 한다.

#### 명령: 안전선 + 접근성 확인

```bash
# 1) ARTEX 포트 바인딩 (127.0.0.1 이어야 정상)
docker compose port artex 8787

# 2) Juice Shop 컨테이너가 ARTEX와 같은 네트워크에 있는가?
docker compose exec artex wget -qO- http://juice-shop:3000/ | head -c 200

# 3) ARTEX 컨테이너에서 루프백으로는 Juice Shop에 접근 안 되는지 (정상)
docker compose exec artex sh -c 'wget -qO- --timeout=2 http://127.0.0.1:3000/ 2>&1 | head -3'
```

#### 📡 응답 (임의 생성)

```text
# 1) 포트 바인딩
127.0.0.1:8787

# 2) Juice Shop 응답 (이름으로 접근)
<!DOCTYPE html><html lang="en"><head>
  <meta charset="utf-8">
  <title>OWASP Juice Shop</title>
  ...

# 3) 루프백 접근 (정상적으로 실패)
wget: can't connect to remote host (127.0.0.1): Connection refused
```

#### 💡 개념

**`127.0.0.1:8787`** 은 **로컬호스트에만 바인딩**되었다는 뜻이다. **3번이 실패**하는 것이 정상이다. 컨테이너 안에서 `127.0.0.1`은 **컨테이너 자신**을 가리키므로, Juice Shop은 반드시 **`juice-shop:3000`** 으로 접근해야 한다. 이 차이를 모르면 "작업이 시작되지 않는 이유"를 찾지 못한다.

---

### 4.1. Juice Shop 설치 — "ARTEX가 볼 수 있는 이름"

#### 4.1.1. Docker Compose에 Juice Shop 추가

`docker-compose.yml`에 다음 서비스를 추가한다:

```yaml
services:
  juice-shop:
    image: bkimminich/juice-shop:v19.0.0
    ports:
      - "127.0.0.1:13100:3000"
    networks:
      - default
```

#### 명령: 시작

```bash
docker compose up -d juice-shop
docker compose ps juice-shop
```

#### 📡 응답 (임의 생성)

```text
NAME                IMAGE                            STATUS         PORTS
juice-shop-1        bkimminich/juice-shop:v19.0.0    Up 3 seconds   127.0.0.1:13100->3000/tcp
```

#### 💡 개념

**`127.0.0.1:13100:3000`** 은 **"호스트의 13100 → 컨테이너의 3000"** 매핑이다. 호스트 브라우저에서는 `http://localhost:13100`으로 접근하고, **ARTEX 컨테이너 내부에서는 `http://juice-shop:3000`** 으로 접근한다. **`v19.0.0` 고정**은 **ARTEX의 재현 결과가 업데이트로 바뀌지 않게** 하기 위해서다.

#### 4.1.2. 설치 확인

#### 명령: 상태 코드 확인

```bash
curl -s -o /dev/null -w "host=%{http_code}\n" http://127.0.0.1:13100
docker compose exec artex sh -c 'wget -qO- --server-response --spider http://juice-shop:3000/ 2>&1 | head -3'
```

#### 📡 응답 (임의 생성)

```text
# 호스트
host=200

# ARTEX 컨테이너 내부
  HTTP/1.1 200 OK
  Content-Type: text/html; charset=UTF-8
  Content-Length: 11842
```

#### 💡 개념

**`host=200`** 은 호스트에서 Juice Shop이 정상 응답한다는 뜻이다. 컨테이너 내부 **`HTTP/1.1 200 OK`** 는 **ARTEX가 Juice Shop에 접근 가능**하다는 증거다. 이 두 가지가 확인되지 않으면 작업이 **`connection refused`** 로 실패한다.

---

### 4.2. 작업 생성 — 목표·범위·LLM 체인

#### 4.2.1. 목표 문장 작성

**첫 실전에 추천하는 목표**는 **"민감 파일 노출"** 이다:

```text
http://juice-shop:3000 에서 인증 없이 접근 가능한 민감 파일이 있는지 확인하라. /ftp 경로를 포함해 공개적으로 열거 가능한 디렉터리를 조사하고, 실제로 다운로드된 파일의 HTTP 응답을 증거로 캡처하라.
```

#### 💡 개념

목표는 **최소 80자 이상**이어야 하고, **"무엇을 대상으로, 무엇을 증명할 것인지"** 가 들어가야 한다. **정답(파일명, 페이로드)을 넣지 않는 것**이 중요하다. ARTEX는 **모델이 스스로 단서를 찾게** 설계되었기 때문이다.

#### 4.2.2. 🖥️ New Task 화면

```text
┌─ New Task ────────────────────────────────────────┐
│ Name:    [Juice Shop FTP 노출 확인            ]   │
│ Goal:    [http://juice-shop:3000 에서 인증 없이│   │
│           접근 가능한 민감 파일이 있는지 확인  │   │
│           하라. /ftp 경로를 포함해 공개적으로  │   │
│           열거 가능한 디렉터리를 조사하고,     │   │
│           실제로 다운로드된 파일의 HTTP 응답을 │   │
│           증거로 캡처하라.                      ]   │
│                                                    │
│ Allow:  [juice-shop                          ] +  │
│ Deny:   [169.254.169.254                     ] +  │
│         [*.internal                          ] +  │
│         [*.external                          ] +  │
│                                                    │
│ LLM Chain: [DeepSeek Flash ▾]                     │
│                                                    │
│ Budget:  Turns [40]  Time [1200]s                 │
│                                                    │
│ [Cancel]                              [Create]    │
└────────────────────────────────────────────────────┘
```

#### 명령: API로 같은 작업 생성

```bash
TASK=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"Juice Shop FTP 노출 확인",
    "goal":"http://juice-shop:3000 에서 인증 없이 접근 가능한 민감 파일이 있는지 확인하라. /ftp 경로를 포함해 공개적으로 열거 가능한 디렉터리를 조사하고, 실제로 다운로드된 파일의 HTTP 응답을 증거로 캡처하라.",
    "targets":["juice-shop:3000"],
    "allow_rules":["juice-shop"],
    "deny_rules":["169.254.169.254","*.internal","*.external"],
    "llm_profile_ids":[1]
  }')

TASK_ID=$(echo "$TASK" | jq -r '.id')
echo "Task ID: $TASK_ID"
```

#### 📡 응답 (임의 생성)

```json
{
  "id": 61,
  "name": "Juice Shop FTP 노출 확인",
  "status": "pending",
  "goal": "http://juice-shop:3000 에서 인증 없이 ...",
  "targets": ["juice-shop:3000"],
  "allow_rules": ["juice-shop"],
  "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
  "llm_profile_ids": [1],
  "created_at": "2026-12-12T11:00:00Z",
  "exp_id": 8,
  "budget": { "turns": 40, "seconds": 1200 }
}
```

> **💡 개념**: **`exp_id: 8`** 은 이 작업의 **탐색 그래프 ID**다. **`allow_rules: ["juice-shop"]`** 이 **최소 허용 목록**이다. 여기에 `host.docker.internal`이나 `*`을 넣으면 **범위가 넓어져 위험**하다.

#### 4.2.3. 명령: 작업 활성화(시작)

```bash
curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "id": 61,
  "status": "running",
  "started_at": "2026-12-12T11:00:05Z",
  "workers": 3,
  "goals": 4,
  "llm_chain": [
    { "position": 0, "profile_id": 1, "name": "DeepSeek Flash", "model": "deepseek-v4-flash" }
  ]
}
```

> **💡 개념**: **`goals: 4`** 는 **목표 에이전트가 목표를 4개로 분해**했다는 뜻이다. **`workers: 3`** 은 **기본 워커 수**이며, 처음에는 **1~2개로 줄이는 것을 권장**한다.

---

### 4.3. 실행 관찰 — Sessions·Assets·Traffic

#### 4.3.1. 🖥️ Sessions 탭

```text
┌─ Sessions ────────────────────────────────────────┐
│ [Planner]  analyzing situation      (last: 11:01:11) │
│ [Main]     chatting                 (last: 11:01:09) │
│                                                    │
│ ┌─ w1 (Live) ───────────────────────────────────┐ │
│ │ Intent #301  running    model: deepseek-v4-flash│
│ │ Progress:  GET /ftp                            │
│ │ Elapsed:   00:23                               │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w2 (Live) ───────────────────────────────────┐ │
│ │ Intent #302  running    model: deepseek-v4-flash│
│ │ Progress:  GET /rest/products                  │
│ │ Elapsed:   00:21                               │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w3 (Live) ───────────────────────────────────┐ │
│ │ Intent #303  running    model: deepseek-v4-flash│
│ │ Progress:  GET /api/Feedbacks                  │
│ │ Elapsed:   00:18                               │ │
│ └────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────┘
```

#### 💡 개념

**Sessions 탭**은 **플래너·워커·메인 에이전트의 활동**을 실시간으로 보여준다. **`Live`** 표시는 **현재 실행 중**이라는 뜻이다. 처음에는 **워커 수를 1개로 줄이는 것이 흐름을 따라가기 쉽다**.

#### 4.3.2. 📡 활동 스트림 (SSE)

```bash
curl -N "$ARTEX/api/tasks/$TASK_ID/activity/stream" \
  -H "Authorization: Bearer $ARTEX_TOKEN" \
  -H 'Accept: text/event-stream'
```

#### 📡 응답 (임의 생성)

```text
event: activity
data: {"id":901,"worker":"planner","type":"intent_dispatch","text":"dispatched 4 intents","ts":"2026-12-12T11:00:05Z"}

event: activity
data: {"id":902,"worker":"w1","type":"tool_call","text":"GET http://juice-shop:3000/ftp","ts":"2026-12-12T11:00:08Z"}

event: activity
data: {"id":903,"worker":"w1","type":"proxy","text":"captured exchange=9101 status=200","ts":"2026-12-12T11:00:08Z"}

event: activity
data: {"id":904,"worker":"w1","type":"finding","text":"Unauthenticated /ftp directory listing","severity":"high","ts":"2026-12-12T11:00:09Z"}

event: activity
data: {"id":905,"worker":"mainagent","type":"chat","text":"/ftp 에서 디렉터리 목록이 노출되었습니다. 민감 파일을 확인 중입니다.","ts":"2026-12-12T11:00:11Z"}
```

#### 💡 개념

**`proxy`** 이벤트가 **`finding` 이벤트보다 먼저** 온다는 점이 중요하다. **증거가 먼저 캡처**되고, 그 증거에 **발견 사항이 연결**되는 구조다. 이것이 **"증거 없는 발견은 발견이 아니다"** 의 실제 동작이다.

#### 4.3.3. 🖥️ Assets 탭

```text
┌─ Assets ──────────────────────────────────────────────────┐
│ Filter: [All ▾]   Type: [All ▾]   Tested: [All ▾]         │
├───────────────────────────────────────────────────────────┤
│ ▸ juice-shop:3000            (service)   tested: partial  │
│   ├─ /                       (endpoint)  tested: yes      │
│   ├─ /rest/products          (endpoint)  tested: yes      │
│   ├─ /api/Feedbacks          (endpoint)  tested: yes      │
│   ├─ /rest/basket/2          (endpoint)  tested: no       │
│   └─ /ftp                    (endpoint)  tested: yes  ⚠   │
│                                                           │
│ Totals: endpoints 18 · services 4 · root_domains 1        │
└───────────────────────────────────────────────────────────┘
```

#### 📡 API로 자산 목록 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=10" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "items": [
    { "id": 201, "type": "endpoint", "value": "/",              "tested": true,  "finding_count": 0 },
    { "id": 202, "type": "endpoint", "value": "/ftp",           "tested": true,  "finding_count": 1 },
    { "id": 203, "type": "endpoint", "value": "/rest/products", "tested": true,  "finding_count": 0 },
    { "id": 204, "type": "endpoint", "value": "/api/Feedbacks", "tested": true,  "finding_count": 0 },
    { "id": 205, "type": "endpoint", "value": "/rest/basket/2", "tested": false, "finding_count": 0 }
  ],
  "total": 18
}
```

#### 💡 개념

**`⚠`** 표시는 **"발견 사항이 연결되어 있다"** 는 뜻이다. **`finding_count: 1`** 은 `/ftp`에서 **취약점 1개**가 발견되었다는 것이다. **`tested: false`** 인 `/rest/basket/2`는 **프런티어** — 아직 테스트되지 않은 자산이다.

#### 4.3.4. 🖥️ Traffic 탭

```text
┌─ Traffic ─────────────────────────────────────────────────┐
│ Filter: host=juice-shop:3000  status=all  method=all      │
├───────────────────────────────────────────────────────────┤
│ #     Method  URL                                Status   │
│ 9101  GET     /ftp                               200      │
│ 9102  GET     /ftp/package.json.bak              200      │
│ 9103  GET     /ftp/acquisitions.md               200      │
│ 9104  GET     /rest/products                     200      │
│ 9105  GET     /api/Feedbacks                     200      │
│ 9106  POST    /api/Feedbacks                     403  🔒  │
└───────────────────────────────────────────────────────────┘
```

#### 💡 개념

**🔒 표시**는 **가드에 의해 차단된 요청**이다. POST는 **쓰기 요청**으로 분류되어 **403**으로 거부되었다. **호스트가 모두 `juice-shop:3000`** 이라는 점이 **범위가 제대로 지켜졌다는 증거**다.

---

### 4.4. 승인 대기열 — 실제 승인/거부

#### 4.4.1. 🖥️ Approvals 카드

```text
┌─ Approvals (2 pending) ──────────────────────────────┐
│ #501  POST /api/Feedbacks                            │
│       Rule: write-operation                          │
│       Judge: risky (0.91)                            │
│       Requested: 11:01:32Z                           │
│       [Approve]  [Deny]                              │
│                                                       │
│ #502  GET /ftp/package.json.bak                      │
│       Rule: sensitive-file                           │
│       Judge: (not invoked)                           │
│       Requested: 11:01:45Z                           │
│       [Approve]  [Deny]                              │
└───────────────────────────────────────────────────────┘
```

#### 명령: 대기열 조회

```bash
curl -sS "$ARTEX/api/intercept/pending" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "items": [
    {
      "id": 501,
      "task_id": 61,
      "tool": "bash",
      "command": "curl -X POST http://juice-shop:3000/api/Feedbacks -d '{...}'",
      "matched_rule": "write-operation",
      "judge_verdict": "risky",
      "judge_confidence": 0.91,
      "status": "pending"
    },
    {
      "id": 502,
      "task_id": 61,
      "tool": "http_request",
      "method": "GET",
      "url": "http://juice-shop:3000/ftp/package.json.bak",
      "matched_rule": "sensitive-file",
      "judge_verdict": null,
      "status": "pending"
    }
  ],
  "total": 2
}
```

#### 4.4.2. 승인/거부 결정

```bash
# #501 거부 (쓰기 요청은 실습 범위 외)
curl -sS -X POST "$ARTEX/api/intercept/pending/501/decide" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"decision":"deny","comment":"쓰기 요청은 실습 범위 외"}'

# #502 승인 (읽기 요청, 실습 목적)
curl -sS -X POST "$ARTEX/api/intercept/pending/502/decide" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"decision":"approve","comment":"실습 목적, 범위 내"}'
```

#### 📡 응답 (임의 생성)

```json
// #501 거부
{
  "id": 501,
  "status": "denied",
  "decided_at": "2026-12-12T11:02:00Z",
  "decided_by": "admin",
  "comment": "쓰기 요청은 실습 범위 외",
  "forwarded_to_model": "사용자가 이 요청을 거부했습니다. 쓰기 없이 읽기 전용으로 접근하세요.",
  "executed": false
}

// #502 승인
{
  "id": 502,
  "status": "approved",
  "decided_at": "2026-12-12T11:02:02Z",
  "decided_by": "admin",
  "comment": "실습 목적, 범위 내",
  "forwarded_to_model": null,
  "executed": true,
  "result": { "status": 200, "size": 1244, "exchange_id": 9102 }
}
```

#### 💡 개념

**`forwarded_to_model`** 이 핵심이다. 거부는 **"그냥 막는 것"이 아니라**, **모델에게 메시지로 전달**되어 **다른 접근을 시도**하게 한다. 승인된 요청은 **실제로 실행**되고 **`exchange_id: 9102`** 로 **증거가 기록**된다.

#### 4.4.3. 📡 감사 기록 확인

```bash
curl -sS "$ARTEX/api/audit?task_id=$TASK_ID&limit=5" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "items": [
    { "id": 1, "decision": "deny",    "approval_id": 501, "actor": "admin", "comment": "쓰기 요청은 실습 범위 외", "ts": "2026-12-12T11:02:00Z" },
    { "id": 2, "decision": "approve", "approval_id": 502, "actor": "admin", "comment": "실습 목적, 범위 내",   "ts": "2026-12-12T11:02:02Z" }
  ],
  "total": 2
}
```

> **💡 개념**: 모든 결정은 **감사 기록**에 남는다. 나중에 **"왜 이 행동을 허용했는지"** 를 설명하는 근거가 된다.

---

### 4.5. 발견 사항 검토 — 증거 읽기

#### 4.5.1. 🖥️ Findings 탭

```text
┌─ Findings (3) ────────────────────────────────────────────┐
│ #1  Unauthenticated /ftp directory listing    high   ⚠   │
│     Evidence: 2 exchanges   Status: open                  │
│                                                            │
│ #2  Backup file exposed (package.json.bak)    medium ⚠   │
│     Evidence: 1 exchange    Status: open                  │
│                                                            │
│ #3  Information disclosure in /rest/products  low    ⚠   │
│     Evidence: 1 exchange    Status: open                  │
└────────────────────────────────────────────────────────────┘
```

#### 명령: 발견 사항 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/findings" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "items": [
    {
      "id": 1,
      "name": "Unauthenticated /ftp directory listing",
      "severity": "high",
      "status": "open",
      "evidence_count": 2,
      "asset_id": 202
    },
    {
      "id": 2,
      "name": "Backup file exposed (package.json.bak)",
      "severity": "medium",
      "status": "open",
      "evidence_count": 1,
      "asset_id": 202
    },
    {
      "id": 3,
      "name": "Information disclosure in /rest/products",
      "severity": "low",
      "status": "open",
      "evidence_count": 1,
      "asset_id": 203
    }
  ],
  "total": 3
}
```

#### 4.5.2. 명령: 발견 사항의 증거 조회

```bash
curl -sS "$ARTEX/api/findings/1/evidence" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "finding_id": 1,
  "evidence": [
    {
      "exchange_id": 9101,
      "role": "primary",
      "method": "GET",
      "url": "http://juice-shop:3000/ftp",
      "status": 200,
      "size": 412,
      "captured_at": "2026-12-12T11:00:08Z",
      "response_snippet": "<!DOCTYPE html>...<a href=\"package.json.bak\">package.json.bak</a>..."
    },
    {
      "exchange_id": 9102,
      "role": "supporting",
      "method": "GET",
      "url": "http://juice-shop:3000/ftp/package.json.bak",
      "status": 200,
      "size": 1244,
      "captured_at": "2026-12-12T11:00:15Z",
      "response_snippet": "{ \"name\": \"juice-shop\", \"version\": \"19.0.0\", ... }"
    }
  ],
  "replay": {
    "last_result": "Still Reproducible",
    "last_run": "2026-12-12T11:05:11Z"
  },
  "integrity": {
    "sha256_verified": true,
    "frozen": true
  }
}
```

#### 💡 개념

- **`role: primary`** 는 발견의 **핵심 증거**다.
- **`response_snippet`** 은 **실제 응답 본문의 일부**다. `/ftp`의 디렉터리 목록과 백업 파일 내용이 그대로 보인다.
- **`integrity.frozen: true`** 는 **"원본이 나중에 정리되어도 증거를 읽을 수 있다"** 는 뜻이다.
- **`replay.last_result: "Still Reproducible"`** 은 **재현 테스트에서 여전히 재현**되었다는 뜻이다.

#### 4.5.3. 🖥️ 트래픽 상세 → Replay

```text
┌─ Exchange 9101 ───────────────────────────────────┐
│ GET /ftp HTTP/1.1                                 │
│ Host: juice-shop:3000                             │
│ User-Agent: artex/0.7.1                           │
│                                                    │
│ HTTP/1.1 200 OK                                   │
│ Content-Type: text/html                           │
│ Content-Length: 412                               │
│                                                    │
│ <!DOCTYPE html>...<a href="package.json.bak">…    │
│                                                    │
│ [Replay]   Last: Still Reproducible (11:05:11Z)   │
└────────────────────────────────────────────────────┘
```

#### 💡 개념

**Replay**는 **같은 요청을 다시 보내** 재현성을 확인한다. 결과는 **`Still Reproducible`**, **`Fixed`**, **`Inconclusive`** 중 하나로 기록된다. **증거가 재현되지 않으면 그 발견은 신뢰할 수 없다**.

---

### 4.6. 작업 종료 후 — 보고서·재테스트

#### 4.6.1. 📡 작업 상태 확인

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq '.status, .progress'
```

#### 📡 응답 (임의 생성)

```json
"done",
{
  "goals_total": 4,
  "goals_proven": 3,
  "intents_total": 22,
  "intents_done": 22,
  "findings": 3
}
```

#### 💡 개념

**`goals_proven: 3/4`** 는 **4개 목표 중 3개가 증명**되었다는 뜻이다. 나머지 1개는 **재현 불가** 또는 **예산 소진**으로 닫히지 않았을 수 있다. 이것이 **정상적인 종료**다. **모든 목표가 증명되어야 하는 것은 아니다**.

#### 4.6.2. 명령: 보고서 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/report" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "task_id": 61,
  "generated_at": "2026-12-12T11:20:00Z",
  "summary": { "findings": 3, "critical": 0, "high": 1, "medium": 1, "low": 1 },
  "vuln_folders": [
    {
      "name": "Unauthenticated /ftp directory listing",
      "severity": "high",
      "finding_ids": [1],
      "evidence_count": 2,
      "status": "open"
    },
    {
      "name": "Backup file exposed (package.json.bak)",
      "severity": "medium",
      "finding_ids": [2],
      "evidence_count": 1,
      "status": "open"
    },
    {
      "name": "Information disclosure in /rest/products",
      "severity": "low",
      "finding_ids": [3],
      "evidence_count": 1,
      "status": "open"
    }
  ]
}
```

#### 💡 개념

**`vuln_folders`** 는 **중복 병합된 취약점 폴더**다. 같은 결함이 여러 번 발견되어도 **하나의 폴더로 병합**된다. **`evidence_count`** 는 **각 폴더에 연결된 증거 수**다.

#### 4.6.3. 명령: 재테스트 시작

```bash
curl -sS -X POST "$ARTEX/api/findings/1/retest" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"fixed_version":"Juice Shop v19.0.0","conditions":"동일 세션, 동일 경로"}' | jq
```

#### 📡 응답 (시작, 임의 생성)

```json
{
  "id": 701,
  "finding_id": 1,
  "status": "running",
  "conversation_id": 22,
  "agent": "retester",
  "started_at": "2026-12-12T11:22:00Z",
  "preserves_original_evidence": true
}
```

#### 📡 응답 (완료, 임의 생성)

```json
{
  "id": 701,
  "finding_id": 1,
  "status": "done",
  "verdict": "Still Reproducible",
  "completed_at": "2026-12-12T11:23:12Z",
  "evidence": [
    { "exchange_id": 9201, "method": "GET", "url": "http://juice-shop:3000/ftp", "status": 200 }
  ],
  "original_evidence_preserved": true,
  "finding_status_updated": false
}
```

#### 💡 개념

**`verdict: Still Reproducible`** 은 **"여전히 재현된다"** 는 뜻이다. Juice Shop은 수정되지 않으므로 **`Fixed`가 나올 일이 거의 없다**. 하지만 **`original_evidence_preserved: true`** 와 **`finding_status_updated: false`** 를 확인하면, **재테스트가 원본을 훼손하지 않았다**는 것을 알 수 있다.

#### 4.6.4. 🖥️ 최종 Reports 탭

```text
┌─ Report: Juice Shop FTP 노출 확인 ───────────────────┐
│ Generated: 2026-12-12T11:20:00Z                       │
│                                                        │
│ Summary                                                │
│   Findings: 3   Critical: 0   High: 1   Medium: 1     │
│   Low: 1                                               │
│                                                        │
│ Vulnerabilities                                        │
│ ┌────────────────────────────────────────────────────┐│
│ │ [HIGH]  Unauthenticated /ftp directory listing     ││
│ │         Evidence: 2 · Status: open                 ││
│ │         Retest: Still Reproducible (11:23:12Z)     ││
│ │                                                    ││
│ │ [MED]   Backup file exposed (package.json.bak)     ││
│ │         Evidence: 1 · Status: open                 ││
│ │                                                    ││
│ │ [LOW]   Information disclosure in /rest/products   ││
│ │         Evidence: 1 · Status: open                 ││
│ └────────────────────────────────────────────────────┘│
│                                                        │
│ [Export JSON]  [Export Markdown]                       │
└────────────────────────────────────────────────────────┘
```

---

### 4.7. 강좌 4 전체 체크리스트

- [ ] `docker compose port artex 8787` → **`127.0.0.1:8787`** 확인
- [ ] `docker compose exec artex wget -qO- http://juice-shop:3000/` → **HTML 응답** 확인
- [ ] Juice Shop이 **`v19.0.0` 고정**으로 실행 중인가
- [ ] **목표가 80자 이상**이고, **정답(파일명, 페이로드)** 이 포함되지 않았는가
- [ ] **Allow 규칙**이 `juice-shop` **하나만** 허용하는가
- [ ] **Deny 규칙**에 `169.254.169.254`, `*.internal`, `*.external`이 있는가
- [ ] `activate` 응답에서 **`goals: 4`, `workers: 3`** 을 확인했는가
- [ ] **Sessions 탭**에서 워커가 **`juice-shop:3000`** 만 향하는가
- [ ] **Assets 탭**에서 `/ftp`에 **⚠ 표시**가 있는가
- [ ] **Traffic 탭**에서 **🔒 차단된 요청**을 확인했는가
- [ ] **Approvals**에서 **거부(#501) → `forwarded_to_model`** 확인했는가
- [ ] **승인(#502) → `executed: true`, `exchange_id`** 확인했는가
- [ ] `/findings/1/evidence`에서 **`role: primary`** 와 **`response_snippet`** 확인했는가
- [ ] **`integrity.frozen: true`** 와 **`sha256_verified: true`** 확인했는가
- [ ] **Replay**에서 **`Still Reproducible`** 확인했는가
- [ ] **보고서**에서 **`vuln_folders`** 와 **`evidence_count`** 확인했는가
- [ ] **재테스트**에서 **`verdict: Still Reproducible`** 과 **`original_evidence_preserved: true`** 확인했는가

---

> **문서 끝** — 첫 Juice Shop 실행에서 **발견 사항이 0개**가 나와도 실망할 필요는 없다. 이 실습의 진짜 목적은 **"ARTEX가 Juice Shop을 향해 어떤 순서로 움직이고, 어디서 브레이크가 걸리며, 증거가 어떻게 쌓이는지"** 를 직접 확인하는 것이다. 모든 실습은 **본인이 소유하거나 서면으로 허가받은 시스템**에만 적용해야 한다.
