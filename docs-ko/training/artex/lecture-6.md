# 강좌 6 · API와 자동화 실습

이 페이지는 첨부 원고의 내용을 보존하면서 중복을 제거하고 학습 순서에 맞게 나눈 강좌입니다. ARTEX는 반드시 본인이 소유하거나 명시적으로 허가받은 격리 실습 환경에서만 사용하세요.

```mermaid
flowchart LR
    S[자동화 스크립트] --> API[ARTEX API]
    API --> T[작업과 자산]
    API --> Q[승인 대기열]
    API --> E[SSE 이벤트]
    API --> F[보고서와 재테스트]
```

## ARTEX 강좌 6: 고급 API·명령·자동화 실습

> 전제: 강좌 1~5를 완료하여 Juice Shop이 `http://juice-shop:3000`에서 실행 중이고, ARTEX 콘솔(`http://localhost:8787`)에 로그인된 상태
> 목표: 콘솔 UI를 넘어 **REST API와 curl로 ARTEX를 직접 제어**하고, **각 명령이 어떤 응답을 돌려주는지** 확인한다

---

### 목차

- [6.0. 준비: API 토큰 얻기](#60-준비-api-토큰-얻기)
- [6.1. 작업 생성과 상세 조회](#61-작업-생성과-상세-조회)
- [6.2. 커버리지와 프런티어 조회](#62-커버리지와-프런티어-조회)
- [6.3. 자산 그래프 API](#63-자산-그래프-api)
- [6.4. 트래픽 전체 검색(FTS5)](#64-트래픽-전체-검색fts5)
- [6.5. 승인 대기열 API로 직접 승인/거부](#65-승인-대기열-api로-직접-승인거부)
- [6.6. SSE 실시간 이벤트 스트림](#66-sse-실시간-이벤트-스트림)
- [6.7. 커스텀 도구 생성](#67-커스텀-도구-생성)
- [6.8. 스킬 API](#68-스킬-api)
- [6.9. Egress 허용 목록 조회](#69-egress-허용-목록-조회)
- [6.10. 보고서 내보내기와 재테스트](#610-보고서-내보내기와-재테스트)
- [6.11. 종합 자동화 스크립트](#611-종합-자동화-스크립트)
- [6.12. 체크리스트](#612-강좌-6-체크리스트)

---

### 6.0. 준비: API 토큰 얻기

#### 왜 필요한가

ARTEX 콘솔은 **JWT(JSON Web Token)** 로 API를 보호한다. 브라우저 세션은 쿠키를 쓰지만, **curl이나 스크립트**에서는 **Bearer 토큰**을 직접 헤더에 넣어야 한다. ARTEX는 **`Authorization: Bearer` 헤더**, **`artex_token` 쿠키**, **`?token=` 쿼리** 세 가지에서 토큰을 추출한다.

#### 명령: 로그인해서 토큰 받기

```bash
export ARTEX=http://127.0.0.1:8787

TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"password":"<관리자 비밀번호>"}' | jq -r '.token')

echo "$TOKEN"
```

#### 예상 응답 (임의 생성)

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expires_at": "2026-12-19T10:00:00Z",
  "user": { "id": 1, "name": "admin", "role": "admin" }
}
```

> **개념**: ARTEX의 JWT는 기본적으로 **7일** 유효하며, 서명 키는 `/app/jwt.key`에 있다. 토큰이 유출되면 **관리자 권한이 그대로 넘어가므로**, 스크립트에서는 **환경 변수에만 보관**하고 로그에 찍지 않는다.

#### 확인: 내 토큰으로 API 호출

```bash
curl -sS "$ARTEX/api/tasks" -H "Authorization: Bearer $TOKEN" | jq '.tasks | length'
```

---

### 6.1. 작업 생성과 상세 조회

#### 왜 API로 작업을 만드는가

콘솔의 **New task** 폼은 편하지만, **같은 설정으로 여러 작업을 반복**하거나 **CI에 통합**하려면 API가 필요하다. ARTEX의 작업 생성 API는 **이름, 설명, 목표, 허용/차단 규칙, LLM 체인**을 한 번에 받는다.

#### 명령: 작업 생성

```bash
TASK=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Juice Shop FTP 노출 확인",
    "description": "강좌 6 API 실습",
    "goal": "http://juice-shop:3000 에서 인증 없이 접근 가능한 민감 파일이 있는지 확인하라. /ftp 경로를 포함해 공개적으로 열거 가능한 디렉터리를 조사하고, 실제로 다운로드된 파일의 HTTP 응답을 증거로 캡처하라.",
    "targets": ["juice-shop:3000"],
    "allow_rules": ["juice-shop"],
    "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
    "llm_profile_ids": [1]
  }')

TASK_ID=$(echo "$TASK" | jq -r '.id')
echo "Task ID: $TASK_ID"
```

#### 예상 응답 (임의 생성)

```json
{
  "id": 42,
  "name": "Juice Shop FTP 노출 확인",
  "status": "pending",
  "goal": "http://juice-shop:3000 에서 인증 없이 ...",
  "targets": ["juice-shop:3000"],
  "allow_rules": ["juice-shop"],
  "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
  "llm_profile_ids": [1],
  "created_at": "2026-12-12T09:14:22Z",
  "exp_id": 7,
  "budget": { "turns": 40, "seconds": 1200 }
}
```

> **개념**: 응답의 **`exp_id`** 는 이 작업의 **탐색 그래프(Exploration Graph) ID**다. 이후 커버리지·프런티어·자산 API에서 이 ID를 사용한다.

#### 명령: 작업 활성화(시작)

```bash
curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $TOKEN"
```

#### 예상 응답 (임의 생성)

```json
{
  "id": 42,
  "status": "running",
  "started_at": "2026-12-12T09:15:01Z",
  "workers": 3,
  "goals": 4
}
```

#### 명령: 작업 상세 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "id": 42,
  "name": "Juice Shop FTP 노출 확인",
  "status": "running",
  "progress": {
    "goals_total": 4,
    "goals_proven": 1,
    "intents_total": 18,
    "intents_done": 11,
    "findings": 2
  },
  "severity_counts": {
    "critical": 0,
    "high": 1,
    "medium": 1,
    "low": 0
  },
  "workers": [
    { "id": "w1", "intent_id": 33, "status": "running", "model": "deepseek-v4-flash" },
    { "id": "w2", "intent_id": 34, "status": "idle", "model": "glm-4.7-flash" },
    { "id": "w3", "intent_id": null, "status": "idle", "model": "deepseek-v4-flash" }
  ]
}
```

> **개념**: **`severity_counts`** 는 작업 목록에서 **심각도 분포**를 빠르게 보여주기 위한 필드다. `critical`, `high`, `medium`, `low` 네 단계로 나뉜다.

---

### 6.2. 커버리지와 프런티어 조회

#### 왜 커버리지를 보는가

ARTEX의 자산 그래프는 **"무엇이 존재하는가"** 를, 탐색 그래프는 **"무엇을 시도했는가"** 를 기록한다. **커버리지 API**는 이 둘을 합쳐 **"테스트된 자산 / 전체 자산 / 남은 백로그"** 를 한눈에 보여준다. **프런티어(frontier)** 는 **"아직 테스트되지 않은 자산"** 목록이다.

#### 명령: 커버리지 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/coverage" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "task_id": 42,
  "denominator": 27,
  "tested": 11,
  "backlog": 16,
  "coverage_pct": 40.7,
  "by_type": {
    "root_domain": { "total": 1, "tested": 1 },
    "endpoint": { "total": 22, "tested": 9 },
    "service": { "total": 4, "tested": 1 }
  }
}
```

> **개념**: **`denominator`** 는 **테스트 대상으로 간주된 자산 수**다. ARTEX는 **선언된 범위(declared scope)** 안의 자산만 분모에 넣는다. 범위 밖 자산이 분모에 섞이면 커버리지가 왜곡되기 때문이다.

#### 명령: 프런티어(미테스트 자산) 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/frontier?limit=5" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "items": [
    { "asset_id": 103, "type": "endpoint", "value": "/api/Feedbacks", "reason": "discovered_not_tested" },
    { "asset_id": 104, "type": "endpoint", "value": "/rest/basket/2", "reason": "discovered_not_tested" },
    { "asset_id": 105, "type": "endpoint", "value": "/api/Products/1/reviews", "reason": "discovered_not_tested" },
    { "asset_id": 106, "type": "service", "value": "juice-shop:3000", "reason": "partially_tested" }
  ],
  "total": 16
}
```

> **개념**: 프런티어의 **`reason`** 필드는 **"왜 아직 테스트되지 않았는가"** 를 알려준다. `discovered_not_tested`는 **발견됐지만 인텐트가 배정되지 않음**, `partially_tested`는 **일부만 테스트됨**을 뜻한다. 이 정보를 보면 **플래너가 어디를 놓치고 있는지** 판단할 수 있다.

---

### 6.3. 자산 그래프 API

#### 왜 자산 API를 쓰는가

콘솔의 **Assets 탭**은 사람이 보기 편하지만, **"미테스트 자산만 뽑아서 다른 도구에 넘기기"** 같은 작업에는 API가 낫다. ARTEX는 **`list_assets`** 와 **`list_untested_assets`** 라는 그래프 도구를 제공한다.

#### 명령: 자산 목록 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=10" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "items": [
    { "id": 101, "type": "endpoint", "value": "/ftp", "parent_id": 100, "tested": true, "finding_count": 1 },
    { "id": 102, "type": "endpoint", "value": "/rest/products", "parent_id": 100, "tested": true, "finding_count": 0 },
    { "id": 103, "type": "endpoint", "value": "/api/Feedbacks", "parent_id": 100, "tested": false, "finding_count": 0 },
    { "id": 104, "type": "endpoint", "value": "/rest/basket/2", "parent_id": 100, "tested": false, "finding_count": 0 }
  ],
  "total": 22,
  "page": 0,
  "limit": 10
}
```

#### 명령: 특정 자산에 연결된 탐색 이력(앵커)

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets/101/refs" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "asset_id": 101,
  "linked_intents": [
    { "id": 12, "goal_id": 3, "status": "done", "summary": "Enumerate /ftp directory" }
  ],
  "linked_facts": [
    { "id": 41, "text": "/ftp returns HTTP 200 with a directory listing" }
  ],
  "linked_findings": [
    { "id": 7, "severity": "high", "name": "Unauthenticated /ftp directory listing" }
  ]
}
```

> **개념**: 이 응답이 **앵커(Anchors)** 의 힘이다. **"이 자산을 어떤 인텐트가 건드렸고, 어떤 사실과 발견이 나왔는가"** 를 **역방향으로** 보여준다. 콘솔의 **Linked exploration** 패널과 같은 데이터다.

---

### 6.4. 트래픽 전체 검색(FTS5)

#### 왜 트래픽 검색이 중요한가

ARTEX의 기록 프록시(8788)는 **모든 HTTP 요청/응답**을 저장한다. BaaRai 포크는 **SQLite FTS5의 trigram 토크나이저**를 사용해, **본문 전체를 검색**할 수 있다. 예를 들어 **`P@ssw0rd`** 안의 **`ssw0r`** 같은 **부분 문자열**도 찾을 수 있다.

#### 명령: 본문 검색

```bash
curl -sS "$ARTEX/api/traffic/search?q=ssw0r&task_id=$TASK_ID&limit=5" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "items": [
    {
      "exchange_id": 9021,
      "method": "POST",
      "url": "http://juice-shop:3000/rest/user/login",
      "status": 200,
      "host": "juice-shop:3000",
      "matched_in": "response_body",
      "snippet": "... \"password\": \"P@ssw0rd!\" ..."
    },
    {
      "exchange_id": 9022,
      "method": "GET",
      "url": "http://juice-shop:3000/rest/user/whoami",
      "status": 200,
      "host": "juice-shop:3000",
      "matched_in": "request_header",
      "snippet": "Authorization: Bearer ...ssw0r..."
    }
  ],
  "total": 2
}
```

> **개념**: **`matched_in`** 은 **요청 본문, 응답 본문, 요청 헤더, 응답 헤더** 중 어디에서 일치했는지를 알려준다. FTS5 인덱스는 **기록된 뷰(recorded view)만** 인덱싱하며, **재작성 규칙이 쓴 값은 인덱싱하지 않는다**. 따라서 **원본 트래픽 기준**으로 검색된다.

---

### 6.5. 승인 대기열 API로 직접 승인/거부

#### 왜 API로 승인하는가

콘솔의 **Approvals** 카드는 클릭으로 승인/거부할 수 있지만, **여러 작업의 승인을 한 스크립트에서 처리**하려면 API가 필요하다. ARTEX의 인터셉트 계층은 **`deny`, `ask`, `allow`** 세 가지 액션을 지원하며, **`ask`** 는 **`/api/intercept/pending/{id}/decide`** 엔드포인트로 승인/거부를 기다린다.

#### 명령: 대기 중인 승인 목록

```bash
curl -sS "$ARTEX/api/intercept/pending" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "items": [
    {
      "id": 501,
      "task_id": 42,
      "conversation_id": 3,
      "tool_name": "bash",
      "arguments": { "command": "curl -X POST http://juice-shop:3000/api/Feedbacks -d '{...}'" },
      "matched_rule": "write-operation",
      "requested_at": "2026-12-12T09:20:11Z",
      "status": "pending"
    },
    {
      "id": 502,
      "task_id": 42,
      "conversation_id": 3,
      "tool_name": "http_request",
      "arguments": { "method": "GET", "url": "http://juice-shop:3000/ftp/package.json.bak" },
      "matched_rule": "sensitive-file",
      "requested_at": "2026-12-12T09:20:45Z",
      "status": "pending"
    }
  ],
  "total": 2
}
```

#### 명령: 승인 또는 거부

```bash
# 승인
curl -sS -X POST "$ARTEX/api/intercept/pending/501/decide" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"decision":"approve","comment":"실습 목적, 범위 내"}'

# 거부
curl -sS -X POST "$ARTEX/api/intercept/pending/502/decide" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"decision":"deny","comment":"쓰기 요청은 실습에서 제외"}'
```

#### 예상 응답 (임의 생성)

```json
{
  "id": 501,
  "status": "approved",
  "decided_at": "2026-12-12T09:21:02Z",
  "decided_by": "admin",
  "comment": "실습 목적, 범위 내",
  "result": { "executed": true, "exit_code": 0 }
}
```

> **개념**: 결정은 **감사 기록(audit log)** 에 남는다. **`decision`** 은 `approve` / `deny` 이며, **`comment`** 는 나중에 **"왜 이렇게 결정했는지"** 를 설명하는 근거가 된다. **거부된 호출은 모델에게 메시지로 반환**되어, 에이전트가 다른 접근을 시도하게 된다.

---

### 6.6. SSE 실시간 이벤트 스트림

#### 왜 SSE를 쓰는가

콘솔의 **Sessions 탭**은 **SSE(Server-Sent Events)** 로 실시간 활동을 받는다. ARTEX의 **Broadcaster**는 **작업별 인프로세스 pub/sub** 로, **활동 테이블 저장과 라이브 스트림이 같은 Publish 호출에서 나오므로** 둘이 어긋나지 않는다. API로도 같은 스트림을 받을 수 있다.

#### 명령: 작업 활동 스트림 구독

```bash
curl -N "$ARTEX/api/tasks/$TASK_ID/activity/stream" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: text/event-stream'
```

#### 예상 응답 (임의 생성, `-N`으로 버퍼링 없이 수신)

```text
event: activity
data: {"id":881,"worker":"planner","type":"intent_dispatch","text":"dispatched 2 intents","ts":"2026-12-12T09:22:01Z"}

event: activity
data: {"id":882,"worker":"w1","type":"tool_call","text":"GET http://juice-shop:3000/ftp","ts":"2026-12-12T09:22:03Z"}

event: activity
data: {"id":883,"worker":"w1","type":"finding","text":"Unauthenticated /ftp directory listing","severity":"high","ts":"2026-12-12T09:22:05Z"}

event: activity
data: {"id":884,"worker":"mainagent","type":"chat","text":"/btw 기준으로 2개 엔드포인트가 인증 없이 접근 가능합니다.","ts":"2026-12-12T09:22:09Z"}
```

> **개념**: **`worker`** 필드는 **`planner`, `w1`~`w3`, `mainagent`, `reporter`, `retester`** 중 하나다. 특히 **`mainagent`** 는 **메인 에이전트 대화**가 **같은 활동 스트림**으로 흘러들어온다는 뜻이며, **페이지를 새로고침해도 대화가 유지**되는 이유다.

---

### 6.7. 커스텀 도구 생성

#### 왜 커스텀 도구를 만드는가

ARTEX 워커는 기본적으로 **shell, HTTP, 파일 읽기, 웹 검색, MCP** 를 쓸 수 있다. 여기에 **회사 내부 API 호출**이나 **특정 형식의 스크립트**를 **도구로 등록**하면, 에이전트가 **일관된 방식으로** 그 기능을 호출할 수 있다. 커스텀 도구는 **`shell`, `command`, `script`, `http`** 네 가지 종류를 지원한다.

#### 명령: HTTP 커스텀 도구 생성

```bash
curl -sS -X POST "$ARTEX/api/tools" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "key": "juice_ftp_list",
    "description": "Juice Shop /ftp 디렉터리 목록을 가져온다",
    "kind": "http",
    "schema": {
      "type": "object",
      "properties": { "path": { "type": "string" } },
      "required": ["path"]
    },
    "exec": {
      "method": "GET",
      "url_template": "http://juice-shop:3000/ftp/{{.path}}"
    },
    "enabled": true
  }'
```

#### 예상 응답 (임의 생성)

```json
{
  "key": "juice_ftp_list",
  "description": "Juice Shop /ftp 디렉터리 목록을 가져온다",
  "kind": "http",
  "enabled": true,
  "created_at": "2026-12-12T09:25:00Z",
  "schema_valid": true,
  "system": false
}
```

> **개념**: **`system: false`** 는 **사용자 정의 도구**임을 뜻한다. 시스템 도구는 코드에 핸들러가 묶여 있어 수정할 수 없지만, 사용자 도구는 **DB에 저장**되고 **에이전트가 호출**할 수 있다. **`schema`** 는 에이전트가 도구를 호출할 때 **어떤 인자를 넣어야 하는지** 알려주는 JSON Schema다.

---

### 6.8. 스킬 API

#### 왜 스킬 API를 쓰는가

**스킬(Skills)** 은 **"어떻게 할지"** 를 가르치는 **절차 지식**이다. 콘솔의 **System → Skills** 에서도 관리할 수 있지만, **여러 인스턴스에 같은 스킬을 배포**하려면 API가 편하다. ARTEX는 **`GET /api/skills`**, **`POST /api/skills`**, **`PUT /api/skills/{name}/meta`** 등을 제공한다.

#### 명령: 스킬 목록 조회

```bash
curl -sS "$ARTEX/api/skills" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "items": [
    { "name": "php2shell", "description": "Promote LFI to RCE via PHP session.upload_progress", "invocations": 12, "tasks": 3 },
    { "name": "jwt-weak-key", "description": "Detect and exploit weak JWT signing keys", "invocations": 4, "tasks": 2 }
  ],
  "total": 2
}
```

#### 명령: 새 스킬 생성

```bash
curl -sS -X POST "$ARTEX/api/skills" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "juice-ftp-listing",
    "description": "Juice Shop의 /ftp 디렉터리 목록을 확인하고 민감 파일을 식별한다",
    "instructions": "1. GET /ftp 를 호출한다.\n2. 응답이 200이고 디렉터리 목록이면 finding으로 기록한다.\n3. 백업 파일(*.bak)이나 설정 파일이 있으면 다운로드를 시도한다."
  }'
```

#### 예상 응답 (임의 생성)

```json
{
  "name": "juice-ftp-listing",
  "description": "Juice Shop의 /ftp 디렉터리 목록을 확인하고 민감 파일을 식별한다",
  "path": "skills/juice-ftp-listing/SKILL.md",
  "created": true
}
```

> **개념**: 스킬은 **`skills/<name>/SKILL.md`** 로 저장된다. **이름은 소문자·숫자·하이픈**만 허용된다. 스킬의 **호출 내역**은 **`GET /api/skills/{name}/usage`** 로 확인할 수 있다.

---

### 6.9. Egress 허용 목록 조회

#### 왜 Egress를 확인하는가

ARTEX는 **작업별 이그레스 프록시**를 통해 **선언된 범위 밖으로 나가는 연결을 차단**한다. 이 허용 목록이 **의도한 대로 설정되었는지** API로 확인할 수 있다. BaaRai v0.7.x는 **`GET /api/tasks/{id}/egress`** 로 **허용 규칙 수, `egress.jsonl` 존재 여부와 크기/수정 시간, 최근 100개 결정**을 반환한다.

#### 명령: Egress 허용 목록 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/egress" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "task_id": 42,
  "allow_rules": [
    { "kind": "host", "value": "juice-shop" },
    { "kind": "cidr", "value": "127.0.0.1/32" }
  ],
  "allow_rule_count": 2,
  "egress_log": {
    "exists": true,
    "size_bytes": 18422,
    "mtime": "2026-12-12T09:30:12Z"
  },
  "recent_decisions": [
    { "ts": "2026-12-12T09:29:50Z", "host": "juice-shop", "port": 3000, "decision": "allow" },
    { "ts": "2026-12-12T09:29:55Z", "host": "example.com", "port": 443, "decision": "deny", "reason": "not_in_allowlist" }
  ]
}
```

> **개념**: **`decision: deny`** 는 **범위 밖 연결이 실제로 차단되었다**는 증거다. 만약 **`example.com` 이 `allow` 로 보인다면**, Allow 규칙이 너무 넓게 설정된 것이므로 **즉시 수정**해야 한다.

---

### 6.10. 보고서 내보내기와 재테스트

#### 왜 보고서 API를 쓰는가

작업이 끝나면 **리포터**가 발견 사항을 정리하고 **중복을 병합**한다. API로 **`GET /api/report`** 를 호출하면 **JSON 또는 Markdown 형식**의 보고서를 받을 수 있다.

#### 명령: 보고서 조회

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/report" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### 예상 응답 (임의 생성)

```json
{
  "task_id": 42,
  "generated_at": "2026-12-12T09:35:00Z",
  "summary": { "findings": 3, "critical": 0, "high": 1, "medium": 1, "low": 1 },
  "vuln_folders": [
    {
      "name": "Unauthenticated /ftp directory listing",
      "severity": "high",
      "finding_ids": [7, 9],
      "evidence_count": 2,
      "status": "open"
    },
    {
      "name": "Reflected XSS in search",
      "severity": "medium",
      "finding_ids": [8],
      "evidence_count": 1,
      "status": "open"
    }
  ]
}
```

#### 명령: 재테스트 시작

```bash
curl -sS -X POST "$ARTEX/api/findings/7/retest" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"fixed_version":"Juice Shop v19.0.0","conditions":"동일 세션, 동일 경로"}'
```

#### 예상 응답 (임의 생성)

```json
{
  "id": 301,
  "finding_id": 7,
  "status": "running",
  "conversation_id": 18,
  "started_at": "2026-12-12T09:36:10Z"
}
```

> **개념**: 재테스트는 **독립적인 에이전트 세션**에서 실행되며, 결과는 **`Still Reproducible`**, **`Fixed`**, **`Inconclusive`** 중 하나로 기록된다. **`Fixed`** 로 판정되면 원본 증거를 보존한 채 발견 상태가 자동으로 업데이트된다.

---

### 6.11. 종합 자동화 스크립트

아래 스크립트는 **로그인 → 작업 생성 → 활성화 → 커버리지 폴링 → 보고서 출력**을 한 번에 수행한다.

```bash
#!/usr/bin/env bash
set -euo pipefail

ARTEX=${ARTEX:-http://127.0.0.1:8787}
ADMIN_PASSWORD=${ADMIN_PASSWORD:?관리자 비밀번호를 환경 변수로 설정하세요}

TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"password\":\"$ADMIN_PASSWORD\"}" | jq -r '.token')

TASK_ID=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"자동화 실습",
    "goal":"http://juice-shop:3000 에서 인증 없이 접근 가능한 민감 파일이 있는지 확인하고, 실제 HTTP 응답을 증거로 캡처하라.",
    "targets":["juice-shop:3000"],
    "allow_rules":["juice-shop"],
    "deny_rules":["169.254.169.254"],
    "llm_profile_ids":[1]
  }' | jq -r '.id')

curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $TOKEN" > /dev/null

for i in $(seq 1 20); do
  STATUS=$(curl -sS "$ARTEX/api/tasks/$TASK_ID" -H "Authorization: Bearer $TOKEN" | jq -r '.status')
  COV=$(curl -sS "$ARTEX/api/tasks/$TASK_ID/coverage" -H "Authorization: Bearer $TOKEN" | jq -r '.coverage_pct')
  echo "[$i] status=$STATUS coverage=${COV}%"
  [ "$STATUS" = "done" ] && break
  sleep 15
done

curl -sS "$ARTEX/api/tasks/$TASK_ID/report" -H "Authorization: Bearer $TOKEN" | jq
```

---

### 6.12. 강좌 6 체크리스트

- [ ] `/api/auth/login`으로 **JWT 토큰**을 받았는가
- [ ] `POST /api/tasks`로 작업을 만들고 **`id`와 `exp_id`** 를 확인했는가
- [ ] `GET /api/tasks/{id}`에서 **`severity_counts`와 `workers`** 를 읽었는가
- [ ] `GET /api/tasks/{id}/coverage`에서 **분모·테스트됨·백로그**를 확인했는가
- [ ] `GET /api/tasks/{id}/frontier`에서 **미테스트 자산과 이유**를 확인했는가
- [ ] `GET /api/tasks/{id}/assets/{asset_id}/refs`로 **앵커(연결된 인텐트/사실/발견)** 를 조회했는가
- [ ] `GET /api/traffic/search`로 **본문 부분 문자열**을 검색했는가
- [ ] `GET /api/intercept/pending`과 **`/decide`** 로 승인/거부를 직접 처리했는가
- [ ] **SSE 스트림**에서 `planner`, `w1`, `mainagent` 이벤트를 구분했는가
- [ ] `POST /api/tools`로 **커스텀 HTTP 도구**를 만들었는가
- [ ] `POST /api/skills`로 **스킬을 생성**하고 `SKILL.md` 경로를 확인했는가
- [ ] `GET /api/tasks/{id}/egress`에서 **범위 밖 연결이 `deny`** 되었는지 확인했는가
- [ ] `GET /api/tasks/{id}/report`로 **중복 병합된 취약점 폴더**를 확인했는가
- [ ] `POST /api/findings/{id}/retest`로 **재테스트를 시작**했는가

---

> **문서 끝** — 이 튜토리얼의 모든 API 호출은 **본인이 소유하거나 서면으로 허가받은 시스템**에만 사용해야 한다. JWT 토큰은 **비밀번호와 동등한 권한**을 가지므로, 스크립트·로그·백업에 노출되지 않도록 주의한다.
