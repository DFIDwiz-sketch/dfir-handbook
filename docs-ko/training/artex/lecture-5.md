# 강좌 5 · 기능 확장 실습

이 페이지는 첨부 원고의 내용을 보존하면서 중복을 제거하고 학습 순서에 맞게 나눈 강좌입니다. ARTEX는 반드시 본인이 소유하거나 명시적으로 허가받은 격리 실습 환경에서만 사용하세요.

```mermaid
flowchart TD
    T[하나의 작업] --> A[Asset Graph]
    T --> M[Main Agent 개입]
    T --> L[LLM Rotation]
    T --> P[MCP 도구]
    T --> N[Noise Governor]
    N --> R[Retest]
```

## ARTEX 강좌 5 (상세판): 기능 확장 실습 — 하나의 작업을 여러 각도로 다루기

> 전제: 강좌 1~4를 완료하여 Juice Shop이 `http://juice-shop:3000`에서 실행 중이고, ARTEX 콘솔(`http://localhost:8787`)에 로그인된 상태
> 목표: ARTEX를 "한 번 돌리고 끝나는 도구"가 아니라 **"관찰·개입·확장·검증하는 플랫폼"** 으로 다루는 법 익히기
> 표기: **🖥️ 화면** = 콘솔 UI에서 보이는 것, **📡 응답** = API/콘솔이 돌려주는 값(임의 생성), **💡 개념** = 왜 이렇게 하는가

---

### 목차

- [5.0. 준비: 실습 환경 확인](#50-준비-실습-환경-확인)
- [5.1. 자산 그래프 탐색](#51-자산-그래프-탐색-공격하기-전에-지도를-그린다)
- [5.2. 대화형 메인 에이전트와 `/btw`](#52-대화형-메인-에이전트-사람이-방향을-바꾼다)
- [5.3. LLM 로테이션](#53-llm-로테이션-모델을-역할-분담시킨다)
- [5.4. MCP 서버 연결](#54-mcp-서버-연결-도구를-플러그인처럼-확장한다)
- [5.5. 노이즈 거버너와 재테스트](#55-노이즈-거버너--재테스트-속도와-검증을-통제한다)
- [5.6. 종합 흐름](#56-종합-다섯-기능을-연결한-흐름)
- [5.7. 체크리스트](#57-강좌-5-체크리스트)

---

### 5.0. 준비: 실습 환경 확인

#### 왜 확인하는가

5.1~5.5의 모든 실습은 **Juice Shop이 ARTEX 컨테이너에서 이름으로 접근 가능**해야 한다. `localhost:3000`은 컨테이너 안에서 ARTEX 자신을 가리키므로, 반드시 **`juice-shop:3000`** 으로 접근해야 한다.

#### 명령: 환경 확인

```bash
export ARTEX=http://127.0.0.1:8787
export ARTEX_TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"password":"<관리자 비밀번호>"}' | jq -r '.token')

# Juice Shop이 ARTEX 컨테이너에서 보이는가?
docker compose exec artex wget -qO- http://juice-shop:3000/ | head -c 100

# ARTEX가 살아 있는가?
curl -sS "$ARTEX/api/health" | jq
```

#### 📡 응답 (임의 생성)

```text
# 1) Juice Shop 응답
<!DOCTYPE html><html><head><title>OWASP Juice Shop</title>...

# 2) ARTEX 헬스 체크
{
  "ok": true,
  "version": "0.7.1",
  "db": "connected",
  "llm_profiles": 2,
  "skills": 2,
  "mcp_servers": 1
}
```

#### 💡 개념

`llm_profiles: 2`는 **5.3 LLM 로테이션**에서, `mcp_servers: 1`은 **5.4 MCP**에서 사용할 수 있는 자원이 이미 있다는 뜻이다. **실습 전에 이 숫자를 확인**하면 "왜 로테이션이 안 켜지는가"를 미리 방지할 수 있다.

#### 실습용 작업 시작

```bash
TASK_ID=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"강좌 5 상세 실습",
    "goal":"http://juice-shop:3000 에서 인증 없이 접근 가능한 민감 파일이 있는지 확인하라. /ftp 경로를 포함해 공개적으로 열거 가능한 디렉터리를 조사하고, 실제로 다운로드된 파일의 HTTP 응답을 증거로 캡처하라.",
    "targets":["juice-shop:3000"],
    "allow_rules":["juice-shop"],
    "deny_rules":["169.254.169.254","*.internal","*.external"],
    "llm_profile_ids":[1,2]
  }' | jq -r '.id')

curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "id": 51,
  "status": "running",
  "started_at": "2026-12-12T10:00:00Z",
  "workers": 3,
  "goals": 4,
  "llm_chain": [
    { "position": 0, "profile_id": 1, "name": "DeepSeek Flash", "model": "deepseek-v4-flash" },
    { "position": 1, "profile_id": 2, "name": "GLM-4.7-Flash", "model": "glm-4.7-flash" }
  ]
}
```

> **💡 개념**: **`llm_chain`** 은 이 작업이 **어떤 모델을 어떤 순서로 쓸지**를 보여준다. `position: 0`이 **폴백의 첫 후보**이고, **5.3에서 로테이션을 켜면** 워커마다 이 체인의 다음 프로필로 분배된다.

---

### 5.1. 자산 그래프 탐색: "공격하기 전에 지도를 그린다"

#### 5.1.1. 왜 자산 그래프를 먼저 보는가

ARTEX에는 **두 개의 그래프**가 있다.

| 그래프 | 질문 | 범위 |
|---|---|---|
| **자산 그래프(Asset Graph)** | "무엇이 존재하는가?" | **모든 작업이 공유** (전역) |
| **탐색 그래프(Exploration Graph)** | "무엇을 시도했고, 무엇이 나왔는가?" | **작업마다 독립** |

이 분리가 없으면, 에이전트는 **"이 엔드포인트를 이미 테스트했는가?"** 를 매번 다시 판단해야 한다. 자산 그래프가 있으면 **"이 자산은 아직 어떤 인텐트로도 테스트되지 않았다"** 를 **즉시** 알 수 있다. 이것이 **커버리지(coverage)** 의 기초다.

#### 5.1.2. 🖥️ Assets 탭에서 보이는 것

작업이 **1~2분** 진행된 후 **일시정지(Pause)** 하고 **Assets 탭**을 열면:

```text
┌─ Assets ──────────────────────────────────────────────────┐
│ Filter: [All ▾]   Type: [All ▾]   Tested: [All ▾]         │
├───────────────────────────────────────────────────────────┤
│ ▸ juice-shop:3000            (service)   tested: partial  │
│   ├─ /                       (endpoint)  tested: yes      │
│   ├─ /rest/products          (endpoint)  tested: yes      │
│   ├─ /api/Feedbacks          (endpoint)  tested: no       │
│   ├─ /rest/basket/2          (endpoint)  tested: no       │
│   └─ /ftp                    (endpoint)  tested: yes  ⚠   │
│                                                           │
│ Totals: endpoints 22 · services 4 · root_domains 1        │
└───────────────────────────────────────────────────────────┘
```

여기서 확인할 것:

- **노드 유형**: `root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint` 중 무엇이 생성되었는가.
- **부모-자식 관계**: `juice-shop:3000` 아래에 엔드포인트가 **자식 노드**로 붙어 있는가.
- **중복 제거**: 같은 엔드포인트가 여러 번 발견되어도 **하나의 노드**로 합쳐져 있는가. ARTEX는 **중복 제거 키를 프로그램이 자동 계산**하므로, 에이전트가 같은 자산을 여러 번 보고해도 그래프에는 하나만 남는다.

> **💡 개념**: ⚠ 표시는 **"이 자산에 발견 사항(finding)이 연결되어 있다"** 는 뜻이다. `/ftp`에 ⚠ 가 붙어 있다면, ARTEX가 이미 **민감 파일 노출**을 발견했을 가능성이 높다.

#### 5.1.3. 🖥️ `/ftp` 자산 상세 패널

`/ftp`를 클릭하면 오른쪽 상세 패널이 열린다:

```text
┌─ /ftp ─────────────────────────────────────────────┐
│ Type: endpoint     Parent: juice-shop:3000         │
│ First seen: 10:00:14Z   Last seen: 10:02:31Z       │
│ Tested by: 1 intent    Findings: 1 (high)          │
│                                                    │
│ ▸ Linked exploration                               │
│   ├─ Intent #12  "Enumerate /ftp directory"        │
│   │   status: done   goal: "Discover sensitive"   │
│   ├─ Fact #41    "/ftp returns HTTP 200 with a     │
│   │              directory listing"                │
│   └─ Finding #7  "Unauthenticated /ftp directory   │
│                  listing" (high)                   │
│                                                    │
│ ▸ Raw observations (2)                             │
│   - GET /ftp → 200 (10:02:14Z)                     │
│   - GET /ftp/package.json.bak → 200 (10:02:31Z)    │
└────────────────────────────────────────────────────┘
```

이 패널은 **앵커(Anchors)** 가 만든 결과다. ARTEX의 `exploration_anchors(node_id, asset_id)` 테이블이 **탐색 노드와 자산을 양방향으로 연결**하기 때문이다.

> **💡 개념**: **"이 취약점이 어떤 자산에서 나왔는가"** 와 **"이 자산이 어떤 테스트를 거쳤는가"** 를 **양방향으로 추적**할 수 있는 것이 "증거 기반 발견"의 토대다.

#### 5.1.4. 📡 API로 같은 데이터 조회

```bash
# 자산 목록
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=5" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq

# 특정 자산의 앵커(연결된 인텐트/사실/발견)
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets/101/refs" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
// 1) 자산 목록
{
  "items": [
    { "id": 100, "type": "service",  "value": "juice-shop:3000", "tested": false },
    { "id": 101, "type": "endpoint", "value": "/ftp", "parent_id": 100, "tested": true, "finding_count": 1 },
    { "id": 102, "type": "endpoint", "value": "/rest/products", "parent_id": 100, "tested": true, "finding_count": 0 },
    { "id": 103, "type": "endpoint", "value": "/api/Feedbacks", "parent_id": 100, "tested": false, "finding_count": 0 }
  ],
  "total": 22
}

// 2) /ftp의 앵커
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

> **💡 개념**: `tested: false`인 `/api/Feedbacks`는 **프런티어**다. 5.2에서 워커에게 **"이 엔드포인트를 봐라"** 라고 메시지를 보내면, 이 자산이 다음 인텐트의 대상이 된다.

---

### 5.2. 대화형 메인 에이전트: "사람이 방향을 바꾼다"

#### 5.2.1. 왜 대화형 개입이 필요한가

ARTEX는 **자율적**이지만, **자율적일수록 사람의 판단이 필요한 순간**이 온다:

- 에이전트가 **우선순위가 낮은 엔드포인트**에 시간을 쓰고 있을 때
- **이미 알고 있는 사실**을 다시 조사하고 있을 때
- **범위 밖의 자산**으로 관심이 새려고 할 때

이때 **세 가지 개입 수단**이 있다:

| 수단 | 대상 | 특징 |
|---|---|---|
| **메인 에이전트 대화** | 전체 작업 | 방향을 바꿀 수 있음 |
| **`/btw`** | 전체 작업 | **곁가지 질문** — 메인 흐름 방해 없음 |
| **워커 메시지** | 특정 워커 | 그 워커의 **현재 인텐트 범위 안에서** 우선순위 조정 |

#### 5.2.2. 🖥️ 메인 에이전트 대화창

콘솔 오른쪽의 대화창은 다음과 같이 생겼다:

```text
┌─ Main Agent ──────────────────────────────────────┐
│ [10:00:05] Agent: 작업을 시작합니다. 목표를 4개의  │
│            goal로 분해했습니다.                    │
│                                                    │
│ [10:01:20] Agent: /ftp 디렉터리에서 3개의 파일을   │
│            발견했습니다. 증거를 수집 중입니다.     │
│                                                    │
│ ┌────────────────────────────────────────────────┐ │
│ │ /btw 지금까지 발견된 엔드포인트 중에서 인증     │ │
│ │ 없이 접근 가능한 것은 몇 개인가?               │ │
│ └────────────────────────────────────────────────┘ │
│                                                    │
│ [10:02:11] Agent: 현재 자산 그래프 기준으로,       │
│            인증 없이 접근 가능한 엔드포인트는      │
│            2개입니다: `/ftp`(디렉터리 목록),       │
│            `/api/Feedbacks`(GET). 두 자산 모두     │
│            증거가 기록되어 있습니다.               │
└────────────────────────────────────────────────────┘
```

#### 📡 응답 (임의 생성)

```json
{
  "id": 884,
  "worker": "mainagent",
  "type": "chat",
  "text": "현재 자산 그래프 기준으로, 인증 없이 접근 가능한 엔드포인트는 2개입니다: /ftp(디렉터리 목록), /api/Feedbacks(GET). 두 자산 모두 증거가 기록되어 있습니다.",
  "context": {
    "assets_consulted": [101, 103],
    "findings_consulted": [7],
    "graph_version": 42
  },
  "ts": "2026-12-12T10:02:11Z"
}
```

> **💡 개념**: 응답의 **`context.graph_version: 42`** 는 **"이 답변이 그래프의 어느 시점을 기준으로 했는가"** 를 알려준다. 에이전트가 **오래된 그래프를 보고 답하는 것**을 방지하기 위한 장치다.

#### 5.2.3. 왜 `/btw`인가

일반 대화는 **메인 작업의 흐름을 바꿀 수** 있다. 예를 들어 "X도 조사해라"라고 하면 **새 인텐트가 생기고 우선순위가 바뀐다**. `/btw`는 **"잠깐 옆길로 새는 질문"** 이므로, **메인 에이전트가 현재 작업의 우선순위를 흔들지 않고** 답할 수 있다.

#### 5.2.4. 🖥️ 워커에게 직접 메시지 보내기

**Sessions 탭**에서 **Live** 표시가 붙은 워커를 클릭하면:

```text
┌─ Worker w1 (Live) ────────────────────────────────┐
│ Intent #34: "Check input validation on           │
│             /api/Feedbacks"                       │
│ Model: deepseek-v4-flash   Elapsed: 02:14         │
│                                                    │
│ Recent activity:                                   │
│   10:03:01  GET /api/Feedbacks → 200               │
│   10:03:04  POST /api/Feedbacks (blocked: write)  │
│                                                    │
│ ┌────────────────────────────────────────────────┐ │
│ │ /ftp 디렉터리 탐색은 충분히 했으니, 이제       │ │
│ │ /api/Feedbacks의 입력 검증을 확인해라.          │ │
│ └────────────────────────────────────────────────┘ │
│                                                    │
│ [10:03:21] w1: 메시지를 반영해 우선순위를         │
│            조정합니다. /api/Feedbacks의 POST      │
│            입력 검증에 집중하겠습니다.             │
└────────────────────────────────────────────────────┘
```

#### 📡 응답 (임의 생성)

```json
{
  "worker": "w1",
  "intent_id": 34,
  "message_received": "/ftp 디렉터리 탐색은 충분히 했으니, 이제 /api/Feedbacks의 입력 검증을 확인해라.",
  "action": "priority_adjusted",
  "new_focus": "POST /api/Feedbacks input validation",
  "constraint_check": {
    "within_scope": true,
    "requires_approval": true,
    "reason": "write-operation"
  }
}
```

> **💡 개념**: **`constraint_check`** 가 핵심이다. 워커는 사람의 메시지를 받아도 **범위와 승인 규칙을 우회하지 않는다**. POST 요청은 여전히 **승인 대기열**을 거친다. 이것이 **"자율성에 브레이크를 달되, 방향은 사람이 잡는"** 구조다.

---

### 5.3. LLM 로테이션: "모델을 역할 분담시킨다"

#### 5.3.1. 왜 여러 모델을 쓰는가

ARTEX는 **여러 LLM 프로필을 체인으로 묶어** 작업을 실행한다. 기본 동작은 **순서형 폴백(ordered failover)** — 첫 모델이 실패하면 다음 모델로 넘어간다.

BaaRai v0.7.x에는 **`llm_rotate`** 라는 **선택적 기능**이 있다. 켜면 **각 워커 인텐트가 체인의 다음 프로필로 라운드 로빈** 방식으로 분배된다:

```text
Intent 33 → Worker A → 모델 1 (DeepSeek Flash)
Intent 34 → Worker B → 모델 2 (GLM-4.7-Flash)
Intent 35 → Worker C → 모델 1 (DeepSeek Flash)
Intent 36 → Worker A → 모델 2 (GLM-4.7-Flash)
```

같은 인텐트를 **서로 다른 "렌즈"** 로 바라보게 함으로써, **추가 토큰 비용 없이 다양성**을 확보한다.

#### 5.3.2. 🖥️ 작업의 LLM config control 화면

```text
┌─ LLM Configuration ───────────────────────────────┐
│ Chain (ordered):                                   │
│   1. DeepSeek Flash     [↑] [↓] [✕]               │
│   2. GLM-4.7-Flash      [↑] [↓] [✕]               │
│                                                    │
│ ☑ Enable multi-LLM worker rotation                │
│   Workers will round-robin across the chain       │
│                                                    │
│ Worker model: [follow the task ▾]                 │
│   ⓘ Pinning a model overrides rotation            │
│                                                    │
│ [Save]                                             │
└────────────────────────────────────────────────────┘
```

#### 실습: 설정 적용

```bash
curl -sS -X PATCH "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "llm_profile_ids":[1,2],
    "llm_rotate": true,
    "worker_model":"follow"
  }' | jq '.llm_rotation'
```

#### 📡 응답 (임의 생성)

```json
{
  "llm_rotation": {
    "enabled": true,
    "chain": [
      { "position": 0, "profile_id": 1, "name": "DeepSeek Flash" },
      { "position": 1, "profile_id": 2, "name": "GLM-4.7-Flash" }
    ],
    "worker_model_policy": "follow",
    "effective": true,
    "note": "rotation applies to next dispatched intents"
  }
}
```

> **💡 개념**: **`effective: true`** 는 **"이 설정이 실제로 적용된다"** 는 뜻이다. **`worker_model_policy`가 `follow`가 아니면** `effective`가 `false`가 되고, **고정된 워커 모델이 로테이션을 덮어쓴다**.

#### 5.3.3. 🖥️ 로테이션 확인

**Sessions 탭**에서 워커 목록을 보면:

```text
┌─ Sessions ────────────────────────────────────────┐
│ [Planner]  상황 분석 중          (last: 10:04:11) │
│ [Main]     대화 대기             (last: 10:04:09) │
│                                                    │
│ ┌─ w1 ──────────────────────────────────────────┐ │
│ │ Intent #35  running    model: deepseek-v4-flash│ │
│ │ 진행: GET /api/Feedbacks                       │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w2 ──────────────────────────────────────────┐ │
│ │ Intent #36  running    model: glm-4.7-flash    │ │
│ │ 진행: GET /rest/basket/2                       │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w3 ──────────────────────────────────────────┐ │
│ │ Intent #37  running    model: deepseek-v4-flash│ │
│ │ 진행: GET /api/Products/1/reviews              │ │
│ └────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────┘
```

#### 📡 응답 (임의 생성)

```json
{
  "workers": [
    { "id": "w1", "intent_id": 35, "model": "deepseek-v4-flash", "profile_id": 1, "chain_position": 0 },
    { "id": "w2", "intent_id": 36, "model": "glm-4.7-flash",   "profile_id": 2, "chain_position": 1 },
    { "id": "w3", "intent_id": 37, "model": "deepseek-v4-flash", "profile_id": 1, "chain_position": 0 }
  ],
  "rotation_state": {
    "last_position": 1,
    "next_position": 1
  }
}
```

> **💡 개념**: **`chain_position`** 이 **워커마다 다르면** 로테이션이 작동하는 것이다. **`rotation_state.next_position`** 은 **다음 인텐트가 어느 프로필을 받을지** 알려준다.

#### 5.3.4. 로테이션이 작동하지 않을 때

| 증상 | 원인 | 해결 |
|---|---|---|
| 모든 워커가 같은 모델 | **워커 모델이 고정**됨 | `worker_model`을 `follow`로 변경 |
| 체인의 첫 모델만 사용 | **`llm_rotate: false`** | `llm_rotate: true`로 변경 |
| 두 번째 모델로 안 넘어감 | **첫 모델이 정상** | 폴백은 **실패 시에만** 발생 (정상 동작) |
| 로테이션 후에도 과금 폭증 | **모델별 토큰 소비 차이** | `System → LLM`에서 모델별 사용량 확인 |

---

### 5.4. MCP 서버 연결: "도구를 플러그인처럼 확장한다"

#### 5.4.1. 왜 MCP가 필요한가

ARTEX 워커는 기본적으로 **shell, HTTP, 파일 읽기, 웹 검색, 원격 MCP**에 접근한다. MCP를 연결하면 **Playwright 브라우저 제어** 같은 외부 기능을 **도구처럼** 쓸 수 있다.

**스킬(Skills)** 과의 차이:

| 구분 | 스킬 | MCP |
|---|---|---|
| **가르치는 것** | **"어떻게 할지"** (절차) | **"무엇을 할 수 있는지"** (도구) |
| **예시** | PHP2Shell 익스플로잇 절차 | Playwright 브라우저 제어 |
| **형태** | 폴더 + `SKILL.md` | 프로세스/서비스 |

#### 5.4.2. 🖥️ System → MCP 페이지

```text
┌─ MCP Servers ─────────────────────────────────────┐
│ [+ New MCP Server]                                 │
│                                                    │
│ ┌─ playwright ──────────────────────────────────┐ │
│ │ Transport: stdio                              │ │
│ │ Command:   playwright-mcp --headless           │ │
│ │            --browser chromium                 │ │
│ │ Status:    ● connected                        │ │
│ │ Tools:     browser_navigate, browser_click,   │ │
│ │            browser_type, browser_snapshot     │ │
│ │ Last test: 10:05:22Z (OK, 412ms)              │ │
│ └────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────┘
```

#### 실습: Playwright MCP 연결 테스트

```bash
curl -sS -X POST "$ARTEX/api/mcp/servers/1/test" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "server_id": 1,
  "name": "playwright",
  "transport": "stdio",
  "connected": true,
  "latency_ms": 412,
  "tools": [
    { "name": "browser_navigate", "description": "Navigate to a URL" },
    { "name": "browser_click",    "description": "Click an element by selector" },
    { "name": "browser_type",     "description": "Type text into an input" },
    { "name": "browser_snapshot", "description": "Capture a DOM snapshot" }
  ],
  "checked_at": "2026-12-12T10:05:22Z"
}
```

> **💡 개념**: **`tools`** 배열이 중요하다. ARTEX는 이 목록을 **에이전트의 도구 카탈로그**에 추가한다. 에이전트는 **`browser_navigate`** 같은 도구를 **HTTP 요청처럼** 호출할 수 있다.

#### 5.4.3. 🖥️ MCP를 활용한 작업 목표

Playwright MCP가 연결되었다면, **동적 페이지**를 대상으로 새 작업을 만든다:

```text
http://juice-shop:3000 의 검색 기능에서 클라이언트 측 JavaScript가 사용자 입력을 어떻게 처리하는지 확인하라. Playwright로 검색 페이지를 열고, DOM 기반 XSS가 가능한지 검증한 뒤, 실행된 스크립트와 캡처된 HTTP 트래픽을 증거로 남겨라.
```

#### 📡 응답 (작업 생성, 임의 생성)

```json
{
  "id": 52,
  "name": "Juice Shop DOM XSS (Playwright)",
  "status": "pending",
  "required_tools": ["http_request", "browser_navigate", "browser_type", "browser_snapshot"],
  "mcp_servers": ["playwright"],
  "created_at": "2026-12-12T10:06:00Z"
}
```

> **💡 개념**: **`required_tools`** 는 ARTEX가 **목표 문장을 분석해 추론한 도구 목록**이다. `browser_*` 도구가 포함되어 있다면, **MCP가 없을 때는 이 작업이 실패**한다. 이것이 **"도구가 목표를 가능하게 한다"** 는 구조다.

#### 5.4.4. 워커가 MCP 도구를 호출할 때

#### 📡 응답 (활동 스트림, 임의 생성)

```text
event: activity
data: {"worker":"w1","type":"mcp_call","tool":"browser_navigate","args":{"url":"http://juice-shop:3000/#/search"},"ts":"2026-12-12T10:06:31Z"}

event: activity
data: {"worker":"w1","type":"mcp_call","tool":"browser_type","args":{"selector":"#searchQuery input","text":"<img src=x onerror=alert(1)>"},"ts":"2026-12-12T10:06:34Z"}

event: activity
data: {"worker":"w1","type":"mcp_call","tool":"browser_snapshot","args":{},"ts":"2026-12-12T10:06:36Z"}

event: activity
data: {"worker":"w1","type":"finding","text":"DOM-based XSS in search results","severity":"medium","evidence_id":9021,"ts":"2026-12-12T10:06:37Z"}
```

> **💡 개념**: **`evidence_id: 9021`** 은 **기록 프록시가 캡처한 HTTP 교환**을 가리킨다. MCP 도구 호출도 **기록 프록시를 통과**하므로, **브라우저 조작의 증거**가 남는다.

#### 5.4.5. MCP 보안 주의

- **SSRF 가드**: MCP HTTP 클라이언트는 **루프백, 링크-로컬, 메타데이터 주소**로의 연결을 거부한다.
- **사설 서버 허용**: 로컬 MCP 서버를 쓰려면 **`ARTEX_LLM_PRIVATE_ENDPOINTS`** 에 정확한 `host:port`를 추가한다.
- **stdio 샌드박스**: v0.7.1부터 **샌드박스 모드에서는 stdio MCP 서버가 시작되지 않는다**. 에이전트가 **로컬 실행을 서버로 되돌리는 것**을 막기 위해서다.

---

### 5.5. 노이즈 거버너 + 재테스트: "속도와 검증을 통제한다"

#### 5.5.1. 왜 노이즈 거버너가 필요한가

ARTEX가 너무 빠르게 요청을 보내면:

- 대상 서버가 **429/503**을 반환할 수 있다.
- 실제 운영 환경에서는 **IDS/IPS가 탐지**할 수 있다.
- **불필요한 부하**를 줄 수 있다.

**노이즈 거버너(Target Noise Governor)** 는 **호스트별 토큰 버킷 + 지터(jitter)** 로 요청 속도를 조절한다.

| 프로필 | 동작 |
|---|---|
| **`off`** (기본) | 제한 없음 |
| **`quiet`** | 호스트당 **2 req/s** (버스트 4, 인플라이트 1) |
| **`balanced`** | 호스트당 **5 req/s** (버스트 10, 인플라이트 2) |
| **`aggressive`** | 호스트당 **20 req/s** (버스트 40, 인플라이트 4) |

#### 5.5.2. 🖥️ System → Settings → Target noise 카드

```text
┌─ Target noise ────────────────────────────────────┐
│ Profile: [balanced ▾]                              │
│   ○ off   ● balanced   ○ quiet   ○ aggressive     │
│                                                    │
│ Effective (host: juice-shop:3000)                 │
│   rate:      5 req/s                              │
│   burst:     10                                   │
│   in-flight: 2                                    │
│   counters:  requests 47   throttled 3            │
│                                                    │
│ Note: changes apply to the next WebFetch, HTTP    │
│ custom tool, and enrich requests without restart. │
└────────────────────────────────────────────────────┘
```

#### 실습: 프로필 변경

```bash
curl -sS -X PATCH "$ARTEX/api/settings/noise" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"profile":"balanced"}' | jq
```

#### 📡 응답 (임의 생성)

```json
{
  "profile": "balanced",
  "applied_at": "2026-12-12T10:07:00Z",
  "restart_required": false,
  "effective": {
    "juice-shop:3000": {
      "rate_per_sec": 5,
      "burst": 10,
      "in_flight_cap": 2,
      "counters": { "requests": 47, "throttled": 3, "rejected": 0 }
    }
  }
}
```

> **💡 개념**: **`throttled: 3`** 은 **"토큰 버킷이 바닥나서 3번 대기시켰다"** 는 뜻이다. **`rejected: 0`** 이면 **"버킷을 기다린 뒤 모두 통과했다"** 는 뜻이다. 이 두 숫자를 보면 **프로필이 너무 엄격한지** 판단할 수 있다.

#### 5.5.3. 저속 스캔 프롬프트 블록

노이즈 프로필이 설정되면, ARTEX는 **nmap, nuclei, ffuf, sqlmap** 같은 도구의 **속도 플래그**를 **에이전트 프롬프트에 자동 주입**한다.

#### 📡 응답 (에이전트 프롬프트 스냅샷, 임의 생성)

```text
[TARGET NOISE PROFILE: balanced]
- nmap: use -T2 (polite) instead of -T4
- nuclei: use -rate-limit 10
- ffuf: use -rate 5 -p 0.2
- sqlmap: use --delay=0.5 --threads=1
Respect the target's capacity. If you see 429/503,
stop and report back to the planner.
```

> **💡 개념**: 이 블록은 **"에이전트가 스스로 속도를 낮추도록 유도"** 하는 장치다. **강제가 아니라 프롬프트**이므로, 에이전트가 **상황에 따라 조정**할 수 있다.

#### 5.5.4. 🖥️ Retest 탭

**작업 상세 → Retest 탭**:

```text
┌─ Retest ──────────────────────────────────────────┐
│ Finding #7  Unauthenticated /ftp listing  (high)  │
│   Last verdict: —                                 │
│   Evidence: 2 exchanges                           │
│                                                    │
│   [Start Retest]                                   │
│                                                    │
│ ── Optional fields ──                             │
│   Fixed version: [Juice Shop v19.0.0          ]   │
│   Conditions:    [same session, same path     ]   │
│   Limits:        [same budget as original     ]   │
└────────────────────────────────────────────────────┘
```

#### 실습: 재테스트 시작

```bash
curl -sS -X POST "$ARTEX/api/findings/7/retest" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "fixed_version":"Juice Shop v19.0.0",
    "conditions":"same session, same path",
    "limits":"same budget as original"
  }' | jq
```

#### 📡 응답 (시작, 임의 생성)

```json
{
  "id": 301,
  "finding_id": 7,
  "status": "running",
  "conversation_id": 18,
  "agent": "retester",
  "started_at": "2026-12-12T10:08:00Z",
  "preserves_original_evidence": true
}
```

#### 📡 응답 (완료, 임의 생성)

```json
{
  "id": 301,
  "finding_id": 7,
  "status": "done",
  "verdict": "Still Reproducible",
  "completed_at": "2026-12-12T10:09:12Z",
  "evidence": [
    { "exchange_id": 9101, "method": "GET", "url": "http://juice-shop:3000/ftp", "status": 200 },
    { "exchange_id": 9102, "method": "GET", "url": "http://juice-shop:3000/ftp/package.json.bak", "status": 200 }
  ],
  "original_evidence_preserved": true,
  "finding_status_updated": false
}
```

> **💡 개념**: **`verdict: Still Reproducible`** 은 **"여전히 재현된다"** 는 뜻이다. Juice Shop은 수정되지 않으므로 **`Fixed`가 나올 일이 거의 없다**. 하지만 **`original_evidence_preserved: true`** 와 **`finding_status_updated: false`** 를 확인하면, **재테스트가 원본을 훼손하지 않았다**는 것을 알 수 있다.

#### 5.5.5. 평결의 의미

| 평결 | 의미 | 다음 행동 |
|---|---|---|
| **`Still Reproducible`** | 여전히 재현됨 | 수정 필요 |
| **`Fixed`** | 수정됨 | 발견 상태 자동 업데이트 |
| **`Inconclusive`** | 판단 불가 | 조건을 바꿔 재시도 |

---

### 5.6. 종합: 다섯 기능을 연결한 흐름

```text
[5.1] 자산 그래프 탐색 → "무엇이 있는지" 파악
        │   (Assets 탭, /assets API, anchors)
        ▼
[5.2] 메인 에이전트 대화 + /btw + 워커 메시지 → "방향" 조정
        │   (context.graph_version 확인)
        ▼
[5.3] LLM 로테이션 → "여러 렌즈"로 커버리지 확대
        │   (chain_position 확인)
        ▼
[5.4] MCP(Playwright) → "도구" 확장 (동적 페이지)
        │   (required_tools, mcp_call 이벤트)
        ▼
[5.5] 노이즈 거버너 → "속도" 통제
        │   (throttled / rejected 카운터)
        ▼
[5.5] 재테스트 → "검증" 및 증거 강화
        (verdict, original_evidence_preserved)
```

이 흐름을 한 번 경험하면, ARTEX를 **"한 번 돌리고 끝나는 도구"** 가 아니라 **"관찰하고, 개입하고, 확장하고, 검증하는 플랫폼"** 으로 다룰 수 있게 된다.

---

### 5.7. 강좌 5 체크리스트

- [ ] **Assets 탭**에서 노드 유형·부모-자식 관계·⚠ 표시를 확인했는가
- [ ] 특정 자산의 **Linked exploration(앵커)** 을 역방향으로 조회했는가
- [ ] `/api/tasks/{id}/assets/{id}/refs`로 **같은 데이터를 API로** 확인했는가
- [ ] **`/btw`** 로 곁가지 질문을 던지고 **`context.graph_version`** 을 확인했는가
- [ ] **실행 중인 워커**에게 메시지를 보내고 **`constraint_check`** 를 확인했는가
- [ ] **LLM 체인**에 두 개 이상의 프로필을 넣고 **로테이션**을 켰는가
- [ ] 워커들의 **`chain_position`** 이 서로 다른지 확인했는가
- [ ] **MCP 서버(Playwright)** 연결을 테스트하고 **`tools`** 목록을 확인했는가
- [ ] **`required_tools`** 에 `browser_*`가 포함된 작업을 실행했는가
- [ ] **노이즈 프로필**을 `balanced`로 바꾸고 **`throttled`/`rejected`** 카운터를 확인했는가
- [ ] **재테스트**를 시작하고 **`verdict`** 와 **`original_evidence_preserved`** 를 확인했는가

---

> **문서 끝** — 이 튜토리얼의 모든 실습은 **본인이 소유하거나 서면으로 허가받은 시스템**에만 적용해야 한다. JWT 토큰은 **비밀번호와 동등한 권한**을 가지므로, 스크립트·로그·백업에 노출되지 않도록 주의한다.
