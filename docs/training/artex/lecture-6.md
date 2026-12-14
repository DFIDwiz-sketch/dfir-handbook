# Lecture 6 · API and Automation Lab

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart LR
    S[Automation script] --> API[ARTEX API]
    API --> T[Tasks and assets]
    API --> Q[Approval queue]
    API --> E[SSE events]
    API --> F[Report and retest]
```

## ARTEX Lecture 6: Advanced API, Commands, and Automation Lab

> Prerequisite: You have completed Lectures 1–5, Juice Shop is running at `http://juice-shop:3000`, and you are logged into the ARTEX console (`http://localhost:8787`)
> Goal: Move beyond the console UI and **control ARTEX directly via the REST API and curl**, seeing **what each command returns**

---

### Table of Contents

- [6.0. Setup: Getting an API Token](#60-setup-getting-an-api-token)
- [6.1. Creating and Inspecting a Task](#61-creating-and-inspecting-a-task)
- [6.2. Coverage and Frontier](#62-coverage-and-frontier)
- [6.3. Asset Graph API](#63-asset-graph-api)
- [6.4. Full-Text Traffic Search (FTS5)](#64-full-text-traffic-search-fts5)
- [6.5. Approving/Denying via the Intercept API](#65-approvingdenying-via-the-intercept-api)
- [6.6. SSE Live Event Stream](#66-sse-live-event-stream)
- [6.7. Creating a Custom Tool](#67-creating-a-custom-tool)
- [6.8. Skills API](#68-skills-api)
- [6.9. Inspecting the Egress Allowlist](#69-inspecting-the-egress-allowlist)
- [6.10. Report Export and Retest](#610-report-export-and-retest)
- [6.11. End-to-End Automation Script](#611-end-to-end-automation-script)
- [6.12. Lecture 6 Checklist](#612-lecture-6-checklist)

---

### 6.0. Setup: Getting an API Token

#### Why It Matters

The ARTEX console protects its API with **JWT (JSON Web Token)**. Browser sessions use cookies, but **curl and scripts** must send a **Bearer token** explicitly. ARTEX extracts the token from **the `Authorization: Bearer` header**, **the `artex_token` cookie**, or **the `?token=` query parameter**.

#### Command: Log In and Capture the Token

```bash
export ARTEX=http://127.0.0.1:8787

TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"password":"<admin password>"}' | jq -r '.token')

echo "$TOKEN"
```

#### Expected Response (Illustrative)

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expires_at": "2026-12-19T10:00:00Z",
  "user": { "id": 1, "name": "admin", "role": "admin" }
}
```

> **Concept**: ARTEX JWTs are valid for **seven days** by default, and the signing key lives at `/app/jwt.key`. A leaked token **grants admin access**, so scripts should keep it **only in environment variables** and never log it.

#### Verify: Call an API with Your Token

```bash
curl -sS "$ARTEX/api/tasks" -H "Authorization: Bearer $TOKEN" | jq '.tasks | length'
```

---

### 6.1. Creating and Inspecting a Task

#### Why Create Tasks via API

The console's **New task** form is convenient, but **repeating the same configuration** or **integrating with CI** requires the API. ARTEX's task-creation API accepts **name, description, goal, allow/deny rules, and LLM chain** in one call.

#### Command: Create a Task

```bash
TASK=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Juice Shop FTP exposure check",
    "description": "Lecture 6 API lab",
    "goal": "Check whether any sensitive files at http://juice-shop:3000 are accessible without authentication. Enumerate publicly listable directories including /ftp, and capture the HTTP responses of files actually downloaded as evidence.",
    "targets": ["juice-shop:3000"],
    "allow_rules": ["juice-shop"],
    "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
    "llm_profile_ids": [1]
  }')

TASK_ID=$(echo "$TASK" | jq -r '.id')
echo "Task ID: $TASK_ID"
```

#### Expected Response (Illustrative)

```json
{
  "id": 42,
  "name": "Juice Shop FTP exposure check",
  "status": "pending",
  "goal": "Check whether any sensitive files at http://juice-shop:3000 ...",
  "targets": ["juice-shop:3000"],
  "allow_rules": ["juice-shop"],
  "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
  "llm_profile_ids": [1],
  "created_at": "2026-12-12T09:14:22Z",
  "exp_id": 7,
  "budget": { "turns": 40, "seconds": 1200 }
}
```

> **Concept**: The **`exp_id`** in the response is the **Exploration Graph ID** for this task. Later coverage, frontier, and asset APIs use it.

#### Command: Activate (Start) the Task

```bash
curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $TOKEN"
```

#### Expected Response (Illustrative)

```json
{
  "id": 42,
  "status": "running",
  "started_at": "2026-12-12T09:15:01Z",
  "workers": 3,
  "goals": 4
}
```

#### Command: Inspect the Task

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

```json
{
  "id": 42,
  "name": "Juice Shop FTP exposure check",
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

> **Concept**: **`severity_counts`** quickly shows the **severity distribution** for task lists. It breaks findings into `critical`, `high`, `medium`, and `low`.

---

### 6.2. Coverage and Frontier

#### Why Coverage Matters

The asset graph records **"what exists,"** and the exploration graph records **"what was tried."** The **coverage API** combines them to show **"tested assets / total assets / remaining backlog"** at a glance. The **frontier** is the list of **assets not yet tested**.

#### Command: Get Coverage

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/coverage" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

> **Concept**: **`denominator`** is the number of assets considered in-scope for testing. ARTEX only counts assets inside the **declared scope**; otherwise out-of-scope assets would distort coverage.

#### Command: Get the Frontier (Untested Assets)

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/frontier?limit=5" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

> **Concept**: The **`reason`** field explains **why an asset is still untested**. `discovered_not_tested` means **found but no intent assigned yet**; `partially_tested` means **only partly tested**. This tells you **where the planner is falling behind**.

---

### 6.3. Asset Graph API

#### Why Use the Asset API

The console's **Assets tab** is human-friendly, but **"export only untested assets to another tool"** is easier via API. ARTEX provides **`list_assets`** and **`list_untested_assets`** graph tools.

#### Command: List Assets

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=10" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

#### Command: Get Anchored Exploration History for One Asset

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets/101/refs" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

> **Concept**: This response is the power of **anchors**: it shows **which intent touched this asset, and which facts and findings came out**, in reverse. It is the same data as the console's **Linked exploration** panel.

---

### 6.4. Full-Text Traffic Search (FTS5)

#### Why Traffic Search Matters

ARTEX's recording proxy (8788) stores **every HTTP request and response**. The BaaRai fork uses **SQLite FTS5 with a trigram tokenizer**, enabling **full-body search**—including **substrings** like `ssw0r` inside `P@ssw0rd`.

#### Command: Search Request/Response Bodies

```bash
curl -sS "$ARTEX/api/traffic/search?q=ssw0r&task_id=$TASK_ID&limit=5" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

> **Concept**: **`matched_in`** tells you whether the match was in the **request body, response body, request headers, or response headers**. The FTS5 index indexes **only recorded views**, never values a rewrite rule wrote, so searches reflect **original traffic**.

---

### 6.5. Approving/Denying via the Intercept API

#### Why Use the Intercept API

The console's **Approvals** card handles decisions with clicks, but **processing approvals across many tasks from a script** needs the API. ARTEX's intercept layer supports **`deny`, `ask`, and `allow`**; an **`ask`** call waits for a decision at **`/api/intercept/pending/{id}/decide`**.

#### Command: List Pending Approvals

```bash
curl -sS "$ARTEX/api/intercept/pending" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

#### Command: Approve or Deny

```bash
# Approve
curl -sS -X POST "$ARTEX/api/intercept/pending/501/decide" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"decision":"approve","comment":"Lab purpose, within scope"}'

# Deny
curl -sS -X POST "$ARTEX/api/intercept/pending/502/decide" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"decision":"deny","comment":"Write requests are out of scope for this lab"}'
```

#### Expected Response (Illustrative)

```json
{
  "id": 501,
  "status": "approved",
  "decided_at": "2026-12-12T09:21:02Z",
  "decided_by": "admin",
  "comment": "Lab purpose, within scope",
  "result": { "executed": true, "exit_code": 0 }
}
```

> **Concept**: Decisions land in the **audit log**. **`decision`** is `approve` or `deny`, and **`comment`** later explains **why you decided that way**. **Denied calls are returned to the model as a message**, nudging the agent toward another approach.

---

### 6.6. SSE Live Event Stream

#### Why SSE

The console's **Sessions tab** receives live activity over **SSE (Server-Sent Events)**. ARTEX's **Broadcaster** is a **per-task in-process pub/sub**, so **activity-table storage and the live stream come from the same Publish call** and never diverge. The same stream is available via API.

#### Command: Subscribe to a Task's Activity Stream

```bash
curl -N "$ARTEX/api/tasks/$TASK_ID/activity/stream" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: text/event-stream'
```

#### Expected Response (Illustrative, received unbuffered with `-N`)

```text
event: activity
data: {"id":881,"worker":"planner","type":"intent_dispatch","text":"dispatched 2 intents","ts":"2026-12-12T09:22:01Z"}

event: activity
data: {"id":882,"worker":"w1","type":"tool_call","text":"GET http://juice-shop:3000/ftp","ts":"2026-12-12T09:22:03Z"}

event: activity
data: {"id":883,"worker":"w1","type":"finding","text":"Unauthenticated /ftp directory listing","severity":"high","ts":"2026-12-12T09:22:05Z"}

event: activity
data: {"id":884,"worker":"mainagent","type":"chat","text":"Based on the current graph, two endpoints are reachable without authentication.","ts":"2026-12-12T09:22:09Z"}
```

> **Concept**: The **`worker`** field is one of **`planner`, `w1`–`w3`, `mainagent`, `reporter`, `retester`**. In particular, **`mainagent`** means **main-agent conversation** flows through the **same activity stream**, which is why **the conversation survives page reloads**.

---

### 6.7. Creating a Custom Tool

#### Why Custom Tools

ARTEX workers can use **shell, HTTP, file reads, web search, and MCP** out of the box. Registering **an internal API call** or **a specific script format** as a **tool** lets the agent invoke it **consistently**. Custom tools support **`shell`, `command`, `script`, and `http`** kinds.

#### Command: Create an HTTP Custom Tool

```bash
curl -sS -X POST "$ARTEX/api/tools" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "key": "juice_ftp_list",
    "description": "Fetch the Juice Shop /ftp directory listing",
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

#### Expected Response (Illustrative)

```json
{
  "key": "juice_ftp_list",
  "description": "Fetch the Juice Shop /ftp directory listing",
  "kind": "http",
  "enabled": true,
  "created_at": "2026-12-12T09:25:00Z",
  "schema_valid": true,
  "system": false
}
```

> **Concept**: **`system: false`** means this is a **user-defined tool**. System tools have handlers bound in code and cannot be edited; user tools are **stored in the database** and **callable by the agent**. **`schema`** is the JSON Schema that tells the agent **which arguments to pass**.

---

### 6.8. Skills API

#### Why the Skills API

**Skills** teach **"how to do it"**—procedural knowledge. You can manage them in **System → Skills**, but **deploying the same skill across instances** is easier via API. ARTEX exposes **`GET /api/skills`**, **`POST /api/skills`**, **`PUT /api/skills/{name}/meta`**, and more.

#### Command: List Skills

```bash
curl -sS "$ARTEX/api/skills" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

```json
{
  "items": [
    { "name": "php2shell", "description": "Promote LFI to RCE via PHP session.upload_progress", "invocations": 12, "tasks": 3 },
    { "name": "jwt-weak-key", "description": "Detect and exploit weak JWT signing keys", "invocations": 4, "tasks": 2 }
  ],
  "total": 2
}
```

#### Command: Create a Skill

```bash
curl -sS -X POST "$ARTEX/api/skills" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "juice-ftp-listing",
    "description": "Check the Juice Shop /ftp listing and identify sensitive files",
    "instructions": "1. Call GET /ftp.\n2. If the response is 200 with a directory listing, record it as a finding.\n3. If backup (*.bak) or config files appear, attempt to download them."
  }'
```

#### Expected Response (Illustrative)

```json
{
  "name": "juice-ftp-listing",
  "description": "Check the Juice Shop /ftp listing and identify sensitive files",
  "path": "skills/juice-ftp-listing/SKILL.md",
  "created": true
}
```

> **Concept**: Skills are stored at **`skills/<name>/SKILL.md`**. **Names allow only lowercase letters, digits, and hyphens**. You can check **invocation history** with **`GET /api/skills/{name}/usage`**.

---

### 6.9. Inspecting the Egress Allowlist

#### Why Check Egress

ARTEX routes outbound traffic through a **per-task egress proxy** that **blocks connections outside declared scope**. The API lets you confirm the allowlist is **configured as intended**. BaaRai v0.7.x exposes **`GET /api/tasks/{id}/egress`**, returning **the number of allow rules, whether `egress.jsonl` exists and its size/mtime, and the last 100 decisions**.

#### Command: Get the Egress Allowlist

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/egress" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

> **Concept**: **`decision: deny`** is **evidence that an out-of-scope connection was actually blocked**. If **`example.com` shows `allow`**, the allow rules are **too broad** and should be **fixed immediately**.

---

### 6.10. Report Export and Retest

#### Why the Report API

When a task finishes, the **reporter** consolidates findings and **merges duplicates**. Calling **`GET /api/report`** returns the report as **JSON or Markdown**.

#### Command: Get the Report

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/report" \
  -H "Authorization: Bearer $TOKEN" | jq
```

#### Expected Response (Illustrative)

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

#### Command: Start a Retest

```bash
curl -sS -X POST "$ARTEX/api/findings/7/retest" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"fixed_version":"Juice Shop v19.0.0","conditions":"same session, same path"}'
```

#### Expected Response (Illustrative)

```json
{
  "id": 301,
  "finding_id": 7,
  "status": "running",
  "conversation_id": 18,
  "started_at": "2026-12-12T09:36:10Z"
}
```

> **Concept**: Retests run in an **independent agent session**, and the result is recorded as **`Still Reproducible`**, **`Fixed`**, or **`Inconclusive`**. If **`Fixed`**, the finding status updates automatically **while preserving original evidence**.

---

### 6.11. End-to-End Automation Script

This script performs **login → task creation → activation → coverage polling → report output** in one go.

```bash
#!/usr/bin/env bash
set -euo pipefail

ARTEX=${ARTEX:-http://127.0.0.1:8787}
ADMIN_PASSWORD=${ADMIN_PASSWORD:?set the admin password as an environment variable}

TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"password\":\"$ADMIN_PASSWORD\"}" | jq -r '.token')

TASK_ID=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"Automation lab",
    "goal":"Check whether any sensitive files at http://juice-shop:3000 are accessible without authentication, and capture the actual HTTP responses as evidence.",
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

### 6.12. Lecture 6 Checklist

- [ ] Obtained a **JWT token** via `/api/auth/login`
- [ ] Created a task with `POST /api/tasks` and confirmed **`id` and `exp_id`**
- [ ] Read **`severity_counts` and `workers`** from `GET /api/tasks/{id}`
- [ ] Checked **denominator / tested / backlog** in `GET /api/tasks/{id}/coverage`
- [ ] Checked **untested assets and reasons** in `GET /api/tasks/{id}/frontier`
- [ ] Queried **anchors (linked intents/facts/findings)** via `GET /api/tasks/{id}/assets/{asset_id}/refs`
- [ ] Searched a **body substring** with `GET /api/traffic/search`
- [ ] Handled approvals directly via **`GET /api/intercept/pending`** and **`/decide`**
- [ ] Distinguished `planner`, `w1`, and `mainagent` events in the **SSE stream**
- [ ] Created a **custom HTTP tool** with `POST /api/tools`
- [ ] **Created a skill** with `POST /api/skills` and confirmed the `SKILL.md` path
- [ ] Confirmed **out-of-scope connections are `deny`** in `GET /api/tasks/{id}/egress`
- [ ] Reviewed **duplicate-merged vulnerability folders** in `GET /api/tasks/{id}/report`
- [ ] **Started a retest** with `POST /api/findings/{id}/retest`

---

> **End of Document** — Every API call in this tutorial must be used **only against systems you own or have written authorization to test**. JWT tokens carry **the same authority as the password**, so never expose them in scripts, logs, or backups.
