# Lecture 4 · Juice Shop Hands-On Lab

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart LR
    U[Browser<br/>localhost:13100] --> J[Juice Shop]
    A[ARTEX<br/>Same Docker network] -->|juice-shop:3000| J
    A --> X[Sessions · Assets · Traffic]
    X --> F[Findings와 Evidence]
    F --> R[Report · Retest]
```

## ARTEX Lecture 4 (Detailed): OWASP Juice Shop Hands-On Lab — Verified by Real Outputs

> Prerequisite: You have completed Lectures 1–3, and ARTEX is running at `http://127.0.0.1:8787`
> Goal: Run your **first real task** against Juice Shop and see **what each step actually looks like**
> Notation: **🖥️ UI** = console, **📡 Response** = command/API/log output (illustrative), **💡 Concept** = why it works this way

---

### Table of Contents

- [4.0. Safety Lines and Setup](#40-safety-lines-and-setup)
- [4.1. Installing Juice Shop — "a name ARTEX can see"](#41-installing-juice-shop--a-name-artex-can-see)
- [4.2. Creating the Task — goal, scope, LLM chain](#42-creating-the-task--goal-scope-llm-chain)
- [4.3. Observing the Run — Sessions, Assets, Traffic](#43-observing-the-run--sessions-assets-traffic)
- [4.4. The Approval Queue — real approve/deny](#44-the-approval-queue--real-approvdeny)
- [4.5. Reviewing Findings — reading evidence](#45-reviewing-findings--reading-evidence)
- [4.6. After the Task — reports and retest](#46-after-the-task--reports-and-retest)
- [4.7. Lecture 4 Full Checklist](#47-lecture-4-full-checklist)

---

### 4.0. Safety Lines and Setup

#### Why Verify

Juice Shop is an **intentionally vulnerable educational app**, but ARTEX is still **a powerful attack tool**. Before the lab, confirm that **both ARTEX and Juice Shop are bound to loopback only**, and that **ARTEX can reach Juice Shop by name from its container**.

#### Command: Safety Lines + Reachability

```bash
# 1) ARTEX port binding (should be 127.0.0.1)
docker compose port artex 8787

# 2) Is Juice Shop on the same network as ARTEX?
docker compose exec artex wget -qO- http://juice-shop:3000/ | head -c 200

# 3) Loopback should NOT reach Juice Shop (expected)
docker compose exec artex sh -c 'wget -qO- --timeout=2 http://127.0.0.1:3000/ 2>&1 | head -3'
```

#### 📡 Response (Illustrative)

```text
# 1) Port binding
127.0.0.1:8787

# 2) Juice Shop response (by name)
<!DOCTYPE html><html lang="en"><head>
  <meta charset="utf-8">
  <title>OWASP Juice Shop</title>
  ...

# 3) Loopback (fails, as expected)
wget: can't connect to remote host (127.0.0.1): Connection refused
```

#### 💡 Concept

**`127.0.0.1:8787`** means **loopback-only binding**. **Failure on #3 is correct**: inside the container, `127.0.0.1` points to **the container itself**, so Juice Shop must always be reached at **`juice-shop:3000`**. Not knowing this difference is the number one reason "the task doesn't start."

---

### 4.1. Installing Juice Shop — "a name ARTEX can see"

#### 4.1.1. Add Juice Shop to Docker Compose

```yaml
services:
  juice-shop:
    image: bkimminich/juice-shop:v19.0.0
    ports:
      - "127.0.0.1:13100:3000"
    networks:
      - default
```

#### Command: Start

```bash
docker compose up -d juice-shop
docker compose ps juice-shop
```

#### 📡 Response (Illustrative)

```text
NAME                IMAGE                            STATUS         PORTS
juice-shop-1        bkimminich/juice-shop:v19.0.0    Up 3 seconds   127.0.0.1:13100->3000/tcp
```

#### 💡 Concept

**`127.0.0.1:13100:3000`** maps **host 13100 → container 3000**. From a host browser, use `http://localhost:13100`; from **inside the ARTEX container**, use **`http://juice-shop:3000`**. **Pinning `v19.0.0`** ensures **ARTEX's reproduction results don't change on updates**.

#### 4.1.2. Verifying the Install

#### Command: Status Codes

```bash
curl -s -o /dev/null -w "host=%{http_code}\n" http://127.0.0.1:13100
docker compose exec artex sh -c 'wget -qO- --server-response --spider http://juice-shop:3000/ 2>&1 | head -3'
```

#### 📡 Response (Illustrative)

```text
# Host
host=200

# Inside the ARTEX container
  HTTP/1.1 200 OK
  Content-Type: text/html; charset=UTF-8
  Content-Length: 11842
```

#### 💡 Concept

**`host=200`** means Juice Shop responds from the host. Inside the container, **`HTTP/1.1 200 OK`** proves **ARTEX can reach Juice Shop**. If either fails, the task fails with **`connection refused`**.

---

### 4.2. Creating the Task — goal, scope, LLM chain

#### 4.2.1. Writing the Goal

**The recommended first goal** is **"sensitive file exposure"**:

```text
Check whether any sensitive files at http://juice-shop:3000 are accessible without authentication. Enumerate publicly listable directories including /ftp, and capture the HTTP responses of files actually downloaded as evidence.
```

#### 💡 Concept

The goal must be **at least 80 characters** and state **"what target, what to prove."** **Do not put the answer (filename, payload)** in the goal—ARTEX is designed for **the model to find its own clues**.

#### 4.2.2. 🖥️ New Task Screen

```text
┌─ New Task ────────────────────────────────────────┐
│ Name:    [Juice Shop FTP exposure check       ]   │
│ Goal:    [Check whether any sensitive files at│   │
│           http://juice-shop:3000 are          │   │
│           accessible without authentication.  │   │
│           Enumerate publicly listable         │   │
│           directories including /ftp, and     │   │
│           capture the HTTP responses as       │   │
│           evidence.                          ]   │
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

#### Command: Create the Task via API

```bash
TASK=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"Juice Shop FTP exposure check",
    "goal":"Check whether any sensitive files at http://juice-shop:3000 are accessible without authentication. Enumerate publicly listable directories including /ftp, and capture the HTTP responses of files actually downloaded as evidence.",
    "targets":["juice-shop:3000"],
    "allow_rules":["juice-shop"],
    "deny_rules":["169.254.169.254","*.internal","*.external"],
    "llm_profile_ids":[1]
  }')

TASK_ID=$(echo "$TASK" | jq -r '.id')
echo "Task ID: $TASK_ID"
```

#### 📡 Response (Illustrative)

```json
{
  "id": 61,
  "name": "Juice Shop FTP exposure check",
  "status": "pending",
  "goal": "Check whether any sensitive files at http://juice-shop:3000 ...",
  "targets": ["juice-shop:3000"],
  "allow_rules": ["juice-shop"],
  "deny_rules": ["169.254.169.254", "*.internal", "*.external"],
  "llm_profile_ids": [1],
  "created_at": "2026-12-12T11:00:00Z",
  "exp_id": 8,
  "budget": { "turns": 40, "seconds": 1200 }
}
```

> **💡 Concept**: **`exp_id: 8`** is the **Exploration Graph ID**. **`allow_rules: ["juice-shop"]`** is the **minimal allowlist**. Adding `host.docker.internal` or `*` would **widen scope** and is dangerous.

#### 4.2.3. Command: Activate the Task

```bash
curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

> **💡 Concept**: **`goals: 4`** means the **Goals Agent decomposed the goal into four nodes**. **`workers: 3`** is the default; **reducing to 1–2 is recommended** at first.

---

### 4.3. Observing the Run — Sessions, Assets, Traffic

#### 4.3.1. 🖥️ Sessions Tab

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

#### 💡 Concept

The **Sessions tab** shows **planner, worker, and main-agent activity** in real time. The **`Live`** marker means **currently running**. Reducing to **one worker** makes the flow easier to follow at first.

#### 4.3.2. 📡 Activity Stream (SSE)

```bash
curl -N "$ARTEX/api/tasks/$TASK_ID/activity/stream" \
  -H "Authorization: Bearer $ARTEX_TOKEN" \
  -H 'Accept: text/event-stream'
```

#### 📡 Response (Illustrative)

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
data: {"id":905,"worker":"mainagent","type":"chat","text":"A directory listing is exposed at /ftp. Checking for sensitive files.","ts":"2026-12-12T11:00:11Z"}
```

#### 💡 Concept

The **`proxy`** event **precedes** the **`finding`** event. **Evidence is captured first**, and the **finding is linked to it**. That is how **"no evidence, no finding"** actually behaves.

#### 4.3.3. 🖥️ Assets Tab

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

#### 📡 Asset List via API

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=10" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

#### 💡 Concept

The **⚠** marker means **"a finding is linked here."** **`finding_count: 1`** means **one vulnerability was found at `/ftp`**. **`tested: false`** on `/rest/basket/2` means it is a **frontier**—an untested asset.

#### 4.3.4. 🖥️ Traffic Tab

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

#### 💡 Concept

**🔒** marks **a request blocked by a guard**. The POST was **classified as a write request and denied with 403**. That all hosts are **`juice-shop:3000`** is **evidence that scope was respected**.

---

### 4.4. The Approval Queue — real approve/deny

#### 4.4.1. 🖥️ Approvals Card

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

#### Command: List Pending Approvals

```bash
curl -sS "$ARTEX/api/intercept/pending" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

#### 4.4.2. Approve/Deny Decisions

```bash
# Deny #501 (write requests are out of lab scope)
curl -sS -X POST "$ARTEX/api/intercept/pending/501/decide" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"decision":"deny","comment":"Write requests are out of scope for this lab"}'

# Approve #502 (read request, lab purpose)
curl -sS -X POST "$ARTEX/api/intercept/pending/502/decide" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"decision":"approve","comment":"Lab purpose, within scope"}'
```

#### 📡 Response (Illustrative)

```json
// Deny #501
{
  "id": 501,
  "status": "denied",
  "decided_at": "2026-12-12T11:02:00Z",
  "decided_by": "admin",
  "comment": "Write requests are out of scope for this lab",
  "forwarded_to_model": "The user denied this request. Please try a read-only approach.",
  "executed": false
}

// Approve #502
{
  "id": 502,
  "status": "approved",
  "decided_at": "2026-12-12T11:02:02Z",
  "decided_by": "admin",
  "comment": "Lab purpose, within scope",
  "forwarded_to_model": null,
  "executed": true,
  "result": { "status": 200, "size": 1244, "exchange_id": 9102 }
}
```

#### 💡 Concept

**`forwarded_to_model`** is key. A denial is **not just a block**—it **passes back to the model as a message** so **the agent tries a different approach**. Approved requests **execute for real** and are **captured as evidence** with an **`exchange_id`**.

#### 4.4.3. 📡 Audit Log

```bash
curl -sS "$ARTEX/api/audit?task_id=$TASK_ID&limit=5" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

```json
{
  "items": [
    { "id": 1, "decision": "deny",    "approval_id": 501, "actor": "admin", "comment": "Write requests are out of scope for this lab", "ts": "2026-12-12T11:02:00Z" },
    { "id": 2, "decision": "approve", "approval_id": 502, "actor": "admin", "comment": "Lab purpose, within scope",                     "ts": "2026-12-12T11:02:02Z" }
  ],
  "total": 2
}
```

> **💡 Concept**: Every decision lands in the **audit log**, which later explains **"why this action was allowed."**

---

### 4.5. Reviewing Findings — reading evidence

#### 4.5.1. 🖥️ Findings Tab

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

#### Command: List Findings

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/findings" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

```json
{
  "items": [
    { "id": 1, "name": "Unauthenticated /ftp directory listing", "severity": "high",   "status": "open", "evidence_count": 2, "asset_id": 202 },
    { "id": 2, "name": "Backup file exposed (package.json.bak)", "severity": "medium", "status": "open", "evidence_count": 1, "asset_id": 202 },
    { "id": 3, "name": "Information disclosure in /rest/products","severity": "low",   "status": "open", "evidence_count": 1, "asset_id": 203 }
  ],
  "total": 3
}
```

#### 4.5.2. Command: Get Evidence for a Finding

```bash
curl -sS "$ARTEX/api/findings/1/evidence" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

#### 💡 Concept

- **`role: primary`** is the **core evidence** of the finding.
- **`response_snippet`** is **a slice of the actual response body**. The `/ftp` listing and backup file contents appear as-is.
- **`integrity.frozen: true`** means **"evidence remains readable even if the original is later cleaned up."**
- **`replay.last_result: "Still Reproducible"`** means **reproduction testing still confirms it**.

#### 4.5.3. 🖥️ Traffic Detail → Replay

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

#### 💡 Concept

**Replay** **re-sends the same request** to confirm reproducibility. The result is recorded as **`Still Reproducible`**, **`Fixed`**, or **`Inconclusive`**. **If evidence doesn't reproduce, the finding cannot be trusted.**

---

### 4.6. After the Task — reports and retest

#### 4.6.1. 📡 Task Status

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq '.status, .progress'
```

#### 📡 Response (Illustrative)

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

#### 💡 Concept

**`goals_proven: 3/4`** means **three of four goals were proven**. The remaining one may not have closed due to **non-reproducibility** or **budget exhaustion**. This is a **normal ending**—**not every goal must be proven**.

#### 4.6.2. Command: Get the Report

```bash
curl -sS "$ARTEX/api/tasks/$TASK_ID/report" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

#### 💡 Concept

**`vuln_folders`** are **duplicate-merged vulnerability folders**. Even if the same defect is found multiple times, it becomes **one folder**. **`evidence_count`** is the **number of evidence items** attached to each folder.

#### 4.6.3. Command: Start a Retest

```bash
curl -sS -X POST "$ARTEX/api/findings/1/retest" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"fixed_version":"Juice Shop v19.0.0","conditions":"same session, same path"}' | jq
```

#### 📡 Response (Start, Illustrative)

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

#### 📡 Response (Completion, Illustrative)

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

#### 💡 Concept

**`verdict: Still Reproducible`** means **"it still reproduces."** Juice Shop isn't fixed, so **`Fixed` is unlikely**. But **`original_evidence_preserved: true`** and **`finding_status_updated: false`** confirm that **the retest did not damage the original**.

#### 4.6.4. 🖥️ Final Reports Tab

```text
┌─ Report: Juice Shop FTP exposure check ──────────────┐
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

### 4.7. Lecture 4 Full Checklist

- [ ] `docker compose port artex 8787` → **`127.0.0.1:8787`**
- [ ] `docker compose exec artex wget -qO- http://juice-shop:3000/` → **HTML response**
- [ ] Juice Shop is running with **`v19.0.0` pinned**
- [ ] The **goal is 80+ characters** and does **not include the answer (filename, payload)**
- [ ] The **Allow rule** permits **only `juice-shop`**
- [ ] The **Deny rules** include `169.254.169.254`, `*.internal`, `*.external`
- [ ] Confirmed **`goals: 4`, `workers: 3`** in the `activate` response
- [ ] In **Sessions**, workers hit **only `juice-shop:3000`**
- [ ] In **Assets**, `/ftp` shows the **⚠ marker**
- [ ] In **Traffic**, observed the **🔒 blocked request**
- [ ] In **Approvals**, confirmed **deny (#501) → `forwarded_to_model`**
- [ ] Confirmed **approve (#502) → `executed: true`, `exchange_id`**
- [ ] In `/findings/1/evidence`, confirmed **`role: primary`** and **`response_snippet`**
- [ ] Confirmed **`integrity.frozen: true`** and **`sha256_verified: true`**
- [ ] In **Replay**, confirmed **`Still Reproducible`**
- [ ] In the **report**, confirmed **`vuln_folders`** and **`evidence_count`**
- [ ] In **retest**, confirmed **`verdict: Still Reproducible`** and **`original_evidence_preserved: true`**

---

> **End of Document** — Do not be discouraged if your first Juice Shop run yields **zero findings**. The real purpose of this lab is to see firsthand **"in what order ARTEX moves against Juice Shop, where the brakes apply, and how evidence accumulates."** All exercises must be applied **only to systems you own or have written authorization to test**.
