# Lecture 5 · Advanced Features Lab

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart TD
    T[One task] --> A[Asset Graph]
    T --> M[Main Agent intervention]
    T --> L[LLM Rotation]
    T --> P[MCP tools]
    T --> N[Noise Governor]
    N --> R[Retest]
```

## ARTEX Lecture 5 (Detailed): Advanced Features Lab — Working with One Task from Multiple Angles

> Prerequisite: You have completed Lectures 1–4, Juice Shop is running at `http://juice-shop:3000`, and you are logged into the ARTEX console (`http://localhost:8787`)
> Goal: Move beyond a "run-once tool" and learn to use ARTEX as a **platform you observe, intervene in, extend, and verify**
> Notation: **🖥️ UI** = what you see in the console, **📡 Response** = what the API/console returns (illustrative), **💡 Concept** = why it matters

---

### Table of Contents

- [5.0. Setup: Verify the Lab Environment](#50-setup-verify-the-lab-environment)
- [5.1. Exploring the Asset Graph](#51-exploring-the-asset-graph-draw-the-map-before-you-attack)
- [5.2. The Interactive Main Agent and `/btw`](#52-the-interactive-main-agent-and-btw-humans-change-direction)
- [5.3. LLM Rotation](#53-llm-rotation-models-share-the-work)
- [5.4. Connecting an MCP Server](#54-connecting-an-mcp-server-extend-tools-like-plugins)
- [5.5. The Noise Governor and Retest](#55-the-noise-governor--retest-control-speed-and-verification)
- [5.6. Putting It Together](#56-putting-it-together-the-five-features-as-one-flow)
- [5.7. Lecture 5 Checklist](#57-lecture-5-checklist)

---

### 5.0. Setup: Verify the Lab Environment

#### Why Verify

Every exercise in 5.1–5.5 requires that **Juice Shop is reachable by name from the ARTEX container**. Inside the container, `localhost:3000` points to ARTEX itself, so you must use **`juice-shop:3000`**.

#### Command: Verify the Environment

```bash
export ARTEX=http://127.0.0.1:8787
export ARTEX_TOKEN=$(curl -sS -X POST "$ARTEX/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"password":"<admin password>"}' | jq -r '.token')

# Is Juice Shop reachable from the ARTEX container?
docker compose exec artex wget -qO- http://juice-shop:3000/ | head -c 100

# Is ARTEX healthy?
curl -sS "$ARTEX/api/health" | jq
```

#### 📡 Response (Illustrative)

```text
# 1) Juice Shop response
<!DOCTYPE html><html><head><title>OWASP Juice Shop</title>...

# 2) ARTEX health
{
  "ok": true,
  "version": "0.7.1",
  "db": "connected",
  "llm_profiles": 2,
  "skills": 2,
  "mcp_servers": 1
}
```

#### 💡 Concept

`llm_profiles: 2` is what you will use for **5.3 LLM Rotation**, and `mcp_servers: 1` is what you will use for **5.4 MCP**. Checking these numbers **before the lab** prevents the "why isn't rotation working" problem.

#### Start a Lab Task

```bash
TASK_ID=$(curl -sS -X POST "$ARTEX/api/tasks" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name":"Lecture 5 detailed lab",
    "goal":"Check whether any sensitive files at http://juice-shop:3000 are accessible without authentication. Enumerate publicly listable directories including /ftp, and capture the HTTP responses of files actually downloaded as evidence.",
    "targets":["juice-shop:3000"],
    "allow_rules":["juice-shop"],
    "deny_rules":["169.254.169.254","*.internal","*.external"],
    "llm_profile_ids":[1,2]
  }' | jq -r '.id')

curl -sS -X POST "$ARTEX/api/tasks/$TASK_ID/activate" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

> **💡 Concept**: **`llm_chain`** shows **which models this task will use, in what order**. `position: 0` is the **first failover candidate**, and **when you enable rotation in 5.3**, each worker is assigned the next profile in the chain.

---

### 5.1. Exploring the Asset Graph: "Draw the Map Before You Attack"

#### 5.1.1. Why Look at the Asset Graph First

ARTEX has **two graphs**:

| Graph | Question | Scope |
|---|---|---|
| **Asset Graph** | "What exists?" | **Shared across all tasks** (global) |
| **Exploration Graph** | "What was tried, and what came out?" | **Independent per task** |

Without this split, the agent would have to re-decide **"have I already tested this endpoint?"** every time. With the asset graph, you can immediately see **"this asset has not yet been tested by any intent."** This is the foundation of **coverage**.

#### 5.1.2. 🖥️ What the Assets Tab Shows

After the task runs for **1–2 minutes**, **pause** it and open the **Assets tab**:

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

What to look for:

- **Node types**: which of `root_domain`, `subdomain`, `ip`, `service`, `app`, `endpoint` were created.
- **Parent-child relationships**: do endpoints appear as **child nodes** under `juice-shop:3000`?
- **Deduplication**: duplicate discoveries of the same endpoint merge into **one node**. ARTEX **computes deduplication keys automatically**.

> **💡 Concept**: The ⚠ marker means **"this asset has a linked finding."** If `/ftp` has ⚠, ARTEX has likely already found a **sensitive file exposure**.

#### 5.1.3. 🖥️ The `/ftp` Asset Detail Panel

Click `/ftp` and the right panel opens:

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

This panel is the result of **anchors**. The `exploration_anchors(node_id, asset_id)` table links **exploration nodes and assets bidirectionally**.

> **💡 Concept**: Being able to trace **"which asset this vulnerability came from"** and **"which tests this asset has undergone"** bidirectionally is the foundation of evidence-based findings.

#### 5.1.4. 📡 Getting the Same Data via API

```bash
# List assets
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets?type=endpoint&limit=5" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq

# Get anchors for one asset
curl -sS "$ARTEX/api/tasks/$TASK_ID/assets/101/refs" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

```json
// 1) Asset list
{
  "items": [
    { "id": 100, "type": "service",  "value": "juice-shop:3000", "tested": false },
    { "id": 101, "type": "endpoint", "value": "/ftp", "parent_id": 100, "tested": true, "finding_count": 1 },
    { "id": 102, "type": "endpoint", "value": "/rest/products", "parent_id": 100, "tested": true, "finding_count": 0 },
    { "id": 103, "type": "endpoint", "value": "/api/Feedbacks", "parent_id": 100, "tested": false, "finding_count": 0 }
  ],
  "total": 22
}

// 2) Anchors for /ftp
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

> **💡 Concept**: `/api/Feedbacks` with `tested: false` is a **frontier** item. In 5.2, sending a worker a message like **"look at this endpoint"** makes this asset the target of the next intent.

---

### 5.2. The Interactive Main Agent: "Humans Change Direction"

#### 5.2.1. Why Interactive Intervention Matters

ARTEX is **autonomous**, but **the more autonomous it is, the more it needs human judgment**:

- When the agent spends time on **low-priority endpoints**
- When it re-investigates **facts you already know**
- When it drifts toward **out-of-scope assets**

There are **three intervention methods**:

| Method | Target | Characteristic |
|---|---|---|
| **Main Agent chat** | Whole task | Can change direction |
| **`/btw`** | Whole task | **Side question** — does not disrupt the main flow |
| **Worker message** | A specific worker | Adjusts priorities **within that worker's current intent scope** |

#### 5.2.2. 🖥️ Main Agent Chat

The chat panel on the right looks like this:

```text
┌─ Main Agent ──────────────────────────────────────┐
│ [10:00:05] Agent: Starting the task. Decomposed    │
│            the goal into 4 goals.                  │
│                                                    │
│ [10:01:20] Agent: Found 3 files in the /ftp        │
│            directory. Collecting evidence.         │
│                                                    │
│ ┌────────────────────────────────────────────────┐ │
│ │ /btw Of the endpoints discovered so far, how   │ │
│ │ many are reachable without authentication?     │ │
│ └────────────────────────────────────────────────┘ │
│                                                    │
│ [10:02:11] Agent: Based on the current asset       │
│            graph, two endpoints are reachable      │
│            without authentication: `/ftp`          │
│            (directory listing) and                 │
│            `/api/Feedbacks` (GET). Both have       │
│            recorded evidence.                      │
└────────────────────────────────────────────────────┘
```

#### 📡 Response (Illustrative)

```json
{
  "id": 884,
  "worker": "mainagent",
  "type": "chat",
  "text": "Based on the current asset graph, two endpoints are reachable without authentication: /ftp (directory listing) and /api/Feedbacks (GET). Both have recorded evidence.",
  "context": {
    "assets_consulted": [101, 103],
    "findings_consulted": [7],
    "graph_version": 42
  },
  "ts": "2026-12-12T10:02:11Z"
}
```

> **💡 Concept**: **`context.graph_version: 42`** tells you **which point in the graph's history this answer was based on**. It is a safeguard against the agent answering from an **outdated graph**.

#### 5.2.3. Why `/btw`

A normal chat message can **change the main task flow**. For example, "also investigate X" creates **a new intent and shifts priorities**. `/btw` is **"a quick detour question,"** so the Main Agent can answer **without shaking the current task's priorities**.

#### 5.2.4. 🖥️ Sending a Direct Message to a Worker

Click a worker marked **Live** in the **Sessions tab**:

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
│ │ /ftp enumeration is sufficient; now check      │ │
│ │ input validation on /api/Feedbacks.            │ │
│ └────────────────────────────────────────────────┘ │
│                                                    │
│ [10:03:21] w1: Adjusting priorities based on      │
│            your message. Focusing on POST         │
│            input validation on /api/Feedbacks.    │
└────────────────────────────────────────────────────┘
```

#### 📡 Response (Illustrative)

```json
{
  "worker": "w1",
  "intent_id": 34,
  "message_received": "/ftp enumeration is sufficient; now check input validation on /api/Feedbacks.",
  "action": "priority_adjusted",
  "new_focus": "POST /api/Feedbacks input validation",
  "constraint_check": {
    "within_scope": true,
    "requires_approval": true,
    "reason": "write-operation"
  }
}
```

> **💡 Concept**: **`constraint_check`** is the key. Even when a worker receives a human message, it **does not bypass scope or approval rules**. POST requests still go through the **approval queue**. This is the "brakes on autonomy, direction from humans" structure.

---

### 5.3. LLM Rotation: "Models Share the Work"

#### 5.3.1. Why Use Multiple Models

ARTEX chains **multiple LLM profiles**. The default behavior is **ordered failover**: if the first model fails, the next one takes over.

BaaRai v0.7.x adds an optional **`llm_rotate`** feature. When enabled, **each worker intent is distributed round-robin to the next profile in the chain**:

```text
Intent 33 → Worker A → model 1 (DeepSeek Flash)
Intent 34 → Worker B → model 2 (GLM-4.7-Flash)
Intent 35 → Worker C → model 1 (DeepSeek Flash)
Intent 36 → Worker A → model 2 (GLM-4.7-Flash)
```

Seeing the same intent through **different lenses** gains **diversity without extra token cost**.

#### 5.3.2. 🖥️ The Task's LLM Config Control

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

#### Command: Apply the Setting

```bash
curl -sS -X PATCH "$ARTEX/api/tasks/$TASK_ID" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "llm_profile_ids":[1,2],
    "llm_rotate": true,
    "worker_model":"follow"
  }' | jq '.llm_rotation'
```

#### 📡 Response (Illustrative)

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

> **💡 Concept**: **`effective: true`** means **"this setting actually applies."** If **`worker_model_policy` is not `follow`**, `effective` becomes `false`, and **a pinned worker model overrides rotation**.

#### 5.3.3. 🖥️ Verifying Rotation

In the **Sessions tab**:

```text
┌─ Sessions ────────────────────────────────────────┐
│ [Planner]  analyzing situation      (last: 10:04:11) │
│ [Main]     chat idle                (last: 10:04:09) │
│                                                    │
│ ┌─ w1 ──────────────────────────────────────────┐ │
│ │ Intent #35  running    model: deepseek-v4-flash│ │
│ │ Progress: GET /api/Feedbacks                   │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w2 ──────────────────────────────────────────┐ │
│ │ Intent #36  running    model: glm-4.7-flash    │ │
│ │ Progress: GET /rest/basket/2                   │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ w3 ──────────────────────────────────────────┐ │
│ │ Intent #37  running    model: deepseek-v4-flash│ │
│ │ Progress: GET /api/Products/1/reviews          │ │
│ └────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────┘
```

#### 📡 Response (Illustrative)

```json
{
  "workers": [
    { "id": "w1", "intent_id": 35, "model": "deepseek-v4-flash", "profile_id": 1, "chain_position": 0 },
    { "id": "w2", "intent_id": 36, "model": "glm-4.7-flash",    "profile_id": 2, "chain_position": 1 },
    { "id": "w3", "intent_id": 37, "model": "deepseek-v4-flash","profile_id": 1, "chain_position": 0 }
  ],
  "rotation_state": {
    "last_position": 1,
    "next_position": 1
  }
}
```

> **💡 Concept**: If **`chain_position` differs per worker**, rotation is working. **`rotation_state.next_position`** tells you **which profile the next intent will receive**.

#### 5.3.4. When Rotation Doesn't Work

| Symptom | Cause | Fix |
|---|---|---|
| All workers use the same model | **Worker model is pinned** | Change `worker_model` to `follow` |
| Only the first model in the chain is used | **`llm_rotate: false`** | Change to `llm_rotate: true` |
| It never falls through to the second model | **The first model is healthy** | Failover only happens **on failure** (expected) |
| Costs spike even with rotation | **Different models consume different token volumes** | Check per-model usage under `System → LLM` |

---

### 5.4. Connecting an MCP Server: "Extend Tools Like Plugins"

#### 5.4.1. Why MCP Is Needed

ARTEX workers can access **shell, HTTP, file reads, web search, and remote MCP** by default. Connecting an MCP server lets them use **Playwright browser control** as a tool.

Difference from **Skills**:

| Aspect | Skills | MCP |
|---|---|---|
| **What they teach** | **"How to do it"** (procedure) | **"What you can do"** (tool) |
| **Example** | PHP2Shell exploit procedure | Playwright browser control |
| **Form** | Folder + `SKILL.md` | Process/service |

#### 5.4.2. 🖥️ System → MCP Page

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

#### Command: Test the Playwright MCP Connection

```bash
curl -sS -X POST "$ARTEX/api/mcp/servers/1/test" \
  -H "Authorization: Bearer $ARTEX_TOKEN" | jq
```

#### 📡 Response (Illustrative)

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

> **💡 Concept**: The **`tools`** array matters. ARTEX adds this list to the **agent's tool catalog**. The agent can then call **`browser_navigate`** much like an HTTP request.

#### 5.4.3. 🖥️ A Task Goal That Uses MCP

With Playwright MCP connected, create a task targeting a **dynamic page**:

```text
Determine how client-side JavaScript handles user input on the search feature at http://juice-shop:3000. Open the search page with Playwright, verify whether DOM-based XSS is possible, and preserve the executed script and captured HTTP traffic as evidence.
```

#### 📡 Response (Task Creation, Illustrative)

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

> **💡 Concept**: **`required_tools`** is the tool list ARTEX **inferred from the goal**. If `browser_*` is included, **this task fails without MCP**. This shows **"tools make goals possible."**

#### 5.4.4. When a Worker Calls an MCP Tool

#### 📡 Response (Activity Stream, Illustrative)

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

> **💡 Concept**: **`evidence_id: 9021`** points to the **HTTP exchange captured by the recording proxy**. MCP tool calls also pass through the recording proxy, so **browser manipulation leaves evidence**.

#### 5.4.5. MCP Security Notes

- **SSRF guard**: The MCP HTTP client refuses connections to **loopback, link-local, and metadata addresses**.
- **Allow private servers**: To use a local MCP server, add the exact `host:port` to **`ARTEX_LLM_PRIVATE_ENDPOINTS`**.
- **stdio sandbox**: Since v0.7.1, **stdio MCP servers do not start in sandbox mode**, preventing agents from **bringing local execution back onto the server**.

---

### 5.5. The Noise Governor + Retest: "Control Speed and Verification"

#### 5.5.1. Why the Noise Governor Matters

If ARTEX sends requests too quickly:

- The target may return **429/503**.
- In real environments, **IDS/IPS may detect** the traffic.
- It may impose **unnecessary load**.

The **Target Noise Governor** regulates request rate with **per-host token buckets + jitter**.

| Profile | Behavior |
|---|---|
| **`off`** (default) | No limit |
| **`quiet`** | **2 req/s** per host (burst 4, in-flight 1) |
| **`balanced`** | **5 req/s** per host (burst 10, in-flight 2) |
| **`aggressive`** | **20 req/s** per host (burst 40, in-flight 4) |

#### 5.5.2. 🖥️ System → Settings → Target Noise Card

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

#### Command: Change the Profile

```bash
curl -sS -X PATCH "$ARTEX/api/settings/noise" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{"profile":"balanced"}' | jq
```

#### 📡 Response (Illustrative)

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

> **💡 Concept**: **`throttled: 3`** means **"the token bucket ran out and 3 requests had to wait."** **`rejected: 0`** means **"after waiting, all were allowed."** These two numbers tell you whether **the profile is too strict**.

#### 5.5.3. Low-and-Slow Prompt Block

When a noise profile is set, ARTEX **automatically injects speed flags** for tools like **nmap, nuclei, ffuf, and sqlmap** into the **agent prompt**.

#### 📡 Response (Agent Prompt Snapshot, Illustrative)

```text
[TARGET NOISE PROFILE: balanced]
- nmap: use -T2 (polite) instead of -T4
- nuclei: use -rate-limit 10
- ffuf: use -rate 5 -p 0.2
- sqlmap: use --delay=0.5 --threads=1
Respect the target's capacity. If you see 429/503,
stop and report back to the planner.
```

> **💡 Concept**: This block **nudges the agent to slow itself down**. It is a **prompt, not a hard rule**, so the agent can **adjust to the situation**.

#### 5.5.4. 🖥️ Retest Tab

**Task details → Retest tab**:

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

#### Command: Start a Retest

```bash
curl -sS -X POST "$ARTEX/api/findings/7/retest" \
  -H "Authorization: Bearer $ARTEX_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "fixed_version":"Juice Shop v19.0.0",
    "conditions":"same session, same path",
    "limits":"same budget as original"
  }' | jq
```

#### 📡 Response (Start, Illustrative)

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

#### 📡 Response (Completion, Illustrative)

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

> **💡 Concept**: **`verdict: Still Reproducible`** means **"it still reproduces."** Juice Shop is not fixed, so you will rarely see **`Fixed`**. But **`original_evidence_preserved: true`** and **`finding_status_updated: false`** confirm that **the retest did not damage the original**.

#### 5.5.5. What Each Verdict Means

| Verdict | Meaning | Next Action |
|---|---|---|
| **`Still Reproducible`** | Still reproducible | Needs fixing |
| **`Fixed`** | Fixed | Finding status auto-updates |
| **`Inconclusive`** | Cannot determine | Retry with different conditions |

---

### 5.6. Putting It Together: The Five Features as One Flow

```text
[5.1] Explore the Asset Graph → understand "what exists"
        │   (Assets tab, /assets API, anchors)
        ▼
[5.2] Main Agent chat + /btw + worker message → adjust "direction"
        │   (check context.graph_version)
        ▼
[5.3] LLM rotation → widen coverage through "multiple lenses"
        │   (check chain_position)
        ▼
[5.4] MCP (Playwright) → extend "tools" (dynamic pages)
        │   (required_tools, mcp_call events)
        ▼
[5.5] Noise Governor → control "speed"
        │   (throttled / rejected counters)
        ▼
[5.5] Retest → "verification" and stronger evidence
        (verdict, original_evidence_preserved)
```

Once you have experienced this flow, you can use ARTEX not as a **"run-once tool"** but as a **platform you observe, intervene in, extend, and verify**.

---

### 5.7. Lecture 5 Checklist

- [ ] Confirmed node types, parent-child relationships, and ⚠ markers in the **Assets tab**
- [ ] Reverse-looked-up an asset's **Linked exploration (anchors)**
- [ ] Confirmed the same data via **`/api/tasks/{id}/assets/{id}/refs`**
- [ ] Used **`/btw`** and checked **`context.graph_version`**
- [ ] Sent a message to a **running worker** and checked **`constraint_check`**
- [ ] Added two or more profiles to the **LLM chain** and turned **rotation** on
- [ ] Confirmed workers have **different `chain_position` values**
- [ ] Tested the **Playwright MCP** connection and reviewed the **`tools`** list
- [ ] Ran a task whose **`required_tools`** includes `browser_*`
- [ ] Changed the **noise profile** to `balanced` and checked **`throttled`/`rejected`**
- [ ] Started a **retest** and checked **`verdict`** and **`original_evidence_preserved`**

---

> **End of Document** — All exercises in this tutorial must be applied **only to systems you own or have written authorization to test**. JWT tokens carry **the same authority as the password**, so never expose them in scripts, logs, or backups.
