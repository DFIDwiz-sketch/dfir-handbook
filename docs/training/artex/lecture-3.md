# Lecture 3 · First Task and Evidence Review

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart TD
    N[Create task] --> S[Check scope and goal]
    S --> R[Run and observe]
    R --> Q{Approval pending?}
    Q -->|yes| H[Human approve or deny]
    Q -->|no| F[Review findings]
    H --> R
    F --> V[Verify evidence]
    V --> P[Report and retest]
```

## Lecture 3: From Creating Your First Task to Reviewing Evidence

### 3.0. Mindset: ARTEX Does Not "Hack by Itself"

The ARTEX console is a **web interface on port 8787** where you **create tasks, observe agents, and approve blocked tool calls**. The purpose of your first task is not "produce lots of vulnerabilities" but **"see firsthand how these controls actually behave."**

### 3.1. The Task Creation Screen: What Each Field Means

Go to **Tasks → New task** and fill in the following.

#### ① Description and Goal

- **Goal** is the most important input in ARTEX. It requires **at least 80 characters** and must state **"what target, what to prove."**
- Good example: `"Prove that the login form at http://juice-shop.local is vulnerable to SQL injection, and capture the HTTP request and response that serve as evidence."`
- Bad example: `"Find vulnerabilities"` — no target and no evidence criteria, leaving the planner without direction.
- **Description** is supplementary notes: background, excluded features, reference account details.

#### ② Template (optional)

ARTEX offers **optional templates** at task creation. If you plan to repeat a test type (web app, API), templates let you reuse default goals and rules.

#### ③ Allow / Deny Rules

- **Allow**: the hosts, domains, or IPs this task may reach.
- **Deny**: targets that must never be touched, e.g., `*.internal.corp`, `169.254.169.254` (cloud metadata endpoint).
- **Important**: ARTEX **does not explore assets outside the declared scope.** Keep the allow list **minimal**.

#### ④ LLM Configuration Chain

Specify the models used by the task **in order**. Chaining multiple profiles gives automatic failover when the first model fails.

#### ⑤ Inheriting facts from a previous task (optional)

ARTEX can **inherit facts confirmed in previous tasks**.

### 3.2. Start with a Small Scope

Scope-setting principles for beginners:

1. Start with **one host, one port**.
2. Add **redirects and external CDNs** to the deny list.
3. **Exclude areas requiring authentication** at first.
4. Explicitly block the **cloud metadata IP** (`169.254.169.254`) and **private management ranges**.

### 3.3. Screens You Will See During a Run

| Screen/Tab | What it shows | What a beginner should check |
|---|---|---|
| **Sessions** | Activity of the planner, workers, and main agent | How many workers are running; whether **Live** workers stay in scope |
| **Assets** | Asset graph: domains, subdomains, IPs, services, apps, endpoints | Whether only allowed assets are registered |
| **Traffic** | HTTP requests/responses captured by the recording proxy (8788) | Whether each request's **host is in scope** |
| **Findings** | Vulnerabilities linked to evidence | Whether each finding has **evidence (request/response)** |
| **Approvals** | Tool calls awaiting human approval | Which command was blocked, and why |

**Execution loop**:

1. The planner emits an **intent**.
2. A worker pulls an intent and runs real tools such as **nmap, curl, Playwright**.
3. Every tool call is checked in the order **deny rules → LLM judge → human approval**, and traffic passes through the **recording proxy on 8788** to be stored as evidence.
4. The worker records results as **facts, assets, and findings** in the graphs.
5. These records wake the planner again, repeating **until the goal is proven or budget/time is exhausted**.

> **Beginner tip**: Start by **reducing the worker count to 1–2** so you can follow the flow.

### 3.4. Handling the Approval Queue

Typical actions that need approval:

- Requests that **write** to a database
- Authentication bypass attempts that could lead to **account takeover**
- **Destructive endpoint calls** (e.g., delete APIs)
- Commands attempting **lateral movement**

When an approval request appears, check:

1. **What action is being requested**
2. **Which asset it targets**
3. **Why it was blocked**
4. **Whether evidence can be captured**

Choosing **Approve** or **Deny** records the **requester, decision, reason, and resulting action** in the **audit log**.

### 3.5. Reviewing Findings: "No Evidence, No Finding"

#### Review order

1. Click an item in the **Findings tab**.
2. Check the **linked evidence**.
3. On the **traffic detail page**, **replay** the recorded request.
4. **If it does not reproduce**, that finding is **weak as evidence**.

### 3.6. Intervening Mid-Task

- **Talk to the main agent**: correct direction or add information.
- **Add a prompt**: deprioritize an asset or ask to dig deeper.
- **Message a running worker**: an immediate instruction such as "that path is out of scope, stop."
- **Pause**: stop the flow and review graphs carefully.
- **`/btw`**: ask a **side question** without disrupting the main flow.

### 3.7. After the Task Ends: Reports and Retesting

- The **reporting agent** writes a report per finding and **merges duplicates into one vulnerability folder**.
- The **retesting agent** verifies fixes.
- For beginners, look at **"the number of findings with intact evidence"** rather than "the number of findings."

### 3.7-1. Advanced Operations Features (Optional)

BaaRai v0.7.0 (2026-11-21) added a large set of **operator-focused advanced features**. These are useful when moving from your first task to **real-world operations**.

---

#### 3.7-1.1. Target Noise Governor

Controls **the rate of HTTP requests to the target system**. Useful for low-and-slow scanning, or when the target starts returning 429/503.

##### Profiles

| Profile | Description |
|---|---|
| **`off`** | Default. No rate limiting |
| **`quiet`** | Slowest. Best for evading detection |
| **`balanced`** | Balanced |
| **`aggressive`** | Fastest. When the target can handle it |

##### Where to configure

Select a profile in **System → Settings → Target noise card**.

- Changing the **`noise_profile` setting** on the card **takes precedence over the `ARTEX_NOISE_PROFILE` environment variable**.
- The change applies to **the next WebFetch, HTTP custom tool, and enrich request** and **the next agent prompt**, **without a restart**.
- The card shows **per-host counters**, queryable via **`GET /api/settings/noise`**.

##### Internals

- **Per-host token bucket with jitter**
- **Per-host and global in-flight caps**
- **429/503 backoff**
- **GET deduplication with a short cache**
- **Configurable target User-Agent** (`ARTEX_TARGET_USER_AGENT`)

> **Low-and-slow prompt block**: When a noise profile is set, **speed flags for tools like nmap, nuclei, ffuf, and sqlmap are automatically injected into the agent prompt**, nudging the agent to slow itself down.

##### How beginners should use it

1. Start with **`off`** or **`balanced`** for Juice Shop labs.
2. When testing real internet sites, set **`quiet`** to **reduce detection and blocking risk**.
3. If the target starts returning **429/503**, lower the profile to **`quiet`**.

---

#### 3.7-1.2. Bulk Status Update

On the **Findings page**, you can **select multiple findings and change their status at once**.

##### How to use

1. Go to the **Findings tab**.
2. Select rows with the **checkboxes**.
3. Choose a **status**.
4. Click **Apply**.

##### Server-side behavior

- Processed with **one endpoint, one transaction**.
- There is a **batch size cap**, with **ID deduplication** and **the same validator as the single-row endpoint**.
- Up to **500 findings** can be changed at once.

##### How beginners should use it

- After a lab, bulk-change **false positives** to **`false_positive`**.
- Mark **duplicate findings** as **`duplicate`** to exclude them from reports.

> **Caution**: Bulk changes are recorded in the **audit log**. Confirm **the selected rows are correct** before applying.

---

#### 3.7-1.3. Retest Tab

The **"Retest" tab on the task details page** lets you **page through a task's vulnerabilities**, review past conclusions and evidence, and **start a manual retest**.

##### How to use

1. Go to **task details → Retest tab**.
2. Click **"Retest"** in the vulnerability list, or **"Start Retest"** in the vulnerability detail.
3. Fill in **optional fields**: **fixed version**, **test conditions**, **limits**.
4. An **independent retest agent session** is created while **the current page is preserved**.

##### Verdicts

When the retest completes, it records one of:

- **Still Reproducible**
- **Fixed**
- **Inconclusive**

If the verdict is **`Fixed`**, the finding status automatically updates to **`fixed`** while **preserving all original evidence and reports**.

##### Supported views

- **Flat list**
- **Group-by-task**
- **Asset view**

> **How beginners should use it**: Juice Shop is not fixed, so you will likely see **`Still Reproducible`**. It is still useful for learning **the retest workflow itself**.

---

#### 3.7-1.4. Traffic Archive Export v2

The **v2 traffic archive format** includes **rewrite provenance**.

##### Key changes

- **`ArchiveExchange`** gains **`rewritten` (bool)** and **`rewrite_rule_ids` (`[]int64`)** .
- Includes **only applied rewrite rules**, **sorted ascending and deduplicated**.
- Exchanges **without rewrites omit both fields**.
- **Deterministic output**: exchanges ordered by **(ts, id)**, rule IDs **sorted and distinct**, blobs **sorted**, enabling **byte-identical re-exports**.

##### Compatibility with v1

- **v1 archives** remain readable, and **v2 is backward-compatible with v1**.
- **`TrafficSnapshotID`** is computed **independently of rewrite info**, so **older binaries produce the same ID**.

##### How beginners should use it

- Export in **v2 format** when evidence preservation matters.
- Requests with applied rewrite rules can be **traced later**, making it easier to explain **"why this request was modified."**

---

#### 3.7-1.5. Advanced Operations Checklist

- [ ] Set the **noise profile** appropriately for the target (`off` / `quiet` / `balanced` / `aggressive`)
- [ ] Lowered the profile when the target returns **429/503**
- [ ] Confirmed selected rows before **bulk status changes**
- [ ] Provided fixed version and conditions when **retesting**
- [ ] Confirmed original evidence is preserved on a **`Fixed`** verdict
- [ ] Exported traffic archives in **v2 format** to preserve rewrite provenance

### 3.8. Lecture 3 Checklist

| Step | What to verify |
|---|---|
| **Task creation** | Goal is **80+ characters**, with target and evidence criteria stated |
| **Scope** | Allow list is **minimal**; deny list includes **metadata IPs, external redirects, admin paths** |
| **LLM chain** | The activated profile is included in the chain |
| **Run observation** | In **Sessions**, workers stay within scope |
| **Approval handling** | **Action, target, and blocking reason** reviewed before approving/denying |
| **Finding review** | Each finding has **captured request/response** and reproduces via **replay** |
| **Intervention** | **Paused** and reviewed Assets/Traffic when needed |
| **After completion** | **Duplicate merges** and **retest results** confirmed |

---
