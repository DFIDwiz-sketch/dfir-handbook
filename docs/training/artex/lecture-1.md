# Lecture 1 · Concepts and Architecture

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart TD
    H[User goal] --> G[Goals Agent<br/>structure goal]
    G --> P[Planner<br/>choose next action]
    P --> W[Workers<br/>execute tools]
    W --> C{Guard<br/>allow?}
    C -->|allow| E[store evidence]
    C -->|approval| A[human approval]
    A --> E
    E --> P
```

## Lecture 1: Core Concepts and Internal Architecture

### 1.1. One-Line Definition

ARTEX is an **"autonomous penetration testing platform that keeps its receipts."** In the README's own words: **"autonomous penetration testing that keeps its receipts."**

ARTEX is **not a chatbot wrapped around a scanner.** A planner decomposes objectives into intents, workers execute them with real tools, and the results are recorded in **two linked graphs**. In other words, ARTEX **explores** rather than **converses**.

### 1.2. The Gap ARTEX Fills

| Type | Strength | Limitation |
|---|---|---|
| **Vulnerability scanner** | Repeatable broad coverage, fixed checks | Struggles with multi-step context and business reasoning |
| **Manual tester** | Creative chaining, judgment, business context | Continuous coverage is hard due to cost and schedule |
| **ARTEX (pentest agent)** | Adaptive tool use with **persistent task state** | **Scope, evidence, isolation, and review controls are mandatory** |

A scanner asks **"does a known check match the target?"**; ARTEX asks **"what does this prior response imply for the next test?"**

### 1.3. The Big Picture: One Binary, One Database, One Console

- **Backend**: a single Go binary exposing a REST API, JWT auth, and an **SSE (Server-Sent Events)** stream.
- **Console**: a Next.js UI embedded via `go:embed`, served on **port 8787**.
- **Recording proxy**: intercepts and stores all tool traffic as evidence on **port 8788**.
- **Database**: PostgreSQL. The schema is applied **idempotently** at startup.

ARTEX is **model-agnostic**. It accepts Anthropic-format, OpenAI-format, and local Ollama endpoints, and **the model only proposes; the harness enforces**.

### 1.4. The Agent Team: Who Does What

#### ① Goals Agent — "the translator"
Takes the operator's instruction, **decomposes it into goal nodes**, and **extracts scope** in the process.

#### ② Planner — "the sole orchestrator"
The planner is **the only component in ARTEX that can create intents**.

- It wakes **about 800 ms after a debounce** whenever the graph changes.
- It reads the **graph overview, coverage, and scope**, then **refreshes the todo list**.
- It assigns **0 to N intents** to the **frontier queue**.
- **Blocked assets are rejected at this stage.**

> **Design intent**: Making the planner the sole intent generator is deliberate. It prevents workers from wandering indefinitely and centralizes coverage decisions. In practice, **most planner wake-ups assign 0 intents**, which is exactly the mechanism that stops a finished task from burning tokens forever.

#### ③ Workers — "the executors"
- **Three by default**, each pulling **one intent** at a time.
- They run **real tools** such as **nmap, curl, and Playwright**.
- Every tool call passes through **the guard and the recording proxy**.
- They write **facts, new assets, and findings** to both graphs, then terminate.
- Each worker has a default lifetime of **1,200 seconds (20 minutes)**.

Workers **do not decide what to do**. They only execute the intent the planner gave them.

#### ④ Main Agent — "the human interface"
The conversational interface. Operators use it to inject hints, change priorities, and issue approvals.

#### Additional roles
- **Reporter**: writes a report per finding and **merges duplicate findings of the same defect into one vulnerability folder**.
- **Retester**: independently reproduces whether a fix holds. It may **not delete original evidence or rewrite the original conclusion**.

### 1.4-1. Skills: The Agent's Extensible Capabilities

#### What Is a Skill?

An **ARTEX Skill** is a reusable knowledge package made of **a single folder**. The folder must contain a **`SKILL.md`** file, and may optionally include **reference notes** and **helper scripts**. The `SKILL.md` **front matter** holds the skill's **name** and a **one-line description**, which the agent uses to decide **when to invoke the skill**.

In other words, a skill is **"a manual that teaches the agent a specific procedure."** ARTEX workers read skills from the **`skills` directory** next to the program. By default, workers can access the **shell, HTTP requests, file reads, web search, and remote MCP servers**; skills layer **procedures for specific vulnerability classes** on top of those base capabilities.

#### Skill Structure

```text
skills/
└── php2shell/
    ├── SKILL.md          # name, description, procedure (required)
    ├── notes/            # reference notes (optional)
    │   └── session-upload-progress.md
    └── scripts/          # helper scripts (optional)
        └── poc.py
```

- **`SKILL.md`**: explains why the skill exists and what procedure it teaches. The agent reads this file and decides **"this is the skill to use here."**
- **`notes/`**: holds **context** such as vulnerability background, CVE numbers, and reference links.
- **`scripts/`**: may contain PoCs (Proofs of Concept) or auxiliary scripts.

#### A Representative Built-in Skill: PHP2Shell

ARTEX archives include the **PHP2Shell skill**. It teaches the agent how to promote an **LFI (Local File Inclusion)** into **RCE (Remote Code Execution)** using PHP's **`session.upload_progress`** feature.

The mechanism works as follows:

1. Sending a **multipart upload** causes PHP to **write the uploaded filename into a session file** (`session.upload_progress` is enabled by default).
2. While the upload is **still in flight**, the session file is **included via LFI**.
3. The included code **runs on the server**.

The skill covers the PHP core `session.upload_progress` RCE chain tracked as **CVE-2026-109618 / CVE-2026-109619**, with a CVSS v4 severity of **9.2**. The ARTEX PHP2Shell skill is designed to be **validated in a lab first** and **gated by program policy**.

> **Beginner perspective**: The PHP2Shell skill lets the agent go beyond "I found an LFI" to **"I proved code actually executes."** This is one reason ARTEX differs from a plain scanner.

#### Skills vs. MCP

| Aspect | Skills | MCP Servers |
|---|---|---|
| **Form** | Folder + `SKILL.md` | External process/service |
| **Purpose** | Teach **procedures and knowledge** | Connect **tools and capabilities** |
| **Example** | PHP2Shell exploit procedure | Playwright browser control |
| **Extension** | Add files | Connect via protocol |

Skills tell the agent **"how to do it"**; MCP provides **"what it can do."** The two can be used together.

#### Security Considerations

Skills are powerful, and they **widen the attack surface** too.

- **Vet third-party skills**: Review the contents of externally sourced skills **before execution**. Some forks maintain a **third-party blocklist** and verify **approved download hashes** before running.
- **Minimize skill privileges**: If a skill needs to write files or communicate externally, run it in an **isolated execution environment**.
- **Audit trail**: Skill usage is recorded in the **call audit**, which retains the most recent **20,000 entries**. Periodically check for unexpected skill invocations.

> **Principle**: A skill is **"a knife you hand to the agent."** Before handing it over, confirm **what the knife does.**

#### Adding a Skill (Conceptual)

1. Create a new folder under the **`skills/` directory**.
2. Write a **`SKILL.md`** inside it. Put the **name** and **one-line description** in the front matter, and the **procedure** in the body.
3. Optionally add **`notes/`** and **`scripts/`**.
4. Restart ARTEX or **refresh skills** in the console.
5. Run a task and confirm the **agent invokes the skill**.

### 1.5. The Two Graphs

#### 🗺️ Asset Graph — "the map"
- A **global graph shared across all tasks**.
- Stores **root domains, subdomains, IPs, services, apps, and endpoints**.
- **Parent-child relationships and deduplication keys are computed by the program**; agents submit **raw observations only**.
- The **single source of truth** for **"what exists."**

#### 📓 Exploration Graph — "the journal"
- **One per task**.
- Five node types: **goal, intent, fact, finding, hint**.
- Nodes are linked by edges such as **`spawns`, `derived_from`, `yields`, `proves`**, forming a **lineage chain**.
- Tracks **"which direction derived from which fact and yielded what."**

#### 🔗 Anchors
The two graphs are linked by **`exploration_anchors(node_id, asset_id)`**. This lets you query **"which assets did this exploration direction touch"** and **"which intents tested this asset"** in both directions.

### 1.6. The Execution Loop: Plan → Work → Guard → Prove → Plan Again

1. **Plan**: graph change → planner wakes → reads coverage/scope → assigns intents.
2. **Work**: a worker executes an intent → records facts/findings → terminates.
3. **Guard**: every tool call is checked in the order **intercept rules → LLM judge → human**.
4. **Prove**: each new record wakes the planner again, repeating **until `prove_goal` closes the objective**.
5. **Report/Retest**: the reporter merges duplicates; the retester confirms fixes.

The loop is **event-driven**: it is not a fixed script, but **adapts the next action to new findings**.

### 1.7. Guards: "Brakes on Autonomy"

#### Layer 1: Intercept Rules
- Inspect the **command and arguments** of tool calls.
- Include **argv-prefix rules** and **scope/block gates**.
- Rules are **stored in the database and can be disabled or deleted**. In other words, this is **not a hard sandbox but a control layer**.

#### Layer 2: LLM Judge
- Even calls that pass the intercept rules get **a second review by an LLM**.
- It judges risk using a **snapshot of the script (path, size, SHA-256)**.

#### Layer 3: Human Approval
- **Sensitive commands are held** until an operator approves.
- Approve/deny decisions are written to the **audit log**.

> **Important limitation**: ARTEX's guards are **not a perfect sandbox**. Treat them as **"friction and record-keeping," not "scope proof."**

### 1.8. Evidence: "Every Finding Has a Receipt"

- The **recording proxy (8788)** intercepts and stores **all HTTP traffic** from workers.
- A **browser extension** also captures traffic.
- **Findings, evidence citations, and retests** are bound to the exact request/response.
- Because **all model calls and HTTP requests** pass through a central LLM gateway and the recording proxy, **every reported finding traces back to raw HTTP traffic**.

### 1.9. Common Misconceptions vs. Reality

| Misconception | Reality |
|---|---|
| "One button hacks everything" | **The planner assigns 0 intents most of the time**, and stops when **budget, time, or scope** runs out. |
| "It just figures everything out" | The **goal must be at least 80 characters**, and you must configure **scope, rules, and an LLM chain**. |
| "The guards will handle it" | Guards are **editable in the DB** and are **not perfect scope proof**. |
| "A good model is all you need" | **The model only proposes; the harness enforces**. Without **evidence, approval, and budget**, it isn't ARTEX. |

### 1.10. Lecture 1 Summary: Five Keys to Understanding ARTEX

1. **ARTEX is an agent team, not a scanner**: Goals Agent → Planner → Workers → Main Agent → Reporter/Retester.
2. **Only the planner creates intents**: workers only execute, which **prevents endless wandering**.
3. **Two graphs**: the **Asset Graph** answers "what exists," the **Exploration Graph** answers "what was tried," and **anchors** link them.
4. **The loop is event-driven**: graph change → planner wake (800 ms debounce) → intent assignment → worker execution → record → wake again.
5. **Guards are brakes, evidence is the receipt**: **intercept rules → LLM judge → human**, plus the **8788 recording proxy**.

---
