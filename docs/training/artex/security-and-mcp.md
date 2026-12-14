# Security, Vulnerabilities, and MCP

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.



### Known Vulnerabilities and Version Management

Because ARTEX executes attack tools itself, **ARTEX's own vulnerabilities** are also an attack surface. Below are the major issues disclosed as of December 2026, along with mitigations. **Before installation, always verify that your fork and version are not exposed to the items below.**

#### 1. CVE-2026-145659 — Proxy IP Pinning Bypass

| Item | Details |
|---|---|
| **Affected versions** | 0.6.0 and later, below 0.7.0 |
| **Fixed version** | **0.7.0 or later** |
| **Vulnerability** | When using a proxy route, **IP pinning can be bypassed**. Connections to unapproved addresses become possible, potentially **defeating scope controls**. |
| **Fix** | Proxy routes are now handled **by name only** |
| **Mitigation** | **Upgrade to v0.7.0 or later**. If upgrading is not possible, stop using proxy routes and use direct connections only |

> **How to check**: Confirm the version via **System → About** in the console, or via the container image tag (`docker compose images`). If you pinned `ARTEX_TAG` in `.env`, **verify that the pinned tag is 0.7.0 or later**.

#### 2. Indirect Prompt Injection

| Item | Details |
|---|---|
| **Affected versions** | 0.7.0 and earlier |
| **Mitigated version** | **0.7.1** |
| **Vulnerability** | **Malicious content** returned by the target system (e.g., web page bodies, API responses) can manipulate the agent's instructions to **execute arbitrary Bash commands inside the container** or **expose data from shared transcripts**. |
| **Mitigation** | v0.7.1 **forces an ephemeral isolation container** and strengthens processing rules |
| **Mitigation** | **Upgrade to v0.7.1 or later**. Before upgrading, run only in environments that **do not trust target responses** (closed networks, practice apps). |

> **Beginner note**: Prompt injection assumes **"the target may be malicious."** Practice apps like Juice Shop are safe, but **when testing real internet sites, always use v0.7.1 or later**.

#### 3. Prebuilt Image Backdoor

| Item | Details |
|---|---|
| **Affected** | **Prebuilt images of unknown origin**, such as `tomicdd/artex` |
| **Vulnerability** | The image may contain an **unauthenticated remote command execution (RCE) backdoor** |
| **Mitigation** | Use a fork that **builds from source**. A representative example is **`failsafe-security/artex`**, which audits the v0.3.15 source before building, removes backdoors, binds the console to loopback only, does not publish the recording proxy, and applies `no-new-privileges`. |

> **Principle**: Use only images from **official repositories (RuoJi6, BaaRai) or audited forks**. **Do not trust unofficial images** found via Docker Hub search.

#### 4. Guardrail Bypass

| Item | Details |
|---|---|
| **Affected** | Broadly applicable (not limited to a specific version) |
| **Details** | Independent analysis indicates that ARTEX's **rule-based guards are not consistently enforced and can be bypassed**. In some versions, **the LLM judge was off by default**, and a judge error **defaulted to allowing the action**. |
| **Mitigation** | Treat guards as **"friction and record-keeping," not "scope proof."** Set **LLM Judge ON**, **Human Approval ON**, and **Deny Rules** manually, and **review the audit log regularly**. |

#### 5. Version Check and Patch Checklist

After installation and after every update, verify:

- [ ] Confirm the **application image tag** with `docker compose images`
- [ ] Confirm the running version is not exposed to **CVE-2026-145659** (0.6.0 to below 0.7.0)
- [ ] Confirm the running version includes the **prompt injection mitigation (0.7.1 or later)**
- [ ] Confirm the image source is an **official repository or an audited fork**
- [ ] Confirm `ARTEX_TAG` in `.env` is pinned to **a CVE-patched version or later**
- [ ] Confirm **LLM Judge ON** and **Human Approval ON**
- [ ] Review the **audit log** for unexpected approvals

> **Update principle**: Follow the order **backup → version check → update → re-run checklist**. After updating, always verify health with **`/api/health`** and confirm that **existing task evidence remains intact** in the Findings tab.

#### 6. Vulnerability Disclosure Response Procedure

When a new CVE is disclosed:

1. **Determine impact**: Check whether your fork and version are affected.
2. **Temporary mitigation**: Until upgrading, disable the affected feature (e.g., proxy routes) or **narrow the target scope further**.
3. **Upgrade**: Once a fixed version is available, **back up and upgrade**.
4. **Re-verify**: After upgrading, confirm normal operation with the **checklist** and **`/api/health`**.
5. **Record**: Log the upgrade date, version, and changes in your **operations journal**.

> **Note**: The original ARTEX source went closed on October 8, 2026, so **CVE patches are primarily distributed through maintained forks** (RuoJi6, BaaRai, failsafe-security, etc.). **Regularly check the release notes of the fork you use.**

## Appendix C: MCP and External Integration

MCP (Model Context Protocol) is the **standard interface that connects ARTEX to other agents and tools**. In ARTEX, MCP works in **two directions**.

| Direction | Meaning | Managed at |
|---|---|---|
| **ARTEX as an MCP server** | External agents **read, create, and control** ARTEX tasks | `/mcp` endpoint (**disabled by default**) |
| **ARTEX as an MCP client** | ARTEX workers **call tools on external MCP servers** | **System → MCP** page in the console |

> **Do not confuse the two**: The **`System → MCP` page** manages **external MCP servers that ARTEX agents call**. It is separate from the **`/mcp` server** that exposes ARTEX itself.

---

### C.1. ARTEX Built-in MCP Server (`/mcp`)

#### C.1.1. Overview

ARTEX provides an MCP server at the **`/mcp` endpoint** that lets **external agents manage tasks**. It is **disabled by default** and must be explicitly enabled by an administrator.

#### C.1.2. Tools and Scopes

An MCP token sees only the tools **within its scope**. Representative tools:

| Tool | Function | Required scope |
|---|---|---|
| **`read`** | **Read** tasks, findings, assets, traffic, etc. | `read` |
| **`task:create`** (`spawn_task`) | **Create and start a new task**. Can include `company_ids`, `category_id` | `task:create` |
| **`task:control`** | `pause_task` / `resume_task` / `add_task_hint` — **pause, resume, or add hints** | `task:control` |

> **Capabilities not exposed**: **Creating/modifying custom tools, managing MCP or skills, reading/writing workspace files, LLM keys, and system settings** are **not exposed** through MCP. Even if a token leaks, the **platform as a whole cannot be taken over**.

#### C.1.3. Security Model

The `/mcp` endpoint uses a **different security model from the regular console**.

- **No Basic Auth**: `/mcp` **bypasses HTTP Basic Auth** and does **not accept the console password or admin login token**. It accepts **only a dedicated MCP access token**.
- **Source IP allowlist**: The README instructs you to check a **source allowlist** of IP addresses or CIDR ranges **before the token**. Sources not on the list receive **403**. Behind a reverse proxy, **trusted-proxy settings** make ARTEX read **only the `X-Forwarded-For` from the designated proxy**.
- **Browser requests with an `Origin` header are rejected**: Requests carrying an `Origin` header are rejected with **403**, and `/mcp` **sends no CORS headers**. It is **not designed for direct browser calls**.
- **Audit log**: The MCP settings page retains the **most recent 20,000 calls**.

#### C.1.4. Enabling and Issuing Tokens (Conceptual)

1. **Enable the MCP server** in the console (disabled by default).
2. Add the IP or CIDR of the host running the external agent to the **source allowlist**.
3. Issue an **MCP access token**, specifying its **scope** — e.g., `read` only, `read + task:create`, or `read + task:create + task:control`.
4. Connect the external agent to **`/mcp`** and authenticate with the **Bearer token**.
5. Review the **audit log** for call history.

> **HTTPS is mandatory**: `/mcp` relies on the **source allowlist** and the **token**, so **exposing it over plain HTTP risks token sniffing**. Always place it **behind TLS termination** (e.g., a reverse proxy) or use it **only on loopback/VPN**.

---

### C.2. Using ARTEX as an MCP Client (Calling External MCP Servers)

#### C.2.1. Overview

ARTEX **workers (execution agents)** can call tools on **remote MCP servers**, extending ARTEX's base tools (shell, HTTP, file reads, web search) with **external capabilities**.

#### C.2.2. Example: Playwright MCP

The ARTEX Docker image includes a **Playwright-based browser MCP**, letting agents **control a real browser** for JavaScript-rendered pages and login flows.

- In v0.7.0, the **browser MCP starts offline**. Instead of `npx @playwright/mcp`, it runs the **`playwright-mcp` binary bundled in the image** with `--headless --browser chromium`.
- A **shared browser** feature lets **operators watch live and take over**. The shared-browser gate enforces the **operator hold and active lease on every HTTP request and WebSocket message**, so operator take-over cannot be bypassed.

#### C.2.3. Registering an MCP Server (Conceptual)

1. Go to **System → MCP** in the console.
2. Add a **new MCP server**. Choose **HTTP/SSE** or **stdio** transport.
3. Enter the server's **endpoint URL** or **run command**.
4. Configure **authentication headers** if needed.
5. **Test** that workers can call the server's tools.

#### C.2.4. stdio MCP and Sandboxing

**stdio-based MCP servers** run as **local processes**. ARTEX v0.7.1 changed the panel so that it **does not start stdio MCP servers in sandbox mode**, preventing **an agent from bringing local execution back onto the server**. This is a hardening measure against agents spawning arbitrary local processes.

---

### C.3. MCP Security Considerations

#### C.3.1. SSRF Guard

MCP HTTP clients **refuse connections to loopback, link-local, metadata, and NAT64-embedded blocked addresses**, unless **`ARTEX_MCP_ALLOW_LOCAL`** is set. This blocks **lateral movement into internal networks via an MCP server**.

#### C.3.2. Egress Allowlist

As of v0.7.1, the **egress allowlist is operator-owned**, so an agent cannot add external destinations on its own.

#### C.3.3. Residual Risk in Playwright MCP

Playwright MCP runs under the **same executor UID as the agent's Bash**. During a run, **same-UID agent processes can read the per-run token embedded in Playwright MCP's `--cdp-endpoint` argument**. The token is **revoked immediately when the run ends**, but **residual risk exists while the run is active**.

#### C.3.4. Least-Privilege MCP Tokens

Because `spawn_task` **runs actual security testing**, verify that an external agent is trustworthy before granting `task:create`. Start with a **read-only token** and expand only as needed.

---

### C.4. MCP vs. Skills vs. API

| Aspect | MCP | Skills | REST API |
|---|---|---|---|
| **Purpose** | Connect external tools/agents | Teach procedures and knowledge | Programmatic control |
| **Form** | Protocol (HTTP/SSE, stdio) | Folder + `SKILL.md` | HTTP endpoints |
| **Auth** | Bearer token (scoped) | None | JWT / session |
| **Typical use** | Playwright browser, external task management | PHP2Shell exploit | Console automation, CI integration |

> **How to choose**: Use **MCP to connect tools**, **skills to teach procedures**, and the **REST API to control ARTEX from a program**.

---

### C.5. MCP Checklist

- [ ] Is the `/mcp` server **enabled only when needed**?
- [ ] Is the **source IP allowlist** configured? (checked before the token)
- [ ] Is the MCP token **least-privilege**? (expand `read` → `task:create` → `task:control` only as needed)
- [ ] Is `/mcp` exposed **only over HTTPS or inside a VPN**?
- [ ] Is the **audit log** reviewed regularly for unexpected MCP calls?
- [ ] When registering external MCP servers, is the **stdio sandbox guard** in effect?
- [ ] Is **`ARTEX_MCP_ALLOW_LOCAL`** set only when necessary?
