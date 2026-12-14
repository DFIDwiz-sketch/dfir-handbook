# Appendix A · LLM Selection and Setup

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.



## Appendix A-0: LLM Selection Guide — Cost vs. Efficiency

ARTEX ships with no built-in model, so **which LLM you choose is the single biggest factor in cost and efficiency**.

### A-0.1. Cloud API vs. Local Inference

| Aspect | Cloud API | Local inference |
|---|---|---|
| Upfront cost | None (pay per token) | GPU/hardware investment |
| Running cost | Proportional to usage | Electricity only |
| Setup difficulty | Easy (API key only) | Moderate (needs serving) |
| Data security | Sent externally | Stays local |
| Performance | Latest large models | Limited by hardware |
| Best for | Fast start, cost efficiency | Closed networks, sensitive data |

### A-0.2. Model-by-Model Pros and Cons

| Model | Type | Cost | Pros | Cons | Recommended scenario |
|---|---|---|---|---|---|
| **DeepSeek Flash** | Cloud | Very cheap (~$8 per lab) | Best value, tolerant of security testing, fewer observable guardrails | Depends on external API | **Cost-efficiency-first** real-world testing |
| **GLM-4.7-Flash** | Cloud | **Free** | 200K context, streaming and function calling | May be weaker at complex vulnerability chaining | **Basic scanning/recon** with zero budget |
| **AREX-Turbo** | Local (4B, Qwen3.5-based) | Free (hardware only) | 256K context, **optimized for tool use and multi-step research**, runs in 2–4 GB when quantized | Small model, limited complex reasoning | Lightweight operation in a **closed network** |
| **Qwen2.5 7B** | Local (7B) | Free | Runs on CPU, easy setup | Slow and shallow reasoning; struggles to finish complex attacks | **Beginner** mock tests, concept learning |
| **Qwen3.8 27B** | Local (27B) | Free (GPU investment) | Strong performance, 262K context, 24-hour production case study (13 confirmed vulnerabilities) | Needs a GPU, vLLM serving is complex, tool-call parser required | Deep testing **without data leaving your network** |
| **GPT-4o-mini** | Cloud | Cheap | Easy setup, stable | May refuse security-testing prompts | **Fallback** when budget is tight |
| **Claude/GPT frontier** | Cloud | Expensive (~$42 per lab) | Best performance, handles complex chaining | High cost | When **top performance** is required and budget allows |

> **Reference figures**: One security study found that DeepSeek V4.1 Flash solved 10 of 100 practice labs at **under $8 per lab**, while a top-tier model solved 22 labs but cost **about $42 per lab**. In other words, you get roughly **half the performance at a fraction of the cost**.

### A-0.3. Decision Flowchart

1. **Is your budget zero?** → GLM-4.7-Flash (cloud) or Qwen2.5 7B (local)
2. **Must data stay off external networks?** → AREX-Turbo or Qwen3.8 27B (local)
3. **Is cost efficiency the top priority?** → **DeepSeek Flash**
4. **Do you need maximum performance?** → Claude/GPT frontier models (accept the cost)

### A-0.4. Recommended Beginner Path

1. **Stage 1 (getting started)**: Learn how ARTEX flows with GLM-4.7-Flash (free) or Qwen2.5 7B (local).
2. **Stage 2 (real testing)**: Switch to **DeepSeek Flash** to reach **proven findings**.
3. **Stage 3 (hardening)**: If data sensitivity is high, move to **AREX-Turbo** or **Qwen3.8 27B** locally.

---

## Appendix A: LLM Setup for Each Model

ARTEX is **model-agnostic**, so every model is ultimately configured as one of **"Anthropic Messages format," "OpenAI Chat Completions format," or "Ollama (keyless)."** You can configure it either by creating a Profile in the **web console under `System → LLM`** (recommended) or by setting environment variables in `.env`.

> **The most common mistake**: whether to append `/v1` to the Base URL. **Anthropic format omits `/v1`; OpenAI format ends with `/v1`** (or whatever version path the provider specifies).

### A.1. DeepSeek Flash: Configure as Anthropic Format

DeepSeek is typically connected through the **Anthropic protocol** in ARTEX.

#### Web console setup

Go to `System → LLM` → click **`+ 新建`** (New):

| Field | Value |
|---|---|
| **Name** | `DeepSeek Flash` (any label) |
| **Format** | **`Anthropic`** |
| **Model** | `deepseek-v4-flash` (or `deepseek-v4-pro`) |
| **Base URL** | `https://api.deepseek.com/anthropic` |
| **API Key** | Key issued by the DeepSeek platform |

> **Base URL caution**: For Anthropic format, enter **the host only** and **do not append `/v1`**. ARTEX automatically appends `/v1/messages`.

After saving, you must click **`设为激活` (Set Active)** to make it the global default.

#### `.env` environment variable approach

```text
ARTEX_LLM_PROVIDER=anthropic
ARTEX_LLM_MODEL=deepseek-v4-flash
ARTEX_LLM_BASE_URL=https://api.deepseek.com/anthropic
ANTHROPIC_API_KEY=sk-...   # put the DeepSeek key here
```

Putting a DeepSeek key in `ANTHROPIC_API_KEY` may look odd, but ARTEX selects keys based on **protocol format**, so this is correct.

### A.2. GLM-4.7-Flash: BigModel's OpenAI-Compatible Endpoint

GLM-4.7-Flash is offered free on Zhipu's **BigModel platform** and uses an **OpenAI Chat Completions-compatible** endpoint.

#### Web console setup

| Field | Value |
|---|---|
| **Name** | `GLM-4.7-Flash` |
| **Format** | **`OpenAI`** (Chat Completions) |
| **Model** | `glm-4.7-flash` |
| **Base URL** | `https://open.bigmodel.cn/api/paas/v4` |
| **API Key** | Key issued by the BigModel platform |

> **Base URL caution**: BigModel's official Base URL ends in `.../v4`. When entered into an OpenAI-format Profile, ARTEX appends `/chat/completions`. **Use the Base URL exactly as BigModel publishes it.**

#### `.env` environment variable approach

```text
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=glm-4.7-flash
ARTEX_LLM_BASE_URL=https://open.bigmodel.cn/api/paas/v4
OPENAI_API_KEY=<BigModel API key>
```

### A.3. AREX-Turbo: Run Locally via Ollama (Keyless)

AREX-Turbo is a representative lightweight model that ARTEX can connect to directly through Ollama as a **keyless provider**.

#### Step 1: Run the model with Ollama

```bash
ollama run hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M
```

Confirm the Ollama server is running at **`http://127.0.0.1:11434`**.

#### Step 2: Configure the ARTEX web console

| Field | Value |
|---|---|
| **Name** | `AREX-Turbo (Ollama)` |
| **Format** | **`Ollama`** |
| **Model** | `hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M` |
| **Base URL** | `http://127.0.0.1:11434/v1` (default) |

#### Special case: Docker environment

If ARTEX runs **in a Docker container**, `127.0.0.1` inside the container points to **the container itself**, so it cannot reach the host's Ollama. In that case:

- Change the Base URL to **`http://host.docker.internal:11434/v1`** (Docker Desktop).
- On Linux, add **`ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434`** to `.env` so that model listing and connectivity tests can reach the local server.

### A.4. Qwen Series (Qwen2.5 7B / Qwen3.8 27B): OpenAI-Compatible Server such as vLLM

Qwen models are typically served by an **OpenAI-compatible inference server** such as **vLLM** or **SGLang**, then connected to ARTEX in **OpenAI format**.

#### Step 1: Serve Qwen with vLLM

```bash
vllm serve <model path or HuggingFace ID> \
  --served-model-name Qwen3.8-27B \
  --port 8000
```

Once running, **`http://<server IP>:8000/v1`** is the OpenAI-compatible endpoint.

#### Step 2: Configure the ARTEX web console

| Field | Value |
|---|---|
| **Name** | `Qwen3.8-27B (vLLM)` |
| **Format** | **`OpenAI`** (Chat Completions) |
| **Model** | `Qwen3.8-27B` (must match vLLM's `--served-model-name`) |
| **Base URL** | `http://<vLLM server IP>:8000/v1` |
| **API Key** | Leave empty or use a placeholder if vLLM runs without auth |

> **Base URL caution**: For OpenAI format, the URL **must end in `/v1`**.

> **Important**: ARTEX agents depend heavily on **tool calling**, so verify that your served Qwen model **supports function calling**. With vLLM you may need `--enable-auto-tool-choice` and an appropriate `--tool-call-parser`.

### A.5. Model Setup Summary

| Model | ARTEX format | Example model ID | Base URL | API Key |
|:---|:---|:---|:---|:---|
| **DeepSeek Flash** | `Anthropic` | `deepseek-v4-flash` | `https://api.deepseek.com/anthropic` | DeepSeek key |
| **GLM-4.7-Flash** | `OpenAI` | `glm-4.7-flash` | `https://open.bigmodel.cn/api/paas/v4` | BigModel key |
| **AREX-Turbo (Ollama)** | `Ollama` | `hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M` | `http://127.0.0.1:11434/v1` | **Not needed** |
| **Qwen (vLLM)** | `OpenAI` | `Qwen3.8-27B` (served name) | `http://<server IP>:8000/v1` | Depends on vLLM config |

**Common rule**: Anthropic format **omits `/v1`** from the Base URL, while OpenAI format **ends with `/v1`** (or the provider's version path). After configuring, you must click **`设为激活`** to activate the Profile before the agent uses it.

---

### A.6. Advanced LLM and Database Configuration

Beyond the basic setup in Appendix A, this section covers the **AWS Bedrock gateway**, **custom headers**, **LLM profile rotation**, **external PostgreSQL**, and **private endpoints**. Most of these are controlled through **environment variables** set in `.env` or the `environment` section of `docker-compose.yml`.

---

#### A.6.1. AWS Bedrock Gateway

ARTEX does **not** support **direct AWS Bedrock integration (SigV4)**. Instead, connect through a **gateway that exposes the Bedrock `InvokeModel` / `InvokeModelWithResponseStream` paths**.

##### Web console setup

In `System → LLM`, select **`Bedrock gateway`** as the **Format**, then:

| Field | Value |
|---|---|
| **Base URL** | `https://gateway.example.com/bedrock` (gateway address) |
| **Model** | **Full Bedrock model ID** (e.g., `anthropic.claude-3-5-sonnet-20241022-v2:0`) |
| **Bearer token** | Token required by the gateway |
| **Static headers** (optional) | Static headers in `Name: Value` format (newline-separated) |

##### Environment variable setup

```text
ARTEX_LLM_PROVIDER=bedrock-gateway
ARTEX_LLM_BASE_URL=https://gateway.example.com/bedrock
ARTEX_LLM_MODEL=anthropic.claude-3-5-sonnet-20241022-v2:0
ARTEX_LLM_API_KEY=<Bearer token>
ARTEX_LLM_CUSTOM_HEADERS=X-Custom-Header: Value
```

> **Caution**: `ARTEX_LLM_API_KEY` is used as the **Bearer token** for the Bedrock gateway. It is **not** an AWS credential (Access Key / Secret Key).

---

#### A.6.2. Custom Headers (`ARTEX_LLM_CUSTOM_HEADERS`)

If your gateway or proxy requires **additional headers**, specify them via the `ARTEX_LLM_CUSTOM_HEADERS` environment variable. The format is **newline-separated `Name: Value`**.

```text
ARTEX_LLM_CUSTOM_HEADERS=X-API-Version: 2026-01-01
X-Tenant-ID: my-tenant
X-Request-Source: artex
```

- The same format works in the **LLM Profile editor** in the web console.
- Separate multiple headers with **newlines (`\n`)**. In a `.env` file, write them on multiple lines or escape `\n` into a single line.

> **Security note**: If you put **secret values** in custom headers, **those secrets are included in database backups**. Store backup files securely.

---

#### A.6.3. LLM Profile Rotation (Failover)

ARTEX can **chain multiple LLM Profiles** so that if the first model fails, it automatically fails over to the next. This handles **rate limits, billing errors, and transient outages**.

##### Profile priority

The `llm_profiles` table stores **rotation parameters**:

- **Priority**: **Higher values are picked earlier**. However, the **active profile (`is_default`)** is **always first in the chain**, regardless of this value.
- **`pool_exclude`**: If `true`, the profile is **excluded from failover targets**. Agents or tasks can still **explicitly bind** to it.
- **`streaming`**: Defaults to `true` (uses **SSE streaming**).

##### Configuring the chain on a task

When creating a task, add multiple profiles to the **LLM config chain**, **order them**, and enable **Enable multi-LLM worker rotation**. For existing tasks, change the switch or profile order in the **LLM config control** and save.

> **Caution**: **Pinning the worker model** takes precedence over rotation. Set the model to **"follow the task"** under `System → Agents → Worker` so it follows the task's chain.

##### When failover triggers

ARTEX does **not fail over on every error**. It primarily switches to the next profile on **quota or billing errors**. **Authentication errors or an invalid Base URL** will not be fixed by failover.

---

#### A.6.4. External PostgreSQL

ARTEX supports an **external PostgreSQL 16+ instance**. The `postgres` service in `docker-compose.yml` is only the **bundled default**; to use an external DB, remove that service and specify the connection details.

##### Option 1: Full DSN (`ARTEX_PG_DSN`)

```text
ARTEX_PG_DSN=postgres://artex:pass@db.example.internal:5432/artex?sslmode=require
```

- When **`ARTEX_PG_DSN` is set**, it **takes precedence** over the individual `ARTEX_PG_*` variables.
- If the **password contains special characters** (`/`, `?`, `%`, `@`, `:`, spaces), **percent-encode** them. Example: `p@ss` → `p%40ss`.

##### Option 2: Individual variables (`ARTEX_PG_*`)

```text
ARTEX_PG_HOST=db.example.internal
ARTEX_PG_PORT=5432
ARTEX_PG_USER=artex
ARTEX_PG_PASSWORD=yourpass
ARTEX_PG_DBNAME=artex
ARTEX_PG_SSLMODE=require
```

- **`ARTEX_PG_PASSWORD`** takes the **raw** password, not URL-encoded.
- **`ARTEX_PG_SSLMODE`**: one of `disable`, `require`, `verify-ca`, `verify-full`. **`require` or higher** is recommended for external DBs.

> **Important**: The database is **startup configuration** and the system's **single source of truth**, so there is **no runtime DB switcher in the UI**. To change the DB, **restart the stack**.

##### Docker Compose example (remove bundled postgres)

```yaml
services:
  artex:
    environment:
      ARTEX_PG_DSN: postgres://artex:${DB_PASSWORD}@db.example.internal:5432/artex?sslmode=require
    # remove postgres from depends_on
    # remove pgdata from volumes
```

---

#### A.6.5. Private Endpoints (`ARTEX_LLM_PRIVATE_ENDPOINTS`)

By default, ARTEX allows model listing and connectivity tests **only to public internet addresses**. To use Ollama or a gateway on a **private IP, loopback, or Docker bridge**, specify **exact `host:port`** entries in **`ARTEX_LLM_PRIVATE_ENDPOINTS`**, **comma-separated**.

```text
ARTEX_LLM_PRIVATE_ENDPOINTS=ollama:11434,192.168.1.50:8000
```

- **Wildcards are not supported**. Only exact `host:port` entries are allowed.
- If unset or empty, the **strict public-only policy** remains in effect.
- This variable is also tied to mitigating **CVE-2026-145662** (SSRF in the LLM model listing API). To allow private endpoints, you must **explicitly add them to the allowlist**.

> **Docker + Ollama**: To reach a host Ollama from the container, add **`host.docker.internal:11434`** or use **`ollama:11434`** (the service name on the same Compose network). On Linux, `host.docker.internal` does not exist by default, so you may need an **`extra_hosts`** entry.

---

#### A.6.6. Runner Token and API Key Environment Variables

| Variable | Purpose | Required |
|---|---|---|
| **`ARTEX_RUNNER_TOKEN`** | **Required for BaaRai fork to start**; Compose refuses to start if empty | BaaRai: required |
| **`ANTHROPIC_API_KEY`** | Key for Anthropic-format providers | Optional |
| **`OPENAI_API_KEY`** | Key for OpenAI-format providers | Optional |
| **`ARTEX_LLM_API_KEY`** | Bearer token for **specific providers** such as Bedrock gateway | Optional |
| **`ARTEX_LLM_PROXY`** | HTTP proxy for LLM calls (e.g., `http://127.0.0.1:8080`) | Optional |

> **Ollama needs no key**: `NeedsAPIKey()` returns `false`, so Ollama profiles run **without an API key**.

---

#### A.6.7. Advanced Configuration Checklist

- [ ] When using a Bedrock gateway, set the **`bedrock-gateway` format** and **Bearer token**
- [ ] Custom headers use the **newline-separated `Name: Value`** format
- [ ] Confirm the **`is_default` profile leads the chain**
- [ ] Set the **worker model to "follow the task"** so rotation is not blocked
- [ ] When using external PostgreSQL, set **`ARTEX_PG_DSN` or `ARTEX_PG_*`**
- [ ] Enforce TLS with **`sslmode=require` or higher**
- [ ] Add private Ollama/gateway endpoints to **`ARTEX_LLM_PRIVATE_ENDPOINTS`**
- [ ] **`ARTEX_RUNNER_TOKEN`** (BaaRai) is set
- [ ] Acknowledge that **custom header secrets** are included in database backups
