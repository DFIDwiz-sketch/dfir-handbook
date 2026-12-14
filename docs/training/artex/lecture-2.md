# Lecture 2 · Installation and Setup

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.

```mermaid
flowchart LR
    B[User browser] -->|127.0.0.1:8787| A[ARTEX 컨테이너]
    A --> D[(PostgreSQL)]
    A --> L[LLM API 또는 로컬 모델]
    A --> T[Authorized lab target]
```

## Lecture 2: Installation and Initial Setup — Complete Guide

### 2.0. First: Which Fork Should You Install?

The original ARTEX source went **closed on October 8, 2026**, so official installers are no longer available. You must install a **maintained fork**.

| Item | **RuoJi6/ARTEX** | **BaaRai/ARTEX** |
|---|---|---|
| Nature | Main maintained fork, original developer lineage | English-centric maintained line |
| Docker images | **Pre-built images** (`ruoji6/artex`) | **Build from source** (`docker compose up --build`) |
| README language | Chinese (English UI since v0.3.28) | English |
| Initial setup | Admin password on `/setup` | **One-time setup token** required |
| Console binding | Localhost by default | `127.0.0.1` by default (local-only) |
| Best for | **Beginners who want to run it fast** | Users who prefer English docs and source builds |

> **Beginner recommendation**: For a first install, **RuoJi6/ARTEX** is easier. Pre-built images mean no build tooling and fewer steps. If you are security-sensitive, consider an audited fork that builds from source, such as **failsafe-security/artex**.

### 2.0-1. Alternative Forks: Options for Security-Sensitive Users

Beyond RuoJi6 and BaaRai, there are forks specialized for **security auditing**, **operational convenience**, and **mobile execution**. The table below summarizes the major alternative forks confirmed as of December 2026.

#### Alternative Fork Comparison

| Fork | Base | Key features | Recommended for |
|---|---|---|---|
| **failsafe-security/artex** | v0.3.32 (audited upstream) | **Reproducible source build**. Includes OAST, **Burp-style Repeater**, and browser tools. **SQLite FTS5 trigram search** for traffic capture. **Per-task asset isolation by default** (`share_global_assets = false`). | **Users who need a security audit or a backdoor-free source build** |
| **Ariember/ARTEX** | v0.3.15 lineage → BaaRai fork (own release line) | **Delete-path intercept rule**, **judge token metering**, **manual approval by default when the model judge fails**. Since v0.5.18m, **agent tools run as a separate unprivileged user**. | **Users who want stricter guardrails and safe stopping on judge failure** |
| **Srysfu/artex-android** | RuoJi6/ARTEX-based | Packages the Go backend + PostgreSQL + Python + bash into **a single APK**. Runs on **Android 8.0+** without an external server. Security tools download **on demand from a separate repository**. Other devices on the same Wi-Fi can open the console. | **Users who want lightweight testing on mobile or on the go** |
| **mateocabanal/ARTEX** | BaaRai/ARTEX (5 extra commits) | Adds an **authorized managed proxy pool with scoped failover**. | **Users who need proxy rotation or distributed large-scale scans** |

> **Note**: All of these forks **retain ARTEX's offensive capabilities** while extending or hardening specific areas. Regardless of which fork you choose, the principles of **LLM Judge ON**, **Human Approval ON**, and **Deny Rules** apply equally.

#### failsafe-security/artex: Audited Source Build

failsafe-security/artex compiles directly from **audited upstream source (v0.3.32)** and ships **a documented audit of that specific build**. Key features:

- **Reproducibility**: Records **binary and image hashes** for the arm64 build, and `make verify` checks **implant indicators** and prints artifact hashes.
- **Preserved offensive capabilities**: Includes Node 22, Playwright MCP/CLI, bundled Chromium, `nmap` raw SYN scans, the **MITM recording proxy**, custom Python tools, and skills.
- **Enhanced traffic capture**: Adds **SQLite FTS5 trigram search** to the embedded MITM recording proxy, enabling **full-text search** over captured traffic.
- **Repeater**: A **Burp-style Repeater** lets you modify and resend captured requests.
- **Asset isolation**: Applies **per-task asset isolation by default** (`share_global_assets = false`), preventing one task's assets from leaking into another.

> **Audit document**: See `audit/artex-v0.3.32-audit.md` and `UPSTREAM.md` for the full audit and provenance details.

#### Ariember/ARTEX: Hardened Guardrails

Ariember/ARTEX is an independently maintained fork that **preserves AGPL history**, based on BaaRai/ARTEX with **its own release line**. Key changes:

- **Delete-path intercept rule**: Blocks paths that could lead to deletion **before they execute**.
- **Judge token metering**: Meters the tokens used by the LLM judge to track cost.
- **Manual approval on judge failure**: When the model judge fails, it **defaults to manual approval**. This **reverses** the original's "allow on judge error" default.
- **Unprivileged execution**: Since v0.5.18m, **agent tools run as a separate unprivileged user**, reducing privilege-escalation risk.

> **Recommendation**: If you worry that "the guardrails are too loose," Ariember/ARTEX provides **more conservative defaults** than the original.

#### Srysfu/artex-android: Mobile Single APK

Srysfu/artex-android packages **ARTEX's Go backend, PostgreSQL, Python, and bash into a single APK**. It runs on **Android 8.0+** without an external server, and **other devices on the same Wi-Fi** can access the console. Security tools are **downloaded on demand from a separate repository**.

> **Caution**: Mobile environments have **performance and battery constraints**, and **APK provenance** matters. Verify that the APK was built from the official repository before use.

#### mateocabanal/ARTEX: Added Proxy Pool

mateocabanal/ARTEX adds **5 commits** to **BaaRai/ARTEX**, providing an **authorized managed proxy pool with scoped failover**. It lets you distribute traffic across multiple proxies while **restricting each proxy's scope**.

> **Caution**: A proxy pool increases **anonymity**, but **target logs still record proxy IPs**. Legal and ethical boundaries remain the same regardless of proxy use.

#### Fork Selection Guide

1. **Security audit first** → **failsafe-security/artex**
2. **More conservative guardrails** → **Ariember/ARTEX**
3. **Run on mobile** → **Srysfu/artex-android**
4. **Need proxy rotation** → **mateocabanal/ARTEX**
5. **Fastest start** → **RuoJi6/ARTEX** (Lecture 2.2)
6. **English docs and source builds** → **BaaRai/ARTEX** (Lecture 2.3)

### 2.1. Prerequisites (Pre-Install Checklist)

- **A machine you control**: a laptop or **practice VM** is enough. **Never use a shared server or an internet-exposed server.**
- **Docker and Docker Compose**: Docker Desktop (Windows/macOS) or Docker Engine + Compose v2 (Linux). Verify with `docker compose version`. It must be **`docker compose`** (Compose v2), not the legacy `docker-compose`.
- **Disk space**: **at least 5 GB** recommended, including images and data.
- **LLM API key** (optional but recommended): an Anthropic Claude key or an OpenAI-compatible key. **The console starts without a key**, and you can add one later in the web UI. Local **Ollama** needs no API key.
- **Free ports**: **8787** (web console/API) and **8788** (traffic recording proxy) must be available.

### 2.2. Installing RuoJi6/ARTEX: Four Docker Compose Steps

#### Step 1: Clone the repository

```bash
git clone https://github.com/RuoJi6/ARTEX.git
cd ARTEX
```

#### Step 2: Create `.env` and set required values

```bash
cp .env.example .env
```

Open `.env` in a text editor. **`POSTGRES_PASSWORD` is mandatory**.

```text
# .env (example)
POSTGRES_PASSWORD=put_a_strong_password_here
```

Optional settings:

- **`ANTHROPIC_API_KEY`**: set it here, or enter it later in the web console under **System → LLM**.
- **`ARTEX_TAG`**: defaults to `latest` (latest release). Beginners should leave it as-is.

> **Caution**: `.env` contains the database password and API keys, so **never commit it to Git or share it**.

#### Step 3: Start the stack

```bash
docker compose up -d
```

This command automatically:

- Pulls the `ruoji6/artex` **application image**.
- Starts a **PostgreSQL container** alongside it.
- (On recent versions) also prepares the **Docker socket proxy** and **artex-gateway** (a transparent gateway that manages sandboxed traffic) images.
- **Bind-mounts** `./skills` and `./data` so data survives container restarts.

#### Step 4: Access the console and set the admin password

Open **`http://localhost:8787`** in a browser. The first visit redirects to **`/setup`**, where you set the **admin password**.

### 2.3. Installing BaaRai/ARTEX: Setup Token Mode (Alternative)

The BaaRai fork has **no pre-built images**, so you build locally. It also adds a **one-time setup token**.

#### Manual Docker Compose install

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env
```

In `.env`, set:

- **`POSTGRES_PASSWORD`**: the database password.
- **`ARTEX_RUNNER_TOKEN`**: **Compose refuses to start if this is empty**. Generate it with:
  ```bash
  openssl rand -hex 32
  ```
  Paste the 64-character hex string after `ARTEX_RUNNER_TOKEN=`.
- (Optional) **LLM API key**.

Build and run together:

```bash
docker compose up -d --build
```

#### Reading the setup token and completing initial setup

Until an admin password is set, the BaaRai fork requires a **random 128-bit one-time token**. The token is printed to the server log:

```bash
docker compose logs artex | grep "Setup token"
```

Look for a line such as `[auth] ... Setup token for the /setup page: <token>`. Copy it into the **"Setup token"** field on `http://localhost:8787/setup`, then set the console password.

> **If you lose the token**: retrieve it again with `docker compose logs artex | grep -i "setup token"`. However, **once a password is set, the token is invalidated**, and restarting the stack does not reset the existing password.

### 2.4. Security Checks to Perform Immediately After Installation

#### (1) Confirm the console is bound to localhost only

```bash
docker compose port artex 8787
```

The output should be **`127.0.0.1:8787`**. If you see `0.0.0.0:8787`, the console is **exposed on every network interface**; change the port mapping in `docker-compose.yml` to `127.0.0.1:8787:8787`.

#### (2) Turn on the LLM Judge and Human Approval

In the console under **System → Settings** (or Guardrails):

- **LLM Judge**: **ON** — a second review of risky actions by an LLM.
- **Human Approval**: **ON** — require human approval before destructive or potentially out-of-scope actions.
- **Deny Rules**: explicitly block destructive commands (e.g., `rm -rf`, `DROP TABLE`) and **out-of-scope hosts**.

> In some ARTEX versions, **the LLM judge was off by default**, and a judge error **defaulted to allowing the action**. That is why "do not trust defaults; verify they are on" matters.

#### (3) Manage the admin password and setup token

- Make the **admin password** strong and store it in a password manager.
- The BaaRai **setup token** is **automatically invalidated** after the password is set, so no separate storage is needed, but it may remain in logs, so **never share logs externally**.

### 2.5. Verification and Troubleshooting

#### Three-part health check

```bash
# 1) Are containers running?
docker compose ps

# 2) Is the port mapped to localhost?
docker compose port artex 8787

# 3) Does the API respond? (should answer without a session)
curl -sS http://127.0.0.1:8787/api/health
```

If `/api/health` returns **`{"ok":true}`**, the ARTEX application itself is healthy.

#### Common problems and fixes

| Symptom | Cause | Fix |
|---|---|---|
| `docker compose up` fails with "port is already allocated" | Port 8787 or 8788 is in use | Check with `lsof -i :8787`, stop the process, or change ports |
| BaaRai fork errors with "ARTEX_RUNNER_TOKEN is empty" | Runner token not set in `.env` | Generate with `openssl rand -hex 32` and add to `.env` |
| `/setup` asks for a setup token you don't have | BaaRai one-time token not checked | Retrieve with `docker compose logs artex \| grep "Setup token"` |
| Container **restart loop** on Windows/macOS Docker Desktop | Docker Desktop bind-mount semantics break the agent isolation self-test | Apply the **named-volume overlay**: `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build` |
| Same issue on WSL2 when the repo lives under `/mnt/c` | Mount via Windows filesystem | Move the repo to the **WSL2 native filesystem** (e.g., `~/artex`) or use the overlay |
| Ollama selected but the model list is empty | Inside the container, `127.0.0.1` does not point to the Ollama host | Change the Base URL to `http://host.docker.internal:11434/v1` (use the host IP on Linux) |
| LLM configured but tasks never start | Invalid LLM config leaves the exploration engine **idle** | Recheck the key/Base URL under `System → LLM`. ARTEX **will not start exploring without a valid LLM configuration** |

### 2.6. (Optional) Backup and Updates

- **Backup**: regularly back up at least the **PostgreSQL data volume** and the `./data` directory. Note that `docker compose down -v` **deletes volumes too**.
- **Updates**: if you did not pin `ARTEX_TAG`, pull the latest with `docker compose pull && docker compose up -d`. Always back up before updating.

### 2.6. Version Management and CVE Patch Verification

Because ARTEX **executes attack tools itself**, **version management is security management**. This section covers how to check your current version and safely upgrade to a CVE-patched release.

#### 2.6.1. Checking Your Current Version

```bash
# 1) Image tag in use
docker compose images

# 2) Image/tag as resolved by Compose
docker compose config | grep -E "image:|ARTEX_TAG"

# 3) Tag pinned in .env
grep ARTEX_TAG .env
```

- If **`ARTEX_TAG` is not pinned**, the default is `latest`. `latest` has **no reproducibility**, so **pin a specific version** for labs and production.
- **What `latest` points to** differs by fork. RuoJi6/ARTEX's stable version is **v0.3.33** (2026-12-04), and BaaRai/ARTEX's latest is **v0.7.1** (2026-12-01).

> **Caution**: Changing `ARTEX_TAG` in `.env` **does not affect existing containers**. You must recreate them with `docker compose up -d`.

#### 2.6.2. Tracking Release Notes by Fork

| Fork | Where to track | Frequency |
|---|---|---|
| **RuoJi6/ARTEX** | GitHub `Releases` page | Weekly |
| **BaaRai/ARTEX** | GitHub `Releases` page | Weekly |
| **failsafe-security/artex** | GitHub `Releases` + `audit/` directory | Monthly |
| **Ariember/ARTEX** | GitHub `Releases` | Monthly |

Prioritize the keywords **`Security`**, **`CVE`**, **`guard`**, **`sandbox`**, and **`interception`** in release notes. BaaRai v0.7.1 includes **DNS hardening, credential origin pinning, chat bridges, a shared browser, and GHCR images**, released together as a **security batch**. RuoJi6 v0.3.33 introduced **per-task/per-conversation non-root Docker sandboxes**, a **transparent gateway**, and **proxy routing**.

#### 2.6.3. CVE Patch Version Mapping

| CVE/Vulnerability | Affected versions | Fixed/mitigated version | Verification command |
|---|---|---|---|
| **CVE-2026-145659** (proxy IP pinning bypass) | 0.6.0 to below 0.7.0 | **0.7.0 or later** | `docker compose images` |
| **Indirect prompt injection** | 0.7.0 and earlier | **0.7.1** | `docker compose images` |
| **Prebuilt image backdoor** (`tomicdd/artex`, `congdonglinux/artex`) | Those images entirely | **Use a source-built fork** | `docker compose config \| grep image:` |

> **Detecting backdoored images**: Run `docker compose config | grep -nE 'image: *(tomicdd|congdonglinux)/artex'` to check whether you are using a suspect image. If found, **remove it immediately** and switch to an audited source-built fork such as **failsafe-security/artex**.

#### 2.6.4. Upgrade Procedure (Backup → Pull → Restart → Verify)

ARTEX upgrades **swap the program without touching data**. The Postgres volume `pgdata`, `./data` (traffic index, task files, transcripts), `./keys` (`jwt.key`, `secret.key`), and `./skills` are **preserved, and no manual database step is required**.

##### Step 1: Back up

```bash
# Postgres dump + data directory + keys + skills
./scripts/backup.sh

# Or manually
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" \
  | gzip > "backups/artex-db-$(date +%Y%m%d-%H%M%S).sql.gz"
tar czf "backups/artex-data-$(date +%Y%m%d-%H%M%S).tar.gz" ./data ./keys ./skills
```

> **Backup targets**: Back up **all four**: the `pgdata` volume, `./data`, `./keys`, and `./skills`. Without `./keys`, **JWT and sessions are invalidated** after restart.

##### Step 2: Pull images and pin the version

```bash
# Change ARTEX_TAG in .env to the patched version (e.g., v0.7.1)
sed -i 's/^ARTEX_TAG=.*/ARTEX_TAG=v0.7.1/' .env

# Pull the new image
docker compose pull

# Confirm the pulled tag
docker compose images
```

##### Step 3: Restart

```bash
docker compose up -d
```

- **Data migration is automatic.** ARTEX idempotently applies its **embedded `schema.sql` baseline** on every start.
- To **minimize downtime**, recreate only the app container with `docker compose up -d --no-deps artex`. For releases that include **DB schema changes**, a full restart is safer.

##### Step 4: Verify

```bash
# Health check
curl -sS http://127.0.0.1:8787/api/health

# Confirm localhost-only binding
docker compose port artex 8787

# In the console, confirm existing findings still have intact evidence
# Findings tab → open each finding → check Evidence (request/response)
```

#### 2.6.5. Rollback Procedure

If a **critical issue** appears after upgrading:

```bash
# 1) Revert to the previous tag
sed -i 's/^ARTEX_TAG=.*/ARTEX_TAG=v0.7.0/' .env
docker compose pull
docker compose up -d

# 2) Restore data (if the schema is incompatible)
gunzip -c backups/artex-db-<timestamp>.sql.gz \
  | docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
tar xzf backups/artex-data-<timestamp>.tar.gz
```

> **Caution**: For upgrades that **changed the data schema**, rolling back may leave the **DB incompatible**. **A pre-upgrade backup is your only safety net.**

#### 2.6.6. Post-Upgrade Checklist

- [ ] `curl -sS http://127.0.0.1:8787/api/health` → `{"ok":true}`
- [ ] `docker compose port artex 8787` → `127.0.0.1:8787`
- [ ] Re-confirm **LLM Judge ON** and **Human Approval ON**
- [ ] Confirm **Deny Rules** are intact
- [ ] Confirm existing tasks' **Findings evidence** is intact
- [ ] Confirm **`./keys` was preserved** so existing sessions survive
- [ ] Review the **audit log** for unexpected approvals after the upgrade
- [ ] Confirm the running version satisfies **CVE-2026-145659** (0.7.0+) and **prompt injection** (0.7.1+)

> **Recommended cadence**: Check release notes **monthly**, and apply **security releases within one week**. Always **back up before upgrading**, and pass the **checklist after upgrading**.

### 2.7. Lecture 2 Summary

| Step | Key point |
|---|---|
| **Fork choice** | **RuoJi6** for fast runs, **BaaRai** for English docs and source builds |
| **Prerequisites** | Local/practice VM, Docker Compose v2, 5 GB disk, ports 8787/8788 free |
| **Install** | `git clone` → `cp .env.example .env` → **set `POSTGRES_PASSWORD`** → `docker compose up -d` |
| **BaaRai extras** | `ARTEX_RUNNER_TOKEN` required, `docker compose up -d --build`, read the **setup token** from logs |
| **Security checks** | Verify **local binding** with `docker compose port`, **LLM Judge ON**, **Human Approval ON**, configure deny rules |
| **Troubleshooting** | Check `/api/health`, apply the **desktop overlay** on Docker Desktop, grep logs for the setup token |

---
