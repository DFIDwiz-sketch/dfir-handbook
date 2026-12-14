# Checklists and Further Reading

This course preserves the supplied material, removes duplicates, and presents it in learning order. Use ARTEX only in an isolated environment that you own or are explicitly authorized to test.



## Appendix B: Overall Checklist

### Before Installation

- [ ] Prepare a local/practice VM you control
- [ ] Confirm Docker + Docker Compose v2 are installed
- [ ] Ensure at least 5 GB of disk space
- [ ] Confirm ports 8787/8788 are free
- [ ] (Optional) Prepare an LLM API key or Ollama

### Installation

- [ ] Choose a maintained fork (RuoJi6 or BaaRai)
- [ ] `git clone` and create `.env`
- [ ] **Set `POSTGRES_PASSWORD` (mandatory)**
- [ ] (BaaRai) Generate and set `ARTEX_RUNNER_TOKEN`
- [ ] `docker compose up -d` (`--build` for BaaRai)
- [ ] Set the admin password on `/setup`
- [ ] (BaaRai) Read the setup token from logs and enter it

### Post-Install Security

- [ ] `docker compose port artex 8787` → confirm `127.0.0.1:8787`
- [ ] **LLM Judge ON**
- [ ] **Human Approval ON**
- [ ] Add destructive commands and out-of-scope hosts to Deny Rules

### LLM Selection and Setup

- [ ] Choose a model using the Appendix A-0 flowchart
- [ ] Create a Profile under `System → LLM`
- [ ] **Anthropic format: no `/v1`**, **OpenAI format: include `/v1`**
- [ ] Activate with `设为激活`
- [ ] (Docker + Ollama) use `host.docker.internal`

### First Task

- [ ] Goal is 80+ characters, stating target + evidence criteria
- [ ] Minimize Allow rules; add metadata IPs and external domains to Deny rules
- [ ] Include the active profile in the LLM chain
- [ ] Set conservative time/turn budgets
- [ ] Start with 1–2 workers

### During the Run

- [ ] Confirm in Sessions that workers stay in scope
- [ ] Confirm only allowed assets appear in Assets
- [ ] Confirm Traffic Host headers are in scope
- [ ] Review action, target, and blocking reason before deciding on approvals

### Finding Review

- [ ] Each finding has **captured request/response**
- [ ] It reproduces via **Replay**
- [ ] If it does not reproduce, mark it "unreliable"

### After Completion

- [ ] Confirm duplicate findings were merged
- [ ] Confirm retest results
- [ ] Confirm the report cites evidence
- [ ] Retain the audit log (approvals/denials)

---

**End of Document**

> This document is written for educational purposes. All penetration testing tools, including ARTEX, must be used **only against systems you own or have written authorization to test**.

## Further Reading

This section lists external resources for understanding ARTEX from the perspective of **defenders, researchers, and policymakers**. Unlike the main beginner guide, it covers **real-world abuse cases and ecosystem trends**.

---

### 1. Threat Actor Abuse of ARTEX

ARTEX was released in July 2026 and has been **used in real cyberattacks since August 2026**. In November 2026, the FBI issued **FLASH-20261113-001**, warning that ARTEX is being used against organizations in **finance, healthcare, defense, technology, and government**. CERT-EU issued a **special warning** on November 5, 2026, assessing that ARTEX's public availability will **accelerate adoption by threat actors**.

#### Major Campaigns

| Campaign/Report | Source | Details |
|---|---|---|
| **FBI FLASH advisory** | FBI | Multiple threat actors have weaponized ARTEX since August 2026. **Privilege escalation within 3 hours** |
| **VAPOR PANDA** | CrowdStrike | China-nexus adversary running a **global ARTEX campaign**, including Falcon platform avoidance and malware deployment |
| **Black October** | AhnLab | ARTEX used in the global October 2026 attack wave. **About 600 IPs** hosting ARTEX |
| **Financial campaign** | Sophos | In November 2026, **exposed ARTEX infrastructure** (port 8888, OpenAI-compatible API) leaked operational data from an active intrusion campaign |
| **Japanese companies** | TrendAI | Campaign targeting Japanese companies. Analysis of **stolen data and the role of AI** |
| **120,000+ automated actions** | Mallory | A Chinese-speaking operator performed **over 120,000 automated actions** between late September and late November 2026, **confirmed sensitive data on four systems**, and made an **unauthorized modification on a fifth** |

#### Speed of Attack

According to MITIGA, **a real ARTEX session completes in about 9 minutes**. It sent **about 20 requests across five Tor exit nodes**, from first request to last, in 9 minutes. Google Threat Intelligence Group (GTIG) measured **one ARTEX execution sequence producing 27 events in 23 seconds**, with attackers moving **from first compromised account to deep system access in about four hours** (15 minutes in one case). In an experiment where MITIGA turned ARTEX loose on its own AWS account, it ran **more than 2,000 tools in a day**, yet **a single request appeared in the account's logs**.

> **Defensive implication**: ARTEX attacks **outpace human operators**. The FBI put it as "Artex won't wait for human-speed containment measures." Defenders should focus on **behavioral detection**, **identity telemetry**, and **control-plane monitoring**.

---

### 2. ARTEX and Its Forks: Understanding Them as "Attack Infrastructure"

The Cloud Security Alliance (CSA) argues that ARTEX and its forks should be treated as a **commodity capability class** called **"agentic pentest frameworks."** Because ARTEX is **AGPL-licensed**, freely forkable, and **model-agnostic**, **signature-based detection using file hashes or repository names is ineffective**. Detection should focus on **behavior, identity, and control-plane telemetry**.

#### Ecosystem Diversification

| Derivative | Description |
|---|---|
| **ARTEX PRO** | The **commercial version** of ARTEX. Announced for paid release in China in October 2026. Provides **whitelist-based scope restriction** via **RedAgents.cn** |
| **Adyanming/ARTEX-Pro** | A derivative that ports **ARTEX-CN business modules** (scheduled tasks, vulnerability merging, Basic access control, approval script review) onto the **BaaRai English ARTEX** base |
| **failsafe-security/artex** | Audited source-build fork (see Lecture 2.0-1) |
| **Ariember/ARTEX** | Hardened-guardrail fork (see Lecture 2.0-1) |
| **Srysfu/artex-android** | Mobile single APK (see Lecture 2.0-1) |

> **Note**: The original ARTEX repository was **deleted on October 8, 2026**, but the ecosystem continues to expand through **forks, archives, and ARTEX PRO**.

---

### 3. Resources for Defenders and Researchers

#### Threat Intelligence Reports

- **FBI FLASH-20261113-001**: Official advisory on ARTEX abuse. Defenders can use the FBI's **Public Service Announcement (PSA)** to update **detection rules and response procedures**.
- **CERT-EU warning** (2026-11-05): Rising ARTEX abuse against EU institutions. Assesses that **public availability accelerates adoption**.
- **CrowdStrike VAPOR PANDA report**: Analysis of a China-nexus adversary's **ARTEX campaign**, including **Falcon platform avoidance** and **malware deployment**.
- **MITIGA analysis**: Highlights the **9-minute session**, **five Tor exit nodes**, and **single request in account logs**, underscoring the importance of **cloud behavioral baselining**.
- **AhnLab ASEC report**: ARTEX use in the **"Black October"** attack wave and **about 600 IPs** hosting ARTEX.
- **Sophos CTU report**: Analysis of a **financial campaign** and **exposed ARTEX infrastructure** (port 8888, OpenAI-compatible API).
- **Darktrace report**: **Three real ARTEX investigations**, with detection indicators such as **beaconing, abnormal TLS, reconnaissance, tunneling, and SMB activity**.

#### Academic and Policy Resources

- **Cloud Security Alliance (CSA) Labs**: **"ARTEX and Its Forks: Agentic Pentest Frameworks as Attack Infrastructure"** — treats ARTEX as a **commodity capability class** and recommends **behavior-based detection**.
- **European Parliament question P-004889/2026**: Confirms an **AI-based cyberattack on European Commission systems** on October 22, 2026, with possible ARTEX involvement.
- **Soongsil University study**: In experiments, ARTEX breached **20 of 40 undefended vulnerable servers** and **15 of 20 new servers it was not designed for**, raising the concern of an **"era where attacks outpace patches."**

---

### 4. Ethical and Legal Considerations (Re-emphasized)

All exercises in this document must be applied **only to systems you own or have written authorization to test**. As the ARTEX abuse cases show, **unauthorized use can lead to criminal prosecution**.

- The **FBI/CERT-EU warnings** show that ARTEX is **being used in real attacks**. Defenders should prepare to **detect and block ARTEX** in their environments.
- **Security researchers** should run ARTEX **only in controlled labs**, using **isolated networks** and **disposable credentials**.
- **Policymakers** should consider that the **public availability** of agentic attack tools like ARTEX **accelerates threat actor adoption**.

> **Recommendation**: Use ARTEX as a learning tool, but always keep in mind that **"this tool can be used in real attacks,"** and focus on **defensive applications** (e.g., proactively checking your own systems).
