---
title: ARTEX
---

# ARTEX and AI agent security monitoring { #artex }

ARTEX is an LLM-driven autonomous penetration testing framework. This course takes the SOC analyst's perspective. You will **check task scope, correlate approval events with observed traffic, and write an incident report from the available evidence**. Basic familiarity with web requests and logs is enough to get started. Each exercise includes its data and can be completed without an installation.

| Lesson | Topics | Exercise output |
| --- | --- | --- |
| [1. Architecture and guardrails](architecture.md) | Agents, execution records, approvals and network boundaries | Monitoring map |
| [2. Deployment security and version checks](deployment.md) | Forks, images, CVEs, model and data boundaries | Deployment review |
| [3. Reviewing tasks and findings](findings.md) | Scope, approvals, evidence and verdicts | Finding review note |
| [4. Investigating web lab logs](web-lab.md) | Synthetic logs set in an OWASP Juice Shop lab | UTC timeline |
| [5. Asset graphs and integrations](integrations.md) | MCP, skills, model changes and operator controls | Integration audit note |
| [6. Audit data and report automation](automation.md) | Aggregating and validating saved audit logs | Investigation summary |

The supplied guides inform the structure and terminology. Logs, interface descriptions and identifiers in the exercises are instructional examples. Check documentation for your installed fork and version before relying on specific configuration, API behavior or interface details.

## Threat intelligence { #threat-intelligence }

The FBI reported malicious ARTEX use across multiple industries in its November 2026 alert. CERT-EU assessed that similar activity against its constituency highly likely involved ARTEX. During triage, look for clusters of web requests alongside new credential use, permission changes and network destinations. Attribution needs independent corroboration. [FBI FLASH](https://www.ic3.gov/CSA/2026/261113.pdf) · [CERT-EU analysis](https://www.cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) · [Cloud Security Alliance research](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/)
