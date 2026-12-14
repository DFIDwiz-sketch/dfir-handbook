# 1. Architecture and guardrails { #architecture }

In a platform such as ARTEX, an agent proposes a tool call, a policy decision governs execution, and the outcome is recorded. Start an investigation by mapping where plans, decisions, network connections and findings are recorded. Roles and storage locations may vary by fork and version. [CSA's analysis of ARTEX architecture](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/)

```mermaid
flowchart TD
    P["Plan and proposed tool call"] --> G{"Policy decision"}
    G -->|Review needed| H["Operator decision record"]
    G -->|Block| D["Denial event"]
    G -->|Allow| E["Execution record"]
    H -->|Approve| E
    H -->|Deny| D
    E --> N["Proxy and firewall logs"]
    E --> F["Finding and underlying evidence"]
```

## Monitoring points { #monitoring-points }

| Record | What to look for |
| --- | --- |
| Task and session | Task ID, operator, time zone and tool call identifiers |
| Exploration graph | Items observed or still unexamined in a task |
| Asset graph | Observations that point to the same host or service |
| Interception, policy and approval records | Restrictions applied to the request and who approved it |
| Proxy, firewall and DNS | Observed destinations and whether connections succeeded or were blocked |
| Findings | Request and response evidence behind a hypothesis, with a collection time |

A skill is reusable procedural guidance or knowledge an agent can read. Audit its source, version, assigned tasks and editor. Review both approval policy and network boundaries to assess constraints on sensitive tool calls.

## Exercise and answer { #exercise }

The task log shows an allow decision. Your proxy log shows no connection. What would you check?

**Answer.** Use the same task and request identifiers to check ingestion delay, runner logs and firewall decisions. Confirm whether the proxy covers the path in question. The approval establishes a policy decision. Execution and network evidence establish whether a connection occurred.
