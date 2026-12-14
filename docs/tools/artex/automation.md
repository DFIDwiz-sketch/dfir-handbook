# 6. Audit data and report automation { #automation }

Normalize saved audit records to a common task ID, request ID, UTC timestamp, decision and source. Preserve the original events and include identifiers and redacted summaries in the report so reviewers can trace each conclusion to its evidence.

## Collection scope { #collection-scope }

| Data | Investigative use |
| --- | --- |
| Tasks, assets and coverage | Document observed assets and coverage gaps |
| Approval queue and live event stream (SSE) | Identify operator decisions and the timing of state changes |
| HTTP records and body search | Locate supporting evidence and redact credentials and sensitive fields |
| Egress and proxy records | Compare policy with observed connections |
| Report and verification records | Link verdicts and remediation to fresh evidence |

## Offline exercise { #offline-exercise }

Save the following as `audit.jsonl`. It normalizes the synthetic case in Lesson 4 for aggregation.

```json
{"task_id":"T-17","request_id":"r-01","event":"approved"}
{"task_id":"T-17","request_id":"r-01","event":"http_response"}
{"task_id":"T-17","request_id":"r-02","event":"denied"}
{"task_id":"T-17","request_id":"r-02","event":"firewall_blocked"}
```

```bash
jq -s '
  group_by([.task_id, .request_id])
  | map({
      task_id: .[0].task_id,
      request_id: .[0].request_id,
      events: (map(.event) | unique)
    })
' audit.jsonl
```

**Expected outcome.** There are two groups. `r-01` contains `approved` and `http_response`. `r-02` contains `denied` and `firewall_blocked`. The aggregation shows which event types are present. Use the individual events and timestamps to determine frequency and order.

## Writing the report { #report }

Include the observation window, evidence sources and coverage, observed behavior, basis for the verdict and follow-up owner. An example conclusion reads “The firewall blocked the out-of-scope connection attempt for `T-17/r-02`. Independent evidence of a successful connection to that destination was unavailable within the observed window.”
