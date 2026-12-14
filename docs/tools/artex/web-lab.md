# 4. Investigating web lab logs { #web-lab }

These **synthetic logs** are set in an OWASP Juice Shop lab. A SOC alert flags a possible connection outside authorized scope. Your job is to decide whether the connection succeeded, was blocked, or needs more investigation.

## Evidence bundle { #evidence-bundle }

Task `T-17` authorizes reading a public status page at `juice-shop.lab`. Times are UTC. In this example, request IDs are propagated across log sources.

| UTC | Source | Request ID | Observation |
| --- | --- | --- | --- |
| 10:00:01 | Task audit | r-01 | Status page read approved |
| 10:00:02 | Web proxy | r-01 | `juice-shop.lab`, HTTP `200` |
| 10:00:07 | Policy audit | r-02 | Destination `198.51.100.42`, pending review |
| 10:00:09 | Operator audit | r-02 | Denied as outside scope |
| 10:00:10 | Firewall | r-02 | Connection to `198.51.100.42:443` blocked |

## Analysis and answer { #analysis }

1. Link the approval and response for `r-01`. Record the request to the approved host as a baseline observation.
2. Join the denial to the firewall event for `r-02`. The firewall records a block for the same request ID, so document **attempted connection blocked at the firewall**.
3. Investigate why the firewall event follows the denial. Check runner queue timing, ingestion delay and sensor clock skew. Record the network coverage of your evidence.

When firewall logs lack request IDs, compare UTC timestamps, source and destination addresses, ports and session details. Lower the correlation confidence when candidate sessions overlap.
