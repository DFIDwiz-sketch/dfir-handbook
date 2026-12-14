# 3. Reviewing tasks and findings { #findings }

A task record shows what an operator set out to examine. A finding is a judgment proposed by the agent. Before connecting the two in your notes, check the task scope, call history and underlying evidence.

## Review sequence { #review-sequence }

1. Record the task ID, operator, approved hosts and paths, and start and end times. Check whether timestamps are in UTC.
2. Trace each call through the proposal, allow or deny decision, execution and returned result.
3. Pair the request and response cited in the finding. Check authentication context and the response body, then redact sensitive fields where needed.
4. Consider other causes. Cached content, a login page or fixture data could produce a similar response.
5. Mark the claim verified, insufficient evidence or rejected. Record the remaining questions.

## Exercise and answer { #exercise }

In synthetic task `T-17`, a finding claims disclosure of a restricted document. The request was preserved, but the response record contains only `200` and `Content-Type: text/html`. What verdict should the report carry?

**Answer.** Mark it **insufficient evidence**. HTTP `200` is a response status. Determining whether the protected document was disclosed requires the body and authentication context. Record response preservation and the corresponding server access log entry as follow-up checks.
