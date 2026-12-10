# 0.1 What are LLMs and agents? { #llm-and-agents }

**Module 0 · Foundations** | Reading and case analysis 20 minutes · Lab 30–45 minutes

## 1. Learning objectives { #objectives }

- Explain how a model produces an answer and how an application executes a tool.
- Distinguish a request, a policy decision, a process start and a returned value.
- Find a harmless Win10 process start in Splunk and document the limits of the evidence.

## 2. One sentence and an analogy { #analogy }

A language model can suggest an action. An agent can use a tool, receive its result and decide what to do next. Ask a hotel receptionist what time it is. They might estimate or look at the clock. Both answers could say “three o’clock.” What evidence would tell you that someone actually checked?

## 3. How the mechanism works { #mechanism }

A **large language model (LLM)** reads small units of input called tokens and predicts successive tokens in context. A **prompt** is the input supplied to the model. An application can include instructions, tool descriptions, previous messages and earlier tool results alongside the user’s question. Asking for a workstation’s time supplies neither its clock reading nor permission to access it.

A **tool call** is a structured request, such as `{"tool":"read_clock","arguments":{"device":"lab-win10"}}`. **Scaffolding** is the surrounding application code and configuration. It decides whether the tool exists, checks the caller’s permission, runs the tool and returns the result. An **agent** can feed that result back to the model, which may finish its answer or request another action. Even a failed lookup can be followed by a plausible answer.

```mermaid
flowchart TD
    P["Prompt"] --> M["Language model"]
    M -->|Answer| U["User"]
    M -->|Tool request| G["Application checks policy"]
    G -->|Denied| L["Decision log"]
    G -->|Allowed| T["Clock tool"]
    T -->|Result| M
```

Read this fictional audit trail from top to bottom. If collection stops after row two, which claim could an investigator support? Permission was granted. The program might still have stopped before the lookup.

| Step | Recorder | Example | Evidence |
|---|---|---|---|
| 1 | Agent application | `run=r7 call=c1 tool=read_clock` | Request received |
| 2 | Policy check | `call=c1 decision=allow` | Execution allowed |
| 3 | Tool runner | `call=c1 pid=4120 exit=0` | Runner reported successful exit |
| 4 | Agent application | `call=c1 result="15:04"` | Application received this value |

**Reported case.** In November 2025 Anthropic described an espionage campaign detected that September. The operator connected Claude Code to tools, and the model sometimes reported inaccurate results. Record a model’s claim and a change observed on a target as separate findings. The clock exercise below is a classroom example of that evidentiary distinction. [Anthropic investigation](https://www.anthropic.com/news/disrupting-AI-espionage)

## 4. Evidence sources { #evidence }

Application audit records can identify the requester and the decision. A run ID groups a task, while a call ID identifies each individual request. Two calls in one task can therefore be distinguished. These are example application fields. Windows does not automatically attach them to its records.

**Sysmon**, a Windows activity monitor, records new processes in event 1 (process creation). Image identifies the executable, ParentImage its immediate parent and CommandLine the launch arguments. ProcessGuid and ParentProcessGuid identify individual process instances, including two PowerShell windows with the same executable path. A start record does not contain the clock value printed to the console or the exit status. An in-process clock function may succeed without creating any child at all. [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 5. Detection and interpretation { #detection }

Set the Splunk time picker to the last 15 minutes. This search, written in Splunk’s Search Processing Language (SPL), finds the child created by the classroom exercise.

```spl
index=wineventlog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*\\cmd.exe" CommandLine="*BT01_CLOCK*"
| eval actor=mvfilter(User!="NOT_TRANSLATED")
| table _time host actor ParentImage ParentProcessGuid Image CommandLine ProcessGuid
| sort 0 _time
```

| Line | Purpose |
|---|---|
| 1 | Select Sysmon event 1 (process creation) in the Windows index. The lab uses one sourcetype across channels, so select the channel by source. |
| 2 | Keep cmd.exe children whose command line contains the lab marker. |
| 3 | Remove the unresolved placeholder from the multivalue User field. Record the actor as unknown if no value remains. |
| 4 | Present the host, time, actor and parent/child evidence together. |
| 5 | Sort all results by event time. |

Illustrative output with shortened paths and identifiers:

| _time | host | actor | ParentImage | ParentProcessGuid | Image | CommandLine | ProcessGuid |
|---|---|---|---|---|---|---|---|
| 15:04:02 | WIN10 | LAB\student | …\powershell.exe | {A…} | …\cmd.exe | … /d /c "echo BT01_CLOCK & time /t" | {B…} |

A human, a scheduled job or a support tool could launch the same command. Scope the investigation to the host and test window. Compare accounts and approved jobs with the application audit record before attributing activity. Timing alone cannot identify AI involvement.

## 6. Defense { #defense }

**Prevent.** Give the clock tool permission to read the designated device’s time. Validate the device and requester on the server. Text generated by a model cannot grant authorization.

**Detect.** Record the requester, call ID, tool, decision, start, completion and outcome. Avoid collecting secrets in raw prompts. A runner that launches a child can log its host, process ID and start time for correlation with Windows evidence.

**Respond.** Preserve the run and its associated records. Determine whether execution occurred and what changed. Suspend a continuing unauthorized job or its tool permission. State how far the evidence reaches, from initial request to verified result.

## 7. Lab · Trace one clock lookup { #lab }

**Prepare and establish a baseline (5–10 min).** Start core (Splunk), DC01 and Win10 in VMware mode A. Run commands only on Win10 in Windows PowerShell. DC01 is an observation target. No model or API key is needed. Run the section 5 search and record the time window and initial count. If empty, temporarily remove line two and confirm other recent Win10 process starts are arriving. Restore the marker filter.

**Request and execute (5 min).** Write “read the current time” on paper and estimate the answer. No tool has run. Now execute the following once on Win10. PowerShell stands in for the runner. The /d switch disables cmd AutoRun processing. The /c switch runs the command and exits. The console should print the marker and local time.

```powershell
& $env:ComSpec /d /c "echo BT01_CLOCK & time /t"
```

**Find the trace (10 min).** Repeat the search. Copy the host, event time and parent and child identifiers from the new row. The console shows the value returned by the tool. The event timestamp records the process start. If nothing appears, check the time window and ingestion delay. Look in Event Viewer under Sysmon Operational for event 1 (process creation). A local record missing in Splunk points the investigation toward forwarding, indexing or field extraction.

**Vary the input and improve the rule (5–10 min).** Run the command again in the same PowerShell window, changing the marker to BT01_CLOCK_B. The substring search covers both. To test whether one parent instance started at least two matching children, replace the last two search lines with:

```spl
| stats dc(ProcessGuid) AS starts values(CommandLine) AS commands by host ParentProcessGuid
| where starts >= 2
```

The first line counts distinct children per host and parent instance and keeps their command lines. The second retains groups of at least two. Expect one group such as WIN10, {A…}, starts=2 with both commands. Predict the outcome if you run one command in each of two fresh windows.

**Close and document (5–10 min).** Close the temporary search and PowerShell windows. The commands create no files or services. Retain the logs. Include the time range and timezone, host, parent ID, child count and basis for attribution in the ticket. Example finding: “One PowerShell instance started two marked cmd processes on Win10. The student ran both manually. Windows start records alone establish neither the clock result nor model involvement.”

## 8. Check your understanding { #review }

1. The model says “15:04.” Where would you verify a real lookup?
2. Which identifier stays the same across two calls in one task, and which changes?
3. Which child-event field distinguishes two PowerShell parent instances?
4. A call was allowed but produced no new Windows process. Give two explanations.

??? note "Answers and reasoning"
    **1.** Correlate the call with runner completion and the returned value. If a separate executable ran, corroborate its start on Windows.

    **2.** The run ID stays the same. Each call needs its own call ID.

    **3.** Compare ParentProcessGuid. The executable path can be identical in both records.

    **4.** Execution might have stopped after approval, or the tool might read the clock inside the application. Check runner outcomes and Windows collection health.

## 9. Advanced · When the observation point changes { #advanced }

A rule based on a name or speed alone can miss a changed implementation or flag ordinary automation. Suppose the clock tool is rewritten to use a library inside the runner. The search now finds no child. Correlate the application’s decision, start, completion and returned status by call ID to establish what occurred.

Distinguish observed execution, execution linked to authorization and execution with a verified result. For a decision without completion, check processing delay and missing records. For execution without a matching request, investigate manual use, other applications and audit gaps. Lesson 0.2 introduces MITRE ATT&CK terminology for describing observed behavior.
