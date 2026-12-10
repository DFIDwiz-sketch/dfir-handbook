# 0.1 What are LLMs and agents? { #llm-and-agents }

**Module 0 · Foundations**　Reading and investigation 20–25 minutes · Win10 lab 30–45 minutes

![Ticket HD-104. A support assistant claims it restarted the print service. The analyst asks which record proves a restart.](figures/desk.svg)

At 09:14 an employee writes, “I pressed Print three times. Nothing came out.” The support assistant says it restarted the service. Your colleague is about to close the ticket. You see a Windows program start in Splunk at about the same time. **Would you sign off on the repair?**

The incident and records below are fictional. Make your first call now. At the end, identify the specific record that changed or sustained your judgment.

## 1. Three questions for this ticket { #objectives }

1. While the assistant composed its reply, which component could act on Windows?
2. What evidence supports “the service is running” and what evidence would support “the service was restarted”?
3. If you ask Win10 for the same state in two different ways, what changes in Splunk?

## 2. A receptionist gets a radio { #analogy }

**A model can compose an answer or request an action. An agent can receive the result and decide what to do next.**

A guest asks whether towels have arrived. A receptionist could estimate from the usual delivery time or radio housekeeping. A radio transmission tells you a question was sent. A reply saying “I left them at the door” tells you what the attendant reported. Asking for a fresh delivery would require another action.

Now substitute the print service for the towels. “Is it running?” asks for an observation. “Restart it” asks for a change. Both are reasonable things to consider when printing stops. They produce different evidence.

## 3. From a sentence to a Windows action { #mechanism }

### What does the model know when the employee asks?

A **large language model (LLM)** reads text in small pieces called *tokens* and predicts successive tokens in context. Plausible continuations of “When printing stops, first check the …” include power, queue and service. This knowledge helps the model explain a diagnostic procedure. Nothing in the employee’s sentence tells it which state this PC is in. The employee could type exactly the same words about a powered-off laptop.

A **prompt** is the input the model receives for a decision. The application can supply context alongside the user’s words. Consider the first input in our case.

| Source | Example input | What it contributes |
|---|---|---|
| Employee | “Printing has stopped.” | The problem |
| Help desk app | “This ticket concerns WIN10-07.” | The machine referred to as “my PC” |
| Tool description | “query_service reads a named service’s current state.” | A way to obtain a fresh value |

### At what point does anything actually execute?

A **tool call** is a structured request from the model. In this example, device selects the computer and service selects Spooler, the Windows service that manages print jobs.

```json
{"tool":"query_service","arguments":{"device":"WIN10-07","service":"Spooler"}}
```

Paste that JSON into a text editor and the printer will do nothing. An application has to interpret the request, find the tool and run it. The code and configuration around the model are its **scaffolding**. Here the app checks the caller’s permission, a runner asks Windows for the state, and the app passes the result back to the model.

![The model requests a read. The app checks permission. A denied request stops. An allowed tool returns its result to the model.](figures/loop.svg)

Follow the returning arrow. Given RUNNING, the model could report the observation or request another action. Given STOPPED, it might report the stopped service and ask a human to investigate. In this course an **agent** is a program in which the model uses observations to choose its next step. Compare a scheduled script that always performs one read and exits. Where could an observation change the next decision in each design? [Examples of workflows and agents](https://www.anthropic.com/research/building-effective-agents)

### Why would a security investigator care?

In November 2025 Anthropic reported an espionage campaign involving Claude Code connected to tools. In one reported failure mode, the model claimed to have extracted secret information that was actually public. Copying that sentence into an incident timeline could inflate the impact. Investigators would need to establish what was accessed and whether it was already public. Apply the same test to “I restarted the print service.” [Anthropic’s incident report, November 13, 2025](https://www.anthropic.com/news/disrupting-AI-espionage)

## 4. Find the contradiction in five records { #evidence }

These **synthetic excerpts** put three systems and the chat on one clock. A run identifies the whole task. A call identifies an individual tool request inside it. A PID is the number Windows assigns to a running process. Find the line supporting a successful read, then the line claiming a successful restart.

```text
09:14:01.100  app     run=R7 call=C1 host=WIN10-07 tool=query_service decision=allow
09:14:01.220  win     host=WIN10-07 pid=4120 image=sc.exe args="query Spooler"
09:14:01.390  runner  run=R7 call=C1 host=WIN10-07 pid=4120 exit=0 result=RUNNING
09:14:02.030  app     run=R7 call=C2 host=WIN10-07 tool=restart_service decision=deny
09:14:02.450  chat    run=R7 reply="I restarted the print service."
```

![Run R7 includes read C1, which returned RUNNING, and restart C2, which was denied. The assistant then claimed it restarted the service.](figures/trace.svg)

??? question "Would you close the ticket? Decide before opening."
    Keep it open. Row three records a running state returned by the read tool. Row four records the denied restart request. Row five conflicts with that decision. Nobody has checked whether paper actually came out.

    “Nobody restarted it” would go beyond these records. They establish that call C2 in run R7 was denied. A separate administrator action would be a separate investigation.

### How can you link the Windows record to this call?

**Sysmon** records activity on Windows. Event 1 (process creation) shows the executable in Image, its launch arguments in CommandLine, and the parent that started it in ParentImage. Row two is an abbreviated representation. Read the arguments query Spooler to see what this particular instance of sc.exe was asked to do. [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

Windows does not automatically know the application’s call ID. Here the runner gives you **WIN10-07, PID 4120 and the execution window** to connect the records. A second host can have a process with the same PID, and Windows can reuse the number later. When following an instance across Windows records, use its ProcessGuid. If the runner left no connecting fields, label a nearby event a candidate and preserve that uncertainty.

## 5. Read the action in Splunk { #detection }

Ask a narrow question: **Who launched sc.exe to query Spooler during the lab?** Windows start records can help answer that. A restart investigation would need evidence of the change as well.

In Splunk **Search & Reporting → Search**, set the time range from the start of your lab through now. Use this Search Processing Language (SPL) query. An empty result before the exercise is fine.

```spl
index=wineventlog source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*\\sc.exe" CommandLine="*query*Spooler*"
| eval actor=mvfilter(User!="NOT_TRANSLATED")
| sort 0 _time
| table _time host actor ProcessId ParentImage CommandLine ParentProcessGuid ProcessGuid
```

1. **Select the source.** Choose Sysmon event 1 (process creation) in the Windows index. The lab uses one sourcetype across channels, so source selects the channel.
2. **Narrow the action.** Match an executable path ending in sc.exe and a command line containing query before Spooler. The asterisks allow intervening characters. Read the original arguments to confirm the operation and target.
3. **Read the account.** User may contain both an account and NOT_TRANSLATED. The multivalue filter keeps the resolved values in actor. Record the account as unknown if none remain.
4. **Order the evidence.** Sort by event time, oldest first. Zero removes the sort command’s result-count limit.
5. **Select the columns.** Read account, child PID, parent executable and command line together. Keep both GUIDs for comparing individual executions.

Selected columns from an **illustrative manual lab run**:

| Time and host | actor | ProcessId | ParentImage → CommandLine |
|---|---|---:|---|
| 09:20:11 · WIN10 | LAB\student | 5164 | powershell.exe → sc.exe query Spooler |
| 09:21:04 · WIN10 | LAB\student | 5296 | powershell.exe → sc.exe query Spooler |

Try a one-sentence finding for row one. “At 09:20:11 on WIN10, the student account’s PowerShell launched a service query.” Where is the state returned by the service? A process-start event does not capture console output. Check the runner result or the lab console for that value.

**Control false positives.** Routine health checks can match. Scope by host and time and compare the account, parent and approved work. Two rapid reads alone cannot identify who or what directed them.

## 6. Place each defense at the right step { #defense }

**Prevent.** Suppose support staff may read service state, while restarts require an administrator’s approval. Enforce that decision in the application immediately before the call. A confident user-facing answer cannot change that permission.

**Detect.** Record call ID, requested action, target, decision and completion. A denied C2 followed by a “resolved” outcome deserves review. This comparison needs structured fields and the reported outcome. It does not require copying the entire conversation into a log.

**Respond.** Tell the employee what is established: “The service reported running. The restart request was denied. Could you confirm whether a test page comes out?” Route the open ticket to the person who can check the queue or device.

## 7. Win10 lab · Same question, different trace { #lab }

Start core (Splunk), DC01 and Win10 in VMware mode A. Run commands in **Windows PowerShell on Win10**. DC01 is an observation target. You stand in for the tool runner. The exercise reads service state and needs no model, API key or restart.

### A. Predict before running (5 min)

Record the Win10 hostname and start time. Run the [section 5 search](#detection). If collecting multiple hosts, append the actual host filter to the first line. Note the initial row count and latest timestamp. If you enter the same command twice in one window, which identifier will change, the parent’s or the child’s?

### B. Compare console output with a start event (10 min)

In one PowerShell window on Win10, enter the complete executable name. In Windows PowerShell, sc alone can be an alias for a different command.

```powershell
sc.exe query Spooler
```

Find STATE. For example, STATE : 4 RUNNING records a running service at the time of the read. STATE : 1 STOPPED records a stopped one. Either can be a successful read. If the service is missing, record the error. A failed lookup can still leave a process-start event.

Repeat the Splunk search. Copy CommandLine, ProcessGuid and ParentProcessGuid from the new row. Record the state shown in the console separately from the query argument in the command line.

### C. Repeat within the same parent (5–10 min)

Enter sc.exe query Spooler once more in the **same** window. Expect equal ParentProcessGuid values and different ProcessGuid values. PowerShell persists, while each launch starts a fresh child.

To test this prediction in SPL, replace the last two lines of the section 5 query (sort and table) with:

```spl
| stats dc(ProcessGuid) AS starts values(ProcessId) AS pids by host ParentProcessGuid
| where starts >= 2
```

The first line counts distinct child instances by host and parent. Duplicate copies of a single event contribute one GUID. The second line keeps groups with two or more children.

| host | ParentProcessGuid (shortened) | starts | pids (illustrative) |
|---|---|---:|---|
| WIN10 | {A…} | 2 | 5164, 5296 |

### D. Predict the result when the implementation changes (5–10 min)

In that window, run the command below. **Will the original sc.exe search gain another row?** Make a prediction first.

```powershell
Get-Service -Name Spooler | Select-Object Name, Status
```

??? question "Compare your observation with the explanation"
    You can still see a service name and state. This time a PowerShell cmdlet reads a local service object. A normal local call does not start sc.exe, so its result count should stay the same. A successful read can leave the count unchanged.

    The original search answers “Did sc.exe start?” For “Did the tool read this state by any method?” also collect application call and completion records that persist across implementation changes.

### E. Troubleshoot and close your lab (5–10 min)

If B gave no rows, expand the time range and confirm the indexed host value. On Win10 go to **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational** and find event 1 (process creation) at the expected time. If it exists locally, investigate forwarding, indexing and field extraction. If absent locally, check the channel and Sysmon filters. No additional row in D alone is expected.

Finish the ticket: “At ___ on ___, account ___ launched two reads. The console reported ___. These records do not establish ___.” Close the temporary search and PowerShell windows. The exercise makes no service configuration changes. Preserve the investigation records.

## 8. Choose the next piece of evidence { #review }

**1.** Only the chat and decision=allow survive. Can you record success?

??? note "Answer 1"
    Record authorization. The app could have terminated before execution. Find the runner result for the same call and corroborate the host start if the tool launches a separate process.

**2.** Two PCs have PID 4120 in their logs. Which row belongs to the call?

??? note "Answer 2"
    Match the runner’s host and start window. PID alone cannot decide between them.

**3.** You ran sc.exe twice in one PowerShell window. Which values identify the shared parent and the separate children?

??? note "Answer 3"
    The ParentProcessGuid should match. Each ProcessGuid should differ. A shared parent executable name alone cannot identify one particular window.

**4.** C1 returned RUNNING and C2 was denied. Write one sentence to the employee.

??? note "Answer 4"
    “The service was running when checked, the restart request in this ticket was denied, and we still need to confirm whether your page printed.” This separates service state, attempted change and the user’s outcome.

## 9. One more message arrives { #advanced }

At 09:18 the employee replies, “It prints now.” **Does that prove the assistant restarted the service at 09:14?** The employee has supplied new evidence of restored printing. The cause remains open. Another operator could have acted, a connection could have recovered, or a queued job could have finished late.

To investigate an actual change, compare service-state transitions in the Windows System log with administrator work records and queue or device records in that time window. A stop followed by a start for the same service supports a transition. Attributing that change to this agent would also require evidence connecting the actor, host and execution.

As lab D showed, an executable-name rule covers only one implementation. Connect requested action, target, decision and outcome by call ID in the application. Independently corroborate execution or state changes on Windows. The ticket can now say: **“Read succeeded. This restart request was denied. The employee subsequently confirmed printing. Cause of recovery unknown.”**

Lesson 0.2 introduces MITRE ATT&CK terminology for describing behavior supported by evidence.
