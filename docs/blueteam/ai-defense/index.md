# Blue Team in the AI Era { #ai-defense }

This course teaches **how attackers use AI and how defenders detect and respond to the resulting activity**. Consider a delivery impersonation email tailored to an employee’s work. The security operations centre (SOC) needs to establish who received it, which account was accessed, and whether a forwarding rule changed. Those findings inform immediate account protection and the alerts and controls the team puts in place afterward.

The course is for security beginners familiar with IP addresses and user accounts. You will learn to read mail, endpoint and network logs one event at a time. The curriculum comprises **9 modules, 41 lessons and 24 recommended hours**. The first published lesson is linked at the bottom of this page.

## What you will learn { #learning-goals }

- **Understand the attack.** Examine how AI can help with tailored impersonation, research on exposed assets, code variation and agents that link multiple actions. When the organization’s own AI is the target, inspect where external content reaches tools, permissions and business data.
- **Follow the evidence.** Identify which records can establish delivery and clicks, sign-ins and account changes, web requests and server outcomes, or process creation and network connections. Record what supports AI use and what the victim organization observed.
- **Design detection and response.** Write conditions that can be tested against legitimate activity such as scheduled deployments and automated link checks. Identify the affected accounts or endpoints, decide on a response and verify that normal operations recover.

## How the lessons work { #method }

Each lesson opens with a report and **one decision you need to make on shift**. Choose what you would investigate first. Then walk through a diagram and records, identifying which system produced each event, which event ID lets you return to the source, and which fields link different sources.

| Step | What you do | What that looks like in a phishing lab |
|---|---|---|
| Understand the attack | Identify the goal and the work AI could assist with. | Map how a tailored lure could lead to an account being accessed. |
| Link evidence | Check source, time, actor and target. | Trace mail by message ID and link sign-in and mailbox changes by user and session. |
| Assess normal activity and coverage | Verify approved activity and identify missing evidence. | Account for link scanners, authorized rule changes and devices outside click-log coverage. |
| Detect, respond and verify | Set an alert condition, act on the affected scope and verify recovery. | Investigate the suspicious session and rule, trace outbound mail and confirm normal delivery. |

Core labs use synthetic examples, CSV or JSON records, and practice mail headers. You can read the records in the browser and check your answer against the event IDs in the worked solutions. For home-lab practice, search logs in **Splunk**, read Windows process and connection events from **Sysmon**, and inspect network connections in **Zeek**. Each exercise describes where its telemetry comes from and what it covers.

## The nine modules { #roadmap }

| Module | Threats and investigation skills | Lab output |
|---|---|---|
| **0 · SOC investigation basics** | Connect model replies, tool calls, authorization decisions and business records. Read sources, timestamps, normal activity and collection gaps. | Evidence-based decisions and a field reference |
| **1 · Where attackers use AI** | Compare writing assistance and agents. Map attack stages, observers and evidence of AI use in public reports. | A case map with observations and open questions |
| **2 · AI-assisted phishing and impersonation** | Follow delivery, clicks, sign-ins and mailbox changes. Evaluate independent verification and account protection for phishing and voice impersonation. | Recipient, clicker and account-response matrix |
| **3 · External reconnaissance and exposed assets** | Compare Zeek, web firewall and server logs to determine how far suspicious requests reached. Prioritize patching and access restrictions. | Asset-by-asset findings and action priorities |
| **4 · Code variation and endpoint behavior** | Compare file indicators with process ancestry and network activity across variations and normal administrative work. | Detection comparison and endpoint response rationale |
| **5 · Agent-like activity and normal automation** | Reconstruct actions across assets. Compare fast suspicious activity, slower activity and authorized deployments. | Detection conditions and validation against normal activity |
| **6 · Defending the organization’s AI services** | Examine how external content reaches tools, audit requests and outcomes, and design least privilege and approval for sensitive actions. | Tool-call timeline and permissions matrix |
| **7 · Detection engineering and SOC operations** | Group related alerts, decide when automation needs human approval, and verify AI-generated summaries against the records. | Alert grouping, response workflow and shift handover |
| **8 · Capstone intrusion investigation** | Scope a fictional retail incident using web, identity, endpoint and data records and explain the necessary response. | Timeline, incident ticket, three detections and recovery verification |

## Module 0 · Foundations { #module-0 }

Start with a report of suspected AI-assisted phishing. Practise reading chat, authorization and database history in a delivery address change, then apply the same method to sign-ins and external mail forwarding after a phishing report.

[0.1 The model’s reply and the tool’s action](module-0/llm-and-agents.md)
