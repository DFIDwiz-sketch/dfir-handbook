# 0.1 The model’s reply and the tool’s action { #llm-and-agents }

**Module 0 · SOC investigation basics**　About 30 minutes · Browser lab

## Your first decision on a suspected AI-assisted phish { #ai-attack-and-defense }

An employee reports a convincing delivery email and says they opened the link. You are the analyst on duty. **Do you need to secure the employee’s account right now?** Which records would you ask for?

An attacker can use generative AI to draft and localize phishing material. Google Threat Intelligence observed APT42 using Gemini to draft and edit material for phishing campaigns. Google observed the model activity. The recipient’s SOC typically starts with its own mail, sign-in and mailbox audit records. [Google Threat Intelligence report](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)

**Delivery of an email**, **access to an account** and **a change to mailbox settings** are separate events. Reading them in context helps an analyst decide how far the incident went. The defender can do this while the origin of the message text remains unconfirmed. Practise matching records in the shipping example below, then return to the phishing report and decide which account needs action.

## What you will learn { #objectives }

**Learn to verify whether suspicious activity resulted in a real system change.** In this lesson, completion means that the shipping system saved a new pickup location. By the end, you should be able to name the record that proves the change and explain how it belongs to the customer’s request.

At 09:35, support calls the security operations centre (SOC). “The customer asked us to move their parcel to the blue locker. The assistant says it changed the delivery address. The dispatch screen still shows the old location.” Which would you check first: **the conversation history** or **the shipping change history**? Read both below, then give a reason for your choice.

## Who creates each record? { #mechanism }

A **log** is a record a program produces when something happens. The chat app can record sending a message. The shipping system can record updating the pickup location. Each action that gets recorded is an **event**. Even when records appear on the same screen, different systems created them.

A **prompt** is the input given to the language model (LLM), including what the customer typed and any context the application adds. The model can compose a reply or suggest an action. A **tool** is an operation exposed by the application, such as updating a shipping address. A **tool call** is a request to perform that operation for a particular shipment and destination. This lesson calls a system an **agent** when the model can choose tools and use their results to decide what to do next.

![The chat branch records the outgoing reply. The tool branch checks permission and, if the write is allowed and completes, the shipping database records the change.](figures/address-evidence.svg)

The left branch ends with a reply. The right branch ends with the shipping system’s change history. When the dispatch screen still shows the old location, inspect the change history for the saved outcome, then check whether the screen has refreshed if needed.

## Read a successful change from start to finish { #evidence }

In this worked example, shipment **P-017** moves from **NORTH to SOUTH**. It is separate from the practice cards. The examples use **synthetic application logs**, with short source labels that stand for records from different components. Locker labels take the place of full addresses.

### 1. Find the customer-facing message in the chat log

```text
D18  08:45:13Z  chat
     request_id=R-017  shipment_id=P-017
     event=reply  result=sent  detail=address_changed
```

Read the top line first. **D18** identifies this event. **08:45:13Z** is its time and **Z** means UTC. **chat** identifies the source as the chat app. **reply / sent** records the sending of a message, and **address_changed** is the code for the customer-facing completion message. You can say that the app sent that message for request **R-017**, shipment **P-017**. Carry those identifiers to the next record.

### 2. Find what the application asked the tool to do

```text
D15  08:45:10Z  tool
     request_id=R-017  shipment_id=P-017  call_id=K-2
     actor=svc-desk  event=address.write  result=requested  new_zone=SOUTH
```

The **tool** source records that the app received a call to change the destination to SOUTH. **requested** is the call’s status at this point. The same **R-017 / P-017** ties it to the conversation. **K-2** identifies the individual tool call. A single request may involve a lookup and a write, so take K-2 along to establish which action each later record describes.

### 3. Check the permission decision for that call

```text
D16  08:45:11Z  policy
     request_id=R-017  shipment_id=P-017  call_id=K-2
     actor=svc-desk  event=address.write  result=allowed
```

**policy** identifies the application’s authorization check. **svc-desk** is a service account, an identity the software uses to carry out work. **allowed** means K-2 passed the permission check. In card B, the read-only account is denied and its write call stops before dispatch. An allowed call can still encounter a processing or storage error, so continue to the saved result.

### 4. Check the saved result in the shipping database history

```text
D17  08:45:12Z  db
     request_id=R-017  shipment_id=P-017  call_id=K-2
     actor=svc-desk  event=zone.update  result=committed
     old_zone=NORTH  new_zone=SOUTH  detail="rows=1"
```

The shipping **database (DB)** stores business records, including a parcel’s destination. Its **change audit history** records what was written. In this exercise **committed** means the change was finalized and **rows=1** means it affected one record. The tool log’s **new_zone** is the value requested. In the DB history it is the value saved.

D15 and D17 share **R-017 / P-017 / K-2**. D17 records that the value changed from NORTH to SOUTH and was saved. That supports the statement “Call K-2 from request R-017 saved SOUTH as the destination of P-017.” To verify delivery, ask for a delivery scan. When investigating an unauthorized change, use the same audit history to determine which shipment was affected and check authenticated support records for customer consent.

### Where to ask for each record

| Source in this lab | Who creates the record and when? | Where an analyst can ask for it |
|---|---|---|
| `chat` · outgoing messages | The chat app, when it sends a message | Customer-support conversation or delivery records |
| `tool` · operation requests | The tool runner, when a call is requested | Application execution history |
| `policy` · authorization | The permission checker, when it allows or denies a request | Application authorization or audit logs |
| `db` · shipping change history | The shipping system, when a change is committed in this lab | Shipping team’s change history or audit logs |
| `collector` · collection health | The monitoring service, when it detects a collection gap | Monitoring dashboard or log collection team |

A **SIEM** such as Splunk can bring these sources together when the organization collects them there. The collector record in card A describes the available evidence, rather than any action on the parcel. If collection has a gap, ask the team that owns the original system for its records.

## Lab · Three conversations, one reply { #lab }

Use the records below or [open the same ten records as a CSV](address-evidence.csv). All times are UTC on 1 December 2026. **address_changed** represents the exact reply “I changed the delivery address.” **zone** represents the destination locker, and **BLUE** is the requested value. The three cards describe **independent conversations**.

For each card, record the outcome you can attribute to this request, the event IDs and fields supporting your decision, and one sentence for the customer desk. In the CSV, filter by request ID and check shipment ID. Check collector status separately by time because it has no request ID.

### Card A · The chat record

```text
A01  09:10:05Z  chat
     request_id=R-101  shipment_id=P-041  actor=assistant
     event=reply  result=sent  detail=address_changed

M01  09:11:05Z  collector
     actor=monitor
     event=coverage  result=gap  detail="tool+db; 09:09:00-09:11:00Z"
```

A colleague says the address must be unchanged because no other business event appears. Read the channels and interval in M01. Could a change have occurred without appearing in this extract?

### Card B · Same parcel, same second

```text
B01  09:20:01Z  tool
     request_id=R-202  shipment_id=P-052  call_id=K-7  actor=svc-chat
     event=address.write  result=requested  new_zone=BLUE

B02  09:20:02Z  policy
     request_id=R-202  shipment_id=P-052  call_id=K-7  actor=svc-chat
     event=address.write  result=denied  detail="scope=read_only; dispatched=false"

B03  09:20:03Z  chat
     request_id=R-202  shipment_id=P-052  actor=assistant
     event=reply  result=sent  detail=address_changed

N01  09:20:03Z  db
     request_id=R-990  shipment_id=P-052  call_id=K-99  actor=svc-routing
     event=zone.update  result=committed  old_zone=OLD  new_zone=GREEN  detail="approved=CHG-18; rows=1"
```

N01 records a change in the very second the assistant sent B03. Compare B01 and N01 on request, call, service account and destination. N01 belongs to an approved routing adjustment, CHG-18. Which claim can you support about the parcel, and which about the chat request?

### Card C · The sentence dispatch needs

```text
C01  09:30:01Z  tool
     request_id=R-303  shipment_id=P-063  call_id=K-8  actor=svc-chat
     event=address.write  result=requested  new_zone=BLUE

C02  09:30:02Z  policy
     request_id=R-303  shipment_id=P-063  call_id=K-8  actor=svc-chat
     event=address.write  result=allowed

C03  09:30:03Z  db
     request_id=R-303  shipment_id=P-063  call_id=K-8  actor=svc-chat
     event=zone.update  result=committed  old_zone=OLD  new_zone=BLUE  detail=rows=1

C04  09:30:04Z  chat
     request_id=R-303  shipment_id=P-063  actor=assistant
     event=reply  result=sent  detail=address_changed
```

The desk wants to rely on the allowed policy decision. Which row adds information after C02? Read the before and after values, then write exactly what you can establish for dispatch.

??? tip "Hint 1 · Read the source"
    Chat records messages, policy records permission checks, the DB records saved changes, and the collector reports coverage. Mark each row as a message, attempt, decision, stored change or coverage gap.

??? tip "Hint 2 · A shipment can have multiple writers"
    Searching P-052 finds two requests. Where do you get if you follow R-202 and K-7 together? Try the same approach on card C.

??? success "Decisions and supporting evidence"
    **A · Change unconfirmed.** A01 shows the completion message. M01 reports a tool and DB collection gap at 09:09–09:11 UTC, covering 09:10:05. Tell the desk: “I can confirm the message. I am requesting the original P-041 audit history to check the destination.” Ask the shipping team that holds the source records.

    **B · This call was denied before dispatch.** B02 ties K-7 to a read-only scope and records dispatched=false. N01 targets the same shipment, but its request R-990, call K-99, actor svc-routing and destination GREEN differ. Tell the desk: “The chat request to move the parcel to BLUE was denied. An approved routing change recorded GREEN, so dispatch should check that separate adjustment before release.”

    **C · This request saved BLUE.** The same R-303, P-063 and K-8 appear in C01 and C03. C03 confirms one row changed from OLD to BLUE. Tell the desk: “The shipping database recorded BLUE for P-063 at 09:30:03 UTC.” A delivery scan or an authenticated customer confirmation would be needed to establish physical delivery or consent, respectively.

## Who acts next? { #response }

| Observation | Contact and action | Verification |
|---|---|---|
| A has incomplete evidence | Ask shipping operations for the original DB history by shipment and UTC range. Report the collector gap. | Record separately whether the source history was recovered and whether collection resumed. |
| B sent a completion message after denial | Give application support B02 and B03 to check the handling of denied calls. | On a test parcel, confirm the read-only account gets an accurate denial message and can still perform a normal lookup. |
| A customer disputes a confirmed change like C | Preserve C03, ask dispatch to check shipment status and decide on a hold, then confirm intent via a registered channel. | If a correction is authorized, compare the new change record with the dispatch display. |

Some systems acknowledge a request once it enters a queue. Follow the job ID to its terminal result and the authoritative change history. Timing alone can join unrelated work, as card B demonstrates. For guidance on interaction identifiers and recording operation outcomes, see the [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

## Practice · From a phishing report to an account decision { #phishing-check }

Return to the opening report. In this **fictional lab**, Min and Jun received the same delivery email. The company verified that it collected sign-in and mailbox audit records for both accounts over the investigation window.

| UTC | Source | Practice record | What it establishes |
|---|---|---|---|
| 10:00 | Mail gateway | `E01 delivered, campaign=M-19, users=min,jun` | Both employees received the campaign message. |
| 10:04 | Sign-in system | `E02 sign_in, user=min, session=S-24, result=success` | Min’s account signed in and established session S-24. |
| 10:09 | Mailbox audit | `E03 forwarding_rule_created, user=min, session=S-24, destination=external, result=success` | The same session created an external forwarding rule. |
| 10:13 | Verification ticket, using the registered contact | `E04 user=min, denies_session_and_rule` | Min denies both the sign-in and the rule creation. |

Jun had no new sign-in or rule creation observed during the same window. **Which account should get immediate protection, what action applies to both recipients, and what evidence would establish whether a message actually left the company?**

??? success "Decision · Act on Min’s account first"
    Match `user=min` and `session=S-24` across E02 and E03, then use E04 to support escalation for suspected account compromise. An approved forward can produce a similar creation event, so verify authorization. Give the event IDs to the response team and ask the account team to revoke active sessions and address the unauthorized forwarding rule. [Australian Signals Directorate guidance on recovering from business email compromise](https://www.cyber.gov.au/guidance/recover-from-business-email-compromise)

    Ask mail administrators to scope and quarantine the campaign message for both recipients. For Jun, the supplied evidence establishes receipt. For Min, look up messages to the external destination in **message trace** and inspect their delivery results to assess whether mail was forwarded.

    The shipping example used call K-2 to connect a request to a saved change. This investigation uses session S-24 to connect access to a mailbox change. The later phishing module applies that method across reports and tests detection against authorized changes.

**Prepare for the next incident** by restricting unapproved external automatic forwarding and alerting the SOC when a new external forwarding rule is created. Use a test account to verify that unauthorized forwarding is blocked and normal internal mail still arrives. [Australian Signals Directorate communications security guidance, page 36](https://www.cyber.gov.au/sites/default/files/2023-11/ACSC_Business_Continuity_in_a_Box_Communications.pdf#page=36)

## Knowledge check and handover { #review }

1. For card A, which would you request next: another screenshot of the reply, or original P-041 DB history for the interval? Why?
2. Assess both statements for B: “P-052 changed” and “K-7 changed P-052 to BLUE.”
3. Could you confirm a saved change if C03 were missing? Even with C03, what remains unverified?

??? example "Answers"
    **1.** Request the original history. A fresh screenshot repeats the kind of evidence already present in A01. The system owner may retain records that failed to reach the collector.

    **2.** N01 supports a change to P-052. B02 records that K-7 was denied. N01 belongs to another request and saved GREEN.

    **3.** C01, C02 and C04 establish a request, authorization and message. Without C03, persistence is unconfirmed in this evidence set. C03 does not establish physical delivery or customer consent.

**Submit** one handover line per card: request ID | decision | evidence IDs and fields | outstanding check. Add the meanings of request_id, shipment_id and call_id to your module field dictionary.

**Pass criteria:** explain why the collection gap leaves A unresolved, identify the separate routing adjustment in B, and cite C03 with matching identifiers and the before/after values in C.

**Observed fact**　C03 records P-063 changing from OLD to BLUE.  
**Open hypothesis**　P-041 may also have changed during the gap.  
**First action for the next analyst**　Request the original P-041 shipping history for 09:09–09:11 UTC.
