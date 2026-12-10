# 0.1 The model’s reply and the tool’s action { #llm-and-agents }

**Module 0 · SOC investigation basics**　About 30 minutes · Browser or spreadsheet

At 09:35 the dispatch desk calls. A customer asked to move a parcel to the blue locker. The chat assistant replied, “I changed the delivery address.” The dispatch screen still shows the old location. The parcel leaves in ten minutes. **Which locker can you tell the customer to visit?**

Choose your first step before opening the explanation. Would you **(1)** reread the assistant’s last message, **(2)** request the change history for this shipment, or **(3)** submit the change again? Write down your choice and one reason.

??? tip "Compare your first decision"
    **Start with 2.** The desk needs to know what the shipping system saved. Chat history tells you what the customer was told. Repeating the write would introduce a new change into the history you are investigating. Get the shipment and request IDs, then inspect the read-only audit trail. A screen-sync delay is one possibility to investigate later.

By the end you can draw the path from a prompt to a database write, distinguish three cases with identical replies, and name the event that proves a particular change. All organizations, accounts and records here are fictional teaching examples.

## Who can change a delivery address? { #mechanism }

“Move my parcel to the blue locker” is part of a **prompt**, the input a model receives for a decision. The app supplies context including the selected parcel and descriptions of available tools. A **large language model (LLM)** uses this input to compose a reply or propose a structured action such as setting the delivery location to BLUE.

Imagine a paper change slip. A customer fills it in. A clerk checks whether the request is permitted. Someone updates the delivery ledger. You would consult different records to establish what the customer asked for, who approved the operation, and which value reached the ledger. An **agent** is a system in which a model can choose tools and use their results to decide what to do next.

![The customer reply is recorded in chat. A separate path checks permission on a tool call, then either refuses it or sends it to the delivery system, where the database records the write.](figures/address-evidence.svg)

Trace the chat branch first. Its endpoint establishes what the customer was told. Now trace the write branch. A **tool** exposes a business function to the application. A **tool call** specifies the function, target and arguments. The application checks permissions, the delivery service acts, and the business database (DB) records the outcome. An **audit record** gives investigators a history of an operation, including its actor, target and result.

| Source | Example | Question it answers |
|---|---|---|
| Chat application | `reply / sent` | What message was sent? |
| Tool log | `address.write / requested` | What value was requested for which shipment? |
| Policy check | `allowed` or `denied` | Was this call permitted to proceed? |
| Shipping DB | `zone.update / committed` and before/after values | What change was saved for this shipment? |

Someone attempting to redirect another person’s parcel wants the last step to succeed. A legitimate customer correction can generate the same database event. Investigate **what changed**, **which request caused it**, and **whether the customer authorized it** separately. Today you will answer the first two questions and identify evidence for the third.

## Read one event together { #evidence }

This standalone practice event is displayed across several lines for readability.

```text
D17  08:45:12Z  db
     request_id=R-017  shipment_id=P-017  call_id=K-2  actor=svc-desk
     event=zone.update  result=committed  old_zone=NORTH  new_zone=SOUTH
     detail="rows=1"
```

Read it aloud: “At 08:45:12 UTC, the shipping database recorded that one delivery record for P-017 changed from NORTH to SOUTH.” The **Z** means UTC. **D17** lets a colleague find the same event. In this exercise, the DB emits **committed** after the transaction, a unit of work, has been finalized. **rows=1** identifies the number of affected rows.

Who acted? **svc-desk** is the service account used by software. There is no customer identity in this row. **request_id** identifies the overall request, **call_id** a single tool call within it, and **shipment_id** the affected parcel. Match all three between the call and the DB record to attribute this write. Evidence of customer consent comes from a separate confirmation record.

!!! tip "A current value answers a different question"
    A screen displaying SOUTH establishes what that screen shows now. A before/after event establishes a transition. Delivery to the locker requires evidence from the physical delivery process.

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
