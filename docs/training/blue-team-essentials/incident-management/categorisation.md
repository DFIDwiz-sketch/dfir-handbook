---
title: "Incident Categorisation — Why It Drives Your Metrics, VERIS and the Four A's, the US Federal Scheme and Weighted Incident Scoring, and Categorising with the End in Mind"
tags:
  - training
  - blue-team
  - soc
  - soc-operations
  - incident-response
  - metrics
---

# Incident Categorisation — Why It Drives Your Metrics, VERIS and the Four A's, the US Federal Scheme and Weighted Incident Scoring, and Categorising with the End in Mind { #categorisation }

!!! abstract "What this page covers"
    The previous page ended with closed cases flowing out of the incident management system "with their categories and metrics". This page is about those categories: **how to label an incident so that, later, the numbers can answer real questions**. It compares the main options — a detailed framework (**VERIS**), a medium-detail scheme (the **US federal incident notification guidelines**, with their attack vectors, impact categories and weighted national scoring system), and the home-grown or tool-provided categories many teams use — and the trade-off between detail and usability. You will see VERIS's **four A's** (actor, action, asset, attribute) explained with their main values, one invented business-email-compromise incident written as a simplified VERIS record and read line by line, and two more incidents categorised side by side; the federal scheme's impact categories and attack vectors applied to the same three incidents, plus a **weighted score** computed step by step with an adapted (invented) weighting. The last part is about **categorising with the end in mind**: deciding the questions first, then the numbers, the threshold for action and the action — worked into a closure form and a monthly report with thresholds — and keeping categorisation consistent across analysts. The 2026 view covers VERIS and the 2026 breach report, CISA's guidance and the still-pending CIRCIA rule, NIST SP 800-61r3, NIS2 and SEC rules, and Australia's ransomware payment reporting and ASD's C1–C6 incident categories.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. Company names, hostnames, usernames, domains (all under `.example`), case numbers, scores, weights, times and counts are invented for illustration. Public frameworks, agencies, laws and reports are named to describe what they are; check current details, especially legal reporting rules, before you rely on them. This is not legal advice.

## The 8 key points { #key-points }

1. **Categorisation is where your metrics come from.** Whatever you don't record when a case closes, you can't count later — so classification features rank high on the list of IMS requirements.
2. There are many frameworks. **VERIS** (Vocabulary for Event Recording and Incident Sharing) is highly detailed; the **US federal incident notification guidelines** are medium-detail; many teams use their own scheme or their tools' built-in categories.
3. **Simple frameworks** are fast and easy but can hide trends; **thorough frameworks** give actionable metrics but suffer from too many options and inconsistent filling-in. A **middle-of-the-road** scheme usually works best.
4. VERIS describes every incident with **four A's**: **Actor** (whose actions affected the asset — external, internal, partner), **Action** (what they did — malware, hacking, social, misuse, physical, error, environmental), **Asset** (what was affected) and **Attribute** (how it was affected — confidentiality/possession, integrity/authenticity, availability/utility). It powers Verizon's yearly breach report.
5. The **US federal scheme** records *what* happened, *how* (attack vector) and the **impact** (functional, information, recoverability), and its scoring system turns weighted answers into a **0–100 score** and a priority level from baseline to emergency.
6. You don't have to use a standard — a home-grown scheme is fine **if it serves you** — but standards give ideas and make **benchmarking** against other organisations easier.
7. **Begin with the end in mind:** decide which questions you must answer, which numbers answer them, what the **threshold for action** is, and **what you'll do** when it is crossed. Every tracked metric needs a clear purpose.
8. Typical questions: which **attack methods** are working (successful delivery vectors); are we **overloaded** (queue length, workload); how is **phishing** going (reported, blocked, incidents); what is our **dwell time** (time to acknowledge and contain); is the team **doing a good job** (critical incident count and impact).

## Why this matters in a SOC { #why }

Imagine the end of the year. Management asks: "Should we spend next year's budget on email security or on patching?" If every closed case says only "Malware" or "Phishing — closed", you cannot answer. If cases recorded **how** the attacker got in, **what** they reached and **how bad** it was, the answer is a query away: perhaps 60% of incidents that caused real impact started with an unpatched internet-facing system, even though phishing produced more cases.

Categorisation is also how a SOC **learns**. We aren't recording categories for their own sake — we're taking notes so we can do better next time: what is working for attackers, what is (or isn't) working for our defences, and how the team is performing. And outside the SOC, categories feed **mandatory reporting**: regulators and government agencies ask for incidents in their own categories, often within hours. A SOC that already captures the right fields can answer quickly.

## Choosing a categorisation framework { #frameworks }

| | Simple / home-grown | Medium: US federal scheme | Detailed: VERIS |
| --- | --- | --- | --- |
| **What it records** | A category or two ("Phishing", "Malware", "Policy violation") | What, how (attack vector), impact (functional, information, recoverability) and, for scoring, location, activity, actor and potential impact | The four A's, each with many sub-fields (varieties, vectors, motives, data types), plus timeline, discovery and impact |
| **Speed per case** | Seconds | A minute or two | Several minutes, more for complex cases |
| **Consistency between analysts** | High (few choices) | Medium | Hardest — many options, easy to fill in differently |
| **Trend analysis** | Weak — "Malware went up" | Good for impact and vector | Excellent — who, how, what, and which property of the asset |
| **Benchmarking with others** | Hard (your own words) | Good for US government and partners | Good — the same vocabulary as public breach datasets |

An analogy: a doctor's diagnosis codes. A note that says "sick" is quick but useless for public health; a coding system with 70,000 codes is precise but nobody fills it in the same way at 3 a.m.; most clinics use a practical subset of a standard. Incident categorisation is the same.

**[Supplement]** Many organisations simply invent their own scheme or use the categories that came with their tools. That's fine if it serves you. The cost is that benchmarking yourself against other organisations becomes harder — so even with a home-grown scheme, borrow field names and value lists from VERIS or the federal guidelines where you can.

## VERIS and the four A's { #veris }

VERIS — the **Vocabulary for Event Recording and Incident Sharing** — is one of the most comprehensive incident categorisation frameworks, and the format in which Verizon's yearly Data Breach Investigations Report (DBIR) collects its data. Its core idea is that every incident can be described by answering four questions, the **four A's**:

| A | Question | Main values (top level) |
| --- | --- | --- |
| **Actor** | **Whose** actions affected the asset? | **External** (no trust relationship), **Internal** (employees, contractors), **Partner** (suppliers, service providers) — each with *variety* (e.g. organised crime, nation-state, end-user, system admin) and *motive* (financial, espionage, ideology, grudge, fun, convenience, …) |
| **Action** | **What** actions affected the asset? | **Malware**, **Hacking**, **Social**, **Misuse** (abuse of legitimate access), **Physical**, **Error**, **Environmental** — each with *variety* (e.g. ransomware, use of stolen credentials, phishing, data mishandling) and *vector* (how it arrived: email attachment, web application, VPN, …) |
| **Asset** | **Which** assets were affected? | *Variety* by type — **S** server (e.g. `S - Mail`, `S - Database`), **U** user device (e.g. `U - Laptop`), **N** network, **M** media, **P** person (e.g. `P - Finance`), **T** terminal, **E** embedded — plus *hosting*, *ownership* and *management* (on-premises or cloud, owned by whom, managed by whom) |
| **Attribute** | **How** was the asset affected? | **Confidentiality / Possession** (data disclosed, or control lost even without disclosure), **Integrity / Authenticity** (something changed, or something false was made to look genuine), **Availability / Utility** (not reachable, or reachable but useless — e.g. encrypted) |

The attributes come in **pairs** on purpose. *Possession* covers a stolen encrypted laptop: control is lost even if no data is readable. *Authenticity* covers a fraudulent invoice: nothing was "changed", but something fake was presented as real. *Utility* covers ransomware: the files are still there but useless.

Within each A there are sub-options you can use if you want more detail — for example, under **action/malware** you can record a **variety** (what kind of malware) and a **vector** (how it was delivered). The full schema is published openly; even if you don't adopt VERIS, it is an excellent source of ideas for what to track and for ready-made value lists.

### Worked example: a business email compromise as a VERIS record { #veris-record }

Case `2026-1187` from the previous page turned out like this: a phishing email led `t.okafor` to enter his password on a fake login page; the attacker logged into his mailbox from a hosting provider, created a rule hiding payment emails, and sent a supplier's "new bank details" to accounts payable. The fraud was caught before payment when an accounts-payable clerk phoned the supplier.

A simplified VERIS record (real records have more fields):

```json
{
  "incident_id": "corvel-2026-1187",
  "timeline": {"incident": {"year": 2026, "month": 12, "day": 2}},
  "actor": {"external": {"variety": ["Organized crime"], "motive": ["Financial"]}},
  "action": {
    "social":  {"variety": ["Phishing"], "vector": ["Email"], "target": ["Finance"]},
    "hacking": {"variety": ["Use of stolen creds"], "vector": ["Web application"]}
  },
  "asset": {"assets": [{"variety": "S - Mail"}, {"variety": "P - Finance"}],
            "cloud": ["External Cloud Asset(s)"]},
  "attribute": {
    "confidentiality": {"data_disclosure": "Yes", "data": [{"variety": "Credentials"}]},
    "integrity": {"variety": ["Alter behavior", "Misrepresentation"]}
  },
  "discovery_method": {"internal": {"variety": ["Reported by employee"]}}
}
```

Line by line:

- **`actor.external`** — the attacker had no trust relationship with Corvel; `variety: Organized crime` and `motive: Financial` describe a fraud gang.
- **`action.social`** — phishing (`variety`) delivered by email (`vector`), targeting finance staff (`target`).
- **`action.hacking`** — then the attacker **used the stolen credentials** against a **web application** (the webmail). An incident usually has **more than one action**; VERIS records each.
- **`asset`** — the mail server (`S - Mail`) and a person in finance (`P - Finance`, because the social engineering targeted a human). `cloud` notes the mailbox is a cloud service.
- **`attribute.confidentiality`** — data was disclosed (`Yes`): **credentials**.
- **`attribute.integrity`** — `Alter behavior` (a person was manipulated into doing something — entering a password, changing bank details) and `Misrepresentation` (a fake message presented as genuine).
- **`discovery_method`** — found internally, reported by an employee.

In ATT&CK terms the same incident is **T1566.002** (Phishing: Spearphishing Link) → **T1078.004** (Valid Accounts: Cloud Accounts) → **T1564.008** (Hide Artifacts: Email Hiding Rules) → **T1534** (Internal Spearphishing) or external fraud. The two frameworks complement each other: ATT&CK describes the **attacker's steps** in detail; VERIS describes the **incident as a whole** — who, what, which asset, which property — in a way designed for counting.

### Worked example: three incidents side by side { #veris-three }

| | `2026-1187` BEC | `2026-1201` Ransomware | `2026-1210` Data copied to personal cloud |
| --- | --- | --- | --- |
| **Actor** | External — organised crime — financial | External — organised crime — financial | Internal — end-user — convenience |
| **Action** | Social: phishing (email); Hacking: use of stolen creds (web application) | Hacking: exploit vulnerability (VPN); Malware: ransomware (direct install) | Misuse: data mishandling, unapproved workaround |
| **Asset** | `S - Mail`, `P - Finance` | `S - File`, `S - Database`, `U - Desktop` | `S - File`, personal cloud storage (not Corvel's) |
| **Attribute** | Confidentiality (credentials); Integrity (alter behaviour, misrepresentation) | Availability/Utility (files encrypted — obscuration); Confidentiality (data stolen before encryption) | Confidentiality: data disclosure *potentially* (customer list in a personal account) |
| **Discovery** | Internal — reported by employee | Internal — EDR alert after encryption began | Internal — DLP alert |

Look how the table answers questions a single "category" can't: two of three incidents were external criminals after money; only one involved malware at all; the ransomware got in through a **vulnerable VPN**, not phishing; and the insider case was **convenience, not malice** — which points to a fix (an approved file-sharing tool) rather than a disciplinary process.

## The US federal incident notification scheme { #us-federal }

Another approach is the US government's scheme for incidents reported under the Federal Information Security Modernization Act (FISMA). Federal civilian agencies report incidents to CISA (the Cybersecurity and Infrastructure Security Agency, whose incident team used to be called US-CERT) using the **federal incident notification guidelines**. It is medium-detail: it records **what** happened, **how** (the attack vector) and the **impact**.

**Impact categories** (each incident gets one value per category):

| Functional impact (what can the organisation still do?) | Information impact (what happened to information?) | Recoverability (what will recovery take?) |
| --- | --- | --- |
| No impact | No impact | Regular — predictable with existing resources |
| No impact to services | Suspected but not identified | Supplemented — predictable with extra resources |
| Minimal impact to non-critical services | Privacy data breach | Extended — unpredictable; extra resources and outside help needed |
| Minimal impact to critical services | Proprietary information breach | Not recoverable — e.g. data permanently lost or exposed publicly |
| Significant impact to non-critical services | Destruction of non-critical systems | |
| Denial of non-critical services | Critical systems data breach | |
| Significant impact to critical services | Core credential compromise | |
| Denial of critical services / loss of control | Destruction of critical system | |

**Attack vectors** (how the incident happened): unknown; **attrition** (brute force — e.g. password guessing, denial of service); **web** (from a website or web application); **email/phishing**; **external/removable media**; **impersonation/spoofing**; **improper usage** (violation of acceptable-use policy by an authorised user); **loss or theft of equipment**; other.

### Weighted incident scoring { #nciss }

CISA turns incident details into a priority using the **National Cyber Incident Scoring System (NCISS)**. Each of several categories is answered from a fixed list; each answer has a score; each category has a **weight**; a **weighted arithmetic mean** gives a score from **0 to 100**, which maps to a priority level — **baseline, low, medium, high, severe** or **emergency**. The categories are:

| Category | What it asks |
| --- | --- |
| **Functional impact** | As in the table above |
| **Observed activity** | How far the attacker got: preparing, engaging, present on the network, or causing effects |
| **Location of observed activity** | From the business demilitarised zone and business network, through critical-system networks, to safety systems |
| **Actor characterisation** | Who seems to be behind it and how capable they are |
| **Information impact** | As in the table above |
| **Recoverability** | As in the table above |
| **Cross-sector dependency** | Whether other sectors depend on the affected systems |
| **Potential impact** | How bad it could become |

The categories don't translate perfectly to a company — but the **approach** does: pick categories, weight them by what matters to you, and get a number that is calculated the same way every time. Corvel adapts it with its own (invented) weights and answer scores:

```text
score = 0.20 * functional_impact      # 0 none ... 100 denial of critical services
      + 0.20 * information_impact     # 0 none ... 100 destruction of critical system
      + 0.15 * recoverability         # 0 regular, 30 supplemented, 70 extended, 100 not recoverable
      + 0.15 * observed_activity      # 20 prepare, 40 engage, 70 presence, 100 effect
      + 0.15 * location               # 30 business network ... 100 safety / OT systems
      + 0.05 * actor                  # 40 insider, 60 organised crime, 90 nation-state
      + 0.05 * cross_sector           # 0 none ... 100 customers' operations depend on it
      + 0.05 * potential_impact       # 0 ... 100
bands:  >= 80 emergency | 65-79 severe | 50-64 high | 35-49 medium | 20-34 low | < 20 baseline
```

Line by line: each line multiplies one category's answer (scored 0–100 on Corvel's scale) by its weight; the weights add up to 1.0, so the result stays between 0 and 100; the last line maps the score to a priority band. The three incidents, computed:

| Category (weight) | `2026-1187` BEC | `2026-1201` Ransomware | `2026-1210` Personal cloud |
| --- | --- | --- | --- |
| Functional (0.20) | 10 → 2.0 | 80 → 16.0 | 0 → 0.0 |
| Information (0.20) | 50 → 10.0 | 70 → 14.0 | 60 → 12.0 |
| Recoverability (0.15) | 30 → 4.5 | 70 → 10.5 | 0 → 0.0 |
| Observed activity (0.15) | 70 → 10.5 | 100 → 15.0 | 100 → 15.0 |
| Location (0.15) | 30 → 4.5 | 30 → 4.5 | 30 → 4.5 |
| Actor (0.05) | 60 → 3.0 | 60 → 3.0 | 40 → 2.0 |
| Cross-sector (0.05) | 0 → 0.0 | 0 → 0.0 | 0 → 0.0 |
| Potential impact (0.05) | 40 → 2.0 | 70 → 3.5 | 30 → 1.5 |
| **Total** | **36.5 — medium** | **66.5 — severe** | **35.0 — medium** |

Each cell is "answer score → answer × weight". The ransomware lands in **severe** because it hit several heavily weighted categories at once (functional impact, recoverability, effects achieved). The BEC and the insider case both land in **medium** for different reasons — that is why the breakdown matters as much as the total.

**[Caution]** A weighted score is only as good as its weights. Write down why each weight was chosen, keep the scale fixed for at least a year so scores are comparable, and review it when the business changes (for example, adding an OT site makes "location" much more important).

## Tips for successful categorisation { #tips }

**Begin with the end in mind.** Before deciding what to record, decide what you will want to know. For each question:

1. Which **numbers** will answer it?
2. What is the **threshold for action** on those numbers — and do you know what "normal" looks like, so you can recognise abnormal?
3. What **action** will you take when the threshold is crossed?

Don't report numbers just because you can. Every metric you track should have a clear purpose.

| Question we want answered | What to categorise / track | Example threshold → action |
| --- | --- | --- |
| Which attack methods are working? | **Successful delivery vectors** (initial access of confirmed incidents) | One vector causes > 40% of confirmed incidents for 2 months → fund a control for it |
| Are we overloaded? | **Average queue length**, cases per analyst per shift | Median queue > 50 at shift change for 2 weeks → tune top noisy rules or add staff |
| How is phishing going? | **Reported**, **blocked** and **phishing incidents** | Incidents per 1,000 reported emails rising for 3 months → review email filtering and training |
| What is our dwell time? | **Time to acknowledge** and **time to contain** | Median time to contain > 4 h for high cases → review playbooks and approvals |
| Is the security team doing a good job? | **Critical incident count and impact** | Any severe/emergency incident → mandatory lessons-learned review |

### Worked example: the closure form and the monthly report { #closure-form }

Corvel's IMS requires these fields before a case can close — few enough to fill in consistently, rich enough to answer the questions above:

```text
Outcome:            True positive (incident) | True positive (no impact) | Benign true positive | False positive
Initial access:     Email/phishing | Web | Exploited vulnerability (internet-facing) | Valid account (stolen creds)
                    | Removable media | Supply chain / partner | Insider (improper usage) | Unknown
ATT&CK initial technique:  (picklist, e.g. T1566.002, T1190, T1078.004)
Actor type:         External | Internal | Partner | Unknown
Attributes affected: [ ] Confidentiality  [ ] Integrity  [ ] Availability
Detection source:   SIEM rule | EDR | IDS | User report | Third party | Threat hunt
Severity score:     (calculated from the weighted form, 0-100)
Times (auto):       created, acknowledged, contained, closed
```

Line by line: **Outcome** separates real incidents from the three kinds of non-incident (true positive with no impact — for example a blocked attack; benign true positive — the rule was right but the activity was authorised; false positive — the rule was wrong); **Initial access** is a short picklist borrowed from both frameworks; the **ATT&CK** field adds precision without inventing new words; **Actor type** and **Attributes** are VERIS-lite; **Detection source** tells you which tools earn their keep; the **severity score** comes from the weighted form; the **times** are recorded automatically so dwell-time metrics need no extra effort.

November's report, built only from those fields:

| Metric | November | Normal range (last 6 months) | Threshold | Action triggered? |
| --- | --- | --- | --- | --- |
| Confirmed incidents | 11 | 6–12 | — | — |
| Initial access: exploited vulnerability | 5 of 11 (45%) | 10–25% | > 40% for 2 months | **Watch** (first month over) |
| Initial access: email/phishing | 3 of 11 | 30–50% | — | — |
| Phishing incidents per 1,000 reports | 4.1 | 3–6 | Rising 3 months | No |
| Median time to acknowledge (high) | 12 min | 8–15 min | > 30 min | No |
| Median time to contain (high) | 5.5 h | 2–4 h | > 4 h | **Yes → review approval step in malware playbook** |
| Severe/emergency incidents | 1 (ransomware) | 0–1 | Any | **Yes → lessons-learned review scheduled** |
| Detection source: user report | 4 of 11 | 2–4 | — | — |

The report doesn't just show numbers; every row says what normal is, where the line is, and what happens when it's crossed.

### Keeping categorisation consistent { #consistency }

A detailed scheme fails if analysts fill it in differently. Habits that help:

- **Short picklists with definitions** next to each value ("Valid account: attacker logged in with real credentials obtained elsewhere").
- **Required fields** at closure, but as few as possible; optional detail for those who want it.
- **"Unknown" is allowed; "Other" is watched.** If "Other" becomes a top category, the picklist is missing something.
- **Inter-rater checks:** once a quarter, two analysts categorise the same 20 closed cases independently; if they agree on less than about 80% of fields, clarify the definitions.
- **Review at closure** for high-severity cases, as part of case quality review.

## The 2026 view { #trends }

!!! success "[2026 Current] Still true"
    Categorisation is still where SOC metrics come from, and the trade-off between detail and usability still decides which scheme works. VERIS is still maintained and still the basis of Verizon's breach report; the US federal notification guidelines still use the same attack vectors and impact categories and CISA still uses its scoring system to rate incidents; and "begin with the end in mind — question, number, threshold, action" is still the right way to choose what to track.

!!! info "[Changed] What has changed"
    - **VERIS lives on in the 2026 breach report.** Verizon's 2026 DBIR analysed more than 31,000 incidents, over 22,000 of them confirmed breaches, normalised with VERIS (schema and documentation at the VERIS project's GitHub and website). It found exploitation of vulnerabilities was the most common initial access vector (31%), ahead of phishing (16%) and credential abuse (13%), with third parties involved in 48% of breaches — exactly the kind of "which methods are working" question categorisation exists to answer.
    - **US-CERT is now just CISA.** The federal notification guidelines (in effect since April 2017) are published by CISA; agencies still report within one hour of identification, and CISA returns a risk rating calculated with its scoring system.
    - **Mandatory reporting is spreading, with its own categories.** In the US, the CIRCIA rule for critical infrastructure (72 hours for covered incidents, 24 hours for ransom payments) missed its October 2025 deadline; CISA sent the final rule for White House review on 1 October 2026, and it had not been published when this page was written. Public companies report material incidents to the SEC on Form 8-K within four business days of deciding they are material (since 2023). The EU's NIS2 directive requires an early warning within 24 hours and a notification within 72 hours for significant incidents. In Australia, the Cyber Security Act 2024 has required ransomware and cyber-extortion payments to be reported within 72 hours since 30 May 2025 (for businesses above the turnover threshold and critical infrastructure entities), alongside existing critical-infrastructure incident reporting. Capture the fields these regimes need at triage time, not after the deadline.
    - **ASD categorises incidents C1 to C6.** Australia's ASD's ACSC rates each incident it responds to from C1 (most severe) to C6 by combining the **effect** (from unsuccessful low-level activity up to denial of essential systems) with the **significance** of the affected organisation (from members of the public up to federal government, regulated critical infrastructure and systems of national significance). It responded to more than 1,500 incidents in 2025–26. It's a good model for a two-axis matrix of your own.
    - **NIST SP 800-61r3 (April 2025)** replaced the 2012 guide that described the original national scoring approach; it ties incident response to CSF 2.0 and leaves categorisation schemes to each organisation.
    - **ATT&CK IDs need maintenance.** If your closure form records ATT&CK techniques, version 19 (April 2026) split Defense Evasion into Stealth and Defense Impairment and replaced some IDs (for example T1562 Impair Defenses became T1685 and related techniques). Map old values before comparing years.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't build a 40-field closure form.** Analysts will rush or guess, and the data will be worse than a short form filled in honestly.
    - **Don't change categories mid-year without a mapping.** Trend lines break silently; keep a mapping table from old values to new.
    - **Don't confuse your internal categories with legal definitions.** "Incident" in a regulation (and its clock) may start earlier or later than in your IMS; involve legal and compliance in defining when the reporting clock starts.
    - **Don't treat a weighted score as objective truth.** It encodes choices; document them and let analysts override with a written reason.
    - **Don't count only incidents.** Benign true positives and false positives, categorised, tell you which rules to tune — the operations improvement part of this track builds on exactly those numbers.

## Practice questions { #quiz }

### Question 1

Categorise this incident with VERIS's four A's: a contractor's laptop is stolen from a car; the disk is fully encrypted and there is no sign the data was accessed.

??? success "Answer and explanation"
    **Actor:** External (the thief, unknown, presumably financially motivated). **Action:** Physical — theft (vector: from a vehicle). **Asset:** `U - Laptop`, owned and managed by the organisation (or by the contractor's company — record ownership). **Attribute:** **Confidentiality/Possession** — *possession* was lost (the organisation no longer controls the device), but data disclosure is "No" or "Unknown" because the disk was encrypted; **Availability/Utility** — the device is unavailable to the contractor. This is exactly why VERIS pairs confidentiality with *possession*: you can lose control of something without anyone reading it. In the US federal scheme the attack vector would be **loss or theft of equipment** with information impact likely **no impact** or **suspected but not identified**.

### Question 2

Your SOC wants to know whether its email security product is worth renewing. Using "begin with the end in mind", define the question, the numbers, the threshold and the action — and the categorisation fields you need.

??? success "Answer and explanation"
    **Question:** Is the product stopping phishing well enough to justify its cost? **Numbers:** emails blocked by the product; phishing emails reported by users that the product **missed**; **phishing incidents** (cases where a user clicked and something happened) per month and per 1,000 reported emails; time from delivery to removal. **Threshold:** for example, missed phishing above X per 1,000 mailboxes per month for three months, or phishing remaining the initial access vector for more than a set share of confirmed incidents. **Action:** below the threshold → renew; above → evaluate alternatives or add controls (link rewriting, attachment sandboxing) and re-measure. **Fields needed at closure:** outcome; initial access (email/phishing); detection source (user report vs product vs other tool); whether the email was delivered or blocked; times (delivered, reported, removed). Without "initial access" and "detection source" on every case, the question cannot be answered.

### Question 3

Your team uses only the categories built into its SIEM ("Malware", "Phishing", "Suspicious activity", "Other"). "Other" is now 38% of closed cases. What does that tell you, and what would you change?

??? success "Answer and explanation"
    It tells you the picklist doesn't fit the work: a large share of cases can't be described, so the metrics built on these categories are unreliable, and trends hidden inside "Other" are invisible. Steps: (1) sample 50 "Other" cases and group them — you will probably find recurring types such as account compromise, policy violations, vulnerability exploitation or benign activity; (2) redesign a short scheme around the questions you need to answer — outcome, initial access vector, actor type, attributes affected, detection source — borrowing value lists from VERIS and the federal guidelines; (3) add definitions to each value and keep "Unknown" separate from "Other"; (4) map old categories to new ones so trends stay comparable; (5) after a quarter, run an inter-rater check and watch whether "Other" stays small.

## Related { #related }

- [Incident Management & Playbooks — section overview](index.md)
- [Incident management systems and playbooks](ims-playbooks.md) — the previous page: where categories are recorded
- [What a SOC runs on](../soc-foundations/soc-info-docs-metrics.md) — goal, question, metric and MTTD/MTTR calculations
- [Closing a case well](../quality-review/documentation-classification.md) — classification at closure and honest attribution
- [SOC automation, metrics and issues](../soc-life/automation-metrics-issues.md) — metrics that help and metrics that backfire
- [Reacting to an intrusion](../intrusion-response/dwell-type-motivation.md) — dwell time, intrusion type and attacker motivation
- [Cyber kill chain, defence in depth and NIST IR](../mental-models/kill-chain-did-nist-ir.md) — incident-response models
