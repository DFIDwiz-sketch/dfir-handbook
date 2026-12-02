---
title: "Alert Volume and Tuning Strategy — How Many Alerts Is Right, the Volume–Fidelity Map, Generation vs Triage Rate, Taming Alert Fatigue, and Tuning Down from Default or Up from Zero"
tags:
  - training
  - blue-team
  - soc
  - alert-tuning
  - soc-operations
---

# Alert Volume and Tuning Strategy — How Many Alerts Is Right, the Volume–Fidelity Map, Generation vs Triage Rate, Taming Alert Fatigue, and Tuning Down from Default or Up from Zero { #alert-volume-strategy }

!!! abstract "What this page covers"
    The previous sections were about writing better detections. This section is about living with them: keeping the alert queue at a size a team can really work, without going blind. This first page builds the mental model. It answers **how many alerts a SOC should see** (and why getting better can mean *more* alerts, not fewer), with worked numbers for a typical and an ideal SOC; places a SOC on the **volume–fidelity map** (SOC hell, SOC heaven and the two in-between squares) and shows which **levers** push it in which direction — and which levers you must never pull just to make the queue smaller; treats the queue as a **generation rate versus triage rate** problem with a two-week backlog worked through day by day; gives the order of fixes when you **cannot keep up** (prevent, remove false positives, automate, and only then hire); explains how **alert fatigue** feeds itself through cherry-picking and lost trust; and compares the two strategies for vendor rule sets — **tune down from default** or **tune up from zero** — with a Suricata rule-management example read line by line and a practical hybrid. Then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, rule names, IPs, counts and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. The "right" number of alerts is **every real bad event plus a small, non-zero number of false positives**. It is set by what is happening in your environment, not by how many analysts you have.
2. Moving in the right direction can **raise** the total alert count (you start seeing attacks you were missing) while the **false-positive percentage** falls. Judge progress by fidelity and coverage, not by "fewer alerts".
3. Every SOC sits somewhere on a **volume × fidelity** map: high volume + low fidelity is **SOC hell** (where burnout lives), low volume + high fidelity is **SOC heaven**, and the two other squares each have their own diagnosis.
4. **Visibility**, **active rules** and **sensitivity** push volume up; **preventive controls** push it down; **tuning** and **enrichment** push fidelity up. When better security raises volume, compensate with prevention, tuning or enrichment — **never** by switching rules off or lowering sensitivity.
5. The queue is a balance: if the **generation rate** is higher than the **triage rate**, the backlog grows every day without limit. The goal is an average queue of about zero.
6. When you cannot keep up, first find **what** is overloading you. Too many false positives → tune and automate. Too many true positives → prevent more. Only after prevention, tuning and automation does **hiring** fix the right problem.
7. **Alert fatigue** is self-reinforcing: noisy rules lose trust, analysts cherry-pick, the noisy alerts pile up, stress and blame rise, and nobody has time to tune. Breaking the loop needs **protected tuning time**.
8. Vendor rule sets arrive with hundreds or thousands of rules. **Tune down from default** is fast but leaves clutter and noise; **tune up from zero** is slow but gives a clean, trusted set. A common practical middle path is to enable relevant categories in a **non-paging** mode first and promote rules to alerts only after review.

## Why this matters in a SOC { #why }

Almost every SOC complaint — "we're drowning", "the SIEM is useless", "we need more people" — is really a statement about alert volume and fidelity. If you do not have a model for those two numbers, every fix is a guess: someone disables a rule because it is noisy (and an attack walks through the gap), management hires two analysts (and they spend their days closing the same false positives), or the team quietly stops looking at a whole category of alerts.

As an analyst, this model gives you the language to raise problems in a way that leads to the right fix. "Rule X produced 1,900 alerts last month and two were real" is an argument for tuning. "We triaged every alert, but true positives from phishing doubled" is an argument for prevention. "We are 600 alerts behind and the oldest is nine days old" is an emergency — and the cause determines whether the answer is tuning, automation or people.

## How many alerts should you create? { #how-many }

Start from the environment, not from the team. Imagine you could see everything perfectly. Every truly bad event — every phishing email that got through, every malware execution, every misused credential — would arrive as a **true positive**. Seeing those is good: they are the reason the SOC exists. On top of that comes a small, unavoidable number of **false positives**, because no rule separates good from bad perfectly. Anything beyond that small number is waste.

A smoke alarm is a useful picture. In a house where someone cooks every evening, the "right" number of alarms is: one per real fire, plus the occasional burnt toast. An alarm that never sounds is not a good alarm; it might just have a flat battery.

**Worked example — typical versus ideal.** Over a month at Saltbush Freight, 50 genuinely malicious events happen that deserve a look.

| | Real bad events | True positives seen | Missed (FN) | False positives | Total alerts | FP share of alerts | Detection rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Typical (today)** | 50 | 30 | 20 | 90 | 120 | 75% | 60% |
| **After better detection, before tuning** | 50 | 46 | 4 | 110 | 156 | 71% | 92% |
| **After tuning and enrichment** | 50 | 47 | 3 | 18 | 65 | 28% | 94% |
| **Ideal** | 50 | 50 | 0 | ~10 | ~60 | ~17% | 100% |

Read the second row carefully. Adding new rules and data sources made the queue **bigger** (120 → 156), and that was progress: 16 more real attacks seen. Only the third step — tuning and enrichment — brought the count down, and even then the total (65) is not far below the starting point (120). The number of analysts you need may hardly change; what changes is that their time is spent on real events. That is why "number of alerts" is a poor goal on its own. Track the **false-positive share** (or its opposite, **precision**: TP ÷ all alerts) and coverage of important techniques instead.

## Where is your SOC on the volume–fidelity map? { #map }

Two numbers describe an alert situation: **volume** (how many alerts per day) and **fidelity** (how often an alert is real and worth acting on). Put them on two axes and you get four squares.

```text
                    LOW fidelity                         HIGH fidelity
              +--------------------------------+--------------------------------+
   LOW        |  NEEDS IMPROVEMENT             |  SOC HEAVEN                    |
   volume     |  quiet, but rules not trusted  |  manageable and trusted        |
              |  new SOC? missing data/rules?  |  good prevention + good tuning |
              +--------------------------------+--------------------------------+
   HIGH       |  SOC HELL                      |  GOOD TUNING, OPEN ENVIRONMENT |
   volume     |  flood of mostly nothing       |  alerts are real, but too many |
              |  -> burnout                    |  -> prevention or more people  |
              +--------------------------------+--------------------------------+
```

- **High volume, low fidelity — SOC hell.** Alerts arrive faster than they can be handled and most are nothing. This is where burnout grows (see [Burnout and the Human Capital Model](../soc-life/burnout-human-capital.md)).
- **Low volume, high fidelity — SOC heaven.** Alerts come at a workable pace, because the business has good preventive controls and the SOC has taken time to tune. When something fires, analysts trust it.
- **Low volume, low fidelity — needs improvement.** It is quiet, but you do not trust the rules. This could be a new SOC with few rules, missing log sources, or broken parsing. Quiet here does **not** mean safe; it means you cannot tell.
- **High volume, high fidelity — good tuning, open environment.** The alerts are real, but there are a lot of them. The organisation probably needs stronger preventive controls (attacks are getting through that should have been stopped), or the team really is too small for a normal workload.

### The levers { #levers }

Six variables move a SOC around the map. Each one, pushed "up", is good for security — but some of them make the queue harder to manage.

| Lever (pushed up) | Effect on volume | Effect on fidelity | Good for security? |
| --- | --- | --- | --- |
| **Visibility** (new sensors, new log sources) | ↑ more | – | Yes — you see more |
| **Active rules** (more detections enabled) | ↑ more | – (or ↓ if rules are poor) | Yes, if the rules are relevant |
| **Alert sensitivity** (looser thresholds, broader matches) | ↑ more | ↓ lower | Yes — fewer misses |
| **Preventive controls** (blocking, hardening, app control, MFA) | ↓ fewer | – | Yes — fewer attacks succeed |
| **Alert tuning** (better logic, justified filters) | ↓ usually fewer | ↑ higher | Yes |
| **Data enrichment** (context that separates good from bad) | ↓ usually fewer | ↑ higher | Yes |

The rule that follows from this table: **when a "good" change raises the alert rate, compensate with another "good" change.** If Saltbush adds Zeek sensors at a new warehouse and gains 40 alerts a day, it can hold the queue steady by adding a preventive control (for example blocking a class of downloads at the proxy), by tuning the noisiest rules, or by enriching alerts so more of them can be closed or auto-routed quickly.

What it must **not** do is compensate by moving a lever backwards: switching off active rules or lowering sensitivity. Those make the queue smaller by making the SOC blind.

!!! tip "[Correction] Lowering sensitivity creates misses, not false positives"
    It is sometimes said that reducing alert sensitivity risks "introducing false positives". The effect is the other way round: a less sensitive rule fires on fewer events, so it produces **fewer** false positives and **more false negatives** — real attacks that never alert. That is exactly why it is a dangerous way to shrink a queue: the cost is invisible until an incident review finds it. (See [Sensitivity and Specificity](../detection-fidelity/sensitivity-specificity.md).)

## Alert generation versus triage { #generation-vs-triage }

Think of the alert queue as a sink. Water flows in from two taps — **true positives** and **false positives**, together the **alert generation rate**. Water drains out through the plughole — the **alert triage rate**, how many alerts the team can properly handle per day. If the taps run faster than the drain, the sink fills up, and it keeps filling for as long as that is true. The SOC's goal is an average queue of about **zero**: everything that arrives is reviewed in reasonable time.

```text
  true positives  ──┐
                    ├──>  [  ALERT QUEUE  ]  ──>  triage rate (alerts handled/day)
  false positives ──┘      goal: ~0 on average

  generation > triage  ->  queue grows every day
  generation <= triage ->  queue stays near 0
```

The generation rate is not something the SOC should simply "set" to match its capacity. As the previous section showed, there is a correct number determined by what is happening. Whether the team can keep up with that number is a separate question.

**Worked example — a backlog that builds.** Saltbush's day shift has four analysts. Each has roughly 6 hours of real triage time a day (the rest is meetings, handovers, tickets, learning) and an alert takes 12 minutes on average to triage properly.

```text
capacity per analyst = 6 h × 60 min ÷ 12 min = 30 alerts/day
team triage rate     = 4 × 30               = 120 alerts/day
generation rate      = 150 alerts/day (weekday average)
daily shortfall      = 150 − 120            = 30 alerts/day
```

| Working day | Arrived | Triaged | Backlog at end of day | Age of oldest untouched alert |
| --- | --- | --- | --- | --- |
| 1 | 150 | 120 | 30 | 0 days |
| 2 | 150 | 120 | 60 | 1 day |
| 5 | 150 | 120 | 150 | 4 days |
| 10 | 150 | 120 | 300 | 9 days |

A shortfall of only 20% turns into 300 untouched alerts and a nine-day-old oldest alert in two working weeks — and it never recovers on its own. In practice it is worse, because analysts start **cherry-picking** (below), so the oldest alerts are exactly the low-fidelity ones nobody wants, and any real attack hiding among them waits the longest.

Useful queue metrics to watch: **arrivals per day by rule**, **triaged per day**, **backlog size**, and **age of the oldest open alert**. Rising backlog and rising oldest-age are the earliest warning signs.

## Can you keep up? Fix the cause, not the symptom { #keep-up }

When the queue gets away from a team, the natural reaction is "we need more analysts". Sometimes that is true. Often it is treating the symptom. Before deciding, look at **what** is overloading the queue.

- **Too many false positives?** More people would only close more false positives. Fix the rules (tuning, enrichment) and automate the repetitive checks.
- **Too many true positives?** The attacks are real and the team cannot keep up. First ask why so many succeed: more prevention reduces them at the source. If, after that, the volume of real work still exceeds capacity, the team is genuinely too small.

The order of fixes, with the Saltbush numbers (shortfall 30 alerts/day):

| Step | What it does | Saltbush example | New balance |
| --- | --- | --- | --- |
| **1. Prevent** | Reduces both TPs and FPs at the source | Block executable downloads from uncategorised sites at the proxy; enforce MFA on the VPN — 18 alerts/day disappear | 132 arriving vs 120 triaged |
| **2. Remove false positives** | Cuts arrivals in the best possible way: fewer alerts, higher precision | Tune the two noisiest rules with justified filters and enrichment — 25 FP/day gone | 107 vs 120 ✔ |
| **3. Automate** | Raises the triage rate per analyst | Auto-enrich alerts with asset owner, user role and reputation so average triage drops from 12 to 9 min | capacity 160/day — room for growth |
| **4. Hire** | Raises the triage rate with people | Only if 1–3 are exhausted and real work still exceeds capacity | — |

Two cautions on step 1. A prevented attack can still be the visible tip of a partial compromise: a blocked malware download on a host may mean something earlier on that host already succeeded. So prevention alerts should not just be discarded — they should feed the incident process when the context suggests more is going on. And prevention must be real blocking, not simply hiding the alerts.

!!! tip "[Supplement] What “triage” must mean"
    A queue can be made to look empty by bulk-closing alerts, auto-closing by rule name, or letting a script (or an AI agent) close everything below a severity without anyone sampling the result. That is not triage; it is moving the backlog out of sight. Whatever automation closes alerts should be explainable, logged, and regularly spot-checked by a person.

## Taming alerts { #taming }

### How alert fatigue feeds itself { #fatigue-loop }

Alert fatigue is one of the facts of life in many SOCs. Each new security product adds detection capability and, with it, more alerts. Teams caught in daily firefighting rarely stop to ask whether each alert type deserves to exist, or to tune the ones that remain. The result is a loop that keeps getting worse:

```text
 poorly written rule fires a lot
        │
        ▼
 analysts find it is almost always nothing  ──>  rule gets a "low fidelity" reputation
        │
        ▼
 analysts cherry-pick other alerts first     ──>  noisy alerts pile up, get older
        │
        ▼
 management asks why the queue isn't cleared ──>  stress, blame, lower morale
        │
        ▼
 no time is allocated for tuning             ──>  the rule stays bad  ──┐
        ▲                                                               │
        └───────────────────────────────────────────────────────────────┘
```

Fatigue is dangerous for two reasons. It wastes time, and it damages the human side of the SOC — the skills, empowerment and growth loop from the [SOC life section](../soc-life/index.md) turns negative. And there is a security cost: when analysts expect a rule to be wrong, they look at it less carefully, so the one real alert in a hundred is easier to dismiss.

The way out is regular, aggressive tuning — which only happens if time for it is deliberately protected. A practical form is a fixed weekly tuning slot (for example two hours per analyst per week) whose output is tracked like any other work.

### The three prongs { #three-prongs }

Getting alerts under control takes several steps, in this order:

1. **Turn off what should never fire.** Disable alerts that are unnecessary, not applicable to your environment, or give no useful information. Prevention of noise is better than tuning of noise.
2. **Define policy so true positives stand out.** If you write down what *should* happen ("only the IT tools group may run remote admin tools", "executables may only be downloaded from approved sites"), then anything outside the policy is easy to see and much more likely to be malicious. Policy turns ambiguous behaviour into clear violations.
3. **Tune what is left using field analysis.** For the alerts that remain relevant, look at which fields and values produce most of the noise and fix those first — the Pareto approach covered later in this section.

## Tune down from default, or up from zero? { #default-vs-zero }

Most detection products ship with hundreds — often thousands — of pre-made rules. Vendors include so many partly to promise "detection from day one" and partly because rule counts look good in product comparisons. Many of those rules will not apply to you (they detect attacks on services and protocols you do not run), and some are written more for coverage claims than for quality. Whatever you buy, expect to do heavy tuning. Switch everything on at once and the queue explodes.

There are two schools of thought:

| | **Tune down from default** | **Tune up from zero** |
| --- | --- | --- |
| Process | Leave vendor defaults on; suppress and tune what causes noise | Turn everything off; enable rules one by one after deciding each is relevant |
| Speed | Fast to start | Much slower, painful at first |
| Noise while working | High — you are bombarded while tuning | Low |
| End state | Less clean: unneeded rules stay on, some never fire but still cost processing | Clean: every enabled rule was chosen deliberately |
| Risk of missing things | Lower — nothing was switched off by mistake | Higher if the person choosing does not understand a rule |
| Skill needed | Lower per rule | Staff who understand each rule well enough to decide |
| Analyst trust | Lower — "is this one we care about?" | Higher — every alert was selected as useful |

Think of moving into a furnished house. Tuning down from default is keeping all the furniture and throwing out pieces as you trip over them — you can live there tonight, but the house stays cluttered. Tuning up from zero is emptying the house and bringing in only what you need — slower, but every piece earns its place.

In the long run, tune-up-from-zero usually gives the better SOC: appliances run efficiently, false positives from irrelevant rules drop to almost nothing, and analysts know every alert was chosen for a reason. Its weakness is the time and expertise it takes, and the risk of leaving off something you needed.

### Worked example — managing a Suricata rule set { #suricata-example }

Saltbush runs Suricata IDS with a large community rule set managed by `suricata-update`. The rule set includes whole categories that make no sense for a freight company's office network. Rules can be switched off by category, by ID or by pattern in `disable.conf`:

```text
# /etc/suricata/disable.conf
group:emerging-games.rules
group:emerging-icmp_info.rules
group:emerging-scada.rules
2013028
re:policy.*dropbox
```

Line by line:

- `#` — a comment saying which file this is.
- `group:emerging-games.rules` — disable every rule in the games category (online-game traffic is a policy question here, not a security alert).
- `group:emerging-icmp_info.rules` — disable informational ICMP rules (ping types and the like), which are high-volume and rarely actionable.
- `group:emerging-scada.rules` — disable industrial-control-protocol rules; there is no SCADA/ICS equipment on this network. (A port operator *with* such equipment would keep these.)
- `2013028` — disable one specific rule by its signature ID (an invented example of a rule that fired thousands of times on a known internal tool).
- `re:policy.*dropbox` — disable any rule whose text matches this regular expression, here policy rules about a file-sharing service the company officially uses.

After editing, you run `suricata-update`, which downloads the rule sources, applies `disable.conf` (and `enable.conf` / `modify.conf` if present), writes one combined rule file and can tell Suricata to reload it. The end of its output looks something like this:

```text
<Info> -- Loaded 61204 rules.
<Info> -- Disabled 8873 rules.
<Info> -- Enabled 0 rules.
<Info> -- Modified 0 rules.
<Info> -- Dropped 0 rules.
<Info> -- Enabled 96 rules for flowbit dependencies.
<Info> -- Writing rules to /var/lib/suricata/rules/suricata.rules: total: 61204; enabled: 43310; added: 0; removed: 0; modified: 0
```

Reading it: 61,204 rules were loaded from the sources; your `disable.conf` switched off 8,873 of them; nothing was force-enabled, modified or turned into blocking (`drop`) rules. The "flowbit dependencies" line matters: some rules only work if another rule has first set a marker (a *flowbit*) on the connection, so the tool re-enabled 96 helper rules your disables would otherwise have broken. The last line shows the result: all 61,204 rules are still in the file (disabled ones are commented out, which keeps them visible for later review), and 43,310 are active — fewer than "loaded minus disabled", because the rule set also ships some rules disabled by default.

The opposite approach would start with an `enable.conf` listing only the categories you have chosen (for example malware command-and-control, exploit attempts against services you actually expose, and known-bad-traffic categories) and keep everything else off.

!!! tip "[Supplement] The practical hybrid"
    Many SOCs combine the two approaches. They switch off whole categories that clearly do not apply (as above), enable the rest in a **record-but-don't-page** mode — the events go into the SIEM for hunting and context, but nobody is paged — and then promote individual rules to real alerts after looking at a few weeks of their output. The same idea applies to SIEM and EDR vendor content: enable it as low-severity, risk-scoring or "building block" detections first, measure precision, then raise the rules that earn it.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The core model is unchanged: the right alert count is "all real bad plus a little noise"; improving detection can raise volume while lowering the false-positive share; the volume × fidelity map and its levers; generation versus triage rate; fix the cause (prevent, tune, automate) before adding people; alert fatigue as a self-reinforcing loop; and the tune-down versus tune-up trade-off. Industry surveys in 2025 still reported that a large share of alerts — roughly a third in several reports — go uninvestigated in many SOCs, so the problem is as current as ever.

!!! info "[Changed] What has changed"
    - **AI triage has changed the triage-rate side.** AI SOC agents and copilots can now enrich and pre-investigate alerts at machine speed, raising effective triage capacity. They do not remove the need to fix noisy rules, and their own decisions need sampling and quality review.
    - **Risk-based and entity-based alerting** is widely used to keep volume manageable: many low-fidelity detections add risk to a user or host instead of each paging someone.
    - **Vendor content is more mature and better documented.** EDR, XDR and SIEM rule packs now usually carry ATT&CK mappings, severity and false-positive notes, and many products let you enable rules in a log-only or "building block" mode.
    - **Detection as code** makes tuning reviewable: suppressions and filters live in Git with reasons, owners and expiry dates.
    - **Rule-set tooling has changed.** Snort 2 has reached end of life in favour of Snort 3; Suricata with `suricata-update` remains a widely used open-source path for the rule-management example above.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't measure success by "fewer alerts".** Measure precision, coverage of important techniques, queue age and time to detect.
    - **Don't shrink the queue by disabling rules or lowering sensitivity** — that buys calm with blindness.
    - **Don't bulk-close or auto-close without review**, whether by script or by AI agent; sample closed alerts regularly.
    - **Don't hire to fix a false-positive problem.** It hides the cause and burns out the new people too.
    - **Don't switch on a full vendor rule set straight into paging alerts.** Start record-only for anything you have not reviewed.

## Practice questions { #quiz }

### Question 1

After six months of detection work, your SOC's monthly alert count has risen from 400 to 520. A manager says the detection programme is "making things worse". Using the ideas on this page, explain what other numbers you would look at before agreeing or disagreeing, and give one example result that would show the work was a success.

??? success "Answer and explanation"
    Total volume alone says nothing about quality. Look at: the **number of true positives** (real attacks seen), the **false-positive share** or precision (TP ÷ all alerts), **coverage** of important techniques, the **queue age** (is everything still triaged in time?) and, if available, incidents found by other means that the SOC missed (false negatives).

    Example of success: true positives rose from 12 to 40 a month and the false-positive share fell from 97% to 92%, while the oldest open alert is still under 24 hours. The SOC is now seeing 28 more real attacks a month. Volume went up because visibility and coverage went up — that is the "moving in the right direction" case. The next step would be tuning and enrichment to bring the false-positive count down.

### Question 2

Your team of five triages about 150 alerts a day, but 190 arrive. Analysis shows that 120 of the 190 come from two rules and almost all of those are false positives. Your lead proposes hiring two more analysts. What do you recommend, in what order, and why?

??? success "Answer and explanation"
    The overload is **false-positive driven**, so hiring treats the symptom: two new analysts would spend their days closing the same false positives (and become fatigued too). Recommended order: (1) **tune the two noisy rules** — find which field values cause the false positives, add justified filters and enrichment, or rewrite the logic; even halving their output (−60/day) brings arrivals to about 130, below capacity. (2) Check whether **preventive controls** could stop the activity at the source. (3) **Automate** repetitive enrichment and checks to raise triage capacity for future growth. (4) Revisit staffing only if, after this, real work still exceeds capacity. Do **not** fix it by simply disabling the rules unless review shows they detect nothing useful — that would trade noise for blindness.

### Question 3

You are deploying a new network IDS with a community rule set of about 60,000 rules. You have two analysts and one month before go-live. Would you tune down from default or up from zero? Describe a practical plan.

??? success "Answer and explanation"
    With limited people and time, pure tune-up-from-zero (reviewing tens of thousands of rules) is unrealistic, while switching everything on straight into paging alerts would flood the queue. A practical **hybrid**: (1) disable whole categories that clearly do not apply (games, protocols and industrial systems you do not run, purely informational rules) using category-level disables; (2) choose a small set of high-value categories to alert on from day one (malware command-and-control, exploit attempts against services you expose, known-bad traffic); (3) run the rest in **record-only** mode into the SIEM; (4) review a few weeks of output and promote rules whose precision is good, while tuning or disabling rules that are noisy; (5) record every disable and suppression with a reason so the decision can be revisited. This gives fast protection, low noise and a path towards the clean, trusted set that tune-up-from-zero aims for.

## Related { #related }

- [Burnout and the Human Capital Model](../soc-life/burnout-human-capital.md) — why alert fatigue harms people and the SOC
- [Automation Preconditions, Efficiency and Metrics](../soc-life/automation-metrics-issues.md) — measuring queues honestly
- [Sensitivity and Specificity](../detection-fidelity/sensitivity-specificity.md) — the trade-off behind every tuning decision
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — the fidelity lever
- [Rule Logic Types](../detection-rules/rule-logic-types.md) — risk-based alerting and simple rules
- [Prioritising Alerts](../alert-triage/prioritising-alerts.md)
