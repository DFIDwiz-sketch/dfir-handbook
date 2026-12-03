---
title: Blue Team Essentials
tags:
  - training
  - blue-team
---

# Blue Team Essentials

!!! abstract "What this section is"
    How a security operations team works — its mission, organisation, data sources, alerts, incident management, threat intelligence, SIEM and SOAR, and the attackers it faces — and the data a SOC analyst looks at every day (DNS, HTTP, email, endpoint logs, …), each explained as **why it matters → what it is → what it actually looks like → when a SOC uses it**. Anything that changed recently is marked **[Changed]**, anything that is commonly stated wrongly or is risky if done the old way is marked **[Caution]** / **[Correction]**, and practical must-knows are marked **[Added]**.

## Topics

<div class="grid cards" markdown>

-   :material-shield-home:{ .lg .middle } **SOC Foundations**

    ---

    What a SOC is for: the state of the field and why SOC work can be hard, why organisations are attacked, dwell time and how fast is fast enough, security operations and the modern defence mindset, the one-sentence mission — then the SOC's mission and risk appetite, how SOCs are organised, and the documents and metrics they run on.

    [:octicons-arrow-right-24: SOC Foundations](soc-foundations/index.md)

-   :material-lan-check:{ .lg .middle } **Defensible Networks & Data Sources**

    ---

    Where a SOC's events come from: what makes a network defensible, the two sides of monitoring — network security monitoring and endpoint and application monitoring — and the cloud, then whether one side is enough, the common monitoring data sources, and centralising everything in a SIEM.

    [:octicons-arrow-right-24: Defensible Networks & Data Sources](defensible-network/index.md)

-   :material-bell-ring:{ .lg .middle } **Events, Alerts & Incidents**

    ---

    What a SOC does with its data: events, alerts and incidents defined, how much to collect, how events become alerts in the SIEM and how alert logs arrive from security tools, what successful triage looks like and where to triage — then the two kinds of alert, signatures and anomalies, and the workflow built around them.

    [:octicons-arrow-right-24: Events, Alerts & Incidents](events-alerts/index.md)

-   :material-clipboard-list:{ .lg .middle } **Incident Management & Playbooks**

    ---

    Where cases live and how they are worked: how a SOC organises its data, choosing and using an incident management system, playbooks that work, incident categorisation frameworks (VERIS and the US federal scheme) and what to measure, and TheHive as a worked example.

    [:octicons-arrow-right-24: Incident Management & Playbooks](incident-management/index.md)

-   :material-database-eye:{ .lg .middle } **Threat Intelligence Platforms**

    ---

    What cyber threat intelligence really is: intelligence, threat and CTI defined, intent, capability and opportunity, and why an indicator needs context — then threat intelligence platforms, their features and workflow, defanged indicators, feeds, and MISP as a worked example.

    [:octicons-arrow-right-24: Threat Intelligence Platforms](cti-platforms/index.md)

-   :material-magnify-expand:{ .lg .middle } **SIEM, Use Cases & SOAR**

    ---

    The SOC's central log store and its power tools: what a SIEM does as a system, the features that matter and how to choose one, writing, testing and tracking use cases — then searching with Kibana and KQL, and automation and orchestration with SOAR.

    [:octicons-arrow-right-24: SIEM, Use Cases & SOAR](siem-tools/index.md)

-   :material-account-alert:{ .lg .middle } **Know Your Enemy**

    ---

    Who attacks organisations and why: government-backed groups, ransomware crews, hacktivists, hackers-for-hire and insiders; opportunistic versus targeted attacks and why the difference sets priority; how vendors name threat groups and how to track aliases — then case studies mapped to ATT&CK.

    [:octicons-arrow-right-24: Know Your Enemy](know-your-enemy/index.md)

-   :material-dns:{ .lg .middle } **DNS**

    ---

    DNS structure and record types, log collection and safe investigation, domain signals, unauthorised DNS, tunnelling, blockchain DNS, IDNs, encrypted DNS, and a suspicious-DNS triage sheet.

    [:octicons-arrow-right-24: DNS](dns/index.md)

-   :material-web:{ .lg .middle } **HTTP**

    ---

    Web servers and web shells, URL anatomy and phishing tricks, GET/POST and what gets logged, the other methods (CONNECT, HEAD, OPTIONS, PUT, DELETE, TRACE), reading request headers, judging real malicious requests (exploit kits, URLs inside URLs), response headers and status codes, new standards (HTTP/2, HTTP/3/QUIC, WebSocket), and practice questions with answers.

    [:octicons-arrow-right-24: HTTP](http/index.md)

-   :material-shield-search:{ .lg .middle } **HTTP(S) Analysis & Attacks**

    ---

    Attack stages over HTTP, choosing automated vs manual analysis, URL reputation and OPSEC, with phishing checks, sandboxing, header and content analysis, file extraction and HTTPS analysis to follow.

    [:octicons-arrow-right-24: HTTP(S) Analysis & Attacks](http-analysis/index.md)

-   :material-email-search:{ .lg .middle } **SMTP & Email**

    ---

    The servers mail passes through (MUA, MTA, MDA) and their ports, SMTP conversations and envelope vs header addresses, reading headers, SPF results, DKIM signatures, DMARC alignment, policies and reports, and a triage checklist.

    [:octicons-arrow-right-24: SMTP & Email](email/index.md)

-   :material-lan:{ .lg .middle } **Additional Network Protocols**

    ---

    DHCP for turning an IP into a device and finding rogue devices, then SMB, SSH, RDP/VNC, PowerShell remoting, FTP, ICMP and remote-access tools used for lateral movement and exfiltration, plus why no protocol is "safe" and a summary of the network part.

    [:octicons-arrow-right-24: Additional Network Protocols](other-protocols/index.md)

-   :material-laptop-account:{ .lg .middle } **Endpoint Attacks**

    ---

    What happens on the host after delivery: why the endpoint sees more than the network, initial exploitation (service-side vs client-side) and the evidence each leaves, then execution, persistence, discovery, privilege escalation, credential dumping, lateral movement, collection and exfiltration.

    [:octicons-arrow-right-24: Endpoint Attacks](endpoint-attacks/index.md)

-   :material-shield-lock:{ .lg .middle } **Endpoint Defense**

    ---

    Defence in depth on the host, stage by stage: software inventory and network scanning, continuous vulnerability scanning and patching, exploit protection and ASR rules, Credential Guard, host firewalls and antivirus, application control, FIM and persistence hunting, PAWs, permissions and privileges, EDR, DLP, UEBA and audit policy.

    [:octicons-arrow-right-24: Endpoint Defense](endpoint-defense/index.md)

-   :material-microsoft-windows:{ .lg .middle } **Windows Logging**

    ---

    How Windows produces events: providers, the Event Log service, channels and `.evtx` files, audit policies, Sysmon and custom channels, event metadata (level, provider, event ID, task category, keywords), the General, Friendly and XML views of one event, the System vs EventData/UserData parts field by field, templates and descriptions, and the channels a SOC should collect.

    [:octicons-arrow-right-24: Windows Logging](windows-logging/index.md)

-   :material-linux:{ .lg .middle } **Linux Logging**

    ---

    How Linux and appliances log: the three meanings of "syslog" (format, daemon, network protocol), the RFC 3164 and RFC 5424 headers, free-text parsing, UDP/TCP/TLS transport, rsyslog and syslog-ng configuration, facility, severity and the PRI value, then the log files under `/var/log`, the systemd journal and command-line logging.

    [:octicons-arrow-right-24: Linux Logging](linux-logging/index.md)

-   :material-text-box-search:{ .lg .middle } **Important Events**

    ---

    The events every analyst must read field by field: 4624/4625 logons and logon types, Status/SubStatus failure codes, 4648 explicit credentials, Linux SSH and desktop logins and their many failure shapes, then process creation, firewall and object access, services, tasks, USB, account changes, Defender, PowerShell and Kerberos.

    [:octicons-arrow-right-24: Important Events](important-events/index.md)

-   :material-pipe:{ .lg .middle } **Log Pipeline & SIEM**

    ---

    How events travel from the host to your search bar and what changes on the way: the pipeline blocks and their delays, agents vs agentless collection, Windows Event Forwarding, vendor and third-party agents, rsyslog forwarding, log formats and structure, enrichment and correlation, normalisation and common information models, categorisation, storage tiers and the log life cycle.

    [:octicons-arrow-right-24: Log Pipeline & SIEM](log-pipeline/index.md)

-   :material-file-search:{ .lg .middle } **File Analysis**

    ---

    What a suspicious file really is, without trusting its name: bytes and hex dumps, the `file` command, magic bytes, nested files and carving, polyglots, Unicode and encodings, then `strings`, safe handling, dangerous file types (executables, scripts, Office, RTF, PDF), hashing and code signatures, quick triage, visual inspection, malicious scripts and data hidden in pictures.

    [:octicons-arrow-right-24: File Analysis](file-analysis/index.md)

-   :material-alert-decagram:{ .lg .middle } **Alert Triage**

    ---

    The start of the analysis part: what "dangerous" means in practice, attacks nearing completion and distance to the attacker's goal on the Kill Chain and attack life cycle, spotting exfiltration, destruction, sensitive targets and targeted attackers, and prioritising a real alert queue.

    [:octicons-arrow-right-24: Alert Triage](alert-triage/index.md)

-   :material-brain:{ .lg .middle } **Perception & Memory**

    ---

    Why validating an alert is harder than it looks: Heuer's psychology of analysis, perception as a filter, mindsets that stick, seeing what you expect, how SOC pressure causes premature closure, and the limits of memory and experience.

    [:octicons-arrow-right-24: Perception & Memory](analyst-cognition/index.md)

-   :material-sitemap:{ .lg .middle } **Mental Models**

    ---

    The analyst's toolbox of models: encapsulation and the OODA loop, the Cyber Kill Chain and campaigns, defence in depth, NIST CSF and the incident response cycle, threat-intelligence levels, cycles and F3EAD, the Diamond Model, attack trees, threat modelling, the Pyramid of Pain and MITRE ATT&CK.

    [:octicons-arrow-right-24: Mental Models](mental-models/index.md)

-   :material-head-cog:{ .lg .middle } **Structured Analysis**

    ---

    Methods that make analysis reliable: System 1 and System 2 thinking, "do you need more data?" and diagnostic evidence, the four families of structured analytic techniques, hypothesis generation and confirmation bias, Analysis of Competing Hypotheses, link analysis and the event matrix.

    [:octicons-arrow-right-24: Structured Analysis](structured-analysis/index.md)

-   :material-magnify-scan:{ .lg .middle } **Investigation Questions**

    ---

    Starting an investigation from the right question: the four questions, choosing network, host and alternative data sources, OSINT, extracting the data, then analysing network events layer by layer, assessing email links and phishing, and spotting targeted attacks and business email compromise.

    [:octicons-arrow-right-24: Investigation Questions](investigation/index.md)

-   :material-incognito:{ .lg .middle } **Analysis OPSEC**

    ---

    Researching without tipping off the attacker: what analyst OPSEC is and why targeted attacks need it most, the Traffic Light Protocol and Permissible Actions Protocol, passive sources, search versus scan, public IOC submission, unattributed connections, Tor and the premature block.

    [:octicons-arrow-right-24: Analysis OPSEC](analysis-opsec/index.md)

-   :material-shield-alert:{ .lg .middle } **Reacting to Intrusions**

    ---

    What to do once an intrusion is confirmed: dwell time, intrusion type, short-haul and long-haul backdoors, attacker motivation, business risk and what you know about the attacker, then choosing a response, opportunistic vs targeted reactions, common missteps and out-of-band communication.

    [:octicons-arrow-right-24: Reacting to Intrusions](intrusion-response/index.md)

-   :material-clipboard-check:{ .lg .middle } **Quality & Case Review**

    ---

    Finishing well and getting better: speed versus quality, good case documentation, analytical completeness, closed-case classification and honest attribution, then challenge analysis (premortem, structured self-critique, What If?, red team and Team A/B) and regular peer review.

    [:octicons-arrow-right-24: Quality & Case Review](quality-review/index.md)

-   :material-account-heart:{ .lg .middle } **Improving SOC Life**

    ---

    The start of the operations improvement part: expectations versus reality in a SOC, burnout and the turnover snowball, good and bad stress, and the SOC human capital model (skills, empowerment, creativity, growth) as a self-reinforcing loop — how to push it the right way, automation preconditions, operational efficiency, and choosing metrics that tell the truth.

    [:octicons-arrow-right-24: Improving SOC Life](soc-life/index.md)

-   :material-bullseye-arrow:{ .lg .middle } **Detection Fidelity & Enrichment**

    ---

    The four detection outcomes, sensitivity versus specificity (as everyday terms and as numbers), drawing the line for a rule, why blocking must accept misses, and how richer log features and enrichment let rules be both sensitive and specific.

    [:octicons-arrow-right-24: Detection Fidelity & Enrichment](detection-fidelity/index.md)

-   :material-function-variant:{ .lg .middle } **Analytic Design & Sigma**

    ---

    Turning fields into detections: list matching and threat-intel loops, positive and negative features, metadata thresholds, regular expressions read and tested token by token, feature ranking, machine learning in plain terms, rule logic types (lists, thresholds, new-term and sequence rules) and sharing rules with Sigma.

    [:octicons-arrow-right-24: Analytic Design & Sigma](detection-rules/index.md)

-   :material-tune-variant:{ .lg .middle } **Alert Tuning**

    ---

    Keeping the queue workable without going blind: how many alerts are right, the volume–fidelity map and its levers, generation versus triage rate, alert fatigue, tuning vendor rule sets down from default or up from zero, the types of poor alerts and how to fix them, and Pareto tuning with automation fast lanes.

    [:octicons-arrow-right-24: Alert Tuning](alert-tuning/index.md)

-   :material-robot:{ .lg .middle } **Automation & SOAR**

    ---

    Turning reflection into efficiency: automation versus orchestration, deciding whether a task should be automated, what SOAR really is and how to choose a platform, a playbook walked step by step with its approval gate, the use-case categories (enrichment, blocking, sample gathering, case management), tools from Kansa and Node-RED to DIY scripts, and the paradox of automation.

    [:octicons-arrow-right-24: Automation & SOAR](automation/index.md)

-   :material-lightning-bolt:{ .lg .middle } **Workflow Efficiency**

    ---

    Micro-automation for the small things SOAR never touches: counting repeated actions, form-fill profiles, email templates and text expanders, smart keywords and right-click lookups, form-content caching, user scripts that fix awkward web pages, and desktop automation with AutoIt — with the trust questions every extension raises.

    [:octicons-arrow-right-24: Workflow Efficiency](micro-automation/index.md)

-   :material-lan-disconnect:{ .lg .middle } **Containing Intrusions**

    ---

    Stopping the spread once an intrusion is confirmed: host- versus network-based containment and how to layer them, the risk of each block type, the empowerment trap and strategies for earning the trust to act — then containment at every layer, from switch ports and VLANs to firewalls, DNS response policy zones, email, proxies, WAFs and hosts.

    [:octicons-arrow-right-24: Containing Intrusions](containment/index.md)

-   :material-school:{ .lg .middle } **Analyst Growth**

    ---

    Growing beyond the queue: the technical and soft-skill development areas as a self-assessment, conferences, CTF competitions and podcasts, a starter home lab that imitates a segmented company network — then soft skills, impostor syndrome, the Eisenhower matrix, deliberate practice and how long mastery really takes.

    [:octicons-arrow-right-24: Analyst Growth](analyst-growth/index.md)

</div>

!!! success "Track complete"
    **The network, host, analysis and operations-improvement parts are complete.** The network part is complete (DNS, HTTP, HTTP(S) analysis, email, additional protocols), and so is the host part (endpoint attacks, endpoint defence, Windows logging, Linux logging, important events, log pipeline & SIEM, file analysis), the analysis part (alert triage, perception and memory, mental models, structured analysis, investigation questions, analysis OPSEC, reacting to intrusions, quality and case review) and the operations improvement part (improving SOC life, detection fidelity and enrichment, analytic design and Sigma, alert tuning, automation and SOAR, workflow efficiency, containing intrusions, analyst growth).

    A **foundations part** is now being added **before** the network part: SOC mission and organisation, defensible networks and data sources, events and alerts, incident management, threat intelligence platforms, SIEM and SOAR, and know your enemy. Done: **SOC foundations** (the state of SOC work, the SOC mission and risk appetite, SOC structure, and the information, documents and metrics a SOC runs on). Done: **defensible networks and data sources** (defensible networks and the two sides of monitoring; network vs endpoint data and centralising it in a SIEM). Done: **events, alerts and incidents** (events, alerts and incidents defined, how much to collect, event and alert log flow, triage and where to triage; signature and anomaly alerts and the workflow around them). Done: **incident management and playbooks** (incident management systems and playbooks, incident categorisation, and TheHive as a worked example). Done: **threat intelligence platforms** (what cyber threat intelligence is; TIP features, requirements, defanged indicators, workflow, products and feeds; and MISP as a worked example). Done: **SIEM, use cases and SOAR** (SIEM and use cases; searching with Kibana and KQL; SOAR, automation and how the SOC tools fit together). In progress: **know your enemy** (done: who attacks us and how — attacker types, opportunistic vs targeted attacks, and threat group naming; case studies — Mirai, the Colonial Pipeline ransomware attack and the leaked Conti playbook).

!!! note "About these pages"
    Personal study notes. Not official guidance of any organisation.
