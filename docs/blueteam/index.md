---
title: Blue Team
tags:
  - blue-team
---

# Blue Team { #blue-team }

The defender's side of the handbook: hands-on **packet and log investigations**, **Splunk** for searching and hunting, and **playbooks** for responding. The reference sections ([Network](../network/index.md), [Windows](../windows/index.md), [Adversary](../adversary/index.md)) explain *what* the evidence is; this tab shows it *being used* on real cases.

<div class="grid cards" markdown>

-   :material-file-search-outline:{ .lg .middle } **Investigations**

    ---

    Step-by-step walkthroughs of PCAP and log investigations, from opening the evidence to the final report. Every command, its output and why it answers the question.

    [:octicons-arrow-right-24: Investigations](investigations/index.md)

-   :material-magnify-scan:{ .lg .middle } **Splunk**

    ---

    SPL cheat sheet, data discovery, field extraction, security searches by question, hunting patterns, the BOTSv3 workflow and ready-made Zeek traffic analysis dashboards (overview + SMB/domain).

    [:octicons-arrow-right-24: Splunk](splunk/index.md)

-   :material-clipboard-list:{ .lg .middle } **Playbooks**

    ---

    Repeatable response procedures: ransomware, compromised workstation, account compromise, lateral movement, exfiltration, web shell.

    [:octicons-arrow-right-24: Playbooks](playbooks/index.md)

-   :material-shield-search:{ .lg .middle } **Blue Team in the AI Era**

    ---

    Investigate AI-assisted phishing, external reconnaissance, endpoint behavior and agent activity. Use the evidence to design detections, response and recovery checks.

    [:octicons-arrow-right-24: Course overview and modules](ai-defense/index.md)

    [:octicons-arrow-right-24: Module 0 · Foundations · 0.1 The model’s reply and the tool’s action](ai-defense/module-0/llm-and-agents.md)

</div>

## How the three fit together { #how-they-fit }

```mermaid
flowchart LR
    A["Investigations<br/>what happened, with evidence"] --> B["Splunk<br/>find the same pattern at scale"]
    B --> C["Playbooks<br/>contain, eradicate, recover"]
    C -. lessons .-> A
```

An investigation finds the pattern (for example "a Word document followed by POSTs to `/forum.php` every two minutes"). Splunk turns it into a search you can run across the whole estate. The playbook says what to do with every host that matches.

!!! info "Adding pages"
    `python new.py blueteam/investigations/<name> -t playbook` for a new case write-up, `python new.py blueteam/splunk/<name>` for a Splunk page. New files appear in the sidebar automatically.
